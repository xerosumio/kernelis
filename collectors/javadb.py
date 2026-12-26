"""javadb: Trivy's Java DB (about 1 GB) is never kept on a server: titan answers the jar lookups.

Why: Trivy needs a second database next to the vulnerability one, the Java index DB (maps a jar's
checksum to its Maven coordinates). In client / server mode the vulnerability database is on titan,
but this one is read on the client (pkg/fanal/analyzer/language/java/jar: PostAnalyze -> javadb.NewClient;
the jar parser, pkg/dependency/parser/java/jar/parse.go, asks it three things per jar and per jar nested in a
jar / war / ear: Exists(groupId, artifactId) for the coordinates its MANIFEST.MF suggests, SearchBySHA1 of
the file, SearchByArtifactID(artifactId, version) for what the file name suggests). It used to be
downloaded to every server (1 GB each, again and again), later copied from titan.

Now the server only asks titan (<ingest url>/javadb/lookup, the ingest token) about the jars it really has:

  1. walk the target for jar / war / ear / par, and in each (nested jars, wars and ears too, as Trivy
     does) work out the three keys above: the SHA-1 (streamed), the manifest's group + artifact, the
     file name's artifact + version;
  2. ask titan for the keys it has not been asked about (answers, also "unknown", are kept in
     <cache-dir>/java-db-lookup.json; a file whose size and time did not change is not read again; all
     answers are asked again after STALE_DAYS);
  3. write a MINI database with the same schema and metadata.json as Trivy's (a few KB: only the rows
     for this server's jars) to <cache-dir>/java-db/, so Trivy runs unchanged with --skip-java-db-update.

Load: hashing is bounded by MAX_JARS / MAX_READ_BYTES / MAX_SECONDS per run (what is left is done in
the next run: results are kept), the walk by WALK_ENTRIES / WALK_SECONDS. Titan unreachable: the answers
kept are used; a jar with no answer yet makes the target "not checked" (an error with the reason),
never a download from anywhere else. A server that has the old big database or its download leftovers
removes them (migrate()).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import posixpath
import re
import shutil
import sqlite3
import tempfile
import time
import urllib.request
import zipfile

from common import USER_AGENT

STALE_DAYS = 7
MAX_JARS = 3000  # archives opened per run
MAX_READ_BYTES = 1024 ** 3  # bytes hashed / unpacked per run
MAX_SECONDS = 120
MAX_NESTED_BYTES = 256 * 1024 ** 2  # one jar inside a jar
MAX_DEPTH = 3
MAX_MANIFEST = 1 << 20
SPOOL = 8 * 1024 ** 2
BATCH = 4000
MAX_CACHE_FILES = 20000
MAX_CACHE_KEYS = 100000
BIG_DB_BYTES = 100 * 1024 ** 2  # a real Java DB (1 GB); a mini one is KBs
CHUNK = 1024 * 1024
SOCKET_TIMEOUT = 60
WALK_ENTRIES = 300_000
WALK_SECONDS = 10.0
JAR_EXT = (".jar", ".war", ".ear", ".par")
NESTED_EXT = (".jar", ".war", ".ear")  # what Trivy opens inside an archive
FILES = ("trivy-java.db", "metadata.json")
ERROR = re.compile(r"java[ _-]?db|trivy-java", re.I)
FILE_NAME = re.compile(r"^([a-zA-Z0-9\._-]*[^-*])-(\d\S*(?:-SNAPSHOT)?).jar$")  # Trivy's jarFileRegEx


class JavaDBError(RuntimeError):
    pass


def db_dir(cache_dir: str) -> str:
    return os.path.join(cache_dir, "java-db")


def _lookup_path(cache_dir: str) -> str:
    return os.path.join(cache_dir, "java-db-lookup.json")


def present(cache_dir: str) -> bool:
    """A database Trivy can open is in place (a stub left for Trivy's first-run check does not count)."""
    d = db_dir(cache_dir)
    try:
        with open(os.path.join(d, "metadata.json"), encoding="utf-8") as f:
            if json.load(f).get("Stub"):
                return False
        return os.path.getsize(os.path.join(d, "trivy-java.db")) > 0
    except (OSError, ValueError, AttributeError):
        return False


def is_error(message: str) -> bool:
    """Does a Trivy error message say the Java DB is the problem?"""
    return bool(ERROR.search(message or ""))


def migrate(cache_dir: str) -> bool:
    """Remove what the earlier designs left: the big database, the download directory with its .part files."""
    removed = False
    fetch = os.path.join(cache_dir, "java-db-fetch")
    if os.path.exists(fetch):
        shutil.rmtree(fetch, ignore_errors=True)
        removed = True
    try:
        big = os.path.getsize(os.path.join(db_dir(cache_dir), "trivy-java.db")) > BIG_DB_BYTES
    except OSError:
        big = False
    if big:
        shutil.rmtree(db_dir(cache_dir), ignore_errors=True)
        removed = True
    for name in ("java-db.old", "java-db.new"):
        if os.path.exists(os.path.join(cache_dir, name)):
            shutil.rmtree(os.path.join(cache_dir, name), ignore_errors=True)
    stamp = os.path.join(cache_dir, "java-db.checked")
    if os.path.exists(stamp):
        os.remove(stamp)
    return removed


def has_jars(path: str, budget_entries: int = WALK_ENTRIES, budget_seconds: float = WALK_SECONDS) -> bool:
    """Does the target contain a jar / war / ear / par? True when it cannot be told (not a directory, or too big to walk)."""
    if not os.path.isdir(path):
        return True  # an image name: unknown
    started, seen = time.time(), 0
    for _root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d != ".git"]
        seen += len(files) + len(dirs)
        if any(f.lower().endswith(JAR_EXT) for f in files):
            return True
        if seen > budget_entries or time.time() - started > budget_seconds:
            return True
    return False


def jar_files(path: str, budget_entries: int = WALK_ENTRIES, budget_seconds: float = WALK_SECONDS) -> list:
    """The archives under a directory (no symlinks), as far as the walk budget goes."""
    out, started, seen = [], time.time(), 0
    for root, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        seen += len(files) + len(dirs)
        out += [os.path.join(root, f) for f in sorted(files) if f.lower().endswith(JAR_EXT)
                and not os.path.islink(os.path.join(root, f))]
        if seen > budget_entries or time.time() - started > budget_seconds:
            break
    return out


# ------------------------------------------------------------------ the three keys of a jar
def parse_manifest(data: bytes):
    """[groupId, artifactId] the way Trivy's parseManifest + properties() work them out, or None."""
    f = {}
    for line in data.decode("utf-8", "replace").splitlines():
        parts = line.split()
        if len(parts) <= 1 or parts[1].startswith("%"):
            continue
        for key in ("Implementation-Version", "Implementation-Title", "Implementation-Vendor-Id",
                    "Implementation-Vendor", "Specification-Version", "Specification-Title",
                    "Specification-Vendor", "Bundle-Version", "Bundle-Name", "Bundle-SymbolicName"):
            if line.startswith(key + ":"):
                f[key] = line[len(key) + 1:]
                break
    if f.get("Implementation-Vendor-Id"):
        group = f["Implementation-Vendor-Id"]
    elif f.get("Bundle-SymbolicName"):
        group = f["Bundle-SymbolicName"]
        i = group.rfind(".")
        if i > 0:
            group = group[:i]
    else:
        group = f.get("Implementation-Vendor") or f.get("Specification-Vendor") or ""
    artifact = f.get("Implementation-Title") or f.get("Specification-Title") or f.get("Bundle-Name") or ""
    version = f.get("Implementation-Version") or f.get("Specification-Version") or f.get("Bundle-Version") or ""
    group, artifact, version = group.strip(), artifact.strip(), version.strip()
    return [group, artifact] if group and artifact and version else None


class Budget:
    def __init__(self):
        self.jars, self.read, self.deadline = MAX_JARS, MAX_READ_BYTES, time.time() + MAX_SECONDS

    def ok(self) -> bool:
        return self.jars > 0 and self.read > 0 and time.time() < self.deadline


def _archive_facts(f, name: str, facts: dict, depth: int, budget: Budget) -> None:
    """Manifest / file name keys of the archive `f` (seekable), and the SHA-1 of each archive inside it."""
    m = FILE_NAME.match(posixpath.basename(name.replace("\\", "/")))
    if m:
        facts["av"].append([m.group(1), m.group(2)])
    try:
        with zipfile.ZipFile(f) as z:
            manifest = None
            for info in z.infolist():
                base = posixpath.basename(info.filename)
                if base == "MANIFEST.MF" and info.file_size <= MAX_MANIFEST:
                    with z.open(info) as src:
                        manifest = src.read(MAX_MANIFEST)
                elif depth < MAX_DEPTH and base.lower().endswith(NESTED_EXT) and 0 < info.file_size <= MAX_NESTED_BYTES:
                    if not budget.ok():
                        raise JavaDBError("budget")
                    budget.read -= info.file_size
                    # BytesIO / a real temp file: SpooledTemporaryFile has no seekable() before Python 3.11
                    with (io.BytesIO() if info.file_size <= SPOOL else tempfile.TemporaryFile()) as tmp:
                        h = hashlib.sha1()  # nosec - what Trivy's Java DB is keyed by
                        with z.open(info) as src:
                            while True:
                                b = src.read(CHUNK)
                                if not b:
                                    break
                                h.update(b)
                                tmp.write(b)
                        facts["sha1"].append(h.hexdigest())
                        tmp.seek(0)
                        _archive_facts(tmp, base, facts, depth + 1, budget)
            if manifest is not None:
                ga = parse_manifest(manifest)
                if ga:
                    facts["ga"].append(ga)
    except JavaDBError:
        raise
    except Exception:  # noqa: BLE001 - BadZipFile, zlib, unsupported compression ...
        return  # not a readable archive: its own checksum is still looked up


def file_facts(path: str, budget: Budget) -> dict:
    """{"sha1": [...], "ga": [[g, a]...], "av": [[a, v]...]} of one jar and the archives inside it."""
    facts = {"sha1": [], "ga": [], "av": []}
    h = hashlib.sha1()  # nosec
    with open(path, "rb") as f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            h.update(b)
        budget.read -= f.tell()
        facts["sha1"].append(h.hexdigest())
        f.seek(0)
        _archive_facts(f, path, facts, 0, budget)
    return facts


def _uniq(items) -> list:
    seen, out = set(), []
    for i in items:
        k = json.dumps(i)
        if k not in seen:
            seen.add(k)
            out.append(i)
    return out


# ------------------------------------------------------------------ titan
def base_url(cfg: dict) -> str:
    if cfg.get("javadb_url"):
        return cfg["javadb_url"].rstrip("/")
    server = (cfg.get("server") or "").rstrip("/")
    return re.sub(r"/trivy$", "/javadb", server) if server.endswith("/trivy") else server + "/javadb"


def ask(url: str, token: str, req: dict, opener=None) -> dict:
    data = json.dumps(req, separators=(",", ":")).encode("utf-8")
    r = urllib.request.Request(url + "/lookup", data=data, method="POST",
                               headers={"Authorization": "Bearer " + token, "Content-Type": "application/json",
                                        "User-Agent": USER_AGENT})
    with (opener or urllib.request.urlopen)(r, timeout=SOCKET_TIMEOUT) as resp:
        out = json.loads(resp.read(64 << 20).decode("utf-8"))
    if not isinstance(out.get("rows"), list):
        raise JavaDBError("titan's Java DB answer is not valid")
    return out


def _key(kind: str, *parts) -> str:
    return kind + ":" + "\n".join(parts)


def _keys_of(facts: dict) -> list:
    return [_key("s", s) for s in facts["sha1"]] + [_key("g", *x) for x in facts["ga"]] + \
        [_key("a", *x) for x in facts["av"]]


def _request(keys) -> dict:
    req = {"sha1": [], "ga": [], "av": []}
    for k in keys:
        kind, rest = k.split(":", 1)
        if kind == "s":
            req["sha1"].append(rest)
        else:
            req["ga" if kind == "g" else "av"].append(rest.split("\n", 1))
    return req


def _answers(rows: list, keys) -> dict:
    """key -> row or None, for the keys asked."""
    by_s, by_g, by_a = {}, {}, {}
    for r in rows:
        if isinstance(r, list) and len(r) == 5:
            by_s.setdefault(r[3], r)
            by_g.setdefault("\n".join(r[:2]), r)
            by_a.setdefault("\n".join((r[1], r[2])), r)
    out = {}
    for k in keys:
        kind, rest = k.split(":", 1)
        out[k] = (by_s if kind == "s" else by_g if kind == "g" else by_a).get(rest)
    return out


# ------------------------------------------------------------------ the mini database
def build_db(dest: str, rows, updated_at: str, now: float) -> None:
    """Trivy's schema (trivy-java-db pkg/db/db.go Init) holding only `rows`, and its metadata.json."""
    os.makedirs(dest, exist_ok=True)
    path = os.path.join(dest, "trivy-java.db")
    con = sqlite3.connect(path)
    try:
        con.execute("CREATE TABLE artifacts(id INTEGER PRIMARY KEY, group_id TEXT, artifact_id TEXT)")
        con.execute("CREATE TABLE indices(artifact_id INTEGER, version TEXT, sha1 BLOB, archive_type TEXT, "
                    "foreign key (artifact_id) references artifacts(id))")
        con.execute("CREATE UNIQUE INDEX artifacts_idx ON artifacts(artifact_id, group_id)")
        con.execute("CREATE INDEX indices_artifact_idx ON indices(artifact_id)")
        con.execute("CREATE UNIQUE INDEX indices_sha1_idx ON indices(sha1)")
        for g, a, v, sha, typ in rows:
            con.execute("INSERT OR IGNORE INTO artifacts(group_id, artifact_id) VALUES (?, ?)", (g, a))
            con.execute("INSERT OR IGNORE INTO indices(artifact_id, version, sha1, archive_type) VALUES "
                        "((SELECT id FROM artifacts WHERE group_id=? AND artifact_id=?), ?, ?, ?)",
                        (g, a, v, bytes.fromhex(sha), typ))
        con.commit()
    finally:
        con.close()
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
    with open(os.path.join(dest, "metadata.json"), "w", encoding="utf-8") as f:
        json.dump({"Version": 1, "NextUpdate": "2999-01-01T00:00:00Z", "UpdatedAt": updated_at or stamp,
                   "DownloadedAt": stamp, "Mini": True}, f)


def install(cache_dir: str, new_dir: str) -> None:
    """Swap `new_dir` in as <cache>/java-db (rename, so Trivy sees the old copy or the new one)."""
    final, old = db_dir(cache_dir), db_dir(cache_dir) + ".old"
    shutil.rmtree(old, ignore_errors=True)
    if os.path.exists(final):
        os.rename(final, old)
    try:
        os.rename(new_dir, final)
    except OSError:
        if os.path.exists(old) and not os.path.exists(final):
            os.rename(old, final)
        raise
    shutil.rmtree(old, ignore_errors=True)


def write_stub(cache_dir: str) -> None:
    """Metadata only, no database: with --skip-java-db-update Trivy then does not stop at "first run"
    in a scan that has no jar. present() is False for it; a jar later makes prepare() replace it."""
    d = db_dir(cache_dir)
    if os.path.exists(os.path.join(d, "metadata.json")):
        return
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "metadata.json"), "w", encoding="utf-8") as f:
        json.dump({"Version": 1, "NextUpdate": "2999-01-01T00:00:00Z", "UpdatedAt": "1970-01-01T00:00:00Z",
                   "DownloadedAt": "1970-01-01T00:00:00Z", "Stub": True}, f)


def _load(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            c = json.load(f)
        if c.get("v") == 1:
            return c
    except (OSError, ValueError, AttributeError):
        pass
    return {"v": 1, "asked": 0, "updated_at": "", "files": {}, "found": {}, "none": []}


def _save(path: str, c: dict) -> None:
    if len(c["files"]) > MAX_CACHE_FILES:
        c["files"] = dict(list(c["files"].items())[-MAX_CACHE_FILES:])
    if len(c["found"]) + len(c["none"]) > MAX_CACHE_KEYS:
        c["none"] = []
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(c, f, separators=(",", ":"))
    os.replace(tmp, path)


def prepare(cfg: dict, target: str, now: float | None = None, opener=None) -> str:
    """Make <cache>/java-db hold what Trivy needs for the jars under `target`. Returns what happened
    (for the log); raises JavaDBError when a jar has no answer and titan cannot give one."""
    now = time.time() if now is None else now
    cache = cfg.get("cache_dir", "/var/lib/kernelis/trivy-cache")
    os.makedirs(cache, exist_ok=True)
    migrate(cache)
    cpath = _lookup_path(cache)
    c = _load(cpath)
    budget, partial = Budget(), False
    current, keys = {}, []
    for path in jar_files(target) if os.path.isdir(target) else []:
        try:
            st = os.stat(path)
        except OSError:
            continue
        sig = [st.st_size, st.st_mtime_ns]
        entry = c["files"].get(path)
        if not entry or entry.get("sig") != sig:
            if not budget.ok():
                partial = True
                continue
            budget.jars -= 1
            try:
                entry = {"sig": sig, **{k: _uniq(v) for k, v in file_facts(path, budget).items()}}
            except JavaDBError:
                partial = True
                continue
            except OSError:
                continue
            c["files"][path] = entry
        current[path] = entry
        keys += _keys_of(entry)
    for p in [p for p in c["files"] if p.startswith(target.rstrip("/") + "/") and p not in current]:
        del c["files"][p]  # gone from disk
    keys = list(dict.fromkeys(keys))
    known = set(c["found"]) | set(c["none"])
    stale = now - c["asked"] >= STALE_DAYS * 86400
    todo = keys if stale else [k for k in keys if k not in known]
    failure = ""
    if todo:
        try:
            with open(cfg.get("token_file", "/etc/kernelis/ingest-token"), encoding="utf-8") as f:
                token = f.read().strip()
            url = base_url(cfg)
            for i in range(0, len(todo), BATCH):
                part = todo[i:i + BATCH]
                out = ask(url, token, _request(part), opener)
                c["updated_at"] = str(out.get("updated_at") or c["updated_at"])
                none = set(c["none"])
                for k, row in _answers(out["rows"], part).items():
                    c["found"].pop(k, None)
                    none.discard(k)
                    if row is None:
                        none.add(k)
                    else:
                        c["found"][k] = row
                c["none"] = sorted(none)
            if stale:
                c["asked"] = now
        except Exception as e:  # noqa: BLE001 - network, auth, titan's answer: all the same here
            failure = str(e)[:200]
    unresolved = [k for k in keys if k not in c["found"] and k not in set(c["none"])]
    rows = [c["found"][k] for k in keys if k in c["found"]]
    if keys and unresolved:
        _save(cpath, c)
        raise JavaDBError("titan did not answer for %d jar checksums (%s)" % (len(unresolved), failure or "no answer"))
    new = os.path.join(cache, "java-db.new")
    shutil.rmtree(new, ignore_errors=True)
    build_db(new, rows, c["updated_at"], now)
    install(cache, new)
    _save(cpath, c)
    return "%d jars, %d rows%s%s" % (len(current), len(rows), ", partial (next run continues)" if partial else "",
                                     ", titan unreachable: used earlier answers" if failure else "")
