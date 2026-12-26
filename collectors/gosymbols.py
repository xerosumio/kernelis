"""gosymbols: is the vulnerable function of a Go dependency in the program? (govulncheck, opt-in)

Trivy finds a Go program's modules and their versions (a `binary` target of app_vulns.py), which says
the vulnerable version is there, not that the vulnerable function is. The official govulncheck
(golang.org/x/vuln) answers that from the binary itself: which functions are linked in, inlined ones
included. It runs in two halves so the principle of app_vulns.py holds (no code leaves the server, no
internet, no vulnerability database here):

  here   `govulncheck -mode=extract <program>`: the program's module list and the names of the
         functions linked into it (a JSON blob, no code). The program's own module is taken out when it
         is built locally (version "(devel)": the customer's code, which no public advisory names).
  titan  POST <url>/analyze (behind the ingest gateway, this server's ingest token): govulncheck
         -mode=binary on that blob against a copy of vuln.go.dev refreshed daily
         (titan/govulncheck/server.py); the answer is govulncheck's own -json stream.

Per vulnerability and module the deepest level govulncheck reports:
  symbol   a vulnerable function is in the program ("in the program")
  package  the vulnerable package is in the program, none of its vulnerable functions is
  module   the module is required, the vulnerable package is not linked in
Only symbol / package / module findings of the binary's own scan count: a program without symbol
table (built with -s) is not judged ("stripped"), since govulncheck then reports every vulnerable
symbol as present. Results are kept with the Trivy results of the target and matched to its Go rows
(module = package, same version, the row's id = the GO id or one of its aliases).

Config (farsight.json -> "trivy" -> "govulncheck"), off by default (install.sh --govulncheck):
  {"enabled": false, "binary": "/opt/kernelis/bin/govulncheck", "url": "https://titan/govulncheck"}
"""

from __future__ import annotations

import gzip
import json
import os
import subprocess
import urllib.request

from common import USER_AGENT

EXTRACT_TIMEOUT = 120
ANALYZE_TIMEOUT = 180
MAX_PROGRAMS = 10  # per target and scan
MAX_BLOB = 32 * 1024 * 1024
BLOB_NAME, BLOB_VERSION = "govulncheck-extract", "0.1.0"
LEVELS = {"module": 1, "package": 2, "symbol": 3}


def enabled(cfg: dict) -> bool:
    g = cfg.get("govulncheck") or {}
    return bool(g.get("enabled") and g.get("url"))


def norm_version(v: str) -> str:
    """v1.2.3 / 1.2.3 / go1.22.1 -> 1.2.3 (Trivy and govulncheck write Go versions differently)."""
    v = (v or "").strip()
    for p in ("go", "v"):
        if v.startswith(p):
            v = v[len(p):]
    return v


# ------------------------------------------------------------------ here: extract
def own_module(bin_info: dict) -> str:
    """The program's own module when it is built locally ("(devel)" or no version): its symbols stay here."""
    main = bin_info.get("main") or {}
    path = main.get("Path") or ""
    return path if path and main.get("Version") in (None, "", "(devel)") else ""


def trim_blob(raw: bytes) -> tuple:
    """govulncheck's extract output -> (blob bytes to send, own module path, has symbols).
    The locally built program's own module, its main package path and their function names are removed."""
    lines = [x for x in raw.decode("utf-8", "replace").splitlines() if x.strip()]
    if len(lines) != 2:
        raise ValueError("unexpected govulncheck extract output")
    head, body = json.loads(lines[0]), json.loads(lines[1])
    if head.get("name") != BLOB_NAME or head.get("version") != BLOB_VERSION:
        raise ValueError("unknown govulncheck extract format %s %s" % (head.get("name"), head.get("version")))
    own = own_module(body)
    if own:
        body.pop("main", None)
        body.pop("path", None)
        body["pkgSymbols"] = [s for s in body.get("pkgSymbols") or []
                              if s.get("pkg") != "main" and s.get("pkg") != own and not str(s.get("pkg", "")).startswith(own + "/")]
    has_symbols = bool(body.get("pkgSymbols"))
    blob = (json.dumps(head, separators=(",", ":")) + "\n" + json.dumps(body, separators=(",", ":")) + "\n").encode()
    return blob, own, has_symbols


def extract(cfg: dict, path: str) -> bytes:
    g = cfg.get("govulncheck") or {}
    r = subprocess.run([g.get("binary", "/opt/kernelis/bin/govulncheck"), "-mode=extract", path],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=EXTRACT_TIMEOUT, check=False,
                       env=dict(os.environ, GOTOOLCHAIN="local", GOTELEMETRY="off"))
    if r.returncode != 0:
        err = r.stderr.decode("utf-8", "replace").strip().splitlines()
        raise RuntimeError((err[-1] if err else "govulncheck exit %d" % r.returncode)[:200])
    if len(r.stdout) > MAX_BLOB:
        raise RuntimeError("extract output too large")
    return r.stdout


# ------------------------------------------------------------------ titan: analyze
def analyze(cfg: dict, blob: bytes) -> str:
    """govulncheck -mode=binary -json on titan; its JSON stream as text."""
    g = cfg.get("govulncheck") or {}
    with open(cfg.get("token_file", "/etc/kernelis/ingest-token"), encoding="utf-8") as f:
        token = f.read().strip()
    req = urllib.request.Request(g["url"].rstrip("/") + "/analyze", data=gzip.compress(blob), method="POST", headers={
        "Authorization": "Bearer " + token, "Content-Type": "application/json", "Content-Encoding": "gzip",
        "User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=ANALYZE_TIMEOUT) as r:
        return r.read().decode("utf-8", "replace")


def messages(text: str) -> list:
    """govulncheck -json writes indented JSON objects one after another, not one per line."""
    dec, out, i = json.JSONDecoder(), [], 0
    while True:
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            return out
        obj, i = dec.raw_decode(text, i)
        if isinstance(obj, dict):
            out.append(obj)


def findings(text: str, own: str = "") -> list:
    """[{osv, aliases, module, version, found, fixed}] from govulncheck's JSON stream: per vulnerability and
    module the deepest level (symbol > package > module). Raises unless it is a symbol-level binary scan."""
    msgs = messages(text)
    config = next((m["config"] for m in msgs if isinstance(m.get("config"), dict)), None)
    if not config:
        raise ValueError("no govulncheck config message")
    if config.get("scan_mode") != "binary" or config.get("scan_level") != "symbol":
        raise ValueError("not a symbol-level binary scan (%s / %s)" % (config.get("scan_mode"), config.get("scan_level")))
    aliases = {}
    for m in msgs:
        o = m.get("osv")
        if isinstance(o, dict) and o.get("id"):
            aliases[o["id"]] = [str(a) for a in o.get("aliases") or []]
    best = {}
    for m in msgs:
        f = m.get("finding")
        if not isinstance(f, dict) or not f.get("osv") or not f.get("trace"):
            continue
        t = f["trace"][0] or {}
        module = t.get("module") or ""
        if not module or (own and module == own):
            continue
        level = "symbol" if t.get("function") else "package" if t.get("package") else "module"
        key = (f["osv"], module)
        if key not in best or LEVELS[level] > LEVELS[best[key]["found"]]:
            best[key] = {"osv": f["osv"], "aliases": aliases.get(f["osv"], []), "module": module,
                         "version": t.get("version") or "", "found": level, "fixed": f.get("fixed_version") or ""}
    return sorted(best.values(), key=lambda x: (x["module"], x["osv"]))


# ------------------------------------------------------------------ rows
def program_path(target: str, where: str) -> str:
    """The program file of a Trivy gobinary result (its Target: relative to the scanned directory, or absolute)."""
    for p in ([where] if os.path.isabs(where) else []) + [os.path.join(target, where), os.path.join("/", where)]:
        if where and os.path.isfile(p):
            return p
    return ""


def match(rows: list, found: list) -> list:
    """The govulncheck answer for each Go row of one program: [{id, package, installed, osv, found}]."""
    out = []
    for v in rows:
        for f in found:
            if f["module"] != v.get("package") or norm_version(f["version"]) != norm_version(v.get("installed", "")):
                continue
            if v.get("id") == f["osv"] or v.get("id") in f["aliases"]:
                out.append({"id": v["id"], "package": v["package"], "installed": v.get("installed", ""),
                            "osv": f["osv"], "found": f["found"]})
                break
    return out


def check(cfg: dict, target: str, vulns: list, extractor=None, analyzer=None) -> dict:
    """For a binary target's Go rows: {"symbols": [{file, id, package, installed, osv, found}], "programs": [{file, status, error?}]}.
    Nothing to do (off, no Go rows): {}."""
    if not enabled(cfg):
        return {}
    extractor = extractor or (lambda p: extract(cfg, p))
    analyzer = analyzer or (lambda b: analyze(cfg, b))
    by_file = {}
    for v in vulns:
        if v.get("ecosystem") == "Go" and v.get("where"):
            by_file.setdefault(v["where"], []).append(v)
    symbols, programs = [], []
    for where in sorted(by_file)[:MAX_PROGRAMS]:
        path = program_path(target, where)
        if not path:
            programs.append({"file": where, "status": "error", "error": "program not found"})
            continue
        try:
            blob, own, has_symbols = trim_blob(extractor(path))
            if not has_symbols:
                # govulncheck would report every vulnerable function as present: say nothing
                programs.append({"file": where, "status": "stripped"})
                continue
            for m in match(by_file[where], findings(analyzer(blob), own)):
                symbols.append(dict(m, file=where))
            programs.append({"file": where, "status": "ok"})
        except Exception as e:  # noqa: BLE001 - one program failing must not stop the others
            programs.append({"file": where, "status": "error", "error": str(e)[:200]})
    return {"symbols": symbols, "programs": programs}


def emit(metrics, kind: str, target: str, r: dict) -> None:
    for p in r.get("go_programs") or []:
        metrics.add("axioryn_go_symbols_check", 1, "govulncheck on a Go program of a target: status ok / stripped (no symbol table: not judged) / error.",
                    kind=kind, target=target, file=p["file"][:200], status=p["status"])
    for s in r.get("go_symbols") or []:
        metrics.add("axioryn_go_vuln_symbols", 1, "govulncheck on a Go program, per vulnerability row: found = symbol (a vulnerable function is in the program) / "
                    "package (the package is, no vulnerable function) / module (the vulnerable package is not linked in).",
                    kind=kind, target=target, file=s["file"][:200], module=s["package"], version=s["installed"], id=s["id"],
                    osv=s["osv"], found=s["found"])
