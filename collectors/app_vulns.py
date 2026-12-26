"""app_vulns: vulnerabilities in application dependencies and container images (Trivy).

Runs with the security update check (kernelis-vulns.timer, every 6 hours); each target is
scanned at most once a day, results are kept and re-emitted in between.

Trivy runs in client / server mode: the vulnerability database lives only on titan
(`trivy server`, reached through titan's ingest gateway with this server's ingest token).
This server only analyses its own files and sends the package lists; no code, no database
download, no internet access needed.

Targets, found automatically:
  dir     git checkouts the git_version collector found (lock files: npm, yarn, pnpm, cargo,
          go, pip, poetry, composer, bundler, maven ...) and directories from --scan-path
  binary  directories of running programs outside the OS directories (Go binaries, Rust
          binaries built with cargo-auditable, jars ...)
  container  the app directory of each running container, read through /proc/<pid>/root (its
          working directory, the directory of its program, Python's site-packages, the jars a JVM
          has open): what the container really runs, without exporting the image
  image   images of running Docker containers (OS packages inside the image + libraries); only
          with "images": true (install.sh --scan-images): exporting and unpacking an image takes
          much memory on the server, images are better scanned where they are built
The host's own OS packages are not scanned here: vulns.py reports those.

Package inventory: after each scan the target's library packages (ecosystem, name, version; no
paths inside the target, no code) are sent to titan's VictoriaLogs (kind=pkg), so titan can
check new advisories (malicious packages, news) against them without rescanning (docs/intel.md).

Config (farsight.json -> "trivy"):
  {"enabled": true, "binary": "/opt/kernelis/bin/trivy", "server": "https://titan/trivy",
   "token_file": "/etc/kernelis/ingest-token", "paths": ["/srv/app"], "git_state": ".../git_version.json",
   "ship_url": "https://titan/insert/jsonline", "asset_id": "i-0abc...",
   "agent_root": "/opt/kernelis",   # the agent's own programs: not scanned
   "images": false}                 # true (install.sh --scan-images): also the running containers' images

App processes: every process of an app, on the host and in containers, whatever the language:
interpreters (node, python, java, beam/Elixir, php, ruby, dotnet) and programs outside the OS
directories (Go, Rust ...). For each: working directory, command, the ports it listens on, the
jars it has open. Read from /proc every run (every 6 hours), a few milliseconds; processes with
very many open files and anything past the time budget are skipped (axioryn_app_facts_seconds).
Emitted as axioryn_app_process / axioryn_app_listen: titan judges each vulnerability with them
(mirror/server/verdicts.ts).

What each vulnerability means here (computed with the scan, from files already on disk and /proc,
no extra scanning): `usage` =
  server   a running app loads it: a process of the project runs (node / python / java ... from
           the project directory, a program built in it, a JVM with the jar open), the vulnerable
           package itself is running (a `vite` dev server), or it is a running program / container
  browser  npm: the package is in the project's built browser code (source maps under dist/ ...)
  build    npm: neither: only used to build / test (`serve` sending built files does not load it)
  idle     other languages: no running process comes from this checkout (a container built from
           it is scanned on its own, as a container target)
`chain`: how the package comes in (vitest > vite), `lock`: the lock file, `why`: the evidence.

Java DB: Trivy's second database (jar lookups, ~1 GB) is read on the client. It is never downloaded
(--skip-java-db-update) and never kept here: for a target with jars, javadb.py asks titan about this
server's jars only and gives Trivy a small database of its own (a few KB) in <cache-dir>/java-db.

Go programs (opt-in, "govulncheck": {"enabled": true}; install.sh --govulncheck): for a binary target's Go
rows, gosymbols.py asks the official govulncheck whether the vulnerable function is linked into the program
(the function names are read here, the vulnerability database stays on titan); kept with the target's results
and emitted as axioryn_go_vuln_symbols / axioryn_go_symbols_check.

Runtimes: the Node.js version of every running node process, on the host and in containers
(axioryn_runtime{runtime="node", version, container_id}); titan compares them with nodejs.org's
security releases and end-of-life dates (mirror/server/runtimes.ts). The version comes from the
nvm path, the container's NODE_VERSION, or once per binary from the version string inside it.
With it, what titan needs to judge each Node.js CVE (mirror/server/verdicts.ts): which programs
they are (`programs`: the same names as the `program` label of axioryn_app_process / axioryn_app_listen,
so titan finds the ports exactly those processes listen on, joined by container_id + program) and the
flags that turn on features some CVEs need (`flags`: permission, inspect, snapshot).

A checkout's node_modules / vendor are skipped when a lock file at its top lists what is in them
(package-lock.json, yarn.lock, pnpm-lock.yaml, bun.lock / composer.lock, go.mod): tens of
thousands of files that tell nothing more. Without the lock file they are read.
"""

from __future__ import annotations

import glob
import json
import mmap
import os
import re
import shutil
import subprocess
import time
import urllib.request

import gosymbols
import javadb
from common import USER_AGENT

RESCAN = 86400
TARGET_TIMEOUT = 600
RUN_BUDGET = 2400  # seconds of scanning per run; the rest waits for the next run
MAX_VULN_ROWS = 100
KEEP_REPO_DAYS = 7
SEVERITIES = ("critical", "high", "medium", "low", "unknown")
MAX_PACKAGES = 5000  # per target
# Trivy result type -> OSV ecosystem (https://ossf.github.io/osv-schema/#affectedpackage-field)
ECOSYSTEMS = {
    "npm": "npm", "yarn": "npm", "pnpm": "npm", "bun": "npm", "node-pkg": "npm",
    "pip": "PyPI", "pipenv": "PyPI", "poetry": "PyPI", "uv": "PyPI", "python-pkg": "PyPI",
    "cargo": "crates.io", "rustbinary": "crates.io",
    "gomod": "Go", "gobinary": "Go",
    "jar": "Maven", "pom": "Maven", "gradle": "Maven", "sbt": "Maven",
    "composer": "Packagist", "composer-vendor": "Packagist",
    "bundler": "RubyGems", "gemspec": "RubyGems",
    "nuget": "NuGet", "dotnet-core": "NuGet", "packages-props": "NuGet",
    "pub": "Pub", "hex": "Hex",
}
OS_DIRS = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/usr/libexec/", "/lib/", "/lib64/",
           "/usr/lib64/", "/snap/", "/opt/kernelis/", "/proc/", "/memfd:")
NO_SCAN_DIRS = {"/", "/root", "/home", "/tmp", "/var/tmp", "/dev/shm", "/usr", "/usr/local", "/opt", "/srv", "/var"}
# Do not start new Trivy work when free RAM is below max(256 MiB, 20% of MemTotal) — same rule on every host size.
MEM_PRESSURE_MIN_KB = 256 * 1024
MEM_PRESSURE_FRAC = 20


def host_memory_pressure() -> bool:
    try:
        total = avail = 0
        with open("/proc/meminfo", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    total = int(line.split()[1])
                elif line.startswith("MemAvailable:"):
                    avail = int(line.split()[1])
        if total <= 0:
            return False
        need = max(MEM_PRESSURE_MIN_KB, total * MEM_PRESSURE_FRAC // 100)
        return avail < need
    except OSError:
        return False


# ------------------------------------------------------------------ targets
def repo_dirs(git_state_path: str, now: float) -> list:
    try:
        with open(git_state_path, encoding="utf-8") as f:
            repos = json.load(f).get("repos", {})
    except (OSError, ValueError):
        return []
    return sorted(p for p, r in repos.items()
                  if now - (r.get("last_seen") or 0) < KEEP_REPO_DAYS * 86400 and os.path.isdir(p))


def program_dirs(exes, skip_under) -> list:
    """Directories of running programs that the OS package manager does not own."""
    out = set()
    for exe in exes:
        exe = (exe or "").replace(" (deleted)", "")
        if not exe.startswith("/") or exe.startswith(OS_DIRS):
            continue
        # an interpreter (nvm's node, a python, a JDK): nothing to find next to it; its own
        # vulnerabilities are the runtime's (node: axioryn_runtime), its apps are scanned as checkouts
        if runtime_of(exe):
            continue
        d = os.path.dirname(exe)
        if d in NO_SCAN_DIRS or d.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
            continue
        if d.startswith("/home/") and d.count("/") <= 2:  # a whole home directory
            continue
        if any(d == s or d.startswith(s.rstrip("/") + "/") for s in skip_under):
            continue
        out.add(d)
    return sorted(out)


def same_file(a: str, b: str) -> bool:
    try:
        sa, sb = os.stat(a), os.stat(b)
    except OSError:
        return False
    return (sa.st_dev, sa.st_ino) == (sb.st_dev, sb.st_ino)


def running_exes(proc: str = "/proc") -> list:
    """Programs of running processes, as host paths. A process in a container reports the path
    inside the container (/app/server, /ko-app/...): that path on the host is not its program
    (missing, or another file), so processes whose root is not the host's are left out."""
    out = []
    for d in os.listdir(proc):
        if d.isdigit():
            if not same_file(os.path.join(proc, d, "root"), "/"):
                continue
            try:
                out.append(os.readlink(os.path.join(proc, d, "exe")))
            except OSError:
                pass
    return out


def running_images() -> list:
    if not shutil.which("docker"):
        return []
    try:
        r = subprocess.run(["docker", "ps", "--format", "{{.Image}}"], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return []
    return sorted({line.strip() for line in r.stdout.decode("utf-8", "replace").splitlines() if line.strip()})


def container_dirs(procs: list, containers: dict) -> dict:
    """{"name:/dir": path to read it through /proc} of the app directories of running containers."""
    out = {}
    for p in procs:
        cid = p.get("container")
        if not cid or not p.get("base"):
            continue
        name = (containers.get(cid) or {}).get("name") or cid
        dirs = []
        # an interpreter's working directory is the app's code; a compiled program's (redis in /data)
        # is only where it keeps its files: its own directory is scanned instead
        if p["runtime"] and p["cwd"] not in ("/", "") and not p["cwd"].startswith(OS_DIRS):
            dirs.append(p["cwd"])
        exe_dir = os.path.dirname(p["exe"])
        if not p["runtime"] and exe_dir not in NO_SCAN_DIRS and not p["exe"].startswith(OS_DIRS):
            dirs.append(exe_dir)
        if p["runtime"] == "python":
            m = re.match(r"^(.*)/bin/python(\d+\.\d+)", p["exe"])
            if m:
                dirs.append("%s/lib/python%s/site-packages" % (m.group(1), m.group(2)))
        dirs += sorted({os.path.dirname(j) for j in p.get("jars", [])})[:3]
        for d in dirs:
            if d in NO_SCAN_DIRS or any(under(d, x.split(":", 1)[1]) for x in out if x.startswith(name + ":")):
                continue
            path = p["base"] + "/root" + d
            if os.path.isdir(path):
                out.setdefault("%s:%s" % (name, d), path)
        if len(out) >= MAX_CONTAINER_DIRS:
            break
    return out


def targets(cfg: dict, now: float, exes=None, images=None, containers=None) -> list:
    """[(kind, target)]: dirs first, then program directories not inside them, then containers' app
    directories ({"name:/dir": path}), then images."""
    dirs = sorted({os.path.realpath(p) for p in cfg.get("paths", []) if os.path.isdir(p)}
                  | set(repo_dirs(cfg.get("git_state", "/var/lib/kernelis/state/git_version.json"), now)))
    # the agent's own programs (install.sh passes its directory) are not the server's apps
    bins = program_dirs(running_exes() if exes is None else exes, dirs + [d for d in [cfg.get("agent_root")] if d])
    # images only with "images": true (--scan-images; never with --no-containers)
    imgs = (running_images() if images is None else images) if cfg.get("images") else []
    return [("dir", d) for d in dirs] + [("binary", b) for b in bins] + \
        [("container", c) for c in sorted(containers or {})] + [("image", i) for i in imgs]


# lock file at a checkout's top -> the directories it already describes
LOCKED_DIRS = (
    (("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "npm-shrinkwrap.json"), "**/node_modules"),
    (("composer.lock", "go.mod"), "**/vendor"),
)


def skip_dirs(target: str) -> list:
    """Glob patterns (Trivy --skip-dirs) a checkout does not need read: see LOCKED_DIRS."""
    out = []
    for locks, pattern in LOCKED_DIRS:
        if any(os.path.isfile(os.path.join(target, f)) for f in locks):
            out.append(pattern)
    return out


# ------------------------------------------------------------------ trivy
def command(cfg: dict, kind: str, target: str) -> list:
    """`target`: for a container, the path to read it through (/proc/<pid>/root/<dir>)."""
    sub = "image" if kind == "image" else "rootfs" if kind in ("binary", "container") else "fs"
    cmd = [cfg.get("binary", "/opt/kernelis/bin/trivy"), sub, "--server", cfg["server"], "--scanners", "vuln",
           "--format", "json", "--list-all-pkgs", "--quiet", "--timeout", "%ds" % TARGET_TIMEOUT,
           # one file / layer at a time: slower, much lower memory peak (limits: kernelis-vulns.service)
           "--parallel", "1",
           # never download the Java DB: javadb.py puts a small one for this target's jars in <cache-dir>/java-db
           "--skip-java-db-update",
           "--cache-dir", cfg.get("cache_dir", "/var/lib/kernelis/trivy-cache")]
    if kind != "image":
        cmd += ["--pkg-types", "library"]  # the host's OS packages: vulns.py
    else:
        cmd += ["--image-src", "docker"]
    if kind == "dir":
        for pattern in skip_dirs(target):
            cmd += ["--skip-dirs", pattern]
    return cmd + [target]


def chains(report: dict) -> dict:
    """{(lock file, package id): "direct > ... > package"} from Trivy's dependency graph (--list-all-pkgs)."""
    out = {}
    for res in report.get("Results") or []:
        pkgs = {p.get("ID"): p for p in res.get("Packages") or [] if p.get("ID")}
        parents = {}
        for pid, p in pkgs.items():
            for child in p.get("DependsOn") or []:
                parents.setdefault(child, []).append(pid)
        for v in res.get("Vulnerabilities") or []:
            pid = v.get("PkgID") or ""
            if not pid or (res.get("Target"), pid) in out:
                continue
            # breadth first up to a direct dependency: the shortest way it comes in
            seen, queue, found = {pid}, [[pid]], None
            while queue and not found and len(seen) < 5000:
                path = queue.pop(0)
                p = pkgs.get(path[0]) or {}
                if p.get("Relationship") == "direct" or not parents.get(path[0]) or len(path) > 8:
                    found = path
                    break
                for up in parents.get(path[0], []):
                    if up not in seen:
                        seen.add(up)
                        queue.append([up] + path)
            names = [(pkgs.get(i) or {}).get("Name") or i.rsplit("@", 1)[0] for i in (found or [pid])]
            out[(res.get("Target"), pid)] = " > ".join(names)
    return out


def summarize(report: dict) -> dict:
    """Trivy JSON -> {counts: {severity: {fixable: n}}, vulns: [...]} (one row per id + package)."""
    counts = {s: {"true": 0, "false": 0} for s in SEVERITIES}
    vulns, seen = [], set()
    chain = chains(report)
    for res in report.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            key = (v.get("VulnerabilityID"), v.get("PkgName"), v.get("InstalledVersion"))
            if key in seen:
                continue
            seen.add(key)
            sev = str(v.get("Severity", "unknown")).lower()
            sev = sev if sev in counts else "unknown"
            fixed = v.get("FixedVersion") or ""
            counts[sev]["true" if fixed else "false"] += 1
            vulns.append({"id": v.get("VulnerabilityID", ""), "package": v.get("PkgName", ""),
                          "installed": v.get("InstalledVersion", ""), "fixed": fixed, "severity": sev,
                          "where": res.get("Target", ""),
                          "ecosystem": ECOSYSTEMS.get(str(res.get("Type", "")), ""),
                          "chain": chain.get((res.get("Target"), v.get("PkgID") or ""), "")[-120:]})
    rank = {s: i for i, s in enumerate(SEVERITIES)}
    vulns.sort(key=lambda v: (rank[v["severity"]], not v["fixed"], v["package"], v["id"]))
    return {"counts": counts, "vulns": [v for v in vulns if v["severity"] in ("critical", "high")][:MAX_VULN_ROWS],
            "packages": packages(report)}


def packages(report: dict) -> list:
    """Library packages of a Trivy report: sorted unique [ecosystem, name, version]."""
    out = set()
    for res in report.get("Results") or []:
        eco = ECOSYSTEMS.get(str(res.get("Type", "")))
        if not eco:
            continue
        for p in res.get("Packages") or []:
            name, ver = p.get("Name") or "", p.get("Version") or ""
            if name and ver:
                out.add((eco, name, ver))
    return [list(p) for p in sorted(out)][:MAX_PACKAGES]


def ship_inventory(cfg: dict, kind: str, target: str, pkgs: list, now: float) -> None:
    """One VictoriaLogs line per package (kind=pkg), the same gateway and token as error samples."""
    if not cfg.get("ship_url") or not pkgs:
        return
    with open(cfg.get("token_file", "/etc/kernelis/ingest-token"), encoding="utf-8") as f:
        token = f.read().strip()
    t = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
    url = cfg["ship_url"] + ("&" if "?" in cfg["ship_url"] else "?") + \
        "_stream_fields=asset_id,kind&_msg_field=_msg&_time_field=_time"
    for i in range(0, len(pkgs), 1000):
        body = "".join(json.dumps({"_time": t, "_msg": "%s %s %s" % tuple(p), "kind": "pkg",
                                   "asset_id": cfg.get("asset_id", ""), "target_kind": kind, "target": target,
                                   "ecosystem": p[0], "name": p[1], "version": p[2]}) + "\n"
                       for p in pkgs[i:i + 1000]).encode()
        req = urllib.request.Request(url, data=body, method="POST", headers={
            "Authorization": "Bearer " + token, "Content-Type": "application/stream+json", "User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=30) as r:
            r.read()


def app_facts(path: str) -> dict:
    """What the built app in a directory uses, from its build output (a few small files, no walk):
    rsc  Next.js App Router pages, i.e. React Server Components: .next/server/app-paths-manifest.json
         lists pages (False: a Next.js build with only the Pages Router). Looked for in the directory
         and two levels below it (monorepos: apps/web/.next)."""
    out = {}
    try:
        builds = [d for d in [path] + glob.glob(os.path.join(glob.escape(path), "*")) + glob.glob(os.path.join(glob.escape(path), "*", "*"))
                  if os.path.isdir(os.path.join(d, ".next", "server"))][:10]
    except OSError:
        return out
    for d in builds:
        try:
            with open(os.path.join(d, ".next", "server", "app-paths-manifest.json"), encoding="utf-8") as f:
                pages = json.load(f)
            uses = bool(pages)  # any App Router entry, also /_not-found: the RSC server is there
        except (OSError, ValueError):
            uses = False  # no manifest: a Pages Router build
        out["rsc"] = out.get("rsc", False) or uses
    return out


def scan(cfg: dict, kind: str, target: str, run=None, fetch=None) -> dict:
    """Trivy on one target. Trivy never downloads the Java DB here (--skip-java-db-update). A target with
    jars gets a small database of its own jars from titan first (javadb.prepare); without titan's answer for
    a jar the target is reported as not checked. A target without jars gets only a stub (Trivy wants a
    metadata file), and so does a directory: `trivy fs` does not read jars. An image cannot be walked: no jar
    lookup (images are off by default)."""
    run, fetch = run or scan_once, fetch or javadb.prepare
    cache = cfg.get("cache_dir", "/var/lib/kernelis/trivy-cache")
    javadb.migrate(cache)
    # only `trivy rootfs` (binary, container) reads jars; `trivy fs` (dir) uses lock files / pom.xml and
    # never asks the Java DB (checked with Trivy 0.76.2): no hashing for it
    if kind in ("binary", "container") and javadb.has_jars(target):
        try:
            fetch(cfg, target)
        except Exception as fe:  # noqa: BLE001 - nothing from titan: no internet fallback
            raise RuntimeError("jar files here, not checked: Java DB lookup on titan failed (%s)" % str(fe)[:150]) from fe
    else:
        javadb.write_stub(cache)
    return run(cfg, kind, target)


def scan_once(cfg: dict, kind: str, target: str) -> dict:
    with open(cfg.get("token_file", "/etc/kernelis/ingest-token"), encoding="utf-8") as f:
        token = f.read().strip()
    env = dict(os.environ, TRIVY_TOKEN="Bearer " + token, TRIVY_TOKEN_HEADER="Authorization",
               TRIVY_SKIP_VERSION_CHECK="true", TRIVY_DISABLE_TELEMETRY="true", TRIVY_NO_PROGRESS="true")
    r = subprocess.run(command(cfg, kind, target), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                       timeout=TARGET_TIMEOUT + 60, check=False)
    if r.returncode != 0:
        text = r.stderr.decode("utf-8", "replace")
        err = text.strip().splitlines()
        msg = (err[-1] if err else "exit %d" % r.returncode)[:300]
        # the fatal line may not name the database (a long error is cut): find it anywhere in the output
        raise RuntimeError(msg if javadb.is_error(msg) or not javadb.is_error(text) else "Java DB: " + msg[:280])
    return summarize(json.loads(r.stdout.decode("utf-8", "replace") or "{}"))


# ------------------------------------------------------------------ usage
JS_RUNTIMES = ("node", "nodejs", "bun", "deno")
# programs that send built files: they do not load the project's packages
STATIC_SERVERS = {"serve", "http-server", "live-server", "static-server", "lite-server", "sirv", "sirv-cli"}
MAP_DIRS = ("dist", "build", "out", ".next", "public", ".output", "www")
MAP_BYTES = 50 * 1024 * 1024  # source maps read per project and scan, at most


def under(path: str, d: str) -> bool:
    path, d = os.path.normpath(path), os.path.normpath(d)
    return path == d or path.startswith(d.rstrip(os.sep) + os.sep)


def js_script(argv: list) -> str:
    """The script a JS runtime runs: `node /usr/local/bin/serve -s dist` -> serve, `node dist/main.js` -> main."""
    for a in argv[1:]:
        if a.startswith("-"):
            continue
        name = os.path.basename(a)
        for ext in (".js", ".cjs", ".mjs", ".ts"):
            if name.endswith(ext):
                name = name[: -len(ext)]
        return name
    return ""


def in_source_maps(project: str, name: str, budget: list) -> str:
    """The first built source map under the project that contains the package, "" when none."""
    needle = ("node_modules/%s/" % name).encode()
    for sub in MAP_DIRS:
        top = os.path.join(project, sub)
        if not os.path.isdir(top):
            continue
        for root, dirs, files in os.walk(top):
            dirs[:] = [x for x in dirs if x != "node_modules"]
            for fn in files:
                if not fn.endswith(".map") or budget[0] <= 0:
                    continue
                path = os.path.join(root, fn)
                try:
                    with open(path, "rb") as f:
                        data = f.read(budget[0])
                except OSError:
                    continue
                budget[0] -= len(data)
                if needle in data:
                    return os.path.relpath(path, project)
    return ""


def describe(p: dict) -> str:
    script = js_script(p["argv"])
    return "%s %s" % (os.path.basename(p["exe"]), script) if script else os.path.basename(p["exe"])


def program(p: dict) -> str:
    """What the process runs, in a word or two: `node main`, `python manage`, `java app.jar`, `tides`."""
    exe = os.path.basename(p["exe"])
    if not p.get("runtime"):
        return exe
    if p["runtime"] == "java":
        argv = p["argv"]
        if "-jar" in argv and argv.index("-jar") + 1 < len(argv):
            return "java " + os.path.basename(argv[argv.index("-jar") + 1])
        return "java " + next((a.rsplit(".", 1)[-1] for a in reversed(argv[1:]) if not a.startswith("-") and "." in a and "/" not in a), "")
    if p["runtime"] == "python" and "-m" in p["argv"] and p["argv"].index("-m") + 1 < len(p["argv"]):
        return "%s -m %s" % (exe, p["argv"][p["argv"].index("-m") + 1])
    return describe(p).strip()


def built_into(project: str, target: str, containers: dict) -> str:
    """Which running container is built from this checkout (docker compose's working directory)."""
    for c in containers.values():
        w = c.get("workdir") or ""
        if w and (under(project, w) or under(w, target)):
            return "the app runs in container %s (scanned on its own)" % c.get("name", "?")
    return ""


def runs_from(p: dict, project: str) -> bool:
    """Does the host process come from this directory (works in it, its program or script is in it, a jar of it is open)?"""
    if p.get("container"):
        return False
    return under(p["cwd"], project) or under(p["exe"], project) or \
        any(os.path.isabs(a) and under(a, project) for a in p["argv"][1:]) or any(under(j, project) for j in p.get("jars", []))


def usage_of(target: str, lock: str, eco: str, procs: list, containers: dict) -> tuple:
    """(usage, why) of a package of another language than npm, found through `lock` in the checkout `target`."""
    project = os.path.normpath(os.path.join(target, os.path.dirname(lock)))
    rel = os.path.relpath(project, target)
    rel = (rel + "/") if rel != "." else os.path.basename(target) + "/"
    if eco == "Maven" and lock.endswith((".jar", ".war", ".ear")):
        jar = os.path.normpath(os.path.join(target, lock))
        for p in procs:
            if not p.get("container") and jar in (os.path.normpath(j) for j in p.get("jars", [])):
                return "server", "%s has %s open (pid %d)" % (program(p), os.path.basename(jar), p["pid"])
    mine = [p for p in procs if runs_from(p, project)]
    if mine:
        return "server", "%s runs from %s (pid %d)" % (program(mine[0]), rel, mine[0]["pid"])
    built = built_into(project, target, containers)
    if built:
        return "idle", "no process on the host runs from %s; %s" % (rel, built)
    return "idle", "no running process comes from %s (a program built from it is scanned where it runs)" % rel


def npm_usage(target: str, lock: str, name: str, procs: list, budgets: dict, containers=None) -> tuple:
    """(usage, why) of an npm package found through `lock` (relative to the scanned `target`)."""
    project = os.path.normpath(os.path.join(target, os.path.dirname(lock)))
    rel = os.path.relpath(project, target)
    rel = (rel + "/") if rel != "." else os.path.basename(target) + "/"
    mine = [p for p in procs if not p.get("container") and os.path.basename(p["exe"]) in JS_RUNTIMES
            and (under(p["cwd"], project) or any(os.path.isabs(a) and under(a, project) for a in p["argv"][1:]))]
    for p in mine:
        if js_script(p["argv"]) == name:
            return "server", "%s is running (pid %d)" % (name, p["pid"])
    apps = [p for p in mine if js_script(p["argv"]) not in STATIC_SERVERS]
    if apps:
        return "server", "%s runs from %s (pid %d)" % (describe(apps[0]), rel, apps[0]["pid"])
    found = in_source_maps(project, name, budgets.setdefault(project, [MAP_BYTES]))
    if found:
        return "browser", "in the built browser code (%s)" % found
    statics = [p for p in mine if js_script(p["argv"]) in STATIC_SERVERS]
    built = built_into(project, target, containers or {})
    if built:
        return "build", "no app process on the host runs from %s; %s" % (rel, built)
    if statics:
        return "build", "no app process runs from %s; %s only sends built files" % (rel, js_script(statics[0]["argv"]))
    return "build", "no process runs from %s and it is not in the built browser code" % rel


def annotate(kind: str, target: str, vulns: list, procs: list, containers=None) -> None:
    """Adds usage / why to each vulnerability row (in place)."""
    budgets = {}
    for v in vulns:
        if kind == "binary":
            v["usage"], v["why"] = "server", "a running program"
        elif kind == "container":
            v["usage"], v["why"] = "server", "installed in the running container %s" % target
        elif kind == "image":
            v["usage"], v["why"] = "server", "image of a running container"
        elif v.get("ecosystem") == "npm":
            v["usage"], v["why"] = npm_usage(target, v.get("where", ""), v.get("package", ""), procs, budgets, containers)
        elif v.get("ecosystem"):
            v["usage"], v["why"] = usage_of(target, v.get("where", ""), v["ecosystem"], procs, containers or {})
        else:
            v["usage"], v["why"] = "unknown", ""
        v["why"] = v["why"][:140]


# ------------------------------------------------------------------ app processes
MAX_FDS = 20000  # a process with more open files (a database) is not looked into
MAX_APP_PROCS = 300
MAX_CONTAINER_DIRS = 40
FACTS_BUDGET = 2.0  # seconds
MAX_FACT_ROWS = 60


def runtime_of(exe: str) -> str:
    name = os.path.basename(exe)
    if name in JS_RUNTIMES:
        return "node"
    if re.fullmatch(r"python[0-9.]*|uwsgi|gunicorn", name):
        return "python"
    if name == "java":
        return "java"
    if name in ("beam.smp", "beam"):
        return "erlang"
    if re.fullmatch(r"php[0-9.]*|php-fpm[0-9.]*", name):
        return "php"
    if re.fullmatch(r"ruby[0-9.]*", name):
        return "ruby"
    if name == "dotnet":
        return "dotnet"
    return ""


def container_of(base: str) -> str:
    """12-character container id of the process at /proc/<pid> ("" on the host, "?" unknown)."""
    if same_file(os.path.join(base, "root"), "/"):
        return ""
    try:
        with open(os.path.join(base, "cgroup"), encoding="utf-8", errors="replace") as f:
            m = CONTAINER_ID.search(f.read())
        return m.group(1)[:12] if m else "?"
    except OSError:
        return "?"


def build_step(base: str) -> bool:
    """Is the process at /proc/<pid> a step of an image build (docker build)? BuildKit runs a RUN step in a
    sandbox that is not a container: its /etc/hosts names it buildkitsandbox. What it runs on is the image's
    build stage, dev dependencies included, and it is gone when the build ends."""
    try:
        with open(os.path.join(base, "cgroup"), encoding="utf-8", errors="replace") as f:
            if "/buildkit/" in f.read():
                return True
    except OSError:
        pass
    try:
        # the sandbox's own file: it may be anything, so never wait on it (a pipe) and read only its start
        fd = os.open(os.path.join(base, "root", "etc", "hosts"),
                     os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return False
    try:
        return b"buildkitsandbox" in os.read(fd, 4096)
    except OSError:
        return False
    finally:
        os.close(fd)


def open_files(base: str) -> tuple:
    """(socket inodes, open .jar files) of the process at /proc/<pid>; nothing for one with very many files."""
    sockets, jars = set(), set()
    try:
        fds = os.listdir(os.path.join(base, "fd"))
    except OSError:
        return sockets, jars
    if len(fds) > MAX_FDS:
        return sockets, jars
    for fd in fds:
        try:
            t = os.readlink(os.path.join(base, "fd", fd))
        except OSError:
            continue
        if t.startswith("socket:["):
            sockets.add(t[8:-1])
        elif t.endswith((".jar", ".war")):
            jars.add(t)
    return sockets, jars


def app_processes(proc: str = "/proc", budget: float = FACTS_BUDGET) -> list:
    """[{pid, base, runtime, exe, cwd, argv, container, ports, jars}] of the processes of apps, on the host and in containers;
    not those of an image being built (build_step)."""
    out = []
    started = time.time()
    try:
        names = os.listdir(proc)
    except OSError:
        return out
    for d in names:
        if not d.isdigit() or len(out) >= MAX_APP_PROCS or time.time() - started > budget:
            continue
        base = os.path.join(proc, d)
        try:
            exe = os.readlink(os.path.join(base, "exe")).replace(" (deleted)", "")
        except OSError:
            continue  # kernel thread, or gone
        runtime = runtime_of(exe)
        if not runtime and (not exe.startswith("/") or exe.startswith(OS_DIRS)):
            continue
        try:
            with open(os.path.join(base, "cmdline"), "rb") as f:
                argv = [a.decode("utf-8", "replace") for a in f.read().split(b"\0") if a]
            cwd = os.readlink(os.path.join(base, "cwd"))
        except OSError:
            continue
        if not argv:
            continue
        container = container_of(base)
        # only without a container id: a running container is never left out, whatever its files say
        if container == "?" and build_step(base):
            continue
        sockets, jars = open_files(base)
        out.append({"pid": int(d), "base": base, "runtime": runtime, "exe": exe, "cwd": cwd, "argv": argv,
                    "container": container, "ports": listening(base, sockets), "jars": sorted(jars)[:200]})
    return out


def running_containers() -> dict:
    """{12-char id: {name, workdir}} of running containers (workdir: docker compose's project directory)."""
    import docker_containers as dc
    if not os.path.exists(dc.SOCKET):
        return {}
    try:
        listed = dc.socket_api(dc.SOCKET)("/containers/json")
    except Exception:  # noqa: BLE001 - no Docker answer: containers are named by id
        return {}
    return {str(c.get("Id", ""))[:12]: {"name": ((c.get("Names") or ["?"])[0]).lstrip("/"),
                                         "workdir": (c.get("Labels") or {}).get("com.docker.compose.project.working_dir", "")}
            for c in listed}


def emit_app_processes(metrics, procs: list, seconds: float) -> None:
    metrics.add("axioryn_app_facts_seconds", round(seconds, 3), "Time spent reading the app processes (ports, open jars) this run.")
    seen, ports = set(), set()
    for p in procs:
        # a program's (Go, Rust ...) own directory: what its binary target is (it often runs with cwd /)
        exe_dir = "" if p["runtime"] else os.path.dirname(p["exe"])[:120]
        key = (p["runtime"] or "native", p["container"], program(p)[:60], p["cwd"][:120], exe_dir)
        if key not in seen and len(seen) < MAX_FACT_ROWS:
            seen.add(key)
            metrics.add("axioryn_app_process", 1, "A process of an app (host or container), whatever its language; runtime native = a program (Go, Rust ...); "
                        "exe_dir = a program's own directory.",
                        runtime=key[0], container_id=key[1], program=key[2], dir=key[3], exe_dir=exe_dir)
        for proto, port, bind in p["ports"]:
            k = (key[0], key[1], key[2], proto, port, bind)
            if k not in ports and len(ports) < MAX_FACT_ROWS * 2:
                ports.add(k)
                metrics.add("axioryn_app_listen", 1, "A port an app process listens on (in a container: the container's port); bind all / local / address.",
                            runtime=k[0], container_id=k[1], program=k[2], proto=proto, port=str(port), bind=bind)


# ------------------------------------------------------------------ runtimes
NODE_EXES = ("node", "nodejs")
NODE_PATH_VERSION = re.compile(r"/node/v(\d+\.\d+\.\d+)/")
NODE_BINARY_VERSION = re.compile(rb"node-v(\d+\.\d+\.\d+)-headers")
CONTAINER_ID = re.compile(r"(?:docker[-/]|containerd[-/]|cri-containerd-|libpod-)([0-9a-f]{64})")
BINARY_CACHE = 50
MAX_RUNTIME_PROGRAMS = 5


def node_version(base: str, exe: str, cache: dict) -> str:
    """Node.js version of the process at /proc/<pid> (`base`)."""
    m = NODE_PATH_VERSION.search(exe)
    if m:
        return m.group(1)
    try:
        with open(os.path.join(base, "environ"), "rb") as f:
            for kv in f.read().split(b"\0"):
                if kv.startswith(b"NODE_VERSION="):
                    v = kv[13:].decode("ascii", "replace").lstrip("v")
                    if re.fullmatch(r"\d+\.\d+\.\d+", v):
                        return v
    except OSError:
        pass
    link = os.path.join(base, "exe")
    try:
        st = os.stat(link)
    except OSError:
        return ""
    key = "%d:%d:%d:%d" % (st.st_dev, st.st_ino, st.st_size, int(st.st_mtime))
    if key not in cache:
        found = ""
        try:
            with open(link, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                m = NODE_BINARY_VERSION.search(mm)
                found = m.group(1).decode() if m else ""
        except (OSError, ValueError):
            pass
        cache[key] = found
        while len(cache) > BINARY_CACHE:
            cache.pop(next(iter(cache)))
    return cache[key]


LISTEN = "0A"
NODE_FLAGS = (("permission", ("--permission", "--experimental-permission")), ("inspect", ("--inspect",)),
              ("snapshot", ("--snapshot-blob", "--build-snapshot", "--experimental-sea-config")))


def listening(base: str, inodes=None) -> list:
    """[(proto, port, bind)] the process at /proc/<pid> listens on (its own sockets, its network namespace)."""
    if inodes is None:
        inodes = open_files(base)[0]
    if not inodes:
        return []
    out = set()
    for name in ("tcp", "tcp6"):
        try:
            with open(os.path.join(base, "net", name), encoding="ascii", errors="replace") as f:
                next(f, None)
                for line in f:
                    c = line.split()
                    if len(c) < 10 or c[3] != LISTEN or c[9] not in inodes:
                        continue
                    addr, port = c[1].rsplit(":", 1)
                    zero = set(addr) <= {"0"}
                    local = addr in ("0100007F", "00000000000000000000000001000000") or addr.endswith("0100007F")
                    out.add(("tcp", int(port, 16), "all" if zero else "local" if local else "address"))
        except OSError:
            continue
    return sorted(out)


def node_flags(argv: list) -> list:
    return [name for name, opts in NODE_FLAGS if any(a == o or a.startswith(o + "=") or a.startswith(o + "-") for a in argv for o in opts)]


def node_runtimes(state: dict, procs: list) -> list:
    """[(version, container id or "", flags, programs)] of running node processes, one per version and
    container. programs: the sorted unique `program(p)[:60]` of those processes (at most 5), the label
    axioryn_app_process / axioryn_app_listen carry, so titan can join the ports of exactly these processes."""
    cache = state.setdefault("node_binaries", {})
    out, progs = {}, {}
    for p in procs:
        if os.path.basename(p["exe"]) not in NODE_EXES:
            continue
        v = node_version(p["base"], p["exe"], cache)
        if v:
            out.setdefault((v, p["container"]), set()).update(node_flags(p["argv"]))
            progs.setdefault((v, p["container"]), set()).add(program(p)[:60])
    return [(v, cid, sorted(f), sorted(progs[(v, cid)])[:MAX_RUNTIME_PROGRAMS]) for (v, cid), f in sorted(out.items())]


def emit_runtimes(metrics, found: list) -> None:
    for version, cid, flags, programs in found:
        metrics.add("axioryn_runtime", 1, "A runtime version running here (node processes on the host and in containers); "
                    "flags = features turned on (permission, inspect, snapshot); programs = their program names, "
                    "as in axioryn_app_process (| separated).",
                    runtime="node", version=version, container_id=cid, flags=",".join(flags),
                    programs="|".join(x.replace("|", "/") for x in programs))


# ------------------------------------------------------------------ collect
def emit(metrics, results: dict, current: list, now: float) -> None:
    metrics.add("axioryn_app_vulns_enabled", 1, "1 when application / image vulnerability scanning is on.")
    rows = []
    for kind, target in current:
        r = results.get("%s|%s" % (kind, target))
        if not r:
            continue
        labels = {"kind": kind, "target": target}
        metrics.add("axioryn_app_vulns_scan_ok", 1 if r.get("ok") else 0, "1 if the last scan of the target worked.",
                    **labels)
        metrics.add("axioryn_app_vulns_scan_timestamp_seconds", r.get("t", 0), "Last scan of the target.", **labels)
        if not r.get("counts"):
            continue  # never scanned successfully; a failed rescan keeps the previous results
        for sev, by in r["counts"].items():
            for fixable, n in by.items():
                metrics.add("axioryn_app_vulns", n, "Vulnerabilities in a target by severity, fixable = a fixed version exists.",
                            severity=sev, fixable=fixable, **labels)
        rows += [dict(v, kind=kind, target=target) for v in r["vulns"]]
    rank = {s: i for i, s in enumerate(SEVERITIES)}
    rows.sort(key=lambda v: (rank[v["severity"]], not v["fixed"], v["target"], v["package"]))
    for v in rows[:MAX_VULN_ROWS]:
        extra = {k: v[k] for k in ("usage", "why", "chain") if v.get(k)}
        if v.get("where"):
            extra["lock"] = v["where"]
        metrics.add("axioryn_app_vuln", 1, "One critical / high vulnerability (first %d per server); usage = server / browser / build / unknown." % MAX_VULN_ROWS,
                    kind=v["kind"], target=v["target"], id=v["id"], package=v["package"], installed=v["installed"],
                    fixed=v["fixed"], severity=v["severity"], **extra)
    metrics.add("axioryn_app_vulns_targets", len(current), "Targets found to scan.")
    metrics.add("axioryn_app_vulns_last_run_timestamp_seconds", now, "Last run of the application vulnerability scan.")


def collect(cfg: dict, metrics, state: dict, now: float | None = None, found=None, scanner=None, shipper=None,
            processes=None, runtimes=None, containers=None, gochecker=None) -> None:
    now = now or time.time()
    t0 = time.time()
    procs = app_processes() if processes is None else processes
    containers = (running_containers() if processes is None else {}) if containers is None else containers
    try:
        emit_app_processes(metrics, procs, time.time() - t0)
        emit_runtimes(metrics, node_runtimes(state, procs) if runtimes is None else runtimes)
    except Exception:  # noqa: BLE001 - facts are extra; the scan goes on
        pass
    if not cfg.get("server"):
        return
    if found is None and not os.path.exists(cfg.get("binary", "/opt/kernelis/bin/trivy")):
        raise RuntimeError("trivy is not installed (re-run install.sh)")
    cdirs = container_dirs(procs, containers)
    current = targets(cfg, now, containers=cdirs) if found is None else found
    results = state.setdefault("results", {})
    keys = {"%s|%s" % t for t in current}
    for k in list(results):
        if k not in keys:
            del results[k]
    real_run = scanner is None
    scanner = scanner or (lambda kind, target: scan(cfg, kind, cdirs.get(target, target) if kind == "container" else target))
    shipper = shipper or (lambda kind, target, pkgs: ship_inventory(cfg, kind, target, pkgs, now))
    gochecker = gochecker or (lambda target, vulns: gosymbols.check(cfg, target, vulns))
    shipped_failed = 0
    started = time.time()
    due = sorted((t for t in current if now - results.get("%s|%s" % t, {}).get("t", 0) >= RESCAN),
                 key=lambda t: results.get("%s|%s" % t, {}).get("t", 0))
    if due and host_memory_pressure():
        metrics.add("axioryn_app_vulns_deferred", len(due),
                    "Targets not scanned this run: host low on memory (retried on the next vulns run).")
        due = []
    for kind, target in due:
        if time.time() - started > RUN_BUDGET:
            break
        key = "%s|%s" % (kind, target)
        try:
            r = scanner(kind, target)
            pkgs = r.pop("packages", [])
            if r.get("vulns"):
                annotate(kind, target, r["vulns"], procs, containers)
            results[key] = dict(r, ok=True, t=now, packages=len(pkgs))
            if kind == "binary" and r.get("vulns") and gosymbols.enabled(cfg):
                try:
                    go = gochecker(target, r["vulns"])
                    if go:
                        results[key]["go_symbols"], results[key]["go_programs"] = go["symbols"], go["programs"]
                except Exception:  # noqa: BLE001 - extra evidence; without it the rows count as before
                    pass
            if kind in ("dir", "container"):
                facts = app_facts(cdirs.get(target, target) if kind == "container" else target)
                if facts:
                    results[key]["facts"] = facts
            try:
                shipper(kind, target, pkgs)
            except Exception:  # noqa: BLE001 - inventory is best effort; sent again with the next scan
                shipped_failed += 1
        except Exception as e:  # noqa: BLE001 - one target failing must not stop the others
            prev = results.get(key, {})
            results[key] = dict(prev, ok=False, t=now, error=str(e)[:300]) if prev.get("counts") else \
                {"ok": False, "t": now, "error": str(e)[:300]}
    emit(metrics, results, current, now)
    for kind, target in current:
        r = results.get("%s|%s" % (kind, target), {})
        if "packages" in r:
            metrics.add("axioryn_app_packages", r["packages"], "Library packages found in a target (inventory sent to titan).",
                        kind=kind, target=target)
        gosymbols.emit(metrics, kind, target, r)
        for fact, uses in sorted((r.get("facts") or {}).items()):
            metrics.add("axioryn_app_fact", 1 if uses else 0, "What the built app uses (rsc: React Server Components / Next.js App Router), from its build output.",
                        kind=kind, target=target, fact=fact)
    if shipped_failed:
        metrics.add("axioryn_app_inventory_ship_failures", shipped_failed, "Targets whose package inventory could not be sent this run.")
