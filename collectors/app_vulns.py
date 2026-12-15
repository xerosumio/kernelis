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
  image   images of running Docker containers (OS packages inside the image + libraries)
The host's own OS packages are not scanned here: vulns.py reports those.

Package inventory: after each scan the target's library packages (ecosystem, name, version; no
paths inside the target, no code) are sent to titan's VictoriaLogs (kind=pkg), so titan can
check new advisories (malicious packages, news) against them without rescanning (docs/intel.md).

Config (farsight.json -> "trivy"):
  {"enabled": true, "binary": "/opt/kernelis/bin/trivy", "server": "https://titan/trivy",
   "token_file": "/etc/kernelis/ingest-token", "paths": ["/srv/app"], "git_state": ".../git_version.json",
   "ship_url": "https://titan/insert/jsonline", "asset_id": "i-0abc...",
   "agent_root": "/opt/kernelis",   # the agent's own programs: not scanned
   "images": true}                  # false (install.sh --no-containers): no container images
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
import urllib.request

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
        d = os.path.dirname(exe)
        if d in NO_SCAN_DIRS or d.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
            continue
        if d.startswith("/home/") and d.count("/") <= 2:  # a whole home directory
            continue
        if any(d == s or d.startswith(s.rstrip("/") + "/") for s in skip_under):
            continue
        out.add(d)
    return sorted(out)


def running_exes(proc: str = "/proc") -> list:
    out = []
    for d in os.listdir(proc):
        if d.isdigit():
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


def targets(cfg: dict, now: float, exes=None, images=None) -> list:
    """[(kind, target)]: dirs first, then program directories not inside them, then images."""
    dirs = sorted({os.path.realpath(p) for p in cfg.get("paths", []) if os.path.isdir(p)}
                  | set(repo_dirs(cfg.get("git_state", "/var/lib/kernelis/state/git_version.json"), now)))
    # the agent's own programs (install.sh passes its directory) are not the server's apps
    bins = program_dirs(running_exes() if exes is None else exes, dirs + [d for d in [cfg.get("agent_root")] if d])
    # --no-containers: no images
    imgs = [] if cfg.get("images") is False else running_images() if images is None else images
    return [("dir", d) for d in dirs] + [("binary", b) for b in bins] + [("image", i) for i in imgs]


# ------------------------------------------------------------------ trivy
def command(cfg: dict, kind: str, target: str) -> list:
    sub = "image" if kind == "image" else "rootfs" if kind == "binary" else "fs"
    cmd = [cfg.get("binary", "/opt/kernelis/bin/trivy"), sub, "--server", cfg["server"], "--scanners", "vuln",
           "--format", "json", "--list-all-pkgs", "--quiet", "--timeout", "%ds" % TARGET_TIMEOUT,
           # one file / layer at a time: slower, much lower memory peak (limits: kernelis-vulns.service)
           "--parallel", "1",
           "--cache-dir", cfg.get("cache_dir", "/var/lib/kernelis/trivy-cache")]
    if kind != "image":
        cmd += ["--pkg-types", "library"]  # the host's OS packages: vulns.py
    else:
        cmd += ["--image-src", "docker"]
    return cmd + [target]


def summarize(report: dict) -> dict:
    """Trivy JSON -> {counts: {severity: {fixable: n}}, vulns: [...]} (one row per id + package)."""
    counts = {s: {"true": 0, "false": 0} for s in SEVERITIES}
    vulns, seen = [], set()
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
                          "where": res.get("Target", "")})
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
            "Authorization": "Bearer " + token, "Content-Type": "application/stream+json"})
        with urllib.request.urlopen(req, timeout=30) as r:
            r.read()


def scan(cfg: dict, kind: str, target: str) -> dict:
    with open(cfg.get("token_file", "/etc/kernelis/ingest-token"), encoding="utf-8") as f:
        token = f.read().strip()
    env = dict(os.environ, TRIVY_TOKEN="Bearer " + token, TRIVY_TOKEN_HEADER="Authorization",
               TRIVY_SKIP_VERSION_CHECK="true", TRIVY_DISABLE_TELEMETRY="true", TRIVY_NO_PROGRESS="true")
    r = subprocess.run(command(cfg, kind, target), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                       timeout=TARGET_TIMEOUT + 60, check=False)
    if r.returncode != 0:
        err = r.stderr.decode("utf-8", "replace").strip().splitlines()
        raise RuntimeError((err[-1] if err else "exit %d" % r.returncode)[:300])
    return summarize(json.loads(r.stdout.decode("utf-8", "replace") or "{}"))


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
        metrics.add("axioryn_app_vuln", 1, "One critical / high vulnerability (first %d per server)." % MAX_VULN_ROWS,
                    kind=v["kind"], target=v["target"], id=v["id"], package=v["package"], installed=v["installed"],
                    fixed=v["fixed"], severity=v["severity"])
    metrics.add("axioryn_app_vulns_targets", len(current), "Targets found to scan.")
    metrics.add("axioryn_app_vulns_last_run_timestamp_seconds", now, "Last run of the application vulnerability scan.")


def collect(cfg: dict, metrics, state: dict, now: float | None = None, found=None, scanner=None, shipper=None) -> None:
    now = now or time.time()
    if not cfg.get("server"):
        return
    if found is None and not os.path.exists(cfg.get("binary", "/opt/kernelis/bin/trivy")):
        raise RuntimeError("trivy is not installed (re-run install.sh)")
    current = targets(cfg, now) if found is None else found
    results = state.setdefault("results", {})
    keys = {"%s|%s" % t for t in current}
    for k in list(results):
        if k not in keys:
            del results[k]
    scanner = scanner or (lambda kind, target: scan(cfg, kind, target))
    shipper = shipper or (lambda kind, target, pkgs: ship_inventory(cfg, kind, target, pkgs, now))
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
            results[key] = dict(r, ok=True, t=now, packages=len(pkgs))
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
    if shipped_failed:
        metrics.add("axioryn_app_inventory_ship_failures", shipped_failed, "Targets whose package inventory could not be sent this run.")
