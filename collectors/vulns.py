"""vulns: pending security updates, OS security support, reboot needed.

Runs every 6 hours from its own timer (kernelis-vulns.timer): package managers can take a while.
Uses the package manager's own security data, no external vulnerability database:

  Debian / Ubuntu     apt-get -s dist-upgrade: updates whose origin is a *-security suite (no CVE ids:
                      apt keeps none locally)
  RHEL family, Amazon Linux
                      dnf / yum updateinfo list --security, and --with-cve (yum: list cves) for the CVE ids

The package lists are not refreshed here (apt-daily.timer / dnf-makecache.timer do that); their
age is reported, so stale results can be told apart. dnf / yum only download metadata when the
cache is missing or older than 7 days.

Config (farsight.json -> "security"): {"enabled": true}
"""

from __future__ import annotations

import calendar
import glob
import os
import re
import shutil
import subprocess
import time

MAX_PACKAGES = 200
MAX_CVES_LABEL = 5
ENV = dict(os.environ, LANG="C", LC_ALL="C")

# Security support ends (UTC dates): (standard, extended). Ubuntu extended = ESM (Ubuntu Pro).
SUPPORT_END = {
    ("ubuntu", "16.04"): ("2021-04-30", "2026-04-30"),
    ("ubuntu", "18.04"): ("2023-05-31", "2028-04-30"),
    ("ubuntu", "20.04"): ("2025-05-31", "2030-04-30"),
    ("ubuntu", "22.04"): ("2027-06-30", "2032-04-30"),
    ("ubuntu", "24.04"): ("2029-05-31", "2034-04-30"),
    ("ubuntu", "24.10"): ("2025-07-10", None),
    ("ubuntu", "25.04"): ("2026-01-15", None),
    ("ubuntu", "25.10"): ("2026-07-09", None),
    ("debian", "9"): ("2022-06-30", None),
    ("debian", "10"): ("2024-06-30", None),
    ("debian", "11"): ("2026-08-31", None),
    ("debian", "12"): ("2028-06-30", None),
    ("debian", "13"): ("2030-06-30", None),
    ("amzn", "2"): ("2026-06-30", None),
    ("amzn", "2023"): ("2029-06-30", None),
    ("centos", "7"): ("2024-06-30", None),
    ("centos", "8"): ("2021-12-31", None),
    ("centos", "9"): ("2027-05-31", None),
    ("rhel", "7"): ("2024-06-30", None),
    ("rhel", "8"): ("2029-05-31", None),
    ("rhel", "9"): ("2032-05-31", None),
    ("rhel", "10"): ("2035-05-31", None),
}
for _id in ("rocky", "almalinux", "ol"):
    for _v in ("8", "9", "10"):
        SUPPORT_END[(_id, _v)] = SUPPORT_END[("rhel", _v)]


def _ts(date: str | None):
    return calendar.timegm(time.strptime(date, "%Y-%m-%d")) if date else None


def os_release(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def support_end(rel: dict, esm: bool):
    osid, ver = rel.get("ID", ""), rel.get("VERSION_ID", "")
    entry = SUPPORT_END.get((osid, ver))
    if entry is None and osid != "ubuntu":
        entry = SUPPORT_END.get((osid, ver.split(".")[0]))
    if entry is None:
        return None
    std, ext = entry
    return _ts(ext if esm and ext else std)


def _run(cmd: list, timeout: int = 600):
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        return None, ""
    return r.returncode, r.stdout.decode("utf-8", "replace")


# ------------------------------------------------------------------ apt
APT_INST = re.compile(r"^Inst (\S+) (?:\[([^\]]+)\] )?\((\S+) ([^\[)]*)")


def parse_apt(text: str) -> list:
    """apt-get -s output -> [{package, installed, available, severity, cves}] for security updates."""
    out = []
    for line in text.splitlines():
        m = APT_INST.match(line)
        if not m:
            continue
        origins = m.group(4)
        if "-security" not in origins and "Debian-Security" not in origins:
            continue
        out.append({"package": m.group(1), "installed": m.group(2) or "", "available": m.group(3),
                    "severity": "unknown", "cves": []})
    return out


def apt_sources(packages: list, run=None) -> dict:
    """Binary package -> its source package (dpkg-query, local). Advisory databases (OSV's Ubuntu and
    Debian records) are keyed by source package: openssh-server comes from openssh."""
    if not packages:
        return {}
    run = run or _run
    _, out = run(["dpkg-query", "-W", "-f", "${Package} ${source:Package}\n", *packages], timeout=60)
    found = {}
    for line in (out or "").splitlines():
        parts = line.split()
        if len(parts) == 2:
            found[parts[0].split(":")[0]] = parts[1]
    return found


def apt_metadata_age(now: float, root: str = "/") -> float | None:
    stamp = os.path.join(root, "var/lib/apt/periodic/update-success-stamp")
    files = [stamp] if os.path.exists(stamp) else glob.glob(os.path.join(root, "var/lib/apt/lists/*Release"))
    times = [os.path.getmtime(f) for f in files if os.path.exists(f)]
    return now - max(times) if times else None


def scan_apt(now: float) -> dict:
    rc, out = _run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade"])
    if rc is None or rc != 0:
        raise RuntimeError("apt-get -s dist-upgrade failed")
    reboot = os.path.exists("/var/run/reboot-required")
    updates = parse_apt(out)
    sources = apt_sources([u["package"] for u in updates[:MAX_PACKAGES]])
    for u in updates:
        u["source"] = sources.get(u["package"], u["package"])
    return {"manager": "apt", "updates": updates, "metadata_age": apt_metadata_age(now), "reboot": reboot}


# ------------------------------------------------------------------ dnf / yum
UPDATEINFO = re.compile(r"^(\S+)\s+(\w+)/Sec\.\s+(\S+)$")
SEVERITIES = {"critical", "important", "moderate", "low"}


def split_nevra(nevra: str):
    """'openssl-libs-1:3.0.8-1.amzn2023.0.12.x86_64' -> ('openssl-libs', '1:3.0.8-1.amzn2023.0.12')"""
    base, _, _arch = nevra.rpartition(".")
    name_ver, _, release = base.rpartition("-")
    name, _, version = name_ver.rpartition("-")
    return name, "%s-%s" % (version, release)


def parse_updateinfo(text: str) -> list:
    """updateinfo list --security (or ... cves) -> [(advisory_or_cve, severity, nevra)]"""
    rows = []
    for line in text.splitlines():
        m = UPDATEINFO.match(line.strip())
        if m:
            sev = m.group(2).lower()
            rows.append((m.group(1), sev if sev in SEVERITIES else "unknown", m.group(3)))
    return rows


def parse_rpm_installed(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2:
            name, ver = parts
            out[name] = ver.replace("(none):", "")
    return out


def merge_rpm(advisories: list, cves: list, installed: dict) -> list:
    rank = {"critical": 4, "important": 3, "moderate": 2, "low": 1, "unknown": 0}
    pkgs = {}
    for _adv, sev, nevra in advisories:
        name, ver = split_nevra(nevra)
        p = pkgs.setdefault(name, {"package": name, "installed": installed.get(name, ""), "available": ver,
                                   "severity": sev, "cves": []})
        if rank[sev] > rank[p["severity"]]:
            p["severity"] = sev
    for cve, _sev, nevra in cves:
        name, _ = split_nevra(nevra)
        if name in pkgs and cve.startswith("CVE-") and cve not in pkgs[name]["cves"]:
            pkgs[name]["cves"].append(cve)
    return sorted(pkgs.values(), key=lambda p: (-rank[p["severity"]], p["package"]))


def rpm_metadata_age(now: float) -> float | None:
    times = [os.path.getmtime(f) for f in glob.glob("/var/cache/dnf/*/repodata/repomd.xml")
             + glob.glob("/var/cache/yum/*/*/*/repomd.xml") + glob.glob("/var/cache/yum/*/*/repomd.xml")]
    return now - max(times) if times else None


def scan_rpm(now: float) -> dict:
    tool = "dnf" if shutil.which("dnf") else "yum"
    base = [tool, "-q", "--setopt=metadata_expire=7d"]
    sec = "--security" if tool == "dnf" else "security"
    rc, adv = _run(base + ["updateinfo", "list", sec])
    if rc is None or rc != 0:
        raise RuntimeError("%s updateinfo failed" % tool)
    # CVE ids instead of advisory ids: dnf --with-cve, yum "list cves"
    _, cves = _run(base + (["updateinfo", "list", "--security", "--with-cve"] if tool == "dnf" else ["updateinfo", "list", "cves"]))
    _, rpms = _run(["rpm", "-qa", "--qf", "%{NAME} %{EPOCH}:%{VERSION}-%{RELEASE}\n"], timeout=120)
    updates = merge_rpm(parse_updateinfo(adv), parse_updateinfo(cves), parse_rpm_installed(rpms))
    reboot = False
    for cmd in ([tool, "needs-restarting", "-r"], ["needs-restarting", "-r"]):
        rc, _ = _run(cmd, timeout=120)
        if rc in (0, 1):
            reboot = rc == 1
            break
    return {"manager": tool, "updates": updates, "metadata_age": rpm_metadata_age(now), "reboot": reboot}


# ------------------------------------------------------------------ key packages
# Installed versions of what decides the server's crypto (SSH, TLS libraries, TLS-terminating proxies,
# Node's bundled TLS): the advisories page uses them to say which servers a crypto change (post-quantum
# key exchange, a broken cipher) concerns. Names of Debian / Ubuntu and RHEL-family packages.
KEY_PACKAGES = (
    "openssh-server", "openssh-client", "openssh", "openssl", "libssl3", "libssl3t64", "libssl1.1",
    "openssl-libs", "libgnutls30", "libgnutls30t64", "gnutls", "nginx", "nginx-core", "haproxy",
    "apache2", "httpd", "caddy", "nodejs",
)


def parse_key_packages(text: str) -> list:
    """'name version [status]' lines (dpkg-query / rpm -q) -> [(name, version)] of installed key packages."""
    out = {}
    for line in text.splitlines():
        parts = line.split(" ", 2)
        if len(parts) < 2 or parts[0] not in KEY_PACKAGES or not parts[1]:
            continue
        if len(parts) == 3 and "installed" not in parts[2].split():  # dpkg: removed but configured, half-installed
            continue
        out[parts[0]] = parts[1]
    return sorted(out.items())


def key_packages(apt: bool, run=None) -> list:
    run = run or _run
    if apt:
        cmd = ["dpkg-query", "-W", "-f", "${Package} ${Version} ${Status}\n", *KEY_PACKAGES]
    else:
        cmd = ["rpm", "-q", "--qf", "%{NAME} %{VERSION}-%{RELEASE}\n", *KEY_PACKAGES]
    _, out = run(cmd, timeout=60)  # exits non-zero when some are not installed: the found ones are printed anyway
    return parse_key_packages(out)


# ------------------------------------------------------------------ collect
def esm_enabled(root: str = "/") -> bool:
    return bool(glob.glob(os.path.join(root, "etc/apt/sources.list.d/ubuntu-esm-infra*")))


def emit(metrics, rel: dict, result: dict | None, esm: bool, scanned: float) -> None:
    metrics.add("axioryn_os_info", 1, "Operating system.", os=rel.get("ID", "unknown"), version=rel.get("VERSION_ID", ""),
                name=rel.get("PRETTY_NAME", ""))
    end = support_end(rel, esm)
    if end:
        metrics.add("axioryn_os_support_end_timestamp_seconds", end,
                    "End of security updates for this OS version (Ubuntu: ESM when enabled).")
    metrics.add("axioryn_vulns_last_scan_timestamp_seconds", scanned, "Last security update check.")
    if not result:
        metrics.add("axioryn_security_updates_supported", 0, "1 if this OS's package manager can report security updates.")
        return
    metrics.add("axioryn_security_updates_supported", 1, "1 if this OS's package manager can report security updates.")
    counts = {s: 0 for s in ("critical", "important", "moderate", "low", "unknown")}
    cves = set()
    for u in result["updates"]:
        counts[u["severity"]] = counts.get(u["severity"], 0) + 1
        cves.update(u["cves"])
    for sev, n in counts.items():
        metrics.add("axioryn_security_updates", n, "Pending security updates.", severity=sev)
    metrics.add("axioryn_security_update_cves", len(cves), "CVEs fixed by the pending security updates (RHEL family).")
    for u in result["updates"][:MAX_PACKAGES]:
        metrics.add("axioryn_security_update", 1, "One pending security update.", package=u["package"],
                    installed=u["installed"], available=u["available"], severity=u["severity"],
                    source=u.get("source", ""),
                    cves=",".join(u["cves"][:MAX_CVES_LABEL]) + (" +%d" % (len(u["cves"]) - MAX_CVES_LABEL)
                                                                   if len(u["cves"]) > MAX_CVES_LABEL else ""))
    if result.get("metadata_age") is not None:
        metrics.add("axioryn_security_updates_metadata_age_seconds", result["metadata_age"],
                    "Age of the package lists the check used.")
    metrics.add("axioryn_reboot_required", 1 if result.get("reboot") else 0, "1 if the OS asks for a reboot after updates.")


def collect(cfg: dict, metrics, state: dict, now: float | None = None) -> None:
    now = now or time.time()
    try:
        with open("/etc/os-release", encoding="utf-8") as f:
            rel = os_release(f.read())
    except OSError:
        rel = {}
    family = " ".join([rel.get("ID", ""), rel.get("ID_LIKE", "")])
    result = None
    apt = bool(shutil.which("apt-get") and re.search(r"\b(?:debian|ubuntu)\b", family))
    if apt:
        result = scan_apt(now)
    elif shutil.which("dnf") or shutil.which("yum"):
        result = scan_rpm(now)
    emit(metrics, rel, result, rel.get("ID") == "ubuntu" and esm_enabled(), now)
    if apt or shutil.which("rpm"):
        for name, version in key_packages(apt):
            metrics.add("axioryn_os_package", 1, "Installed version of a package that decides the server's crypto "
                        "(SSH, TLS libraries, proxies).", package=name, version=version)
    state["last_scan"] = now
