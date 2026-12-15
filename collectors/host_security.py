"""host_security: listening ports, suspicious processes and security-relevant files.

Every minute, from /proc and a few files; nothing is installed, changed or killed.

  ports      every listening TCP socket and bound UDP socket, with the program behind it and
             whether it listens on all addresses, a public one, a private one or only localhost.
             After the first run, a new port on all / public addresses is counted.
  processes  only clear signs of compromise:
               miner              known miner names, stratum URLs, miner flags
               reverse_shell      a shell / interpreter whose stdin or stdout is a network connection
               tmp_exec           program file in /tmp, /var/tmp, /dev/shm
               deleted_exec       program file deleted, and it was in one of those
               memfd_exec         program runs from memory only (memfd), except runc
               fake_kernel_thread named like a kernel thread, but has a program file
               pool_port          connected to a common mining-pool port on the internet (yellow only)
             and, separately, services still running a binary that an update replaced.
  firewall   the host's own firewall (iptables / nftables, also ufw, firewalld, Docker): for each port
             listening on all / public addresses, whether a new connection from the internet is let
             in (open), only from some sources (limited) or not (blocked); see firewall.py.
  files      SHA-256 of authorized_keys, sudoers, cron, systemd units, ld.so.preload, passwd;
             the first run learns, later changes are counted per file. Contents never leave.

Config (farsight.json -> "security"): {"enabled": true, "firewall": true}
"""

from __future__ import annotations

import glob
import hashlib
import ipaddress
import os
import re
import subprocess
import time
import traceback

import firewall

MAX_FILES = 500
MAX_RECENT = 20
TMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")
MINERS = re.compile(
    r"^(?:xmrig\S*|xmr-stak\S*|kinsing|kdevtmpfsi|minerd|cpuminer\S*|ccminer|nanominer|t-rex|lolminer|"
    r"phoenixminer|nbminer|teamredminer|srbminer\S*|gminer|ethminer|bminer|nheqminer|sysrv\S*|kthreaddk|"
    r"kthreaddi|dbused|xmr\S*miner)$", re.I)
MINER_ARGS = re.compile(r"stratum\+(?:tcp|ssl|tls)://|--donate-level|--coin[= ](?:monero|xmr)|--randomx", re.I)
SHELLS = re.compile(r"^(?:sh|bash|dash|zsh|ksh|ash|busybox|python[\d.]*|perl[\d.]*|ruby[\d.]*|php[\d.]*|lua[\d.]*|"
                    r"nc|ncat|netcat|nc\.openbsd|nc\.traditional|socat|telnet)$")
# names of kernel threads (the userland "watchdog" daemon is not one: kernel ones are watchdog/N, watchdogd)
KTHREAD = re.compile(r"^(?:kworker/|kthreadd$|ksoftirqd/|kswapd\d|migration/|rcu_|watchdog/|watchdogd$|kblockd$|"
                     r"khugepaged$|kcompactd\d|kauditd$|kdevtmpfs$|jbd2/|irq/)")
POOL_PORTS = {3333, 4444, 5555, 7777, 14433, 14444, 45560, 45700}

TCP_LISTEN, TCP_ESTABLISHED, UDP_UNCONN = "0A", "01", "07"


# ------------------------------------------------------------------ /proc/net
def _addr(hexaddr: str) -> str:
    raw = bytes.fromhex(hexaddr)
    if len(raw) == 4:
        return str(ipaddress.IPv4Address(raw[::-1]))
    # IPv6: four 32-bit words, each in host (little-endian) order
    return str(ipaddress.IPv6Address(b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))))


def parse_proc_net(text: str) -> list:
    """Rows of /proc/net/{tcp,tcp6,udp,udp6}: (local_ip, local_port, remote_ip, remote_port, state, inode)."""
    rows = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 10:
            continue
        lip, lport = f[1].rsplit(":", 1)
        rip, rport = f[2].rsplit(":", 1)
        try:
            rows.append((_addr(lip), int(lport, 16), _addr(rip), int(rport, 16), f[3], f[9]))
        except ValueError:
            continue
    return rows


def classify_bind(ip: str) -> str:
    a = ipaddress.ip_address(ip)
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    if a.is_unspecified:
        return "all"
    if a.is_loopback:
        return "local"
    return "public" if a.is_global else "private"


def ephemeral_low(proc: str = "/proc") -> int:
    try:
        with open(os.path.join(proc, "sys/net/ipv4/ip_local_port_range"), encoding="ascii") as f:
            return int(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        return 32768


def sockets(proc: str = "/proc"):
    """listening: [(proto, port, bind, inode)], established: [(remote_ip, remote_port, inode)]"""
    listening, established = [], []
    low = ephemeral_low(proc)
    for name in ("tcp", "tcp6", "udp", "udp6"):
        try:
            with open(os.path.join(proc, "net", name), encoding="ascii") as f:
                rows = parse_proc_net(f.read())
        except OSError:
            continue
        proto = name.rstrip("6")
        for lip, lport, rip, rport, state, inode in rows:
            if proto == "tcp" and state == TCP_LISTEN:
                listening.append((proto, lport, classify_bind(lip), inode))
            elif proto == "udp" and state == UDP_UNCONN and rport == 0 and lport < low:
                listening.append((proto, lport, classify_bind(lip), inode))
            elif proto == "tcp" and state == TCP_ESTABLISHED:
                established.append((rip, rport, inode))
    return listening, established


# ------------------------------------------------------------------ processes
def _read(path: str, binary: bool = False):
    try:
        with open(path, "rb") as f:
            data = f.read(65536)
        return data if binary else data.decode("utf-8", "replace")
    except OSError:
        return None


def processes(proc: str = "/proc") -> list:
    """[{pid, comm, exe (None = kernel thread / unreadable), argv, fds: {fd: target}}]"""
    out = []
    for d in os.listdir(proc):
        if not d.isdigit():
            continue
        base = os.path.join(proc, d)
        comm = (_read(os.path.join(base, "comm")) or "").strip()
        if not comm:
            continue
        try:
            exe = os.readlink(os.path.join(base, "exe"))
        except OSError:
            exe = None
        raw = _read(os.path.join(base, "cmdline"), binary=True) or b""
        argv = [a.decode("utf-8", "replace") for a in raw.split(b"\0") if a]
        fds = {}
        try:
            for fd in os.listdir(os.path.join(base, "fd")):
                try:
                    fds[fd] = os.readlink(os.path.join(base, "fd", fd))
                except OSError:
                    pass
        except OSError:
            pass
        out.append({"pid": int(d), "comm": comm, "exe": exe, "argv": argv, "fds": fds})
    return out


def _sock(target: str):
    m = re.match(r"socket:\[(\d+)\]$", target or "")
    return m.group(1) if m else None


def suspicious(p: dict, remote_by_inode: dict) -> list:
    """Reasons this process looks compromised (empty = fine)."""
    reasons = []
    comm, exe, argv = p["comm"], p["exe"], p["argv"]
    path = (exe or "").replace(" (deleted)", "")
    names = {comm, os.path.basename(path), os.path.basename(argv[0]) if argv else ""}
    if any(n and MINERS.match(n) for n in names) or MINER_ARGS.search(" ".join(argv)):
        reasons.append("miner")
    if exe:
        if path.startswith(TMP_DIRS):
            reasons.append("deleted_exec" if exe.endswith(" (deleted)") else "tmp_exec")
        if path.startswith("/memfd:") and not path.startswith("/memfd:runc"):
            reasons.append("memfd_exec")
        a0 = argv[0] if argv else ""
        if KTHREAD.match(comm) or (a0.startswith("[") and a0.endswith("]")):
            reasons.append("fake_kernel_thread")
    if SHELLS.match(comm) or SHELLS.match(os.path.basename(path)):
        for fd in ("0", "1"):
            r = remote_by_inode.get(_sock(p["fds"].get(fd, "")))
            if r and not ipaddress.ip_address(r[0]).is_loopback:
                reasons.append("reverse_shell")
                break
    for target in p["fds"].values():
        r = remote_by_inode.get(_sock(target))
        if r and r[1] in POOL_PORTS and ipaddress.ip_address(r[0]).is_global:
            reasons.append("pool_port")
            break
    return reasons


def outdated(p: dict) -> bool:
    """Running a binary an update deleted (needs a restart), outside temporary directories."""
    exe = p["exe"] or ""
    return exe.endswith(" (deleted)") and not exe.startswith(TMP_DIRS) and not exe.startswith("/memfd:")


# ------------------------------------------------------------------ files
def watched_files(root: str = "/") -> list:
    j = lambda *p: os.path.join(root, *p)  # noqa: E731
    paths = [j("etc/passwd"), j("etc/sudoers"), j("etc/crontab"), j("etc/ld.so.preload"),
             j("root/.ssh/authorized_keys"), j("root/.ssh/authorized_keys2")]
    paths += glob.glob(j("etc/sudoers.d/*")) + glob.glob(j("etc/cron.d/*"))
    paths += glob.glob(j("var/spool/cron/*")) + glob.glob(j("var/spool/cron/crontabs/*"))
    paths += glob.glob(j("etc/systemd/system/*.service")) + glob.glob(j("etc/systemd/system/*.timer"))
    for user in passwd(_read(j("etc/passwd")) or ""):
        if user["home"] not in ("", "/") and not user["shell"].endswith(("nologin", "false")):
            home = user["home"].lstrip("/")
            paths += [j(home, ".ssh/authorized_keys"), j(home, ".ssh/authorized_keys2")]
    seen, out = set(), []
    for p in paths:
        if p not in seen and not os.path.isdir(p):
            seen.add(p)
            out.append(p)
    return out[:MAX_FILES]


def passwd(text: str) -> list:
    users = []
    for line in text.splitlines():
        f = line.split(":")
        if len(f) >= 7 and not line.startswith("#"):
            users.append({"name": f[0], "uid": f[2], "home": f[5], "shell": f[6]})
    return users


def file_hash(path: str):
    data = _read(path, binary=True)
    return None if data is None else hashlib.sha256(data).hexdigest()


def track_files(state: dict, hashes: dict, now: float, learning: bool) -> None:
    """hashes: path -> sha256 | None (absent). Counts additions, changes and removals."""
    known = state.setdefault("hashes", {})
    changes = state.setdefault("changes", {})
    for path in sorted(set(known) | set(hashes)):
        old, new = known.get(path), hashes.get(path)
        if old == new:
            continue
        if not learning:
            c = changes.setdefault(path, {"n": 0, "t": now})
            c["n"] += 1
            c["t"] = now
        if new is None:
            known.pop(path, None)
        else:
            known[path] = new


def ld_preload_entries(root: str = "/") -> int:
    text = _read(os.path.join(root, "etc/ld.so.preload")) or ""
    return sum(1 for line in text.splitlines() if line.strip() and not line.strip().startswith("#"))


# ------------------------------------------------------------------ addresses
def public_addresses() -> dict:
    """family -> number of global addresses on the network interfaces."""
    out = {"ipv4": 0, "ipv6": 0}
    try:
        r = subprocess.run(["ip", "-o", "addr", "show"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return out
    for line in r.stdout.decode("utf-8", "replace").splitlines():
        m = re.search(r"\binet6? ([0-9a-fA-F:.]+)/\d+", line)
        if not m:
            continue
        try:
            a = ipaddress.ip_address(m.group(1))
        except ValueError:
            continue
        if a.is_global:
            out["ipv4" if a.version == 4 else "ipv6"] += 1
    return out


# ------------------------------------------------------------------ collect
def collect(cfg: dict, metrics, state: dict, now: float | None = None, proc: str = "/proc", root: str = "/",
            addresses=None, firewall_run=None) -> None:
    now = now or time.time()
    learning = not state.get("initialized")

    # ports
    listening, established = sockets(proc)
    procs = processes(proc)
    owner = {}
    for p in procs:
        for target in p["fds"].values():
            ino = _sock(target)
            if ino:
                owner.setdefault(ino, p["comm"])
    ports = {}
    for proto, port, bind, inode in listening:
        ports[(proto, port, bind, owner.get(inode, ""))] = 1
    for proto, port, bind, process in sorted(ports):
        metrics.add("axioryn_listen_port", 1, "Listening socket: bind all / public / private / local.",
                    proto=proto, port=port, bind=bind, process=process)
    known = state.setdefault("listen_known", [])
    new = state.setdefault("listen_new", {"n": 0, "recent": []})
    for proto, port, bind, process in sorted(ports):
        key = "%s/%d" % (proto, port)
        if bind in ("all", "public") and key not in known:
            known.append(key)
            if not learning:
                new["n"] += 1
                new["recent"] = (new["recent"] + [{"port": key, "process": process, "t": now}])[-MAX_RECENT:]
    metrics.add("axioryn_listen_port_new_total", new["n"],
                "Ports that started listening on all / public addresses after the first run.", "counter")
    for r in new["recent"]:
        metrics.add("axioryn_listen_port_new_timestamp_seconds", r["t"], "Recently new listening ports.",
                    port=r["port"], process=r["process"])
    if cfg.get("firewall", True):
        exposed = sorted({(proto, port) for proto, port, bind, _ in ports if bind in ("all", "public")})
        try:
            firewall.collect(metrics, exposed, **({"run": firewall_run} if firewall_run else {}))
        except Exception:  # noqa: BLE001 - a firewall we cannot parse must not stop the other checks
            traceback.print_exc()
    addrs = addresses if addresses is not None else public_addresses()
    for family, n in sorted(addrs.items()):
        metrics.add("axioryn_host_public_address", n, "Global (internet) addresses on the network interfaces.",
                    family=family)

    # processes
    remote_by_inode = {inode: (rip, rport) for rip, rport, inode in established}
    found, old = {}, {}
    for p in procs:
        for reason in suspicious(p, remote_by_inode):
            key = (reason, p["comm"], (p["exe"] or "")[:120])
            found[key] = found.get(key, 0) + 1
        if outdated(p):
            old[p["comm"]] = old.get(p["comm"], 0) + 1
    for (reason, process, exe), n in sorted(found.items()):
        metrics.add("axioryn_suspicious_process", n, "Processes showing a sign of compromise, by reason.",
                    reason=reason, process=process, exe=exe)
    metrics.add("axioryn_suspicious_processes", sum(found.values()), "Processes showing a sign of compromise.")
    for process, n in sorted(old.items()):
        metrics.add("axioryn_processes_outdated_binary", n, "Processes running a binary an update replaced.",
                    process=process)
    metrics.add("axioryn_processes", len(procs), "Processes seen.")

    # files
    files = state.setdefault("files", {})
    hashes = {"/" + os.path.relpath(p, root).replace(os.sep, "/"): file_hash(p) for p in watched_files(root)}
    hashes = {k: v for k, v in hashes.items() if v is not None}
    track_files(files, hashes, now, learning)
    for path, c in sorted(files.get("changes", {}).items()):
        metrics.add("axioryn_security_file_changes_total", c["n"], "Changes of a security-relevant file.", "counter",
                    path=path)
        metrics.add("axioryn_security_file_last_change_timestamp_seconds", c["t"],
                    "Last change of a security-relevant file.", path=path)
    metrics.add("axioryn_security_files_watched", len(hashes), "Security-relevant files watched.")
    users = passwd(_read(os.path.join(root, "etc/passwd")) or "")
    uid0 = [u["name"] for u in users if u["uid"] == "0"]
    metrics.add("axioryn_uid0_accounts", len(uid0), "Accounts with uid 0 (root is one).")
    for name in uid0:
        if name != "root":
            metrics.add("axioryn_uid0_account", 1, "Accounts other than root with uid 0.", user=name)
    metrics.add("axioryn_ld_preload_entries", ld_preload_entries(root), "Libraries in /etc/ld.so.preload.")
    state["initialized"] = True
