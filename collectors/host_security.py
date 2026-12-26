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
               pool_port          connected to a common mining-pool port on the internet (yellow only;
                                  the label "remote" is the address). Not for the chain node: the
                                  process listening on the chain RPC port (farsight.json chain.urls)
                                  talks to peers on any port.
             and, separately, services still running a binary that an update replaced.
  app shell  inside a container, an app runtime (node, python, java, php, ruby, nginx ...) running a
             shell or a download / network tool (sh, bash, curl, wget, nc ...) as its child: what a
             web app does when an attacker gets it to run commands. Seen at each run (every minute),
             so a command that ends within the minute can be missed; each one seen is counted once,
             the last ones are listed with their command line (secrets masked).
  firewall   the host's own firewall (iptables / nftables, also ufw, firewalld, Docker): for each port
             listening on all / public addresses, whether a new connection from the internet is let
             in (open), only from some sources (limited) or not (blocked); see firewall.py.
  files      SHA-256 of authorized_keys, sudoers, cron, systemd units, ld.so.preload, passwd;
             the first run learns, later changes are counted per file. Contents never leave.
  connections  who is connected to whom (service map), from the same process scan; see connections.py.
  dns        which DNS servers the host and Docker ask (resolv.conf, systemd-resolved, daemon.json):
             whether it is AWS's VPC resolver, whose answers cannot be forged from outside AWS.

Config (farsight.json -> "security"): {"enabled": true, "firewall": true, "connections": true}
"""

from __future__ import annotations

import glob
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import time
import traceback

import connections
from processes import app_of, is_interpreter
import firewall
from masking import mask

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
MAX_POOL_SERIES = 20  # pool_port series (one per program and remote) in one run# app shell: the child, and the parents that are an app (a shell, init or the container runtime
# starting one is how containers normally work: entrypoint scripts, docker exec, health checks)
SPAWNED = re.compile(r"^(?:sh|bash|dash|ash|zsh|ksh|busybox|nc|ncat|netcat|socat|curl|wget|telnet)$")
APP_RUNTIMES = re.compile(r"^(?:node|nodejs|python[\d.]*|java|php|php-fpm[\d.]*|php-cgi|ruby|perl|gunicorn|uwsgi|uvicorn|"
                          r"puma|unicorn|nginx|httpd|apache2|dotnet|beam\.smp|deno|bun|tomcat|catalina)$")
CONTAINER_ID = re.compile(r"(?:docker[-/]|cri-containerd-|crio-|libpod-)([0-9a-f]{64})")
MAX_SEEN = 500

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
        ppid, start = _stat(_read(os.path.join(base, "stat")) or "")
        cgroup = _read(os.path.join(base, "cgroup")) or ""
        m = CONTAINER_ID.search(cgroup)
        try:
            netns = os.readlink(os.path.join(base, "ns", "net"))
        except OSError:
            netns = ""
        # the app's name from its process manager (pm2, supervisor, systemd): interpreters only
        app = app_of(_read(os.path.join(base, "environ"), binary=True) or b"", cgroup) if is_interpreter(exe) else ""
        out.append({"pid": int(d), "comm": comm, "exe": exe, "argv": argv, "fds": fds, "app": app,
                    "ppid": ppid, "start": start, "container": m.group(1)[:12] if m else "", "netns": netns})
    return out


def _stat(text: str):
    """(parent pid, start time in clock ticks) from /proc/<pid>/stat; the name in () may hold spaces."""
    rest = text.rsplit(")", 1)[-1].split()
    try:
        return int(rest[1]), int(rest[19])
    except (IndexError, ValueError):
        return 0, 0


def app_shell(p: dict, parent) -> bool:
    """A shell or network tool an app process started inside a container."""
    if not p.get("container") or not parent or parent.get("container") != p["container"]:
        return False
    names = {p["comm"], os.path.basename((p["exe"] or "").replace(" (deleted)", ""))}
    if not any(n and SPAWNED.match(n) for n in names):
        return False
    pnames = {parent["comm"], os.path.basename((parent["exe"] or "").replace(" (deleted)", ""))}
    return any(n and APP_RUNTIMES.match(n) for n in pnames)


def _sock(target: str):
    m = re.match(r"socket:\[(\d+)\]$", target or "")
    return m.group(1) if m else None


def pool_remote(p: dict, remote_by_inode: dict) -> str:
    """'ip:port' of a connection from this process to a mining-pool port on the internet ('' = none).
    The lowest one when there are several, so the label does not flap between runs."""
    found = []
    for target in p["fds"].values():
        r = remote_by_inode.get(_sock(target))
        if r and r[1] in POOL_PORTS and ipaddress.ip_address(r[0]).is_global:
            found.append("[%s]:%d" % r if ":" in r[0] else "%s:%d" % r)
    return min(found) if found else ""


def chain_node_inodes(listening: list, rpc_ports) -> set:
    """Inodes of the TCP sockets listening on the chain node's RPC port."""
    return {inode for proto, port, _bind, inode in listening if proto == "tcp" and port in rpc_ports}


def is_chain_node(p: dict, node_inodes: set) -> bool:
    """The process owns the listening socket of the chain RPC port farsight is configured to read."""
    return bool(node_inodes) and any(_sock(t) in node_inodes for t in p["fds"].values())


def rpc_ports(cfg: dict) -> set:
    """Ports of the chain RPC URLs (farsight.json -> chain.urls), as chain_rpc reads them."""
    ports = set()
    for url in cfg.get("chain_urls") or ():
        m = re.match(r"^\w+://[^/:]+:(\d+)", str(url))
        if m:
            ports.add(int(m.group(1)))
    return ports


def suspicious(p: dict, remote_by_inode: dict, node: bool = False) -> list:
    """Reasons this process looks compromised (empty = fine).

    node: the process is the chain node; its peer-to-peer connections go to arbitrary ports, so a
    connection to a pool port is not a sign for it (every other reason still counts)."""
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
    if not node and pool_remote(p, remote_by_inode):
        reasons.append("pool_port")
    return reasons


def track_app_shells(state: dict, procs: list, now: float) -> None:
    """Count each app shell once (pid + start time); the first run only learns what is already there
    (also on servers where the other checks learned long ago)."""
    learning = "app_shell" not in state
    st = state.setdefault("app_shell", {"n": 0, "recent": [], "seen": []})
    by_pid = {p["pid"]: p for p in procs}
    seen = set(st["seen"])
    for p in procs:
        if not app_shell(p, by_pid.get(p.get("ppid"))):
            continue
        key = "%d:%d" % (p["pid"], p.get("start", 0))
        if key in seen:
            continue
        seen.add(key)
        st["seen"] = (st["seen"] + [key])[-MAX_SEEN:]
        if learning:
            continue
        st["n"] += 1
        parent = by_pid[p["ppid"]]
        st["recent"] = (st["recent"] + [{
            "t": now, "container": p["container"], "process": p["comm"], "parent": parent["comm"],
            "cmd": mask(" ".join(p["argv"]))[:200],
        }])[-MAX_RECENT:]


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


OWN_UNIT = re.compile(r"^/etc/systemd/system/(?:kernelis-[^/]+\.(?:service|timer)|kernelis\.slice|node_exporter\.service)$")
OWN_SETTLE = 600  # an install writes its units first and their list last: wait this long for the list
OWN_REMOVED = 7200  # an agent unit gone within this long after an install wrote the list: the install removed it


def own_files(path: str):
    """The systemd files the last install wrote (install.sh: sha256sum output), and when: ({path: sha256}, mtime)."""
    out = {}
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) == 2 and len(parts[0]) == 64:
                    out["/etc/systemd/system/" + parts[1].lstrip("*")] = parts[0]
        return out, os.path.getmtime(path)
    except OSError:
        return {}, 0.0


def track_files(state: dict, hashes: dict, now: float, learning: bool, own: dict | None = None,
                own_at: float = 0.0, mtimes: dict | None = None) -> None:
    """hashes: path -> sha256 | None (absent). Counts additions, changes and removals. A change of one of
    the agent's own units to what the last install wrote (`own`, written at `own_at`) is the agent updating
    itself: kept apart in "own_changes", not reported as a change."""
    known = state.setdefault("hashes", {})
    changes = state.setdefault("changes", {})
    own_changes = state.setdefault("own_changes", {})
    own, mtimes = own or {}, mtimes or {}
    for path in sorted(set(known) | set(hashes)):
        old, new = known.get(path), hashes.get(path)
        if old == new:
            continue
        mine = False
        if not learning and OWN_UNIT.match(path):
            if new is not None and own.get(path) == new:
                mine = True
            elif new is None and path not in own and 0 <= now - own_at < OWN_REMOVED:
                mine = True
            elif new is not None and mtimes.get(path, 0) > own_at and now - mtimes.get(path, 0) < OWN_SETTLE:
                continue  # an install is writing it now; its list comes at the end: decide next run
        if not learning:
            c = (own_changes if mine else changes).setdefault(path, {"n": 0, "t": now})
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


# ------------------------------------------------------------------ DNS
AWS_DNS = {"169.254.169.253", "fd00:ec2::253"}
AWS_SEARCH = re.compile(r"(^|\s)(\S+\.compute\.internal|ec2\.internal)(\s|$)")


def _resolv(text: str):
    servers, search = [], ""
    for line in text.splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            servers.append(parts[1])
        elif parts and parts[0] in ("search", "domain"):
            search += " " + " ".join(parts[1:])
    return servers, search


def dns_resolvers(root: str = "/") -> list:
    """[(server, kind)]: the DNS servers this host's programs ask, and Docker containers too.

    kind: aws_vpc  the resolver AWS runs in the VPC (169.254.169.253, or the VPC's .2 address that
                   AWS's DHCP gives, seen by its *.compute.internal search domain): answers cannot
                   be forged from outside AWS;
          local    a resolver on this host whose upstream is not known (dnsmasq, unbound ...);
          private / public  another server.
    systemd-resolved's stub (127.0.0.53) is followed to the servers it forwards to.
    """
    text = _read(os.path.join(root, "etc/resolv.conf")) or ""
    servers, search = _resolv(text)
    if servers and all(s.startswith("127.0.0.5") for s in servers):
        up, up_search = _resolv(_read(os.path.join(root, "run/systemd/resolve/resolv.conf")) or "")
        if up:
            servers, search = up, up_search or search
    # Docker: a "dns" list in daemon.json replaces the host's servers in every container
    try:
        dns = json.loads(_read(os.path.join(root, "etc/docker/daemon.json")) or "{}").get("dns") or []
    except (ValueError, AttributeError):
        dns = []
    out = []
    for s in list(servers) + [str(d) for d in dns if isinstance(d, str)]:
        try:
            a = ipaddress.ip_address(s.split("%", 1)[0])
        except ValueError:
            continue
        if str(a) in AWS_DNS or (a.version == 4 and a.is_private and s.endswith(".2") and AWS_SEARCH.search(search)):
            kind = "aws_vpc"
        elif a.is_loopback:
            kind = "local"
        elif a.is_private:
            kind = "private"
        else:
            kind = "public"
        if (str(a), kind) not in out:
            out.append((str(a), kind))
    return out[:10]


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
    node_inodes = chain_node_inodes(listening, rpc_ports(cfg))
    found, old = {}, {}
    for p in procs:
        for reason in suspicious(p, remote_by_inode, is_chain_node(p, node_inodes)):
            remote = pool_remote(p, remote_by_inode) if reason == "pool_port" else ""
            key = (reason, p["comm"], (p["exe"] or "")[:120], remote)
            found[key] = found.get(key, 0) + 1
        if outdated(p):
            old[p["comm"]] = old.get(p["comm"], 0) + 1
    pools = 0
    for (reason, process, exe, remote), n in sorted(found.items()):
        labels = {"reason": reason, "process": process, "exe": exe}
        if remote:  # pool_port only; the series per run are capped
            pools += 1
            if pools > MAX_POOL_SERIES:
                continue
            labels["remote"] = remote
        metrics.add("axioryn_suspicious_process", n, "Processes showing a sign of compromise, by reason.", **labels)
    metrics.add("axioryn_suspicious_processes", sum(found.values()), "Processes showing a sign of compromise.")
    track_app_shells(state, procs, now)
    shells = state.get("app_shell", {})
    metrics.add("axioryn_app_shell_spawned_total", shells.get("n", 0),
                "Shells / network tools an app started inside a container (counted once each).", "counter")
    # the newest of the same command in the same container: a second line with the same labels is a duplicate
    newest = {(r["container"], r["process"], r["parent"], r["cmd"]): r["t"] for r in shells.get("recent", [])}
    for (container, process, parent, cmd), t in newest.items():
        metrics.add("axioryn_app_shell_timestamp_seconds", t, "Recent shells / network tools started by an app in a container.",
                    container=container, process=process, parent=parent, cmd=cmd)
    for process, n in sorted(old.items()):
        metrics.add("axioryn_processes_outdated_binary", n, "Processes running a binary an update replaced.",
                    process=process)
    metrics.add("axioryn_processes", len(procs), "Processes seen.")
    if cfg.get("connections", True):
        try:
            connections.collect(metrics, procs, parse_proc_net, proc, state=state.setdefault("connections", {}),
                                watch_file=cfg.get("connwatch_file", connections.WATCH_FILE) if proc == "/proc" else None, now=now)
        except Exception:  # noqa: BLE001 - the service map must not stop the security checks
            traceback.print_exc()

    # files
    files = state.setdefault("files", {})
    hashes = {"/" + os.path.relpath(p, root).replace(os.sep, "/"): file_hash(p) for p in watched_files(root)}
    hashes = {k: v for k, v in hashes.items() if v is not None}
    own, own_at = own_files(os.path.join(cfg.get("state_dir", "/var/lib/kernelis/state"), "own-files.sha256"))
    mtimes = {}
    for k in hashes:
        if OWN_UNIT.match(k):
            try:
                mtimes[k] = os.path.getmtime(os.path.join(root, k.lstrip("/")))
            except OSError:
                pass
    track_files(files, hashes, now, learning, own, own_at, mtimes)
    for path, c in sorted(files.get("changes", {}).items()):
        metrics.add("axioryn_security_file_changes_total", c["n"], "Changes of a security-relevant file.", "counter",
                    path=path)
        metrics.add("axioryn_security_file_last_change_timestamp_seconds", c["t"],
                    "Last change of a security-relevant file.", path=path)
    for path, c in sorted(files.get("own_changes", {}).items()):
        metrics.add("axioryn_security_file_own_update_timestamp_seconds", c["t"],
                    "Last time axioryn's own update rewrote one of its systemd files (not reported as a change).", path=path)
    metrics.add("axioryn_security_files_watched", len(hashes), "Security-relevant files watched.")
    users = passwd(_read(os.path.join(root, "etc/passwd")) or "")
    uid0 = [u["name"] for u in users if u["uid"] == "0"]
    metrics.add("axioryn_uid0_accounts", len(uid0), "Accounts with uid 0 (root is one).")
    for name in uid0:
        if name != "root":
            metrics.add("axioryn_uid0_account", 1, "Accounts other than root with uid 0.", user=name)
    metrics.add("axioryn_ld_preload_entries", ld_preload_entries(root), "Libraries in /etc/ld.so.preload.")
    for server, kind in dns_resolvers(root):
        metrics.add("axioryn_dns_resolver", 1, "DNS servers the host (and Docker) ask: aws_vpc / local / private / public.",
                    server=server, kind=kind)
    state["initialized"] = True
