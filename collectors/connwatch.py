"""connwatch: which process opened each outbound TCP connection, seen every few seconds.

The minute collector (connections.py, through host_security) reads the connection tables once a
minute. A connection that has closed by then (TIME_WAIT ...) no longer names its process, and a short
program (apt, curl, a cron job) has exited: the service map showed "unknown process". This small
service (kernelis-connwatch.service) reads the same tables every EVERY seconds and, for an outbound
connection it has not seen, finds the process that holds the socket while it is still open. It
writes {connection: [process, container, last seen]} to a JSON file, kept KEEP seconds; the minute
collector names closed connections from it by their exact addresses and ports.

Cheap on purpose: the tables are filtered on the raw hex text (no parsing of rows that are not
open outbound connections), and the processes' sockets are only scanned when a connection goes to
a peer not seen in the last KEEP seconds (a proxy's upstream connections, new every request, go to
the same peers and are named from those). Runs inside kernelis.slice with its own CPU and
memory limit.

  connwatch.py --out /var/lib/kernelis/state/connwatch.json [--every 2]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import connections  # noqa: E402
from host_security import CONTAINER_ID, _addr  # noqa: E402
from processes import app_of, is_interpreter  # noqa: E402

EVERY = 2.0
KEEP = 180  # seconds a connection is remembered (TIME_WAIT is 60 s; the minute collector runs every 60 s)
WRITE_EVERY = 5.0
NS_EVERY = 30.0
MAX_KNOWN = 20_000
SCAN_BUDGET = 0.5  # seconds of socket scanning per tick at most
SOCKET = re.compile(r"socket:\[(\d+)\]$")


def _read(path: str, binary: bool = False):
    try:
        with open(path, "rb") as f:
            data = f.read(65536)
        return data if binary else data.decode("utf-8", "replace")
    except OSError:
        return None


def namespaces(proc: str = "/proc") -> dict:
    """netns -> {"pid", "container"}, like connections.namespaces, from a light pass over /proc."""
    procs = []
    for d in os.listdir(proc):
        if not d.isdigit():
            continue
        try:
            ns = os.readlink(os.path.join(proc, d, "ns", "net"))
        except OSError:
            continue
        m = CONTAINER_ID.search(_read(os.path.join(proc, d, "cgroup")) or "")
        procs.append({"pid": int(d), "netns": ns, "container": m.group(1)[:12] if m else ""})
    return connections.namespaces(procs)


def open_outbound(text: str) -> list:
    """(local, remote, inode) as raw hex "addr:port" of the open connections in a tcp / tcp6 table
    whose local port is not a listening one (this side is the client)."""
    rows, listen = [], set()
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 10:
            continue
        if f[3] == "0A":
            listen.add(f[1].rsplit(":", 1)[1])
        elif f[3] == "01" and f[9] != "0":
            rows.append((f[1], f[2], f[9]))
    return [r for r in rows if r[0].rsplit(":", 1)[1] not in listen]


def endpoint(hexaddr: str) -> tuple:
    """"0100007F:1F90" -> ("127.0.0.1", 8080); an IPv4-mapped IPv6 address as plain IPv4."""
    a, p = hexaddr.rsplit(":", 1)
    ip = connections._ip(_addr(a))
    return str(ip), int(p, 16)


def key(ns: str, local: str, remote: str) -> str:
    """The connection's key, the same as connections.seen_key gives for a parsed row."""
    lip, lport = endpoint(local)
    rip, rport = endpoint(remote)
    return connections.seen_key(ns, lip, lport, rip, rport)


def process(pid: str, proc: str = "/proc"):
    """(name, container) of a process, named like the minute collector names it."""
    base = os.path.join(proc, pid)
    comm = (_read(os.path.join(base, "comm")) or "").strip()
    if not comm:
        return None
    try:
        exe = os.readlink(os.path.join(base, "exe"))
    except OSError:
        exe = None
    raw = _read(os.path.join(base, "cmdline"), binary=True) or b""
    argv = [a.decode("utf-8", "replace") for a in raw.split(b"\0") if a]
    cgroup = _read(os.path.join(base, "cgroup")) or ""
    m = CONTAINER_ID.search(cgroup)
    app = app_of(_read(os.path.join(base, "environ"), binary=True) or b"", cgroup) if is_interpreter(exe) else ""
    p = {"pid": int(pid), "comm": comm, "exe": exe, "argv": argv, "app": app}
    return connections.name(p), (m.group(1)[:12] if m else "")


def owners(inodes: set, proc: str = "/proc", now=time.monotonic) -> dict:
    """inode -> (name, container) for the sockets asked for, by scanning the processes' fds."""
    found: dict = {}
    start = now()
    for d in os.listdir(proc):
        if not inodes or now() - start > SCAN_BUDGET:
            break
        if not d.isdigit():
            continue
        fd_dir = os.path.join(proc, d, "fd")
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        mine = []
        for fd in fds:
            try:
                m = SOCKET.match(os.readlink(os.path.join(fd_dir, fd)))
            except OSError:
                continue
            if m and m.group(1) in inodes:
                mine.append(m.group(1))
        if mine:
            who = process(d, proc)
            if who:
                for ino in mine:
                    found[ino] = who
                    inodes.discard(ino)
    return found


class Watch:
    def __init__(self, proc: str = "/proc"):
        self.proc = proc
        self.nss: dict = {}
        self.ns_at = -1e9
        self.known: dict = {}  # key -> [name, container, last seen (wall clock)]
        self.by_inode: dict = {}  # inode -> key (connections open at the last tick)
        self.peers: dict = {}  # (ns, remote hex) -> (name, container, last seen)
        self.missed: dict = {}  # inode -> when its owner could not be found (not asked again for KEEP)

    def tick(self, now: float, mono: float) -> None:
        if mono - self.ns_at >= NS_EVERY:
            self.nss, self.ns_at = namespaces(self.proc), mono
        new: dict = {}  # inode -> (ns, local, remote)
        inodes_now: dict = {}
        for ns, info in self.nss.items():
            for name in ("tcp", "tcp6"):
                text = _read(os.path.join(self.proc, str(info["pid"]), "net", name))
                if not text:
                    continue
                for local, remote, ino in open_outbound(text):
                    k = self.by_inode.get(ino)
                    if k is not None and k in self.known:
                        self.known[k][2] = now
                        inodes_now[ino] = k
                        p = self.peers.get((ns, remote))
                        if p:
                            self.peers[(ns, remote)] = (p[0], p[1], now)
                    else:
                        new[ino] = (ns, local, remote)
        if new:
            # a peer named in the last KEEP seconds: the same process (a proxy's new upstream connection)
            ask = {ino for ino, (ns, _l, remote) in new.items() if (ns, remote) not in self.peers and ino not in self.missed}
            found = owners(set(ask), self.proc) if ask else {}
            for ino in ask - found.keys():
                self.missed[ino] = now
            for ino, (ns, local, remote) in new.items():
                who = found.get(ino)
                if who is None:
                    p = self.peers.get((ns, remote))
                    who = (p[0], p[1]) if p else None
                if who is None:
                    continue  # gone before it was found: the minute collector guesses as before
                try:
                    k = key(ns, local, remote)
                except ValueError:
                    continue
                self.known[k] = [who[0], who[1] or self.nss.get(ns, {}).get("container", ""), now]
                self.peers[(ns, remote)] = (who[0], who[1], now)
                inodes_now[ino] = k
        self.by_inode = inodes_now
        self.prune(now)

    def prune(self, now: float) -> None:
        self.known = {k: v for k, v in self.known.items() if now - v[2] <= KEEP}
        self.peers = {k: v for k, v in self.peers.items() if now - v[2] <= KEEP}
        self.missed = {k: t for k, t in self.missed.items() if now - t <= KEEP}
        if len(self.known) > MAX_KNOWN:
            self.known = dict(sorted(self.known.items(), key=lambda kv: -kv[1][2])[:MAX_KNOWN])


def write(path: str, known: dict, now: float) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"t": now, "conns": known}, f, separators=(",", ":"))
    os.replace(tmp, path)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="/var/lib/kernelis/state/connwatch.json")
    ap.add_argument("--every", type=float, default=EVERY)
    args = ap.parse_args(argv)
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    w = Watch()
    wrote = 0.0
    while True:
        mono = time.monotonic()
        try:
            w.tick(time.time(), mono)
            if mono - wrote >= WRITE_EVERY:
                write(args.out, w.known, time.time())
                wrote = mono
        except Exception as e:  # noqa: BLE001 - keep watching; systemd restarts it if it dies anyway
            print("connwatch: %s" % e, file=sys.stderr)
        time.sleep(max(0.2, args.every - (time.monotonic() - mono)))


if __name__ == "__main__":
    sys.exit(main())
