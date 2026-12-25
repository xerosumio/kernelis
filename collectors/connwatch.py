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

Names of the public addresses the server calls ("cluster0.abcde.mongodb.net", not only its address):
from the DNS answers that arrive on this host (its own lookups and its containers'). A packet socket
with a kernel filter hands over UDP packets from port 53 and nothing else; of an answer, the name
asked for and its addresses are read. A name is written to the file, and sent, only when the server
has a connection to one of its addresses; the others stay in memory and are forgotten after an hour.
Not seen: lookups over TLS or HTTPS (DoT, DoH) and over TCP, answers a program or resolver had kept,
and connections opened before this service first ran (named when they are opened again).

  connwatch.py --out /var/lib/kernelis/state/connwatch.json [--every 2]
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import socket
import struct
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

NAME_KEEP = 3600  # seconds a name is remembered without a connection to its address
NAMES_PER_IP = 3  # one address can serve many names (a CDN)
MAX_NAME_IPS = 5_000
TABLE_MAX = 4_000_000  # about 27,000 connections
MAX_DNS = 300  # answers read per tick at most; the rest waits in the socket's buffer or is dropped there
HOSTNAME = re.compile(r"[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+")
ETH_P_ALL, SO_ATTACH_FILTER = 0x0003, 26
# classic BPF over the packet from its IP header on: UDP from port 53, IPv4 (not a later fragment) or IPv6
DNS_FILTER = [
    (0x30, 0, 0, 0),        #  0 A = byte 0
    (0x54, 0, 0, 0xF0),     #  1 A &= 0xf0 (the IP version)
    (0x15, 0, 7, 0x40),     #  2 IPv4? else 10
    (0x30, 0, 0, 9),        #  3 A = protocol
    (0x15, 0, 10, 17),      #  4 UDP? else drop
    (0x28, 0, 0, 6),        #  5 A = flags and fragment offset
    (0x45, 8, 0, 0x1FFF),   #  6 a later fragment: drop
    (0xB1, 0, 0, 0),        #  7 X = length of the IP header
    (0x48, 0, 0, 0),        #  8 A = source port
    (0x05, 0, 0, 4),        #  9 go to 14
    (0x15, 0, 4, 0x60),     # 10 IPv6? else drop
    (0x30, 0, 0, 6),        # 11 A = next header
    (0x15, 0, 2, 17),       # 12 UDP? else drop
    (0x28, 0, 0, 40),       # 13 A = source port
    (0x15, 1, 0, 53),       # 14 port 53: take it
    (0x06, 0, 0, 0),        # 15 drop
    (0x06, 0, 0, 65535),    # 16 take
]


def _read(path: str, binary: bool = False):
    try:
        with open(path, "rb") as f:
            data = f.read(65536)
        return data if binary else data.decode("utf-8", "replace")
    except OSError:
        return None


def _read_all(path: str) -> str:
    """A whole connection table (`_read` stops at 64 KB), at most TABLE_MAX of it."""
    try:
        with open(path, encoding="ascii", errors="replace") as f:
            return f.read(TABLE_MAX)
    except OSError:
        return ""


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


def dns_socket():
    """A packet socket that gets the DNS answers seen on any interface, or None where that is not possible."""
    s = None
    try:
        # not bound: it hears every interface (Python's bind wants the name of one)
        s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_ALL))
        code = b"".join(struct.pack("HBBI", *i) for i in DNS_FILTER)
        buf = ctypes.create_string_buffer(code, len(code))
        s.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, struct.pack("HP", len(DNS_FILTER), ctypes.addressof(buf)))
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        s.setblocking(False)
        for _ in range(10_000):  # what arrived before the filter was on
            try:
                s.recv(1)
            except BlockingIOError:
                break
        return s
    except Exception as e:  # noqa: BLE001 - without names the rest goes on as before
        if s is not None:
            s.close()
        print("connwatch: no names from DNS answers: %s" % e, file=sys.stderr)
        return None


def udp_payload(pkt: bytes) -> bytes:
    """What a UDP packet carries, from its IP header on."""
    return pkt[((pkt[0] & 0x0F) * 4 if pkt[0] >> 4 == 4 else 40) + 8:] if pkt else b""


def _dns_name(msg: bytes, at: int) -> tuple:
    """(name, where the next field starts); a name may end in a pointer to an earlier one."""
    parts, end, jumps = [], None, 0
    while True:
        n = msg[at]
        if n >= 0xC0:
            end = at + 2 if end is None else end
            at = (n & 0x3F) << 8 | msg[at + 1]
            jumps += 1
            if jumps > 10:
                raise ValueError("pointer loop")
        elif n == 0:
            return ".".join(parts), at + 1 if end is None else end
        elif n > 63 or len(parts) > 127:
            raise ValueError("not a name")
        else:
            parts.append(msg[at + 1:at + 1 + n].decode("ascii"))
            at += 1 + n


def dns_answer(msg: bytes) -> tuple:
    """(name asked for, its addresses) of a DNS answer to an A / AAAA question; ("", []) for anything else.
    The addresses at the end of a chain of aliases (CNAME) are the name's too."""
    ips: list = []
    name = ""
    try:
        _id, flags, questions, answers = struct.unpack_from("!4H", msg)
        if not flags & 0x8000 or flags & 0x000F or questions != 1 or not answers:
            return "", []
        asked, at = _dns_name(msg, 12)
        kind, _class = struct.unpack_from("!2H", msg, at)
        asked = asked.lower()
        if kind not in (1, 28) or len(asked) > 253 or not HOSTNAME.fullmatch(asked):
            return "", []
        name = asked
        at += 4
        for _ in range(min(answers, 64)):
            _owner, at = _dns_name(msg, at)
            rtype, _class, _ttl, size = struct.unpack_from("!2HIH", msg, at)
            data = msg[at + 10:at + 10 + size]
            at += 10 + size
            if rtype == 1 and len(data) == 4:
                ips.append(socket.inet_ntop(socket.AF_INET, data))
            elif rtype == 28 and len(data) == 16:
                ips.append(socket.inet_ntop(socket.AF_INET6, data))
    except (struct.error, IndexError, ValueError):
        pass  # cut off or not DNS: what was read so far
    return (name, ips) if ips else ("", [])


def public(ip: str) -> bool:
    a = connections._ip(ip)
    return a is not None and not (connections._internal(a) or a.is_loopback or a.is_unspecified or a.is_multicast)


def called(text: str) -> set:
    """The remote addresses (raw hex) of a table's outbound connections, open or closed in the last minute."""
    rows, listen = [], set()
    for line in text.splitlines()[1:]:
        f = line.split(None, 4)
        if len(f) < 5:
            continue
        if f[3] == "0A":
            listen.add(f[1].rsplit(":", 1)[1])
        elif f[3] == "01" or f[3] in connections.TCP_CLOSED:
            rows.append((f[1].rsplit(":", 1)[1], f[2].rsplit(":", 1)[0]))
    return {remote for port, remote in rows if port not in listen}


class Names:
    """Which names the public addresses this server calls were looked up by."""

    def __init__(self, sock=None):
        self.sock = sock
        self.heard: dict = {}  # address -> {name: last answer}
        self.linked: dict = {}  # address -> last seen connected

    def load(self, path: str) -> None:
        """What the previous run wrote: connections that stay open across a restart keep their name."""
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            for ip, names in (data.get("names") or {}).items():
                self.heard[ip] = {str(n): float(t) for n, t in names.items()}
                self.linked[ip] = float(data["t"])
        except (OSError, ValueError, KeyError, AttributeError, TypeError):
            pass

    def drain(self, now: float) -> None:
        """Read the answers that arrived since the last tick."""
        for _ in range(MAX_DNS if self.sock else 0):
            try:
                pkt = self.sock.recv(4096)
            except OSError:  # nothing more (or an interface went down)
                return
            self.hear(*dns_answer(udp_payload(pkt)), now)

    def hear(self, name: str, ips: list, now: float) -> None:
        for ip in ips:
            if not public(ip):
                continue
            names = self.heard.setdefault(ip, {})
            if name not in names and len(names) >= NAMES_PER_IP:
                # the names it has stay while they are looked up, so the ones shown do not change all the time
                oldest = min(names, key=names.get)
                if now - names[oldest] <= NAME_KEEP:
                    continue
                del names[oldest]
            names[name] = now

    def link(self, nss: dict, proc: str, now: float) -> None:
        """Note which addresses are called now, and forget the names of those not called for NAME_KEEP."""
        for info in nss.values():
            for table in ("tcp", "tcp6"):
                for remote in called(_read_all(os.path.join(proc, str(info["pid"]), "net", table))):
                    ip = endpoint(remote + ":0")[0]
                    if ip in self.heard:
                        self.linked[ip] = now
        last = {ip: max(self.linked.get(ip, 0), max(names.values(), default=0)) for ip, names in self.heard.items()}
        keep = sorted((ip for ip in last if now - last[ip] <= NAME_KEEP), key=lambda ip: (ip not in self.linked, -last[ip]))[:MAX_NAME_IPS]
        self.heard = {ip: self.heard[ip] for ip in keep}
        self.linked = {ip: t for ip, t in self.linked.items() if ip in self.heard and now - t <= NAME_KEEP}

    def known(self) -> dict:
        """Only the addresses this server has called: what is written to the file."""
        return {ip: self.heard[ip] for ip in self.linked if ip in self.heard}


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


def write(path: str, known: dict, now: float, names: dict | None = None) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"t": now, "conns": known, **({"names": names} if names else {})}, f, separators=(",", ":"))
    os.replace(tmp, path)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="/var/lib/kernelis/state/connwatch.json")
    ap.add_argument("--every", type=float, default=EVERY)
    args = ap.parse_args(argv)
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    w = Watch()
    names = Names(dns_socket())
    names.load(args.out)
    wrote = 0.0
    while True:
        mono = time.monotonic()
        try:
            w.tick(time.time(), mono)
            due = mono - wrote >= WRITE_EVERY
            known = {}
            try:
                names.drain(time.time())
                if due:
                    names.link(w.nss, w.proc, time.time())
                    known = names.known()
            except Exception as e:  # noqa: BLE001 - the connections' processes do not depend on the names
                print("connwatch: names: %s" % e, file=sys.stderr)
            if due:
                write(args.out, w.known, time.time(), known)
                wrote = mono
        except Exception as e:  # noqa: BLE001 - keep watching; systemd restarts it if it dies anyway
            print("connwatch: %s" % e, file=sys.stderr)
        time.sleep(max(0.2, args.every - (time.monotonic() - mono)))


if __name__ == "__main__":
    sys.exit(main())
