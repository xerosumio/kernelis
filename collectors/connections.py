"""connections: who talks to whom, for the service map. Called by host_security every minute.

From the TCP connection tables (/proc/<pid>/net/tcp, tcp6) of the host and of every container
(each container has its own network namespace, so each table is read once, through one of its
processes), and the socket -> process map host_security already builds. Only who is connected to
which address and port, counted; and the names the public addresses were looked up by, which
connwatch.py reads from the DNS answers. Nothing else of the traffic is read.

Which address is whose on this host is read from the sockets and from the addresses each network
namespace has (/proc/<pid>/net/fib_trie, if_inet6): a connection its other side has already forgotten
still names the container, not a bare Docker address (a proxy has one in every network it serves).

Counted: connections open now (ESTABLISHED) and those closed within about the last minute (still
in TIME_WAIT / closing on one side), so short ones (a proxy that opens one connection per request)
are seen too. Each is one of:
  outbound  this side is the client (its local port is not one it listens on): edge
            process/container -> peer address:port. A peer on this same host (loopback, a
            container's address, another of the host's addresses) is named here: its process and
            container. Of the public peers every container and every program of the host keeps a
            few of its own, then the busiest are kept (public_rest); the others become "internet".
            A closed connection has no process any more: it is named from the connections seen
            open before, by its exact addresses and ports (the previous runs, and connwatch.py,
            which looks every few seconds and so also names short programs: apt, curl ...);
            else given to the process that has an open one to the same peer, else process "".
  inbound   this side is the server: counted by port and peer. Open connections from this host are
            left out (the client side counts them); closed ones are counted here as outbound of
            the local caller (only one side keeps a closed connection). Private peers keep their
            address (a load balancer node, a server without the agent), public ones are "internet".

Processes are named like the processes collector does: the program, and for interpreters the
script / jar ("java app.jar", "node server.js"), not the thread name.

Metrics (container = Docker id, 12 characters; "" = the host):
  axioryn_conn_out{process, container, peer_ip, peer_port, peer_process, peer_container}
                  connections; peer_ip "local" = on this host, then peer_process / peer_container
  axioryn_conn_in{process, container, port, peer}       connections; peer = private address or "internet"
  axioryn_peer_name{peer_ip, domain}                     1; a name a public peer of axioryn_conn_out was looked up by
  axioryn_conn_tables                                    connection tables read (host + containers)
  axioryn_conn_truncated                                 1 = a limit was hit: the counts are partial

Limits: at most MAX_ROWS rows and TIME_BUDGET seconds per run, MAX_OUT / MAX_IN series. A
connection that opens and closes between two runs is not seen: pooled and keep-alive ones are.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import time

from processes import group_name

MAX_ROWS = 50_000
MAX_FIB = 1_000_000  # characters of a routing table: its addresses are read for no longer (a router has millions of routes)
TIME_BUDGET = 2.0
MAX_OUT = 500
MAX_IN = 200
OWN_PUBLIC = 6  # public addresses every container / program of the host keeps, whatever the others call
MAX_PUBLIC_OUT = 60  # with the busiest of the others up to this many on a server ...
MAX_PUBLIC_ALL = 150  # ... and never more than this, however many call out
MAX_NAMES = 3  # names per public peer
NAMES_AGE = 600  # a file connwatch has not written for so long: its names are not used
TCP_LISTEN, TCP_ESTABLISHED = "0A", "01"
# FIN_WAIT1/2, TIME_WAIT, CLOSE_WAIT, LAST_ACK, CLOSING: closed or closing, kept a while by the kernel
TCP_CLOSED = {"04", "05", "06", "08", "09", "0B"}
SOCKET = re.compile(r"socket:\[(\d+)\]$")
DIGITS = re.compile(r"\d+")
SEEN_KEEP = 180  # seconds a connection seen open is remembered (TIME_WAIT lasts 60 s)
WATCH_FILE = "/var/lib/kernelis/state/connwatch.json"


def _ip(s: str):
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return None
    m = getattr(a, "ipv4_mapped", None)
    return m or a


INTERNAL = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10")]


def _internal(a) -> bool:
    """A private address (a VPC, Docker, link-local); everything else counts as the internet."""
    return any(a.version == n.version and a in n for n in INTERNAL)


def seen_key(ns: str, lip, lport, rip, rport) -> str:
    """A connection by namespace and exact addresses ("::ffff:10.0.0.1" counts as "10.0.0.1")."""
    norm = lambda ip: str(_ip(ip) or ip)  # noqa: E731
    return "%s|%s|%s|%s|%s" % (ns, norm(lip), lport, norm(rip), rport)


def namespaces(procs: list) -> dict:
    """netns -> {"pid": one process in it, "container": its container ("" = host)}; the host's first."""
    out: dict = {}
    for p in sorted(procs, key=lambda x: x["pid"]):
        ns = p.get("netns")
        if not ns:
            continue
        cur = out.get(ns)
        if cur is None:
            out[ns] = {"pid": p["pid"], "container": p.get("container", "")}
        elif not cur["container"] and p.get("container"):
            # a namespace with container processes: a container's (unless pid 1 lives there: the host)
            if cur["pid"] != 1:
                cur["container"] = p["container"]
    return out


def read_tables(nss: dict, parse, proc: str = "/proc", now=time.monotonic) -> tuple:
    """netns -> rows of its tcp + tcp6 tables; and whether a limit stopped the reading."""
    start, rows_seen, out, truncated = now(), 0, {}, False
    for ns, info in nss.items():
        if now() - start > TIME_BUDGET or rows_seen >= MAX_ROWS:
            truncated = True
            break
        rows = []
        for name in ("tcp", "tcp6"):
            try:
                with open(os.path.join(proc, str(info["pid"]), "net", name), encoding="ascii") as f:
                    rows += parse(f.read())
            except OSError:
                continue
        if rows_seen + len(rows) > MAX_ROWS:
            rows = rows[: MAX_ROWS - rows_seen]
            truncated = True
        rows_seen += len(rows)
        out[ns] = rows
    return out, truncated


def fib_addresses(lines) -> set:
    """The IPv4 addresses a namespace has, from its fib_trie: "|-- 172.27.0.2" with "/32 host LOCAL" under it."""
    out, addr, size = set(), "", 0
    for line in lines:
        size += len(line)
        if size > MAX_FIB:
            break
        f = line.split()
        if len(f) == 2 and f[0] == "|--":
            addr = f[1]
        elif f[:3] == ["/32", "host", "LOCAL"]:
            out.add(addr)
    return out


def inet6_addresses(lines) -> set:
    """The IPv6 addresses a namespace has, from its if_inet6 (32 hex digits first)."""
    return {":".join(f[0][i:i + 4] for i in range(0, 32, 4)) for f in (line.split() for line in lines) if f and len(f[0]) == 32}


def interface_addresses(nss: dict, proc: str = "/proc", now=time.monotonic) -> dict:
    """address -> the network namespace that has it. One that several have (rootless containers, Docker in Docker)
    says nothing and is left out, like loopback and link-local ones."""
    start, out = now(), {}
    for ns, info in nss.items():
        if now() - start > TIME_BUDGET:
            break
        found = set()
        for file, read in (("fib_trie", fib_addresses), ("if_inet6", inet6_addresses)):
            try:
                with open(os.path.join(proc, str(info["pid"]), "net", file), encoding="ascii") as f:
                    found |= read(f)
            except (OSError, ValueError):
                continue
        for a in map(_ip, found):
            if a is not None and not (a.is_unspecified or a.is_loopback or a.is_link_local or a.is_multicast):
                out[str(a)] = ns if out.get(str(a), ns) == ns else ""
    return {a: ns for a, ns in out.items() if ns}


def name(p: dict) -> str:
    """"java app.jar", "node server.js", "nginx" (the comm when the program cannot be read)."""
    argv = p.get("argv") or []
    # without a readable exe link, the program from the command line
    exe = p.get("exe") or (argv[0].split()[0] if argv and argv[0].split() else "")
    return group_name(p["comm"], exe, argv, p.get("app") or "") if exe else p["comm"]


def build(procs: list, nss: dict, tables: dict, seen: dict | None = None, addresses: dict | None = None) -> tuple:
    """(outbound {key: n}, inbound {key: n}) from the tables of every namespace (see the module doc).
    `seen`: seen_key -> (process, container) of connections seen open before. `addresses`: interface_addresses()."""
    seen = seen or {}
    addresses = addresses or {}
    owner = {}
    for p in procs:
        n = None
        for target in p.get("fds", {}).values():
            m = SOCKET.match(target or "")
            if m:
                n = n or name(p)
                owner.setdefault(m.group(1), (n, p.get("container", "")))
    listen: dict = {}  # netns -> {port: process}
    local_ns: dict = {}  # address on this host -> netns
    for ns, rows in tables.items():
        ports = listen.setdefault(ns, {})
        for lip, lport, _rip, _rport, state, inode in rows:
            if state == TCP_LISTEN:
                ports.setdefault(lport, owner.get(inode, ("", ""))[0])
            a = _ip(lip)
            if a is not None and not a.is_unspecified and not a.is_loopback:
                local_ns.setdefault(str(a), ns)

    # who has an open connection to a peer: a closed one to the same peer is given to it
    talks: dict = {}
    for ns, rows in tables.items():
        for _lip, lport, rip, rport, state, inode in rows:
            if state == TCP_ESTABLISHED and inode in owner and lport not in listen.get(ns, {}):
                talks.setdefault((ns, rip, rport), owner[inode])

    out: dict = {}
    inbound: dict = {}

    def add(d, key, n=1):
        d[key] = d.get(key, 0) + n

    for ns, rows in tables.items():
        container = nss.get(ns, {}).get("container", "")
        for lip, lport, rip, rport, state, inode in rows:
            closed = state in TCP_CLOSED
            if state != TCP_ESTABLISHED and not closed:
                continue
            peer = _ip(rip)
            if peer is None or peer.is_unspecified:
                continue
            here = ns if peer.is_loopback else local_ns.get(str(peer))
            # an address no socket has now, only an interface: the other side has forgotten the connection
            quiet = addresses.get(str(peer)) if here is None else None
            if lport in listen.get(ns, {}):
                server = (listen[ns][lport] or (owner.get(inode, ("",))[0] if not closed else ""), container)
                if quiet is not None:
                    known = seen.get(seen_key(quiet, rip, rport, lip, lport)) or talks.get((quiet, lip, lport))
                    # the host's own, by nobody known: a bridge address, which also stands for callers it forwards
                    if known or nss[quiet]["container"]:
                        here, closed = quiet, True  # nobody else counts it, open or not
                if here is None:
                    add(inbound, (server[0], server[1], lport, str(peer) if _internal(peer) else "internet"))
                elif closed:
                    # the local caller's side is gone: count it for the caller (its namespace's container)
                    caller_cont = nss.get(here, {}).get("container", "")
                    caller = seen.get(seen_key(here, rip, rport, lip, lport)) or talks.get((here, lip, lport), ("", caller_cont))
                    add(out, (caller[0], caller[1] or caller_cont, "local", lport, server[0], container))
                continue  # an open one from this host: the client side counts it
            if closed or inode not in owner:
                proc_name, cont = seen.get(seen_key(ns, lip, lport, rip, rport)) or talks.get((ns, rip, rport), ("", container))
            else:
                proc_name, cont = owner[inode]
            cont = cont or container
            if quiet is not None and rport in listen.get(quiet, {}):
                here = quiet  # without a program on that port it is forwarded somewhere else: the address stays
            if here is not None:
                key = (proc_name, cont, "local", rport, listen.get(here, {}).get(rport, ""), nss.get(here, {}).get("container", ""))
            else:
                key = (proc_name, cont, str(peer), rport, "", "")
            add(out, key)
    return out, inbound


def open_now(procs: list, tables: dict) -> dict:
    """seen_key -> (process, container) of the open outbound connections whose process is known."""
    owner = {}
    for p in procs:
        for target in p.get("fds", {}).values():
            m = SOCKET.match(target or "")
            if m:
                owner.setdefault(m.group(1), p)
    out = {}
    for ns, rows in tables.items():
        listen = {lport for _l, lport, _r, _rp, state, _i in rows if state == TCP_LISTEN}
        for lip, lport, rip, rport, state, inode in rows:
            if state == TCP_ESTABLISHED and lport not in listen and inode in owner:
                p = owner[inode]
                out[seen_key(ns, lip, lport, rip, rport)] = (name(p), p.get("container", ""))
    return out


def remembered(state: dict | None, watch_file: str | None, now: float) -> dict:
    """Connections seen open in the last SEEN_KEEP seconds: the previous runs' and connwatch's."""
    seen = {}
    for k, v in ((state or {}).get("conn_seen") or {}).items():
        if now - v[2] <= SEEN_KEEP:
            seen[k] = (v[0], v[1])
    if watch_file:
        try:
            with open(watch_file, encoding="utf-8") as f:
                data = json.load(f)
            for k, v in (data.get("conns") or {}).items():
                if now - v[2] <= SEEN_KEEP:
                    seen[k] = (v[0], v[1])
        except (OSError, ValueError, AttributeError, IndexError, TypeError):
            pass  # connwatch not installed / not running: the previous runs only
    return seen


def peer_names(watch_file: str | None, ips: set, now: float) -> dict:
    """address -> the names it was looked up by (connwatch.py), of these addresses only."""
    if not watch_file:
        return {}
    try:
        with open(watch_file, encoding="utf-8") as f:
            data = json.load(f)
        if now - data["t"] > NAMES_AGE:
            return {}
        return {ip: sorted(names)[:MAX_NAMES] for ip, names in (data.get("names") or {}).items() if ip in ips}
    except (OSError, ValueError, AttributeError, KeyError, TypeError):
        return {}


def public_rest(out: dict, names: dict | None = None) -> set:
    """The public addresses that are not kept. Every caller (a container, a program of the host) keeps its
    first OWN_PUBLIC, so that one with thousands of peers does not leave the others without any. Its first:
    one address of each thing it calls (a port and a name), the busiest thing first, then a second of each
    and so on: the members of its database cluster do not push out the API it calls now and then."""
    names = names or {}
    total: dict = {}  # address -> connections, of all callers
    calls: dict = {}  # caller -> thing -> address -> connections
    for (p, c, ip, port, _pp, _pc), n in out.items():
        a = _ip(ip) if ip != "local" else None
        if a is None or _internal(a):
            continue
        total[ip] = total.get(ip, 0) + n
        # db-00-01.abc.example.net and db-00-02.abc.example.net: one thing
        thing = (port, DIGITS.sub("#", (names.get(ip) or [""])[0]))
        at = calls.setdefault((c, "" if c else p), {}).setdefault(thing, {})
        at[ip] = at.get(ip, 0) + n
    place: dict = {}  # address -> its place in the list of the caller that has it highest
    for things in calls.values():
        order = []
        for t, at in enumerate(sorted(things.values(), key=lambda at: (-sum(at.values()), min(at)))):
            order += [(i, t, ip) for i, (ip, _n) in enumerate(sorted(at.items(), key=lambda x: (-x[1], x[0])))]
        for i, ip in enumerate(dict.fromkeys(ip for _i, _t, ip in sorted(order))):
            place[ip] = min(place.get(ip, i), i)
    own = sum(1 for i in place.values() if i < OWN_PUBLIC)
    ranked = sorted(total, key=lambda ip: (min(place[ip], OWN_PUBLIC), -total[ip], ip))
    return set(ranked[min(max(own, MAX_PUBLIC_OUT), MAX_PUBLIC_ALL):])


def limit(out: dict, inbound: dict, names: dict | None = None) -> tuple:
    """The public peers that are not kept (public_rest) become "internet"; at most MAX_OUT / MAX_IN series."""
    rest = public_rest(out, names)
    merged: dict = {}
    for (p, c, ip, port, pp, pc), n in out.items():
        if ip in rest:
            ip = "internet"
        k = (p, c, ip, port, pp, pc)
        merged[k] = merged.get(k, 0) + n
    # over the limit, what has no address goes first: a peer-to-peer node has one such row for every port of its peers
    rows = sorted(merged.items(), key=lambda x: (x[0][2] == "internet", -x[1], x[0]))
    cut = len(merged) > MAX_OUT or len(inbound) > MAX_IN
    return dict(rows[:MAX_OUT]), dict(sorted(inbound.items(), key=lambda x: (-x[1], x[0]))[:MAX_IN]), cut


def collect(metrics, procs: list, parse, proc: str = "/proc", state: dict | None = None,
            watch_file: str | None = WATCH_FILE, now: float | None = None) -> None:
    now = now or time.time()
    nss = namespaces(procs)
    tables, truncated = read_tables(nss, parse, proc)
    out, inbound = build(procs, nss, tables, remembered(state, watch_file, now), interface_addresses(nss, proc))
    names = peer_names(watch_file, {k[2] for k in out}, now)
    out, inbound, cut = limit(out, inbound, names)
    if state is not None:
        # this run's open connections, for the next runs: named when they have closed
        kept = {k: v for k, v in (state.get("conn_seen") or {}).items() if now - v[2] <= SEEN_KEEP}
        kept.update({k: [p, c, now] for k, (p, c) in open_now(procs, tables).items()})
        if len(kept) > 20_000:
            kept = dict(sorted(kept.items(), key=lambda kv: -kv[1][2])[:20_000])
        state["conn_seen"] = kept
    for (p, c, ip, port, pp, pc), n in sorted(out.items()):
        metrics.add("axioryn_conn_out", n, "TCP connections this side opened (open now or closed in the last minute), by peer (service map).",
                    process=p, container=c, peer_ip=ip, peer_port=port, peer_process=pp, peer_container=pc)
    for ip in sorted({k[2] for k in out} & names.keys()):
        for domain in names[ip]:
            metrics.add("axioryn_peer_name", 1, "Names the public addresses this server calls were looked up by, from the DNS answers it got (service map).",
                        peer_ip=ip, domain=domain)
    for (p, c, port, peer), n in sorted(inbound.items()):
        metrics.add("axioryn_conn_in", n, "TCP connections to a port this side listens on (open now or closed in the last minute), by peer (service map).",
                    process=p, container=c, port=port, peer=peer)
    metrics.add("axioryn_conn_tables", len(tables), "Connection tables read (host and containers).")
    metrics.add("axioryn_conn_truncated", 1 if truncated or cut else 0, "1 = a limit was hit: the connection counts are partial.")
