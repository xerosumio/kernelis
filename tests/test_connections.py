import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "collectors"))

import connections as cn  # noqa: E402
import host_security as hs  # noqa: E402
from common import Metrics  # noqa: E402

L, E = cn.TCP_LISTEN, cn.TCP_ESTABLISHED
HOST, WEB, DB = "net:[1]", "net:[2]", "net:[3]"


def proc(pid, comm, netns, container="", socks=()):
    return {"pid": pid, "comm": comm, "netns": netns, "container": container,
            "fds": {str(i): "socket:[%s]" % s for i, s in enumerate(socks)}}


PROCS = [
    proc(1, "systemd", HOST),
    proc(300, "nginx", HOST, socks=("10", "11", "12", "13")),
    proc(310, "docker-proxy", HOST, socks=("98", "99")),
    proc(400, "node", WEB, "aaaaaaaaaaaa", socks=("20", "21", "22", "23", "24")),
    proc(500, "postgres", DB, "bbbbbbbbbbbb", socks=("30", "31")),
    proc(501, "postgres", DB, "bbbbbbbbbbbb"),
]
TABLES = {
    HOST: [
        ("0.0.0.0", 443, "0.0.0.0", 0, L, "10"),
        ("10.0.1.5", 443, "10.0.0.20", 51000, E, "11"),        # from the ALB node: inbound, private peer kept
        ("10.0.1.5", 443, "203.0.113.9", 52000, E, "12"),      # from the internet
        ("127.0.0.1", 40000, "127.0.0.1", 3000, E, "13"),      # nginx -> the app's published port on loopback
        ("127.0.0.1", 3000, "0.0.0.0", 0, L, "99"),            # docker-proxy publishes the app's port
        ("172.17.0.1", 40001, "172.17.0.2", 3000, E, "98"),    # ... and forwards to the container
    ],
    WEB: [
        ("0.0.0.0", 3000, "0.0.0.0", 0, L, "20"),
        ("172.17.0.2", 3000, "172.17.0.1", 40001, E, "21"),    # from the host (nginx): counted by the client side
        ("172.17.0.2", 41000, "172.17.0.3", 5432, E, "22"),    # -> postgres container on this host
        ("172.17.0.2", 41001, "10.0.2.9", 9944, E, "23"),      # -> a node on another server
        ("172.17.0.2", 41002, "198.51.100.4", 443, E, "24"),   # -> an API on the internet
    ],
    DB: [
        ("0.0.0.0", 5432, "0.0.0.0", 0, L, "30"),
        ("172.17.0.3", 5432, "172.17.0.2", 41000, E, "31"),    # from node: counted by node
    ],
}


def test_namespaces_one_reader_each_and_their_container():
    nss = cn.namespaces(PROCS)
    assert nss[HOST] == {"pid": 1, "container": ""}
    assert nss[WEB] == {"pid": 400, "container": "aaaaaaaaaaaa"}
    assert nss[DB]["pid"] == 500
    # a container on the host network (same namespace as pid 1) does not make the host a container
    assert cn.namespaces([proc(1, "systemd", HOST), proc(9, "app", HOST, "cccccccccccc")])[HOST]["container"] == ""


def test_who_talks_to_whom():
    out, inbound = cn.build(PROCS, cn.namespaces(PROCS), TABLES)
    assert out == {
        ("nginx", "", "local", 3000, "docker-proxy", ""): 1,
        ("docker-proxy", "", "local", 3000, "node", "aaaaaaaaaaaa"): 1,
        ("node", "aaaaaaaaaaaa", "local", 5432, "postgres", "bbbbbbbbbbbb"): 1,
        ("node", "aaaaaaaaaaaa", "10.0.2.9", 9944, "", ""): 1,
        ("node", "aaaaaaaaaaaa", "198.51.100.4", 443, "", ""): 1,
    }
    assert inbound == {("nginx", "", 443, "10.0.0.20"): 1, ("nginx", "", 443, "internet"): 1}


def test_limits_merge_public_peers_and_cap_series(monkeypatch):
    monkeypatch.setattr(cn, "MAX_PUBLIC_OUT", 1)
    monkeypatch.setattr(cn, "OWN_PUBLIC", 1)
    out = {("a", "", "198.51.100.4", 443, "", ""): 5, ("a", "", "198.51.100.5", 443, "", ""): 2,
           ("a", "", "198.51.100.6", 443, "", ""): 1, ("a", "", "10.0.2.9", 9944, "", ""): 3}
    merged, _, cut = cn.limit(out, {})
    assert merged == {("a", "", "198.51.100.4", 443, "", ""): 5, ("a", "", "internet", 443, "", ""): 3,
                      ("a", "", "10.0.2.9", 9944, "", ""): 3}
    assert not cut
    monkeypatch.setattr(cn, "MAX_OUT", 1)
    merged, _, cut = cn.limit(out, {})
    assert list(merged) == [("a", "", "198.51.100.4", 443, "", "")] and cut


def named(out, names=None):
    """caller -> its public addresses that are named, and how many are named in all"""
    kept, _, cut = cn.limit(out, {}, names)
    by = {}
    for (p, c, ip, _port, _pp, _pc) in kept:
        if ip not in ("local", "internet") and not cn._internal(cn._ip(ip)):
            by.setdefault(c or p, set()).add(ip)
    return by, len(set().union(*by.values())), cut


def test_every_caller_keeps_addresses_of_its_own():
    # one container calls 400 addresses, each over many connections; twenty others have one to each member of their database
    out = {("node crawl.js", "crawler00000", "203.0.%d.%d" % (i // 200, i % 200), 443, "", ""): 50 for i in range(400)}
    for a in range(20):
        for m in range(3):
            out[("node server.js", "app%09d" % a, "198.51.100.%d" % (a * 3 + m), 27017, "", "")] = 1
    out[("curl", "", "192.0.2.7", 443, "", "")] = 1
    out[("", "", "192.0.2.8", 443, "", "")] = 1
    by, n, cut = named(out)
    assert all(by["app%09d" % a] == {"198.51.100.%d" % (a * 3 + m) for m in range(3)} for a in range(20))
    assert by["curl"] == {"192.0.2.7"} and by[""] == {"192.0.2.8"} and not cut
    assert len(by["crawler00000"]) == cn.OWN_PUBLIC and n == 20 * 3 + 2 + cn.OWN_PUBLIC
    # what is left out is still counted, by its port
    kept, _, _ = cn.limit(out, {})
    assert kept[("node crawl.js", "crawler00000", "internet", 443, "", "")] == (400 - cn.OWN_PUBLIC) * 50


def test_alone_a_caller_names_the_busiest():
    out = {("node", "aaaaaaaaaaaa", "203.0.%d.%d" % (i // 200, i % 200), 443, "", ""): 1000 - i for i in range(400)}
    by, n, _ = named(out)
    assert n == cn.MAX_PUBLIC_OUT and by["aaaaaaaaaaaa"] == {"203.0.0.%d" % i for i in range(cn.MAX_PUBLIC_OUT)}


def test_one_address_of_each_thing_before_a_second_of_any(monkeypatch):
    monkeypatch.setattr(cn, "MAX_PUBLIC_OUT", 0)
    app = ("node", "aaaaaaaaaaaa")
    # two database clusters of three and an API called once: seven addresses, six kept
    out = {app + ("198.51.100.%d" % i, 27017, "", ""): 20 - i for i in range(6)}
    out[app + ("192.0.2.1", 443, "", "")] = 1
    names = {"198.51.100.%d" % i: ["db-00-0%d.%s.example.net" % (i % 3, "abc" if i < 3 else "xyz")] for i in range(6)}
    names["192.0.2.1"] = ["api.example.com"]
    by, n, _ = named(out, names)
    assert n == cn.OWN_PUBLIC and "192.0.2.1" in by["aaaaaaaaaaaa"] and "198.51.100.5" not in by["aaaaaaaaaaaa"]
    # without names the port tells things apart
    monkeypatch.setattr(cn, "OWN_PUBLIC", 2)
    assert named(out)[0]["aaaaaaaaaaaa"] == {"198.51.100.0", "192.0.2.1"}
    monkeypatch.setattr(cn, "OWN_PUBLIC", 3)
    assert named(out, names)[0]["aaaaaaaaaaaa"] == {"198.51.100.0", "198.51.100.3", "192.0.2.1"}
    # an address called on two ports takes one place
    out[app + ("198.51.100.0", 443, "", "")] = 5
    assert named(out, names)[0]["aaaaaaaaaaaa"] == {"198.51.100.0", "198.51.100.3", "192.0.2.1"}


def test_a_peer_to_peer_node_leaves_the_rest_of_the_map():
    out = {("node", "chain0000000", "203.%d.%d.9" % (i // 200, i % 200), 20000 + i, "", ""): 1 for i in range(3000)}
    out[("node server.js", "aaaaaaaaaaaa", "198.51.100.4", 443, "", "")] = 1
    out[("node server.js", "aaaaaaaaaaaa", "local", 5432, "postgres", "bbbbbbbbbbbb")] = 1
    out[("node server.js", "aaaaaaaaaaaa", "10.0.2.9", 9944, "", "")] = 1
    kept, _, cut = cn.limit(out, {})
    assert cut and len(kept) == cn.MAX_OUT
    assert sum(k[1] == "aaaaaaaaaaaa" and k[2] != "internet" for k in kept) == 3
    assert named(out)[1] == cn.MAX_PUBLIC_OUT


def test_many_callers_share_the_most_there_can_be():
    out = {("node", "app%09d" % a, "198.%d.100.%d" % (18 + a, i), 443, "", ""): 200 - a for a in range(100) for i in range(8)}
    by, n, _ = named(out)
    assert n == cn.MAX_PUBLIC_ALL and len(by) == 100  # everyone has one before the busiest have a third


def test_read_tables_stops_at_the_limits(tmp_path, monkeypatch):
    for pid in (1, 400):
        d = tmp_path / str(pid) / "net"
        d.mkdir(parents=True)
        (d / "tcp").write_text("header\n" + "row\n" * 3)
    parse = lambda text: [tuple(range(6))] * (len(text.splitlines()) - 1)  # noqa: E731
    nss = {HOST: {"pid": 1, "container": ""}, WEB: {"pid": 400, "container": "a"}}
    tables, truncated = cn.read_tables(nss, parse, str(tmp_path))
    assert [len(r) for r in tables.values()] == [3, 3] and not truncated
    monkeypatch.setattr(cn, "MAX_ROWS", 4)
    tables, truncated = cn.read_tables(nss, parse, str(tmp_path))
    assert [len(r) for r in tables.values()] == [3, 1] and truncated
    clock = iter([0, 0, 5])
    tables, truncated = cn.read_tables(nss, parse, str(tmp_path), now=lambda: next(clock))
    assert len(tables) == 1 and truncated


def test_metrics(tmp_path):
    for pid, rows in ((1, TABLES[HOST]), (400, TABLES[WEB]), (500, TABLES[DB])):
        d = tmp_path / str(pid) / "net"
        d.mkdir(parents=True)
        (d / "tcp").write_text("x")
        (d / "tcp6").write_text("")
    by_pid = {"1": TABLES[HOST], "400": TABLES[WEB], "500": TABLES[DB]}

    def parse(text, _seen=[]):  # noqa: B006 - the fake hands out each table once, in reading order
        if not text:
            return []
        _seen.append(1)
        return by_pid[["1", "400", "500"][len(_seen) - 1]]

    m = Metrics()
    cn.collect(m, PROCS, parse, str(tmp_path))
    text = m.render()
    assert ('axioryn_conn_out{container="aaaaaaaaaaaa",peer_container="bbbbbbbbbbbb",peer_ip="local",peer_port="5432",'
            'peer_process="postgres",process="node"} 1') in text
    assert 'axioryn_conn_in{container="",peer="internet",port="443",process="nginx"} 1' in text
    assert "axioryn_conn_tables 3" in text and "axioryn_conn_truncated 0" in text


def test_processes_carry_their_network_namespace(tmp_path):
    p = tmp_path / "42"
    (p / "fd").mkdir(parents=True)
    (p / "ns").mkdir()
    (p / "comm").write_text("node\n")
    (p / "cmdline").write_bytes(b"node\0server.js\0")
    (p / "stat").write_text("42 (node) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1234")
    try:
        os.symlink("net:[4026531840]", p / "ns" / "net")
    except (OSError, NotImplementedError):
        return  # no symlinks here (Windows without the right)
    assert hs.processes(str(tmp_path))[0]["netns"] == "net:[4026531840]"


def test_closed_connections_and_program_names():
    procs = PROCS + [{"pid": 600, "comm": "MainThread", "exe": "/usr/lib/jvm/bin/java", "argv": ["java", "-Xmx1g", "-jar", "/opt/app/backend.jar"],
                      "netns": HOST, "container": "", "fds": {"0": "socket:[60]", "1": "socket:[61]"}}]
    tables = {ns: list(rows) for ns, rows in TABLES.items()}
    T = "06"  # TIME_WAIT: no socket owner any more (inode 0)
    tables[HOST] += [
        ("0.0.0.0", 8080, "0.0.0.0", 0, L, "60"),
        ("10.0.1.5", 52000, "10.0.3.3", 8200, E, "61"),       # java -> vault, open
        ("10.0.1.5", 52001, "10.0.3.3", 8200, T, "0"),        # ... and one closed: given to java
        ("10.0.1.5", 52002, "10.0.3.4", 5432, T, "0"),        # closed, nobody talks to that peer now: process unknown
        ("127.0.0.1", 8080, "127.0.0.1", 45000, T, "0"),      # nginx -> java over loopback, closed by java
        ("10.0.1.5", 443, "203.0.113.9", 52010, T, "0"),      # an internet client, closed
    ]
    tables[WEB] += [("172.17.0.2", 41009, "10.0.2.9", 9944, T, "0")]  # node -> rpc, closed: node's container
    out, inbound = cn.build(procs, cn.namespaces(procs), tables)
    assert out[("java backend.jar", "", "10.0.3.3", 8200, "", "")] == 2
    assert out[("", "", "10.0.3.4", 5432, "", "")] == 1
    assert out[("", "", "local", 8080, "java backend.jar", "")] == 1
    assert out[("node", "aaaaaaaaaaaa", "10.0.2.9", 9944, "", "")] == 2
    assert inbound[("nginx", "", 443, "internet")] == 2


def test_pm2_processes_named_apart():
    node = "/home/ubuntu/.nvm/versions/node/v20.11.0/bin/node"
    a = {"comm": "node /home/ubun", "exe": node, "argv": ["node /home/ubuntu/kms/kms-api/src/index.js"], "app": "kms-api"}
    b = {"comm": "node /home/ubun", "exe": node, "argv": ["node /home/ubuntu/taas-web3/packages/api/dist/server.js"], "app": ""}
    c = {"comm": "node /home/ubun", "exe": None, "argv": ["node /home/ubuntu/kms/kms-api/src/index.js"]}
    assert cn.name(a) == "node kms-api"
    assert cn.name(b) == "node taas-web3/api"
    # no readable exe link: the program from the command line
    assert cn.name(c) == "node kms-api"


def test_closed_connections_named_by_their_exact_addresses():
    tables = {ns: list(rows) for ns, rows in TABLES.items()}
    T = "06"
    tables[HOST] += [
        ("0.0.0.0", 8080, "0.0.0.0", 0, L, "60"),
        ("10.0.1.5", 52002, "10.0.3.4", 5432, T, "0"),        # closed; apt had it open a moment ago
        ("10.0.1.5", 52003, "10.0.3.4", 5432, T, "0"),        # closed, never seen open: unknown
        ("127.0.0.1", 8080, "127.0.0.1", 45000, T, "0"),      # a local caller's closed connection
    ]
    seen = {cn.seen_key(HOST, "10.0.1.5", 52002, "10.0.3.4", 5432): ("apt", ""),
            cn.seen_key(HOST, "::ffff:127.0.0.1", 45000, "127.0.0.1", 8080): ("curl", "")}
    out, _ = cn.build(PROCS, cn.namespaces(PROCS), tables, seen)
    assert out[("apt", "", "10.0.3.4", 5432, "", "")] == 1
    assert out[("", "", "10.0.3.4", 5432, "", "")] == 1
    assert out[("curl", "", "local", 8080, "", "")] == 1


def test_collect_remembers_open_connections_for_the_next_run(tmp_path):
    (tmp_path / "1" / "net").mkdir(parents=True)
    (tmp_path / "1" / "net" / "tcp").write_text("x")
    procs = [proc(1, "systemd", HOST), {"pid": 7, "comm": "apt", "exe": "/usr/bin/apt", "argv": ["apt", "update"],
                                         "netns": HOST, "container": "", "fds": {"3": "socket:[70]"}}]
    runs = iter([[("10.0.1.5", 41000, "198.51.100.7", 80, E, "70")],      # apt downloading
                 [("10.0.1.5", 41000, "198.51.100.7", 80, "06", "0")]])   # a minute later: closed, apt gone
    state = {}
    cn.collect(Metrics(), procs, lambda text: next(runs) if text else [], str(tmp_path), state=state, watch_file=None, now=1000)
    assert list(state["conn_seen"].values()) == [["apt", "", 1000]]
    m = Metrics()
    cn.collect(m, procs[:1], lambda text: next(runs) if text else [], str(tmp_path), state=state, watch_file=None, now=1060)
    assert 'peer_ip="198.51.100.7",peer_port="80",peer_process="",process="apt"} 1' in m.render()
    # remembered SEEN_KEEP seconds, then dropped
    assert cn.remembered(state, None, 1060 + cn.SEEN_KEEP + 1) == {}


def test_connwatch_file_is_read(tmp_path):
    f = tmp_path / "connwatch.json"
    k = cn.seen_key(HOST, "10.0.1.5", 41000, "198.51.100.7", 80)
    f.write_text('{"t": 100, "conns": {"%s": ["curl", "", 100]}}' % k)
    assert cn.remembered({}, str(f), 150) == {k: ("curl", "")}
    assert cn.remembered({}, str(tmp_path / "missing.json"), 150) == {}
    f.write_text("not json")
    assert cn.remembered({}, str(f), 150) == {}


def test_names_of_public_peers(tmp_path):
    f = tmp_path / "connwatch.json"
    f.write_text('{"t": 100, "conns": {}, "names": {"198.51.100.7": {"b.example.com": 90, "a.example.com": 80}, "198.51.100.9": {"c.example.com": 90}}}')
    assert cn.peer_names(str(f), {"198.51.100.7", "local"}, 150) == {"198.51.100.7": ["a.example.com", "b.example.com"]}
    assert cn.peer_names(str(f), {"198.51.100.7"}, 101 + cn.NAMES_AGE) == {}  # connwatch stopped
    f.write_text('{"t": 100, "conns": {}}')  # an older connwatch
    assert cn.peer_names(str(f), {"198.51.100.7"}, 150) == {}
    f.write_text("[]")
    assert cn.peer_names(str(f), {"198.51.100.7"}, 150) == {} and cn.peer_names(None, set(), 1) == {}


def test_only_the_names_of_kept_addresses_are_sent(tmp_path, monkeypatch):
    monkeypatch.setattr(cn, "MAX_PUBLIC_OUT", 0)
    monkeypatch.setattr(cn, "OWN_PUBLIC", 1)
    (tmp_path / "1" / "net").mkdir(parents=True)
    (tmp_path / "1" / "net" / "tcp").write_text("x")
    f = tmp_path / "connwatch.json"
    f.write_text('{"t": 100, "conns": {}, "names": {"198.51.100.7": {"b.example.com": 90, "a.example.com": 80}, "198.51.100.8": {"c.example.com": 90}}}')
    procs = [proc(1, "systemd", HOST), proc(7, "app", HOST, socks=("70", "71", "72"))]
    rows = [("10.0.1.5", 41000, "198.51.100.7", 443, E, "70"), ("10.0.1.5", 41001, "198.51.100.7", 443, E, "71"), ("10.0.1.5", 41002, "198.51.100.8", 443, E, "72")]
    m = Metrics()
    cn.collect(m, procs, lambda text: rows if text else [], str(tmp_path), watch_file=str(f), now=150)
    text = m.render()
    assert text.count("axioryn_peer_name{") == 2 and "c.example.com" not in text
    assert 'axioryn_peer_name{domain="a.example.com",peer_ip="198.51.100.7"} 1' in text
    assert 'peer_ip="internet",peer_port="443",peer_process="",process="app"} 1' in text


def test_host_security_reads_the_configured_connwatch_file(monkeypatch):
    """The file comes from the install's config (the old layout has another directory), not a fixed path."""
    import host_security
    monkeypatch.setattr(host_security, "processes", lambda proc="/proc": [])
    seen = []
    monkeypatch.setattr(host_security.connections, "collect", lambda *a, **k: seen.append(k["watch_file"]))
    for cfg, want in (({"connwatch_file": "/elsewhere/state/connwatch.json"}, "/elsewhere/state/connwatch.json"), ({}, host_security.connections.WATCH_FILE)):
        seen.clear()
        host_security.collect(cfg, __import__("common").Metrics(), {})
        assert seen == [want], (cfg, seen)


PROXY = "net:[4]"
QUIET = PROCS + [proc(600, "traefik", PROXY, "cccccccccccc", socks=("40", "41"))]


def test_a_connection_the_other_side_has_forgotten_names_its_container():
    nss = cn.namespaces(QUIET)
    # the proxy closed long ago (or was read a moment later): only the app still has the connection, from 172.27.0.2
    tables = {**TABLES, PROXY: [("0.0.0.0", 80, "0.0.0.0", 0, L, "40")],
              WEB: [TABLES[WEB][0], ("172.27.0.3", 3000, "172.27.0.2", 50000, "06", "0"), ("172.27.0.3", 3000, "172.27.0.2", 50001, E, "21")]}
    _, before = cn.build(QUIET, nss, tables)
    assert before[("node", "aaaaaaaaaaaa", 3000, "172.27.0.2")] == 2
    out, inbound = cn.build(QUIET, nss, tables, {}, {"172.27.0.2": PROXY})
    assert out[("", "cccccccccccc", "local", 3000, "node", "aaaaaaaaaaaa")] == 2
    assert not any(k[3] == "172.27.0.2" for k in inbound)
    # its program too, when it was seen open
    seen = {cn.seen_key(PROXY, "172.27.0.2", 50000, "172.27.0.3", 3000): ("traefik", "cccccccccccc")}
    out, _ = cn.build(QUIET, nss, tables, seen, {"172.27.0.2": PROXY})
    assert out[("traefik", "cccccccccccc", "local", 3000, "node", "aaaaaaaaaaaa")] == 1


def test_a_bridge_address_and_a_port_nobody_answers_on_stay_addresses():
    nss = cn.namespaces(QUIET)
    tables = {**TABLES, WEB: [
        TABLES[WEB][0],
        ("172.27.0.3", 3000, "172.27.0.1", 50000, "06", "0"),    # the bridge: whom it forwards nobody knows
        ("172.27.0.3", 41000, "172.27.0.9", 5432, E, "22"),      # the database, whose side is not there
        ("172.27.0.3", 41001, "172.27.0.9", 6000, E, "23"),      # nothing listens on that port there
    ]}
    out, inbound = cn.build(QUIET, nss, tables, {}, {"172.27.0.1": HOST, "172.27.0.9": DB})
    assert inbound[("node", "aaaaaaaaaaaa", 3000, "172.27.0.1")] == 1
    assert out[("node", "aaaaaaaaaaaa", "local", 5432, "postgres", "bbbbbbbbbbbb")] == 1
    assert out[("node", "aaaaaaaaaaaa", "172.27.0.9", 6000, "", "")] == 1


FIB = """Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     |-- 172.27.0.0
        /16 link UNICAST
Local:
  +-- 0.0.0.0/0 3 0 5
     +-- 127.0.0.0/8 2 0 2
        |-- 127.0.0.0
           /8 host LOCAL
        |-- 127.0.0.1
           /32 host LOCAL
        |-- 127.255.255.255
           /32 link BROADCAST
     |-- %s
        /32 host LOCAL
     |-- 172.27.255.255
        /32 link BROADCAST
"""
INET6 = """00000000000000000000000000000001 01 80 10 80       lo
fe800000000000000042acfffe1b0002 02 40 20 80     eth0
fd00000000000000000000000000000%s 02 40 00 80     eth0
"""


def test_the_addresses_of_every_namespace(tmp_path, monkeypatch):
    nss = {HOST: {"pid": 1, "container": ""}, WEB: {"pid": 400, "container": "a"}, DB: {"pid": 500, "container": "b"}, PROXY: {"pid": 600, "container": "c"}}
    for pid, ip, last in ((400, "172.27.0.3", "3"), (500, "10.0.2.100", "5"), (600, "10.0.2.100", "6")):
        d = tmp_path / str(pid) / "net"
        d.mkdir(parents=True)
        (d / "fib_trie").write_text(FIB % ip)
        (d / "if_inet6").write_text(INET6 % last)
    # the address two have names neither; a namespace whose files are missing is passed over
    assert cn.interface_addresses(nss, str(tmp_path)) == {"172.27.0.3": WEB, "fd00::3": WEB, "fd00::5": DB, "fd00::6": PROXY}
    monkeypatch.setattr(cn, "MAX_FIB", 100)
    assert cn.fib_addresses((FIB % "172.27.0.3").splitlines(True)) == set()
