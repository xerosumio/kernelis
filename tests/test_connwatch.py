import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "collectors"))

import connections as cn  # noqa: E402
import connwatch as cw  # noqa: E402

HEAD = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


def row(local, remote, st, inode):
    return "   0: %s %s %s 00000000:00000000 00:00000000 00000000     0        0 %s 1 0000000000000000\n" % (local, remote, st, inode)


TABLE = HEAD + "".join([
    row("00000000:1F90", "00000000:0000", "0A", "100"),        # listening on 8080
    row("0501000A:1F90", "1400000A:C350", "01", "101"),        # inbound to 8080: not ours
    row("0501000A:A028", "076433C6:0050", "01", "102"),        # 10.0.1.5:41000 -> 198.51.100.7:80
    row("0501000A:A029", "076433C6:0050", "06", "0"),          # closed: nothing to look up
])


def test_open_outbound_only():
    assert cw.open_outbound(TABLE) == [("0501000A:A028", "076433C6:0050", "102")]


def test_key_matches_the_minute_collector():
    assert cw.key("net:[1]", "0501000A:A028", "076433C6:0050") == cn.seen_key("net:[1]", "10.0.1.5", 41000, "198.51.100.7", 80)
    # tcp6, an IPv4-mapped address: the same key as the plain IPv4 one
    mapped = "0000000000000000FFFF00000501000A:A028"
    assert cw.key("net:[1]", mapped, "0000000000000000FFFF0000076433C6:0050") == cn.seen_key("net:[1]", "10.0.1.5", 41000, "198.51.100.7", 80)


def test_tick_names_new_connections_and_reuses_known_peers(monkeypatch):
    tables = {"1": TABLE}
    monkeypatch.setattr(cw, "namespaces", lambda proc: {"net:[1]": {"pid": 1, "container": ""}})
    monkeypatch.setattr(cw, "_read", lambda path, binary=False: tables["1"] if path.endswith(os.path.join("net", "tcp")) else None)
    scans = []

    def owners(inodes, proc="/proc"):
        scans.append(set(inodes))
        return {i: ("apt update", "") for i in inodes if i == "102"}

    monkeypatch.setattr(cw, "owners", owners)
    w = cw.Watch()
    w.tick(1000, 0)
    k = cn.seen_key("net:[1]", "10.0.1.5", 41000, "198.51.100.7", 80)
    assert w.known == {k: ["apt update", "", 1000]} and scans == [{"102"}]
    w.tick(1002, 2)  # the same connection: no scan, last seen moves
    assert w.known[k][2] == 1002 and len(scans) == 1
    # a new connection to the same peer: named from it without a scan
    tables["1"] = TABLE + row("0501000A:A02A", "076433C6:0050", "01", "103")
    w.tick(1004, 4)
    assert w.known[cn.seen_key("net:[1]", "10.0.1.5", 41002, "198.51.100.7", 80)][0] == "apt update" and len(scans) == 1
    # an owner that cannot be found is not looked for again every tick
    tables["1"] = TABLE + row("0501000A:A02B", "086433C6:01BB", "01", "104")
    w.tick(1006, 6)
    w.tick(1008, 8)
    assert scans[1:] == [{"104"}]
    # forgotten after KEEP seconds
    tables["1"] = HEAD
    w.tick(1008 + cw.KEEP + 1, 300)
    assert w.known == {}


def test_write_is_atomic_json(tmp_path):
    out = tmp_path / "connwatch.json"
    cw.write(str(out), {"k": ["curl", "", 1.0]}, 2.0)
    assert out.read_text() == '{"t":2.0,"conns":{"k":["curl","",1.0]}}'
