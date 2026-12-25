import json
import os
import socket
import struct
import sys
import time

import pytest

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


# ---- names from DNS answers

def qname(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def rr(rtype, data, owner=b"\xc0\x0c"):
    return owner + struct.pack("!2HIH", rtype, 1, 60, len(data)) + data


def answer(name, records, qtype=1, flags=0x8180):
    return struct.pack("!6H", 7, flags, 1, len(records), 0, 0) + qname(name) + struct.pack("!2H", qtype, 1) + b"".join(records)


def a(ip):
    return rr(1, socket.inet_aton(ip))


def ip4(payload, sport=53, proto=17, frag=0, options=b""):
    ihl = 5 + len(options) // 4
    return struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, 0, 0, 0, frag, 64, proto, 0, b"\1\1\1\1", b"\2\2\2\2") + options + struct.pack("!4H", sport, 40000, 8 + len(payload), 0) + payload


def ip6(payload, sport=53, nxt=17):
    return struct.pack("!IHBB16s16s", 0x60000000, 0, nxt, 64, b"\1" * 16, b"\2" * 16) + struct.pack("!4H", sport, 40000, 8 + len(payload), 0) + payload


def bpf(prog, pkt):
    """The kernel's classic BPF, the instructions DNS_FILTER uses."""
    A = X = pc = 0
    while True:
        code, jt, jf, k = prog[pc]
        pc += 1
        size = {0x30: 1, 0x28: 2, 0x48: 2, 0xB1: 1}.get(code)
        at = k + (X if code == 0x48 else 0)
        if size and at + size > len(pkt):
            return 0  # a load past the end drops the packet
        if code in (0x30, 0x28, 0x48):
            A = int.from_bytes(pkt[at:at + size], "big")
        elif code == 0xB1:
            X = 4 * (pkt[at] & 0x0F)
        elif code == 0x54:
            A &= k
        elif code == 0x15:
            pc += jt if A == k else jf
        elif code == 0x45:
            pc += jt if A & k else jf
        elif code == 0x05:
            pc += k
        elif code == 0x06:
            return k
        else:
            raise AssertionError(hex(code))


def test_the_filter_takes_dns_answers_only():
    take = lambda pkt: bpf(cw.DNS_FILTER, pkt) > 0  # noqa: E731
    assert take(ip4(b"x")) and take(ip4(b"x", options=b"\0" * 8)) and take(ip6(b"x"))
    assert take(ip4(b"x", frag=0x4000))  # "do not fragment" is no fragment
    assert take(ip4(b"x", frag=0x2000))  # the first fragment has the ports
    assert not take(ip4(b"x", frag=0x0010))
    assert not take(ip4(b"x", sport=443)) and not take(ip6(b"x", sport=443))
    assert not take(ip4(b"x", proto=6)) and not take(ip6(b"x", nxt=6))
    assert not take(b"\0\1\x08\0\6\4\0\1" + b"\0" * 40) and not take(b"")  # ARP, nothing
    assert cw.udp_payload(ip4(b"dns", options=b"\0" * 8)) == b"dns" and cw.udp_payload(ip6(b"dns")) == b"dns"


def test_dns_answer():
    # an alias (CNAME): its addresses are those of the name asked for; upper case (0x20 mixing) is the same name
    cname = rr(5, qname("edge.example.net"))
    assert cw.dns_answer(answer("Api.Example.com", [cname, a("198.51.100.7"), a("198.51.100.8")])) == ("api.example.com", ["198.51.100.7", "198.51.100.8"])
    v6 = socket.inet_pton(socket.AF_INET6, "2001:db8::7")
    assert cw.dns_answer(answer("api.example.com", [rr(28, v6)], qtype=28)) == ("api.example.com", ["2001:db8::7"])
    none = ("", [])
    assert cw.dns_answer(answer("api.example.com", [a("198.51.100.7")], flags=0x0100)) == none  # a question
    assert cw.dns_answer(answer("api.example.com", [a("198.51.100.7")], flags=0x8183)) == none  # NXDOMAIN
    assert cw.dns_answer(answer("7.100.51.198.in-addr.arpa", [rr(12, qname("x.example"))], qtype=12)) == none
    assert cw.dns_answer(answer("bad name.example", [a("198.51.100.7")])) == none
    assert cw.dns_answer(answer("localhost", [a("198.51.100.7")])) == none
    # cut off: what was complete; garbage and a pointer loop: nothing, and no error
    assert cw.dns_answer(answer("api.example.com", [a("198.51.100.7"), a("198.51.100.8")])[:-3])[1] == ["198.51.100.7"]
    assert cw.dns_answer(struct.pack("!6H", 7, 0x8180, 1, 1, 0, 0) + b"\xc0\x0c") == none
    full = answer("api.example.com", [cname, a("198.51.100.7")])
    for n in range(len(full)):
        cw.dns_answer(full[:n])
        cw.dns_answer(full[:n] + bytes([255 - full[n]]) + full[n + 1:])


class Sock:
    def __init__(self, *msgs):
        self.msgs = [ip4(m) for m in msgs]

    def recv(self, _n):
        if not self.msgs:
            raise BlockingIOError
        return self.msgs.pop(0)


def test_only_names_of_addresses_called_are_kept(tmp_path):
    net = tmp_path / "1" / "net"
    net.mkdir(parents=True)
    (net / "tcp").write_text(TABLE)  # calls 198.51.100.7
    nss = {"net:[1]": {"pid": 1, "container": ""}}
    n = cw.Names(Sock(answer("api.example.com", [a("198.51.100.7")]), answer("never-called.example.com", [a("198.51.100.9")]), answer("db.internal.example", [a("10.0.0.9")])))
    n.drain(1000)
    assert set(n.heard) == {"198.51.100.7", "198.51.100.9"}  # a private address is not kept at all
    n.link(nss, str(tmp_path), 1000)
    assert n.known() == {"198.51.100.7": {"api.example.com": 1000}}
    out = tmp_path / "connwatch.json"
    cw.write(str(out), {}, 1000, n.known())
    assert "never-called" not in out.read_text()
    # still connected hours later, no new lookup: the name stays; the other one is forgotten
    n.link(nss, str(tmp_path), 1000 + 5 * cw.NAME_KEEP)
    assert set(n.heard) == {"198.51.100.7"}
    # a restart: read from the file
    again = cw.Names()
    again.load(str(out))
    assert again.known() == {"198.51.100.7": {"api.example.com": 1000}}
    again.load(str(tmp_path / "missing.json"))
    # not called any more: gone after NAME_KEEP
    (net / "tcp").write_text(HEAD)
    n.link(nss, str(tmp_path), 1000 + 7 * cw.NAME_KEEP)
    assert n.known() == {} and n.heard == {}


def test_names_of_a_shared_address_do_not_change_all_the_time():
    n = cw.Names()
    for i in range(5):
        n.hear("s%d.example.com" % i, ["198.51.100.7"], 1000 + i)
    assert sorted(n.heard["198.51.100.7"]) == ["s0.example.com", "s1.example.com", "s2.example.com"]
    n.hear("s4.example.com", ["198.51.100.7"], 1003 + cw.NAME_KEEP)  # s0 was not looked up for long
    assert sorted(n.heard["198.51.100.7"]) == ["s1.example.com", "s2.example.com", "s4.example.com"]


def test_called_leaves_out_inbound():
    assert cw.called(TABLE) == {"076433C6"}


def test_no_packet_socket_is_no_failure(monkeypatch):
    def refuse(*_a):
        raise PermissionError("no")
    monkeypatch.setattr(cw.socket, "AF_PACKET", 17, raising=False)
    monkeypatch.setattr(cw.socket, "socket", refuse)
    assert cw.dns_socket() is None
    cw.Names(None).drain(1)


@pytest.mark.skipif(not hasattr(socket, "AF_PACKET") or os.geteuid() != 0, reason="needs Linux and root")
def test_the_kernel_hands_over_dns_answers():
    """The real thing: the kernel takes the filter, and an answer from port 53 on loopback is heard, nothing else."""
    s = cw.dns_socket()
    assert s is not None
    try:
        to = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        to.bind(("127.0.0.1", 0))
        for port, name in ((53, "heard.example.com"), (5300, "other-port.example.com")):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as frm:
                frm.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                frm.bind(("127.0.0.9", port))
                frm.sendto(answer(name, [a("198.51.100.7")]), to.getsockname())
        time.sleep(0.3)
        n = cw.Names(s)
        n.drain(1000)
        assert n.heard["198.51.100.7"] == {"heard.example.com": 1000}
    finally:
        s.close()
