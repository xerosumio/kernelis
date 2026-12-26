import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "collectors"))

import app_traffic as at  # noqa: E402
import docker_containers as dc  # noqa: E402
import firewall  # noqa: E402
from common import Metrics  # noqa: E402


def box(name, ip, image="me/app:1", ports=(), net="shop", status="running", ip6=""):
    return {"Id": name * 12, "Name": "/" + name, "State": {"Status": status}, "Config": {"Image": image},
            "NetworkSettings": {"Networks": {net: {"IPAddress": ip, "GlobalIPv6Address": ip6}},
                                "Ports": {"80/tcp": [{"HostPort": p} for p in ports] or None}}}


NETWORKS = [{"Name": "shop", "Driver": "bridge", "IPAM": {"Config": [{"Subnet": "172.30.0.0/24"}, {"Subnet": "fd00:1::/64"}]}},
            {"Name": "lan", "Driver": "macvlan", "IPAM": {"Config": [{"Subnet": "192.168.1.0/24"}]}},
            {"Name": "host", "Driver": "host", "IPAM": {"Config": []}}]
BOXES = [box("proxy", "172.30.0.2", "traefik:v3.1", ["80", "443"]), box("app", "172.30.0.3"), box("db", "172.30.0.4", "postgres:16"),
         box("on-lan", "192.168.1.9", net="lan"), box("on-host", "", net="host"), box("gone", "", status="exited")]


def nft_json(**sets):
    return json.dumps({"nftables": [{"metainfo": {}}] + [
        {"set": {"name": n, "elem": [{"elem": {"val": {"concat": k.split(" ")} if " " in k else k, "expires": 9, "counter": {"packets": 1, "bytes": b}}}
                                     for k, b in e.items()]}} for n, e in sets.items()]})


class Nft:
    """The kernel's side: the tables that are there and their counters."""

    def __init__(self, code=0):
        self.tables, self.sets, self.scripts, self.code = set(), {}, [], code

    def __call__(self, args, script=None):
        if self.code == 127:
            return 127, "", "nft not found"
        if args[:3] == ["-j", "list", "table"]:
            return (0, nft_json(**self.sets.get(args[3], {})), "") if args[3] in self.tables else (1, "", "No such file")
        if args[0] == "delete":
            self.tables.discard(args[2])
            return 0, "", ""
        self.scripts.append(script)
        if self.code:
            return self.code, "", "Error: not supported"
        family = script.split()[1]
        self.tables.add(family)
        self.sets[family] = {}
        return 0, "", ""


at.CALL_IPTABLES = "/nonexistent"  # not this machine's setting


def run(nft, state, boxes=BOXES):
    m = Metrics()
    at.collect(boxes, NETWORKS, m, state, run=nft, proc="/nonexistent")
    return {line.rsplit(" ", 1)[0]: float(line.rsplit(" ", 1)[1]) for line in m.render().splitlines() if line and not line.startswith("#")}


def pub(side, name):
    return 'axioryn_container_public_%s_bytes_total{container="%s"}' % (side, name)


def via(side, name, gw):
    return 'axioryn_container_gateway_%s_bytes_total{container="%s",gateway="%s"}' % (side, name, gw)


def test_what_is_counted():
    t = at.topology(BOXES, NETWORKS)
    assert t["names"] == ["app", "db", "proxy"]  # not the ones on the LAN, on the host's network, stopped
    assert t["nets4"] == ["172.30.0.0/24"] and t["nets6"] == ["fd00:1::/64"]
    assert t["gateways"] == ["172.30.0.2"]


def test_proxies_by_image():
    assert at.is_proxy_image("traefik:v3.1", set()) and at.is_proxy_image("ghcr.io/x/cloudflared@sha256:ab", set())
    assert at.is_proxy_image("docker.io/library/nginx:1.27-alpine", {"443"}) and not at.is_proxy_image("nginx:1.27", {"8080"})
    assert not at.is_proxy_image("me/shop:1", {"80", "443"}) and not at.is_proxy_image("postgres:16", set())


def test_the_tables_only_count():
    for bridged in (False, True):
        for text in at.scripts(at.topology(BOXES, NETWORKS), True, bridged).values():
            assert "policy accept" in text or not text
            for word in ("drop", "reject", "policy drop", "dnat", "snat", "masquerade", "log", "queue", "mark set", "flush"):
                assert word not in text.split()
    two = at.scripts(at.topology(BOXES, NETWORKS), False, False)
    assert "@pairs" in two["bridge"] and "@pairs" not in two["inet"]
    one = at.scripts(at.topology(BOXES, NETWORKS), False, True)
    assert one["bridge"] == "" and "@pairs" in one["inet"]  # never counted in both


def test_totals_grow_with_the_counters_and_survive_a_new_table():
    nft, state = Nft(), {}
    first = run(nft, state)
    assert first['axioryn_app_traffic_up{reason=""}'] == 1 and first[pub("receive", "app")] == 0  # counted, nothing yet
    assert len(nft.scripts) == 2 and nft.tables == {"inet", "bridge"}
    nft.sets = {"inet": {"in4": {"172.30.0.3": 100, "172.30.0.2": 7}, "out4": {"172.30.0.3": 900}, "in6": {"fd00:1::3": 5}},
                "bridge": {"pairs": {"172.30.0.2 172.30.0.3": 10, "172.30.0.3 172.30.0.2": 70}}}
    a = run(nft, state)
    assert (a[pub("receive", "app")], a[pub("transmit", "app")], a[pub("receive", "proxy")]) == (100, 900, 7)
    assert (a[via("receive", "app", "proxy")], a[via("transmit", "app", "proxy")]) == (10, 70)
    assert via("receive", "proxy", "app") not in a and len(nft.scripts) == 2  # nothing changed: the tables stay
    assert run(nft, state)[pub("receive", "app")] == 100  # the same counters again add nothing
    # the element timed out and came back (smaller), another proxy appears: a new table, the totals go on
    nft.sets["inet"]["in4"]["172.30.0.3"] = 30
    b = run(nft, state, BOXES + [box("proxy2", "172.30.0.5", "caddy:2")])
    assert b[pub("receive", "app")] == 130 and len(nft.scripts) == 3  # only the table with the proxies
    nft.sets["inet"] = {"in4": {"172.30.0.3": 8}}
    assert run(nft, state, BOXES + [box("proxy2", "172.30.0.5", "caddy:2")])[pub("receive", "app")] == 138
    # someone flushed the ruleset: made again
    nft.tables.clear()
    assert run(nft, state)[pub("receive", "app")] == 138 and nft.tables == {"inet", "bridge"}
    json.dumps(state)  # kept in the collector's state file


def test_a_proxy_on_the_host():
    totals = {"public": {}, "gateway": {}}
    at.add_up({"host_to 172.30.0.3": 5, "host_from 172.30.0.3": 50}, {}, at.topology(BOXES, NETWORKS), totals)
    assert totals == {"public": {}, "gateway": {"app host": [5, 50]}}


def test_no_nft_and_a_kernel_that_refuses():
    assert run(Nft(127), {}) == {'axioryn_app_traffic_up{reason="no-nft"}': 1 - 1}
    nft, state = Nft(1), {}
    for _ in range(5):
        assert run(nft, state) == {'axioryn_app_traffic_up{reason="failed"}': 0}
    assert len(nft.scripts) == 2  # not tried again every minute
    # without the bridge family the public traffic is still counted

    class NoBridge(Nft):
        def __call__(self, args, script=None):
            if script and script.startswith("table bridge"):
                return 1, "", "Error: Operation not supported"
            return super().__call__(args, script)
    out = run(NoBridge(), {})
    assert out['axioryn_app_traffic_up{reason="no-gateway"}'] == 1 and out[pub("receive", "app")] == 0


def test_only_when_asked_for(monkeypatch):
    calls = []
    monkeypatch.setattr(at, "collect", lambda *a, **k: calls.append(a))

    def api(path):
        return {"/containers/json?all=1": [], "/networks": NETWORKS}[path]
    dc.collect({}, Metrics(), {}, api=api)
    assert calls == []
    dc.collect({"app_traffic": True}, Metrics(), {}, api=api)
    assert len(calls) == 1


def test_not_a_firewall():
    """Its chain on the input hook accepts everything: it must not read as "this server filters nothing / something"."""
    text = json.dumps({"nftables": [
        {"chain": {"family": "inet", "table": at.TABLE, "name": "host_in", "type": "filter", "hook": "input", "prio": 300, "policy": "accept"}},
        {"rule": {"family": "inet", "table": at.TABLE, "chain": "host_in", "expr": []}}]})
    assert firewall.parse_nft(text, skip_xt=True) == []
