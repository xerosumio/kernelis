"""Internet traffic of each Docker container, apart from the calls between containers.

Docker counts what a container sent and received, not with whom. This counts it in the kernel, with two
nftables tables of our own that only count: their chains accept everything and drop, change or log
nothing. Off by default (install.sh --app-traffic); needs the `nft` command. Called once a minute by
docker_containers.py.

Why not from the list of connections: a counter per container costs the same however many connections
there are, and nothing of a short connection is missed.

  table inet kernelis_traffic     forward: between a container and a public address, per container
                                  input / output: a proxy that runs on the host <-> a container
  table bridge kernelis_traffic   a proxy that runs in a container <-> the containers behind it (same
                                  Docker network, so never routed). Where the kernel shows such packets to
                                  the inet table too (bridge-nf-call-iptables), they are counted there

A request that comes in through a proxy (Traefik, nginx, Cloudflare Tunnel ...) reaches the application
from the proxy, not from the internet: it is counted between the two, as "gateway" traffic.

Metrics (bytes; the server's own network, load balancers and VPN peers have private addresses: not counted):
  axioryn_app_traffic_up{reason}                                        1 counting; 0 with why not (no-nft | failed)
  axioryn_container_public_receive_bytes_total / _transmit_bytes_total{container}
  axioryn_container_gateway_receive_bytes_total / _transmit_bytes_total{container, gateway}
                                                                        gateway = the proxy's container, "host" = on the host
Reported for running containers whose networks are all Docker bridges (not host, macvlan, overlay).
IPv6: public traffic only.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys

TABLE = "kernelis_traffic"
# never the internet
PRIVATE4 = "{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }"
PRIVATE6 = "{ ::/127, fc00::/7, fe80::/10, ff00::/8 }"
MAX_IPS, MAX_PAIRS = 4096, 16384
IDLE = "1h"  # an address that was silent for so long leaves its set (a new container may get it)

# programs that bring requests in from outside; of an image name, the last part without the tag
PROXY_IMAGE = re.compile(r"^(traefik|caddy|haproxy|envoy|cloudflared|kong|apisix|ngrok|frpc|nginx-proxy|nginx-proxy-manager|swag)([-_.].*)?$")
# also images that mostly hold an application's own pages: a proxy only when they have the web ports
WEB_IMAGE = re.compile(r"^(.*[-_.])?(nginx|openresty|httpd|apache)([-_.].*)?$")
PROXY_PROGRAM = {"nginx", "openresty", "traefik", "caddy", "haproxy", "envoy", "cloudflared", "httpd", "apache2", "kong", "ngrok", "frpc"}
WEB_PORTS = {"80", "443"}
RETRY = 60  # runs (minutes) before tables the kernel refused are tried again
CALL_IPTABLES = "/proc/sys/net/bridge/bridge-nf-call-iptables"


def nft(args: list, script: str | None = None):
    """(exit code, stdout, stderr) of nft; code 127 when it is not installed."""
    env = dict(os.environ, PATH=os.environ.get("PATH", "") + ":/usr/sbin:/sbin", LC_ALL="C")
    try:
        p = subprocess.run(["nft"] + args, input=script, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, timeout=10, env=env)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", "nft not found"
    except (OSError, subprocess.SubprocessError) as e:
        return 1, "", str(e)


def is_proxy_image(image: str, host_ports: set) -> bool:
    name = (image or "").split("@")[0].rsplit("/", 1)[-1].split(":")[0].lower()
    return bool(PROXY_IMAGE.match(name)) or bool(WEB_IMAGE.match(name) and WEB_PORTS & host_ports)


def host_proxy(proc: str = "/proc") -> bool:
    """Does a proxy run on the host itself (or in a container with the host's network)?"""
    try:
        host = os.readlink(os.path.join(proc, "1", "ns", "net"))
        pids = [d for d in os.listdir(proc) if d.isdigit()]
    except OSError:
        return False
    for d in pids:
        try:
            with open(os.path.join(proc, d, "comm"), encoding="utf-8", errors="replace") as f:
                if f.read().strip() in PROXY_PROGRAM and os.readlink(os.path.join(proc, d, "ns", "net")) == host:
                    return True
        except OSError:
            continue
    return False


def topology(details: list, networks: list) -> dict:
    """What to count, from Docker's containers (inspect) and networks: the bridges' subnets, the name of the
    container behind each address, and which of them are proxies."""
    bridges = {n.get("Name") for n in networks if n.get("Driver") == "bridge"}
    subnets = []
    for n in networks:
        if n.get("Driver") != "bridge":
            continue
        for c in ((n.get("IPAM") or {}).get("Config") or []):
            try:
                subnets.append(ipaddress.ip_network(c.get("Subnet") or "", strict=False))
            except ValueError:
                continue
    names, by_ip, gateways = [], {}, []
    for d in details:
        nets = (d.get("NetworkSettings") or {}).get("Networks") or {}
        if (d.get("State") or {}).get("Status") != "running" or not nets or not all(n in bridges for n in nets):
            continue
        name = (d.get("Name") or d["Id"][:12]).lstrip("/")
        ips = [ip for n in nets.values() for ip in (n.get("IPAddress"), n.get("GlobalIPv6Address")) if ip]
        if not ips:
            continue
        names.append(name)
        for ip in ips:
            by_ip[str(ipaddress.ip_address(ip))] = name
        ports = {b.get("HostPort", "") for binds in ((d.get("NetworkSettings") or {}).get("Ports") or {}).values() for b in binds or []}
        if is_proxy_image((d.get("Config") or {}).get("Image", ""), ports):
            gateways += [ip for ip in ips if ":" not in ip]
    return {
        "nets4": sorted(str(n) for n in ipaddress.collapse_addresses([n for n in subnets if n.version == 4])),
        "nets6": sorted(str(n) for n in ipaddress.collapse_addresses([n for n in subnets if n.version == 6])),
        "names": sorted(names), "by_ip": by_ip, "gateways": sorted(gateways),
    }


def counter_set(name: str, kind: str, size: int) -> str:
    return "  set %s { type %s; size %d; flags dynamic,timeout; timeout %s; }\n" % (name, kind, size, IDLE)


def scripts(t: dict, on_host: bool, bridged: bool) -> dict:
    """The two tables as nft input: {"inet": ..., "bridge": ... or ""}. Each replaces the table as a whole.
    `bridged`: the inet table sees the packets between containers of one network."""
    def table(family: str, body: str) -> str:
        return "table %s %s\ndelete table %s %s\ntable %s %s {\n%s}\n" % (family, TABLE, family, TABLE, family, TABLE, body)

    def chain(name: str, hook: str, rules: list) -> str:
        # after the filters (priority 0): what they dropped is not counted
        return "  chain %s {\n    type filter hook %s priority 300; policy accept;\n%s  }\n" % (name, hook, "".join("    %s\n" % r for r in rules))

    pairs = []
    if t["gateways"]:
        gw = "{ %s }" % ", ".join(t["gateways"])
        pairs = ["ip saddr %s update @pairs { ip saddr . ip daddr counter }" % gw,
                 "ip saddr != %s ip daddr %s update @pairs { ip saddr . ip daddr counter }" % (gw, gw)]
    sets, forward = "", []
    if t["nets4"]:
        nets = "{ %s }" % ", ".join(t["nets4"])
        sets += counter_set("out4", "ipv4_addr", MAX_IPS) + counter_set("in4", "ipv4_addr", MAX_IPS)
        forward += ["ip saddr %s ip daddr != %s update @out4 { ip saddr counter }" % (nets, PRIVATE4),
                    "ip daddr %s ip saddr != %s update @in4 { ip daddr counter }" % (nets, PRIVATE4)]
    if t["nets6"]:
        nets6 = "{ %s }" % ", ".join(t["nets6"])
        sets += counter_set("out6", "ipv6_addr", MAX_IPS) + counter_set("in6", "ipv6_addr", MAX_IPS)
        forward += ["ip6 saddr %s ip6 daddr != %s ip6 daddr != %s update @out6 { ip6 saddr counter }" % (nets6, PRIVATE6, nets6),
                    "ip6 daddr %s ip6 saddr != %s ip6 saddr != %s update @in6 { ip6 daddr counter }" % (nets6, PRIVATE6, nets6)]
    if pairs and bridged:
        sets += counter_set("pairs", "ipv4_addr . ipv4_addr", MAX_PAIRS)
        forward += ["ip saddr %s ip daddr %s %s" % (nets, nets, "jump gateways")] if t["nets4"] else []
    body = sets
    if pairs and bridged and t["nets4"]:
        body += "  chain gateways {\n%s  }\n" % "".join("    %s\n" % r for r in pairs)
    body += chain("forward", "forward", forward)
    if on_host and t["nets4"]:
        # only connections the host opened: not what containers ask of the host
        body = counter_set("host_to", "ipv4_addr", MAX_IPS) + counter_set("host_from", "ipv4_addr", MAX_IPS) + body
        body += chain("host_out", "output", ["ip daddr %s ct direction original update @host_to { ip daddr counter }" % nets])
        body += chain("host_in", "input", ["ip saddr %s ct direction reply update @host_from { ip saddr counter }" % nets])
    bridge = ""
    if pairs and not bridged:
        bridge = table("bridge", counter_set("pairs", "ipv4_addr . ipv4_addr", MAX_PAIRS) + chain("forward", "forward", pairs))
    return {"inet": table("inet", body), "bridge": bridge}


def read_counters(text: str) -> dict:
    """`nft -j list table`: {"out4 172.18.0.5": bytes, "pairs 172.18.0.2 172.18.0.5": bytes}."""
    out: dict = {}
    for item in json.loads(text).get("nftables", []):
        s = item.get("set") or {}
        for e in s.get("elem") or []:
            e = e.get("elem") if isinstance(e, dict) else None
            if not e or "counter" not in e:
                continue
            v = e.get("val")
            key = v.get("concat") if isinstance(v, dict) else [v]
            out["%s %s" % (s["name"], " ".join(str(k) for k in key))] = int(e["counter"]["bytes"])
    return out


def add_up(counters: dict, last: dict, t: dict, totals: dict) -> None:
    """Add what each counter grew by to the totals of the containers that have the addresses now.
    totals: {"public": {container: [in, out]}, "gateway": {"container gateway": [in, out]}}."""
    gw = set(t["gateways"])
    for key, value in counters.items():
        before = last.get(key, 0)
        grew = value - before if value >= before else value  # smaller: it left the set and came back
        if grew <= 0:
            continue
        kind, *ips = key.split(" ")
        who = [t["by_ip"].get(ip) for ip in ips]
        if None in who:
            continue
        if kind == "pairs":
            # two proxies in a row: the one that is asked is behind the other in both directions, so both get it
            for gateway, app, side in ((0, 1, 0), (1, 0, 1)):
                if ips[gateway] in gw and who[0] != who[1]:
                    totals["gateway"].setdefault("%s %s" % (who[app], who[gateway]), [0, 0])[side] += grew
        elif kind in ("host_to", "host_from"):
            totals["gateway"].setdefault("%s host" % who[0], [0, 0])[0 if kind == "host_to" else 1] += grew
        else:
            totals["public"].setdefault(who[0], [0, 0])[0 if kind.startswith("in") else 1] += grew


def collect(details: list, networks: list, metrics, state: dict, run=nft, proc: str = "/proc") -> None:
    """`state` is this module's own part of the collector's state."""
    def up(v: int, reason: str = "") -> None:
        metrics.add("axioryn_app_traffic_up", v, "1 while the internet traffic of each container is counted; else why not.", reason=reason)

    t = topology(details, networks)
    totals = state.setdefault("totals", {})
    totals.setdefault("public", {})
    totals.setdefault("gateway", {})

    counters, there = {}, {}
    for family in ("inet", "bridge"):
        code, out, _err = run(["-j", "list", "table", family, TABLE])
        if code == 127:
            up(0, "no-nft")
            return
        there[family] = code == 0
        if code == 0:
            counters[family] = read_counters(out)

    last = state.get("last") or {}
    for family, c in counters.items():
        add_up(c, last.get(family) or {}, t, totals)
    state["last"] = counters

    # the tables follow the networks, the proxies and this file; replacing one starts its counters at 0
    try:
        with open(CALL_IPTABLES, encoding="ascii") as f:
            bridged = f.read().strip() == "1"
    except OSError:
        bridged = False
    want = scripts(t, host_proxy(proc), bridged)
    made = state.setdefault("made", {})
    refused = state.setdefault("refused", {})
    failed = False
    for family, script in want.items():
        mark = hashlib.sha256(script.encode("utf-8")).hexdigest() if script else ""
        if (there[family] and made.get(family) == mark) or (not script and not there[family]):
            continue
        no = refused.get(family) or {}
        if script and no.get("mark") == mark and no.get("runs", 0) < RETRY:  # not every minute, with a line in the journal each time
            no["runs"] += 1
            failed = True
            continue
        code, _out, err = run(["-f", "-"], script) if script else run(["delete", "table", family, TABLE])
        if code == 0:
            made[family] = mark
            refused.pop(family, None)
            state["last"].pop(family, None)
        else:
            made.pop(family, None)
            refused[family] = {"mark": mark, "runs": 1}
            print("app_traffic: nft (%s): %s" % (family, (err.strip().splitlines() or ["exit %d" % code])[0][:300]), file=sys.stderr)
            failed = True
    if failed and not there["inet"] and "inet" not in made:
        up(0, "failed")
        return
    up(1, "no-gateway" if failed else "")

    alive = set(t["names"])
    totals["public"] = {n: totals["public"].get(n, [0, 0]) for n in t["names"]}
    totals["gateway"] = {k: v for k, v in totals["gateway"].items() if k.split(" ")[0] in alive}
    for name, (rx, tx) in sorted(totals["public"].items()):
        metrics.add("axioryn_container_public_receive_bytes_total", rx, "Bytes received from public addresses.", "counter", container=name)
        metrics.add("axioryn_container_public_transmit_bytes_total", tx, "Bytes sent to public addresses.", "counter", container=name)
    for key, (rx, tx) in sorted(totals["gateway"].items()):
        name, gateway = key.split(" ")
        metrics.add("axioryn_container_gateway_receive_bytes_total", rx, "Bytes received from a proxy in front of it.", "counter", container=name, gateway=gateway)
        metrics.add("axioryn_container_gateway_transmit_bytes_total", tx, "Bytes sent to a proxy in front of it.", "counter", container=name, gateway=gateway)
