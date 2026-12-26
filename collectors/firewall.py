"""firewall: the host's own inbound firewall, read-only (part of host_security).

Sources (whatever exists; nothing is changed):
  iptables-save / ip6tables-save   the filter and nat tables; also what ufw, firewalld (iptables
                                   backend) and Docker write, legacy or nft-backed
  nft -j list ruleset              tables made with nft directly (firewalld's nftables backend,
                                   nftables.service); tables iptables-nft made are left to iptables-save

For each listening port (all / public addresses) it works out what a NEW connection from the
internet gets on the INPUT path:
  open      accepted from anywhere
  limited   accepted only from some sources (listed), dropped for the rest
  blocked   dropped / rejected
Ports Docker publishes (nat DNAT) never pass INPUT: they go through FORWARD, where only DOCKER-USER
can stop them; they are judged by DOCKER-USER (via="docker").

Rules this cannot follow exactly (rate limits, marks, owner, ...) are taken the cautious way: an
ACCEPT behind them counts as accepting, a DROP behind them does not count as blocking.
"""

from __future__ import annotations

import ipaddress
import json
import shlex
import shutil
import subprocess

import app_traffic

MAX_RULES = 150
MAX_DEPTH = 20
BUILTIN = {"INPUT", "FORWARD", "OUTPUT", "PREROUTING", "POSTROUTING"}
TERMINAL = {"ACCEPT", "DROP", "REJECT", "RETURN"}
XT_TABLES = {"filter", "nat", "mangle", "raw", "security"}
PROTO_NUM = {"6": "tcp", "17": "udp", "1": "icmp", "58": "ipv6-icmp"}

# a rule: {"proto", "dports": [(lo, hi)] | None, "src": [cidr|ipset:name] | None, "ok": bool (can match a new
#          internet connection at all), "cond": bool (extra conditions we cannot judge), "target", "goto",
#          "comment", "iface", "dnat": bool}
YES, NO, SRC, COND = "yes", "no", "src", "cond"


def _run(cmd: list) -> str | None:
    if not shutil.which(cmd[0]):
        return None
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None


def _ports(spec: str) -> list:
    out = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        lo_s, sep, hi_s = part.replace("-", ":").partition(":")
        try:
            lo = int(lo_s) if lo_s else 0
            hi = int(hi_s) if hi_s else (65535 if sep else lo)
        except ValueError:
            return []
        out.append((lo, hi))
    return out


def _new_rule() -> dict:
    return {"proto": None, "dports": None, "src": None, "ok": True, "cond": False, "target": "", "goto": False,
            "comment": "", "iface": "", "dnat": False}


def _internet_source(cidrs: list) -> bool:
    """True when the list covers the whole internet (0.0.0.0/0, ::/0)."""
    for c in cidrs:
        try:
            if ipaddress.ip_network(c, strict=False).prefixlen == 0:
                return True
        except ValueError:
            pass
    return False


def _addr_matches_server(cidrs: list) -> bool:
    """Can a packet from the internet to this server have one of these destination addresses?"""
    for c in cidrs:
        try:
            n = ipaddress.ip_network(c, strict=False)
        except ValueError:
            return True
        if not (n.is_multicast or n.is_link_local or n.is_loopback or str(n) == "255.255.255.255/32"):
            return True
    return False


# ------------------------------------------------------------------ iptables-save
def parse_iptables_save(text: str) -> dict:
    """{table: {chain: {"policy": str | None, "rules": [rule]}}}"""
    tables, table = {}, None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line == "COMMIT":
            continue
        if line.startswith("*"):
            table = tables.setdefault(line[1:], {})
            continue
        if table is None:
            continue
        if line.startswith(":"):
            name, policy = (line[1:].split() + ["-"])[:2]
            table[name] = {"policy": None if policy == "-" else policy, "rules": []}
            continue
        if line.startswith("-A "):
            try:
                toks = shlex.split(line)
            except ValueError:
                continue
            chain = toks[1]
            table.setdefault(chain, {"policy": None, "rules": []})["rules"].append(_parse_xt(toks[2:]))
    return tables


def _parse_xt(toks: list) -> dict:
    r = _new_rule()
    i, neg = 0, False
    while i < len(toks):
        t = toks[i]
        arg = toks[i + 1] if i + 1 < len(toks) else ""
        if t == "!":
            neg = True
            i += 1
            continue
        step = 2
        if t in ("-p", "--protocol"):
            if neg:
                r["cond"] = True
            else:
                r["proto"] = PROTO_NUM.get(arg, arg.lower())
                if r["proto"] in ("all", "0"):
                    r["proto"] = None
        elif t in ("-s", "--source", "--src"):
            cidrs = arg.split(",")
            if not neg and not _internet_source(cidrs):
                r["src"] = cidrs
        elif t in ("-d", "--destination", "--dst"):
            if not neg and not _addr_matches_server(arg.split(",")):
                r["ok"] = False
        elif t in ("-i", "--in-interface"):
            lo = arg in ("lo", "lo+")
            if lo and not neg:
                r["ok"] = False
            elif not neg and not lo:
                r["iface"] = arg
        elif t in ("--dport", "--destination-port", "--dports", "--destination-ports", "--ports"):
            if neg:
                r["cond"] = True
            else:
                r["dports"] = _ports(arg)
        elif t in ("--sport", "--source-port", "--sports", "--source-ports"):
            r["cond"] = True
        elif t in ("--state", "--ctstate"):
            states = {s.upper() for s in arg.split(",")}
            new = bool(states & {"NEW", "UNTRACKED"})
            if new == neg:
                r["ok"] = False
        elif t == "--syn":
            if neg:
                r["ok"] = False
            step = 1
        elif t == "--tcp-flags":
            r["cond"] = True
            step = 3
        elif t in ("--dst-type", "--src-type"):
            types = {s.upper() for s in arg.split(",")}
            if t == "--src-type":
                hit = bool(types & {"UNICAST"}) or not types & {"LOCAL", "BROADCAST", "MULTICAST", "ANYCAST"}
            else:
                hit = bool(types & {"LOCAL", "UNICAST"})
            if hit == neg:
                r["ok"] = False
        elif t == "--match-set":
            direction = toks[i + 2] if i + 2 < len(toks) else ""
            if "src" in direction.split(",") and not neg:
                r["src"] = ["ipset:" + arg]
            else:
                r["cond"] = True
            step = 3
        elif t == "--comment":
            r["comment"] = arg
        elif t in ("-j", "--jump", "-g", "--goto"):
            r["target"] = arg
            r["goto"] = t in ("-g", "--goto")
            if arg == "DNAT":
                r["dnat"] = True
        elif t in ("-m", "--match"):
            if arg not in ("tcp", "udp", "multiport", "state", "conntrack", "comment", "addrtype", "set", "icmp",
                           "icmp6", "limit", "hashlimit", "connlimit", "recent"):
                r["cond"] = True
        elif t in ("--to-destination", "--to", "--reject-with", "--log-prefix", "--log-level", "--icmp-type",
                   "--icmpv6-type", "--limit", "--limit-burst", "--name", "--seconds", "--hitcount", "--mask",
                   "--connlimit-above", "--connlimit-mask", "--hashlimit-name", "--hashlimit-above",
                   "--hashlimit-upto", "--hashlimit-mode", "--hashlimit-burst", "--set-xmark", "--set-mark",
                   "--to-ports", "--nflog-group", "--nflog-prefix", "-o", "--out-interface"):
            if t in ("--limit", "--name", "--seconds", "--hitcount", "--connlimit-above", "--hashlimit-above",
                     "--hashlimit-upto"):
                r["cond"] = True
        elif t in ("--set", "--update", "--rcheck", "--remove", "--rsource", "--rdest", "--reap", "--rttl"):
            r["cond"] = True
            step = 1
        elif t.startswith("-"):
            r["cond"] = True  # an option we do not know
            step = 1 if arg.startswith("-") or not arg else 2
        neg = False
        i += step
    return r


# ------------------------------------------------------------------ nft -j list ruleset
def parse_nft(text: str, skip_xt: bool) -> list:
    """Native nft input base chains: [(table_key, chain_name, {chain: {"policy", "rules"}})]."""
    try:
        items = json.loads(text).get("nftables", [])
    except (ValueError, AttributeError):
        return []
    chains, base = {}, []
    for it in items:
        c = it.get("chain")
        if c:
            fam, tbl = c.get("family"), c.get("table")
            if tbl == app_traffic.TABLE:
                continue  # the agent's own counters: nothing is filtered there
            if skip_xt and fam in ("ip", "ip6") and tbl in XT_TABLES:
                continue
            key = (fam, tbl)
            chains.setdefault(key, {})[c["name"]] = {"policy": (c.get("policy") or "accept").upper() if c.get("hook") else None, "rules": []}
            if c.get("hook") == "input" and c.get("type", "filter") == "filter" and fam in ("inet", "ip", "ip6"):
                base.append((key, c["name"], c.get("prio", 0)))
    for it in items:
        r = it.get("rule")
        if not r:
            continue
        key = (r.get("family"), r.get("table"))
        ch = chains.get(key, {}).get(r.get("chain"))
        if ch is not None:
            ch["rules"].append(_parse_nft_rule(r.get("expr", []), r.get("comment", "")))
    base.sort(key=lambda b: b[2])
    return [(key, name, chains[key]) for key, name, _ in base]


def _nft_values(right) -> list:
    """Right-hand side of an nft match as a list of strings / (lo, hi) / cidr strings."""
    if isinstance(right, dict):
        if "set" in right:
            out = []
            for v in right["set"]:
                out += _nft_values(v)
            return out
        if "range" in right:
            lo, hi = right["range"]
            return [(int(lo), int(hi))] if isinstance(lo, int) and isinstance(hi, int) else []
        if "prefix" in right:
            p = right["prefix"]
            return ["%s/%s" % (p.get("addr"), p.get("len"))]
        return []
    if isinstance(right, list):
        out = []
        for v in right:
            out += _nft_values(v)
        return out
    return [right]


def _parse_nft_rule(exprs: list, comment: str) -> dict:
    r = _new_rule()
    r["comment"] = comment or ""
    for e in exprs:
        if "match" in e:
            m = e["match"]
            op, left, vals = m.get("op", "=="), m.get("left", {}), _nft_values(m.get("right"))
            neg = op == "!="
            if "payload" in left:
                field, proto = left["payload"].get("field"), left["payload"].get("protocol")
                if field == "dport":
                    if neg:
                        r["cond"] = True
                    else:
                        r["proto"] = proto if proto in ("tcp", "udp") else r["proto"]
                        r["dports"] = [v if isinstance(v, tuple) else (int(v), int(v)) for v in vals if isinstance(v, (int, tuple))]
                elif field == "saddr":
                    cidrs = [str(v) for v in vals]
                    if not neg and not _internet_source(cidrs):
                        r["src"] = cidrs
                elif field == "daddr":
                    if not neg and not _addr_matches_server([str(v) for v in vals]):
                        r["ok"] = False
                elif field == "sport":
                    r["cond"] = True
                else:
                    r["cond"] = True
            elif "meta" in left:
                key = left["meta"].get("key")
                if key in ("l4proto", "protocol", "nfproto"):
                    names = {PROTO_NUM.get(str(v), str(v)) for v in vals}
                    if key == "l4proto":
                        if neg:
                            r["cond"] = True
                        elif len(names) == 1:
                            r["proto"] = names.pop()
                        else:
                            r["proto"] = "|".join(sorted(names))
                elif key in ("iifname", "iif"):
                    lo = any(str(v) in ("lo", "lo*") for v in vals)
                    if lo and not neg:
                        r["ok"] = False
                    elif not lo and not neg:
                        r["iface"] = ",".join(str(v) for v in vals)
                elif key == "iiftype":
                    if not neg and "loopback" in [str(v) for v in vals]:
                        r["ok"] = False
                else:
                    r["cond"] = True
            elif "ct" in left:
                if left["ct"].get("key") == "state":
                    flat = set()
                    for v in vals:
                        flat |= set(v) if isinstance(v, list) else {str(v)}
                    new = bool(flat & {"new", "untracked"})
                    if new == neg:
                        r["ok"] = False
                else:
                    r["cond"] = True
            elif "fib" in left:
                # fib daddr type local / broadcast / multicast
                vs = {str(v) for v in vals}
                hit = bool(vs & {"local", "unicast"})
                if hit == neg:
                    r["ok"] = False
            else:
                r["cond"] = True
        elif "accept" in e:
            r["target"] = "ACCEPT"
        elif "drop" in e:
            r["target"] = "DROP"
        elif "reject" in e:
            r["target"] = "REJECT"
        elif "return" in e:
            r["target"] = "RETURN"
        elif "jump" in e:
            r["target"] = e["jump"].get("target", "")
        elif "goto" in e:
            r["target"] = e["goto"].get("target", "")
            r["goto"] = True
        elif "dnat" in e:
            r["dnat"] = True
        elif any(k in e for k in ("counter", "log", "comment", "limit", "meter", "set", "mangle", "notrack", "queue")):
            if "limit" in e or "meter" in e:
                r["cond"] = True
        elif "xt" in e:
            r["cond"] = True
    return r


# ------------------------------------------------------------------ evaluation
def _match(rule: dict, proto: str, port: int) -> str:
    if not rule["ok"]:
        return NO
    if rule["proto"] and proto not in rule["proto"].split("|"):
        return NO
    if rule["dports"] is not None and not any(lo <= port <= hi for lo, hi in rule["dports"]):
        return NO
    if rule["src"] is not None:
        return SRC
    return COND if rule["cond"] else YES


def walk(chains: dict, name: str, proto: str, port: int, depth: int = 0) -> tuple:
    """(verdict, limited_sources): verdict = ACCEPT | DROP | RETURN (fell through a user chain)."""
    chain = chains.get(name)
    allowed = []
    if chain is None or depth > MAX_DEPTH:
        return "RETURN", allowed
    for rule in chain["rules"]:
        m = _match(rule, proto, port)
        if m == NO:
            continue
        t = rule["target"]
        if t == "ACCEPT":
            if m == SRC:
                allowed += rule["src"]
                continue
            return "ACCEPT", allowed  # yes, or cond (cautious: counts as accepting)
        if t in ("DROP", "REJECT"):
            if m == YES:
                return "DROP", allowed
            continue
        if t == "RETURN":
            if m == YES:
                return "RETURN", allowed
            continue
        if t in chains:
            v, sub = walk(chains, t, proto, port, depth + 1)
            if m == SRC:
                if v == "ACCEPT":
                    allowed += rule["src"]
                allowed += sub
                continue
            allowed += sub
            if v == "ACCEPT" or (v == "DROP" and m == YES):
                return v, allowed
            if rule["goto"] and m == YES:
                return "RETURN", allowed
            continue
        # LOG, MARK, ... : not deciding, go on
    policy = chain.get("policy")
    return (policy if policy in ("ACCEPT", "DROP") else "RETURN"), allowed


def judge(paths: list, proto: str, port: int) -> tuple:
    """Every base chain on the path must let the packet through. -> (open | limited | blocked, sources)."""
    sources = []
    for chains, start in paths:
        v, allowed = walk(chains, start, proto, port)
        sources += allowed
        if v == "DROP":
            return ("limited" if sources else "blocked"), sorted(set(sources))
        if v == "RETURN" and chains.get(start, {}).get("policy") == "DROP":
            return ("limited" if sources else "blocked"), sorted(set(sources))
    return "open", []


def docker_published(nat: dict) -> set:
    """(proto, host port) Docker publishes with DNAT (nat table, DOCKER chain)."""
    out = set()
    for rule in (nat.get("DOCKER") or {}).get("rules", []):
        if rule["dnat"] and rule["dports"] and rule["proto"] in ("tcp", "udp"):
            for lo, hi in rule["dports"]:
                if hi - lo < 1024:
                    out |= {(rule["proto"], p) for p in range(lo, hi + 1)}
    return out


def _ports_text(rule: dict) -> str:
    if not rule["dports"]:
        return ""
    return ",".join(str(lo) if lo == hi else "%d-%d" % (lo, hi) for lo, hi in rule["dports"])


def visible_rules(chains: dict, start: str, family: str, out: list, seen: set | None = None, depth: int = 0) -> None:
    """Rules on the input path that let in or keep out NEW connections, for the server page."""
    seen = seen if seen is not None else set()
    if start in seen or depth > MAX_DEPTH or start not in chains:
        return
    seen.add(start)
    for rule in chains[start]["rules"]:
        if not rule["ok"]:
            continue
        t = rule["target"]
        if t in chains:
            visible_rules(chains, t, family, out, seen, depth + 1)
            continue
        if t not in ("ACCEPT", "DROP", "REJECT"):
            continue
        if (rule["proto"] or "").startswith(("icmp", "ipv6-icmp")):
            continue
        # rules about ports or sources, and "accept everything" rules that open the host wide
        wide = t == "ACCEPT" and not rule["proto"] and not rule["dports"] and not rule["src"] and not rule["cond"]
        if not (rule["dports"] or rule["src"] or wide):
            continue
        if len(out) < MAX_RULES:
            out.append({"family": family, "chain": start, "action": t, "proto": rule["proto"] or "all",
                        "ports": _ports_text(rule), "source": ",".join(rule["src"] or []) or "any",
                        "iface": rule["iface"], "comment": rule["comment"][:100], "cond": rule["cond"]})


# ------------------------------------------------------------------ collect
def read_rules(run=_run) -> dict:
    """What the host's firewall tools report: {"v4": tables, "v6": tables, "nft": [...], "backends": [...]}."""
    out = {"v4": {}, "v6": {}, "nft": [], "backends": []}
    v4 = run(["iptables-save"])
    v6 = run(["ip6tables-save"])
    if v4 is not None:
        out["v4"] = parse_iptables_save(v4)
        out["backends"].append("iptables")
    if v6 is not None:
        out["v6"] = parse_iptables_save(v6)
    nft = run(["nft", "-j", "list", "ruleset"])
    if nft:
        out["nft"] = parse_nft(nft, skip_xt=v4 is not None)
        if out["nft"]:
            out["backends"].append("nftables")
    return out


def _filter_paths(rules: dict, family: str) -> list:
    paths = []
    tables = rules["v4" if family == "ipv4" else "v6"]
    filt = tables.get("filter")
    if filt and filt.get("INPUT"):
        paths.append((filt, "INPUT"))
    for key, name, chains in rules["nft"]:
        fam = key[0]
        if fam == "inet" or (fam == "ip" and family == "ipv4") or (fam == "ip6" and family == "ipv6"):
            paths.append((chains, name))
    return paths


def evaluate(rules: dict, listening: list) -> dict:
    """listening: [(proto, port)] on all / public addresses -> ports, filtering, rules."""
    ports = []
    published = docker_published(rules["v4"].get("nat", {}))
    filt4 = rules["v4"].get("filter", {})
    for family in ("ipv4", "ipv6"):
        paths = _filter_paths(rules, family)
        if not paths:
            continue
        targets = set(listening) | (published if family == "ipv4" else set())
        for proto, port in sorted(targets):
            if family == "ipv4" and (proto, port) in published:
                v, allowed = walk(filt4, "DOCKER-USER", proto, port) if "DOCKER-USER" in filt4 else ("RETURN", [])
                verdict = "open" if v != "DROP" else ("limited" if allowed else "blocked")
                ports.append({"family": family, "proto": proto, "port": port, "verdict": verdict,
                              "sources": sorted(set(allowed)) if verdict == "limited" else [], "via": "docker"})
                continue
            verdict, sources = judge(paths, proto, port)
            ports.append({"family": family, "proto": proto, "port": port, "verdict": verdict, "sources": sources,
                          "via": "input"})
    filtering = {}
    for family in ("ipv4", "ipv6"):
        paths = _filter_paths(rules, family)
        if paths:
            # a port nothing should allow: if it is dropped, the firewall filters inbound traffic
            filtering[family] = judge(paths, "tcp", 1)[0] != "open"
    shown = []
    for family, key in (("ipv4", "v4"), ("ipv6", "v6")):
        filt = rules[key].get("filter")
        if filt:
            visible_rules(filt, "INPUT", family, shown)
    for key, name, chains in rules["nft"]:
        visible_rules(chains, name, "nft " + key[0], shown)
    return {"ports": ports, "filtering": filtering, "rules": shown}


def collect(metrics, listening: list, run=_run) -> None:
    """Called by host_security with [(proto, port)] listening on all / public addresses."""
    rules = read_rules(run)
    if not rules["backends"]:
        metrics.add("axioryn_firewall_read", 0, "1 when the host firewall rules could be read.")
        return
    metrics.add("axioryn_firewall_read", 1, "1 when the host firewall rules could be read.",
                backend="+".join(rules["backends"]))
    result = evaluate(rules, listening)
    for family, on in sorted(result["filtering"].items()):
        metrics.add("axioryn_firewall_filtering", 1 if on else 0,
                    "1 when the host firewall drops new inbound connections by default.", family=family)
    for p in result["ports"]:
        metrics.add("axioryn_firewall_port", 1,
                    "What a new connection from the internet gets at the host firewall: open / limited / blocked.",
                    family=p["family"], proto=p["proto"], port=p["port"], verdict=p["verdict"],
                    sources=",".join(p["sources"])[:200], via=p["via"])
    for i, r in enumerate(result["rules"]):
        metrics.add("axioryn_firewall_rule", 1, "Host firewall rules for new inbound connections (input path).",
                    n=i, family=r["family"], chain=r["chain"], action=r["action"], proto=r["proto"], ports=r["ports"],
                    source=r["source"], iface=r["iface"], comment=r["comment"], conditional=str(r["cond"]).lower())
