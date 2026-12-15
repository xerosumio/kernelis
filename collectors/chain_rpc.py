"""chain_rpc: Substrate (Aura + GRANDPA) chain status from the node's local JSON-RPC.

Only safe, read-only RPC methods are used; nothing on the node has to change.
Runs every minute on each chain node:

  - which chain: genesis hash (unique, also for private chains) + system_chain name
  - best / finalized height, peers, syncing, version, roles, pending extrinsics
  - RPC latency of this run
  - block authorship: every new block's Aura pre-runtime digest holds its slot;
    author = authorities[slot % len(authorities)]. Gaps between consecutive slots
    are missed slots, charged to the authority whose turn it was.

Config (farsight.json -> "chain"): {"enabled": true, "urls": ["http://127.0.0.1:9944"]}
With no node listening the collector reports nothing.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

DEFAULT_URLS = ("http://127.0.0.1:9944", "http://127.0.0.1:9933")
MAX_BLOCKS_PER_RUN = 300  # catch-up limit (~30 min of 6 s blocks)


class Rpc:
    def __init__(self, url: str, timeout: float = 4.0):
        self.url = url
        self.timeout = timeout
        self.latencies = []

    def call(self, method: str, params=None):
        body = json.dumps({"id": 1, "jsonrpc": "2.0", "method": method, "params": params or []}).encode()
        req = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json"})
        t = time.monotonic()
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            out = json.loads(r.read().decode())
        self.latencies.append(time.monotonic() - t)
        if "error" in out:
            raise RuntimeError("%s: %s" % (method, out["error"]))
        return out.get("result")


# ------------------------------------------------------------------ SCALE bits
def _compact(b: bytes, i: int):
    """SCALE compact integer at b[i:] -> (value, next index)."""
    mode = b[i] & 3
    if mode == 0:
        return b[i] >> 2, i + 1
    if mode == 1:
        return int.from_bytes(b[i:i + 2], "little") >> 2, i + 2
    if mode == 2:
        return int.from_bytes(b[i:i + 4], "little") >> 2, i + 4
    n = (b[i] >> 2) + 4
    return int.from_bytes(b[i + 1:i + 1 + n], "little"), i + 1 + n


def aura_slot(digest_logs) -> int | None:
    """Slot from the Aura PreRuntime digest item (0x06 'aura' <compact len> <u64 slot>)."""
    for log in digest_logs or []:
        b = bytes.fromhex(log[2:] if log.startswith("0x") else log)
        if len(b) > 5 and b[0] == 6 and b[1:5] == b"aura":
            n, j = _compact(b, 5)
            if n >= 8:
                return int.from_bytes(b[j:j + 8], "little")
    return None


def decode_authorities(hex_result: str) -> list:
    """SCALE Vec<[u8; 32]> -> ['0x…', …]."""
    b = bytes.fromhex(hex_result[2:] if hex_result.startswith("0x") else hex_result)
    if not b:
        return []
    n, i = _compact(b, 0)
    return ["0x" + b[i + k * 32:i + (k + 1) * 32].hex() for k in range(n) if i + (k + 1) * 32 <= len(b)]


def decode_u64(hex_result: str) -> int | None:
    b = bytes.fromhex(hex_result[2:] if hex_result.startswith("0x") else hex_result)
    return int.from_bytes(b[:8], "little") if len(b) >= 8 else None


# ------------------------------------------------------------------ collect
def find_node(urls):
    for url in urls:
        rpc = Rpc(url, timeout=2.0)
        try:
            rpc.call("system_chain")
            return Rpc(url)
        except (urllib.error.URLError, OSError, ValueError, RuntimeError):
            continue
    return None


def track_blocks(rpc: Rpc, st: dict, best: int, authorities: list, genesis: str, slot_ms=None) -> None:
    """Walk new blocks since the last run; count authored blocks and missed slots per authority."""
    if not authorities:
        return
    cs = st.setdefault("chains", {}).setdefault(genesis, {})
    authored = cs.setdefault("authored", {})
    missed = cs.setdefault("missed", {})
    last_block = cs.setdefault("last_block", {})
    prev_height = cs.get("height")
    if prev_height is None or best - prev_height > MAX_BLOCKS_PER_RUN or best < prev_height:
        prev_height = max(0, best - 1)  # first run / long gap / reorg: start fresh at the tip
        cs["slot"] = None
    prev_slot = cs.get("slot")
    n = len(authorities)
    for h in range(prev_height + 1, best + 1):
        header = rpc.call("chain_getHeader", [rpc.call("chain_getBlockHash", [h])])
        slot = aura_slot((header or {}).get("digest", {}).get("logs"))
        if slot is None:
            continue
        who = authorities[slot % n]
        authored[who] = authored.get(who, 0) + 1
        last_block[who] = [h, slot * slot_ms / 1000 if slot_ms else time.time()]  # Aura: slot x duration = block time
        if prev_slot is not None and slot > prev_slot + 1:
            for s in range(prev_slot + 1, min(slot, prev_slot + 1 + 10 * n)):
                w = authorities[s % n]
                missed[w] = missed.get(w, 0) + 1
        prev_slot = slot
    cs["height"] = best
    cs["slot"] = prev_slot


def collect(cfg: dict, metrics, state: dict, now=None, rpc=None) -> None:
    rpc = rpc or find_node(cfg.get("urls") or DEFAULT_URLS)
    if rpc is None:
        return  # no chain node on this server
    genesis = rpc.call("chain_getBlockHash", [0])
    name = rpc.call("system_chain")
    health = rpc.call("system_health") or {}
    version = rpc.call("system_version")
    roles = rpc.call("system_nodeRoles") or []
    best = int((rpc.call("chain_getHeader") or {}).get("number", "0x0"), 16)
    fin_hash = rpc.call("chain_getFinalizedHead")
    finalized = int((rpc.call("chain_getHeader", [fin_hash]) or {}).get("number", "0x0"), 16)
    try:
        pending = len(rpc.call("author_pendingExtrinsics") or [])
    except RuntimeError:
        pending = None
    try:
        authorities = decode_authorities(rpc.call("state_call", ["AuraApi_authorities", "0x"]))
        slot_ms = decode_u64(rpc.call("state_call", ["AuraApi_slot_duration", "0x"]))
    except RuntimeError:
        authorities, slot_ms = [], None

    track_blocks(rpc, state, best, authorities, genesis, slot_ms)

    lb = {"chain_genesis": genesis}
    metrics.add("axioryn_chain_info", 1, "Chain node: which chain (genesis hash) and what node.",
                chain_genesis=genesis, chain_name=name, node_version=version, roles=",".join(roles))
    metrics.add("axioryn_chain_best_height", best, "Best block seen by this node.", **lb)
    metrics.add("axioryn_chain_finalized_height", finalized, "Finalized block seen by this node.", **lb)
    metrics.add("axioryn_chain_peers", health.get("peers", 0), "Connected peers.", **lb)
    metrics.add("axioryn_chain_syncing", 1 if health.get("isSyncing") else 0, "1 while the node is syncing.", **lb)
    metrics.add("axioryn_chain_pending_extrinsics", pending, "Extrinsics waiting in the pool.", **lb)
    metrics.add("axioryn_chain_rpc_latency_seconds", max(rpc.latencies) if rpc.latencies else None,
                "Slowest RPC call of this run.", **lb)
    metrics.add("axioryn_chain_authorities", len(authorities), "Aura authorities in the current set.", **lb)
    metrics.add("axioryn_chain_slot_duration_seconds", slot_ms / 1000 if slot_ms else None, "Aura slot duration.", **lb)
    cs = state.get("chains", {}).get(genesis, {})
    for i, who in enumerate(authorities):
        a = {"chain_genesis": genesis, "authority": who, "index": str(i)}
        metrics.add("axioryn_chain_authored_blocks_total", cs.get("authored", {}).get(who, 0),
                    "Blocks authored, counted by this node since it started tracking.", "counter", **a)
        metrics.add("axioryn_chain_missed_slots_total", cs.get("missed", {}).get(who, 0),
                    "Slots the authority should have filled but no block appeared.", "counter", **a)
        last = cs.get("last_block", {}).get(who)
        if last:
            metrics.add("axioryn_chain_last_authored_height", last[0], "Height of the authority's latest block.", **a)
            metrics.add("axioryn_chain_last_authored_timestamp_seconds", int(last[1]), "When that block was seen.", **a)
