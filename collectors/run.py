#!/usr/bin/env python3
"""farsight (千里眼) collector runner.

Runs every minute from a systemd timer. Each collector writes its own
node_exporter textfile (<textfile_dir>/axioryn_<name>.prom); node_exporter
serves them and the local vmagent ships them to titan, labelled asset_id. A collector
turned off (install.sh --no-ssh, --no-containers, ...) has its file removed, so nothing stale is sent.

  run.py [-c /etc/kernelis/farsight.json] [--only git_version] [--print]
  run.py -c farsight.json --preview DIR     run once into DIR and show what would be sent; sends nothing
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import socket
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import agent_disk  # noqa: E402
import app_logs  # noqa: E402
import app_vulns  # noqa: E402
import chain_rpc  # noqa: E402
import docker_containers  # noqa: E402
import git_version  # noqa: E402
import host_security  # noqa: E402
import http_access  # noqa: E402
import local_backup  # noqa: E402
import processes  # noqa: E402
import ssh_login  # noqa: E402
import vulns  # noqa: E402
from common import Metrics, load_state, save_state, write_atomic  # noqa: E402

COLLECTORS = {
    "git_version": ("git", git_version.collect),
    "ssh_login": ("ssh", ssh_login.collect),
    "local_backup": ("local_backup", local_backup.collect),
    "http_access": ("http", http_access.collect),
    "chain_rpc": ("chain", chain_rpc.collect),
    "app_logs": ("logs", app_logs.collect),
    "host_security": ("security", host_security.collect),
    "docker_containers": ("docker", docker_containers.collect),
    "processes": ("processes", processes.collect),
    "vulns": ("security", vulns.collect),
    "app_vulns": ("trivy", app_vulns.collect),
}
# run only when named with --only (own timer: kernelis-vulns.timer, every 6 hours)
SLOW = {"vulns", "app_vulns"}


def token_id(cfg: dict) -> str:
    """Which ingest token this agent sends with, as the platform's Settings page names it: the first 16 hex
    digits of the token's SHA-256 (the token itself never leaves the server). "" when it cannot be read."""
    files = [v.get("token_file") for v in cfg.values() if isinstance(v, dict) and v.get("token_file")]
    for path in files + ["/etc/kernelis/ingest-token"]:
        try:
            with open(path, encoding="utf-8") as f:
                token = f.read().strip()
        except OSError:
            continue
        if token:
            return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]
    return ""


def agent_metrics(cfg: dict) -> Metrics:
    """Agent version, plus the server's self-reported inventory when --group was given.

    titan turns axioryn_agent_asset_info into axioryn_asset_info for servers no cloud adapter
    reports (on-prem, other clouds); where gourd reads the cloud tags, those win."""
    m = Metrics()
    m.add("axioryn_agent_info", 1, "Kernelis agent version (hash of the collector files).",
          version=cfg.get("agent_version") or "unknown")
    tid = token_id(cfg)
    if tid:  # Settings -> Agents lists the servers of each token (sha256 prefix: nothing to reuse)
        m.add("axioryn_agent_token", 1, "Which ingest token the agent sends with (first 16 hex digits of its SHA-256).", token_id=tid)
    a = cfg.get("asset") or {}
    if a.get("group"):
        labels = dict(group=a["group"], env=(a.get("env") or "").lower(),
                      name=a.get("name") or socket.gethostname(), app=a.get("app") or "")
        if a.get("probe"):
            labels["probe"] = a["probe"]  # address titan probes (install.sh --probe)
        m.add("axioryn_agent_asset_info", 1, "Inventory reported by the agent itself (install.sh --group ...).", **labels)
    try:  # how much disk axioryn uses here (measured at most once an hour)
        agent_disk.collect(cfg, m)
    except Exception:  # noqa: BLE001 - never stops the agent's other metrics
        traceback.print_exc()
    return m


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-c", "--config", default="/etc/kernelis/farsight.json")
    ap.add_argument("--only", action="append", choices=sorted(COLLECTORS))
    ap.add_argument("--print", action="store_true", help="print metrics instead of writing textfiles")
    ap.add_argument("--preview", metavar="DIR", help="run once into DIR (fresh state) and show what would be sent; sends nothing")
    ap.add_argument("--full", action="store_true", help="with --preview: print every series, not a few per metric")
    args = ap.parse_args(argv)

    with open(args.config, encoding="utf-8") as f:
        cfg = json.load(f)
    if args.preview:
        return preview(cfg, args.preview, args.only, args.full)
    textfile_dir = cfg.get("textfile_dir", "/var/lib/kernelis/textfile")
    state_dir = cfg.get("state_dir", "/var/lib/kernelis/state")

    rc = 0
    if not args.only:
        m = agent_metrics(cfg)
        if args.print:
            sys.stdout.write(m.render())
        else:
            write_atomic(os.path.join(textfile_dir, "axioryn_agent.prom"), m.render())
    for name, (section, fn) in COLLECTORS.items():
        if args.only and name not in args.only:
            continue
        sub = cfg.get(section)
        if sub is None or sub.get("enabled") is False:
            if not args.print:  # turned off: what it wrote before is not sent any more
                try:
                    os.unlink(os.path.join(textfile_dir, "axioryn_%s.prom" % name))
                except OSError:
                    pass
            continue
        if not args.only and name in SLOW:
            continue
        m = Metrics()
        if name == "host_security":  # which port the chain node's RPC listens on (to know the node)
            chain = cfg.get("chain")
            if chain is not None and chain.get("enabled") is not False:
                sub = dict(sub, chain_urls=chain.get("urls") or list(chain_rpc.DEFAULT_URLS))
        state_path = os.path.join(state_dir, name + ".json")
        state = load_state(state_path)
        start = time.time()
        ok = 1
        try:
            fn(sub, m, state)
            if not args.print:
                save_state(state_path, state)
        except Exception:  # noqa: BLE001 - one collector failing must not stop the others
            traceback.print_exc()
            ok, rc = 0, 1
        m.add("axioryn_collector_success", ok, "1 if the collector's last run succeeded.", collector=name)
        m.add("axioryn_collector_duration_seconds", time.time() - start, "Collector run time.", collector=name)
        m.add("axioryn_collector_last_run_timestamp_seconds", time.time(), "Collector last run.", collector=name)
        text = m.render()
        if args.print:
            sys.stdout.write(text)
        else:
            write_atomic(os.path.join(textfile_dir, "axioryn_%s.prom" % name), text)
    return rc


# ------------------------------------------------------------------ preview
# What each collector needs root for; shown when the preview does not run as root (the agent does).
NEEDS_ROOT = {
    "ssh_login": "auth.log / secure and the journal of sshd",
    "app_logs": "other users' log files and processes, the full journal, Docker's container logs",
    "host_security": "which process owns each port, other users' processes, firewall rules (iptables-save / nft)",
    "docker_containers": "the Docker socket (/var/run/docker.sock)",
    "processes": "other users' disk IO (/proc/*/io)",
    "git_version": "other users' git checkouts and the working directories of their processes",
    "http_access": "access logs of the proxies (often root / adm only), the Docker socket",
}


def preview(cfg: dict, out: str, only=None, full: bool = False) -> int:
    """Run the collectors once into OUT with a fresh state and print what the agent would send.

    Nothing leaves the server: error samples and system log lines are written to OUT/log-samples.jsonl
    instead of being sent, and the vulnerability scan of app dependencies and images (Trivy) is
    skipped, as it needs the platform's database. Logs are read from the last hour (journald) and the
    last 64 KB of each file, so there is something to show; the agent itself starts at the end."""
    cfg = copy.deepcopy(cfg)
    os.makedirs(out, mode=0o700, exist_ok=True)
    cfg["textfile_dir"] = os.path.join(out, "textfile")
    cfg["state_dir"] = os.path.join(out, "state")
    for d in (cfg["textfile_dir"], cfg["state_dir"]):
        os.makedirs(d, mode=0o700, exist_ok=True)
    samples_file = os.path.join(out, "log-samples.jsonl")
    if cfg.get("logs"):
        cfg["logs"].update(ship_url="", preview_file=samples_file, backfill_bytes=64 * 1024, backfill_seconds=3600)
    counts_traffic = bool((cfg.get("docker") or {}).get("app_traffic"))
    if counts_traffic:
        cfg["docker"]["app_traffic"] = False  # it would add its counters to the kernel; a preview changes nothing
    trivy_on = bool((cfg.get("trivy") or {}).get("enabled"))
    if cfg.get("trivy"):
        cfg["trivy"]["enabled"] = False
    root = hasattr(os, "geteuid") and os.geteuid() == 0
    w = sys.stdout.write
    w("Kernelis data preview: the collectors ran once on this server; NOTHING was sent.\n")
    if not root:
        w("\nNot running as root. The agent runs its collectors as root, so it sees more than this preview:\n")
        for name, why in NEEDS_ROOT.items():
            w("  %-18s %s\n" % (name, why))
        w("Run it with sudo to see everything.\n")

    all_text = []
    agent = agent_metrics(cfg).render()
    all_text.append(agent)
    results = [("agent", agent, None)]
    for name, (section, fn) in COLLECTORS.items():
        if only and name not in only:
            continue
        if name == "app_vulns" and trivy_on:
            continue  # explained below
        sub = cfg.get(section)
        if sub is None or sub.get("enabled") is False:
            results.append((name, "", "off: install.sh option, or nothing configured"))
            continue
        m = Metrics()
        start = time.time()
        err = None
        try:
            fn(sub, m, {})
        except Exception as e:  # noqa: BLE001
            err = "failed: %s" % e
        text = m.render()
        all_text.append(text)
        results.append((name, text, err or "%.1f s" % (time.time() - start)))
    write_atomic(os.path.join(out, "metrics.prom"), "".join(all_text))

    w("\n== Metrics: pushed every 30 s by vmagent (labelled asset_id) ==\n")
    total_series = total_bytes = 0
    for name, text, note in results:
        lines = [x for x in text.splitlines() if x and not x.startswith("#")]
        total_series += len(lines)
        total_bytes += len(text.encode("utf-8"))
        w("\n-- %s: %d series%s\n" % (name, len(lines), " (%s)" % note if note else ""))
        by_metric: dict = {}
        for x in lines:
            by_metric.setdefault(x.split("{", 1)[0].split(" ", 1)[0], []).append(x)
        for metric, xs in by_metric.items():
            shown = xs if full else xs[:2]
            w("   %s  (%d)\n" % (metric, len(xs)))
            for x in shown:
                w("      %s\n" % (x if len(x) <= 300 else x[:297] + "..."))
    if counts_traffic and (not only or "docker_containers" in only):
        w("\n-- app traffic: not run in the preview (it adds counters to the kernel). It sends, per container, the bytes from and\n"
          "   to public addresses and to the proxies in front of it; metrics axioryn_container_public_* / _gateway_*.\n")
    if trivy_on and (not only or "app_vulns" in only):
        w("\n-- app_vulns: not run in the preview (needs the platform's vulnerability database). Once a day it sends the\n"
          "   names and versions of the packages found in app dependencies and running images, and gets back the\n"
          "   vulnerabilities; metrics axioryn_app_vulns / axioryn_app_vuln. --no-trivy turns it off.\n")
    w("\nTotal: %d series from the collectors, %d KB uncompressed per scrape.\n" % (total_series, total_bytes // 1024 + 1))
    w("Plus node_exporter's standard host metrics (node_cpu_*, node_memory_*, node_filesystem_*, node_disk_*,\n"
      "node_network_*, node_load*, ...: CPU, memory, disks, network; no file contents, no process arguments).\n")

    w("\n== Log lines: sent to the platform's log store (secrets masked before they leave) ==\n")
    samples = []
    try:
        with open(samples_file, encoding="utf-8") as f:
            samples = [json.loads(x) for x in f if x.strip()]
    except OSError:
        pass
    if not cfg.get("logs") or not cfg["logs"].get("enabled", True):
        w("off (--no-logs)\n")
    else:
        errors = [s for s in samples if s.get("stream") == "pending"]
        syslog = [s for s in samples if s.get("stream") == "syslog"]
        w("error samples (at most 3 per error per 10 min): %d from the last hour; system log lines (warning and worse, auth): %d\n"
          % (len(errors), len(syslog)))
        for s in (errors if full else errors[:5]) + (syslog if full else syslog[:5]):
            msg = str(s.get("_msg", "")).replace("\n", " | ")
            w("   [%s %s] %s\n" % (s.get("app") or s.get("unit") or s.get("kind", ""), s.get("level", s.get("source", "")),
                                 msg if len(msg) <= 240 else msg[:237] + "..."))
    w("\nEverything above is in %s (metrics.prom, log-samples.jsonl).\n" % out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
