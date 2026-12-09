#!/usr/bin/env python3
"""farsight (千里眼) collector runner.

Runs every minute from a systemd timer. Each collector writes its own
node_exporter textfile (<textfile_dir>/huluwa_<name>.prom); node_exporter
serves them and the local vmagent ships them to titan, labelled asset_id.

  run.py [-c /etc/huluwa/farsight.json] [--only git_version] [--print]
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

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
# run only when named with --only (own timer: huluwa-vulns.timer, every 6 hours)
SLOW = {"vulns", "app_vulns"}


def agent_metrics(cfg: dict) -> Metrics:
    """Agent version, plus the server's self-reported inventory when --project was given.

    titan turns huluwa_agent_asset_info into huluwa_asset_info for servers no cloud adapter
    reports (on-prem, other clouds); where gourd reads the cloud tags, those win."""
    m = Metrics()
    m.add("huluwa_agent_info", 1, "farsight agent version (hash of the collector files).",
          version=cfg.get("agent_version") or "unknown")
    a = cfg.get("asset") or {}
    if a.get("project"):
        labels = dict(project=a["project"], role=(a.get("role") or "").lower(), env=(a.get("env") or "").lower(),
                      name=a.get("name") or socket.gethostname(), app=a.get("app") or "")
        if a.get("probe"):
            labels["probe"] = a["probe"]  # address titan probes (install.sh --probe)
        m.add("huluwa_agent_asset_info", 1, "Inventory reported by the agent itself (install.sh --project ...).", **labels)
    return m


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-c", "--config", default="/etc/huluwa/farsight.json")
    ap.add_argument("--only", action="append", choices=sorted(COLLECTORS))
    ap.add_argument("--print", action="store_true", help="print metrics instead of writing textfiles")
    args = ap.parse_args(argv)

    with open(args.config, encoding="utf-8") as f:
        cfg = json.load(f)
    textfile_dir = cfg.get("textfile_dir", "/var/lib/huluwa/textfile")
    state_dir = cfg.get("state_dir", "/var/lib/huluwa/state")

    rc = 0
    if not args.only:
        m = agent_metrics(cfg)
        if args.print:
            sys.stdout.write(m.render())
        else:
            write_atomic(os.path.join(textfile_dir, "huluwa_agent.prom"), m.render())
    for name, (section, fn) in COLLECTORS.items():
        if (args.only and name not in args.only) or (not args.only and name in SLOW):
            continue
        sub = cfg.get(section)
        if sub is None or sub.get("enabled") is False:
            continue
        m = Metrics()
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
        m.add("huluwa_collector_success", ok, "1 if the farsight collector's last run succeeded.", collector=name)
        m.add("huluwa_collector_duration_seconds", time.time() - start, "Collector run time.", collector=name)
        m.add("huluwa_collector_last_run_timestamp_seconds", time.time(), "Collector last run.", collector=name)
        text = m.render()
        if args.print:
            sys.stdout.write(text)
        else:
            write_atomic(os.path.join(textfile_dir, "huluwa_%s.prom" % name), text)
    return rc


if __name__ == "__main__":
    sys.exit(main())
