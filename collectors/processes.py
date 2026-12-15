"""Which processes use the CPU, memory and disk: the top ones, every minute, from /proc (read-only).

Processes are merged by name, so 20 php-fpm workers are one line with a count, and a PID that
changes does not create new series:
  name       the program (basename of /proc/PID/exe); for interpreters (python, node, java, ...)
             plus the script / module, e.g. "node server.js"; kernel threads as "[kswapd0]"
  container  the Docker container the processes run in ("" = on the host)
  user       the user most of them run as

Only the top 10 by CPU, by memory and by disk I/O (read + write) are reported, plus any group that
was in a top 10 during the last hour (so lines do not break off). CPU and disk are averages over the
minute since the last run (the first run only reports memory).

  axioryn_process_cpu_cores{process, container, user}                    cores in use
  axioryn_process_memory_bytes{process, container, user}                 resident memory (RSS, summed)
  axioryn_process_disk_read_bytes_per_second / _write_bytes_per_second    from /proc/PID/io
  axioryn_process_count{process, container, user}

Also the agent's own services (systemd), so a component that keeps dying is seen:
  axioryn_agent_service_restarts_total{service}   systemd's restart count (NRestarts)
  axioryn_agent_service_failed{service}           1 = given up (e.g. Beyla after 3 crashes in an hour)
"""

from __future__ import annotations

import os
import re
import subprocess
import time
from collections import Counter

try:
    import pwd
except ImportError:  # not Linux (tests)
    pwd = None

TOP = 10
STICKY_S = 3600
SERVICES = ["kernelis-beyla.service", "kernelis-vmagent.service", "kernelis-node-exporter.service"]
INTERPRETER = re.compile(r"^(?:python[\d.]*|pypy[\d.]*|node(?:js)?|deno|bun|java|ruby[\d.]*|perl[\d.]*|php[\d.]*|bash|sh|dash|zsh|dotnet|mono|Rscript)$")
CONTAINER = re.compile(r"(?:docker[-/]|/docker/)([0-9a-f]{64}|[0-9a-f]{12})")

try:
    CLK = os.sysconf("SC_CLK_TCK")
    PAGE = os.sysconf("SC_PAGE_SIZE")
except (ValueError, OSError, AttributeError):  # not Linux (tests)
    CLK, PAGE = 100, 4096


def group_name(comm: str, exe: str, argv: list) -> str:
    if not exe:  # kernel thread: per-CPU ones merged (kworker/u4:2, ksoftirqd/0 -> [kworker], [ksoftirqd])
        return "[%s]" % re.split(r"[/:]", comm, maxsplit=1)[0]
    base = os.path.basename(exe.replace(" (deleted)", ""))
    if INTERPRETER.match(base):
        args = argv[1:]
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-m", "-jar", "-cp", "-classpath") and i + 1 < len(args):
                if a in ("-m", "-jar"):
                    return ("%s %s" % (base, os.path.basename(args[i + 1])))[:80]
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            return ("%s %s" % (base, os.path.basename(a)))[:80]
    return base[:80]


def _user(uid: int, cache: dict) -> str:
    if uid not in cache:
        try:
            cache[uid] = pwd.getpwuid(uid).pw_name if pwd else str(uid)
        except KeyError:
            cache[uid] = str(uid)
    return cache[uid]


def _exe(base: str) -> str:
    """The program a process runs; "" for kernel threads (no exe link)."""
    try:
        return os.readlink(os.path.join(base, "exe"))
    except OSError:
        return ""


def read_processes(proc: str = "/proc") -> list:
    """One dict per process: pid, start (ticks since boot), name, user, container id, ticks, rss, rbytes, wbytes."""
    out, users = [], {}
    me = str(os.getpid())
    for pid in os.listdir(proc):
        if not pid.isdigit() or pid == me:
            continue
        base = os.path.join(proc, pid)
        try:
            with open(os.path.join(base, "stat"), encoding="utf-8", errors="replace") as f:
                stat = f.read()
            uid = os.stat(base).st_uid
        except OSError:
            continue  # gone meanwhile
        lp, rp = stat.find("("), stat.rfind(")")
        comm = stat[lp + 1:rp]
        fields = stat[rp + 2:].split()
        try:
            ticks = int(fields[11]) + int(fields[12])
            start = int(fields[19])
            rss = int(fields[21]) * PAGE
        except (IndexError, ValueError):
            continue
        exe = _exe(base)
        argv = []
        if exe:
            try:
                with open(os.path.join(base, "cmdline"), "rb") as f:
                    argv = [a.decode("utf-8", "replace") for a in f.read().split(b"\0") if a]
            except OSError:
                pass
        rbytes = wbytes = 0
        try:
            with open(os.path.join(base, "io"), encoding="utf-8") as f:
                for line in f:
                    if line.startswith("read_bytes:"):
                        rbytes = int(line.split()[1])
                    elif line.startswith("write_bytes:"):
                        wbytes = int(line.split()[1])
        except (OSError, ValueError):
            pass
        cid = ""
        try:
            with open(os.path.join(base, "cgroup"), encoding="utf-8") as f:
                m = CONTAINER.search(f.read())
                if m:
                    cid = m.group(1)
        except OSError:
            pass
        out.append({"pid": pid, "start": start, "name": group_name(comm, exe, argv), "user": _user(uid, users),
                    "cid": cid, "ticks": ticks, "rss": rss, "rbytes": rbytes, "wbytes": wbytes})
    return out


def boot_time(proc: str = "/proc") -> float:
    try:
        with open(os.path.join(proc, "stat"), encoding="utf-8") as f:
            for line in f:
                if line.startswith("btime "):
                    return float(line.split()[1])
    except OSError:
        pass
    return 0.0


def container_names() -> dict:
    """full or 12-char container id -> name, from Docker's own files (no Docker API needed)."""
    try:
        from app_logs import docker_names
    except ImportError:  # pragma: no cover
        return {}
    names = {}
    for cid, name in docker_names().items():
        names[cid] = names[cid[:12]] = name
    return names


def services(run=None) -> list:
    """[(unit, restarts, failed)] of the agent's own systemd services that are installed."""
    run = run or (lambda args: subprocess.run(args, capture_output=True, text=True, timeout=15).stdout)
    try:
        text = run(["systemctl", "show", "-p", "Id", "-p", "LoadState", "-p", "ActiveState", "-p", "NRestarts", *SERVICES])
    except (OSError, subprocess.SubprocessError):
        return []
    out = []
    for block in text.strip().split("\n\n"):
        kv = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        if kv.get("LoadState") != "loaded" or not kv.get("Id"):
            continue
        try:
            restarts = int(kv.get("NRestarts") or 0)
        except ValueError:
            restarts = 0
        out.append((kv["Id"].replace(".service", ""), restarts, kv.get("ActiveState") == "failed"))
    return out


def collect(cfg: dict, metrics, state: dict, proc: str = "/proc", now: float | None = None, names=None, run=None) -> None:
    now = now or time.time()
    btime = boot_time(proc)
    last = state.get("t")
    elapsed = now - last if last else 0
    rates = 20 <= elapsed <= 600  # no rate after a long gap (or on the first run)
    prev = state.get("pids") or {}
    groups = {}
    cur = {}
    for p in read_processes(proc):
        cur[p["pid"]] = [p["start"], p["ticks"], p["rbytes"], p["wbytes"]]
        key = (p["name"], p["cid"])
        g = groups.setdefault(key, {"ticks": 0, "rss": 0, "r": 0, "w": 0, "n": 0, "users": Counter()})
        g["rss"] += p["rss"]
        g["n"] += 1
        g["users"][p["user"]] += 1
        if not rates:
            continue
        old = prev.get(p["pid"])
        if old and old[0] == p["start"]:
            d = (p["ticks"] - old[1], p["rbytes"] - old[2], p["wbytes"] - old[3])
        elif btime and btime + p["start"] / CLK >= last:
            d = (p["ticks"], p["rbytes"], p["wbytes"])  # started since the last run
        else:
            continue
        g["ticks"] += max(0, d[0])
        g["r"] += max(0, d[1])
        g["w"] += max(0, d[2])

    # top 10 by CPU, memory and disk, plus what was in a top 10 during the last hour
    sticky = {k: t for k, t in (state.get("top") or {}).items() if now - t < STICKY_S}
    rankings = [lambda g: g["rss"]]
    if rates:
        rankings += [lambda g: g["ticks"], lambda g: g["r"] + g["w"]]
    for rank in rankings:
        for key, g in sorted(groups.items(), key=lambda kv: rank(kv[1]), reverse=True)[:TOP]:
            if rank(g) > 0:
                sticky["\0".join(key)] = now
    names = names if names is not None else (container_names() if any(k[1] for k in groups) else {})

    for key, g in sorted(groups.items()):
        if "\0".join(key) not in sticky:
            continue
        name, cid = key
        labels = {"process": name, "container": names.get(cid, cid[:12]) if cid else "", "user": g["users"].most_common(1)[0][0]}
        if rates:
            metrics.add("axioryn_process_cpu_cores", g["ticks"] / CLK / elapsed, "CPU in use by the processes of this name (cores, last minute).", **labels)
            metrics.add("axioryn_process_disk_read_bytes_per_second", g["r"] / elapsed, "Disk reads (last minute).", **labels)
            metrics.add("axioryn_process_disk_write_bytes_per_second", g["w"] / elapsed, "Disk writes (last minute).", **labels)
        metrics.add("axioryn_process_memory_bytes", g["rss"], "Resident memory of the processes of this name (summed).", **labels)
        metrics.add("axioryn_process_count", g["n"], "Number of processes of this name.", **labels)

    for unit, restarts, failed in services(run):
        metrics.add("axioryn_agent_service_restarts_total", restarts, "systemd restarts of an agent service.", "counter", service=unit)
        metrics.add("axioryn_agent_service_failed", 1 if failed else 0, "1 if systemd gave the agent service up.", service=unit)

    state["t"] = now
    state["pids"] = cur
    state["top"] = sticky
