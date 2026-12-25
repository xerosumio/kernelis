"""Which processes use the CPU, memory and disk: the top ones, every minute, from /proc (read-only).

Processes are merged by name, so 20 php-fpm workers are one line with a count, and a PID that
changes does not create new series:
  name       the program (basename of /proc/PID/exe); for interpreters (python, node, java, ...)
             plus the app: its pm2 / supervisor program / systemd service name ("node kms-api"), else the script / module ("node server.js",
             "java app.jar"); a generic script (index.js, main.py ...) is named by its directory
             ("node kms-api" for /home/ubuntu/kms/kms-api/src/index.js); a compiled program (Go, Rust ...)
             with a generic name (main, server, app ...) is named the same way, by its process manager
             or its directory ("kms-svc" for /opt/kms-svc/bin/server); kernel threads as "[kswapd0]"
  container  the Docker container the processes run in ("" = on the host)
  user       the user most of them run as

Only the top 10 by CPU, by memory and by disk I/O (read + write) are reported, plus any group that
was in a top 10 during the last hour (so lines do not break off). CPU and disk are averages over the
minute since the last run (the first run only reports memory).

  axioryn_process_cpu_cores{process, container, user}                    cores in use
  axioryn_process_memory_bytes{process, container, user}                 resident memory (RSS, summed)
  axioryn_process_disk_read_bytes_per_second / _write_bytes_per_second    from /proc/PID/io
  axioryn_process_count{process, container, user}

Dev / watch runners (`tsx watch`, `nodemon`, `next dev`, `vite`, `uvicorn --reload` ...) found in the same
/proc/PID/cmdline reads (nothing extra is read), whatever the top 10 say:
  axioryn_dev_runner{runner, process, container}                         number of processes of that runner

Also the agent's own services (systemd), so a component that keeps dying is seen:
  axioryn_agent_service_restarts_total{service}   systemd's restart count (NRestarts)
  axioryn_agent_service_failed{service}           1 = given up by systemd (too many crashes)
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
SERVICES = ["kernelis-vmagent.service", "kernelis-node-exporter.service"]
INTERPRETER = re.compile(r"^(?:python[\d.]*|pypy[\d.]*|node(?:js)?|deno|bun|java|ruby[\d.]*|perl[\d.]*|php[\d.]*|bash|sh|dash|zsh|dotnet|mono|Rscript)$")
CONTAINER = re.compile(r"(?:docker[-/]|/docker/)([0-9a-f]{64}|[0-9a-f]{12})")

try:
    CLK = os.sysconf("SC_CLK_TCK")
    PAGE = os.sysconf("SC_PAGE_SIZE")
except (ValueError, OSError, AttributeError):  # not Linux (tests)
    CLK, PAGE = 100, 4096


# a script with one of these names says nothing: its directory names the app
GENERIC_SCRIPT = re.compile(r"^(?:index|server|main|app|start|run|cli|__main__|wsgi|asgi|manage|bootstrap|entry)$", re.I)
# a compiled program (go build, cargo ...) with one of these names: named by its app instead
GENERIC_BIN = re.compile(r"^(?:main|server|app|api|service|svc|run|start|cmd|daemon|worker|a\.out|__debug_bin\d*)$")
# directories that are layout, not the app's name
GENERIC_DIR = {"src", "dist", "lib", "build", "out", "bin", "app", "apps", "server", "packages", "cmd", "scripts",
               "current", "release", "releases", "node_modules", "srv", "opt", "usr", "local", "var", "www", "home", "root", ""}
# a directory name that needs its parent to mean something: taas-web3/api
WEAK_DIR = {"api", "web", "backend", "frontend", "worker", "client", "service", "services", "core"}


def script_name(path: str, generic: bool = False) -> str:
    """"server.js", or for a generic script (`generic`: always) its app directory: "kms-api", "taas-web3/api"."""
    file = os.path.basename(path)
    if not generic and not GENERIC_SCRIPT.match(os.path.splitext(file)[0]):
        return file
    parts = [p for p in path.split("/")[:-1]]
    if len(parts) > 2 and parts[1] == "home":
        parts = parts[3:]  # /home/<user>/...
    dirs = [p for p in parts if p not in GENERIC_DIR and not p.startswith(".")]
    if not dirs:
        return file
    if dirs[-1].lower() in WEAK_DIR and len(dirs) > 1:
        return "%s/%s" % (dirs[-2], dirs[-1])
    return dirs[-1]


def environ_app(raw: bytes) -> str:
    """The app name its process manager put in the environment: pm2 (name + pm_id), supervisor
    (SUPERVISOR_PROCESS_NAME); else ""."""
    env = {}
    for item in raw.split(b"\0"):
        k, sep, v = item.partition(b"=")
        if sep and k in (b"name", b"pm_id", b"SUPERVISOR_PROCESS_NAME"):
            env[k] = v.decode("utf-8", "replace")
    if b"pm_id" in env and env.get(b"name"):
        return env[b"name"]
    return env.get(b"SUPERVISOR_PROCESS_NAME", "")


SYSTEMD_UNIT = re.compile(r"/([^/\s]+)\.service(?:/|$)")
# services that start other programs: their name says nothing about the app
GENERIC_UNIT = re.compile(r"^(?:cron|crond|atd|ssh|sshd|supervisor|supervisord|containerd|docker|snapd|getty@.*|serial-getty@.*|"
                          r"user@\d+|systemd-.*|pm2-.*|amazon-ssm-agent|kernelis.*|session-.*|run-.*|cloud-.*|rc-local|init)$")


def unit_app(cgroup: str) -> str:
    """The systemd service a process runs in (from /proc/PID/cgroup): "kms-api" for
    .../system.slice/kms-api.service; "" for sessions, containers and services that only start others."""
    for line in cgroup.splitlines():
        path = line.split(":", 2)[-1]
        if "/user.slice/" in path and "/app.slice/" not in path:
            continue  # a login session or a user's own manager
        m = None
        for m in SYSTEMD_UNIT.finditer(path):
            pass  # the innermost .service
        if m and not GENERIC_UNIT.match(m.group(1)):
            return m.group(1)
    return ""


def app_of(environ: bytes, cgroup: str) -> str:
    """pm2 / supervisor name, else the systemd service."""
    return environ_app(environ) or unit_app(cgroup)


def group_name(comm: str, exe: str, argv: list, app: str = "") -> str:
    """`app`: the pm2 name of the process, when it has one."""
    if not exe:  # kernel thread: per-CPU ones merged (kworker/u4:2, ksoftirqd/0 -> [kworker], [ksoftirqd])
        return "[%s]" % re.split(r"[/:]", comm, maxsplit=1)[0]
    base = os.path.basename(exe.replace(" (deleted)", ""))
    if INTERPRETER.match(base):
        if app:
            return ("%s %s" % (base, app))[:80]
        if len(argv) == 1 and " " in argv[0]:
            argv = argv[0].split()  # the title was rewritten (pm2, process.title): one string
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
            return ("%s %s" % (base, script_name(a)))[:80]
    elif GENERIC_BIN.match(base):
        # go build's "main", a "server" binary ...: its process manager's name, else its directory
        return (app or script_name(exe.replace(" (deleted)", ""), generic=True))[:80]
    return base[:80]


def is_interpreter(exe) -> bool:
    """An interpreter or a generic compiled program: the ones whose app name is looked up."""
    base = os.path.basename((exe or "").replace(" (deleted)", ""))
    return bool(base) and bool(INTERPRETER.match(base) or GENERIC_BIN.match(base))


def read_app(base: str, exe: str, cgroup: str) -> str:
    """The app name of an interpreter process (environ, cgroup), else "" (only interpreters are asked)."""
    if not is_interpreter(exe):
        return ""
    try:
        with open(os.path.join(base, "environ"), "rb") as f:
            env = f.read()
    except OSError:
        env = b""
    return app_of(env, cgroup)


# A dev or watch server: it restarts on file changes and hides crashes from the supervisor, and dev servers
# serve source maps and debug endpoints. (runner name, regex on the command line); precise on purpose:
# `vite build`, `vite preview`, `next start`, `flask run` without debug are production-like and not matched.
_S = r"(?:^|[\s/])"
DEV_RUNNERS = [
    ("tsx watch", re.compile(_S + r"tsx(?:/dist/cli\.m?js)?\s+(?:-\S+\s+)*watch\b")),
    ("ts-node-dev", re.compile(_S + r"ts-node-dev(?:[\s/]|$)")),
    ("nodemon", re.compile(_S + r"nodemon(?:[\s/]|\.js\b|$)")),
    ("next dev", re.compile(_S + r"next(?:/dist/bin/next)?\s+(?:-\S+\s+)*dev\b")),
    ("vite", re.compile(_S + r"vite(?:/bin/vite\.js)?(?!\S)(?!\s+(?:build|preview|optimize)\b)")),
    ("nuxt dev", re.compile(_S + r"nu(?:xt|xi)\s+dev\b")),
    ("react-scripts start", re.compile(_S + r"react-scripts(?:\s+start\b|/scripts/start\.js)")),
    ("webpack serve", re.compile(_S + r"webpack-dev-server\b|" + _S + r"webpack(?:-cli)?(?:/bin/cli\.js)?\s+(?:-\S+\s+)*serve\b")),
    ("ng serve", re.compile(_S + r"ng\s+serve\b")),
    ("flask --debug", re.compile(_S + r"flask\b(?=.*\s--debug\b)(?=.*\srun\b)")),
    ("uvicorn --reload", re.compile(_S + r"uvicorn\b(?=.*\s--reload\b)")),
    ("gunicorn --reload", re.compile(_S + r"gunicorn\b(?=.*\s--reload\b)")),
    ("php artisan serve", re.compile(_S + r"php[\d.]*\s+artisan\s+serve\b")),
    ("manage.py runserver", re.compile(_S + r"manage\.py\s+runserver\b")),
]
# programs that only mention a runner (editors, pagers, searches, shells' helpers)
NOT_A_RUNNER = {"vim", "vi", "nvim", "nano", "emacs", "less", "more", "cat", "grep", "egrep", "rg", "tail", "head", "man",
                "ssh", "scp", "rsync", "find", "ls", "git", "code", "pgrep", "pkill", "kill", "watch", "tmux", "screen", "ps", "which"}
SHELLS = {"sh", "bash", "dash", "zsh"}


def dev_runner(argv: list) -> str:
    """The dev / watch runner a command line starts ("tsx watch", "nodemon" ...), else ""."""
    if not argv or os.path.basename(argv[0]) in NOT_A_RUNNER:
        return ""
    cmd = " ".join(argv)
    for name, rx in DEV_RUNNERS:
        if rx.search(cmd):
            return name
    return ""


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
        cid = cgroup = ""
        try:
            with open(os.path.join(base, "cgroup"), encoding="utf-8") as f:
                cgroup = f.read()
            m = CONTAINER.search(cgroup)
            if m:
                cid = m.group(1)
        except OSError:
            pass
        out.append({"pid": pid, "start": start, "name": group_name(comm, exe, argv, read_app(base, exe, cgroup)), "user": _user(uid, users),
                    "cid": cid, "ticks": ticks, "rss": rss, "rbytes": rbytes, "wbytes": wbytes, "dev": dev_runner(argv)})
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
    dev = {}  # (runner, container id) -> {process name: count}
    for p in read_processes(proc):
        if p["dev"]:
            dev.setdefault((p["dev"], p["cid"]), Counter())[p["name"]] += 1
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

    # a runner is often wrapped (pm2 -> sh -c "tsx watch ..." -> node): one line per runner, named by the program
    # that is not a shell
    for (runner, cid), names_ in sorted(dev.items()):
        name = next((n for n, _ in names_.most_common() if n.split()[0] not in SHELLS), names_.most_common(1)[0][0])
        metrics.add("axioryn_dev_runner", sum(names_.values()), "Processes running a dev / watch server (restarts on file changes, hides crashes from the supervisor).",
                    runner=runner, process=name, container=names.get(cid, cid[:12]) if cid else "")

    for unit, restarts, failed in services(run):
        metrics.add("axioryn_agent_service_restarts_total", restarts, "systemd restarts of an agent service.", "counter", service=unit)
        metrics.add("axioryn_agent_service_failed", 1 if failed else 0, "1 if systemd gave the agent service up.", service=unit)

    state["t"] = now
    state["pids"] = cur
    state["top"] = sticky
