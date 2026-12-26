"""Docker containers: state, health, restarts, exit / OOM, CPU, memory, network.

Every minute, read-only, through the local Docker Engine API (/var/run/docker.sock; the
collectors run as root). Only GET requests: list, inspect, one stats sample per running
container. No Docker socket = nothing is reported (the server has no Docker).

Grouping labels (no other container label is read: Traefik / Coolify labels can carry
secrets such as basic-auth hashes):
  group    Coolify project, else the docker compose project
  service  Coolify service / application name, else the compose service, else the container name
  source   coolify | compose | "" (plain docker run)
Domains: of the reverse-proxy labels only the host names are read, nothing else of the label:
  traefik.(http|tcp).routers.<r>.rule  the names inside Host(`...`) / HostSNI(`...`) (not with traefik.enable=false)
  caddy, caddy_<n>                      the site addresses (scheme, port and path dropped)

Metrics (label container = container name):
  axioryn_docker_up                                  1 the API answered, 0 socket there but no answer
  axioryn_container_info{container, id, image, group, service, source, env, restart_policy}
  axioryn_container_state{container, state}          running | exited | restarting | paused | created | dead
  axioryn_container_port{container, proto, port, host_port}  published ports of running containers
  axioryn_container_domain{container, domain, proxy}  a host name a reverse proxy sends to a running container (traefik | caddy)
  axioryn_container_health{container, health}        healthy | unhealthy | starting (only with a HEALTHCHECK)
  axioryn_container_restarts_total{container}        Docker's restart count for this container
  axioryn_container_exit_code{container}             last exit code (stopped containers)
  axioryn_container_oom_killed{container}            1 if the last stop was the kernel's OOM killer
  axioryn_container_started_timestamp_seconds / axioryn_container_finished_timestamp_seconds
  axioryn_container_cpu_seconds_total{container}     running containers
  axioryn_container_cpu_limit_cores{container}       only when limited
  axioryn_container_memory_bytes{container}          working set (usage minus inactive file cache)
  axioryn_container_memory_limit_bytes{container}    only when limited
  axioryn_container_network_receive_bytes_total / _transmit_bytes_total{container}

With "app_traffic": true (install.sh --app-traffic; off by default): how much of it is internet traffic, app_traffic.py.

Stopped containers are reported for 7 days after they stopped (old leftovers are not).
"""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

import app_traffic

SOCKET = "/var/run/docker.sock"
MAX_CONTAINERS = 300
KEEP_STOPPED_S = 7 * 86400
WORKERS = 8


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._path)
        self.sock = s


def socket_api(path: str, timeout: float = 10.0):
    """GET one Docker API path over the unix socket; parsed JSON."""
    def get(url: str):
        conn = _UnixHTTPConnection(path, timeout)
        try:
            conn.request("GET", url, headers={"Host": "docker"})
            r = conn.getresponse()
            body = r.read()
            if r.status != 200:
                raise RuntimeError("docker api %s: %d %s" % (url, r.status, body[:200]))
            return json.loads(body)
        finally:
            conn.close()
    return get


_TS = re.compile(r"^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)$")


def parse_time(s) -> float:
    """Docker's RFC 3339 nanosecond timestamps -> unix seconds; 0 for unset ("0001-01-01...")."""
    m = _TS.match(str(s or ""))
    if not m or m.group(1) == "0001":
        return 0.0
    import calendar
    y, mo, d, h, mi, se = (int(m.group(i)) for i in range(1, 7))
    t = calendar.timegm((y, mo, d, h, mi, se, 0, 0, 0)) + float("0." + (m.group(7) or "0"))
    tz = m.group(8)
    if tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        t -= sign * (int(tz[1:3]) * 3600 + int(tz[4:6]) * 60)
    return t


def grouping(name: str, labels: dict) -> dict:
    labels = labels or {}
    coolify = str(labels.get("coolify.managed", "")).lower() == "true"
    compose_project = labels.get("com.docker.compose.project", "")
    compose_service = labels.get("com.docker.compose.service", "")
    group = (labels.get("coolify.projectName") if coolify else "") or compose_project
    service = ((labels.get("coolify.serviceName") or labels.get("coolify.service.subName") or labels.get("coolify.name")) if coolify else "") \
        or compose_service or name
    return {
        "group": group or "",
        "service": service or name,
        "source": "coolify" if coolify else "compose" if compose_project else "",
        "env": (labels.get("coolify.environmentName") if coolify else "") or "",
    }


MAX_DOMAINS = 10
HOST_NAME = re.compile(r"^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
TRAEFIK_RULE = re.compile(r"^traefik\.(http|tcp)\.routers\.[^.]+\.rule$")
TRAEFIK_HOST = re.compile(r"\bHost(?:SNI)?\(([^)]*)\)")
CADDY_SITE = re.compile(r"^caddy(_\d+)?$")


def domains(labels) -> list:
    """[(domain, proxy)] a reverse proxy routes to this container, from its labels; only host names leave
    this function (a label value can hold other things, such as a password hash in a middleware)."""
    labels = labels or {}
    out = []

    def add(name, proxy):
        name = name.strip().strip("`\"'").lower().rstrip(".")
        if len(name) <= 253 and HOST_NAME.match(name) and (name, proxy) not in out:
            out.append((name, proxy))

    if str(labels.get("traefik.enable", "")).lower() != "false":
        for k in sorted(labels):
            if TRAEFIK_RULE.match(k):
                for args in TRAEFIK_HOST.findall(str(labels[k])):
                    for name in re.findall(r"[`\"']([^`\"']+)[`\"']", args):
                        add(name, "traefik")
    for k in sorted(labels):
        if CADDY_SITE.match(k):
            for site in re.split(r"[,\s]+", str(labels[k])):
                site = re.sub(r"^[a-z]+://", "", site.lower()).split("/")[0]
                add(re.sub(r":\d+$", "", site), "caddy")
    return out[:MAX_DOMAINS]


def memory_working_set(ms: dict):
    usage = ms.get("usage")
    if usage is None:
        return None
    st = ms.get("stats") or {}
    inactive = st.get("inactive_file", st.get("total_inactive_file", 0)) or 0
    return max(0, usage - inactive)


def collect(cfg: dict, metrics, state: dict, api=None, now: float | None = None) -> None:
    now = now or time.time()
    if api is None:
        path = cfg.get("socket") or SOCKET
        if not os.path.exists(path):
            return  # no Docker on this server
        api = socket_api(path)
    try:
        listed = api("/containers/json?all=1")
    except Exception:  # noqa: BLE001 - daemon down / socket broken: report it, nothing else
        metrics.add("axioryn_docker_up", 0, "1 if the local Docker API answered.")
        return
    metrics.add("axioryn_docker_up", 1, "1 if the local Docker API answered.")

    def inspect(c):
        try:
            return api("/containers/%s/json" % quote(c["Id"]))
        except Exception:  # noqa: BLE001 - removed meanwhile
            return None

    def stats(cid):
        try:
            return api("/containers/%s/stats?stream=false&one-shot=true" % quote(cid))
        except Exception:  # noqa: BLE001
            return None

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        details = [d for d in pool.map(inspect, listed[: MAX_CONTAINERS * 2]) if d]
        keep = []
        for d in details:
            st = d.get("State") or {}
            finished = parse_time(st.get("FinishedAt"))
            if st.get("Status") in ("exited", "dead", "created") and finished and now - finished > KEEP_STOPPED_S:
                continue
            keep.append(d)
        keep = keep[:MAX_CONTAINERS]
        running = [d for d in keep if (d.get("State") or {}).get("Status") == "running"]
        samples = dict(zip([d["Id"] for d in running], pool.map(stats, [d["Id"] for d in running])))

    for d in sorted(keep, key=lambda x: x.get("Name", "")):
        name = (d.get("Name") or d["Id"][:12]).lstrip("/")
        cfg_ = d.get("Config") or {}
        host = d.get("HostConfig") or {}
        st = d.get("State") or {}
        g = grouping(name, cfg_.get("Labels"))
        c = {"container": name}
        metrics.add("axioryn_container_info", 1, "Docker container; group / service from Coolify or docker compose labels.",
                    container=name, id=d["Id"][:12], image=cfg_.get("Image", ""),
                    restart_policy=(host.get("RestartPolicy") or {}).get("Name", "") or "no", **g)
        status = st.get("Status", "unknown")
        metrics.add("axioryn_container_state", 1, "Container state.", state=status, **c)
        # published ports: a connection to host_port on this server reaches the container's port (service map)
        if status == "running":
            for spec, binds in sorted(((d.get("NetworkSettings") or {}).get("Ports") or {}).items()):
                port, _, proto = spec.partition("/")
                for host_port in sorted({b.get("HostPort", "") for b in binds or [] if b.get("HostPort")}):
                    metrics.add("axioryn_container_port", 1, "Port published by a running container: host_port -> port.",
                                proto=proto or "tcp", port=port, host_port=host_port, **c)
            for domain, proxy in domains(cfg_.get("Labels")):
                metrics.add("axioryn_container_domain", 1, "Host name a reverse proxy (Traefik / Caddy labels) sends to a running container.",
                            domain=domain, proxy=proxy, **c)
        health = (st.get("Health") or {}).get("Status")
        if health:
            metrics.add("axioryn_container_health", 1, "Container HEALTHCHECK result.", health=health, **c)
        metrics.add("axioryn_container_restarts_total", d.get("RestartCount", 0), "Restarts Docker made of this container.", "counter", **c)
        metrics.add("axioryn_container_oom_killed", 1 if st.get("OOMKilled") else 0, "1 if the container was last stopped by the OOM killer.", **c)
        started, finished = parse_time(st.get("StartedAt")), parse_time(st.get("FinishedAt"))
        if started:
            metrics.add("axioryn_container_started_timestamp_seconds", started, "Last start of the container.", **c)
        if status != "running":
            metrics.add("axioryn_container_exit_code", st.get("ExitCode", 0), "Exit code of the last run.", **c)
            if finished:
                metrics.add("axioryn_container_finished_timestamp_seconds", finished, "Last stop of the container.", **c)
        if host.get("NanoCpus"):
            metrics.add("axioryn_container_cpu_limit_cores", host["NanoCpus"] / 1e9, "CPU limit (cores).", **c)
        if host.get("Memory"):
            metrics.add("axioryn_container_memory_limit_bytes", host["Memory"], "Memory limit.", **c)

        s = samples.get(d["Id"])
        if not s:
            continue
        cpu = ((s.get("cpu_stats") or {}).get("cpu_usage") or {}).get("total_usage")
        if cpu is not None:
            metrics.add("axioryn_container_cpu_seconds_total", cpu / 1e9, "CPU time used.", "counter", **c)
        mem = memory_working_set(s.get("memory_stats") or {})
        if mem is not None:
            metrics.add("axioryn_container_memory_bytes", mem, "Memory in use (working set, without inactive file cache).", **c)
        nets = s.get("networks") or {}
        if nets:
            metrics.add("axioryn_container_network_receive_bytes_total", sum(n.get("rx_bytes", 0) for n in nets.values()), "Bytes received.", "counter", **c)
            metrics.add("axioryn_container_network_transmit_bytes_total", sum(n.get("tx_bytes", 0) for n in nets.values()), "Bytes sent.", "counter", **c)

    if cfg.get("app_traffic"):
        try:
            app_traffic.collect(running, api("/networks"), metrics, state.setdefault("app_traffic", {}))
        except Exception as e:  # noqa: BLE001 - the containers' other numbers do not depend on it
            print("app_traffic: %s" % e, file=sys.stderr)
