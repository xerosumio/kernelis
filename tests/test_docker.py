import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "collectors"))

import docker_containers as dc  # noqa: E402
from common import Metrics  # noqa: E402

NOW = 1_764_000_000.0  # 2025-11-24T16:00:00Z


def iso(t):
    import time
    return time.strftime("%Y-%m-%dT%H:%M:%S.123456789Z", time.gmtime(t))


def container(cid, name, status, labels=None, **kw):
    return {
        "Id": cid * 8,
        "Name": "/" + name,
        "RestartCount": kw.get("restarts", 0),
        "Config": {"Image": kw.get("image", "nginx:1.27"), "Labels": labels or {}},
        "HostConfig": {"RestartPolicy": {"Name": kw.get("policy", "unless-stopped")}, "Memory": kw.get("mem_limit", 0), "NanoCpus": kw.get("cpus", 0)},
        "State": {
            "Status": status,
            "OOMKilled": kw.get("oom", False),
            "ExitCode": kw.get("exit", 0),
            "StartedAt": iso(kw.get("started", NOW - 3600)),
            "FinishedAt": iso(kw["finished"]) if "finished" in kw else "0001-01-01T00:00:00Z",
            **({"Health": {"Status": kw["health"]}} if "health" in kw else {}),
        },
    }


CONTAINERS = [
    container("a", "web-abc123", "running", {"coolify.managed": "true", "coolify.projectName": "Shop", "coolify.serviceName": "web",
                                             "coolify.environmentName": "production", "traefik.http.middlewares.auth.basicauth.users": "admin:$apr1$secret",
                                             "traefik.http.routers.http-0-web.rule": "Host(`shop.example.com`) && PathPrefix(`/`)"},
              health="healthy", mem_limit=512 * 2**20, cpus=1.5e9, restarts=1),
    container("b", "db-1", "running", {"com.docker.compose.project": "billing", "com.docker.compose.service": "db"}, health="unhealthy"),
    container("c", "worker", "exited", {}, exit=137, oom=True, finished=NOW - 600, policy="no"),
    container("d", "old-thing", "exited", {}, exit=0, finished=NOW - 30 * 86400),  # stopped a month ago: not reported
]
CONTAINERS[1]["NetworkSettings"] = {"Ports": {"5432/tcp": [{"HostIp": "0.0.0.0", "HostPort": "15432"}, {"HostIp": "::", "HostPort": "15432"}],
                                              "8080/tcp": None}}  # exposed, not published
CONTAINERS[2]["NetworkSettings"] = {"Ports": {"80/tcp": [{"HostPort": "8000"}]}}  # stopped: not reported
STATS = {
    "a" * 8: {"cpu_stats": {"cpu_usage": {"total_usage": 12_500_000_000}},
              "memory_stats": {"usage": 300 * 2**20, "stats": {"inactive_file": 100 * 2**20}},
              "networks": {"eth0": {"rx_bytes": 1000, "tx_bytes": 2000}, "eth1": {"rx_bytes": 5, "tx_bytes": 7}}},
    "b" * 8: {"cpu_stats": {"cpu_usage": {"total_usage": 1_000_000_000}},
              "memory_stats": {"usage": 64 * 2**20, "stats": {"total_inactive_file": 4 * 2**20}}},  # cgroup v1
}


def fake_api(path):
    if path == "/containers/json?all=1":
        return [{"Id": c["Id"]} for c in CONTAINERS]
    cid = path.split("/")[2]
    if path.endswith("/json"):
        return next(c for c in CONTAINERS if c["Id"] == cid)
    if "/stats" in path:
        return STATS[cid]
    raise AssertionError(path)


def samples(m, name):
    text = m.render()
    return [line for line in text.splitlines() if line.startswith(name + "{") or line.startswith(name + " ")]


def test_containers():
    m = Metrics()
    dc.collect({}, m, {}, api=fake_api, now=NOW)
    text = m.render()
    assert "axioryn_docker_up 1" in text
    assert "old-thing" not in text
    assert "basicauth" not in text and "secret" not in text  # only whitelisted labels are read
    info = samples(m, "axioryn_container_info")
    assert any('container="web-abc123"' in s and 'group="Shop"' in s and 'service="web"' in s and 'source="coolify"' in s and 'env="production"' in s for s in info)
    assert any('container="db-1"' in s and 'group="billing"' in s and 'service="db"' in s and 'source="compose"' in s for s in info)
    assert any('container="worker"' in s and 'group=""' in s and 'service="worker"' in s and 'restart_policy="no"' in s for s in info)
    assert 'axioryn_container_state{container="worker",state="exited"} 1' in text
    assert 'axioryn_container_health{container="db-1",health="unhealthy"} 1' in text
    assert 'axioryn_container_exit_code{container="worker"} 137' in text
    assert 'axioryn_container_oom_killed{container="worker"} 1' in text
    assert 'axioryn_container_finished_timestamp_seconds{container="worker"} %s' % repr(NOW - 600 + 0.123456789) in text
    assert 'axioryn_container_restarts_total{container="web-abc123"} 1' in text
    assert 'axioryn_container_cpu_seconds_total{container="web-abc123"} 12.5' in text
    assert 'axioryn_container_cpu_limit_cores{container="web-abc123"} 1.5' in text
    assert 'axioryn_container_memory_bytes{container="web-abc123"} %d' % (200 * 2**20) in text
    assert 'axioryn_container_memory_bytes{container="db-1"} %d' % (60 * 2**20) in text
    assert 'axioryn_container_memory_limit_bytes{container="web-abc123"} %d' % (512 * 2**20) in text
    assert 'axioryn_container_network_receive_bytes_total{container="web-abc123"} 1005' in text
    assert "axioryn_container_exit_code{container=\"web-abc123\"}" not in text  # running: no exit code
    assert samples(m, "axioryn_container_port") == ['axioryn_container_port{container="db-1",host_port="15432",port="5432",proto="tcp"} 1']


def test_no_docker_and_daemon_down(tmp_path):
    m = Metrics()
    dc.collect({"socket": str(tmp_path / "nope.sock")}, m, {})
    assert m.render().strip() == ""

    def broken(path):
        raise ConnectionRefusedError()
    m = Metrics()
    dc.collect({}, m, {}, api=broken, now=NOW)
    assert m.render().splitlines()[-1] == "axioryn_docker_up 0"


def test_parse_time():
    assert dc.parse_time("0001-01-01T00:00:00Z") == 0
    assert dc.parse_time("2025-11-24T16:00:00Z") == NOW
    assert dc.parse_time("2025-11-25T00:00:00.5+08:00") == NOW + 0.5
    assert dc.parse_time("") == 0


def test_domains_only_host_names():
    assert dc.domains({
        "traefik.http.routers.a.rule": "Host(`Status.Example.com`) && PathPrefix(`/`)",
        "traefik.http.routers.b.rule": "Host(`a.example.com`, `b.example.com`) || Host(`a.example.com`)",
        "traefik.tcp.routers.db.rule": "HostSNI(`*`)",
        "traefik.http.middlewares.auth.basicauth.users": "admin:$apr1$Host(`x.example.com`)",
        "caddy_0": "https://c.example.com:8443/app, http://d.example.com",
        "caddy_1.reverse_proxy": "{{upstreams 3000}}",
        "caddy": ":80",
    }) == [("status.example.com", "traefik"), ("a.example.com", "traefik"), ("b.example.com", "traefik"),
           ("c.example.com", "caddy"), ("d.example.com", "caddy")]
    assert dc.domains({"traefik.enable": "false", "traefik.http.routers.a.rule": "Host(`a.example.com`)"}) == []
    assert dc.domains(None) == []


def test_container_domain_metric():
    m = Metrics()
    dc.collect({}, m, {}, api=fake_api, now=NOW)
    assert samples(m, "axioryn_container_domain") == ['axioryn_container_domain{container="web-abc123",domain="shop.example.com",proxy="traefik"} 1']
