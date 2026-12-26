import json
import os
import subprocess
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "collectors"))

import git_version  # noqa: E402
import local_backup  # noqa: E402
import ssh_login  # noqa: E402
from common import Metrics  # noqa: E402

LOG = """\
Nov 16 10:00:01 h sshd[11]: Accepted publickey for ubuntu from 203.0.113.5 port 5000 ssh2: ED25519 SHA256:x
Nov 16 10:00:02 h sshd[12]: Failed password for invalid user admin from 198.51.100.7 port 4000 ssh2
Nov 16 10:00:03 h sshd[13]: Invalid user test from 198.51.100.7 port 4001
Nov 16 10:00:04 h sudo[14]:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/ls
Nov 16 10:00:05 h sshd-session[15]: Accepted password for root from 10.0.0.9 port 6000 ssh2
"""


def test_parse_lines():
    kinds = [ssh_login.parse_line(line)[0] for line in LOG.splitlines()]
    assert kinds == ["accepted", "failed", "invalid", "sudo", "accepted"]


def test_first_run_learns_then_detects_new_source():
    state = {}
    m = Metrics()
    ssh_login.collect({"allow_cidrs": ["192.0.2.0/24"]}, m, state, now=1, lines=LOG.splitlines())
    assert "203.0.113.5" in state["known_ips"]
    assert state["counters"] == {}  # learning run raises nothing

    new = [
        "x sshd[1]: Accepted publickey for ubuntu from 203.0.113.5 port 1 ssh2",  # known
        "x sshd[1]: Accepted publickey for ubuntu from 192.0.2.10 port 1 ssh2",  # allow-listed
        "x sshd[1]: Accepted publickey for ubuntu from 10.1.2.3 port 1 ssh2",  # private, trusted
        "x sshd[1]: Accepted publickey for eve from 1.2.3.4 port 1 ssh2",  # NEW
        "x sshd[1]: Accepted publickey for eve from 1.2.3.4 port 1 ssh2",  # now known
        "x sshd[2]: Failed password for root from 198.51.100.7 port 4000 ssh2",
    ]
    m = Metrics()
    ssh_login.collect({"allow_cidrs": ["192.0.2.0/24"]}, m, state, now=2, lines=new)
    text = m.render()
    assert "axioryn_ssh_login_new_source_total 1" in text
    assert "axioryn_ssh_login_failures_total 1" in text
    assert 'axioryn_ssh_login_success_total{method="publickey",user="eve"} 2' in text
    # the login that made the source new is marked, so the alert page can name its address
    assert 'axioryn_ssh_last_login_timestamp_seconds{method="publickey",new="1",source_ip="1.2.3.4",user="eve"}' in text
    assert 'new="1",source_ip="203.0.113.5"' not in text


def test_a_second_login_from_the_same_place_moves_its_time():
    state = {"initialized": True}
    line = "x sshd[1]: Accepted publickey for root from 127.0.0.1 port 1 ssh2"
    for now in (100, 7300):
        m = Metrics()
        ssh_login.collect({}, m, state, now=now, lines=[line])
    said = [row for row in m.render().splitlines() if row.startswith("axioryn_ssh_last_login_timestamp_seconds{")]
    assert said == ['axioryn_ssh_last_login_timestamp_seconds{method="publickey",new="0",source_ip="127.0.0.1",user="root"} 7300']
    assert 'axioryn_ssh_login_success_total{method="publickey",user="root"} 2' in m.render()


def test_file_rotation(tmp_path):
    p = tmp_path / "auth.log"
    p.write_text("a\nb\npartial")
    st = {}
    assert ssh_login.read_file_incremental(str(p), st) == ["a", "b"]
    with open(p, "a") as f:
        f.write(" line\nc\n")
    assert ssh_login.read_file_incremental(str(p), st) == ["partial line", "c"]
    p.write_text("new\n")  # truncated / rotated
    assert ssh_login.read_file_incremental(str(p), st) == ["new"]


def test_local_backup(tmp_path):
    for i, size in enumerate((100, 40)):
        f = tmp_path / f"db-{i}.sql.gz"
        f.write_bytes(b"x" * size)
        os.utime(f, (1000 + i, 1000 + i))
    m = Metrics()
    local_backup.collect({"backups": [{"id": "pg", "path": str(tmp_path / "*.sql.gz"), "every": "24h"},
                                      {"id": "none", "path": str(tmp_path / "nope*"), "every": "1h"}]}, m, {})
    text = m.render()
    assert 'axioryn_backup_last_size_bytes{backup_id="pg"' in text and "} 40" in text
    assert 'axioryn_backup_previous_size_bytes{backup_id="pg"' in text
    assert 'axioryn_backup_found{backup_id="none",kind="local"' in text


@pytest.mark.skipif(subprocess.run(["git", "--version"], capture_output=True).returncode != 0, reason="no git")
def test_git_version_detects_update_and_dirty(tmp_path):
    repo = tmp_path / "srv" / "core-api"
    repo.mkdir(parents=True)
    g = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True)  # noqa: E731
    g("init", "-q")
    g("config", "user.email", "t@example.com")
    g("config", "user.name", "t")
    (repo / "a.txt").write_text("1")
    g("add", ".")
    g("commit", "-qm", "one")

    cfg = {"from_processes": False, "scan_roots": [str(tmp_path / "srv")], "scan_depth": 3}
    state = {}
    m = Metrics()
    git_version.collect(cfg, m, state, now=100)
    text = m.render()
    assert 'app="core-api"' in text and "axioryn_git_changes_total" in text
    assert "axioryn_git_last_change_timestamp_seconds" not in text

    (repo / "a.txt").write_text("2")
    g("commit", "-qam", "two")
    (repo / "a.txt").write_text("3")  # uncommitted change on the server
    m = Metrics()
    git_version.collect(cfg, m, state, now=200)
    text = m.render()
    assert "axioryn_git_last_change_timestamp_seconds{" in text and "} 200" in text
    dirty = [line for line in text.splitlines() if line.startswith("axioryn_git_dirty{")]
    assert dirty and dirty[0].endswith(" 1")


# ---------------------------------------------------------------- http_access
import http_access  # noqa: E402


def test_http_normalize_hides_values():
    n = http_access.normalize_path
    assert n("/api/users/123?token=secret") == "/api/users/:id"
    assert n("/api/tx/0xAbCdEf0123456789/receipt") == "/api/tx/:id/receipt"
    assert n("/v1/orders/550e8400-e29b-41d4-a716-446655440000") == "/v1/orders/:id"
    assert n("/u/alice@example.com/profile") == "/u/:id/profile"
    assert n("/Api/Login") == "/api/login"
    assert n("/static/app.3f9a.js") == "(static)"
    assert n("https://host/x/1") == "/x/:id"
    assert n("*") == "(invalid)"


def test_http_parse_combined_and_timed():
    combined = '1.2.3.4 - - [17/Nov/2026:07:00:00 +0000] "GET /api/users/42?q=1 HTTP/1.1" 200 512 "-" "curl/8.0"'
    assert http_access.parse_line(combined) == ("GET", "/api/users/:id", "2xx", 512, None)
    timed = '1.2.3.4 - - [17/Nov/2026:07:00:00 +0000] "POST /api/login HTTP/2.0" 401 30 "-" "Mozilla/5.0" 0.123 0.120'
    assert http_access.parse_line(timed) == ("POST", "/api/login", "4xx", 30, 0.123)
    assert http_access.parse_line("garbage") is None


def test_http_collect_counts_without_private_data():
    st = {}
    lines = [
        '9.9.9.9 - bob [x] "GET /api/users/1?password=hunter2 HTTP/1.1" 200 10 "-" "ua" 0.04 0.04',
        '9.9.9.9 - bob [x] "GET /api/users/2 HTTP/1.1" 500 5 "-" "ua" 3.0 3.0',
        '9.9.9.9 - bob [x] "BREW /coffee HTTP/1.1" 418 0 "-" "ua"',
    ]
    m = Metrics()
    http_access.collect({}, m, st, lines_by_app={"backend": lines})
    text = m.render()
    assert 'axioryn_http_requests_total{app="backend",method="GET",route="/api/users/:id",status="2xx"} 1' in text
    assert 'axioryn_http_requests_total{app="backend",method="GET",route="/api/users/:id",status="5xx"} 1' in text
    assert 'method="OTHER",route="/coffee",status="4xx"} 1' in text
    assert 'le="0.05",method="GET",route="/api/users/:id"} 1' in text
    assert 'axioryn_http_request_duration_seconds_count{app="backend",method="GET",route="/api/users/:id"} 2' in text
    assert 'axioryn_http_client_requests{app="backend",client_ip="9.9.9.9"} 3' in text
    assert 'axioryn_http_clients{app="backend"} 1' in text
    # a client's APIs only once it is busy (5 requests in the hour): none for these 3
    assert "axioryn_http_client_route_requests" not in text
    for secret in ("hunter2", "password", "bob", "ua\""):
        assert secret not in text
    # counters keep growing across runs
    m2 = Metrics()
    http_access.collect({}, m2, st, lines_by_app={"backend": lines[:1]})
    assert 'route="/api/users/:id",status="2xx"} 2' in m2.render()


def test_http_app_name_from_file():
    assert http_access.app_from_file("/var/log/nginx/access.log") == "nginx"
    assert http_access.app_from_file("/var/log/nginx/backend.access.log") == "backend"
    assert http_access.app_from_file("/var/log/nginx/api_access.log") == "api"


# ---------------------------------------------------------------- chain_rpc
import chain_rpc  # noqa: E402


def _aura_log(slot):
    # PreRuntime(0x06) + b"aura" + compact(8) + u64 LE
    return "0x06" + b"aura".hex() + "20" + slot.to_bytes(8, "little").hex()


def test_chain_scale_decoding():
    assert chain_rpc.aura_slot([_aura_log(123456789)]) == 123456789
    assert chain_rpc.aura_slot(["0x0561757261" + "00"]) is None  # a Seal item, not PreRuntime
    keys = ["0x" + bytes([i]) .hex() * 32 for i in (1, 2, 3)]
    vec = "0x0c" + "".join(k[2:] for k in keys)  # compact(3) = 0x0c
    assert chain_rpc.decode_authorities(vec) == keys
    assert chain_rpc.decode_u64("0x7017000000000000") == 6000


class FakeRpc:
    def __init__(self, best, slots, authorities):
        self.best, self.slots, self.auth = best, slots, authorities
        self.latencies = [0.01, 0.03]

    def call(self, method, params=None):
        p = params or []
        if method == "chain_getBlockHash":
            return "0xgen" if p == [0] else "0xh%d" % p[0]
        if method == "system_chain":
            return "Example Network"
        if method == "system_health":
            return {"peers": 2, "isSyncing": False}
        if method == "system_version":
            return "0.0.0-afdf6a552f6"
        if method == "system_nodeRoles":
            return ["Authority"]
        if method == "chain_getFinalizedHead":
            return "0xfin"
        if method == "chain_getHeader":
            if not p:
                return {"number": hex(self.best)}
            if p[0] == "0xfin":
                return {"number": hex(self.best - 2)}
            h = int(p[0][3:])
            return {"number": hex(h), "digest": {"logs": [_aura_log(self.slots[h])]}}
        if method == "author_pendingExtrinsics":
            return ["0x01", "0x02"]
        if method == "state_call":
            if p[0] == "AuraApi_authorities":
                return "0x0c" + "".join(k[2:] for k in self.auth)
            return "0x7017000000000000"
        raise AssertionError(method)


def test_chain_collect_authorship_and_missed_slots():
    auth = ["0x" + bytes([i]).hex() * 32 for i in (1, 2, 3)]
    # heights 10..14 at slots 100,101,102,(104: slot 103 missed by auth[103%3=1]),105
    slots = {10: 100, 11: 101, 12: 102, 13: 104, 14: 105}
    st = {}
    m = Metrics()
    chain_rpc.collect({}, m, st, rpc=FakeRpc(10, slots, auth))  # first run: start at tip
    m = Metrics()
    chain_rpc.collect({}, m, st, rpc=FakeRpc(14, slots, auth))
    text = m.render()
    assert 'axioryn_chain_best_height{chain_genesis="0xgen"} 14' in text
    assert 'axioryn_chain_finalized_height{chain_genesis="0xgen"} 12' in text
    assert 'axioryn_chain_pending_extrinsics{chain_genesis="0xgen"} 2' in text
    assert 'axioryn_chain_slot_duration_seconds{chain_genesis="0xgen"} 6' in text
    assert 'chain_name="Example Network"' in text
    # slot 101 -> auth[2], 102 -> auth[0], 104 -> auth[2], 105 -> auth[0]
    a0, a1, a2 = auth
    assert 'axioryn_chain_authored_blocks_total{authority="%s",chain_genesis="0xgen",index="0"} 2' % a0 in text
    assert 'axioryn_chain_authored_blocks_total{authority="%s",chain_genesis="0xgen",index="2"} 2' % a2 in text
    assert 'axioryn_chain_missed_slots_total{authority="%s",chain_genesis="0xgen",index="1"} 1' % a1 in text
    assert 'axioryn_chain_last_authored_height{authority="%s",chain_genesis="0xgen",index="0"} 14' % a0 in text


def test_chain_collect_without_node_reports_nothing():
    m = Metrics()
    chain_rpc.collect({"urls": ["http://127.0.0.1:1"]}, m, {})
    assert m.render().strip() == ""


def test_agent_inventory_only_with_group():
    import run

    plain = run.agent_metrics({"agent_version": "abc"}).render()
    assert 'axioryn_agent_info{version="abc"} 1' in plain
    assert "axioryn_agent_asset_info" not in plain

    out = run.agent_metrics({"asset": {"group": "IDC-Prod", "role": "DB", "env": "Prod", "name": "", "app": "pg,api"}}).render()
    line = next(x for x in out.splitlines() if x.startswith("axioryn_agent_asset_info{"))
    assert 'group="IDC-Prod"' in line and 'role=' not in line and 'env="prod"' in line and 'app="pg,api"' in line
    assert 'name=""' not in line  # falls back to the host name
    assert "probe=" not in line

    out = run.agent_metrics({"asset": {"group": "IDC-Prod", "probe": "10.0.0.5:2222"}}).render()
    assert 'probe="10.0.0.5:2222"' in out


def test_agent_token_id_is_a_hash_prefix_never_the_token(tmp_path):
    import hashlib
    import run

    tok = tmp_path / "ingest-token"
    tok.write_text("b0a749" + "f" * 58 + "\n")
    out = run.agent_metrics({"logs": {"token_file": str(tok)}}).render()
    want = hashlib.sha256(("b0a749" + "f" * 58).encode()).hexdigest()[:16]
    assert 'axioryn_agent_token{token_id="%s"} 1' % want in out
    assert "b0a749" not in out
    # nothing readable: no series (not a wrong one)
    assert run.token_id({"logs": {"token_file": str(tmp_path / "missing")}}) in ("", run.token_id({}))


def test_http_parse_proxy_formats():
    p = http_access.parse
    # Traefik CLF: the duration in ms at the end
    traefik = ('203.0.113.9 - - [02/Dec/2026:19:22:00 +0000] "GET /api/orders/77 HTTP/1.1" 200 1234 "-" "ua" 42 '
               '"shop@docker" "http://10.0.1.5:3000" 12ms')
    assert p(traefik) == ("GET", "/api/orders/:id", "2xx", 1234, 0.012, "203.0.113.9")
    # Traefik JSON: Duration in ns
    tj = '{"ClientHost":"203.0.113.9","RequestMethod":"POST","RequestPath":"/api/login?x=1","DownstreamStatus":401,"DownstreamContentSize":30,"Duration":250000000}'
    assert p(tj) == ("POST", "/api/login", "4xx", 30, 0.25, "203.0.113.9")
    # Caddy JSON: duration in s
    caddy = ('{"level":"info","logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"10.0.0.2",'
             '"client_ip":"198.51.100.4","method":"GET","uri":"/health"},"duration":0.0015,"size":2,"status":200}')
    assert p(caddy) == ("GET", "/health", "2xx", 2, 0.0015, "198.51.100.4")
    # HAProxy httplog through syslog: Tt (the last timer) in ms
    hap = ('Dec  2 19:22:00 lb haproxy[812]: 198.51.100.4:51234 [02/Dec/2026:19:22:00.123] www~ api/srv1 0/0/1/23/24 '
           '503 512 - - ---- 1/1/0/0/0 0/0 "GET /api/users/9 HTTP/1.1"')
    assert p(hap) == ("GET", "/api/users/:id", "5xx", 512, 0.024, "198.51.100.4")
    # Envoy default text, and Istio's (more fields before the byte counts)
    envoy = '[2026-12-02T19:22:00.000Z] "GET /v1/items HTTP/1.1" 200 - 0 345 17 15 "198.51.100.4" "curl" "id" "host" "10.0.0.7:80"'
    assert p(envoy) == ("GET", "/v1/items", "2xx", 345, 0.017, "198.51.100.4")
    istio = ('[2026-12-02T19:22:00.000Z] "DELETE /v1/items/5 HTTP/2" 204 - via_upstream - "-" 0 0 8 7 "-" "curl" "id" '
             '"host" "10.0.0.7:80" outbound|80||svc - 10.0.0.8:80 10.0.0.9:4000 - default')
    assert p(istio) == ("DELETE", "/v1/items/:id", "2xx", 0, 0.008, "")
    # Envoy / Istio JSON: duration in ms
    ej = '{"method":"PUT","path":"/v1/items/5","response_code":200,"bytes_sent":10,"duration":40,"downstream_remote_address":"198.51.100.4:5000"}'
    assert p(ej) == ("PUT", "/v1/items/:id", "2xx", 10, 0.04, "198.51.100.4")
    # nginx JSON log_format
    nj = '{"remote_addr":"198.51.100.4","request_method":"GET","request_uri":"/a/b?c=d","status":"302","body_bytes_sent":"0","request_time":"0.003"}'
    assert p(nj) == ("GET", "/a/b", "3xx", 0, 0.003, "198.51.100.4")
    # Apache vhost_combined: "host:port" before the client
    vh = 'shop.example.com:443 198.51.100.4 - - [02/Dec/2026:19:22:00 +0000] "GET / HTTP/1.1" 200 5 "-" "ua"'
    assert p(vh) == ("GET", "/", "2xx", 5, None, "198.51.100.4")
    # not requests: startup messages, app JSON logs, errors
    assert p('time="2026-12-02T19:22:00Z" level=info msg="Configuration loaded from flags."') is None
    assert p('{"level":"error","msg":"db down","status":"bad"}') is None
    assert p('{"level":"info","ts":1,"logger":"tls","msg":"certificate obtained"}') is None
    assert p("2026/12/02 19:22:00 [error] 29#29: *1 connect() failed") is None
    assert p("") is None


def test_http_image_to_proxy():
    f = http_access.proxy_of_image
    assert f("traefik:v3.1") == "traefik"
    assert f("docker.io/library/nginx:1.27-alpine") == "nginx"
    assert f("lucaslorentz/caddy-docker-proxy:2.9") == "caddy"
    assert f("envoyproxy/envoy:v1.31-latest") == "envoy"
    assert f("istio/proxyv2:1.24") == "envoy"
    assert f("haproxy@sha256:abc") == "haproxy"
    assert f("jc21/nginx-proxy-manager:latest") == "nginx"
    assert f("registry:5000/team/httpd:2.4") == "apache"
    assert f("postgres:16") is None
    assert f("apache/kafka:3.8") is None
    assert f("") is None


def _container(root, cid, name, image, running=True, lines=()):
    d = root / cid
    d.mkdir()
    (d / "config.v2.json").write_text(json.dumps({"Name": "/" + name, "Config": {"Image": image}, "State": {"Running": running}}))
    (d / (cid + "-json.log")).write_text("".join(json.dumps({"log": l + "\n", "stream": "stdout"}) + "\n" for l in lines))
    return d / (cid + "-json.log")


def test_http_docker_proxy_containers(tmp_path, monkeypatch):
    monkeypatch.setattr(http_access, "DOCKER_DIR", str(tmp_path))
    monkeypatch.setattr(http_access, "LOG_GLOBS", ())
    log = _container(tmp_path, "a" * 64, "coolify-proxy", "traefik:v3.1")
    _container(tmp_path, "b" * 64, "db", "postgres:16")
    _container(tmp_path, "c" * 64, "old-nginx", "nginx:1.25", running=False)
    cfg = {"journald": False}
    srcs = http_access.discover(cfg)
    assert srcs == [{"app": "coolify-proxy", "proxy": "traefik", "kind": "docker", "path": str(log)}]

    st = {}
    m = Metrics()
    http_access.collect(cfg, m, st, now=1000)  # first sight: start at the end
    assert "axioryn_http_requests_total" not in m.render()
    assert 'axioryn_http_access_source{app="coolify-proxy",proxy="traefik",source="docker"} 1' in m.render()
    with open(log, "a", encoding="utf-8") as f:
        for l in ['time="x" level=info msg="Starting provider"',
                  '203.0.113.9 - - [02/Dec/2026:19:22:00 +0000] "GET /api/x/1 HTTP/1.1" 200 10 "-" "ua" 1 "r@docker" "http://s" 3ms']:
            f.write(json.dumps({"log": l + "\n", "stream": "stdout"}) + "\n")
    m = Metrics()
    http_access.collect(cfg, m, st, now=2000)
    text = m.render()
    assert 'axioryn_http_requests_total{app="coolify-proxy",method="GET",route="/api/x/:id",status="2xx"} 1' in text
    assert 'axioryn_http_access_last_request_timestamp_seconds{app="coolify-proxy"} 2000' in text


def test_http_log_files_by_proxy(tmp_path, monkeypatch):
    for d in ("nginx", "apache2", "httpd"):
        (tmp_path / d).mkdir()
    (tmp_path / "nginx" / "backend.access.log").write_text("")
    (tmp_path / "nginx" / "access.log.1").write_text("")
    (tmp_path / "apache2" / "other_vhosts_access.log").write_text("")
    (tmp_path / "httpd" / "access_log").write_text("")
    (tmp_path / "httpd" / "access_log-20261201").write_text("")
    (tmp_path / "haproxy.log").write_text("")
    monkeypatch.setattr(http_access, "LOG_GLOBS", (
        ("nginx", str(tmp_path / "nginx" / "*access*.log")),
        ("apache", str(tmp_path / "apache2" / "*access*.log")),
        ("apache", str(tmp_path / "httpd" / "*access*")),
        ("haproxy", str(tmp_path / "haproxy.log")),
    ))
    got = [(s["app"], s["proxy"]) for s in http_access.discover({"docker": False, "journald": False})]
    assert got == [("backend", "nginx"), ("other_vhosts", "apache"), ("apache", "apache"), ("haproxy", "haproxy")]
    # --http-log: only those files
    only = http_access.discover({"logs": [{"app": "shop", "path": "/x/shop.log"}]})
    assert only == [{"app": "shop", "proxy": "configured", "kind": "file", "path": "/x/shop.log"}]


def test_http_top_clients_with_their_apis():
    st = {}
    line = lambda ip, path: '%s - - [x] "GET %s HTTP/1.1" 200 10 "-" "ua"' % (ip, path)
    lines = [line("203.0.113.5", "/rpc") for _ in range(30)] + [line("203.0.113.5", "/health")] * 3 + [line("203.0.113.5", "/blocks/%d" % i) for i in range(4)]
    lines += [line("198.51.100.9", "/rpc")] * 2  # not busy: no APIs
    m = Metrics()
    http_access.collect({}, m, st, lines_by_app={"nginx": lines})
    text = m.render()
    assert 'axioryn_http_client_requests{app="nginx",client_ip="203.0.113.5"} 37' in text
    # counted from its 5th request on
    assert 'axioryn_http_client_route_requests{app="nginx",client_ip="203.0.113.5",method="GET",route="/rpc"} 26' in text
    assert 'client_ip="203.0.113.5",method="GET",route="/blocks/:id"} 4' in text
    assert 'client_ip="203.0.113.5",method="GET",route="/health"} 3' in text
    assert 'client_ip="198.51.100.9",method' not in text
    # an old state (count, last) still works
    st2 = {"clients": {"nginx": {str(int(time.time() // 3600 * 3600)): {"192.0.2.1": [7, time.time()]}}}}
    m2 = Metrics()
    http_access.emit_clients(st2, m2, time.time())
    assert 'axioryn_http_client_requests{app="nginx",client_ip="192.0.2.1"} 7' in m2.render()
