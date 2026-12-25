import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "collectors"))

import app_logs as L  # noqa: E402
from common import Metrics  # noqa: E402

ERRORS = [
    '2026-11-18 10:00:01 ERROR tokio-runtime-worker sync: Bad block 0x1234abcd',  # substrate
    '2026-11-18T10:00:01.123Z [error] connect ECONNREFUSED 10.0.0.5:5432',  # winston
    '{"level":50,"time":1700000000,"msg":"db timeout after 3021ms"}',  # pino
    '{"level":"error","message":"payment failed","orderId":"8812"}',
    'level=error ts=2026-11-18T10:00:01Z msg="queue full"',  # logfmt
    '[2026-11-18 10:00:01,123] ERROR [main] c.e.App - Failed to start',  # log4j
    'TypeError: Cannot read properties of undefined (reading \'id\')',  # bare node error
    'panic: runtime error: index out of range [3] with length 3',  # go
    'Traceback (most recent call last):',
]
NOT_ERRORS = [
    '2026-11-18 10:00:01 INFO tokio-runtime-worker substrate: Imported #123',
    '{"level":30,"msg":"listening"}',
    '{"level":"info","message":"ValidationError handled, retrying"}',
    '2026-11-18 10:00:01 WARN  sync: peer slow',
    'GET /api/reportError 200 12ms',
    'processed 10 items, 0 errors',
    '2026-11-18 10:00:01 INFO request failed with ValidationError (expected)',
]


def test_detects_errors_in_many_formats():
    for line in ERRORS:
        assert L.is_error(line), line
    for line in NOT_ERRORS:
        assert not L.is_error(line), line
    assert L.is_error("anything at all", priority=3)  # journald err
    assert not L.is_error("disk almost full", priority=4)  # journald warning


def test_fingerprint_ignores_values():
    a = L.pattern_of(L.message_of("2026-11-18 10:00:01 ERROR Timeout after 3021ms for user 8812 from 10.1.2.3:443"))
    b = L.pattern_of(L.message_of("2026-11-19 11:22:33 ERROR Timeout after 17ms for user 5 from 192.168.0.9:80"))
    assert a == b == "Timeout after <n>ms for user <n> from <ip>"
    assert L.fingerprint(a) == L.fingerprint(b)
    tx = L.pattern_of("Bad block 0x1234abcd99 at deadbeefcafe1234 uuid 123e4567-e89b-12d3-a456-426614174000")
    assert tx == "Bad block <hex> at <hex> uuid <uuid>"
    assert L.pattern_of(L.message_of('{"level":50,"msg":"db timeout after 3021ms"}')) == "db timeout after <n>ms"


def test_masks_secrets():
    s = L.mask('login failed password=hunter2 token: abc.def Authorization: Bearer eyJhbGciOi.eyJzdWIi.sig12345 '
               'postgres://app:s3cret@db/x {"apiKey":"k-123"}')
    for secret in ("hunter2", "abc.def", "s3cret", "k-123", "eyJhbGciOi"):
        assert secret not in s, s


def collect_lines(app, lines, state=None, now=1000.0):
    state = state if state is not None else {}
    run = L.Run(state, now)
    g = L.Grouper(lambda text, final, t: run.record(app, "file", text, final, t))
    for line in lines:
        g.feed(line)
    g.flush()
    return state, run


def test_stack_traces_stay_with_their_error():
    lines = [
        "INFO starting",
        "TypeError: x is undefined",
        "    at foo (/app/a.js:1:2)",
        "    at bar (/app/b.js:3:4)",
        "INFO next",
        "Traceback (most recent call last):",
        '  File "/app/x.py", line 3, in <module>',
        "    main()",
        "ValueError: bad value 42",
        "INFO done",
    ]
    state, run = collect_lines("api", lines)
    assert run.errors == 2
    patterns = sorted(c["pattern"] for c in state["counts"].values())
    assert patterns == ["TypeError: x is undefined", "ValueError: bad value <n>"]
    node = next(s for s in run.samples if s["pattern"].startswith("TypeError"))
    assert node["_msg"].count("\n") == 2


def test_samples_are_rate_limited_but_counts_are_exact():
    lines = ["ERROR job %d failed" % i for i in range(1000)]
    state, run = collect_lines("worker", lines)
    (c,) = state["counts"].values()
    assert c["n"] == 1000 and c["pattern"] == "job <n> failed"
    assert len(run.samples) == L.SAMPLES_PER_WINDOW
    _, run2 = collect_lines("worker", lines[:5], state, now=1000 + 60)
    assert len(run2.samples) == 0  # same 10-minute window
    _, run3 = collect_lines("worker", lines[:5], state, now=1000 + L.SAMPLE_WINDOW)
    assert len(run3.samples) == L.SAMPLES_PER_WINDOW


def test_fingerprints_per_app_are_capped():
    words = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel"]
    lines = ["ERROR unique problem %s %s" % (a, b) for a in words for b in words]  # 64 distinct
    state, _ = collect_lines("noisy", lines)
    assert len(state["counts"]) == L.MAX_FP_PER_APP + 1
    assert state["counts"]["noisy|other"]["n"] == 64 - L.MAX_FP_PER_APP


def test_files_are_read_from_the_end_then_incrementally(tmp_path):
    p = tmp_path / "app.log"
    p.write_text("ERROR old problem\n")
    st = {}
    assert L.read_new(str(p), st) == ([], 0)  # first sight: no backfill
    with open(p, "a") as f:
        f.write("ERROR new problem\npartial")
    lines, _ = L.read_new(str(p), st)
    assert lines == ["ERROR new problem"]
    with open(p, "a") as f:
        f.write(" line\n")
    assert L.read_new(str(p), st)[0] == ["partial line"]
    p.write_text("ERROR after truncate\n")  # rotation by truncation
    assert L.read_new(str(p), st)[0] == ["ERROR after truncate"]


def test_metrics_and_expiry():
    state, _ = collect_lines("api", ["ERROR boom 1", "ERROR boom 2"])
    state["since"] = 1000.0
    m = Metrics()
    L.emit(m, state, {"journald": 1, "docker": 0, "file": 2}, 1000.0)
    text = m.render()
    assert 'axioryn_log_errors_total{app="api",fingerprint="' in text
    assert 'pattern="boom <n>"' in text
    m = Metrics()
    L.emit(m, state, {}, 1000.0 + 8 * 86400)
    assert "axioryn_log_errors_total" not in m.render()


def test_pm2_names():
    assert L.pm2_app("/root/.pm2/logs/shop-backend-error.log") == "shop-backend"
    assert L.pm2_app("/home/u/.pm2/logs/api-out-3.log") == "api"
    assert L.pm2_app("/var/log/x.log") is None


def test_collect_end_to_end_ships_samples(tmp_path):
    import http.server
    import json
    import threading

    got = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            got.append((self.path, self.headers["Authorization"], self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    log = tmp_path / "w.log"
    log.write_text("")
    tok = tmp_path / "tok"
    tok.write_text("secret-token\n")
    cfg = {"journald": False, "docker": False, "open_files": False,
           "files": [{"app": "worker", "path": str(tmp_path / "*.log")}],
           "ship_url": "http://127.0.0.1:%d/insert/jsonline" % srv.server_port,
           "token_file": str(tok), "asset_id": "i-123"}
    state = {}
    L.collect(cfg, Metrics(), state, now=1000.0)  # first sight
    with open(log, "a") as f:
        f.write("INFO ok\nERROR charge failed password=hunter2 for order 77\n")
    m = Metrics()
    L.collect(cfg, m, state, now=1060.0)
    srv.shutdown()
    assert len(got) == 1
    path, auth, body = got[0]
    assert path.startswith("/insert/jsonline?_stream_fields=asset_id,app")
    assert auth == "Bearer secret-token"
    rec = json.loads(body)
    assert rec["asset_id"] == "i-123" and rec["app"] == "worker" and rec["pattern"] == "charge failed password=*** for order <n>"
    assert "hunter2" not in body.decode()
    assert 'axioryn_log_sources{kind="file"} 1' in m.render()
    assert state["pending"] == []


def test_masking_cases_shared_with_mirror():
    import json
    import masking
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "redact_cases.json")
    with open(path, encoding="utf-8") as f:
        cases = json.load(f)
    assert len(masking.BIP39) == 2048
    for c in cases:
        assert masking.mask(c["in"]) == c["out"], c["in"]


def test_cloud_and_os_agents_are_not_app_errors(monkeypatch):
    for name in ["snap.amazon-ssm-agent.amazon-ssm-agent", "amazon-ssm-agent", "amazon-ssm-agen", "ssm-agent-worker",
                 "amazon-cloudwatch-agent", "snapd", "cloud-init", "google-guest-agent", "hostguard", "AliYunDunUpdate"]:
        assert L.SYSTEM_AGENTS.fullmatch(name), name
    for name in ["api", "chain-node", "postgres", "nginx", "snap.lxd.daemon", "my-ssm-agent-wrapper", "kernel"]:
        assert not L.SYSTEM_AGENTS.fullmatch(name), name

    entries = [
        {"__CURSOR": "c1", "MESSAGE": "caused by: EC2MetadataError: failed", "PRIORITY": "3", "_SYSTEMD_UNIT": "snap.amazon-ssm-agent.amazon-ssm-agent.service"},
        {"__CURSOR": "c2", "MESSAGE": "Error: db down", "PRIORITY": "3", "_SYSTEMD_UNIT": "api.service"},
        {"__CURSOR": "c3", "MESSAGE": "Failed", "PRIORITY": "3", "SYSLOG_IDENTIFIER": "cloud-init"},
    ]

    class FakeProc:
        def __init__(self, *a, **k):
            self.stdout = iter([(__import__("json").dumps(e) + "\n").encode() for e in entries])
            self.stdout = type("S", (), {"__iter__": lambda s, it=self.stdout: it, "close": lambda s: None})()

        def kill(self):
            pass

        def wait(self):
            pass

    monkeypatch.setattr(L.subprocess, "Popen", FakeProc)
    st = {"cursor": "c0"}
    got = list(L.journal_entries(st))
    assert [a for a, *_ in got] == ["api"]
    assert st["cursor"] == "c3"  # skipped entries still move the cursor


def test_system_logs(monkeypatch):
    """warning and worse + auth entries become kind=syslog lines (masked, capped); container output does not"""
    entries = [
        {"__CURSOR": "c1", "MESSAGE": "Out of memory: Killed process 4242 (beyla)", "PRIORITY": "3", "_TRANSPORT": "kernel", "__REALTIME_TIMESTAMP": "1764000000000000"},
        {"__CURSOR": "c2", "MESSAGE": "Accepted publickey for ubuntu from 203.0.113.9", "PRIORITY": "6", "SYSLOG_FACILITY": "10", "SYSLOG_IDENTIFIER": "sshd", "_SYSTEMD_UNIT": "ssh.service"},
        {"__CURSOR": "c3", "MESSAGE": "Started nginx.service", "PRIORITY": "6", "_SYSTEMD_UNIT": "init.scope"},
        {"__CURSOR": "c4", "MESSAGE": "kernelis-beyla.service: Main process exited, status=9/KILL password=hunter2", "PRIORITY": "4", "_SYSTEMD_UNIT": "kernelis-beyla.service"},
        {"__CURSOR": "c5", "MESSAGE": "ERROR in app", "PRIORITY": "3", "CONTAINER_NAME": "web-1"},
    ]

    class FakeProc:
        def __init__(self, *a, **k):
            it = iter([(__import__("json").dumps(e) + "\n").encode() for e in entries])
            self.stdout = type("S", (), {"__iter__": lambda s, it=it: it, "close": lambda s: None})()

        def kill(self):
            pass

        def wait(self):
            pass

    monkeypatch.setattr(L.subprocess, "Popen", FakeProc)
    st = {"cursor": "c0"}
    syslog = []
    list(L.journal_entries(st, syslog))
    assert [(s["unit"], s["level"]) for s in syslog] == [("kernel", "err"), ("ssh", "info"), ("kernelis-beyla", "warning")]
    assert syslog[0]["kind"] == "syslog" and syslog[0]["_time"].startswith("2025-11-24T16:00:00")
    assert "hunter2" not in syslog[2]["_msg"]
    assert st["syslog_levels"] == {"err": 1, "info": 1, "warning": 1}

    # --no-ssh: no auth / sshd lines; --no-containers: container output is not an app error either
    st, syslog = {"cursor": "c0"}, []
    apps = [a for a, *_ in L.journal_entries(st, syslog, auth=False, containers=False)]
    assert [s["unit"] for s in syslog] == ["kernel", "kernelis-beyla"] and "web-1" not in apps
    st, syslog = {"cursor": "c0"}, []
    assert "web-1" in [a for a, *_ in L.journal_entries(st, syslog)]

    monkeypatch.setattr(L, "MAX_SYSLOG_RUN", 1)
    st, syslog = {"cursor": "c0"}, []
    list(L.journal_entries(st, syslog))
    assert len(syslog) == 1 and st["syslog_dropped"] == 2


def test_preview_backfill_reads_the_tail_from_a_whole_line(tmp_path):
    p = tmp_path / "app.log"
    p.write_text("".join("line %d\n" % i for i in range(100)) + "partial")
    st = {}
    lines, _ = L.read_new(str(p), st, backfill=40)
    assert lines and all(x.startswith("line ") for x in lines) and lines[-1] == "line 99"
    assert int(lines[0].split()[1]) > 90  # only the tail, never a cut line
    with open(p, "a") as f:
        f.write(" done\n")
    assert L.read_new(str(p), st)[0] == ["partial done"]  # then incrementally as usual


def test_preview_samples_are_written_not_sent(tmp_path, monkeypatch):
    def no_network(*a, **k):
        raise AssertionError("preview must not send")

    monkeypatch.setattr(L.urllib.request, "urlopen", no_network)
    out = tmp_path / "samples.jsonl"
    state = {}
    L.ship({"ship_url": "https://platform/insert/jsonline", "preview_file": str(out), "asset_id": "a1"}, state,
           [{"_msg": "ERROR x", "app": "api"}])
    rows = [__import__("json").loads(x) for x in out.read_text().splitlines()]
    assert rows == [{"_msg": "ERROR x", "app": "api", "asset_id": "a1", "stream": "pending"}]
    assert state["pending"] == []


def test_known_noise():
    """networkd-dispatcher on Docker hosts: harmless, never counted (from journald or a syslog file)"""
    assert L.known_noise("networkd-dispatcher", 'ERROR:Failed to get interface "vethbdf2257" status: Command \'[\'/usr/bin/networkctl\', \'status\']\' returned non-zero exit status 1.')
    assert L.known_noise("networkd-dispatcher", 'Interface "veth441027" not found.')
    assert L.known_noise("syslog", 'Dec 15 15:06:01 host networkd-dispatcher[812]: Interface "veth441027" not found.')
    assert not L.known_noise("networkd-dispatcher", 'ERROR: Failed to get interface "eth0" status')
    # nginx: a request for a missing file (scanners), not an error of the app
    assert L.known_noise("axioryn-nginx-1", '2026/12/21 00:51:54 [error] 50#50: *148043 "/usr/share/nginx/html/___proxy_subdomain_whm/login/index.html" is not found (2: No such file or directory), client: 198.51.100.7, server: localhost, request: "POST /___proxy_subdomain_whm/login/?login_only=1 HTTP/1.1", host: "203.0.113.10"')
    assert L.known_noise("nginx", '2026/12/21 01:02:03 [error] 29#29: *7 open() "/usr/share/nginx/html/.env" failed (2: No such file or directory), client: 1.2.3.4, server: _, request: "GET /.env HTTP/1.1"')
    assert not L.known_noise("nginx", '2026/12/21 01:02:03 [error] 29#29: *7 connect() failed (111: Connection refused) while connecting to upstream, client: 1.2.3.4')
    assert not L.known_noise("myapp", 'ERROR open() "/data/x" failed (2: No such file or directory), client: 1.2.3.4')
    assert not L.known_noise("api", 'Interface "veth441027" not found.')

    run = L.Run({}, 1764000000.0)
    run.record("networkd-dispatcher", "journald", 'Interface "veth441027" not found.', None, None)
    assert run.errors == 0 and run.counts == {} and run.samples == []
    run.record("api", "journald", "ERROR db down", None, None)
    assert run.errors == 1
