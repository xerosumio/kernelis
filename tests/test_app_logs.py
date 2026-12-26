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


P = "/search?q=TypeError"
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"
ESC = "\x1b"
# One request in the access log of many programs. The address, the page before it, the browser and the user are what
# the visitor sent: an error's name in them is none.
REQUESTS = {
    "nginx": '172.18.0.1 - - [26/Dec/2026:16:46:12 +0800] "GET %s HTTP/1.1" 200 1234 "-" "%s"' % (P, UA),
    "nginx, a level in the address": '172.18.0.1 - - [26/Dec/2026:16:46:12 +0800] "GET /jobs?status=error HTTP/1.1" 200 1234 "-" "%s"' % UA,
    "nginx, the page before": '172.18.0.1 - - [26/Dec/2026:16:46:12 +0800] "GET /api/me HTTP/1.1" 200 12 "https://shop.example.com/view?key=logs|ReadTimeoutError&s=error" "%s"' % UA,
    "nginx, the browser": '172.18.0.1 - - [26/Dec/2026:16:46:12 +0800] "GET / HTTP/1.1" 200 12 "-" "fatal TypeError"',
    "nginx, escaped quotes": r'172.18.0.1 - - [26/Dec/2026:16:46:12 +0800] "GET /a\"b HTTP/1.1" 200 12 "-" "say \"TypeError\" now"',
    "nginx, no request at all": r'172.18.0.1 - - [26/Dec/2026:16:46:12 +0800] "\x16\x03\x01TypeError" 400 157 "-" "-"',
    "nginx, a line that was cut": '172.18.0.1 - - [26/Dec/2026:16:46:12 +0800] "GET / HTTP/1.1" 200 12 "-" "Mozilla TypeError',
    "nginx, IPv6 and a user": '2001:db8::7 - bob [26/Dec/2026:16:46:12 +0800] "GET %s HTTP/2.0" 304 0 "-" "curl/8.0"' % P,
    "nginx, several proxies": '203.0.113.7, 10.0.0.1 - - [26/Dec/2026:16:46:12 +0000] "GET / HTTP/1.1" 200 12 "-" "TypeError"',
    "nginx, unix socket": ' - - [26/Dec/2026:16:46:12 +0000] "GET / HTTP/1.1" 200 12 "-" "TypeError"',
    "nginx-proxy": ESC + "[0;33;1mnginx.1     | " + ESC + '[0mshop.example.com 172.18.0.1 - - [26/Dec/2026:16:46:12 +0000] "GET %s HTTP/1.1" 200 1234 "-" "TypeError" "172.18.0.5:3000"' % P,
    "Nginx Proxy Manager": '[26/Dec/2026:16:46:12 +0000] - 200 200 - GET https shop.example.com "%s" [Client 172.18.0.1] [Length 1234] [Gzip -] [Sent-to 10.0.0.5] "TypeError" "-"' % P,
    "Apache": 'shop.example.com:443 172.18.0.1 - - [26/Dec/2026:16:46:12 +0000] "GET %s HTTP/1.1" 200 1234 "-" "TypeError"' % P,
    "Traefik": '10.0.0.1 - - [26/Dec/2026:16:46:12 +0000] "GET %s HTTP/1.1" 200 1234 "-" "TypeError" 17 "shop@docker" "http://172.18.0.5:3000" 12ms' % P,
    "HAProxy": '172.18.0.1:52344 [26/Dec/2026:16:46:12.123] http-in shop/api1 0/0/1/12/13 200 1234 - - ---- 1/1/0/0/0 0/0 "GET %s HTTP/1.1"' % P,
    "Envoy": '[2026-12-26T16:46:12.123Z] "GET %s HTTP/1.1" 200 - 0 1234 12 11 "-" "TypeError" "5f0c6d1e-1c2b-4a3d-9e8f-0a1b2c3d4e5f" "shop.example.com" "10.0.0.5:8080"' % P,
    "Envoy, a level in the address": '[2026-12-26T16:46:12.123Z] "GET /jobs?level=error HTTP/1.1" 200 - 0 1234 12 11 "-" "curl/8.0"',
    "uvicorn": '172.18.0.1:52344 - "GET %s HTTP/1.1" 200' % P,
    "chi": '2026/12/26 16:46:12 [host/abc-000001] "GET http://shop.example.com%s HTTP/1.1" from 172.18.0.1:52344 - 200 1234B in 1.234ms' % P,
    "http-server": '[2026-12-26T16:46:12.123Z]  "GET %s" "TypeError"' % P,
    "morgan": "GET %s 200 12.345 ms - 1234" % P,
    "morgan, quotes in the address": 'GET /search?q="TypeError"&s="fatal" 200 12.345 ms - 1234',
    "morgan, colours": ESC + "[0mGET /jobs?status=error " + ESC + "[32m200" + ESC + "[0m 12.345 ms - 1234" + ESC + "[0m",
    "morgan, who asked": "::ffff:172.18.0.1 - GET %s HTTP/1.1 200 1234 - 12.345 ms" % P,
    "Next.js": " " + ESC + "[1mGET" + ESC + "[22m " + ESC + "[1m" + P + ESC + "[22m " + ESC + "[32m200" + ESC + "[39m in 123ms",
    "Hono": "--> GET %s " % P + ESC + "[32m200" + ESC + "[0m 12ms",
    "koa": "  <-- GET %s" % P,
    "gin": '[GIN] 2026/12/26 - 16:46:12 | 200 |    1.234567ms |      172.18.0.1 | GET      "/jobs?status=error"',
    "gin, a space in the address": '[GIN] 2026/12/26 - 16:46:12 | 404 |    1.234567ms |      172.18.0.1 | GET      "/docs/a TypeError"',
    "Fiber": "16:46:12 | 200 |   1.234ms |   172.18.0.1 | GET     | %s | -" % P,
    "Rails": 'Started GET "%s" for 172.18.0.1 at 2026-12-26 16:46:12 +0000' % P,
    "Rails, what was sent": '  Parameters: {"q"=>"TypeError", "user"=>{"name"=>"fatal"}}',
    "Phoenix": "GET %s" % P,
    "ASP.NET": "      Request starting HTTP/1.1 GET http://shop.example.com%s - - -" % P,
    "Django, no such page": "Not Found: /docs/TypeError",
    "Squid": "1766737572.123     12 172.18.0.1 TCP_MISS/200 1234 GET http://shop.example.com%s - HIER_DIRECT/10.0.0.5 text/html" % P,
    "serve": " HTTP  12/26/2026 4:46:12 PM 172.18.0.1 GET %s" % P,
    "MinIO": "s3.GetObject 200 OK GET http://minio:9000%s 172.18.0.1 12ms" % P,
    "a load balancer": 'http 2026-12-26T16:46:12.1Z app/lb/1 172.18.0.1:1 10.0.0.1:80 0.0 0.0 0.0 200 200 34 366 "GET http://shop.example.com:80%s HTTP/1.1" "curl/8.0" - -' % P,
    "host and address in one": "172.18.0.1 shop.example.com%s 200 0.012" % P,
    "logfmt": 'method=GET path=%s query="status=error" agent=curl status=200 service=12ms' % P,
    "Heroku": 'at=ok method=GET path="%s" host=shop.example.com fwd="172.18.0.1" status=200 bytes=1234' % P,
    "JSON, nginx": '{"time":"2026-12-26T16:46:12+08:00","remote_addr":"172.18.0.1","request":"GET %s HTTP/1.1","args":"status=error","status":"200","http_user_agent":"TypeError"}' % P,
    "JSON, Echo": '{"time":"2026-12-26T16:46:12.1Z","id":"","remote_ip":"172.18.0.1","host":"shop.example.com","method":"GET","uri":"%s","user_agent":"curl","status":200,"error":"","latency":1234}' % P,
    "JSON, Echo, nothing there": '{"time":"2026-12-26T16:46:12.1Z","id":"","remote_ip":"172.18.0.1","host":"shop.example.com","method":"GET","uri":"%s","user_agent":"curl","status":404,"error":"code=404, message=Not Found","latency":1234}' % P,
    "JSON, no error": '{"error":null,"method":"GET","path":"%s","status":200}' % P,
    "JSON, parts of the address": '{"method":"GET","route":"/jobs","query":{"status":"error"},"params":{},"headers":{"referer":"https://x.example.com/TypeError","x-note":"SyntaxError"},"status":200}',
    "JSON, a line in a line": r'{"stream":"stdout","log":"172.18.0.1 - - [26/Dec/2026:16:46:12 +0800] \"GET /search?q=TypeError HTTP/1.1\" 200 1234"}',
}
# … of programs that write it to stderr: Docker's journald driver marks those lines as errors
REQUESTS_STDERR = {
    "http.server, werkzeug": '172.18.0.1 - - [26/Dec/2026 16:46:12] "GET %s HTTP/1.1" 200 -' % P,
    "Django": '[26/Dec/2026 16:46:12] "GET %s HTTP/1.1" 200 145' % P,
    "Django, quotes in the address": '[26/Dec/2026 16:46:12] "GET /search?q="TypeError" HTTP/1.1" 200 145',
    "Rack": '172.18.0.1 - - [26/Dec/2026:16:46:12 +0000] "GET %s HTTP/1.1" 200 12 0.0012' % P,
    "PHP-FPM": '172.18.0.1 -  26/Dec/2026:16:46:12 +0000 "GET /index.php?q=TypeError" 200',
    "php -S": "[Sat Dec 26 16:46:12 2026] 172.18.0.1:52344 [200]: GET %s" % P,
    "uWSGI": "[pid: 28|app: 0|req: 1/1] 172.18.0.1 () {40 vars in 654 bytes} [Sat Dec 26 16:46:12 2026] GET %s => generated 12 bytes in 3 msecs (HTTP/1.1 200) 2 headers in 80 bytes (1 switches on core 0)" % P,
}
# What the program itself says stays an error, also about a request, and also when a visitor typed what looks like one.
STILL_ERRORS = [
    '2026/12/26 16:46:12 [error] 29#29: *1234 connect() failed (111: Connection refused) while connecting to upstream, client: 172.18.0.1, server: shop.example.com, request: "GET /cart HTTP/1.1", upstream: "http://172.18.0.5:3000/cart", host: "shop.example.com"',
    '[26/Dec/2026 16:46:12] ERROR [django.request:241] Internal Server Error: /cart',
    '[26/Dec/2026:16:46:12]  HTTP Traceback (most recent call last):',
    'ERROR [HTTP] GET /orders 500 12ms',
    'ERROR:tornado.access:500 GET /cart (172.18.0.1) 12.00ms',
    '{"level":"error","logger":"http.log.access","msg":"handled request","request":{"method":"GET","uri":"/cart"},"status":502}',
    '[error] "GET /api/users" failed with TimeoutError',
    '"GET /api/users HTTP/1.1" 504 TimeoutError: upstream did not answer',
    'GET /api/orders 500 TypeError: x is not a function',
    'GET https://api.example.com/v1/orders 502 TypeError: fetch failed',
    'Failed to fetch https://api.example.com/v1/orders: TypeError: fetch failed',
    'url=https://api.example.com/v1/orders,error=TypeError: fetch failed',
    'Request failed error="TypeError: fetch failed" path=/orders',
    '/app/src/orders.js:12 TypeError: x is not a function',
    '[Sat Dec 26 16:46:12 2026] 172.18.0.1:52344 [500]: GET /cart - Uncaught TypeError: x in /app/index.php:3',
    '{"method":"GET","path":"/orders","status":500,"error":"TypeError: x is not a function"}',
    '{"path":"/orders","exception":"java.lang.IllegalStateException: closed"}',
    '{"error":"queue full","path":"/orders"}',
    '{"msg":"GET /orders","error":"TypeError: x is not a function"}',
    '{"GET /orders":"TypeError: x is not a function"}',
    'could not load "/orders": TypeError: x is not a function',
    'ActionController::ParameterMissingError (param is missing: q): Parameters: {"q"=>""}',
    # typed by a visitor, into an address or a form
    "ERROR:  syntax error at or near '1/Dec/1] \"GET /' SyntaxError",
    "psycopg2.errors.SyntaxError: near '1/Dec/1] \"GET /'",
    'KeyError: "GET /docs/TypeError" "x"',
    'KeyError: - - [1/Dec/2026:1:1:1 +1] "GET /x HTTP/1.1" 200 1',
    '10.0.0.1 - ValueError: [1/Dec/2026:1:1:1 +1] "GET /x HTTP/1.1" 200 1',
    'invalid input: - - [1/Dec/2026:1:1:1 +1] "GET /x HTTP/1.1" 200 TypeError',
    'ValueError: "GET /TypeError HTTP/1.1" 200',
    'TypeError: GET /TypeError 200 12 ms - 3',
]


def test_what_a_visitor_sent_makes_no_error():
    for name, line in dict(REQUESTS, **REQUESTS_STDERR).items():
        assert not L.is_error(line), name
    for name, line in REQUESTS_STDERR.items():
        assert not L.is_error(line, priority=3), name
    state, run = collect_lines("web", list(REQUESTS.values()) + list(REQUESTS_STDERR.values()))
    assert run.errors == 0 and state["counts"] == {}


def test_what_the_program_says_stays_an_error():
    for line in STILL_ERRORS:
        assert L.is_error(line), line
        assert L.is_error(line, priority=3), line
    # the visitor's words are left out of the judgement only: the error keeps its text, and with it its fingerprint
    line = "GET https://api.example.com/v1/orders 502 TypeError: fetch failed"
    assert L.pattern_of(L.message_of(line)) == "GET https://api.example.com/v1/orders <n> TypeError: fetch failed"


def test_no_line_can_be_made_slow():
    """a visitor writes a part of the line: 20 MB of them a minute must still be read in time"""
    import time
    for part in ("a", "a.", "a:", "1:", "/", ",", ",aaaaaaaa", '"', "\\", '"query":', '"query":{', '"query":[', "query", " ", "1.1.1.1 ",
                 "::1 ", "<ip> ", "| ", "- ", '"GET ', "a+", "a://", "] a (", ESC + "[1m"):
        for start in ("TypeError ", 'TypeError "', 'TypeError "query"', 'TypeError "a":[', "1.1.1.1 - - [26/Dec/2026:", "[Sat Dec 26", ""):
            line = start + part * (20000 // len(part)) + " TypeError"
            t = time.perf_counter()
            L.is_error(line)
            L.is_error(line, 3)
            assert time.perf_counter() - t < 0.5, (start, part)


def test_stderr_of_a_container_is_judged_by_its_own_words(monkeypatch):
    """Docker's journald driver writes all of stderr down as err (3); a service that says err means it"""
    lines = [
        ("CONTAINER_NAME", 'INFO:werkzeug:172.18.0.1 - - [26/Dec/2026 16:46:12] "GET / HTTP/1.1" 200 -', False),
        ("CONTAINER_NAME", '{"level":"info","msg":"listening"}', False),
        ("CONTAINER_NAME", REQUESTS_STDERR["Django"], False),
        ("CONTAINER_NAME", "ERROR db down", True),
        ("CONTAINER_NAME", "could not reach the queue", True),
        ("_SYSTEMD_UNIT", "INFO: could not reach the queue", True),
    ]
    entries = [{"__CURSOR": "c%d" % i, "MESSAGE": m, "PRIORITY": "3", k: "web"} for i, (k, m, _) in enumerate(lines)]

    class FakeProc:
        def __init__(self, *a, **k):
            it = iter([(__import__("json").dumps(e) + "\n").encode() for e in entries])
            self.stdout = type("S", (), {"__iter__": lambda s, it=it: it, "close": lambda s: None})()

        def kill(self):
            pass

        def wait(self):
            pass

    monkeypatch.setattr(L.subprocess, "Popen", FakeProc)
    got = [L.is_error(msg, prio) for _, msg, prio, _ in L.journal_entries({"cursor": "c"})]
    assert got == [bad for _, _, bad in lines]


def test_requests_counted_by_an_older_version_are_forgotten_once():
    pattern = L.pattern_of(REQUESTS["nginx"])
    old = {"counts": {"web|a": {"n": 9, "src": "docker", "pattern": pattern, "first": 1.0, "last": 990.0},
                      "web|b": {"n": 2, "src": "docker", "pattern": L.pattern_of(REQUESTS["JSON, nginx"]), "first": 1.0, "last": 990.0},
                      "web|c": {"n": 3, "src": "docker", "pattern": "TypeError: fetch failed", "first": 1.0, "last": 990.0},
                      "web|d": {"n": 4, "src": "docker", "pattern": "Timeout after <n>ms", "first": 1.0, "last": 990.0},
                      "web|other": {"n": 5, "src": "docker", "pattern": "(other errors)", "first": 1.0, "last": 990.0}},
           "sampled": {"web|a": [900.0, 3], "web|c": [900.0, 1]}}
    L.Run(old, 1000.0)
    assert sorted(old["counts"]) == ["web|c", "web|d", "web|other"] and list(old["sampled"]) == ["web|c"]
    old["counts"]["web|a"] = {"n": 1, "src": "docker", "pattern": pattern, "first": 1000.0, "last": 1000.0}
    L.Run(old, 1060.0)
    assert "web|a" in old["counts"]  # once, at the upgrade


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
