"""What the collectors themselves send to the platform must get through a proxy in front of it.

Cloudflare answers Python's own user agent ("Python-urllib/3.x") with 403 "error code: 1010": log samples, package
lists and look-ups never arrived on a platform behind it, while the metrics (vmagent) did. The server here refuses
the same way.
"""

import gzip
import json
import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
COLLECTORS = os.path.join(HERE, "..", "collectors")
sys.path.insert(0, COLLECTORS)

import app_logs  # noqa: E402
import app_vulns  # noqa: E402
import gosymbols  # noqa: E402
import javadb  # noqa: E402


@pytest.fixture
def platform(tmp_path):
    got = []

    class Proxy(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if (self.headers.get("User-Agent") or "").startswith("Python-urllib"):
                self.send_response(403)
                answer = b"error code: 1010"
            else:
                got.append((self.path.split("?")[0], self.headers.get("Authorization"), body))
                self.send_response(200)
                answer = b'{"rows": []}'
            self.send_header("Content-Length", str(len(answer)))
            self.end_headers()
            self.wfile.write(answer)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Proxy)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    token = tmp_path / "token"
    token.write_text("tok\n")
    try:
        yield "http://127.0.0.1:%d" % srv.server_port, str(token), got
    finally:
        srv.shutdown()
        srv.server_close()


def test_log_samples_get_through_a_proxy_that_refuses_pythons_user_agent(platform):
    url, token, got = platform
    state = {}
    app_logs.ship({"ship_url": url + "/insert/jsonline", "token_file": token, "asset_id": "a1"}, state, [{"_msg": "ERROR x", "app": "api"}])
    assert state["pending"] == [] and state["shipped"] == 1 and "dropped" not in state
    assert [(p, a) for p, a, _ in got] == [("/insert/jsonline", "Bearer tok")]
    assert json.loads(got[0][2]) == {"_msg": "ERROR x", "app": "api", "asset_id": "a1"}


def test_package_lists_and_lookups_get_through_too(platform):
    url, token, got = platform
    app_vulns.ship_inventory({"ship_url": url + "/insert/jsonline", "token_file": token, "asset_id": "a1"}, "dir", "/srv/app", [("npm", "left-pad", "1.3.0")], 1764000000.0)
    assert javadb.ask(url + "/javadb", "tok", {"sha1": []}) == {"rows": []}
    assert gosymbols.analyze({"govulncheck": {"url": url + "/govulncheck"}, "token_file": token}, b"blob") == '{"rows": []}'
    assert [p for p, _, _ in got] == ["/insert/jsonline", "/javadb/lookup", "/govulncheck/analyze"]
    assert gzip.decompress(got[2][2]) == b"blob"


def test_every_request_to_the_platform_says_who_asks():
    """A request added later is found here. chain_rpc.py asks the customer's own chain node, not the platform."""
    found = []
    for name in sorted(os.listdir(COLLECTORS)):
        if not name.endswith(".py") or name == "chain_rpc.py":
            continue
        with open(os.path.join(COLLECTORS, name), encoding="utf-8") as f:
            text = f.read()
        for m in re.finditer(r"urllib\.request\.Request\(", text):
            found.append(name)
            assert "USER_AGENT" in text[m.end():m.end() + 400], name
        assert not re.search(r"urlopen\(\s*[\"'f]", text), name  # a bare address: Python's own name goes out
    assert set(found) >= {"app_logs.py", "app_vulns.py", "gosymbols.py", "javadb.py"}
