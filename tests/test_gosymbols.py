"""gosymbols: govulncheck's extract blob trimmed here, its binary-mode answer (from titan) parsed and matched to
the Trivy rows. The fixtures are real govulncheck v1.11.0 output (trimmed) for a small program that uses
golang.org/x/net/html from x/net v0.17.0 and not its http2 or proxy packages."""

import gzip
import io
import json
import os
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "collectors"))

import app_vulns  # noqa: E402
import gosymbols  # noqa: E402
from common import Metrics  # noqa: E402

BINARY = open(os.path.join(HERE, "govulncheck_binary.json"), encoding="utf-8").read()
EXTRACT = open(os.path.join(HERE, "govulncheck_extract.json"), "rb").read()
ON = {"govulncheck": {"enabled": True, "binary": "/opt/kernelis/bin/govulncheck", "url": "https://titan/govulncheck"}}


def row(id_, package="golang.org/x/net", installed="v0.17.0", where="shop"):
    return {"id": id_, "package": package, "installed": installed, "fixed": "0.33.0", "severity": "high",
            "where": where, "ecosystem": "Go", "chain": ""}


def test_parse_real_binary_mode_output():
    found = {f["osv"]: f for f in gosymbols.findings(BINARY)}
    # html.Parse is linked in: the deepest finding is the symbol
    assert found["GO-2024-3333"]["found"] == "symbol"
    assert "CVE-2024-45338" in found["GO-2024-3333"]["aliases"]
    # http2 and the proxy package are not in the program: only the module is required
    assert found["GO-2024-2687"]["found"] == "module"
    assert found["GO-2024-2687"]["aliases"][0] == "CVE-2023-45288"
    assert found["GO-2025-3503"]["found"] == "module"
    assert found["GO-2024-3333"]["version"] == "v0.17.0" and found["GO-2024-3333"]["fixed"] == "v0.33.0"


def test_parse_package_level_and_concatenated_objects():
    text = "\n".join(json.dumps(m, indent=2) for m in [
        {"config": {"scan_mode": "binary", "scan_level": "symbol"}},
        {"osv": {"id": "GO-1", "aliases": ["CVE-1"]}},
        {"finding": {"osv": "GO-1", "trace": [{"module": "m", "version": "v1.0.0"}]}},
        {"finding": {"osv": "GO-1", "trace": [{"module": "m", "version": "v1.0.0", "package": "m/p"}]}},
    ])
    assert gosymbols.findings(text) == [{"osv": "GO-1", "aliases": ["CVE-1"], "module": "m", "version": "v1.0.0", "found": "package", "fixed": ""}]


def test_parse_refuses_other_scans_and_skips_own_module():
    with pytest.raises(ValueError):
        gosymbols.findings(json.dumps({"config": {"scan_mode": "binary", "scan_level": "module"}}))
    with pytest.raises(ValueError):
        gosymbols.findings(json.dumps({"progress": {"message": "x"}}))
    text = json.dumps({"config": {"scan_mode": "binary", "scan_level": "symbol"}}) + \
        json.dumps({"finding": {"osv": "GO-9", "trace": [{"module": "example.com/shop", "version": "(devel)"}]}})
    assert gosymbols.findings(text, own="example.com/shop") == []


def test_trim_blob_keeps_no_own_code_names():
    blob, own, has = gosymbols.trim_blob(EXTRACT)
    assert own == "example.com/shop" and has
    head, body = [json.loads(x) for x in blob.decode().splitlines()]
    assert head == {"name": "govulncheck-extract", "version": "0.1.0"}
    assert "main" not in body and "path" not in body
    pkgs = {s.get("pkg") for s in body["pkgSymbols"]}
    assert "main" not in pkgs and "golang.org/x/net/html" in pkgs and "strings" in pkgs
    assert body["modules"][0]["Path"] == "golang.org/x/net"
    # a released program (a version, not "(devel)"): its own module can be in the database, so it stays
    head2, body2 = [json.loads(x) for x in EXTRACT.decode().splitlines()]
    body2["main"]["Version"] = "v2.7.0"
    _, own2, _ = gosymbols.trim_blob((json.dumps(head2) + "\n" + json.dumps(body2) + "\n").encode())
    assert own2 == ""
    with pytest.raises(ValueError):
        gosymbols.trim_blob(b'{"name":"other","version":"1"}\n{}\n')


def test_check_matches_rows_by_module_version_and_alias(tmp_path):
    (tmp_path / "shop").write_bytes(b"\x7fELF")
    rows = [row("CVE-2024-45338"), row("CVE-2023-45288"), row("GO-2025-3503"),
            row("CVE-2024-45338", installed="v0.18.0"),  # another version: no answer for it
            row("CVE-2099-1"),  # govulncheck does not know it: no answer
            {"id": "CVE-2024-1", "package": "lodash", "installed": "4.17.15", "where": "package-lock.json", "ecosystem": "npm"}]
    sent = []

    def analyzer(blob):
        sent.append(blob)
        return BINARY

    r = gosymbols.check(ON, str(tmp_path), rows, extractor=lambda p: EXTRACT, analyzer=analyzer)
    assert r["programs"] == [{"file": "shop", "status": "ok"}]
    got = {(s["id"], s["installed"]): (s["osv"], s["found"]) for s in r["symbols"]}
    assert got == {("CVE-2024-45338", "v0.17.0"): ("GO-2024-3333", "symbol"),
                   ("CVE-2023-45288", "v0.17.0"): ("GO-2024-2687", "module"),
                   ("GO-2025-3503", "v0.17.0"): ("GO-2025-3503", "module")}
    assert b"example.com/shop" not in sent[0]  # the program's own module never leaves the server


def test_check_stripped_program_is_not_judged(tmp_path):
    (tmp_path / "shop").write_bytes(b"\x7fELF")
    head, body = [json.loads(x) for x in EXTRACT.decode().splitlines()]
    body.pop("pkgSymbols")
    stripped = (json.dumps(head) + "\n" + json.dumps(body) + "\n").encode()
    called = []
    r = gosymbols.check(ON, str(tmp_path), [row("CVE-2024-45338")], extractor=lambda p: stripped, analyzer=lambda b: called.append(b))
    assert r == {"symbols": [], "programs": [{"file": "shop", "status": "stripped"}]}
    assert called == []


def test_check_off_or_failing_is_quiet(tmp_path):
    def never(_):
        raise AssertionError("must not run")

    assert gosymbols.check({}, str(tmp_path), [row("CVE-1")], extractor=never, analyzer=never) == {}
    assert gosymbols.check({"govulncheck": {"enabled": False, "url": "x"}}, str(tmp_path), [row("CVE-1")], extractor=never) == {}
    r = gosymbols.check(ON, str(tmp_path), [row("CVE-1", where="gone")], extractor=never)
    assert r["programs"] == [{"file": "gone", "status": "error", "error": "program not found"}]
    (tmp_path / "shop").write_bytes(b"x")

    def down(_):
        raise OSError("titan down")

    r = gosymbols.check(ON, str(tmp_path), [row("CVE-1")], extractor=lambda p: EXTRACT, analyzer=down)
    assert r["programs"][0]["status"] == "error" and r["symbols"] == []


def test_extract_and_analyze_requests(tmp_path, monkeypatch):
    token = tmp_path / "token"
    token.write_text("tok\n")
    cfg = dict(ON, token_file=str(token))
    seen = {}

    def run(cmd, **kw):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, stdout=EXTRACT, stderr=b"")

    monkeypatch.setattr(gosymbols.subprocess, "run", run)
    assert gosymbols.extract(cfg, "/srv/app/shop") == EXTRACT
    assert seen["cmd"] == ["/opt/kernelis/bin/govulncheck", "-mode=extract", "/srv/app/shop"]

    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def urlopen(req, timeout=0):
        seen["url"], seen["auth"] = req.full_url, req.get_header("Authorization")
        seen["body"] = gzip.decompress(req.data)
        return Resp(BINARY.encode())

    monkeypatch.setattr(gosymbols.urllib.request, "urlopen", urlopen)
    assert gosymbols.analyze(cfg, b"blob") == BINARY
    assert seen["url"] == "https://titan/govulncheck/analyze" and seen["auth"] == "Bearer tok" and seen["body"] == b"blob"


def test_collect_emits_symbol_facts_for_binary_targets_only():
    report = {"Results": [{"Target": "shop", "Type": "gobinary", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2024-45338", "PkgName": "golang.org/x/net", "InstalledVersion": "v0.17.0", "FixedVersion": "0.33.0", "Severity": "HIGH"},
        {"VulnerabilityID": "CVE-2023-45288", "PkgName": "golang.org/x/net", "InstalledVersion": "v0.17.0", "FixedVersion": "0.23.0", "Severity": "HIGH"}]}]}
    asked = []

    def gochecker(target, vulns):
        asked.append(target)
        return {"symbols": [{"file": "shop", "id": "CVE-2023-45288", "package": "golang.org/x/net", "installed": "v0.17.0", "osv": "GO-2024-2687", "found": "module"}],
                "programs": [{"file": "shop", "status": "ok"}]}

    st = {}
    m = Metrics()
    app_vulns.collect({"server": "https://t/trivy", **ON}, m, st, now=100_000, found=[("binary", "/srv/app"), ("dir", "/srv/src")],
                      scanner=lambda k, t: app_vulns.summarize(report), shipper=lambda *a: None, processes=[], gochecker=gochecker)
    out = m.render()
    assert asked == ["/srv/app"]  # dir targets have lock files, not programs
    assert ('axioryn_go_vuln_symbols{file="shop",found="module",id="CVE-2023-45288",kind="binary",module="golang.org/x/net",'
            'osv="GO-2024-2687",target="/srv/app",version="v0.17.0"} 1') in out
    assert 'axioryn_go_symbols_check{file="shop",kind="binary",status="ok",target="/srv/app"} 1' in out
    # kept and emitted again between scans
    m = Metrics()
    app_vulns.collect({"server": "https://t/trivy", **ON}, m, st, now=100_000 + 3600, found=[("binary", "/srv/app")],
                      scanner=lambda k, t: app_vulns.summarize(report), processes=[], gochecker=gochecker)
    assert len(asked) == 1 and "axioryn_go_vuln_symbols{" in m.render()
    # off (the default): never asked, nothing emitted
    m = Metrics()
    app_vulns.collect({"server": "https://t/trivy"}, m, {}, now=100_000, found=[("binary", "/srv/app")],
                      scanner=lambda k, t: app_vulns.summarize(report), shipper=lambda *a: None, processes=[], gochecker=gochecker)
    assert len(asked) == 1 and "axioryn_go_" not in m.render()


def test_versions_compare_across_spellings():
    assert gosymbols.norm_version("v1.22.1") == gosymbols.norm_version("go1.22.1") == gosymbols.norm_version("1.22.1")
    assert gosymbols.match([row("CVE-2025-1", package="stdlib", installed="v1.22.1")],
                           [{"osv": "GO-2025-7", "aliases": ["CVE-2025-1"], "module": "stdlib", "version": "v1.22.1", "found": "package"}]) == \
        [{"id": "CVE-2025-1", "package": "stdlib", "installed": "v1.22.1", "osv": "GO-2025-7", "found": "package"}]
