"""run.py --preview: runs the collectors once into a directory and shows what would be sent; sends nothing."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "collectors"))

import app_logs  # noqa: E402
import run  # noqa: E402


def test_preview_sends_nothing_and_shows_masked_samples(tmp_path, monkeypatch, capsys):
    def no_network(*a, **k):
        raise AssertionError("preview must not send")

    monkeypatch.setattr(app_logs.urllib.request, "urlopen", no_network)
    log = tmp_path / "worker.log"
    log.write_text("starting\nERROR payment failed password=hunter2\n")
    cfg = {
        "agent_version": "test", "asset": {}, "textfile_dir": "/nonexistent/textfile", "state_dir": "/nonexistent/state",
        "logs": {"enabled": True, "files": [{"app": "worker", "path": str(log)}], "ship_url": "https://platform/insert/jsonline",
                 "journald": False, "docker": False, "open_files": False, "system": False, "asset_id": "a1"},
        "trivy": {"enabled": True, "server": "https://platform/trivy"},
    }
    for section in ("git", "ssh", "local_backup", "http", "chain", "security", "docker", "processes"):
        cfg[section] = {"enabled": False}
    c = tmp_path / "farsight.json"
    c.write_text(json.dumps(cfg))
    out = tmp_path / "out"
    assert run.main(["-c", str(c), "--preview", str(out)]) == 0
    text = capsys.readouterr().out
    assert "NOTHING was sent" in text and "app_vulns: not run in the preview" in text
    samples = [json.loads(x) for x in (out / "log-samples.jsonl").read_text().splitlines()]
    assert len(samples) == 1 and samples[0]["app"] == "worker" and "hunter2" not in samples[0]["_msg"]
    assert "hunter2" not in text and "payment failed" in text
    assert "axioryn_log_errors_total" in (out / "metrics.prom").read_text()
    assert not os.path.exists("/nonexistent")  # the agent's own directories are not touched


def test_a_collector_turned_off_stops_sending(tmp_path):
    """--no-ssh / --no-containers / ...: the file it wrote before goes, so node_exporter does not keep sending old values"""
    textfile, state = tmp_path / "textfile", tmp_path / "state"
    textfile.mkdir()
    (textfile / "axioryn_ssh_login.prom").write_text("axioryn_ssh_known_sources 3\n")
    (textfile / "axioryn_docker_containers.prom").write_text("axioryn_docker_up 1\n")
    (textfile / "other.prom").write_text("mine 1\n")
    cfg = {"agent_version": "t", "asset": {}, "textfile_dir": str(textfile), "state_dir": str(state), "legacy_layout": True,
           "ssh": {"enabled": False}, "docker": {"enabled": False}}
    c = tmp_path / "farsight.json"
    c.write_text(json.dumps(cfg))
    assert run.main(["-c", str(c)]) == 0
    assert sorted(os.listdir(textfile)) == ["axioryn_agent.prom", "other.prom"]
    agent = (textfile / "axioryn_agent.prom").read_text()
    assert 'axioryn_agent_info{version="t"} 1' in agent and "axioryn_agent_legacy_layout 1" in agent


def test_preview_honours_the_switches(tmp_path, capsys):
    cfg = {"agent_version": "t", "asset": {}, "ssh": {"enabled": False}, "docker": {"enabled": False}, "http": {"enabled": False},
           "logs": {"enabled": False}}
    for section in ("git", "local_backup", "chain", "security", "processes"):
        cfg[section] = {"enabled": False}
    c = tmp_path / "farsight.json"
    c.write_text(json.dumps(cfg))
    assert run.main(["-c", str(c), "--preview", str(tmp_path / "out")]) == 0
    text = capsys.readouterr().out
    for name in ("ssh_login", "docker_containers", "http_access", "app_logs"):
        assert "-- %s: 0 series (off: install.sh option" % name in text
    assert "off (--no-logs)" in text
