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
    assert "huluwa_log_errors_total" in (out / "metrics.prom").read_text()
    assert not os.path.exists("/nonexistent")  # the agent's own directories are not touched
