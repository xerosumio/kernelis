"""install.sh helpers, run with bash (skipped where there is no bash)."""
import base64
import hashlib
import os
import re
import shutil
import subprocess

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTALL = os.path.join(HERE, "install.sh")
BASH = shutil.which("bash")


def fn(name, *args):
    """Run one function of install.sh (everything but the final `main "$@"`)."""
    with open(INSTALL, encoding="utf-8") as f:
        script = re.sub(r'\nmain "\$@"\n$', "\n", f.read())
    return subprocess.run([BASH, "-s", name, *args], input=script + '\n"$@"\n', capture_output=True, text=True)


def test_pinned_fingerprint_is_the_release_key():
    with open(os.path.join(HERE, "collectors", "release.pub"), encoding="utf-8") as f:
        parts = f.read().split()
    key = parts[parts.index("ssh-ed25519") + 1]
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(key)).digest()).decode().rstrip("=")
    with open(INSTALL, encoding="utf-8") as f:
        assert '  local RELEASE_KEY_FP="%s"\n' % fp in f.read()


@pytest.mark.skipif(not BASH, reason="no bash")
def test_only_our_units_are_ours(tmp_path):
    def unit(name, text):
        p = tmp_path / name
        p.write_text(text)
        return str(p).replace("\\", "/")

    ours = [
        unit("node_exporter.service", "[Unit]\nDescription=node_exporter (Kernelis)\n[Service]\nExecStart=/opt/huluwa/bin/node_exporter\n"),
        unit("old.service", "[Unit]\nDescription=node_exporter (huluwa farsight)\n"),
        unit("huluwa-vmagent-buffer.service", "[Service]\nExecStart=/opt/huluwa/bin/huluwa-vmagent-buffer check\n"),
        unit("huluwa-vmagent-buffer.timer", "[Unit]\nDescription=Every 10 minutes: move vmagent's buffer\n"),
        unit("huluwa-agent.slice", "[Unit]\nDescription=Kernelis agents (shared CPU and memory ceiling on this host)\n"),
    ]
    foreign = [
        unit("mine.service", "[Unit]\nDescription=Prometheus exporter for machine metrics\n[Service]\nExecStart=/usr/local/bin/node_exporter --web.listen-address=:9100\n"),
        unit("mine.timer", "[Unit]\nDescription=Something every minute\n"),
        str(tmp_path / "missing.service").replace("\\", "/"),
    ]
    for f in ours:
        assert fn("unit_is_ours", f).returncode == 0, f
    for f in foreign:
        assert fn("unit_is_ours", f).returncode == 1, f


@pytest.mark.skipif(not BASH, reason="no bash")
def test_script_parses():
    assert subprocess.run([BASH, "-n", INSTALL]).returncode == 0


@pytest.mark.skipif(not BASH, reason="no bash")
def test_upgrade_removes_only_our_old_units(tmp_path):
    d = tmp_path / "units"
    d.mkdir()
    (d / "node_exporter.service").write_text("[Unit]\nDescription=Prometheus Node Exporter\n[Service]\nExecStart=/usr/local/bin/node_exporter\n")
    (d / "huluwa-vmagent.service").write_text("[Unit]\nDescription=vmagent (Kernelis): scrape locally\n[Service]\nExecStart=/opt/huluwa/bin/huluwa-vmagent-buffer run\n")
    (d / "huluwa-collectors.service").write_text("[Unit]\nDescription=Kernelis collectors\n")
    (d / "huluwa-collectors.timer").write_text("[Unit]\nDescription=Run Kernelis collectors every minute\n")
    (d / "huluwa-agent.slice").write_text("[Unit]\nDescription=Kernelis agents (shared CPU and memory ceiling on this host)\n")
    calls = tmp_path / "calls"
    with open(INSTALL, encoding="utf-8") as f:
        script = re.sub(r'\nmain "\$@"\n$', "\n", f.read())
    test = script + '''
UNIT_DIR=%s
systemctl() { echo "$*" >>%s; }
REMOVED="" KEPT=""
remove_units $LEGACY_UNITS
printf 'REMOVED:%%s\\nKEPT:%%s\\n' "$(echo $REMOVED)" "$(echo $KEPT)"
''' % (str(d).replace("\\", "/"), str(calls).replace("\\", "/"))
    r = subprocess.run([BASH, "-s"], input=test, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    left = sorted(os.listdir(d))
    assert left == ["node_exporter.service"]  # the customer's own, untouched
    assert "node_exporter.service (not installed by Kernelis)" in r.stdout
    stopped = calls.read_text()
    assert "node_exporter" not in stopped
    assert "disable --quiet --now huluwa-collectors.timer" in stopped and "huluwa-agent.slice" not in stopped  # a slice is never stopped
