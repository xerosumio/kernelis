"""install.sh helpers, run with bash (skipped where there is no bash)."""
import ast
import base64
import sys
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


def script():
    with open(INSTALL, encoding="utf-8") as f:
        return re.sub(r'\nmain "\$@"\n$', "\n", f.read())


@pytest.mark.skipif(not BASH, reason="no bash")
def test_only_our_units_are_ours(tmp_path):
    def unit(name, text):
        p = tmp_path / name
        p.write_text(text)
        return str(p).replace("\\", "/")

    ours = [
        unit("kernelis-node-exporter.service", "[Unit]\nDescription=node_exporter (Kernelis)\n[Service]\nExecStart=/usr/bin/node_exporter\n"),
        unit("new.service", "[Service]\nExecStart=/opt/kernelis/bin/vmagent\n"),
        unit("kernelis-vmagent-buffer.service", "[Service]\nExecStart=/opt/kernelis/bin/kernelis-vmagent-buffer check\n"),
        unit("kernelis-vmagent-buffer.timer", "[Unit]\nDescription=Every 10 minutes: move vmagent's buffer\n"),
        unit("kernelis.slice", "[Unit]\nDescription=Kernelis agents (shared CPU and memory ceiling on this host)\n"),
    ]
    foreign = [
        unit("mine.service", "[Unit]\nDescription=Prometheus exporter for machine metrics\n[Service]\nExecStart=/usr/local/bin/node_exporter --web.listen-address=:9100\n"),
        unit("mine.timer", "[Unit]\nDescription=Something every minute\n"),
        unit("other.service", "[Unit]\nDescription=node_exporter (another agent)\n[Service]\nExecStart=/opt/other/bin/node_exporter\n"),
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
def test_remove_units_removes_only_ours(tmp_path):
    d = tmp_path / "units"
    d.mkdir()
    (d / "node_exporter.service").write_text("[Unit]\nDescription=Prometheus Node Exporter\n[Service]\nExecStart=/usr/local/bin/node_exporter\n")
    (d / "kernelis-vmagent.service").write_text("[Unit]\nDescription=vmagent (Kernelis): scrape locally\n[Service]\nExecStart=/opt/kernelis/bin/vmagent\n")
    (d / "kernelis-collectors.service").write_text("[Unit]\nDescription=Kernelis collectors\n")
    (d / "kernelis-collectors.timer").write_text("[Unit]\nDescription=Run Kernelis collectors every minute\n")
    (d / "kernelis.slice").write_text("[Unit]\nDescription=Kernelis agents (shared CPU and memory ceiling on this host)\n")
    calls = tmp_path / "calls"
    with open(INSTALL, encoding="utf-8") as f:
        script = re.sub(r'\nmain "\$@"\n$', "\n", f.read())
    test = script + '''
UNIT_DIR=%s
systemctl() { echo "$*" >>%s; }
REMOVED="" KEPT=""
remove_units kernelis-collectors.timer kernelis-collectors.service kernelis-vmagent.service node_exporter.service kernelis.slice
printf 'REMOVED:%%s\\nKEPT:%%s\\n' "$(echo $REMOVED)" "$(echo $KEPT)"
''' % (str(d).replace("\\", "/"), str(calls).replace("\\", "/"))
    r = subprocess.run([BASH, "-s"], input=test, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    left = sorted(os.listdir(d))
    assert left == ["node_exporter.service"]  # the customer's own, untouched
    assert "node_exporter.service (not installed by Kernelis)" in r.stdout
    stopped = calls.read_text()
    assert "node_exporter" not in stopped
    assert "disable --quiet --now kernelis-collectors.timer" in stopped and "kernelis.slice" not in stopped  # a slice is never stopped


def run_bash(body, env=None):
    """install.sh's globals and functions, then BODY (python3 = this interpreter: Windows has no real python3)."""
    py = sys.executable.replace("\\", "/")
    pre = 'python3() { "%s" "$@"; }\nlog() { echo "kernelis: $*"; }\n' % py
    env = dict(env or os.environ, MSYS_NO_PATHCONV="1", MSYS2_ARG_CONV_EXCL="*")  # Git Bash: no /path -> C:/... rewriting
    return subprocess.run([BASH, "-s"], input=script() + "\n" + pre + body, capture_output=True, text=True, env=env)


def updater():
    """The kernelis-update script install.sh writes."""
    m = re.search(r"<<'UPD'\n(.*?)\nUPD\n", script(), re.S)
    return m.group(1)


@pytest.mark.skipif(not BASH, reason="no bash")
def test_updater_uses_only_the_new_release_names():
    u = updater()
    assert "LIST=__LIST__" in u and 'HEADER="__HEADER__"' in u and "ID=__ID__ NS=__NS__" in u
    assert "release.txt\"" not in u.replace("$tmp/release.txt", "")
    r = run_bash('printf "%s|%s|%s|%s\\n" "$RELEASE_LIST" "$RELEASE_HEADER" "$RELEASE_ID" "$RELEASE_NS"\n')
    assert r.stdout.strip() == "kernelis-release.txt|kernelis-agent-release 1|kernelis-release|kernelis-agent"


@pytest.mark.skipif(not BASH, reason="no bash")
def test_release_key_is_stored_under_the_new_names(tmp_path):
    with open(os.path.join(HERE, "collectors", "release.pub"), encoding="utf-8") as f:
        key = f.read().split()[3]
    pub = tmp_path / "release.pub"
    pub.write_bytes(b'some-release namespaces="some-agent" ssh-ed25519 %s\n' % key.encode())
    other = tmp_path / "other.pub"
    other.write_bytes(b'x namespaces="y" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtherKeyOtherKeyOtherKeyOtherKeyOtherKey00\n')
    fp = re.search(r'RELEASE_KEY_FP="([^"]+)"', script()).group(1)
    p, o = str(pub).replace("\\", "/"), str(other).replace("\\", "/")
    r = run_bash('RELEASE_KEY_FP=%s\nnormalize_release_pub %s\nnormalize_release_pub %s\n' % (fp, p, o))
    assert r.returncode == 0, r.stderr
    assert pub.read_text() == 'kernelis-release namespaces="kernelis-agent" ssh-ed25519 %s\n' % key
    assert other.read_text().startswith('x namespaces="y"')  # not the pinned key: left alone (and never trusted)


# ------------------------------------------------------------------ collection switches
def plan(*args):
    r = run_bash('preflight() { return 0; }\nmain --plan %s\n' % " ".join(args))
    return r


@pytest.mark.skipif(not BASH, reason="no bash")
def test_profiles_and_switches_in_the_plan():
    out = plan().stdout
    assert "Profile         recommended" in out
    for line in ("SSH logins      on", "containers      on", "API requests    on", "error logs      on", "Trivy           on"):
        assert line in out, line
    out = plan("--profile", "minimal").stdout
    assert "Profile         minimal (" in out
    for line in ("SSH logins      off (--no-ssh)", "containers      off (--no-containers)", "API requests    off (--no-http)",
                 "error logs      off (--no-logs)", "Trivy           off (--no-trivy)", "security        on"):
        assert line in out, line
    # options given with --profile apply on top, wherever they are on the line
    out = plan("--ssh", "--profile", "minimal").stdout
    assert "minimal, changed by the options below" in out and "SSH logins      on" in out and "containers      off" in out
    out = plan("--no-ssh", "--no-containers", "--no-http").stdout
    assert "recommended, changed by" in out and "SSH logins      off" in out and "error logs      on" in out
    r = plan("--profile", "max")
    assert r.returncode != 0 and "--profile wants minimal or recommended" in r.stdout + r.stderr


@pytest.mark.skipif(not BASH, reason="no bash")
def test_switches_reach_the_collectors_settings():
    import json

    def settings(**v):
        assign = " ".join("%s=%s" % kv for kv in v.items())
        r = run_bash('SSH_ALLOW="" BACKUPS="" HTTP_LOGS="" LOG_FILES="" NO_LOGS="" INGEST=https://p/api/v1/write GROUP="" ENV="" NAME="" APPS="" PROBE=""\n'
                     'NO_SECURITY="" SCAN_PATHS="" ROOT=/opt/kernelis NO_SSH="" NO_CONTAINERS="" NO_HTTP="" %s\n'
                     'farsight_json /var/lib/kernelis /etc/kernelis a1 v1 1\n' % assign)
        assert r.returncode == 0, r.stderr
        return json.loads(r.stdout)

    on = settings()
    assert on["ssh"]["enabled"] and on["docker"]["enabled"] and on["http"]["enabled"] and on["http"]["docker"]
    assert on["logs"]["docker"] and on["logs"]["auth"] and not on["trivy"]["images"]
    assert on["trivy"]["agent_root"] == "/opt/kernelis"
    assert settings(SCAN_IMAGES=1)["trivy"]["images"]  # --scan-images
    # --govulncheck: off by default; the platform's service behind the same gateway as Trivy
    assert on["trivy"]["govulncheck"] == {"enabled": False, "binary": "/opt/kernelis/bin/govulncheck", "url": "https://p/govulncheck"}
    assert settings(govulncheck=1)["trivy"]["govulncheck"]["enabled"]
    # --app-traffic: off by default, and never without containers
    assert not on["docker"]["app_traffic"] and settings(APP_TRAFFIC=1)["docker"]["app_traffic"]
    assert not settings(APP_TRAFFIC=1, NO_CONTAINERS=1)["docker"]["app_traffic"]
    assert on["security"]["connections"]  # the service map's connection counts: on with containers
    off = settings(NO_SSH=1, NO_CONTAINERS=1, NO_HTTP=1, SCAN_IMAGES=1)
    assert not off["ssh"]["enabled"] and not off["docker"]["enabled"] and not off["http"]["enabled"]
    assert not off["logs"]["docker"] and not off["logs"]["auth"] and not off["trivy"]["images"] and not off["http"]["docker"]
    assert not off["security"]["connections"] and not off["trivy"]["images"]  # --no-containers / --profile minimal


@pytest.mark.skipif(not BASH, reason="no bash")
def test_connwatch_file_follows_the_install_layout():
    """connections.py reads the file kernelis-connwatch.service writes ($VAR/state/connwatch.json)."""
    import json
    for var in ("/var/lib/kernelis", "/srv/elsewhere"):
        r = run_bash('SSH_ALLOW="" BACKUPS="" HTTP_LOGS="" LOG_FILES="" NO_LOGS="" INGEST=https://p/api/v1/write GROUP="" ENV="" NAME="" APPS="" PROBE=""\n'
                     'NO_SECURITY="" SCAN_PATHS="" ROOT=/opt/x NO_SSH="" NO_CONTAINERS="" NO_HTTP=""\n'
                     'farsight_json %s /etc/x a1 v1 1\n' % var)
        assert r.returncode == 0, r.stderr
        assert json.loads(r.stdout)["security"]["connwatch_file"] == var + "/state/connwatch.json"
    assert "--out $VAR/state/connwatch.json" in script()


@pytest.mark.skipif(not BASH, reason="no bash")
def test_install_conf_project_becomes_group_once(tmp_path):
    """An agent installed before the rename has PROJECT= in install.conf; the next run rewrites it to GROUP=."""
    conf = tmp_path / "install.conf"
    conf.write_text("TOKEN=t\nPROJECT=IDC-Prod\nROLE=db\n")
    path = str(conf).replace("\\", "/")
    assert fn("migrate_conf", path).returncode == 0
    assert conf.read_text() == "TOKEN=t\nGROUP=IDC-Prod\n"  # ROLE= (removed) is dropped
    conf.write_text("GROUP=New\nPROJECT=Old\n")  # already has GROUP=: left alone
    assert fn("migrate_conf", path).returncode == 0
    assert conf.read_text() == "GROUP=New\nPROJECT=Old\n"
    conf.write_text("TOKEN=t\nGROUP=G\nROLE=web\nENV=prod\n")  # already migrated, still has ROLE=
    assert fn("migrate_conf", path).returncode == 0
    assert conf.read_text() == "TOKEN=t\nGROUP=G\nENV=prod\n"
    assert fn("migrate_conf", str(tmp_path / "missing").replace("\\", "/")).returncode == 0


@pytest.mark.skipif(not BASH, reason="no bash")
def test_project_option_names_the_new_one():
    r = plan("--project", "X")
    assert r.returncode != 0 and "--project was renamed to --group" in r.stdout + r.stderr


@pytest.mark.skipif(not BASH, reason="no bash")
def test_role_option_was_removed():
    r = plan("--role", "db")
    assert r.returncode != 0 and "--role was removed: leave it out" in r.stdout + r.stderr


# ------------------------------------------------------------------ the Python it needs
def fake_python(tmp_path, version):
    """A python3 that says it is VERSION; what it runs, the real one runs."""
    p = tmp_path / ("python-" + version)
    nums = ", ".join(version.split("."))
    p.write_bytes(('#!/bin/bash\nexec "%s" -c "import sys; sys.version_info = (%s)\n$2"\n' % (sys.executable.replace("\\", "/"), nums)).encode())
    p.chmod(0o755)
    return str(p).replace("\\", "/")


@pytest.mark.skipif(not BASH, reason="no bash")
def test_an_old_python_is_refused_before_anything_changes(tmp_path):
    def check(py):
        return run_bash('if x=$(python_check "%s"); then echo "ok|$x"; else echo "no|$x"; fi\n' % py).stdout.strip()
    assert check(fake_python(tmp_path, "3.12.3")) == "ok|3.12.3"
    assert check(fake_python(tmp_path, "3.7.0")) == "ok|3.7.0"
    old = fake_python(tmp_path, "3.6.9")
    assert check(old) == "no|%s is 3.6.9: the collectors need Python 3.7 or newer" % old
    assert check("/nowhere/python3") == "no|/nowhere/python3 is missing or does not start: the collectors need Python 3.7 or newer"
    # --preview-data says it too, instead of starting collectors that cannot load
    r = run_bash('python3() { "%s" "$@"; }\nget_collectors() { echo downloaded; }\npreview_data\n' % old)
    assert r.returncode == 1 and "python3 is 3.6.9" in r.stdout and "downloaded" not in r.stdout


def test_the_python_checked_is_the_one_the_services_start():
    """A newer python3 in /usr/local/bin comes first on PATH, and no service would use it."""
    s = script()
    assert set(re.findall(r"ExecStart=(\S*python\S*)", s)) == {"/usr/bin/python3"}
    body = s.split("\npreflight() {", 1)[1].split("\n}\n", 1)[0]
    assert re.findall(r"python_check ([^)\s]+)", body) == ["/usr/bin/python3"]


def test_collectors_load_with_the_oldest_python_accepted():
    """Their syntax. (A call that is newer than that version shows only when the tests run with it.)"""
    oldest = tuple(int(x) for x in re.search(r"sys\.version_info < \((\d+), (\d+)\)", script()).groups())
    for name in sorted(os.listdir(os.path.join(HERE, "collectors"))):
        if name.endswith(".py"):
            with open(os.path.join(HERE, "collectors", name), encoding="utf-8") as f:
                src = f.read()
            # 3.7 itself cannot be told to read like an older one: it is the oldest
            ast.parse(src, name, **({"feature_version": oldest} if sys.version_info >= (3, 8) else {}))
            # this line came with 3.7: before, Python refuses the whole file
            assert oldest >= (3, 7) or "from __future__ import annotations" not in src, name
