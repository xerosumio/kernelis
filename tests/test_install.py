"""install.sh helpers, run with bash (skipped where there is no bash)."""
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


def legacy():
    """The names of the agent's earlier installs, from install.sh's legacy-names block (they are written nowhere else)."""
    r = subprocess.run([BASH, "-s"], input=script() + '\nprintf "%s\\n" "$LEGACY" "$LEGACY_ROOT" "$LEGACY_ETC" "$LEGACY_VAR" "$LEGACY_USER" "$LEGACY_AUTO_UPDATE" "$LEGACY_PROM"\n',
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    name, root, etc, var, user, auto, prom = r.stdout.split("\n")[:7]
    return {"name": name, "root": root, "etc": etc, "var": var, "user": user, "auto": auto, "prom": prom}


def script():
    with open(INSTALL, encoding="utf-8") as f:
        return re.sub(r'\nmain "\$@"\n$', "\n", f.read())


@pytest.mark.skipif(not BASH, reason="no bash")
def test_only_our_units_are_ours(tmp_path):
    L = legacy()["name"]

    def unit(name, text):
        p = tmp_path / name
        p.write_text(text)
        return str(p).replace("\\", "/")

    ours = [
        unit("node_exporter.service", "[Unit]\nDescription=node_exporter (Kernelis)\n[Service]\nExecStart=/opt/%s/bin/node_exporter\n" % L),
        unit("new.service", "[Service]\nExecStart=/opt/kernelis/bin/vmagent\n"),
        unit("old.service", "[Unit]\nDescription=node_exporter (%s farsight)\n" % L),
        unit("%s-vmagent-buffer.service" % L, "[Service]\nExecStart=/opt/%s/bin/%s-vmagent-buffer check\n" % (L, L)),
        unit("%s-vmagent-buffer.timer" % L, "[Unit]\nDescription=Every 10 minutes: move vmagent's buffer\n"),
        unit("%s-agent.slice" % L, "[Unit]\nDescription=Kernelis agents (shared CPU and memory ceiling on this host)\n"),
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
    L = legacy()["name"]
    (d / ("%s-vmagent.service" % L)).write_text("[Unit]\nDescription=vmagent (Kernelis): scrape locally\n[Service]\nExecStart=/opt/%s/bin/%s-vmagent-buffer run\n" % (L, L))
    (d / ("%s-collectors.service" % L)).write_text("[Unit]\nDescription=Kernelis collectors\n")
    (d / ("%s-collectors.timer" % L)).write_text("[Unit]\nDescription=Run Kernelis collectors every minute\n")
    (d / ("%s-agent.slice" % L)).write_text("[Unit]\nDescription=Kernelis agents (shared CPU and memory ceiling on this host)\n")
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
    assert "disable --quiet --now %s-collectors.timer" % L in stopped and "%s-agent.slice" % L not in stopped  # a slice is never stopped


# ------------------------------------------------------------------ installs made under the earlier name
def run_bash(body, env=None):
    """install.sh's globals and functions, then BODY (python3 = this interpreter: Windows has no real python3)."""
    py = sys.executable.replace("\\", "/")
    pre = 'python3() { "%s" "$@"; }\nlog() { echo "kernelis: $*"; }\n' % py
    env = dict(env or os.environ, MSYS_NO_PATHCONV="1", MSYS2_ARG_CONV_EXCL="*")  # Git Bash: no /path -> C:/... rewriting
    return subprocess.run([BASH, "-s"], input=script() + "\n" + pre + body, capture_output=True, text=True, env=env)


def layout(tmp_path):
    """Earlier and kernelis directories under tmp_path; returns (dirs, bash assignments pointing install.sh at them)."""
    L = legacy()
    base = str(tmp_path).replace("\\", "/")
    d = {"old_root": base + "/opt/" + L["name"], "old_etc": base + "/etc/" + L["name"], "old_var": base + "/var/lib/" + L["name"],
         "root": base + "/opt/kernelis", "etc": base + "/etc/kernelis", "var": base + "/var/lib/kernelis"}
    for p in ("opt", "etc", "var/lib"):
        os.makedirs(os.path.join(base, p), exist_ok=True)
    assign = ('LEGACY_ROOT=%(old_root)s LEGACY_ETC=%(old_etc)s LEGACY_VAR=%(old_var)s '
              'ROOT_DIR=%(root)s ETC_DIR=%(etc)s VAR_DIR=%(var)s\n' % d)
    return d, assign


def old_install(d):
    for k in ("old_root", "old_etc", "old_var"):
        os.makedirs(d[k], exist_ok=True)
    os.makedirs(d["old_root"] + "/bin", exist_ok=True)
    os.makedirs(d["old_var"] + "/vmagent/persistent-queue", exist_ok=True)
    os.makedirs(d["old_var"] + "/state", exist_ok=True)
    with open(d["old_etc"] + "/install.conf", "w", newline="\n") as f:
        f.write("TOKEN=secret\n")
    with open(d["old_etc"] + "/ingest-token", "w") as f:
        f.write("secret")
    with open(d["old_var"] + "/vmagent/persistent-queue/chunk", "w") as f:
        f.write("buffered metrics")
    with open(d["old_var"] + "/state/ssh_login.json", "w") as f:
        f.write("{}")
    with open(d["old_etc"] + "/manifest", "w", newline="\n") as f:
        f.write("# m\ndir %s\ndir %s\ndir %s\nuser %s\nunit kernelis.slice\n" % (d["old_root"], d["old_etc"], d["old_var"], legacy()["user"]))


@pytest.mark.skipif(not BASH, reason="no bash")
def test_layout_decision(tmp_path):
    d, assign = layout(tmp_path)

    def decide(extra=""):
        r = run_bash(assign + extra + "layout_decision\n")
        assert r.returncode == 0, r.stderr
        return r.stdout.strip()

    assert decide() == "new"  # nothing installed
    old_install(d)
    assert decide() == "migrate"
    # on another filesystem than the kernelis path (or a mount point): not moved, used where it is
    elsewhere = str(tmp_path / "data").replace("\\", "/")
    os.makedirs(elsewhere)
    other_fs = 'VAR_DIR=%s/kernelis\nstat() { case "${@: -1}" in %s) echo 2 ;; *) echo 1 ;; esac; }\n' % (elsewhere, elsewhere)
    assert decide(other_fs) == "keep %s and %s/kernelis are on different filesystems" % (d["old_var"], elsewhere)
    mount = 'stat() { case "${@: -1}" in %s) echo 3 ;; *) echo 1 ;; esac; }\n' % d["old_etc"]
    assert decide(mount) == "keep %s is a mount point" % d["old_etc"]
    os.makedirs(d["root"])  # something already at a kernelis path
    assert decide() == "keep %s already exists" % d["root"]
    os.rmdir(d["root"])
    os.makedirs(d["etc"])  # an install with the kernelis directories: those are used
    assert decide() == "new"


@pytest.mark.skipif(not BASH, reason="no bash")
def test_migrate_moves_everything_and_lists_the_links(tmp_path):
    d, assign = layout(tmp_path)
    old_install(d)
    links = str(tmp_path / "links").replace("\\", "/")
    r = run_bash(assign + 'compat_link() { echo "$2 -> $1" >>%s; }\nmigrate_layout\necho rc=$?\n' % links)
    assert "rc=0" in r.stdout, r.stderr
    for k in ("old_root", "old_etc", "old_var"):
        assert not os.path.exists(d[k])
    with open(d["etc"] + "/ingest-token") as f:
        assert f.read() == "secret"  # token, buffer, collector state and settings move along
    with open(d["var"] + "/vmagent/persistent-queue/chunk") as f:
        assert f.read() == "buffered metrics"
    assert os.path.exists(d["var"] + "/state/ssh_login.json") and os.path.exists(d["etc"] + "/install.conf")
    with open(links) as f:
        assert sorted(f.read().splitlines()) == sorted("%s -> %s" % (d[o], d[n]) for o, n in (("old_root", "root"), ("old_etc", "etc"), ("old_var", "var")))
    with open(d["var"] + "/state/legacy-cleanup") as f:
        assert sorted(f.read().splitlines()) == sorted("link %s %s" % (d[o], d[n]) for o, n in (("old_root", "root"), ("old_etc", "etc"), ("old_var", "var")))
    with open(d["etc"] + "/manifest") as f:
        assert f.read() == "# m\nunit kernelis.slice\n"  # entries for the old paths and user dropped


@pytest.mark.skipif(not BASH, reason="no bash")
def test_migrate_puts_everything_back_when_a_step_fails(tmp_path):
    d, assign = layout(tmp_path)
    old_install(d)
    # the link for the second directory cannot be made: the first goes back, the install stays where it was
    r = run_bash(assign + 'links_=0\ncompat_link() { links_=$((links_ + 1)); [ $links_ -lt 2 ]; }\nmigrate_layout || echo rc=$?\n')
    assert "rc=1" in r.stdout, r.stderr
    for k in ("old_root", "old_etc", "old_var"):
        assert os.path.isdir(d[k])
    for k in ("root", "etc", "var"):
        assert not os.path.exists(d[k])
    with open(d["old_etc"] + "/ingest-token") as f:
        assert f.read() == "secret"


def updater():
    """The kernelis-update script install.sh writes."""
    m = re.search(r"<<'UPD'\n(.*?)\nUPD\n", script(), re.S)
    return m.group(1)


@pytest.mark.skipif(not BASH, reason="no bash")
def test_updater_uses_only_the_new_release_names():
    u = updater()
    assert "LIST=__LIST__" in u and 'HEADER="__HEADER__"' in u and "ID=__ID__ NS=__NS__" in u
    assert "LEGACY" not in u and "release.txt\"" not in u.replace("$tmp/release.txt", "")
    r = run_bash('printf "%s|%s|%s|%s\\n" "$RELEASE_LIST" "$RELEASE_HEADER" "$RELEASE_ID" "$RELEASE_NS"\n')
    assert r.stdout.strip() == "kernelis-release.txt|kernelis-agent-release 1|kernelis-release|kernelis-agent"


@pytest.mark.skipif(not BASH, reason="no bash")
def test_updater_cleans_up_after_a_move(tmp_path):
    funcs = re.search(r"\nlog\(\) .*?\n(link_target\(\).*?\n\}\n)", updater(), re.S).group(1)
    var = str(tmp_path).replace("\\", "/")
    units = tmp_path / "units"
    units.mkdir()
    os.makedirs(tmp_path / "state")
    (tmp_path / "state" / "legacy-cleanup").write_text(
        "link /opt/old /opt/kernelis\nlink /etc/old /etc/kernelis\nlink /var/lib/old /var/lib/kernelis\nlink /gone /opt/kernelis\n"
        "user olduser\nuser busyuser\n", newline="\n")
    (units / "mine.service").write_text("[Service]\nExecStart=/etc/old/run.sh\n", newline="\n")  # still uses /etc/old: that link stays
    calls = str(tmp_path / "calls").replace("\\", "/")
    body = '''VAR=%s UNIT_DIR=%s
log() { echo "$*"; }
%s
link_target() { case "$1" in /opt/old) echo /opt/kernelis ;; /etc/old) echo /etc/kernelis ;; /var/lib/old) echo /somewhere/else ;; *) return 1 ;; esac; }
rm() { echo "rm $*" >>%s; }
id() { case "$1" in olduser|busyuser) return 0 ;; *) return 1 ;; esac; }
ps() { [ "${@: -1}" = busyuser ] && echo " 4242"; return 0; }
userdel() { echo "userdel $*" >>%s; }
legacy_cleanup
cat "$VAR/state/legacy-cleanup" 2>/dev/null || echo "(list gone)"
''' % (var, str(units).replace("\\", "/"), funcs, calls, calls)
    r = subprocess.run([BASH, "-s"], input=body, capture_output=True, text=True, env=dict(os.environ, MSYS_NO_PATHCONV="1"))
    assert r.returncode == 0, r.stderr
    with open(calls) as f:
        assert f.read().splitlines() == ["rm -f /opt/old", "userdel olduser"]
    # /etc/old: a unit still uses it; /var/lib/old: points elsewhere (not ours: dropped); the busy user: next run
    assert r.stdout.splitlines()[-2:] == ["link /etc/old /etc/kernelis", "user busyuser"]


@pytest.mark.skipif(not BASH, reason="no bash")
def test_release_key_is_stored_under_the_new_names(tmp_path):
    with open(os.path.join(HERE, "collectors", "release.pub"), encoding="utf-8") as f:
        key = f.read().split()[3]
    L = legacy()["name"]
    pub = tmp_path / "release.pub"
    pub.write_text('%s-release namespaces="%s-agent" ssh-ed25519 %s\n' % (L, L, key), newline="\n")
    other = tmp_path / "other.pub"
    other.write_text('x namespaces="y" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtherKeyOtherKeyOtherKeyOtherKeyOtherKey00\n', newline="\n")
    fp = re.search(r'RELEASE_KEY_FP="([^"]+)"', script()).group(1)
    p, o = str(pub).replace("\\", "/"), str(other).replace("\\", "/")
    r = run_bash('RELEASE_KEY_FP=%s\nnormalize_release_pub %s\nnormalize_release_pub %s\n' % (fp, p, o))
    assert r.returncode == 0, r.stderr
    assert pub.read_text() == 'kernelis-release namespaces="kernelis-agent" ssh-ed25519 %s\n' % key
    assert other.read_text().startswith('x namespaces="y"')  # not the pinned key: left alone (and never trusted)


@pytest.mark.skipif(not BASH, reason="no bash")
def test_legacy_auto_update_variable_still_means_automatic():
    L = legacy()
    body = 'echo "auto=${KERNELIS_AUTO_UPDATE:-${!LEGACY_AUTO_UPDATE:-}}"\n'
    env = dict(os.environ, **{L["auto"]: "1"})
    env.pop("KERNELIS_AUTO_UPDATE", None)
    assert run_bash(body, env=env).stdout.strip().endswith("auto=1")
    assert re.search(r'local AUTO="\$\{KERNELIS_AUTO_UPDATE:-\$\{!LEGACY_AUTO_UPDATE:-\}\}"', script())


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
        r = run_bash('SSH_ALLOW="" BACKUPS="" HTTP_LOGS="" LOG_FILES="" NO_LOGS="" INGEST=https://p/api/v1/write PROJECT="" ROLE="" ENV="" NAME="" APPS="" PROBE=""\n'
                     'NO_SECURITY="" SCAN_PATHS="" ROOT=/opt/kernelis NO_SSH="" NO_CONTAINERS="" NO_HTTP="" %s\n'
                     'farsight_json /var/lib/kernelis /etc/kernelis a1 v1 1 ""\n' % assign)
        assert r.returncode == 0, r.stderr
        return json.loads(r.stdout)

    on = settings()
    assert on["ssh"]["enabled"] and on["docker"]["enabled"] and on["http"]["enabled"] and on["http"]["docker"]
    assert on["logs"]["docker"] and on["logs"]["auth"] and on["trivy"]["images"] and not on["legacy_layout"]
    assert on["trivy"]["agent_root"] == "/opt/kernelis"
    off = settings(NO_SSH=1, NO_CONTAINERS=1, NO_HTTP=1)
    assert not off["ssh"]["enabled"] and not off["docker"]["enabled"] and not off["http"]["enabled"]
    assert not off["logs"]["docker"] and not off["logs"]["auth"] and not off["trivy"]["images"] and not off["http"]["docker"]


def test_no_earlier_name_outside_the_legacy_block():
    """What publish-oss.sh enforces: the earlier name only inside the one marked block of install.sh and sign-release.sh."""
    name = legacy()["name"] if BASH else None
    for root, _, files in os.walk(HERE):
        if "__pycache__" in root:
            continue
        for fname in files:
            path = os.path.join(root, fname)
            rel = os.path.relpath(path, HERE).replace("\\", "/")
            if rel in ("collectors/release.txt", "collectors/release.txt.sig", "README.md", "publish-oss.sh") or fname.endswith(".pyc"):
                continue
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
            if name:
                assert name not in text.lower(), rel
            inside = False
            for line in text.splitlines():
                if line.startswith("# BEGIN legacy-names"):
                    inside = True
                elif line.startswith("# END legacy-names"):
                    inside = False
                elif ('hu' '""' 'luwa') in line:
                    assert inside and rel in ("install.sh", "sign-release.sh"), rel
