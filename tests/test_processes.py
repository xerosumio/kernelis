import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "collectors"))

import processes as pr  # noqa: E402
from common import Metrics  # noqa: E402

BTIME = 1_000_000
CID = "ab" * 32


def fake_proc(root, procs):
    """procs: pid -> (comm, exe, argv, ticks, start_ticks, rss_pages, rbytes, wbytes, cgroup)"""
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, "stat"), "w") as f:
        f.write("cpu  1 2 3\nbtime %d\n" % BTIME)
    for pid, (comm, exe, argv, ticks, start, rss, rb, wb, cg) in procs.items():
        d = os.path.join(root, str(pid))
        os.makedirs(d, exist_ok=True)
        # fields after "(comm) ": state ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt utime stime ... starttime vsize rss
        rest = ["S"] + ["0"] * 10 + [str(ticks), "0"] + ["0"] * 6 + [str(start), "0", str(rss)]
        with open(os.path.join(d, "stat"), "w") as f:
            f.write("%d (%s) %s\n" % (pid, comm, " ".join(rest)))
        with open(os.path.join(d, "cmdline"), "wb") as f:
            f.write(b"\0".join(a.encode() for a in argv))
        with open(os.path.join(d, "io"), "w") as f:
            f.write("rchar: 1\nread_bytes: %d\nwrite_bytes: %d\n" % (rb, wb))
        with open(os.path.join(d, "cgroup"), "w") as f:
            f.write(cg)
        if exe:  # stands in for the /proc/PID/exe link (see fake_exe)
            with open(os.path.join(d, "exe.txt"), "w") as f:
                f.write(exe)


def fake_exe(base):
    try:
        with open(os.path.join(base, "exe.txt")) as f:
            return f.read()
    except OSError:
        return ""


def test_group_names():
    assert pr.group_name("kworker/u4:2", "", []) == "[kworker]"
    assert pr.group_name("kswapd0", "", []) == "[kswapd0]"
    assert pr.group_name("php-fpm8.1", "/usr/sbin/php-fpm8.1", ["php-fpm: pool www"]) == "php-fpm8.1"
    assert pr.group_name("node", "/usr/bin/node", ["node", "--max-old-space-size=512", "/srv/app/server.js"]) == "node server.js"
    assert pr.group_name("python3", "/usr/bin/python3.11", ["python3", "-m", "gunicorn", "app:app"]) == "python3.11 gunicorn"
    assert pr.group_name("java", "/usr/lib/jvm/bin/java", ["java", "-Xmx1g", "-jar", "/opt/x/app.jar"]) == "java app.jar"
    assert pr.group_name("beyla", "/opt/kernelis/bin/beyla (deleted)", ["/opt/kernelis/bin/beyla"]) == "beyla"


def test_app_names():
    node = "/home/ubuntu/.nvm/versions/node/v20.11.0/bin/node"
    # pm2 rewrites the title into one string; its app name wins
    assert pr.group_name("node /home/ubun", node, ["node /home/ubuntu/kms/kms-api/src/index.js"], "kms-api") == "node kms-api"
    # without pm2: the generic script named by its directory
    assert pr.group_name("node /home/ubun", node, ["node /home/ubuntu/kms/kms-api/src/index.js"]) == "node kms-api"
    assert pr.group_name("node", node, ["node", "/home/ubuntu/taas-web3/packages/api/dist/server.js"]) == "node taas-web3/api"
    assert pr.group_name("node", node, ["node", "/home/ubuntu/frontier/consortium-bridge/operator.js"]) == "node operator.js"
    assert pr.group_name("python3", "/usr/bin/python3", ["python3", "/opt/svc/billing/main.py"]) == "python3 billing"
    assert pr.group_name("node", node, ["node", "/srv/app/server.js"]) == "node server.js"


def test_pm2_name_from_environ():
    assert pr.environ_app(b"PATH=/usr/bin\0name=bridge-cimb\0pm_id=6\0HOME=/home/ubuntu\0") == "bridge-cimb"
    # "name" alone is not pm2's
    assert pr.environ_app(b"name=whatever\0HOME=/root\0") == ""
    assert pr.environ_app(b"SUPERVISOR_ENABLED=1\0SUPERVISOR_PROCESS_NAME=celery-worker\0") == "celery-worker"


def test_generic_compiled_programs():
    # a Go binary with a real name keeps it
    assert pr.group_name("gourd-agent", "/opt/gourd/gourd-agent", ["/opt/gourd/gourd-agent"]) == "gourd-agent"
    # go build's "main" / a "server" binary: its process manager's name, else its directory
    assert pr.group_name("main", "/home/ubuntu/kms/kms-svc/main", ["./main"], "kms-svc-prod") == "kms-svc-prod"
    assert pr.group_name("server", "/opt/payments/bin/server", ["/opt/payments/bin/server", "-port", "8080"]) == "payments"
    assert pr.is_interpreter("/opt/payments/bin/server") and not pr.is_interpreter("/usr/sbin/nginx")


def test_systemd_service_name():
    assert pr.unit_app("0::/system.slice/kms-api.service\n") == "kms-api"
    assert pr.unit_app("12:pids:/system.slice/billing.service\n1:name=systemd:/system.slice/billing.service\n") == "billing"
    # login sessions, services that only start others, containers: nothing
    assert pr.unit_app("0::/user.slice/user-1000.slice/session-3.scope\n") == ""
    assert pr.unit_app("0::/user.slice/user-1000.slice/user@1000.service/init.scope\n") == ""
    assert pr.unit_app("0::/system.slice/pm2-ubuntu.service\n") == ""
    assert pr.unit_app("0::/system.slice/cron.service\n") == ""
    assert pr.unit_app("0::/system.slice/docker-0123abcd.scope\n") == ""
    # pm2 / supervisor first, then systemd
    assert pr.app_of(b"name=bridge-cimb\0pm_id=6\0", "0::/system.slice/pm2-ubuntu.service\n") == "bridge-cimb"
    assert pr.app_of(b"", "0::/system.slice/kms-api.service\n") == "kms-api"
    node = "/usr/bin/node"
    assert pr.group_name("node", node, ["node", "/opt/kms/src/index.js"], pr.app_of(b"", "0::/system.slice/kms-api.service")) == "node kms-api"



def test_collect(tmp_path, monkeypatch):
    monkeypatch.setattr(pr, "_exe", fake_exe)
    root = str(tmp_path / "p1")
    host = "0::/system.slice/nginx.service\n"
    dock = "0::/system.slice/docker-%s.scope\n" % CID
    t0 = BTIME + 10_000
    start_old = 100 * pr.CLK  # started at boot + 100 s
    fake_proc(root, {
        10: ("php-fpm", "/usr/sbin/php-fpm", ["php-fpm"], 1000, start_old, 2560, 0, 0, host),
        11: ("php-fpm", "/usr/sbin/php-fpm", ["php-fpm"], 1000, start_old, 2560, 0, 0, host),
        20: ("postgres", "/usr/lib/postgresql/16/bin/postgres", ["postgres"], 500, start_old, 25600, 10**9, 10**8, dock),
        30: ("kswapd0", "", [], 0, 0, 0, 0, 0, ""),
    })
    state = {}
    m = Metrics()
    pr.collect({}, m, state, proc=root, now=t0, names={CID: "billing-db-1"}, run=lambda a: "")
    first = m.render()
    assert "axioryn_process_cpu_cores" not in first  # no rate on the first run
    assert 'axioryn_process_count{container="",process="php-fpm",user=' in first
    assert 'axioryn_process_memory_bytes{container="billing-db-1",process="postgres"' in first

    # a minute later: php-fpm used 60 s of CPU between the two workers, postgres read 60 MB, a new worker started
    root2 = str(tmp_path / "p2")
    fake_proc(root2, {
        10: ("php-fpm", "/usr/sbin/php-fpm", ["php-fpm"], 1000 + 30 * pr.CLK, start_old, 2560, 0, 0, host),
        11: ("php-fpm", "/usr/sbin/php-fpm", ["php-fpm"], 1000 + 30 * pr.CLK, start_old, 2560, 0, 0, host),
        12: ("php-fpm", "/usr/sbin/php-fpm", ["php-fpm"], 6 * pr.CLK, (t0 + 30 - BTIME) * pr.CLK, 2560, 0, 0, host),
        20: ("postgres", "/usr/lib/postgresql/16/bin/postgres", ["postgres"], 500, start_old, 25600, 10**9 + 60 * 2**20, 10**8, dock),
    })
    m = Metrics()
    svc = "Id=kernelis-vmagent.service\nLoadState=loaded\nActiveState=failed\nNRestarts=7\n\nId=kernelis-node-exporter.service\nLoadState=not-found\nActiveState=inactive\nNRestarts=0\n"
    pr.collect({}, m, state, proc=root2, now=t0 + 60, names={CID: "billing-db-1"}, run=lambda a: svc)
    text = m.render()
    line = lambda name, proc: next(l for l in text.splitlines() if l.startswith(name + "{") and 'process="%s"' % proc in l)
    assert line("axioryn_process_cpu_cores", "php-fpm").endswith(" 1.1")  # (30 + 30 + 6) s / 60 s
    assert line("axioryn_process_count", "php-fpm").endswith(" 3")
    assert line("axioryn_process_disk_read_bytes_per_second", "postgres").endswith(" 1048576")
    assert line("axioryn_process_disk_write_bytes_per_second", "postgres").endswith(" 0")
    assert 'container="billing-db-1"' in line("axioryn_process_cpu_cores", "postgres")
    assert 'axioryn_agent_service_restarts_total{service="kernelis-vmagent"} 7' in text
    assert 'axioryn_agent_service_failed{service="kernelis-vmagent"} 1' in text
    assert "node_exporter" not in text  # not installed
    assert "[kswapd0]" not in text  # gone and never used anything


def test_top_and_sticky(tmp_path, monkeypatch):
    # 12 processes using memory: the top 10 are reported; one that was in a top 10 half an hour ago
    # stays, one from two hours ago does not
    monkeypatch.setattr(pr, "_exe", fake_exe)
    root = str(tmp_path / "p")
    fake_proc(root, {100 + i: ("p%02d" % i, "/bin/p%02d" % i, ["p%02d" % i], 0, 0, 10 + i, 0, 0, "") for i in range(12)})
    now = BTIME + 50_000
    state = {"top": {"p00\0": now - 1800, "p01\0": now - 7200}}
    m = Metrics()
    pr.collect({}, m, state, proc=root, now=now, names={}, run=lambda a: "")
    shown = sorted(l.split('process="')[1].split('"')[0] for l in m.render().splitlines() if l.startswith("axioryn_process_count{"))
    assert shown == ["p00"] + ["p%02d" % i for i in range(2, 12)]
