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
    svc = "Id=kernelis-beyla.service\nLoadState=loaded\nActiveState=failed\nNRestarts=7\n\nId=kernelis-vmagent.service\nLoadState=loaded\nActiveState=active\nNRestarts=0\n\nId=kernelis-node-exporter.service\nLoadState=not-found\nActiveState=inactive\nNRestarts=0\n"
    pr.collect({}, m, state, proc=root2, now=t0 + 60, names={CID: "billing-db-1"}, run=lambda a: svc)
    text = m.render()
    line = lambda name, proc: next(l for l in text.splitlines() if l.startswith(name + "{") and 'process="%s"' % proc in l)
    assert line("axioryn_process_cpu_cores", "php-fpm").endswith(" 1.1")  # (30 + 30 + 6) s / 60 s
    assert line("axioryn_process_count", "php-fpm").endswith(" 3")
    assert line("axioryn_process_disk_read_bytes_per_second", "postgres").endswith(" 1048576")
    assert line("axioryn_process_disk_write_bytes_per_second", "postgres").endswith(" 0")
    assert 'container="billing-db-1"' in line("axioryn_process_cpu_cores", "postgres")
    assert 'axioryn_agent_service_restarts_total{service="kernelis-beyla"} 7' in text
    assert 'axioryn_agent_service_failed{service="kernelis-beyla"} 1' in text
    assert 'axioryn_agent_service_failed{service="kernelis-vmagent"} 0' in text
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
