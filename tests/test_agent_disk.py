import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "collectors"))

import agent_disk  # noqa: E402
from common import Metrics  # noqa: E402


def cfg_for(tmp_path):
    var = tmp_path / "var"
    for d in ("textfile", "state", "vmagent", "trivy-cache/java-db-fetch", "trivy-cache/java-db"):
        (var / d).mkdir(parents=True)
    (tmp_path / "etc").mkdir()
    (tmp_path / "opt" / "bin").mkdir(parents=True)
    (var / "vmagent" / "chunk").write_bytes(b"v" * 100_000)
    (var / "trivy-cache" / "java-db-fetch" / "x.part").write_bytes(b"f" * 200_000)
    (var / "trivy-cache" / "java-db" / "trivy-java.db").write_bytes(b"j" * 30_000)
    (var / "state" / "s.json").write_text("{}")
    (tmp_path / "etc" / "farsight.json").write_text("{}")
    (tmp_path / "opt" / "bin" / "trivy").write_bytes(b"t" * 500_000)
    return {"textfile_dir": str(var / "textfile"), "state_dir": str(var / "state"),
            "trivy": {"cache_dir": str(var / "trivy-cache"), "token_file": str(tmp_path / "etc" / "ingest-token"),
                      "binary": str(tmp_path / "opt" / "bin" / "trivy")}}


def values(m):
    return {labels["dir"]: v for labels, v in m._fams["axioryn_agent_disk_bytes"][2]}


def test_sizes_by_directory(tmp_path):
    m = Metrics()
    agent_disk.collect(cfg_for(tmp_path), m)
    v = values(m)
    assert set(v) == {"trivy-cache", "java-db-fetch", "vmagent", "state", "etc", "bin"}
    assert v["java-db-fetch"] >= 200_000 and v["vmagent"] >= 100_000 and v["bin"] >= 500_000
    assert 30_000 <= v["trivy-cache"] < 200_000  # the fetch leftovers are counted on their own
    assert v["state"] < 100_000  # neither the cache nor vmagent's buffer


def test_measured_once_an_hour(tmp_path):
    cfg = cfg_for(tmp_path)
    calls = []

    def measure(path, skip):
        calls.append(path)
        return 7

    agent_disk.collect(cfg, Metrics(), now=1000, measure=measure)
    n = len(calls)
    m = Metrics()
    agent_disk.collect(cfg, m, now=1000 + 3599, measure=measure)
    assert len(calls) == n and values(m)["bin"] == 7
    agent_disk.collect(cfg, Metrics(), now=1000 + 3601, measure=measure)
    assert len(calls) == 2 * n


def test_symlinks_not_followed_and_file_cap(tmp_path):
    (tmp_path / "big").mkdir()
    (tmp_path / "big" / "f").write_bytes(b"x" * 100_000)
    (tmp_path / "d").mkdir()
    os.symlink(str(tmp_path / "big"), str(tmp_path / "d" / "link")) if hasattr(os, "symlink") and os.name != "nt" else None
    assert agent_disk.du(str(tmp_path / "d")) < 100_000
    for i in range(10):
        (tmp_path / "big" / ("f%d" % i)).write_bytes(b"y" * 5000)
    assert agent_disk.du(str(tmp_path / "big"), max_files=3) < agent_disk.du(str(tmp_path / "big"))
