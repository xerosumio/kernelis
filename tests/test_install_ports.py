"""install.sh: the agent's local ports (pick_port)."""
import os
import re
import shutil
import subprocess
import time

import pytest

INSTALL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "install.sh")
SCRIPT = open(INSTALL, encoding="utf-8").read()
BASH = shutil.which("bash")
pytestmark = pytest.mark.skipif(not BASH, reason="no bash")


def pick(owners: dict, *args) -> subprocess.CompletedProcess:
    funcs = re.search(r"^pick_port\(\) \{.*?^\}\n", SCRIPT, re.S | re.M).group(0)
    stub = "port_owner() { case $1 in %s *) echo free ;; esac; }\n" % " ".join('%s) echo "%s" ;;' % kv for kv in owners.items())
    prog = 'log() { echo "kernelis: $*" >&2; }\nid() { echo 0; }\n' + stub + funcs + "pick_port %s\n" % " ".join('"%s"' % a for a in args)
    return subprocess.run([BASH, "-c", prog], capture_output=True, text=True)


def test_pick_port():
    assert pick({}, "19100", "19100", "").stdout.strip() == "19100"
    assert pick({"19100": "ours /opt/kernelis/bin/node_exporter"}, "19100", "19100", "").stdout.strip() == "19100"  # last run's
    r = pick({"19100": "foreign /usr/bin/node_exporter (pid 7)"}, "19100", "19100", "")
    assert r.stdout.strip() == "19101" and "used by /usr/bin/node_exporter" in r.stderr
    # a port kept from an earlier run stays; never the other agent port
    assert pick({}, "19103", "19100", "").stdout.strip() == "19103"
    assert pick({"18429": "foreign y"}, "18429", "18429", "18430").stdout.strip() == "18431"
    # a port in use by a program that cannot be identified is not taken (as root)
    assert pick({"19100": "unknown"}, "19100", "19100", "").stdout.strip() == "19101"
    full = {str(p): "foreign z" for p in range(19100, 19121)}
    r = pick(full, "19100", "19100", "")
    assert r.returncode != 0 and r.stdout.strip() == ""


def test_ports_are_kept_for_the_next_run():
    assert "printf 'NODE_EXPORTER_PORT=%q\\nVMAGENT_PORT=%q\\n" in SCRIPT
    assert "choose_ports" in SCRIPT and 'install|plan) choose_ports' in SCRIPT


def test_scans_cannot_starve_the_metrics():
    """The slice has no MemoryHigh (it would slow node_exporter and vmagent too), the scans get
    less than the slice, node_exporter and vmagent are reclaimed last."""
    slice_unit = SCRIPT[SCRIPT.index("kernelis.slice <<EOF"):]
    slice_unit = slice_unit[:slice_unit.index("\nEOF\n")]
    assert "MemoryHigh=infinity" in slice_unit and "MemoryHigh=$" not in slice_unit
    assert 'scan_mem_mb=$(( agent_mem_mb - 160 ))' in SCRIPT
    for unit in ("kernelis-node-exporter.service <<EOF", "kernelis-vmagent.service <<EOF"):
        body = SCRIPT[SCRIPT.index(unit):]
        assert "MemoryLow=" in body[:body.index("\nEOF\n")]
    assert '"images": bool(scan_images)' in SCRIPT and "--scan-images) SCAN_IMAGES=1" in SCRIPT


def verdict(metrics, node, platform, mem="300 of 574 MB, shmem 0 MB"):
    funcs = re.search(r"^push_verdict\(\) \{.*?^\}\n", SCRIPT, re.S | re.M).group(0)
    prog = ('log() { echo "kernelis: $*" >&2; }\nVMAGENT_PORT=18429 NODE_EXPORTER_PORT=19100 INGEST=https://platform/api/v1/write\n' + funcs +
            'push_verdict "$1" "$2" "$3" "$4"\n')
    return subprocess.run([BASH, "-c", prog, "x", metrics, node, platform, mem], capture_output=True, text=True)


M = 'vmagent_remotewrite_requests_total{url="1:secret-url", status_code="%s"} %d\n'


def test_push_verdict_names_the_problem():
    r = verdict(M % ("2XX", 0) + M % ("401", 12), "200 0.02", "401")
    assert r.returncode == 1 and "refused the token (12 times" in r.stderr
    r = verdict("", "200 0.02", "401")
    assert r.returncode == 1 and "vmagent does not answer" in r.stderr
    r = verdict(M % ("2XX", 0), "200 0.02", "000")
    assert r.returncode == 1 and "cannot reach the platform" in r.stderr
    r = verdict(M % ("2XX", 0), "000 10.001", "401", "550 of 574 MB, shmem 456 MB")
    assert r.returncode == 1 and "node_exporter does not answer" in r.stderr and "shmem 456 MB" in r.stderr
    r = verdict(M % ("2XX", 0) + M % ("502", 3), "200 0.02", "401")
    assert r.returncode == 1 and "answers the pushes with 502" in r.stderr
    r = verdict(M % ("2XX", 0), "200 0.02", "401")  # nothing sent yet, nothing wrong
    assert r.returncode == 0 and "nothing is wrong" in r.stderr


def test_scan_temp_files_on_disk_and_first_scan_later():
    unit = SCRIPT[SCRIPT.index("kernelis-vulns.service <<EOF"):]
    unit = unit[:unit.index("\nEOF\n")]
    assert "Environment=TMPDIR=$VAR/tmp" in unit and "ExecStopPost=/bin/rm -rf $VAR/tmp" in unit
    assert "--on-active=10min" in SCRIPT and "first check now" not in SCRIPT


def test_clean_trivy_tmp_removes_only_old_trivy_dirs(tmp_path):
    old, new, other = tmp_path / "trivy-111", tmp_path / "trivy-222", tmp_path / "keep-333"
    for d in (old, new, other):
        d.mkdir()
        (d / "blob").write_bytes(b"x" * 300_000)
    past = time.time() - 2 * 3600
    for d in (old, other):
        os.utime(d, (past, past))
    funcs = re.search(r"^clean_trivy_tmp\(\) \{.*?^\}\n", SCRIPT, re.S | re.M).group(0)
    prog = 'log() { echo "kernelis: $*" >&2; }\npgrep() { return 1; }\n' + funcs + 'clean_trivy_tmp "$1"\n'
    r = subprocess.run([BASH, "-c", prog, "x", str(tmp_path).replace("\\", "/")], capture_output=True, text=True)
    assert r.returncode == 0
    assert not old.exists() and new.exists() and other.exists()  # only trivy-*, only untouched for an hour
    assert "old Trivy temporary files" in r.stderr
    # a Trivy running now: nothing removed
    os.utime(new, (past, past))
    prog2 = prog.replace("pgrep() { return 1; }", "pgrep() { return 0; }")
    subprocess.run([BASH, "-c", prog2, "x", str(tmp_path).replace("\\", "/")], capture_output=True, text=True)
    assert new.exists()


def test_old_trivy_tmp_is_cleaned_only_where_the_agent_scanned():
    assert '[ -d "$VAR/trivy-cache" ] && clean_trivy_tmp /tmp' in SCRIPT
