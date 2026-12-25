"""agent_disk: how much disk axioryn itself uses on this server.

  axioryn_agent_disk_bytes{dir}   gauge, bytes on disk (allocated blocks) under:
    trivy-cache     Trivy's cache (<cache-dir>: its own databases / layers, the small Java DB of this server's jars)
    java-db-fetch   leftovers of the old whole-Java-DB download (<cache-dir>/java-db-fetch; removed by the
                    agent on its first run of the new version, so normally 0 / absent)
    vmagent         the metrics buffer while titan is unreachable (-remoteWrite.tmpDataPath)
    state           farsight's own state, textfiles and the rest of /var/lib/kernelis
    etc             /etc/kernelis (config, token)
    bin             /opt/kernelis (node_exporter, vmagent, trivy, farsight's files)

Cheap by design: one scandir walk, at most once an hour (the result is kept in <state-dir>/agent_disk.json
and reported from there every minute), never following symlinks or leaving a filesystem, at most MAX_FILES
entries per directory (a directory that hits it is reported with what was counted).
"""

from __future__ import annotations

import json
import os
import time

INTERVAL = 3600
MAX_FILES = 200_000
FETCH = "java-db-fetch"


def du(path: str, skip=(), max_files: int = MAX_FILES) -> int:
    """Bytes allocated under `path`: no symlinks followed, no other filesystem, `skip` subtrees left out."""
    try:
        dev = os.lstat(path).st_dev
    except OSError:
        return 0
    skip = {os.path.normpath(s) for s in skip}
    total, seen, stack = 0, 0, [path]
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                for e in it:
                    seen += 1
                    if seen > max_files:
                        return total
                    try:
                        st = e.stat(follow_symlinks=False)
                        if e.is_symlink():
                            continue
                        if e.is_dir(follow_symlinks=False):
                            if os.path.normpath(e.path) not in skip and os.lstat(e.path).st_dev == dev:
                                stack.append(e.path)
                            continue
                    except OSError:
                        continue
                    total += getattr(st, "st_blocks", 0) * 512 or st.st_size
        except OSError:
            continue
    return total


def roots(cfg: dict) -> dict:
    """{dir label: (path, [subtrees left out])} from the farsight config."""
    var = os.path.dirname((cfg.get("textfile_dir") or "/var/lib/kernelis/textfile").rstrip("/")) or "/var/lib/kernelis"
    t = cfg.get("trivy") or {}
    cache = t.get("cache_dir") or var + "/trivy-cache"
    etc = os.path.dirname(t.get("token_file") or "") or "/etc/kernelis"
    opt = os.path.dirname(os.path.dirname(t.get("binary") or "")) or "/opt/kernelis"
    vm = os.path.join(var, "vmagent")
    fetch = os.path.join(cache, FETCH)
    return {"trivy-cache": (cache, [fetch]), "java-db-fetch": (fetch, []), "vmagent": (vm, []),
            "state": (var, [cache, vm]), "etc": (etc, []), "bin": (opt, [])}


def collect(cfg: dict, m, now: float | None = None, measure=du) -> None:
    now = time.time() if now is None else now
    state_path = os.path.join(cfg.get("state_dir", "/var/lib/kernelis/state"), "agent_disk.json")
    try:
        with open(state_path, encoding="utf-8") as f:
            saved = json.load(f)
    except (OSError, ValueError):
        saved = {}
    sizes = saved.get("sizes") if isinstance(saved.get("sizes"), dict) else {}
    if not sizes or not 0 <= now - float(saved.get("t") or 0) < INTERVAL:
        sizes = {label: measure(path, skip) for label, (path, skip) in roots(cfg).items()}
        try:
            os.makedirs(os.path.dirname(state_path), exist_ok=True)
            tmp = state_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"t": now, "sizes": sizes}, f)
            os.replace(tmp, state_path)
        except OSError:
            pass
    for label, size in sorted(sizes.items()):
        m.add("axioryn_agent_disk_bytes", size, "Disk space axioryn's own files use on this server, by directory.", dir=label)
