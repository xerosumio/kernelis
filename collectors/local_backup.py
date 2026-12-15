"""local_backup: backups kept on this server's own disk.

Config (no unified backup script exists, so we only look at the result):
  backups:
    - id: acme-pg-local
      path: /var/backups/postgres/*.sql.gz   # glob
      every: 24h
"""

from __future__ import annotations

import glob
import os

from common import parse_duration


def collect(cfg: dict, metrics, state: dict, now: float | None = None) -> None:
    for b in cfg.get("backups", []):
        files = []
        for p in glob.glob(b["path"]):
            try:
                st = os.stat(p)
            except OSError:
                continue
            if os.path.isfile(p):
                files.append((st.st_mtime, st.st_size))
            elif os.path.isdir(p):  # backup = a directory per run: size it
                files.append((st.st_mtime, _dir_size(p)))
        files.sort(reverse=True)
        labels = {"backup_id": b["id"], "kind": "local", "location": b["path"]}
        metrics.add("axioryn_backup_found", 1 if files else 0, "1 if at least one backup exists.", **labels)
        metrics.add("axioryn_backup_expected_interval_seconds", parse_duration(b["every"]),
                    "Configured backup interval.", **labels)
        if files:
            metrics.add("axioryn_backup_last_success_timestamp_seconds", files[0][0], "Newest backup time.", **labels)
            metrics.add("axioryn_backup_last_size_bytes", files[0][1], "Newest backup size.", **labels)
        if len(files) > 1:
            metrics.add("axioryn_backup_previous_size_bytes", files[1][1], "Previous backup size.", **labels)


def _dir_size(path: str) -> int:
    total = 0
    for root, _, names in os.walk(path):
        for n in names:
            try:
                total += os.lstat(os.path.join(root, n)).st_size
            except OSError:
                pass
    return total
