"""git_version: which code version each app on this server is running.

No CI/CD here — updates are `git pull` by hand — so we detect them:
the commit of a repo changes => one "update" is recorded.

Repos are discovered automatically, no list to maintain:
  1. running processes: /proc/<pid>/cwd -> nearest parent containing .git
  2. a shallow scan of common roots (/opt, /srv, /home, /var/www, /root)
  3. optional explicit `repos` from config
The remote URL is never exported (it may contain credentials).
"""

from __future__ import annotations

import fnmatch
import os
import subprocess
import time

SKIP_DIRS = {"node_modules", ".cache", ".npm", ".cargo", ".rustup", "target", "venv", ".venv", "__pycache__",
             ".git", "proc", "sys", "snap"}


def find_git_root(path: str) -> str | None:
    path = os.path.realpath(path)
    while path and path != "/":
        if os.path.exists(os.path.join(path, ".git")):
            return path
        parent = os.path.dirname(path)
        if parent == path:
            break
        path = parent
    return None


def repos_from_processes(proc: str = "/proc") -> set:
    found = set()
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return found
    for pid in pids:
        try:
            cwd = os.readlink(os.path.join(proc, pid, "cwd"))
        except OSError:
            continue
        root = find_git_root(cwd)
        if root:
            found.add(root)
    return found


def repos_from_scan(roots, max_depth: int) -> set:
    found = set()
    for root in roots:
        if not os.path.isdir(root):
            continue
        base_depth = root.rstrip("/").count("/")
        for dirpath, dirnames, _ in os.walk(root, followlinks=False):
            if ".git" in dirnames or os.path.isfile(os.path.join(dirpath, ".git")):
                found.add(os.path.realpath(dirpath))
                dirnames[:] = []  # don't descend into a repo (submodules stay part of it)
                continue
            if dirpath.count("/") - base_depth >= max_depth:
                dirnames[:] = []
                continue
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
    return found


def _git(path: str, *args: str) -> str:
    r = subprocess.run(
        ["git", "-c", "safe.directory=*", "-C", path, *args],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15, check=False,
    )
    return r.stdout.decode("utf-8", "replace").strip() if r.returncode == 0 else ""


def app_name(path: str) -> str:
    remote = _git(path, "config", "--get", "remote.origin.url")
    if remote:
        name = remote.rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]
        if name.endswith(".git"):
            name = name[:-4]
        if name:
            return name
    return os.path.basename(path.rstrip("/"))


def changed_files(porcelain: str, limit: int = 5) -> str:
    """'a.js, config/x.yml (+3 more)' from `git status --porcelain` output (tracked files only)."""
    paths = [line[3:].split(" -> ")[-1].strip('"') for line in porcelain.splitlines() if len(line) > 3]
    out = ", ".join(paths[:limit])
    return out + (" (+%d more)" % (len(paths) - limit) if len(paths) > limit else "")


def repo_info(path: str) -> dict | None:
    commit = _git(path, "rev-parse", "HEAD")
    if not commit:
        return None
    status = _git(path, "status", "--porcelain", "--untracked-files=no")
    return {
        "app": app_name(path),
        "commit": commit[:12],
        "branch": _git(path, "rev-parse", "--abbrev-ref", "HEAD"),
        "tag": _git(path, "describe", "--tags", "--exact-match"),
        "describe": _git(path, "describe", "--tags", "--always", "--dirty"),
        "commit_ts": float(_git(path, "log", "-1", "--format=%ct") or 0),
        "dirty": 1 if status else 0,
        "files": changed_files(status),
    }


def collect(cfg: dict, metrics, state: dict, now: float | None = None) -> None:
    now = now or time.time()
    repos = set()
    if cfg.get("from_processes", True):
        repos |= repos_from_processes()
    repos |= repos_from_scan(cfg.get("scan_roots", ["/opt", "/srv", "/home", "/var/www", "/root"]),
                             int(cfg.get("scan_depth", 4)))
    repos |= {os.path.realpath(r) for r in cfg.get("repos", []) if os.path.isdir(r)}
    excludes = cfg.get("exclude", [])
    repos = {r for r in repos if not any(fnmatch.fnmatch(r, pat) for pat in excludes)}

    known = state.setdefault("repos", {})
    for path in sorted(repos):
        info = repo_info(path)
        if not info:
            continue
        prev = known.get(path)
        if prev is None:
            prev = known[path] = {"commit": info["commit"], "changes": 0, "changed_at": None, "from": ""}
        elif prev["commit"] != info["commit"]:
            prev.update({"from": prev["commit"], "commit": info["commit"], "changed_at": now,
                         "changes": prev.get("changes", 0) + 1})
        prev["last_seen"] = now

        labels = {"repo": path, "app": info["app"]}
        metrics.add("axioryn_git_info", 1, "Code version of a git checkout on this server.",
                    commit=info["commit"], branch=info["branch"], tag=info["tag"], describe=info["describe"], **labels)
        metrics.add("axioryn_git_dirty", info["dirty"], "1 if tracked files were modified on the server; files = which.",
                    files=info.get("files", ""), **labels)
        metrics.add("axioryn_git_commit_timestamp_seconds", info["commit_ts"] or None, "Commit time of HEAD.", **labels)
        metrics.add("axioryn_git_changes_total", prev["changes"], "Times HEAD changed (updates).", "counter", **labels)
        if prev.get("changed_at"):
            metrics.add("axioryn_git_last_change_timestamp_seconds", prev["changed_at"],
                        "When HEAD last changed; from/to are the commits.",
                        to=info["commit"], **{"from": prev.get("from", "")}, **labels)

    # forget repos not seen for 30 days
    for path in [p for p, v in known.items() if now - v.get("last_seen", now) > 30 * 86400]:
        del known[path]
