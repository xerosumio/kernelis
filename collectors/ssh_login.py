"""ssh_login: SSH logins, failures and sudo on this server.

Reads /var/log/auth.log (Debian/Ubuntu) or /var/log/secure (RHEL/Amazon Linux 2)
incrementally; falls back to journald (Amazon Linux 2023 has no auth file).

"New source" = a successful login from an IP that is neither allow-listed nor
seen on this server before. On the very first run the existing log is used to
learn known IPs without raising anything.
"""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import time

SSHD = r"sshd(?:-session)?\[\d+\]:"
ACCEPTED = re.compile(SSHD + r" Accepted (\S+) for (\S+) from (\S+) port \d+")
FAILED = re.compile(SSHD + r" Failed (\S+) for (?:invalid user )?(\S*) from (\S+) port \d+")
INVALID = re.compile(SSHD + r" Invalid user (\S*) from (\S+)")
SUDO = re.compile(r"sudo(?:\[\d+\])?:\s+(\S+) : .*COMMAND=")
AUTH_FILES = ("/var/log/auth.log", "/var/log/secure")
RECENT_LOGINS = 20
MAX_FIRST_READ = 50 * 1024 * 1024  # first run: only learn from the last 50 MB


def parse_line(line: str):
    m = ACCEPTED.search(line)
    if m:
        return ("accepted", {"method": m.group(1), "user": m.group(2), "ip": m.group(3)})
    m = FAILED.search(line)
    if m:
        return ("failed", {"method": m.group(1), "user": m.group(2), "ip": m.group(3)})
    m = INVALID.search(line)
    if m:
        return ("invalid", {"user": m.group(1), "ip": m.group(2)})
    m = SUDO.search(line)
    if m:
        return ("sudo", {"user": m.group(1)})
    return None


# ---------------------------------------------------------------- log sources
def read_file_incremental(path: str, st: dict):
    """Yield new lines since last run; handles rotation (inode change / truncation)."""
    info = os.stat(path)
    pos = st.get("offset", 0)
    if st.get("inode") != info.st_ino or info.st_size < pos:
        pos = max(0, info.st_size - MAX_FIRST_READ) if "inode" not in st else 0
    with open(path, "rb") as f:
        f.seek(pos)
        data = f.read()
    # keep a trailing partial line for next time
    cut = data.rfind(b"\n") + 1
    st.update({"inode": info.st_ino, "offset": pos + cut})
    return data[:cut].decode("utf-8", "replace").splitlines()


def read_journal_incremental(st: dict):
    cmd = ["journalctl", "--no-pager", "-o", "short", "--show-cursor",
           "-t", "sshd", "-t", "sshd-session", "-t", "sudo"]
    if st.get("cursor"):
        cmd += ["--after-cursor", st["cursor"]]
    else:
        cmd += ["--since", "-30d"]
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60, check=False)
    lines = r.stdout.decode("utf-8", "replace").splitlines()
    if lines and lines[-1].startswith("-- cursor: "):
        st["cursor"] = lines.pop()[len("-- cursor: "):]
    return lines


def read_new_lines(cfg: dict, st: dict):
    path = cfg.get("log_file") or next((p for p in AUTH_FILES if os.path.exists(p)), None)
    if path:
        src = st.setdefault("file", {})
        if src.get("path") != path:
            src.clear()
            src["path"] = path
        return read_file_incremental(path, src)
    return read_journal_incremental(st.setdefault("journal", {}))


# -------------------------------------------------------------------- collect
class Allow:
    def __init__(self, cidrs, trust_private: bool):
        self.nets = [ipaddress.ip_network(c, strict=False) for c in cidrs]
        self.trust_private = trust_private

    def __contains__(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if self.trust_private and (addr.is_private or addr.is_loopback):
            return True
        return any(addr in n for n in self.nets)


def process(lines, st: dict, allow: Allow, learning: bool, now: float) -> None:
    c = st.setdefault("counters", {})
    known = st.setdefault("known_ips", {})
    recent = st.setdefault("recent", [])
    for line in lines:
        parsed = parse_line(line)
        if not parsed:
            continue
        kind, d = parsed
        if learning:
            if kind == "accepted":
                known.setdefault(d["ip"], now)
            continue
        if kind == "accepted":
            key = "success|%s|%s" % (d["user"], d["method"])
            c[key] = c.get(key, 0) + 1
            new = d["ip"] not in allow and d["ip"] not in known
            if new:
                c["new_source"] = c.get("new_source", 0) + 1
                known[d["ip"]] = now
            recent.append({"user": d["user"], "ip": d["ip"], "method": d["method"], "t": now, "new": new})
            del recent[:-RECENT_LOGINS]
        elif kind == "failed":
            c["failures"] = c.get("failures", 0) + 1
        elif kind == "invalid":
            c["invalid"] = c.get("invalid", 0) + 1
        elif kind == "sudo":
            key = "sudo|%s" % d["user"]
            c[key] = c.get(key, 0) + 1


def collect(cfg: dict, metrics, state: dict, now: float | None = None, lines=None) -> None:
    now = now or time.time()
    learning = not state.get("initialized")
    if lines is None:
        lines = read_new_lines(cfg, state)
    allow = Allow(cfg.get("allow_cidrs", []), bool(cfg.get("trust_private", True)))
    process(lines, state, allow, learning, now)
    state["initialized"] = True

    c = state.get("counters", {})
    metrics.add("axioryn_ssh_login_failures_total", c.get("failures", 0), "Failed SSH password/key attempts.", "counter")
    metrics.add("axioryn_ssh_invalid_user_total", c.get("invalid", 0), "SSH attempts for non-existent users.", "counter")
    metrics.add("axioryn_ssh_login_new_source_total", c.get("new_source", 0),
                "Successful SSH logins from a never-seen, non-allow-listed IP.", "counter")
    for key, n in sorted(c.items()):
        parts = key.split("|")
        if parts[0] == "success":
            metrics.add("axioryn_ssh_login_success_total", n, "Successful SSH logins.", "counter",
                        user=parts[1], method=parts[2])
        elif parts[0] == "sudo":
            metrics.add("axioryn_sudo_commands_total", n, "sudo commands run.", "counter", user=parts[1])
    # the newest of the same user, address and method: a second line with the same labels is a duplicate, of
    # which the older time was kept, and the alert about today's login then had no login to name
    newest = {(r["user"], r["ip"], r["method"], bool(r.get("new"))): r["t"] for r in state.get("recent", [])}
    for (user, ip, method, new), t in newest.items():
        metrics.add("axioryn_ssh_last_login_timestamp_seconds", t,
                    "Recent successful logins (approx. time of detection).",
                    user=user, source_ip=ip, method=method,
                    new="1" if new else "0")  # this login made the source "new" (security.ssh_new_source)
    metrics.add("axioryn_ssh_known_sources", len(state.get("known_ips", {})), "Distinct source IPs learned.")
