"""app_logs: error logs of every app on this server, without configuring each app.

Where logs come from (found automatically, every run):
  journald   every systemd service, the kernel (OOM kills), and Docker containers that use
             the journald log driver; app = container name / unit name / syslog identifier
  docker     /var/lib/docker/containers/*/*-json.log (default json-file driver); app = container name
  open files any file a running process has open FOR WRITING whose name looks like a log
             (*.log, *.out, *.err, or inside a log/ or logs/ directory): nohup.out, log4j / winston
             files, pm2's ~/.pm2/logs, files inside containers ...; app = systemd unit, pm2 app or
             process name
  extra      files from --log APP=GLOB (apps that open their log only now and then)

No format to configure: a line is an error when
  journald priority <= 3 (err), or a JSON line's level/severity is error/fatal/... (pino >= 50),
  or the line's own level word (first 80 chars) is ERROR/FATAL/CRIT/PANIC/..., or, with no level
  word at all, it looks like one (FooError / FooException, "panic:", Traceback, Segmentation fault).
What a visitor sent does not count: a request for /docs/TypeError or /jobs?status=error in an access
log (plain or JSON), the page it came from, the name of the browser. What the program itself says does.
Stack traces (indented / "at ..." / "Caused by" lines) stay with the error they belong to.

Small, whatever the log volume:
  * everything that is not an error is dropped right here
  * errors are grouped by fingerprint: numbers, ids, hashes, IPs, e-mails are replaced, so
    "Timeout after 3021ms for user 8812" and "... 17ms for user 5" are the same error
  * metrics: one counter per app + fingerprint (max 50 fingerprints per app, rest = "other")
  * samples: at most 3 per fingerprint per 10 minutes, max 4 KB each, secrets masked
    (password=..., token, Bearer, JWT, private keys), sent to titan's VictoriaLogs
  * per run at most 20 MB read per source; anything beyond is skipped and counted
  * first time a source is seen it is read from its END: no backfill flood

System logs (journald, "system": true): every entry of priority warning or worse (kernel OOM kills,
disk errors, systemd units failing, the agent's own services) and every auth / authpriv entry (sshd,
sudo), secrets masked, at most 500 lines a minute, sent to VictoriaLogs as kind=syslog so they can be
searched on the web UI. Container output is not included (the error samples above cover apps).

Config (farsight.json -> "logs"):
  {"enabled": true, "files": [{"app": "worker", "path": "/srv/worker/*.log"}],
   "ship_url": "https://titan/insert/jsonline", "token_file": "/etc/kernelis/ingest-token",
   "asset_id": "i-0abc...", "journald": true, "docker": true, "open_files": true, "auth": true}
  docker: false (install.sh --no-containers) = no container logs; auth: false (--no-ssh) = no auth / sshd / sudo
  lines in the system log

Preview (run.py --preview, kernelis-preview): "preview_file" set = samples are appended to that file
instead of being sent; "backfill_bytes" / "backfill_seconds" = on first sight, read the last N bytes of
each file and the last N seconds of journald instead of starting at the end (so there is something to show).
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
import re
import subprocess
import time
import urllib.request

from common import USER_AGENT
from masking import mask  # same rules as mirror's AI redaction (mirror/server/ai/redact.ts)

MAX_READ = 20 * 1024 * 1024  # bytes per source per run
MAX_JOURNAL = 300_000  # journald entries per run
MAX_SOURCES = 200
MAX_FP_PER_APP = 50
MAX_APPS = 100
MAX_SAMPLE = 4096
SAMPLES_PER_WINDOW = 3
SAMPLE_WINDOW = 600
MAX_SAMPLES_RUN = 100
MAX_PENDING = 200  # samples kept for retry while titan is unreachable
MAX_TRACE_LINES = 40
MAX_SYSLOG_RUN = 500  # system log lines shipped per run (the rest counted as dropped)
MAX_SYSLOG_MSG = 2000
SYSLOG_PRIORITY = 4  # warning and worse
AUTH_FACILITIES = {"4", "10"}  # auth, authpriv
LEVELS = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]
KEEP_DAYS = 7

# ------------------------------------------------------------------ error detection
_TS = re.compile(
    r"^\s*(?:"
    r"\[?\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\s*(?:Z|[+-]\d{2}:?\d{2}|UTC)?\]?"  # 2026-11-18 10:00:00.123Z
    r"|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d"  # Nov 18 10:00:00
    r"|\[?\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\]?"  # 10:00:00.123
    r"|\d{10}(?:\.\d+)?"  # epoch
    r")\s*[-|:]?\s*"
)
_LEVEL = re.compile(
    r"(?i)(?:^|[\s\[|(<\"'=:])"
    r"(trace|debug|dbug|info|inf|notice|warn|warning|wrn|error|err|eror|fatal|ftl|crit|critical|alert|emerg|panic|severe)"
    r"(?=[\s\]|):>\"',]|$)"
)
_ERROR_LEVELS = {"error", "err", "eror", "fatal", "ftl", "crit", "critical", "alert", "emerg", "panic", "severe"}
_LOOKS_BAD = re.compile(
    r"\b[A-Z]\w*(?:Error|Exception)\b"
    r"|^panic:|\bTraceback \(most recent call last\)|\bSegmentation fault\b"
    r"|\bOut of memory\b|\bKilled process\b|\bUnhandled(?:PromiseRejection| rejection| exception)"
)
_CONT = re.compile(
    r"^(?:\s+\S|at\s|Caused by\b|\.\.\. \d+ more|During handling of the above"
    r"|The above exception|goroutine \d+|\}$|\]$)"
)
_PY_FINAL = re.compile(r"^[\w.]+(?:Error|Exception|Warning|Exit|Interrupt|Fault)\b")
_JSON_LEVEL_KEYS = ("level", "severity", "lvl", "levelname", "log.level", "loglevel")
_JSON_MSG_KEYS = ("msg", "message", "error", "err", "event", "text")

# What a visitor sent, wherever it stands in a line: it is blanked out (same length: every place in the
# line stays where it was) before the line is judged. Anybody can put an error's name into an address.
MAX_JUDGED = 2000  # characters of a line that are looked at
_METHOD = r"[A-Z][A-Z_-]{2,19}"
_STR = r'"[^"\\]*(?:\\.[^"\\]*)*(?:"|$)'
_SENT = r"(?:query|params|args|headers?|cookies?)"  # fields that may hold a list or an object
_FIELD = (r"(?:[\w.$:-]*(?:ur[il]|path|query[_-]?string|search|user[_-]?agent|referr?er|request(?:[_-]?line)?|%s)|q)" % _SENT)
# the rest of an address: a quote in it goes on with a letter (q="x"), a closing one does not; a new field ends it
# ("url=https://...,error=...", "GET /x","error":...)
_REST = r'(?:[^\s",]|"(?![\s",:;}\])]|$)|,(?![\w.-]+=|"))*'
_REQUEST = re.compile(r'"%s (?:\S+ HTTP/(?:[\d.]+|<n>)"|(?:/|\*|[a-z][a-z0-9+.-]*://)[^"]*(?:"|$))' % _METHOD)  # "GET /docs/TypeError HTTP/1.1"
_VISITOR = re.compile("|".join([
    r'"(?i:%s)"\s*:\s*%s' % (_FIELD, _STR),  # JSON: "uri":"/docs/TypeError"
    r'"(?i:[\w.$:-]*%s)"\s*:\s*(?:\[[^\[\]]*\]|\{[^{}]*\})' % _SENT,  # "query":{"status":"error"}
    r'"[\w.$:-]+"\s*:\s*(?:null|""|false|0(?![\d.])|\[\s*\]|\{\s*\})',  # "error":null says there is none
    r"(?<![\w.$:-])(?i:%s)=(?:%s|%s)" % (_FIELD, _STR, _REST),  # path=/docs/TypeError
    r"\bParameters: \{.*",  # Rails
    r"(?<![\w.+-])[A-Za-z][\w+.-]*://" + _REST,  # https://shop.example.com/docs/TypeError
    r"(?<![\w.-])[\w-]+(?:\.[\w-]+)+(?::\d+)?/" + _REST,  # shop.example.com/docs/TypeError
    r"(?<![\w./~<>-])/" + _REST,  # /docs/TypeError; no date (2026/12/26)
]))
# A line that is a request from its first character on: who asked, when, the request, the answer. Every
# quoted text in it is the visitor's too (browser, page before). "<n>", "<ip>": the same line as a pattern.
# Repeats are bounded or start only where a word starts: visitors write a part of the line, and none of
# them shall be able to make it slow.
_N = r"(?:\d+|<n>)"
_WHO = r"(?:[\w<>-]+(?:(?:\.[\w<>-]+)+(?::%s)?|:%s)|(?=\S*:\S*:)[0-9A-Fa-fn<>:.\[\]%%]+|localhost|unix:|<ip>)" % (_N, _N)
_REQUEST_LINE = re.compile("|".join([
    # nginx, Apache, Traefik, gunicorn, Django, http.server, werkzeug, PHP-FPM, Rack: the day; Nginx Proxy Manager
    r"\s{0,40}(?:%s,?\s{1,40}|\|\s{1,40}){0,6}(?:-\s{1,9}(?:\S+\s{1,9})?)?\[?%s/[A-Z][a-z]{2}/%s[ :][^\"\]]{0,60}\]?\s{0,9}"
    r"(?:\"%s\s|%s\s%s\b|- \S+ \S+ - %s\s)" % (_WHO, _N, _N, _METHOD, _STR, _N, _METHOD),
    # Envoy, uvicorn, http-server
    r"\s{0,40}(?:%s\s{1,9})?(?:- )?\"%s (?:/|\*|[a-z][a-z0-9+.-]*://)[^\"]*\"\s{1,9}(?:%s\b|\")" % (_WHO, _METHOD, _N),
    r"\[GIN\] [^\"|]{0,40}\|[^\"]{0,200}\| *%s +\"" % _METHOD,
    # uWSGI, php -S
    r"\[pid: %s\|[^\]]*\] \S+ \([^)]*\) \{[^}]*\} \[[^\]]*\] %s\s" % (_N, _METHOD),
    r"\[[A-Z][a-z]{2} [A-Z][a-z]{2} {1,2}%s [^\]]*\] %s \[%s\]: %s\s" % (_N, _WHO, _N, _METHOD),
]))
_QUOTED = re.compile(_STR)
_COLOUR = re.compile(r"\x1b\[[\d;]*m")


def _json(line: str):
    if not line.startswith("{"):
        return None
    try:
        d = json.loads(line)
    except ValueError:
        return None
    return d if isinstance(d, dict) else None


def strip_prefix(line: str) -> str:
    """Drop a leading timestamp (twice: '[time] host time ...' is common)."""
    for _ in range(2):
        m = _TS.match(line)
        if not m or not m.end():
            break
        line = line[m.end():]
    return line


def json_is_error(d: dict) -> bool | None:
    for k in _JSON_LEVEL_KEYS:
        v = d.get(k)
        if v is None:
            continue
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return v >= 50  # pino / bunyan: 50 error, 60 fatal
        return str(v).strip().lower() in _ERROR_LEVELS
    return None


def _blank(m) -> str:
    return " " * len(m.group(0))


def own_words(line: str) -> str:
    """What the program itself says: the line without what a visitor sent."""
    s = _COLOUR.sub(_blank, line[:MAX_JUDGED])
    request = _REQUEST_LINE.match(strip_prefix(s))
    s = _REQUEST.sub(_blank, s)
    if request:
        s = _QUOTED.sub(_blank, s)
    return _VISITOR.sub(_blank, s)


def _named(line: str, priority: int | None = None) -> str | None:
    """A line that names an error: the text before that word. None: it names none."""
    head = strip_prefix(line)[:80]
    m = _LEVEL.search(head)
    if m:
        return head[:m.start(1)] if m.group(1).lower() in _ERROR_LEVELS else None
    if priority == 4:
        return None  # journald warning without a level word
    m = _LOOKS_BAD.search(line[:MAX_JUDGED])
    return line[:m.start()] if m else None


def is_error(line: str, priority: int | None = None) -> bool:
    if priority is not None and priority <= 3:
        if not _REQUEST_LINE.match(strip_prefix(_COLOUR.sub(_blank, line[:MAX_JUDGED]))):
            return True
    else:
        d = _json(line)
        r = json_is_error(d) if d is not None else None
        if r is not None:
            return r
        before = _named(line, priority)
        if before is None:
            return False
        if not re.search(r'[/"=]', before):
            return True  # no address, no quote, no field has begun: these are the program's words
    return _named(own_words(line), priority) is not None


def has_level(line: str) -> bool:
    d = _json(line)
    return (d is not None and json_is_error(d) is not None) or bool(_LEVEL.search(strip_prefix(line)[:80]))


# ------------------------------------------------------------------ fingerprints (masking: masking.py)
_NORMALIZE = [
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<uuid>"),
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), "<hex>"),
    (re.compile(r"\b(?=[0-9a-fA-F]*\d)(?=[0-9a-fA-F]*[a-fA-F])[0-9a-fA-F]{12,}\b"), "<hex>"),
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"), "<email>"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b"), "<ip>"),
    (re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}\b"), "<ip>"),
    (re.compile(r"\b[1-9A-HJ-NP-Za-km-z]{40,60}\b"), "<addr>"),  # base58 (SS58 addresses, peer ids)
    (re.compile(r"(?<![A-Za-z<])\d+(?:[.,]\d+)*"), "<n>"),
    (re.compile(r"\s+"), " "),
]


def message_of(text: str) -> str:
    """The part of a (first) log line that names the error."""
    first = text.split("\n", 1)[0]
    d = _json(first)
    if d is not None:
        for k in _JSON_MSG_KEYS:
            v = d.get(k)
            if isinstance(v, dict):
                v = v.get("message") or v.get("msg") or v.get("type")
            if v:
                return str(v).split("\n", 1)[0]
        return first
    s = strip_prefix(first)
    m = _LEVEL.search(s[:80])
    if m and m.group(1).lower() in _ERROR_LEVELS:
        s = s[m.end():]
    return s.lstrip(" :|-]\t")


def pattern_of(message: str) -> str:
    p = mask(message)
    for rx, repl in _NORMALIZE:
        p = rx.sub(repl, p)
    p = p.strip()[:160]
    return p or "(empty)"


def fingerprint(pattern: str) -> str:
    return hashlib.sha1(pattern.encode("utf-8", "replace")).hexdigest()[:12]


# ------------------------------------------------------------------ grouping lines into errors
class Grouper:
    """Feeds lines of ONE stream; emits (text, final_line) for each error incl. its stack trace."""

    def __init__(self, emit):
        self.emit = emit
        self.lines: list[str] = []
        self.size = 0
        self.final = None
        self.traceback = False
        self.t = None

    def feed(self, line: str, priority: int | None = None, t: float | None = None) -> None:
        line = line.rstrip("\r\n")
        if not line:
            return
        if self.lines:
            if self.traceback and self.final is None and _PY_FINAL.match(line):
                self._add(line)
                self.final = line
                return
            if self.final is None and _CONT.match(line):
                self._add(line)
                return
            self.flush()
        if is_error(line, priority):
            self.lines = [line[:MAX_SAMPLE]]
            self.size = len(self.lines[0])
            self.traceback = "Traceback (most recent call last)" in line
            self.final = None
            self.t = t

    def _add(self, line: str) -> None:
        if len(self.lines) < MAX_TRACE_LINES and self.size < MAX_SAMPLE:
            self.lines.append(line)
            self.size += len(line) + 1

    def flush(self) -> None:
        if self.lines:
            text = "\n".join(self.lines)[:MAX_SAMPLE]
            self.emit(text, self.final, self.t)
        self.lines, self.size, self.final, self.traceback = [], 0, None, False


# ------------------------------------------------------------------ sources
# the agent's own units
OWN_UNITS = {"kernelis-collectors", "kernelis-vmagent", "kernelis-beyla", "kernelis-node-exporter", "kernelis-vulns", "kernelis-update"}
SKIP_IDENTIFIERS = {"sshd", "sshd-session", "sudo"}  # ssh_login collector covers these
SKIP_PROCESSES = {"rsyslogd", "syslog-ng", "systemd-journal", "systemd-journald", "journalctl",
                  "vmagent", "node_exporter", "beyla", "dockerd", "containerd", "tail", "less"}
# Agents the cloud or the OS installs (not the team's apps): their errors are about the machine's
# setup, not the app, and would drown the app errors. Same list in mirror/server/logs.ts.
SYSTEM_AGENTS = re.compile(
    r"snap\.amazon-ssm-agent\..*|amazon-ssm-agen.*|ssm-agent-worker|ssm-session-worker|amazon-cloudwatch-agent|"
    r"snapd|cloud-init|cloud-config|cloud-final|google-guest-agent|google_guest_agent|google_osconfig_agent|"
    r"walinuxagent|waagent|hostguard|uniagent|aliyun-service|AliYunDun.*|qemu-guest-agent|ec2-instance-connect")
# Harmless OS noise logged as errors: (program, in the app name or the line) + what the line says.
# Each would be a "new kind of error" on every server running it.
KNOWN_NOISE = [
    # Ubuntu's networkd-dispatcher asks for the status of a Docker veth interface that Docker has
    # already removed ("Failed to get interface "veth1a2b3c4" status", "Interface ... not found")
    (re.compile(r"networkd-dispatcher"), re.compile(r"\bveth[0-9a-f]{5,}\b")),
    # nginx logs a request for a file that does not exist as [error]: every internet scanner trying a
    # new path ("/___proxy_subdomain_whm/login", "/.env") would be a new kind of error. The request
    # itself is in the access logs and the attack checks.
    (re.compile(r"nginx"), re.compile(r'\[error\].*(?:" is not found|open\(\) ".*" failed) \(2: No such file or directory\).*\bclient: ')),
]


def known_noise(app: str, text: str) -> bool:
    return any((who.search(app) or who.search(text)) and what.search(text) for who, what in KNOWN_NOISE)


LOGISH = re.compile(r"(?:\.log|\.out|\.err|\.log\.\d+)$|/logs?/[^/]+$", re.I)
SKIP_PATH = re.compile(r"^/(?:proc|sys|dev|run/systemd)/|^/var/log/journal/|^/var/lib/docker/containers/|"
                       r"^/var/lib/kernelis/|\.(?:gz|zst|xz|bz2|zip)$|access[^/]*$|/lastlog$|/[wb]tmp$", re.I)


def read_new(path: str, st: dict, backfill: int = 0):
    """New complete lines since last run. First sight starts at the end (no backfill), or
    `backfill` bytes before it (preview only), from the next whole line."""
    info = os.stat(path)
    if st.get("inode") is None:
        if not backfill or not info.st_size:
            st.update({"inode": info.st_ino, "offset": info.st_size})
            return [], 0
        start = max(0, info.st_size - backfill)
        with open(path, "rb") as f:
            f.seek(start)
            data = f.read(backfill)
        nl = data.find(b"\n") + 1 if start else 0
        cut = data.rfind(b"\n") + 1
        st.update({"inode": info.st_ino, "offset": start + cut})
        return data[nl:cut].decode("utf-8", "replace").splitlines() if cut > nl else [], 0
    pos = st.get("offset", 0)
    if st["inode"] != info.st_ino or info.st_size < pos:
        pos = 0  # rotated / truncated
    skipped = 0
    if info.st_size - pos > MAX_READ:
        skipped = info.st_size - pos - MAX_READ
        pos = info.st_size - MAX_READ
    with open(path, "rb") as f:
        f.seek(pos)
        data = f.read(MAX_READ)
    cut = data.rfind(b"\n") + 1
    if skipped:  # do not start mid-line
        nl = data.find(b"\n") + 1
        data, cut = data[nl:cut], cut
    else:
        data = data[:cut]
    st.update({"inode": info.st_ino, "offset": pos + cut})
    return data.decode("utf-8", "replace").splitlines(), skipped


def unit_of(pid: str) -> str | None:
    try:
        with open("/proc/%s/cgroup" % pid, encoding="utf-8") as f:
            cg = f.read()
    except OSError:
        return None
    m = re.search(r"/([^/\n]+)\.service\b", cg)
    if m and not m.group(1).startswith(("user@", "session-")):
        return m.group(1)
    m = re.search(r"docker[-/]([0-9a-f]{12})", cg)
    if m:
        return "docker:" + m.group(1)
    return None


def docker_names() -> dict:
    names = {}
    for cfg in glob.glob("/var/lib/docker/containers/*/config.v2.json"):
        cid = os.path.basename(os.path.dirname(cfg))
        try:
            with open(cfg, encoding="utf-8") as f:
                names[cid] = json.load(f).get("Name", "").lstrip("/") or cid[:12]
        except (OSError, ValueError):
            names[cid] = cid[:12]
    return names


def pm2_app(path: str) -> str | None:
    if "/.pm2/logs/" not in path:
        return None
    return re.sub(r"-(?:error|out|err)(?:-\d+)?\.log$", "", os.path.basename(path))


def open_log_files() -> list:
    """[(app, path_to_open, shown_path)] of log-like files processes have open for writing."""
    found = {}
    me = str(os.getpid())
    try:
        own_ns = os.readlink("/proc/self/ns/mnt")
    except OSError:
        own_ns = None
    dnames = None
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or pid == me:
            continue
        try:
            with open("/proc/%s/comm" % pid, encoding="utf-8") as f:
                comm = f.read().strip()
            if comm in SKIP_PROCESSES:
                continue
            fds = os.listdir("/proc/%s/fd" % pid)
        except OSError:
            continue
        try:
            other_ns = own_ns is not None and os.readlink("/proc/%s/ns/mnt" % pid) != own_ns
        except OSError:
            other_ns = False
        for fd in fds:
            try:
                target = os.readlink("/proc/%s/fd/%s" % (pid, fd))
            except OSError:
                continue
            if not target.startswith("/") or target.endswith(" (deleted)"):
                continue
            if not LOGISH.search(target) or SKIP_PATH.search(target):
                continue
            try:
                with open("/proc/%s/fdinfo/%s" % (pid, fd), encoding="utf-8") as f:
                    flags = int(re.search(r"flags:\s*(\d+)", f.read()).group(1), 8)
            except (OSError, AttributeError, ValueError):
                continue
            if flags & 3 == 0:
                continue  # opened read-only: somebody reading a log, not writing it
            path = "/proc/%s/root%s" % (pid, target) if other_ns else target
            key = target if not other_ns else "%s:%s" % (unit_of(pid) or comm, target)
            if key in found:
                continue
            app = pm2_app(target)
            if not app:
                unit = unit_of(pid)
                if unit and unit.startswith("docker:"):
                    if dnames is None:
                        dnames = docker_names()
                    cid = unit[7:]
                    app = next((n for c, n in dnames.items() if c.startswith(cid)), cid)
                else:
                    app = unit or comm
            if SYSTEM_AGENTS.fullmatch(app) or SYSTEM_AGENTS.fullmatch(comm):
                continue
            found[key] = (app, path, target)
    return list(found.values())


def journal_entries(st: dict, syslog: list | None = None, backfill: int = 0, auth: bool = True, containers: bool = True):
    """Yield (app, message, priority, time) of new journald entries; keeps the cursor in st.

    syslog: collects the system log lines to ship (see the module doc), before any filtering.
    backfill: on first sight read the last that many seconds instead of starting now (preview).
    auth=False (install.sh --no-ssh): no auth / authpriv, sshd or sudo lines in the system log.
    containers=False (install.sh --no-containers): container output (journald log driver) is skipped."""
    fields = "MESSAGE,PRIORITY,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,CONTAINER_NAME,_TRANSPORT,_COMM,SYSLOG_FACILITY"
    if not st.get("cursor") and backfill:
        cmd = ["journalctl", "-o", "json", "--no-pager", "--since", "@%d" % int(time.time() - backfill), "--output-fields=" + fields]
    elif not st.get("cursor"):
        r = subprocess.run(["journalctl", "-n", "1", "-o", "json", "--no-pager"],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30, check=False)
        lines = r.stdout.decode("utf-8", "replace").strip().splitlines()
        try:
            st["cursor"] = json.loads(lines[-1]).get("__CURSOR") or None
        except (IndexError, ValueError):
            st["cursor"] = None
        return
    else:
        cmd = ["journalctl", "-o", "json", "--no-pager", "--after-cursor", st["cursor"], "--output-fields=" + fields]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    n = 0
    try:
        for raw in p.stdout:
            try:
                e = json.loads(raw)
            except ValueError:
                continue
            st["cursor"] = e.get("__CURSOR", st.get("cursor"))
            n += 1
            if n > MAX_JOURNAL:
                st["skipped"] = st.get("skipped", 0) + 1
                continue  # keep moving the cursor, stop processing
            msg = e.get("MESSAGE")
            if isinstance(msg, list):  # non-UTF-8 message: array of bytes
                msg = bytes(x for x in msg if isinstance(x, int)).decode("utf-8", "replace")
            if not msg:
                continue
            unit = (e.get("_SYSTEMD_UNIT") or "").rsplit(".", 1)[0]
            ident = e.get("SYSLOG_IDENTIFIER") or e.get("_COMM") or ""
            if syslog is not None and not e.get("CONTAINER_NAME") and (auth or not (
                    str(e.get("SYSLOG_FACILITY", "")) in AUTH_FACILITIES or ident in SKIP_IDENTIFIERS)):
                try:
                    p_ = int(e.get("PRIORITY", 6))
                except ValueError:
                    p_ = 6
                if p_ <= SYSLOG_PRIORITY or str(e.get("SYSLOG_FACILITY", "")) in AUTH_FACILITIES:
                    level = LEVELS[p_] if 0 <= p_ < len(LEVELS) else "info"
                    st.setdefault("syslog_levels", {})
                    st["syslog_levels"][level] = st["syslog_levels"].get(level, 0) + 1
                    if len(syslog) < MAX_SYSLOG_RUN:
                        try:
                            t_ = int(e.get("__REALTIME_TIMESTAMP", 0)) / 1e6
                        except ValueError:
                            t_ = 0
                        syslog.append({"_time": _iso(t_ or time.time()), "_msg": mask(str(msg))[:MAX_SYSLOG_MSG], "kind": "syslog",
                                       "unit": unit or ("kernel" if e.get("_TRANSPORT") == "kernel" else ""), "ident": ident,
                                       "level": level, "priority": p_})
                    else:
                        st["syslog_dropped"] = st.get("syslog_dropped", 0) + 1
            if unit in OWN_UNITS or ident in SKIP_IDENTIFIERS or ident in OWN_UNITS:
                continue
            if e.get("CONTAINER_NAME") and not containers:
                continue
            if e.get("CONTAINER_NAME"):
                app = e["CONTAINER_NAME"]
            elif e.get("_TRANSPORT") == "kernel":
                app = "kernel"
            elif unit and not unit.startswith(("session-", "user@", "init")):
                app = unit
            else:
                app = ident or "system"
            if SYSTEM_AGENTS.fullmatch(app) or SYSTEM_AGENTS.fullmatch(ident):
                continue
            try:
                prio = int(e.get("PRIORITY", 6))
            except ValueError:
                prio = 6
            if prio <= 3 and e.get("CONTAINER_NAME") and has_level(str(msg)):
                prio = None  # Docker marks all a container writes to stderr as err: the line itself knows better
            try:
                t = int(e.get("__REALTIME_TIMESTAMP", 0)) / 1e6 or None
            except ValueError:
                t = None
            yield app, str(msg), prio, t
    finally:
        p.stdout.close()
        p.kill()
        p.wait()


# ------------------------------------------------------------------ collect
RULES = 2  # raised when a line that was an error is none any more


def forget_requests(state: dict) -> None:
    """Requests an older version counted as errors: gone with the upgrade, not a week later."""
    if state.get("rules") == RULES:
        return
    state["rules"] = RULES
    for k, c in list(state.get("counts", {}).items()):
        if _named(c["pattern"]) is not None and _named(own_words(c["pattern"])) is None:
            del state["counts"][k]
            state.get("sampled", {}).pop(k, None)


class Run:
    def __init__(self, state: dict, now: float):
        forget_requests(state)
        self.st = state
        self.now = now
        self.counts = state.setdefault("counts", {})  # "app|fp" -> {n, src, pattern, first, last}
        self.sampled = state.setdefault("sampled", {})  # "app|fp" -> [window_start, n]
        self.samples: list = []
        self.syslog: list = []
        self.errors = 0

    def record(self, app: str, source: str, text: str, final: str | None, t: float | None) -> None:
        if known_noise(app, text):
            return
        self.errors += 1
        app = app[:60] or "unknown"
        apps = {k.split("|", 1)[0] for k in self.counts}
        if app not in apps and len(apps) >= MAX_APPS:
            app = "other"
        # Python traceback: the last line ("ValueError: ...") names the error, not "Traceback ..."
        pattern = pattern_of(final) if final is not None else pattern_of(message_of(text))
        fp = fingerprint(pattern)
        key = "%s|%s" % (app, fp)
        if key not in self.counts:
            if sum(1 for k in self.counts if k.startswith(app + "|")) >= MAX_FP_PER_APP:
                fp, pattern = "other", "(other errors)"
                key = "%s|%s" % (app, fp)
        c = self.counts.setdefault(key, {"n": 0, "src": source, "pattern": pattern, "first": self.now})
        c["n"] += 1
        c["last"] = self.now
        w = self.sampled.get(key)
        if not w or self.now - w[0] >= SAMPLE_WINDOW:
            w = self.sampled[key] = [self.now, 0]
        if w[1] < SAMPLES_PER_WINDOW and len(self.samples) < MAX_SAMPLES_RUN:
            w[1] += 1
            self.samples.append({"_time": _iso(t or self.now), "_msg": mask(text)[:MAX_SAMPLE],
                                 "app": app, "source": source, "fp": fp, "pattern": c["pattern"]})


def _iso(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%03dZ" % int((t % 1) * 1000)


def read_sources(cfg: dict, state: dict, run: Run) -> dict:
    files_st = state.setdefault("files", {})
    seen, kinds = set(), {"journald": 0, "docker": 0, "file": 0}
    skipped = 0

    def from_file(app: str, kind: str, path: str, key: str, docker_json: bool = False):
        nonlocal skipped
        if key in seen or len(seen) >= MAX_SOURCES:
            return
        seen.add(key)
        kinds[kind] += 1
        st = files_st.setdefault(key, {})
        st["seen"] = run.now
        try:
            lines, sk = read_new(path, st, int(cfg.get("backfill_bytes") or 0))
        except OSError:
            return
        skipped += sk
        g = Grouper(lambda text, final, t: run.record(app, kind, text, final, t))
        for line in lines:
            if docker_json:
                d = _json(line)
                if not d:
                    continue
                line = str(d.get("log", ""))
            g.feed(line)
        g.flush()
        state["lines"] = state.get("lines", 0) + len(lines)

    if cfg.get("journald", True) and os.path.isdir("/run/systemd/system"):
        kinds["journald"] = 1
        js = state.setdefault("journal", {})
        groupers: dict = {}
        n = 0
        try:
            for app, msg, prio, t in journal_entries(js, run.syslog if cfg.get("system", True) else None, int(cfg.get("backfill_seconds") or 0),
                                                     auth=cfg.get("auth", True), containers=cfg.get("docker", True)):
                n += 1
                g = groupers.get(app)
                if g is None:
                    g = groupers[app] = Grouper(lambda text, final, tt, a=app: run.record(a, "journald", text, final, tt))
                for i, line in enumerate(msg.split("\n")):
                    g.feed(line, prio if i == 0 else None, t)
        except (OSError, subprocess.SubprocessError):
            kinds["journald"] = 0
        for g in groupers.values():
            g.flush()
        state["lines"] = state.get("lines", 0) + n
        skipped += js.pop("skipped", 0)

    if cfg.get("docker", True):
        names = None
        for path in sorted(glob.glob("/var/lib/docker/containers/*/*-json.log")):
            if names is None:
                names = docker_names()
            cid = os.path.basename(os.path.dirname(path))
            from_file(names.get(cid, cid[:12]), "docker", path, path, docker_json=True)

    for item in cfg.get("files", []):
        for path in sorted(glob.glob(item["path"]))[:20]:
            if os.path.isfile(path):
                from_file(item["app"], "file", path, os.path.realpath(path))

    if cfg.get("open_files", True) and os.path.isdir("/proc"):
        for app, path, shown in open_log_files():
            real = os.path.realpath(path) if not path.startswith("/proc/") else path
            from_file(app, "file", path, real)

    # forget files gone for a day
    for k in [k for k, v in files_st.items() if run.now - v.get("seen", 0) > 86400]:
        del files_st[k]
    state["skipped_bytes"] = state.get("skipped_bytes", 0) + skipped
    return kinds


def ship(cfg: dict, state: dict, samples: list, key: str = "pending", stream: str = "asset_id,app") -> None:
    pending = (state.get(key) or []) + samples
    if pending and cfg.get("preview_file"):  # preview: written down, never sent
        with open(cfg["preview_file"], "a", encoding="utf-8") as f:
            for s in pending:
                f.write(json.dumps(dict(s, asset_id=cfg.get("asset_id", ""), stream=key), ensure_ascii=False) + "\n")
        state[key] = []
        return
    if not pending or not cfg.get("ship_url"):
        state[key] = []
        return
    try:
        with open(cfg.get("token_file", "/etc/kernelis/ingest-token"), encoding="utf-8") as f:
            token = f.read().strip()
    except OSError:
        token = ""
    asset = cfg.get("asset_id", "")
    body = "\n".join(json.dumps(dict(s, asset_id=asset), ensure_ascii=False) for s in pending).encode("utf-8")
    url = cfg["ship_url"] + ("&" if "?" in cfg["ship_url"] else "?") + "_stream_fields=%s&_msg_field=_msg&_time_field=_time" % stream
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/stream+json", "Authorization": "Bearer " + token,
                                          "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            r.read()
        state[key] = []
        counter = "shipped" if key == "pending" else key + "_shipped"
        state[counter] = state.get(counter, 0) + len(pending)
        state[counter + "_bytes"] = state.get(counter + "_bytes", 0) + len(body)
    except Exception:  # noqa: BLE001 - titan down: keep a few for next time
        keep = pending[-MAX_PENDING:]
        counter = "dropped" if key == "pending" else key + "_dropped"
        state[counter] = state.get(counter, 0) + len(pending) - len(keep)
        state[key] = keep


def collect(cfg: dict, metrics, state: dict, now: float | None = None) -> None:
    now = now or time.time()
    state.setdefault("since", now)
    run = Run(state, now)
    kinds = read_sources(cfg, state, run)
    ship(cfg, state, run.samples)
    if cfg.get("system", True):
        ship(cfg, state, run.syslog, key="syslog", stream="asset_id,kind")
    emit(metrics, state, kinds, now)


def emit(metrics, state: dict, kinds: dict, now: float) -> None:
    counts = state.get("counts", {})
    for k in [k for k, v in counts.items() if now - v.get("last", now) > KEEP_DAYS * 86400]:
        del counts[k]
        state.get("sampled", {}).pop(k, None)
    for k in [k for k, v in state.get("sampled", {}).items() if now - v[0] > SAMPLE_WINDOW and k not in counts]:
        del state["sampled"][k]
    for key, c in sorted(counts.items()):
        app, fp = key.split("|", 1)
        metrics.add("axioryn_log_errors_total", c["n"], "Error log entries by app and fingerprint.", "counter",
                    app=app, source=c["src"], fingerprint=fp)
        metrics.add("axioryn_log_pattern_info", 1, "What an error fingerprint looks like (ids and numbers replaced).",
                    app=app, fingerprint=fp, pattern=c["pattern"])
        metrics.add("axioryn_log_pattern_first_seen_timestamp_seconds", c["first"], "First time this error was seen.",
                    app=app, fingerprint=fp)
        metrics.add("axioryn_log_pattern_last_seen_timestamp_seconds", c["last"], "Last time this error was seen.",
                    app=app, fingerprint=fp)
    for kind, n in sorted(kinds.items()):
        metrics.add("axioryn_log_sources", n, "Log sources watched.", kind=kind)
    metrics.add("axioryn_log_watch_start_timestamp_seconds", state["since"], "When error log watching started here.")
    metrics.add("axioryn_log_lines_total", state.get("lines", 0), "Log lines looked at.", "counter")
    metrics.add("axioryn_log_skipped_bytes_total", state.get("skipped_bytes", 0),
                "Log bytes skipped because a source wrote more than 20 MB in a minute.", "counter")
    metrics.add("axioryn_log_samples_shipped_total", state.get("shipped", 0), "Error samples sent to titan.", "counter")
    metrics.add("axioryn_log_shipped_bytes_total", state.get("shipped_bytes", 0) + state.get("syslog_shipped_bytes", 0),
                "Bytes of error samples and system log lines sent to titan (uncompressed request bodies).", "counter")
    metrics.add("axioryn_log_samples_dropped_total", state.get("dropped", 0),
                "Error samples dropped because titan was unreachable.", "counter")
    js = state.get("journal") or {}
    for level, n in sorted((js.get("syslog_levels") or {}).items()):
        metrics.add("axioryn_syslog_lines_total", n, "System log lines (journald, warning and worse, plus auth) by level.", "counter", level=level)
    if js.get("syslog_levels") is not None or state.get("syslog_shipped"):
        metrics.add("axioryn_syslog_shipped_total", state.get("syslog_shipped", 0), "System log lines sent to titan.", "counter")
        metrics.add("axioryn_syslog_dropped_total", state.get("syslog_dropped", 0) + js.get("syslog_dropped", 0),
                    "System log lines not sent (over 500 a minute, or titan unreachable).", "counter")
