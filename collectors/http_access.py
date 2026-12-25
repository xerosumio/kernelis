"""http_access: request statistics per app and API from proxy / web server access logs.

Reads access logs incrementally and counts requests per app / method / route / status class,
with latency when the log has it. This is where a server's API statistics come from (with the
load balancer's logs, read by gourd), so it finds the usual proxies by itself:

  files      /var/log/nginx/*access*.log, /var/log/apache2/*access*.log, /var/log/httpd/*access*,
             /var/log/traefik/*access*.log, /var/log/caddy/*.log, /var/log/haproxy.log
             app = file name (backend.access.log -> backend), else the proxy's name
  docker     running containers whose image is a proxy (nginx, openresty, traefik, caddy, haproxy,
             envoy, httpd, kong, apisix ...): their stdout/stderr (json-file driver); app = container name
  journald   caddy / traefik / envoy / haproxy running as systemd services; app = unit name

Line formats, recognised per line: nginx / Apache "combined" (optionally with $request_time
at the end), Traefik CLF (ends in "<n>ms") and JSON, Caddy JSON, HAProxy httplog, Envoy's default
text format and JSON (Istio), and nginx JSON log formats with the usual field names. Lines that
are not requests (startup messages, errors) are skipped.

Kept: the method, the *normalized path*, the status code, and the client IP (only
the top 20 clients per app over 24h, each with its 5 most requested APIs). Query strings, request/response bodies, user
agents and referrers are never stored or sent. Path segments that look like values
(numbers, UUIDs, hashes, emails, long tokens) become ":id", so /users/123?token=x ->
/users/:id. Behind a load balancer the client IP is the balancer's, unless the proxy
logs the forwarded address (nginx real_ip, Traefik/Caddy trusted proxies).

Latency: Traefik, Caddy, HAProxy and Envoy log it by default. nginx needs $request_time at the
end of the line, e.g.:

    log_format kernelis '$remote_addr - $remote_user [$time_local] "$request" $status '
                      '$body_bytes_sent "$http_referer" "$http_user_agent" '
                      '$request_time $upstream_response_time';
    access_log /var/log/nginx/access.log kernelis;

Traefik writes no access log unless asked (--accesslog=true, or accessLog: {} in its static
config); Caddy only for sites with a `log` directive.

Config (farsight.json -> "http"):
    {"enabled": true, "logs": [{"app": "shop-backend", "path": "/var/log/nginx/backend.access.log"}]}
With "logs", only those files are read (no discovery).
"""

from __future__ import annotations

import glob
import json
import os
import re
import subprocess
import time

from app_logs import read_new

# "$request" $status $body_bytes_sent ... [optional trailing numbers: request_time upstream_time]
LINE = re.compile(r'"(?P<method>[A-Z]{3,10}) (?P<target>\S+)(?: HTTP/[\d.]+)?" (?P<status>\d{3}) (?P<bytes>\d+|-)(?P<rest>.*)$')
TRAILING_NUMS = re.compile(r"\s(\d+(?:\.\d+)?)(?:\s+(\d+(?:\.\d+)?|-))?\s*$")
TRAILING_MS = re.compile(r"\s(\d+)ms\s*$")  # Traefik CLF: the last field is the duration in ms
# Envoy default: [start] "METHOD PATH PROTO" CODE FLAGS [details ...] RX TX DURATION UPSTREAM_TIME "XFF" ...
ENVOY = re.compile(r'^\[[^\]]+\] "(?P<method>[A-Z]{3,10}) (?P<target>\S+) [^"]*" (?P<status>\d{3}) \S+ (?:.*? )?'
                   r'(?P<rx>\d+) (?P<bytes>\d+) (?P<ms>\d+) (?:\d+|-) "(?P<xff>[^"]*)"')
# HAProxy httplog: ip:port [date] frontend backend/server Tq/Tw/Tc/Tr/Tt status bytes ... "METHOD PATH PROTO"
HAPROXY = re.compile(r'(?P<ip>[0-9a-fA-F.:]+):\d+ \[[^\]]+\] \S+ \S+ (?P<timers>[-+\d]+(?:/[-+\d]+){3,4}) '
                     r'(?P<status>\d{3}) \+?(?P<bytes>\d+) .*?"(?P<method>[A-Z]{3,10}) (?P<target>\S+)')
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
BUCKETS = (0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)
MAX_ROUTES_PER_APP = 300  # beyond this, new routes are counted as "(other)"
MAX_DEPTH = 6
MAX_JOURNAL = 300_000  # journald entries per run

LOG_GLOBS = (
    ("nginx", "/var/log/nginx/*access*.log"),
    ("apache", "/var/log/apache2/*access*.log"),
    ("apache", "/var/log/httpd/*access*"),
    ("traefik", "/var/log/traefik/*access*.log"),
    ("caddy", "/var/log/caddy/*.log"),
    ("haproxy", "/var/log/haproxy.log"),
)
ROTATED = re.compile(r"\.(?:gz|zst|xz|bz2|\d+)$|-\d{8}$")
DOCKER_DIR = "/var/lib/docker/containers"
UNIT_DIRS = ("/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system")
JOURNAL_PROXIES = ("caddy", "traefik", "envoy", "haproxy")
# image name (last path part, no tag) -> proxy
PROXY_IMAGES = (
    (re.compile(r"^(?:nginx|nginx-unprivileged|nginx-proxy|nginx-proxy-manager|angie|swag)$"), "nginx"),
    (re.compile(r"^openresty$"), "openresty"),
    (re.compile(r"^traefik$"), "traefik"),
    (re.compile(r"^caddy(?:-docker-proxy)?$"), "caddy"),
    (re.compile(r"^haproxy$"), "haproxy"),
    (re.compile(r"^(?:envoy(?:-distroless)?|proxyv2)$"), "envoy"),
    (re.compile(r"^httpd$"), "apache"),
    (re.compile(r"^kong(?:-gateway)?$"), "kong"),
    (re.compile(r"^apisix$"), "apisix"),
)

_ID_PATTERNS = [
    re.compile(r"^\d+$"),  # 123
    re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"),  # uuid
    re.compile(r"^(0x)?[0-9a-fA-F]{8,}$"),  # hashes, tx ids, addresses
    re.compile(r"^[^@/]+@[^@/]+\.[^@/]+$"),  # email
    re.compile(r"^(?=.*\d)[A-Za-z0-9_\-=.~%]{20,}$"),  # long tokens with digits
    re.compile(r"^\d[\d.:\-T]*Z?$"),  # dates / versions like 2026-11-17, 1.2.3
]
_STATIC = re.compile(r"\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|txt|html?)$", re.I)


def normalize_path(target: str) -> str:
    """Strip query/fragment and replace value-like segments with :id."""
    path = target.split("?", 1)[0].split("#", 1)[0]
    if path.startswith(("http://", "https://")):  # absolute-form request target
        path = "/" + path.split("/", 3)[3] if path.count("/") >= 3 else "/"
    if not path.startswith("/"):
        return "(invalid)"
    if _STATIC.search(path):
        return "(static)"
    parts = [p for p in path.split("/") if p]
    out = []
    for p in parts[:MAX_DEPTH]:
        out.append(":id" if any(r.match(p) for r in _ID_PATTERNS) else p.lower() if len(p) <= 40 else ":id")
    if len(parts) > MAX_DEPTH:
        out.append("…")
    return "/" + "/".join(out)


# ---------------------------------------------------------------- line formats

CLIENT = re.compile(r"^(?:[A-Za-z0-9.-]*[A-Za-z][A-Za-z0-9.-]*:\d+ )?(\S+) ")  # Apache vhost_combined: "host:port ip ..."


def _ip(v) -> str:
    """'1.2.3.4', '1.2.3.4:5678', '[::1]:80', 'a, b' (X-Forwarded-For: the first) -> address or ''."""
    s = str(v or "").split(",", 1)[0].strip()
    if not s or s == "-":
        return ""
    if s.startswith("["):
        return s[1:].split("]", 1)[0]
    if s.count(":") == 1:
        s = s.split(":", 1)[0]
    return s if re.fullmatch(r"[0-9a-fA-F.:]+", s) else ""


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _first(d: dict, *keys):
    for k in keys:
        v = d.get(k)
        if v not in (None, "", "-"):
            return v
    return None


def _from_json(d: dict):
    """-> (method, target, status, bytes, seconds or None, ip) or None for a JSON access log line."""
    req = d.get("request")
    if isinstance(req, dict):  # Caddy: {"request": {"method", "uri", "client_ip"}, "status", "size", "duration" (s)}
        method, target = req.get("method"), req.get("uri")
        status, size = d.get("status"), d.get("size")
        rt = _num(d.get("duration"))
        ip = _ip(req.get("client_ip") or req.get("remote_ip"))
    elif "RequestMethod" in d:  # Traefik: Duration in ns
        method, target = d.get("RequestMethod"), d.get("RequestPath")
        status, size = _first(d, "DownstreamStatus", "OriginStatus"), d.get("DownstreamContentSize")
        ns = _num(d.get("Duration"))
        rt = ns / 1e9 if ns is not None else None
        ip = _ip(d.get("ClientHost") or d.get("ClientAddr"))
    elif "response_code" in d:  # Envoy / Istio JSON: duration in ms
        method, target = d.get("method"), _first(d, "path", "x_envoy_original_path")
        status, size = d.get("response_code"), d.get("bytes_sent")
        ms = _num(d.get("duration"))
        rt = ms / 1000 if ms is not None else None
        ip = _ip(_first(d, "x_forwarded_for", "downstream_remote_address"))
    else:  # nginx / generic JSON log formats
        method = _first(d, "request_method", "method", "http_method")
        target = _first(d, "request_uri", "uri", "path", "request_path", "url")
        if (not method or not target) and isinstance(req, str):  # "request": "GET /x HTTP/1.1"
            p = req.split(" ")
            if len(p) >= 2:
                method, target = p[0], p[1]
        status = _first(d, "status", "status_code", "statusCode", "response_status")
        size = _first(d, "body_bytes_sent", "bytes_sent", "size", "response_bytes")
        rt = _num(_first(d, "request_time", "duration_s"))
        if rt is None:
            ms = _num(_first(d, "duration_ms", "latency_ms", "response_time_ms"))
            rt = ms / 1000 if ms is not None else None
        ip = _ip(_first(d, "remote_addr", "client_ip", "clientip", "remote_ip", "ip"))
    if not isinstance(method, str) or not isinstance(target, str) or not re.fullmatch(r"[A-Z]{3,10}", method):
        return None
    s = str(status or "")
    if not re.fullmatch(r"\d{3}", s):
        return None
    return method, target, s, int(_num(size) or 0), rt, ip


def parse(line: str):
    """-> (method, route, status_class, bytes, request_time or None, client_ip) or None."""
    line = line.strip()
    if not line:
        return None
    got = None
    if line.startswith("{"):
        try:
            d = json.loads(line)
        except ValueError:
            d = None
        if isinstance(d, dict):
            got = _from_json(d)
    elif line.startswith("["):
        m = ENVOY.match(line)
        if m:
            got = (m.group("method"), m.group("target"), m.group("status"), int(m.group("bytes")),
                   int(m.group("ms")) / 1000, _ip(m.group("xff")))
    if got is None and not line.startswith("{"):
        m = HAPROXY.search(line)
        if m:
            total = m.group("timers").split("/")[-1].lstrip("+")
            rt = int(total) / 1000 if total.isdigit() else None
            got = (m.group("method"), m.group("target"), m.group("status"), int(m.group("bytes")), rt, _ip(m.group("ip")))
    if got is None and not line.startswith("{"):
        m = LINE.search(line)
        if m:
            rt = None
            rest = m.group("rest")
            t = TRAILING_MS.search(rest)
            if t:
                rt = int(t.group(1)) / 1000
            else:
                t = TRAILING_NUMS.search(rest)
                if t:
                    rt = _num(t.group(1))
            c = CLIENT.match(line)
            ip = c.group(1) if c and c.group(1) != "-" else ""
            size = m.group("bytes")
            got = (m.group("method"), m.group("target"), m.group("status"), int(size) if size.isdigit() else 0, rt, ip)
    if got is None:
        return None
    method, target, status, size, rt, ip = got
    method = method if method in METHODS else "OTHER"
    return method, normalize_path(target), status[0] + "xx", size, rt, ip


def parse_line(line: str):
    """-> (method, route, status_class, bytes, request_time or None) or None"""
    p = parse(line)
    return p[:5] if p else None


def client_of(line: str) -> str:
    p = parse(line)
    return p[5] if p else ""


# ---------------------------------------------------------------- clients

TOP_CLIENTS = 20
MAX_IPS_PER_HOUR = 2000  # per app; beyond that new IPs are not tracked for that hour
CLIENT_ROUTES = 5  # APIs reported per top client
ROUTES_PER_IP_HOUR = 8  # APIs remembered per client and hour (the busiest are kept)
ROUTES_AFTER = 5  # a client's APIs are remembered once it made this many requests in the hour (not every scanner's)


def record_client(st: dict, app: str, ip: str, now: float, api: str = "") -> None:
    """Count a request of `ip`; `api` ("GET /users/:id") is remembered for busy clients."""
    hours = st.setdefault("clients", {}).setdefault(app, {})
    h = str(int(now // 3600 * 3600))
    ips = hours.setdefault(h, {})
    c = ips.get(ip)
    if c:
        c[0] += 1
        c[1] = max(c[1], now)
    elif len(ips) < MAX_IPS_PER_HOUR:
        ips[ip] = c = [1, now]
    else:
        return
    if api and c[0] >= ROUTES_AFTER:
        if len(c) < 3:
            c.append({})
        apis = c[2]
        if api in apis or len(apis) < ROUTES_PER_IP_HOUR:
            apis[api] = apis.get(api, 0) + 1
        else:  # full: a new API replaces the least requested one only when that one is rare
            low = min(apis, key=apis.get)
            if apis[low] <= 1:
                del apis[low]
                apis[api] = 1


def emit_clients(st: dict, metrics, now: float) -> None:
    cutoff = now - 86400
    for app, hours in sorted(st.get("clients", {}).items()):
        for h in [h for h in hours if int(h) + 3600 <= cutoff]:
            del hours[h]
        total = {}
        apis = {}
        for ips in hours.values():
            for ip, c in ips.items():
                t = total.setdefault(ip, [0, 0])
                t[0] += c[0]
                t[1] = max(t[1], c[1])
                if len(c) > 2:
                    a = apis.setdefault(ip, {})
                    for k, n in c[2].items():
                        a[k] = a.get(k, 0) + n
        metrics.add("axioryn_http_clients", len(total), "Distinct client IPs in the last 24h per app.", app=app)
        top = sorted(total.items(), key=lambda kv: (-kv[1][0], kv[0]))[:TOP_CLIENTS]
        for ip, (n, last) in top:
            metrics.add("axioryn_http_client_requests", n, "Requests in the last 24h from the top client IPs per app.", app=app, client_ip=ip)
            metrics.add("axioryn_http_client_last_seen_timestamp_seconds", int(last), "Last request from this client IP.", app=app, client_ip=ip)
            for api, k in sorted(apis.get(ip, {}).items(), key=lambda kv: (-kv[1], kv[0]))[:CLIENT_ROUTES]:
                method, _, route = api.partition(" ")
                metrics.add("axioryn_http_client_route_requests", k, "Requests in the last 24h of a top client IP to one API (its busiest few; counted once it is a busy client in that hour).",
                            app=app, client_ip=ip, method=method, route=route)


# ---------------------------------------------------------------- sources

def app_from_file(path: str, default: str = "nginx") -> str:
    name = os.path.basename(path)
    for suffix in (".access.log", "_access.log", "-access.log", "access.log", "_access_log", "-access_log", "access_log", ".log"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
            break
    return name.strip("._-") or default


def proxy_of_image(image: str) -> str | None:
    name = str(image or "").split("@", 1)[0]
    last = name.rsplit("/", 1)[-1]
    last = last.split(":", 1)[0].lower()
    for rx, proxy in PROXY_IMAGES:
        if rx.match(last):
            return proxy
    return None


def docker_proxies(root: str = "") -> list:
    """Running containers whose image is a proxy -> [{"app", "proxy", "kind": "docker", "path"}]."""
    out = []
    for cfg_path in sorted(glob.glob(os.path.join(root or DOCKER_DIR, "*", "config.v2.json"))):
        try:
            with open(cfg_path, encoding="utf-8") as f:
                c = json.load(f)
        except (OSError, ValueError):
            continue
        if not (c.get("State") or {}).get("Running"):
            continue
        proxy = proxy_of_image((c.get("Config") or {}).get("Image", ""))
        if not proxy:
            continue
        d = os.path.dirname(cfg_path)
        cid = os.path.basename(d)
        log = os.path.join(d, cid + "-json.log")
        if os.path.exists(log):
            out.append({"app": c.get("Name", "").lstrip("/") or cid[:12], "proxy": proxy, "kind": "docker", "path": log})
    return out


def journal_units(skip=()) -> list:
    out = []
    for p in JOURNAL_PROXIES:
        if p in skip:
            continue
        if any(os.path.exists(os.path.join(d, p + ".service")) for d in UNIT_DIRS):
            out.append({"app": p, "proxy": p, "kind": "journald", "unit": p + ".service"})
    return out


def discover(cfg: dict, docker_root: str = "") -> list:
    """Every access log source: [{"app", "proxy", "kind": file|docker|journald, "path" | "unit"}]."""
    logs = cfg.get("logs") or []
    if logs:
        return [{"app": l.get("app") or app_from_file(l["path"]), "proxy": "configured", "kind": "file", "path": l["path"]}
                for l in logs]
    out, seen = [], set()
    for proxy, pattern in LOG_GLOBS:
        for p in sorted(glob.glob(pattern)):
            if p in seen or not os.path.isfile(p) or ROTATED.search(p):
                continue
            seen.add(p)
            out.append({"app": app_from_file(p, proxy), "proxy": proxy, "kind": "file", "path": p})
    if cfg.get("docker", True):
        out += docker_proxies(docker_root)
    if cfg.get("journald", True) and os.path.isdir("/run/systemd/system"):
        # HAProxy through rsyslog already lands in /var/log/haproxy.log: do not count it twice
        skip = {"haproxy"} if any(s["proxy"] == "haproxy" and s["kind"] == "file" for s in out) else set()
        out += journal_units(skip)
    return out


def read_journal(units: list, st: dict) -> dict:
    """New journald lines of these units -> {app: [lines]}; the cursor stays in st."""
    if not units:
        return {}
    if not st.get("cursor"):  # first run: start at the end (count from now on)
        r = subprocess.run(["journalctl", "-n", "1", "-o", "json", "--no-pager"],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30, check=False)
        try:
            st["cursor"] = json.loads(r.stdout.decode("utf-8", "replace").strip().splitlines()[-1]).get("__CURSOR")
        except (IndexError, ValueError):
            st["cursor"] = None
        return {}
    app_of = {u["unit"]: u["app"] for u in units}
    cmd = ["journalctl", "-o", "json", "--no-pager", "--after-cursor", st["cursor"],
           "--output-fields=MESSAGE,_SYSTEMD_UNIT"] + ["_SYSTEMD_UNIT=" + u for u in app_of]
    out: dict = {}
    n = 0
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        for raw in p.stdout:
            try:
                e = json.loads(raw)
            except ValueError:
                continue
            st["cursor"] = e.get("__CURSOR", st["cursor"])
            n += 1
            if n > MAX_JOURNAL:
                continue  # keep moving the cursor, stop counting
            msg = e.get("MESSAGE")
            app = app_of.get(e.get("_SYSTEMD_UNIT", ""))
            if isinstance(msg, str) and app:
                out.setdefault(app, []).append(msg)
    finally:
        p.stdout.close()
        p.wait()
    return out


def unwrap_docker(line: str) -> str:
    """A json-file driver line {"log": "...", "stream": ...} -> the container's own line."""
    try:
        d = json.loads(line)
    except ValueError:
        return ""
    return str(d.get("log", "")) if isinstance(d, dict) else ""


def read_sources(sources: list, state: dict) -> dict:
    files = state.setdefault("files", {})
    lines_by_app: dict = {}
    live = set()
    for s in sources:
        if s["kind"] == "journald":
            continue
        path = s["path"]
        live.add(path)
        try:
            lines, _ = read_new(path, files.setdefault(path, {}))
        except OSError:
            continue
        if s["kind"] == "docker":
            lines = [unwrap_docker(l) for l in lines]
        lines_by_app.setdefault(s["app"], []).extend(lines)
    for path in [p for p in files if p not in live]:  # removed containers / files
        del files[path]
    try:
        for app, lines in read_journal([s for s in sources if s["kind"] == "journald"], state.setdefault("journal", {})).items():
            lines_by_app.setdefault(app, []).extend(lines)
    except (OSError, subprocess.SubprocessError):
        pass
    return lines_by_app


# ---------------------------------------------------------------- counting

def process(app: str, lines, st: dict, now: float = 0.0) -> int:
    """Accumulate cumulative counters in st["series"] (they only grow, like Prometheus counters).
    Returns how many lines were requests."""
    series = st.setdefault("series", {})
    routes = st.setdefault("routes", {}).setdefault(app, [])
    now = now or time.time()
    n = 0
    for line in lines:
        p = parse(line)
        if not p:
            continue
        n += 1
        method, route, sclass, size, rt, ip = p
        if route not in routes:
            if len(routes) >= MAX_ROUTES_PER_APP:
                route = "(other)"
            else:
                routes.append(route)
        if ip:
            record_client(st, app, ip, now, "%s %s" % (method, route))
        key = "\t".join((app, method, route))
        s = series.setdefault(key, {"req": {}, "bytes": 0, "dur_sum": 0.0, "dur_count": 0, "buckets": [0] * len(BUCKETS)})
        s["req"][sclass] = s["req"].get(sclass, 0) + 1
        s["bytes"] += size
        if rt is not None:
            s["dur_sum"] += rt
            s["dur_count"] += 1
            for i, b in enumerate(BUCKETS):
                if rt <= b:
                    s["buckets"][i] += 1
    return n


def emit(st: dict, metrics) -> None:
    for key, s in sorted(st.get("series", {}).items()):
        app, method, route = key.split("\t")
        lb = {"app": app, "method": method, "route": route}
        for sclass, n in sorted(s["req"].items()):
            metrics.add("axioryn_http_requests_total", n, "HTTP requests by app, method, normalized route and status class.",
                        "counter", status=sclass, **lb)
        metrics.add("axioryn_http_response_bytes_total", s["bytes"], "Response bytes sent.", "counter", **lb)
        if s["dur_count"]:
            for i, b in enumerate(BUCKETS):
                metrics.add("axioryn_http_request_duration_seconds_bucket", s["buckets"][i],
                            "Request time histogram (from the access log).", "counter", le=repr(b), **lb)
            metrics.add("axioryn_http_request_duration_seconds_bucket", s["dur_count"], "", "counter", le="+Inf", **lb)
            metrics.add("axioryn_http_request_duration_seconds_sum", round(s["dur_sum"], 6), "Total request time.", "counter", **lb)
            metrics.add("axioryn_http_request_duration_seconds_count", s["dur_count"], "Requests with a request time.", "counter", **lb)


def collect(cfg: dict, metrics, state: dict, now=None, lines_by_app=None, sources=None) -> None:
    if sources is None:
        sources = discover(cfg) if lines_by_app is None else []
    if lines_by_app is None:
        lines_by_app = read_sources(sources, state)
    now = now or time.time()
    seen = state.setdefault("requests_seen", {})
    for app, lines in lines_by_app.items():
        if process(app, lines, state, now):
            seen[app] = now
    emit(state, metrics)
    emit_clients(state, metrics, now)
    metrics.add("axioryn_http_access_logs", len(sources), "Access log sources being read (files, proxy containers, journald units).")
    for s in sources:
        metrics.add("axioryn_http_access_source", 1, "An access log source: the proxy it belongs to and where it is read.",
                    app=s["app"], proxy=s["proxy"], source=s["kind"])
        if s["app"] in seen:
            metrics.add("axioryn_http_access_last_request_timestamp_seconds", int(seen[s["app"]]),
                        "Last request counted from this app's access log (none yet: the proxy may not log requests).", app=s["app"])
