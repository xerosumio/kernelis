#!/bin/bash
# Kernelis installer (Axioryn's server monitoring agent, directory farsight/) — run on every server you want to monitor.
#
#   curl -fsSL https://<titan>/install.sh | sudo bash -s -- --token <ingest token>
#
# Re-running it upgrades and keeps the previous settings (token included):
#   curl -fsSL https://<titan>/install.sh | sudo bash
# Servers also upgrade themselves once a day to a newer release signed with the release key
# (farsight/sign-release.sh, README "Automatic updates"); --no-auto-update turns it off.
#
# What it installs (nothing listens on a public port):
#   node_exporter  127.0.0.1:9100   host metrics + textfile collector
#   vmagent        127.0.0.1:8429   scrapes locally, pushes to titan over HTTPS,
#                                   buffers on disk (max 1GB) while titan is unreachable
#   collectors     every 60s        git versions, SSH logins, local backups, API requests,
#                                   error logs of every app, listening ports, suspicious
#                                   processes, changes of security files (python3, stdlib)
#                  every 6h         pending security updates, OS support end, reboot needed;
#                                   once a day: vulnerabilities in app dependencies and
#                                   container images (Trivy client; the database stays on titan)
#   beyla          eBPF             API statistics per app (Linux >= 5.8); all units share
#                                  huluwa-agent.slice (15% of RAM, 256 MB .. 3 GB; a quarter of the CPUs)
# The server's identity (asset_id) is its cloud instance ID, detected from the
# cloud metadata service (AWS, Huawei Cloud, Alibaba Cloud). When none is found
# it is the hostname plus a 4-digit random number, so two machines with the same
# hostname in one organisation stay separate. The number is saved, so a later
# re-run keeps the same id. Project/role come from cloud tags (or from
# --project/--role/... where Axioryn does not read the cloud).
#
# Options:
#   --token TOKEN          ingest token (HULUWA_INGEST_TOKEN in titan/.env)
#   --url URL              titan base URL (filled in automatically when downloaded from titan)
#   --ingest URL           push URL (default <url>/api/v1/write; on titan itself use
#                          http://127.0.0.1:8427/api/v1/write)
#   --asset-id ID          use this id instead of the cloud instance id or the generated one
#   --project NAME         project of this server, for servers whose cloud Axioryn does not read
#   --role ROLE            (on-prem, other clouds). Ignored where gourd reads the cloud tags:
#   --env ENV              the cloud tags win. --project is required for the rest to apply;
#   --name NAME            --name defaults to the host name, --app is comma separated
#   --app APPS
#   --probe ADDR[:PORT]    address titan can reach this server on, for its TCP probe (port 22 by
#                          default). Only for servers outside the clouds Axioryn reads, with --project;
#                          cloud servers are probed at their cloud IPs. --probe "" removes it
#   --scrape JOB=HOST:PORT also scrape a local exporter, e.g. substrate=127.0.0.1:9615 (repeatable)
#   --backup ID,GLOB,EVERY watch local backup files, e.g. pg,/var/backups/pg/*.sql.gz,24h (repeatable)
#   --ssh-allow CIDRS      comma separated "expected" SSH source ranges (office / VPN)
#   --api PORT[=NAME]      turn on API statistics by eBPF (Beyla) for the app listening on PORT,
#                          optionally named NAME (repeatable); --api auto: every public listening port
#                          except 22/53. Off by default: Beyla's eBPF memory grows with the server's
#                          processes and connections and cannot be predicted; API statistics come from
#                          access logs (--http-log) or the load balancer instead
#   --no-api               turn Beyla off again (the default)
#   --http-log APP=PATH    count API requests from this access log (repeatable); then only these.
#                          Default: found by itself - nginx / Apache / Traefik / Caddy / HAProxy log
#                          files, proxy containers in Docker, proxy services in journald
#   --log APP=GLOB         also watch these files for errors (repeatable). Not needed for systemd
#                          services, Docker containers, pm2, or any log file a process keeps open:
#                          those are found automatically
#   --no-logs              do not watch error logs
#   --no-security          no security checks (ports, processes, security files, security updates)
#   --no-trivy             do not scan app dependencies and container images (Trivy); --trivy turns it back on
#   --scan-path DIR        also scan this directory for vulnerable dependencies (repeatable). Git
#                          checkouts, running programs and running containers are found automatically
#   --no-auto-update       no automatic upgrades (default: once a day, at a random time, to a newer
#                          release signed with the release key); --auto-update
#                          turns them back on
#   --uninstall            remove everything this script installed
set -euo pipefail

# Everything runs inside main(): with `curl | bash` the whole script is read
# before anything executes, so a cut-off download cannot run half a script.
main() {
  local HULUWA_URL="__HULUWA_URL__"   # replaced by titan's nginx when served as /install.sh
  case "$HULUWA_URL" in __HULUWA_*) HULUWA_URL="" ;; esac

  local NODE_EXPORTER_VERSION=1.8.2
  local VM_VERSION=v1.102.1
  # Beyla publishes no checksum list: hashes pinned here (sha256 of the release tarballs).
  local BEYLA_VERSION=v3.40.0
  local BEYLA_SHA256_amd64=e950bec811cf46dbb67c99f02e7b9e4c15833b13c030736fda03efcdb0abe65c
  local BEYLA_SHA256_arm64=5aa74b1cf536eadf213e97fa7bb1993cce458195083e5adcdcd267f950f2eb9a
  # Trivy client (app dependency / image vulnerabilities); sha256 from the release's checksum list.
  local TRIVY_VERSION=0.76.2
  local TRIVY_SHA256_amd64=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
  local TRIVY_SHA256_arm64=ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3
  local ROOT=/opt/huluwa ETC=/etc/huluwa VAR=/var/lib/huluwa
  local CONF=$ETC/install.conf
  local COLLECTORS="run.py common.py masking.py bip39_english.txt git_version.py ssh_login.py local_backup.py http_access.py chain_rpc.py app_logs.py host_security.py firewall.py docker_containers.py processes.py vulns.py app_vulns.py detect_asset_id.sh"

  [ "$(id -u)" = 0 ] || die "run as root: ... | sudo bash -s -- --token ..."
  command -v curl >/dev/null || die "curl is required"
  command -v python3 >/dev/null || die "python3 is required (collectors)"
  command -v systemctl >/dev/null || die "systemd is required"

  # ---------------------------------------------------------- settings
  # Previous run's settings are the defaults, so a bare re-run upgrades in place.
  local TOKEN="" URL="" INGEST="" ASSET_ID="" SCRAPE="" BACKUPS="" SSH_ALLOW="" HTTP_LOGS="" API_PORTS="" NO_API="" LOG_FILES="" NO_LOGS="" NO_SECURITY="" NO_TRIVY="" SCAN_PATHS="" NO_AUTO_UPDATE=""
  local PROJECT="" ROLE="" ENV="" NAME="" APPS="" PROBE=""
  # shellcheck disable=SC1090
  [ -f "$CONF" ] && . "$CONF"
  [ -n "$HULUWA_URL" ] && URL=$HULUWA_URL

  local uninstall=0 new_scrape=0 new_backups=0 new_http=0 new_api=0 new_logs=0 new_scan=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --token) TOKEN=${2:?}; shift 2 ;;
      --url) URL=${2%/}; shift 2 ;;
      --ingest) INGEST=${2:?}; shift 2 ;;
      --asset-id) ASSET_ID=${2:?}; shift 2 ;;
      --project|--role|--env|--name|--app)
        [[ "$2" =~ ^[A-Za-z0-9_.,:@\ -]*$ ]] || die "$1: letters, digits and _ . , : @ - only, got '$2'"
        case "$1" in
          --project) PROJECT=$2 ;; --role) ROLE=$2 ;; --env) ENV=$2 ;; --name) NAME=$2 ;; --app) APPS=$2 ;;
        esac
        shift 2 ;;
      --probe)
        [[ "$2" =~ ^((\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+)(:[0-9]{1,5})?)?$ ]] || die "--probe wants HOST or HOST:PORT, got '$2'"
        PROBE=$2; shift 2 ;;
      --scrape)
        [ $new_scrape = 1 ] || { SCRAPE=""; new_scrape=1; }
        [[ "$2" =~ ^[A-Za-z0-9_-]+=[^[:space:]]+:[0-9]+$ ]] || die "--scrape wants JOB=HOST:PORT, got '$2'"
        SCRAPE="$SCRAPE $2"; shift 2 ;;
      --backup)
        [ $new_backups = 1 ] || { BACKUPS=""; new_backups=1; }
        [[ "$2" =~ ^[^,]+,[^,]+,[0-9]+[smhd]$ ]] || die "--backup wants ID,GLOB,EVERY (e.g. 24h), got '$2'"
        BACKUPS="$BACKUPS|$2"; shift 2 ;;
      --ssh-allow) SSH_ALLOW=$2; shift 2 ;;
      --api)
        [ $new_api = 1 ] || { API_PORTS=""; new_api=1; }
        [[ "$2" =~ ^([0-9]{1,5}(=[A-Za-z0-9_.-]+)?|auto)$ ]] || die "--api wants PORT, PORT=NAME or auto, got '$2'"
        API_PORTS="$API_PORTS $2"; NO_API=""; shift 2 ;;
      --no-api) NO_API=1; API_PORTS=""; shift ;;
      --http-log)
        [ $new_http = 1 ] || { HTTP_LOGS=""; new_http=1; }
        [[ "$2" =~ ^[A-Za-z0-9_.-]+=/[^|[:space:]]+$ ]] || die "--http-log wants APP=/path/to/access.log, got '$2'"
        HTTP_LOGS="$HTTP_LOGS|$2"; shift 2 ;;
      --log)
        [ $new_logs = 1 ] || { LOG_FILES=""; new_logs=1; }
        [[ "$2" =~ ^[A-Za-z0-9_.-]+=/[^|[:space:]]+$ ]] || die "--log wants APP=/path/or/glob*.log, got '$2'"
        LOG_FILES="$LOG_FILES|$2"; NO_LOGS=""; shift 2 ;;
      --no-logs) NO_LOGS=1; LOG_FILES=""; shift ;;
      --no-security) NO_SECURITY=1; shift ;;
      --no-trivy) NO_TRIVY=1; shift ;;
      --no-auto-update) NO_AUTO_UPDATE=1; shift ;;
      --auto-update) NO_AUTO_UPDATE=""; shift ;;
      --trivy) NO_TRIVY=""; shift ;;
      --scan-path)
        [ $new_scan = 1 ] || { SCAN_PATHS=""; new_scan=1; }
        [[ "$2" =~ ^/[^|[:space:]]*$ ]] || die "--scan-path wants an absolute directory, got '$2'"
        SCAN_PATHS="$SCAN_PATHS|$2"; shift 2 ;;
      --uninstall) uninstall=1; shift ;;
      -h|--help) sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]:-/dev/null}" 2>/dev/null | sed '$d'; exit 0 ;;
      *) die "unknown option: $1 (see --help)" ;;
    esac
  done

  if [ $uninstall = 1 ]; then
    do_uninstall
    return
  fi

  [ -n "$TOKEN" ] || die "missing --token (HULUWA_INGEST_TOKEN from titan/.env)"
  [ -n "$INGEST" ] || { [ -n "$URL" ] || die "missing --url (titan base URL)"; INGEST="$URL/api/v1/write"; }
  banner

  local arch
  case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die "unsupported CPU: $(uname -m)" ;;
  esac

  local tmp
  tmp=$(mktemp -d)
  # expand now: $tmp is local and gone by the time the EXIT trap runs (set -u)
  trap "rm -rf '$tmp'" EXIT

  # ---------------------------------------------------------- layout
  id huluwa >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin huluwa
  install -d -m 0755 "$ROOT/bin" "$ROOT/farsight" "$VAR" "$VAR/textfile"
  install -d -m 0750 -g huluwa "$ETC"
  install -d -m 0700 "$VAR/state"
  install -d -m 0700 -o huluwa -g huluwa "$VAR/vmagent"

  # ---------------------------------------------------------- collectors
  # From the repo checkout next to this script if there is one, else from titan.
  local src=""
  if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
    src="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/collectors"
    [ -f "$src/run.py" ] || src=""
  fi
  local f
  for f in $COLLECTORS; do
    if [ -n "$src" ]; then
      cp "$src/$f" "$tmp/$f"
    else
      [ -n "$URL" ] || die "no collectors next to this script and no --url to download them from"
      fetch "$URL/farsight/$f" "$tmp/$f"
    fi
    install -m 0755 "$tmp/$f" "$ROOT/farsight/$f"
  done
  # Agent version = hash of the collector files, in this order. The web UI computes the same
  # hash from the files titan serves and flags servers that run something older.
  local AGENT_VERSION
  # shellcheck disable=SC2086
  AGENT_VERSION=$(cd "$ROOT/farsight" && cat $COLLECTORS | sha256sum | cut -c1-12)
  log "agent version $AGENT_VERSION"
  log "collectors installed"

  # ---------------------------------------------------------- identity
  if [ -z "$ASSET_ID" ]; then
    ASSET_ID=$("$ROOT/farsight/detect_asset_id.sh" 2>/dev/null || true)
    if [ -z "$ASSET_ID" ]; then
      # No cloud metadata: hostname plus a 4-digit random number. Written to install.conf
      # below, so a later re-run keeps this id even if the hostname changes.
      ASSET_ID=$(hostname -s 2>/dev/null || hostname 2>/dev/null || true)
      ASSET_ID=$(printf '%s' "$ASSET_ID" | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9._-' '-' | sed 's/^-*//; s/-*$//; s/-\{2,\}/-/g')
      [ -n "$ASSET_ID" ] || die "no cloud instance id and no hostname; pass --asset-id"
      local suffix
      suffix=$(od -An -N2 -tu2 /dev/urandom 2>/dev/null | tr -d '[:space:]')
      case "$suffix" in
        ''|*[!0-9]*) suffix=$RANDOM ;;
      esac
      suffix=$(printf '%04d' $((10#$suffix % 10000)))
      ASSET_ID="${ASSET_ID}-${suffix}"
      log "no cloud instance id; using the hostname plus a random number as asset_id ($ASSET_ID)"
    fi
  fi
  log "asset_id = $ASSET_ID"

  # ---------------------------------------------------------- binaries
  if ! "$ROOT/bin/node_exporter" --version 2>&1 | grep -q "version $NODE_EXPORTER_VERSION "; then
    local ne="node_exporter-$NODE_EXPORTER_VERSION.linux-$arch"
    local base="https://github.com/prometheus/node_exporter/releases/download/v$NODE_EXPORTER_VERSION"
    fetch "$base/$ne.tar.gz" "$tmp/$ne.tar.gz"
    verify "$tmp/$ne.tar.gz" "$base/sha256sums.txt" "$ne.tar.gz"
    tar -xzf "$tmp/$ne.tar.gz" -C "$tmp" "$ne/node_exporter"
    install -m 0755 "$tmp/$ne/node_exporter" "$ROOT/bin/node_exporter"
    log "node_exporter $NODE_EXPORTER_VERSION installed"
  fi
  if ! "$ROOT/bin/vmagent" -version 2>&1 | grep -q -- "-$VM_VERSION-"; then
    local vm="vmutils-linux-$arch-$VM_VERSION.tar.gz"
    local base="https://github.com/VictoriaMetrics/VictoriaMetrics/releases/download/$VM_VERSION"
    fetch "$base/$vm" "$tmp/$vm"
    verify "$tmp/$vm" "$base/${vm%.tar.gz}_checksums.txt" "$vm"
    tar -xzf "$tmp/$vm" -C "$tmp" vmagent-prod
    install -m 0755 "$tmp/vmagent-prod" "$ROOT/bin/vmagent"
    log "vmagent $VM_VERSION installed"
  fi

  # Beyla: API statistics by eBPF (any language, HTTPS included), needs Linux >= 5.8. Only when asked
  # for (--api): its eBPF memory grows with the processes and connections it watches, cannot be
  # predicted, and near its limit it re-reads its files over and over (high iowait). A server that
  # got it automatically before loses it on its next update; --api auto brings it back.
  local api="" api_auto="" api_named="" p
  if [ -z "$API_PORTS" ]; then
    [ -f /etc/systemd/system/huluwa-beyla.service ] && log "API statistics by eBPF (Beyla) is now off unless asked for: removing it (turn it on with --api auto or --api PORT)"
  elif [ -z "$NO_API" ]; then
    local kmaj kmin
    IFS=. read -r kmaj kmin _ <<<"$(uname -r)"
    kmin=${kmin%%[!0-9]*}
    if [ "$kmaj" -gt 5 ] || { [ "$kmaj" -eq 5 ] && [ "${kmin:-0}" -ge 8 ]; }; then
      for p in $API_PORTS; do
        if [ "$p" = auto ]; then api_auto="$api_auto $(detect_app_ports)"
        elif [[ "$p" == *=* ]]; then api_named="$api_named $p"; else api_auto="$api_auto $p"; fi
      done
      local mem_mb
      mem_mb=$(awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo 2>/dev/null || echo 0)
      [ "${mem_mb:-0}" -lt 4096 ] && log "warning: Beyla on a server with ${mem_mb} MB of memory: it may not fit in its share (300 MB) and then keeps reading the disk"
      if [ -n "${api_auto// /}${api_named// /}" ]; then
        api=1
      else
        log "API statistics: no app listening on a public port; Beyla skipped (use --api PORT)"
      fi
    else
      log "API statistics: kernel $(uname -r) is older than 5.8; skipped"
    fi
  fi
  if [ -n "$api" ] && [ "$(cat "$ROOT/bin/.beyla-version" 2>/dev/null)" != "$BEYLA_VERSION" ]; then
    local by="beyla-linux-$arch-$BEYLA_VERSION.tar.gz" want
    fetch "https://github.com/grafana/beyla/releases/download/$BEYLA_VERSION/$by" "$tmp/$by"
    want="BEYLA_SHA256_$arch"
    [ "$(sha256sum "$tmp/$by" | awk '{print $1}')" = "${!want}" ] || die "checksum mismatch for $by"
    tar -xzf "$tmp/$by" -C "$tmp" beyla
    install -m 0755 "$tmp/beyla" "$ROOT/bin/beyla"
    echo "$BEYLA_VERSION" >"$ROOT/bin/.beyla-version"
    log "beyla $BEYLA_VERSION installed"
  fi

  # Trivy client: analyses this server's apps and images; titan's trivy server has the database.
  local trivy=""
  [ -z "$NO_SECURITY" ] && [ -z "$NO_TRIVY" ] && trivy=1
  if [ -n "$trivy" ] && [ "$(cat "$ROOT/bin/.trivy-version" 2>/dev/null)" != "$TRIVY_VERSION" ]; then
    local tarch tt want
    case "$arch" in amd64) tarch=64bit ;; arm64) tarch=ARM64 ;; esac
    tt="trivy_${TRIVY_VERSION}_Linux-$tarch.tar.gz"
    fetch "https://github.com/aquasecurity/trivy/releases/download/v$TRIVY_VERSION/$tt" "$tmp/$tt"
    want="TRIVY_SHA256_$arch"
    [ "$(sha256sum "$tmp/$tt" | awk '{print $1}')" = "${!want}" ] || die "checksum mismatch for $tt"
    tar -xzf "$tmp/$tt" -C "$tmp" trivy
    install -m 0755 "$tmp/trivy" "$ROOT/bin/trivy"
    echo "$TRIVY_VERSION" >"$ROOT/bin/.trivy-version"
    log "trivy $TRIVY_VERSION installed"
  fi
  if [ -n "$trivy" ]; then
    install -d -m 0700 "$VAR/trivy-cache"
  else
    rm -rf "$ROOT/bin/trivy" "$ROOT/bin/.trivy-version" "$VAR/trivy-cache"
  fi

  # ---------------------------------------------------------- config
  umask 027
  printf '%s' "$TOKEN" >"$ETC/ingest-token"
  chown huluwa:huluwa "$ETC/ingest-token"
  chmod 0600 "$ETC/ingest-token"

  {
    echo "# Written by the Kernelis installer (install.sh). Local targets only."
    echo "global:"
    echo "  scrape_interval: 30s"
    echo "scrape_configs:"
    echo "  - job_name: node"
    echo "    static_configs:"
    echo "      - targets: [\"127.0.0.1:9100\"]"
    local t
    if [ -n "$api" ]; then
      echo "  - job_name: beyla"
      echo "    static_configs:"
      echo "      - targets: [\"127.0.0.1:9400\"]"
    fi
    for t in $SCRAPE; do
      echo "  - job_name: ${t%%=*}"
      echo "    static_configs:"
      echo "      - targets: [\"${t#*=}\"]"
    done
  } >"$ETC/vmagent.yml"
  chgrp huluwa "$ETC/vmagent.yml"
  chmod 0640 "$ETC/vmagent.yml"

  python3 - "$VAR" "$SSH_ALLOW" "$BACKUPS" "$HTTP_LOGS" "$LOG_FILES" "$NO_LOGS" "$INGEST" "$ETC" "$ASSET_ID" "$AGENT_VERSION" "$PROJECT" "$ROLE" "$ENV" "$NAME" "$APPS" "$PROBE" "$NO_SECURITY" "$trivy" "$SCAN_PATHS" "$ROOT" >"$ETC/farsight.json" <<'PY'
import json, re, sys
var, allow, backups, http_logs, log_files, no_logs, ingest, etc, asset_id, agent_version = sys.argv[1:11]
project, role, env, name, apps, probe, no_security, trivy, scan_paths, root = sys.argv[11:21]
logs = [dict(zip(("app", "path"), x.split("=", 1))) for x in filter(None, http_logs.split("|"))]
local = []
for item in filter(None, backups.split("|")):
    bid, path, every = item.split(",", 2)
    local.append({"id": bid, "path": path, "every": every})
print(json.dumps({
    "agent_version": agent_version,
    # self-reported inventory (servers outside the clouds gourd reads); cloud tags win
    "asset": {"project": project, "role": role, "env": env, "name": name, "app": apps, "probe": probe},
    "textfile_dir": var + "/textfile",
    "state_dir": var + "/state",
    "git": {"enabled": True, "from_processes": True,
            "scan_roots": ["/opt", "/srv", "/home", "/var/www", "/root"],
            "scan_depth": 4, "repos": [], "exclude": []},
    "ssh": {"enabled": True, "trust_private": True,
            "allow_cidrs": [c.strip() for c in allow.split(",") if c.strip()]},
    "local_backup": {"enabled": bool(local), "backups": local},
    "http": {"enabled": True, "logs": logs},
    "chain": {"enabled": True, "urls": ["http://127.0.0.1:9944", "http://127.0.0.1:9933"]},
    # error samples go to titan's VictoriaLogs, same gateway and token as the metrics
    "logs": {"enabled": not no_logs,
             "files": [dict(zip(("app", "path"), x.split("=", 1))) for x in filter(None, log_files.split("|"))],
             "ship_url": re.sub(r"/api/v1/write$", "/insert/jsonline", ingest),
             "token_file": etc + "/ingest-token", "asset_id": asset_id,
             # system logs (journald warning and worse, auth) for the web UI's log search
             "system": True},
    # listening ports, suspicious processes, security files (every minute); security updates
    # (vulns: every 6 hours, huluwa-vulns.timer)
    "security": {"enabled": not no_security},
    # Docker containers: state, health, restarts, CPU / memory (read-only Docker API; nothing without Docker)
    "docker": {"enabled": True},
    # top processes by CPU / memory / disk (from /proc), and the agent's own services
    "processes": {"enabled": True},
    # app dependencies and container images, once a day (huluwa-vulns.timer). The database is on
    # titan (trivy server behind the same gateway and token as the metrics).
    "trivy": {"enabled": bool(trivy), "binary": root + "/bin/trivy",
              "server": re.sub(r"/api/v1/write$", "/trivy", ingest),
              "token_file": etc + "/ingest-token", "cache_dir": var + "/trivy-cache",
              "git_state": var + "/state/git_version.json",
              "ship_url": re.sub(r"/api/v1/write$", "/insert/jsonline", ingest), "asset_id": asset_id,
              "paths": [p for p in scan_paths.split("|") if p]},
}, indent=2))
PY
  chmod 0640 "$ETC/farsight.json"

  # Settings for the next run (root only).
  {
    printf 'TOKEN=%q\nURL=%q\nINGEST=%q\nASSET_ID=%q\n' "$TOKEN" "$URL" "$INGEST" "$ASSET_ID"
    printf 'SCRAPE=%q\nBACKUPS=%q\nSSH_ALLOW=%q\nHTTP_LOGS=%q\nAPI_PORTS=%q\nNO_API=%q\n' "$SCRAPE" "$BACKUPS" "$SSH_ALLOW" "$HTTP_LOGS" "$API_PORTS" "$NO_API"
    printf 'LOG_FILES=%q\nNO_LOGS=%q\nNO_SECURITY=%q\nNO_TRIVY=%q\nSCAN_PATHS=%q\nNO_AUTO_UPDATE=%q\n' "$LOG_FILES" "$NO_LOGS" "$NO_SECURITY" "$NO_TRIVY" "$SCAN_PATHS" "$NO_AUTO_UPDATE"
    printf 'PROJECT=%q\nROLE=%q\nENV=%q\nNAME=%q\nAPPS=%q\nPROBE=%q\n' "$PROJECT" "$ROLE" "$ENV" "$NAME" "$APPS" "$PROBE"
  } >"$CONF"
  chmod 0600 "$CONF"
  umask 022

  # ---------------------------------------------------------- systemd
  # One cgroup envelope for every agent unit: limits scale with this host (re-run install after RAM changes).
  # Memory: 15% of RAM (256 MB .. 3 GB) for all units together; Beyla up to half of it (300 MB .. 1.5 GB).
  # Its eBPF maps count against it but not in its RSS: on a busy 16 GB host 400 MB was too little
  # (killed by its own limit at ~140 MB RSS, three times, then given up). CPU: a quarter of the machine (25% per core).
  local mem_mb agent_mem_mb agent_mem_high_mb beyla_mem_mb cpus agent_cpu
  mem_mb=$(awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo 2>/dev/null || echo 1024)
  agent_mem_mb=$(( mem_mb * 15 / 100 ))
  [ "$agent_mem_mb" -lt 256 ] && agent_mem_mb=256
  [ "$agent_mem_mb" -gt 3072 ] && agent_mem_mb=3072
  agent_mem_high_mb=$(( agent_mem_mb * 85 / 100 ))
  beyla_mem_mb=$(( agent_mem_mb / 2 ))
  [ "$beyla_mem_mb" -gt 1536 ] && beyla_mem_mb=1536
  [ "$beyla_mem_mb" -lt 300 ] && beyla_mem_mb=300
  [ "$beyla_mem_mb" -gt "$agent_mem_mb" ] && beyla_mem_mb=$agent_mem_mb # tiny hosts: never above the whole envelope
  [ -n "$api" ] || beyla_mem_mb=0 # no Beyla: the scans may use the whole envelope
  # the scans (Trivy): what Beyla leaves of the envelope, at least half of it; near the limit Go's
  # garbage collector works harder (GOMEMLIMIT) and the kernel slows it (MemoryHigh) before a kill
  local scan_mem_mb scan_mem_high_mb scan_go_mb scan_cpu
  scan_mem_mb=$(( agent_mem_mb - beyla_mem_mb ))
  [ "$scan_mem_mb" -lt $(( agent_mem_mb / 2 )) ] && scan_mem_mb=$(( agent_mem_mb / 2 ))
  scan_mem_high_mb=$(( scan_mem_mb * 85 / 100 ))
  scan_go_mb=$(( scan_mem_mb * 70 / 100 ))
  cpus=$(nproc 2>/dev/null || echo 1)
  agent_cpu=$(( cpus * 25 ))
  scan_cpu=$agent_cpu # at most one CPU, and never more than the envelope
  [ "$scan_cpu" -gt 100 ] && scan_cpu=100
  # the always-on units get their own ceilings too, so one of them misbehaving (a log flood, a
  # titan outage, a host with thousands of containers) slows only itself:
  #   collectors (python, every minute) and vmagent: a quarter of the envelope each (at least 192 / 256 MB)
  #   node_exporter: 200 MB; update: 512 MB; none above the envelope; CPU at most half a core each
  local col_mem_mb vma_mem_mb nx_mem_mb upd_mem_mb half_cpu
  col_mem_mb=$(( agent_mem_mb / 4 )); [ "$col_mem_mb" -lt 192 ] && col_mem_mb=192
  vma_mem_mb=$(( agent_mem_mb / 4 )); [ "$vma_mem_mb" -lt 256 ] && vma_mem_mb=256
  nx_mem_mb=200; upd_mem_mb=512
  for v in col_mem_mb vma_mem_mb nx_mem_mb upd_mem_mb; do
    [ "${!v}" -gt "$agent_mem_mb" ] && printf -v "$v" '%s' "$agent_mem_mb"
  done
  half_cpu=$agent_cpu; [ "$half_cpu" -gt 50 ] && half_cpu=50

  cat >/etc/systemd/system/huluwa-agent.slice <<EOF
[Unit]
Description=Kernelis agents (shared CPU and memory ceiling on this host)
Documentation=man:systemd.resource-control(5)
Before=slices.target

[Slice]
# ~15% of RAM for all monitoring units together (${agent_mem_mb}M here); under pressure scans slow or retry
MemoryMax=${agent_mem_mb}M
MemoryHigh=${agent_mem_high_mb}M
# a quarter of the ${cpus} CPU(s)
CPUQuota=${agent_cpu}%
EOF

  cat >/etc/systemd/system/node_exporter.service <<EOF
[Unit]
Description=node_exporter (Kernelis)
After=network-online.target

[Service]
Slice=huluwa-agent.slice
User=nobody
ExecStart=$ROOT/bin/node_exporter --web.listen-address=127.0.0.1:9100 --collector.textfile.directory=$VAR/textfile
Restart=always
RestartSec=5
MemoryMax=${nx_mem_mb}M
Environment=GOMEMLIMIT=$(( nx_mem_mb * 70 / 100 ))MiB
CPUQuota=20%
Nice=10

[Install]
WantedBy=multi-user.target
EOF

  cat >/etc/systemd/system/huluwa-vmagent.service <<EOF
[Unit]
Description=vmagent (Kernelis): scrape locally, push to titan
After=network-online.target
Wants=network-online.target

[Service]
Slice=huluwa-agent.slice
User=huluwa
Group=huluwa
SyslogIdentifier=kernelis-vmagent
ExecStart=$ROOT/bin/huluwa-vmagent-buffer run $ROOT/bin/vmagent \\
  -httpListenAddr=127.0.0.1:8429 \\
  -promscrape.config=$ETC/vmagent.yml \\
  -remoteWrite.url=$INGEST \\
  -remoteWrite.bearerTokenFile=$ETC/ingest-token \\
  -remoteWrite.label=asset_id=$ASSET_ID \\
  -remoteWrite.tmpDataPath=$VAR/vmagent \\
  -remoteWrite.rateLimit=2000000
Restart=always
RestartSec=5
# ${vma_mem_mb}M; Go keeps itself under 70%. The buffer while titan is unreachable (~1 GB on disk with
# 22 GB free, otherwise in memory: huluwa-vmagent-buffer) is written slowly and sent back at most
# 2 MB/s after an outage, not as fast as the network allows
MemoryMax=${vma_mem_mb}M
Environment=GOMEMLIMIT=$(( vma_mem_mb * 70 / 100 ))MiB
CPUQuota=${half_cpu}%
Nice=10
IOWeight=10
IOWriteBandwidthMax=/ 10M

[Install]
WantedBy=multi-user.target
EOF

  # where vmagent buffers while titan is unreachable: decided when vmagent starts and re-checked every
  # 10 minutes (huluwa-vmagent-buffer.timer); written to a new file and renamed like huluwa-update
  cat >"$ROOT/bin/huluwa-vmagent-buffer.new" <<'VMB'
#!/bin/bash
# Where vmagent buffers metrics while titan is unreachable.
# vmagent keeps its disk buffer in ~512 MiB chunk files: a smaller -remoteWrite.maxDiskUsagePerURL
# is rounded up to one chunk, and during an outage it holds up to about two (~1 GB). So it buffers
# on disk only while ~1 GB is at most 5% of the disk's free space, i.e. 22 GB free (the buffer
# itself counts as free, so it does not switch itself off as it fills). Below that, in memory only
# (within vmagent's MemoryMax; what does not fit is dropped). Under 1 GB free, what is already on
# disk is deleted as well: the server's own work comes first.
#   huluwa-vmagent-buffer run VMAGENT ARGS...  decide, then start vmagent (huluwa-vmagent.service)
#   huluwa-vmagent-buffer check                restart vmagent when the decision changed (the timer)
set -u
BUF=/var/lib/huluwa/vmagent
QUEUE=$BUF/persistent-queue
MODE=$BUF/.buffer-mode
CHUNK=536871040   # vmagent's chunk file, (32 MiB + 8) * 16 bytes: also its smallest disk buffer
DISK_MB=22000     # 5% of this is about two chunks
LOW_MB=1000
log() { echo "huluwa-vmagent-buffer: $*" >&2; }

decide() {  # disk | memory | wipe
  local free_mb buf_mb
  free_mb=$(df -Pm "$BUF" 2>/dev/null | awk 'NR == 2 {print $4}')
  buf_mb=$(du -sm "$QUEUE" 2>/dev/null | awk '{print $1}')
  buf_mb=${buf_mb:-0}
  case "$free_mb" in ''|*[!0-9]*) echo memory; return ;; esac
  if [ $(( free_mb + buf_mb )) -ge $DISK_MB ]; then echo disk
  elif [ "$free_mb" -lt $LOW_MB ] && [ "$buf_mb" -gt 64 ]; then echo wipe
  else echo memory
  fi
}

case "${1:-}" in
  run)
    shift
    m=$(decide)
    if [ "$m" = wipe ]; then
      log "less than $LOW_MB MB free: deleting the $(du -sh "$QUEUE" 2>/dev/null | cut -f1) of metrics waiting for titan"
      rm -rf "$QUEUE"
      m=memory
    fi
    echo "$m" >"$MODE"
    if [ "$m" = disk ]; then
      log "buffer while titan is unreachable: on disk, up to ~1 GB"
      exec "$@" -remoteWrite.maxDiskUsagePerURL=$CHUNK
    fi
    log "buffer while titan is unreachable: in memory only (less than $(( DISK_MB / 1000 )) GB free, so ~1 GB on disk would be over 5% of it)"
    exec "$@" -remoteWrite.disableOnDiskQueue=true
    ;;
  check)
    m=$(decide)
    if [ "$m" != wipe ] && [ "$m" = "$(cat "$MODE" 2>/dev/null)" ]; then exit 0; fi
    systemctl is-active --quiet huluwa-vmagent.service || exit 0
    log "free disk space changed (buffer: $(cat "$MODE" 2>/dev/null) -> $m): restarting vmagent"
    systemctl restart huluwa-vmagent.service
    ;;
  *) echo "usage: huluwa-vmagent-buffer run VMAGENT ARGS... | check" >&2; exit 2 ;;
esac
VMB
  chmod 0755 "$ROOT/bin/huluwa-vmagent-buffer.new"
  mv -f "$ROOT/bin/huluwa-vmagent-buffer.new" "$ROOT/bin/huluwa-vmagent-buffer"

  cat >/etc/systemd/system/huluwa-vmagent-buffer.service <<EOF
[Unit]
Description=Kernelis: buffer vmagent's metrics on disk or in memory, by the free disk space

[Service]
Slice=huluwa-agent.slice
Type=oneshot
ExecStart=$ROOT/bin/huluwa-vmagent-buffer check
EOF
  cat >/etc/systemd/system/huluwa-vmagent-buffer.timer <<EOF
[Unit]
Description=Every 10 minutes: move vmagent's buffer between disk and memory as free disk space changes

[Timer]
OnBootSec=10min
OnUnitActiveSec=10min

[Install]
WantedBy=timers.target
EOF

  cat >/etc/systemd/system/huluwa-collectors.service <<EOF
[Unit]
Description=Kernelis collectors (git version, ssh logins, local backups, API requests, error logs, security)

[Service]
Slice=huluwa-agent.slice
Type=oneshot
# root: needs /proc/*/cwd of other users, auth logs, other users' git checkouts
ExecStart=/usr/bin/python3 $ROOT/farsight/run.py -c $ETC/farsight.json
# a log flood or a host with many processes: slower, not the host (a run that cannot finish in
# 2 minutes is stopped; the next one continues where the logs left off)
MemoryMax=${col_mem_mb}M
MemoryHigh=$(( col_mem_mb * 85 / 100 ))M
CPUQuota=${half_cpu}%
Nice=10
IOSchedulingClass=idle
IOWeight=10
IOReadBandwidthMax=/ 20M
TimeoutStartSec=120
EOF

  cat >/etc/systemd/system/huluwa-collectors.timer <<EOF
[Unit]
Description=Run Kernelis collectors every minute

[Timer]
OnBootSec=30s
OnUnitActiveSec=60s
AccuracySec=5s

[Install]
WantedBy=timers.target
EOF

  cat >/etc/systemd/system/huluwa-vulns.service <<EOF
[Unit]
Description=Kernelis security checks (security updates, OS support, reboot; app / image vulnerabilities)

[Service]
Slice=huluwa-agent.slice
Type=oneshot
ExecStart=/usr/bin/python3 $ROOT/farsight/run.py -c $ETC/farsight.json --only vulns --only app_vulns
# fixed resources; at the limits the scan gets slower, not the host (a target that cannot finish
# shows "scan failed" and is tried again on the next run)
#   memory: ${scan_mem_mb}M (slowed from ${scan_mem_high_mb}M; Go keeps itself under ${scan_go_mb}M)
MemoryMax=${scan_mem_mb}M
MemoryHigh=${scan_mem_high_mb}M
Environment=GOMEMLIMIT=${scan_go_mb}MiB
#   CPU: ${scan_cpu}% at most, and last in line (apps first, then the other agent units)
CPUQuota=${scan_cpu}%
CPUWeight=10
Nice=19
#   disk: lowest priority, at most 20 MB/s each way (images read through Docker are read by dockerd;
#   they come only as fast as the scan takes them)
IOSchedulingClass=idle
IOWeight=10
IOReadBandwidthMax=/ 20M
IOWriteBandwidthMax=/ 20M
# Trivy may scan for up to 40 minutes per run (the rest waits for the next run)
TimeoutStartSec=3600
EOF

  cat >/etc/systemd/system/huluwa-vulns.timer <<EOF
[Unit]
Description=Check pending security updates every 6 hours

[Timer]
OnBootSec=10min
OnUnitActiveSec=6h
RandomizedDelaySec=30min

[Install]
WantedBy=timers.target
EOF

  if [ -n "$api" ]; then
    {
      echo "# Written by the Kernelis installer (install.sh). Re-run install.sh to change (--api PORT[=NAME] / --no-api)."
      echo "log_level: warn"
      echo "discovery:"
      echo "  instrument:"
      local ports
      ports=$(echo $api_auto | tr ' ' ',')
      [ -z "$ports" ] || printf '    - open_ports: "%s"\n' "$ports"
      for p in $api_named; do
        printf '    - open_ports: "%s"\n      name: "%s"\n' "${p%%=*}" "${p#*=}"
      done
      echo "routes:"
      echo "  unmatched: low-cardinality   # ids in paths become *"
      echo "prometheus_export:"
      echo "  port: 9400                   # reachable from this host only (systemd IPAddressDeny)"
    } >"$ETC/beyla.yml"
    chmod 0640 "$ETC/beyla.yml"
    cat >/etc/systemd/system/huluwa-beyla.service <<EOF
[Unit]
Description=Beyla eBPF API statistics (Kernelis)
After=network-online.target
# a Beyla that keeps dying is given up after 3 tries in an hour instead of starting again and
# again; huluwa-beyla-retry.timer tries it once more every 30 minutes (it recovers by itself
# once the cause is gone). Alert: host.agent_service_failed (given up, or > 2 restarts in an hour)
StartLimitIntervalSec=3600
StartLimitBurst=3

[Service]
Slice=huluwa-agent.slice
ExecStart=$ROOT/bin/beyla -config $ETC/beyla.yml
Restart=on-failure
RestartSec=60
# within the agent slice: Beyla alone up to half of it (300 MB .. 1.5 GB). Before the limit Go
# frees memory harder (GOMEMLIMIT, 70%) and the kernel slows it (MemoryHigh, 85%); its eBPF maps
# count too but neither can shrink those
MemoryMax=${beyla_mem_mb}M
MemoryHigh=$(( beyla_mem_mb * 85 / 100 ))M
Environment=GOMEMLIMIT=$(( beyla_mem_mb * 70 / 100 ))MiB
CPUQuota=25%
Nice=10
# near its memory limit Beyla re-reads its files from disk over and over: keep that from
# starving the disk (sshd, the apps) - lowest disk priority and at most 5 MB/s of reads
IOWeight=10
IOSchedulingClass=idle
IOReadBandwidthMax=/ 5M
# its metrics port must not be reachable from outside
IPAddressDeny=any
IPAddressAllow=localhost

[Install]
WantedBy=multi-user.target
EOF
    # a given-up Beyla (failed) is started again every 30 minutes; a stopped one (by hand) is left alone
    cat >/etc/systemd/system/huluwa-beyla-retry.service <<EOF
[Unit]
Description=Start a given-up Beyla again (Kernelis)

[Service]
Slice=huluwa-agent.slice
Type=oneshot
ExecStart=/bin/sh -c 'if systemctl is-failed --quiet huluwa-beyla.service; then echo "Beyla was given up: starting it again"; systemctl reset-failed huluwa-beyla.service; systemctl start --no-block huluwa-beyla.service; fi'
EOF
    cat >/etc/systemd/system/huluwa-beyla-retry.timer <<EOF
[Unit]
Description=Every 30 minutes: start a given-up Beyla again

[Timer]
OnBootSec=30min
OnUnitActiveSec=30min

[Install]
WantedBy=timers.target
EOF
  elif [ -f /etc/systemd/system/huluwa-beyla.service ]; then
    systemctl disable --now huluwa-beyla.service huluwa-beyla-retry.timer 2>/dev/null || true
    rm -f /etc/systemd/system/huluwa-beyla.service /etc/systemd/system/huluwa-beyla-retry.service /etc/systemd/system/huluwa-beyla-retry.timer "$ETC/beyla.yml"
    rm -f "$ROOT/bin/beyla" "$ROOT/bin/.beyla-version"
  fi

  # ---------------------------------------------------------- automatic updates
  # Once a day (random time per server) kernelis-update fetches the signed release list from titan.
  # Only a release signed with the release key (kept by whoever releases, never on titan) is
  # installed, and only files whose sha256 is in that list; so a compromised titan cannot run code
  # on the servers. --no-auto-update turns it off, --auto-update back on.
  # The release key is stored here on a manual run (a person is there); automatic runs never change it.
  if [ -z "${HULUWA_AUTO_UPDATE:-}" ]; then
    if [ -n "$src" ] && [ -f "$src/release.pub" ]; then
      install -m 0644 "$src/release.pub" "$ETC/release.pub"
    elif [ -z "$src" ] && curl -fsS --retry 2 --connect-timeout 10 -o "$tmp/release.pub" "$URL/farsight/release.pub" 2>/dev/null \
         && grep -q '^huluwa-release namespaces="huluwa-agent" ssh-ed25519 ' "$tmp/release.pub"; then
      install -m 0644 "$tmp/release.pub" "$ETC/release.pub"
    fi
  fi
  # written to a new file and renamed: this very script may be running it right now
  cat >"$ROOT/bin/kernelis-update.new" <<'UPD'
#!/bin/bash
# Upgrade to the agent release the platform serves, if it is signed with the release key
# (kernelis-update.timer, once a day).
#   kernelis-update            check, upgrade if needed
#   kernelis-update --stamp    only record the release the platform serves now (install.sh calls this)
set -euo pipefail
ETC=/etc/huluwa VAR=/var/lib/huluwa
NS=huluwa-agent ID=huluwa-release
log() { echo "kernelis-update: $*" >&2; }
URL=""
# shellcheck disable=SC1091
. "$ETC/install.conf"
log "checking for a signed release"
[ -n "$URL" ] || { log "no platform URL in $ETC/install.conf (installed from a checkout?): nothing to do"; exit 0; }
[ -s "$ETC/release.pub" ] || { log "no release key ($ETC/release.pub): automatic updates need a signed release; re-run install.sh by hand once one is published"; exit 0; }
case "$(ssh-keygen -Y verify 2>&1 || true)" in
  *"nknown option"*|*"llegal option"*) log "ssh-keygen here cannot verify signatures (OpenSSH 8.1+ needed): no automatic updates"; exit 1 ;;
esac
exec 9>"$VAR/state/update.lock"
flock -n 9 || { log "another update is running"; exit 0; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
get() { curl -fsS --retry 3 --connect-timeout 10 --max-time 120 -o "$2" "$1"; }
get "$URL/farsight/release.txt" "$tmp/release.txt"
get "$URL/farsight/release.txt.sig" "$tmp/release.txt.sig"
if ! ssh-keygen -Y verify -f "$ETC/release.pub" -I "$ID" -n "$NS" -s "$tmp/release.txt.sig" <"$tmp/release.txt" >/dev/null 2>&1; then
  log "WARNING: the release titan serves is not signed with the release key; not installing it"
  exit 1
fi
[ "$(head -n 1 "$tmp/release.txt")" = "huluwa-agent-release 1" ] || { log "unknown release format"; exit 1; }
want=$(sha256sum <"$tmp/release.txt" | cut -c1-16)
if [ "${1:-}" = "--stamp" ]; then
  echo "$want" >"$VAR/state/update-stamp"
  exit 0
fi
[ "$want" = "$(cat "$VAR/state/update-stamp" 2>/dev/null || true)" ] && { log "already on the signed release"; exit 0; }
# every listed file, checked against its signed sha256; the installer runs from these copies
mkdir "$tmp/collectors"
while read -r sum name; do
  case "$name" in
    install.sh) dest=$tmp/install.sh ;;
    */*|.*|"") log "bad file name in release.txt: $name"; exit 1 ;;
    *) dest=$tmp/collectors/$name ;;
  esac
  get "$URL/farsight/$name" "$dest"
  [ "$(sha256sum <"$dest" | cut -c1-64)" = "$sum" ] || { log "WARNING: $name from titan does not match the signed release; not installing"; exit 1; }
done < <(tail -n +2 "$tmp/release.txt")
[ -s "$tmp/install.sh" ] || { log "release.txt lists no install.sh"; exit 1; }
log "new signed release ($want), upgrading"
if HULUWA_AUTO_UPDATE=1 bash "$tmp/install.sh" --url "$URL"; then
  echo "$want" >"$VAR/state/update-stamp"
  log "upgraded"
else
  log "install.sh failed (exit $?); trying again at the next run"
  exit 1
fi
UPD
  chmod 0755 "$ROOT/bin/kernelis-update.new"
  mv -f "$ROOT/bin/kernelis-update.new" "$ROOT/bin/kernelis-update"
  rm -f "$ROOT/bin/huluwa-update"
  install -d /usr/local/bin
  ln -sfn "$ROOT/bin/kernelis-update" /usr/local/bin/kernelis-update

  cat >/etc/systemd/system/kernelis-update.service <<EOF
[Unit]
Description=Kernelis: upgrade when the platform serves a newer signed agent release
After=network-online.target
Wants=network-online.target

[Service]
Slice=huluwa-agent.slice
Type=oneshot
ExecStart=$ROOT/bin/kernelis-update
# downloads and unpacks the new release: slowly, in the background
MemoryMax=${upd_mem_mb}M
CPUQuota=${half_cpu}%
Nice=10
IOSchedulingClass=idle
IOWeight=10
IOWriteBandwidthMax=/ 20M
TimeoutStartSec=1800
EOF

  cat >/etc/systemd/system/kernelis-update.timer <<EOF
[Unit]
Description=Check once a day for a newer Kernelis release

[Timer]
# 18:00-22:00 UTC = 02:00-06:00 in Malaysia (UTC+8), whatever time zone the server is set to
OnCalendar=*-*-* 18:00:00 UTC
RandomizedDelaySec=4h
Persistent=true

[Install]
WantedBy=timers.target
EOF

  # Older installs called this service huluwa-update. Remove it so the two do not both run.
  systemctl disable --now huluwa-update.timer huluwa-update.service 2>/dev/null || true
  rm -f /etc/systemd/system/huluwa-update.service /etc/systemd/system/huluwa-update.timer
  systemctl daemon-reload
  log "agent limits (huluwa-agent.slice): memory ${agent_mem_mb}M of ${mem_mb}M, CPU ${agent_cpu}% (${cpus} CPUs); scans ${scan_mem_mb}M, collectors ${col_mem_mb}M, vmagent ${vma_mem_mb}M"
  systemctl enable --quiet node_exporter.service huluwa-vmagent.service huluwa-collectors.timer huluwa-vmagent-buffer.timer
  systemctl restart node_exporter.service huluwa-vmagent.service
  systemctl start huluwa-collectors.timer huluwa-vmagent-buffer.timer
  if [ -z "$NO_SECURITY" ]; then
    systemctl enable --quiet huluwa-vulns.timer
    systemctl start huluwa-vulns.timer
    systemctl start --no-block huluwa-vulns.service   # first check now, in the background
  else
    systemctl disable --now huluwa-vulns.timer 2>/dev/null || true
  fi
  if [ -z "$NO_AUTO_UPDATE" ]; then
    systemctl enable --quiet kernelis-update.timer
    systemctl start kernelis-update.timer
  else
    systemctl disable --now kernelis-update.timer 2>/dev/null || true
  fi
  if [ -n "$api" ]; then
    systemctl enable --quiet huluwa-beyla.service
    systemctl reset-failed huluwa-beyla.service 2>/dev/null || true # a re-install retries a Beyla that was given up
    systemctl restart huluwa-beyla.service || log "warning: Beyla did not start (journalctl -u huluwa-beyla)"
    systemctl enable --quiet huluwa-beyla-retry.timer
    systemctl start huluwa-beyla-retry.timer
    log "API statistics (eBPF): ports $(echo $api_auto $api_named)"
  fi
  /usr/bin/python3 "$ROOT/farsight/run.py" -c "$ETC/farsight.json" || log "warning: first collector run failed (see above)"

  # ---------------------------------------------------------- check
  log "waiting for the first push to $INGEST ..."
  local i ok=""
  for i in $(seq 1 12); do
    sleep 5
    if curl -s http://127.0.0.1:8429/metrics | grep -Eq '^vmagent_remotewrite_requests_total\{.*status_code="2[0-9X][0-9X]".*\} [1-9]'; then
      ok=1; break
    fi
  done
  if [ -n "$ok" ]; then
    log "ok: $ASSET_ID is reporting to titan"
    # remember what titan serves now, so the daily check does not re-install the same agent
    if [ -z "$NO_AUTO_UPDATE" ] && [ -z "${HULUWA_AUTO_UPDATE:-}" ] && [ -z "$src" ]; then
      "$ROOT/bin/kernelis-update" --stamp || log "warning: could not record the agent version for automatic updates"
    fi
    if [ -n "$NO_AUTO_UPDATE" ]; then :
    elif [ -s "$ETC/release.pub" ]; then log "automatic updates: on, signed releases only (once a day). To check now: sudo kernelis-update"
    else log "automatic updates: waiting for a release key (titan serves no farsight/release.pub yet); re-run this once a signed release is published"
    fi
  else
    log "warning: no successful push yet. Check: sudo journalctl -t kernelis-vmagent -n 50"
    log "  (401 = wrong token; timeout = titan's port 443 not open to this server)"
    exit 2
  fi
}

do_uninstall() {
  systemctl disable --now node_exporter.service huluwa-vmagent.service huluwa-vmagent-buffer.timer huluwa-collectors.timer huluwa-vulns.timer huluwa-beyla.service huluwa-beyla-retry.timer kernelis-update.timer huluwa-update.timer 2>/dev/null || true
  rm -f /etc/systemd/system/node_exporter.service /etc/systemd/system/huluwa-vmagent.service /etc/systemd/system/huluwa-beyla.service \
        /etc/systemd/system/huluwa-beyla-retry.service /etc/systemd/system/huluwa-beyla-retry.timer \
        /etc/systemd/system/huluwa-collectors.service /etc/systemd/system/huluwa-collectors.timer \
        /etc/systemd/system/huluwa-vulns.service /etc/systemd/system/huluwa-vulns.timer \
        /etc/systemd/system/kernelis-update.service /etc/systemd/system/kernelis-update.timer \
        /etc/systemd/system/huluwa-update.service /etc/systemd/system/huluwa-update.timer \
        /etc/systemd/system/huluwa-vmagent-buffer.service /etc/systemd/system/huluwa-vmagent-buffer.timer \
        /etc/systemd/system/huluwa-agent.slice
  systemctl daemon-reload
  rm -f /usr/local/bin/kernelis-update
  rm -rf /opt/huluwa /etc/huluwa /var/lib/huluwa
  userdel huluwa 2>/dev/null || true
  log "uninstalled"
}

# Ports apps listen on for the outside world (not loopback; not ssh, dns or our own agents).
detect_app_ports() {
  ss -Hltn 2>/dev/null | awk '{print $4}' \
    | grep -vE '^(127\.|\[::1\]|\[::ffff:127\.)' \
    | sed -E 's/.*:([0-9]+)$/\1/' \
    | grep -vxE '22|53|9100|8429|9400' | sort -un | tr '\n' ' '
}

fetch() {
  curl -fsSL --retry 3 --connect-timeout 10 -o "$2" "$1" || die "download failed: $1"
}

# verify FILE CHECKSUMS_URL NAME: sha256 against the release's checksum list.
verify() {
  local sums
  if ! sums=$(curl -fsSL --retry 3 --connect-timeout 10 "$2" 2>/dev/null); then
    log "warning: no checksum list at $2; skipping verification of $3"
    return
  fi
  local want
  want=$(printf '%s\n' "$sums" | awk -v n="$3" '$2 == n || $2 == "*"n { print $1; exit }')
  [ -n "$want" ] || { log "warning: $3 not in checksum list; skipping verification"; return; }
  [ "$(sha256sum "$1" | awk '{print $1}')" = "$want" ] || die "checksum mismatch for $3"
}

banner() {
  local on="" off=""
  if [ -t 2 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != dumb ]; then
    on=$'\033[1;38;5;148m' off=$'\033[0m'
  fi
  {
    printf '%s' "$on"
    cat <<'EOF'

                  ####
                ##
              ##
########################   ##  ##                             ###   ##
####    ##  ######  ####   ## ##                               ##
##  ##  ##  ######  ####   ####    ####  ## ### #####   ####   ##  ###   #####
####    ################   ###    ##  ## ###    ##  ## ##  ##  ##   ##  ##
########################   ####   ###### ##     ##  ## ######  ##   ##   ####
    ####    ####    ####   ## ##  ##     ##     ##  ## ##      ##   ##      ##
    ####    ####    ####   ##  ##  ##### ##     ##  ##  ##### #### #### #####

EOF
    printf '%s' "$off"
    printf '   Kernelis · server monitoring agent for Axioryn\n\n'
  } >&2
}

log() { echo "kernelis: $*" >&2; }
die() { log "error: $*"; exit 1; }

main "$@"
