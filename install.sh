#!/bin/bash
# Kernelis installer: Axioryn's server agent (source: github.com/xerosumio/kernelis). Run it on every
# server you want to monitor.
#
#   curl -fsSL https://<platform>/install.sh | sudo bash -s -- --token <ingest token>
#
# Look first, change nothing (no root needed, no token):
#   curl -fsSL https://<platform>/install.sh | bash -s -- --plan           what it would install, where, which
#                                                                         ports / endpoints / limits, + preflight
#   curl -fsSL https://<platform>/install.sh | bash -s -- --preview-data   run the collectors once into a temp
#                                                                         directory, print what would be sent
# Re-running it upgrades and keeps the previous settings (token included):
#   curl -fsSL https://<platform>/install.sh | sudo bash
# Servers also upgrade themselves once a day to a newer release signed with the release key
# (sign-release.sh; the key's fingerprint is pinned below); --no-auto-update turns it off.
# Remove it again: curl -fsSL https://<platform>/install.sh | sudo bash -s -- --uninstall
#
# What it installs (nothing listens on a public port; the ports are not the usual 9100 / 8429, so a
# node_exporter, Prometheus or vmagent of your own keeps working and is never stopped, changed or removed):
#   node_exporter  127.0.0.1:19100  host metrics + textfile collector       kernelis-node-exporter.service
#   vmagent        127.0.0.1:18429  scrapes locally, pushes to the platform  kernelis-vmagent.service
#                                   over HTTPS, buffers on disk (max 1GB)    (+ kernelis-vmagent-buffer.timer)
#                                   while the platform is unreachable
#   collectors     every 60s        git versions, SSH logins, local backups, kernelis-collectors.timer
#                                   API requests, error logs of every app, listening ports, suspicious
#                                   processes, changes of security files (python3, stdlib)
#                  every 6h         pending security updates, OS support end, kernelis-vulns.timer
#                                   reboot needed; once a day: vulnerabilities in app dependencies and
#                                   container images (Trivy client; the database stays on the platform)
#   beyla          eBPF, --api only API statistics per app (Linux >= 5.8),   kernelis-beyla.service
#                                   metrics on 127.0.0.1:19400
#   updates        once a day       signed releases only                    kernelis-update.timer
#   all units share kernelis.slice (15% of RAM, 256 MB .. 3 GB; a quarter of the CPUs)
# Files: /opt/kernelis (programs), /etc/kernelis (settings, token, manifest), /var/lib/kernelis (state and
# buffer), system user "kernelis", commands kernelis-update and kernelis-preview in /usr/local/bin.
# Servers installed under the agent's earlier name are moved to these directories and this user on
# upgrade (token, buffer and state kept; see the legacy-names block below).
#
# What it collects (--profile recommended, the default; every switch is kept on re-runs):
#   always         host metrics (node_exporter), installed packages and pending security updates, top
#                  processes, git versions of deployed code, listening ports and other security checks
#   --no-logs      error logs of the apps and system log lines (journald warning and worse, auth)
#   --no-ssh       SSH logins (successes, failures, new sources, sudo); also no auth lines in the system log
#   --no-containers  Docker containers (state, health, restarts, CPU / memory), container logs, proxy
#                  containers' access logs and container image scans
#   --no-http      API request statistics from proxy access logs (nginx, Apache, Traefik, Caddy, HAProxy ...)
#   --no-trivy     vulnerabilities in app dependencies and container images (Trivy)
#   --profile minimal   all five off at once: host metrics, packages and security updates (plus the
#                  always-on checks above). --profile recommended turns them all back on; options given
#                  with --profile apply on top of it (e.g. --profile minimal --ssh)
#
# The server's identity (asset_id) is its cloud instance ID, detected from the
# cloud metadata service (AWS, Huawei Cloud, Alibaba Cloud). When none is found
# it is the hostname plus a 4-digit random number, so two machines with the same
# hostname in one organisation stay separate. The number is saved, so a later
# re-run keeps the same id. Project/role come from cloud tags (or from
# --project/--role/... where Axioryn does not read the cloud).
#
# Options:
#   --token TOKEN          ingest token (the platform's Settings, agent tokens)
#   --url URL              platform base URL (filled in automatically when downloaded from the platform)
#   --ingest URL           push URL (default <url>/api/v1/write; on a self-hosted platform host itself use
#                          http://127.0.0.1:8427/api/v1/write)
#   --asset-id ID          use this id instead of the cloud instance id or the generated one
#   --project NAME         project of this server, for servers whose cloud Axioryn does not read
#   --role ROLE            (on-prem, other clouds). Ignored where the platform reads the cloud tags:
#   --env ENV              the cloud tags win. --project is required for the rest to apply;
#   --name NAME            --name defaults to the host name, --app is comma separated
#   --app APPS
#   --probe ADDR[:PORT]    address the platform can reach this server on, for its TCP probe (port 22 by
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
#   --profile P            minimal or recommended (the default): sets the switches below at once; the
#                          switches given with it apply on top
#   --no-logs              do not watch error logs (and send no log lines); --logs (or --log) turns it back on
#   --no-ssh               no SSH login collection (and no auth / sshd / sudo lines); --ssh turns it back on
#   --no-containers        no Docker / container collection (containers, their logs, proxy containers'
#                          access logs, image scans); --containers turns it back on
#   --no-http              no API statistics from proxy access logs; --http (or --http-log) turns it back on
#   --no-security          no security checks (ports, processes, security files, security updates)
#   --no-trivy             do not scan app dependencies and container images (Trivy); --trivy turns it back on
#   --scan-path DIR        also scan this directory for vulnerable dependencies (repeatable). Git
#                          checkouts, running programs and running containers are found automatically
#   --no-auto-update       no automatic upgrades (default: once a day, at a random time, to a newer
#                          release signed with the release key); --auto-update
#                          turns them back on
#   --plan                 print the installation plan and the preflight checks, then exit; changes nothing
#   --preview-data         run the collectors once (with the options given) into a temporary directory and
#                          print what would be sent: metric names with sample values, masked log lines.
#                          Sends nothing, installs nothing. As root it sees what the agent sees; without
#                          root it says which checks it could not do. --full: every series, not a few
#   --require-signed       stop (changing nothing) unless the collectors downloaded from the platform are
#                          exactly the release signed with the pinned release key (checked anyway; by
#                          default a mismatch is only a warning)
#   --uninstall            remove what this script installed (only that) and list what was kept
set -euo pipefail

# Units of this version, and the names earlier versions used (removed on upgrade, only if they are
# ours: see unit_is_ours). Timers first, so nothing is started again while the services stop.
UNITS="kernelis-update.timer kernelis-vulns.timer kernelis-collectors.timer kernelis-vmagent-buffer.timer kernelis-beyla-retry.timer \
kernelis-update.service kernelis-vulns.service kernelis-collectors.service kernelis-vmagent-buffer.service kernelis-beyla-retry.service \
kernelis-beyla.service kernelis-vmagent.service kernelis-node-exporter.service kernelis.slice"
UNIT_DIR=/etc/systemd/system
# Where it lives (main's ROOT, ETC, VAR) and who runs vmagent.
ROOT_DIR=/opt/kernelis ETC_DIR=/etc/kernelis VAR_DIR=/var/lib/kernelis USER_NAME=kernelis
# Signed releases: the list of file hashes (served as <platform>/farsight/$RELEASE_LIST), its first line,
# and the identity and namespace of its signature (sign-release.sh).
RELEASE_LIST=kernelis-release.txt RELEASE_HEADER="kernelis-agent-release 1" RELEASE_ID=kernelis-release RELEASE_NS=kernelis-agent

# BEGIN legacy-names ===============================================================================
# Installs made under the agent's earlier name: its directories, user, units, the variable its
# updaters set when they run this script, the prefix of its metrics files, the Description= of its
# oldest units. This block is the only place they are written (publish-oss.sh refuses them anywhere
# else); the code that uses them reads LEGACY_*. Such an install is moved to the directories above
# (layout_decision, migrate_layout, switch_user; kernelis-update removes the links left behind).
# The releases those updaters fetch are signed by sign-release.sh under the old names too.
# Delete this block and every LEGACY_* use once no server reports an agent version older than the
# release that added it and none reports axioryn_agent_legacy_layout (an install that could not be moved).
LEGACY="hu""luwa"
LEGACY_ROOT=/opt/$LEGACY LEGACY_ETC=/etc/$LEGACY LEGACY_VAR=/var/lib/$LEGACY LEGACY_USER=$LEGACY
LEGACY_UNITS="$LEGACY-update.timer $LEGACY-vulns.timer $LEGACY-collectors.timer $LEGACY-vmagent-buffer.timer $LEGACY-beyla-retry.timer \
$LEGACY-update.service $LEGACY-vulns.service $LEGACY-collectors.service $LEGACY-vmagent-buffer.service $LEGACY-beyla-retry.service \
$LEGACY-beyla.service $LEGACY-vmagent.service node_exporter.service $LEGACY-agent.slice"
LEGACY_BIN="$LEGACY-vmagent-buffer $LEGACY-update"
LEGACY_DESC="$LEGACY farsight"
LEGACY_AUTO_UPDATE=${LEGACY^^}_AUTO_UPDATE
LEGACY_PROM=${LEGACY}_
# END legacy-names =================================================================================

# Everything runs inside main(): with `curl | bash` the whole script is read
# before anything executes, so a cut-off download cannot run half a script.
main() {
  local PLATFORM_URL="__KERNELIS_URL__"   # replaced by the platform's web server when served as /install.sh
  case "$PLATFORM_URL" in __KERNELIS_*) PLATFORM_URL="" ;; esac

  # Fingerprint of the release key (collectors/release.pub; `ssh-keygen -lf`, see README "Verify").
  # A key that comes from the network is trusted only if it has this fingerprint; kernelis-update
  # checks it too before every upgrade. sign-release.sh --init rewrites this line.
  local RELEASE_KEY_FP="SHA256:On9HNSBJyP4n4JWH7c8mjP4BFP7rumi910CfPH+8pCw"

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
  # Local ports, loopback only. Not 9100 / 8429 / 9400: those are where people run their own exporters.
  local NODE_EXPORTER_PORT=19100 VMAGENT_PORT=18429 BEYLA_PORT=19400

  # Where it lives. An install made under the agent's earlier name is moved here on this run
  # (LAYOUT=migrate; until then its files are where CUR_ROOT / CUR_ETC point and owned by FILE_USER),
  # or, where moving it is not safe, used where it is (LAYOUT=keep ..., LEGACY_LAYOUT=1).
  local ROOT=$ROOT_DIR ETC=$ETC_DIR VAR=$VAR_DIR AGENT_USER=$USER_NAME FILE_USER=$USER_NAME LEGACY_LAYOUT="" LAYOUT
  LAYOUT=$(layout_decision)
  local CUR_ROOT=$ROOT CUR_ETC=$ETC
  case "$LAYOUT" in
    migrate) CUR_ROOT=$LEGACY_ROOT CUR_ETC=$LEGACY_ETC ;;
    keep*) ROOT=$LEGACY_ROOT ETC=$LEGACY_ETC VAR=$LEGACY_VAR AGENT_USER=$LEGACY_USER LEGACY_LAYOUT=1
           CUR_ROOT=$ROOT CUR_ETC=$ETC ;;
  esac
  # who owns the files now: the earlier user until switch_user (also after a move that stopped half-way)
  [ "$(stat -c %U "$CUR_ETC/ingest-token" 2>/dev/null)" = "$LEGACY_USER" ] && FILE_USER=$LEGACY_USER
  [ -z "$LEGACY_LAYOUT" ] || FILE_USER=$AGENT_USER
  local CONF=$ETC/install.conf
  local COLLECTORS="run.py common.py masking.py bip39_english.txt git_version.py ssh_login.py local_backup.py http_access.py chain_rpc.py app_logs.py host_security.py firewall.py docker_containers.py processes.py vulns.py app_vulns.py detect_asset_id.sh"
  # set by kernelis-update when it runs this script (LEGACY_AUTO_UPDATE: by the updaters of earlier versions)
  local AUTO="${KERNELIS_AUTO_UPDATE:-${!LEGACY_AUTO_UPDATE:-}}"

  # ---------------------------------------------------------- settings
  # Previous run's settings are the defaults, so a bare re-run upgrades in place.
  local TOKEN="" URL="" INGEST="" ASSET_ID="" SCRAPE="" BACKUPS="" SSH_ALLOW="" HTTP_LOGS="" API_PORTS="" NO_API="" LOG_FILES="" NO_LOGS="" NO_SECURITY="" NO_TRIVY="" SCAN_PATHS="" NO_AUTO_UPDATE=""
  local NO_SSH="" NO_CONTAINERS="" NO_HTTP="" PROFILE=""
  local PROJECT="" ROLE="" ENV="" NAME="" APPS="" PROBE=""
  local conf_read=""
  # shellcheck disable=SC1090
  [ -r "$CUR_ETC/install.conf" ] && . "$CUR_ETC/install.conf" && conf_read=1
  [ -n "$PLATFORM_URL" ] && URL=$PLATFORM_URL

  # --profile first: it sets the collection switches at once, the options given with it apply on top
  local a prev=""
  for a in "$@"; do
    if [ "$prev" = --profile ]; then
      case "$a" in
        minimal) PROFILE=minimal NO_LOGS=1 NO_SSH=1 NO_CONTAINERS=1 NO_HTTP=1 NO_TRIVY=1 ;;
        recommended) PROFILE=recommended NO_LOGS="" NO_SSH="" NO_CONTAINERS="" NO_HTTP="" NO_TRIVY="" ;;
        *) die "--profile wants minimal or recommended, got '$a'" ;;
      esac
    fi
    prev=$a
  done

  local mode=install full="" require_signed="" new_scrape=0 new_backups=0 new_http=0 new_api=0 new_logs=0 new_scan=0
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
        HTTP_LOGS="$HTTP_LOGS|$2"; NO_HTTP=""; shift 2 ;;
      --log)
        [ $new_logs = 1 ] || { LOG_FILES=""; new_logs=1; }
        [[ "$2" =~ ^[A-Za-z0-9_.-]+=/[^|[:space:]]+$ ]] || die "--log wants APP=/path/or/glob*.log, got '$2'"
        LOG_FILES="$LOG_FILES|$2"; NO_LOGS=""; shift 2 ;;
      --no-logs) NO_LOGS=1; LOG_FILES=""; shift ;;
      --logs) NO_LOGS=""; shift ;;
      --no-security) NO_SECURITY=1; shift ;;
      --no-trivy) NO_TRIVY=1; shift ;;
      --no-ssh) NO_SSH=1; shift ;;
      --ssh) NO_SSH=""; shift ;;
      --no-containers) NO_CONTAINERS=1; shift ;;
      --containers) NO_CONTAINERS=""; shift ;;
      --no-http) NO_HTTP=1; shift ;;
      --http) NO_HTTP=""; shift ;;
      --profile) : "${2:?}"; shift 2 ;;  # applied above
      --no-auto-update) NO_AUTO_UPDATE=1; shift ;;
      --auto-update) NO_AUTO_UPDATE=""; shift ;;
      --trivy) NO_TRIVY=""; shift ;;
      --scan-path)
        [ $new_scan = 1 ] || { SCAN_PATHS=""; new_scan=1; }
        [[ "$2" =~ ^/[^|[:space:]]*$ ]] || die "--scan-path wants an absolute directory, got '$2'"
        SCAN_PATHS="$SCAN_PATHS|$2"; shift 2 ;;
      --plan) mode=plan; shift ;;
      --preview-data) mode=preview; shift ;;
      --full) full=1; shift ;;
      --require-signed) require_signed=1; shift ;;
      --uninstall) mode=uninstall; shift ;;
      -h|--help) sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]:-/dev/null}" 2>/dev/null | sed '$d'; exit 0 ;;
      *) die "unknown option: $1 (see --help)" ;;
    esac
  done
  [ -n "$INGEST" ] || { [ -n "$URL" ] && INGEST="$URL/api/v1/write"; } || true

  # Collectors: from the checkout next to this script if there is one, else from the platform.
  local src=""
  if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
    src="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/collectors"
    [ -f "$src/run.py" ] || src=""
  fi

  local trivy=""
  [ -z "$NO_SECURITY" ] && [ -z "$NO_TRIVY" ] && trivy=1
  local want_api=""
  [ -n "${API_PORTS// /}" ] && [ -z "$NO_API" ] && want_api=1

  # resource ceilings for this host (see "systemd" below)
  local mem_mb agent_mem_mb agent_mem_high_mb beyla_mem_mb cpus agent_cpu scan_mem_mb scan_mem_high_mb scan_go_mb scan_cpu
  local col_mem_mb vma_mem_mb nx_mem_mb upd_mem_mb half_cpu
  limits "$want_api"

  case "$mode" in
    uninstall)
      [ "$(id -u)" = 0 ] || die "run as root: ... | sudo bash -s -- --uninstall"
      do_uninstall
      return ;;
    plan)
      show_plan
      preflight || log "the install would stop at the checks marked FAIL; nothing was changed"
      return 0 ;;
    preview)
      preview_data
      return ;;
  esac

  [ "$(id -u)" = 0 ] || die "run as root: ... | sudo bash -s -- --token ...  (--plan and --preview-data work without root)"
  [ -n "$TOKEN" ] || die "missing --token (the ingest token from the platform)"
  [ -n "$INGEST" ] || die "missing --url (the platform's base URL)"
  banner
  preflight || die "stopped before changing anything: fix the checks marked FAIL above (--plan shows them again)"

  local arch
  case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
  esac

  local tmp
  tmp=$(mktemp -d)
  # expand now: $tmp is local and gone by the time the EXIT trap runs (set -u)
  trap "rm -rf '$tmp'" EXIT

  # The collectors, before anything is changed: from the checkout next to this script, or from the
  # platform, checked against the signed release ($RELEASE_LIST: sha256 of every file, signed with the
  # pinned release key). --require-signed: stop unless they are exactly the signed release.
  local f
  get_collectors "$tmp"
  if [ -z "$src" ] && [ -z "$AUTO" ]; then
    if signed_release "$tmp"; then log "collectors: the signed release ($RELEASE_KEY_FP)"
    elif [ -n "$require_signed" ]; then die "--require-signed: the collectors from $URL are not the signed release; nothing was changed"
    else log "warning: could not check the collectors against a signed release (see above); --require-signed makes this an error"
    fi
  fi

  # What this run creates outside its own directories, for --uninstall ($ETC/manifest).
  local MANIFEST="" REMOVED="" KEPT=""

  # ---------------------------------------------------------- earlier name: move the install here
  # Renamed in place (same filesystem: token, vmagent's buffer, collector state and settings stay as
  # they are), a link left at each old path for the updater of the earlier version that may be running
  # this script (it writes its stamp there when this returns); kernelis-update removes the links on its
  # next run. Files stay with the old user until switch_user, right before the units restart.
  # Anything that fails puts everything back and the install goes on in the old directories.
  case "$LAYOUT" in
    migrate)
      if migrate_layout; then
        log "moved $LEGACY_ROOT, $LEGACY_ETC, $LEGACY_VAR to $ROOT, $ETC, $VAR (links at the old paths until the next update check)"
        CUR_ROOT=$ROOT CUR_ETC=$ETC
      else
        log "warning: could not move the install from $LEGACY_ROOT: it stays there"
        LAYOUT="keep (moving failed)" ROOT=$LEGACY_ROOT ETC=$LEGACY_ETC VAR=$LEGACY_VAR AGENT_USER=$LEGACY_USER FILE_USER=$LEGACY_USER LEGACY_LAYOUT=1
        CUR_ROOT=$ROOT CUR_ETC=$ETC CONF=$LEGACY_ETC/install.conf
      fi ;;
    keep*) log "keeps its directories $ROOT, $ETC, $VAR and user $AGENT_USER: ${LAYOUT#keep }" ;;
  esac

  # ---------------------------------------------------------- layout
  if ! id "$AGENT_USER" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "$AGENT_USER"
    track user "$AGENT_USER"
  fi
  [ -n "$LEGACY_LAYOUT" ] && track user "$AGENT_USER" # created by an earlier version of this script
  install -d -m 0755 "$ROOT/bin" "$ROOT/farsight" "$VAR" "$VAR/textfile"
  install -d -m 0750 -g "$FILE_USER" "$ETC"
  install -d -m 0700 "$VAR/state"
  install -d -m 0700 -o "$FILE_USER" -g "$FILE_USER" "$VAR/vmagent"
  track dir "$ROOT"; track dir "$ETC"; track dir "$VAR"

  # ---------------------------------------------------------- collectors
  for f in $COLLECTORS; do
    install -m 0755 "$tmp/$f" "$ROOT/farsight/$f"
  done
  # Agent version = hash of the collector files, in this order. The web UI computes the same
  # hash from the files the platform serves and flags servers that run something older.
  local AGENT_VERSION
  # shellcheck disable=SC2086
  AGENT_VERSION=$(cd "$ROOT/farsight" && cat $COLLECTORS | sha256sum | cut -c1-12)
  log "agent version $AGENT_VERSION"
  log "collectors installed"
  # the earlier collectors' metrics files: node_exporter would send both (again after the first run, below)
  rm -f "$VAR/textfile/$LEGACY_PROM"*.prom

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
    { [ -f "$UNIT_DIR/kernelis-beyla.service" ] || [ -f "$UNIT_DIR/$LEGACY-beyla.service" ]; } \
      && log "API statistics by eBPF (Beyla) is now off unless asked for: removing it (turn it on with --api auto or --api PORT)"
  elif [ -z "$NO_API" ]; then
    local kmaj kmin
    IFS=. read -r kmaj kmin _ <<<"$(uname -r)"
    kmin=${kmin%%[!0-9]*}
    if [ "$kmaj" -gt 5 ] || { [ "$kmaj" -eq 5 ] && [ "${kmin:-0}" -ge 8 ]; }; then
      for p in $API_PORTS; do
        if [ "$p" = auto ]; then api_auto="$api_auto $(detect_app_ports)"
        elif [[ "$p" == *=* ]]; then api_named="$api_named $p"; else api_auto="$api_auto $p"; fi
      done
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
  limits "$api"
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

  # Trivy client: analyses this server's apps and images; the platform's trivy server has the database.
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
  chown "$FILE_USER:$FILE_USER" "$ETC/ingest-token"
  chmod 0600 "$ETC/ingest-token"

  {
    echo "# Written by the Kernelis installer (install.sh). Local targets only."
    echo "global:"
    echo "  scrape_interval: 30s"
    echo "scrape_configs:"
    echo "  - job_name: node"
    echo "    static_configs:"
    echo "      - targets: [\"127.0.0.1:$NODE_EXPORTER_PORT\"]"
    local t
    if [ -n "$api" ]; then
      echo "  - job_name: beyla"
      echo "    static_configs:"
      echo "      - targets: [\"127.0.0.1:$BEYLA_PORT\"]"
    fi
    for t in $SCRAPE; do
      echo "  - job_name: ${t%%=*}"
      echo "    static_configs:"
      echo "      - targets: [\"${t#*=}\"]"
    done
  } >"$ETC/vmagent.yml"
  chgrp "$FILE_USER" "$ETC/vmagent.yml"
  chmod 0640 "$ETC/vmagent.yml"

  farsight_json "$VAR" "$ETC" "$ASSET_ID" "$AGENT_VERSION" "$trivy" "$LEGACY_LAYOUT" >"$ETC/farsight.json"
  chmod 0640 "$ETC/farsight.json"

  # Settings for the next run (root only).
  {
    printf 'TOKEN=%q\nURL=%q\nINGEST=%q\nASSET_ID=%q\n' "$TOKEN" "$URL" "$INGEST" "$ASSET_ID"
    printf 'SCRAPE=%q\nBACKUPS=%q\nSSH_ALLOW=%q\nHTTP_LOGS=%q\nAPI_PORTS=%q\nNO_API=%q\n' "$SCRAPE" "$BACKUPS" "$SSH_ALLOW" "$HTTP_LOGS" "$API_PORTS" "$NO_API"
    printf 'LOG_FILES=%q\nNO_LOGS=%q\nNO_SECURITY=%q\nNO_TRIVY=%q\nSCAN_PATHS=%q\nNO_AUTO_UPDATE=%q\n' "$LOG_FILES" "$NO_LOGS" "$NO_SECURITY" "$NO_TRIVY" "$SCAN_PATHS" "$NO_AUTO_UPDATE"
    printf 'PROFILE=%q\nNO_SSH=%q\nNO_CONTAINERS=%q\nNO_HTTP=%q\n' "$PROFILE" "$NO_SSH" "$NO_CONTAINERS" "$NO_HTTP"
    printf 'PROJECT=%q\nROLE=%q\nENV=%q\nNAME=%q\nAPPS=%q\nPROBE=%q\n' "$PROJECT" "$ROLE" "$ENV" "$NAME" "$APPS" "$PROBE"
  } >"$CONF"
  chmod 0600 "$CONF"
  umask 022

  # ---------------------------------------------------------- systemd
  # A moved install (this run, or one that stopped half-way): files of the earlier user go to the
  # agent's user now, right before the units restart with it.
  if [ -z "$LEGACY_LAYOUT" ] && id "$LEGACY_USER" >/dev/null 2>&1; then
    FILE_USER=$LEGACY_USER
    switch_user
  fi
  FILE_USER=$AGENT_USER

  # One cgroup envelope for every agent unit (kernelis.slice): limits scale with this host (re-run
  # install after RAM changes); see limits() for the numbers.
  write_unit kernelis.slice <<EOF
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

  write_unit kernelis-node-exporter.service <<EOF
[Unit]
Description=node_exporter (Kernelis)
After=network-online.target

[Service]
Slice=kernelis.slice
User=nobody
ExecStart=$ROOT/bin/node_exporter --web.listen-address=127.0.0.1:$NODE_EXPORTER_PORT --collector.textfile.directory=$VAR/textfile
Restart=always
RestartSec=5
MemoryMax=${nx_mem_mb}M
Environment=GOMEMLIMIT=$(( nx_mem_mb * 70 / 100 ))MiB
CPUQuota=20%
Nice=10

[Install]
WantedBy=multi-user.target
EOF

  write_unit kernelis-vmagent.service <<EOF
[Unit]
Description=vmagent (Kernelis): scrape locally, push to the platform
After=network-online.target
Wants=network-online.target

[Service]
Slice=kernelis.slice
User=$AGENT_USER
Group=$AGENT_USER
SyslogIdentifier=kernelis-vmagent
ExecStart=$ROOT/bin/kernelis-vmagent-buffer run $ROOT/bin/vmagent \\
  -httpListenAddr=127.0.0.1:$VMAGENT_PORT \\
  -promscrape.config=$ETC/vmagent.yml \\
  -remoteWrite.url=$INGEST \\
  -remoteWrite.bearerTokenFile=$ETC/ingest-token \\
  -remoteWrite.label=asset_id=$ASSET_ID \\
  -remoteWrite.tmpDataPath=$VAR/vmagent \\
  -remoteWrite.rateLimit=2000000
Restart=always
RestartSec=5
# ${vma_mem_mb}M; Go keeps itself under 70%. The buffer while the platform is unreachable (~1 GB on disk
# with 22 GB free, otherwise in memory: kernelis-vmagent-buffer) is written slowly and sent back at most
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

  # where vmagent buffers while the platform is unreachable: decided when vmagent starts and re-checked
  # every 10 minutes (kernelis-vmagent-buffer.timer); written to a new file and renamed like kernelis-update
  cat >"$ROOT/bin/kernelis-vmagent-buffer.new" <<'VMB'
#!/bin/bash
# Where vmagent buffers metrics while the platform is unreachable.
# vmagent keeps its disk buffer in ~512 MiB chunk files: a smaller -remoteWrite.maxDiskUsagePerURL
# is rounded up to one chunk, and during an outage it holds up to about two (~1 GB). So it buffers
# on disk only while ~1 GB is at most 5% of the disk's free space, i.e. 22 GB free (the buffer
# itself counts as free, so it does not switch itself off as it fills). Below that, in memory only
# (within vmagent's MemoryMax; what does not fit is dropped). Under 1 GB free, what is already on
# disk is deleted as well: the server's own work comes first.
#   kernelis-vmagent-buffer run VMAGENT ARGS...  decide, then start vmagent (kernelis-vmagent.service)
#   kernelis-vmagent-buffer check                restart vmagent when the decision changed (the timer)
set -u
BUF=__VAR__/vmagent
QUEUE=$BUF/persistent-queue
MODE=$BUF/.buffer-mode
CHUNK=536871040   # vmagent's chunk file, (32 MiB + 8) * 16 bytes: also its smallest disk buffer
DISK_MB=22000     # 5% of this is about two chunks
LOW_MB=1000
log() { echo "kernelis-vmagent-buffer: $*" >&2; }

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
      log "less than $LOW_MB MB free: deleting the $(du -sh "$QUEUE" 2>/dev/null | cut -f1) of metrics waiting for the platform"
      rm -rf "$QUEUE"
      m=memory
    fi
    echo "$m" >"$MODE"
    if [ "$m" = disk ]; then
      log "buffer while the platform is unreachable: on disk, up to ~1 GB"
      exec "$@" -remoteWrite.maxDiskUsagePerURL=$CHUNK
    fi
    log "buffer while the platform is unreachable: in memory only (less than $(( DISK_MB / 1000 )) GB free, so ~1 GB on disk would be over 5% of it)"
    exec "$@" -remoteWrite.disableOnDiskQueue=true
    ;;
  check)
    m=$(decide)
    if [ "$m" != wipe ] && [ "$m" = "$(cat "$MODE" 2>/dev/null)" ]; then exit 0; fi
    systemctl is-active --quiet kernelis-vmagent.service || exit 0
    log "free disk space changed (buffer: $(cat "$MODE" 2>/dev/null) -> $m): restarting vmagent"
    systemctl restart kernelis-vmagent.service
    ;;
  *) echo "usage: kernelis-vmagent-buffer run VMAGENT ARGS... | check" >&2; exit 2 ;;
esac
VMB
  sed -i "s|__VAR__|$VAR|g" "$ROOT/bin/kernelis-vmagent-buffer.new"
  chmod 0755 "$ROOT/bin/kernelis-vmagent-buffer.new"
  mv -f "$ROOT/bin/kernelis-vmagent-buffer.new" "$ROOT/bin/kernelis-vmagent-buffer"

  write_unit kernelis-vmagent-buffer.service <<EOF
[Unit]
Description=Kernelis: buffer vmagent's metrics on disk or in memory, by the free disk space

[Service]
Slice=kernelis.slice
Type=oneshot
ExecStart=$ROOT/bin/kernelis-vmagent-buffer check
EOF
  write_unit kernelis-vmagent-buffer.timer <<EOF
[Unit]
Description=Kernelis: every 10 minutes, move vmagent's buffer between disk and memory as free disk space changes

[Timer]
OnBootSec=10min
OnUnitActiveSec=10min

[Install]
WantedBy=timers.target
EOF

  write_unit kernelis-collectors.service <<EOF
[Unit]
Description=Kernelis collectors (git version, ssh logins, local backups, API requests, error logs, security)

[Service]
Slice=kernelis.slice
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

  write_unit kernelis-collectors.timer <<EOF
[Unit]
Description=Run Kernelis collectors every minute

[Timer]
OnBootSec=30s
OnUnitActiveSec=60s
AccuracySec=5s

[Install]
WantedBy=timers.target
EOF

  write_unit kernelis-vulns.service <<EOF
[Unit]
Description=Kernelis security checks (security updates, OS support, reboot; app / image vulnerabilities)

[Service]
Slice=kernelis.slice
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

  write_unit kernelis-vulns.timer <<EOF
[Unit]
Description=Kernelis: check pending security updates every 6 hours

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
      echo "  port: $BEYLA_PORT                  # reachable from this host only (systemd IPAddressDeny)"
    } >"$ETC/beyla.yml"
    chmod 0640 "$ETC/beyla.yml"
    write_unit kernelis-beyla.service <<EOF
[Unit]
Description=Beyla eBPF API statistics (Kernelis)
After=network-online.target
# a Beyla that keeps dying is given up after 3 tries in an hour instead of starting again and
# again; kernelis-beyla-retry.timer tries it once more every 30 minutes (it recovers by itself
# once the cause is gone). Alert: host.agent_service_failed (given up, or > 2 restarts in an hour)
StartLimitIntervalSec=3600
StartLimitBurst=3

[Service]
Slice=kernelis.slice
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
    write_unit kernelis-beyla-retry.service <<EOF
[Unit]
Description=Start a given-up Beyla again (Kernelis)

[Service]
Slice=kernelis.slice
Type=oneshot
ExecStart=/bin/sh -c 'if systemctl is-failed --quiet kernelis-beyla.service; then echo "Beyla was given up: starting it again"; systemctl reset-failed kernelis-beyla.service; systemctl start --no-block kernelis-beyla.service; fi'
EOF
    write_unit kernelis-beyla-retry.timer <<EOF
[Unit]
Description=Kernelis: every 30 minutes, start a given-up Beyla again

[Timer]
OnBootSec=30min
OnUnitActiveSec=30min

[Install]
WantedBy=timers.target
EOF
  else
    remove_units kernelis-beyla-retry.timer kernelis-beyla-retry.service kernelis-beyla.service
    rm -f "$ETC/beyla.yml" "$ROOT/bin/beyla" "$ROOT/bin/.beyla-version"
  fi

  # ---------------------------------------------------------- automatic updates
  # Once a day (random time per server) kernelis-update fetches the signed release list from the
  # platform. Only a release signed with the release key (kept by whoever releases, never on the
  # platform) is installed, and only files whose sha256 is in that list; so a compromised platform
  # cannot run code on the servers. --no-auto-update turns it off, --auto-update back on.
  # The release key is stored here on a manual run (a person is there) and only if its fingerprint is
  # the one pinned in this script; automatic runs never change it.
  if [ -z "$AUTO" ]; then
    local keysrc="" keyfrom=""
    if [ -n "$src" ] && [ -f "$src/release.pub" ]; then
      keysrc=$src/release.pub keyfrom=$src/release.pub
    elif [ -z "$src" ] && curl -fsS --retry 2 --connect-timeout 10 -o "$tmp/release.pub" "$URL/farsight/release.pub" 2>/dev/null; then
      keysrc=$tmp/release.pub keyfrom=$URL/farsight/release.pub
    fi
    if [ -n "$keysrc" ]; then
      if [ "$(key_fp "$keysrc")" = "$RELEASE_KEY_FP" ]; then
        install -m 0644 "$keysrc" "$ETC/release.pub"
        log "release key $RELEASE_KEY_FP (the fingerprint pinned in this script)"
      else
        log "WARNING: the release key from $keyfrom is not the one pinned in this script ($RELEASE_KEY_FP, got $(key_fp "$keysrc")): not trusted"
      fi
    fi
  fi
  # the stored key in the form this version uses (same key; earlier versions stored it under other names)
  normalize_release_pub "$ETC/release.pub"
  if [ -s "$ETC/release.pub" ] && [ "$(key_fp "$ETC/release.pub")" != "$RELEASE_KEY_FP" ]; then
    if [ -z "$AUTO" ]; then
      rm -f "$ETC/release.pub"
      log "WARNING: removed a stored release key that is not the pinned one; automatic updates are off until a run finds the pinned key"
    else
      log "WARNING: the stored release key is not the one pinned in this script: kernelis-update will refuse upgrades until install.sh is re-run by hand"
    fi
  fi
  # written to a new file and renamed: this very script may be running it right now
  cat >"$ROOT/bin/kernelis-update.new" <<'UPD'
#!/bin/bash
# Upgrade to the agent release the platform serves, if it is signed with the release key
# (kernelis-update.timer, once a day).
#   kernelis-update            check, upgrade if needed
#   kernelis-update --stamp    only record the release the platform serves now (install.sh calls this)
#   kernelis-update --cleanup  only finish moving an install from its earlier directories (install.sh calls this)
set -euo pipefail
ETC=__ETC__ VAR=__VAR__
PINNED=__FP__
# the release list, its first line, the signature's identity and namespace (sign-release.sh)
LIST=__LIST__ HEADER="__HEADER__" ID=__ID__ NS=__NS__
UNIT_DIR=/etc/systemd/system
log() { echo "kernelis-update: $*" >&2; }

link_target() { [ -L "$1" ] && readlink "$1"; }  # PATH -> where the link points (nothing if not a link)

# Finish moving an install made under the agent's earlier name. install.sh listed what it left behind
# ($VAR/state/legacy-cleanup): "link OLD NEW" (a link at the old path, for the updater that ran it) and
# "user OLD" (the old system user). A link goes once no unit file uses its path, the user once nothing
# runs as it; what cannot go yet is tried again on the next run.
legacy_cleanup() {
  local f=$VAR/state/legacy-cleanup kind a b left=""
  [ -s "$f" ] || return 0
  while read -r kind a b; do
    case "$kind" in
      link)
        [ "$(link_target "$a" || true)" = "$b" ] || continue
        if grep -qsF "$a/" "$UNIT_DIR"/*.service "$UNIT_DIR"/*.timer; then left+="$kind $a $b"$'\n'; continue; fi
        if rm -f "$a"; then log "removed $a (a link to $b, left by the move)"; else left+="$kind $a $b"$'\n'; fi ;;
      user)
        id "$a" >/dev/null 2>&1 || continue
        if ps -o pid= -u "$a" 2>/dev/null | grep -q .; then left+="$kind $a"$'\n'; continue; fi
        if userdel "$a" 2>/dev/null; then log "removed user $a (files moved to the agent's user)"; else left+="$kind $a"$'\n'; fi ;;
    esac
  done <"$f"
  if [ -n "$left" ]; then printf '%s' "$left" >"$f"; else rm -f "$f"; fi
}

if [ "${1:-}" = "--cleanup" ]; then
  exec 9>"$VAR/state/update.lock"
  flock -n 9 || exit 0  # an update is running (perhaps the earlier updater): the next run cleans up
  legacy_cleanup
  exit 0
fi
URL=""
# shellcheck disable=SC1091
. "$ETC/install.conf"
log "checking for a signed release"
[ -n "$URL" ] || { log "no platform URL in $ETC/install.conf (installed from a checkout?): nothing to do"; exit 0; }
exec 9>"$VAR/state/update.lock"
flock -n 9 || { log "another update is running"; exit 0; }
legacy_cleanup
[ -s "$ETC/release.pub" ] || { log "no release key ($ETC/release.pub): automatic updates need a signed release; re-run install.sh by hand once one is published"; exit 0; }
key=$(awk '{for (i = 1; i < NF; i++) if ($i == "ssh-ed25519") {print $(i + 1); exit}}' "$ETC/release.pub")
fp=$(python3 -c 'import base64, hashlib, sys; print("SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(sys.argv[1])).digest()).decode().rstrip("="))' "$key" 2>/dev/null || echo invalid)
[ "$fp" = "$PINNED" ] || { log "WARNING: $ETC/release.pub ($fp) is not the pinned release key ($PINNED); not upgrading"; exit 1; }
case "$(ssh-keygen -Y verify 2>&1 || true)" in
  *"nknown option"*|*"llegal option"*) log "ssh-keygen here cannot verify signatures (OpenSSH 8.1+ needed): no automatic updates"; exit 1 ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# who may sign: the pinned key, under this version's identity and namespace
printf '%s namespaces="%s" ssh-ed25519 %s\n' "$ID" "$NS" "$key" >"$tmp/allowed_signers"
get() { curl -fsS --retry 3 --connect-timeout 10 --max-time 120 -o "$2" "$1"; }
get "$URL/farsight/$LIST" "$tmp/release.txt"
get "$URL/farsight/$LIST.sig" "$tmp/release.txt.sig"
if ! ssh-keygen -Y verify -f "$tmp/allowed_signers" -I "$ID" -n "$NS" -s "$tmp/release.txt.sig" <"$tmp/release.txt" >/dev/null 2>&1; then
  log "WARNING: the release the platform serves is not signed with the release key; not installing it"
  exit 1
fi
[ "$(head -n 1 "$tmp/release.txt")" = "$HEADER" ] || { log "unknown release format"; exit 1; }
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
    */*|.*|"") log "bad file name in $LIST: $name"; exit 1 ;;
    *) dest=$tmp/collectors/$name ;;
  esac
  get "$URL/farsight/$name" "$dest"
  [ "$(sha256sum <"$dest" | cut -c1-64)" = "$sum" ] || { log "WARNING: $name from the platform does not match the signed release; not installing"; exit 1; }
done < <(tail -n +2 "$tmp/release.txt")
[ -s "$tmp/install.sh" ] || { log "$LIST lists no install.sh"; exit 1; }
log "new signed release ($want), upgrading"
if KERNELIS_AUTO_UPDATE=1 bash "$tmp/install.sh" --url "$URL"; then
  echo "$want" >"$VAR/state/update-stamp"
  log "upgraded"
else
  log "install.sh failed (exit $?); trying again at the next run"
  exit 1
fi
UPD
  sed -i "s|__ETC__|$ETC|; s|__VAR__|$VAR|; s|__FP__|$RELEASE_KEY_FP|; s|__LIST__|$RELEASE_LIST|; s|__HEADER__|$RELEASE_HEADER|; s|__ID__|$RELEASE_ID|; s|__NS__|$RELEASE_NS|" "$ROOT/bin/kernelis-update.new"
  chmod 0755 "$ROOT/bin/kernelis-update.new"
  mv -f "$ROOT/bin/kernelis-update.new" "$ROOT/bin/kernelis-update"

  # kernelis-preview: what this agent sends, from its own settings (sends nothing)
  cat >"$ROOT/bin/kernelis-preview" <<'PRV'
#!/bin/bash
# Run the Kernelis collectors once with this server's settings and print what the agent sends:
# metric names with sample values, and log lines as they leave (secrets masked). Sends nothing;
# the output stays in a new temporary directory (0700).
#   sudo kernelis-preview [--full] [--only COLLECTOR]
set -eu
ETC=__ETC__ ROOT=__ROOT__
[ -r "$ETC/farsight.json" ] || { echo "kernelis-preview: cannot read $ETC/farsight.json: run it with sudo" >&2; exit 1; }
out=$(mktemp -d "${TMPDIR:-/tmp}/kernelis-preview.XXXXXX")
/usr/bin/python3 "$ROOT/farsight/run.py" -c "$ETC/farsight.json" --preview "$out" "$@"
echo "(delete it when done: rm -rf $out)"
PRV
  sed -i "s|__ETC__|$ETC|; s|__ROOT__|$ROOT|" "$ROOT/bin/kernelis-preview"
  chmod 0755 "$ROOT/bin/kernelis-preview"
  install -d /usr/local/bin
  ln -sfn "$ROOT/bin/kernelis-update" /usr/local/bin/kernelis-update
  ln -sfn "$ROOT/bin/kernelis-preview" /usr/local/bin/kernelis-preview
  track link /usr/local/bin/kernelis-update; track link /usr/local/bin/kernelis-preview

  write_unit kernelis-update.service <<EOF
[Unit]
Description=Kernelis: upgrade when the platform serves a newer signed agent release
After=network-online.target
Wants=network-online.target

[Service]
Slice=kernelis.slice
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

  write_unit kernelis-update.timer <<EOF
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

  # ---------------------------------------------------------- earlier versions
  # Units of earlier versions (LEGACY_UNITS) are stopped and deleted if this installer wrote them; a unit of the same name that is not ours (your own node_exporter.service)
  # is left exactly as it is. Then there is one node_exporter of ours, on 127.0.0.1:19100.
  systemctl daemon-reload
  REMOVED="" KEPT=""
  remove_units $LEGACY_UNITS
  for f in $LEGACY_BIN; do rm -f "$ROOT/bin/$f"; done
  systemctl daemon-reload
  [ -z "$REMOVED" ] || log "replaced units of an earlier version: $(echo $REMOVED | sed "s|$UNIT_DIR/||g")"
  printf '%s' "$KEPT" | awk 'NF {print "kernelis: left alone: " $0}' >&2

  log "agent limits (kernelis.slice): memory ${agent_mem_mb}M of ${mem_mb}M, CPU ${agent_cpu}% (${cpus} CPUs); scans ${scan_mem_mb}M, collectors ${col_mem_mb}M, vmagent ${vma_mem_mb}M"
  systemctl enable --quiet kernelis-node-exporter.service kernelis-vmagent.service kernelis-collectors.timer kernelis-vmagent-buffer.timer
  systemctl restart kernelis-node-exporter.service kernelis-vmagent.service
  systemctl start kernelis-collectors.timer kernelis-vmagent-buffer.timer
  if [ -z "$NO_SECURITY" ]; then
    systemctl enable --quiet kernelis-vulns.timer
    systemctl start kernelis-vulns.timer
    systemctl start --no-block kernelis-vulns.service   # first check now, in the background
  else
    systemctl disable --now kernelis-vulns.timer 2>/dev/null || true
  fi
  if [ -z "$NO_AUTO_UPDATE" ]; then
    systemctl enable --quiet kernelis-update.timer
    systemctl start kernelis-update.timer
  else
    systemctl disable --now kernelis-update.timer 2>/dev/null || true
  fi
  if [ -n "$api" ]; then
    systemctl enable --quiet kernelis-beyla.service
    systemctl reset-failed kernelis-beyla.service 2>/dev/null || true # a re-install retries a Beyla that was given up
    systemctl restart kernelis-beyla.service || log "warning: Beyla did not start (journalctl -u kernelis-beyla)"
    systemctl enable --quiet kernelis-beyla-retry.timer
    systemctl start kernelis-beyla-retry.timer
    log "API statistics (eBPF): ports $(echo $api_auto $api_named)"
  fi
  write_manifest
  /usr/bin/python3 "$ROOT/farsight/run.py" -c "$ETC/farsight.json" || log "warning: first collector run failed (see above)"
  rm -f "$VAR/textfile/$LEGACY_PROM"*.prom
  # run by hand, not by an updater: the links a move left behind can go now (if no update is running)
  [ -n "$AUTO" ] || "$ROOT/bin/kernelis-update" --cleanup || true

  # ---------------------------------------------------------- check
  log "waiting for the first push to $INGEST ..."
  local i ok=""
  for i in $(seq 1 12); do
    sleep 5
    if curl -s "http://127.0.0.1:$VMAGENT_PORT/metrics" | grep -Eq '^vmagent_remotewrite_requests_total\{.*status_code="2[0-9X][0-9X]".*\} [1-9]'; then
      ok=1; break
    fi
  done
  if [ -n "$ok" ]; then
    log "ok: $ASSET_ID is reporting to the platform"
    # remember what the platform serves now, so the daily check does not re-install the same agent
    if [ -z "$NO_AUTO_UPDATE" ] && [ -z "$AUTO" ] && [ -z "$src" ]; then
      "$ROOT/bin/kernelis-update" --stamp || log "warning: could not record the agent version for automatic updates"
    fi
    if [ -n "$NO_AUTO_UPDATE" ]; then :
    elif [ -s "$ETC/release.pub" ]; then log "automatic updates: on, signed releases only (once a day). To check now: sudo kernelis-update"
    else log "automatic updates: waiting for the release key (the platform serves no farsight/release.pub with the pinned fingerprint); re-run this once a signed release is published"
    fi
    log "what it sends: sudo kernelis-preview   remove it: ... | sudo bash -s -- --uninstall"
  else
    log "warning: no successful push yet. Check: sudo journalctl -t kernelis-vmagent -n 50"
    log "  (401 = wrong token; timeout = the platform's port 443 not open to this server)"
    exit 2
  fi
}

# ---------------------------------------------------------------------------- helpers
# (they use main's local variables: bash functions see their caller's locals)

# Resource ceilings for this host. One cgroup envelope (kernelis.slice) for every agent unit.
# Memory: 15% of RAM (256 MB .. 3 GB) for all units together; Beyla up to half of it (300 MB .. 1.5 GB).
# Its eBPF maps count against it but not in its RSS: on a busy 16 GB host 400 MB was too little
# (killed by its own limit at ~140 MB RSS, three times, then given up). CPU: a quarter of the machine (25% per core).
# The scans (Trivy): what Beyla leaves of the envelope, at least half of it; near the limit Go's
# garbage collector works harder (GOMEMLIMIT) and the kernel slows it (MemoryHigh) before a kill.
# The always-on units get their own ceilings too, so one of them misbehaving (a log flood, a
# platform outage, a host with thousands of containers) slows only itself:
#   collectors (python, every minute) and vmagent: a quarter of the envelope each (at least 192 / 256 MB)
#   node_exporter: 200 MB; update: 512 MB; none above the envelope; CPU at most half a core each
limits() {  # [beyla?]
  local v
  mem_mb=$(awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo 2>/dev/null || echo 1024)
  mem_mb=${mem_mb:-1024}
  agent_mem_mb=$(( mem_mb * 15 / 100 ))
  [ "$agent_mem_mb" -lt 256 ] && agent_mem_mb=256
  [ "$agent_mem_mb" -gt 3072 ] && agent_mem_mb=3072
  agent_mem_high_mb=$(( agent_mem_mb * 85 / 100 ))
  beyla_mem_mb=$(( agent_mem_mb / 2 ))
  [ "$beyla_mem_mb" -gt 1536 ] && beyla_mem_mb=1536
  [ "$beyla_mem_mb" -lt 300 ] && beyla_mem_mb=300
  [ "$beyla_mem_mb" -gt "$agent_mem_mb" ] && beyla_mem_mb=$agent_mem_mb # tiny hosts: never above the whole envelope
  [ -n "${1:-}" ] || beyla_mem_mb=0 # no Beyla: the scans may use the whole envelope
  scan_mem_mb=$(( agent_mem_mb - beyla_mem_mb ))
  [ "$scan_mem_mb" -lt $(( agent_mem_mb / 2 )) ] && scan_mem_mb=$(( agent_mem_mb / 2 ))
  scan_mem_high_mb=$(( scan_mem_mb * 85 / 100 ))
  scan_go_mb=$(( scan_mem_mb * 70 / 100 ))
  cpus=$(nproc 2>/dev/null || echo 1)
  agent_cpu=$(( cpus * 25 ))
  scan_cpu=$agent_cpu # at most one CPU, and never more than the envelope
  [ "$scan_cpu" -gt 100 ] && scan_cpu=100
  col_mem_mb=$(( agent_mem_mb / 4 )); [ "$col_mem_mb" -lt 192 ] && col_mem_mb=192
  vma_mem_mb=$(( agent_mem_mb / 4 )); [ "$vma_mem_mb" -lt 256 ] && vma_mem_mb=256
  nx_mem_mb=200; upd_mem_mb=512
  for v in col_mem_mb vma_mem_mb nx_mem_mb upd_mem_mb; do
    [ "${!v}" -gt "$agent_mem_mb" ] && printf -v "$v" '%s' "$agent_mem_mb"
  done
  half_cpu=$agent_cpu; [ "$half_cpu" -gt 50 ] && half_cpu=50
  return 0
}

# farsight.json, the collectors' settings: VAR ETC ASSET_ID AGENT_VERSION TRIVY LEGACY_LAYOUT
farsight_json() {
  python3 - "$1" "$SSH_ALLOW" "$BACKUPS" "$HTTP_LOGS" "$LOG_FILES" "$NO_LOGS" "$INGEST" "$2" "$3" "$4" "$PROJECT" "$ROLE" "$ENV" "$NAME" "$APPS" "$PROBE" "$NO_SECURITY" "$5" "$SCAN_PATHS" "$ROOT" \
    "$NO_SSH" "$NO_CONTAINERS" "$NO_HTTP" "$6" <<'PY'
import json, re, sys
var, allow, backups, http_logs, log_files, no_logs, ingest, etc, asset_id, agent_version = sys.argv[1:11]
project, role, env, name, apps, probe, no_security, trivy, scan_paths, root = sys.argv[11:21]
no_ssh, no_containers, no_http, legacy_layout = sys.argv[21:25]
logs = [dict(zip(("app", "path"), x.split("=", 1))) for x in filter(None, http_logs.split("|"))]
local = []
for item in filter(None, backups.split("|")):
    bid, path, every = item.split(",", 2)
    local.append({"id": bid, "path": path, "every": every})
print(json.dumps({
    "agent_version": agent_version,
    # self-reported inventory (servers outside the clouds the platform reads); cloud tags win
    "asset": {"project": project, "role": role, "env": env, "name": name, "app": apps, "probe": probe},
    "textfile_dir": var + "/textfile",
    "state_dir": var + "/state",
    "git": {"enabled": True, "from_processes": True,
            "scan_roots": ["/opt", "/srv", "/home", "/var/www", "/root"],
            "scan_depth": 4, "repos": [], "exclude": []},
    "ssh": {"enabled": not no_ssh, "trust_private": True,
            "allow_cidrs": [c.strip() for c in allow.split(",") if c.strip()]},
    "local_backup": {"enabled": bool(local), "backups": local},
    # API requests from proxy access logs (--no-http); proxy containers' logs only with containers on
    "http": {"enabled": not no_http, "logs": logs, "docker": not no_containers},
    "chain": {"enabled": True, "urls": ["http://127.0.0.1:9944", "http://127.0.0.1:9933"]},
    # error samples go to the platform's VictoriaLogs, same gateway and token as the metrics
    "logs": {"enabled": not no_logs,
             "files": [dict(zip(("app", "path"), x.split("=", 1))) for x in filter(None, log_files.split("|"))],
             "ship_url": re.sub(r"/api/v1/write$", "/insert/jsonline", ingest),
             "token_file": etc + "/ingest-token", "asset_id": asset_id,
             # system logs (journald warning and worse, auth) for the web UI's log search
             "system": True,
             # --no-containers: no container logs; --no-ssh: no auth / sshd / sudo lines
             "docker": not no_containers, "auth": not no_ssh},
    # listening ports, suspicious processes, security files (every minute); security updates
    # (vulns: every 6 hours, kernelis-vulns.timer)
    "security": {"enabled": not no_security},
    # Docker containers: state, health, restarts, CPU / memory (read-only Docker API; nothing without Docker)
    "docker": {"enabled": not no_containers},
    # top processes by CPU / memory / disk (from /proc), and the agent's own services
    "processes": {"enabled": True},
    # app dependencies and container images, once a day (kernelis-vulns.timer). The database is on
    # the platform (trivy server behind the same gateway and token as the metrics).
    "trivy": {"enabled": bool(trivy), "binary": root + "/bin/trivy",
              "server": re.sub(r"/api/v1/write$", "/trivy", ingest),
              "token_file": etc + "/ingest-token", "cache_dir": var + "/trivy-cache",
              "git_state": var + "/state/git_version.json",
              "ship_url": re.sub(r"/api/v1/write$", "/insert/jsonline", ingest), "asset_id": asset_id,
              "paths": [p for p in scan_paths.split("|") if p], "agent_root": root,
              "images": not no_containers},
    # still in the directories of the agent's earlier name (could not be moved): reported, see install.sh
    "legacy_layout": bool(legacy_layout),
}, indent=2))
PY
}

# Fingerprint (as `ssh-keygen -lf` prints it) of the ssh-ed25519 key in a release.pub line.
key_fp() {
  python3 - "$1" <<'PY' 2>/dev/null || echo invalid
import base64, hashlib, sys
p = open(sys.argv[1]).read().split()
k = p[p.index("ssh-ed25519") + 1]
print("SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(k)).digest()).decode().rstrip("="))
PY
}

track() { MANIFEST+="$1 $2"$'\n'; }

write_unit() {  # NAME < content
  cat >"$UNIT_DIR/$1"
  track unit "$1"
}

# $ETC/manifest: what the installer created outside its own directories, plus the directories.
# Entries of earlier runs are kept (an uninstall checks each one again before removing it).
write_manifest() {
  {
    echo "# Written by the Kernelis installer. --uninstall removes these (a unit only if it is still Kernelis's)."
    { grep -v '^#' "$ETC/manifest" 2>/dev/null || true; printf '%s' "$MANIFEST"; } | awk 'NF' | sort -u
  } >"$ETC/manifest.new"
  chmod 0640 "$ETC/manifest.new"
  mv -f "$ETC/manifest.new" "$ETC/manifest"
}

# ------------------------------------------------------------------ an install under the earlier name
# What to do with an install made under the agent's earlier name (LEGACY_* paths). Prints
#   new        none there (or already moved, or the kernelis directories exist): use the kernelis ones
#   migrate    there, and each of its directories can be renamed to the kernelis one: an atomic rename
#              on the same filesystem, nothing in the way, not a mount point or a link
#   keep WHY   there, but not safely movable: it stays where it is, under its old names
layout_decision() {
  local o n po pn
  if [ -e "$ETC_DIR" ] || [ -L "$LEGACY_ETC" ] || { [ ! -f "$LEGACY_ETC/install.conf" ] && [ ! -x "$LEGACY_ROOT/bin/vmagent" ]; }; then
    echo new; return
  fi
  for o in "$LEGACY_ROOT=$ROOT_DIR" "$LEGACY_ETC=$ETC_DIR" "$LEGACY_VAR=$VAR_DIR"; do
    n=${o#*=} o=${o%%=*}
    [ -e "$o" ] || [ -L "$o" ] || continue
    if [ -L "$o" ]; then echo "keep $o is a symbolic link"; return; fi
    if [ ! -d "$o" ]; then echo "keep $o is not a directory"; return; fi
    if [ -e "$n" ] || [ -L "$n" ]; then echo "keep $n already exists"; return; fi
    po=$(stat -c %d "$(dirname "$o")" 2>/dev/null || true) pn=$(stat -c %d "$(dirname "$n")" 2>/dev/null || true)
    if [ -z "$po" ] || [ -z "$pn" ]; then echo "keep cannot check the filesystems of $o and $n"; return; fi
    if [ "$(stat -c %d "$o")" != "$po" ]; then echo "keep $o is a mount point"; return; fi
    if [ "$po" != "$pn" ]; then echo "keep $o and $n are on different filesystems"; return; fi
  done
  echo migrate
}

compat_link() { ln -s "$1" "$2"; }  # NEW OLD: the old path keeps working (for the updater running this)

# Rename the earlier directories to the kernelis ones, a link left at each old path, and list the
# links in $VAR_DIR/state/legacy-cleanup for kernelis-update. All or nothing: a failure puts back
# what was moved and returns 1. Settings, token, vmagent's buffer and the collectors' state move along.
migrate_layout() {
  local o n done_="" m
  for o in "$LEGACY_ROOT=$ROOT_DIR" "$LEGACY_ETC=$ETC_DIR" "$LEGACY_VAR=$VAR_DIR"; do
    n=${o#*=} o=${o%%=*}
    [ -d "$o" ] || continue
    if mv "$o" "$n" 2>/dev/null; then
      if compat_link "$n" "$o"; then done_="$o=$n $done_"; continue; fi
      mv "$n" "$o" 2>/dev/null || true
    fi
    for m in $done_; do rm -f "${m%%=*}" && mv "${m#*=}" "${m%%=*}"; done
    return 1
  done
  mkdir -p "$VAR_DIR/state"
  for m in $done_; do echo "link ${m%%=*} ${m#*=}"; done >>"$VAR_DIR/state/legacy-cleanup"
  # --uninstall finds the new directories by themselves; entries for the old paths would point at the links
  if [ -f "$ETC_DIR/manifest" ]; then
    grep -vxF -e "dir $LEGACY_ROOT" -e "dir $LEGACY_ETC" -e "dir $LEGACY_VAR" -e "user $LEGACY_USER" "$ETC_DIR/manifest" >"$ETC_DIR/manifest.new" || true
    mv -f "$ETC_DIR/manifest.new" "$ETC_DIR/manifest"
  fi
  return 0
}

# A moved install's files, owned by the earlier user, to the agent's user (main: FILE_USER -> AGENT_USER).
# The earlier user, if this installer made it (a system user without a login shell), is removed by
# kernelis-update once nothing runs as it (vmagent restarts with the new user right after this).
switch_user() {
  find "$ROOT" "$ETC" "$VAR" -xdev -user "$FILE_USER" -exec chown -h "$AGENT_USER" {} + \
    || log "warning: some files of user $FILE_USER could not be given to $AGENT_USER"
  find "$ROOT" "$ETC" "$VAR" -xdev -group "$FILE_USER" -exec chgrp -h "$AGENT_USER" {} + \
    || log "warning: some files of group $FILE_USER could not be given to $AGENT_USER"
  log "files of user $FILE_USER now belong to $AGENT_USER"
  case "$(getent passwd "$FILE_USER" | cut -d: -f7)" in */nologin|*/false) ;; *) return 0 ;; esac
  [ "$(id -u "$FILE_USER")" -lt 1000 ] || return 0
  grep -qsx "user $FILE_USER" "$VAR/state/legacy-cleanup" || echo "user $FILE_USER" >>"$VAR/state/legacy-cleanup"
}

# release.pub in the form this version writes (RELEASE_ID, RELEASE_NS) if it holds the pinned key:
# only the names in front of the key change, so what is trusted stays exactly the same.
normalize_release_pub() {  # FILE
  local k line
  [ -s "$1" ] && [ "$(key_fp "$1")" = "$RELEASE_KEY_FP" ] || return 0
  k=$(awk '{for (i = 1; i < NF; i++) if ($i == "ssh-ed25519") {print $(i + 1); exit}}' "$1")
  line=$(printf '%s namespaces="%s" ssh-ed25519 %s' "$RELEASE_ID" "$RELEASE_NS" "$k")
  [ "$(cat "$1")" = "$line" ] && return 0
  printf '%s\n' "$line" >"$1.new" && chmod 0644 "$1.new" && mv -f "$1.new" "$1"
}

# Was this unit file written by this installer (any version)? Ours say Kernelis (or LEGACY_DESC,
# the oldest versions) in Description, or start a program from our directories; a timer is ours when
# the service it starts is. Anything else (your own node_exporter.service) is never touched.
unit_is_ours() {
  local f=$1
  [ -f "$f" ] || return 1
  grep -qE "^Description=.*(Kernelis|$LEGACY_DESC)" "$f" && return 0
  grep -qE "^ExecStart=.*($ROOT_DIR/|$LEGACY_ROOT/)" "$f" && return 0
  case "$f" in *.timer) unit_is_ours "${f%.timer}.service" && return 0 ;; esac
  return 1
}

# Stop, disable and delete each of these units that is ours; note the others in $KEPT.
# A slice is never stopped (that would stop what runs in it, e.g. the update running this script),
# nor the unit this script itself runs in (an upgrade started by an earlier updater): both are only
# disabled and deleted; systemd lets them finish.
remove_units() {
  local u f self
  self=$(sed -n 's|.*/\([^/]*\.service\)$|\1|p' "/proc/$$/cgroup" 2>/dev/null | head -n 1 || true)
  for u in "$@"; do
    f=$UNIT_DIR/$u
    [ -f "$f" ] || continue
    if ! unit_is_ours "$f"; then
      KEPT+="$f (not installed by Kernelis)"$'\n'
      continue
    fi
    case "$u" in
      *.slice) ;;
      "$self") systemctl disable --quiet "$u" 2>/dev/null || true ;;
      *) systemctl disable --quiet --now "$u" 2>/dev/null || true ;;
    esac
    rm -f "$f"
    REMOVED+="$f"$'\n'
  done
}

do_uninstall() {
  local MANIFEST="" REMOVED="" KEPT="" m units="" d u l t ours
  local manifests=""
  for m in "$ETC_DIR/manifest" "$LEGACY_ETC/manifest"; do
    [ -r "$m" ] || continue
    manifests="$manifests $m"
    units="$units $(awk '$1 == "unit" {print $2}' "$m")"
  done
  # timers, then services, then the slice; known names of this and earlier versions, plus the manifest's
  units=$(printf '%s\n' $UNITS $LEGACY_UNITS $units | awk 'NF && !seen[$0]++')
  # shellcheck disable=SC2046
  remove_units $(printf '%s\n' "$units" | grep '\.timer$') $(printf '%s\n' "$units" | grep '\.service$') $(printf '%s\n' "$units" | grep '\.slice$')
  systemctl daemon-reload
  for l in /usr/local/bin/kernelis-update /usr/local/bin/kernelis-preview; do
    [ -L "$l" ] || continue
    t=$(readlink "$l")
    case "$t" in "$ROOT_DIR"/*|"$LEGACY_ROOT"/*) rm -f "$l"; REMOVED+="$l"$'\n' ;; *) KEPT+="$l (points to $t)"$'\n' ;; esac
  done
  # links an install moved from the earlier directories left at the old paths (until kernelis-update removed them)
  for d in "$LEGACY_ROOT=$ROOT_DIR" "$LEGACY_ETC=$ETC_DIR" "$LEGACY_VAR=$VAR_DIR"; do
    if [ -L "${d%%=*}" ] && [ "$(readlink "${d%%=*}")" = "${d#*=}" ]; then rm -f "${d%%=*}"; REMOVED+="${d%%=*} (link)"$'\n'; fi
  done
  for d in "$ROOT_DIR" "$ETC_DIR" "$VAR_DIR" "$LEGACY_ROOT" "$LEGACY_ETC" "$LEGACY_VAR"; do
    [ -d "$d" ] && [ ! -L "$d" ] || continue
    ours=""
    # shellcheck disable=SC2086
    { [ -n "$manifests" ] && grep -qx "dir $d" $manifests; } && ours=1
    for t in farsight/run.py install.conf ingest-token textfile state bin/vmagent; do
      if [ -e "$d/$t" ]; then ours=1; fi
    done
    if [ -n "$ours" ]; then rm -rf "$d"; REMOVED+="$d/"$'\n'; else KEPT+="$d (does not look like Kernelis's)"$'\n'; fi
  done
  for u in "$USER_NAME" "$LEGACY_USER"; do
    id "$u" >/dev/null 2>&1 || continue
    ours=""
    # shellcheck disable=SC2086
    { [ -n "$manifests" ] && grep -qx "user $u" $manifests; } && ours=1
    # earlier versions created it without a manifest: a system user without a login shell
    case "$(getent passwd "$u" | cut -d: -f7)" in */nologin|*/false) if [ "$(id -u "$u")" -lt 1000 ]; then ours=1; fi ;; esac
    if [ -n "$ours" ]; then userdel "$u" 2>/dev/null || true; REMOVED+="user $u"$'\n'; else KEPT+="user $u (not created by Kernelis)"$'\n'; fi
  done
  log "uninstalled. Removed:"
  printf '%s' "${REMOVED:-nothing}"$'\n' | awk 'NF {print "  " $0}' >&2
  if [ -n "$KEPT" ]; then
    log "kept (not Kernelis's):"
    printf '%s' "$KEPT" | awk 'NF {print "  " $0}' >&2
  fi
  log "nothing was sent anywhere. Data this server sent before stays on the platform for the retention"
  log "period in the documentation (${URL:-the platform}/docs/security-review, Retention and Deletion)."
}

# The collector files into DIR: from the checkout next to this script, or downloaded from the platform.
get_collectors() {
  local f
  for f in $COLLECTORS; do
    if [ -n "$src" ]; then
      cp "$src/$f" "$1/$f"
    else
      [ -n "$URL" ] || die "no collectors next to this script and no --url to download them from"
      fetch "$URL/farsight/$f" "$1/$f"
    fi
  done
}

# Are the collectors in DIR exactly the release the platform serves, signed with the pinned key?
signed_release() {
  local d=$1/release sum f
  mkdir -p "$d"
  if ! command -v ssh-keygen >/dev/null || case "$(ssh-keygen -Y verify 2>&1 || true)" in *"nknown option"*|*"llegal option"*) true ;; *) false ;; esac; then
    log "no ssh-keygen with -Y (OpenSSH 8.1+): cannot check signatures"; return 1
  fi
  for f in "$RELEASE_LIST" "$RELEASE_LIST.sig" release.pub; do
    curl -fsS --retry 2 --connect-timeout 10 -o "$d/$f" "$URL/farsight/$f" 2>/dev/null || { log "no $f at $URL/farsight/"; return 1; }
  done
  [ "$(key_fp "$d/release.pub")" = "$RELEASE_KEY_FP" ] || { log "the release key the platform serves is not the pinned one ($RELEASE_KEY_FP)"; return 1; }
  normalize_release_pub "$d/release.pub"
  ssh-keygen -Y verify -f "$d/release.pub" -I "$RELEASE_ID" -n "$RELEASE_NS" -s "$d/$RELEASE_LIST.sig" <"$d/$RELEASE_LIST" >/dev/null 2>&1 \
    || { log "$RELEASE_LIST is not signed with the release key"; return 1; }
  [ "$(head -n 1 "$d/$RELEASE_LIST")" = "$RELEASE_HEADER" ] || { log "$RELEASE_LIST: unknown release format"; return 1; }
  for f in $COLLECTORS; do
    sum=$(sha256sum <"$1/$f" | cut -c1-64)
    grep -qx "$sum $f" "$d/$RELEASE_LIST" || { log "$f is not the one in the signed release"; return 1; }
  done
}

# ------------------------------------------------------------------ preflight
# Checks before anything is changed: one line each; returns 1 if the install must not go on.
preflight() {
  local fail=0 x u f port st free_mb d downloads="" ours_old="" foreign_old=""
  pf() { printf '  %-5s %s\n' "$1" "$2" >&2; [ "$1" != FAIL ] || fail=1; }
  log "preflight checks (nothing has been changed):"
  [ "$(uname -s)" = Linux ] || pf FAIL "not Linux ($(uname -s))"
  x=$( (. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-}") || true)
  pf ok "OS: ${x:-unknown Linux}, kernel $(uname -r)"
  case "$(uname -m)" in
    x86_64|aarch64|arm64) pf ok "CPU: $(uname -m), $cpus CPU(s)" ;;
    *) pf FAIL "CPU $(uname -m): only x86_64 and arm64 are supported" ;;
  esac
  if command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then pf ok "systemd"; else pf FAIL "systemd is required (not running here)"; fi
  if command -v python3 >/dev/null && python3 -c 'import sys; sys.exit(sys.version_info < (3, 6))' 2>/dev/null; then
    pf ok "python3 $(python3 -c 'import platform; print(platform.python_version())')"
  else
    pf FAIL "python3 (3.6 or newer) is required for the collectors"
  fi
  if command -v curl >/dev/null; then pf ok "curl"; else pf FAIL "curl is required"; fi
  if [ "${mem_mb:-0}" -ge 1024 ]; then pf ok "memory: $mem_mb MB; the agent may use at most $agent_mem_mb MB of it"
  else pf warn "memory: $mem_mb MB; the agent's ceiling is $agent_mem_mb MB (its minimum)"; fi
  "$CUR_ROOT/bin/node_exporter" --version 2>&1 | grep -q "version $NODE_EXPORTER_VERSION " || downloads="$downloads node_exporter"
  "$CUR_ROOT/bin/vmagent" -version 2>&1 | grep -q -- "-$VM_VERSION-" || downloads="$downloads vmagent"
  [ -z "$trivy" ] || [ "$(cat "$CUR_ROOT/bin/.trivy-version" 2>/dev/null)" = "$TRIVY_VERSION" ] || downloads="$downloads trivy"
  [ -z "$want_api" ] || [ "$(cat "$CUR_ROOT/bin/.beyla-version" 2>/dev/null)" = "$BEYLA_VERSION" ] || downloads="$downloads beyla"
  # programs to download: ~300 MB at most (archives in /tmp, programs in /opt); an upgrade without downloads: little
  local need=50
  [ -z "$downloads" ] || need=300
  for d in /opt /var/lib "${TMPDIR:-/tmp}"; do
    free_mb=$(df -Pm "$d" 2>/dev/null | awk 'NR == 2 {print $4}')
    case "$free_mb" in ''|*[!0-9]*) continue ;; esac
    if [ "$free_mb" -lt "$need" ]; then pf FAIL "disk: $d has $free_mb MB free; this needs about $need MB"
    else pf ok "disk: $d has $free_mb MB free"; fi
  done
  # ports
  for port in $NODE_EXPORTER_PORT $VMAGENT_PORT ${want_api:+$BEYLA_PORT}; do
    st=$(port_owner "$port")
    case "$st" in
      free) pf ok "port 127.0.0.1:$port is free" ;;
      ours*) pf ok "port $port: already Kernelis's (${st#ours })" ;;
      foreign*) pf FAIL "port $port is in use by ${st#foreign }; Kernelis needs it. Nothing was changed" ;;
      *)
        if [ "$(id -u)" = 0 ]; then pf FAIL "port $port is in use (by a process that could not be identified). Nothing was changed"
        else pf warn "port $port is in use; run as root to see by what (the install stops unless it is Kernelis's)"; fi ;;
    esac
  done
  # other monitoring on this host: left alone
  while read -r x; do
    [ -n "$x" ] && pf info "found $x: not Kernelis's, left alone (not stopped, changed or removed)"
  done < <(foreign_monitoring)
  for u in $LEGACY_UNITS; do
    f=$UNIT_DIR/$u
    [ -f "$f" ] || continue
    if unit_is_ours "$f"; then ours_old="$ours_old $u"; else foreign_old="$foreign_old $u"; fi
  done
  [ -z "$ours_old" ] || pf info "units of an earlier Kernelis version, replaced by kernelis-* ones:$ours_old"
  [ -z "$foreign_old" ] || pf info "not installed by Kernelis, left alone:$foreign_old"
  case "$LAYOUT" in
    migrate) pf info "existing install in $LEGACY_ROOT, $LEGACY_ETC, $LEGACY_VAR (user $LEGACY_USER): moved to $ROOT, $ETC, $VAR (user $AGENT_USER); settings, token, buffer and state kept" ;;
    keep*) pf info "existing install: keeps its directories $ROOT, $ETC, $VAR and user $AGENT_USER (not moved: ${LAYOUT#keep })" ;;
  esac
  # outbound
  if [ -n "$INGEST" ]; then
    if reach "$INGEST"; then pf ok "platform reachable: ${INGEST%/api/v1/write}"
    else pf FAIL "cannot reach $INGEST: outbound HTTPS to the platform is required"; fi
  else
    pf warn "no --url: connection to the platform not checked"
  fi
  if [ -z "$downloads" ]; then pf ok "programs already installed: nothing to download from github.com"
  elif reach https://github.com; then pf ok "github.com reachable (downloads:$downloads; checksums verified)"
  else pf FAIL "cannot reach github.com, needed once to download:$downloads"; fi
  if [ -z "$NO_AUTO_UPDATE" ]; then
    if ! command -v ssh-keygen >/dev/null; then pf warn "no ssh-keygen (OpenSSH 8.1+): automatic updates will not run"
    else
      case "$(ssh-keygen -Y verify 2>&1 || true)" in
        *"nknown option"*|*"llegal option"*) pf warn "this ssh-keygen cannot verify signatures (OpenSSH 8.1+ needed): automatic updates will not run" ;;
        *) pf ok "OpenSSH can verify signed releases (automatic updates)" ;;
      esac
    fi
  fi
  [ "$(id -u)" = 0 ] || pf info "not root: checks that need root (who owns a port) may be incomplete"
  return $fail
}

# PORT -> free | ours EXE | foreign WHAT | unknown
port_owner() {
  local port=$1 line pid exe
  if command -v ss >/dev/null; then
    line=$(ss -ltnp "sport = :$port" 2>/dev/null | tail -n +2 | head -n 1)
    [ -n "$line" ] || { echo free; return; }
    pid=$(printf '%s' "$line" | sed -n 's/.*pid=\([0-9]*\).*/\1/p')
  elif command -v netstat >/dev/null; then
    line=$(netstat -ltnp 2>/dev/null | awk -v p=":$port" 'substr($4, length($4) - length(p) + 1) == p' | head -n 1)
    [ -n "$line" ] || { echo free; return; }
    pid=$(printf '%s' "$line" | awk '{print $NF}' | cut -d/ -f1)
  else
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then echo unknown; else echo free; fi
    return
  fi
  case "$pid" in ''|*[!0-9]*) echo unknown; return ;; esac
  exe=$(proc_exe "$pid")
  case "$exe" in
    "") echo unknown ;;
    "$ROOT_DIR"/*|"$LEGACY_ROOT"/*) echo "ours $exe" ;;
    *) echo "foreign $exe (pid $pid)" ;;
  esac
}

proc_exe() {  # PID -> program path (the link needs root for other users' processes; argv[0] does not)
  local exe
  exe=$(readlink "/proc/$1/exe" 2>/dev/null || true)
  [ -n "$exe" ] || exe=$(tr '\0' '\n' <"/proc/$1/cmdline" 2>/dev/null | head -n 1 || true)
  printf '%s' "$exe"
}

# Monitoring agents on this host that are not Kernelis's: "name (pid N, path)".
foreign_monitoring() {
  local p comm exe
  for p in /proc/[0-9]*; do
    comm=$(cat "$p/comm" 2>/dev/null) || continue
    case "$comm" in
      node_exporter|prometheus*|vmagent|victoria-metric*|grafana-agent|alloy|otelcol*|telegraf|datadog-agent|zabbix_agent*|netdata) ;;
      *) continue ;;
    esac
    exe=$(proc_exe "${p#/proc/}")
    case "$exe" in "$ROOT_DIR"/*|"$LEGACY_ROOT"/*) continue ;; esac
    echo "$comm (pid ${p#/proc/}${exe:+, $exe})"
  done | head -n 10
}

reach() {  # URL: did an HTTP(S) answer come back (any status)?
  local code
  code=$(curl -sS -o /dev/null --connect-timeout 5 --max-time 10 -w '%{http_code}' "$1" 2>/dev/null || true)
  [ -n "$code" ] && [ "$code" != 000 ]
}

# ------------------------------------------------------------------ --plan
show_plan() {
  onoff() { if [ -n "$1" ]; then echo on; else echo "off${2:+ ($2)}"; fi; }
  local sec_on="" upd_on="" logs_on="" ssh_on="" ctr_on="" http_on="" prof
  [ -n "$NO_SECURITY" ] || sec_on=1
  [ -n "$NO_AUTO_UPDATE" ] || upd_on=1
  [ -n "$NO_LOGS" ] || logs_on=1
  [ -n "$NO_SSH" ] || ssh_on=1
  [ -n "$NO_CONTAINERS" ] || ctr_on=1
  [ -n "$NO_HTTP" ] || http_on=1
  # the profile, and whether the switches still are what it sets
  prof=${PROFILE:-recommended}
  case "$prof:$NO_LOGS$NO_SSH$NO_CONTAINERS$NO_HTTP$NO_TRIVY" in
    recommended:|minimal:11111) ;;
    *) prof="$prof, changed by the options below" ;;
  esac
  local b="node_exporter $NODE_EXPORTER_VERSION, vmagent $VM_VERSION"
  [ -n "$trivy" ] && b="$b, trivy $TRIVY_VERSION"
  [ -n "$want_api" ] && b="$b, beyla $BEYLA_VERSION"
  cat <<EOF
Kernelis installation plan (nothing has been changed; this run is read-only)

Platform        ${URL:-(none given: --url)}
Metrics to      ${INGEST:-(none given)}
Asset id        ${ASSET_ID:-detected at install: the cloud instance id, else the hostname plus 4 random digits}
Settings        $( if [ -n "$conf_read" ]; then echo "existing install: $CUR_ETC/install.conf, with the options given here on top"; elif [ -e "$CUR_ETC/install.conf" ]; then echo "existing install ($CUR_ETC/install.conf; readable by root only: the plan shows defaults + options given)"; else echo "new install"; fi )$( [ "$LAYOUT" = migrate ] && printf '\n                moved from %s, %s, %s (user %s): settings, token, buffer and state kept' "$LEGACY_ROOT" "$LEGACY_ETC" "$LEGACY_VAR" "$LEGACY_USER" )
Profile         $prof (--profile minimal | recommended)

Directories and files
  $ROOT/bin
      $b; kernelis-update, kernelis-preview, kernelis-vmagent-buffer (shell scripts)
  $ROOT/farsight
      the collectors (python3, standard library only), $(echo $COLLECTORS | wc -w) files
  $ETC
      install.conf (settings, root only), ingest-token (0600), vmagent.yml, farsight.json, release.pub
      (release key), manifest (what --uninstall removes)$( [ -n "$want_api" ] && echo ", beyla.yml" )
  $VAR
      textfile/ (metrics files), state/ (log positions, known SSH sources), vmagent/ (buffer while the
      platform is unreachable: on disk only with 22 GB free, at most ~1 GB)$( [ -n "$trivy" ] && echo ", trivy-cache/" )
  /usr/local/bin/kernelis-update, /usr/local/bin/kernelis-preview (symlinks)
User            $AGENT_USER (system user, no login shell, no home): runs vmagent. node_exporter runs as nobody;
                the collectors run as root (auth logs, other users' processes and git checkouts, firewall rules)

systemd units (/etc/systemd/system), all inside kernelis.slice
  kernelis.slice                      CPU and memory ceiling for everything below
  kernelis-node-exporter.service      on
  kernelis-vmagent.service            on
  kernelis-vmagent-buffer.timer       on (every 10 min: buffer on disk or in memory)
  kernelis-collectors.timer           on (every minute)
  kernelis-vulns.timer                $(onoff "$sec_on" --no-security) (every 6 hours; Trivy once a day: $(onoff "$trivy" "--no-trivy / --no-security"))
  kernelis-update.timer               $(onoff "$upd_on" --no-auto-update) (once a day)
  kernelis-beyla.service (+ retry)    $(onoff "$want_api" "only with --api")

Local ports (127.0.0.1 only; nothing listens on a public address, nothing connects in)
  $NODE_EXPORTER_PORT   node_exporter
  $VMAGENT_PORT   vmagent$( [ -n "$want_api" ] && printf '\n  %s   beyla (IPAddressDeny=any, localhost allowed)' "$BEYLA_PORT" )

Outbound connections (HTTPS, started by this server)
  ${INGEST:-<url>/api/v1/write}
      metrics every 30 s (vmagent, bearer token)
  ${URL:-<url>}/insert/jsonline
      error log samples and system log lines, secrets masked: $(onoff "$logs_on" --no-logs)
  ${URL:-<url>}/trivy
      package names and versions, once a day, for the vulnerability lookup: $(onoff "$trivy" "--no-trivy")
  ${URL:-<url>}/farsight/*
      signed release check, once a day: $(onoff "$upd_on" --no-auto-update)
  github.com
      only while installing / upgrading: node_exporter, VictoriaMetrics, Trivy, Beyla archives (sha256 checked)
  169.254.169.254, 100.100.100.200
      cloud metadata, at install only (instance id)
  127.0.0.1:9944 / 9933$( [ -n "$ctr_on" ] && echo ", /var/run/docker.sock" )
      local only, read-only, if present (blockchain node RPC$( [ -n "$ctr_on" ] && echo ", Docker API" ))

Collectors
  every minute    git versions, local backups ($( [ -n "$BACKUPS" ] && echo configured || echo none configured)), blockchain node (if any),
                  top processes, agent services; host metrics (node_exporter)
  SSH logins      $(onoff "$ssh_on" --no-ssh) (logins, failures, new sources, sudo; auth lines in the system log)
  containers      $(onoff "$ctr_on" --no-containers) (Docker: state, health, restarts, CPU / memory; container logs, image scans)
  API requests    $(onoff "$http_on" --no-http) (from proxy access logs: nginx, Apache, Traefik, Caddy, HAProxy$( [ -n "$ctr_on" ] && echo ", also in containers" ))
  error logs      $(onoff "$logs_on" --no-logs)
  security        $(onoff "$sec_on" --no-security) (listening ports, firewall, suspicious processes, security files; every 6 h: security updates, OS support, reboot)
  Trivy           $(onoff "$trivy" "--no-trivy") (app dependencies and running images, once a day)
  Beyla (eBPF)    $(onoff "$want_api" "only with --api")

Updates         $( if [ -n "$NO_AUTO_UPDATE" ]; then echo "off (--no-auto-update): re-run this script to upgrade"; else echo "once a day at a random time (18:00-22:00 UTC), only a release whose list of file sha256s is signed with
                the release key $RELEASE_KEY_FP; the key is never on the platform"; fi )

Resource ceilings on this host ($mem_mb MB RAM, $cpus CPUs; enforced by systemd)
  all agent units   memory ${agent_mem_mb} MB (slowed from ${agent_mem_high_mb} MB), CPU ${agent_cpu}% (a quarter of the CPUs)
  collectors        ${col_mem_mb} MB, CPU ${half_cpu}%, disk reads 20 MB/s
  vmagent           ${vma_mem_mb} MB, CPU ${half_cpu}%, disk writes 10 MB/s, resend after an outage at most 2 MB/s
  node_exporter     ${nx_mem_mb} MB, CPU 20%
  security scans    ${scan_mem_mb} MB, CPU ${scan_cpu}%, disk 20 MB/s each way, lowest priority
  updates           ${upd_mem_mb} MB$( [ -n "$want_api" ] && printf '\n  beyla             %s MB, CPU 25%%, disk reads 5 MB/s' "$beyla_mem_mb" )

EOF
}

# ------------------------------------------------------------------ --preview-data
# The collectors of this script's version, run once with the options given, into a temporary directory.
preview_data() {
  command -v python3 >/dev/null || die "python3 is required"
  local out f
  out=$(mktemp -d "${TMPDIR:-/tmp}/kernelis-preview.XXXXXX")
  mkdir -p "$out/collectors"
  get_collectors "$out/collectors"
  if [ -z "$src" ]; then
    if signed_release "$out/collectors"; then log "collectors: the signed release ($RELEASE_KEY_FP)"
    else log "warning: these collectors could not be checked against a signed release"; fi
  fi
  farsight_json "$out/var" "$out" "${ASSET_ID:-(asset id)}" preview "$trivy" "" >"$out/farsight.json"
  python3 "$out/collectors/run.py" -c "$out/farsight.json" --preview "$out/run" ${full:+--full}
  log "collectors and output are in $out (delete it when done: rm -rf $out)"
}

# Ports apps listen on for the outside world (not loopback; not ssh, dns or exporters / our own agents).
detect_app_ports() {
  ss -Hltn 2>/dev/null | awk '{print $4}' \
    | grep -vE '^(127\.|\[::1\]|\[::ffff:127\.)' \
    | sed -E 's/.*:([0-9]+)$/\1/' \
    | grep -vxE '22|53|19100|18429|19400|9100|8429|9400' | sort -un | tr '\n' ' '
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
