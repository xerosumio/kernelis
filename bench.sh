#!/bin/bash
# What the Kernelis agent costs this server, measured on the server itself: CPU, memory (current and
# peak), disk IO and bytes sent, per minute, from the agent's systemd slice (kernelis.slice: every
# agent unit runs in it), over N minutes. Read-only: changes nothing, sends nothing.
#
#   sudo bash bench.sh [MINUTES]            default 10; one row per minute, then a summary
#   options: --interval SECONDS (default 60)  --slice NAME (default kernelis.slice)
#            --vmagent HOST:PORT (default 127.0.0.1:18429)  --node HOST:PORT (default 127.0.0.1:19100)
#
# Where the numbers come from:
#   CPU       the slice's cgroup CPU time (cpu.stat usage_usec; cgroup v1: cpuacct.usage), in % of one core
#   memory    the slice's memory.current (includes page cache the agent's reads left behind), its anon part
#             (memory.stat), and memory.peak (the highest since the slice started; kernel 5.19+, else n/a)
#   disk IO   the slice's io.stat rbytes / wbytes (cgroup v1: blkio.throttle.io_service_bytes)
#   sent      metrics: vmagent_remotewrite_bytes_sent_total (compressed, as sent) from vmagent;
#             logs: axioryn_log_shipped_bytes_total (request bodies) from node_exporter's textfile metrics.
#             Not counted: TLS overhead, the daily Trivy lookup and update downloads.
# The collectors run once a minute and the security scans every 6 hours: measure 10+ minutes for the
# steady state; a run that includes a scan (systemctl start kernelis-vulns.service) shows its peak.
set -uo pipefail   # no -e: a missing cgroup file reads as 0

MINUTES=10 INTERVAL=60 SLICE=kernelis.slice VMAGENT=127.0.0.1:18429 NODE=127.0.0.1:19100
while [ $# -gt 0 ]; do
  case "$1" in
    --interval) INTERVAL=${2:?}; shift 2 ;;
    --slice) SLICE=${2:?}; shift 2 ;;
    --vmagent) VMAGENT=${2:?}; shift 2 ;;
    --node) NODE=${2:?}; shift 2 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *[!0-9]*) echo "bench.sh: unknown option $1 (see --help)" >&2; exit 2 ;;
    *) MINUTES=$1; shift ;;
  esac
done
case "$INTERVAL" in ''|*[!0-9]*|0) echo "bench.sh: --interval wants seconds" >&2; exit 2 ;; esac

CG=""; V=""
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
  CG=/sys/fs/cgroup/$SLICE; V=2
elif [ -d /sys/fs/cgroup/memory ]; then
  CG=$SLICE; V=1
fi
[ -n "$V" ] || { echo "bench.sh: no cgroup filesystem under /sys/fs/cgroup" >&2; exit 1; }
if [ "$V" = 2 ] && [ ! -d "$CG" ]; then echo "bench.sh: $CG not found: is Kernelis installed and running (systemctl status $SLICE)?" >&2; exit 1; fi

v1() {  # CONTROLLER FILE
  local d
  for d in "/sys/fs/cgroup/$1/$CG" "/sys/fs/cgroup/cpu,cpuacct/$CG" "/sys/fs/cgroup/cpuacct,cpu/$CG"; do
    [ -r "$d/$2" ] && { cat "$d/$2"; return; }
  done
}

# one sample: cpu_usec mem_bytes anon_bytes peak_bytes read_bytes write_bytes sent_metrics sent_logs time_ns
sample() {
  local cpu mem anon peak rd wr sm sl
  if [ "$V" = 2 ]; then
    cpu=$(awk '$1 == "usage_usec" {print $2}' "$CG/cpu.stat" 2>/dev/null)
    mem=$(cat "$CG/memory.current" 2>/dev/null)
    anon=$(awk '$1 == "anon" {print $2}' "$CG/memory.stat" 2>/dev/null)
    peak=$(cat "$CG/memory.peak" 2>/dev/null || echo -1)
    read -r rd wr < <(awk '{for (i = 2; i <= NF; i++) {split($i, kv, "="); if (kv[1] == "rbytes") r += kv[2]; if (kv[1] == "wbytes") w += kv[2]}} END {print r + 0, w + 0}' "$CG/io.stat" 2>/dev/null)
  else
    cpu=$(v1 cpuacct cpuacct.usage); cpu=$(( ${cpu:-0} / 1000 ))
    mem=$(v1 memory memory.usage_in_bytes)
    anon=$(v1 memory memory.stat | awk '$1 == "total_rss" {print $2}')
    peak=$(v1 memory memory.max_usage_in_bytes)
    read -r rd wr < <(v1 blkio blkio.throttle.io_service_bytes | awk '$2 == "Read" {r += $3} $2 == "Write" {w += $3} END {print r + 0, w + 0}')
  fi
  sm=$(curl -fsS --max-time 5 "http://$VMAGENT/metrics" 2>/dev/null | awk '/^vmagent_remotewrite_bytes_sent_total[{ ]/ {s += $NF} END {printf "%d", s}')
  sl=$(curl -fsS --max-time 5 "http://$NODE/metrics" 2>/dev/null | awk '/^axioryn_log_shipped_bytes_total[{ ]/ {s += $NF} END {printf "%d", s}')
  echo "${cpu:-0} ${mem:-0} ${anon:-0} ${peak:--1} ${rd:-0} ${wr:-0} ${sm:-0} ${sl:-0} $(date +%s%N)"
}

echo "Kernelis resource use: $SLICE (cgroup v$V), $MINUTES x ${INTERVAL}s, started $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "host: $(nproc 2>/dev/null || echo '?') CPUs, $(awk '/^MemTotal:/ {printf "%d MB", $2 / 1024}' /proc/meminfo) RAM, kernel $(uname -r)"
limit=$( { [ "$V" = 2 ] && cat "$CG/memory.max"; } 2>/dev/null || v1 memory memory.limit_in_bytes || true)
quota=$( { [ "$V" = 2 ] && cat "$CG/cpu.max"; } 2>/dev/null || true)
echo "slice limits: memory ${limit:-?} bytes, cpu.max ${quota:-?}"
[ "$(curl -fsS --max-time 5 -o /dev/null -w '%{http_code}' "http://$VMAGENT/metrics" 2>/dev/null || true)" = 200 ] || echo "note: vmagent not answering on $VMAGENT: metrics bytes read as 0"
echo
printf '%-6s %8s %9s %9s %11s %11s %11s %11s\n' row cpu% mem_MB anon_MB read_KB/m wrote_KB/m sent_KB/m logs_KB/m
prev=$(sample)
rows=""
for i in $(seq 1 "$MINUTES"); do
  sleep "$INTERVAL"
  cur=$(sample)
  row=$(awk -v p="$prev" -v c="$cur" -v t="$INTERVAL" -v i="$i" 'BEGIN {
    split(p, a, " "); split(c, b, " ")
    dt = (b[9] - a[9]) / 1e9; if (dt <= 0) dt = t   # the real time between samples (sleep + sampling)
    m = 60 / dt                                      # per minute
    printf "%d %.1f %.1f %.1f %.1f %.1f %.1f %.1f %s", i, (b[1] - a[1]) / (dt * 1e6) * 100, b[2] / 1048576, b[3] / 1048576,
      (b[5] - a[5]) / 1024 * m, (b[6] - a[6]) / 1024 * m, ((b[7] - a[7]) + (b[8] - a[8])) / 1024 * m, (b[8] - a[8]) / 1024 * m, b[4]
  }')
  rows="$rows$row"$'\n'
  # shellcheck disable=SC2086
  printf '%-6s %8s %9s %9s %11s %11s %11s %11s\n' $(echo "$row" | cut -d' ' -f1-8)
  prev=$cur
done

echo
printf '%s' "$rows" | awk -v t="$INTERVAL" '
  NF { n++; for (k = 2; k <= 8; k++) { s[k] += $k; if (n == 1 || $k > m[k]) m[k] = $k }; peak = $9 }
  END {
    if (!n) exit
    printf "summary over %d x %ds\n", n, t
    printf "  CPU            avg %.1f%%  max %.1f%% of one core\n", s[2] / n, m[2]
    printf "  memory         avg %.0f MB  max %.0f MB (anon avg %.0f, max %.0f)", s[3] / n, m[3], s[4] / n, m[4]
    if (peak >= 0) printf "; peak since the slice started %.0f MB", peak / 1048576
    printf "\n"
    printf "  disk read      avg %.0f KB/min  max %.0f KB/min\n", s[5] / n, m[5]
    printf "  disk write     avg %.0f KB/min  max %.0f KB/min\n", s[6] / n, m[6]
    printf "  sent           avg %.0f KB/min (logs %.0f KB/min), max %.0f KB/min; at the average: %.1f MB/day\n", s[7] / n, s[8] / n, m[7], s[7] / n * 1440 / 1024
  }'
