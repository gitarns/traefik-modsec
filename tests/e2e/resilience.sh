#!/usr/bin/env bash
# What clients see when the service is slow, gone, back, or overloaded.
# Needs the stack up (tests/e2e/smoke.sh). The plugin timeout is 200 ms.
set -euo pipefail
cd "$(dirname "$0")/../.."
compose="docker compose -f deploy/compose/docker-compose.yml"
PLUGIN_DIR=$(scripts/fetch-plugin.sh); export PLUGIN_DIR # plugin source Traefik mounts (plugin.lock)
traefik=http://127.0.0.1:18000
admin=http://127.0.0.1:19090
sqli="/items?id=1%27%20OR%201=1--"

pass=0 fail=0
check() { # name want got
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); printf '  ok    %-58s %s\n' "$1" "$3"
  else fail=$((fail + 1)); printf '  FAIL  %-58s got %s, want %s\n' "$1" "$3" "$2"; fi
}
# "<status> <ms>" for a request to host
probe() { curl -s -o /dev/null -w '%{http_code} %{time_total}' -H "Host: $1" "$traefik$2" | awk '{printf "%s %d", $1, $2*1000}'; }
fast() { [ "$1" -le "$2" ] && echo "<= $2 ms" || echo "$1 ms"; }
wait_ready() { for _ in $(seq 1 60); do curl -sf "$admin/readyz" >/dev/null && return; sleep 0.5; done; }
metric() { curl -s "$admin/metrics" | awk -v m="$1" 'index($0, m) == 1 {s += $NF} END {print s + 0}'; }

echo "baseline"
read -r st _ <<<"$(probe app.localhost "$sqli")"; check "SQLi denied" 403 "$st"

echo "service hangs (paused): fail mode applies after the timeout"
$compose pause waf >/dev/null
read -r st ms <<<"$(probe app.localhost "$sqli")"
check "fail open: request passes" 200 "$st"; check "fail open: within timeout + margin" "<= 600 ms" "$(fast "$ms" 600)"
read -r st ms <<<"$(probe closed.localhost /)"
check "fail closed: 503" 503 "$st"; check "fail closed: within timeout + margin" "<= 600 ms" "$(fast "$ms" 600)"
$compose unpause waf >/dev/null
read -r st _ <<<"$(probe app.localhost "$sqli")"; check "unpaused: SQLi denied again" 403 "$st"

echo "service gone (stopped)"
$compose stop -t 5 waf >/dev/null
read -r st ms <<<"$(probe app.localhost "$sqli")"
check "fail open: request passes" 200 "$st"; check "fail open: fast" "<= 600 ms" "$(fast "$ms" 600)"
read -r st _ <<<"$(probe closed.localhost /)"; check "fail closed: 503" 503 "$st"

echo "service back"
$compose start waf >/dev/null; wait_ready
ok=""; for _ in $(seq 1 20); do read -r st _ <<<"$(probe app.localhost "$sqli")"; [ "$st" = 403 ] && { ok=403; break; }; sleep 0.5; done
check "SQLi denied again within 10 s of readiness" 403 "${ok:-$st}"

echo "overload: max 1 check in flight, 32 concurrent clients"
WAF_MAX_INFLIGHT=1 $compose up -d waf >/dev/null; wait_ready
before=$(metric 'waf_overload_total')
out=$(docker run --rm --network traefik-modsec_default -v traefik-modsec-gomod:/go/pkg/mod -v traefik-modsec-gobin:/go/bin \
  golang:1.27.4-bookworm sh -c 'command -v hey >/dev/null || go install github.com/rakyll/hey@v0.1.5 >/dev/null 2>&1;
  hey -n 3200 -c 32 -host app.localhost -m POST -T application/json -H "User-Agent: Mozilla/5.0" -H "Accept: */*" \
    -d "{\"messages\":[{\"role\":\"user\",\"content\":\"Summarise the meeting notes in five bullet points.\"}]}" http://traefik/')
after=$(metric 'waf_overload_total')
codes=$(awk '/^ *\[[0-9]{3}\]/ {gsub(/[\[\]]/, "", $1); printf "%s:%s ", $1, $2}' <<<"$out")
check "service refused checks (waf_overload_total grew)" yes "$([ "$after" -gt "$before" ] && echo yes || echo "no ($before -> $after)")"
check "clients only saw 200 (fail open)" "200:3200 " "$codes"
$compose up -d waf >/dev/null; wait_ready
printf '  info  overload refusals during the run: %s of 3200\n' "$((after - before))"

echo
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
