#!/usr/bin/env bash
# End-to-end checks through Traefik + plugin + service + whoami (deploy/compose).
#
#   tests/e2e/smoke.sh          build, start, check (leaves the stack running)
#   tests/e2e/smoke.sh --down   then stop it
set -euo pipefail
cd "$(dirname "$0")/../.."
compose="docker compose -f deploy/compose/docker-compose.yml"
PLUGIN_DIR=$(scripts/fetch-plugin.sh); export PLUGIN_DIR # plugin source Traefik mounts (plugin.lock)
traefik=http://127.0.0.1:18000
admin=http://127.0.0.1:19090

[ -f rules/crs/crs-setup.conf ] || scripts/fetch-crs.sh
token=deploy/compose/waf-token
[ -s "$token" ] || { openssl rand -hex 24 > "$token"; chmod 644 "$token"; }

config=.cache/compose-config
mkdir -p "$config" && cp deploy/compose/waf.yaml "$config/waf.yaml" && rm -f "$config/teapot.conf"

$compose build -q
$compose up -d
# Recreate Traefik so it reloads the plugin source and routes (file watches do
# not cross the Docker VM's bind mounts reliably), and the service so its
# counters start from zero (the reload checks count reloads).
$compose up -d --force-recreate --no-deps waf traefik
for _ in $(seq 1 60); do curl -sf "$admin/readyz" >/dev/null && break; sleep 1; done
for _ in $(seq 1 30); do curl -sf -o /dev/null -H 'Host: nowaf.localhost' "$traefik/" && break; sleep 1; done
for _ in $(seq 1 60); do curl -sf -o /dev/null -H 'Host: app.localhost' "$traefik/upload" && break; sleep 1; done  # bodyhash compiles at start

pass=0 fail=0
check() { # name expected-status actual-status
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); printf '  ok    %-52s %s\n' "$1" "$3"
  else fail=$((fail + 1)); printf '  FAIL  %-52s got %.120s, want %s\n' "$1" "$3" "$2"; fi
}
status() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
app=(-H 'Host: app.localhost')

echo "verdicts"
check "GET / (benign)" 200 "$(status "${app[@]}" "$traefik/")"
check "GET SQLi in query" 403 "$(status "${app[@]}" "$traefik/items?id=1%27%20OR%201=1--")"
check "GET XSS in query" 403 "$(status "${app[@]}" "$traefik/?q=%3Cscript%3Ealert(1)%3C/script%3E")"
check "GET path traversal" 403 "$(status "${app[@]}" "$traefik/download?file=../../../../etc/passwd")"
check "POST JSON SQLi in body" 403 "$(status "${app[@]}" -H 'Content-Type: application/json' \
  -d '{"q":"1'"'"' UNION SELECT password FROM users--"}' "$traefik/search")"
check "POST JSON chat prompt (benign)" 200 "$(status "${app[@]}" -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"Summarise this contract in three bullet points."}]}' "$traefik/v1/chat/completions")"
check "skipPaths /healthz with SQLi" 200 "$(status "${app[@]}" "$traefik/healthz?id=1%27%20OR%201=1--")"

echo "deny response"
body=$(curl -s "${app[@]}" -H 'X-Request-Id: e2e-123' "$traefik/items?id=1%27%20OR%201=1--")
check "deny body carries the request id, no rule ids" yes \
  "$( [[ $body == *'"id":"e2e-123"'* && $body != *942* ]] && echo yes || echo "no: $body")"

echo "bodies (maxBodyBytes 64 KiB)"
dir=$(mktemp -d .cache/e2e.XXXXXX 2>/dev/null || { mkdir -p .cache; mktemp -d .cache/e2e.XXXXXX; })
trap 'rm -rf "$dir"' EXIT
# Form-encoded: CRS rule 920420 blocks content types outside its allow-list (text/plain is not on it).
# /upload goes to bodyhash, which answers "<length> <sha256>" of what it received.
{ printf 'data='; head -c 299995 /dev/zero | tr '\0' 'a'; } > "$dir/big"
want="300000 $(shasum -a 256 < "$dir/big" | cut -d' ' -f1)"
for mode in content-length chunked; do
  extra=(); [ $mode = chunked ] && extra=(-H 'Transfer-Encoding: chunked')
  curl -s "${app[@]}" ${extra[@]+"${extra[@]}"} -H 'Content-Type: application/x-www-form-urlencoded' \
    --data-binary @"$dir/big" "$traefik/upload" > "$dir/echo"
  check "300 KB body ($mode) reaches the backend intact" "$want" "$(cat "$dir/echo")"
done
{ head -c 70000 /dev/zero | tr '\0' 'a'; printf '&q=1%%27%%20UNION%%20SELECT%%20password%%20FROM%%20users--'; } > "$dir/late"
check "attack past maxBodyBytes is not inspected" 200 "$(status "${app[@]}" \
  -H 'Content-Type: application/x-www-form-urlencoded' --data-binary @"$dir/late" "$traefik/form")"
{ printf 'q=1%%27%%20UNION%%20SELECT%%20password%%20FROM%%20users--&pad='; head -c 70000 /dev/zero | tr '\0' 'a'; } > "$dir/early"
check "attack inside maxBodyBytes of a larger body" 403 "$(status "${app[@]}" \
  -H 'Content-Type: application/x-www-form-urlencoded' --data-binary @"$dir/early" "$traefik/form")"

echo "fail modes (service unreachable)"
check "failMode open passes" 200 "$(status -H 'Host: open-dead.localhost' "$traefik/?id=1%27%20OR%201=1--")"
check "failMode closed answers 503" 503 "$(status -H 'Host: closed-dead.localhost' "$traefik/")"

echo "policies"
check "detect-only policy lets SQLi through" 200 "$(status -H 'Host: watch.localhost' "$traefik/items?id=1%27%20OR%201=1--")"
seen=$(curl -s -H 'Host: watch.localhost' "$traefik/items?id=1%27%20OR%201=1--")
check "... and forwards its score to the backend" yes "$(grep -qi '^X-Waf-Score: [1-9]' <<<"$seen" && echo yes || echo no)"

echo "hot reload (WAF_RELOAD_INTERVAL 1s)"
wait_for() { # seconds command...: until the command succeeds
  local n=$1; shift
  for _ in $(seq 1 "$n"); do "$@" && return 0; sleep 1; done; return 1
}
teapot() { [ "$(status "${app[@]}" "$traefik/teapot")" = "$1" ]; }
failing() { curl -s "$admin/metrics" | grep -q "^waf_ruleset_reload_failing $1"; }
printf '%s\n' 'SecRule REQUEST_FILENAME "@streq /teapot" "id:1000,phase:1,deny,status:418,log,msg:'"'"'teapot'"'"'"' > "$config/teapot.conf"
cat > "$config/waf.yaml" <<'YAML'
version: 1
defaults: {mode: enforce}
policies:
  default: {rules_before_crs: [teapot.conf]}
  watch: {mode: detect-only}
YAML
check "a new rule file applies without restart" yes "$(wait_for 20 teapot 418 && echo yes || echo no)"
echo 'version: 1
policies: [broken' > "$config/waf.yaml"
check "a broken configuration is reported" yes "$(wait_for 20 failing 1 && echo yes || echo no)"
check "... and the previous policies keep serving" 418 "$(status "${app[@]}" "$traefik/teapot")"
check "... still blocking" 403 "$(status "${app[@]}" "$traefik/items?id=1%27%20OR%201=1--")"
cp deploy/compose/waf.yaml "$config/waf.yaml"
check "fixed: reloads, failure cleared" yes "$(wait_for 20 failing 0 && teapot 200 && echo yes || echo no)"

echo "service"
metrics=$(curl -s "$admin/metrics")
check "reloads counted" yes "$(grep -q 'waf_ruleset_reloads_total{result="failure"} 1' <<<"$metrics" && grep -q 'waf_ruleset_reloads_total{result="success"} 2' <<<"$metrics" && echo yes || echo no)"
check "metrics count denies" yes "$(grep -q 'waf_checks_total{policy="default",action="deny"}' <<<"$metrics" && echo yes || echo no)"
check "no token errors (plugin sends the token)" no "$(grep -q 'reason="unauthorized"' <<<"$metrics" && echo yes || echo no)"
logs=$($compose logs waf 2>/dev/null)
check "audit events on stdout" yes "$(grep -q '"type":"waf.audit"' <<<"$logs" && echo yes || echo no)"

echo
echo "$pass passed, $fail failed"
[ "${1:-}" = "--down" ] && $compose down
[ "$fail" -eq 0 ]
