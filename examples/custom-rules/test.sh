#!/usr/bin/env bash
# Runs the service with this example's waf.yaml and checks each rule's effect
# (through /v1/forwardauth, which takes the request as headers). Run by scripts/ci.sh.
set -euo pipefail
cd "$(dirname "$0")/../.."
for d in /opt/homebrew/opt/rustup/bin /usr/local/opt/rustup/bin "$HOME/.cargo/bin"; do [ -d "$d" ] && PATH="$d:$PATH"; done
cargo build -q -p waf-service
WAF_CONFIG=examples/custom-rules/waf.yaml WAF_RULES_DIR=rules WAF_FORWARDAUTH=true \
  WAF_LISTEN=127.0.0.1:18480 WAF_ADMIN_LISTEN=127.0.0.1:18490 WAF_LOG_FORMAT=text \
  target/debug/traefik-modsec >/dev/null 2>&1 &
pid=$!
trap 'kill $pid 2>/dev/null || true' EXIT
for _ in $(seq 1 120); do curl -sf -o /dev/null http://127.0.0.1:18490/readyz && break; sleep 0.5; done

fail=0
check() { # name want uri [user-agent]
  local got
  got=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18480/v1/forwardauth \
    -H 'X-Forwarded-Method: GET' -H "X-Forwarded-Uri: $3" -H 'X-Forwarded-Host: example.com' \
    -H 'X-Forwarded-Proto: https' -H 'X-Forwarded-For: 203.0.113.7' -H 'Accept: */*' \
    -H "User-Agent: ${4:-Mozilla/5.0}")
  if [ "$got" = "$2" ]; then printf '  ok    %-44s %s\n' "$1" "$got"
  else printf '  FAIL  %-44s got %s, want %s\n' "$1" "$got" "$2"; fail=1; fi
}
echo "examples/custom-rules"
check "benign" 200 /
check "1000: scanner user agent denied" 403 / "sqlmap/1.8"
check "1001: /internal/ scores 5, threshold 5" 403 /internal/x
check "1100: SQL in q on /search excluded" 200 "/search?q=1%27%20OR%201=1--"
check "the same SQL elsewhere still denied" 403 "/other?q=1%27%20OR%201=1--"
exit $fail
