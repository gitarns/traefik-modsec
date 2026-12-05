#!/usr/bin/env bash
# Added latency of the WAF middleware: the same requests through Traefik with
# (app.localhost) and without (nowaf.localhost) it. hey runs inside the compose
# network so the Docker VM's port forwarding stays out of the numbers.
#
#   tests/e2e/smoke.sh && tests/load/overhead.sh [requests] [concurrency]
set -euo pipefail
cd "$(dirname "$0")/../.."
n=${1:-5000}
c=${2:-16}
network=traefik-modsec_default
chat='{"model":"alfred-4","messages":[{"role":"user","content":"Summarise the attached meeting notes in five bullet points and list the action items with owners."}]}'

hey() { # host method [body]
  # hey always sends a Content-Type (text/html by default), which CRS rule 920420
  # rejects: use one CRS allows.
  local args=(-n "$n" -c "$c" -host "$1" -m "$2" -H "User-Agent: Mozilla/5.0" -H "Accept: */*")
  if [ -n "${3:-}" ]; then args+=(-T application/json -d "$3"); else args+=(-T application/x-www-form-urlencoded); fi
  docker run --rm --network "$network" -v traefik-modsec-gomod:/go/pkg/mod -v traefik-modsec-gobin:/go/bin \
    golang:1.27.4-bookworm sh -c 'command -v hey >/dev/null || go install github.com/rakyll/hey@v0.1.5 >/dev/null 2>&1; hey "$@"' \
    hey "${args[@]}" http://traefik/
}

summary() { # label < hey output
  awk -v label="$1" '
    /Requests\/sec/ {rps=$2}
    / 50%+ in / {p50=$3*1000}
    / 90%+ in / {p90=$3*1000}
    / 99%+ in / {p99=$3*1000}
    /^ *\[[0-9][0-9][0-9]\][ \t]+[0-9]+ responses/ {gsub(/[ \t]+/, " "); codes=codes $0}
    END {printf "  %-28s %8.0f req/s   p50 %6.2f ms   p90 %6.2f ms   p99 %6.2f ms   %s\n", label, rps, p50, p90, p99, codes}'
}

echo "$n requests, concurrency $c, through Traefik (Docker VM)"
hey nowaf.localhost GET | summary "GET, no WAF"
hey app.localhost GET | summary "GET, WAF"
hey nowaf.localhost POST "$chat" | summary "POST chat JSON, no WAF"
hey app.localhost POST "$chat" | summary "POST chat JSON, WAF"

metrics=$(curl -s http://127.0.0.1:19090/metrics)
awk '/^waf_check_duration_seconds_sum/ {s+=$2} /^waf_check_duration_seconds_count/ {c+=$2}
     END {if (c) printf "  engine time per check (service side, all checks so far): %.3f ms\n", 1000*s/c}' <<<"$metrics"
