#!/usr/bin/env bash
# The k6 mix (tests/load/k6/waf.js) without and with the WAF, at a fixed rate.
# Needs the stack up (tests/e2e/smoke.sh). Runs inside the compose network.
#
#   tests/load/k6.sh [rate req/s] [duration]
set -euo pipefail
cd "$(dirname "$0")/../.."
rate=${1:-500}
duration=${2:-30s}
for host in nowaf.localhost app.localhost; do
  docker run --rm --network traefik-modsec_default -v "$PWD/tests/load/k6:/scripts:ro" \
    -e HOST="$host" -e RATE="$rate" -e DURATION="$duration" grafana/k6:1.8.3 run -q /scripts/waf.js 2>&1 \
    | grep -v '^\s*$' | grep -vE 'level=|thresholds on metrics'
done
