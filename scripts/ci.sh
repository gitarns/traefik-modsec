#!/usr/bin/env bash
# Everything CI runs, in order; hosting-agnostic (any CI that has Docker calls this).
#
#   scripts/ci.sh             checks: CRS, Rust, Helm chart, dashboard
#   scripts/ci.sh --e2e       checks, then end to end (compose stack, go-ftw corpus)
#   scripts/ci.sh --e2e-only  end to end only
#
# The kind test (tests/kind/run.sh) runs separately. The plugin's own checks
# run in its repository; here it is tested end to end at the commit in plugin.lock.
set -euo pipefail
cd "$(dirname "$0")/.."
dev=scripts/dev.sh
mode=${1:-}

step() { printf '\n== %s\n' "$*"; }

if [ "$mode" != "--e2e-only" ]; then
  step "CRS: fetch rules and regression corpus, verify signatures and pinned sha256"
  scripts/fetch-crs.sh --with-tests

  step "Rust: format, lint, test"
  $dev cargo fmt --all --check
  $dev cargo clippy --workspace --all-targets --locked -- -D warnings
  $dev cargo test --workspace --locked

  step "Custom rules example: verdicts"
  examples/custom-rules/test.sh

  step "Helm chart: lint, schemas, rendered configuration loads"
  scripts/chart-check.sh

  step "Grafana dashboard: generated file is up to date"
  python3 deploy/grafana/generate.py >/dev/null
  git diff --quiet -- deploy/grafana deploy/helm/traefik-modsec/files 2>/dev/null \
    || [ ! -d .git ] || { echo "dashboard JSON out of date: run deploy/grafana/generate.py" >&2; exit 1; }
fi

if [ "$mode" = "--e2e" ] || [ "$mode" = "--e2e-only" ]; then
  step "End to end: Traefik + plugin + service (compose)"
  tests/e2e/smoke.sh
  tests/e2e/resilience.sh
  step "CRS corpus end to end (go-ftw): plugin, then ForwardAuth"
  tests/ftw/run.sh
  tests/ftw/run.sh --forwardauth
  docker compose -f deploy/compose/docker-compose.yml --profile ftw down
fi

echo; echo "ci: ok"
