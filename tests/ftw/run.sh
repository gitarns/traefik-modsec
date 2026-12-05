#!/usr/bin/env bash
# The CRS regression corpus end to end: go-ftw -> Traefik (ftw entry point)
# -> plugin -> waf-ftw (corpus setup, ftw log) -> httpbin. Then compare
# test by test with the in-process mapping harness (crs_corpus.rs).
#
#   tests/ftw/run.sh [--forwardauth] [extra go-ftw args, e.g. -i '^920']
#
# --forwardauth: through Traefik's ForwardAuth middleware and /v1/forwardauth
# instead of the plugin (entry point :8082, its own known gaps).
set -euo pipefail
cd "$(dirname "$0")/../.."
variant="" port=18081
if [ "${1:-}" = "--forwardauth" ]; then
  variant="-forwardauth" port=18082
  shift
fi
compose="docker compose -f deploy/compose/docker-compose.yml --profile ftw"
PLUGIN_DIR=$(scripts/fetch-plugin.sh); export PLUGIN_DIR # plugin source Traefik mounts (plugin.lock)
GO_FTW_VERSION=${GO_FTW_VERSION:-v2.7.0}

[ -d rules/crs-tests/tests ] || scripts/fetch-crs.sh --with-tests
token=deploy/compose/waf-token
[ -s "$token" ] || { openssl rand -hex 24 > "$token"; chmod 644 "$token"; }
mkdir -p .cache/ftw-log && chmod 777 .cache/ftw-log && : > .cache/ftw-log/ftw.log && : > .cache/ftw-log/requests.jsonl
chmod 666 .cache/ftw-log/ftw.log .cache/ftw-log/requests.jsonl

$compose build -q
$compose up -d
# Recreate waf-ftw so it reopens the truncated logs (append through the VM's file
# sharing does not survive truncation), and Traefik so it reloads plugin and routes.
$compose up -d --force-recreate --no-deps waf-ftw traefik
for _ in $(seq 1 60); do
  curl -s -o /dev/null -w '%{http_code}' -H 'X-CRS-Test: ready' "http://127.0.0.1:$port/status/200" | grep -q 200 \
    && grep -q 'X-CRS-Test ready' .cache/ftw-log/ftw.log && break
  sleep 1
done

echo "go-ftw $GO_FTW_VERSION: running the corpus${variant:+ through ForwardAuth} (a few minutes)"
# 959100 and 980170 test response-phase rules (no response inspection: PLAN.md §1),
# and use retry_once, which makes go-ftw abort the whole run when it fails twice.
result=.cache/ftw-result$variant.json
rm -f "$result"
go run "github.com/coreruleset/go-ftw/v2@$GO_FTW_VERSION" run --config "tests/ftw/.ftw$variant.yaml" \
  -d rules/crs-tests/tests -e '^(959100|980170)-' -o json -f "$result" "$@" \
  >/dev/null 2>.cache/ftw-stderr.log || true
[ -s "$result" ] || { echo "go-ftw produced no result, see .cache/ftw-stderr.log" >&2; exit 1; }

echo "mapping harness: per-test report"
WAF_CORPUS_REPORT="$PWD/.cache/corpus-report.json" scripts/dev.sh cargo test -q -p waf-core --test crs_corpus >/dev/null

python3 -I tests/ftw/compare.py "$result" .cache/corpus-report.json "tests/ftw/known-gaps$variant.txt"
