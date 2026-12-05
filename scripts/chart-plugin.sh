#!/usr/bin/env bash
# Copy the plugin source (plugin.lock, or PLUGIN_DIR) into the Helm chart's
# files/plugin/, for its optional ConfigMap (values plugin.configMap). Run
# before packaging or installing the chart from this directory.
set -euo pipefail
cd "$(dirname "$0")/.."
src=$(scripts/fetch-plugin.sh)
dst=deploy/helm/traefik-modsec/files/plugin
rm -rf "$dst" && mkdir -p "$dst"
cp "$src"/{go.mod,.traefik.yml,modsec.go,LICENSE} "$dst/"
commit=$(git -C "$src" rev-parse HEAD 2>/dev/null || echo unknown)
[ -z "$(git -C "$src" status --porcelain 2>/dev/null)" ] || commit="$commit-dirty"
echo "$commit" > "$dst/COMMIT"
echo "chart: plugin $commit in $dst" >&2
