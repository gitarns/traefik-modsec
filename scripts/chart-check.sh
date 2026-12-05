#!/usr/bin/env bash
# Helm chart checks: lint, render (defaults and every option on), validate the
# manifests against the Kubernetes and CRD schemas (kubeconform), and load the
# rendered waf.yaml and rules in the service (--check).
#
#   scripts/chart-check.sh
set -euo pipefail
cd "$(dirname "$0")/.."
chart=deploy/helm/traefik-modsec
out=.cache/chart # under the repository: Docker on macOS shares /Users only
KUBECONFORM_IMAGE=${KUBECONFORM_IMAGE:-ghcr.io/yannh/kubeconform:v0.7.0}
rm -rf "$out" && mkdir -p "$out/config"
scripts/chart-plugin.sh

helm lint --strict "$chart"
helm lint --strict "$chart" -f "$chart/ci/full-values.yaml"
helm template t "$chart" -n waf > "$out/default.yaml"
helm template t "$chart" -n waf -f "$chart/ci/full-values.yaml" > "$out/full.yaml"

docker run --rm -v "$PWD/$out:/s:ro" "$KUBECONFORM_IMAGE" -strict -summary \
  -kubernetes-version 1.31.0 -schema-location default \
  -schema-location 'https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json' \
  /s/default.yaml /s/full.yaml

python3 - "$out/full.yaml" "$out/config" <<'PY'
import sys, yaml
for doc in yaml.safe_load_all(open(sys.argv[1])):
    if doc and doc["kind"] == "ConfigMap":
        for name, text in doc["data"].items():
            open(f"{sys.argv[2]}/{name}", "w").write(text)
PY
WAF_CONFIG="$out/config/waf.yaml" WAF_RULES_DIR=rules WAF_LOG_FORMAT=text \
  scripts/dev.sh cargo run -q -p waf-service -- --check
echo "chart checks passed"
