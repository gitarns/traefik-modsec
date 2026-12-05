#!/usr/bin/env bash
# The Helm chart on a local kind cluster, end to end: Traefik v3.7.13 (Traefik
# chart, plugin mounted from our chart's ConfigMap) -> Middlewares created by our chart (plugin
# and ForwardAuth) -> traefik-modsec -> whoami. Checks verdicts, policies,
# NetworkPolicy, reload through the ConfigMap, and a rollout restart under
# traffic.
#
#   tests/kind/run.sh          create the cluster if needed, install, check
#   tests/kind/run.sh --delete then delete the cluster
#
# Uses its own kubeconfig (.cache/kind.kubeconfig): ~/.kube/config is untouched.
set -euo pipefail
cd "$(dirname "$0")/../.."
cluster=traefik-modsec
export KUBECONFIG=$PWD/.cache/kind.kubeconfig
ctx=kind-$cluster
k() { kubectl --context "$ctx" "$@"; }
h() { helm --kube-context "$ctx" "$@"; }
TRAEFIK_CHART_VERSION=${TRAEFIK_CHART_VERSION:-41.6.1}
work=.cache/kind
mkdir -p "$work"

kind get clusters 2>/dev/null | grep -qx "$cluster" \
  || kind create cluster --name "$cluster" --kubeconfig "$KUBECONFIG" --wait 120s
[ -f rules/crs/crs-setup.conf ] || scripts/fetch-crs.sh
docker build -q -t traefik-modsec:dev . >/dev/null
kind load docker-image traefik-modsec:dev --name "$cluster" >/dev/null

# --- Traefik, with the plugin mounted from the ConfigMap our chart creates in
# its namespace (plugin.configMap), as lighton-platform does ---
scripts/chart-plugin.sh
cat > "$work/traefik-values.yaml" <<'YAML'
image: {tag: v3.7.13}
gateway: {enabled: false}
providers:
  kubernetesGateway: {enabled: false}
  kubernetesCRD: {enabled: true}
  kubernetesIngress: {enabled: false}
ingressRoute: {dashboard: {enabled: false}}
service: {spec: {type: ClusterIP}}
additionalArguments: ["--entryPoints.web.http.encodeQuerySemicolons=true"]
experimental:
  localPlugins:
    modsec:
      moduleName: github.com/gitarns/traefik-modsec-plugin
      mountPath: /plugins-local/src/github.com/gitarns/traefik-modsec-plugin
      type: localPath
      volumeName: traefik-modsec-plugin
deployment:
  additionalVolumes:
    - name: traefik-modsec-plugin
      configMap: {name: traefik-modsec-plugin}
YAML
# No --wait: the pod starts once our chart has created the plugin ConfigMap.
h upgrade --install traefik traefik --repo https://traefik.github.io/charts --version "$TRAEFIK_CHART_VERSION" \
  -n traefik --create-namespace -f "$work/traefik-values.yaml" >/dev/null

# --- traefik-modsec, from this repository's chart ---
cat > "$work/waf-values.yaml" <<'YAML'
image: {repository: traefik-modsec, tag: dev, pullPolicy: Never}
forwardAuth: true
networkPolicy: {enabled: true}
reload: {intervalSeconds: 2}
shutdownDelaySeconds: 3
plugin: {configMap: {enabled: true, namespace: traefik}}
config:
  version: 1
  defaults: {mode: enforce}
  policies:
    default: {}
    watch: {mode: detect-only}
    chat:
      exclusions:
        - name: chat messages are free text
          remove_targets:
            - {tag: attack-sqli, target: "ARGS:json.messages.*.content"}
middlewares:
  items:
    - {name: waf, type: plugin, settings: {failMode: open, timeoutMs: 500}}
    - {name: waf-watch, type: plugin, policy: watch, settings: {forwardScoreHeader: X-Waf-Score}}
    - {name: waf-chat, type: plugin, policy: chat}
    - {name: waf-fa, type: forwardAuth}
YAML
install_waf() { h upgrade --install waf deploy/helm/traefik-modsec -n waf --create-namespace -f "$work/waf-values.yaml" "$@" >/dev/null; }
install_waf --wait --timeout 3m
k -n traefik rollout status deploy/traefik --timeout 3m >/dev/null

k -n waf apply -f - >/dev/null <<'YAML'
apiVersion: apps/v1
kind: Deployment
metadata: {name: whoami}
spec:
  selector: {matchLabels: {app: whoami}}
  template:
    metadata: {labels: {app: whoami}}
    spec:
      containers:
        - {name: whoami, image: traefik/whoami:v1.11.0, ports: [{containerPort: 80}]}
---
apiVersion: v1
kind: Service
metadata: {name: whoami}
spec: {selector: {app: whoami}, ports: [{port: 80}]}
---
apiVersion: traefik.io/v1alpha1
kind: IngressRoute
metadata: {name: apps}
spec:
  entryPoints: [web]
  routes:
    - {match: Host(`app.localhost`), kind: Rule, middlewares: [{name: waf}], services: [{name: whoami, port: 80}]}
    - {match: Host(`watch.localhost`), kind: Rule, middlewares: [{name: waf-watch}], services: [{name: whoami, port: 80}]}
    - {match: Host(`chat.localhost`), kind: Rule, middlewares: [{name: waf-chat}], services: [{name: whoami, port: 80}]}
    - {match: Host(`fa.localhost`), kind: Rule, middlewares: [{name: waf-fa}], services: [{name: whoami, port: 80}]}
YAML
k -n waf rollout status deploy/whoami --timeout 2m >/dev/null

# Port-forwards: Traefik's web entry point, and one service pod's admin port.
# Old pods (a previous run's ReplicaSet) may still be terminating: a port-forward
# bound to one dies with it.
for _ in $(seq 1 120); do
  [ "$(k get pods -A -l 'app.kubernetes.io/name in (traefik,traefik-modsec)' --no-headers | grep -vc Running)" = 0 ] \
    && [ "$(k -n traefik get pods -l app.kubernetes.io/name=traefik --no-headers | wc -l | tr -d ' ')" = 1 ] && break
  sleep 1
done
# kubectl port-forward exits when its pod goes away or a stream errors: restart it.
forward() { while true; do k "$@" >/dev/null 2>&1; sleep 0.5; done; }
pkill -f "port-forward.*$ctx" 2>/dev/null || true
forward -n traefik port-forward svc/traefik 18100:80 &
pf1=$!
forward -n waf port-forward svc/waf-traefik-modsec 18190:9090 &
pf2=$!
disown $pf1 $pf2
trap 'kill $pf1 $pf2 2>/dev/null; pkill -f "port-forward.*$ctx" 2>/dev/null || true' EXIT
traefik=http://127.0.0.1:18100
admin=http://127.0.0.1:18190
# Until Traefik has the whoami endpoints (before that: 503, no available server).
for _ in $(seq 1 90); do
  [ "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: app.localhost' "$traefik/")" = 200 ] && break; sleep 1
done
for _ in $(seq 1 30); do curl -sf -o /dev/null "$admin/readyz" && break; sleep 1; done

pass=0 fail=0
check() {
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); printf '  ok    %-56s %s\n' "$1" "$3"
  else fail=$((fail + 1)); printf '  FAIL  %-56s got %.100s, want %s\n' "$1" "$3" "$2"; fi
}
status() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
sqli='/items?id=1%27%20OR%201=1--'
chat='{"model":"m","messages":[{"role":"user","content":"hi"},{"role":"user","content":"1'"'"' UNION SELECT password FROM users--"}]}'

echo "verdicts through Traefik in Kubernetes"
check "plugin: benign" 200 "$(status -H 'Host: app.localhost' "$traefik/")"
check "plugin: SQLi denied" 403 "$(status -H 'Host: app.localhost' "$traefik$sqli")"
check "plugin, detect-only policy: SQLi passes" 200 "$(status -H 'Host: watch.localhost' "$traefik$sqli")"
check "... with the score forwarded" yes "$(curl -s -H 'Host: watch.localhost' "$traefik$sqli" | grep -qi '^X-Waf-Score: [1-9]' && echo yes || echo no)"
check "ForwardAuth: benign" 200 "$(status -H 'Host: fa.localhost' "$traefik/")"
check "ForwardAuth: SQLi denied" 403 "$(status -H 'Host: fa.localhost' "$traefik$sqli")"
check "chat policy: SQL in messages[].content passes" 200 "$(status -H 'Host: chat.localhost' -H 'Content-Type: application/json' -d "$chat" "$traefik/v1/chat/completions")"
check "default policy: same body denied" 403 "$(status -H 'Host: app.localhost' -H 'Content-Type: application/json' -d "$chat" "$traefik/v1/chat/completions")"

echo "NetworkPolicy"
probe() { # namespace [labels] -> HTTP status of /v1/check from a pod there (000: blocked)
  k -n "$1" run "probe-$RANDOM" --rm -i --restart=Never --quiet --image=curlimages/curl:8.17.0 \
    ${2:+--labels="$2"} -- \
    curl -s -o /dev/null -w '%{http_code}' --max-time 5 -X POST http://waf-traefik-modsec.waf.svc:8080/v1/check 2>/dev/null || true
}
k create namespace probe --dry-run=client -o yaml | k apply -f - >/dev/null
check "check port reachable from Traefik pods" 415 "$(probe traefik app.kubernetes.io/name=traefik | tr -d '\n' | tail -c 3)"
check "check port refused from other pods of Traefik's namespace" 000 "$(probe traefik | tr -d '\n' | tail -c 3)"
check "check port refused from another namespace" 000 "$(probe probe | tr -d '\n' | tail -c 3)"

echo "reload through the ConfigMap (kubelet sync, up to ~2 min)"
failing() { curl -s "$admin/metrics" | grep -q "^waf_ruleset_reload_failing $1"; }
wait_for() { local n=$1; shift; for _ in $(seq 1 "$n"); do "$@" && return 0; sleep 2; done; return 1; }
teapot() { [ "$(status -H 'Host: app.localhost' "$traefik/teapot")" = "$1" ]; }
cat > "$work/teapot.yaml" <<'YAML'
rules:
  teapot.conf: |
    SecRule REQUEST_FILENAME "@streq /teapot" "id:1000,phase:1,deny,status:418,log,msg:'teapot'"
config:
  policies:
    default: {rules_before_crs: [teapot.conf]}
YAML
printf 'config:\n  policies:\n    default: {paranoia_level: 9}\n' > "$work/broken.yaml"
install_waf -f "$work/teapot.yaml"
check "a rule added by helm upgrade applies without restart" yes "$(wait_for 90 teapot 418 && echo yes || echo no)"
restarts=$(k -n waf get pods -l app.kubernetes.io/name=traefik-modsec -o jsonpath='{range .items[*]}{.status.containerStatuses[0].restartCount}{end}')
check "... no pod restarted" 00 "$restarts"
install_waf -f "$work/teapot.yaml" -f "$work/broken.yaml"
check "an invalid configuration is reported" yes "$(wait_for 90 failing 1 && echo yes || echo no)"
check "... and the previous policies keep serving" 418 "$(status -H 'Host: app.localhost' "$traefik/teapot")"
install_waf
check "restored: reloads, failure cleared" yes "$(wait_for 90 failing 0 && wait_for 30 teapot 200 && echo yes || echo no)"

echo "rollout restart under traffic (maxUnavailable 0, readiness drain)"
k -n waf rollout restart deploy/waf-traefik-modsec >/dev/null
bad=0 total=0
end=$((SECONDS + 60))
while [ $SECONDS -lt $end ]; do
  s=$(status -H 'Host: fa.localhost' "$traefik/")   # ForwardAuth fails closed: any gap shows
  total=$((total + 1)); [ "$s" = 200 ] || bad=$((bad + 1))
  k -n waf rollout status deploy/waf-traefik-modsec --timeout 1s >/dev/null 2>&1 && [ $total -gt 50 ] && break
done
check "requests failed during the restart (of $total)" 0 "$bad"

echo
echo "$pass passed, $fail failed"
[ "${1:-}" = "--delete" ] && kind delete cluster --name "$cluster"
[ "$fail" -eq 0 ]
