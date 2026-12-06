# traefik-modsec: implementation plan

A web application firewall (WAF) for Traefik:

- **Rule engine:** written in Rust, compatible with standard ModSecurity rules and the OWASP Core Rule
  Set (CRS).
- **Request flow:** Traefik hands each request to it through a small Go plugin, or through Traefik's
  built-in ForwardAuth.

Status: plan, 2026-12-05. The repository is not created yet (hosting and visibility undecided).

## 1. Goals and non-goals

**Goals**

- Inspect HTTP requests that go through Traefik against the OWASP CRS (v4) and custom SecLang rules;
  allow or block them.
- Inspect in a separate pod: Traefik stays a router, and the WAF scales and fails on its own.
- Detection-only mode, paranoia level, anomaly threshold and rule exclusions, per policy (per host or
  route).
- Behaviour on WAF failure is configurable (fail open or fail closed), with tight timeouts.
- Ready for operations: JSON audit events, Prometheus metrics, health probes, rule reload without a
  restart, a hardened container, a Helm chart.
- Measured, not assumed: CRS conformance through the whole chain, latency and throughput in CI.

**Non-goals (v1)**

- Writing a rule engine: we use [`zentinel-modsec`](https://codeberg.org/zentinelproxy/zentinel-modsec)
  (pure Rust, Apache-2.0).
- Response inspection (ModSecurity phases 3 and 4, data-leak rules). The Traefik plugin would have to
  buffer responses; possibly v2.
- IP reputation, bot detection, rate limiting, a management UI.
- A ModSecurity-compatible audit log (the native `SecAuditLog` format), apart from what CRS test
  tooling needs (section 9).

## 2. Building blocks

| Block | Choice | Why |
| --- | --- | --- |
| Rule engine | `zentinel-modsec` 0.16.0 (crates.io), Apache-2.0 | Pure Rust, SecLang parser, CRS operators and transformations, URL-encoded/multipart/JSON/XML bodies, pure-Rust libinjection port. Its CI passes 5,060 of 5,184 CRS regression cases (97.6%). Reported ~3× faster than libmodsecurity on the full CRS. 188 commits from 9 authors in 2026 |
| Rules | OWASP CRS v4.31.0 (2026-11-23), `-minimal` release archive (rules + `crs-setup.conf.example`), GPG signature verified at build time; source: github.com/coreruleset/coreruleset (Apache-2.0) | The standard open-source ruleset. Application exclusion sets exist as CRS plugins (github.com/coreruleset/*-plugin); none for LLM APIs, so we write ours |
| Service | Rust, `tokio` + `axum`/`hyper`, `arc-swap`, `prometheus-client`, `tracing` | Async I/O. The engine is synchronous and CPU-bound: run it on a bounded blocking pool |
| Traefik integration | Go plugin run by Traefik's built-in interpreter (Yaegi), distributed as a local plugin; ForwardAuth as the fallback | Traefik plugins are Go source (Yaegi) or WASM. A Rust WASM plugin would run the WAF inside Traefik again, the slow path. A thin Go client keeps Traefik's work small |
| Reference Traefik | v3.7.13 (prod-saas) | The version we run |

Known engine gaps to track:

- 124 CRS regression cases fail.
- No XPath: `XML:/*` targets resolve against the flattened body.
- Still 0.x, built mainly for the Zentinel proxy.

Fixes go upstream. If needed, we fork under Apache-2.0.

## 3. Architecture

```mermaid
flowchart LR
    C[client] --> T[Traefik]
    T -->|middleware: modsec plugin| P[(plugin, Go/Yaegi)]
    P -->|POST /v1/check<br/>request copy| W[waf-service<br/>Rust + zentinel-modsec + CRS]
    W -->|verdict| P
    P -->|allow| B[backend]
    P -->|deny| C
    T -.->|alternative: ForwardAuth<br/>/v1/forwardauth| W
```

- **Plugin:**
  - Copies the request: method, raw URI, protocol, headers, client address, and the body up to a limit.
  - Sends it to the service and waits for the verdict.
  - Restores the body and passes the request on, or answers the client with the deny status.
  - Applies the failure behaviour when the service is unavailable.
- **Service:**
  - Maps the copy onto an engine transaction and runs phases 1 and 2.
  - Answers with the verdict (allow / deny / detect), matched rule IDs and anomaly score.
  - Logs and counts the result.
- **ForwardAuth:** the same service, with the request rebuilt from `X-Forwarded-*`.
  - Built into Traefik, nothing to install.
  - Always fails closed.
  - With `forwardBody`, Traefik buffers the body and answers 401 above `maxBodySize`.

## 4. Repository layout

```
traefik-modsec/
├── Cargo.toml                 # workspace
├── crates/
│   ├── waf-protocol/          # wire format of /v1/check (shared types, framing, tests)
│   ├── waf-core/              # policies, ruleset build/reload, request→transaction mapping, verdicts
│   └── waf-service/           # binary: HTTP server, endpoints, metrics, logging, config
├── plugin.lock                # plugin commit used by the end-to-end tests
├── rules/
│   ├── crs/                   # pinned CRS release (vendored or fetched by script, checksum-verified)
│   └── custom/                # our own SecLang rules
├── deploy/
│   ├── helm/traefik-modsec/   # chart: service Deployment, PDB, ConfigMaps, ServiceMonitor, NetworkPolicy
│   └── compose/               # local stack: traefik + local plugin + waf-service + whoami + go-ftw
├── tests/
│   ├── e2e/                   # go-ftw runs, fail-open/closed, body limits, reload
│   └── load/                  # k6 scenarios
├── docs/                      # protocol.md, configuration.md, operations.md, tuning.md
└── PLAN.md
```

The plugin has its own repository (https://github.com/gitarns/traefik-modsec-plugin, module
`github.com/gitarns/traefik-modsec-plugin`, moved out 2026-12-05; it first lived in `plugin/`).
One repository per plugin with `.traefik.yml` at its root is what Traefik's catalog needs; it still
ships as a **local plugin** for now. Traefik needs `moduleName` to match `go.mod` and the directory
under `/plugins-local/src/`. This repository's end-to-end tests run the commit pinned in
`plugin.lock`; the plugin's CI runs this repository's smoke tests against `main`.

## 5. Plugin–service protocol (v1)

`POST /v1/check`, HTTP/1.1 keep-alive, `Content-Type: application/x-waf-check-v1`.

Body framing (no base64, no header-size limits):

```
uint32 big-endian  N = length of the metadata JSON
N bytes            metadata JSON (UTF-8)
rest               request body bytes as received (possibly truncated, see `body`)
```

Metadata:

```json
{
  "v": 1,
  "id": "request id (from X-Request-Id or generated by the plugin)",
  "policy": "default",
  "client": {"ip": "203.0.113.7", "port": 51234},
  "server": {"host": "api.example.com", "port": 443, "tls": true},
  "method": "POST",
  "uri": "/v1/chat?stream=true",
  "proto": "HTTP/2.0",
  "headers": [["content-type", "application/json"], ["cookie", "..."]],
  "body": {"length": 18233, "inspected": 18233, "truncated": false}
}
```

Response: **always HTTP 200 when the check ran**. Any other status, a timeout or a connection error is
a service failure, and the plugin applies `failMode`.

```json
{
  "action": "allow | deny | detect",
  "status": 403,
  "tx": "transaction id",
  "score": {"inbound": 10, "threshold": 5},
  "rules": [{"id": 942100, "msg": "SQL Injection Attack Detected via libinjection", "tags": ["attack-sqli"]}],
  "us": 132
}
```

- `detect`: the rules matched, but the policy is in detection-only mode. The request is allowed and
  the result is reported.
- Auth: optional shared token in `X-Waf-Token`, read from a Secret on both sides. It's defence in depth;
  the network policy already allows only Traefik.
- The version is in the path (`/v1`) and in `v`. Changes stay additive within v1.

`/v1/forwardauth` (any method):

- Rebuilds the request from `X-Forwarded-Method`, `-Proto`, `-Host`, `-Uri` and `-For`, the remaining
  headers, and the body if forwarded.
- Answers 200 to allow, or the deny status with a short body.
- An internal error is a 500, so Traefik denies (fail closed: documented).

## 6. waf-service design

**Rulesets and policies**

- Configuration directory, mounted from ConfigMaps:
  - `waf.yaml`: server settings and policies;
  - `rules/crs` (from the image);
  - `rules/custom/*.conf`.
- Each policy compiles into one engine instance. The generated configuration contains:
  - `SecRuleEngine`, body access and limits;
  - the CRS `crs-setup.conf` with the policy's paranoia level and thresholds (`setvar`);
  - the CRS rules;
  - generated exclusion rules (`ctl:ruleRemoveById` / `ruleRemoveTargetById`, scoped by host/path);
  - custom rules.
- Exclusions are declared in YAML and compiled to SecLang, so operators never hand-write
  `ctl:` chains:

```yaml
defaults:
  mode: detection_only        # detection_only | on
  paranoia_level: 1
  inbound_anomaly_threshold: 5
  body: {inspect_limit: 1MiB, overflow: process_partial}   # process_partial | reject
  log: {matched_data: false}  # don't log matched request data by default (privacy)
policies:
  default: {}
  llm-chat:
    exclusions:
      - path_prefix: /api/v2/chat
        rule_tags: [attack-sqli, attack-rce]
        targets: ["ARGS_POST:messages", "REQUEST_BODY"]
      - path_prefix: /api/v2/upload
        rule_ids: [920420]
```

- **Reload:**
  - Watch the directory (ConfigMap updates swap a symlink).
  - Build the new rulesets on a background thread and validate them (load and self-test requests).
  - Swap them in atomically (`ArcSwap`).
  - On error, keep the running set; log, count in a metric, and mark readiness degraded.

**Request processing**

1. Read the framed request; check sizes (metadata ≤ 64 KiB, body ≤ the policy's inspect limit + slack).
2. On the blocking pool:
   - `process_connection` (client/server addresses);
   - `process_uri(uri, method, proto)`;
   - `add_request_header` for each header, then `process_request_headers`;
   - `append_request_body`, then `process_request_body`. Check the intervention after each step.
3. Verdict from `intervention()`, `matched_rules()` and `anomaly_score()`, mapped to the response
   above. For a truncated body, use the configured partial / reject behaviour.
4. **Overload:**
   - A bounded queue in front of the pool (semaphore) and a per-request budget.
   - When the queue is full or the budget is exceeded, answer 503, so the plugin applies `failMode`.
   - Count it in a metric.

**Fidelity of the request mapping.** The CRS corpus inside the engine already passes 97.6%. What we
must prove is that the *plugin → wire → transaction* path keeps every detail the rules look at:

- raw versus decoded URI, repeated headers and their order, `Host`, cookies;
- content type with parameters, HTTP/2 pseudo-headers mapped to HTTP/1-style fields.

The end-to-end conformance run (section 9) measures exactly this.

**Observability**

- One JSON audit event per `deny`/`detect`, with optional sampling of `allow`. Fields:
  - time, `id`, `tx`, policy, mode, action, status, scores, duration;
  - host, method, path (query string redacted by default), client IP;
  - matched rules (id, msg, tags, matched variable name). Matched data only when enabled, truncated
    and redacted.
- Written to stdout, so Vector ships it to Quickwit on our clusters.
- Prometheus metrics:
  - `waf_checks_total{policy,action,mode}`;
  - `waf_rule_matches_total{policy,rule_id}` (bounded by the rule count);
  - `waf_check_duration_seconds` (histogram);
  - `waf_body_truncated_total`, `waf_overload_total`;
  - `waf_ruleset_reloads_total{result}`, `waf_ruleset_info{policy,crs_version,rules}`.
- `/healthz` (process alive) and `/readyz` (rulesets loaded, queue not saturated).
- A Grafana dashboard JSON in `deploy/`.

**Security and footprint**

- Static binary (musl) in a distroless or `scratch` image.
- Non-root, read-only root filesystem, no capabilities, no outbound egress.
- Listens on one port for checks and another for metrics and health.
- Kubernetes Pod Security "restricted"-compliant (Kyverno policies on our clusters).

## 7. Traefik plugin design (Go, Yaegi)

Configuration (Traefik middleware):

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata: {name: waf-default}
spec:
  plugin:
    modsec:
      serviceUrl: http://waf.platform.svc:8080
      policy: default
      timeoutMs: 100            # check budget, then failMode
      failMode: open            # open | closed
      maxBodyBytes: 1048576     # inspected bytes; the backend still receives the full body
      bodyOverflow: truncate    # truncate | skip | reject
      skipPaths: ["/healthz"]
      skipMethods: ["OPTIONS"]
      skipContentTypes: []      # e.g. large uploads inspected by headers only
      tokenFile: /etc/traefik-modsec/token
      clientIpSource: remoteAddr   # remoteAddr | header:X-Forwarded-For (with trusted hops)
      denyBody: json            # json | html | empty
      forwardScoreHeader: ""    # optional: send X-Waf-Score to the backend
```

Behaviour:

- **Body:**
  - Read up to `maxBodyBytes + 1` bytes with `io.LimitReader`.
  - Restore the body as `io.MultiReader(buffered, original)`, so the backend gets the full body and
    large uploads are never truncated upstream.
  - Only the inspected part is buffered.
- **HTTP client:** one shared client with keep-alive (`MaxIdleConnsPerHost`), the per-request timeout
  from `timeoutMs`, and no retries on the hot path.
- **Deny:** answer the verdict's status (403 by default) with a minimal body carrying the request id.
  Never leak rule details to the client.
- **Fail behaviour:**
  - `open`: log once per interval, count, and pass.
  - `closed`: 503.
- **Yaegi constraints:**
  - Standard library only, no `unsafe`, no cgo.
  - Keep reflection-heavy code out of the hot path.
  - Test with `yaegi test` as well as `go test`.
  - Measure the interpreter's overhead in phase 2; if it's too high, fall back to ForwardAuth or a
    WASM build of the same Go code.
- **Distribution:**
  - Traefik local plugin (`experimental.localPlugins.modsec.moduleName`, source under
    `/plugins-local/src/<module>`), shipped with the Traefik deployment. Use the Traefik chart's
    local-plugin support if it fits; otherwise an init container copying the source from a small
    image.
  - No download from the plugin catalog at startup.
  - The catalog would need a public GitHub repository. That's optional and can come later.

## 8. Deployment

- **Image:** `waf-service` with the pinned CRS release inside. The rules and binary versions in the
  image are tested together.
- **Helm chart `deploy/helm/traefik-modsec`:**
  - Deployment with 2+ replicas, one per node (topology spread, `DoNotSchedule`), a PDB, and
    requests/limits;
  - ConfigMaps for `waf.yaml` and custom rules; the token Secret;
  - a ServiceMonitor;
  - a Kubernetes NetworkPolicy, or Cilium policies when the platform provides them;
  - Middleware objects for each policy.
- **Our platform (later, in `lighton-platform`):**
  - a `waf` component;
  - the Traefik local plugin and static configuration;
  - Cilium: Traefik → waf-service ingress and egress, nothing else;
  - the lighton chart attaches the middleware per Ingress (router middleware annotation) with a
    policy per host.
- **Client IP:**
  - prod-saas Traefik uses `externalTrafficPolicy: Local`, but the Scaleway Load Balancer has no proxy
    protocol and Traefik has no access log. Whether Traefik sees real client addresses is unverified
    (phase 0).
  - If it doesn't: enable proxy protocol v2 on the Load Balancer, and
    `entryPoints.websecure.proxyProtocol.trustedIPs` on Traefik.
  - Without real client addresses, IP-based rules and audit logs are meaningless.

## 9. Testing strategy

| Level | What | Tooling |
| --- | --- | --- |
| Unit | protocol framing (fuzzed), policy compilation, exclusion generation, request mapping, verdict mapping | `cargo test`, `cargo fuzz` (framing and metadata parsing) |
| Engine smoke | full CRS loads; stock blocking mode passes ordinary requests and blocks the classic attacks | `cargo test` with the pinned CRS |
| Mapping conformance | the CRS regression corpus replayed through `/v1/check` (wire format) and compared with the engine-level pass count: any gap is a mapping bug | test harness reading CRS's YAML tests |
| End-to-end | the same corpus through Traefik + plugin + service + backend | `go-ftw` against `deploy/compose`. go-ftw checks expected rule IDs in a WAF log: the service gets an optional "ftw log" writer (ModSecurity-style `[id "…"]` lines with go-ftw's marker header). Check go-ftw's exact log requirements in phase 3 |
| Plugin | body restoration, limits, skip rules, fail open/closed, timeouts, token | `go test` + `yaegi test`, a fake service |
| Resilience | kill or slow the service: verify `failMode`; overload: 503 then fail mode; reload with a bad ruleset: old set kept | compose scripts |
| Performance | added latency (p50/p99) at increasing load, requests/s per core, memory; plugin interpreter overhead alone; body sizes 0 / 10 KiB / 1 MiB | k6 through Traefik with and without the middleware |

CI publishes the conformance numbers (engine level, mapping level, end-to-end) and the latency
figures. A drop fails the build, the same practice as the engine.

## 10. Phases

| Phase | Content | Done when | Rough duration |
| --- | --- | --- | --- |
| 0. Setup | Toolchains (rustup, Go, yaegi, go-ftw, k6; kind optional, compose is enough); workspace skeleton; pin versions (zentinel-modsec 0.16.0, CRS v4 release, Traefik v3.7.13); CI draft; check the client-IP path on prod-saas | `cargo build` and `go test` run in CI; versions pinned; client-IP finding written down | 2–3 days |
| 1. Service MVP | `/v1/check` with framing; one policy; CRS loaded; detection-only / on; verdicts; JSON audit; metrics; health; unit tests; mapping-conformance harness | mapping conformance within a few cases of the engine-level count, every gap explained; p99 of the check < 1 ms for small requests on a laptop | 1–2 weeks |
| 2. Plugin MVP | Go plugin: body buffer and restore, limits, skip rules, fail modes, token; compose stack (Traefik + local plugin + service + whoami) | plugin tests green under `yaegi test`; an attack request blocked end to end; fail open/closed verified; plugin overhead measured | 1 week |
| 3. Conformance and performance | go-ftw through the stack (ftw log writer); k6 scenarios; resilience tests | end-to-end pass count published and matching the mapping level; latency and throughput budget written down (target: p99 added latency < 5 ms at expected peak load) | 1 week |
| 4. Policies and operations | multiple policies; YAML exclusions; hot reload; `/v1/forwardauth`; overload protection; redaction; image hardening; Helm chart; Grafana dashboard; docs | chart installs on kind/dev; reload proven; ForwardAuth path tested with go-ftw | 1–2 weeks |
| 5. Platform integration | `lighton-platform` component, Traefik local plugin, Cilium/Kyverno, middleware per Ingress in the lighton chart; dev cluster | dev cluster traffic through the WAF in detection-only, events in Quickwit, dashboard live | 1 week |
| 6. Rollout on prod-saas | detection-only for 2–4 weeks; false-positive analysis from audit events; exclusions (LLM prompt and upload routes first); blocking per route; runbook | blocking on the agreed routes; false-positive rate and latency within the agreed limits | 2–4 weeks (calendar) |

Building it: about 6–8 weeks of work, then the tuning period.

### Status (2026-12-05)

- **Phase 0 done.** Toolchains are local (Homebrew rustup and go), with Docker as the fallback;
  `scripts/ci.sh` runs everything. CRS 4.31.0 rules and corpus are GPG-verified and sha256-pinned.
  The client-IP finding is in docs/client-ip.md.
- **Phase 1 done**, except a Grafana dashboard (moved to phase 4):
  - `/v1/check`, audit events, metrics, health, readiness, graceful drain, startup self-test.
  - Mapping conformance: 5,116 of 5,254 stages pass on both paths, with zero wire-only gaps
    (docs/conformance.md).
  - Engine p99 on small requests is 59–430 µs, against a 1 ms budget.
  - Changes from the design: detect-only is implemented by the service (the engine always runs with
    `SecRuleEngine On`), so detect events carry the status enforcement would return. Truncated
    bodies skip the body-parse-error rule.
  - New finding: body cost is ~120 µs per KiB (100 KiB ≈ 12 ms). It feeds the phase 3 sizing and
    the LLM-route policy.
- **Phase 2 done.** Default fail mode is `open`, decided 2026-12-05; `closed` stays available per
  middleware.
  - Plugin: body buffered up to the limit and restored for the backend, truncate/skip/reject,
    skip rules, fail open/closed, token, client IP from a header with hops, request id, score
    header. 10 tests green under `go test` and `yaegi test`.
  - Service image (distroless, non-root, 59 MB) and compose stack (Traefik v3.7.13 with the plugin
    as a local plugin).
  - `tests/e2e/smoke.sh`: 17 checks through Traefik, covering verdicts, deny body, body integrity
    (300 KB, Content-Length and chunked), attacks inside and past the limit, both fail modes,
    metrics and audit.
  - Added latency at concurrency 1: p50 +0.2–0.3 ms, p99 +1–1.8 ms (docs/conformance.md).
  - Two Yaegi quirks (method values) are worked around.
  - CRS 920420 blocks `text/plain`/`octet-stream` bodies by default: to account for in the LLM and
    upload policies.
- **Phase 3 done.**
  - go-ftw end to end: 5,089 of the 5,102 harness-passing tests pass through Traefik. All 13 gaps are
    explained (Traefik normalises or refuses those requests for the backend too) and pinned in
    `tests/ftw/known-gaps.txt`.
  - That first end-to-end run found two plugin bugs, both fixed: an empty Host for HTTP/1.0, and a
    missing Transfer-Encoding. The harness now emulates go-ftw and Go exactly (engine baseline
    5,120).
  - The service gained test-only `WAF_FTW_LOG` and `WAF_FTW_REQUEST_LOG`.
  - Resilience: 12/12 (hang, stop, restart, overload, both fail modes).
  - k6 mix: +2.7 ms p99 at 1,500 req/s. Budget and sizing are in docs/conformance.md.
  - Open: production sizing needs prod-saas peak rates and body sizes. Bad-config reload is tested
    in phase 4.
- **Phase 4 done.** The chart is installed and checked on kind (`tests/kind/run.sh`, 17 checks):
  - Traefik v3.7.13 with the plugin mounted inline, our Middlewares (plugin and ForwardAuth);
  - several policies, including the chat exclusion;
  - the NetworkPolicy enforced (Traefik pods only);
  - reload through `helm upgrade` without a restart, a bad config reported and survived;
  - a rollout restart under ForwardAuth traffic with 0 failed requests.
  The rest of phase 4:
  - `waf.yaml` (docs/configuration.md): named policies, each with:
    - mode, paranoia levels, threshold;
    - allowed content types and methods;
    - body limit and deny status;
    - extra rule files;
    - exclusions compiled to SecLang (`ctl:` per path/method; `*` key segments as startup
      target updates). All values are checked against strict character sets.
  - Exclusions are verified against the real CRS, including `json.messages.*.content` on a chat
    body.
  - Our own rule files are checked strictly. The engine skips unknown directives and keeps rules
    whose regex does not compile, without failing; for our files that is now an error. Missing,
    duplicate and CRS-colliding ids are errors too.
  - Hot reload: content hash of every file polled (10 s by default) plus SIGHUP; build, then swap.
    A failed reload keeps the previous policies and sets `waf_ruleset_reload_failing`.
    - Change from §6: the pod stays ready instead of "degraded". It still serves the last good
      policies, and making every replica unready over one bad ConfigMap would remove the WAF
      altogether. The gauge and an alert cover it instead.
    - Proven in-process and live in the compose stack (smoke: 25 checks).
  - `/v1/forwardauth`: the corpus through Traefik's ForwardAuth passes 5,086 of 5,102 (the
    plugin's 13 gaps plus 3 that ForwardAuth cannot convey). It cannot fail open.
  - Finding: Traefik rewrites `;` to `&` in forwarded queries by default. The backend then
    splits arguments differently from what the plugin inspected. The fix is
    `encodeQuerySemicolons: true` on entry points, now recommended.
  - Redaction of secrets in audit matched data (auth and API-key headers, cookies, argument names,
    bearer tokens, JWTs). `--check` validates a configuration.
  - Image: base images pinned by digest, OCI labels, numeric non-root user.
    - It stays on glibc distroless: a static musl build would need a replacement allocator, for
      no gain in attack surface.
  - Helm chart: Deployment (2 replicas, spread, hardened), PDB, ConfigMap, token Secret, and
    optionally NetworkPolicy, ServiceMonitor, PrometheusRule (5 alerts), dashboard ConfigMap and
    Traefik Middlewares.
    - `scripts/chart-check.sh`: lint, kubeconform with the CRD schemas, rendered config loaded by
      `--check`.
  - Grafana dashboard: 20 panels, every query run against Prometheus scraping the stack. Alert
    rules pass promtool.
  - Memory: about 25-30 MiB per policy (8 policies ≈ 210 MiB RSS).
- **Phase 5 done (2026-12-06).** v0.1.0 released: image `ghcr.io/gitarns/traefik-modsec`
  (amd64 + arm64) and chart `oci://ghcr.io/gitarns/charts/traefik-modsec`, both public. The chart
  ships the plugin (v0.1.0) as a ConfigMap that Traefik mounts (`plugin.configMap`).
  - lighton-platform 1.1.0: `components.waf` (service `waf` in `platform`, detect-only, Cilium
    Traefik → waf:8080, ServiceMonitor, alert rules, dashboard by URL), Traefik
    `encodeQuerySemicolons`; lighton 1.4.0: `ingress.waf` (Middleware per instance).
  - prod-saas: WAF live in detect-only on the `lighton` instance (audit events with the real client
    IP), and PROXY protocol v2 on the load balancer (Traefik saw every client as 172.16.x.x, its
    private network). Argo CD ordering issues met and fixed: HANDOFF.md of dev-env (lighton 1.4.1
    puts the Middleware in sync wave -1).
  - Checked on kind with the lighton-platform chart and the lighton Ingress: plugin loaded,
    verdicts and audit events. Found there: the dependency alias renamed the pods' label (fixed
    with `nameOverride`, tested); Traefik ready in 11 s with the plugin (prod-saas today: 10 s).

## 11. Risks

| Risk | Mitigation |
| --- | --- |
| Engine maturity (0.x, 124 corpus failures, no XPath) | Pin the version; publish our own conformance numbers; review which failing cases matter for our traffic; contribute fixes upstream; fork if needed (Apache-2.0) |
| **False positives on LLM prompts** (CRS flags SQL, shell and code in text: what users paste into prompts) | Detection-only first; per-route policies and exclusions; paranoia level 1 on chat endpoints; measure before blocking |
| Engine leniency: unknown directives skipped, a broken regex kept as a rule that never matches | Strict check of our own rule files at load and reload (phase 4); CRS files stay lenient, as upstream intends |
| `ctl:` target removal takes exact keys only (no regex): array fields cannot be excluded per path | `*` targets compile to startup target updates, unconditional within a policy; one policy per route family; upstream support for regex `ctl:` targets would lift it |
| Yaegi interpreter overhead or quirks | Thin plugin; benchmark in phase 2; fallbacks: ForwardAuth, or a WASM build of the plugin |
| Added latency and a new dependency on the request path | Tight timeout; fail open by default; 2+ replicas, PDB, spread; overload protection |
| Inspection CPU grows with body size (~120 µs/KiB measured; 100 KiB prompt ≈ 12 ms) | Inspect limit per route; exclusions on prompt fields; PGO; size replicas on measured cost |
| Body buffering in Traefik (memory, uploads) | Inspect up to a limit, stream the rest; skip rules for upload routes |
| Client IP not real (Load Balancer without proxy protocol) | Confirmed on prod-saas (traces: 172.16.x.x); proxy protocol v2 + Traefik trusted IPs (phase 5) |
| A router whose middleware cannot be built is not served (plugin missing, CRD late) | Platform (plugin) before instances (`ingress.waf`); at Traefik start, Ingress routes using a CRD middleware can miss it for a moment: rolling restarts with 2 replicas |
| Personal data in audit logs (prompts, query strings) | No matched data and redacted query strings by default; audit retention aligned with the logs' TTL |
| CRS upgrades changing behaviour | CRS pinned in the image; conformance and false-positive replay in CI before each bump |

## 12. Open decisions

1. ~~Repository hosting, visibility and licence~~: decided 2026-12-05, public on GitHub, Apache-2.0:
   the service in https://github.com/gitarns/traefik-modsec, the plugin in
   https://github.com/gitarns/traefik-modsec-plugin (module `github.com/gitarns/traefik-modsec-plugin`,
   package `modsec`). A plugin repository of its own is what Traefik's catalog needs (`go.mod` and
   `.traefik.yml` at its root); this supersedes "one repository for both". Split done 2026-12-05;
   CI on GitHub Actions in both repositories.
2. ~~Default failure mode~~: decided 2026-12-05, `open` (keep serving when the WAF is down);
   `closed` stays available per middleware.
3. Response inspection (phases 3 and 4) in a v2, or never.
4. Name of the project and its components (`traefik-modsec`, `waf-service`, plugin `modsec`).
5. Optional compatibility with CrowdSec's AppSec protocol, so existing CrowdSec bouncers could use the
   service. Not in v1.
