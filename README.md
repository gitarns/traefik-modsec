# traefik-modsec

A WAF for Traefik that runs the OWASP Core Rule Set (CRS):

- **service** (Rust): compiles CRS with [zentinel-modsec](https://crates.io/crates/zentinel-modsec)
  into named policies (`waf.yaml`, hot-reloaded) and answers `POST /v1/check`,
  and `/v1/forwardauth` for Traefik's built-in ForwardAuth;
- **plugin** (Go, Yaegi), in its own repository,
  [traefik-modsec-plugin](https://github.com/gitarns/traefik-modsec-plugin):
  sends each request's metadata and body to the service, then denies or lets
  it through (fails open by default).

See [PLAN.md](PLAN.md) for the design and the phases.

## Layout

| Path | What |
|---|---|
| `crates/waf-protocol` | Protocol v1: framing, request metadata, verdict |
| `crates/waf-core` | Policy loading (base + CRS + our rules), request inspection |
| `crates/waf-service` | The `traefik-modsec` binary |
| `plugin.lock` | Plugin commit the end-to-end tests use (`scripts/fetch-plugin.sh`), see [docs/plugin.md](docs/plugin.md) |
| `Dockerfile` | Service image: binary + pinned CRS (distroless, non-root) |
| `deploy/compose/` | Local stack: Traefik + plugin + service + test backends |
| `deploy/helm/traefik-modsec/` | Helm chart: service, policies ConfigMap, PDB, NetworkPolicy, ServiceMonitor, alerts, dashboard, Traefik Middlewares |
| `deploy/grafana/` | Grafana dashboard (`generate.py` writes the JSON) |
| `tests/e2e/` | End-to-end checks through the stack (`smoke.sh`, `resilience.sh`) |
| `tests/ftw/` | CRS corpus through the stack with go-ftw, compared with the harness (`run.sh`) |
| `tests/kind/` | The chart on a local kind cluster with Traefik (`run.sh`) |
| `tests/load/` | Added latency (`overhead.sh`, hey) and a traffic mix (`k6.sh`) |
| `rules/base/` | Directives loaded before CRS (body processors, parse errors) |
| `rules/custom/` | Our rules and exclusions |
| `examples/custom-rules/` | Custom rules example: deny, scoring, exclusions, with a verdict test |
| `rules/crs.lock` | Pinned CRS release: version, URL, sha256, signing key |
| `rules/crs/` | Unpacked CRS (fetched, not committed) |
| `rules/crs-tests/` | CRS regression corpus (fetched with `--with-tests`, not committed) |
| `.github/workflows/` | CI (checks, compose end to end, kind) and release (image, chart) |
| `docs/` | [configuration](docs/configuration.md), [operations](docs/operations.md), [tuning](docs/tuning.md), [ForwardAuth](docs/forwardauth.md), [plugin](docs/plugin.md), [protocol](docs/protocol.md), [conformance and latency](docs/conformance.md), [client IP](docs/client-ip.md) |

## Getting started

cargo runs locally when installed (`brew install rustup`;
`rust-toolchain.toml` selects Rust 1.100.1), in a container otherwise or with
`DEV_DOCKER=1`. Docker is still needed for the GPG check and the end-to-end
tests; go-ftw needs Go. The end-to-end tests fetch the plugin at the commit in
`plugin.lock`; set `PLUGIN_DIR` to test a local checkout of it instead.

```sh
scripts/fetch-crs.sh --with-tests   # CRS rules + regression corpus, GPG and sha256 verified
scripts/dev.sh cargo test     # Rust tests, including CRS smoke tests
scripts/ci.sh                 # the CI checks (--e2e: also the compose stack and go-ftw)
tests/e2e/smoke.sh            # build the image, run Traefik + plugin + service, check
tests/e2e/resilience.sh       # service paused, stopped, restarted, overloaded
tests/ftw/run.sh              # CRS corpus end to end with go-ftw (a few minutes)
tests/ftw/run.sh --forwardauth  # the same through ForwardAuth
scripts/chart-check.sh        # Helm chart: lint, schemas, rendered config loads
tests/kind/run.sh             # the chart on a local kind cluster with Traefik, end to end
tests/load/overhead.sh        # added latency through Traefik
tests/load/k6.sh 1500 30s     # traffic mix at 1,500 req/s, without and with the WAF

cargo run --release --bin traefik-modsec            # service on :8080, admin on :9090
WAF_CONFIG=waf.yaml cargo run --release --bin traefik-modsec -- --check   # validate policies
cargo run --release -p waf-core --example latency   # per-check latency
```

## Service configuration

Environment variables (or flags, `traefik-modsec --help`) and a policies
file: see [docs/configuration.md](docs/configuration.md). The main ones:

| Variable | Default | |
|---|---|---|
| `WAF_CONFIG` | | `waf.yaml`: policies, CRS settings, exclusions, extra rules; reloaded on change |
| `WAF_MODE`, `WAF_POLICY` | `detect-only`, `default` | the single policy, without `WAF_CONFIG` |
| `WAF_BODY_LIMIT` | `1048576` | largest body accepted; at least the plugin's `maxBodyBytes` |
| `WAF_MAX_INFLIGHT` | 4 × CPUs | checks at once, then 503 |
| `WAF_FORWARDAUTH` | off | serve `/v1/forwardauth` |
| `WAF_TOKEN_FILE` | | shared token expected in `X-Waf-Token` |

Logs go to stderr. Audit events (one JSON line per `deny`/`detect`,
`"type":"waf.audit"`, secrets redacted) go to stdout. At startup and on each
reload every policy runs a self-test and is refused if a SQL injection probe
matches no attack rule; your own rule files are also checked strictly.

With Colima or Docker Desktop, keep the checkout under your home directory:
the Docker VM shares `/Users`, not `/var/folders` or `/tmp`.

## Custom rules

Your own SecLang rules load with the CRS, in two places per policy:
- `rules_before_crs`: rules evaluated with the CRS (blocks, scoring rules,
  runtime `ctl:` exclusions);
- `rules_after_crs`: configure-time changes to CRS rules
  (`SecRuleRemoveById`, `SecRuleUpdateTargetById`, ...).

Paths and globs are relative to `waf.yaml`. A complete, tested example is in
[examples/custom-rules/](examples/custom-rules/) (`test.sh` checks each
rule's verdict; CI runs it).

```yaml
# waf.yaml
version: 1
defaults: {mode: enforce}
policies:
  default:
    rules_before_crs: [custom/before-crs.conf]
    rules_after_crs: [custom/after-crs.conf]
```

```
# custom/before-crs.conf
# Deny outright: scanners announcing themselves.
SecRule REQUEST_HEADERS:User-Agent "@pm sqlmap nikto nuclei" \
    "id:1000,phase:1,deny,status:403,log,t:none,t:lowercase,\
    msg:'Scanner user agent',tag:'custom/scanner',severity:'CRITICAL'"

# Add to the anomaly score instead (the CRS way): the policy's threshold and
# detect-only mode then apply as for any CRS rule. Phase 2: the CRS resets the
# scores in phase 1 and adds them up at the end of phase 2.
SecRule REQUEST_FILENAME "@beginsWith /internal/" \
    "id:1001,phase:2,pass,log,t:none,\
    msg:'Internal path requested from outside',tag:'custom/internal',severity:'CRITICAL',\
    setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'"

# Runtime exclusion: no SQL injection rules on the search box's "q" argument.
SecRule REQUEST_FILENAME "@streq /search" \
    "id:1100,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:q"
```

```
# custom/after-crs.conf
# Configure-time exclusions, after the CRS rules exist.
SecRuleRemoveById 920350
SecRuleUpdateTargetById 941100 "!ARGS:html_body"
```

With the Helm chart, put the files under `rules:` and reference them by name
in `config:` (they are mounted next to `waf.yaml`):

```yaml
rules:
  scanners.conf: |
    SecRule REQUEST_HEADERS:User-Agent "@pm sqlmap nikto nuclei" \
        "id:1000,phase:1,deny,status:403,log,t:none,t:lowercase,msg:'Scanner user agent'"
config:
  version: 1
  policies:
    default:
      rules_before_crs: [scanners.conf]
```

Without `WAF_CONFIG`, the single policy loads `rules/custom/before-crs/*.conf`
and `rules/custom/after-crs/*.conf` (`/rules/custom/...` in the image).

Rules of thumb:
- use ids 1-89999; your files are checked strictly at load and reload, and
  a file that does not load is refused (the previous policies keep serving);
- prefer the YAML `exclusions:` of a policy for false positives
  ([docs/tuning.md](docs/tuning.md)); write `ctl:` rules only for what it
  cannot express;
- a rule that adds to the anomaly score must run in phase 2 or later: the CRS
  resets the scores in phase 1 and compares them with the threshold at the
  end of phase 2;
- in a `detect-only` policy, `deny` rules report `detect` instead of
  blocking;
- write a literal backslash in an operator argument as `\x5c`;
- validate before shipping: `WAF_CONFIG=waf.yaml traefik-modsec --check`.

## Pinned versions

| Component | Version | Where |
|---|---|---|
| OWASP CRS | 4.31.0 | `rules/crs.lock`, `scripts/fetch-crs.sh` |
| zentinel-modsec | =0.16.0 | `Cargo.toml` |
| Rust | 1.100.1 | `rust-toolchain.toml`, `scripts/dev.sh` |
| Go (go-ftw, test backend) | 1.27.4 | `.github/workflows/ci.yml`, `deploy/compose` |
| Plugin | commit in `plugin.lock` | `scripts/fetch-plugin.sh` |
| Base images | rust:1.100.1-slim-bookworm, distroless/cc-debian12:nonroot (by digest) | `Dockerfile` |

## CI and releases

GitHub Actions (`.github/workflows/`):
- `ci`, on pushes and pull requests:
  - `checks`: `scripts/ci.sh`;
  - `e2e`: `scripts/ci.sh --e2e-only`;
  - `kind`: `tests/kind/run.sh`.
- `release`, on a `vX.Y.Z` tag that matches the Cargo and chart versions:
  - the image to `ghcr.io/gitarns/traefik-modsec:X.Y.Z` (amd64 and arm64,
    SBOM and provenance);
  - the chart to `oci://ghcr.io/gitarns/charts/traefik-modsec`.
- `crs-update`, weekly (and on demand, optionally with a version): when
  OWASP CRS has a newer release than `rules/crs.lock`, it bumps the version,
  fetches and verifies the release (GPG signature, new sha256 pinned), opens a
  pull request `crs/vX.Y.Z` and runs `ci` on it. Review the release notes and
  the conformance numbers before merging.

## Licence

Apache-2.0, like CRS and zentinel-modsec.
