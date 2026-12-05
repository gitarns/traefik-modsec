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

## Pinned versions

| Component | Version | Where |
|---|---|---|
| OWASP CRS | 4.31.0 | `rules/crs.lock`, `scripts/fetch-crs.sh` |
| zentinel-modsec | =0.16.0 | `Cargo.toml` |
| Rust | 1.100.1 | `rust-toolchain.toml`, `scripts/dev.sh` |
| Go (go-ftw, test backend) | 1.27.4 | `.github/workflows/ci.yml`, `deploy/compose` |
| Plugin | commit in `plugin.lock` | `scripts/fetch-plugin.sh` |
| Traefik (target) | v3.7.13 | prod-saas |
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

## Licence

Apache-2.0, like CRS and zentinel-modsec.
