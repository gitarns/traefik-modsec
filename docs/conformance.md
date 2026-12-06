# Conformance and performance

## CRS regression corpus (mapping conformance)

`crates/waf-core/tests/crs_corpus.rs` runs the CRS 4.31.0 regression corpus
(`scripts/fetch-crs.sh --with-tests`) in the configuration the corpus documents
(detection-only, paranoia level 4) along two paths:

- **engine**: straight into zentinel-modsec, as the engine's own harness does;
- **wire**: converted the way the plugin will (docs/protocol.md), encoded,
  decoded, and checked by `Policy::check` with our base rules.

| | Passing (of 5,254 stages; 42 skipped) |
|---|---|
| engine path | 5,120 (97.5 %) |
| wire path | 5,121 |
| engine pass, wire fail | **0** |

The wire path passes one more stage, 920181-1: Go drops `Content-Length` when
`Transfer-Encoding: chunked` is also present, a request-smuggling defence.

The harness emulates go-ftw's request: autocompletion adds only
`Connection: close` and `Content-Length`. It also emulates Go's parsing:
canonical header names, Host taken out of the map, and requests Go rejects
(header names that are not tokens, a missing or repeated Host, a
Transfer-Encoding other than one `chunked`). The first end-to-end run found
two plugin bugs, both fixed, and both now in the harness:

- the plugin sent an empty `Host` for HTTP/1.0 requests without one (920280);
- the plugin did not send `Transfer-Encoding`, which Go moves out of the header
  map, so every chunked POST looked like a POST without length headers (920180).

The test pins both numbers: any change fails it until explained here.

A control proves the comparison has teeth: the same run with headers dropped
from the mapping shows 892 gaps.

The stages failing on both paths are engine gaps (see zentinel-modsec's
docs/conformance.md), not ours.

## CRS regression corpus end to end (go-ftw through Traefik)

`tests/ftw/run.sh` runs go-ftw v2.7.0 against the compose stack's `ftw` entry
point. The path is Traefik v3.7.13, then the plugin, then the service with the
corpus setup and go-ftw's log marker, then go-httpbin. It then compares the
results test by test with the harness.

| | Tests |
|---|---|
| go-ftw | 5,169 passed, 153 failed (959100 and 980170, response phase, excluded) |
| run by both | 5,232 |
| passing in the harness (wire path) | 5,102 |
| of those, passing end to end | **5,089** |
| harness pass, end-to-end fail | 13, all explained below and pinned in `tests/ftw/known-gaps.txt` |
| end-to-end pass, harness fail | 0 |

What Traefik does to a request before any middleware runs (from the service's
test request log, `WAF_FTW_REQUEST_LOG`):

| Traefik behaviour | Tests | Effect |
|---|---|---|
| removes `Connection` (hop-by-hop) | 920210 ×5 | never forwarded either: nothing to protect |
| replaces client `X-Forwarded-*` from untrusted sources | 933100-91 | the payload never reaches the backend |
| adds `X-Forwarded-Host/Port/Proto/Server`, `X-Real-Ip` | — | inspected like any header; no false positive in the corpus |
| rewrites an absolute-form or CONNECT target to `/` | 920100-16, 920100-4 | the WAF and the backend see the same `/` |
| cleans the path (`//`, `/./`, `/../`) | 931131-2 | the backend gets the same cleaned path: checked with httpbin `/anything` |
| Go rejects HTTP/0.9 and HTTP/4.0 request lines | 920430-5, -8 | never routed |

Two tests (920272-5, 920640-4) match their rules as expected, but they also
expect status 200. Apache answers anything with 200; httpbin answers 404 or 405
on those paths.

For these, the WAF and the backend see the same request, so none of them is an
evasion. Each is an attack Traefik neutralises or refuses before it reaches
the backend.

One rewrite does differ, and the corpus does not show it through the plugin.
By default Traefik's entry points turn `;` into `&` in the query of the URL
they forward. The plugin inspects the request line as sent (`a=1;b=x`: one
argument). The backend receives `a=1&b=x` (two arguments). The attack bytes
are inspected either way, but the argument split differs.
`entryPoints.<name>.http.encodeQuerySemicolons: true` makes Traefik forward
`%3B` instead, so the backend parses what the WAF parsed. It is recommended
(docs/forwardauth.md).

## CRS regression corpus through ForwardAuth

`tests/ftw/run.sh --forwardauth` runs the same corpus through the `ftwfa`
entry point. That path is Traefik's ForwardAuth (`forwardBody`,
`trustForwardHeader: false`), then `/v1/forwardauth`, with
`encodeQuerySemicolons` on the entry point.

| | Tests |
|---|---|
| go-ftw | 5,165 passed, 157 failed |
| passing in the harness (wire path) | 5,102 |
| of those, passing end to end | **5,086** |
| harness pass, end-to-end fail | 16: the plugin's 13, plus 3 in `tests/ftw/known-gaps-forwardauth.txt` |
| end-to-end pass, harness fail | 1 (901630-1) |

The 3 extra gaps are what ForwardAuth cannot convey:
- the client's HTTP version (HTTP/1.2, in 2 tests);
- an empty `User-Agent`, which Go's client drops, so the WAF sees it missing
  (1 test).

Without `encodeQuerySemicolons`, 19 more tests fail. ForwardAuth's
`X-Forwarded-Uri` carries the rewritten `&`, which is also what the backend
gets.

That run found one bug, now fixed: header values with raw non-ASCII bytes
(an unencoded Unicode URI) were refused instead of inspected.

## Resilience

`tests/e2e/resilience.sh` (12 checks), plugin timeout 200 ms:

| Situation | Fail open | Fail closed |
|---|---|---|
| service hangs (container paused) | passes after the timeout (< 600 ms) | 503 after the timeout |
| service stopped | passes, fast | 503 |
| service back | denies again within seconds of readiness (keep-alive connections recover) | |
| overloaded (1 check in flight, 32 clients) | the service refused 2,100 of 3,200 checks with 503 (`waf_overload_total`); clients got 200 only | |

Reload, in `tests/e2e/smoke.sh`, with the compose service polling every second:

| Check | Result |
|---|---|
| A rule file added to `waf.yaml` | applies without restart |
| `waf.yaml` broken | `waf_ruleset_reload_failing` goes to 1; the previous policies keep serving and blocking |
| `waf.yaml` fixed | reloads and the gauge returns to 0 |

The in-process test (`crates/waf-service/tests/policies.rs`) also covers a
rule-file-only change, a rule error, a removed policy and SIGHUP.

## Latency (engine only, one thread)

`cargo run --release -p waf-core --example latency`, Apple Silicon laptop, CRS
4.31.0 at paranoia level 1, 2026-12-05:

| Request | p50 | p99 |
|---|---|---|
| GET, small | 52 µs | 59 µs |
| POST chat JSON, 0.3 KiB | 114 µs | 136–430 µs |
| POST form | 68 µs | 100–180 µs |
| POST JSON, 10 KiB | 1.3 ms | 1.5 ms |
| POST JSON, 100 KiB | 12 ms | 13 ms |
| GET SQLi (denied) | 59 µs | 70 µs |

Small requests are far under the phase 1 budget (p99 < 1 ms). Cost grows
linearly with the body, about 120 µs per KiB. A 1 MiB body would take about
125 ms of CPU. For LLM routes, where prompts of 10–100 KiB are normal, that's a
CPU-sizing question. Phase 3 looks at it: inspect limits per route, exclusions
on prompt fields, profile-guided optimisation (the engine documents PGO).

## Added latency through Traefik

`tests/load/overhead.sh`: the same requests through Traefik v3.7.13 with and
without the middleware, hey running inside the compose network. Docker VM
with 4 vCPU (arm64, shared with other containers), 2026-12-05. hey reports at
0.1 ms resolution.

One request at a time (latency):

| Request | without WAF p50 / p99 | with WAF p50 / p99 |
|---|---|---|
| GET | 0.2 / 1.1 ms | 0.4 / 2.1 ms |
| POST chat JSON (0.2 KiB) | 0.2 / 0.6 ms | 0.5 / 2.4 ms |

The engine accounts for 0.06–0.11 ms of the added time. The rest is the plugin
in Yaegi plus the extra hop.

16 concurrent requests (the VM is CPU-bound: Traefik, the service and hey
share 4 vCPU): 15.8k → 5.1k req/s for GET, 14.0k → 5.7k for POST, p99 13.9
and 7.4 ms with the WAF. Phase 3 measures throughput per core on separate
machines.

## Load (k6)

`tests/load/k6.sh <rate> <duration>`: a mix of 55 % small GETs, 30 % chat
completions (0.3 KiB JSON), 10 % long prompts (10 KiB JSON) and 5 % attacks,
at a constant arrival rate through Traefik, without and with the WAF. Same
shared 4-vCPU Docker VM, 2026-12-05. Total latency in ms:

| Rate | Route | all p50 / p95 / p99 | long prompt p99 |
|---|---|---|---|
| 500 req/s | no WAF | 0.20 / 0.49 / 2.60 | 2.85 |
| 500 req/s | WAF | 0.50 / 1.95 / 3.02 | 4.11 |
| 1,500 req/s | no WAF | 0.20 / 0.41 / 1.63 | 1.73 |
| 1,500 req/s | WAF | 0.52 / 2.45 / 4.37 | 6.66 |

All checks passed: every attack got 403, everything else 200.

## Latency budget and sizing

- **Budget:** p99 added latency under 5 ms at peak. Met at 1,500 req/s for the
  mix (+2.7 ms at p99), on a shared laptop VM.
- **Engine CPU per request** (from the latency example): about 0.05 ms for a
  small GET, 0.11 ms for a chat request, 1.3 ms for a 10 KiB prompt. For the
  mix above that is about 0.2 ms, so roughly 5,000 req/s per core for the
  engine alone. Add the HTTP layer and the plugin side in Traefik.
- **Long prompts dominate.** At ~120 µs per KiB, the inspect limit on chat routes
  is the main lever: 64 KiB caps a check at about 8 ms.
- **To size production:** take the peak request rate and body sizes from
  Traefik's metrics (not collected yet), then plan 2+ replicas with headroom
  for the 503 overload path not to trigger.
