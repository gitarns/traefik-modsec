# Configuration

The service is configured by environment variables (or the matching flags,
`traefik-modsec --help`) and, for policies, by a `waf.yaml` file.

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `WAF_CONFIG` | — | Policies file (below). Without it: one policy from `WAF_POLICY` and `WAF_MODE` |
| `WAF_RELOAD_INTERVAL` | `10` | Seconds between checks for changed policy files; `0`: on SIGHUP only |
| `WAF_POLICY` | `default` | Name of the single policy (without `WAF_CONFIG`) |
| `WAF_MODE` | `detect-only` | `enforce` or `detect-only`, single policy (without `WAF_CONFIG`) |
| `WAF_BODY_LIMIT` | `1048576` | Largest body accepted: default and maximum of every policy's `body_limit`. At least the plugin's `maxBodyBytes` |
| `WAF_MAX_INFLIGHT` | 4 × CPUs | Checks running at once; beyond, `503` (the plugin applies its fail mode) |
| `WAF_FORWARDAUTH` | off | Serve `/v1/forwardauth` ([forwardauth.md](forwardauth.md)) |
| `WAF_TOKEN_FILE` | — | File with the shared token expected in `X-Waf-Token` |
| `WAF_AUDIT_MATCHED_DATA` | off | Matched values in audit events (truncated, secrets redacted) |
| `WAF_AUDIT_QUERY` | off | Query strings in audit events |
| `WAF_LISTEN` | `0.0.0.0:8080` | `/v1/check`, `/v1/forwardauth` |
| `WAF_ADMIN_LISTEN` | `0.0.0.0:9090` | `/healthz`, `/readyz`, `/metrics` |
| `WAF_RULES_DIR` | `rules` (`/rules` in the image) | `base/`, `crs/`, `crs.lock`, `custom/` |
| `WAF_SHUTDOWN_DELAY` | `5` | Seconds between SIGTERM (readiness off) and closing the listeners |
| `WAF_LOG_FORMAT` | `json` | `json` or `text` (logs on stderr; audit events on stdout) |

`traefik-modsec --check` loads the policies, prints them and exits: 0 if they
load. Use it to validate a configuration before deploying it:

```sh
docker run --rm -v $PWD:/cfg -e WAF_CONFIG=/cfg/waf.yaml traefik-modsec:dev --check
```

## Policies: `waf.yaml`

A policy is the CRS plus settings, exclusions and extra rules. Each one is a
full CRS compile (about 25-30 MiB of memory, and a second or so of CPU at
load). The plugin (`policy:`) or ForwardAuth (`?policy=`) chooses one per
middleware; a request naming none gets `default_policy`.

```yaml
version: 1
default_policy: default          # must be one of the policies below
defaults:                        # every policy starts from these
  mode: detect-only
  paranoia_level: 1
policies:
  default: {}
  api:
    mode: enforce
    allowed_content_types: [application/json, multipart/form-data]
    rules_before_crs: [api/*.conf]
    exclusions:
      - name: chat messages are free text
        remove_targets:
          - {tag: attack-sqli, target: "ARGS:json.messages.*.content"}
```

Unset fields come from `defaults`, then from the built-in defaults.
`exclusions` add up: those under `defaults` apply to every policy, before the
policy's own. Unknown fields are errors.

| Field | Default | Meaning |
|---|---|---|
| `mode` | `detect-only` | `enforce`: deny what the rules deny. `detect-only`: same evaluation, verdict `detect` (logged, audited, not blocked) |
| `paranoia_level` | 1 | CRS blocking paranoia level, 1-4 |
| `detection_paranoia_level` | = `paranoia_level` | Rules up to this level also run and log, without counting toward blocking |
| `inbound_anomaly_threshold` | 5 | Score at which a request is denied |
| `body_limit` | `WAF_BODY_LIMIT` | Largest body inspected; at most `WAF_BODY_LIMIT` |
| `deny_status` | 403 | Status of a deny whose rule names none |
| `allowed_content_types` | CRS list | Replaces the CRS list of request content types (rule 920420). The CRS list has no `text/plain` |
| `allowed_methods` | CRS list | Replaces the CRS list of methods (rule 911100) |
| `rules_before_crs` | none | Rule files or globs, relative to `waf.yaml`, loaded before the CRS rules: runtime exclusions (`ctl:`) and your own detection rules |
| `rules_after_crs` | none | Same, after the CRS rules: `SecRuleRemoveById`, `SecRuleUpdateTargetById` |
| `exclusions` | none | Below |

Without `WAF_CONFIG` the single policy loads
`rules/custom/before-crs/*.conf` and `rules/custom/after-crs/*.conf`.

### Exclusions

An exclusion turns rules, tags or variables off for the requests it matches
(see [tuning.md](tuning.md) for how to choose them):

```yaml
- name: free text            # optional, shown in errors
  path_prefix: /v1/chat      # optional: every request when absent
  methods: [POST, PUT]       # optional: every method when absent
  remove_rules: [920350, "942100-942199"]
  remove_tags: [attack-xss]
  remove_targets:
    - {rule: 942100, target: "ARGS:json.messages"}
    - {tag: attack-rce, target: "REQUEST_COOKIES:session"}
```

- `path_prefix` must match both the path as sent and as decoded, with no
  `.`/`..` segment: an exclusion for `/v1/chat` does not apply to
  `/v1%2Fchat` or `/v1/chat/../admin`. It is a plain string prefix, as
  Traefik's `PathPrefix` (`/v1/chat` also covers `/v1/chatty`).
- Targets are `COLLECTION` or `COLLECTION:key`, the key matched exactly
  (`REQUEST_HEADERS` keys ignore case). JSON body fields are
  `ARGS:json.<path>`, arrays by index: `{"messages": [{"content": …}]}`
  gives `ARGS:json.messages.0.content`, `ARGS:json.messages.1.content`, …
  The audit events' `variables` show the exact names.
- A `*` key segment matches any one segment: `ARGS:json.messages.*.content`
  covers every message. The engine removes targets per request by exact key
  only, so a `*` target must be in an exclusion without `path_prefix` and
  `methods`; it then applies to every request of the policy (it compiles to
  `SecRuleUpdateTargetById/ByTag` with a key regex). Scope it with a policy
  used only by the routes concerned.
- Each exclusion becomes a phase-1 rule with ids 90000-98999 (99000 holds
  the CRS settings); keep your own rule ids in 1-89999.
- Values are checked against strict character sets, so a configuration
  cannot inject SecLang.

### Strict checks of your rules

The engine is lenient for CRS compatibility: it skips unknown directives and
keeps a rule whose regex does not compile as a rule that never matches. For
your own files that would hide a typo, so they are compiled on their own
first and rejected on any engine warning, a rule without an id, an id used
twice, or an id also used by the CRS.

## Reload

The service watches `waf.yaml` and every rule file it names (globs expanded,
so added files count) and rebuilds all policies when their contents change,
or at once on SIGHUP. While the new set compiles the old one serves; then it
is swapped in. Checks in flight finish with the set they started with.

A set that fails to load (bad YAML, invalid value, rule error, self-test) is
not used: the previous one keeps serving, the error is logged (`reload
failed`), `waf_ruleset_reloads_total{result="failure"}` counts it and
`waf_ruleset_reload_failing` is 1 until a later change loads. The pod stays
ready: it still serves the last good policies, and making every pod unready
at once over a bad ConfigMap would take the WAF away entirely. Alert on the
gauge instead ([operations.md](operations.md)).

At startup there is no previous set: a configuration that does not load
stops the service.

In Kubernetes, mount the ConfigMap as a directory (not `subPath`): the kubelet
then updates the files in place, within about a minute.
