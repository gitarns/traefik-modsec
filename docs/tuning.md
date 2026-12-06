# Tuning: false positives and exclusions

The CRS scores requests. Each matching rule adds to an anomaly score. Rule
949110 denies when the score reaches `inbound_anomaly_threshold` (5 by
default, which one critical rule reaches alone). Tuning means removing the
matches that are not attacks, as narrowly as possible.

## 1. Find what matches

Run the policy in `detect-only` and read the audit events (`"type":"waf.audit"`):

```json
{"action":"detect","status":403,"score":{"inbound":10,"threshold":5},
 "method":"POST","path":"/v1/chat/completions",
 "rules":[{"id":"942100","msg":"SQL Injection Attack Detected via libinjection",
           "tags":["attack-sqli","paranoia-level/1",…],
           "variables":["ARGS:json.messages.1.content"]},
          {"id":"949110","msg":"Inbound Anomaly Score Exceeded (Total Score: 10)",…}]}
```

Ignore 949110 (the verdict) and look at the rules before it:
- **id**: what matched;
- **variables**: where it matched;
- **path**: on which endpoint.

To see the matched values, enable `WAF_AUDIT_MATCHED_DATA` (secrets are
redacted) temporarily on a test instance. The dashboard's "Top rules" table
gives the volume per rule.

## 2. Choose the narrowest exclusion

From narrowest to broadest:

| Situation | Exclusion |
|---|---|
| One field of one endpoint holds free text (rich text, code) | `path_prefix` + `methods` + `remove_targets: [{tag: attack-…, target: ARGS:…}]` |
| A field repeated in an array holds free text (chat messages) | `remove_targets` with a `*` segment (`ARGS:json.messages.*.content`), in a policy for those routes |
| One rule misfires on one field everywhere | `remove_targets: [{rule: N, target: …}]` without `path_prefix` |
| One rule misfires on one endpoint | `path_prefix` + `remove_rules: [N]` |
| A rule is wrong for the whole application | `remove_rules: [N]` without conditions |
| A content type the API really accepts | `allowed_content_types` (replaces the list: include the defaults you still want) |

Prefer `remove_targets` to `remove_rules`: the rule then still inspects every
other variable. Prefer a tag (`attack-sqli`) on one variable to a list of
rule ids, which breaks when a CRS release adds rules.

Example: an LLM API, where prompts legitimately contain SQL, shell and code.
Messages are an array, so the key needs a `*`, which the engine only
supports without request conditions: give those routes their own policy
(the middleware on the chat router names it).

```yaml
policies:
  chat:
    mode: enforce
    allowed_content_types: [application/json]
    exclusions:
      - name: chat messages are free text
        remove_targets:
          - {tag: attack-sqli, target: "ARGS:json.messages.*.content"}
          - {tag: attack-rce, target: "ARGS:json.messages.*.content"}
          - {tag: attack-xss, target: "ARGS:json.messages.*.content"}
```

Everything else in the request (model, parameters, headers, other fields)
is still inspected by every rule. Content sent as an array of parts
(`"content": [{"type": "text", "text": …}]`) is named
`json.messages.0.content.0.text`: add `ARGS:json.messages.*.content.*.text`
for it.

## 3. Paranoia level and threshold

- **`paranoia_level`.** Level 1 is the CRS default: few false positives.
  Levels 2-4 add stricter rules and need more exclusions. To evaluate a
  higher level without blocking on it, set
  `detection_paranoia_level: 2` (or more). Those rules then log, but don't
  count toward blocking.
- **`inbound_anomaly_threshold`.** Raising it trades detection for fewer
  false positives across the board. Prefer exclusions; raise it only during
  a rollout (for example 5 → 10 → 5), not as a fix.

## 4. Write your own rules

Use `rules_before_crs` for rules evaluated with the CRS: blocks,
allow-lists, or `ctl:` exclusions that the YAML cannot express. Use
`rules_after_crs` for `SecRuleRemoveById` and `SecRuleUpdateTargetById`.

A rule that adds to the anomaly score (`setvar:'tx.inbound_anomaly_score_pl1=+...'`)
must run in phase 2 or later: the CRS resets the scores in phase 1 and adds
them up at the end of phase 2. See [examples/custom-rules](../examples/custom-rules/).

Use ids 1-89999. They are checked strictly at load and reload
([configuration.md](configuration.md#strict-checks-of-your-rules)).

```
# block an internal header coming from outside
SecRule REQUEST_HEADERS:X-Internal-Auth "@rx ." \
    "id:1001,phase:1,deny,status:400,log,msg:'internal header from client'"
```

## 5. Check before shipping

```sh
traefik-modsec --check            # with WAF_CONFIG pointing at the new file
```

After deploying, check `waf_ruleset_reload_failing` stays 0 and the pod
logs show `policies reloaded`.
