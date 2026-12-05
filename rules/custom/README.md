# Custom rules

Loaded into every policy, in this order:

1. `../base/modsecurity.conf`
2. `../crs/crs-setup.conf`
3. `before-crs/*.conf`: CRS settings (`SecAction` with `setvar:tx.paranoia_level=…`,
   thresholds) and runtime exclusions (`ctl:ruleRemoveById`, `ctl:ruleRemoveTargetById`
   scoped by a condition on the request).
4. `../crs/rules/*.conf`
5. `after-crs/*.conf`: startup exclusions (`SecRuleRemoveById`,
   `SecRuleUpdateTargetById`) and our own rules.

Use rule IDs 1–99,999 for our rules: CRS reserves 900,000–999,999, and the
base file uses 200,000–200,003.

Phase 4 replaces hand-written exclusions with YAML compiled to these files (PLAN.md §6).
