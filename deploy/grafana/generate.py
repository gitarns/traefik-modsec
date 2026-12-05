"""Generate deploy/grafana/traefik-modsec.json (run: python3 deploy/grafana/generate.py).

Kept as code so panels stay consistent; the JSON is committed for import.
"""
import json
import os

DS = {"type": "prometheus", "uid": "${datasource}"}
SEL = 'job=~"$job", policy=~"$policy"'
panels = []
_id = 0


def pid():
    global _id
    _id += 1
    return _id


def target(expr, legend="", instant=False, fmt=None):
    t = {"datasource": DS, "expr": expr, "legendFormat": legend, "refId": chr(64 + 1)}
    if instant:
        t["instant"] = True
        t["range"] = False
    if fmt:
        t["format"] = fmt
    return t


def targets(*items):
    out = []
    for i, it in enumerate(items):
        t = target(*it) if isinstance(it, tuple) else target(it)
        t["refId"] = chr(65 + i)
        out.append(t)
    return out


def stat(title, expr, x, y, w=4, unit="short", thresholds=None, desc="", decimals=None):
    p = {
        "type": "stat", "id": pid(), "title": title, "description": desc, "datasource": DS,
        "gridPos": {"x": x, "y": y, "w": w, "h": 4},
        "targets": targets(expr),
        "options": {"reduceOptions": {"calcs": ["lastNotNull"]}, "colorMode": "background", "graphMode": "area"},
        "fieldConfig": {"defaults": {"unit": unit, "thresholds": {"mode": "absolute", "steps": thresholds or [{"color": "green", "value": None}]}}, "overrides": []},
    }
    if decimals is not None:
        p["fieldConfig"]["defaults"]["decimals"] = decimals
    return p


def ts(title, items, x, y, w=12, h=8, unit="short", stack=False, desc=""):
    return {
        "type": "timeseries", "id": pid(), "title": title, "description": desc, "datasource": DS,
        "gridPos": {"x": x, "y": y, "w": w, "h": h},
        "targets": targets(*items),
        "fieldConfig": {"defaults": {"unit": unit, "custom": {"fillOpacity": 20 if stack else 5, "stacking": {"mode": "normal" if stack else "none"}}}, "overrides": []},
        "options": {"legend": {"displayMode": "table", "placement": "bottom", "calcs": ["mean", "max"]}, "tooltip": {"mode": "multi"}},
    }


def row(title, y):
    return {"type": "row", "id": pid(), "title": title, "collapsed": False, "gridPos": {"x": 0, "y": y, "w": 24, "h": 1}, "panels": []}


rate = lambda m, extra="": f"rate({m}{{{SEL}{extra}}}[$__rate_interval])"

ALL = rate("waf_checks_total")
DENY = rate("waf_checks_total", ', action="deny"')
DETECT = rate("waf_checks_total", ', action="detect"')

y = 0
panels.append(row("Overview", y)); y += 1
panels += [
    stat("Checks / s", f"sum({rate('waf_checks_total')})", 0, y, unit="reqps"),
    stat("Denied", f"(sum({DENY}) or vector(0)) / clamp_min(sum({ALL}), 1e-9)", 4, y, unit="percentunit", decimals=2,
         thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 0.01}, {"color": "red", "value": 0.05}],
         desc="Share of checks answered deny (enforce mode)."),
    stat("Detected (would deny)", f"(sum({DETECT}) or vector(0)) / clamp_min(sum({ALL}), 1e-9)", 8, y, unit="percentunit", decimals=2,
         desc="Detect-only policies: share of checks enforcement would deny."),
    stat("Engine p99", f"histogram_quantile(0.99, sum by (le) ({rate('waf_check_duration_seconds_bucket')}))", 12, y, unit="s",
         thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 0.005}, {"color": "red", "value": 0.02}]),
    stat("Refused (overload + errors) / s", f'(sum(rate(waf_overload_total{{job=~"$job"}}[$__rate_interval])) or vector(0)) + (sum(rate(waf_check_errors_total{{job=~"$job"}}[$__rate_interval])) or vector(0))', 16, y, unit="reqps",
         thresholds=[{"color": "green", "value": None}, {"color": "red", "value": 0.001}],
         desc="Checks that did not run: the plugin applied its fail mode (open: unchecked; closed: refused)."),
    stat("Reload failing", 'max(waf_ruleset_reload_failing{job=~"$job"})', 20, y,
         thresholds=[{"color": "green", "value": None}, {"color": "red", "value": 1}],
         desc="1: the rules on disk do not load; pods keep serving the previous ones. See the pod logs."),
]
y += 4

panels.append(row("Verdicts and latency", y)); y += 1
panels += [
    ts("Checks by verdict", [(f"sum by (action) ({rate('waf_checks_total')})", "{{action}}")], 0, y, unit="reqps", stack=True),
    ts("Checks by policy", [(f"sum by (policy) ({rate('waf_checks_total')})", "{{policy}}")], 12, y, unit="reqps", stack=True),
]
y += 8
panels += [
    ts("Engine time per check", [
        (f"histogram_quantile(0.50, sum by (le) ({rate('waf_check_duration_seconds_bucket')}))", "p50"),
        (f"histogram_quantile(0.95, sum by (le) ({rate('waf_check_duration_seconds_bucket')}))", "p95"),
        (f"histogram_quantile(0.99, sum by (le) ({rate('waf_check_duration_seconds_bucket')}))", "p99"),
    ], 0, y, unit="s", desc="Time in the engine only; the plugin adds the network round trip (docs/conformance.md)."),
    ts("Engine p99 by policy", [(f"histogram_quantile(0.99, sum by (le, policy) ({rate('waf_check_duration_seconds_bucket')}))", "{{policy}}")], 12, y, unit="s"),
]
y += 8

panels.append(row("Rules", y)); y += 1
panels += [
    {
        "type": "table", "id": pid(), "title": "Top rules (selected range)", "datasource": DS,
        "description": "Logged rule matches. 949110 is the anomaly score verdict; tune the rules above it (docs/tuning.md).",
        "gridPos": {"x": 0, "y": y, "w": 12, "h": 10},
        "targets": [dict(target(f"topk(20, sum by (policy, rule_id) (increase(waf_rule_matches_total{{{SEL}}}[$__range])))", instant=True, fmt="table"), refId="A")],
        "transformations": [{"id": "organize", "options": {"excludeByName": {"Time": True}, "renameByName": {"Value": "matches"}}}],
        "fieldConfig": {"defaults": {}, "overrides": []},
        "options": {"sortBy": [{"displayName": "matches", "desc": True}]},
    },
    ts("Rule matches / s (top 10)", [(f"topk(10, sum by (rule_id) ({rate('waf_rule_matches_total')}))", "{{rule_id}}")], 12, y, h=10, unit="reqps"),
]
y += 10

panels.append(row("Capacity and health", y)); y += 1
panels += [
    ts("Refused checks", [
        ('sum(rate(waf_overload_total{job=~"$job"}[$__rate_interval]))', "overloaded (503)"),
        ('sum by (reason) (rate(waf_check_errors_total{job=~"$job"}[$__rate_interval]))', "{{reason}}"),
    ], 0, y, w=8, unit="reqps"),
    ts("Bodies inspected in part", [(f"sum by (policy) ({rate('waf_body_truncated_total')})", "{{policy}}")], 8, y, w=8, unit="reqps",
       desc="Bodies over maxBodyBytes / body_limit, checked on their first bytes only."),
    ts("Reloads", [
        ('sum by (result) (increase(waf_ruleset_reloads_total{job=~"$job"}[$__rate_interval]))', "{{result}}"),
        ('max(waf_ruleset_reload_failing{job=~"$job"})', "failing"),
    ], 16, y, w=8),
]
y += 8
panels.append({
    "type": "table", "id": pid(), "title": "Loaded policies", "datasource": DS,
    "gridPos": {"x": 0, "y": y, "w": 24, "h": 6},
    "targets": [dict(target('count by (policy, mode, crs_version, rules, default) (waf_ruleset_info{job=~"$job"})', instant=True, fmt="table"), refId="A")],
    "transformations": [{"id": "organize", "options": {"excludeByName": {"Time": True}, "renameByName": {"Value": "pods"}}}],
    "fieldConfig": {"defaults": {}, "overrides": []},
    "options": {},
})

dashboard = {
    "title": "traefik-modsec",
    "uid": "traefik-modsec",
    "description": "OWASP CRS checks for Traefik: verdicts, latency, rules, capacity, reloads.",
    "tags": ["traefik", "waf", "crs"],
    "editable": True,
    "schemaVersion": 39,
    "time": {"from": "now-6h", "to": "now"},
    "refresh": "30s",
    "templating": {"list": [
        {"name": "datasource", "type": "datasource", "query": "prometheus", "label": "Data source"},
        {"name": "job", "type": "query", "datasource": DS, "label": "Job", "multi": True, "includeAll": True, "allValue": ".+",
         "query": {"query": "label_values(waf_ruleset_info, job)", "refId": "job"}, "refresh": 2},
        {"name": "policy", "type": "query", "datasource": DS, "label": "Policy", "multi": True, "includeAll": True, "allValue": ".+",
         "query": {"query": 'label_values(waf_ruleset_info{job=~"$job"}, policy)', "refId": "policy"}, "refresh": 2},
    ]},
    "panels": panels,
}
here = os.path.dirname(os.path.abspath(__file__))
# The chart ships a copy (Helm reads files inside the chart only).
for out in (os.path.join(here, "traefik-modsec.json"),
            os.path.join(here, "../helm/traefik-modsec/files/dashboard.json")):
    with open(out, "w") as f:
        json.dump(dashboard, f, indent=2)
        f.write("\n")
    print(f"wrote {os.path.normpath(out)}: {len(panels)} panels")
