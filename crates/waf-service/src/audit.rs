//! Audit events (one JSON line on stdout per deny or detect), redaction of
//! the request data they may carry, and the go-ftw test log.

use std::io::Write;
use std::sync::Mutex;

use serde::Serialize;
use waf_core::{Outcome, Policy};
use waf_protocol::{BodyInfo, CheckMeta, Score};

use crate::{action_label, mode_label};

#[derive(Debug, Clone, Default)]
pub struct AuditConfig {
    /// Include matched values (truncated, secrets redacted) in audit events.
    /// Off by default: they are request data, often personal.
    pub matched_data: bool,
    /// Include the query string. Off by default, for the same reason.
    pub query: bool,
}

#[derive(Serialize)]
struct AuditEvent<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    ts: String,
    id: &'a str,
    policy: &'a str,
    mode: &'static str,
    action: &'static str,
    status: u16,
    score: Score,
    us: u64,
    client_ip: &'a str,
    host: &'a str,
    method: &'a str,
    path: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    query: Option<&'a str>,
    query_redacted: bool,
    body: &'a BodyInfo,
    rules: Vec<AuditRule<'a>>,
}

#[derive(Serialize)]
struct AuditRule<'a> {
    id: &'a str,
    msg: &'a str,
    tags: &'a [String],
    variables: Vec<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    data: Vec<String>,
}

const AUDIT_VALUE_MAX: usize = 128;
pub const REDACTED: &str = "[redacted]";

/// One JSON line on stdout per deny or detect (logs go to stderr).
pub fn audit(cfg: &AuditConfig, policy: &Policy, meta: &CheckMeta, out: &Outcome) {
    let event = event(cfg, policy, meta, out);
    let mut stdout = std::io::stdout().lock();
    if serde_json::to_writer(&mut stdout, &event).is_ok() {
        let _ = stdout.write_all(b"\n");
    }
}

/// The audit event as JSON, for tests.
pub fn event_json(
    cfg: &AuditConfig,
    policy: &Policy,
    meta: &CheckMeta,
    out: &Outcome,
) -> serde_json::Value {
    serde_json::to_value(event(cfg, policy, meta, out)).unwrap_or_default()
}

fn event<'a>(
    cfg: &AuditConfig,
    policy: &'a Policy,
    meta: &'a CheckMeta,
    out: &'a Outcome,
) -> AuditEvent<'a> {
    let r = &out.response;
    let (path, query) = match meta.uri.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (meta.uri.as_str(), None),
    };
    let rules = r
        .rules
        .iter()
        .map(|hit| {
            let vars = out.matched_vars.iter().filter(|v| v.rule_id == hit.id);
            AuditRule {
                id: &hit.id,
                msg: &hit.msg,
                tags: &hit.tags,
                variables: vars.clone().map(|v| v.variable.as_str()).collect(),
                data: if cfg.matched_data {
                    vars.map(|v| {
                        if is_sensitive(&v.variable, &v.value) {
                            REDACTED.to_string()
                        } else {
                            truncate(&v.value, AUDIT_VALUE_MAX)
                        }
                    })
                    .collect()
                } else {
                    Vec::new()
                },
            }
        })
        .collect();
    AuditEvent {
        kind: "waf.audit",
        ts: time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default(),
        id: &meta.id,
        policy: policy.name(),
        mode: mode_label(policy.mode()),
        action: action_label(r.action),
        status: r.status,
        score: r.score,
        us: r.us,
        client_ip: &meta.client.ip,
        host: &meta.server.host,
        method: &meta.method,
        path,
        query: if cfg.query { query } else { None },
        query_redacted: !cfg.query && query.is_some(),
        body: &meta.body,
        rules,
    }
}

/// Headers whose values are credentials.
const SECRET_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-waf-token",
];

/// Argument names (substrings, lowercase) that usually carry secrets.
const SECRET_ARG_HINTS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "api-key",
    "authorization",
    "credential",
    "session",
];

/// Whether a matched value must not be written to logs, judged by the
/// variable it came from (`REQUEST_HEADERS:Authorization`, any cookie,
/// arguments named like secrets) and by its shape (bearer tokens, JWTs).
pub fn is_sensitive(variable: &str, value: &str) -> bool {
    let (coll, key) = match variable.split_once(':') {
        Some((c, k)) => (c.to_ascii_uppercase(), k.to_ascii_lowercase()),
        None => (variable.to_ascii_uppercase(), String::new()),
    };
    let by_variable = match coll.as_str() {
        "REQUEST_COOKIES" | "REQUEST_COOKIES_NAMES" => true,
        "REQUEST_HEADERS" => SECRET_HEADERS.contains(&key.as_str()),
        "ARGS"
        | "ARGS_GET"
        | "ARGS_POST"
        | "ARGS_NAMES"
        | "ARGS_GET_NAMES"
        | "ARGS_POST_NAMES"
        | "FILES"
        | "MULTIPART_PART_HEADERS" => SECRET_ARG_HINTS.iter().any(|h| key.contains(h)),
        _ => false,
    };
    by_variable || looks_like_credential(value)
}

fn looks_like_credential(value: &str) -> bool {
    let v = value.trim();
    let lower = v.to_ascii_lowercase();
    if lower.starts_with("bearer ") || lower.starts_with("basic ") {
        return true;
    }
    // A JWT anywhere: base64url header starting with {" ("eyJ"), two dots.
    v.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .any(|w| w.starts_with("eyJ") && w.matches('.').count() >= 2 && w.len() > 20)
}

/// One line per logged rule, in the shape go-ftw parses (`[id "942100"]`).
/// The CRS marker rule (999999) logs `X-CRS-Test <stage id>` as its message,
/// which is what go-ftw looks for between test stages.
pub fn ftw_log(log: &Mutex<std::fs::File>, out: &Outcome) {
    let r = &out.response;
    let mut lines = String::new();
    let esc = |v: &str| v.replace('"', "\\\"").replace('\n', "\\n");
    for hit in &r.rules {
        let data = out
            .logdata
            .iter()
            .find(|(id, _)| *id == hit.id)
            .map_or("", |(_, d)| d.as_str());
        lines.push_str(&format!(
            "[id \"{}\"] [msg \"{}\"] [data \"{}\"] [unique_id \"{}\"]\n",
            hit.id,
            esc(&hit.msg),
            esc(data),
            r.tx
        ));
    }
    if lines.is_empty() {
        return;
    }
    if let Ok(mut f) = log.lock() {
        let _ = f.write_all(lines.as_bytes());
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_values() {
        for (var, val) in [
            ("REQUEST_HEADERS:Authorization", "x"),
            ("REQUEST_HEADERS:cookie", "a=b"),
            ("REQUEST_COOKIES:sid", "1' or 1=1"),
            ("REQUEST_COOKIES_NAMES:sid", "sid"),
            ("ARGS:user.password", "' or 1=1--"),
            ("ARGS_POST:refresh_token", "x"),
            ("ARGS:q", "Bearer abc"),
            (
                "ARGS:q",
                "see eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl ok",
            ),
        ] {
            assert!(is_sensitive(var, val), "{var} = {val}");
        }
        for (var, val) in [
            ("REQUEST_HEADERS:User-Agent", "sqlmap/1.0"),
            ("ARGS:id", "1' or 1=1--"),
            ("REQUEST_FILENAME", "/etc/passwd"),
            ("ARGS:q", "eyJust kidding"),
        ] {
            assert!(!is_sensitive(var, val), "{var} = {val}");
        }
    }

    #[test]
    fn truncates_on_char_boundary() {
        assert_eq!(truncate("abc", 5), "abc");
        assert_eq!(truncate("ééé", 3), "é…");
    }
}
