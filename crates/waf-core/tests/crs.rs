//! Smoke tests against the pinned CRS release (rules/crs, from scripts/fetch-crs.sh).

use std::path::PathBuf;
use std::sync::OnceLock;

use waf_core::{Mode, Policy, PolicyConfig};
use waf_protocol::{Action, BodyInfo, CheckMeta, Peer, Server, VERSION};

fn rules_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules")
}

fn config(mode: Mode) -> PolicyConfig {
    let mut cfg = PolicyConfig::new("test", &rules_root());
    cfg.mode = mode;
    cfg
}

fn enforce() -> &'static Policy {
    static P: OnceLock<Policy> = OnceLock::new();
    P.get_or_init(|| Policy::load(&config(Mode::Enforce)).expect("CRS loads"))
}

fn req(
    method: &str,
    uri: &str,
    content_type: Option<&str>,
    body: &[u8],
    truncated: bool,
) -> CheckMeta {
    let mut headers = vec![
        ("Host".to_string(), "api.example".to_string()),
        (
            "User-Agent".to_string(),
            "Mozilla/5.0 (X11; Linux x86_64)".to_string(),
        ),
        ("Accept".to_string(), "*/*".to_string()),
    ];
    if let Some(ct) = content_type {
        headers.push(("Content-Type".into(), ct.into()));
        headers.push(("Content-Length".into(), body.len().to_string()));
    }
    CheckMeta {
        v: VERSION,
        id: "t-1".into(),
        policy: None,
        client: Peer {
            ip: "203.0.113.7".into(),
            port: 50000,
        },
        server: Server {
            host: "api.example".into(),
            port: 443,
            tls: true,
        },
        method: method.into(),
        uri: uri.into(),
        proto: "HTTP/1.1".into(),
        headers,
        body: BodyInfo {
            length: Some(body.len() as u64),
            inspected: body.len() as u64,
            truncated,
        },
    }
}

fn ids(r: &waf_protocol::CheckResponse) -> Vec<&str> {
    r.rules.iter().map(|h| h.id.as_str()).collect()
}

#[test]
fn full_crs_compiles() {
    let n = enforce().rule_count();
    assert!(n > 600, "only {n} rules compiled");
}

#[test]
fn benign_requests_pass() {
    let p = enforce();
    for (m, uri, ct, body) in [
        ("GET", "/v1/models?limit=20", None, &b""[..]),
        ("POST", "/v1/chat/completions", Some("application/json"), br#"{"model":"m","messages":[{"role":"user","content":"Summarise this contract in three bullet points."}]}"#),
        ("POST", "/login", Some("application/x-www-form-urlencoded"), b"user=alice&remember=on"),
    ] {
        let r = p.check(&req(m, uri, ct, body, false), body).unwrap().response;
        assert_eq!(r.action, Action::Allow, "{m} {uri}: {:?}", r.rules);
        assert_eq!(r.score.inbound, 0, "{m} {uri}: {:?}", r.rules);
        assert_eq!(r.score.threshold, 5);
    }
}

#[test]
fn sqli_in_query_is_denied() {
    let r = enforce()
        .check(
            &req("GET", "/items?id=1%27%20OR%201%3D1--", None, b"", false),
            b"",
        )
        .unwrap()
        .response;
    assert_eq!(r.action, Action::Deny);
    assert_eq!(r.status, 403);
    assert!(r.score.inbound >= r.score.threshold, "{:?}", r.score);
    assert!(ids(&r).contains(&"942100"), "{:?}", ids(&r));
    assert!(ids(&r).contains(&"949110"), "{:?}", ids(&r));
}

#[test]
fn sqli_in_json_body_is_denied() {
    let body = br#"{"q":"1' UNION SELECT password FROM users--"}"#;
    let r = enforce()
        .check(
            &req("POST", "/search", Some("application/json"), body, false),
            body,
        )
        .unwrap()
        .response;
    assert_eq!(r.action, Action::Deny, "{:?}", ids(&r));
}

#[test]
fn xss_in_form_body_is_denied() {
    let body = b"comment=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E";
    let r = enforce()
        .check(
            &req(
                "POST",
                "/comments",
                Some("application/x-www-form-urlencoded"),
                body,
                false,
            ),
            body,
        )
        .unwrap()
        .response;
    assert_eq!(r.action, Action::Deny, "{:?}", ids(&r));
    assert!(
        ids(&r).iter().any(|id| id.starts_with("941")),
        "{:?}",
        ids(&r)
    );
}

#[test]
fn malformed_json_is_rejected_unless_truncated() {
    let body = br#"{"messages":[{"role":"user","content":"hello"#;
    let whole = enforce()
        .check(
            &req("POST", "/v1/chat", Some("application/json"), body, false),
            body,
        )
        .unwrap()
        .response;
    assert_eq!(whole.action, Action::Deny);
    assert_eq!(whole.status, 400);
    assert!(ids(&whole).contains(&"200002"), "{:?}", ids(&whole));

    let cut = enforce()
        .check(
            &req("POST", "/v1/chat", Some("application/json"), body, true),
            body,
        )
        .unwrap()
        .response;
    assert_eq!(cut.action, Action::Allow, "{:?}", ids(&cut));
}

#[test]
fn detect_only_reports_what_enforce_would_do() {
    let p = Policy::load(&config(Mode::DetectOnly)).unwrap();
    let r = p
        .check(
            &req("GET", "/items?id=1%27%20OR%201%3D1--", None, b"", false),
            b"",
        )
        .unwrap()
        .response;
    assert_eq!(r.action, Action::Detect);
    assert_eq!(r.status, 403);
}

#[test]
fn missing_crs_is_a_clear_error() {
    let mut cfg = config(Mode::Enforce);
    cfg.crs_dir = rules_root().join("does-not-exist");
    let err = Policy::load(&cfg).err().expect("load fails");
    assert!(err.to_string().contains("fetch-crs.sh"), "{err}");
}

#[test]
fn a_policy_that_detects_nothing_does_not_load() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("no-detection");
    std::fs::create_dir_all(&dir).unwrap();
    // Remove every rule: compiles fine, detects nothing.
    std::fs::write(dir.join("remove-all.conf"), "SecRuleRemoveById 1-999999\n").unwrap();
    let mut cfg = config(Mode::Enforce);
    cfg.after_crs = vec![dir.join("remove-all.conf")];
    let err = Policy::load(&cfg).err().expect("load fails");
    assert!(err.to_string().contains("self-test"), "{err}");
}
