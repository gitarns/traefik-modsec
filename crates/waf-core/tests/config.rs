//! waf.yaml against the real CRS: generated settings and exclusions change
//! verdicts the way they say, and only for the requests they name.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use waf_core::config::Config;
use waf_core::{PolicySet, SetError};
use waf_protocol::{Action, BodyInfo, CheckMeta, CheckResponse, Peer, Server, VERSION};

const SQLI: &str = "1' UNION SELECT password FROM users--";
const SQLI_Q: &str = "1%27%20UNION%20SELECT%20password%20FROM%20users--";

fn rules_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules")
}

fn load(yaml: &str) -> Result<PolicySet, SetError> {
    let mut cfg: Config = serde_yaml::from_str(yaml).unwrap();
    cfg.base_dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let configs = cfg.policy_configs(&rules_root(), 1 << 20).unwrap();
    PolicySet::load(&configs, &cfg.default_policy)
}

/// One set of policies shared by most tests (each policy is a CRS compile).
fn set() -> &'static PolicySet {
    static S: OnceLock<PolicySet> = OnceLock::new();
    S.get_or_init(|| {
        load(
            r#"
version: 1
defaults:
  mode: enforce
policies:
  default: {}
  chat:
    exclusions:
      - name: prompts are free text
        path_prefix: /v1/chat/completions
        methods: [POST]
        remove_targets:
          - {tag: attack-sqli, target: "ARGS:json.prompt"}
      - path_prefix: /search
        remove_rules: ["942000-942999"]
  relaxed:
    paranoia_level: 1
    inbound_anomaly_threshold: 1000
    allowed_content_types: [text/plain, application/json]
  strict:
    paranoia_level: 3
  llm:
    exclusions:
      - name: every message of a chat request is free text
        remove_targets:
          - {tag: attack-sqli, target: "ARGS:json.messages.*.content"}
"#,
        )
        .expect("policies load")
    })
}

fn req(method: &str, uri: &str, ct: Option<&str>, body: &[u8]) -> CheckMeta {
    let mut headers = vec![
        ("Host".to_string(), "api.example".to_string()),
        (
            "User-Agent".to_string(),
            "Mozilla/5.0 (X11; Linux x86_64)".to_string(),
        ),
        ("Accept".to_string(), "*/*".to_string()),
    ];
    if let Some(ct) = ct {
        headers.push(("Content-Type".into(), ct.into()));
        headers.push(("Content-Length".into(), body.len().to_string()));
    }
    CheckMeta {
        v: VERSION,
        id: "t".into(),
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
            truncated: false,
        },
    }
}

fn check(policy: &str, m: &CheckMeta, body: &[u8]) -> CheckResponse {
    set()
        .get(Some(policy))
        .unwrap_or_else(|| panic!("no policy {policy}"))
        .check(m, body)
        .unwrap()
        .response
}

fn chat_body() -> Vec<u8> {
    serde_json_like(&[("prompt", SQLI)])
}

fn serde_json_like(fields: &[(&str, &str)]) -> Vec<u8> {
    let inner: Vec<String> = fields
        .iter()
        .map(|(k, v)| format!("\"{k}\":\"{v}\""))
        .collect();
    format!("{{{}}}", inner.join(",")).into_bytes()
}

#[test]
fn default_policy_is_used_without_a_name() {
    let s = set();
    assert_eq!(s.default_name(), "default");
    assert_eq!(s.get(None).unwrap().name(), "default");
    assert!(s.get(Some("nope")).is_none());
    assert_eq!(s.iter().count(), 5);
}

#[test]
fn target_exclusion_applies_to_its_path_and_method_only() {
    let body = chat_body();
    let post = |uri: &str| req("POST", uri, Some("application/json"), &body);

    // Without the exclusion the prompt is denied.
    assert_eq!(
        check("default", &post("/v1/chat/completions"), &body).action,
        Action::Deny
    );
    // With it, the SQLi rules skip json.prompt.
    let r = check("chat", &post("/v1/chat/completions"), &body);
    assert_eq!(r.action, Action::Allow, "{:?}", r.rules);

    // Other variables are still inspected on that path.
    let other = serde_json_like(&[("prompt", "hello"), ("model", SQLI)]);
    let r = check(
        "chat",
        &req(
            "POST",
            "/v1/chat/completions",
            Some("application/json"),
            &other,
        ),
        &other,
    );
    assert_eq!(r.action, Action::Deny);

    // Other method, other path, or the prefix reached by encoding or dot
    // segments: no exclusion.
    for m in [
        req(
            "PUT",
            "/v1/chat/completions",
            Some("application/json"),
            &body,
        ),
        post("/v1/embeddings"),
        post("/v1%2Fchat/completions"),
        post("/v1/chat/completions/..%2F..%2Fadmin"),
        post("/v1/chat/completions/../../admin"),
    ] {
        let r = check("chat", &m, &body);
        assert_eq!(r.action, Action::Deny, "{} {}", m.method, m.uri);
    }
}

#[test]
fn rule_range_exclusion() {
    let get = |uri: &str| req("GET", uri, None, b"");
    let r = check("chat", &get(&format!("/search?q={SQLI_Q}")), b"");
    assert!(
        !r.rules.iter().any(|h| h.id.starts_with("942")),
        "{:?}",
        r.rules
    );
    let r = check("chat", &get(&format!("/items?q={SQLI_Q}")), b"");
    assert!(r.rules.iter().any(|h| h.id.starts_with("942")));
}

#[test]
fn threshold_and_content_types() {
    // Plain text bodies are refused by default (920420)...
    let body = b"hello";
    let m = req("POST", "/notes", Some("text/plain"), body);
    let r = check("default", &m, body);
    assert_eq!(r.action, Action::Deny);
    assert!(r.rules.iter().any(|h| h.id == "920420"));
    // ...and allowed when listed.
    let r = check("relaxed", &m, body);
    assert!(!r.rules.iter().any(|h| h.id == "920420"), "{:?}", r.rules);
    assert_eq!(r.action, Action::Allow);

    // A high threshold scores without denying.
    let r = check(
        "relaxed",
        &req("GET", &format!("/i?q={SQLI_Q}"), None, b""),
        b"",
    );
    assert_eq!(r.action, Action::Allow);
    assert_eq!(r.score.threshold, 1000);
    assert!(r.score.inbound >= 5, "{:?}", r.score);
}

#[test]
fn paranoia_level() {
    // 920300 (request missing an Accept header) is a paranoia level 2 rule.
    let mut m = req("GET", "/", None, b"");
    m.headers.retain(|(n, _)| n != "Accept");
    let pl1 = check("default", &m, b"");
    let pl3 = check("strict", &m, b"");
    assert!(
        !pl1.rules.iter().any(|h| h.id == "920300"),
        "{:?}",
        pl1.rules
    );
    assert!(
        pl3.rules.iter().any(|h| h.id == "920300"),
        "{:?}",
        pl3.rules
    );
}

#[test]
fn excluding_every_attack_rule_fails_the_self_test() {
    let err = load(
        "version: 1\npolicies:\n  default:\n    exclusions:\n      - remove_rules: [\"930000-944999\"]\n",
    )
    .err()
    .expect("must not load");
    assert!(err.to_string().contains("self-test"), "{err}");
}

#[test]
fn rules_files_are_resolved_against_the_config_directory() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("config-rules");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("block-teapot.conf"),
        "SecRule REQUEST_FILENAME \"@streq /teapot\" \"id:1000,phase:1,deny,status:418,log,msg:'teapot'\"\n",
    )
    .unwrap();
    let s = load(
        "version: 1\ndefaults: {mode: enforce}\npolicies:\n  default:\n    rules_before_crs: [config-rules/*.conf]\n",
    )
    .unwrap();
    let r = s
        .get(None)
        .unwrap()
        .check(&req("GET", "/teapot", None, b""), b"")
        .unwrap()
        .response;
    assert_eq!((r.action, r.status), (Action::Deny, 418));
}

#[test]
fn custom_rules_are_checked_strictly() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("lint-rules");
    std::fs::create_dir_all(&dir).unwrap();
    for (text, needle) in [
        (
            "SecRule ARGS \"@rx x\" \"id:942100,phase:2,deny\"\n",
            "rule id 942100 is also used",
        ),
        ("SecRuleEngin On\n", "unknown directive"),
        (
            "SecRule ARGS \"@rx (\" \"id:1,phase:2,deny\"\n",
            "invalid @rx",
        ),
    ] {
        std::fs::write(dir.join("bad.conf"), text).unwrap();
        let err =
            load("version: 1\npolicies:\n  default:\n    rules_after_crs: [lint-rules/*.conf]\n")
                .err()
                .expect("must not load")
                .to_string();
        assert!(err.contains(needle), "{text}\n  -> {err}");
    }
}

#[test]
fn wildcard_target_covers_every_array_element() {
    let body = format!(
        r#"{{"model":"m","messages":[{{"role":"user","content":"hi"}},{{"role":"user","content":"{SQLI}"}}]}}"#
    )
    .into_bytes();
    let m = req(
        "POST",
        "/v1/chat/completions",
        Some("application/json"),
        &body,
    );
    assert_eq!(check("default", &m, &body).action, Action::Deny);
    let r = check("llm", &m, &body);
    assert_eq!(r.action, Action::Allow, "{:?}", r.rules);

    // Only that key: the same text elsewhere is still inspected.
    let other = format!(r#"{{"model":"{SQLI}","messages":[{{"role":"user","content":"hi"}}]}}"#)
        .into_bytes();
    let m = req(
        "POST",
        "/v1/chat/completions",
        Some("application/json"),
        &other,
    );
    assert_eq!(check("llm", &m, &other).action, Action::Deny);
}
