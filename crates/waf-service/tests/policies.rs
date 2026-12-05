//! Several policies, reloading them, and redaction in audit events.

use std::path::{Path, PathBuf};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;
use waf_core::config::ModeName;
use waf_protocol::{
    Action, BodyInfo, CONTENT_TYPE, CheckMeta, CheckResponse, Peer, Server, VERSION, encode,
};
use waf_service::audit::{AuditConfig, REDACTED, event_json};
use waf_service::reload::{PolicySource, Reload, Reloader, fallback_config};
use waf_service::{App, AppConfig};

fn rules_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules")
}

fn source(config_file: Option<PathBuf>) -> PolicySource {
    PolicySource {
        config_file,
        fallback: fallback_config("default", ModeName::Enforce, &rules_root()),
        rules_dir: rules_root(),
        body_ceiling: 1 << 20,
    }
}

fn app(policies: waf_core::PolicySet) -> App {
    let app = App::new(
        policies,
        AppConfig {
            token: None,
            max_inflight: 8,
            body_limit: 1 << 20,
            forwardauth: false,
            crs_version: "4.31.0".into(),
            audit: AuditConfig::default(),
            ftw_log: None,
            ftw_request_log: None,
        },
    );
    app.set_ready(true);
    app
}

fn meta(policy: Option<&str>, uri: &str) -> CheckMeta {
    CheckMeta {
        v: VERSION,
        id: "t".into(),
        policy: policy.map(str::to_string),
        client: Peer {
            ip: "203.0.113.7".into(),
            port: 50000,
        },
        server: Server {
            host: "api.example".into(),
            port: 443,
            tls: true,
        },
        method: "GET".into(),
        uri: uri.into(),
        proto: "HTTP/1.1".into(),
        headers: vec![
            ("Host".into(), "api.example".into()),
            ("User-Agent".into(), "Mozilla/5.0".into()),
            ("Accept".into(), "*/*".into()),
        ],
        body: BodyInfo {
            length: None,
            inspected: 0,
            truncated: false,
        },
    }
}

const SQLI: &str = "/items?id=1%27%20UNION%20SELECT%20password%20FROM%20users--";

async fn send(app: &App, m: &CheckMeta) -> (StatusCode, Option<CheckResponse>) {
    let req = Request::post("/v1/check")
        .header("content-type", CONTENT_TYPE)
        .body(Body::from(encode(m, b"")))
        .unwrap();
    let resp = app.check_router().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).ok())
}

async fn action(app: &App, policy: Option<&str>) -> Result<Action, StatusCode> {
    match send(app, &meta(policy, SQLI)).await {
        (StatusCode::OK, Some(r)) => Ok(r.action),
        (status, _) => Err(status),
    }
}

async fn metrics(app: &App) -> String {
    let r = app
        .admin_router()
        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn policies_by_name_and_reload() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("reload");
    let _ = std::fs::remove_dir_all(&dir);
    let file = dir.join("waf.yaml");
    write(
        &file,
        "version: 1\ndefaults: {mode: enforce}\npolicies:\n  default: {}\n  watch: {mode: detect-only}\n",
    );

    let (mut reloader, set) = Reloader::start(source(Some(file.clone()))).unwrap();
    let app = app(set);

    // Several policies, chosen by name; none named means the default.
    assert_eq!(action(&app, None).await, Ok(Action::Deny));
    assert_eq!(action(&app, Some("default")).await, Ok(Action::Deny));
    assert_eq!(action(&app, Some("watch")).await, Ok(Action::Detect));
    assert_eq!(
        action(&app, Some("api")).await,
        Err(StatusCode::UNPROCESSABLE_ENTITY)
    );

    let poll = |r: &mut Reloader, force| {
        let app = app.clone();
        r.poll(&app, force)
    };
    assert_eq!(poll(&mut reloader, false), Reload::Unchanged);

    // A new policy, with a rule file next to the configuration.
    write(
        &dir.join("rules/teapot.conf"),
        "SecRule REQUEST_FILENAME \"@streq /teapot\" \"id:1000,phase:1,deny,status:418,log,msg:'teapot'\"\n",
    );
    write(
        &file,
        "version: 1\ndefaults: {mode: enforce}\npolicies:\n  default: {}\n  watch: {mode: detect-only}\n  api: {rules_before_crs: [rules/*.conf]}\n",
    );
    assert_eq!(poll(&mut reloader, false), Reload::Reloaded);
    assert_eq!(action(&app, Some("api")).await, Ok(Action::Deny));
    let (_, r) = send(&app, &meta(Some("api"), "/teapot")).await;
    assert_eq!(r.unwrap().status, 418);

    // Changing only the rule file is a change too.
    write(
        &dir.join("rules/teapot.conf"),
        "SecRule REQUEST_FILENAME \"@streq /teapot\" \"id:1000,phase:1,deny,status:451,log,msg:'teapot'\"\n",
    );
    assert_eq!(poll(&mut reloader, false), Reload::Reloaded);
    let (_, r) = send(&app, &meta(Some("api"), "/teapot")).await;
    assert_eq!(r.unwrap().status, 451);

    // A broken file: the previous policies keep serving, the failure shows,
    // and it is not retried until something changes again.
    write(&dir.join("rules/teapot.conf"), "SecBogusDirective On\n");
    assert!(matches!(poll(&mut reloader, false), Reload::Failed(_)));
    assert_eq!(poll(&mut reloader, false), Reload::Unchanged);
    assert_eq!(action(&app, Some("api")).await, Ok(Action::Deny));
    let m = metrics(&app).await;
    assert!(m.contains("waf_ruleset_reload_failing 1"), "{m}");
    assert!(
        m.contains(r#"waf_ruleset_reloads_total{result="failure"} 1"#),
        "{m}"
    );

    write(&file, "version: 1\npolicies: [oops");
    assert!(matches!(poll(&mut reloader, false), Reload::Failed(_)));
    assert_eq!(action(&app, Some("watch")).await, Ok(Action::Detect));

    // Fixed: back to normal; a policy removed from the file is gone.
    write(
        &file,
        "version: 1\ndefaults: {mode: detect-only}\npolicies:\n  default: {}\n",
    );
    assert_eq!(poll(&mut reloader, false), Reload::Reloaded);
    assert_eq!(action(&app, None).await, Ok(Action::Detect));
    assert_eq!(
        action(&app, Some("watch")).await,
        Err(StatusCode::UNPROCESSABLE_ENTITY)
    );
    let m = metrics(&app).await;
    assert!(m.contains("waf_ruleset_reload_failing 0"), "{m}");
    assert!(
        m.contains(r#"waf_ruleset_reloads_total{result="success"} 3"#),
        "{m}"
    );
    assert!(m.contains(r#"policy="default",mode="detect_only""#), "{m}");
    assert!(!m.contains(r#"waf_ruleset_info{policy="watch""#), "{m}");

    // SIGHUP reloads even when nothing changed.
    assert_eq!(poll(&mut reloader, true), Reload::Reloaded);
}

#[test]
fn startup_fails_on_a_bad_configuration() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("bad-start");
    let file = dir.join("waf.yaml");
    write(
        &file,
        "version: 1\npolicies:\n  default: {paranoia_level: 9}\n",
    );
    let err = Reloader::start(source(Some(file))).err().unwrap();
    assert!(err.contains("paranoia_level 9"), "{err}");
}

#[test]
fn audit_redacts_secrets() {
    let (_, set) = Reloader::start(source(None)).unwrap();
    let policy = set.get(None).unwrap();
    let cfg = AuditConfig {
        matched_data: true,
        query: false,
    };
    let attack = "1%27%20UNION%20SELECT%20password%20FROM%20users--";
    // (variable, value) pairs of every rule's matched data.
    let data = |m: &CheckMeta| -> Vec<(String, String)> {
        let out = policy.check(m, b"").unwrap();
        assert_eq!(out.response.action, Action::Deny, "{}", m.uri);
        let ev = event_json(&cfg, policy, m, &out);
        assert!(ev.get("query").is_none());
        let mut seen = Vec::new();
        for rule in ev["rules"].as_array().unwrap() {
            let vars = rule["variables"].as_array().unwrap();
            let data = rule["data"].as_array().cloned().unwrap_or_default();
            for (v, d) in vars.iter().zip(data) {
                seen.push((
                    v.as_str().unwrap().to_string(),
                    d.as_str().unwrap().to_string(),
                ));
            }
        }
        seen
    };
    let only = |seen: &[(String, String)], prefix: &str| -> Vec<String> {
        seen.iter()
            .filter(|(v, _)| v.starts_with(prefix))
            .map(|(_, d)| d.clone())
            .collect()
    };

    let mut cookie = meta(None, "/");
    cookie.headers.push((
        "Cookie".into(),
        "session=1' UNION SELECT password FROM users--".into(),
    ));
    let seen = data(&cookie);
    let values = only(&seen, "REQUEST_COOKIES");
    assert!(!values.is_empty(), "{seen:?}");
    assert!(values.iter().all(|d| d == REDACTED), "{seen:?}");

    let seen = data(&meta(None, &format!("/login?password={attack}")));
    let values = only(&seen, "ARGS:password");
    assert!(!values.is_empty(), "{seen:?}");
    assert!(values.iter().all(|d| d == REDACTED), "{seen:?}");

    // Not a secret: kept (truncated), for tuning.
    let seen = data(&meta(None, &format!("/search?q={attack}")));
    let values = only(&seen, "ARGS:q");
    assert!(
        values
            .iter()
            .any(|d| d.to_lowercase().contains("union select")),
        "{seen:?}"
    );
}
