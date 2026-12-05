//! /v1/check and admin endpoints, in process.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;
use waf_core::{Mode, Policy, PolicyConfig, PolicySet};
use waf_protocol::{
    Action, BodyInfo, CONTENT_TYPE, CheckMeta, CheckResponse, Peer, Server, VERSION, encode,
};
use waf_service::{App, AppConfig, AuditConfig};

fn policy() -> Arc<Policy> {
    static P: OnceLock<Arc<Policy>> = OnceLock::new();
    P.get_or_init(|| {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules");
        let mut cfg = PolicyConfig::new("default", &root);
        cfg.mode = Mode::Enforce;
        cfg.body_limit = 1024;
        Arc::new(Policy::load(&cfg).expect("CRS loads"))
    })
    .clone()
}

fn app_with(token: Option<&str>, max_inflight: usize) -> App {
    let app = App::new(
        PolicySet::single(policy()),
        AppConfig {
            token: token.map(|t| t.as_bytes().to_vec()),
            max_inflight,
            body_limit: 1024,
            forwardauth: true,
            crs_version: "4.31.0".into(),
            audit: AuditConfig::default(),
            ftw_log: None,
            ftw_request_log: None,
        },
    );
    app.set_ready(true);
    app
}

fn app() -> App {
    app_with(None, 8)
}

fn meta(uri: &str, body: &[u8]) -> CheckMeta {
    CheckMeta {
        v: VERSION,
        id: "req-42".into(),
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
            inspected: body.len() as u64,
            truncated: false,
        },
    }
}

fn check_req(frame: Vec<u8>) -> Request<Body> {
    Request::post("/v1/check")
        .header("content-type", CONTENT_TYPE)
        .body(Body::from(frame))
        .unwrap()
}

async fn send(app: &App, req: Request<Body>) -> (StatusCode, Vec<u8>) {
    let resp = app.check_router().oneshot(req).await.unwrap();
    let status = resp.status();
    (
        status,
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
}

async fn verdict(app: &App, m: &CheckMeta, body: &[u8]) -> CheckResponse {
    let (status, bytes) = send(app, check_req(encode(m, body))).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn allows_and_denies() {
    let app = app();
    let ok = verdict(&app, &meta("/v1/models", b""), b"").await;
    assert_eq!(ok.action, Action::Allow);
    assert_eq!(ok.tx, "req-42");

    let bad = verdict(&app, &meta("/items?id=1%27%20OR%201%3D1--", b""), b"").await;
    assert_eq!(bad.action, Action::Deny);
    assert_eq!(bad.status, 403);
    assert!(bad.rules.iter().any(|r| r.id == "942100"));
}

#[tokio::test]
async fn rejects_what_is_not_a_check() {
    let app = app();
    let frame = encode(&meta("/", b""), b"");

    let wrong_ct = Request::post("/v1/check")
        .header("content-type", "application/json")
        .body(Body::from(frame.clone()))
        .unwrap();
    assert_eq!(
        send(&app, wrong_ct).await.0,
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );

    assert_eq!(
        send(&app, check_req(b"\x00\x00\x00\x09nope".to_vec()))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    let mut m = meta("/", b"");
    m.policy = Some("other".into());
    assert_eq!(
        send(&app, check_req(encode(&m, b""))).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    let big = vec![b'a'; 2048];
    assert_eq!(
        send(&app, check_req(encode(&meta("/", &big), &big)))
            .await
            .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

#[tokio::test]
async fn token() {
    let app = app_with(Some("s3cret"), 8);
    let frame = encode(&meta("/", b""), b"");
    assert_eq!(
        send(&app, check_req(frame.clone())).await.0,
        StatusCode::UNAUTHORIZED
    );

    let mut wrong = check_req(frame.clone());
    wrong
        .headers_mut()
        .insert("x-waf-token", "nope".parse().unwrap());
    assert_eq!(send(&app, wrong).await.0, StatusCode::UNAUTHORIZED);

    let mut right = check_req(frame);
    right
        .headers_mut()
        .insert("x-waf-token", "s3cret".parse().unwrap());
    assert_eq!(send(&app, right).await.0, StatusCode::OK);
}

#[tokio::test]
async fn overload_is_503_and_not_ready() {
    let app = app_with(None, 0);
    assert_eq!(
        send(&app, check_req(encode(&meta("/", b""), b""))).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let ready = app
        .admin_router()
        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ready.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn admin_endpoints() {
    let app = app();
    verdict(&app, &meta("/items?id=1%27%20OR%201%3D1--", b""), b"").await;
    let _ = send(&app, check_req(b"\x00".to_vec())).await;

    let get = |path: &str| Request::get(path).body(Body::empty()).unwrap();
    let r = app.admin_router().oneshot(get("/healthz")).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let r = app.admin_router().oneshot(get("/readyz")).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    app.set_ready(false);
    let r = app.admin_router().oneshot(get("/readyz")).await.unwrap();
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);

    let r = app.admin_router().oneshot(get("/metrics")).await.unwrap();
    let text =
        String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    for needle in [
        r#"waf_checks_total{policy="default",action="deny"} 1"#,
        r#"waf_rule_matches_total{policy="default",rule_id="942100"} 1"#,
        r#"waf_check_errors_total{reason="bad_frame"} 1"#,
        r#"waf_ruleset_info{policy="default",mode="enforce",crs_version="4.31.0""#,
        r#"default="true"} 1"#,
        "waf_check_duration_seconds_bucket",
    ] {
        assert!(text.contains(needle), "missing {needle} in:\n{text}");
    }
}
