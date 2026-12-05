//! /v1/forwardauth as Traefik's ForwardAuth middleware calls it.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;
use waf_core::{Mode, Policy, PolicyConfig, PolicySet};
use waf_service::{App, AppConfig, AuditConfig};

fn policies() -> PolicySet {
    static P: OnceLock<(Arc<Policy>, Arc<Policy>)> = OnceLock::new();
    let (enforce, watch) = P.get_or_init(|| {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules");
        let load = |name: &str, mode| {
            let mut cfg = PolicyConfig::new(name, &root);
            cfg.mode = mode;
            cfg.body_limit = 64;
            Arc::new(Policy::load(&cfg).expect("CRS loads"))
        };
        (
            load("default", Mode::Enforce),
            load("watch", Mode::DetectOnly),
        )
    });
    let mut set = PolicySet::single(enforce.clone());
    set = set.with(watch.clone());
    set
}

fn app(token: Option<&str>, forwardauth: bool) -> App {
    let app = App::new(
        policies(),
        AppConfig {
            token: token.map(|t| t.as_bytes().to_vec()),
            max_inflight: 8,
            body_limit: 1024,
            forwardauth,
            crs_version: "4.31.0".into(),
            audit: AuditConfig::default(),
            ftw_log: None,
            ftw_request_log: None,
        },
    );
    app.set_ready(true);
    app
}

/// What Traefik sends for `method uri` with forwardBody and trustForwardHeader: false.
fn forward(path: &str, method: &str, uri: &str, body: &[u8]) -> Request<Body> {
    let mut b = Request::get(path)
        .header("host", "waf:8080")
        .header("x-forwarded-method", method)
        .header("x-forwarded-uri", uri)
        .header("x-forwarded-host", "api.example")
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-port", "443")
        .header("x-forwarded-for", "203.0.113.7")
        .header("user-agent", "Mozilla/5.0")
        .header("accept", "*/*");
    if !body.is_empty() {
        b = b
            .header("content-type", "application/x-www-form-urlencoded")
            .header("content-length", body.len().to_string());
    }
    b.body(Body::from(body.to_vec())).unwrap()
}

async fn send(app: &App, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, String) {
    let resp = app.check_router().oneshot(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    (
        parts.status,
        parts.headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

const SQLI_Q: &str = "/items?id=1%27%20UNION%20SELECT%20password%20FROM%20users--";

#[tokio::test]
async fn allow_detect_deny() {
    let app = app(None, true);
    let (s, h, _) = send(&app, forward("/v1/forwardauth", "GET", "/v1/models", b"")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["x-waf-action"], "allow");

    let (s, h, body) = send(&app, forward("/v1/forwardauth", "GET", SQLI_Q, b"")).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(h.get("x-waf-action").is_none());
    assert!(body.contains("request blocked"), "{body}");
    assert!(
        !body.contains("942100"),
        "no rule details for the client: {body}"
    );

    let (s, h, _) = send(
        &app,
        forward("/v1/forwardauth?policy=watch", "GET", SQLI_Q, b""),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["x-waf-action"], "detect");
    assert!(h["x-waf-score"].to_str().unwrap().parse::<i32>().unwrap() >= 5);
}

#[tokio::test]
async fn body_is_inspected_and_truncated_at_the_policy_limit() {
    let app = app(None, true);
    let attack = b"q=1%27%20UNION%20SELECT%20password%20FROM%20users--";
    let (s, _, _) = send(&app, forward("/v1/forwardauth", "POST", "/form", attack)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Past the 64-byte limit, only the prefix is inspected.
    let mut late = b"a=".to_vec();
    late.extend(std::iter::repeat_n(b'x', 80));
    late.extend(b"&".iter().chain(attack));
    let (s, _, _) = send(&app, forward("/v1/forwardauth", "POST", "/form", &late)).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn errors() {
    let app = app(Some("s3cret"), true);
    let ok = |path: &str| forward(path, "GET", "/", b"");

    let (s, _, _) = send(&app, ok("/v1/forwardauth")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = send(&app, ok("/v1/forwardauth?token=nope")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = send(&app, ok("/v1/forwardauth?token=s3cret")).await;
    assert_eq!(s, StatusCode::OK);
    let mut by_header = ok("/v1/forwardauth");
    by_header
        .headers_mut()
        .insert("x-waf-token", "s3cret".parse().unwrap());
    let (s, _, _) = send(&app, by_header).await;
    assert_eq!(s, StatusCode::OK);

    // Unknown policy: the status stays, the details do not reach the client.
    let (s, _, body) = send(&app, ok("/v1/forwardauth?token=s3cret&policy=api")).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!body.contains("api"), "{body}");

    // Not called by ForwardAuth.
    let bare = Request::get("/v1/forwardauth?token=s3cret")
        .body(Body::empty())
        .unwrap();
    let (s, _, _) = send(&app, bare).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Disabled unless asked for.
    let (s, _, _) = send(
        &self::app(None, false),
        forward("/v1/forwardauth", "GET", "/", b""),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}
