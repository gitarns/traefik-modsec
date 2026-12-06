//! HTTP layer: `/v1/check` (and `/v1/forwardauth` when enabled) on the
//! check port; `/healthz`, `/readyz` and `/metrics` on the admin port.
//!
//! Status codes of `/v1/check` (anything but 200 makes the plugin apply its
//! fail mode):
//!
//! | status | meaning |
//! |---|---|
//! | 200 | the check ran; the verdict is in the JSON body |
//! | 400 | malformed frame |
//! | 401 | missing or wrong `X-Waf-Token` |
//! | 413 | frame or body larger than the configured limit |
//! | 415 | wrong `Content-Type` |
//! | 422 | unknown policy |
//! | 500 | engine error |
//! | 503 | overloaded: too many checks in flight |

pub mod audit;
pub mod forwardauth;
pub mod reload;

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use axum::Router;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use bytes::Bytes;
use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::{Histogram, exponential_buckets};
use prometheus_client::registry::Registry;
use tokio::sync::Semaphore;
use waf_core::{Mode, Outcome, Policy, PolicySet};
use waf_protocol::{Action, CONTENT_TYPE, CheckMeta, CheckResponse, MAX_META_LEN, decode};

pub use audit::AuditConfig;

/// Header carrying the shared token, when one is configured.
pub const TOKEN_HEADER: &str = "x-waf-token";

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub token: Option<Vec<u8>>,
    /// Checks running at once; beyond this the service answers 503.
    pub max_inflight: usize,
    /// Largest body accepted (frames and ForwardAuth requests); every
    /// policy's body_limit is at most this.
    pub body_limit: u64,
    /// Serve `/v1/forwardauth` for Traefik's ForwardAuth middleware.
    pub forwardauth: bool,
    /// CRS version, for the ruleset metric.
    pub crs_version: String,
    pub audit: AuditConfig,
    /// Test only: append ModSecurity-style `[id "…"] [msg "…"]` lines for every
    /// logged rule of every check, for go-ftw (tests/ftw).
    pub ftw_log: Option<Arc<Mutex<std::fs::File>>>,
    /// Test only: one JSON line per check with the request as received
    /// (method, uri, proto, headers), keyed by `tx`, for go-ftw gap analysis.
    pub ftw_request_log: Option<Arc<Mutex<std::fs::File>>>,
}

#[derive(Clone)]
pub struct App(Arc<Inner>);

struct Inner {
    policies: RwLock<Arc<PolicySet>>,
    cfg: AppConfig,
    inflight: Arc<Semaphore>,
    metrics: Metrics,
    registry: Registry,
    ready: AtomicBool,
}

impl App {
    pub fn new(policies: PolicySet, cfg: AppConfig) -> Self {
        let mut registry = Registry::default();
        let metrics = Metrics::register(&mut registry);
        let app = Self(Arc::new(Inner {
            inflight: Arc::new(Semaphore::new(cfg.max_inflight)),
            policies: RwLock::new(Arc::new(policies)),
            cfg,
            metrics,
            registry,
            ready: AtomicBool::new(false),
        }));
        app.publish_ruleset();
        app
    }

    /// The policies in force. A check keeps the set it started with, even
    /// if a reload swaps it meanwhile.
    pub fn policies(&self) -> Arc<PolicySet> {
        self.0
            .policies
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Replace the policies (after a successful reload).
    pub fn swap(&self, policies: PolicySet) {
        *self.0.policies.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(policies);
        self.publish_ruleset();
    }

    /// Count a reload attempt; `ok: false` means the previous policies stay.
    pub fn record_reload(&self, ok: bool) {
        let m = &self.0.metrics;
        m.reloads
            .get_or_create(&ReloadLabels {
                result: if ok { "success" } else { "failure" },
            })
            .inc();
        m.reload_failing.set(i64::from(!ok));
    }

    fn publish_ruleset(&self) {
        let set = self.policies();
        let family = &self.0.metrics.ruleset;
        family.clear();
        for p in set.iter() {
            family
                .get_or_create(&RulesetLabels {
                    policy: p.name().to_string(),
                    mode: mode_label(p.mode()).to_string(),
                    crs_version: self.0.cfg.crs_version.clone(),
                    rules: p.rule_count().to_string(),
                    default: (p.name() == set.default_name()).to_string(),
                })
                .set(1);
        }
    }

    /// Readiness: set once the listeners are up, cleared at shutdown.
    pub fn set_ready(&self, ready: bool) {
        self.0.ready.store(ready, Ordering::SeqCst);
    }

    /// Router for the check port.
    pub fn check_router(&self) -> Router {
        let limit = 4 + MAX_META_LEN + self.0.cfg.body_limit as usize;
        let mut router = Router::new().route("/v1/check", post(check));
        if self.0.cfg.forwardauth {
            router = router.route("/v1/forwardauth", any(forwardauth::handler));
        }
        router
            .layer(DefaultBodyLimit::max(limit))
            .with_state(self.clone())
    }

    /// Router for the admin port.
    pub fn admin_router(&self) -> Router {
        Router::new()
            .route("/healthz", get(|| async { "ok" }))
            .route("/readyz", get(readyz))
            .route("/metrics", get(metrics))
            .with_state(self.clone())
    }

    fn reject(&self, status: StatusCode, reason: &'static str, detail: String) -> Response {
        self.0
            .metrics
            .errors
            .get_or_create(&ErrorLabels { reason })
            .inc();
        let body = serde_json::json!({ "error": reason, "detail": detail });
        (status, axum::Json(body)).into_response()
    }

    /// Metrics and audit for a finished check. Runs on the blocking pool.
    fn record(&self, p: &Policy, meta: &CheckMeta, out: &Outcome) {
        let m = &self.0.metrics;
        let r = &out.response;
        let policy = p.name().to_string();
        m.checks
            .get_or_create(&CheckLabels {
                policy: policy.clone(),
                action: action_label(r.action),
            })
            .inc();
        m.duration
            .get_or_create(&PolicyLabels {
                policy: policy.clone(),
            })
            .observe(r.us as f64 / 1e6);
        if meta.body.truncated {
            m.truncated
                .get_or_create(&PolicyLabels {
                    policy: policy.clone(),
                })
                .inc();
        }
        for hit in &r.rules {
            m.rule_matches
                .get_or_create(&RuleLabels {
                    policy: policy.clone(),
                    rule_id: hit.id.clone(),
                })
                .inc();
        }
        if r.action != Action::Allow {
            audit::audit(&self.0.cfg.audit, p, meta, out);
        }
        if let Some(log) = &self.0.cfg.ftw_log {
            audit::ftw_log(log, out);
        }
        if let Some(log) = &self.0.cfg.ftw_request_log {
            let rules: Vec<&str> = out.response.rules.iter().map(|r| r.id.as_str()).collect();
            let line = serde_json::json!({
                "tx": meta.id, "method": meta.method, "uri": meta.uri, "proto": meta.proto,
                "headers": meta.headers, "body": meta.body, "rules": rules,
            });
            if let Ok(mut f) = log.lock() {
                let _ = writeln!(f, "{line}");
            }
        }
    }

    /// Policy lookup, body limit, overload control, then the check itself on
    /// the blocking pool. `Err` is the response to send instead of a verdict.
    async fn run_check(
        &self,
        meta: CheckMeta,
        body: Bytes,
    ) -> Result<(CheckResponse, Arc<Policy>), Response> {
        let Some(policy) = self.policies().get(meta.policy.as_deref()).cloned() else {
            return Err(self.reject(
                StatusCode::UNPROCESSABLE_ENTITY,
                "unknown_policy",
                meta.policy.unwrap_or_default(),
            ));
        };
        if meta.body.inspected > policy.body_limit() || body.len() as u64 > policy.body_limit() {
            return Err(self.reject(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                format!("limit {}", policy.body_limit()),
            ));
        }
        let Ok(permit) = self.0.inflight.clone().try_acquire_owned() else {
            self.0.metrics.overload.inc();
            return Err(self.reject(
                StatusCode::SERVICE_UNAVAILABLE,
                "overloaded",
                "too many checks in flight".into(),
            ));
        };
        let worker = self.clone();
        let p = policy.clone();
        // The go-ftw log lists the logdata of allowed requests too.
        let details = if self.0.cfg.ftw_log.is_some() {
            waf_core::Details::Always
        } else {
            waf_core::Details::OnVerdict
        };
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let out = p.check_with(&meta, &body, details)?;
            worker.record(&p, &meta, &out);
            Ok::<_, waf_core::CheckError>(out.response)
        })
        .await;
        match result {
            Ok(Ok(resp)) => Ok((resp, policy)),
            Ok(Err(e)) => {
                Err(self.reject(StatusCode::INTERNAL_SERVER_ERROR, "engine", e.to_string()))
            }
            Err(e) => Err(self.reject(StatusCode::INTERNAL_SERVER_ERROR, "panic", e.to_string())),
        }
    }

    fn token_ok(&self, given: Option<&[u8]>) -> bool {
        match &self.0.cfg.token {
            None => true,
            Some(token) => constant_time_eq(given.unwrap_or(b""), token),
        }
    }
}

async fn check(State(app): State<App>, headers: HeaderMap, frame: Bytes) -> Response {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::trim)
        .unwrap_or("");
    if !ct.eq_ignore_ascii_case(CONTENT_TYPE) {
        return app.reject(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            format!("expected {CONTENT_TYPE}"),
        );
    }
    if !app.token_ok(headers.get(TOKEN_HEADER).map(|v| v.as_bytes())) {
        return app.reject(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "bad or missing token".into(),
        );
    }
    let (meta, body_offset) = match decode(&frame) {
        Ok((meta, body)) => (meta, frame.len() - body.len()),
        Err(e) => return app.reject(StatusCode::BAD_REQUEST, "bad_frame", e.to_string()),
    };
    let body = frame.slice(body_offset..);
    match app.run_check(meta, body).await {
        Ok((resp, _)) => axum::Json(resp).into_response(),
        Err(resp) => resp,
    }
}

async fn readyz(State(app): State<App>) -> Response {
    if !app.0.ready.load(Ordering::SeqCst) {
        return (StatusCode::SERVICE_UNAVAILABLE, "not ready").into_response();
    }
    if app.0.inflight.available_permits() == 0 {
        return (StatusCode::SERVICE_UNAVAILABLE, "saturated").into_response();
    }
    "ready".into_response()
}

async fn metrics(State(app): State<App>) -> Response {
    let mut out = String::new();
    if let Err(e) = prometheus_client::encoding::text::encode(&mut out, &app.0.registry) {
        return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
    }
    (
        [(
            header::CONTENT_TYPE,
            "application/openmetrics-text; version=1.0.0; charset=utf-8",
        )],
        out,
    )
        .into_response()
}

/// A request id when none was given: 32 hex digits, unique, not secret.
pub(crate) fn new_request_id() -> String {
    use std::hash::{BuildHasher, RandomState};
    use std::sync::atomic::AtomicU64;
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let s = RandomState::new();
    format!("{:016x}{:016x}", s.hash_one(n), s.hash_one(nanos))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub(crate) fn action_label(a: Action) -> &'static str {
    match a {
        Action::Allow => "allow",
        Action::Deny => "deny",
        Action::Detect => "detect",
    }
}

pub(crate) fn mode_label(m: Mode) -> &'static str {
    match m {
        Mode::Enforce => "enforce",
        Mode::DetectOnly => "detect_only",
    }
}

// --- metrics -----------------------------------------------------------------

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct CheckLabels {
    policy: String,
    action: &'static str,
}
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct PolicyLabels {
    policy: String,
}
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct RuleLabels {
    policy: String,
    rule_id: String,
}
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ErrorLabels {
    reason: &'static str,
}
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct RulesetLabels {
    policy: String,
    mode: String,
    crs_version: String,
    rules: String,
    default: String,
}
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ReloadLabels {
    result: &'static str,
}

fn duration_histogram() -> Histogram {
    // 50 µs to ~400 ms.
    Histogram::new(exponential_buckets(0.000_05, 2.0, 14))
}

struct Metrics {
    checks: Family<CheckLabels, Counter>,
    rule_matches: Family<RuleLabels, Counter>,
    duration: Family<PolicyLabels, Histogram, fn() -> Histogram>,
    truncated: Family<PolicyLabels, Counter>,
    overload: Counter,
    errors: Family<ErrorLabels, Counter>,
    ruleset: Family<RulesetLabels, Gauge>,
    reloads: Family<ReloadLabels, Counter>,
    reload_failing: Gauge,
}

impl Metrics {
    fn register(r: &mut Registry) -> Self {
        let m = Self {
            checks: Family::default(),
            rule_matches: Family::default(),
            duration: Family::new_with_constructor(duration_histogram),
            truncated: Family::default(),
            overload: Counter::default(),
            errors: Family::default(),
            ruleset: Family::default(),
            reloads: Family::default(),
            reload_failing: Gauge::default(),
        };
        r.register(
            "waf_checks",
            "Checks completed, by verdict",
            m.checks.clone(),
        );
        r.register(
            "waf_rule_matches",
            "Logged rule matches",
            m.rule_matches.clone(),
        );
        r.register(
            "waf_check_duration_seconds",
            "Time in the engine per check",
            m.duration.clone(),
        );
        r.register(
            "waf_body_truncated",
            "Checks on a body prefix only",
            m.truncated.clone(),
        );
        r.register(
            "waf_overload",
            "Checks refused with 503 (too many in flight)",
            m.overload.clone(),
        );
        r.register(
            "waf_check_errors",
            "Checks that did not run, by reason",
            m.errors.clone(),
        );
        r.register("waf_ruleset_info", "Loaded policies", m.ruleset.clone());
        r.register(
            "waf_ruleset_reloads",
            "Reload attempts, by result",
            m.reloads.clone(),
        );
        r.register(
            "waf_ruleset_reload_failing",
            "1 while the rules on disk fail to load (the previous ones still serve)",
            m.reload_failing.clone(),
        );
        m
    }
}
