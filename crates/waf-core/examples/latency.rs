//! Per-check latency through Policy::check (engine time, no HTTP).
//!
//!   cargo run --release -p waf-core --example latency [iterations]

use std::path::PathBuf;
use std::time::Instant;

use waf_core::{Mode, Policy, PolicyConfig};
use waf_protocol::{BodyInfo, CheckMeta, Peer, Server, VERSION};

fn meta(method: &str, uri: &str, ct: Option<&str>, body: &[u8]) -> CheckMeta {
    let mut headers = vec![
        ("Host".to_string(), "api.example".to_string()),
        (
            "User-Agent".to_string(),
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36".to_string(),
        ),
        ("Accept".to_string(), "application/json".to_string()),
        ("Accept-Language".to_string(), "en-GB,en;q=0.9".to_string()),
        (
            "Authorization".to_string(),
            "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig".to_string(),
        ),
        (
            "Cookie".to_string(),
            "session=4f2a9c; theme=dark".to_string(),
        ),
    ];
    if let Some(ct) = ct {
        headers.push(("Content-Type".into(), ct.into()));
        headers.push(("Content-Length".into(), body.len().to_string()));
    }
    CheckMeta {
        v: VERSION,
        id: "bench".into(),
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
        proto: "HTTP/2.0".into(),
        headers,
        body: BodyInfo {
            length: Some(body.len() as u64),
            inspected: body.len() as u64,
            truncated: false,
        },
    }
}

fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(5000);
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let mut cfg = PolicyConfig::new("bench", &root);
    cfg.mode = Mode::Enforce;
    let p = Policy::load(&cfg).unwrap();

    let chat = br#"{"model":"alfred-4","stream":true,"messages":[{"role":"system","content":"You are a helpful assistant."},{"role":"user","content":"Summarise the attached meeting notes in five bullet points and list the action items with owners."}]}"#;
    let json_10k = format!(
        r#"{{"model":"m","messages":[{{"role":"user","content":"{}"}}]}}"#,
        "lorem ipsum dolor sit amet ".repeat(380)
    );
    let json_100k = format!(
        r#"{{"model":"m","messages":[{{"role":"user","content":"{}"}}]}}"#,
        "lorem ipsum dolor sit amet ".repeat(3800)
    );
    let form = b"username=alice&password=correct-horse-battery&remember=on";
    let cases: Vec<(&str, CheckMeta, Vec<u8>)> = vec![
        (
            "GET small",
            meta("GET", "/api/v2/conversations?limit=20&offset=0", None, b""),
            vec![],
        ),
        (
            "POST chat JSON 0.3 KiB",
            meta(
                "POST",
                "/v1/chat/completions",
                Some("application/json"),
                chat,
            ),
            chat.to_vec(),
        ),
        (
            "POST form",
            meta(
                "POST",
                "/login",
                Some("application/x-www-form-urlencoded"),
                form,
            ),
            form.to_vec(),
        ),
        (
            "POST JSON 10 KiB",
            meta(
                "POST",
                "/v1/chat/completions",
                Some("application/json"),
                json_10k.as_bytes(),
            ),
            json_10k.into_bytes(),
        ),
        (
            "POST JSON 100 KiB",
            meta(
                "POST",
                "/v1/chat/completions",
                Some("application/json"),
                json_100k.as_bytes(),
            ),
            json_100k.into_bytes(),
        ),
        (
            "GET SQLi (denied)",
            meta("GET", "/items?id=1%27%20OR%201%3D1--", None, b""),
            vec![],
        ),
    ];

    println!("up to {n} iterations per case (fewer for large bodies), one thread");
    for (name, m, body) in &cases {
        let n = (n * 1024 / body.len().max(1024)).max(50);
        for _ in 0..n.min(200) {
            p.check(m, body).unwrap();
        }
        let mut t: Vec<u128> = (0..n)
            .map(|_| {
                let s = Instant::now();
                std::hint::black_box(p.check(m, body).unwrap());
                s.elapsed().as_nanos()
            })
            .collect();
        t.sort_unstable();
        let pct = |q: f64| t[((t.len() as f64 * q) as usize).min(t.len() - 1)] as f64 / 1000.0;
        println!(
            "  {name:<24} p50 {:>7.1} µs   p99 {:>7.1} µs   max {:>7.1} µs",
            pct(0.5),
            pct(0.99),
            pct(1.0)
        );
    }
}
