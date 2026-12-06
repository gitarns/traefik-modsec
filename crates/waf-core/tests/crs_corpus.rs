//! Mapping conformance: the CRS regression corpus through our wire format.
//!
//! The corpus (rules/crs-tests, from `scripts/fetch-crs.sh --with-tests`)
//! pairs ~5,000 requests with the rule IDs that must or must not match. Each
//! stage runs twice:
//!
//! - **engine**: straight into zentinel-modsec, as the engine's own harness
//!   does (tests/crs_conformance.rs upstream). This is the baseline.
//! - **wire**: turned into what the Traefik plugin will send (Go's view of the
//!   request, see [`plugin_view`]), encoded as a protocol-v1 frame, decoded,
//!   and checked by [`Policy::check`] with our base rules loaded.
//!
//! A stage that passes on the engine path and fails on the wire path is a
//! mapping bug or a documented gap. The test fails when that number moves.
//!
//! Same caveat as upstream: detection-only at paranoia level 4 measures
//! whether rules *match*, not whether the WAF *decides*; tests/crs.rs covers
//! decisions.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use waf_core::{Mode, Policy, PolicyConfig};
use waf_protocol::{BodyInfo, CheckMeta, Peer, Server, VERSION, decode, encode};
use zentinel_modsec::ModSecurity;

/// Stages passing on the engine path. Exact: a change in either direction is
/// an engine or corpus change and must be acknowledged here.
const ENGINE_PASSING: u32 = 5120;
/// Stages passing on the engine path but failing through the wire. Each one is
/// explained in docs/conformance.md; raise this only with an explanation.
const WIRE_GAPS: u32 = 0;

// --- corpus schema (fields used here) --------------------------------------

#[derive(Deserialize)]
struct TestFile {
    tests: Vec<Test>,
}
#[derive(Deserialize)]
struct Test {
    #[serde(default)]
    test_id: Option<serde_yaml::Value>,
    #[serde(default)]
    stages: Vec<Stage>,
}
#[derive(Deserialize)]
struct Stage {
    input: Input,
    #[serde(default)]
    output: Output,
}
#[derive(Deserialize, Default, Clone)]
struct Input {
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    uri: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, serde_yaml::Value>,
    #[serde(default)]
    data: Option<serde_yaml::Value>,
    #[serde(default)]
    encoded_request: Option<String>,
    #[serde(default)]
    autocomplete_headers: Option<bool>,
}
#[derive(Deserialize, Default)]
struct Output {
    #[serde(default)]
    log: Option<Log>,
}
#[derive(Deserialize, Default)]
struct Log {
    #[serde(default)]
    expect_ids: Vec<serde_yaml::Value>,
    #[serde(default)]
    no_expect_ids: Vec<serde_yaml::Value>,
}

fn scalar(v: &serde_yaml::Value) -> String {
    match v {
        serde_yaml::Value::String(s) => s.clone(),
        serde_yaml::Value::Number(n) => n.to_string(),
        serde_yaml::Value::Bool(b) => b.to_string(),
        serde_yaml::Value::Sequence(items) => items.iter().map(scalar).collect(),
        _ => String::new(),
    }
}

struct Case {
    name: String,
    input: Input,
    expect: Vec<String>,
    no_expect: Vec<String>,
}

fn load_corpus(root: &Path) -> (Vec<Case>, u32) {
    let mut cases = Vec::new();
    let mut skipped = 0;
    let mut files: Vec<PathBuf> = walkdir::WalkDir::new(root)
        .into_iter()
        .flatten()
        .map(|e| e.into_path())
        .filter(|p| p.extension().is_some_and(|e| e == "yaml"))
        .collect();
    files.sort();
    for path in files {
        let text = std::fs::read_to_string(&path).unwrap();
        let Ok(file) = serde_yaml::from_str::<TestFile>(&text) else {
            continue;
        };
        let fname = path.file_stem().unwrap().to_string_lossy().to_string();
        for (ti, test) in file.tests.iter().enumerate() {
            let tid = test
                .test_id
                .as_ref()
                .map(scalar)
                .unwrap_or_else(|| ti.to_string());
            for (si, stage) in test.stages.iter().enumerate() {
                let Some(log) = &stage.output.log else {
                    skipped += 1;
                    continue;
                };
                if stage.input.encoded_request.is_some()
                    || (log.expect_ids.is_empty() && log.no_expect_ids.is_empty())
                {
                    skipped += 1;
                    continue;
                }
                cases.push(Case {
                    name: format!("{fname}-{tid}/{si}"),
                    input: stage.input.clone(),
                    expect: log.expect_ids.iter().map(scalar).collect(),
                    no_expect: log.no_expect_ids.iter().map(scalar).collect(),
                });
            }
        }
    }
    (cases, skipped)
}

/// The request as go-ftw puts it on the wire: the stage's headers, plus what
/// go-ftw's autocompletion adds (ftwhttp `AddStandardHeaders`): `Connection:
/// close`, and `Content-Length` for a body or a body method. go-ftw adds no
/// Host, User-Agent or Accept.
fn wire_request(input: &Input) -> (String, String, String, Vec<(String, String)>, Vec<u8>) {
    let method = input.method.clone().unwrap_or_else(|| "GET".into());
    let uri = input.uri.clone().unwrap_or_else(|| "/".into());
    let version = input.version.clone().unwrap_or_else(|| "HTTP/1.1".into());
    let mut headers: Vec<(String, String)> = input
        .headers
        .iter()
        .map(|(k, v)| (k.clone(), scalar(v)))
        .collect();
    let body = input
        .data
        .as_ref()
        .map(scalar)
        .unwrap_or_default()
        .into_bytes();
    if input.autocomplete_headers.unwrap_or(true) {
        let has =
            |hs: &[(String, String)], n: &str| hs.iter().any(|(k, _)| k.eq_ignore_ascii_case(n));
        if !has(&headers, "Connection") {
            headers.push(("Connection".into(), "close".into()));
        }
        // go-ftw's regex is `^POST|PUT|PATCH|DELETE$`, precedence quirks included.
        let body_method = method.starts_with("POST")
            || method.contains("PUT")
            || method.contains("PATCH")
            || method.ends_with("DELETE");
        if !has(&headers, "Content-Length") && (!body.is_empty() || body_method) {
            headers.push(("Content-Length".into(), body.len().to_string()));
        }
    }
    (method, uri, version, headers, body)
}

// --- engine path (baseline) ------------------------------------------------

fn engine_matches(m: &ModSecurity, input: &Input) -> Vec<String> {
    let (method, uri, version, headers, body) = wire_request(input);
    let mut tx = m.new_transaction();
    if tx.process_uri(&uri, &method, &version).is_err() {
        return vec![];
    }
    for (k, v) in &headers {
        let _ = tx.add_request_header(k, v);
    }
    if tx.process_request_headers().is_err() {
        return tx.matched_rules().to_vec();
    }
    if !body.is_empty() {
        let _ = tx.append_request_body(&body);
    }
    let _ = tx.process_request_body();
    tx.matched_rules().to_vec()
}

// --- wire path --------------------------------------------------------------

/// Go's `textproto.CanonicalMIMEHeaderKey`: names made only of token bytes
/// become `Title-Case`; anything else is left as is.
fn go_canonical_key(k: &str) -> String {
    let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    if k.is_empty() || !k.bytes().all(token) {
        return k.to_string();
    }
    let mut upper = true;
    k.chars()
        .map(|c| {
            let out = if upper {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            };
            upper = c == '-';
            out
        })
        .collect()
}

/// What the plugin sends for a request, given how Go's net/http hands it over:
///
/// - Host is moved out of the header map into `req.Host`; the plugin sends it
///   first, as `Host`.
/// - Header names are canonicalised and grouped, values keep their order; the
///   plugin sends names sorted (Go map order is random).
/// - Method, request target (`req.RequestURI`, undecoded) and protocol as received.
///
/// Returns None when Go's server would reject the request with a 400 before
/// any middleware runs (a header name that is not a token, a missing or
/// repeated Host, a Transfer-Encoding other than one "chunked").
fn plugin_view(input: &Input) -> Option<(CheckMeta, Vec<u8>)> {
    let (method, uri, version, headers, body) = wire_request(input);
    let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    if headers
        .iter()
        .any(|(k, _)| k.is_empty() || !k.bytes().all(token))
    {
        return None;
    }
    // Go's handling of Transfer-Encoding (net/http transfer.go): ignored and
    // removed for HTTP/1.0; for HTTP/1.1 exactly one header, "chunked", else
    // 400/501; with chunked, Content-Length is dropped. The plugin sends
    // Transfer-Encoding back from req.TransferEncoding.
    let mut headers = headers;
    let te: Vec<String> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Transfer-Encoding"))
        .map(|(_, v)| v.clone())
        .collect();
    if !te.is_empty() {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case("Transfer-Encoding"));
        if version == "HTTP/1.1" {
            if te.len() != 1 || !te[0].trim().eq_ignore_ascii_case("chunked") {
                return None;
            }
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case("Content-Length"));
            headers.push(("Transfer-Encoding".into(), "chunked".into()));
        }
    }
    // Go answers 400 to an HTTP/1.1 request without exactly one Host header.
    let hosts = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Host"))
        .count();
    if hosts > 1 || (hosts == 0 && version == "HTTP/1.1") {
        return None;
    }
    let mut host = String::new();
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in headers {
        let k = go_canonical_key(&k);
        if k == "Host" {
            if host.is_empty() {
                host = v;
            }
            continue;
        }
        grouped.entry(k).or_default().push(v);
    }
    // An absent Host (HTTP/1.0) stays absent: an empty one is a different request to CRS.
    let mut out = Vec::new();
    if !host.is_empty() {
        out.push(("Host".to_string(), host.clone()));
    }
    for (k, vs) in grouped {
        for v in vs {
            out.push((k.clone(), v));
        }
    }
    let meta = CheckMeta {
        v: VERSION,
        id: "corpus".into(),
        policy: None,
        client: Peer {
            ip: "127.0.0.1".into(),
            port: 40000,
        },
        server: Server {
            host,
            port: 80,
            tls: false,
        },
        method,
        uri,
        proto: version,
        headers: out,
        body: BodyInfo {
            length: Some(body.len() as u64),
            inspected: body.len() as u64,
            truncated: false,
        },
    };
    Some((meta, body))
}

/// Matched rule IDs through the wire path, and the logged subset (what the
/// response's `rules` carries, and roughly what go-ftw would read).
fn wire_matches(p: &Policy, input: &Input) -> Option<(Vec<String>, Vec<String>)> {
    wire_matches_with(p, input, |_| {})
}

fn wire_matches_with(
    p: &Policy,
    input: &Input,
    tamper: impl Fn(&mut CheckMeta),
) -> Option<(Vec<String>, Vec<String>)> {
    let (mut meta, body) = plugin_view(input)?;
    tamper(&mut meta);
    let frame = encode(&meta, &body);
    let (meta, body) = decode(&frame).expect("own frame decodes");
    let out = p.check_with(&meta, body, waf_core::Details::Always).ok()?;
    let logged = out.response.rules.iter().map(|r| r.id.clone()).collect();
    Some((out.matched_rules, logged))
}

fn passes(c: &Case, got: &[String]) -> bool {
    c.expect.iter().all(|id| got.contains(id)) && !c.no_expect.iter().any(|id| got.contains(id))
}

fn diff(c: &Case, got: &[String]) -> String {
    let missing: Vec<_> = c.expect.iter().filter(|id| !got.contains(id)).collect();
    let extra: Vec<_> = c.no_expect.iter().filter(|id| got.contains(id)).collect();
    format!("missing {missing:?} unexpected {extra:?}")
}

#[test]
fn crs_corpus_through_the_wire() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let corpus = root.join("crs-tests/tests");
    assert!(
        corpus.is_dir(),
        "CRS regression corpus not found at {}: run scripts/fetch-crs.sh --with-tests",
        corpus.display()
    );
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ftw-setup.conf");

    let crs = std::fs::canonicalize(root.join("crs")).unwrap();
    let engine = ModSecurity::from_string(&format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\nInclude \"{c}/crs-setup.conf\"\nInclude \"{f}\"\nInclude \"{c}/rules/*.conf\"\n",
        c = crs.display(),
        f = fixture.display()
    ))
    .expect("engine path loads");

    let mut cfg = PolicyConfig::new("corpus", &root);
    cfg.mode = Mode::Enforce; // the fixture switches to DetectionOnly itself
    cfg.before_crs = vec![fixture];
    cfg.body_limit = 13_107_200; // ModSecurity's default, as on the engine path
    let policy = Policy::load(&cfg).expect("wire path loads");

    let (cases, skipped) = load_corpus(&corpus);
    let (mut engine_pass, mut wire_pass, mut logged_pass, mut rejected) = (0u32, 0u32, 0u32, 0u32);
    let mut gaps = Vec::new();
    let mut gains = Vec::new();
    // Per test (go-ftw's unit: "<rule>-<test_id>"), for tests/ftw/compare.sh.
    let mut report: BTreeMap<String, (bool, bool)> = BTreeMap::new();
    for c in &cases {
        let e = passes(c, &engine_matches(&engine, &c.input));
        engine_pass += e as u32;
        let test = c.name.split('/').next().unwrap_or(&c.name).to_string();
        let entry = report.entry(test).or_insert((true, true));
        entry.0 &= e;
        match wire_matches(&policy, &c.input) {
            None => {
                rejected += 1;
                entry.1 = false;
                if e {
                    gaps.push(format!("{}: rejected by Go before the plugin", c.name));
                }
            }
            Some((matched, logged)) => {
                let w = passes(c, &matched);
                entry.1 &= w;
                wire_pass += w as u32;
                logged_pass += passes(c, &logged) as u32;
                if e && !w {
                    gaps.push(format!("{}: {}", c.name, diff(c, &matched)));
                }
                if w && !e {
                    gains.push(c.name.clone());
                }
            }
        }
    }

    let total = cases.len();
    println!("\nCRS corpus: {total} stages, {skipped} skipped");
    println!("  engine path: {engine_pass} passing");
    println!("  wire path:   {wire_pass} passing ({rejected} rejected by Go's parser)");
    println!("  wire, logged rules only: {logged_pass} passing");
    println!("  engine pass / wire fail: {}", gaps.len());
    for g in &gaps {
        println!("    {g}");
    }
    println!("  wire pass / engine fail: {}", gains.len());
    for g in gains.iter().take(20) {
        println!("    {g}");
    }

    if let Some(path) = std::env::var_os("WAF_CORPUS_REPORT") {
        let mut out = String::from("{\n");
        for (i, (test, (e, w))) in report.iter().enumerate() {
            let sep = if i + 1 == report.len() { "" } else { "," };
            out.push_str(&format!(
                "  \"{test}\": {{\"engine\": {e}, \"wire\": {w}}}{sep}\n"
            ));
        }
        out.push_str("}\n");
        std::fs::write(&path, out).expect("write WAF_CORPUS_REPORT");
        println!(
            "  per-test report written to {}",
            std::path::Path::new(&path).display()
        );
    }

    // Control: a mapping that loses the headers must show up as gaps, or the
    // comparison above proves nothing.
    let broken = cases
        .iter()
        .filter(|c| passes(c, &engine_matches(&engine, &c.input)))
        .filter(|c| {
            wire_matches_with(&policy, &c.input, |m| {
                m.headers.retain(|(k, _)| k == "Host")
            })
            .is_some_and(|(matched, _)| !passes(c, &matched))
        })
        .count();
    println!("  control (headers dropped): {broken} gaps");
    assert!(broken > 100, "the harness does not detect a broken mapping");

    assert_eq!(
        engine_pass, ENGINE_PASSING,
        "engine-path count changed: update ENGINE_PASSING with the reason"
    );
    assert_eq!(
        gaps.len() as u32,
        WIRE_GAPS,
        "wire gaps changed: explain each in docs/conformance.md"
    );
}
