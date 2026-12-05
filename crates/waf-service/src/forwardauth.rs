//! `/v1/forwardauth`: the same check, for Traefik's ForwardAuth middleware.
//!
//! Traefik sends the original headers (and, with `forwardBody`, the body) to
//! this endpoint and describes the request in `X-Forwarded-Method`, `-Uri`,
//! `-Host`, `-Proto`, `-Port` and `-For`. The request is rebuilt from those,
//! in the same shape as the plugin sends it (Host first, then canonical
//! header names sorted), and checked with the policy named in `?policy=`.
//!
//! A 2xx lets Traefik forward the request; anything else is returned to the
//! client as is. So unlike the plugin, ForwardAuth cannot fail open: if this
//! service is down, overloaded or failing, requests are refused.
//!
//! The middleware must set `trustForwardHeader: false`, so that Traefik
//! drops client-supplied `X-Forwarded-*` headers before setting its own;
//! otherwise a client could describe a different request than the one sent.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use serde::Deserialize;
use waf_protocol::{Action, BodyInfo, CheckMeta, Peer, Server, VERSION};

use crate::{App, TOKEN_HEADER, new_request_id};

#[derive(Debug, Default, Deserialize)]
pub struct Params {
    pub policy: Option<String>,
    /// ForwardAuth cannot add headers to its request, so the token may be
    /// given in the address instead.
    pub token: Option<String>,
}

/// Request headers that describe the request rather than belong to it, or
/// are set by the hop to this service.
const CONTROL_HEADERS: &[&str] = &[
    "host",
    "x-forwarded-method",
    "x-forwarded-uri",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-forwarded-port",
    "x-forwarded-server",
    "x-real-ip",
    TOKEN_HEADER,
];

pub async fn handler(
    State(app): State<App>,
    Query(params): Query<Params>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let given = headers
        .get(TOKEN_HEADER)
        .map(|v| v.as_bytes())
        .or(params.token.as_deref().map(str::as_bytes));
    if !app.token_ok(given) {
        return app.reject(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "bad or missing token".into(),
        );
    }
    let (mut meta, body) = match rebuild(&headers, body) {
        Ok(v) => v,
        Err(detail) => return app.reject(StatusCode::BAD_REQUEST, "bad_forward", detail),
    };
    meta.policy = params.policy;

    // A body beyond the policy's limit is inspected in part, as the plugin's
    // bodyOverflow: truncate does (Traefik's maxBodySize bounds the rest).
    let mut body = body;
    if let Some(limit) = app
        .policies()
        .get(meta.policy.as_deref())
        .map(|p| p.body_limit() as usize)
        && body.len() > limit
    {
        body = body.slice(..limit);
        meta.body.truncated = true;
    }
    meta.body.inspected = body.len() as u64;

    let id = meta.id.clone();
    match app.run_check(meta, body).await {
        Ok((resp, _)) if resp.action == Action::Deny => {
            let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::FORBIDDEN);
            let body = serde_json::json!({ "error": "request blocked", "id": id });
            (status, axum::Json(body)).into_response()
        }
        Ok((resp, _)) => {
            let mut r = StatusCode::OK.into_response();
            let h = r.headers_mut();
            let action = if resp.action == Action::Detect {
                "detect"
            } else {
                "allow"
            };
            h.insert("x-waf-action", HeaderValue::from_static(action));
            h.insert("x-waf-score", HeaderValue::from(resp.score.inbound));
            r
        }
        // Returned to the client by Traefik: keep the status, drop details.
        Err(resp) => {
            let status = resp.status();
            let body = serde_json::json!({ "error": "waf unavailable", "id": id });
            (status, axum::Json(body)).into_response()
        }
    }
}

/// The original request, from the ForwardAuth request.
pub fn rebuild(headers: &HeaderMap, body: Bytes) -> Result<(CheckMeta, Bytes), String> {
    // Values may carry raw non-ASCII bytes (an unencoded URI, say): keep
    // them, as the plugin does, rather than refusing the request.
    let get = |name: &str| {
        headers
            .get(name)
            .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
    };
    let method = get("x-forwarded-method")
        .filter(|m| !m.is_empty() && m.bytes().all(is_token_byte))
        .ok_or("missing or invalid X-Forwarded-Method")?;
    let uri = get("x-forwarded-uri")
        .filter(|u| !u.is_empty())
        .ok_or("missing X-Forwarded-Uri")?;
    let host = get("x-forwarded-host").unwrap_or_default();
    let proto = get("x-forwarded-proto").unwrap_or_else(|| "http".into());
    let tls = proto.eq_ignore_ascii_case("https") || proto.eq_ignore_ascii_case("wss");
    let port = get("x-forwarded-port")
        .and_then(|p| p.parse().ok())
        .unwrap_or(if tls { 443 } else { 80 });
    // Traefik appends the peer it saw last; anything before came from
    // trusted proxies at best.
    let client_ip = get("x-forwarded-for")
        .and_then(|v| v.rsplit(',').next().map(|ip| ip.trim().to_string()))
        .filter(|ip| !ip.is_empty())
        .unwrap_or_else(|| "0.0.0.0".into());

    let mut names: Vec<(String, &HeaderValue)> = headers
        .iter()
        .filter(|(name, _)| !CONTROL_HEADERS.contains(&name.as_str()))
        .map(|(name, value)| (canonical(name.as_str()), value))
        .collect();
    // Stable: values of one header keep their order.
    names.sort_by(|a, b| a.0.cmp(&b.0));
    let mut list = Vec::with_capacity(names.len() + 1);
    if !host.is_empty() {
        list.push(("Host".to_string(), host.clone()));
    }
    for (name, value) in names {
        list.push((name, String::from_utf8_lossy(value.as_bytes()).into_owned()));
    }

    let id = get("x-request-id")
        .filter(|v| !v.is_empty() && v.len() <= 128)
        .unwrap_or_else(new_request_id);
    let length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok());

    let meta = CheckMeta {
        v: VERSION,
        id,
        policy: None,
        client: Peer {
            ip: client_ip,
            port: 0,
        },
        server: Server {
            // With its port, as the plugin sends req.Host.
            host,
            port,
            tls,
        },
        method,
        uri,
        // ForwardAuth always calls over HTTP/1.1; the client's version is lost.
        proto: "HTTP/1.1".into(),
        headers: list,
        body: BodyInfo {
            length,
            inspected: body.len() as u64,
            truncated: false,
        },
    };
    Ok((meta, body))
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Go's `textproto.CanonicalMIMEHeaderKey`, which the plugin's names went
/// through: `x-api-key` -> `X-Api-Key`; names with other bytes unchanged.
pub fn canonical(name: &str) -> String {
    if !name.bytes().all(is_token_byte) {
        return name.to_string();
    }
    let mut upper = true;
    name.chars()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_names() {
        assert_eq!(canonical("x-api-key"), "X-Api-Key");
        assert_eq!(canonical("CONTENT-TYPE"), "Content-Type");
        assert_eq!(canonical("weird name"), "weird name");
    }

    #[test]
    fn rebuilds_the_request() {
        let mut h = HeaderMap::new();
        for (k, v) in [
            ("host", "waf:8080"),
            ("x-forwarded-method", "POST"),
            ("x-forwarded-uri", "/v1/chat?x=1"),
            ("x-forwarded-host", "api.example:8443"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-port", "8443"),
            ("x-forwarded-for", "198.51.100.1, 203.0.113.9"),
            ("x-real-ip", "203.0.113.9"),
            ("user-agent", "curl/8"),
            ("accept", "a"),
            ("accept", "b"),
            ("content-length", "2"),
            ("x-request-id", "abc"),
        ] {
            h.append(
                axum::http::HeaderName::from_static(k),
                HeaderValue::from_static(v),
            );
        }
        let (m, body) = rebuild(&h, Bytes::from_static(b"{}")).unwrap();
        assert_eq!(
            (m.method.as_str(), m.uri.as_str()),
            ("POST", "/v1/chat?x=1")
        );
        assert_eq!(m.client.ip, "203.0.113.9");
        assert_eq!(
            (m.server.host.as_str(), m.server.port, m.server.tls),
            ("api.example:8443", 8443, true)
        );
        assert_eq!(m.id, "abc");
        assert_eq!(m.body.length, Some(2));
        assert_eq!(&body[..], b"{}");
        let names: Vec<(&str, &str)> = m
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            names,
            vec![
                ("Host", "api.example:8443"),
                ("Accept", "a"),
                ("Accept", "b"),
                ("Content-Length", "2"),
                ("User-Agent", "curl/8"),
                ("X-Request-Id", "abc"),
            ]
        );
    }

    #[test]
    fn keeps_non_ascii_bytes() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-method", HeaderValue::from_static("GET"));
        h.insert(
            "x-forwarded-uri",
            HeaderValue::from_bytes("/get?ssrf=http://169。254。169。254/".as_bytes()).unwrap(),
        );
        let (m, _) = rebuild(&h, Bytes::new()).unwrap();
        assert_eq!(m.uri, "/get?ssrf=http://169。254。169。254/");
    }

    #[test]
    fn requires_the_request_line() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-uri", HeaderValue::from_static("/"));
        assert!(rebuild(&h, Bytes::new()).is_err());
        h.insert("x-forwarded-method", HeaderValue::from_static("G T"));
        assert!(rebuild(&h, Bytes::new()).is_err());
        h.insert("x-forwarded-method", HeaderValue::from_static("GET"));
        let (m, _) = rebuild(&h, Bytes::new()).unwrap();
        assert!(m.headers.is_empty(), "no Host without X-Forwarded-Host");
        assert!(!m.id.is_empty());
    }
}
