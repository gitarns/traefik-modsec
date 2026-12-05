//! Protocol v1 between the Traefik plugin and the WAF service.
//!
//! `POST /v1/check` with `Content-Type: application/x-waf-check-v1`. The body is
//!
//! ```text
//! u32 big-endian N | N bytes of metadata JSON (CheckMeta) | raw request body
//! ```
//!
//! so the request body travels untouched (no base64, no JSON escaping). The
//! service answers 200 with a JSON [`CheckResponse`] whenever the check ran,
//! whatever the verdict. Any other status means the check did not run, and the
//! plugin applies its fail mode.

use serde::{Deserialize, Serialize};

/// Media type of a check request.
pub const CONTENT_TYPE: &str = "application/x-waf-check-v1";
/// Value of [`CheckMeta::v`].
pub const VERSION: u32 = 1;
/// Upper bound on the metadata block; headers past this are a client bug or an attack.
pub const MAX_META_LEN: usize = 1 << 20;

/// What the plugin knows about the request, minus the body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckMeta {
    /// Protocol version, [`VERSION`].
    pub v: u32,
    /// Request id, echoed in the response and the audit log.
    pub id: String,
    /// Policy name; the service's default policy when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    pub client: Peer,
    pub server: Server,
    pub method: String,
    /// Request target as received: path and query, not decoded.
    pub uri: String,
    /// `HTTP/1.1`, `HTTP/2.0`, ...
    pub proto: String,
    /// Header fields in arrival order, repeated names kept: `[[name, value], ...]`.
    pub headers: Vec<(String, String)>,
    pub body: BodyInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peer {
    pub ip: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Server {
    /// Host the client asked for (Host header or :authority).
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BodyInfo {
    /// Content-Length announced by the client, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
    /// Bytes of body that follow the metadata in the frame.
    pub inspected: u64,
    /// The plugin sent only the first `inspected` bytes of a larger body.
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Let the request through.
    Allow,
    /// Block it with [`CheckResponse::status`].
    Deny,
    /// Would have been blocked; the policy is in detection-only mode.
    Detect,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResponse {
    pub action: Action,
    /// Status to answer the client with when `action` is `deny`.
    pub status: u16,
    /// Echo of [`CheckMeta::id`].
    pub tx: String,
    pub score: Score,
    /// Rules that matched and logged, in evaluation order.
    pub rules: Vec<RuleHit>,
    /// Time spent in the engine, microseconds.
    pub us: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Score {
    /// CRS inbound anomaly score at the blocking paranoia level.
    pub inbound: i32,
    /// CRS inbound threshold (`tx.inbound_anomaly_score_threshold`).
    pub threshold: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHit {
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub msg: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("frame shorter than its 4-byte length prefix")]
    Short,
    #[error("metadata length {0} exceeds the {MAX_META_LEN}-byte limit")]
    MetaTooLarge(usize),
    #[error("frame ends inside the metadata block")]
    Truncated,
    #[error("metadata is not valid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported protocol version {0}")]
    Version(u32),
    #[error("metadata says {expected} body bytes, frame carries {actual}")]
    BodyLength { expected: u64, actual: u64 },
}

/// Build a check frame.
pub fn encode(meta: &CheckMeta, body: &[u8]) -> Vec<u8> {
    let json = serde_json::to_vec(meta).expect("CheckMeta always serializes");
    let mut out = Vec::with_capacity(4 + json.len() + body.len());
    out.extend_from_slice(&(json.len() as u32).to_be_bytes());
    out.extend_from_slice(&json);
    out.extend_from_slice(body);
    out
}

/// Split a check frame into its metadata and body, validating both.
pub fn decode(frame: &[u8]) -> Result<(CheckMeta, &[u8]), FrameError> {
    let (len, rest) = frame.split_first_chunk::<4>().ok_or(FrameError::Short)?;
    let len = u32::from_be_bytes(*len) as usize;
    if len > MAX_META_LEN {
        return Err(FrameError::MetaTooLarge(len));
    }
    if rest.len() < len {
        return Err(FrameError::Truncated);
    }
    let (json, body) = rest.split_at(len);
    let meta: CheckMeta = serde_json::from_slice(json)?;
    if meta.v != VERSION {
        return Err(FrameError::Version(meta.v));
    }
    if meta.body.inspected != body.len() as u64 {
        return Err(FrameError::BodyLength {
            expected: meta.body.inspected,
            actual: body.len() as u64,
        });
    }
    Ok((meta, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(body: &[u8]) -> CheckMeta {
        CheckMeta {
            v: VERSION,
            id: "req-1".into(),
            policy: None,
            client: Peer {
                ip: "203.0.113.7".into(),
                port: 51234,
            },
            server: Server {
                host: "api.example".into(),
                port: 443,
                tls: true,
            },
            method: "POST".into(),
            uri: "/v1/chat?x=1".into(),
            proto: "HTTP/2.0".into(),
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Cookie".into(), "a=1".into()),
                ("Cookie".into(), "b=2".into()),
            ],
            body: BodyInfo {
                length: Some(body.len() as u64),
                inspected: body.len() as u64,
                truncated: false,
            },
        }
    }

    #[test]
    fn round_trip_keeps_binary_body_and_repeated_headers() {
        let body = b"\x00\xff{\"a\":1}\r\n";
        let m = meta(body);
        let frame = encode(&m, body);
        let (got, got_body) = decode(&frame).unwrap();
        assert_eq!(got, m);
        assert_eq!(got_body, body);
    }

    #[test]
    fn headers_are_pairs_on_the_wire() {
        let json = serde_json::to_value(meta(b"")).unwrap();
        assert_eq!(json["headers"][1], serde_json::json!(["Cookie", "a=1"]));
        assert!(json.get("policy").is_none());
    }

    #[test]
    fn rejects_bad_frames() {
        assert!(matches!(decode(b"\x00\x00"), Err(FrameError::Short)));
        assert!(matches!(
            decode(b"\xff\xff\xff\xff"),
            Err(FrameError::MetaTooLarge(_))
        ));
        assert!(matches!(
            decode(b"\x00\x00\x00\x10{}"),
            Err(FrameError::Truncated)
        ));
        assert!(matches!(
            decode(b"\x00\x00\x00\x02{]"),
            Err(FrameError::Json(_))
        ));

        let mut m = meta(b"abc");
        let frame = encode(&m, b"ab");
        assert!(matches!(
            decode(&frame),
            Err(FrameError::BodyLength {
                expected: 3,
                actual: 2
            })
        ));

        m.v = 2;
        assert!(matches!(
            decode(&encode(&m, b"abc")),
            Err(FrameError::Version(2))
        ));
    }

    #[test]
    fn response_shape() {
        let r = CheckResponse {
            action: Action::Deny,
            status: 403,
            tx: "req-1".into(),
            score: Score {
                inbound: 10,
                threshold: 5,
            },
            rules: vec![RuleHit {
                id: "942100".into(),
                msg: "SQL Injection Attack Detected via libinjection".into(),
                tags: vec![],
            }],
            us: 812,
        };
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["action"], "deny");
        assert!(v["rules"][0].get("tags").is_none());
        let back: CheckResponse = serde_json::from_value(v).unwrap();
        assert_eq!(back, r);
    }
}
