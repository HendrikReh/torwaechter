use clap::{Args, ValueEnum};
use hyper::{HeaderMap, Uri};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{borrow::Cow, io::Read};

pub const DEFAULT_MAX_BODY_KB: u64 = 2048;

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub enum Profile {
    Metadata,
    Audit,
    Developer,
    Custom,
}

#[derive(Args, Clone, Debug)]
pub struct Policy {
    #[arg(long, value_enum, default_value = "audit")]
    pub profile: Profile,
    /// Enable redaction of sensitive headers, credentials, tokens, and audit value withholding.
    /// Off by default so local encrypted captures retain full unredacted traffic.
    #[arg(long, default_value_t = false)]
    pub redaction: bool,
    /// Extra header, query or JSON field names to withhold (automatically enables redaction).
    #[arg(long, value_delimiter = ',')]
    pub redact: Vec<String>,
    /// Fields to retain in custom mode. When redaction is enabled, credential exclusions always win.
    #[arg(long, value_delimiter = ',')]
    pub include: Vec<String>,
    /// Maximum inspected (and decompressed) request/response body size in KiB (default 2048 KiB = 2 MiB).
    #[arg(long, default_value_t = DEFAULT_MAX_BODY_KB, value_parser = clap::value_parser!(u64).range(64..=16384))]
    pub max_body_kb: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            profile: Profile::Audit,
            redaction: false,
            redact: vec![],
            include: vec![],
            max_body_kb: DEFAULT_MAX_BODY_KB,
        }
    }
}

#[derive(Default, Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ClientInfo {
    pub app: String,
    pub process: String,
    pub pid: u32,
}

#[derive(Default, Serialize, Deserialize, Debug, Clone)]
pub struct Exchange {
    pub session: String,
    pub time: i64,
    pub method: String,
    pub host: String,
    pub path: String,
    #[serde(default)]
    pub scheme: String,
    pub query: Vec<(String, String)>,
    pub protocol: String,
    pub status: u16,
    pub coverage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<ClientInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_failure: Option<crate::tls::Failure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_progress: Option<crate::tls::Progress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_failure: Option<crate::tunnel::Failure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interrupted_at: Option<crate::tunnel::Setup>,
    pub duration_ms: u64,
    pub request: Side,
    pub response: Side,
}
#[derive(Default, Serialize, Deserialize, Debug, Clone)]
pub struct Side {
    pub headers: Vec<(String, String)>,
    pub bytes: u64,
    pub body: Option<Value>,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entropy_bits: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opaque_blob_bytes: Option<u64>,
}
const MASK: &str = "[redacted]";
fn normalized(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase()
}
fn is_token_counter(k: &str) -> bool {
    matches!(
        normalized(k).as_str(),
        "maxtokens"
            | "inputtokens"
            | "outputtokens"
            | "cachereadinputtokens"
            | "cachecreationinputtokens"
            | "prompttokens"
            | "completiontokens"
            | "totaltokens"
            | "thinkingtokens"
            | "budgettokens"
    )
}
fn sensitive(k: &str) -> bool {
    let n = normalized(k);
    [
        "auth",
        "cookie",
        "password",
        "passwd",
        "token",
        "apikey",
        "privatekey",
        "credential",
        "secret",
        "session",
        "signature",
        "csrf",
        "xsrf",
        "bearer",
        "passphrase",
        "jwt",
        "refreshkey",
    ]
    .iter()
    .any(|s| n.contains(s))
        || matches!(
            n.as_str(),
            "key"
                | "pwd"
                | "code"
                | "s"
                | "u"
                | "rf"
                | "sig"
                | "referer"
                | "location"
                | "url"
                | "redirecturi"
        )
}
impl Policy {
    pub fn redaction_enabled(&self) -> bool {
        self.redaction || !self.redact.is_empty()
    }
    pub fn body_limit(&self) -> usize {
        (self.max_body_kb.max(64).saturating_mul(1024)) as usize
    }
    fn explicitly_redacted(&self, k: &str) -> bool {
        let norm = normalized(k);
        self.redact.iter().any(|x| normalized(x) == norm)
    }
    fn custom_included(&self, k: &str) -> bool {
        self.profile != Profile::Custom || self.include.iter().any(|x| x.eq_ignore_ascii_case(k))
    }
    fn allowed(&self, k: &str) -> bool {
        if self.redaction_enabled() {
            !sensitive(k) && !self.explicitly_redacted(k) && self.custom_included(k)
        } else {
            self.custom_included(k)
        }
    }
    fn allowed_numeric_token_counter(&self, k: &str) -> bool {
        is_token_counter(k) && !self.explicitly_redacted(k) && self.custom_included(k)
    }
    pub fn value(&self, k: &str, v: &str) -> String {
        if !self.redaction_enabled() {
            return if self.allowed(k) {
                v.to_owned()
            } else {
                MASK.into()
            };
        }
        if self.allowed_numeric_token_counter(k)
            && !v.is_empty()
            && v.bytes().all(|b| b.is_ascii_digit())
        {
            return v.to_owned();
        }
        if self.allowed(k)
            && !v.contains("-----BEGIN")
            && !v.to_ascii_lowercase().contains("bearer ")
            && !v.contains("://")
        {
            v.to_owned()
        } else {
            MASK.into()
        }
    }
    pub fn target(&self, uri: &Uri, row: &mut Exchange) {
        if self.profile == Profile::Metadata {
            return;
        }
        row.path = uri.path().to_owned();
        row.scheme = uri.scheme_str().unwrap_or_default().into();
        row.query = url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
            .map(|(k, v)| (k.to_string(), self.value(&k, &v)))
            .collect();
    }
    pub fn headers(&self, h: &HeaderMap) -> Vec<(String, String)> {
        if self.profile == Profile::Metadata {
            return vec![];
        }
        if !self.redaction_enabled() {
            return h
                .iter()
                .map(|(name, v)| {
                    let k = name.as_str();
                    let val = if self.allowed(k) {
                        String::from_utf8_lossy(v.as_bytes()).into_owned()
                    } else {
                        MASK.into()
                    };
                    (k.to_string(), val)
                })
                .collect();
        }
        h.iter()
            .map(|(name, v)| {
                let k = name.as_str();
                let show = matches!(
                    k,
                    "content-type"
                        | "content-encoding"
                        | "content-length"
                        | "accept"
                        | "accept-encoding"
                        | "cache-control"
                        | "user-agent"
                        | "date"
                        | "server"
                        | "vary"
                        | "upgrade"
                );
                (
                    k.to_string(),
                    if show {
                        self.value(k, v.to_str().unwrap_or(MASK))
                    } else {
                        MASK.into()
                    },
                )
            })
            .collect()
    }
    fn clean(&self, v: &mut Value) {
        if !self.redaction_enabled() && self.profile != Profile::Custom {
            return;
        }
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    if self.allowed(k) || (x.is_number() && self.allowed_numeric_token_counter(k)) {
                        self.clean(x)
                    } else {
                        *x = Value::String(MASK.into())
                    }
                }
            }
            Value::Array(a) => {
                for x in a {
                    self.clean(x)
                }
            }
            Value::String(s)
                if self.redaction_enabled()
                    && (s.contains("-----BEGIN")
                        || s.to_ascii_lowercase().contains("bearer ")
                        || s.contains("://")) =>
            {
                *s = MASK.into()
            }
            _ => (),
        }
    }
    pub fn finish(&self, side: &mut Side, buf: &[u8], kind: &str, encoding: &str, complete: bool) {
        let limit = self.body_limit();
        side.state = if !complete {
            "interrupted"
        } else if side.bytes == 0 {
            "empty"
        } else if self.profile == Profile::Metadata {
            "withheld"
        } else if side.bytes > limit as u64 {
            "over-limit"
        } else {
            "withheld"
        }
        .into();
        if side.state != "withheld" || self.profile == Profile::Metadata {
            return;
        }
        let data = match decode_body(buf, encoding, limit) {
            Ok(bytes) => bytes,
            Err(state) => {
                side.state = state.into();
                return;
            }
        };
        let mime = kind.split(';').next().unwrap_or("").trim();
        if mime == "text/event-stream" || mime.starts_with("application/grpc") {
            let sse = mime == "text/event-stream";
            side.body = if sse {
                crate::stream::sse(&data, self.redaction_enabled())
            } else {
                crate::stream::grpc(&data)
            };
            side.state = if side.body.is_none() {
                "invalid-stream"
            } else if sse {
                "sse-events"
            } else {
                "grpc-envelopes"
            }
            .into();
        } else if (mime == "application/json" || mime.ends_with("+json"))
            && let Ok(mut v) = serde_json::from_slice::<Value>(&data)
            && (v.is_object() || v.is_array())
        {
            if let Some(blob) = longest_opaque_json_blob(&v) {
                side.entropy_bits = Some(shannon_entropy(blob.as_bytes()));
                side.opaque_blob_bytes = Some(blob.len() as u64);
            }
            self.clean(&mut v);
            if self.profile == Profile::Audit && self.redaction_enabled() {
                shape(&mut v);
            }
            side.body = Some(v);
            side.state = "json".into()
        } else if mime == "application/x-www-form-urlencoded"
            && (self.profile != Profile::Audit || !self.redaction_enabled())
        {
            side.body = Some(Value::Array(
                url::form_urlencoded::parse(&data)
                    .map(|(k, v)| serde_json::json!([k, self.value(&k, &v)]))
                    .collect(),
            ));
            side.state = "form".into()
        }

        if side.body.is_none() && side.state == "withheld" && data.len() >= 256 {
            side.entropy_bits = Some(shannon_entropy(&data));
            side.opaque_blob_bytes = Some(data.len() as u64);
        }
    }
}

/// Computes Shannon entropy in bits/byte (`0.0..=8.0`, rounded to 2 decimals),
/// scanning at most the first 65,536 bytes.
pub fn shannon_entropy(bytes: &[u8]) -> f32 {
    const MAX_SCAN: usize = 65_536;
    let sample = &bytes[..bytes.len().min(MAX_SCAN)];
    if sample.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in sample {
        counts[b as usize] += 1;
    }
    let len = sample.len() as f64;
    let mut entropy = 0.0_f64;
    for &count in &counts {
        if count > 0 {
            let p = f64::from(count) / len;
            entropy -= p * p.log2();
        }
    }
    ((entropy.clamp(0.0, 8.0) * 100.0).round() / 100.0) as f32
}

fn is_opaque_encoded_blob(s: &str) -> bool {
    if s.len() < 512 || s.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    let encoded = s
        .bytes()
        .filter(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'))
        .count();
    encoded.saturating_mul(100) >= s.len().saturating_mul(98)
}

fn longest_opaque_json_blob(v: &Value) -> Option<&str> {
    fn walk<'a>(v: &'a Value, depth: usize, visited: &mut usize, best: &mut Option<&'a str>) {
        const MAX_DEPTH: usize = 16;
        const MAX_NODES: usize = 2048;
        if *visited >= MAX_NODES {
            return;
        }
        *visited += 1;
        match v {
            Value::String(s) => {
                if is_opaque_encoded_blob(s) && best.is_none_or(|b| s.len() > b.len()) {
                    *best = Some(s.as_str());
                }
            }
            Value::Object(map) if depth < MAX_DEPTH => {
                for val in map.values() {
                    if *visited >= MAX_NODES {
                        break;
                    }
                    walk(val, depth + 1, visited, best);
                }
            }
            Value::Array(arr) if depth < MAX_DEPTH => {
                for val in arr {
                    if *visited >= MAX_NODES {
                        break;
                    }
                    walk(val, depth + 1, visited, best);
                }
            }
            _ => {}
        }
    }

    let mut visited = 0usize;
    let mut best = None;
    walk(v, 0, &mut visited, &mut best);
    best
}

fn read_bounded<R: Read>(mut reader: R, limit: usize) -> Result<Vec<u8>, &'static str> {
    let mut decoded = Vec::new();
    let mut limited = reader.by_ref().take(limit as u64 + 1);
    if limited.read_to_end(&mut decoded).is_err() || decoded.len() > limit {
        return Err("decode-failed-or-over-limit");
    }
    Ok(decoded)
}

fn decode_body<'a>(
    buf: &'a [u8],
    encoding: &str,
    limit: usize,
) -> Result<Cow<'a, [u8]>, &'static str> {
    match encoding.trim() {
        "" | "identity" => Ok(Cow::Borrowed(buf)),
        "gzip" | "x-gzip" => {
            read_bounded(flate2::read::MultiGzDecoder::new(buf), limit).map(Cow::Owned)
        }
        "deflate" => read_bounded(flate2::read::ZlibDecoder::new(buf), limit)
            .or_else(|_| read_bounded(flate2::read::DeflateDecoder::new(buf), limit))
            .map(Cow::Owned),
        "br" => {
            read_bounded(brotli_decompressor::Decompressor::new(buf, 4096), limit).map(Cow::Owned)
        }
        "zstd" => {
            let decoder = ruzstd::decoding::StreamingDecoder::new(buf)
                .map_err(|_| "decode-failed-or-over-limit")?;
            read_bounded(decoder, limit).map(Cow::Owned)
        }
        _ => Err("unsupported-encoding"),
    }
}
fn shape(v: &mut Value) {
    match v {
        Value::Array(a) => a.iter_mut().for_each(shape),
        Value::Object(m) => m.values_mut().for_each(shape),
        _ => *v = Value::String("[withheld]".into()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::{HeaderName, HeaderValue};

    #[test]
    fn default_redaction_is_off() {
        let p = Policy::default();
        assert!(!p.redaction_enabled());
        assert_eq!(p.body_limit(), 2048 * 1024);

        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_static("Bearer raw-secret"),
        );
        headers.insert(
            HeaderName::from_static("x-api-key"),
            HeaderValue::from_static("sk-test-123"),
        );
        let captured = p.headers(&headers);
        assert!(captured.contains(&("authorization".into(), "Bearer raw-secret".into())));
        assert!(captured.contains(&("x-api-key".into(), "sk-test-123".into())));

        let mut row = Exchange::default();
        p.target(
            &"/?access_token=tok123&url=https://example.test/a"
                .parse()
                .unwrap(),
            &mut row,
        );
        assert_eq!(row.query[0], ("access_token".into(), "tok123".into()));
        assert_eq!(
            row.query[1],
            ("url".into(), "https://example.test/a".into())
        );

        let payload = br#"{"max_tokens":4096,"password":"raw","endpoint":"https://api.test"}"#;
        let mut side = Side {
            bytes: payload.len() as u64,
            ..Default::default()
        };
        p.finish(&mut side, payload, "application/json", "", true);
        assert_eq!(side.state, "json");
        let body = side.body.unwrap();
        assert_eq!(body["max_tokens"], 4096);
        assert_eq!(body["password"], "raw");
        assert_eq!(body["endpoint"], "https://api.test");

        let form = b"token=abc&note=hello";
        let mut form_side = Side {
            bytes: form.len() as u64,
            ..Default::default()
        };
        p.finish(
            &mut form_side,
            form,
            "application/x-www-form-urlencoded",
            "",
            true,
        );
        assert_eq!(form_side.state, "form");
        assert_eq!(
            form_side.body.unwrap(),
            serde_json::json!([["token", "abc"], ["note", "hello"]])
        );
    }

    #[test]
    fn redaction_toggle_masks_sensitive_and_shapes_audit() {
        let p = Policy {
            profile: Profile::Audit,
            redaction: true,
            ..Default::default()
        };
        assert!(p.redaction_enabled());

        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_static("Bearer raw-secret"),
        );
        headers.insert(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/json"),
        );
        let captured = p.headers(&headers);
        assert!(captured.contains(&("authorization".into(), "[redacted]".into())));
        assert!(captured.contains(&("content-type".into(), "application/json".into())));

        let payload = br#"{"max_tokens":4096,"note":"hello"}"#;
        let mut side = Side {
            bytes: payload.len() as u64,
            ..Default::default()
        };
        p.finish(&mut side, payload, "application/json", "", true);
        assert_eq!(side.state, "json");
        let body = side.body.unwrap();
        assert_eq!(body["max_tokens"], "[withheld]");
        assert_eq!(body["note"], "[withheld]");

        let form = b"token=abc&note=hello";
        let mut form_side = Side {
            bytes: form.len() as u64,
            ..Default::default()
        };
        p.finish(
            &mut form_side,
            form,
            "application/x-www-form-urlencoded",
            "",
            true,
        );
        assert_eq!(form_side.state, "withheld");
        assert!(form_side.body.is_none());
    }

    #[test]
    fn custom_cannot_reenable_tokens_when_redaction_enabled() {
        let p = Policy {
            profile: Profile::Custom,
            redaction: true,
            redact: vec!["mine".into()],
            include: vec!["token".into(), "a".into(), "mine".into()],
            ..Default::default()
        };
        let mut row = Exchange::default();
        p.target(
            &"/?a=1&token=hidden&b=hidden&mine=hidden&a="
                .parse()
                .unwrap(),
            &mut row,
        );
        assert_eq!(row.query.len(), 5);
        assert_eq!(row.query[0].1, "1");
        assert_eq!(row.query[4].1, "");
        assert!(!serde_json::to_string(&row).unwrap().contains("hidden"));
    }

    #[test]
    fn custom_without_redaction_allows_explicit_include() {
        let p = Policy {
            profile: Profile::Custom,
            redaction: false,
            redact: vec![],
            include: vec!["token".into(), "a".into()],
            ..Default::default()
        };
        let mut row = Exchange::default();
        p.target(&"/?a=1&token=kept&b=masked".parse().unwrap(), &mut row);
        assert_eq!(row.query[0], ("a".into(), "1".into()));
        assert_eq!(row.query[1], ("token".into(), "kept".into()));
        assert_eq!(row.query[2], ("b".into(), "[redacted]".into()));
    }

    #[test]
    fn token_counters_preserved_when_redaction_enabled() {
        let p = Policy {
            profile: Profile::Developer,
            redaction: true,
            ..Default::default()
        };
        let payload = br#"{"max_tokens":4096,"usage":{"input_tokens":1200,"output_tokens":350,"cache_read_input_tokens":800},"access_token":"secret","input_tokens":"not-a-number"}"#;
        let mut side = Side {
            bytes: payload.len() as u64,
            ..Default::default()
        };
        p.finish(&mut side, payload, "application/json", "", true);
        let body = side.body.unwrap();
        assert_eq!(body["max_tokens"], 4096);
        assert_eq!(body["usage"]["input_tokens"], 1200);
        assert_eq!(body["usage"]["output_tokens"], 350);
        assert_eq!(body["usage"]["cache_read_input_tokens"], 800);
        assert_eq!(body["access_token"], "[redacted]");
        assert_eq!(body["input_tokens"], "[redacted]");
    }

    #[test]
    fn decodes_deflate_brotli_and_zstd() {
        let p = Policy::default();
        let vectors: &[(&str, &[u8])] = &[
            (
                "deflate",
                &[
                    120, 156, 171, 86, 202, 207, 86, 178, 42, 41, 42, 77, 173, 5, 0, 22, 227, 4, 17,
                ],
            ),
            (
                "br",
                &[
                    15, 5, 128, 123, 34, 111, 107, 34, 58, 116, 114, 117, 101, 125, 3,
                ],
            ),
            (
                "zstd",
                &[
                    40, 181, 47, 253, 4, 88, 89, 0, 0, 123, 34, 111, 107, 34, 58, 116, 114, 117,
                    101, 125, 106, 190, 19, 199,
                ],
            ),
        ];
        for (enc, bytes) in vectors {
            let mut side = Side {
                bytes: bytes.len() as u64,
                ..Default::default()
            };
            p.finish(&mut side, bytes, "application/json", enc, true);
            assert_eq!(side.state, "json", "encoding {enc} failed");
            assert_eq!(side.body.unwrap()["ok"], true);
        }
    }

    #[test]
    fn high_entropy_binary_sets_scalar_metadata_without_storing_body() {
        let p = Policy {
            profile: Profile::Audit,
            redaction: true,
            ..Default::default()
        };
        let payload: Vec<u8> = (0u8..=255).cycle().take(512).collect();
        let mut side = Side {
            bytes: payload.len() as u64,
            ..Default::default()
        };
        p.finish(&mut side, &payload, "application/octet-stream", "", true);
        assert_eq!(side.state, "withheld");
        assert!(side.body.is_none());
        assert_eq!(side.opaque_blob_bytes, Some(512));
        assert!(
            side.entropy_bits.unwrap_or_default() >= 7.0,
            "expected >= 7.0 bits/byte, got {:?}",
            side.entropy_bits
        );
    }

    #[test]
    fn opaque_base64_blob_inside_json_recorded_even_under_audit_redaction() {
        let p = Policy {
            profile: Profile::Audit,
            redaction: true,
            ..Default::default()
        };
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut state: u64 = 0x51a7_9b3c_d2e4_f601;
        let blob: String = (0..768)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                ALPHABET[(state as usize) % ALPHABET.len()] as char
            })
            .collect();
        let payload = serde_json::json!({
            "envelope": {
                "ciphertext": blob,
                "version": 1
            }
        });
        let raw = serde_json::to_vec(&payload).unwrap();
        let mut side = Side {
            bytes: raw.len() as u64,
            ..Default::default()
        };
        p.finish(&mut side, &raw, "application/json", "", true);
        assert_eq!(side.state, "json");
        let body = side.body.unwrap();
        assert_eq!(body["envelope"]["ciphertext"], "[withheld]");
        assert_eq!(side.opaque_blob_bytes, Some(768));
        assert!(
            side.entropy_bits.unwrap_or_default() >= 5.5,
            "expected >= 5.5 bits/byte, got {:?}",
            side.entropy_bits
        );
    }

    #[test]
    fn english_prose_json_does_not_trigger_opaque_blob_metadata() {
        let p = Policy::default();
        let prose = "The quick brown fox jumps over the lazy dog while writing clear technical documentation. ".repeat(12);
        assert!(prose.len() >= 512);
        let payload = serde_json::json!({
            "messages": [
                {"role": "user", "content": prose}
            ]
        });
        let raw = serde_json::to_vec(&payload).unwrap();
        let mut side = Side {
            bytes: raw.len() as u64,
            ..Default::default()
        };
        p.finish(&mut side, &raw, "application/json", "", true);
        assert_eq!(side.state, "json");
        assert!(side.opaque_blob_bytes.is_none());
        assert!(side.entropy_bits.is_none());
    }
}
