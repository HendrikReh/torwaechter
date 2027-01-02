use crate::{
    policy::Exchange,
    store::Store,
    tls::{Failure, Progress},
};
use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

const MAX_BODY_KEY_DEPTH: usize = 16;
const MAX_BODY_KEYS: usize = 2048;

/// Query parameter keys that carry sensitive user/session context (chat/page title,
/// full URL, HTTP referrer, or persistent user identifiers) when observed on a
/// fingerprinting or telemetry tracking beacon.
const SENSITIVE_TRACKER_CONTEXT_KEYS: &[&str] = &["rf", "t", "u", "ui", "uu"];

fn sensitive_tracker_context_fields(query_keys: &BTreeSet<&str>) -> Vec<&'static str> {
    SENSITIVE_TRACKER_CONTEXT_KEYS
        .iter()
        .copied()
        .filter(|k| query_keys.contains(*k))
        .collect()
}

const DEVICE_FINGERPRINT_KEYS: &[&str] = &[
    "device_check_token",
    "tpm_public_key",
    "hardware_uuid",
    "machine_id",
    "antivirus",
    "security_software",
    "proxy_config",
    "canvas_fingerprint",
    "webgl_renderer",
    "audio_fingerprint",
    "installed_fonts",
    "hardware_concurrency",
    "device_memory",
    "screen_resolution",
    "timezone_offset",
    "keyboard_events",
    "mouse_events",
    "battery_level",
    "system_serial",
];

pub const KEYS: &str = include_str!("sift-fields.txt");

static BASELINE_KEYS: LazyLock<BTreeSet<&'static str>> =
    LazyLock::new(|| KEYS.split_whitespace().collect());

static DISTINCTIVE_SIFT_KEYS: LazyLock<BTreeSet<&'static str>> =
    LazyLock::new(|| KEYS.split_whitespace().filter(|k| k.len() >= 3).collect());

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    label: String,
    category: String,
    host: String,
    prefix: String,
    #[serde(default)]
    suffix: String,
    #[serde(default)]
    method: String,
    #[serde(default)]
    fields: Vec<String>,
    #[serde(default)]
    minimum: usize,
    #[serde(default)]
    body_fields: Vec<String>,
    #[serde(default)]
    body_minimum: usize,
}
pub static BUILTIN: LazyLock<Vec<Rule>> =
    LazyLock::new(|| serde_json::from_str(include_str!("rules.json")).expect("checked-in rules"));

struct BodyKeyCollector {
    max_depth: usize,
    max_keys: usize,
    visited: usize,
    max_nodes: usize,
    out: BTreeSet<String>,
}

impl BodyKeyCollector {
    fn walk(&mut self, v: &Value, prefix: &str, depth: usize) {
        if depth >= self.max_depth
            || self.out.len() >= self.max_keys
            || self.visited >= self.max_nodes
        {
            return;
        }
        self.visited += 1;
        match v {
            Value::Object(map) => {
                for (k, val) in map {
                    if self.out.len() >= self.max_keys || self.visited >= self.max_nodes {
                        break;
                    }
                    let leaf = k.to_ascii_lowercase();
                    let path = if prefix.is_empty() {
                        leaf.clone()
                    } else {
                        format!("{prefix}.{leaf}")
                    };
                    self.out.insert(leaf);
                    if self.out.len() < self.max_keys {
                        self.out.insert(path.clone());
                    }
                    self.walk(val, &path, depth + 1);
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    if self.out.len() >= self.max_keys || self.visited >= self.max_nodes {
                        break;
                    }
                    self.walk(item, prefix, depth + 1);
                }
            }
            _ => {}
        }
    }
}

/// Collects lowercase leaf object keys and lowercase dot-delimited object paths
/// from a JSON body, bounded by `max_depth` and `max_keys`.
pub fn collect_body_keys(v: &Value, max_depth: usize, max_keys: usize) -> BTreeSet<String> {
    let mut collector = BodyKeyCollector {
        max_depth,
        max_keys,
        visited: 0,
        max_nodes: max_keys.saturating_mul(16).max(2048),
        out: BTreeSet::new(),
    };
    collector.walk(v, "", 0);
    collector.out
}

fn is_benign_opaque_content_type(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(k, v)| {
        if !k.eq_ignore_ascii_case("content-type") {
            return false;
        }
        let mime = v
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        mime.starts_with("image/")
            || mime.starts_with("video/")
            || mime.starts_with("audio/")
            || mime.starts_with("font/")
            || matches!(
                mime.as_str(),
                "application/pdf" | "application/zip" | "application/gzip" | "multipart/form-data"
            )
    })
}

fn is_tracking_beacon_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        ".gif", ".png", ".webp", ".ico", "/pixel", "/beacon", "/collect",
    ]
    .iter()
    .any(|suffix| lower.ends_with(suffix))
}

impl Rule {
    fn uses_body_fields(&self) -> bool {
        self.body_minimum > 0 || !self.body_fields.is_empty()
    }

    fn matched_body_fields(&self, body_keys: &BTreeSet<String>) -> BTreeSet<String> {
        self.body_fields
            .iter()
            .map(|k| k.to_ascii_lowercase())
            .filter(|k| body_keys.contains(k))
            .collect()
    }

    fn observes_with_body(&self, r: &Exchange, body_keys: Option<&BTreeSet<String>>) -> bool {
        let Ok(a) = r.host.parse::<hyper::http::uri::Authority>() else {
            return false;
        };
        if a.as_str().contains('@')
            || !a.host().eq_ignore_ascii_case(&self.host)
            || (!self.method.is_empty() && r.method != self.method)
            || !r.path.starts_with(&self.prefix)
            || !r.path.ends_with(&self.suffix)
        {
            return false;
        }
        if !self.prefix.ends_with('/')
            && r.path.len() != self.prefix.len()
            && !r.path[self.prefix.len()..].starts_with('/')
        {
            return false;
        }
        if self
            .fields
            .iter()
            .filter(|k| r.query.iter().any(|(actual, _)| actual == *k))
            .count()
            < self.minimum
        {
            return false;
        }
        if self.uses_body_fields() {
            let Some(keys) = body_keys else {
                return false;
            };
            let required = self.body_minimum.max(1);
            if self.matched_body_fields(keys).len() < required {
                return false;
            }
        }
        true
    }
}

pub fn findings(r: &Exchange, rules: &[Rule]) -> Vec<Value> {
    findings_with_extra(r, rules, &[])
}

pub fn findings_with_extra(r: &Exchange, rules: &[Rule], extra: &[Rule]) -> Vec<Value> {
    let query_keys: BTreeSet<&str> = r.query.iter().map(|(key, _)| key.as_str()).collect();
    let body_keys = r
        .request
        .body
        .as_ref()
        .map(|body| collect_body_keys(body, MAX_BODY_KEY_DEPTH, MAX_BODY_KEYS));

    let mut matched_categories = BTreeSet::<String>::new();
    let mut out = Vec::new();

    for rule in rules.iter().chain(extra.iter()) {
        if !rule.observes_with_body(r, body_keys.as_ref()) {
            continue;
        }
        matched_categories.insert(rule.category.clone());
        let confidence = if rule.minimum >= 2 || rule.body_minimum >= 2 {
            "high"
        } else {
            "route-only"
        };
        let mut result = json!({
            "inference": rule.label,
            "category": rule.category,
            "confidence": confidence,
            "evidence": {
                "host": r.host,
                "method": r.method,
                "path": r.path,
                "fields": query_keys,
                "status": r.status,
                "coverage": r.coverage,
            }
        });
        if rule.uses_body_fields()
            && let Some(keys) = body_keys.as_ref()
        {
            let matched = rule.matched_body_fields(keys);
            if !matched.is_empty() {
                result["evidence"]["body_fields"] = json!(matched);
            }
        }
        if rule.category == "fingerprinting" {
            let baseline = &*BASELINE_KEYS;
            result["additional_fields"] =
                json!(query_keys.difference(baseline).collect::<Vec<_>>());
            result["missing_fields"] = json!(baseline.difference(&query_keys).collect::<Vec<_>>());
        }
        if matches!(rule.category.as_str(), "fingerprinting" | "telemetry") {
            let sensitive_ctx = sensitive_tracker_context_fields(&query_keys);
            if !sensitive_ctx.is_empty() {
                result["sensitive_context_fields"] = json!(sensitive_ctx);
            }
        }
        out.push(result);
    }

    // Heuristic 1: High-entropy opaque outbound payload (possible app-layer encryption)
    if !matched_categories.contains("opaque-payload")
        && matches!(r.method.as_str(), "POST" | "PUT" | "PATCH")
        && r.coverage == "inspected"
        && !is_benign_opaque_content_type(&r.request.headers)
        && let (Some(blob_bytes), Some(entropy)) =
            (r.request.opaque_blob_bytes, r.request.entropy_bits)
    {
        let triggered = if r.request.body.is_none() {
            blob_bytes >= 256 && entropy >= 6.8
        } else {
            blob_bytes >= 512 && entropy >= 5.4
        };
        if triggered {
            matched_categories.insert("opaque-payload".into());
            out.push(json!({
                "inference": "High-entropy opaque outbound payload (possible app-layer encryption)",
                "category": "opaque-payload",
                "confidence": "heuristic",
                "evidence": {
                    "host": r.host,
                    "method": r.method,
                    "path": r.path,
                    "status": r.status,
                    "coverage": r.coverage,
                    "entropy_bits": entropy,
                    "opaque_blob_bytes": blob_bytes,
                }
            }));
        }
    }

    // Heuristic 2: Host-agnostic cloaked Sift-like / high-cardinality pixel beacon
    if !matched_categories.contains("fingerprinting") {
        let distinctive_matches = query_keys
            .iter()
            .filter(|k| DISTINCTIVE_SIFT_KEYS.contains(**k))
            .count();
        if distinctive_matches >= 5 {
            let baseline = &*BASELINE_KEYS;
            matched_categories.insert("fingerprinting".into());
            let mut finding = json!({
                "inference": "Possible cloaked fingerprinting beacon (Sift-like signature)",
                "category": "fingerprinting",
                "confidence": "heuristic",
                "additional_fields": query_keys.difference(baseline).collect::<Vec<_>>(),
                "missing_fields": baseline.difference(&query_keys).collect::<Vec<_>>(),
                "evidence": {
                    "host": r.host,
                    "method": r.method,
                    "path": r.path,
                    "fields": query_keys,
                    "status": r.status,
                    "coverage": r.coverage,
                }
            });
            let sensitive_ctx = sensitive_tracker_context_fields(&query_keys);
            if !sensitive_ctx.is_empty() {
                finding["sensitive_context_fields"] = json!(sensitive_ctx);
            }
            out.push(finding);
        } else if r.method == "GET" && query_keys.len() >= 15 && is_tracking_beacon_path(&r.path) {
            matched_categories.insert("fingerprinting".into());
            let mut finding = json!({
                "inference": "High-cardinality tracking beacon (≥15 query parameters)",
                "category": "fingerprinting",
                "confidence": "heuristic",
                "evidence": {
                    "host": r.host,
                    "method": r.method,
                    "path": r.path,
                    "fields": query_keys,
                    "status": r.status,
                    "coverage": r.coverage,
                }
            });
            let sensitive_ctx = sensitive_tracker_context_fields(&query_keys);
            if !sensitive_ctx.is_empty() {
                finding["sensitive_context_fields"] = json!(sensitive_ctx);
            }
            out.push(finding);
        }
    }

    // Heuristic 3: Host-agnostic JSON-body device fingerprinting
    if !matched_categories.contains("fingerprinting")
        && let Some(keys) = body_keys.as_ref()
    {
        let matched_device: BTreeSet<&str> = DEVICE_FINGERPRINT_KEYS
            .iter()
            .copied()
            .filter(|k| keys.contains(*k))
            .collect();
        let matched_sift: BTreeSet<&str> = DISTINCTIVE_SIFT_KEYS
            .iter()
            .copied()
            .filter(|k| keys.contains(*k))
            .collect();
        let has_device_check = matched_device.contains("device_check_token");
        let triggered = matched_device.len() >= 4
            || matched_sift.len() >= 5
            || (has_device_check && (matched_device.len() >= 2 || !matched_sift.is_empty()));
        if triggered {
            let matched_fields: BTreeSet<&str> =
                matched_device.union(&matched_sift).copied().collect();
            out.push(json!({
                "inference": "Possible device fingerprinting in JSON body",
                "category": "fingerprinting",
                "confidence": "heuristic",
                "evidence": {
                    "host": r.host,
                    "method": r.method,
                    "path": r.path,
                    "fields": matched_fields,
                    "status": r.status,
                    "coverage": r.coverage,
                }
            }));
        }
    }

    out
}
pub fn load_rules(extra: Option<&Path>) -> Result<Vec<Rule>> {
    let Some(path) = extra else {
        return Ok(Vec::new());
    };
    ensure!(path.metadata()?.len() < 1024 * 1024, "rules file too large");
    Ok(serde_json::from_slice(&std::fs::read(path)?)?)
}
pub fn report(db: &Store, session: Option<&str>, extra: Option<&Path>) -> Result<Value> {
    let additional = load_rules(extra)?;
    let mut counts = BTreeMap::new();
    let mut findings_list = vec![];
    let mut matches = 0u64;
    let mut tls_failures = BTreeMap::new();
    let mut peer_closures = BTreeMap::new();
    let mut tunnel_resets = BTreeMap::new();
    let mut records = 0u64;
    db.visit(session, u32::MAX, |r| {
        records += 1;
        if let Some(side) = r.tunnel_failure.and_then(|failure| failure.reset_side()) {
            *tunnel_resets.entry(side).or_insert(0_u64) += 1;
        }
        if r.coverage == "connect-closed-before-tls" || r.tls_failure == Some(Failure::PeerClosed) {
            *peer_closures
                .entry(r.tls_progress.unwrap_or(Progress::Unknown))
                .or_insert(0_u64) += 1;
        }
        if let Some(reason) = r.tls_failure {
            *tls_failures.entry(reason).or_insert(0_u64) += 1;
        }
        *counts.entry(r.coverage.clone()).or_insert(0_u64) += 1;
        for mut f in findings_with_extra(&r, &BUILTIN, &additional) {
            matches += 1;
            f["session"] = json!(r.session);
            f["time"] = json!(r.time);
            if findings_list.len() < 1000 {
                findings_list.push(f)
            }
        }
        Ok(())
    })?;
    Ok(
        json!({"records":records,"coverage":counts,"tls_failures":tls_failures,"peer_closures":peer_closures,"tunnel_resets":tunnel_resets,"matches":matches,"findings":findings_list,
        "omitted":matches.saturating_sub(1000),"scope":"Recorded exchanges only. Route matches and heuristics do not establish ownership, purpose, or complete application coverage, and cannot rule out application-layer encryption or proxy-aware suppression."}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Policy, Profile};
    #[test]
    fn legacy_peer_closure_has_unknown_progress() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Store::keyed(&dir.path().join("legacy.db"), "synthetic passphrase", true)?;
        let legacy = Exchange {
            method: "CONNECT".into(),
            host: "example.test:443".into(),
            session: "legacy".into(),
            coverage: "tls-handshake-failed".into(),
            tls_failure: Some(Failure::PeerClosed),
            ..Default::default()
        };
        assert!(serde_json::to_value(&legacy)?.get("tls_progress").is_none());
        db.add(&legacy)?;
        let result = report(&db, Some("legacy"), None)?;
        assert_eq!(result["peer_closures"], json!({"unknown":1}));
        assert_eq!(result["tls_failures"], json!({"peer-closed":1}));
        Ok(())
    }

    #[test]
    fn published_shape() {
        let keys = KEYS.split_whitespace().collect::<BTreeSet<_>>();
        assert_eq!(keys.len(), 78);
        let fixture = keys
            .iter()
            .enumerate()
            .map(|(n, k)| format!("{k}=synthetic{n}"))
            .collect::<Vec<_>>()
            .join("&");
        let p = Policy {
            profile: Profile::Audit,
            redaction: true,
            ..Default::default()
        };
        let mut r = Exchange {
            method: "GET".into(),
            host: "s-cdn.anthropic.com:443".into(),
            ..Default::default()
        };
        p.target(
            &format!("/images/612820.gif?{fixture}&future=sample")
                .parse()
                .unwrap(),
            &mut r,
        );
        let matches = findings(&r, &BUILTIN);
        assert_eq!(matches[0]["missing_fields"], json!([]));
        assert_eq!(matches[0]["additional_fields"], json!(["future"]));
        assert_eq!(
            matches[0]["evidence"]["fields"].as_array().unwrap().len(),
            79
        );
        assert!(!matches[0].to_string().contains("synthetic"));
        r.host = "s-cdn.anthropic.com.invalid".into();
        let spoofed = findings(&r, &BUILTIN);
        assert_eq!(spoofed.len(), 1);
        assert_eq!(spoofed[0]["confidence"], json!("heuristic"));
        assert_eq!(spoofed[0]["category"], json!("fingerprinting"));
        assert_ne!(spoofed[0]["inference"], json!("Sift fingerprint beacon"));
        // Exact host suffix spoofing must still fail on non-beacon routes.
        let spoofed_sdk = Exchange {
            method: "GET".into(),
            host: "s-cdn.anthropic.com.invalid".into(),
            path: "/s-122.js".into(),
            ..Default::default()
        };
        assert!(findings(&spoofed_sdk, &BUILTIN).is_empty());
    }
    #[test]
    fn routes() {
        for (host, path, method, n) in [
            ("claude.ai", "/api/v2/rum", "POST", 1),
            ("claude.ai", "/api/v2/rumor", "POST", 0),
            ("s-cdn.anthropic.com", "/s-122.js", "GET", 1),
            ("s-cdn.anthropic.com", "/images/a.gif", "GET", 0),
            ("a-cdn.anthropic.com", "/analytics.js", "GET", 1),
            ("api.anthropic.com", "/api/eval", "POST", 1),
            ("claude.ai", "", "CONNECT", 0),
        ] {
            let r = Exchange {
                host: host.into(),
                path: path.into(),
                method: method.into(),
                ..Default::default()
            };
            assert_eq!(findings(&r, &BUILTIN).len(), n);
        }
    }
    #[test]
    fn claude_code_routes() {
        for (host, path, method, category, label) in [
            (
                "api.anthropic.com:443",
                "/v1/messages",
                "POST",
                "api",
                "Anthropic Messages API",
            ),
            (
                "api.anthropic.com",
                "/v1/messages/count_tokens",
                "POST",
                "api",
                "Anthropic Messages API",
            ),
            (
                "api.anthropic.com",
                "/v1/models",
                "GET",
                "api",
                "Anthropic Models API",
            ),
            (
                "api.anthropic.com",
                "/api/event_logging/batch",
                "POST",
                "telemetry",
                "Anthropic event logging",
            ),
            (
                "statsig.anthropic.com:443",
                "/v1/initialize",
                "POST",
                "configuration",
                "Statsig feature gates",
            ),
            (
                "o1158394.ingest.sentry.io",
                "/api/4508/envelope/",
                "POST",
                "error-reporting",
                "Sentry error reporting",
            ),
        ] {
            let r = Exchange {
                host: host.into(),
                path: path.into(),
                method: method.into(),
                ..Default::default()
            };
            let matches = findings(&r, &BUILTIN);
            assert_eq!(matches.len(), 1, "expected match for {host}{path}");
            assert_eq!(matches[0]["category"], json!(category));
            assert_eq!(matches[0]["inference"], json!(label));
        }
        // Wrong methods or CONNECT tunnels without path should not match.
        for (host, path, method) in [
            ("api.anthropic.com", "/v1/messages", "GET"),
            ("api.anthropic.com", "/v1/models", "POST"),
            ("api.anthropic.com", "/api/event_logging", "GET"),
            ("o1158394.ingest.sentry.io", "/api/4508/envelope/", "GET"),
            ("statsig.anthropic.com:443", "", "CONNECT"),
        ] {
            let r = Exchange {
                host: host.into(),
                path: path.into(),
                method: method.into(),
                ..Default::default()
            };
            assert!(
                findings(&r, &BUILTIN).is_empty(),
                "unexpected match for {method} {host}{path}"
            );
        }
    }

    #[test]
    fn custom_body_fields_rule_matches_even_under_audit_redaction() {
        let rules: Vec<Rule> = serde_json::from_value(json!([
            {
                "label": "Custom device telemetry endpoint",
                "category": "telemetry",
                "host": "telemetry.example.invalid",
                "prefix": "/v1/collect",
                "method": "POST",
                "body_fields": ["device.hardware_id", "Client_Version"],
                "body_minimum": 2
            }
        ]))
        .unwrap();

        let p = Policy {
            profile: Profile::Audit,
            redaction: true,
            ..Default::default()
        };
        let payload = br#"{"device":{"hardware_id":"hw-secret-123"},"client_version":"1.4.0"}"#;
        let mut r = Exchange {
            method: "POST".into(),
            host: "telemetry.example.invalid:443".into(),
            path: "/v1/collect".into(),
            coverage: "inspected".into(),
            request: crate::policy::Side {
                bytes: payload.len() as u64,
                headers: vec![("content-type".into(), "application/json".into())],
                ..Default::default()
            },
            ..Default::default()
        };
        p.finish(&mut r.request, payload, "application/json", "", true);
        assert_eq!(
            r.request.body.as_ref().unwrap()["device"]["hardware_id"],
            json!("[withheld]")
        );

        let matches = findings(&r, &rules);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["category"], json!("telemetry"));
        assert_eq!(matches[0]["confidence"], json!("high"));
        assert_eq!(
            matches[0]["evidence"]["body_fields"],
            json!(["client_version", "device.hardware_id"])
        );
        assert!(!matches[0].to_string().contains("hw-secret-123"));
    }

    #[test]
    fn opaque_binary_post_triggers_while_benign_image_upload_does_not() {
        let p = Policy::default();
        let payload: Vec<u8> = (0u8..=255).cycle().take(512).collect();

        let mut opaque = Exchange {
            method: "POST".into(),
            host: "collect.example.invalid:443".into(),
            path: "/v1/blob".into(),
            coverage: "inspected".into(),
            request: crate::policy::Side {
                bytes: payload.len() as u64,
                headers: vec![("content-type".into(), "application/octet-stream".into())],
                ..Default::default()
            },
            ..Default::default()
        };
        p.finish(
            &mut opaque.request,
            &payload,
            "application/octet-stream",
            "",
            true,
        );
        let hits = findings(&opaque, &BUILTIN);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0]["category"], json!("opaque-payload"));
        assert_eq!(hits[0]["confidence"], json!("heuristic"));
        assert_eq!(
            hits[0]["inference"],
            json!("High-entropy opaque outbound payload (possible app-layer encryption)")
        );
        assert_eq!(hits[0]["evidence"]["opaque_blob_bytes"], json!(512));
        assert!(hits[0]["evidence"]["entropy_bits"].as_f64().unwrap() >= 6.8);

        let mut image_upload = Exchange {
            method: "POST".into(),
            host: "uploads.example.invalid:443".into(),
            path: "/v1/avatar".into(),
            coverage: "inspected".into(),
            request: crate::policy::Side {
                bytes: payload.len() as u64,
                headers: vec![("content-type".into(), "image/png".into())],
                ..Default::default()
            },
            ..Default::default()
        };
        p.finish(&mut image_upload.request, &payload, "image/png", "", true);
        assert!(findings(&image_upload, &BUILTIN).is_empty());
    }

    #[test]
    fn opaque_base64_json_post_triggers_while_english_llm_prompt_does_not() {
        let p = Policy {
            profile: Profile::Audit,
            redaction: true,
            ..Default::default()
        };
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut state: u64 = 0x1234_5678_9abc_def0;
        let blob: String = (0..768)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                ALPHABET[(state as usize) % ALPHABET.len()] as char
            })
            .collect();
        let raw_opaque = serde_json::to_vec(&json!({"payload": blob})).unwrap();
        let mut opaque = Exchange {
            method: "POST".into(),
            host: "metrics.example.invalid:443".into(),
            path: "/v1/ingest".into(),
            coverage: "inspected".into(),
            request: crate::policy::Side {
                bytes: raw_opaque.len() as u64,
                headers: vec![("content-type".into(), "application/json".into())],
                ..Default::default()
            },
            ..Default::default()
        };
        p.finish(
            &mut opaque.request,
            &raw_opaque,
            "application/json",
            "",
            true,
        );
        let hits = findings(&opaque, &BUILTIN);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0]["category"], json!("opaque-payload"));
        assert_eq!(hits[0]["confidence"], json!("heuristic"));
        assert_eq!(hits[0]["evidence"]["opaque_blob_bytes"], json!(768));
        assert!(hits[0]["evidence"]["entropy_bits"].as_f64().unwrap() >= 5.4);

        let prompt = "Please summarize this architecture document and list any potential edge cases in our offline privacy analysis pipeline. ".repeat(10);
        let raw_prompt = serde_json::to_vec(&json!({
            "model": "claude-sonnet-4-6",
            "messages": [{"role": "user", "content": prompt}]
        }))
        .unwrap();
        let mut normal = Exchange {
            method: "POST".into(),
            host: "llm.example.invalid:443".into(),
            path: "/v1/chat".into(),
            coverage: "inspected".into(),
            request: crate::policy::Side {
                bytes: raw_prompt.len() as u64,
                headers: vec![("content-type".into(), "application/json".into())],
                ..Default::default()
            },
            ..Default::default()
        };
        p.finish(
            &mut normal.request,
            &raw_prompt,
            "application/json",
            "",
            true,
        );
        assert!(findings(&normal, &BUILTIN).is_empty());
    }

    #[test]
    fn cloaked_sift_beacon_on_rotated_domain_triggers_with_78_field_diff() {
        let r = Exchange {
            method: "GET".into(),
            host: "metrics.example.invalid:443".into(),
            path: "/collect.gif".into(),
            coverage: "inspected".into(),
            query: vec![
                ("fvch".into(), "1".into()),
                ("fad".into(), "2".into()),
                ("fmf".into(), "3".into()),
                ("fpdf".into(), "4".into()),
                ("fhdr".into(), "5".into()),
                ("extra_custom".into(), "6".into()),
            ],
            ..Default::default()
        };
        let hits = findings(&r, &BUILTIN);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0]["category"], json!("fingerprinting"));
        assert_eq!(hits[0]["confidence"], json!("heuristic"));
        assert_eq!(
            hits[0]["inference"],
            json!("Possible cloaked fingerprinting beacon (Sift-like signature)")
        );
        assert_eq!(hits[0]["additional_fields"], json!(["extra_custom"]));
        assert_eq!(hits[0]["missing_fields"].as_array().unwrap().len(), 73);
    }

    #[test]
    fn high_cardinality_pixel_triggers_while_normal_api_get_does_not() {
        let pixel = Exchange {
            method: "GET".into(),
            host: "track.example.invalid:443".into(),
            path: "/pixel".into(),
            coverage: "inspected".into(),
            query: (0..16)
                .map(|i| (format!("param_{i}"), format!("v{i}")))
                .collect(),
            ..Default::default()
        };
        let hits = findings(&pixel, &BUILTIN);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0]["category"], json!("fingerprinting"));
        assert_eq!(hits[0]["confidence"], json!("heuristic"));
        assert_eq!(
            hits[0]["inference"],
            json!("High-cardinality tracking beacon (≥15 query parameters)")
        );

        let api_get = Exchange {
            method: "GET".into(),
            host: "api.example.invalid:443".into(),
            path: "/v1/items".into(),
            coverage: "inspected".into(),
            query: vec![
                ("page".into(), "1".into()),
                ("limit".into(), "20".into()),
                ("sort".into(), "desc".into()),
                ("filter".into(), "active".into()),
            ],
            ..Default::default()
        };
        assert!(findings(&api_get, &BUILTIN).is_empty());
    }

    #[test]
    fn json_body_device_fingerprinting_triggers_heuristic() {
        let r = Exchange {
            method: "POST".into(),
            host: "attest.example.invalid:443".into(),
            path: "/v1/telemetry".into(),
            coverage: "inspected".into(),
            request: crate::policy::Side {
                body: Some(json!({
                    "attestation": {
                        "device_check_token": "[withheld]",
                        "tpm_public_key": "[withheld]"
                    },
                    "host_info": {
                        "hardware_uuid": "[withheld]",
                        "antivirus": "[withheld]"
                    }
                })),
                state: "json".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let hits = findings(&r, &BUILTIN);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0]["category"], json!("fingerprinting"));
        assert_eq!(hits[0]["confidence"], json!("heuristic"));
        assert_eq!(
            hits[0]["inference"],
            json!("Possible device fingerprinting in JSON body")
        );
        assert_eq!(
            hits[0]["evidence"]["fields"],
            json!([
                "antivirus",
                "device_check_token",
                "hardware_uuid",
                "tpm_public_key"
            ])
        );

        // device_check_token + 1 other device telemetry key also triggers.
        let minimal_attest = Exchange {
            method: "POST".into(),
            host: "attest.example.invalid:443".into(),
            path: "/v1/check".into(),
            coverage: "inspected".into(),
            request: crate::policy::Side {
                body: Some(json!({
                    "device_check_token": "[withheld]",
                    "machine_id": "[withheld]"
                })),
                state: "json".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let min_hits = findings(&minimal_attest, &BUILTIN);
        assert_eq!(min_hits.len(), 1);
        assert_eq!(min_hits[0]["category"], json!("fingerprinting"));
        assert_eq!(
            min_hits[0]["evidence"]["fields"],
            json!(["device_check_token", "machine_id"])
        );
    }

    #[test]
    fn report_does_not_duplicate_heuristic_findings() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Store::keyed(
            &dir.path().join("heuristics.db"),
            "synthetic passphrase",
            true,
        )?;
        let p = Policy::default();
        let payload: Vec<u8> = (0u8..=255).cycle().take(512).collect();
        let mut r = Exchange {
            session: "h1".into(),
            method: "POST".into(),
            host: "collect.example.invalid:443".into(),
            path: "/v1/blob".into(),
            coverage: "inspected".into(),
            request: crate::policy::Side {
                bytes: payload.len() as u64,
                headers: vec![("content-type".into(), "application/octet-stream".into())],
                ..Default::default()
            },
            ..Default::default()
        };
        p.finish(
            &mut r.request,
            &payload,
            "application/octet-stream",
            "",
            true,
        );
        db.add(&r)?;

        let out = report(&db, Some("h1"), None)?;
        assert_eq!(out["matches"], json!(1));
        assert_eq!(out["findings"].as_array().unwrap().len(), 1);
        assert_eq!(out["findings"][0]["category"], json!("opaque-payload"));
        let scope = out["scope"].as_str().unwrap();
        assert!(scope.contains("application-layer encryption"));
        assert!(scope.contains("proxy-aware suppression"));
        Ok(())
    }

    #[test]
    fn tracker_beacon_flags_sensitive_context_fields_without_leaking_values() {
        let p = Policy {
            profile: Profile::Audit,
            redaction: true,
            ..Default::default()
        };
        let mut sift = Exchange {
            method: "GET".into(),
            host: "s-cdn.anthropic.com:443".into(),
            coverage: "inspected".into(),
            ..Default::default()
        };
        p.target(
            &"/images/612820.gif?cf=1&fvch=2&t=Secret%20Chat%20Title&u=https%3A%2F%2Fclaude.ai%2Fchat%2Fabc&rf=https%3A%2F%2Fclaude.ai%2F&uu=user-uuid-99&ui=acct-42"
                .parse()
                .unwrap(),
            &mut sift,
        );
        let hits = findings(&sift, &BUILTIN);
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0]["sensitive_context_fields"],
            json!(["rf", "t", "u", "ui", "uu"])
        );
        assert!(!hits[0].to_string().contains("Secret"));
        assert!(!hits[0].to_string().contains("user-uuid-99"));

        // Cloaked high-cardinality beacon with sensitive context also reports them.
        let mut query: Vec<(String, String)> = (0..15)
            .map(|i| (format!("p{i}"), format!("v{i}")))
            .collect();
        query.push(("t".into(), "Private Workspace".into()));
        query.push(("ui".into(), "usr_123".into()));
        let pixel = Exchange {
            method: "GET".into(),
            host: "cloaked.example.invalid:443".into(),
            path: "/beacon".into(),
            coverage: "inspected".into(),
            query,
            ..Default::default()
        };
        let pixel_hits = findings(&pixel, &BUILTIN);
        assert_eq!(pixel_hits.len(), 1);
        assert_eq!(
            pixel_hits[0]["sensitive_context_fields"],
            json!(["t", "ui"])
        );

        // Non-tracker API route carrying t/u parameters must not trigger sensitive_context_fields.
        let api = Exchange {
            method: "POST".into(),
            host: "api.anthropic.com:443".into(),
            path: "/v1/messages".into(),
            coverage: "inspected".into(),
            query: vec![("t".into(), "1".into()), ("u".into(), "2".into())],
            ..Default::default()
        };
        let api_hits = findings(&api, &BUILTIN);
        assert_eq!(api_hits.len(), 1);
        assert!(api_hits[0].get("sensitive_context_fields").is_none());
    }
}
