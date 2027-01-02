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

pub const KEYS: &str = include_str!("sift-fields.txt");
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
}
pub static BUILTIN: LazyLock<Vec<Rule>> =
    LazyLock::new(|| serde_json::from_str(include_str!("rules.json")).expect("checked-in rules"));
impl Rule {
    fn observes(&self, r: &Exchange) -> bool {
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
        self.fields
            .iter()
            .filter(|k| r.query.iter().any(|(actual, _)| actual == *k))
            .count()
            >= self.minimum
    }
}
pub fn findings(r: &Exchange, rules: &[Rule]) -> Vec<Value> {
    rules.iter().filter(|rule|rule.observes(r)).map(|rule|{
        let keys:BTreeSet<_>=r.query.iter().map(|(key,_)|key.as_str()).collect();
        let mut result=json!({"inference":rule.label,"category":rule.category,
            "confidence":if rule.minimum>=2{"high"}else{"route-only"},
            "evidence":{"host":r.host,"method":r.method,"path":r.path,"fields":keys,"status":r.status,"coverage":r.coverage}});
        if rule.category=="fingerprinting"{
            let baseline:BTreeSet<_>=KEYS.split_whitespace().collect();
            result["additional_fields"]=json!(keys.difference(&baseline).collect::<Vec<_>>());
            result["missing_fields"]=json!(baseline.difference(&keys).collect::<Vec<_>>());
        }
        result
    }).collect()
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
        for mut f in findings(&r, &BUILTIN)
            .into_iter()
            .chain(findings(&r, &additional))
        {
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
        "omitted":matches.saturating_sub(1000),"scope":"Recorded exchanges only. Route matches do not establish ownership, purpose or complete application coverage."}),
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
        assert!(findings(&r, &BUILTIN).is_empty());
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
}
