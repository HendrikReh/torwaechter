//! Full-database traffic aggregation for the App Traffic Visualizer.
use crate::{
    analysis::{self, BUILTIN},
    filter::Filter,
    policy::Exchange,
    store::Store,
    tls::Failure as TlsFailure,
};
use anyhow::{Result, ensure};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

#[derive(Serialize)]
struct StatsReport {
    records: u64,
    outbound_bytes: u64,
    inbound_bytes: u64,
    inspected_outbound_bytes: u64,
    inspected_inbound_bytes: u64,
    tunnel_outbound_bytes: u64,
    tunnel_inbound_bytes: u64,
    coverage: BTreeMap<String, u64>,
    tls_failures: BTreeMap<TlsFailure, u64>,
    tunnel_resets: BTreeMap<&'static str, u64>,
    apps: Vec<AppStats>,
    categories: Vec<CategoryStats>,
    hosts: Vec<HostStats>,
    timeline: Vec<TimelineBucket>,
}

#[derive(Serialize)]
struct AppStats {
    app: String,
    requests: u64,
    outbound_bytes: u64,
    inbound_bytes: u64,
    findings: u64,
    processes: Vec<String>,
}

#[derive(Default)]
struct AppAcc {
    requests: u64,
    outbound_bytes: u64,
    inbound_bytes: u64,
    findings: u64,
    processes: BTreeSet<String>,
}

#[derive(Serialize)]
struct CategoryStats {
    category: String,
    requests: u64,
    outbound_bytes: u64,
    inbound_bytes: u64,
}

#[derive(Default)]
struct CategoryAcc {
    requests: u64,
    outbound_bytes: u64,
    inbound_bytes: u64,
}

#[derive(Serialize)]
struct HostStats {
    host: String,
    category: String,
    requests: u64,
    inspected_requests: u64,
    tunnel_requests: u64,
    error_requests: u64,
    outbound_bytes: u64,
    inbound_bytes: u64,
    inspected_outbound_bytes: u64,
    inspected_inbound_bytes: u64,
    tunnel_outbound_bytes: u64,
    tunnel_inbound_bytes: u64,
    findings: u64,
}

struct HostAcc {
    category: String,
    requests: u64,
    inspected_requests: u64,
    tunnel_requests: u64,
    error_requests: u64,
    outbound_bytes: u64,
    inbound_bytes: u64,
    inspected_outbound_bytes: u64,
    inspected_inbound_bytes: u64,
    tunnel_outbound_bytes: u64,
    tunnel_inbound_bytes: u64,
    findings: u64,
}

impl Default for HostAcc {
    fn default() -> Self {
        Self {
            category: "other".into(),
            requests: 0,
            inspected_requests: 0,
            tunnel_requests: 0,
            error_requests: 0,
            outbound_bytes: 0,
            inbound_bytes: 0,
            inspected_outbound_bytes: 0,
            inspected_inbound_bytes: 0,
            tunnel_outbound_bytes: 0,
            tunnel_inbound_bytes: 0,
            findings: 0,
        }
    }
}

#[derive(Default, Serialize)]
struct TimelineBucket {
    bucket_ms: i64,
    outbound_bytes: u64,
    inbound_bytes: u64,
    inspected_outbound_bytes: u64,
    inspected_inbound_bytes: u64,
    tunnel_outbound_bytes: u64,
    tunnel_inbound_bytes: u64,
    requests: u64,
    findings: u64,
    errors: u64,
}

pub fn normalize_host(raw: &str) -> String {
    raw.parse::<hyper::http::uri::Authority>()
        .map(|a| a.host().to_ascii_lowercase())
        .unwrap_or_else(|_| raw.to_ascii_lowercase())
}

pub const CATEGORY_PRIORITY: &[&str] = &[
    "fingerprinting",
    "opaque-payload",
    "telemetry",
    "error-reporting",
    "sdk",
    "configuration",
    "api",
    "other",
];

fn category_rank(category: &str) -> u8 {
    if category == "other" {
        return 0;
    }
    CATEGORY_PRIORITY
        .iter()
        .position(|&c| c == category)
        .map_or(1, |idx| (CATEGORY_PRIORITY.len() - idx) as u8)
}

fn promote_category(current: &mut String, candidate: &str) {
    if category_rank(candidate) > category_rank(current) {
        current.clear();
        current.push_str(candidate);
    }
}

fn app_label(r: &Exchange) -> &str {
    r.client
        .as_ref()
        .map(|c| c.app.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("Unknown")
}

fn is_tunnel(coverage: &str) -> bool {
    coverage.starts_with("tunnel")
}

fn is_inspected(coverage: &str) -> bool {
    matches!(
        coverage,
        "inspected" | "metadata" | "websocket" | "websocket-interrupted" | "imported"
    )
}

fn is_error(r: &Exchange) -> bool {
    r.status >= 400
        || r.tls_failure.is_some()
        || r.tunnel_failure.is_some()
        || matches!(
            r.coverage.as_str(),
            "upstream-error"
                | "timeout"
                | "connect-error"
                | "interrupted"
                | "tls-handshake-failed"
                | "tunnel-error"
                | "tunnel-drain-timeout"
                | "tunnel-interrupted"
                | "websocket-interrupted"
        )
}

pub fn report(
    db: &Store,
    session: Option<&str>,
    app: Option<&str>,
    filter: &str,
    bucket_ms: u64,
    extra_rules: Option<&Path>,
) -> Result<Value> {
    ensure!(bucket_ms > 0, "bucket_ms must be positive");
    let step = i64::try_from(bucket_ms).map_err(|_| anyhow::anyhow!("bucket_ms too large"))?;
    let predicate = Filter::parse(filter)?;
    let additional = analysis::load_rules(extra_rules)?;

    let mut records = 0u64;
    let mut outbound_bytes = 0u64;
    let mut inbound_bytes = 0u64;
    let mut inspected_outbound_bytes = 0u64;
    let mut inspected_inbound_bytes = 0u64;
    let mut tunnel_outbound_bytes = 0u64;
    let mut tunnel_inbound_bytes = 0u64;
    let mut coverage = BTreeMap::<String, u64>::new();
    let mut tls_failures = BTreeMap::<TlsFailure, u64>::new();
    let mut tunnel_resets = BTreeMap::<&'static str, u64>::new();
    let mut apps_map = BTreeMap::<String, AppAcc>::new();
    let mut categories_map = BTreeMap::<String, CategoryAcc>::new();
    let mut hosts_map = BTreeMap::<String, HostAcc>::new();
    let mut timeline_map = BTreeMap::<i64, TimelineBucket>::new();

    db.search(session, u32::MAX, &predicate, |r| {
        let label = app_label(&r);
        if let Some(wanted) = app
            && !label.eq_ignore_ascii_case(wanted)
        {
            return Ok(());
        }

        let out = r.request.bytes;
        let inp = r.response.bytes;
        let tunnel = is_tunnel(&r.coverage);
        let inspected = is_inspected(&r.coverage);
        let error = is_error(&r);

        let mut finding_count = 0u64;
        let mut record_category = String::from("other");
        for f in analysis::findings_with_extra(&r, &BUILTIN, &additional) {
            finding_count += 1;
            if let Some(cat) = f["category"].as_str() {
                promote_category(&mut record_category, cat);
            }
        }

        records += 1;
        outbound_bytes = outbound_bytes.saturating_add(out);
        inbound_bytes = inbound_bytes.saturating_add(inp);
        if tunnel {
            tunnel_outbound_bytes = tunnel_outbound_bytes.saturating_add(out);
            tunnel_inbound_bytes = tunnel_inbound_bytes.saturating_add(inp);
        } else {
            inspected_outbound_bytes = inspected_outbound_bytes.saturating_add(out);
            inspected_inbound_bytes = inspected_inbound_bytes.saturating_add(inp);
        }

        *coverage.entry(r.coverage.clone()).or_insert(0) += 1;
        if let Some(reason) = r.tls_failure {
            *tls_failures.entry(reason).or_insert(0) += 1;
        }
        if let Some(side) = r.tunnel_failure.and_then(|f| f.reset_side()) {
            *tunnel_resets.entry(side).or_insert(0) += 1;
        }

        let app_entry = apps_map.entry(label.to_owned()).or_default();
        app_entry.requests += 1;
        app_entry.outbound_bytes = app_entry.outbound_bytes.saturating_add(out);
        app_entry.inbound_bytes = app_entry.inbound_bytes.saturating_add(inp);
        app_entry.findings = app_entry.findings.saturating_add(finding_count);
        if let Some(client) = &r.client
            && !client.process.is_empty()
        {
            app_entry.processes.insert(client.process.clone());
        }

        let cat_entry = categories_map.entry(record_category.clone()).or_default();
        cat_entry.requests += 1;
        cat_entry.outbound_bytes = cat_entry.outbound_bytes.saturating_add(out);
        cat_entry.inbound_bytes = cat_entry.inbound_bytes.saturating_add(inp);

        let host_key = normalize_host(&r.host);
        let host_entry = hosts_map.entry(host_key).or_default();
        promote_category(&mut host_entry.category, &record_category);
        host_entry.requests += 1;
        if inspected {
            host_entry.inspected_requests += 1;
        }
        if tunnel {
            host_entry.tunnel_requests += 1;
            host_entry.tunnel_outbound_bytes = host_entry.tunnel_outbound_bytes.saturating_add(out);
            host_entry.tunnel_inbound_bytes = host_entry.tunnel_inbound_bytes.saturating_add(inp);
        } else {
            host_entry.inspected_outbound_bytes =
                host_entry.inspected_outbound_bytes.saturating_add(out);
            host_entry.inspected_inbound_bytes =
                host_entry.inspected_inbound_bytes.saturating_add(inp);
        }
        if error {
            host_entry.error_requests += 1;
        }
        host_entry.outbound_bytes = host_entry.outbound_bytes.saturating_add(out);
        host_entry.inbound_bytes = host_entry.inbound_bytes.saturating_add(inp);
        host_entry.findings = host_entry.findings.saturating_add(finding_count);

        let bucket_start = r.time.div_euclid(step) * step;
        let bucket = timeline_map
            .entry(bucket_start)
            .or_insert_with(|| TimelineBucket {
                bucket_ms: bucket_start,
                ..Default::default()
            });
        bucket.requests += 1;
        bucket.outbound_bytes = bucket.outbound_bytes.saturating_add(out);
        bucket.inbound_bytes = bucket.inbound_bytes.saturating_add(inp);
        if tunnel {
            bucket.tunnel_outbound_bytes = bucket.tunnel_outbound_bytes.saturating_add(out);
            bucket.tunnel_inbound_bytes = bucket.tunnel_inbound_bytes.saturating_add(inp);
        } else {
            bucket.inspected_outbound_bytes = bucket.inspected_outbound_bytes.saturating_add(out);
            bucket.inspected_inbound_bytes = bucket.inspected_inbound_bytes.saturating_add(inp);
        }
        bucket.findings = bucket.findings.saturating_add(finding_count);
        if error {
            bucket.errors += 1;
        }

        Ok(())
    })?;

    let mut apps: Vec<AppStats> = apps_map
        .into_iter()
        .map(|(app, acc)| AppStats {
            app,
            requests: acc.requests,
            outbound_bytes: acc.outbound_bytes,
            inbound_bytes: acc.inbound_bytes,
            findings: acc.findings,
            processes: acc.processes.into_iter().collect(),
        })
        .collect();
    apps.sort_by(|a, b| {
        b.outbound_bytes
            .saturating_add(b.inbound_bytes)
            .cmp(&a.outbound_bytes.saturating_add(a.inbound_bytes))
            .then_with(|| b.requests.cmp(&a.requests))
            .then_with(|| a.app.cmp(&b.app))
    });

    let mut categories: Vec<CategoryStats> = categories_map
        .into_iter()
        .map(|(category, acc)| CategoryStats {
            category,
            requests: acc.requests,
            outbound_bytes: acc.outbound_bytes,
            inbound_bytes: acc.inbound_bytes,
        })
        .collect();
    categories.sort_by(|a, b| {
        b.outbound_bytes
            .saturating_add(b.inbound_bytes)
            .cmp(&a.outbound_bytes.saturating_add(a.inbound_bytes))
            .then_with(|| b.requests.cmp(&a.requests))
            .then_with(|| a.category.cmp(&b.category))
    });

    let mut hosts: Vec<HostStats> = hosts_map
        .into_iter()
        .map(|(host, acc)| HostStats {
            host,
            category: acc.category,
            requests: acc.requests,
            inspected_requests: acc.inspected_requests,
            tunnel_requests: acc.tunnel_requests,
            error_requests: acc.error_requests,
            outbound_bytes: acc.outbound_bytes,
            inbound_bytes: acc.inbound_bytes,
            inspected_outbound_bytes: acc.inspected_outbound_bytes,
            inspected_inbound_bytes: acc.inspected_inbound_bytes,
            tunnel_outbound_bytes: acc.tunnel_outbound_bytes,
            tunnel_inbound_bytes: acc.tunnel_inbound_bytes,
            findings: acc.findings,
        })
        .collect();
    hosts.sort_by(|a, b| {
        b.outbound_bytes
            .saturating_add(b.inbound_bytes)
            .cmp(&a.outbound_bytes.saturating_add(a.inbound_bytes))
            .then_with(|| b.requests.cmp(&a.requests))
            .then_with(|| a.host.cmp(&b.host))
    });

    let timeline: Vec<TimelineBucket> = timeline_map.into_values().collect();

    Ok(serde_json::to_value(StatsReport {
        records,
        outbound_bytes,
        inbound_bytes,
        inspected_outbound_bytes,
        inspected_inbound_bytes,
        tunnel_outbound_bytes,
        tunnel_inbound_bytes,
        coverage,
        tls_failures,
        tunnel_resets,
        apps,
        categories,
        hosts,
        timeline,
    })?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{ClientInfo, Side};
    use serde_json::json;

    struct Sample<'a> {
        session: &'a str,
        time: i64,
        method: &'a str,
        host: &'a str,
        path: &'a str,
        coverage: &'a str,
        status: u16,
        out: u64,
        inp: u64,
        client: Option<ClientInfo>,
    }

    fn exchange(s: Sample<'_>) -> Exchange {
        Exchange {
            session: s.session.into(),
            time: s.time,
            method: s.method.into(),
            host: s.host.into(),
            path: s.path.into(),
            status: s.status,
            coverage: s.coverage.into(),
            client: s.client,
            request: Side {
                bytes: s.out,
                ..Default::default()
            },
            response: Side {
                bytes: s.inp,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn aggregates_all_records_without_cap_and_prioritizes_categories() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut db = Store::keyed(&dir.path().join("stats.db"), "synthetic passphrase", true)?;
        let claude = Some(ClientInfo {
            app: "Claude Code".into(),
            process: "claude".into(),
            pid: 101,
        });
        let curl = Some(ClientInfo {
            app: "curl".into(),
            process: "curl".into(),
            pid: 202,
        });

        db.batch(|dest| {
            // 260 API calls (>250 to verify no cap)
            for i in 0..260 {
                dest.add(&exchange(Sample {
                    session: "s1",
                    time: 10_000 + (i % 2) * 5_000,
                    method: "POST",
                    host: "api.anthropic.com:443",
                    path: "/v1/messages",
                    coverage: "inspected",
                    status: 200,
                    out: 100,
                    inp: 400,
                    client: claude.clone(),
                }))?;
            }
            // Event logging telemetry on the same host (should promote host category from api -> telemetry)
            dest.add(&exchange(Sample {
                session: "s1",
                time: 15_100,
                method: "POST",
                host: "api.anthropic.com:443",
                path: "/api/event_logging/batch",
                coverage: "inspected",
                status: 200,
                out: 50,
                inp: 20,
                client: claude.clone(),
            }))?;
            // Opaque tunnel from another app
            dest.add(&exchange(Sample {
                session: "s1",
                time: 20_500,
                method: "CONNECT",
                host: "github.com:443",
                path: "",
                coverage: "tunnel",
                status: 0,
                out: 300,
                inp: 700,
                client: curl.clone(),
            }))?;
            // Sentry error reporting with HTTP 500
            dest.add(&exchange(Sample {
                session: "s1",
                time: 20_900,
                method: "POST",
                host: "o1158394.ingest.sentry.io:443",
                path: "/api/1/envelope/",
                coverage: "inspected",
                status: 500,
                out: 80,
                inp: 40,
                client: claude.clone(),
            }))?;
            Ok(())
        })?;

        let out = report(&db, Some("s1"), None, "", 5000, None)?;
        assert_eq!(out["records"], json!(263));
        assert_eq!(out["outbound_bytes"], json!(260 * 100 + 50 + 300 + 80));
        assert_eq!(out["inbound_bytes"], json!(260 * 400 + 20 + 700 + 40));
        assert_eq!(out["inspected_outbound_bytes"], json!(260 * 100 + 50 + 80));
        assert_eq!(out["inspected_inbound_bytes"], json!(260 * 400 + 20 + 40));
        assert_eq!(out["tunnel_outbound_bytes"], json!(300));
        assert_eq!(out["tunnel_inbound_bytes"], json!(700));

        // Hosts sorted by total bytes desc: api.anthropic.com > github.com > sentry
        let hosts = out["hosts"].as_array().unwrap();
        assert_eq!(hosts.len(), 3);
        assert_eq!(hosts[0]["host"], json!("api.anthropic.com"));
        assert_eq!(hosts[0]["category"], json!("telemetry"));
        assert_eq!(hosts[0]["requests"], json!(261));
        assert_eq!(hosts[0]["inspected_requests"], json!(261));
        assert_eq!(hosts[0]["findings"], json!(261));

        assert_eq!(hosts[1]["host"], json!("github.com"));
        assert_eq!(hosts[1]["category"], json!("other"));
        assert_eq!(hosts[1]["tunnel_requests"], json!(1));
        assert_eq!(hosts[1]["tunnel_outbound_bytes"], json!(300));
        assert_eq!(hosts[1]["tunnel_inbound_bytes"], json!(700));

        assert_eq!(hosts[2]["host"], json!("o1158394.ingest.sentry.io"));
        assert_eq!(hosts[2]["category"], json!("error-reporting"));
        assert_eq!(hosts[2]["error_requests"], json!(1));

        // Apps sorted by total bytes desc
        let apps = out["apps"].as_array().unwrap();
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0]["app"], json!("Claude Code"));
        assert_eq!(apps[0]["processes"], json!(["claude"]));
        assert_eq!(apps[1]["app"], json!("curl"));

        // Timeline sorted by bucket_ms asc: 10_000, 15_000, 20_000
        let timeline = out["timeline"].as_array().unwrap();
        assert_eq!(timeline.len(), 3);
        assert_eq!(timeline[0]["bucket_ms"], json!(10_000));
        assert_eq!(timeline[0]["requests"], json!(130));
        assert_eq!(timeline[1]["bucket_ms"], json!(15_000));
        assert_eq!(timeline[1]["requests"], json!(131));
        assert_eq!(timeline[2]["bucket_ms"], json!(20_000));
        assert_eq!(timeline[2]["requests"], json!(2));
        assert_eq!(timeline[2]["errors"], json!(1));
        assert_eq!(timeline[2]["tunnel_outbound_bytes"], json!(300));

        // App filter works case-insensitively
        let curl_only = report(&db, Some("s1"), Some("CURL"), "", 5000, None)?;
        assert_eq!(curl_only["records"], json!(1));
        assert_eq!(curl_only["tunnel_outbound_bytes"], json!(300));
        Ok(())
    }

    #[test]
    fn category_priority_order_matches_spec() {
        assert_eq!(
            CATEGORY_PRIORITY,
            &[
                "fingerprinting",
                "opaque-payload",
                "telemetry",
                "error-reporting",
                "sdk",
                "configuration",
                "api",
                "other",
            ]
        );
        let mut cat = String::from("other");
        for next in [
            "api",
            "configuration",
            "sdk",
            "error-reporting",
            "telemetry",
            "opaque-payload",
            "fingerprinting",
        ] {
            promote_category(&mut cat, next);
            assert_eq!(cat, next);
        }
        // Lower priority never demotes
        promote_category(&mut cat, "opaque-payload");
        promote_category(&mut cat, "telemetry");
        promote_category(&mut cat, "api");
        promote_category(&mut cat, "other");
        assert_eq!(cat, "fingerprinting");
    }
}
