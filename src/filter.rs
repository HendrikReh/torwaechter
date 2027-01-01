use crate::policy::Exchange;
use anyhow::{Result, bail, ensure};

pub struct Filter(Vec<Clause>);
struct Clause {
    field: String,
    op: String,
    value: String,
    number: Option<u64>,
}

fn host_only(raw: &str) -> &str {
    let trimmed = raw.rsplit_once('@').map_or(raw, |(_, h)| h);
    if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or(trimmed)
    } else if let Some((h, port)) = trimmed.rsplit_once(':')
        && !h.contains(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        h
    } else {
        trimmed
    }
}

impl Filter {
    pub fn parse(query: &str) -> Result<Self> {
        let mut clauses = Vec::new();
        for part in query
            .split(" and ")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let mut words = part.splitn(3, ' ');
            let field = words.next().unwrap();
            let op = words.next().unwrap_or("");
            let raw = words.next().unwrap_or("");
            // A fully quoted value may escape embedded quotes as \".
            let unescaped;
            let value = if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
                unescaped = raw[1..raw.len() - 1].replace("\\\"", "\"");
                unescaped.as_str()
            } else {
                raw.trim_matches('"')
            };
            let number = match field {
                "response.status" | "duration" | "response.size" | "request.size" => {
                    ensure!(
                        matches!(op, ">" | "<" | ">=" | "<=" | "==" | "!="),
                        "expected numeric comparison"
                    );
                    let digits = value.trim_end_matches(char::is_alphabetic);
                    let multiplier = match &value[digits.len()..] {
                        "" | "ms" => 1,
                        "s" | "KB" => 1000,
                        "MB" => 1000000,
                        _ => bail!("unknown unit"),
                    };
                    Some(
                        digits
                            .parse::<u64>()?
                            .checked_mul(multiplier)
                            .ok_or_else(|| anyhow::anyhow!("too large"))?,
                    )
                }
                "method" | "host" | "path" | "coverage" | "protocol" | "privacy.category"
                | "session" | "app" | "process" | "text" => {
                    ensure!(
                        matches!(op, "==" | "!=" | "endswith" | "contains")
                            || (field == "text" && op == "matches" && !value.is_empty()),
                        "expected string comparison"
                    );
                    None
                }
                _ => bail!("unknown filter field {field}"),
            };
            clauses.push(Clause {
                field: field.into(),
                op: op.into(),
                value: value.to_lowercase(),
                number,
            })
        }
        ensure!(
            clauses.iter().filter(|c| c.op == "matches").count() <= 1,
            "use one full-text phrase per filter"
        );
        Ok(Self(clauses))
    }
    pub fn phrase(&self) -> Option<String> {
        self.0
            .iter()
            .find(|c| c.field == "text" && c.op == "matches")
            .map(|c| format!("\"{}\"", c.value.replace('"', "\"\"")))
    }
    pub fn matches(&self, r: &Exchange) -> bool {
        self.0.iter().all(|c| {
            if let Some(n) = c.number {
                let v = match c.field.as_str() {
                    "response.status" => u64::from(r.status),
                    "duration" => r.duration_ms,
                    "request.size" => r.request.bytes,
                    _ => r.response.bytes,
                };
                match c.op.as_str() {
                    ">" => v > n,
                    "<" => v < n,
                    ">=" => v >= n,
                    "<=" => v <= n,
                    "!=" => v != n,
                    _ => v == n,
                }
            } else {
                if c.op == "matches" {
                    return true;
                }
                let text;
                let v = match c.field.as_str() {
                    "privacy.category" => {
                        text = crate::analysis::findings(r, &crate::analysis::BUILTIN)
                            .iter()
                            .filter_map(|x| x["category"].as_str())
                            .collect::<Vec<_>>()
                            .join(",");
                        &text
                    }
                    "method" => &r.method,
                    "host" => {
                        if c.value.contains(':') {
                            &r.host
                        } else {
                            host_only(&r.host)
                        }
                    }
                    "path" => &r.path,
                    "protocol" => &r.protocol,
                    "coverage" => &r.coverage,
                    "session" => &r.session,
                    "app" => r.client.as_ref().map_or("", |c| c.app.as_str()),
                    "process" => r.client.as_ref().map_or("", |c| c.process.as_str()),
                    _ => {
                        text = serde_json::to_string(r).unwrap_or_default();
                        &text
                    }
                }
                .to_lowercase();
                match c.op.as_str() {
                    "contains" => v.contains(&c.value),
                    "endswith" => v.ends_with(&c.value),
                    "!=" => v != c.value,
                    _ => v == c.value,
                }
            }
        })
    }
}
#[test]
fn quoted_values_unescape_embedded_quotes() {
    let quoted = Exchange {
        client: Some(crate::policy::ClientInfo {
            app: "Say \"Hi\"".into(),
            process: "say".into(),
            pid: 1,
        }),
        ..Default::default()
    };
    assert!(
        Filter::parse(r#"app == "say \"hi\"""#)
            .unwrap()
            .matches(&quoted)
    );
    assert!(
        Filter::parse(r#"app == "Claude Code""#)
            .unwrap()
            .matches(&Exchange {
                client: Some(crate::policy::ClientInfo {
                    app: "Claude Code".into(),
                    process: "claude".into(),
                    pid: 2,
                }),
                ..Default::default()
            })
    );
}

#[test]
fn compound() {
    let r = Exchange {
        method: "get".into(),
        duration_ms: 1500,
        ..Default::default()
    };
    assert!(
        Filter::parse("method == GET and duration > 1s")
            .unwrap()
            .matches(&r)
    );
    assert!(!Filter::parse("response.status >= 400").unwrap().matches(&r));
    assert!(Filter::parse("host > 1").is_err());
}

#[test]
fn client_app_and_process_filters() {
    use crate::policy::ClientInfo;

    let claude = Exchange {
        client: Some(ClientInfo {
            app: "Claude Code".into(),
            process: "claude".into(),
            pid: 4242,
        }),
        ..Default::default()
    };
    let unknown = Exchange::default();

    assert!(
        Filter::parse("app == \"Claude Code\"")
            .unwrap()
            .matches(&claude)
    );
    assert!(Filter::parse("app contains code").unwrap().matches(&claude));
    assert!(Filter::parse("app endswith CODE").unwrap().matches(&claude));
    assert!(Filter::parse("app != Safari").unwrap().matches(&claude));
    assert!(Filter::parse("process == CLAUDE").unwrap().matches(&claude));
    assert!(
        Filter::parse("process contains lau and app != Safari")
            .unwrap()
            .matches(&claude)
    );
    assert!(
        !Filter::parse("app == \"Claude Code\"")
            .unwrap()
            .matches(&unknown)
    );
    assert!(Filter::parse("app == \"\"").unwrap().matches(&unknown));
    assert!(
        Filter::parse("process != claude")
            .unwrap()
            .matches(&unknown)
    );
    assert!(Filter::parse("app > 1").is_err());
    assert!(Filter::parse("process matches claude").is_err());
}

#[test]
fn host_filter_ignores_port_when_filter_omits_port() {
    let tunnel = Exchange {
        method: "CONNECT".into(),
        host: "api.anthropic.com:443".into(),
        ..Default::default()
    };
    let loopback = Exchange {
        method: "GET".into(),
        host: "127.0.0.1:56789".into(),
        ..Default::default()
    };
    assert!(
        Filter::parse("host == api.anthropic.com")
            .unwrap()
            .matches(&tunnel)
    );
    assert!(
        Filter::parse("host endswith anthropic.com")
            .unwrap()
            .matches(&tunnel)
    );
    assert!(
        Filter::parse("host == api.anthropic.com:443")
            .unwrap()
            .matches(&tunnel)
    );
    assert!(
        !Filter::parse("host == api.anthropic.com:8443")
            .unwrap()
            .matches(&tunnel)
    );
    assert!(
        Filter::parse("host == 127.0.0.1")
            .unwrap()
            .matches(&loopback)
    );
}
