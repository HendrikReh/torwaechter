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

fn split_token(input: &str) -> (&str, &str) {
    match input.find(char::is_whitespace) {
        Some(idx) => (&input[..idx], &input[idx..]),
        None => (input, ""),
    }
}

/// Finds the byte range of the first unquoted `and` delimiter surrounded by ASCII whitespace.
fn find_and_separator(input: &str) -> Option<(usize, usize)> {
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            let ws_start = i;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if input[i..].starts_with("and") {
                let after_and = i + 3;
                if after_and < bytes.len() && bytes[after_and].is_ascii_whitespace() {
                    return Some((ws_start, after_and));
                }
            }
        } else {
            i += 1;
        }
    }
    None
}

fn parse_quoted_value(input: &str) -> Result<(String, &str)> {
    let mut chars = input[1..].char_indices();
    let mut out = String::new();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '\\' => match chars.next() {
                Some((_, '"')) => out.push('"'),
                Some((_, '\\')) => out.push('\\'),
                Some((_, other)) => {
                    out.push('\\');
                    out.push(other);
                }
                None => bail!("unterminated quoted filter value"),
            },
            '"' => {
                let rest = &input[1 + idx + 1..];
                ensure!(
                    rest.is_empty() || rest.starts_with(char::is_whitespace),
                    "unexpected characters after quoted filter value"
                );
                return Ok((out, rest));
            }
            other => out.push(other),
        }
    }
    bail!("unterminated quoted filter value")
}

impl Filter {
    pub fn parse(query: &str) -> Result<Self> {
        let mut clauses = Vec::new();
        let mut rest = query.trim();
        while !rest.is_empty() {
            let (field, after_field) = split_token(rest);
            let after_field = after_field.trim_start();
            let (op, after_op) = split_token(after_field);
            let after_op = after_op.trim_start();
            let value = if after_op.starts_with('"') {
                let (parsed, trailing) = parse_quoted_value(after_op)?;
                let trailing = trailing.trim_start();
                if trailing.is_empty() {
                    rest = "";
                } else {
                    let Some(after_and) = trailing.strip_prefix("and") else {
                        bail!("expected 'and' between filter clauses");
                    };
                    ensure!(
                        after_and.starts_with(char::is_whitespace),
                        "expected 'and' between filter clauses"
                    );
                    rest = after_and.trim_start();
                }
                parsed
            } else if let Some((sep_start, sep_end)) = find_and_separator(after_op) {
                let raw = after_op[..sep_start].trim_end();
                rest = after_op[sep_end..].trim_start();
                raw.to_owned()
            } else {
                let raw = after_op.trim_end();
                rest = "";
                raw.to_owned()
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
        Filter::parse(r#"app ==  "Claude Code""#)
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
    let with_and = Exchange {
        method: "GET".into(),
        client: Some(crate::policy::ClientInfo {
            app: "Search and Rescue".into(),
            process: "sar".into(),
            pid: 3,
        }),
        ..Default::default()
    };
    assert!(
        Filter::parse(r#"app == "Search and Rescue" and method == GET"#)
            .unwrap()
            .matches(&with_and)
    );
    let with_backslash = Exchange {
        client: Some(crate::policy::ClientInfo {
            app: r#"A\B "C""#.into(),
            process: "ab".into(),
            pid: 4,
        }),
        ..Default::default()
    };
    assert!(
        Filter::parse(r#"app == "A\\B \"C\"""#)
            .unwrap()
            .matches(&with_backslash)
    );
    assert!(Filter::parse(r#"app == "unclosed"#).is_err());
    assert!(Filter::parse(r#"app == "say \"hi\""#).is_err());
    assert!(Filter::parse(r#"app == "ok" extra"#).is_err());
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
