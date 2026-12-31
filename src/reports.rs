use crate::{
    analysis,
    policy::{Exchange, Policy, Profile, Side},
    store::{Store, now, random_id},
};
use anyhow::{Context, Result, bail, ensure};
use clap::{Args, ValueEnum};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq)]
pub enum Format {
    Json,
    Jsonl,
    Har,
    Csv,
    Html,
    Archive,
}
#[derive(Args)]
pub struct Export {
    #[arg(long)]
    session: String,
    #[arg(long, value_enum)]
    format: Format,
    /// Omit this option to preview the redaction policy without writing a file.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Retain the host and path. Review them for private details before sharing.
    #[arg(long)]
    keep_routes: bool,
}

#[derive(Default)]
struct Stats {
    requests: u64,
    bytes: u64,
    fields: BTreeMap<String, BTreeSet<String>>,
}
fn stats(db: &Store, id: &str) -> Result<BTreeMap<String, Stats>> {
    let mut map = BTreeMap::<String, Stats>::new();
    db.visit(Some(id), u32::MAX, |r| {
        let row = map
            .entry(format!("{} {}{}", r.method, r.host, r.path))
            .or_default();
        row.requests += 1;
        row.bytes = row
            .bytes
            .saturating_add(r.request.bytes)
            .saturating_add(r.response.bytes);
        for (k, v) in r.query {
            row.fields.entry(k).or_default().insert(v);
        }
        Ok(())
    })?;
    ensure!(!map.is_empty(), "session has no records");
    Ok(map)
}
pub fn compare(db: &Store, first: &str, second: &str) -> Result<Value> {
    let a = stats(db, first)?;
    let b = stats(db, second)?;
    let mut rows = vec![];
    let empty = Stats::default();
    for route in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
        let left = a.get(route).unwrap_or(&empty);
        let right = b.get(route).unwrap_or(&empty);
        let mut diff = json!({"route":route,"requests":[left.requests,right.requests],"bytes":[left.bytes,right.bytes],
            "added":[],"removed":[],"stable":[],"changed":[],"withheld":[]});
        for key in left
            .fields
            .keys()
            .chain(right.fields.keys())
            .collect::<BTreeSet<_>>()
        {
            let state = match (left.fields.get(key), right.fields.get(key)) {
                (None, _) => "added",
                (_, None) => "removed",
                (Some(x), Some(y)) if x.contains("[redacted]") || y.contains("[redacted]") => {
                    "withheld"
                }
                (Some(x), Some(y)) if x == y && x.len() == 1 => "stable",
                _ => "changed",
            };
            diff[state].as_array_mut().unwrap().push(json!(key));
        }
        rows.push(diff)
    }
    Ok(Value::Array(rows))
}
fn archive(path: &Path, new: bool) -> Result<Store> {
    let key = Zeroizing::new(
        std::env::var("TORWAECHTER_ARCHIVE_KEY")
            .context("provide a separate TORWAECHTER_ARCHIVE_KEY")?,
    );
    ensure!(key.len() >= 16, "archive passphrase too short");
    ensure!(
        if new { !path.exists() } else { path.is_file() },
        "archive path unavailable"
    );
    Store::keyed(path, &key, new)
}
fn sanitized(mut r: Exchange, keep: bool) -> Exchange {
    r.session = "export".into();
    r.client = None;
    r.request = Side {
        bytes: r.request.bytes,
        ..Default::default()
    };
    r.response = Side {
        bytes: r.response.bytes,
        ..Default::default()
    };
    if !keep {
        r.host = "redacted.invalid".into();
        r.path = "/".into();
    }
    for (key, value) in &mut r.query {
        if !analysis::KEYS.split_whitespace().any(|k| k == key) {
            *key = "other".into()
        }
        *value = "[redacted]".into()
    }
    r
}
fn har(r: &Exchange) -> Result<Value> {
    let stamp = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(r.time) * 1_000_000)?
        .format(&time::format_description::well_known::Rfc3339)?;
    let scheme = if r.scheme == "http" { "http" } else { "https" };
    Ok(json!({"startedDateTime":stamp,"time":r.duration_ms,
        "request":{"method":r.method,"url":format!("{scheme}://{}{}",r.host,r.path),"httpVersion":r.protocol,
         "headers":[],"cookies":[],"queryString":r.query.iter().map(|(k,v)|json!({"name":k,"value":v})).collect::<Vec<_>>(),
         "headersSize":-1,"bodySize":r.request.bytes},
        "response":{"status":r.status,"statusText":"","httpVersion":r.protocol,"headers":[],"cookies":[],
         "content":{"size":r.response.bytes,"mimeType":"application/octet-stream"},"redirectURL":"","headersSize":-1,"bodySize":r.response.bytes},
        "cache":{},"timings":{"send":0,"wait":r.duration_ms,"receive":0}}))
}
fn safe_cell(s: &str) -> String {
    if s.trim_start().starts_with(['=', '+', '-', '@']) || s.starts_with(['\t', '\r', '\n']) {
        format!("'{s}")
    } else {
        s.to_owned()
    }
}
fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
pub fn export(db: &Store, options: Export) -> Result<()> {
    let Some(path) = options.out else {
        let mut n = 0u64;
        db.visit(Some(&options.session), u32::MAX, |_| {
            n += 1;
            Ok(())
        })?;
        println!(
            "{}",
            json!({"records":n,"keeps_routes":options.keep_routes||options.format==Format::Archive,
          "retains_local_record":options.format==Format::Archive,"format":format!("{:?}",options.format)})
        );
        return Ok(());
    };
    if options.format == Format::Archive {
        let dest = archive(&path, true)?;
        return db.visit(Some(&options.session), u32::MAX, |r| dest.add(&r));
    }
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    let mut first = true;
    match options.format {
        Format::Json => write!(file, "[")?,
        Format::Har => file.write_all(r#"{"log":{"version":"1.2","creator":{"name":"Torwaechter","version":"0.1"},"entries":["#.as_bytes())?,
        Format::Csv => writeln!(file, "time,method,host,path,status,duration_ms,coverage")?,
        Format::Html => file.write_all(r#"<!doctype html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>Torwächter audit</title><style>body{margin:4vw;font:16px system-ui;color:#183345}article{padding:1em;border-bottom:1px solid #ccc}code{overflow-wrap:anywhere}</style><h1>Torwächter audit</h1><p>Recorded exchanges only. Route matches are inferences. Encrypted tunnels have no payload visibility.</p>"#.as_bytes())?,
        _ => (),
    }
    db.visit(Some(&options.session), u32::MAX, |source| {
        let findings = analysis::findings(&source, &analysis::BUILTIN);
        let r = sanitized(source, options.keep_routes);
        if !first && matches!(options.format, Format::Json | Format::Har) {
            write!(file, ",")?
        }
        first = false;
        match options.format {
            Format::Json | Format::Jsonl => writeln!(file, "{}", serde_json::to_string(&r)?)?,
            Format::Har => writeln!(file, "{}", har(&r)?)?,
            Format::Csv => {
                let mut csv = csv::WriterBuilder::new()
                    .has_headers(false)
                    .from_writer(&mut file);
                csv.serialize((
                    r.time,
                    safe_cell(&r.method),
                    safe_cell(&r.host),
                    safe_cell(&r.path),
                    r.status,
                    r.duration_ms,
                    safe_cell(&r.coverage),
                ))?;
                csv.flush()?;
            }
            Format::Html => {
                write!(
                    file,
                    "<article><b>{} {}{}</b> · {} · {} ms · {}",
                    escape(&r.method),
                    escape(&r.host),
                    escape(&r.path),
                    r.status,
                    r.duration_ms,
                    escape(&r.coverage)
                )?;
                for f in findings {
                    write!(
                        file,
                        "<p>{} ({})</p><code>{}</code>",
                        escape(f["inference"].as_str().unwrap_or_default()),
                        escape(f["confidence"].as_str().unwrap_or_default()),
                        escape(
                            &r.query
                                .iter()
                                .map(|(k, _)| k.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    )?;
                }
                writeln!(file, "</article>")?
            }
            Format::Archive => unreachable!(),
        }
        Ok(())
    })?;
    match options.format {
        Format::Json => write!(file, "]")?,
        Format::Har => write!(file, "]}}}}")?,
        _ => (),
    }
    Ok(())
}
pub fn import(db: &mut Store, path: &Path, format: Format) -> Result<String> {
    ensure!(path.is_file(), "input must be a regular file");
    let id = random_id()?[..16].to_owned();
    let policy = Policy {
        profile: Profile::Audit,
        redact: vec![],
        include: vec![],
    };
    let mut rows = vec![];
    if format == Format::Archive {
        let src = archive(path, false)?;
        db.batch(|dest| {
            src.visit(None, u32::MAX, |mut r| {
                r.session = id.clone();
                dest.add(&r)
            })
        })?;
        return Ok(id);
    }
    ensure!(
        path.metadata()?.len() <= 32 * 1024 * 1024,
        "public import limit is 32 MiB"
    );
    let s = std::fs::read_to_string(path)?;
    match format {
        Format::Json => rows = serde_json::from_str::<Vec<Exchange>>(&s)?,
        Format::Jsonl => {
            for line in s.lines() {
                rows.push(serde_json::from_str(line)?)
            }
        }
        Format::Csv => {
            for record in csv::Reader::from_reader(s.as_bytes()).deserialize() {
                let (time, method, host, path, status, duration_ms, _): (
                    i64,
                    String,
                    String,
                    String,
                    u16,
                    u64,
                    String,
                ) = record?;
                rows.push(Exchange {
                    time,
                    method,
                    host,
                    path,
                    status,
                    duration_ms,
                    ..Default::default()
                });
            }
        }
        Format::Har => {
            let value: Value = serde_json::from_str(&s)?;
            for e in value["log"]["entries"]
                .as_array()
                .context("missing HAR entries")?
            {
                let u = e["request"]["url"]
                    .as_str()
                    .context("missing URL")?
                    .parse::<hyper::Uri>()?;
                let a = u.authority().context("missing host")?;
                ensure!(!a.as_str().contains('@'), "userinfo is not allowed");
                let mut r = Exchange {
                    host: a.to_string(),
                    method: e["request"]["method"].as_str().unwrap_or("GET").into(),
                    time: now(),
                    status: u16::try_from(e["response"]["status"].as_u64().unwrap_or(0))?,
                    ..Default::default()
                };
                policy.target(&u, &mut r);
                if r.query.is_empty()
                    && let Some(q) = e["request"]["queryString"].as_array()
                {
                    r.query = q
                        .iter()
                        .filter_map(|f| {
                            Some((f["name"].as_str()?.into(), f["value"].as_str()?.into()))
                        })
                        .collect()
                }
                rows.push(r)
            }
        }
        _ => bail!("unsupported import format"),
    }
    db.batch(|dest| {
        for mut r in rows {
            r.session = id.clone();
            r.coverage = "imported".into();
            r.request = Side::default();
            r.response = Side::default();
            for (k, v) in &mut r.query {
                *v = policy.value(k, v)
            }
            dest.add(&r)?;
        }
        Ok(())
    })?;
    Ok(id)
}
#[test]
fn hostile_text() {
    assert_eq!(escape("<script>"), "&lt;script&gt;");
    assert_eq!(safe_cell("=1+1"), "'=1+1");
}

#[test]
fn sanitized_strips_client_metadata() {
    use crate::policy::ClientInfo;
    let source = Exchange {
        session: "priv".into(),
        host: "api.anthropic.com:443".into(),
        path: "/v1/messages".into(),
        client: Some(ClientInfo {
            app: "Claude Code".into(),
            process: "claude".into(),
            pid: 9876,
        }),
        ..Default::default()
    };
    let public = sanitized(source.clone(), true);
    assert!(public.client.is_none());
    let serialized = serde_json::to_string(&public).unwrap();
    assert!(!serialized.contains("client"));
    assert!(!serialized.contains("9876"));
    assert!(!serialized.contains("Claude Code"));
}
