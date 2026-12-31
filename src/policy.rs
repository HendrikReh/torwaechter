use clap::{Args, ValueEnum};
use hyper::{HeaderMap, Uri};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Read;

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
    /// Extra header, query or JSON field names to withhold.
    #[arg(long, value_delimiter = ',')]
    pub redact: Vec<String>,
    /// Fields to retain in custom mode. Credential exclusions always win.
    #[arg(long, value_delimiter = ',')]
    pub include: Vec<String>,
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
}
pub const LIMIT: usize = 256 * 1024;
const MASK: &str = "[redacted]";
fn normalized(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase()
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
    fn allowed(&self, k: &str) -> bool {
        !sensitive(k)
            && !self.redact.iter().any(|x| normalized(x) == normalized(k))
            && (self.profile != Profile::Custom
                || self.include.iter().any(|x| x.eq_ignore_ascii_case(k)))
    }
    pub fn value(&self, k: &str, v: &str) -> String {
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
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    if self.allowed(k) {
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
                if s.contains("-----BEGIN")
                    || s.to_ascii_lowercase().contains("bearer ")
                    || s.contains("://") =>
            {
                *s = MASK.into()
            }
            _ => (),
        }
    }
    pub fn finish(&self, side: &mut Side, buf: &[u8], kind: &str, encoding: &str, complete: bool) {
        side.state = if !complete {
            "interrupted"
        } else if side.bytes == 0 {
            "empty"
        } else if self.profile == Profile::Metadata {
            "withheld"
        } else if side.bytes > LIMIT as u64 {
            "over-limit"
        } else {
            "withheld"
        }
        .into();
        if side.state != "withheld" || self.profile == Profile::Metadata {
            return;
        }
        let mut decoded = Vec::new();
        let data = match encoding {
            "gzip" => {
                let mut reader = flate2::read::MultiGzDecoder::new(buf).take(LIMIT as u64 + 1);
                if reader.read_to_end(&mut decoded).is_err() || decoded.len() > LIMIT {
                    side.state = "decode-failed-or-over-limit".into();
                    return;
                }
                &decoded[..]
            }
            "" | "identity" => buf,
            _ => {
                side.state = "unsupported-encoding".into();
                return;
            }
        };
        let mime = kind.split(';').next().unwrap_or("").trim();
        if mime == "text/event-stream" || mime.starts_with("application/grpc") {
            let sse = mime == "text/event-stream";
            side.body = if sse {
                crate::stream::sse(data)
            } else {
                crate::stream::grpc(data)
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
            && let Ok(mut v) = serde_json::from_slice::<Value>(data)
            && (v.is_object() || v.is_array())
        {
            self.clean(&mut v);
            if self.profile == Profile::Audit {
                shape(&mut v);
            }
            side.body = Some(v);
            side.state = "json".into()
        } else if mime == "application/x-www-form-urlencoded" && self.profile != Profile::Audit {
            side.body = Some(Value::Array(
                url::form_urlencoded::parse(data)
                    .map(|(k, v)| serde_json::json!([k, self.value(&k, &v)]))
                    .collect(),
            ));
            side.state = "form".into()
        }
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
    #[test]
    fn custom_cannot_reenable_tokens() {
        let p = Policy {
            profile: Profile::Custom,
            redact: vec!["mine".into()],
            include: vec!["token".into(), "a".into(), "mine".into()],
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
}
