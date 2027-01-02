use crate::{
    Record,
    policy::{ClientInfo, Exchange, Policy, Profile, Side},
    store::{Store, now},
    tls,
    tunnel::{self, Phase},
};
use anyhow::{Result, ensure};
use http_body_util::{BodyExt, Empty, combinators::BoxBody};
use hyper::{
    HeaderMap, Method, Request, Response, Uri,
    body::{Body, Bytes, Frame, Incoming, SizeHint},
    http::uri::Authority,
    service::service_fn,
};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashMap},
    convert::Infallible,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, SyncSender},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

type Wire = BoxBody<Bytes, hyper::Error>;
type Reply = Result<Response<Wire>, Infallible>;

#[derive(Clone, Default)]
struct InFlightRegistry {
    next_id: Arc<AtomicU64>,
    entries: Arc<Mutex<HashMap<u64, Arc<InFlightEntry>>>>,
}

struct InFlightEntry {
    host: String,
    tunnel: bool,
    outbound_bytes: Arc<AtomicU64>,
    inbound_bytes: Arc<AtomicU64>,
}

struct InFlightGuard {
    registry: InFlightRegistry,
    id: u64,
    entry: Arc<InFlightEntry>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.registry
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
    }
}

#[derive(Serialize)]
struct InFlightHost {
    host: String,
    active: u64,
    outbound_bytes: u64,
    inbound_bytes: u64,
    tunnel: bool,
}

#[derive(Serialize)]
struct InFlightSnapshot {
    active: u64,
    outbound_bytes: u64,
    inbound_bytes: u64,
    hosts: Vec<InFlightHost>,
}

impl InFlightRegistry {
    fn register(&self, host: &str, tunnel: bool) -> InFlightGuard {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let entry = Arc::new(InFlightEntry {
            host: crate::stats::normalize_host(host),
            tunnel,
            outbound_bytes: Arc::new(AtomicU64::new(0)),
            inbound_bytes: Arc::new(AtomicU64::new(0)),
        });
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, entry.clone());
        InFlightGuard {
            registry: self.clone(),
            id,
            entry,
        }
    }

    fn snapshot(&self) -> InFlightSnapshot {
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let mut active = 0u64;
        let mut outbound_bytes = 0u64;
        let mut inbound_bytes = 0u64;
        let mut by_host = BTreeMap::<(String, bool), (u64, u64, u64)>::new();
        for entry in entries.values() {
            let out = entry.outbound_bytes.load(Ordering::Relaxed);
            let inp = entry.inbound_bytes.load(Ordering::Relaxed);
            active += 1;
            outbound_bytes = outbound_bytes.saturating_add(out);
            inbound_bytes = inbound_bytes.saturating_add(inp);
            let acc = by_host
                .entry((entry.host.clone(), entry.tunnel))
                .or_insert((0, 0, 0));
            acc.0 += 1;
            acc.1 = acc.1.saturating_add(out);
            acc.2 = acc.2.saturating_add(inp);
        }
        let mut hosts: Vec<InFlightHost> = by_host
            .into_iter()
            .map(|((host, tunnel), (active, out, inp))| InFlightHost {
                host,
                active,
                outbound_bytes: out,
                inbound_bytes: inp,
                tunnel,
            })
            .collect();
        hosts.sort_by(|a, b| {
            b.outbound_bytes
                .saturating_add(b.inbound_bytes)
                .cmp(&a.outbound_bytes.saturating_add(a.inbound_bytes))
                .then_with(|| b.active.cmp(&a.active))
                .then_with(|| a.host.cmp(&b.host))
        });
        InFlightSnapshot {
            active,
            outbound_bytes,
            inbound_bytes,
            hosts,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReverseUpstream {
    scheme: String,
    authority: Authority,
    base_path: String,
    display: String,
}

fn parse_reverse_upstream(raw: &str, listen_port: u16) -> Result<ReverseUpstream> {
    let trimmed = raw.trim();
    let uri: Uri = trimmed
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid --reverse-upstream URL"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| anyhow::anyhow!("--reverse-upstream requires an https:// origin"))?;
    let authority = uri
        .authority()
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("--reverse-upstream requires a host authority"))?;
    ensure!(
        !authority.as_str().contains('@'),
        "--reverse-upstream must not contain userinfo"
    );
    ensure!(
        uri.query().is_none(),
        "--reverse-upstream must not include a query string"
    );
    let default_port = match scheme {
        "https" => 443,
        "http" => {
            ensure!(
                is_loopback_host(authority.host()),
                "--reverse-upstream only allows http:// for loopback lab origins; use https:// for remote upstreams"
            );
            80
        }
        _ => anyhow::bail!("--reverse-upstream scheme must be https (or loopback http)"),
    };
    ensure!(
        !loops_to_proxy(&authority, default_port, listen_port),
        "--reverse-upstream must not point back to Torwächter's own listening port"
    );
    let base_path = uri.path().trim_end_matches('/').to_owned();
    let display = format!("{scheme}://{authority}{base_path}");
    Ok(ReverseUpstream {
        scheme: scheme.to_owned(),
        authority,
        base_path,
        display,
    })
}

#[derive(Clone)]
struct Proxy {
    client: Client<HttpsConnector<HttpConnector>, Wire>,
    session: String,
    policy: Arc<Policy>,
    targets: Vec<String>,
    tunnel_without_user_agent: Vec<String>,
    reverse_upstream: Option<ReverseUpstream>,
    schema: Option<prost_reflect::DescriptorPool>,
    tls: Option<TlsAcceptor>,
    tx: SyncSender<Exchange>,
    loss: Arc<AtomicU64>,
    port: u16,
    phase: watch::Receiver<Phase>,
    settle: Option<crate::settle::Tracker>,
    inflight: InFlightRegistry,
    peer_client: Option<Arc<ClientInfo>>,
    /// Keeps the per-connection concurrency slot alive across HTTP upgrades
    /// (CONNECT tunnels, inspected TLS sessions, and WebSocket relays).
    permit: Option<Arc<tokio::sync::OwnedSemaphorePermit>>,
}
struct Pending {
    row: Mutex<Exchange>,
    start: Instant,
    tx: SyncSender<Exchange>,
    loss: Arc<AtomicU64>,
    inflight: InFlightGuard,
}
impl Pending {
    fn lock_row(&self) -> MutexGuard<'_, Exchange> {
        self.row.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn add_outbound(&self, bytes: u64) {
        self.inflight
            .entry
            .outbound_bytes
            .fetch_add(bytes, Ordering::Relaxed);
    }
    fn add_inbound(&self, bytes: u64) {
        self.inflight
            .entry
            .inbound_bytes
            .fetch_add(bytes, Ordering::Relaxed);
    }
    fn live_counters(&self) -> (Arc<AtomicU64>, Arc<AtomicU64>) {
        (
            self.inflight.entry.outbound_bytes.clone(),
            self.inflight.entry.inbound_bytes.clone(),
        )
    }
}
impl Drop for Pending {
    fn drop(&mut self) {
        let row = self.row.get_mut().unwrap_or_else(|e| e.into_inner());
        if row.coverage != "interrupted" {
            row.interrupted_at = None;
        }
        row.duration_ms = self.start.elapsed().as_millis() as u64;
        if self.tx.try_send(std::mem::take(row)).is_err() {
            self.loss.fetch_add(1, Ordering::Relaxed);
            eprintln!("recording queue unavailable: exchange lost");
        }
    }
}

// Observe frames as Hyper pulls them. Never wait for a whole body before forwarding it.
struct Tap {
    body: Incoming,
    pending: Arc<Pending>,
    policy: Arc<Policy>,
    reply: bool,
    kind: String,
    descriptor: Option<prost_reflect::MessageDescriptor>,
    encoding: String,
    buf: Vec<u8>,
    bytes: u64,
    done: bool,
}
impl Body for Tap {
    type Data = Bytes;
    type Error = hyper::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let frame = Pin::new(&mut self.body).poll_frame(cx);
        if let Poll::Ready(Some(Ok(f))) = &frame
            && let Some(data) = f.data_ref()
        {
            let len = data.len() as u64;
            self.bytes += len;
            if self.reply {
                self.pending.add_inbound(len);
            } else {
                self.pending.add_outbound(len);
            }
            if self.policy.profile != Profile::Metadata
                && self.bytes <= self.policy.body_limit() as u64
            {
                self.buf.extend_from_slice(data)
            }
        }
        self.done = matches!(frame, Poll::Ready(None)) || self.body.is_end_stream();
        frame
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}
impl Drop for Tap {
    fn drop(&mut self) {
        let mut r = self.pending.lock_row();
        let side = if self.reply {
            &mut r.response
        } else {
            &mut r.request
        };
        side.bytes = self.bytes;
        self.policy
            .finish(side, &self.buf, &self.kind, &self.encoding, self.done);
        if side.state == "grpc-envelopes"
            && self.encoding.is_empty()
            && let Some(d) = &self.descriptor
        {
            side.body = crate::stream::describe(&self.buf, d);
            side.state = if side.body.is_some() {
                "grpc-fields"
            } else {
                "invalid-grpc"
            }
            .into();
        }
    }
}
/// Maximum number of simultaneously served client connections. Excess
/// connections are closed immediately instead of consuming tasks and descriptors.
const MAX_CONNECTIONS: usize = 4096;

fn is_loopback_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if bare.eq_ignore_ascii_case("localhost") || bare.to_ascii_lowercase().ends_with(".localhost") {
        return true;
    }
    match bare.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => ip.is_loopback() || ip.is_unspecified(),
        Ok(IpAddr::V6(ip)) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
        }
        Err(_) => false,
    }
}

/// True when the request authority points back at this proxy's own loopback port.
/// An omitted port means the scheme default (80 for plain HTTP, 443 for HTTPS).
fn loops_to_proxy(a: &Authority, default_port: u16, port: u16) -> bool {
    is_loopback_host(a.host()) && a.port_u16().unwrap_or(default_port) == port
}

fn reply(status: u16) -> Response<Wire> {
    Response::builder()
        .status(status)
        .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed())
        .unwrap()
}
fn strip(h: &mut HeaderMap) {
    let named: Vec<_> = h
        .get_all("connection")
        .iter()
        .filter_map(|s| s.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_owned())
        .collect();
    for k in named {
        h.remove(k);
    }
    for k in [
        "proxy-authorization",
        "proxy-authenticate",
        "proxy-connection",
        "keep-alive",
        "connection",
        "transfer-encoding",
        "upgrade",
    ] {
        h.remove(k);
    }
}
async fn draining(phase: &mut watch::Receiver<Phase>) {
    let _ = phase.wait_for(|p| *p != Phase::Running).await;
}

impl Proxy {
    fn pending(&self, req: &Request<Incoming>, host: String, tunnel: bool) -> Arc<Pending> {
        let inflight = self.inflight.register(&host, tunnel);
        let row = Exchange {
            session: self.session.clone(),
            time: now(),
            host,
            method: req.method().to_string(),
            protocol: format!("{:?}", req.version()),
            coverage: "interrupted".into(),
            client: self.peer_client.as_deref().cloned(),
            ..Default::default()
        };
        Arc::new(Pending {
            row: Mutex::new(row),
            start: Instant::now(),
            tx: self.tx.clone(),
            loss: self.loss.clone(),
            inflight,
        })
    }
    fn tap(&self, p: Arc<Pending>, reply: bool, h: &HeaderMap, body: Incoming) -> Wire {
        let read = |k: &str| {
            h.get(k)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_ascii_lowercase()
        };
        let side = Side {
            headers: self.policy.headers(h),
            ..Default::default()
        };
        {
            let mut r = p.lock_row();
            if reply {
                r.response = side
            } else {
                r.request = side
            }
        }
        let descriptor = self.schema.as_ref().and_then(|pool| {
            let r = p.lock_row();
            let (service, name) = r.path.strip_prefix('/')?.split_once('/')?;
            let method = pool
                .get_service_by_name(service)?
                .methods()
                .find(|m| m.name() == name)?;
            Some(if reply {
                method.output()
            } else {
                method.input()
            })
        });
        Tap {
            done: body.is_end_stream(),
            body,
            pending: p,
            policy: self.policy.clone(),
            reply,
            kind: read("content-type"),
            descriptor,
            encoding: read("content-encoding"),
            buf: vec![],
            bytes: 0,
        }
        .boxed()
    }
    async fn forward(self, mut req: Request<Incoming>, tunnel: Option<Authority>) -> Reply {
        if req.method() == Method::CONNECT {
            return Ok(reply(405));
        }
        if let Some(authority) = tunnel {
            let path = req
                .uri()
                .path_and_query()
                .cloned()
                .unwrap_or_else(|| "/".parse().unwrap());
            let Ok(uri) = Uri::builder()
                .scheme("https")
                .authority(authority)
                .path_and_query(path)
                .build()
            else {
                return Ok(reply(400));
            };
            *req.uri_mut() = uri;
        } else if req.uri().scheme_str().is_none()
            && let Some(upstream) = &self.reverse_upstream
        {
            let suffix = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or("/");
            let combined = if upstream.base_path.is_empty() {
                if suffix.starts_with('/') {
                    suffix.to_owned()
                } else {
                    format!("/{suffix}")
                }
            } else if suffix == "/" {
                upstream.base_path.clone()
            } else if suffix.starts_with('/') {
                format!("{}{suffix}", upstream.base_path)
            } else {
                format!("{}/{suffix}", upstream.base_path)
            };
            let Ok(uri) = Uri::builder()
                .scheme(upstream.scheme.as_str())
                .authority(upstream.authority.clone())
                .path_and_query(combined)
                .build()
            else {
                return Ok(reply(400));
            };
            *req.uri_mut() = uri;
        } else if req.uri().scheme_str() != Some("http") {
            return Ok(reply(400));
        }
        let Some(a) = req.uri().authority().cloned() else {
            return Ok(reply(400));
        };
        let default_port = if req.uri().scheme_str() == Some("https") {
            443
        } else {
            80
        };
        if a.as_str().contains('@') || loops_to_proxy(&a, default_port, self.port) {
            return Ok(reply(400));
        }
        let p = self.pending(&req, a.to_string(), false);
        self.policy.target(req.uri(), &mut p.lock_row());
        let ws = req
            .headers()
            .get("upgrade")
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
        let downstream = ws.then(|| hyper::upgrade::on(&mut req));
        let (mut parts, body) = req.into_parts();
        // Hyper treats HTTP_2 as a strict upstream requirement. Let the connector
        // negotiate ALPN independently of the connection to the inspecting client.
        if parts.version == hyper::Version::HTTP_2 {
            parts.version = hyper::Version::HTTP_11;
        }
        strip(&mut parts.headers);
        if ws {
            parts
                .headers
                .insert("connection", "Upgrade".parse().unwrap());
            parts
                .headers
                .insert("upgrade", "websocket".parse().unwrap());
        }
        parts.headers.remove("host");
        let body = self.tap(p.clone(), false, &parts.headers, body);
        let res = timeout(
            Duration::from_secs(60),
            self.client.request(Request::from_parts(parts, body)),
        )
        .await;
        match res {
            Ok(Ok(mut response)) => {
                if response.status() == 101
                    && let Some(downstream) = downstream
                {
                    let upstream = hyper::upgrade::on(&mut response);
                    {
                        let mut r = p.lock_row();
                        r.status = 101;
                        r.coverage = "websocket".into();
                    }
                    tokio::spawn(async move {
                        let _permit = self.permit.clone();
                        let Ok((client, server)) = tokio::try_join!(downstream, upstream) else {
                            return;
                        };
                        let (cr, cw) = tokio::io::split(TokioIo::new(client));
                        let (sr, sw) = tokio::io::split(TokioIo::new(server));
                        let observe = |sent: bool, opcode: u8, size: u64| {
                            if sent {
                                p.add_outbound(size);
                            } else {
                                p.add_inbound(size);
                            }
                            let mut r = p.lock_row();
                            let side = if sent {
                                &mut r.request
                            } else {
                                &mut r.response
                            };
                            side.bytes += size;
                            if self.policy.profile != Profile::Metadata
                                && let Some(frames) = side
                                    .body
                                    .get_or_insert_with(|| serde_json::json!([]))
                                    .as_array_mut()
                            {
                                if frames.len() < 4096 {
                                    frames.push(serde_json::json!({"opcode":opcode,"bytes":size}))
                                } else {
                                    side.state = "message-limit".into()
                                }
                            }
                        };
                        if tokio::try_join!(
                            crate::stream::relay(cr, sw, |op, n| observe(true, op, n)),
                            crate::stream::relay(sr, cw, |op, n| observe(false, op, n))
                        )
                        .is_err()
                        {
                            p.lock_row().coverage = "websocket-interrupted".into();
                        }
                    });
                    return Ok(response.map(|body| body.boxed()));
                }
                let (mut parts, body) = response.into_parts();
                {
                    let mut r = p.lock_row();
                    r.status = parts.status.as_u16();
                    r.coverage = if self.policy.profile == Profile::Metadata {
                        "metadata"
                    } else {
                        "inspected"
                    }
                    .into();
                }
                strip(&mut parts.headers);
                let body = self.tap(p, true, &parts.headers, body);
                Ok(Response::from_parts(parts, body))
            }
            failure => {
                let timed = failure.is_err();
                p.lock_row().coverage = if timed { "timeout" } else { "upstream-error" }.into();
                Ok(reply(if timed { 504 } else { 502 }))
            }
        }
    }
    async fn route(self, mut req: Request<Incoming>) -> Reply {
        if req.method() != Method::CONNECT {
            return self.forward(req, None).await;
        }
        let Some(a) = req.uri().authority().cloned() else {
            return Ok(reply(400));
        };
        if a.as_str().contains('@') || a.port_u16().is_none() || loops_to_proxy(&a, 443, self.port)
        {
            return Ok(reply(400));
        }
        // This is an opt-in routing hint, never a client identity check. Decide
        // before responding to CONNECT so the original TLS stream stays intact.
        let tunnel = !req.headers().contains_key(hyper::header::USER_AGENT)
            && self
                .tunnel_without_user_agent
                .iter()
                .any(|h| h.eq_ignore_ascii_case(a.host()));
        // The guard spans connect, upgrade and relay, including early exits.
        let active = if tunnel {
            self.settle.as_ref().map(|tracker| tracker.enter())
        } else {
            None
        };
        let inspect = !tunnel
            && self
                .targets
                .iter()
                .any(|h| h.eq_ignore_ascii_case(a.host()));
        let p = self.pending(&req, a.to_string(), !inspect);
        let mut upstream = None;
        if !inspect {
            p.lock_row().interrupted_at = Some(tunnel::Setup::OriginConnect);
            let Ok(Ok(stream)) =
                timeout(Duration::from_secs(15), TcpStream::connect(a.as_str())).await
            else {
                p.lock_row().coverage = "connect-error".into();
                return Ok(reply(502));
            };
            upstream = Some(stream);
        }
        p.lock_row().interrupted_at = Some(tunnel::Setup::ClientUpgrade);
        let upgrade = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            let _active = active;
            let _permit = self.permit.clone();
            let Ok(stream) = upgrade.await else {
                p.lock_row().interrupted_at = Some(tunnel::Setup::UpgradeFailed);
                return;
            };
            let io = TokioIo::new(stream);
            if let Some(out) = upstream {
                tunnel::relay(io, out, &p.row, &self.phase, Some(p.live_counters())).await;
                return;
            }
            let Some(tls) = self.tls.clone() else { return };
            p.lock_row().interrupted_at = Some(tunnel::Setup::ClientHandshake);
            let handshake = tls.accept(tls::ObservedIo::new(io)).into_fallible();
            let stream = match timeout(Duration::from_secs(15), handshake).await {
                Ok(Ok(stream)) => stream,
                Ok(Err((err, io))) => {
                    let mut row = p.lock_row();
                    let reason = tls::Failure::from_io(&err);
                    row.tls_progress = Some(io.progress);
                    if reason == tls::Failure::PeerClosed && io.progress == tls::Progress::BeforeTls
                    {
                        row.coverage = "connect-closed-before-tls".into();
                    } else {
                        row.coverage = "tls-handshake-failed".into();
                        row.tls_failure = Some(reason);
                    }
                    return;
                }
                Err(_) => {
                    let mut row = p.lock_row();
                    row.coverage = "tls-handshake-failed".into();
                    row.tls_failure = Some(tls::Failure::Timeout);
                    return;
                }
            };
            p.lock_row().coverage = "tls-established".into();
            drop(p);
            let mut phase = self.phase.clone();
            let svc = service_fn(move |req| self.clone().forward(req, Some(a.clone())));
            let mut builder = Builder::new(TokioExecutor::new());
            // Match the outer listener: bound slow HTTP/1 headers and stalled HTTP/2 peers.
            builder.http1().timer(hyper_util::rt::TokioTimer::new());
            builder.http1().header_read_timeout(Duration::from_secs(30));
            builder
                .http2()
                .timer(hyper_util::rt::TokioTimer::new())
                .keep_alive_interval(Some(Duration::from_secs(30)))
                .keep_alive_timeout(Duration::from_secs(20));
            let conn = builder.serve_connection_with_upgrades(TokioIo::new(stream), svc);
            tokio::pin!(conn);
            let result = tokio::select! {
                result = &mut conn => result,
                _ = draining(&mut phase) => {
                    conn.as_mut().graceful_shutdown();
                    conn.await
                }
            };
            if result.is_err() {
                eprintln!("inspected connection ended with protocol error")
            }
        });
        Ok(reply(200))
    }
}
fn connector(root: Option<std::path::PathBuf>) -> Result<HttpsConnector<HttpConnector>> {
    use tokio_rustls::rustls::{
        ClientConfig, RootCertStore,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, pem::PemObject},
    };
    let provider = aws_lc_rs::default_provider();
    let builder = HttpsConnectorBuilder::new();
    let trusted = if let Some(path) = root {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_file(path)?)?;
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        builder.with_tls_config(config)
    } else {
        builder.with_provider_and_webpki_roots(provider)?
    };
    Ok(trusted
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .build())
}

pub fn run(mut db: Store, cfg: Record) -> Result<()> {
    ensure!(
        cfg.tunnel_without_user_agent.iter().all(|host| cfg
            .inspect
            .iter()
            .any(|target| target.eq_ignore_ascii_case(host))),
        "--tunnel-without-user-agent requires a corresponding --inspect target"
    );
    let export = cfg
        .ca_out
        .as_deref()
        .map(tls::Export::Root)
        .or_else(|| cfg.leaf_out.as_deref().map(tls::Export::Leaf));
    ensure!(
        cfg.inspect.is_empty() == export.is_none(),
        "use --inspect with either --ca-out or --leaf-out"
    );
    let session = crate::store::random_id()?[..16].to_owned();
    let tls = export
        .map(|output| tls::scoped(&cfg.inspect, output))
        .transpose()?;
    let schema = cfg
        .grpc_schema
        .map(|path| -> Result<_> {
            ensure!(
                path.is_file() && path.metadata()?.len() < 16 * 1024 * 1024,
                "schema must be under 16 MiB"
            );
            Ok(prost_reflect::DescriptorPool::decode(
                std::fs::read(path)?.as_slice(),
            )?)
        })
        .transpose()?;
    let (tx, rx) = mpsc::sync_channel(256);
    let loss = Arc::new(AtomicU64::new(0));
    let quota = cfg.quota_mb as i64 * 1_000_000;
    let days = cfg.days;
    let writer = std::thread::spawn(move || -> Result<()> {
        let mut removed = db.trim(days, quota)?;
        let mut since_trim = 0;
        while let Ok(first) = rx.recv() {
            db.batch(|dest| {
                for row in std::iter::once(first).chain(rx.try_iter().take(63)) {
                    dest.add(&row)?;
                    since_trim += 1;
                }
                Ok(())
            })?;
            if since_trim >= 128 {
                removed += db.trim(days, quota)?;
                since_trim = 0
            }
        }
        removed += db.trim(days, quota)?;
        if removed > 0 {
            eprintln!("retention expired {removed} records")
        }
        Ok(())
    });
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(async {
        let listener = TcpListener::bind(("127.0.0.1", cfg.port)).await?;
        let port = listener.local_addr()?.port();
        let reverse_upstream = cfg
            .reverse_upstream
            .as_deref()
            .map(|raw| parse_reverse_upstream(raw, port))
            .transpose()?;
        let connector = connector(cfg.upstream_ca)?;
        let (shutdown, phase) = watch::channel(Phase::Running);
        let settle = cfg
            .settle_ms
            .map(Duration::from_millis)
            .map(crate::settle::Tracker::start)
            .transpose()?;
        let inflight = InFlightRegistry::default();
        let reverse_display = reverse_upstream.as_ref().map(|u| u.display.clone());
        let proxy = Proxy {
            settle,
            phase,
            schema,
            client: Client::builder(TokioExecutor::new()).build(connector),
            session: session.clone(),
            policy: Arc::new(cfg.policy),
            targets: cfg.inspect,
            tunnel_without_user_agent: cfg.tunnel_without_user_agent,
            reverse_upstream,
            tls,
            tx,
            loss: loss.clone(),
            port,
            inflight: inflight.clone(),
            peer_client: None,
            permit: None,
        };
        let progress_task = cfg.live_progress.then(|| {
            let inflight = inflight.clone();
            let loss = loss.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(1));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let mut was_active = false;
                let mut last_lost = 0u64;
                loop {
                    tick.tick().await;
                    let snap = inflight.snapshot();
                    let current_lost = loss.load(Ordering::Relaxed);
                    if snap.active > 0 || was_active || current_lost != last_lost {
                        println!(
                            "{}",
                            serde_json::json!({ "inflight": snap, "lost": current_lost })
                        );
                        was_active = snap.active > 0;
                        last_lost = current_lost;
                    }
                }
            })
        });
        let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
        let stop = tokio::signal::ctrl_c();
        tokio::pin!(stop);
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        if let Some(upstream) = &reverse_display {
            println!(
                "{}",
                serde_json::json!({"port": port, "session": session, "reverse_upstream": upstream})
            );
        } else {
            println!("{}", serde_json::json!({"port": port, "session": session}));
        }
        loop {
            let conn = tokio::select! {
                _ = &mut stop => break,
                _ = terminate.recv() => break,
                conn = listener.accept() => conn,
            };
            // A failed accept (for example descriptor exhaustion caused by a local
            // process) must not end the recording session.
            let (socket, peer) = match conn {
                Ok(pair) => pair,
                Err(error) => {
                    eprintln!("client connection not accepted: {error}");
                    tokio::select! {
                        _ = &mut stop => break,
                        _ = terminate.recv() => break,
                        _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                    }
                    continue;
                }
            };
            let Ok(permit) = slots.clone().try_acquire_owned() else {
                eprintln!(
                    "connection limit of {MAX_CONNECTIONS} reached: closing new client connection"
                );
                drop(socket);
                continue;
            };
            let mut proxy = proxy.clone();
            proxy.permit = Some(Arc::new(permit));
            tokio::spawn(async move {
                let proxy_port = proxy.port;
                proxy.peer_client = tokio::task::spawn_blocking(move || {
                    crate::proc::lookup(peer, proxy_port).map(Arc::new)
                })
                .await
                .ok()
                .flatten();
                let mut phase = proxy.phase.clone();
                let svc = service_fn(move |req| proxy.clone().route(req));
                let conn = hyper::server::conn::http1::Builder::new()
                    .timer(hyper_util::rt::TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(30))
                    .serve_connection(TokioIo::new(socket), svc)
                    .with_upgrades();
                tokio::pin!(conn);
                let result = tokio::select! {
                    result = &mut conn => result,
                    _ = draining(&mut phase) => {
                        conn.as_mut().graceful_shutdown();
                        conn.await
                    }
                };
                if result.is_err() {
                    eprintln!("client connection ended with protocol error")
                }
            });
        }
        // Each live connection holds a receiver, including upgraded tunnels.
        // Stop accepting first, then let all peers share one drain budget.
        if let Some(task) = progress_task {
            task.abort();
        }
        drop(listener);
        drop(proxy);
        shutdown.send_replace(Phase::Draining);
        if timeout(Duration::from_millis(cfg.drain_ms), shutdown.closed())
            .await
            .is_err()
        {
            shutdown.send_replace(Phase::Expired);
        }
        if cfg.live_progress {
            let final_lost = loss.load(Ordering::Relaxed);
            if final_lost > 0 {
                println!(
                    "{}",
                    serde_json::json!({ "inflight": inflight.snapshot(), "lost": final_lost })
                );
            }
        }
        Ok::<(), anyhow::Error>(())
    });
    drop(runtime);
    writer
        .join()
        .map_err(|_| anyhow::anyhow!("recorder panicked"))??;
    ensure!(loss.load(Ordering::Relaxed) == 0, "recording incomplete");
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loop_detection_uses_scheme_default_ports() {
        let a = |s: &str| s.parse::<Authority>().unwrap();
        assert!(loops_to_proxy(&a("127.0.0.1"), 80, 80));
        assert!(loops_to_proxy(&a("localhost"), 80, 80));
        assert!(loops_to_proxy(&a("[::1]:8877"), 443, 8877));
        assert!(loops_to_proxy(&a("0.0.0.0:8877"), 80, 8877));
        assert!(!loops_to_proxy(&a("127.0.0.1"), 443, 80));
        assert!(loops_to_proxy(&a("127.0.0.1:8877"), 80, 8877));
        assert!(!loops_to_proxy(&a("127.0.0.1:80"), 80, 8877));
        assert!(!loops_to_proxy(&a("example.test"), 80, 80));
        assert!(!loops_to_proxy(&a("example.test:8877"), 80, 8877));
    }

    #[test]
    fn poisoned_row_lock_does_not_panic() {
        let (tx, _rx) = mpsc::sync_channel(1);
        let inflight = InFlightRegistry::default();
        let pending = Pending {
            row: Mutex::new(Exchange::default()),
            start: Instant::now(),
            tx,
            loss: Arc::new(AtomicU64::new(0)),
            inflight: inflight.register("example.test", false),
        };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = pending.row.lock().unwrap();
            panic!("poison");
        }));
        assert!(pending.row.is_poisoned());
        pending.lock_row().status = 200;
        assert_eq!(pending.lock_row().status, 200);
    }

    #[test]
    fn shared_permit_stays_held_across_upgrade_clones() {
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let outer = Some(Arc::new(slots.clone().try_acquire_owned().unwrap()));
        let upgraded = outer.clone();
        // Simulate outer HTTP/1 connection task completing right after CONNECT 200.
        drop(outer);
        assert!(slots.clone().try_acquire_owned().is_err());
        drop(upgraded);
        assert!(slots.clone().try_acquire_owned().is_ok());
    }

    #[test]
    fn reverse_upstream_validation() {
        let ok = parse_reverse_upstream("https://api.anthropic.com/", 8877).unwrap();
        assert_eq!(ok.scheme, "https");
        assert_eq!(ok.authority.as_str(), "api.anthropic.com");
        assert_eq!(ok.base_path, "");
        assert_eq!(ok.display, "https://api.anthropic.com");

        let with_prefix = parse_reverse_upstream("https://api.example.test/v1/", 8877).unwrap();
        assert_eq!(with_prefix.base_path, "/v1");

        let lab = parse_reverse_upstream("http://127.0.0.1:9999", 8877).unwrap();
        assert_eq!(lab.scheme, "http");

        assert!(parse_reverse_upstream("http://api.anthropic.com", 8877).is_err());
        assert!(parse_reverse_upstream("https://user@api.anthropic.com", 8877).is_err());
        assert!(parse_reverse_upstream("https://api.anthropic.com?foo=1", 8877).is_err());
        assert!(parse_reverse_upstream("http://127.0.0.1:8877", 8877).is_err());
    }
}
