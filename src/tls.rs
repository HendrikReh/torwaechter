use anyhow::{Result, ensure};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use std::{
    io::{self, Write},
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer},
};
use zeroize::Zeroizing;

#[derive(
    Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum Failure {
    Timeout,
    UnknownCa,
    BadCertificate,
    CertificateUnknown,
    CertificateExpired,
    NoApplicationProtocol,
    ProtocolVersion,
    OtherAlert,
    PeerClosed,
    Protocol,
    Transport,
}

// Peer-controlled alert text and raw network errors never enter the recording.
impl Failure {
    pub fn from_io(error: &std::io::Error) -> Self {
        use std::io::ErrorKind;
        use tokio_rustls::rustls::{AlertDescription as Alert, Error};
        match error.get_ref().and_then(|e| e.downcast_ref::<Error>()) {
            Some(Error::AlertReceived(Alert::UnknownCA)) => Self::UnknownCa,
            Some(Error::AlertReceived(Alert::BadCertificate)) => Self::BadCertificate,
            Some(Error::AlertReceived(Alert::CertificateUnknown)) => Self::CertificateUnknown,
            Some(Error::AlertReceived(Alert::CertificateExpired)) => Self::CertificateExpired,
            Some(Error::AlertReceived(Alert::ProtocolVersion)) => Self::ProtocolVersion,
            Some(
                Error::AlertReceived(Alert::NoApplicationProtocol) | Error::NoApplicationProtocol,
            ) => Self::NoApplicationProtocol,
            Some(Error::AlertReceived(_)) => Self::OtherAlert,
            Some(_) => Self::Protocol,
            None => match error.kind() {
                ErrorKind::TimedOut => Self::Timeout,
                ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe => {
                    Self::PeerClosed
                }
                _ => Self::Transport,
            },
        }
    }
}

/// Direction of the data exchanged before a client handshake failed. This
/// measures transport progress only, without parsing or keeping packet data.
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum Progress {
    BeforeTls,
    ClientData,
    ServerData,
    ClientReply,
    Unknown,
}

pub struct ObservedIo<T> {
    inner: T,
    pub progress: Progress,
}

impl<T> ObservedIo<T> {
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            progress: Progress::BeforeTls,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ObservedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > start {
            self.progress = match self.progress {
                Progress::BeforeTls => Progress::ClientData,
                Progress::ServerData => Progress::ClientReply,
                phase => phase,
            };
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ObservedIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if self.progress == Progress::ClientData && matches!(result, Poll::Ready(Ok(n)) if n>0) {
            self.progress = Progress::ServerData;
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub enum Export<'a> {
    Root(&'a Path),
    Leaf(&'a Path),
}

/// Both modes export a public certificate only. The optional CA key is dropped
/// before returning, and the TLS server key is never written to disk.
pub fn scoped(names: &[String], export: Export<'_>) -> Result<TlsAcceptor> {
    ensure!(
        !names.is_empty()
            && names
                .iter()
                .all(|n| !n.is_empty() && !n.contains(['*', '/', ':', '@'])),
        "supply exact DNS names or IPv4 addresses"
    );
    let now = OffsetDateTime::now_utc();
    let mut leaf = CertificateParams::new(names.to_vec())?;
    leaf.distinguished_name
        .push(DnType::CommonName, "Torwaechter inspection");
    leaf.extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    leaf.is_ca = IsCa::ExplicitNoCa;
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.not_before = now - Duration::minutes(5);
    leaf.not_after = now + Duration::hours(24);
    let leaf_key = Zeroizing::new(KeyPair::generate()?);
    let (cert, path, pem) = match export {
        Export::Root(path) => {
            let mut root = CertificateParams::default();
            root.distinguished_name
                .push(DnType::CommonName, "Torwaechter local session");
            root.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            root.key_usages = vec![
                KeyUsagePurpose::KeyCertSign,
                KeyUsagePurpose::DigitalSignature,
            ];
            root.not_before = leaf.not_before;
            root.not_after = leaf.not_after;
            let key = Zeroizing::new(KeyPair::generate()?);
            let public = root.self_signed(&*key)?;
            leaf.use_authority_key_identifier_extension = true;
            let cert = leaf.signed_by(&*leaf_key, &Issuer::new(root, &*key))?;
            (cert, path, public.pem())
        }
        Export::Leaf(path) => {
            let cert = leaf.self_signed(&*leaf_key)?;
            let pem = cert.pem();
            (cert, path, pem)
        }
    };
    // Both rcgen KeyPairs zeroize on drop via Zeroizing; rustls's aws-lc-rs provider
    // wraps the passed PrivateKeyDer in Zeroizing when loading the private key.
    let mut config = ServerConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        PrivatePkcs8KeyDer::from(leaf_key.serialized_der().to_vec()).into(),
    )?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)?
        .write_all(pem.as_bytes())?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}
