use anyhow::{Result, ensure};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use std::{io::Write, path::Path, sync::Arc};
use time::{Duration, OffsetDateTime};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer},
};

/// Only the public root is exported. Drop the signing key before opening the proxy.
pub fn scoped(names: &[String], path: &Path) -> Result<TlsAcceptor> {
    ensure!(
        !names.is_empty()
            && names
                .iter()
                .all(|n| !n.is_empty() && !n.contains(['*', '/', ':', '@'])),
        "supply exact DNS names or IPv4 addresses"
    );
    let now = OffsetDateTime::now_utc();
    let mut root = CertificateParams::default();
    root.distinguished_name
        .push(DnType::CommonName, "Torwaechter local session");
    root.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    root.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    root.not_before = now - Duration::minutes(5);
    root.not_after = now + Duration::hours(24);
    let key = KeyPair::generate()?;
    let public = root.self_signed(&key)?;
    let mut leaf = CertificateParams::new(names.to_vec())?;
    leaf.distinguished_name
        .push(DnType::CommonName, "Torwaechter inspection");
    leaf.extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    leaf.use_authority_key_identifier_extension = true;
    leaf.not_before = root.not_before;
    leaf.not_after = root.not_after;
    let leaf_key = KeyPair::generate()?;
    let cert = leaf.signed_by(&leaf_key, &Issuer::new(root, key))?;
    let mut config = ServerConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
    )?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)?
        .write_all(public.pem().as_bytes())?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}
