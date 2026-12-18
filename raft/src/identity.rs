use crate::storage::sync_dir;
use crate::types::{NodeId, sha256_hex};
use anyhow::{Context, Result, bail, ensure};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::RngCore;
use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, Error as TlsError, SignatureScheme};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

pub const IP_GENESIS_PREFIX: &str = "enrolled-ip-v1:1,2,3:";
pub const IROH_GENESIS_PREFIX: &str = "enrolled-v1:1,2,3:";
pub const JOIN_ALPN_PREFIX: &str = "mvcc-raft/ip-join/1/";
pub const RAFT_ALPN_PREFIX: &str = "mvcc-raft/1/";
pub const IROH_RAFT_ALPN: &[u8] = b"mvcc-raft/local/2";
pub const IROH_PAIR_ALPN: &[u8] = b"mvcc-raft/join/1";

pub fn endpoint_ip(s: &str) -> bool {
    let Ok(addr) = s.parse::<SocketAddr>() else {
        return false;
    };
    if addr.port() == 0 || addr.to_string() != s {
        return false;
    }
    match addr.ip() {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_multicast(),
        IpAddr::V6(v6) => {
            !v6.is_unspecified() && !v6.is_multicast() && v6.to_ipv4_mapped().is_none()
        }
    }
}

pub fn peer_name(id: NodeId) -> String {
    format!("node-{id}.raft.invalid")
}

pub fn nonce_hex() -> String {
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    hex::encode(b)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invitation {
    pub address: String,
    pub slot: NodeId,
    pub cert_pin: String,
    pub cluster_pin: String,
}

impl fmt::Display for Invitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ip:{}#{}#{}#{}",
            self.address, self.slot, self.cert_pin, self.cluster_pin
        )
    }
}

impl Invitation {
    pub fn parse(token: &str) -> Result<Self> {
        let Some(rest) = token.strip_prefix("ip:") else {
            bail!("expected ip:IP:port#slot#certificate-pin#cluster-pin");
        };
        let parts: Vec<&str> = rest.split('#').collect();
        if parts.len() != 4 || !endpoint_ip(parts[0]) {
            bail!("expected ip:IP:port#slot#certificate-pin#cluster-pin");
        }
        let slot: NodeId = parts[1]
            .parse()
            .context("invalid invitation slot")?;
        ensure!((1..=999).contains(&slot), "slot out of range");
        for p in &parts[2..] {
            ensure!(p.len() == 64 && hex::decode(p).is_ok(), "invalid pin digest");
        }
        let inv = Self {
            address: parts[0].to_string(),
            slot,
            cert_pin: parts[2].to_string(),
            cluster_pin: parts[3].to_string(),
        };
        ensure!(inv.to_string() == token, "non-canonical invitation");
        Ok(inv)
    }
}

pub fn set_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

pub fn check_private_dir(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    ensure!(
        meta.is_dir() && (meta.permissions().mode() & 0o077) == 0,
        "private directory required: {}",
        dir.display()
    );
    Ok(())
}

fn write_private_file(path: &Path, data: &[u8]) -> Result<()> {
    fs::write(path, data)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// Generate separate Ed25519 TLS cert/key and Ed25519 QUIC seed for `id` in `dir`.
pub fn make_peer(dir: &Path, id: NodeId) -> Result<(Vec<u8>, [u8; 32])> {
    let kp = KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
    let name = peer_name(id);
    let mut params = CertificateParams::new(vec![name.clone()])?;
    params.distinguished_name.push(DnType::CommonName, name.clone());
    params.subject_alt_names = vec![SanType::DnsName(name.try_into()?)];
    let cert = params.self_signed(&kp)?;
    let cert_der = cert.der().to_vec();
    let key_der = kp.serialize_der();

    let mut quic_seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut quic_seed);
    let quic_pub = SigningKey::from_bytes(&quic_seed).verifying_key().to_bytes();

    write_private_file(&dir.join(format!("{id}.crt")), &cert_der)?;
    write_private_file(&dir.join(format!("{id}.key")), &key_der)?;
    write_private_file(&dir.join(format!("{id}.quic")), &quic_seed)?;
    Ok((cert_der, quic_pub))
}

/// Atomically publish `target` (`peer-<id>`) via a private staging dir + rename,
/// preventing a mid-keygen crash from wedging restarts.
pub fn ensure_peer_dir(dir: &Path, target: &Path, id: NodeId, override_seed: Option<&[u8; 32]>) -> Result<()> {
    if target.exists() {
        return Ok(());
    }
    let nonce: u64 = rand::random();
    let tmp = dir.join(format!(".peer-{nonce:016x}"));
    set_private_dir(&tmp)?;
    let res = (|| -> Result<()> {
        make_peer(&tmp, id)?;
        if let Some(seed) = override_seed {
            write_private_file(&tmp.join(format!("{id}.quic")), seed)?;
        }
        fs::rename(&tmp, target)?;
        sync_dir(dir)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_dir_all(&tmp);
    }
    res
}

/// Create disposable preprovisioned identities for a trusted single-host test.
pub fn provision(dir: &Path, count: usize) -> Result<()> {
    ensure!((3..=999).contains(&count), "expected 3..=999 peers");
    ensure!(!dir.exists(), "provision directory already exists");
    set_private_dir(dir)?;
    let mut pins = String::new();
    for i in 1..=(count as NodeId) {
        let (_cert, qpub) = make_peer(dir, i)?;
        pins.push_str(&format!("{i} {}\n", hex::encode(qpub)));
    }
    write_private_file(&dir.join("quic.pins"), pins.as_bytes())?;
    write_private_file(&dir.join("count"), count.to_string().as_bytes())?;
    Ok(())
}

/// Extract the raw 32-byte Ed25519 public key from a self-signed Ed25519 X.509 DER cert.
/// In SubjectPublicKeyInfo for Ed25519 (OID 1.3.101.112), the public key is the 32 bytes
/// following the fixed ASN.1 prefix `30 2a 30 05 06 03 2b 65 70 03 21 00`.
pub fn extract_ed25519_pubkey(cert_der: &[u8]) -> Result<VerifyingKey> {
    const SPKI_PREFIX: &[u8] = &[
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let pos = cert_der
        .windows(SPKI_PREFIX.len())
        .position(|w| w == SPKI_PREFIX)
        .ok_or_else(|| anyhow::anyhow!("certificate does not contain Ed25519 SPKI"))?;
    let start = pos + SPKI_PREFIX.len();
    ensure!(cert_der.len() >= start + 32, "truncated Ed25519 public key");
    let key_bytes: [u8; 32] = cert_der[start..start + 32].try_into()?;
    VerifyingKey::from_bytes(&key_bytes).context("invalid Ed25519 public key")
}

/// Build an ephemeral self-signed Ed25519 cert from a 32-byte seed (for IP pairing client auth).
pub fn ephemeral_cert_from_seed(seed: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>)> {
    // PKCS#8 v1 wrapper for a 32-byte Ed25519 private key seed.
    const PKCS8_PREFIX: &[u8] = &[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    let mut pkcs8 = Vec::with_capacity(48);
    pkcs8.extend_from_slice(PKCS8_PREFIX);
    pkcs8.extend_from_slice(seed);
    let kp = KeyPair::from_pkcs8_der_and_sign_algo(&PrivatePkcs8KeyDer::from(pkcs8.clone()), &rcgen::PKCS_ED25519)?;
    let params = CertificateParams::new(vec!["learner.raft.invalid".into()])?;
    let cert = params.self_signed(&kp)?;
    Ok((cert.der().to_vec(), pkcs8))
}

#[derive(Debug)]
struct PinnedServerVerifier {
    expected_der: Option<Vec<u8>>,
    expected_sha256: Option<String>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        if let Some(want) = &self.expected_der {
            if end_entity.as_ref() != want.as_slice() {
                return Err(TlsError::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer,
                ));
            }
        }
        if let Some(want_hash) = &self.expected_sha256 {
            if sha256_hex(end_entity.as_ref()) != *want_hash {
                return Err(TlsError::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer,
                ));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct PinnedClientVerifier {
    allowed_ders: Option<Vec<Vec<u8>>>, // None => require valid Ed25519 cert (pairing ALPN)
    provider: Arc<CryptoProvider>,
}

impl ClientCertVerifier for PinnedClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, TlsError> {
        if let Some(allowed) = &self.allowed_ders {
            if !allowed.iter().any(|d| d.as_slice() == end_entity.as_ref()) {
                return Err(TlsError::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer,
                ));
            }
        } else if extract_ed25519_pubkey(end_entity.as_ref()).is_err() {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn ring_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn build_raft_server_tls(
    own_cert: &[u8],
    own_key: &[u8],
    peer_certs: &BTreeMap<NodeId, Vec<u8>>,
    own_id: NodeId,
    cluster_hash: &[u8; 32],
) -> Result<Arc<rustls::ServerConfig>> {
    let provider = ring_provider();
    let allowed: Vec<Vec<u8>> = peer_certs
        .iter()
        .filter(|(id, _)| **id != own_id)
        .map(|(_, c)| c.clone())
        .collect();
    let verifier = Arc::new(PinnedClientVerifier {
        allowed_ders: Some(allowed),
        provider: provider.clone(),
    });
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(own_cert.to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(own_key.to_vec())),
        )?;
    cfg.alpn_protocols = vec![format!("{RAFT_ALPN_PREFIX}{}", hex::encode(cluster_hash)).into_bytes()];
    Ok(Arc::new(cfg))
}

pub fn build_pair_server_tls(
    own_cert: &[u8],
    own_key: &[u8],
    cluster_str: &str,
) -> Result<Arc<rustls::ServerConfig>> {
    let provider = ring_provider();
    let verifier = Arc::new(PinnedClientVerifier {
        allowed_ders: None,
        provider: provider.clone(),
    });
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(own_cert.to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(own_key.to_vec())),
        )?;
    cfg.alpn_protocols = vec![format!("{JOIN_ALPN_PREFIX}{}", sha256_hex(cluster_str.as_bytes())).into_bytes()];
    Ok(Arc::new(cfg))
}

pub fn build_raft_client_tls(
    own_cert: &[u8],
    own_key: &[u8],
    target_cert: &[u8],
    cluster_hash: &[u8; 32],
) -> Result<Arc<rustls::ClientConfig>> {
    let provider = ring_provider();
    let verifier = Arc::new(PinnedServerVerifier {
        expected_der: Some(target_cert.to_vec()),
        expected_sha256: None,
        provider: provider.clone(),
    });
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(
            vec![CertificateDer::from(own_cert.to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(own_key.to_vec())),
        )?;
    cfg.alpn_protocols = vec![format!("{RAFT_ALPN_PREFIX}{}", hex::encode(cluster_hash)).into_bytes()];
    Ok(Arc::new(cfg))
}

pub fn build_pair_client_tls(
    seed: &[u8; 32],
    inv: &Invitation,
) -> Result<Arc<rustls::ClientConfig>> {
    let (cert_der, key_der) = ephemeral_cert_from_seed(seed)?;
    let provider = ring_provider();
    let verifier = Arc::new(PinnedServerVerifier {
        expected_der: None,
        expected_sha256: Some(inv.cert_pin.clone()),
        provider: provider.clone(),
    });
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(
            vec![CertificateDer::from(cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
        )?;
    cfg.alpn_protocols = vec![format!("{JOIN_ALPN_PREFIX}{}", inv.cluster_pin).into_bytes()];
    Ok(Arc::new(cfg))
}
