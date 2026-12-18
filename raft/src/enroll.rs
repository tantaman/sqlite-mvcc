use crate::bucket::{BucketClient, JOIN_BUCKET};
use crate::identity::{
    IP_GENESIS_PREFIX, IROH_GENESIS_PREFIX, IROH_PAIR_ALPN, Invitation, build_pair_client_tls,
    check_private_dir, endpoint_ip, ensure_peer_dir, extract_ed25519_pubkey, nonce_hex,
    set_private_dir,
};
use crate::storage::{atomic_create, atomic_write};
use crate::types::{NodeId, sha256_hex};
use anyhow::{Context, Result, bail, ensure};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey, endpoint::presets};
use rand::RngCore;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Binding {
    #[serde(rename = "Cluster")]
    pub cluster: String,
    #[serde(rename = "ID")]
    pub id: NodeId,
    #[serde(rename = "Cert")]
    pub cert: Vec<u8>,
    #[serde(rename = "QUIC")]
    pub quic: Vec<u8>,
    #[serde(rename = "LearnerOnly", default, skip_serializing_if = "is_false")]
    pub learner_only: bool,
    #[serde(rename = "Endpoint", default, skip_serializing_if = "String::is_empty")]
    pub endpoint: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl Binding {
    pub fn payload(&self) -> Result<Vec<u8>> {
        let mut out = b"mvcc/enroll/v1:".to_vec();
        out.extend_from_slice(&serde_json::to_vec(self)?);
        Ok(out)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Registration {
    #[serde(rename = "Binding")]
    pub binding: Binding,
    #[serde(rename = "TLSProof")]
    pub tls_proof: Vec<u8>,
    #[serde(rename = "QUICProof")]
    pub quic_proof: Vec<u8>,
}

impl Registration {
    pub fn sign(binding: Binding, tls_pkcs8: &[u8], quic_seed: &[u8; 32]) -> Result<Self> {
        let payload = binding.payload()?;
        let tls_seed = extract_ed25519_seed_from_pkcs8(tls_pkcs8)?;
        let tls_key = SigningKey::from_bytes(&tls_seed);
        let quic_key = SigningKey::from_bytes(quic_seed);
        Ok(Self {
            binding,
            tls_proof: tls_key.sign(&payload).to_bytes().to_vec(),
            quic_proof: quic_key.sign(&payload).to_bytes().to_vec(),
        })
    }

    pub fn verify(&self, cluster: &str, id: NodeId) -> Result<()> {
        let b = &self.binding;
        if cluster.starts_with(IP_GENESIS_PREFIX) {
            ensure!(endpoint_ip(&b.endpoint), "invalid direct endpoint");
        } else {
            ensure!(b.endpoint.is_empty(), "mixed transports");
        }
        ensure!(
            b.cluster == cluster && b.id == id && (1..=999).contains(&id) && b.quic.len() == 32,
            "invalid enrollment binding"
        );
        let payload = b.payload()?;
        let tls_pub = extract_ed25519_pubkey(&b.cert)?;
        let quic_pub = VerifyingKey::from_bytes(b.quic.as_slice().try_into()?)?;
        let tls_sig = Signature::from_slice(&self.tls_proof)?;
        let quic_sig = Signature::from_slice(&self.quic_proof)?;
        tls_pub.verify(&payload, &tls_sig).context("invalid TLS proof")?;
        quic_pub.verify(&payload, &quic_sig).context("invalid QUIC proof")?;
        Ok(())
    }
}

/// Extract the raw 32-byte Ed25519 seed from a PKCS#8 DER private key.
pub fn extract_ed25519_seed_from_pkcs8(pkcs8: &[u8]) -> Result<[u8; 32]> {
    // rcgen PKCS8 v1/v2 for Ed25519 embeds `04 22 04 20 <32-byte-seed>`
    const NEEDLE: &[u8] = &[0x04, 0x22, 0x04, 0x20];
    let pos = pkcs8
        .windows(NEEDLE.len())
        .position(|w| w == NEEDLE)
        .ok_or_else(|| anyhow::anyhow!("unsupported Ed25519 PKCS#8 encoding"))?;
    let start = pos + NEEDLE.len();
    ensure!(pkcs8.len() >= start + 32, "truncated PKCS#8 seed");
    Ok(pkcs8[start..start + 32].try_into()?)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Offer {
    #[serde(rename = "Cluster", default)]
    pub cluster: String,
    #[serde(rename = "Slot", default)]
    pub slot: NodeId,
    #[serde(rename = "Members", default)]
    pub members: BTreeMap<NodeId, Binding>,
}

pub struct Enrollment {
    pub paired: bool,
    pub dir: PathBuf,
    pub approval_dir: PathBuf,
    pub cluster: String,
    pub id: NodeId,
    pub own_cert: Vec<u8>,
    pub own_key: Vec<u8>,
    pub own_quic_seed: [u8; 32],
    pub members: Mutex<BTreeMap<NodeId, Binding>>,
    pub bucket: Option<BucketClient>,
}

impl Enrollment {
    pub fn known(&self, id: NodeId) -> bool {
        self.members.lock().unwrap().contains_key(&id)
    }

    pub fn is_learner_only(&self, id: NodeId) -> bool {
        self.members
            .lock()
            .unwrap()
            .get(&id)
            .map(|b| b.learner_only)
            .unwrap_or(true)
    }

    pub async fn refresh(&self) -> Result<()> {
        let Some(bucket) = &self.bucket else {
            return Ok(());
        };
        let keys = bucket.list_prefix("cluster/enroll/").await?;
        for key in keys {
            let Some(s) = key.strip_prefix("cluster/enroll/") else { continue };
            let Ok(n) = s.parse::<NodeId>() else { continue };
            if key != format!("cluster/enroll/{n}") {
                continue;
            }
            if self.members.lock().unwrap().contains_key(&n) {
                continue;
            }
            let Ok(body) = bucket.get(&format!("http://127.0.0.1:23000/mvcc/{key}")).await else {
                continue;
            };
            let Ok(reg) = serde_json::from_slice::<Registration>(&body) else {
                continue;
            };
            if reg.verify(&self.cluster, n).is_ok() {
                self.members.lock().unwrap().insert(n, reg.binding);
            }
        }
        Ok(())
    }

    pub async fn admit(&self, remote: [u8; 32], data: Vec<u8>) -> Offer {
        let Some(bucket) = &self.bucket else {
            return Offer::default();
        };
        let allow_path = self.approval_dir.join(format!("allow-{}", hex::encode(remote)));
        let Ok(raw) = fs::read_to_string(&allow_path) else {
            return Offer::default();
        };
        let mut parts = raw.split_whitespace();
        let (Some(ident), Some(until_str)) = (parts.next(), parts.next()) else {
            return Offer::default();
        };
        let Ok(until) = until_str.parse::<u64>() else {
            return Offer::default();
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if ident != format!("{}:{}", self.cluster, self.id) || now > until {
            return Offer::default();
        }
        if self.refresh().await.is_err() {
            return Offer::default();
        }

        let slot = {
            let members = self.members.lock().unwrap();
            let mut found = None;
            for (&n, m) in members.iter() {
                if m.quic.as_slice() == remote {
                    if n < 4 {
                        return Offer::default();
                    }
                    found = Some(n);
                    break;
                }
            }
            if let Some(s) = found {
                s
            } else {
                let mut s = 4u64;
                while s <= 999 && members.contains_key(&s) {
                    s += 1;
                }
                if s > 999 {
                    return Offer::default();
                }
                s
            }
        };

        if data.is_empty() {
            return Offer {
                cluster: self.cluster.clone(),
                slot,
                members: BTreeMap::new(),
            };
        }

        let Ok(reg) = serde_json::from_slice::<Registration>(&data) else {
            return Offer::default();
        };
        if reg.binding.quic.as_slice() != remote
            || !reg.binding.learner_only
            || reg.verify(&self.cluster, slot).is_err()
        {
            return Offer::default();
        }

        let key = format!("{JOIN_BUCKET}/enroll/{slot}");
        let Ok(body) = serde_json::to_vec(&reg) else {
            return Offer::default();
        };
        if bucket.create_only(&key, &body).await.is_err() {
            return Offer::default();
        }
        let Ok(stored) = bucket.get(&key).await else {
            return Offer::default();
        };
        if stored != body || self.refresh().await.is_err() {
            return Offer::default();
        }
        let live_key = format!("{JOIN_BUCKET}/live-{slot}");
        let live_val = format!("{}:{slot}", self.cluster);
        if bucket.put(&live_key, live_val.as_bytes()).await.is_err() {
            return Offer::default();
        }
        if fs::remove_file(&allow_path).is_err() {
            return Offer::default();
        }
        Offer {
            cluster: self.cluster.clone(),
            slot,
            members: self.members.lock().unwrap().clone(),
        }
    }
}

pub fn approve(dir: &Path, peer_hex: &str) -> Result<()> {
    let key = hex::decode(peer_hex).context("expected a 64-character hex peer ID")?;
    ensure!(key.len() == 32, "expected a 64-character hex peer ID");
    let identity = fs::read_to_string(dir.join("identity"))?;
    let until = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 300;
    let path = dir.join(format!("allow-{}", hex::encode(&key)));
    atomic_write(&path, format!("{identity} {until}").as_bytes())?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    println!("Approved one learner for five minutes");
    Ok(())
}

pub async fn enroll_via_bucket(
    dir: &Path,
    socket: &Path,
    founder: NodeId,
    listen_ip: Option<&str>,
    offline: Arc<std::sync::atomic::AtomicBool>,
) -> Result<Arc<Enrollment>> {
    let meta = fs::symlink_metadata(socket)?;
    ensure!((meta.permissions().mode() & 0o077) == 0, "private bucket socket required");
    set_private_dir(dir)?;
    check_private_dir(dir)?;

    let bucket = BucketClient::from_bucket_arg(JOIN_BUCKET, Some(socket.to_path_buf()), offline);
    let prefix = if listen_ip.is_some() {
        IP_GENESIS_PREFIX
    } else {
        IROH_GENESIS_PREFIX
    };
    let cluster = if founder != 0 {
        bucket
            .claim(&format!("{JOIN_BUCKET}/genesis"), &format!("{prefix}{}", nonce_hex()))
            .await?
    } else {
        String::from_utf8(bucket.get(&format!("{JOIN_BUCKET}/genesis")).await?)?
    };
    ensure!(cluster.starts_with(prefix), "wrong genesis");

    let member_path = dir.join("member");
    let saved: Option<NodeId> = if member_path.exists() {
        let id: NodeId = fs::read_to_string(&member_path)?.trim().parse()?;
        ensure!(
            (1..=999).contains(&id) && (founder == 0 || id == founder),
            "wrong member"
        );
        Some(id)
    } else {
        None
    };

    let start_id = saved.unwrap_or_else(|| if founder != 0 { founder } else { 4 });
    for id in start_id..=999 {
        let keydir = dir.join(format!("peer-{id}"));
        if !keydir.exists() {
            ensure!(saved.is_none(), "lost local identity");
            ensure_peer_dir(dir, &keydir, id, None)?;
        }
        let cert = fs::read(keydir.join(format!("{id}.crt")))?;
        let key = fs::read(keydir.join(format!("{id}.key")))?;
        let seed_vec = fs::read(keydir.join(format!("{id}.quic")))?;
        let seed: [u8; 32] = seed_vec.as_slice().try_into()?;
        let qpub = SigningKey::from_bytes(&seed).verifying_key().to_bytes().to_vec();

        let b = Binding {
            cluster: cluster.clone(),
            id,
            cert: cert.clone(),
            quic: qpub,
            learner_only: false,
            endpoint: listen_ip.unwrap_or("").to_string(),
        };
        let reg = Registration::sign(b, &key, &seed)?;
        let encoded = serde_json::to_vec(&reg)?;
        let remote = format!("{JOIN_BUCKET}/enroll/{id}");
        if saved.is_none() {
            let _ = bucket.create_only(&remote, &encoded).await?;
        }
        let existing = bucket.get(&remote).await?;
        if existing != encoded {
            if saved.is_some() || founder != 0 {
                bail!("member already bound");
            }
            continue;
        }
        if saved.is_none() {
            let _ = atomic_create(&member_path, id.to_string().as_bytes());
        }
        let e = Arc::new(Enrollment {
            paired: false,
            dir: keydir,
            approval_dir: dir.to_path_buf(),
            cluster,
            id,
            own_cert: cert,
            own_key: key,
            own_quic_seed: seed,
            members: Mutex::new(BTreeMap::new()),
            bucket: Some(bucket),
        });
        e.refresh().await?;
        return Ok(e);
    }
    bail!("no free learner ID")
}

async fn pair_request_ip(inv: &Invitation, seed: &[u8; 32], body: &[u8]) -> Option<Offer> {
    let tls_cfg = build_pair_client_tls(seed, inv).ok()?;
    let connector = TlsConnector::from(tls_cfg);
    let tcp = timeout(Duration::from_secs(3), TcpStream::connect(&inv.address))
        .await
        .ok()?
        .ok()?;
    let server_name = ServerName::try_from(crate::identity::peer_name(inv.slot)).ok()?;
    let mut tls = timeout(Duration::from_secs(4), connector.connect(server_name, tcp))
        .await
        .ok()?
        .ok()?;
    let len = (body.len() as u32).to_be_bytes();
    timeout(Duration::from_secs(5), async {
        tls.write_all(&len).await?;
        tls.write_all(body).await?;
        tls.flush().await?;
        let mut rlen = [0u8; 4];
        tls.read_exact(&mut rlen).await?;
        let n = u32::from_be_bytes(rlen) as usize;
        if n > 2 * 1024 * 1024 {
            bail!("offer too large");
        }
        let mut out = vec![0u8; n];
        tls.read_exact(&mut out).await?;
        Ok::<Vec<u8>, anyhow::Error>(out)
    })
    .await
    .ok()?
    .ok()
    .and_then(|b| serde_json::from_slice::<Offer>(&b).ok())
    .filter(|o| sha256_hex(o.cluster.as_bytes()) == inv.cluster_pin)
}

async fn pair_request_iroh(token: &str, seed: &[u8; 32], body: &[u8]) -> Option<Offer> {
    let (peer_hex, slot_str) = token.split_once('@')?;
    let slot: u16 = slot_str.parse().ok()?;
    if !(1..=999).contains(&slot) {
        return None;
    }
    let peer_id: EndpointId = peer_hex.parse().ok()?;
    let ep = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::from_bytes(seed))
        .clear_ip_transports()
        .bind_addr(SocketAddr::from(([127, 0, 0, 1], 0)))
        .ok()?
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await
        .ok()?;
    let peer = EndpointAddr::new(peer_id)
        .with_ip_addr(SocketAddr::from(([127, 0, 0, 1], 25000 + slot)));
    let res = timeout(Duration::from_secs(6), async {
        let conn = ep.connect(peer, IROH_PAIR_ALPN).await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(body).await?;
        send.finish()?;
        let reply = recv.read_to_end(2 * 1024 * 1024).await?;
        Ok::<Offer, anyhow::Error>(serde_json::from_slice(&reply)?)
    })
    .await
    .ok()
    .and_then(|r| r.ok());
    ep.close().await;
    res
}

pub async fn pair_learner(
    dir: &Path,
    token: &str,
    listen_ip: Option<&str>,
) -> Result<Arc<Enrollment>> {
    set_private_dir(dir)?;
    check_private_dir(dir)?;

    let (inv_opt, seed_slot, seed_pin): (Option<Invitation>, NodeId, String) =
        if listen_ip.is_some() {
            let inv = Invitation::parse(token)?;
            let slot = inv.slot;
            let pin = inv.cert_pin.clone();
            (Some(inv), slot, pin)
        } else {
            let (peer, hint) = token
                .split_once('@')
                .ok_or_else(|| anyhow::anyhow!("expected printed ID@slot"))?;
            let n: NodeId = hint.parse()?;
            ensure!((1..=999).contains(&n) && peer.len() == 64 && hex::decode(peer).is_ok());
            (None, n, peer.to_string())
        };

    let key_path = dir.join("pair.key");
    let seed: [u8; 32] = if key_path.exists() {
        fs::read(&key_path)?.as_slice().try_into()?
    } else {
        let mut s = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut s);
        atomic_create(&key_path, &s)?;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
        s
    };
    let pub_bytes = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let pub_hex = hex::encode(pub_bytes);
    if listen_ip.is_some() {
        println!("Learner IP identity: {pub_hex}");
    } else {
        println!("Learner iroh ID: {pub_hex}");
    }

    let offer_path = dir.join("pair.json");
    let offer: Offer = if offer_path.exists() {
        serde_json::from_slice(&fs::read(&offer_path)?)?
    } else {
        println!("On the seed, run: raft-node approve <seed-data-dir> {pub_hex}");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
        let mut final_offer = None;
        while tokio::time::Instant::now() < deadline {
            let o = if let Some(inv) = &inv_opt {
                pair_request_ip(inv, &seed, &[]).await
            } else {
                pair_request_iroh(token, &seed, &[]).await
            };
            let Some(o) = o else {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            };
            if !(4..=999).contains(&o.slot) || o.cluster.is_empty() {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            let sub = dir.join(format!("peer-{}", o.slot));
            ensure_peer_dir(dir, &sub, o.slot, Some(&seed))?;
            let cert = fs::read(sub.join(format!("{}.crt", o.slot)))?;
            let key = fs::read(sub.join(format!("{}.key", o.slot)))?;
            let b = Binding {
                cluster: o.cluster.clone(),
                id: o.slot,
                cert,
                quic: pub_bytes.to_vec(),
                learner_only: true,
                endpoint: listen_ip.unwrap_or("").to_string(),
            };
            let reg = Registration::sign(b, &key, &seed)?;
            let body = serde_json::to_vec(&reg)?;
            let reply = if let Some(inv) = &inv_opt {
                pair_request_ip(inv, &seed, &body).await
            } else {
                pair_request_iroh(token, &seed, &body).await
            };
            if let Some(r) = reply {
                if r.slot == o.slot && r.cluster == o.cluster && !r.members.is_empty() {
                    final_offer = Some(r);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        final_offer.ok_or_else(|| anyhow::anyhow!("no pairing approval; verify seed ID and retry"))?
    };

    // Validate returned offer before persisting pair.json
    let seed_member = offer
        .members
        .get(&seed_slot)
        .ok_or_else(|| anyhow::anyhow!("missing seed in offer"))?;
    let self_member = offer
        .members
        .get(&offer.slot)
        .ok_or_else(|| anyhow::anyhow!("missing self in offer"))?;
    let seed_ok = if let Some(inv) = &inv_opt {
        sha256_hex(&seed_member.cert) == seed_pin
            && sha256_hex(offer.cluster.as_bytes()) == inv.cluster_pin
            && offer.cluster.starts_with(IP_GENESIS_PREFIX)
            && seed_member.endpoint == inv.address
    } else {
        hex::encode(&seed_member.quic) == seed_pin && offer.cluster.starts_with(IROH_GENESIS_PREFIX)
    };
    ensure!(seed_ok, "wrong paired seed identity");
    for (&id, m) in &offer.members {
        ensure!(
            id == m.id
                && m.cluster == offer.cluster
                && (listen_ip.is_some() && endpoint_ip(&m.endpoint)
                    || listen_ip.is_none() && m.endpoint.is_empty()),
            "wrong member binding"
        );
    }
    ensure!(
        (4..=999).contains(&offer.slot)
            && self_member.learner_only
            && self_member.endpoint == listen_ip.unwrap_or("")
            && self_member.quic.as_slice() == pub_bytes,
        "wrong paired identity"
    );

    let encoded_offer = serde_json::to_vec(&offer)?;
    let _ = atomic_create(&offer_path, &encoded_offer);
    ensure!(fs::read(&offer_path)? == encoded_offer, "conflicting paired identity");

    let member_path = dir.join("member");
    let _ = atomic_create(&member_path, offer.slot.to_string().as_bytes());
    ensure!(
        fs::read_to_string(&member_path)?.trim() == offer.slot.to_string(),
        "wrong volume"
    );

    let sub = dir.join(format!("peer-{}", offer.slot));
    let own_cert = fs::read(sub.join(format!("{}.crt", offer.slot)))?;
    let own_key = fs::read(sub.join(format!("{}.key", offer.slot)))?;
    Ok(Arc::new(Enrollment {
        paired: true,
        dir: sub,
        approval_dir: dir.to_path_buf(),
        cluster: offer.cluster,
        id: offer.slot,
        own_cert,
        own_key,
        own_quic_seed: seed,
        members: Mutex::new(offer.members),
        bucket: None,
    }))
}
