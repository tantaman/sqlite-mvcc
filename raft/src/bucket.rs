use crate::fsm::InnerState;
use crate::storage::atomic_create;
use crate::types::Archive;
use anyhow::{Result, bail};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};
use tokio::time::{Duration, timeout};

pub const ENDPOINT_PREFIX: &str = "http://127.0.0.1:23000/mvcc/";
pub const JOIN_BUCKET: &str = "http://127.0.0.1:23000/mvcc/cluster";

#[derive(Clone, Debug)]
pub enum StoreTarget {
    Tcp(String),          // e.g. "127.0.0.1:23000"
    UnixSocket(PathBuf),  // e.g. "/tmp/.../store.sock"
    Dir(PathBuf),         // local filesystem directory
}

#[derive(Clone)]
pub struct BucketClient {
    pub target: StoreTarget,
    pub offline: std::sync::Arc<AtomicBool>,
}

impl BucketClient {
    pub fn from_bucket_arg(bucket: &str, socket: Option<PathBuf>, offline: std::sync::Arc<AtomicBool>) -> Self {
        let target = if let Some(sock) = socket {
            StoreTarget::UnixSocket(sock)
        } else if bucket.starts_with(ENDPOINT_PREFIX) {
            StoreTarget::Tcp("127.0.0.1:23000".into())
        } else {
            StoreTarget::Dir(PathBuf::from(bucket))
        };
        Self { target, offline }
    }

    async fn http_raw(&self, method: &str, path: &str, body: &[u8], exclusive: bool) -> Result<(u16, Vec<u8>)> {
        if self.offline.load(Ordering::Relaxed) {
            bail!("bucket offline");
        }
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:23000\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        if exclusive {
            req.push_str("If-None-Match: *\r\n");
        }
        req.push_str("\r\n");

        let mut resp = Vec::new();
        match &self.target {
            StoreTarget::Tcp(addr) => {
                let mut s = timeout(Duration::from_secs(2), TcpStream::connect(addr)).await??;
                s.write_all(req.as_bytes()).await?;
                s.write_all(body).await?;
                s.shutdown().await?;
                timeout(Duration::from_secs(2), s.read_to_end(&mut resp)).await??;
            }
            StoreTarget::UnixSocket(sock) => {
                let mut s = timeout(Duration::from_secs(2), UnixStream::connect(sock)).await??;
                s.write_all(req.as_bytes()).await?;
                s.write_all(body).await?;
                s.shutdown().await?;
                timeout(Duration::from_secs(2), s.read_to_end(&mut resp)).await??;
            }
            StoreTarget::Dir(_) => bail!("http_raw called on directory bucket"),
        }

        let split = resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| anyhow::anyhow!("malformed http response"))?;
        let head = std::str::from_utf8(&resp[..split])?;
        let status_line = head.lines().next().unwrap_or("");
        let code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| anyhow::anyhow!("bad status line: {status_line}"))?;
        Ok((code, resp[split + 4..].to_vec()))
    }

    fn key_path(full_key: &str) -> String {
        if let Some(rest) = full_key.strip_prefix("http://127.0.0.1:23000") {
            rest.to_string()
        } else if full_key.starts_with('/') {
            full_key.to_string()
        } else {
            format!("/mvcc/{full_key}")
        }
    }

    /// Create-only write; returns `Ok(true)` if created, `Ok(false)` if already exists (412/EEXIST).
    pub async fn create_only(&self, key: &str, data: &[u8]) -> Result<bool> {
        match &self.target {
            StoreTarget::Dir(dir) => {
                let p = if Path::new(key).is_absolute() {
                    PathBuf::from(key)
                } else {
                    dir.join(key)
                };
                if let Some(parent) = p.parent() {
                    fs::create_dir_all(parent)?;
                }
                match atomic_create(&p, data) {
                    Ok(()) => Ok(true),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
                    Err(e) => Err(e.into()),
                }
            }
            _ => {
                let (code, body) = self.http_raw("PUT", &Self::key_path(key), data, true).await?;
                if code == 412 {
                    return Ok(false);
                }
                if (200..300).contains(&code) {
                    return Ok(true);
                }
                bail!("PUT {key} failed: {code} {}", String::from_utf8_lossy(&body));
            }
        }
    }

    pub async fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        match &self.target {
            StoreTarget::Dir(dir) => {
                let p = if Path::new(key).is_absolute() {
                    PathBuf::from(key)
                } else {
                    dir.join(key)
                };
                if let Some(parent) = p.parent() {
                    fs::create_dir_all(parent)?;
                }
                crate::storage::atomic_write(&p, data)
            }
            _ => {
                let (code, body) = self.http_raw("PUT", &Self::key_path(key), data, false).await?;
                if (200..300).contains(&code) {
                    return Ok(());
                }
                bail!("PUT {key} failed: {code} {}", String::from_utf8_lossy(&body));
            }
        }
    }

    pub async fn get(&self, key: &str) -> Result<Vec<u8>> {
        match &self.target {
            StoreTarget::Dir(dir) => {
                let p = if Path::new(key).is_absolute() {
                    PathBuf::from(key)
                } else {
                    dir.join(key)
                };
                Ok(fs::read(p)?)
            }
            _ => {
                let (code, body) = self.http_raw("GET", &Self::key_path(key), &[], false).await?;
                if (200..300).contains(&code) {
                    return Ok(body);
                }
                bail!("GET {key} failed: {code} {}", String::from_utf8_lossy(&body));
            }
        }
    }

    pub async fn claim(&self, key: &str, data: &str) -> Result<String> {
        let _ = self.create_only(key, data.as_bytes()).await?;
        let b = self.get(key).await?;
        Ok(String::from_utf8(b)?)
    }

    pub async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>> {
        match &self.target {
            StoreTarget::Dir(dir) => {
                let mut out = Vec::new();
                if let Ok(rd) = fs::read_dir(dir) {
                    for ent in rd.flatten() {
                        let name = ent.file_name().to_string_lossy().into_owned();
                        if name.starts_with(prefix) {
                            out.push(name);
                        }
                    }
                }
                Ok(out)
            }
            _ => {
                let (code, body) = self
                    .http_raw("GET", &format!("/mvcc/?prefix={prefix}"), &[], false)
                    .await?;
                if !(200..300).contains(&code) {
                    bail!("LIST {prefix} failed: {code}");
                }
                let xml = String::from_utf8_lossy(&body);
                let mut keys = Vec::new();
                let mut rest = xml.as_ref();
                while let Some(start) = rest.find("<Key>") {
                    let after = &rest[start + 5..];
                    if let Some(end) = after.find("</Key>") {
                        keys.push(after[..end].to_string());
                        rest = &after[end + 6..];
                    } else {
                        break;
                    }
                }
                Ok(keys)
            }
        }
    }
}

/// Offline extraction & validation of an immutable archive into a 4 KiB MVCC SQLite file.
pub fn extract_archive(genesis_path: &Path, archive_path: &Path, out_dir: &Path) -> Result<()> {
    let genesis = fs::read_to_string(genesis_path)?;
    let data = fs::read(archive_path)?;
    let archive: Archive = serde_json::from_slice(&data)?;
    archive.validate(&genesis)?;
    fs::create_dir(out_dir)?;
    let mut state = InnerState::new(out_dir.to_path_buf(), 4096)?;
    for rec in &archive.records {
        state.apply_record(rec.clone())?;
    }
    println!(
        "offline 4KiB projection of {} commands through {}/{} only; not a Raft volume",
        archive.records.len(),
        archive.term,
        archive.index
    );
    Ok(())
}
