//! Pure-Rust in-memory S3-compatible object store fixture supporting ETag CAS
//! (`If-Match`, `If-None-Match: *`), byte `Range` GETs (206), `DELETE`, and `?prefix=` listing.
//! Listens on TCP 127.0.0.1:23000 (default) or a private Unix domain socket.

use anyhow::Result;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};

struct Obj {
    data: Vec<u8>,
    etag: String,
}

type Store = Arc<Mutex<BTreeMap<String, Obj>>>;

fn compute_etag(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

async fn handle_conn<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, store: Store) {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut tmp).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
                if buf.len() > 64 * 1024 {
                    return;
                }
            }
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let Some(req_line) = lines.next() else { return };
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let target = parts[1];

    let mut content_len = 0usize;
    let mut if_none_match: Option<String> = None;
    let mut if_match: Option<String> = None;
    let mut range_hdr: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim();
            match k.as_str() {
                "content-length" => content_len = v.parse().unwrap_or(0),
                "if-none-match" => if_none_match = Some(v.trim_matches('"').to_string()),
                "if-match" => if_match = Some(v.trim_matches('"').to_string()),
                "range" => range_hdr = Some(v.to_string()),
                _ => {}
            }
        }
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let need = (content_len - body.len()).min(tmp.len());
        match stream.read(&mut tmp[..need]).await {
            Ok(0) | Err(_) => return,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
        }
    }
    body.truncate(content_len);

    let (status, etag_out, resp_body): (&str, Option<String>, Vec<u8>) = match method {
        "PUT" => {
            let key = target.trim_start_matches("/mvcc/").to_string();
            let mut map = store.lock().unwrap();
            if if_none_match.as_deref() == Some("*") && map.contains_key(&key) {
                ("412 Precondition Failed", None, b"exists".to_vec())
            } else if let Some(want) = &if_match {
                let matches = match map.get(&key) {
                    Some(existing) => existing.etag == *want,
                    None => want.is_empty(),
                };
                if !matches {
                    ("412 Precondition Failed", None, b"etag mismatch".to_vec())
                } else {
                    let etag = compute_etag(&body);
                    map.insert(key, Obj { data: body, etag: etag.clone() });
                    ("200 OK", Some(etag), b"ok".to_vec())
                }
            } else {
                let etag = compute_etag(&body);
                map.insert(key, Obj { data: body, etag: etag.clone() });
                ("200 OK", Some(etag), b"ok".to_vec())
            }
        }
        "DELETE" => {
            let key = target.trim_start_matches("/mvcc/");
            store.lock().unwrap().remove(key);
            ("200 OK", None, b"ok".to_vec())
        }
        "GET" => {
            if let Some(q) = target.strip_prefix("/mvcc/?prefix=") {
                let map = store.lock().unwrap();
                let mut xml = String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
                for k in map.keys() {
                    if k.starts_with(q) {
                        xml.push_str(&format!("<Contents><Key>{k}</Key></Contents>"));
                    }
                }
                xml.push_str("</ListBucketResult>");
                ("200 OK", None, xml.into_bytes())
            } else {
                let key = target.trim_start_matches("/mvcc/");
                let map = store.lock().unwrap();
                if let Some(obj) = map.get(key) {
                    if let Some(inm) = &if_none_match {
                        if *inm == obj.etag {
                            ("304 Not Modified", Some(obj.etag.clone()), Vec::new())
                        } else {
                            ("200 OK", Some(obj.etag.clone()), obj.data.clone())
                        }
                    } else if let Some(r) = &range_hdr {
                        if let Some(spec) = r.strip_prefix("bytes=") {
                            if let Some((a, b)) = spec.split_once('-') {
                                let start: usize = a.parse().unwrap_or(0);
                                let end_incl: usize = b.parse().unwrap_or(obj.data.len().saturating_sub(1));
                                if start < obj.data.len() {
                                    let end = (end_incl + 1).min(obj.data.len());
                                    ("206 Partial Content", Some(obj.etag.clone()), obj.data[start..end].to_vec())
                                } else {
                                    ("416 Range Not Satisfiable", None, Vec::new())
                                }
                            } else {
                                ("200 OK", Some(obj.etag.clone()), obj.data.clone())
                            }
                        } else {
                            ("200 OK", Some(obj.etag.clone()), obj.data.clone())
                        }
                    } else {
                        ("200 OK", Some(obj.etag.clone()), obj.data.clone())
                    }
                } else {
                    ("404 Not Found", None, b"not found".to_vec())
                }
            }
        }
        _ => ("405 Method Not Allowed", None, b"method".to_vec()),
    };

    let mut resp = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp_body.len()
    );
    if let Some(et) = etag_out {
        resp.push_str(&format!("ETag: \"{et}\"\r\n"));
    }
    resp.push_str("\r\n");
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.write_all(&resp_body).await;
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let store: Store = Arc::new(Mutex::new(BTreeMap::new()));
    if let Some(sock) = std::env::args().nth(1) {
        let _ = fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock)?;
        fs::set_permissions(&sock, fs::Permissions::from_mode(0o600))?;
        loop {
            let (stream, _) = listener.accept().await?;
            let st = store.clone();
            tokio::spawn(async move { handle_conn(stream, st).await });
        }
    } else {
        let listener = TcpListener::bind("127.0.0.1:23000").await?;
        loop {
            let (stream, _) = listener.accept().await?;
            let st = store.clone();
            tokio::spawn(async move { handle_conn(stream, st).await });
        }
    }
}
