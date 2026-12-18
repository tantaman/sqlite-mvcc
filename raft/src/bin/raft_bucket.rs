//! Pure-Rust in-memory S3-compatible create-only object store fixture.
//! Listens on TCP 127.0.0.1:23000 (default) or a private Unix domain socket.

use anyhow::Result;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};

type Store = Arc<Mutex<BTreeMap<String, Vec<u8>>>>;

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
    let mut if_none_match = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim();
            if k == "content-length" {
                content_len = v.parse().unwrap_or(0);
            } else if k == "if-none-match" && v == "*" {
                if_none_match = true;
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

    let (status, resp_body) = match method {
        "PUT" => {
            let key = target.trim_start_matches("/mvcc/").to_string();
            let mut map = store.lock().unwrap();
            if if_none_match && map.contains_key(&key) {
                ("412 Precondition Failed", b"exists".to_vec())
            } else {
                map.insert(key, body);
                ("200 OK", b"ok".to_vec())
            }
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
                ("200 OK", xml.into_bytes())
            } else {
                let key = target.trim_start_matches("/mvcc/");
                let map = store.lock().unwrap();
                if let Some(v) = map.get(key) {
                    ("200 OK", v.clone())
                } else {
                    ("404 Not Found", b"not found".to_vec())
                }
            }
        }
        _ => ("405 Method Not Allowed", b"method".to_vec()),
    };

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp_body.len()
    );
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
