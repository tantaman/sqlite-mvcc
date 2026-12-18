use crate::bucket::{BucketClient, ENDPOINT_PREFIX, JOIN_BUCKET, extract_archive};
use crate::enroll::{Enrollment, approve, enroll_via_bucket, pair_learner};
use crate::identity::{
    Invitation, endpoint_ip, nonce_hex, provision, set_private_dir,
};
use crate::storage::{atomic_create, atomic_write};
use crate::transport::{NetworkState, Roster, TransportKind};
use crate::types::{Archive, Command, NodeId, sha256_bytes, sha256_hex};
use crate::{Node, parse_quic_pins, start_node};
use anyhow::{Context, Result, bail, ensure};
use openraft::{BasicNode, ChangeMembers, ServerState};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Duration, timeout};

pub fn run() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    if let Err(e) = rt.block_on(run_async()) {
        eprintln!("fatal: {e:#}");
        std::process::exit(1);
    }
}

async fn run_async() -> Result<()> {
    let mut args: Vec<String> = std::env::args().collect();
    if args.len() == 4 && args[1] == "approve" {
        return approve(Path::new(&args[2]), &args[3]);
    }
    if args.len() == 4 && args[1] == "provision" {
        let count: usize = args[3].parse()?;
        return provision(Path::new(&args[2]), count);
    }
    if args.len() == 5 && args[1] == "extract" {
        return extract_archive(Path::new(&args[2]), Path::new(&args[3]), Path::new(&args[4]));
    }

    let mut listen_ip: Option<String> = None;
    if args.len() >= 4 && args[args.len() - 2] == "--ip" {
        let a = args.pop().unwrap();
        args.pop();
        ensure!(
            endpoint_ip(&a) && (args[1] == "found" || args[1] == "join"),
            "expected found/join ... --ip IP:port"
        );
        listen_ip = Some(a);
    }

    let offline = Arc::new(AtomicBool::new(false));
    let isolated = Arc::new(AtomicBool::new(false));

    let page: u32 = match std::env::var("RAFT_PAGE") {
        Ok(s) if !s.is_empty() => {
            let p: u32 = s.parse()?;
            ensure!(p == 4096 || p == 16384, "invalid database page size");
            p
        }
        _ => 0,
    };

    let (dir, bucket_str, bucket_client, id, cluster, roster_obj, net, direct_mode): (
        PathBuf,
        String,
        BucketClient,
        NodeId,
        String,
        Option<Arc<Enrollment>>,
        NetworkState,
        bool,
    ) = if (args.len() == 4 && args[1] == "join") || (args.len() == 5 && args[1] == "found") {
        let founder: NodeId = if args[1] == "found" {
            let f: NodeId = args[4].parse()?;
            ensure!((1..=3).contains(&f), "founder must be 1..3");
            f
        } else {
            0
        };
        ensure!(page == 0, "enrollment currently requires the default memory projection");
        let selected = if listen_ip.is_some() { "ip" } else { "iroh" };
        if let Ok(old) = std::env::var("RAFT_TRANSPORT") {
            if !old.is_empty() && old != selected {
                bail!("transport mismatch");
            }
        }
        let dir = PathBuf::from(&args[2]);
        let is_pair = founder == 0 && (args[3].contains('@') || args[3].starts_with("ip:"));
        let (enroll, b_str, b_cli) = if is_pair {
            let e = pair_learner(&dir, &args[3], listen_ip.as_deref()).await?;
            let local = dir.join("local");
            set_private_dir(&local)?;
            let cli = BucketClient::from_bucket_arg(
                &local.to_string_lossy(),
                None,
                offline.clone(),
            );
            (e, local.to_string_lossy().into_owned(), cli)
        } else {
            let sock = PathBuf::from(&args[3]);
            let e = enroll_via_bucket(&dir, &sock, founder, listen_ip.as_deref(), offline.clone()).await?;
            let cli = BucketClient::from_bucket_arg(JOIN_BUCKET, Some(sock), offline.clone());
            (e, JOIN_BUCKET.to_string(), cli)
        };

        let id = enroll.id;
        let cluster = enroll.cluster.clone();
        let cluster_hash = sha256_bytes(cluster.as_bytes());
        let roster = build_roster_from_enrollment(&enroll, cluster_hash);
        let direct = listen_ip.is_some();
        let kind = if let Some(ip) = &listen_ip {
            TransportKind::DirectIp { listen: ip.clone() }
        } else {
            TransportKind::Iroh {
                bind_port: 25000 + id as u16,
            }
        };
        let net = NetworkState::new(kind, roster, isolated.clone());
        if !enroll.paired {
            let e_clone = enroll.clone();
            let net_clone = net.clone();
            let handle = tokio::runtime::Handle::current();
            net.set_pair_handler(Arc::new(move |remote, data| {
                let e = e_clone.clone();
                let n = net_clone.clone();
                let offer = tokio::task::block_in_place(|| handle.block_on(e.admit(remote, data)));
                sync_enrollment_to_net(&e, &n);
                serde_json::to_vec(&offer).unwrap_or_default()
            }));
        }
        (dir, b_str, b_cli, id, cluster, Some(enroll), net, direct)
    } else {
        ensure!(
            args.len() == 4 && listen_ip.is_none(),
            "usage: raft-node join DATA SOCKET|ID | found DATA SOCKET ID | DATA BUCKET ID"
        );
        let dir = PathBuf::from(&args[1]);
        let b_str = args[2].clone();
        let id: NodeId = args[3].parse()?;
        ensure!((1..=999).contains(&id), "invalid id");
        set_private_dir(&dir)?;
        if !b_str.starts_with(ENDPOINT_PREFIX) {
            set_private_dir(Path::new(&b_str))?;
        }
        let mode = std::env::var("RAFT_TRANSPORT").unwrap_or_default();
        let keys = std::env::var("RAFT_KEYS").unwrap_or_default();
        ensure!(mode == "ip" || mode == "iroh", "explicit RAFT_TRANSPORT=ip|iroh required");
        ensure!(!keys.is_empty(), "RAFT_KEYS required");
        let keys_dir = PathBuf::from(&keys);
        let count: usize = fs::read_to_string(keys_dir.join("count"))?.trim().parse()?;
        ensure!((3..=999).contains(&count) && (id as usize) <= count, "invalid roster");

        let pins_raw = fs::read(keys_dir.join("quic.pins"))?;
        let mut prefix = if page != 0 {
            format!("v2:{page}:1,2,3:")
        } else {
            "v1:1,2,3:".to_string()
        };
        prefix = format!("secure-v1:{}:{prefix}", sha256_hex(&pins_raw));
        if mode == "ip" {
            prefix = format!("ip:{prefix}");
        }
        let b_cli = BucketClient::from_bucket_arg(&b_str, None, offline.clone());
        let cluster = b_cli
            .claim(&format!("{b_str}/genesis"), &format!("{prefix}{}", nonce_hex()))
            .await?;
        ensure!(cluster.starts_with(&prefix), "wrong cluster format");

        let mut peer_certs = BTreeMap::new();
        let mut peer_endpoints = BTreeMap::new();
        for i in 1..=(count as NodeId) {
            peer_certs.insert(i, fs::read(keys_dir.join(format!("{i}.crt")))?);
            peer_endpoints.insert(i, format!("127.0.0.1:{}", 21000 + i));
        }
        let peer_quic = parse_quic_pins(&String::from_utf8(pins_raw)?)?;
        let own_cert = fs::read(keys_dir.join(format!("{id}.crt")))?;
        let own_key = fs::read(keys_dir.join(format!("{id}.key")))?;
        let own_quic_seed: [u8; 32] = fs::read(keys_dir.join(format!("{id}.quic")))?
            .as_slice()
            .try_into()?;
        let cluster_hash = sha256_bytes(cluster.as_bytes());
        let roster = Roster {
            own_id: id,
            own_cert,
            own_key,
            own_quic_seed,
            cluster: cluster.clone(),
            cluster_hash,
            peer_certs,
            peer_quic,
            peer_endpoints,
            peer_iroh_ports: BTreeMap::new(),
        };
        let direct = mode == "ip";
        let kind = if direct {
            TransportKind::DirectIp {
                listen: format!("127.0.0.1:{}", 21000 + id),
            }
        } else {
            TransportKind::Iroh {
                bind_port: 25000 + id as u16,
            }
        };
        let net = NetworkState::new(kind, roster, isolated.clone());
        (dir, b_str, b_cli, id, cluster, None, net, direct)
    };

    let identity = format!("{cluster}:{id}");
    let id_file = dir.join("identity");
    let _ = atomic_create(&id_file, identity.as_bytes());
    ensure!(fs::read_to_string(&id_file)? == identity, "wrong volume");

    // Claim slot in bucket (for CLI / Jepsen modes)
    let faults = std::env::var("RAFT_JEPSEN").as_deref() == Ok("1");
    let compact = std::env::var("RAFT_TEST_COMPACT").as_deref() == Ok("1");
    let has_local = dir.join("vote.json").exists()
        || dir.join("raft.wal").exists()
        || dir.join("learner.id").exists();
    if !has_local {
        let created = bucket_client
            .create_only(&format!("{bucket_str}/claimed-{id}"), identity.as_bytes())
            .await?;
        ensure!(created, "missing durable state or duplicate ID");
        if id > 3 {
            atomic_write(&dir.join("learner.id"), identity.as_bytes())?;
        }
    }

    let native_bucket = if std::env::var("RAFT_NATIVE_MVCC").as_deref() == Ok("1") {
        match &bucket_client.target {
            crate::bucket::StoreTarget::Tcp(addr) => Some((
                crate::native_mvcc::FixtureEndpoint::Tcp(addr.clone()),
                format!("native-{}", sha256_hex(cluster.as_bytes())[..12].to_string()),
            )),
            crate::bucket::StoreTarget::UnixSocket(p) => Some((
                crate::native_mvcc::FixtureEndpoint::Unix(p.clone()),
                format!("native-{}", sha256_hex(cluster.as_bytes())[..12].to_string()),
            )),
            _ => None,
        }
    } else {
        None
    };

    let node = Arc::new(
        start_node(
            &dir,
            None,
            &identity,
            id,
            999,
            net.clone(),
            page,
            faults,
            compact,
            native_bucket,
            None,
        )
        .await?,
    );

    if let Some(enroll) = &roster_obj {
        if !enroll.paired {
            if direct_mode {
                let ep = listen_ip.as_deref().unwrap_or("");
                println!(
                    "Join ID: {}",
                    Invitation {
                        address: ep.to_string(),
                        slot: id,
                        cert_pin: sha256_hex(&enroll.own_cert),
                        cluster_pin: sha256_hex(cluster.as_bytes()),
                    }
                );
            } else {
                let qpub = ed25519_dalek::SigningKey::from_bytes(&enroll.own_quic_seed)
                    .verifying_key()
                    .to_bytes();
                println!("Join ID: {}@{id}", hex::encode(qpub));
            }
        }
        println!("member {id} listening at http://127.0.0.1:{}; waiting for Raft catch-up", 22000 + id);
    }

    // Background discovery, heartbeat & asynchronous create-only checkpoint archive loop
    {
        let node_bg = node.clone();
        let b_cli = bucket_client.clone();
        let b_str = bucket_str.clone();
        let cluster_bg = cluster.clone();
        let identity_bg = identity.clone();
        let roster_bg = roster_obj.clone();
        let net_bg = net.clone();
        let offline_bg = offline.clone();
        tokio::spawn(async move {
            if let Some(e) = &roster_bg {
                if e.paired {
                    return;
                }
            }
            let mut last_archived: u64 = 0;
            let mut tick = tokio::time::interval(Duration::from_millis(250));
            loop {
                tick.tick().await;
                if offline_bg.load(Ordering::Relaxed) {
                    continue;
                }
                if let Some(e) = &roster_bg {
                    if e.refresh().await.is_ok() {
                        sync_enrollment_to_net(e, &net_bg);
                    }
                }
                let _ = b_cli
                    .put(&format!("{b_str}/live-{id}"), identity_bg.as_bytes())
                    .await;
                if !node_bg.is_leader() {
                    continue;
                }
                discover_learners(&node_bg, &b_cli, &b_str, &cluster_bg, roster_bg.as_deref()).await;

                let hist = node_bg.sm.history_snapshot();
                if let Some(last) = hist.last() {
                    if last.index > last_archived {
                        let idx = last.index;
                        if let Ok(arch) = Archive::new(cluster_bg.clone(), hist) {
                            if let Ok(data) = serde_json::to_vec(&arch) {
                                let path = format!("{b_str}/checkpoint-{idx:020}");
                                match b_cli.create_only(&path, &data).await {
                                    Ok(true) => last_archived = idx,
                                    Ok(false) => {
                                        if let Ok(existing) = b_cli.get(&path).await {
                                            if existing == data {
                                                last_archived = idx;
                                            } else {
                                                panic!("divergent checkpoint");
                                            }
                                        }
                                    }
                                    Err(_) => {}
                                }
                            }
                        }
                    }
                }
            }
        });
    }

    // Local HTTP server on 127.0.0.1:(22000 + id)
    let http_listener = TcpListener::bind(format!("127.0.0.1:{}", 22000 + id)).await?;
    loop {
        let (stream, _) = http_listener.accept().await?;
        let n = node.clone();
        let r = roster_obj.clone();
        let iso = isolated.clone();
        let off = offline.clone();
        tokio::spawn(async move {
            let _ = handle_http(stream, n, r, iso, off).await;
        });
    }
}

fn build_roster_from_enrollment(e: &Enrollment, cluster_hash: [u8; 32]) -> Roster {
    let members = e.members.lock().unwrap();
    let mut peer_certs = BTreeMap::new();
    let mut peer_quic = BTreeMap::new();
    let mut peer_endpoints = BTreeMap::new();
    for (&id, b) in members.iter() {
        peer_certs.insert(id, b.cert.clone());
        if let Ok(arr) = b.quic.as_slice().try_into() {
            peer_quic.insert(id, arr);
        }
        if !b.endpoint.is_empty() {
            peer_endpoints.insert(id, b.endpoint.clone());
        }
    }
    Roster {
        own_id: e.id,
        own_cert: e.own_cert.clone(),
        own_key: e.own_key.clone(),
        own_quic_seed: e.own_quic_seed,
        cluster: e.cluster.clone(),
        cluster_hash,
        peer_certs,
        peer_quic,
        peer_endpoints,
        peer_iroh_ports: BTreeMap::new(),
    }
}

fn sync_enrollment_to_net(e: &Enrollment, net: &NetworkState) {
    let members = e.members.lock().unwrap();
    let mut r = net.roster.write().unwrap();
    for (&id, b) in members.iter() {
        r.peer_certs.insert(id, b.cert.clone());
        if let Ok(arr) = b.quic.as_slice().try_into() {
            r.peer_quic.insert(id, arr);
        }
        if !b.endpoint.is_empty() {
            r.peer_endpoints.insert(id, b.endpoint.clone());
        }
    }
}

async fn discover_learners(
    node: &Node,
    b_cli: &BucketClient,
    b_str: &str,
    cluster: &str,
    roster: Option<&Enrollment>,
) {
    let prefix = if let Some(rest) = b_str.strip_prefix(ENDPOINT_PREFIX) {
        format!("{rest}/live-")
    } else {
        "live-".to_string()
    };
    let Ok(keys) = b_cli.list_prefix(&prefix).await else { return };
    let known: BTreeSet<NodeId> = {
        let m = node.raft.metrics().borrow().membership_config.membership().nodes().map(|(id, _)| *id).collect();
        m
    };
    for key in keys {
        let Some(name) = key.strip_prefix(&prefix) else { continue };
        let Ok(n) = name.parse::<NodeId>() else { continue };
        if n <= 3 || n > 999 || known.contains(&n) {
            continue;
        }
        if let Some(r) = roster {
            if !r.known(n) {
                continue;
            }
        }
        let Ok(b) = b_cli.get(&format!("{b_str}/live-{n}")).await else { continue };
        if String::from_utf8_lossy(&b) != format!("{cluster}:{n}") {
            continue;
        }
        let _ = node
            .raft
            .add_learner(
                n,
                BasicNode {
                    addr: format!("127.0.0.1:{}", 21000 + n),
                },
                true,
            )
            .await;
        return;
    }
}

async fn handle_http(
    mut stream: TcpStream,
    node: Arc<Node>,
    roster: Option<Arc<Enrollment>>,
    isolated: Arc<AtomicBool>,
    offline: Arc<AtomicBool>,
) -> Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = timeout(Duration::from_secs(2), stream.read(&mut tmp)).await??;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        ensure!(buf.len() <= 64 * 1024, "header too large");
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0];
    let full_path = parts[1];
    let (path, query) = full_path.split_once('?').unwrap_or((full_path, ""));

    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    ensure!(content_len <= 65536, "body too large");
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = timeout(Duration::from_secs(2), stream.read(&mut tmp)).await??;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    let (status, resp_body) = match path {
        "/status" => {
            let state = node.raft.metrics().borrow().state;
            let role = match state {
                ServerState::Leader => "Leader",
                ServerState::Candidate => "Candidate",
                ServerState::Shutdown => "Shutdown",
                _ => "Follower",
            };
            ("200 OK", format!("{role} {}", node.applied_index()))
        }
        "/fault" => {
            for kv in query.split('&') {
                if let Some((k, v)) = kv.split_once('=') {
                    if k == "cut" {
                        isolated.store(v == "1", Ordering::Relaxed);
                    } else if k == "bucket" {
                        offline.store(v == "1", Ordering::Relaxed);
                    }
                }
            }
            ("200 OK", "ok".into())
        }
        "/op" => match serde_json::from_slice::<Command>(&body) {
            Err(_) => ("400 Bad Request", "invalid".into()),
            Ok(cmd) => match cmd.validate() {
                Err(msg) => ("400 Bad Request", msg),
                Ok(()) => match timeout(Duration::from_secs(2), node.apply(cmd)).await {
                    Ok(Ok(reply)) => ("200 OK", reply),
                    Ok(Err(e)) => ("503 Service Unavailable", e.to_string()),
                    Err(_) => ("503 Service Unavailable", "timeout".into()),
                },
            },
        },
        "/membership" => handle_membership(method, query, &node, roster.as_deref()).await,
        _ => ("404 Not Found", "not found".into()),
    };

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    Ok(())
}

async fn handle_membership(
    method: &str,
    query: &str,
    node: &Node,
    roster: Option<&Enrollment>,
) -> (&'static str, String) {
    if method != "POST" {
        return ("400 Bad Request", "POST required".into());
    }
    let mut id_str = "";
    let mut action = "";
    for kv in query.split('&') {
        if let Some((k, v)) = kv.split_once('=') {
            if k == "id" {
                id_str = v;
            } else if k == "action" {
                action = v;
            }
        }
    }
    let Ok(id) = id_str.parse::<NodeId>() else {
        return ("400 Bad Request", "expected a learner ID".into());
    };
    if !(4..=999).contains(&id) {
        return ("400 Bad Request", "expected a learner ID".into());
    }
    if node.raft.ensure_linearizable().await.is_err() {
        return ("503 Service Unavailable", "not leader".into());
    }
    let at = node.applied_index();
    let voters: BTreeSet<NodeId> = node
        .raft
        .metrics()
        .borrow()
        .membership_config
        .membership()
        .voter_ids()
        .collect();
    let all_nodes: BTreeSet<NodeId> = node
        .raft
        .metrics()
        .borrow()
        .membership_config
        .membership()
        .nodes()
        .map(|(n, _)| *n)
        .collect();
    if !all_nodes.contains(&id) {
        return ("404 Not Found", "unknown learner".into());
    }

    match action {
        "promote" => {
            if let Some(r) = roster {
                if !r.known(id) || r.is_learner_only(id) {
                    return ("403 Forbidden", "not eligible to vote".into());
                }
            }
            if voters.contains(&id) {
                return ("409 Conflict", "not a learner".into());
            }
            // Refuse promotion if the learner hasn't applied the leader's barrier yet.
            let mut caught = false;
            for _ in 0..20 {
                if let Ok(status) = fetch_peer_status(id).await {
                    let mut sp = status.split_whitespace();
                    if let (Some(role), Some(idx_s)) = (sp.next(), sp.next()) {
                        if role == "Follower" && idx_s.parse::<u64>().unwrap_or(0) >= at {
                            caught = true;
                            break;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            if !caught {
                return ("409 Conflict", "not caught up".into());
            }
            let mut next_voters = BTreeMap::new();
            next_voters.insert(
                id,
                BasicNode {
                    addr: format!("127.0.0.1:{}", 21000 + id),
                },
            );
            match timeout(
                Duration::from_secs(2),
                node.raft
                    .change_membership(ChangeMembers::AddVoterIds(BTreeSet::from([id])), true),
            )
            .await
            {
                Ok(Ok(r)) => ("200 OK", r.log_id.index.to_string()),
                Ok(Err(e)) => ("503 Service Unavailable", e.to_string()),
                Err(_) => ("503 Service Unavailable", "timeout".into()),
            }
        }
        "demote" => {
            if !voters.contains(&id) {
                return ("409 Conflict", "not voter".into());
            }
            match timeout(
                Duration::from_secs(2),
                node.raft
                    .change_membership(ChangeMembers::RemoveVoters(BTreeSet::from([id])), true),
            )
            .await
            {
                Ok(Ok(r)) => ("200 OK", r.log_id.index.to_string()),
                Ok(Err(e)) => ("503 Service Unavailable", e.to_string()),
                Err(_) => ("503 Service Unavailable", "timeout".into()),
            }
        }
        _ => ("400 Bad Request", "unknown change".into()),
    }
}

async fn fetch_peer_status(id: NodeId) -> Result<String> {
    let mut s = timeout(
        Duration::from_millis(500),
        TcpStream::connect(format!("127.0.0.1:{}", 22000 + id)),
    )
    .await??;
    s.write_all(b"GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await?;
    let mut resp = Vec::new();
    timeout(Duration::from_millis(500), s.read_to_end(&mut resp)).await??;
    let pos = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("bad status response")?;
    Ok(String::from_utf8_lossy(&resp[pos + 4..]).trim().to_string())
}
