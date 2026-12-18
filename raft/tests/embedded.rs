use mvcc_raft::enroll::{Binding, Registration};
use mvcc_raft::identity::{IP_GENESIS_PREFIX, IROH_GENESIS_PREFIX, Invitation, ensure_peer_dir};
use mvcc_raft::types::sha256_hex;
use mvcc_raft::{
    Cluster, ClusterOptions, Command, Config, Node, NodeId, Op, SqlValue, Transport, endpoint_ip,
    provision,
};
use std::collections::BTreeMap;
use std::fs;
use std::net::{TcpListener, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn temp_dir(prefix: &str) -> PathBuf {
    let n: u64 = rand::random();
    let d = std::env::temp_dir().join(format!("{prefix}-{n:016x}"));
    fs::create_dir_all(&d).unwrap();
    d
}

fn free_tcp_endpoints(host: &str, count: usize) -> Vec<String> {
    let listeners: Vec<TcpListener> = (0..count)
        .map(|_| TcpListener::bind(format!("{host}:0")).unwrap())
        .collect();
    listeners.iter().map(|l| l.local_addr().unwrap().to_string()).collect()
}

fn free_udp_ports(count: usize) -> Vec<u16> {
    let socks: Vec<UdpSocket> = (0..count)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    socks.iter().map(|s| s.local_addr().unwrap().port()).collect()
}

async fn wait_leader(nodes: &BTreeMap<NodeId, Arc<Node>>) -> NodeId {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        for (&id, n) in nodes {
            if n.is_leader() {
                return id;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("election timeout");
}

async fn run_embedded_suite(transport: Transport, host: &str) {
    let root = temp_dir("mvcc-emb");
    let keys = root.join("keys");
    let reg = root.join("registry");
    provision(&keys, 4).unwrap();

    let (endpoints, iroh_ports) = match transport {
        Transport::DirectIp => (free_tcp_endpoints(host, 4), vec![]),
        Transport::Iroh => (vec![], free_udp_ports(4)),
    };

    let make_cfg = |id: NodeId| Config {
        dir: root.join(format!("member-{id}")),
        registry: reg.clone(),
        keys: keys.clone(),
        id,
        transport,
        endpoints: endpoints.clone(),
        iroh_ports: iroh_ports.clone(),
    };

    let mut nodes: BTreeMap<NodeId, Arc<Node>> = BTreeMap::new();
    for id in 1..=4 {
        nodes.insert(id, Arc::new(Node::open(make_cfg(id)).await.unwrap()));
    }

    // Learner 4 closes and reopens BEFORE receiving any Raft RPC.
    nodes.remove(&4).unwrap().close().await.unwrap();
    nodes.insert(4, Arc::new(Node::open(make_cfg(4)).await.unwrap()));

    // Join learner 4 (idempotent; retry on transient election).
    let mut leader_id = wait_leader(&nodes).await;
    for _ in 0..10 {
        leader_id = wait_leader(&nodes).await;
        if nodes[&leader_id].join(4).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let leader = nodes[&leader_id].clone();
    leader.join(4).await.unwrap();

    // Duplicate volume open must fail (exclusive OS flock).
    assert!(Node::open(make_cfg(leader_id)).await.is_err());

    // Raw SQL injection must be rejected before Raft submission.
    let bad = Command {
        id: "bypass".into(),
        ops: vec![Op {
            f: "UPDATE reg SET v=1".into(),
            k: 0,
            v: 0,
            w: 0,
            sql: String::new(),
        }],
    };
    assert!(leader.apply(bad).await.is_err());

    // 12 concurrent retries with the same ID must deduplicate to a single append.
    let write = Command {
        id: "once".into(),
        ops: vec![
            Op { f: "append".into(), k: 0, v: 7, w: 0, sql: String::new() },
            Op { f: "list".into(), k: 0, v: 0, w: 0, sql: String::new() },
        ],
    };
    let mut handles = Vec::new();
    for _ in 0..12 {
        let l = leader.clone();
        let c = write.clone();
        handles.push(tokio::spawn(async move { l.apply(c).await }));
    }
    for h in handles {
        assert_eq!(h.await.unwrap().unwrap(), "ok;[7]");
    }

    // Conflicting body with same ID returns "collision".
    let conflict = Command {
        id: "once".into(),
        ops: vec![Op { f: "append".into(), k: 0, v: 9, w: 0, sql: String::new() }],
    };
    assert_eq!(leader.apply(conflict).await.unwrap(), "collision");

    // Idempotent concurrent close of leader -> automatic election -> data survives.
    let mut close_handles = Vec::new();
    for _ in 0..3 {
        let l = leader.clone();
        close_handles.push(tokio::spawn(async move { l.close().await }));
    }
    for h in close_handles {
        h.await.unwrap().unwrap();
    }
    nodes.remove(&leader_id);

    // Closed handle must reject apply.
    assert!(leader.apply(write.clone()).await.is_err());

    let new_leader = wait_leader(&nodes).await;
    let check_cmd = |name: &str| Command {
        id: name.into(),
        ops: vec![Op { f: "list".into(), k: 0, v: 0, w: 0, sql: String::new() }],
    };
    assert_eq!(nodes[&new_leader].apply(check_cmd("after-election")).await.unwrap(), "[7]");

    // Reopen old leader, then close and reopen ALL 3 voters.
    nodes.insert(leader_id, Arc::new(Node::open(make_cfg(leader_id)).await.unwrap()));
    for id in 1..=3 {
        nodes.remove(&id).unwrap().close().await.unwrap();
    }

    // Switching transport on reopen must be rejected.
    let mut wrong = make_cfg(1);
    match transport {
        Transport::DirectIp => {
            wrong.transport = Transport::Iroh;
            wrong.endpoints.clear();
        }
        Transport::Iroh => {
            wrong.transport = Transport::DirectIp;
            wrong.endpoints = free_tcp_endpoints("127.0.0.1", 4);
            wrong.iroh_ports.clear();
        }
    }
    assert!(Node::open(wrong).await.is_err());

    for id in 1..=3 {
        nodes.insert(id, Arc::new(Node::open(make_cfg(id)).await.unwrap()));
    }
    let mut got_after = None;
    let mut got_retry = None;
    for _ in 0..20 {
        let l = wait_leader(&nodes).await;
        if got_after.is_none() {
            if let Ok(v) = nodes[&l].apply(check_cmd("after-restart")).await {
                got_after = Some(v);
            }
        }
        if got_after.is_some() && got_retry.is_none() {
            if let Ok(v) = nodes[&l].apply(write.clone()).await {
                got_retry = Some(v);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(got_after.as_deref(), Some("[7]"));
    assert_eq!(got_retry.as_deref(), Some("ok;[7]"));

    for (_, n) in nodes {
        n.close().await.unwrap();
    }
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_embedded_ipv4() {
    run_embedded_suite(Transport::DirectIp, "127.0.0.1").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_embedded_ipv6() {
    run_embedded_suite(Transport::DirectIp, "[::1]").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_embedded_iroh_in_process() {
    run_embedded_suite(Transport::Iroh, "").await;
}

#[test]
fn test_invitation_and_enrollment_guards() {
    for addr in ["127.0.0.1:31001", "[::1]:31001"] {
        let inv = Invitation {
            address: addr.into(),
            slot: 1,
            cert_pin: sha256_hex(b"cert"),
            cluster_pin: sha256_hex(b"genesis"),
        };
        assert_eq!(Invitation::parse(&inv.to_string()).unwrap(), inv);
    }
    for bad in [
        "localhost:1",
        "::1:2",
        "127.0.0.1:0",
        "[::]:1",
        "0.0.0.0:1",
        "[::ffff:127.0.0.1]:1",
        "127.0.0.1:99999",
    ] {
        assert!(!endpoint_ip(bad), "unexpectedly accepted {bad}");
    }
    assert!(Invitation::parse("ip:127.0.0.1:31001").is_err());

    let dir = temp_dir("mvcc-enroll");
    let stale = dir.join(".peer-stale");
    fs::create_dir_all(&stale).unwrap();
    fs::write(stale.join("4.crt"), b"partial").unwrap();

    let target = dir.join("peer-4");
    let seed = [7u8; 32];
    ensure_peer_dir(&dir, &target, 4, Some(&seed)).unwrap();
    let cert1 = fs::read(target.join("4.crt")).unwrap();
    let key1 = fs::read(target.join("4.key")).unwrap();
    assert_eq!(fs::read(target.join("4.quic")).unwrap(), seed);

    // Idempotent restart: must not regenerate existing cert.
    ensure_peer_dir(&dir, &target, 4, Some(&seed)).unwrap();
    assert_eq!(fs::read(target.join("4.crt")).unwrap(), cert1);

    let qpub = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes()
        .to_vec();
    let ip_cluster = format!("{IP_GENESIS_PREFIX}test");
    let b = Binding {
        cluster: ip_cluster.clone(),
        id: 4,
        cert: cert1,
        quic: qpub,
        learner_only: true,
        endpoint: "[::1]:32004".into(),
    };
    let mut reg = Registration::sign(b.clone(), &key1, &seed).unwrap();
    reg.verify(&ip_cluster, 4).unwrap();
    assert!(reg.verify(&ip_cluster, 5).is_err());
    reg.binding.endpoint = "[::1]:32005".into();
    assert!(reg.verify(&ip_cluster, 4).is_err());

    let iroh_cluster = format!("{IROH_GENESIS_PREFIX}test");
    let mut mixed = b;
    mixed.cluster = iroh_cluster.clone();
    let mixed_reg = Registration::sign(mixed, &key1, &seed).unwrap();
    assert!(mixed_reg.verify(&iroh_cluster, 4).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_cluster_create_ensure_join_and_sql() {
    let root = temp_dir("mvcc-sql-api");
    let keys = root.join("keys");
    let store = root.join("object-store");
    provision(&keys, 4).unwrap();
    let endpoints = free_tcp_endpoints("127.0.0.1", 4);

    // Without an object store, create / ensure / join must all fail closed.
    let no_store = ClusterOptions {
        dir: root.join("no-store"),
        object_store: None,
        keys: keys.clone(),
        id: 1,
        transport: Transport::DirectIp,
        endpoints: endpoints.clone(),
        iroh_ports: vec![],
    };
    assert!(Cluster::create(no_store.clone()).await.is_err());
    assert!(Cluster::ensure(no_store).await.is_err());

    let opts = |id: NodeId| ClusterOptions {
        dir: root.join(format!("n-{id}")),
        object_store: Some(store.clone()),
        keys: keys.clone(),
        id,
        transport: Transport::DirectIp,
        endpoints: endpoints.clone(),
        iroh_ports: vec![],
    };

    let mut nodes: BTreeMap<NodeId, Arc<Node>> = BTreeMap::new();
    for id in 1..=3 {
        nodes.insert(id, Arc::new(Cluster::create(opts(id)).await.unwrap()));
    }
    let leader_id = wait_leader(&nodes).await;
    let leader = nodes[&leader_id].clone();

    // Join learner 4 via Cluster::join.
    let learner = Arc::new(Cluster::join(opts(4), &leader).await.unwrap());
    nodes.insert(4, learner);

    // Normal deterministic SQL via exec / exec_batch / query.
    leader
        .exec(
            "ddl-1",
            "CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT, score REAL)",
        )
        .await
        .unwrap();
    leader
        .exec_batch(
            "seed-1",
            &[
                "INSERT INTO users VALUES (1, 'tobi', 9.5)",
                "INSERT INTO users VALUES (2, 'ada', NULL)",
            ],
        )
        .await
        .unwrap();
    // Retry with same ID deduplicates cleanly.
    leader
        .exec_batch(
            "seed-1",
            &[
                "INSERT INTO users VALUES (1, 'tobi', 9.5)",
                "INSERT INTO users VALUES (2, 'ada', NULL)",
            ],
        )
        .await
        .unwrap();

    // Nondeterministic / host-local SQL rejected before Raft.
    assert!(leader.exec("bad-1", "INSERT INTO users VALUES (3, 'x', RANDOM())").await.is_err());
    assert!(leader.exec("bad-2", "PRAGMA synchronous=OFF").await.is_err());
    assert!(leader.exec("bad-3", "SELECT CURRENT_TIMESTAMP").await.is_err());

    // Deterministic constraint violation returns Err without crashing the FSM.
    assert!(
        leader
            .exec("dup-pk", "INSERT INTO users VALUES (1, 'conflict', 1.0)")
            .await
            .is_err()
    );

    let rows = leader
        .query("q-1", "SELECT id, name, score FROM users ORDER BY id")
        .await
        .unwrap();
    assert_eq!(
        rows,
        vec![
            vec![SqlValue::Integer(1), SqlValue::Text("tobi".into()), SqlValue::Float(9.5)],
            vec![SqlValue::Integer(2), SqlValue::Text("ada".into()), SqlValue::Null],
        ]
    );

    // Close all voters; Cluster::create must reject existing volume, Cluster::ensure reopens cleanly.
    for id in 1..=3 {
        nodes.remove(&id).unwrap().close().await.unwrap();
    }
    assert!(Cluster::create(opts(1)).await.is_err());
    for id in 1..=3 {
        nodes.insert(id, Arc::new(Cluster::ensure(opts(id)).await.unwrap()));
    }
    let final_leader = wait_leader(&nodes).await;
    let replayed = nodes[&final_leader]
        .query("q-2", "SELECT name FROM users ORDER BY id")
        .await
        .unwrap();
    assert_eq!(
        replayed,
        vec![
            vec![SqlValue::Text("tobi".into())],
            vec![SqlValue::Text("ada".into())],
        ]
    );

    for (_, n) in nodes {
        n.close().await.unwrap();
    }
    let _ = fs::remove_dir_all(&root);
}
