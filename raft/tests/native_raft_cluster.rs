use mvcc_raft::native_mvcc::FixtureEndpoint;
use mvcc_raft::{Command, Config, Node, NodeId, Op, Transport, provision};
use std::collections::BTreeMap;
use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command as ProcCmd, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct BucketGuard {
    child: Child,
    dir: PathBuf,
}

impl Drop for BucketGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn spawn_bucket() -> (BucketGuard, PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!("mvcc-live-native-{:016x}", rand::random::<u64>()));
    fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("store.sock");
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let bin = manifest_dir.parent().unwrap().join("build/raft-bucket");
    let child = ProcCmd::new(&bin)
        .arg(&sock)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn build/raft-bucket");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !sock.exists() {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(sock.exists());
    (BucketGuard { child, dir: dir.clone() }, dir, sock)
}

fn free_endpoints(count: usize) -> Vec<String> {
    let ls: Vec<TcpListener> = (0..count)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    ls.iter().map(|l| l.local_addr().unwrap().to_string()).collect()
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

fn op(f: &str, k: i64, v: i64) -> Op {
    Op {
        f: f.into(),
        k,
        v,
        w: 0,
        sql: String::new(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_live_openraft_native_mvcc_install_purge_and_leader_promotion() {
    let (_guard, root, sock) = spawn_bucket();
    let keys = root.join("keys");
    let reg = root.join("registry");
    provision(&keys, 4).unwrap();
    let endpoints = free_endpoints(4);
    let ep = FixtureEndpoint::Unix(sock);
    let prefix = "live-cluster".to_string();

    let open_one = |id: NodeId| {
        let cfg = Config {
            dir: root.join(format!("n-{id}")),
            registry: reg.clone(),
            keys: keys.clone(),
            id,
            transport: Transport::DirectIp,
            endpoints: endpoints.clone(),
            iroh_ports: vec![],
        };
        let ep = ep.clone();
        let prefix = prefix.clone();
        async move { Arc::new(Node::open_native(cfg, ep, prefix, Some(20)).await.unwrap()) }
    };

    // 1. Start 3 voters in native MVCC-root mode (compacting every 20 logs)
    let mut nodes: BTreeMap<NodeId, Arc<Node>> = BTreeMap::new();
    for id in 1..=3 {
        nodes.insert(id, open_one(id).await);
    }
    let l1 = wait_leader(&nodes).await;

    // 2. Write 55 mutations (triggers multiple native MVCC checkpoints + WAL prefix purges)
    for i in 1..=55i64 {
        let cmd = Command {
            id: format!("m-{i}"),
            ops: vec![op("write", i % 16, i * 10), op("append", i % 3, i)],
        };
        assert_eq!(nodes[&l1].apply(cmd).await.unwrap(), "ok;ok");
    }
    // Force a clean checkpoint on leader 1 and wait briefly for purge
    nodes[&l1].trigger_snapshot().await.unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Verify pure reads use ReadIndex barrier without growing _raft_dedup!
    let (dedup_before, _) = nodes[&l1].native_dedup_stats().unwrap();
    for i in 1..=10i64 {
        let r = nodes[&l1]
            .apply(Command {
                id: format!("r-{i}"),
                ops: vec![op("read", i % 16, 0)],
            })
            .await
            .unwrap();
        assert!(r.parse::<i64>().is_ok());
    }
    let (dedup_after, dedup_bytes) = nodes[&l1].native_dedup_stats().unwrap();
    assert_eq!(dedup_before, dedup_after, "pure reads must not grow _raft_dedup");

    // Verify snapshot.json on leader is tiny (~250B descriptor, NOT full history!)
    let snap_len = fs::metadata(root.join(format!("n-{l1}/snapshot.json")))
        .unwrap()
        .len();
    assert!(snap_len < 1024, "snapshot.json should be tiny descriptor, got {snap_len}B");
    eprintln!(
        "leader {l1} snapshot.json={}B, dedup=({dedup_after} rows, {dedup_bytes}B), metrics={:?}",
        snap_len,
        nodes[&l1].native_metrics()
    );

    // 3. Join brand-new learner 4 AFTER WAL prefix has been purged -> forces real InstallSnapshot!
    nodes.insert(4, open_one(4).await);
    nodes[&l1].join(4).await.unwrap();
    // Write 5 more suffix entries after learner 4 joins
    for i in 56..=60i64 {
        assert_eq!(
            nodes[&l1]
                .apply(Command {
                    id: format!("m-{i}"),
                    ops: vec![op("write", i % 16, i * 10)],
                })
                .await
                .unwrap(),
            "ok"
        );
    }
    let target_idx = nodes[&l1].applied_index();
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline && nodes[&4].applied_index() < target_idx {
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        nodes[&4].applied_index() >= target_idx,
        "learner 4 failed to catch up after purge: {} < {target_idx}",
        nodes[&4].applied_index()
    );
    let lm = nodes[&4].native_metrics().unwrap();
    assert_eq!(lm.shared_puts, 0, "learner must never PUT to shared storage");
    assert_eq!(lm.shared_cas_puts, 0, "learner must never CAS-PUT to shared storage");
    eprintln!("learner 4 caught up to {target_idx} via native InstallSnapshot! metrics={lm:?}");

    // 4. Close leader l1 -> overlay-backed follower becomes new Leader l2 and publishes a new checkpoint!
    nodes.remove(&l1).unwrap().close().await.unwrap();
    let l2 = wait_leader(&nodes).await;
    assert_ne!(l2, l1);
    for i in 61..=85i64 {
        assert_eq!(
            nodes[&l2]
                .apply(Command {
                    id: format!("m-{i}"),
                    ops: vec![op("write", i % 16, i * 10)],
                })
                .await
                .unwrap(),
            "ok"
        );
    }
    nodes[&l2].trigger_snapshot().await.unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    let l2_metrics = nodes[&l2].native_metrics().unwrap();
    assert!(
        l2_metrics.shared_cas_puts > 0,
        "promoted follower leader {l2} must publish to shared storage"
    );
    // Verify exact read + dedup retry + collision on new leader l2
    let got = nodes[&l2]
        .apply(Command {
            id: "check-85".into(),
            ops: vec![op("read", 85 % 16, 0)],
        })
        .await
        .unwrap();
    assert_eq!(got, "850");
    assert_eq!(
        nodes[&l2]
            .apply(Command {
                id: "m-10".into(),
                ops: vec![op("write", 10 % 16, 100), op("append", 10 % 3, 10)],
            })
            .await
            .unwrap(),
        "ok;ok"
    );
    assert_eq!(
        nodes[&l2]
            .apply(Command {
                id: "m-10".into(),
                ops: vec![op("write", 0, 999999)],
            })
            .await
            .unwrap(),
        "collision"
    );

    for (_, n) in nodes {
        n.close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_cold_restart_and_stale_voter_recovery_beyond_gc() {
    let (_guard, root, sock) = spawn_bucket();
    let keys = root.join("keys");
    let reg = root.join("registry");
    provision(&keys, 3).unwrap();
    let endpoints = free_endpoints(3);
    let ep = FixtureEndpoint::Unix(sock.clone());
    let prefix = "cold-restart-db".to_string();

    let open_with_ep = |id: NodeId, use_ep: FixtureEndpoint| {
        let cfg = Config {
            dir: root.join(format!("c-{id}")),
            registry: reg.clone(),
            keys: keys.clone(),
            id,
            transport: Transport::DirectIp,
            endpoints: endpoints.clone(),
            iroh_ports: vec![],
        };
        let prefix = prefix.clone();
        async move { Node::open_native(cfg, use_ep, prefix, Some(10)).await }
    };

    let mut nodes: BTreeMap<NodeId, Arc<Node>> = BTreeMap::new();
    for id in 1..=3 {
        nodes.insert(id, Arc::new(open_with_ep(id, ep.clone()).await.unwrap()));
    }
    let l1 = wait_leader(&nodes).await;

    // 1. Write pre-purge data & trigger compaction/purge across all 3 voters.
    for i in 1..=25i64 {
        assert_eq!(
            nodes[&l1]
                .apply(Command {
                    id: format!("pre-{i}"),
                    ops: vec![op("write", i, i * 100)],
                })
                .await
                .unwrap(),
            "ok"
        );
    }
    nodes[&l1].trigger_snapshot().await.unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;

    // 2. Simultaneous COLD RESTART of ALL 3 voters (no live leader!).
    for id in 1..=3 {
        nodes.remove(&id).unwrap().close().await.unwrap();
    }

    // 3. Transient bucket outage on restart MUST FAIL CLOSED (never start empty projection!).
    let dead_ep = FixtureEndpoint::Unix(root.join("nonexistent-bucket.sock"));
    assert!(
        open_with_ep(1, dead_ep).await.is_err(),
        "restart with purged prefix during bucket outage must fail closed"
    );
    // Durable vote.json must remain intact after failed open.
    assert!(root.join("c-1/vote.json").exists());

    // 4. Reopen all 3 voters simultaneously with live bucket -> must elect & preserve pre-purge data + dedup!
    for id in 1..=3 {
        nodes.insert(id, Arc::new(open_with_ep(id, ep.clone()).await.unwrap()));
    }
    let l2 = wait_leader(&nodes).await;
    assert_eq!(
        nodes[&l2]
            .apply(Command {
                id: "verify-pre-7".into(),
                ops: vec![op("read", 7, 0)],
            })
            .await
            .unwrap(),
        "700"
    );
    // Retry pre-purge mutation ID -> exact cached reply; conflicting reuse -> "collision"
    assert_eq!(
        nodes[&l2]
            .apply(Command {
                id: "pre-7".into(),
                ops: vec![op("write", 7, 700)],
            })
            .await
            .unwrap(),
        "ok"
    );
    assert_eq!(
        nodes[&l2]
            .apply(Command {
                id: "pre-7".into(),
                ops: vec![op("write", 7, 999999)],
            })
            .await
            .unwrap(),
        "collision"
    );

    // 5. Take one voter offline while advancing >18 checkpoints (past the 16-pin rolling window)
    //    so its old local pin is genuinely reclaimed by GC; verify clean recovery on return!
    let stale_id = if l2 == 3 { 2 } else { 3 };
    nodes.remove(&stale_id).unwrap().close().await.unwrap();
    for round in 1..=18i64 {
        let base = 100 + round * 12;
        for j in 0..12i64 {
            let k = base + j;
            assert_eq!(
                nodes[&l2]
                    .apply(Command {
                        id: format!("post-{k}"),
                        ops: vec![op("write", k % 32, k)],
                    })
                    .await
                    .unwrap(),
                "ok"
            );
        }
        nodes[&l2].trigger_snapshot().await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    let target_idx = nodes[&l2].applied_index();

    // Returning stale voter beyond GC window must recover & persist covering checkpoint, then catch up!
    let recovered = Arc::new(open_with_ep(stale_id, ep.clone()).await.unwrap());
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline && recovered.applied_index() < target_idx {
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        recovered.applied_index() >= target_idx,
        "stale voter beyond GC window failed to catch up: {} < {target_idx}",
        recovered.applied_index()
    );
    nodes.insert(stale_id, recovered);

    for (_, n) in nodes {
        n.close().await.unwrap();
    }
}
