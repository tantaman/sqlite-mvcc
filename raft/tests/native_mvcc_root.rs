use mvcc_raft::native_mvcc::{FixtureEndpoint, NativeMvccEngine};
use mvcc_raft::types::{Command, Op, SqlValue, StoredMembership};
use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command as ProcCmd, Stdio};
use std::sync::atomic::Ordering;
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
    let dir = std::env::temp_dir().join(format!("mvcc-native-root-{:016x}", rand::random::<u64>()));
    fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("store.sock");
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let bin = manifest_dir.parent().unwrap().join("build/raft-bucket");
    let child = ProcCmd::new(&bin)
        .arg(&sock)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn build/raft-bucket (run `make -C raft all` first)");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !sock.exists() {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(sock.exists(), "raft-bucket socket did not appear");
    (BucketGuard { child, dir: dir.clone() }, dir, sock)
}

fn op(f: &str, k: i64, v: i64, w: i64) -> Op {
    Op {
        f: f.into(),
        k,
        v,
        w,
        sql: String::new(),
    }
}

#[test]
fn test_native_mvcc_root_checkpoint_overlay_suffix_gc_and_bucket_offline() {
    let (_guard, dir, sock) = spawn_bucket();
    let ep = FixtureEndpoint::Unix(sock.clone());
    let prefix = "native-raft-db";

    // 1. Leader opens native object-store engine with optimistic flush_ms=5000 (ACK before PUT)
    let mut leader = NativeMvccEngine::open_leader(prefix, ep.clone(), &dir.join("cache-leader"), 5000)
        .expect("open leader");

    let mut idx = 0u64;
    let term = 1u64;
    let mem_json = r#"{"voters":[1,2,3]}"#;

    // Blank no-op entry advances _raft_meta
    idx += 1;
    leader.apply_raft_entry(idx, term, 1, mem_json, None).unwrap();
    assert_eq!(leader.read_internal_meta().unwrap(), (1, 1, 1));

    // Apply 100 mutations (write + append + cas)
    for i in 1..=100i64 {
        idx += 1;
        let cmd = Command {
            id: format!("mut-{i}"),
            ops: vec![
                op("write", i % 16, i * 10, 0),
                op("append", i % 3, i, 0),
            ],
        };
        assert_eq!(
            leader.apply_raft_entry(idx, term, 1, mem_json, Some(&cmd)).unwrap(),
            "ok;ok"
        );
    }

    // Apply 50 pure reads: MUST NOT bloat _raft_dedup!
    let (dedup_before_reads, dedup_bytes_before) = leader.dedup_stats().unwrap();
    assert_eq!(dedup_before_reads, 100);
    for i in 1..=50i64 {
        idx += 1;
        let cmd = Command {
            id: format!("pure-read-{i}"),
            ops: vec![op("read", i % 16, 0, 0)],
        };
        let r = leader.apply_raft_entry(idx, term, 1, mem_json, Some(&cmd)).unwrap();
        assert!(r.parse::<i64>().is_ok());
    }
    let (dedup_after_reads, dedup_bytes_after) = leader.dedup_stats().unwrap();
    assert_eq!(dedup_after_reads, 100, "pure reads must not insert into _raft_dedup");
    assert_eq!(dedup_bytes_after, dedup_bytes_before);

    // Config-only membership entry advances _raft_meta
    idx += 1;
    let mem_json_2 = r#"{"voters":[1,2,3],"learners":[4]}"#;
    leader.apply_raft_entry(idx, term, 1, mem_json_2, None).unwrap();
    assert_eq!(leader.read_internal_meta().unwrap(), (idx, term, 1));

    // 2. Leader publishes immutable native MVCC checkpoint root
    let ckpt1 = leader
        .publish_checkpoint("raft-ckpt-1-152", StoredMembership::default())
        .expect("publish checkpoint 1");
    let desc_bytes = serde_json::to_vec(&ckpt1).unwrap().len();
    assert_eq!(ckpt1.applied_index, idx);
    assert_eq!(ckpt1.applied_term, term);
    assert!(desc_bytes < 512, "descriptor must be tiny O(1) pointer, got {desc_bytes} bytes");
    let leader_m1 = leader.metrics.snapshot();
    assert!(leader_m1.shared_puts + leader_m1.shared_cas_puts > 0);
    eprintln!(
        "checkpoint 1 descriptor={}B, dedup=({} rows, {}B), leader_metrics={:?}",
        desc_bytes, dedup_after_reads, dedup_bytes_after, leader_m1
    );

    // 3. Leader applies 15 WAL suffix mutations AFTER checkpoint 1 (not yet flushed to bucket)
    let mut suffix_entries = Vec::new();
    for i in 101..=115i64 {
        idx += 1;
        let cmd = Command {
            id: format!("mut-{i}"),
            ops: vec![op("write", i % 16, i * 100, 0)],
        };
        assert_eq!(
            leader.apply_raft_entry(idx, term, 1, mem_json_2, Some(&cmd)).unwrap(),
            "ok"
        );
        suffix_entries.push((idx, cmd));
    }

    // 4. Brand-new lagging learner joins from bucket using ONLY the tiny descriptor + WAL suffix!
    let t_join = Instant::now();
    let mut learner = NativeMvccEngine::open_follower_from_snapshot(
        prefix,
        ep.clone(),
        &dir.join("cache-learner"),
        &ckpt1.snap_name,
    )
    .expect("open learner at immutable snapshot");

    // Verify internal _raft_meta row matches descriptor; tampered descriptor MUST fail closed!
    learner.verify_checkpoint_identity(&ckpt1).expect("checkpoint identity must match");
    let mut tampered = ckpt1.clone();
    tampered.applied_index += 1;
    assert!(
        learner.verify_checkpoint_identity(&tampered).is_err(),
        "tampered checkpoint descriptor must fail closed"
    );

    // Replay ONLY the 15-entry suffix on learner's ephemeral local overlay
    for (e_idx, cmd) in &suffix_entries {
        assert_eq!(
            learner
                .apply_raft_entry(*e_idx, term, 1, mem_json_2, Some(cmd))
                .unwrap(),
            "ok"
        );
    }
    let join_ms = t_join.elapsed().as_millis();

    // CRITICAL GUARDRAIL: learner must have ZERO writes/PUTs/DELETEs to shared storage!
    let learner_m = learner.metrics.snapshot();
    assert_eq!(learner_m.shared_puts, 0, "follower must never PUT to shared storage");
    assert_eq!(learner_m.shared_cas_puts, 0, "follower must never CAS-PUT to shared storage");
    assert_eq!(learner_m.shared_deletes, 0, "follower must never DELETE from shared storage");
    assert!(learner_m.shared_gets > 0, "follower must read CoW pages from shared bucket");
    eprintln!("learner join+suffix({} entries) took {}ms, learner_metrics={:?}", suffix_entries.len(), join_ms, learner_m);

    // Verify exact final state, retry dedup, and collision on learner!
    let rows = learner.query_rows("SELECT v FROM reg WHERE k=3").unwrap();
    assert_eq!(rows, vec![vec![SqlValue::Integer(11500)]]); // 115 % 16 == 3 -> 115 * 100
    // Retry an already-applied pre-checkpoint mutation ID ("mut-50") -> exact cached reply!
    let retry_cmd = Command {
        id: "mut-50".into(),
        ops: vec![op("write", 50 % 16, 500, 0), op("append", 50 % 3, 50, 0)],
    };
    assert_eq!(
        learner.apply_raft_entry(idx + 1, term, 1, mem_json_2, Some(&retry_cmd)).unwrap(),
        "ok;ok"
    );
    // Conflicting reuse of "mut-50" -> "collision"!
    let conflict_cmd = Command {
        id: "mut-50".into(),
        ops: vec![op("write", 0, 99999, 0)],
    };
    assert_eq!(
        learner.apply_raft_entry(idx + 2, term, 1, mem_json_2, Some(&conflict_cmd)).unwrap(),
        "collision"
    );

    // 5. Hot vs cold page behavior when bucket goes offline
    let mut ro = NativeMvccEngine::open_readonly_snapshot(
        prefix,
        ep.clone(),
        &dir.join("cache-ro"),
        &ckpt1.snap_name,
    )
    .expect("open readonly snapshot");
    // Warm page cache
    assert!(!ro.query_rows("SELECT COUNT(*) FROM items").unwrap().is_empty());
    // Bucket goes offline: hot cached read succeeds
    ro.metrics.offline.store(true, Ordering::Relaxed);
    assert!(!ro.query_rows("SELECT COUNT(*) FROM items").unwrap().is_empty());
    // Evict cache while bucket is offline: cold page read MUST fail (no false availability claim!)
    ro.evict_cache();
    let cold_res = ro.query_rows("SELECT v FROM items WHERE k=1 ORDER BY id");
    assert!(cold_res.is_err(), "cold-page read must fail when bucket is offline");
    ro.metrics.offline.store(false, Ordering::Relaxed);

    // 6. Publish checkpoint 2, unpin & GC checkpoint 1, verify checkpoint 2 remains intact
    let ckpt2 = leader
        .publish_checkpoint("raft-ckpt-1-167", StoredMembership::default())
        .expect("publish checkpoint 2");
    let sweep = leader
        .delete_snapshot_and_sweep(&ckpt1.snap_name, 0)
        .expect("delete old checkpoint and sweep");
    eprintln!("GC sweep after unpinning ckpt1: {:?}", sweep);

    let mut verify_ckpt2 = NativeMvccEngine::open_readonly_snapshot(
        prefix,
        ep.clone(),
        &dir.join("cache-verify2"),
        &ckpt2.snap_name,
    )
    .expect("open ckpt2 after GC of ckpt1");
    verify_ckpt2.verify_checkpoint_identity(&ckpt2).unwrap();
    assert_eq!(
        verify_ckpt2.query_rows("SELECT v FROM reg WHERE k=3").unwrap(),
        vec![vec![SqlValue::Integer(11500)]]
    );
}

#[test]
fn test_native_mvcc_failover_cas_fencing() {
    let (_guard, dir, sock) = spawn_bucket();
    let ep = FixtureEndpoint::Unix(sock);
    let prefix = "native-fence-db";

    // Old leader opens, writes, and flushes initial checkpoint (term 1).
    let mut old_leader =
        NativeMvccEngine::open_leader(prefix, ep.clone(), &dir.join("old-l"), 5000).unwrap();
    old_leader
        .apply_raft_entry(1, 1, 1, r#"{"voters":[1,2,3]}"#, Some(&Command {
            id: "w1".into(),
            ops: vec![op("write", 1, 100, 0)],
        }))
        .unwrap();
    let _ckpt1 = old_leader
        .publish_checkpoint("raft-ckpt-1-1", StoredMembership::default())
        .unwrap();

    // New leader (term 2) opens and advances meta/head in shared storage.
    let mut new_leader =
        NativeMvccEngine::open_leader(prefix, ep.clone(), &dir.join("new-l"), 5000).unwrap();
    new_leader
        .apply_raft_entry(2, 2, 2, r#"{"voters":[1,2,3]}"#, Some(&Command {
            id: "w2".into(),
            ops: vec![op("write", 1, 200, 0)],
        }))
        .unwrap();
    let ckpt2 = new_leader
        .publish_checkpoint("raft-ckpt-2-2", StoredMembership::default())
        .unwrap();

    // Stale old leader attempts to write & flush with its stale meta/head ETag -> MUST hit CAS conflict!
    old_leader
        .apply_raft_entry(2, 1, 1, r#"{"voters":[1,2,3]}"#, Some(&Command {
            id: "stale-w".into(),
            ops: vec![op("write", 1, 999, 0)],
        }))
        .unwrap();
    let stale_res = old_leader.publish_checkpoint("raft-ckpt-1-2", StoredMembership::default());
    let old_m = old_leader.metrics.snapshot();
    assert!(
        stale_res.is_err() && old_m.shared_cas_conflicts > 0,
        "stale leader must be fenced by ETag CAS! res={stale_res:?}, metrics={old_m:?}"
    );
    eprintln!("stale leader fenced: res={stale_res:?}, cas_conflicts={}", old_m.shared_cas_conflicts);

    // Confirm new leader's checkpoint 2 state (200) is completely untouched.
    let mut check = NativeMvccEngine::open_readonly_snapshot(
        prefix,
        ep,
        &dir.join("check"),
        &ckpt2.snap_name,
    )
    .unwrap();
    check.verify_checkpoint_identity(&ckpt2).unwrap();
    assert_eq!(
        check.query_rows("SELECT v FROM reg WHERE k=1").unwrap(),
        vec![vec![SqlValue::Integer(200)]]
    );
}

#[test]
fn test_install_snapshot_rejects_mismatched_meta_across_membership_change() {
    let (_guard, dir, sock) = spawn_bucket();
    let ep = FixtureEndpoint::Unix(sock);
    let prefix = "native-meta-bind-db";

    let mut leader =
        NativeMvccEngine::open_leader(prefix, ep.clone(), &dir.join("l"), 5000).unwrap();

    // Root 1: membership C3 = {1,2,3} at (term=1, leader=1, index=10)
    let mem_c3 = StoredMembership::new(
        Some(openraft::LogId::new(openraft::CommittedLeaderId::new(1, 1), 1)),
        openraft::Membership::new(vec![[1u64, 2, 3].into_iter().collect()], ()),
    );
    let mem_c3_json = serde_json::to_string(&mem_c3).unwrap();
    leader
        .apply_raft_entry(
            10,
            1,
            1,
            &mem_c3_json,
            Some(&Command {
                id: "w10".into(),
                ops: vec![op("write", 1, 10, 0)],
            }),
        )
        .unwrap();
    let ckpt1 = leader.publish_checkpoint("ckpt-c3-10", mem_c3.clone()).unwrap();

    // Root 2: membership C4 = {1,2,3,4} at (term=2, leader=2, index=20)
    let mem_c4 = StoredMembership::new(
        Some(openraft::LogId::new(openraft::CommittedLeaderId::new(2, 2), 15)),
        openraft::Membership::new(vec![[1u64, 2, 3, 4].into_iter().collect()], ()),
    );
    let mem_c4_json = serde_json::to_string(&mem_c4).unwrap();
    leader
        .apply_raft_entry(
            20,
            2,
            2,
            &mem_c4_json,
            Some(&Command {
                id: "w20".into(),
                ops: vec![op("write", 1, 20, 0)],
            }),
        )
        .unwrap();
    let ckpt2 = leader.publish_checkpoint("ckpt-c4-20", mem_c4.clone()).unwrap();

    // Follower currently at ckpt1 (old state = 10, membership = C3)
    let mut f1 =
        NativeMvccEngine::open_follower_from_snapshot(prefix, ep.clone(), &dir.join("f1"), &ckpt1.snap_name)
            .unwrap();
    f1.verify_checkpoint_identity(&ckpt1).unwrap();
    assert_eq!(f1.query_rows("SELECT v FROM reg WHERE k=1").unwrap(), vec![vec![SqlValue::Integer(10)]]);

    // Attempt to open newer root (ckpt2) under older metadata (ckpt1's LogId / membership / wrong cluster):
    let mut cand =
        NativeMvccEngine::open_follower_from_snapshot(prefix, ep.clone(), &dir.join("cand"), &ckpt2.snap_name)
            .unwrap();
    // 1. Old LogId + new root -> rejected
    let mut bad_log = ckpt2.clone();
    bad_log.applied_index = ckpt1.applied_index;
    assert!(cand.verify_checkpoint_identity(&bad_log).is_err());
    // 2. Old leader_id + new root -> rejected
    let mut bad_lid = ckpt2.clone();
    bad_lid.leader_id = ckpt1.leader_id;
    assert!(cand.verify_checkpoint_identity(&bad_lid).is_err());
    // 3. Old membership C3 + new root C4 -> rejected
    let mut bad_mem = ckpt2.clone();
    bad_mem.membership = mem_c3;
    assert!(cand.verify_checkpoint_identity(&bad_mem).is_err());
    // 4. Wrong cluster binding -> rejected
    let mut bad_cluster = ckpt2.clone();
    bad_cluster.cluster = "wrong-cluster".into();
    assert!(cand.verify_checkpoint_identity(&bad_cluster).is_err());

    // Old follower state remains completely untouched at 10
    assert_eq!(f1.query_rows("SELECT v FROM reg WHERE k=1").unwrap(), vec![vec![SqlValue::Integer(10)]]);

    // Fresh retry with exact matching ckpt2 descriptor succeeds and sees 20!
    cand.verify_checkpoint_identity(&ckpt2).unwrap();
    assert_eq!(cand.query_rows("SELECT v FROM reg WHERE k=1").unwrap(), vec![vec![SqlValue::Integer(20)]]);
}
