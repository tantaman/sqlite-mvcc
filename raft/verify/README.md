# Spock formal verification suite (`raft/verify/`)

Verified with Spock `0.18.0` pinned at `leostera/spock@abd5275418c02a302d6bb83fb890119271d4481c` (source tarball SHA-256 `144670c22cb0246d27d2b2f4c1b695434e96594cab116efe25b5e1f2082c9396`).

Run from the repository root:

```sh
make -C raft verify SPOCK=/path/to/spock
spock check --exact --no-cache --json raft/verify/
```

## Active Rust (`mvcc-raft` + `openraft 0.9.26`) models

| Spec | Rust source files traced | Positive / liveness models | Negative-control mutants |
| --- | --- | --- | --- |
| `rust_storage.spock` | `raft/src/storage.rs` (`DurableLogStore::open`, `save_vote`, `append`, `purge`), `raft/src/fsm.rs` (`InnerState::new`, `build_snapshot`, `install_snapshot`) | `rust_storage_safe` (atomic `vote.json`, WAL torn-tail truncation, mid-WAL fail-closed, `meta.json` `last_purged` persisted before `raft.wal` rewrite) | `wal_before_meta_bug` (confirmed & fixed), `torn_tail_bricks_bug` (confirmed & fixed), `accept_mid_corrupt_mutant` |
| `openraft_joint.spock` | `raft/src/cli.rs` (`handle_membership`), `raft/src/storage.rs` (`crash-config` exit 86), OpenRaft 2-phase joint consensus (`C_old -> C_joint -> C_new`) | `openraft_joint_safe` | `single_quorum_during_joint_mutant`, `joint_paired_voter_mutant` |
| `handles.spock` | `raft/src/lib.rs` (`Node::open`, `join`, `apply`, `close`), `raft/src/storage.rs` (`VolumeLock` OS `flock`), `raft/src/sqlite_ffi.rs` (private `SqliteProjection`) | `handles`, `reopen` | `concurrent_owner`, `exposed_sql`, `skip_replay` |
| `transport.spock` | `raft/src/identity.rs` (`Invitation`, exact leaf DER pinning, cluster-bound ALPN), `raft/src/transport.rs` (in-process direct IPv4/IPv6 TLS + in-process `iroh 1.6.0`), `raft/src/enroll.rs` | `routes`, `route_witnesses` | `stale_locator`, `wrong_cluster`, `duplicate_slot`, `mixed_mode` |
| `bootstrap_enroll.spock` | `raft/src/enroll.rs` (`enroll_via_bucket`, `pair_learner`, `approve`, `admit`), `raft/src/identity.rs` (`ensure_peer_dir`) | `bootstrap_and_pair_safe` | `non_atomic_keydir_bug`, `split_genesis_mutant`, `erased_voter_mutant`, `promote_paired_mutant`, `unapproved_pair_mutant` |
| `raft_e2e.spock` | `raft/src/lib.rs` (`Node::apply`), `raft/src/fsm.rs` (`InnerState::apply_record`, `seen` dedup, logged reads), quorum commit & replay | `raft_e2e_safe` | `local_read_mutant`, `ram_ack_mutant`, `no_dedup_mutant` |
| `archive_recovery.spock` | `raft/src/cli.rs` (async archive loop), `raft/src/types.rs` (`Archive::validate`), `raft/src/bucket.rs` (`extract_archive`) | `archive_safe` | `mutable_latest_mutant`, `total_voter_loss_boundary` |

## Bugs caught & fixed during Rust audit

1. **WAL torn-tail bricking (`raft/src/storage.rs:DurableLogStore::open`):** A crash mid-append before `sync_all()` could leave an incomplete final JSON line in `raft.wal` that previously caused `open()` to error permanently. Fixed to truncate an unparseable trailing tail when above `meta.committed`, while failing closed on mid-WAL corruption or truncation below `meta.committed` (`storage::tests::test_wal_torn_tail_and_mid_corruption_and_purge_order`, `rust_storage.spock`).
2. **Purge crash-hole ordering (`raft/src/storage.rs:DurableLogStore::purge`):** Previously rewrote `raft.wal` before persisting `meta.json` (`last_purged`), allowing a crash between the two to leave a log hole. Fixed to persist `meta.json` first and ignore entries `<= last_purged` on reopen.
3. **Snapshot reload on restart (`raft/src/fsm.rs:InnerState::new`):** Added atomic `snapshot.json` persistence and reload on startup so restarting after log compaction replays from the snapshot without requesting purged indices (`RAFT_TEST_COMPACT=1 node join-test.mjs`).

## Explicit bounds & residual gaps

- Finite bounded BFS (3 voters + 1 learner, small term/log bounds); not unbounded parameterized proof or machine-checked refinement of OpenRaft's internals.
- `iroh` QUIC connection caching/eviction, TLS handshake internals, and multi-host WAN behavior are verified by integration/Jepsen tests, not modeled inside Spock.
- Archive GC, bounded `history`/`seen` retention, credential rotation/revocation, and authenticated admin HTTP remain future work.
