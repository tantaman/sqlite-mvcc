//! Permanent end-to-end integration test suite for Bedrock's concurrency stack:
//!   1. `bedrock/std/sync.rkt` (`Semaphore`, `Barrier`, `Latch`, `WaitFlag`, `Mutex`, `Condvar`)
//!      and `bedrock/std/channel.rkt` (0-`unsafe` bounded/unbounded MPMC channels):
//!      native, ASan, TSan, audit check (0 `unsafe` in `channel.rkt`), and negative soundness tests.
//!   2. `bedrock/std/pool.rkt` (`ThreadPool`, `PoolFuture<R>`, `PoolScope` with `#:scoped-to`,
//!      and Z3-checked 0-`unsafe` data parallelism `par-for`, `par-for-chunks`,
//!      `par-for-chunks-mut`, `par-map`):
//!      native, ASan, TSan, pure-fn effectlessness check, and negative soundness/Z3 tests.
//!   3. `bedrock/std/task.rkt` (`TaskYield`/`TaskNowNs`/`TaskSleepNs`, `with-sim-tasks` vs
//!      `with-os-tasks`, `SimSched`, virtual clock, `SimChan`, `SimMutex`, `SIM_DEADLOCK`,
//!      `SIM_STEP_LIMIT`, and property-test interleaving shrinking + deterministic replay):
//!      native, ASan, and `--seeds 64` -> shrunk `tape:<hex>` -> `--replay --trace`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("compiler crate under repo root")
        .to_path_buf()
}

struct TestWorkspace {
    dir: PathBuf,
}

impl TestWorkspace {
    fn new(label: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "bedrock-concurrency-{}-{}-{}",
            label,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp workspace");
        let dir = fs::canonicalize(dir).expect("canonical temp workspace");
        #[cfg(unix)]
        std::os::unix::fs::symlink(repo_root().join("bedrock"), dir.join("bedrock"))
            .expect("symlink bedrock");
        Self { dir }
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let p = self.dir.join(rel);
        if let Some(par) = p.parent() {
            fs::create_dir_all(par).expect("mkdir parent");
        }
        fs::write(&p, content).expect("write test file");
        p
    }
}

impl Drop for TestWorkspace {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

fn run_bedrockc_no_racket(args: &[&str]) -> Output {
    let bin = env!("CARGO_BIN_EXE_bedrockc");
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env("RACKET", "/nonexistent/racket-must-not-be-invoked");
    for var in [
        "BEDROCK_PROOF_CACHE_DIR",
        "BEDROCK_BUILD_CACHE_DIR",
        "BEDROCK_PROOF_DB",
        "BEDROCK_RLIMIT",
        "BEDROCK_UNKNOWN_MODE",
    ] {
        cmd.env_remove(var);
    }
    cmd.output().expect("run bedrockc")
}

fn check_no_cache(path: &Path) -> Output {
    run_bedrockc_no_racket(&["check", "--no-cache", path.to_str().unwrap()])
}

fn combined_output(out: &Output) -> String {
    format!(
        "--- stdout ---\n{}\n--- stderr ---\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn assert_ok(out: &Output, label: &str) -> String {
    if !out.status.success() {
        panic!(
            "{} unexpectedly failed (status {:?}):\n{}",
            label,
            out.status.code(),
            combined_output(out)
        );
    }
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn assert_err_contains(out: &Output, expected: &str, label: &str) {
    if out.status.success() {
        panic!(
            "{} unexpectedly succeeded (expected error containing {:?})\n{}",
            label,
            expected,
            combined_output(out)
        );
    }
    let all = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        all.contains(expected),
        "{} output did not contain {:?}:\n{}",
        label,
        expected,
        all
    );
}

fn extract_replay_tape(output: &str) -> String {
    for line in output.lines() {
        if let Some(pos) = line.find("--replay tape:") {
            let after = &line[pos + "--replay ".len()..];
            let tok = after.split_whitespace().next().unwrap_or("");
            if tok.starts_with("tape:") {
                return tok.to_string();
            }
        }
    }
    panic!("no `--replay tape:<hex>` token found in output:\n{}", output);
}

fn extract_shrunk_choice_count(output: &str) -> usize {
    for line in output.lines() {
        if let Some(pos) = line.find("Shrunk choices (") {
            let after = &line[pos + "Shrunk choices (".len()..];
            if let Some(end) = after.find(')') {
                if let Ok(n) = after[..end].parse::<usize>() {
                    return n;
                }
            }
        }
    }
    panic!("no `Shrunk choices (N)` line found in output:\n{}", output);
}

fn run_test_native_asan_tsan(test_file: &Path, expected_summary: &str, label: &str) {
    let fp = test_file.to_str().unwrap();

    let out_native = run_bedrockc_no_racket(&["test", "--mode", "native", "--no-cache", fp]);
    let s_nat = assert_ok(&out_native, &format!("{label} (native)"));
    assert!(
        s_nat.contains(expected_summary),
        "unexpected native output for {label} (expected {:?}):\n{s_nat}",
        expected_summary
    );

    let out_asan = run_bedrockc_no_racket(&[
        "test",
        "--mode",
        "native",
        "--sanitize=address",
        "--no-cache",
        fp,
    ]);
    let s_asan = assert_ok(&out_asan, &format!("{label} (--sanitize=address)"));
    assert!(
        s_asan.contains(expected_summary),
        "unexpected ASan output for {label} (expected {:?}):\n{s_asan}",
        expected_summary
    );

    let out_tsan = run_bedrockc_no_racket(&[
        "test",
        "--mode",
        "native",
        "--sanitize=thread",
        "--no-cache",
        fp,
    ]);
    let s_tsan = assert_ok(&out_tsan, &format!("{label} (--sanitize=thread)"));
    assert!(
        s_tsan.contains(expected_summary),
        "unexpected TSan output for {label} (expected {:?}):\n{s_tsan}",
        expected_summary
    );
}

// ============================================================================
// 1. `bedrock/std/sync.rkt` & `bedrock/std/channel.rkt` (Native + ASan + TSan)
// ============================================================================

#[test]
fn std_sync_and_channel_native_asan_tsan() {
    let root = repo_root();

    // 1a. Verify stdlib modules directly with zero Racket
    assert_ok(
        &check_no_cache(&root.join("bedrock/std/sync.rkt")),
        "check bedrock/std/sync.rkt",
    );
    assert_ok(
        &check_no_cache(&root.join("bedrock/std/channel.rkt")),
        "check bedrock/std/channel.rkt",
    );

    // 1b. Audit `channel.rkt`: assert ZERO `unsafe` entries in `channel.rkt` itself!
    let audit_out = run_bedrockc_no_racket(&[
        "audit",
        "--no-cache",
        root.join("bedrock/std/channel.rkt").to_str().unwrap(),
    ]);
    let audit_txt = assert_ok(&audit_out, "audit bedrock/std/channel.rkt");
    assert!(
        !audit_txt.contains("channel.rkt"),
        "expected ZERO unsafe/trusted entries in channel.rkt, got:\n{audit_txt}"
    );

    // 1c. Positive runtime tests under Native + ASan + TSan
    let ws = TestWorkspace::new("sync-channel");
    let test_file = ws.write(
        "sync_channel_tests.rkt",
        r#"#lang bedrock
(require bedrock/std/os
         bedrock/std/sync
         bedrock/std/channel
         bedrock/std/vec
         bedrock/std/option
         bedrock/std/result)

(define-test semaphore-concurrency-and-timeouts
  (let ([sem (semaphore-new 2)]
        [active (atomic-u64-new 0)]
        [max-seen (mutex-new (trunc u64 0))]
        [done-cnt (atomic-u64-new 0)])
    ;; Single-threaded try/timeout sanity
    (let ([a0 (semaphore-available sem)]
          [t1 (semaphore-try-acquire! sem)]
          [t2 (semaphore-try-acquire! sem)]
          [t3 (semaphore-try-acquire! sem)]
          [to (semaphore-acquire-timeout-ns! sem 2000000)])
      (semaphore-release! sem 2)
      ;; Multi-threaded bounded concurrency: 4 threads sharing 2 permits
      (os-thread-scope
        (lambda ([sc : (Mut OsScope)])
          (for-index ([_w (trunc u64 4)])
            (let ([_r (os-scope-spawn! sc (lambda ()
                        (for-index ([_iter (trunc u64 15)])
                          (semaphore-acquire! sem)
                          (let ([cur (+ (atomic-fetch-add! active 1 #:order acq-rel) 1)])
                            (mutex-with-lock max-seen
                              (lambda ([m : (Mut u64)])
                                (when (> cur (deref m))
                                  (mut-set! m cur)))))
                          (let ([_s (os-sleep-ns 200000)]) (void))
                          (let ([_p (atomic-fetch-sub! active 1 #:order acq-rel)]) (void))
                          (let ([_d (atomic-fetch-add! done-cnt 1 #:order acq-rel)]) (void))
                          (semaphore-release! sem 1))))])
              (void)))))
      (let ([peak (mutex-with-lock max-seen (lambda ([m : (Mut u64)]) (deref m)))])
        (and (= a0 2)
             t1 t2 (not t3) (not to)
             (= (semaphore-available sem) 2)
             (<= peak 2)
             (> peak 0)
             (= (atomic-load done-cnt #:order acquire) 60))))))

(define-test barrier-reusable-multi-round-leader
  (let ([bar (barrier-new 4)]
        [leaders (atomic-u64-new 0)]
        [phase-sum (atomic-u64-new 0)])
    (os-thread-scope
      (lambda ([sc : (Mut OsScope)])
        (for-index ([_w (trunc u64 4)])
          (let ([_r (os-scope-spawn! sc (lambda ()
                      (for-index ([r (trunc u64 3)])
                        (let ([_p (atomic-fetch-add! phase-sum (+ r 1) #:order acq-rel)]) (void))
                        (when (barrier-wait! bar)
                          (let ([_l (atomic-fetch-add! leaders 1 #:order acq-rel)]) (void))))))])
            (void)))))
    ;; 4 threads x 3 rounds: exactly 1 leader per round => 3 leaders total, sum = 4 * (1+2+3) = 24
    (and (= (barrier-parties bar) 4)
         (= (atomic-load leaders #:order acquire) 3)
         (= (atomic-load phase-sum #:order acquire) 24))))

(define-test latch-and-wait-flag-coordination
  (let ([lat (latch-new 3)]
        [flag (wait-flag-new)]
        [woke (atomic-u64-new 0)])
    (let ([c0 (latch-count lat)]
          [r0 (latch-is-ready? lat)]
          [lto (latch-wait-timeout-ns! lat 2000000)]
          [f0 (wait-flag-is-set? flag)]
          [fto (wait-flag-wait-timeout-ns! flag 2000000)])
      (os-thread-scope
        (lambda ([sc : (Mut OsScope)])
          ;; 3 workers count down the latch, then wait for the flag
          (for-index ([_w (trunc u64 3)])
            (let ([_r (os-scope-spawn! sc (lambda ()
                        (latch-count-down! lat)
                        (wait-flag-wait! flag)
                        (let ([_a (atomic-fetch-add! woke 1 #:order acq-rel)]) (void))))])
              (void)))
          ;; Main thread waits on latch, then sets flag to release all 3 waiters
          (latch-wait! lat)
          (wait-flag-set! flag)))
      ;; Test WaitFlag reset & re-signal
      (let ([was-set (wait-flag-is-set? flag)])
        (wait-flag-reset! flag)
        (let ([after-reset (wait-flag-is-set? flag)]
              [fto2 (wait-flag-wait-timeout-ns! flag 1000000)])
          (wait-flag-set! flag)
          (let ([ok-wait (wait-flag-wait-timeout-ns! flag 10000000)])
            (and (= c0 3)
                 (not r0)
                 (not lto)
                 (not f0)
                 (not fto)
                 (latch-is-ready? lat)
                 (= (latch-count lat) 0)
                 (= (atomic-load woke #:order acquire) 3)
                 was-set
                 (not after-reset)
                 (not fto2)
                 ok-wait)))))))

(define-test channel-bounded-mpmc-and-timeouts
  ;; 2 producers x 50 items through bounded cap=4 channel to 2 consumers
  (let-view ([(tx rx) (chan-pair-split (channel-bounded #:types (u64) 4))])
    ;; Empty recv timeout & full try-send / send-timeout checks
    (let ([empty-ok
           (match (receiver-try-recv! rx)
             [(Ok _v) #f]
             [(Err e)
              (match e
                [(ChanEmpty) #t]
                [(ChanRecvClosed) #f])])]
          [rto-ok
           (match (receiver-recv-timeout-ns! rx 2000000)
             [(Ok _v) #f]
             [(Err e)
              (match e
                [(ChanEmpty) #t]
                [(ChanRecvClosed) #f])])])
      ;; Fill channel to capacity 4 and test ChanFull + timeout
      (let ([_s1 (sender-try-send! tx 1)]
            [_s2 (sender-try-send! tx 2)]
            [_s3 (sender-try-send! tx 3)]
            [_s4 (sender-try-send! tx 4)])
        (let ([full-ok
               (match (sender-try-send! tx 99)
                 [(Ok _u) #f]
                 [(Err e)
                  (match e
                    [(ChanFull v) (= v 99)]
                    [(ChanSendClosed _v) #f])])]
              [sto-ok
               (match (sender-send-timeout-ns! tx 77 2000000)
                 [(Ok _u) #f]
                 [(Err e)
                  (match e
                    [(ChanFull v) (= v 77)]
                    [(ChanSendClosed _v) #f])])]
              [len-ok (= (sender-len tx) 4)])
          ;; Drain the 4 setup items
          (var ([pre-sum : u64 0])
            (for-index ([_i (trunc u64 4)])
              (match (receiver-recv! rx)
                [(Some v) (set! pre-sum (+ pre-sum v))]
                [(None) (void)]))
            ;; Multi-producer, multi-consumer exchange with close-on-last-sender-drop!
            (let ([total (atomic-u64-new 0)]
                  [count (atomic-u64-new 0)])
              (let ([tx1 (sender-clone tx)]
                    [tx2 tx]
                    [rx1 (receiver-clone rx)]
                    [rx2 rx])
                (match (os-thread-spawn tx1 (lambda ([s : (Sender u64)])
                         (for-index ([i (trunc u64 50)])
                           (let ([_r (sender-send! s (+ i 1))]) (void)))))
                  [(Err _e) #f]
                  [(Ok p1)
                   (match (os-thread-spawn tx2 (lambda ([s : (Sender u64)])
                            (for-index ([i (trunc u64 50)])
                              (let ([_r (sender-send! s (+ i 51))]) (void)))))
                     [(Err _e) #f]
                     [(Ok p2)
                      (os-thread-scope
                        (lambda ([sc : (Mut OsScope)])
                          (let ([_c1 (os-scope-spawn! sc (lambda ()
                                       (loop ()
                                         (match (receiver-recv! rx1)
                                           [(None) (void)]
                                           [(Some v)
                                            (let ([_a (atomic-fetch-add! total v #:order acq-rel)]
                                                  [_b (atomic-fetch-add! count 1 #:order acq-rel)])
                                              (void))
                                            (recur)]))))]
                                [_c2 (os-scope-spawn! sc (lambda ()
                                       (loop ()
                                         (match (receiver-recv! rx2)
                                           [(None) (void)]
                                           [(Some v)
                                            (let ([_a (atomic-fetch-add! total v #:order acq-rel)]
                                                  [_b (atomic-fetch-add! count 1 #:order acq-rel)])
                                              (void))
                                            (recur)]))))])
                            (void))))
                      (let ([_j1 (os-thread-join p1)]
                            [_j2 (os-thread-join p2)])
                        (void))
                      ;; Sum of 1..100 = 5050
                      (and empty-ok rto-ok full-ok sto-ok len-ok
                           (= pre-sum 10)
                           (receiver-is-closed? rx1)
                           (= (atomic-load count #:order acquire) 100)
                           (= (atomic-load total #:order acquire) 5050))])])))))))))

(define-test channel-unbounded-vec-ownership-and-drop-safety
  ;; 1. Unbounded channel growing past initial cap (16) with heap-owned (Vec u64)
  (let-view ([(tx rx) (chan-pair-split (channel-unbounded #:types ((Vec u64))))])
    (for-index ([i (trunc u64 40)])
      (let ([v : (Vec u64) (vec-new)])
        (vec-push! v i)
        (vec-push! v (* i 10))
        (let ([_r (sender-send! tx v)]) (void))))
    (let ([len-before (receiver-len rx)])
      ;; Drain first 30 items in FIFO order; leave 10 unread to verify RAII drop frees them with 0 leaks!
      (var ([fifo-ok : bool #t])
        (for-index ([i (trunc u64 30)])
          (match (receiver-recv! rx)
            [(None) (set! fifo-ok #f)]
            [(Some v)
             (let ([a (vec-with-ref v 0 (lambda ([p : (Ref u64)]) (deref p)) 9999)]
                   [b (vec-with-ref v 1 (lambda ([p : (Ref u64)]) (deref p)) 9999)])
               (unless (and (= (vec-len v) 2) (= a i) (= b (* i 10)))
                 (set! fifo-ok #f)))]))
        ;; 2. Close-on-last-receiver-drop: dropping sole receiver closes channel and returns Err(val) without leak
        (let ([rx-drop-ok
               (let-view ([(tx2 rx2) (chan-pair-split (channel-bounded #:types ((Vec u64)) 2))])
                 ;; Drop rx2 immediately inside a nested scope by moving it into a helper block
                 (let ([_dropped rx2]) (void))
                 (let ([closed-now (sender-is-closed? tx2)]
                       [payload : (Vec u64) (vec-new)])
                   (vec-push! payload 123)
                   (vec-push! payload 456)
                   (let ([send-err-ok
                          (match (sender-send! tx2 payload)
                            [(Ok _u) #f]
                            [(Err returned-vec)
                             (and (= (vec-len returned-vec) 2)
                                  (= (vec-with-ref returned-vec 1 (lambda ([p : (Ref u64)]) (deref p)) 0) 456))])])
                     (let ([payload2 : (Vec u64) (vec-new)])
                       (vec-push! payload2 789)
                       (let ([try-err-ok
                              (match (sender-try-send! tx2 payload2)
                                [(Ok _u) #f]
                                [(Err e)
                                 (match e
                                   [(ChanSendClosed v) (= (vec-len v) 1)]
                                   [(ChanFull _v) #f])])])
                         (and closed-now send-err-ok try-err-ok))))))])
          (and (= len-before 40) (= (receiver-len rx) 10) fifo-ok rx-drop-ok))))))
"#,
    );

    run_test_native_asan_tsan(&test_file, "5 passed, 0 failed", "sync & channel tests");

    // 1d. Negative tests: Z3 preconditions + non-Send channel endpoint rejection
    let bad_barrier_zero = ws.write(
        "bad_barrier_zero.rkt",
        r#"#lang bedrock
(require bedrock/std/sync)
(define-fn (bad) -> Barrier
  (barrier-new 0))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_barrier_zero),
        "obligation refuted",
        "barrier-new 0 refuted by Z3",
    );

    let bad_chan_zero = ws.write(
        "bad_chan_zero.rkt",
        r#"#lang bedrock
(require bedrock/std/channel)
(define-fn (bad) -> (ChanPair u64)
  (channel-bounded #:types (u64) 0))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_chan_zero),
        "obligation refuted",
        "channel-bounded 0 refuted by Z3",
    );

    let bad_non_send_sender = ws.write(
        "bad_non_send_sender.rkt",
        r#"#lang bedrock
(require bedrock/std/os bedrock/std/channel)
(define-fn (bad) -> bool
  #:effects (OsThread)
  (let-view ([(tx _rx) (chan-pair-split (channel-unbounded #:types ((Ptr u8))))])
    (match (os-thread-spawn tx (lambda ([_s : (Sender (Ptr u8))]) (void)))
      [(Ok _t) #t]
      [(Err _e) #f])))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_non_send_sender),
        "#:send",
        "(Sender (Ptr u8)) rejected for #:send",
    );
}

// ============================================================================
// 2. `bedrock/std/pool.rkt`: ThreadPool, PoolFuture, PoolScope & Data Parallelism
// ============================================================================

#[test]
fn std_pool_and_data_parallelism_native_asan_tsan() {
    let root = repo_root();

    // 2a. Verify `pool.rkt` directly with zero Racket
    assert_ok(
        &check_no_cache(&root.join("bedrock/std/pool.rkt")),
        "check bedrock/std/pool.rkt",
    );

    // 2b. Positive runtime tests under Native + ASan + TSan
    let ws = TestWorkspace::new("pool-datapar");
    let test_file = ws.write(
        "pool_tests.rkt",
        r#"#lang bedrock
(require bedrock/std/os
         bedrock/std/sync
         bedrock/std/pool
         bedrock/std/vec
         bedrock/std/option
         bedrock/std/result)

;; Pure helper (NO `OsThread` effect, NO `unsafe`!) exercising PoolScope + all 4 data-parallel APIs.
(define-fn (pool-scope-helper [sc : (Mut PoolScope)]
                              [f : (Fn #:send () -> Unit) #:scoped-to sc]) -> bool
  (pool-scope-spawn! sc f))

(define-fn (pure-data-par-check [pool : (Ref ThreadPool)]) -> bool
  ;; 1. `par-for` across 1000 items in chunks of 37
  (let ([pf-sum (atomic-u64-new 0)]
        [pf-cnt (atomic-u64-new 0)])
    (par-for pool 1000 37
      (lambda ([start : u64] [len : u64])
        (var ([local : u64 0])
          (for-index ([i len])
            (set! local (+ local (+ start i))))
          (let ([_a (atomic-fetch-add! pf-sum local #:order acq-rel)]
                [_b (atomic-fetch-add! pf-cnt len #:order acq-rel)])
            (void)))))
    ;; Sum 0..999 = 999 * 1000 / 2 = 499500
    (let ([pf-ok (and (= (atomic-load pf-sum #:order acquire) 499500)
                      (= (atomic-load pf-cnt #:order acquire) 1000))])
      ;; Also check `par-for` total=0 and inline fast-path (total <= chunk-size)
      (let ([fast-sum (atomic-u64-new 0)])
        (par-for pool 0 16
          (lambda ([_st : u64] [_ln : u64])
            (let ([_x (atomic-fetch-add! fast-sum 999 #:order acq-rel)]) (void))))
        (par-for pool 10 16
          (lambda ([start : u64] [len : u64])
            (let ([_x (atomic-fetch-add! fast-sum (+ (* start 100) len) #:order acq-rel)]) (void))))
        (and pf-ok (= (atomic-load fast-sum #:order acquire) 10))))))

(define-struct ExecMsg #:layout c
  [items : (Vec u64)]
  [lat   : (Shared Latch)]
  [sum   : (Shared AtomicU64)])

(define-test pool-lifecycle-execute-futures-and-shutdown
  (match (thread-pool-new 4)
    [(Err _e) #f]
    [(Ok pool)
     (let ([sz-ok (= (thread-pool-size pool) 4)]
           [lat (share (latch-new 4))]
           [sum (share (atomic-u64-new 0))])
       ;; 1. `thread-pool-execute!` with owned struct containing `(Vec u64)` + `Shared` coordination
       (var ([exec-ok : bool #t])
         (for-index ([w (trunc u64 4)])
           (let ([payload : (Vec u64) (vec-new)])
             (vec-push! payload (+ w 1))
             (vec-push! payload (* (+ w 1) 10))
             (unless (thread-pool-execute! pool (ExecMsg payload (shared-clone lat) (shared-clone sum))
                       (lambda ([m : ExecMsg])
                         (let ([a (vec-with-ref (field m items) 0 (lambda ([p : (Ref u64)]) (deref p)) 0)]
                               [b (vec-with-ref (field m items) 1 (lambda ([p : (Ref u64)]) (deref p)) 0)])
                           (let-view ([sr (shared-deref (field m sum))])
                             (let ([_p (atomic-fetch-add! sr (+ a b) #:order acq-rel)]) (void))))
                         (let-view ([lr (shared-deref (field m lat))])
                           (latch-count-down! lr))))
               (set! exec-ok #f))))
         (let-view ([lr (shared-deref lat)])
           (latch-wait! lr))
         (let ([exec-sum-ok
                (let-view ([sr (shared-deref sum)])
                  ;; sum_{w=1..4} (w + 10*w) = 11 * 10 = 110
                  (= (atomic-load sr #:order acquire) 110))])
           ;; 2. `thread-pool-submit!` returning scalar `u64` & heap-owned `(Vec u64)` futures
           (let ([fut-u64-ok
                  (match (thread-pool-submit! pool (trunc u64 21)
                           (lambda ([x : u64]) (* x 2)))
                    [(None) #f]
                    [(Some fut)
                     (match (pool-future-wait fut)
                       [(Some v) (= v 42)]
                       [(None) #f])])]
                 [fut-vec-ok
                  (let ([in-v : (Vec u64) (vec-new)])
                    (vec-push! in-v 10)
                    (vec-push! in-v 20)
                    (vec-push! in-v 30)
                    (match (thread-pool-submit! pool in-v
                             (lambda ([v : (Vec u64)])
                               (let ([out : (Vec u64) (vec-new)])
                                 (for-index ([i (vec-len v)])
                                   (let ([x (vec-with-ref v i (lambda ([p : (Ref u64)]) (deref p)) 0)])
                                     (vec-push! out (+ x 5))))
                                 out)))
                      [(None) #f]
                      [(Some fut)
                       (let ([_r0 (pool-future-is-ready? fut)])
                         (match (pool-future-wait fut)
                           [(None) #f]
                           [(Some out)
                            (and (= (vec-len out) 3)
                                 (= (vec-with-ref out 0 (lambda ([p : (Ref u64)]) (deref p)) 0) 15)
                                 (= (vec-with-ref out 1 (lambda ([p : (Ref u64)]) (deref p)) 0) 25)
                                 (= (vec-with-ref out 2 (lambda ([p : (Ref u64)]) (deref p)) 0) 35))]))]))]
                 ;; 3. Drop an UNREAD `PoolFuture<(Vec u64)>` without waiting -> zero ASan leaks!
                 [unread-ok
                  (match (thread-pool-submit! pool (trunc u64 8)
                           (lambda ([n : u64])
                             (let ([v : (Vec u64) (vec-with-cap n)])
                               (for-index ([i n])
                                 (vec-push! v (+ i 100)))
                               v)))
                    [(None) #f]
                    [(Some _dropped-fut) #t])])
             ;; 4. Idempotent `thread-pool-shutdown!` + post-shutdown rejection with zero leaks
             (thread-pool-shutdown! pool)
             (thread-pool-shutdown! pool)
             (let ([dead-v : (Vec u64) (vec-new)])
               (vec-push! dead-v 777)
               (let ([post-exec (thread-pool-execute! pool dead-v
                                  (lambda ([_v : (Vec u64)]) (void)))]
                     [dead-v2 : (Vec u64) (vec-new)])
                 (vec-push! dead-v2 888)
                 (let ([post-sub
                        (option-is-none?
                          (thread-pool-submit! pool dead-v2
                            (lambda ([v : (Vec u64)]) (vec-len v))))]
                       [post-scope
                        (thread-pool-scope pool
                          (lambda ([sc : (Mut PoolScope)])
                            (not (pool-scope-spawn! sc (lambda () (void))))))])
                   ;; 5. Also sanity-check `thread-pool-default`
                   (let ([def-ok
                          (match (thread-pool-default)
                            [(Err _e) #f]
                            [(Ok dp) (>= (thread-pool-size dp) 1)])])
                     (and sz-ok exec-ok exec-sum-ok fut-u64-ok fut-vec-ok unread-ok
                          (not post-exec) post-sub post-scope def-ok)))))))))]))

(define-test pool-scope-borrows-outer-state-and-joins-before-exit
  (match (thread-pool-new 4)
    [(Err _e) #f]
    [(Ok pool)
     (var ([base : u64 100])
       (let ([v : (Vec u64) (vec-new)]
             [acc (atomic-u64-new 0)])
         (for-index ([i (trunc u64 8)])
           (vec-push! v (* i 10)))
         (let ([spawn-ok
                (thread-pool-scope pool
                  (lambda ([sc : (Mut PoolScope)])
                    (let ([a (pool-scope-helper sc (lambda ()
                               (let ([x (+ base (vec-with-ref v 0 (lambda ([p : (Ref u64)]) (deref p)) 0))])
                                 (let ([_p (atomic-fetch-add! acc x #:order acq-rel)]) (void)))))]
                          [b (pool-scope-spawn! sc (lambda ()
                               (let ([x (+ base (vec-with-ref v 1 (lambda ([p : (Ref u64)]) (deref p)) 0))])
                                 (let ([_p (atomic-fetch-add! acc x #:order acq-rel)]) (void)))))]
                          [c (pool-scope-spawn! sc (lambda ()
                               (let ([x (+ base (vec-with-ref v 2 (lambda ([p : (Ref u64)]) (deref p)) 0))])
                                 (let ([_p (atomic-fetch-add! acc x #:order acq-rel)]) (void)))))]
                          [d (pool-scope-spawn! sc (lambda ()
                               (let ([x (+ base (vec-with-ref v 3 (lambda ([p : (Ref u64)]) (deref p)) 0))])
                                 (let ([_p (atomic-fetch-add! acc x #:order acq-rel)]) (void)))))]
                          [e (pool-scope-spawn! sc (lambda ()
                               (let ([x (+ base (vec-with-ref v 4 (lambda ([p : (Ref u64)]) (deref p)) 0))])
                                 (let ([_p (atomic-fetch-add! acc x #:order acq-rel)]) (void)))))]
                          [f (pool-scope-spawn! sc (lambda ()
                               (let ([x (+ base (vec-with-ref v 5 (lambda ([p : (Ref u64)]) (deref p)) 0))])
                                 (let ([_p (atomic-fetch-add! acc x #:order acq-rel)]) (void)))))]
                          [g (pool-scope-spawn! sc (lambda ()
                               (let ([x (+ base (vec-with-ref v 6 (lambda ([p : (Ref u64)]) (deref p)) 0))])
                                 (let ([_p (atomic-fetch-add! acc x #:order acq-rel)]) (void)))))]
                          [h (pool-scope-spawn! sc (lambda ()
                               (let ([x (+ base (vec-with-ref v 7 (lambda ([p : (Ref u64)]) (deref p)) 0))])
                                 (let ([_p (atomic-fetch-add! acc x #:order acq-rel)]) (void)))))])
                      (and a b c d e f g h))))])
           ;; Mutate BOTH `base` and `v` immediately after `thread-pool-scope` returns!
           (set! base 999)
           (vec-push! v 80)
           ;; Expected sum = 8 * 100 + (0+10+20+30+40+50+60+70) = 800 + 280 = 1080
           (and spawn-ok
                (= (atomic-load acc #:order acquire) 1080)
                (= base 999)
                (= (vec-len v) 9)))))]))

(define-test pool-par-for-and-par-for-chunks
  (match (thread-pool-new 4)
    [(Err _e) #f]
    [(Ok pool)
     (let ([pf-ok (pure-data-par-check pool)]
           [data : (Vec u64) (vec-with-cap 5000)])
       (for-index ([i (trunc u64 5000)])
         (vec-push! data (+ i 1)))
       (let ([sum (atomic-u64-new 0)]
             [idx-sum (atomic-u64-new 0)])
         (let-view ([(s n) (vec-slice data)])
           (par-for-chunks pool s n 128
             (lambda ([chunk-idx : u64] [chunk : (Ref (Slice u64 clen))] [clen : u64])
               (var ([local : u64 0])
                 (for-index ([i clen])
                   (set! local (+ local (slice-ref chunk i))))
                 (let ([_a (atomic-fetch-add! sum local #:order acq-rel)]
                       [_b (atomic-fetch-add! idx-sum chunk-idx #:order acq-rel)])
                   (void))))))
         ;; 5000 / 128 = 39 full chunks + 1 tail chunk of 8 => 40 chunks (indices 0..39, sum = 780)
         ;; sum(1..5000) = 5000 * 5001 / 2 = 12502500
         (and pf-ok
              (= (atomic-load sum #:order acquire) 12502500)
              (= (atomic-load idx-sum #:order acquire) 780))))]))

(define-test pool-par-for-chunks-mut-10000-elems-8-workers-64-chunks
  (match (thread-pool-new 8)
    [(Err _e) #f]
    [(Ok pool)
     (let ([data : (Vec u64) (vec-with-cap 10000)]
           [weights : (Vec u64) (vec-new)]
           [factor : u64 7])
       (vec-push! weights 11)
       (vec-push! weights 19)
       (for-index ([i (trunc u64 10000)])
         (vec-push! data i))
       ;; 10000 / 157 = 63 full chunks (9891 elems) + 1 tail chunk (109 elems) = 64 chunks across 8 workers!
       ;; Captures BOTH copyable scalar `factor` AND heap-owned aggregate `weights : (Vec u64)` by `Ref`!
       (let-view ([(s n) (vec-mut-slice data)])
         (par-for-chunks-mut pool s n 157
           (lambda ([chunk-idx : u64] [chunk : (Mut (Slice u64 clen))] [clen : u64])
             (let ([w (vec-with-ref weights (rem chunk-idx 2) (lambda ([p : (Ref u64)]) (deref p)) 0)])
               (for-index ([i clen])
                 (let ([old (slice-ref chunk i)])
                   (slice-set! chunk i (+ (* old factor) (+ (* chunk-idx 1000) (+ i w))))))))))
       ;; Exact element-by-element verification of all 10,000 elements!
       (var ([all-ok : bool #t])
         (let-view ([(s n) (vec-slice data)])
           (for-index ([i n])
             (let* ([cidx (/ i 157)]
                    [rem-i (rem i 157)]
                    [w (if (= (rem cidx 2) 0) 11 19)]
                    [expect (+ (* i 7) (+ (* cidx 1000) (+ rem-i w)))])
               (unless (= (slice-ref s i) expect)
                 (set! all-ok #f)))))
         ;; Also test inline fast-path: `n <= chunk-size` AND 1-worker pool!
         (let ([small : (Vec u64) (vec-new)])
           (vec-push! small 1)
           (vec-push! small 2)
           (vec-push! small 3)
           (let-view ([(ss sn) (vec-mut-slice small)])
             (par-for-chunks-mut pool ss sn 16
               (lambda ([_ci : u64] [chunk : (Mut (Slice u64 clen))] [clen : u64])
                 (for-index ([i clen])
                   (slice-set! chunk i (* (slice-ref chunk i) 10))))))
           (let ([small-ok
                  (and (= (vec-with-ref small 0 (lambda ([p : (Ref u64)]) (deref p)) 0) 10)
                       (= (vec-with-ref small 1 (lambda ([p : (Ref u64)]) (deref p)) 0) 20)
                       (= (vec-with-ref small 2 (lambda ([p : (Ref u64)]) (deref p)) 0) 30))])
             (match (thread-pool-new 1)
               [(Err _e) #f]
               [(Ok pool1)
                (let-view ([(ss sn) (vec-mut-slice small)])
                  (par-for-chunks-mut pool1 ss sn 1
                    (lambda ([ci : u64] [chunk : (Mut (Slice u64 clen))] [clen : u64])
                      (for-index ([i clen])
                        (slice-set! chunk i (+ (slice-ref chunk i) ci))))))
                (and all-ok
                     small-ok
                     (= (vec-with-ref small 0 (lambda ([p : (Ref u64)]) (deref p)) 0) 10)
                     (= (vec-with-ref small 1 (lambda ([p : (Ref u64)]) (deref p)) 0) 21)
                     (= (vec-with-ref small 2 (lambda ([p : (Ref u64)]) (deref p)) 0) 32))])))))]))

(define-test pool-par-map-scalars-owned-vecs-and-edge-cases
  (match (thread-pool-new 4)
    [(Err _e) #f]
    [(Ok pool)
     ;; 1. Scalar `u64 -> u64` across 4096 elements, chunk-size = 64
     (let ([in-sc : (Vec u64) (vec-with-cap 4096)]
           [bias : u64 13])
       (for-index ([i (trunc u64 4096)])
         (vec-push! in-sc i))
       (let ([out-sc
              (let-view ([(s n) (vec-slice in-sc)])
                (par-map pool s n 64
                  (lambda ([elem : (Ref u64)])
                    (+ (* (deref elem) 3) bias))))])
         (var ([sc-ok : bool (= (vec-len out-sc) 4096)])
           (let-view ([(os on) (vec-slice out-sc)])
             (for-index ([i on])
               (unless (= (slice-ref os i) (+ (* i 3) 13))
                 (set! sc-ok #f))))
           ;; 2. Heap-owned `u64 -> (Vec u64)` across 512 elements, chunk-size = 16 -> exact order + 0 ASan leaks!
           (let ([in-v : (Vec u64) (vec-with-cap 512)])
             (for-index ([i (trunc u64 512)])
               (vec-push! in-v i))
             (let ([out-vecs : (Vec (Vec u64))
                    (let-view ([(s n) (vec-slice in-v)])
                      (par-map pool s n 16
                        (lambda ([elem : (Ref u64)])
                          (let ([x (deref elem)]
                                [v : (Vec u64) (vec-with-cap 3)])
                            (vec-push! v x)
                            (vec-push! v (* x x))
                            (vec-push! v (+ x bias))
                            v))))])
               (var ([vecs-ok : bool (= (vec-len out-vecs) 512)])
                 (for-index ([i (vec-len out-vecs)])
                   (let ([item-ok
                          (vec-with-ref out-vecs i
                            (lambda ([inner : (Ref (Vec u64))])
                              (and (= (vec-len inner) 3)
                                   (= (vec-with-ref inner 0 (lambda ([p : (Ref u64)]) (deref p)) 999999) i)
                                   (= (vec-with-ref inner 1 (lambda ([p : (Ref u64)]) (deref p)) 999999) (* i i))
                                   (= (vec-with-ref inner 2 (lambda ([p : (Ref u64)]) (deref p)) 999999) (+ i 13))))
                            #f)])
                     (unless item-ok
                       (set! vecs-ok #f))))
                 ;; 3. Edge cases: n=0, inline fast-path (n <= chunk-size), and shut-down pool fallback!
                 (let ([empty-v : (Vec u64) (vec-new)])
                   (let ([out-empty
                          (let-view ([(s n) (vec-slice empty-v)])
                            (par-map pool s n 8 (lambda ([e : (Ref u64)]) (deref e))))]
                         [out-fast
                          (let-view ([(s n) (vec-slice in-v)])
                            (par-map pool s n 1024 (lambda ([e : (Ref u64)]) (+ (deref e) 1))))])
                     (thread-pool-shutdown! pool)
                     (let ([out-after-sd : (Vec (Vec u64))
                            (let-view ([(s n) (vec-slice in-v)])
                              (par-map pool s n 32
                                (lambda ([e : (Ref u64)])
                                  (let ([v : (Vec u64) (vec-new)])
                                    (vec-push! v (deref e))
                                    v))))])
                       (and sc-ok
                            vecs-ok
                            (= (vec-len out-empty) 0)
                            (= (vec-len out-fast) 512)
                            (= (vec-with-ref out-fast 511 (lambda ([p : (Ref u64)]) (deref p)) 0) 512)
                            (= (vec-len out-after-sd) 512)))))))))))])
)
"#,
    );

    run_test_native_asan_tsan(&test_file, "5 passed, 0 failed", "pool & data-parallelism tests");

    // 2c. Negative soundness & Z3 tests
    // (1) `thread-pool-execute!` capturing a local variable -> REJECTED (`#:static`)
    let bad_exec_capture = ws.write(
        "bad_exec_capture.rkt",
        r#"#lang bedrock
(require bedrock/std/os bedrock/std/pool bedrock/std/result)
(define-fn (bad) -> bool
  #:effects (OsThread)
  (let ([local-x : u64 42])
    (match (thread-pool-new 2)
      [(Err _e) #f]
      [(Ok pool)
       (thread-pool-execute! pool (trunc u64 1)
         (lambda ([a : u64])
           (let ([_z (+ a local-x)]) (void))))])))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_exec_capture),
        "#:static",
        "thread-pool-execute! capturing local rejected",
    );

    // (2) `thread-pool-submit!` capturing a local variable -> REJECTED (`#:static`)
    let bad_submit_capture = ws.write(
        "bad_submit_capture.rkt",
        r#"#lang bedrock
(require bedrock/std/os bedrock/std/pool bedrock/std/option bedrock/std/result)
(define-fn (bad) -> bool
  #:effects (OsThread)
  (let ([local-x : u64 42])
    (match (thread-pool-new 2)
      [(Err _e) #f]
      [(Ok pool)
       (option-is-some?
         (thread-pool-submit! pool (trunc u64 1)
           (lambda ([a : u64]) (+ a local-x))))])))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_submit_capture),
        "#:static",
        "thread-pool-submit! capturing local rejected",
    );

    // (3) `pool-scope-spawn!` capturing a local declared *inside* `thread-pool-scope` -> REJECTED (`#:scoped-to`)
    let bad_scope_inner = ws.write(
        "bad_scope_inner.rkt",
        r#"#lang bedrock
(require bedrock/std/os bedrock/std/pool bedrock/std/result)
(define-fn (bad) -> bool
  #:effects (OsThread)
  (match (thread-pool-new 2)
    [(Err _e) #f]
    [(Ok pool)
     (thread-pool-scope pool
       (lambda ([sc : (Mut PoolScope)])
         (let ([inner : u64 10])
           (pool-scope-spawn! sc (lambda ()
             (let ([_z (+ inner 1)]) (void)))))))]))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_scope_inner),
        "does not outlive scope `sc`",
        "pool-scope-spawn! capturing inner local rejected by #:scoped-to",
    );

    // (4) `pool-scope-spawn!` capturing an outer `var` and mutating it *inside* `thread-pool-scope` -> REJECTED
    let bad_scope_mut_outer = ws.write(
        "bad_scope_mut_outer.rkt",
        r#"#lang bedrock
(require bedrock/std/os bedrock/std/pool bedrock/std/result)
(define-fn (bad) -> u64
  #:effects (OsThread)
  (var ([x : u64 10])
    (match (thread-pool-new 2)
      [(Err _e) (void)]
      [(Ok pool)
       (thread-pool-scope pool
         (lambda ([sc : (Mut PoolScope)])
           (let ([_ok (pool-scope-spawn! sc (lambda ()
                        (let ([_z (+ x 1)]) (void))))])
             (set! x 99))))])
    x))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_scope_mut_outer),
        "borrowed",
        "mutating captured outer var inside thread-pool-scope rejected",
    );

    // (5) `par-for-chunks-mut` with `chunk-size = 0` -> REJECTED by Z3!
    let bad_par_zero_chunk = ws.write(
        "bad_par_zero_chunk.rkt",
        r#"#lang bedrock
(require bedrock/std/pool bedrock/std/vec)
(define-fn (bad [pool : (Ref ThreadPool)] [v : (Mut (Vec u64))]) -> Unit
  (let-view ([(s n) (vec-mut-slice v)])
    (par-for-chunks-mut pool s n 0
      (lambda ([_ci : u64] [_ch : (Mut (Slice u64 clen))] [clen : u64])
        (let ([_unused clen]) (void))))))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_par_zero_chunk),
        "obligation refuted",
        "par-for-chunks-mut with chunk-size 0 refuted by Z3",
    );

    // (6) `par-for-chunks-mut` mutably capturing an outer `var` -> REJECTED (`#:send`)
    let bad_par_mut_capture = ws.write(
        "bad_par_mut_capture.rkt",
        r#"#lang bedrock
(require bedrock/std/pool bedrock/std/vec)
(define-fn (bad [pool : (Ref ThreadPool)] [v : (Mut (Vec u64))]) -> u64
  (var ([acc : u64 0])
    (let-view ([(s n) (vec-mut-slice v)])
      (par-for-chunks-mut pool s n 8
        (lambda ([_ci : u64] [ch : (Mut (Slice u64 clen))] [clen : u64])
          (when (> clen 0)
            (set! acc (+ acc (slice-ref ch 0)))))))
    acc))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_par_mut_capture),
        "cannot mutably capture",
        "par-for-chunks-mut mutably capturing outer var rejected by #:send",
    );

    // (7) `thread-pool-new 0` -> REJECTED by Z3!
    let bad_pool_zero = ws.write(
        "bad_pool_zero.rkt",
        r#"#lang bedrock
(require bedrock/std/os bedrock/std/pool bedrock/std/result)
(define-fn (bad) -> (Result ThreadPool OsError)
  #:effects (OsThread)
  (thread-pool-new 0))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_pool_zero),
        "obligation refuted",
        "thread-pool-new 0 refuted by Z3",
    );

    // (8) `PoolScope` cannot be captured into a `#:send` closure (non-`#:send` via raw marker)
    let bad_send_scope = ws.write(
        "bad_send_scope.rkt",
        r#"#lang bedrock
(require bedrock/std/os bedrock/std/pool bedrock/std/result)
(define-fn (bad) -> bool
  #:effects (OsThread)
  (match (thread-pool-new 2)
    [(Err _e) #f]
    [(Ok pool)
     (thread-pool-scope pool
       (lambda ([sc : (Mut PoolScope)])
         (os-thread-scope
           (lambda ([osc : (Mut OsScope)])
             (match (os-scope-spawn! osc (lambda ()
                      (let ([_ok (pool-scope-spawn! sc (lambda () (void)))]) (void))))
               [(Ok _u) #t]
               [(Err _e) #f])))))]))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_send_scope),
        "cannot mutably capture",
        "PoolScope cannot be captured across threads",
    );

    // (9) `(PoolFuture (Ptr u8))` is NOT `#:send`
    let bad_non_send_fut = ws.write(
        "bad_non_send_fut.rkt",
        r#"#lang bedrock
(require bedrock/std/os bedrock/std/pool bedrock/std/option)
(define-fn (bad [fut : (PoolFuture (Ptr u8))]) -> bool
  #:effects (OsThread)
  (match (os-thread-spawn fut (lambda ([f : (PoolFuture (Ptr u8))])
           (let ([_r (pool-future-wait f)]) (void))))
    [(Ok _t) #t]
    [(Err _e) #f]))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_non_send_fut),
        "#:send",
        "(PoolFuture (Ptr u8)) rejected for #:send",
    );

    // (10) Package boundary check: `(unsafe none)` consumer package can use `bedrock/std/pool`
    // with ZERO `unsafe`, and `(opaque ThreadPool)` blocks direct field access from outside `bedrock/std`.
    ws.write(
        "consumer/main.rkt",
        r#"#lang bedrock/package
(package consumer
  (deps bedrock/std)
  (unsafe none)
  (exports (from "use_pool.rkt" double-slice)))
"#,
    );
    let ok_consumer = ws.write(
        "consumer/use_pool.rkt",
        r#"#lang bedrock
(require bedrock/std/pool bedrock/std/vec)
(provide double-slice)
(define-fn (double-slice [pool : (Ref ThreadPool)] [v : (Mut (Vec u64))]) -> Unit
  (let-view ([(s n) (vec-mut-slice v)])
    (par-for-chunks-mut pool s n 64
      (lambda ([_ci : u64] [ch : (Mut (Slice u64 clen))] [clen : u64])
        (for-index ([i clen])
          (slice-set! ch i (* (slice-ref ch i) 2)))))))
"#,
    );
    assert_ok(&check_no_cache(&ok_consumer), "0-unsafe consumer package using bedrock/std/pool");

    let bad_opaque_field = ws.write(
        "consumer/bad_opaque.rkt",
        r#"#lang bedrock
(require bedrock/std/pool)
(define-fn (peek [pool : (Ref ThreadPool)]) -> u64
  (field pool num-workers))
"#,
    );
    assert_err_contains(
        &check_no_cache(&bad_opaque_field),
        "opaque",
        "opaque ThreadPool field access blocked outside bedrock/std",
    );
}

// ============================================================================
// 3. `bedrock/std/task.rkt`: Cooperative Fiber Simulator + Tape Shrinking
// ============================================================================

#[test]
fn std_task_fiber_sim_and_tape_shrinking_native_asan() {
    let root = repo_root();

    // 3a. Verify `task.rkt` directly with zero Racket
    assert_ok(
        &check_no_cache(&root.join("bedrock/std/task.rkt")),
        "check bedrock/std/task.rkt",
    );

    let ws = TestWorkspace::new("task-fiber-sim");

    // 3b. Functional simulation tests (Native + ASan)
    let sim_file = ws.write(
        "task_sim_tests.rkt",
        r#"#lang bedrock
(require bedrock/std/task
         bedrock/std/os
         bedrock/std/vec
         bedrock/std/option
         bedrock/std/result)

;; Effectful workload runnable identically under `with-sim-tasks` AND `with-os-tasks`!
(define-fn (task-effect-workload [sleep-ns : u64]) -> u64
  #:effects (TaskYield TaskNowNs TaskSleepNs)
  (let ([t0 (perform TaskNowNs)])
    (perform TaskYield)
    (perform TaskSleepNs sleep-ns)
    (let ([t1 (perform TaskNowNs)])
      (if (>= t1 t0) (- t1 t0) 0))))

(define-test dual-handlers-sim-vs-os-tasks
  ;; 1. Under `with-sim-tasks`: 25ms virtual sleep takes 0 real wall time and advances virtual clock by exact 25ms
  (let ([sched (sim-sched-new)]
        [sim-elapsed (atomic-u64-new 0)])
    (let ([_tid (sim-spawn! sched (lambda ()
                  (let ([dt (with-sim-tasks sched (task-effect-workload 25000000))])
                    (atomic-store! sim-elapsed dt #:order relaxed))))])
      (let ([stats (sim-run-rr! sched 100)])
        ;; 2. Under `with-os-tasks`: same function runs on real OS clock/sleep (1ms)
        (let ([os-dt (with-os-tasks (task-effect-workload 1000000))])
          (and (= (field stats status) SIM_DONE)
               (= (field stats completed) 1)
               (= (field stats now-ns) 25000000)
               (= (atomic-load sim-elapsed #:order relaxed) 25000000)
               (>= os-dt 500000)))))))

(define-test sim-virtual-clock-ordering-40ms-vs-10ms
  (let* ([sched (sim-sched-new)]
         [order (sim-mutex-new sched (vec-new #:types (u64)))])
    ;; Fiber A sleeps 40ms, logs 1
    (let ([_t1 (sim-spawn! sched (lambda ()
                 (with-sim-tasks sched
                   (perform TaskSleepNs 40000000)
                   (sim-mutex-with-lock order
                     (lambda ([v : (Mut (Vec u64))])
                       (vec-push! v 1))))))])
      ;; Fiber B sleeps 10ms, logs 2
      (let ([_t2 (sim-spawn! sched (lambda ()
                   (with-sim-tasks sched
                     (perform TaskSleepNs 10000000)
                     (sim-mutex-with-lock order
                       (lambda ([v : (Mut (Vec u64))])
                         (vec-push! v 2))))))])
        (let ([stats (sim-run-rr! sched 100)])
          (let ([ord-ok
                 (sim-mutex-with-lock order
                   (lambda ([v : (Mut (Vec u64))])
                     (and (= (vec-len v) 2)
                          (= (vec-with-ref v 0 (lambda ([p : (Ref u64)]) (deref p)) 0) 2)
                          (= (vec-with-ref v 1 (lambda ([p : (Ref u64)]) (deref p)) 0) 1))))])
            (and (= (field stats status) SIM_DONE)
                 (= (field stats completed) 2)
                 (= (field stats total) 2)
                 (= (field stats now-ns) 40000000)
                 ord-ok)))))))

(define-test sim-chan-bounded-unbounded-and-owned-vec-args
  (let* ([sched (sim-sched-new)]
         [bch (sim-chan-new #:types ((Vec u64)) sched 2)]
         [uch (sim-chan-new #:types ((Vec u64)) sched 0)]
         [sum (atomic-u64-new 0)])
    ;; Producer spawned via `sim-spawn-arg!` owning a `(Vec u64)` sends through bounded channel (cap=2)
    (let ([seed : (Vec u64) (vec-new)])
      (for-index ([i (trunc u64 8)])
        (vec-push! seed (+ i 1)))
      (let ([_p (sim-spawn-arg! sched seed (lambda ([items : (Vec u64)])
                  (for-index ([i (vec-len items)])
                    (let ([x (vec-with-ref items i (lambda ([p : (Ref u64)]) (deref p)) 0)]
                          [msg : (Vec u64) (vec-new)])
                      (vec-push! msg x)
                      (vec-push! msg (* x 10))
                      (let ([_r (sim-chan-send! bch msg)]) (void))))
                  (sim-chan-close! bch)))])
        ;; Forwarder reads from bounded `bch` and pushes into unbounded `uch`
        (let ([_f (sim-spawn! sched (lambda ()
                    (loop ()
                      (match (sim-chan-recv! bch)
                        [(None)
                         (sim-chan-close! uch)]
                        [(Some v)
                         (let ([_r (sim-chan-send! uch v)]) (void))
                         (recur)]))))])
          ;; Consumer drains unbounded `uch`
          (let ([_c (sim-spawn! sched (lambda ()
                      (loop ()
                        (match (sim-chan-recv! uch)
                          [(None) (void)]
                          [(Some v)
                           (let ([a (vec-with-ref v 0 (lambda ([p : (Ref u64)]) (deref p)) 0)]
                                 [b (vec-with-ref v 1 (lambda ([p : (Ref u64)]) (deref p)) 0)])
                             (let ([_p (atomic-fetch-add! sum (+ a b) #:order relaxed)]) (void)))
                           (recur)]))))])
            (let ([stats (sim-run-seeded! sched 4242 500)])
              ;; sum_{i=1..8} (i + 10*i) = 11 * 36 = 396
              (and (= (field stats status) SIM_DONE)
                   (= (field stats completed) 3)
                   (sim-chan-is-closed? bch)
                   (sim-chan-is-closed? uch)
                   (= (sim-chan-len uch) 0)
                   (= (atomic-load sum #:order relaxed) 396)))))))))

(define-test sim-mutex-yield-inside-lock-across-seeds
  ;; Verify mutual exclusion across 5 different PRNG seeds when fibers yield INSIDE the lock!
  (var ([all-ok : bool #t])
    (for-index ([s (trunc u64 5)])
      (let* ([sched (sim-sched-new)]
             [mu (sim-mutex-new sched (trunc u64 0))]
             [in-cs (atomic-u64-new 0)]
             [raced (atomic-u64-new 0)])
        (for-index ([_f (trunc u64 4)])
          (let ([_tid (sim-spawn! sched (lambda ()
                        (for-index ([_k (trunc u64 6)])
                          (sim-mutex-with-lock mu
                            (lambda ([val : (Mut u64)])
                              (let ([before (atomic-fetch-add! in-cs 1 #:order relaxed)])
                                (when (!= before 0)
                                  (atomic-store! raced 1 #:order relaxed)))
                              (let ([cur (deref val)])
                                (sim-yield! sched)
                                (mut-set! val (+ cur 1)))
                              (let ([_d (atomic-fetch-sub! in-cs 1 #:order relaxed)]) (void)))))))])
            (void)))
        (let ([stats (sim-run-seeded! sched (+ (* s 1337) 17) 1000)]
              [final-v (sim-mutex-with-lock mu (lambda ([v : (Mut u64)]) (deref v)))])
          (unless (and (= (field stats status) SIM_DONE)
                       (= (atomic-load raced #:order relaxed) 0)
                       (= final-v 24))
            (set! all-ok #f)))))
    all-ok))

(define-test sim-deadlock-and-step-limit-zero-leaks
  ;; 1. Deadlock: 2 fibers mutually blocked on empty channels -> SIM_DEADLOCK, 0 ASan leaks!
  (let ([dl-ok
         (let* ([sched (sim-sched-new)]
                [ch1 (sim-chan-new #:types (u64) sched 1)]
                [ch2 (sim-chan-new #:types (u64) sched 1)])
           (let ([_t1 (sim-spawn! sched (lambda ()
                        (let ([_v (sim-chan-recv! ch1)]) (void))))]
                 [_t2 (sim-spawn! sched (lambda ()
                        (let ([_v (sim-chan-recv! ch2)]) (void))))])
             (let ([stats (sim-run-rr! sched 50)])
               (and (= (field stats status) SIM_DEADLOCK)
                    (= (field stats completed) 0)
                    (= (field stats total) 2)))))])
    ;; 2. Step limit: spinning fiber + unstarted `sim-spawn-arg!` owning a `(Vec u64)` -> SIM_STEP_LIMIT, 0 ASan leaks!
    (let ([sl-ok
           (let ([sched (sim-sched-new)])
             (let ([_t1 (sim-spawn! sched (lambda ()
                          (loop ([i : u64 0])
                            (when (< i 100)
                              (sim-yield! sched)
                              (recur (+ i 1))))))])
               (let ([owned : (Vec u64) (vec-new)])
                 (vec-push! owned 11)
                 (vec-push! owned 22)
                 (let ([_t2 (sim-spawn-arg! sched owned (lambda ([v : (Vec u64)])
                              (let ([_n (vec-len v)])
                                (sim-yield! sched))))])
                   (let ([stats (sim-run-rr! sched 1)])
                     (= (field stats status) SIM_STEP_LIMIT))))))])
      (and dl-ok sl-ok))))
"#,
    );

    let sim_fp = sim_file.to_str().unwrap();
    let out_nat = run_bedrockc_no_racket(&["test", "--mode", "native", "--no-cache", sim_fp]);
    let s_nat = assert_ok(&out_nat, "task sim tests (native)");
    assert!(
        s_nat.contains("5 passed, 0 failed"),
        "unexpected native task sim output:\n{s_nat}"
    );

    let out_asan = run_bedrockc_no_racket(&[
        "test",
        "--mode",
        "native",
        "--sanitize=address",
        "--no-cache",
        sim_fp,
    ]);
    let s_asan = assert_ok(&out_asan, "task sim tests (--sanitize=address)");
    assert!(
        s_asan.contains("5 passed, 0 failed"),
        "unexpected ASan task sim output:\n{s_asan}"
    );

    // 3c. Property-test interleaving race discovery, shrinking (<= 8 choices), and deterministic replay!
    let race_file = ws.write(
        "task_race_prop.rkt",
        r#"#lang bedrock
(require bedrock/std/task
         bedrock/std/prop)

;; Planted read-yield-write lost-update race across 2 cooperative fibers driven by `sim-run-with-tape!`.
;; Both fibers read `balance`, yield, and write `local + 1`.
;; Under sequential schedules final balance == 2; under interleaved schedules final balance == 1!
(define-test (prop-sim-lost-update-race [t : (Mut Tape)])
  (let ([sched (sim-sched-new)]
        [balance (atomic-u64-new 0)])
    (let ([_f1 (sim-spawn! sched (lambda ()
                 (sim-yield! sched)
                 (let ([v (atomic-load balance #:order relaxed)])
                   (sim-yield! sched)
                   (atomic-store! balance (+ v 1) #:order relaxed))))]
          [_f2 (sim-spawn! sched (lambda ()
                 (sim-yield! sched)
                 (let ([v (atomic-load balance #:order relaxed)])
                   (sim-yield! sched)
                   (atomic-store! balance (+ v 1) #:order relaxed))))])
      (let ([stats (sim-run-with-tape! sched t 64)])
        (and (= (field stats status) SIM_DONE)
             (= (atomic-load balance #:order relaxed) 2))))))
"#,
    );
    let race_fp = race_file.to_str().unwrap();

    // Run `--seeds 64` -> must FAIL and emit a shrunk `tape:<hex>` with <= 8 choices!
    let shrink_out = run_bedrockc_no_racket(&[
        "test",
        "--mode",
        "native",
        "--no-cache",
        "--seeds",
        "64",
        "--seed",
        "12345",
        race_fp,
    ]);
    assert!(
        !shrink_out.status.success(),
        "expected planted read-yield-write race to fail under --seeds 64:\n{}",
        combined_output(&shrink_out)
    );
    let shrink_txt = format!(
        "{}\n{}",
        String::from_utf8_lossy(&shrink_out.stdout),
        String::from_utf8_lossy(&shrink_out.stderr)
    );
    let shrunk_choices = extract_shrunk_choice_count(&shrink_txt);
    assert!(
        shrunk_choices >= 1 && shrunk_choices <= 8,
        "expected shrunk interleaving tape to have 1..=8 choices, got {shrunk_choices}:\n{shrink_txt}"
    );
    let replay_tok = extract_replay_tape(&shrink_txt);
    eprintln!(
        "[concurrency] prop-sim-lost-update-race shrunk to {} choices ({})",
        shrunk_choices, replay_tok
    );

    // Deterministically replay the shrunk tape with `--trace` and verify exact failure reproduction!
    let replay_out = run_bedrockc_no_racket(&[
        "test",
        "--mode",
        "native",
        "--no-cache",
        "--replay",
        &replay_tok,
        "--trace",
        race_fp,
    ]);
    assert!(
        !replay_out.status.success(),
        "expected deterministic replay of {} to reproduce race failure:\n{}",
        replay_tok,
        combined_output(&replay_out)
    );
    let replay_txt = format!(
        "{}\n{}",
        String::from_utf8_lossy(&replay_out.stdout),
        String::from_utf8_lossy(&replay_out.stderr)
    );
    assert!(
        replay_txt.contains("Trace (") && replay_txt.contains("[FAIL]"),
        "expected deterministic replay trace and [FAIL], got:\n{replay_txt}"
    );
}
