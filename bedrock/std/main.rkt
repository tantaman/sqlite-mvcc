#lang bedrock/package

(package bedrock/std
  (description "Bedrock standard library: Vec, HashMap, Option, Result, Bytes, Str, Fmt, Intern, CString, Sync, Channel, Pool, OnceBox, Fiber, Task, Dst, Oracle, Sys, Os")
  (deps)
  (cone-excludes sqlite/common sqlite/s3 sqlite/json sqlite/format sqlite/grammar sqlite/storage sqlite/search sqlite/ext sqlite/runtime sqlite/sql-core sqlite/sql-rows sqlite/sql-search sqlite/sql-plan sqlite/sql-exec sqlite/sql-write sqlite/sql-branch sqlite/sql-repl sqlite/rt sqlite/ext-abi sqlite daemon)
  (unsafe (allow "vec.rkt" "cstring.rkt" "fiber.rkt" "once.rkt" "optional-box.rkt" "sync.rkt" "os.rkt" "task.rkt" "pool.rkt" "dst.rkt"))
  (exports
    (from "option.rkt"
      Option None Some option-is-some? option-is-none? option-unwrap-or option-unwrap-or-else
      option-map option-and-then option-with-ref option-with-mut option-as-ref option-as-mut
      option-clone option-eq? option-hash)
    (from "result.rkt"
      Result Ok Err result-is-ok? result-is-err? result-unwrap-or result-unwrap-or-else
      result-map result-map-err result-and-then result-clone result-eq? result-hash))
  (entry "bytes.rkt"
    (opaque ByteBuf) bytebuf-new bytebuf-with-cap bytebuf-len bytebuf-cap bytebuf-is-empty?
    bytebuf-reserve! bytebuf-push! bytebuf-push-u16-le! bytebuf-push-u32-le!
    bytebuf-push-u64-le! bytebuf-append-slice! bytebuf-clear! bytebuf-slice bytebuf-mut-slice
    bytebuf-clone bytebuf-eq? bytebuf-hash
    bytes-eq? bytes-hash bytes-cmp bytes-starts-with? bytes-find-byte)
  (entry "bytes-sugar.rkt"
    bytes-lit bytes-append-lit! bytebuf-append-lit! bytes-eq-lit? bytes-eq-ci-lit? bytes-match
    bytes-match-ci slice-eq-lit? slice-eq-ci-lit? slice-match slice-match-ci)
  (entry "cstring.rkt"
    CString cstring-null cstring-null? cstring-copy cstring-clone cstring-eq? cstring-hash
    cstring-len cstring-view)
  (entry "fiber.rkt"
    (opaque Fiber) FiberResume fiber-new fiber-new-no-arg fiber-reset! fiber-reset-no-arg!
    fiber-resume! fiber-park! fiber-in-fiber? fiber-set-tls-hooks! fiber-valid?)
  (entry "hashmap.rkt"
    (opaque HashMap) MapSlot SlotEmpty SlotTombstone SlotOccupied MapOpt MapNone MapSome
    hashmap-new hashmap-with-cap hashmap-len hashmap-cap hashmap-is-empty hashmap-clear!
    hashmap-insert! hashmap-insert-or-replace! hashmap-contains? hashmap-with-ref
    hashmap-with-mut hashmap-get hashmap-get-mut hashmap-remove! hashmap-for-each hashmap-for-each-mut hashmap-retain!
    hash-u64 eq-u64 hash-i64 eq-i64)
  (entry "once.rkt"
    (opaque OnceBox) once-box-new once-box-is-init? once-box-set! once-box-get-or-init
    once-box-with-ref once-box-with-mut once-box-as-ref once-box-as-mut)
  (entry "option.rkt"
    Option None Some option-is-some? option-is-none? option-unwrap-or option-unwrap-or-else
    option-map option-and-then option-with-ref option-with-mut option-as-ref option-as-mut
    option-clone option-eq? option-hash)
  (entry "optional-box.rkt"
    (opaque OptionalBox) box-empty box-present box-empty? box-with-ref box-with-mut
    box-as-ref box-as-mut optional-box-view optional-box-mut-view)
  (entry "prop.rkt"
    Tape tape-new-seeded tape-new-replay tape-push-replay-word! tape-is-discarded?
    tape-is-overrun? tape-choice-count tape-choice-at tape-span-count tape-span-start-at
    tape-span-len-at tape-set-trace! tape-init-from-runner tape-export-results
    prop-draw! prop-u64 prop-i64 prop-u32 prop-i32 prop-u8 prop-bool prop-range-u64
    prop-range-i64 prop-choice prop-bytes prop-vec-u64 prop-assume! prop-span-begin!
    prop-span-end! prop-trace-enabled? PropDraw PropDiscard with-prop-tape)
  (entry "result.rkt"
    Result Ok Err result-is-ok? result-is-err? result-unwrap-or result-unwrap-or-else
    result-map result-map-err result-and-then result-clone result-eq? result-hash)
  (entry "str.rkt"
    Utf8Error Utf8Step ParseIntError (opaque StrBuf)
    UTF8_ERR_UNEXPECTED_CONT UTF8_ERR_TRUNCATED UTF8_ERR_OVERLONG UTF8_ERR_SURROGATE
    UTF8_ERR_OUT_OF_RANGE UTF8_ERR_INVALID_LEAD
    PARSE_INT_EMPTY PARSE_INT_INVALID_DIGIT PARSE_INT_OVERFLOW
    strbuf-new strbuf-with-cap strbuf-from-utf8 strbuf-push-char! strbuf-push-str!
    strbuf-push-buf! strbuf-push-lit! strbuf-push-i64! strbuf-push-u64! strbuf-len
    strbuf-char-count strbuf-slice strbuf-clear! strbuf-into-bytes
    strbuf-clone strbuf-eq? strbuf-hash
    str-utf8-valid? str-utf8-validate str-decode-char str-encode-char! str-char-count
    str-is-char-boundary? str-eq? str-eq-ascii-ci? str-cmp str-starts-with? str-ends-with?
    str-find str-contains? str-trim-view str-parse-i64 str-parse-u64
    str-ascii-lower! str-ascii-upper!)
  (entry "fmt.rkt"
    fmt-u64! fmt-i64! fmt-hex-u64! fmt-hex-u64-prefixed! fmt-bool! fmt-char!
    fmt-str! fmt-strbuf! fmt-repeat-char! fmt-u64-padded! fmt-escaped-str!
    fmt! fmt-new)
  (entry "intern.rkt"
    SymId sym-id-clone sym-id-eq? sym-id-hash SYM_INVALID sym-id-raw sym-id-from-raw sym-id-valid?
    (opaque Interner) interner-new interner-with-cap interner-len interner-is-empty?
    intern! intern-lit! intern-lookup intern-slice intern-str-eq? intern-fmt! intern-to-strbuf
    (opaque IdPool) id-pool-new id-pool-with-cap id-pool-len id-pool-is-empty?
    id-pool-push! id-pool-get id-pool-get-mut id-pool-set! id-pool-slice id-pool-mut-slice id-pool-clear!
    IdSpan id-span-clone id-span-eq? id-span-hash id-span-empty id-span-start id-span-len id-span-is-empty?
    (opaque SpanPool) span-pool-new span-pool-with-cap span-pool-len
    span-pool-begin span-pool-push! span-pool-finish span-pool-slice span-pool-mut-slice span-pool-clear!)
  (entry "os.rkt"
    OsClock OsRandom OsEnv OsFs OsStdio (opaque OsThread) OsNet OsProc
    OsError os-error-code os-error-kind os-error-would-block? os-error-not-found?
    os-error-permission-denied? os-error-too-many-files? os-error-message!
    OS_ERR_OTHER OS_ERR_NOT_FOUND OS_ERR_PERMISSION_DENIED OS_ERR_WOULD_BLOCK
    OS_ERR_TOO_MANY_FILES OS_ERR_INVALID_INPUT OS_ERR_INTERRUPTED
    OS_ERR_ALREADY_EXISTS OS_ERR_BROKEN_PIPE
    OS_O_READ OS_O_WRITE OS_O_CREATE OS_O_TRUNC OS_O_APPEND OS_O_EXCL OS_O_NONBLOCK
    OS_FILE_UNKNOWN OS_FILE_REG OS_FILE_DIR OS_FILE_OTHER
    OS_POLL_READ OS_POLL_WRITE OS_POLL_ERR
    os-clock-realtime-s os-clock-monotonic-ns os-sleep-ns os-random-u64
    OsDateTime os-time-utc os-time-local
    (opaque OsArgs) os-args-from-c os-args-count os-arg-view
    os-env-get os-env-get-raw os-stdout-write! os-stderr-write! os-stdin-read! os-isatty?
    OsStat (opaque OsFile) (opaque OsDir) os-stat os-lstat
    os-file-open os-file-close! os-file-read! os-file-pread os-file-write!
    os-file-pwrite! os-file-fsync! os-file-size os-file-stat os-file-truncate! os-file-fd
    os-read-file os-write-file! os-file-exists? os-mkdir os-unlink os-rename
    os-dir-open os-dir-next! os-dir-next-typed!
    os-sys-fs-open os-sys-fs-close os-sys-fs-pread os-sys-fs-pwrite os-sys-fs-fsync
    os-sys-fs-size os-sys-fs-truncate os-sys-fs-write-atomic
    (opaque TcpListener) (opaque TcpStream) (opaque UnixListener) (opaque UnixStream)
    (opaque OsPipe) (opaque OsPoller)
    tcp-listen tcp-local-port tcp-accept tcp-listener-fd
    tcp-connect tcp-read! tcp-write! tcp-write-all! tcp-sendfile! os-ignore-sigpipe!
    tcp-set-nonblock! tcp-set-nodelay!
    tcp-stream-fd
    unix-listen unix-accept unix-connect unix-read! unix-write!
    os-pipe os-pipe-read! os-pipe-write! os-pipe-read-fd os-pipe-write-fd
    os-poller-new os-poller-add! os-poller-del! os-poller-wait!
    (opaque OsScope) (opaque ScopedTask)
    os-cpu-count os-thread-spawn os-thread-join os-thread-scope os-scope-spawn!
    os-scope-fork! os-task-join os-task-detach!
    with-os-clock with-os-random with-os-env with-os-fs with-os
    OS_STDIO_INHERIT OS_STDIO_PIPE OS_STDIO_NULL
    OsExitStatus os-exit-status-clone os-exit-status-eq? os-exit-status-hash
    os-exit-success? os-exit-code os-exit-signal
    OsCmd os-cmd-new os-cmd-arg! os-cmd-cwd! os-cmd-stdin! os-cmd-stdout! os-cmd-stderr!
    os-cmd-lit os-cmd-arg-lit!
    (opaque OsChild) os-spawn os-child-pid os-child-write-stdin! os-child-close-stdin!
    os-child-read-stdout! os-child-read-stderr! os-child-wait! os-child-try-wait! os-child-kill!
    OsOutput os-cmd-status os-cmd-output)
  (entry "channel.rkt"
    ChanPair (opaque Sender) (opaque Receiver)
    ChanTrySendErr ChanFull ChanSendClosed ChanTryRecvErr ChanEmpty ChanRecvClosed
    channel-bounded channel-unbounded chan-pair-split
    sender-clone receiver-clone
    sender-send! sender-try-send! sender-send-timeout-ns! sender-close!
    receiver-recv! receiver-try-recv! receiver-recv-timeout-ns! receiver-close!
    sender-len sender-is-closed? receiver-len receiver-is-closed?)
  (entry "pool.rkt"
    (opaque ThreadPool) (opaque PoolFuture) (opaque PoolScope)
    thread-pool-new thread-pool-default thread-pool-size thread-pool-shutdown!
    thread-pool-execute! thread-pool-submit!
    pool-future-wait pool-future-is-ready?
    thread-pool-scope pool-scope-spawn!
    par-for par-for-chunks par-for-chunks-mut par-map)
  (entry "sync.rkt"
    (opaque Mutex) MutexLockToken (opaque ReentrantMutex) (opaque RwLock) (opaque Condvar)
    mutex-new mutex-lock-view mutex-lock-cond-view mutex-with-lock mutex-with-lock-cond
    mutex-try-with-lock rmutex-new rmutex-lock-view rmutex-with-lock rmutex-try-with-lock
    rmutex-lock-mut-view rmutex-with-mut rmutex-try-with-mut rwlock-new rwlock-read-view
    rwlock-write-view rwlock-with-read rwlock-with-write rwlock-try-with-read
    rwlock-try-with-write condvar-new condvar-wait! condvar-timedwait-ns! condvar-signal!
    condvar-broadcast!
    (opaque Semaphore) semaphore-new semaphore-acquire! semaphore-try-acquire!
    semaphore-acquire-timeout-ns! semaphore-release! semaphore-available
    (opaque Barrier) barrier-new barrier-wait! barrier-parties
    (opaque Latch) latch-new latch-count-down! latch-wait! latch-wait-timeout-ns!
    latch-is-ready? latch-count
    (opaque WaitFlag) wait-flag-new wait-flag-set! wait-flag-reset! wait-flag-is-set?
    wait-flag-wait! wait-flag-wait-timeout-ns!)
  (entry "task.rkt"
    TaskYield TaskNowNs TaskSleepNs
    task-os-yield! task-os-now-ns task-os-sleep-ns!
    with-os-tasks with-sim-tasks
    SIM_DONE SIM_DEADLOCK SIM_STEP_LIMIT SimStats
    (opaque SimSched) sim-sched-new sim-sched-with-stack
    sim-spawn! sim-spawn-arg! sim-yield! sim-now-ns sim-sleep-ns! sim-current-task
    sim-run-rr! sim-run-seeded! sim-run-with-tape!
    (opaque SimChan) sim-chan-new sim-chan-send! sim-chan-try-send!
    sim-chan-recv! sim-chan-try-recv! sim-chan-close! sim-chan-len sim-chan-is-closed?
    (opaque SimMutex) sim-mutex-new sim-mutex-with-lock sim-mutex-try-with-lock)
  (entry "dst.rkt"
    DST_ASSERT_ALWAYS DST_ASSERT_SOMETIMES DST_ASSERT_REACHABLE DST_ASSERT_UNREACHABLE
    dst-site-id dst-always! dst-never! dst-sometimes! dst-expect-sometimes!
    dst-reachable! dst-expect-reachable! dst-unreachable!
    dst-state! dst-maximize! dst-minimize! dst-event! dst-swarm-mask
    SWARM_BIT_DROP SWARM_BIT_DUP SWARM_BIT_REORDER SWARM_BIT_CRASH
    SWARM_BIT_PARTITION SWARM_BIT_TEAR SWARM_BIT_SKEW SWARM_BIT_IO_FAIL
    SwarmProfile swarm-from-tape swarm-from-mask swarm-all-enabled swarm-bit?
    SimNetFaults sim-net-faults-clean sim-net-faults-harsh sim-net-faults-from-swarm
    SimPacket sim-packet-from sim-packet-to sim-packet-deliver-ns sim-packet-seq
    sim-packet-payload-len sim-packet-payload-slice
    SimNet sim-net-new sim-net-node-count sim-net-set-faults!
    sim-net-partition! sim-net-partition-both! sim-net-isolate!
    sim-net-heal-pair! sim-net-heal-all! sim-net-is-blocked?
    sim-net-send! sim-net-send-slice! sim-net-deliver-due! sim-net-deliver-next!
    sim-net-pop-inbox! sim-net-drop-node-packets! sim-net-next-delivery-ns
    sim-net-in-flight sim-net-inbox-len
    sim-net-sent-count sim-net-delivered-count sim-net-dropped-count
    sim-net-dup-count sim-net-reordered-count sim-net-partition-drop-count
    SimDiskFaults sim-disk-faults-clean sim-disk-faults-harsh sim-disk-faults-from-swarm
    SimPendingWrite SimDisk sim-disk-new sim-disk-with-sector-size sim-disk-set-faults!
    sim-disk-size sim-disk-durable-size sim-disk-dirty-count
    sim-disk-pread sim-disk-pwrite! sim-disk-pwrite-nofail!
    sim-disk-truncate! sim-disk-fsync! sim-disk-fsync-nofail! sim-disk-crash!
    sim-disk-writes sim-disk-fsyncs sim-disk-crashes
    sim-disk-torn-writes sim-disk-dropped-writes sim-disk-io-errors
    sim-disk-fs-open! sim-disk-fs-close! sim-disk-fs-pread sim-disk-fs-pwrite!
    sim-disk-fs-fsync! sim-disk-fs-size sim-disk-fs-truncate!
    with-sim-disk-fs
    SimCluster sim-cluster-new sim-cluster-from-swarm
    sim-cluster-node-count sim-cluster-now-ns sim-cluster-node-now-ns
    sim-cluster-advance-ns! sim-cluster-clock-skew sim-cluster-set-clock-skew!
    sim-cluster-is-alive? sim-cluster-generation
    sim-cluster-crash-node! sim-cluster-restart-node!
    sim-cluster-net sim-cluster-net-mut sim-cluster-net-view sim-cluster-net-mut-view
    sim-cluster-disk sim-cluster-disk-mut sim-cluster-disk-view sim-cluster-disk-mut-view
    sim-cluster-with-disk sim-cluster-with-disk-mut
    sim-cluster-heal-all! sim-cluster-crash-count sim-cluster-restart-count)
  (entry "oracle.rkt"
    LIN_OP_READ LIN_OP_WRITE LIN_OP_CAS LIN_OP_DELETE
    LIN_OK LIN_VIOLATION LIN_MALFORMED LIN_BUDGET_EXCEEDED
    LinOp LinResult LinHistory
    lin-history-new lin-history-with-default lin-history-len lin-history-clear!
    lin-record-read! lin-record-write! lin-record-cas! lin-record-delete!
    lin-record-indeterminate! lin-check-kv
    SER_OK SER_VIOLATION SER_RYW_VIOLATION SER_MALFORMED SER_BUDGET_EXCEEDED
    SerKv SerTx SerResult SerHistory
    ser-history-new ser-set-initial!
    ser-tx-begin! ser-tx-read! ser-tx-write! ser-tx-commit! ser-tx-abort!
    ser-check-strict ser-check-strict-final)
  (entry "sys.rkt"
    Clock ClockNanos Random EnvGet FsOpen FsClose FsPread FsPwrite FsFsync FsSize FsTruncate
    FsWriteAtomic IoError fs-write-atomic!
    ObjGetRange ObjGetHead ObjPut ObjCasPut ObjDelete StepClock step-clock-new step-clock-now
    step-clock-next! SeededRng seeded-rng-new seeded-rng-next! MemEnv mem-env-new mem-env-set!
    mem-env-get mem-env-count (opaque MemFile) mem-file-new mem-file-open! mem-file-close!
    mem-file-pread mem-file-pwrite! mem-file-fsync! mem-file-size mem-file-truncate!
    mem-file-write-atomic!
    mem-file-set-fail-after! mem-file-set-partial-fail! mem-file-set-fail-on-fsync!
    mem-file-clear-faults! mem-file-write-count mem-file-fsync-count mem-file-byte-at
    mem-file-set-byte! (opaque MemObjectStore) mem-obj-store-new mem-obj-store-get-range
    mem-obj-store-get-head mem-obj-store-put! mem-obj-store-cas-put! mem-obj-store-delete!
    mem-obj-store-count mem-obj-store-gets mem-obj-store-puts mem-obj-store-cas-puts
    mem-obj-store-cas-conflicts mem-obj-store-deletes mem-obj-store-set-fail-after!
    mem-obj-store-clear-faults! with-fixed-clock with-fixed-clock-nanos with-step-clock
    with-fixed-random with-seeded-random with-empty-env with-mem-env with-mem-file
    with-mem-object-store with-sys)
  (entry "vec.rkt"
    (opaque Vec) BoxedSlice boxed-slice-init vec-into-boxed-slice boxed-slice-len boxed-slice-swap!
    boxed-slice-view boxed-slice-mut-view boxed-slice-at boxed-slice-at-mut
    boxed-slice-get boxed-slice-get-mut VecOutOfBounds
    VecOpt VecNone VecSome vec-new vec-try-with-cap vec-try-zeroed-u8 vec-try-zeroed-i32
    vec-try-zeroed-u32 vec-try-zeroed-i64 vec-try-zeroed-u64
    vec-zeroed-u8 vec-zeroed-i32 vec-zeroed-u32 vec-zeroed-i64 vec-zeroed-u64
    vec-init vec-with-cap vec-len vec-cap vec-is-empty vec-ensure-cap! vec-reserve! vec-push! vec-pop!
    vec-swap-remove! vec-retain! vec-replace! vec-set! vec-swap! vec-clear! vec-truncate!
    vec-with-ref vec-with-mut vec-with-slice vec-with-mut-slice vec-slice vec-mut-slice vec-at
    vec-at-mut vec-get vec-get-mut vec-clone vec-eq? vec-hash vec-repeat-u8 vec-append-slice-u8! vec-append-slice-u8-nul!
    vec-append-repeat-u8! CtrlBuckets ctrl-buckets-new ctrl-buckets-with-cap ctrl-buckets-cap
    ctrl-buckets-ctrl ctrl-buckets-prefetch ctrl-buckets-val-at ctrl-buckets-val-at-mut
    ctrl-buckets-val-get ctrl-buckets-val-get-mut
    ctrl-buckets-with-key ctrl-buckets-with-kv ctrl-buckets-with-kv-mut ctrl-buckets-insert!
    ctrl-buckets-replace! ctrl-buckets-remove! ctrl-buckets-move-to! ctrl-buckets-drain
    ctrl-buckets-clear!))
