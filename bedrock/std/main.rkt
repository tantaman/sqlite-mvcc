#lang bedrock/package

(package bedrock/std
  (description "Bedrock standard library: Vec, HashMap, Option, Result, Bytes, Str, CString, Sync, OnceBox, Fiber, Sys, Os")
  (deps)
  (cone-excludes sqlite/common sqlite/s3 sqlite/json sqlite/format sqlite/grammar sqlite/storage sqlite/search sqlite/ext sqlite/runtime sqlite/sql-core sqlite/sql-rows sqlite/sql-search sqlite/sql-plan sqlite/sql-exec sqlite/sql-write sqlite/sql-branch sqlite/sql-repl sqlite/rt sqlite/ext-abi sqlite daemon)
  (unsafe (allow "vec.rkt" "cstring.rkt" "fiber.rkt" "once.rkt" "optional-box.rkt" "sync.rkt" "os.rkt"))
  (exports
    (from "option.rkt"
      Option None Some option-is-some? option-is-none? option-unwrap-or option-unwrap-or-else
      option-map option-and-then option-with-ref option-with-mut option-as-ref option-as-mut)
    (from "result.rkt"
      Result Ok Err result-is-ok? result-is-err? result-unwrap-or result-unwrap-or-else
      result-map result-map-err result-and-then))
  (entry "bytes.rkt"
    (opaque ByteBuf) bytebuf-new bytebuf-with-cap bytebuf-len bytebuf-cap bytebuf-is-empty?
    bytebuf-reserve! bytebuf-push! bytebuf-push-u16-le! bytebuf-push-u32-le!
    bytebuf-push-u64-le! bytebuf-append-slice! bytebuf-clear! bytebuf-slice bytebuf-mut-slice
    bytes-eq? bytes-cmp bytes-starts-with? bytes-find-byte)
  (entry "bytes-sugar.rkt"
    bytes-lit bytes-append-lit! bytebuf-append-lit! bytes-eq-lit? bytes-eq-ci-lit? bytes-match
    bytes-match-ci slice-eq-lit? slice-eq-ci-lit? slice-match slice-match-ci)
  (entry "cstring.rkt"
    CString cstring-null cstring-null? cstring-copy cstring-clone cstring-len cstring-view)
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
    option-map option-and-then option-with-ref option-with-mut option-as-ref option-as-mut)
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
    result-map result-map-err result-and-then)
  (entry "str.rkt"
    Utf8Error Utf8Step ParseIntError (opaque StrBuf)
    UTF8_ERR_UNEXPECTED_CONT UTF8_ERR_TRUNCATED UTF8_ERR_OVERLONG UTF8_ERR_SURROGATE
    UTF8_ERR_OUT_OF_RANGE UTF8_ERR_INVALID_LEAD
    PARSE_INT_EMPTY PARSE_INT_INVALID_DIGIT PARSE_INT_OVERFLOW
    strbuf-new strbuf-with-cap strbuf-from-utf8 strbuf-push-char! strbuf-push-str!
    strbuf-push-i64! strbuf-push-u64! strbuf-len strbuf-char-count strbuf-slice
    strbuf-clear! strbuf-into-bytes
    str-utf8-valid? str-utf8-validate str-decode-char str-encode-char! str-char-count
    str-is-char-boundary? str-eq? str-eq-ascii-ci? str-cmp str-starts-with? str-ends-with?
    str-find str-contains? str-trim-view str-parse-i64 str-parse-u64
    str-ascii-lower! str-ascii-upper!)
  (entry "os.rkt"
    OsClock OsRandom OsEnv OsFs OsStdio (opaque OsThread) OsNet
    OsError os-error-code
    OS_O_READ OS_O_WRITE OS_O_CREATE OS_O_TRUNC OS_O_APPEND OS_O_EXCL
    OS_POLL_READ OS_POLL_WRITE OS_POLL_ERR
    os-clock-realtime-s os-clock-monotonic-ns os-sleep-ns os-random-u64
    os-env-get os-env-get-raw os-stdout-write! os-stderr-write! os-stdin-read! os-isatty?
    (opaque OsFile) os-file-open os-file-close! os-file-read! os-file-pread os-file-write!
    os-file-pwrite! os-file-fsync! os-file-size os-file-truncate! os-file-fd
    os-read-file os-write-file! os-file-exists? os-mkdir os-unlink os-rename
    os-sys-fs-open os-sys-fs-close os-sys-fs-pread os-sys-fs-pwrite os-sys-fs-fsync
    os-sys-fs-size os-sys-fs-truncate os-sys-fs-write-atomic
    (opaque TcpListener) (opaque TcpStream) (opaque UnixListener) (opaque UnixStream)
    (opaque OsPipe) (opaque OsPoller)
    tcp-listen tcp-local-port tcp-accept tcp-listener-fd
    tcp-connect tcp-read! tcp-write! tcp-write-all! tcp-set-nonblock! tcp-set-nodelay!
    tcp-stream-fd
    unix-listen unix-accept unix-connect unix-read! unix-write!
    os-pipe os-pipe-read! os-pipe-write! os-pipe-read-fd os-pipe-write-fd
    os-poller-new os-poller-add! os-poller-del! os-poller-wait!
    (opaque OsScope)
    os-cpu-count os-thread-spawn os-thread-join os-thread-scope os-scope-spawn!
    with-os-clock with-os-random with-os-env with-os-fs with-os)
  (entry "sync.rkt"
    (opaque Mutex) MutexLockToken (opaque ReentrantMutex) (opaque RwLock) (opaque Condvar)
    mutex-new mutex-lock-view mutex-lock-cond-view mutex-with-lock mutex-with-lock-cond
    mutex-try-with-lock rmutex-new rmutex-lock-view rmutex-with-lock rmutex-try-with-lock
    rmutex-lock-mut-view rmutex-with-mut rmutex-try-with-mut rwlock-new rwlock-read-view
    rwlock-write-view rwlock-with-read rwlock-with-write rwlock-try-with-read
    rwlock-try-with-write condvar-new condvar-wait! condvar-timedwait-ns! condvar-signal!
    condvar-broadcast!)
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
    VecOpt VecNone VecSome vec-new vec-try-with-cap vec-try-zeroed-u8 vec-try-zeroed-i64
    vec-with-cap vec-len vec-cap vec-is-empty vec-ensure-cap! vec-reserve! vec-push! vec-pop!
    vec-swap-remove! vec-retain! vec-replace! vec-set! vec-swap! vec-clear! vec-truncate!
    vec-with-ref vec-with-mut vec-with-slice vec-with-mut-slice vec-slice vec-mut-slice vec-at
    vec-at-mut vec-get vec-get-mut vec-repeat-u8 vec-append-slice-u8! vec-append-slice-u8-nul!
    vec-append-repeat-u8! CtrlBuckets ctrl-buckets-new ctrl-buckets-with-cap ctrl-buckets-cap
    ctrl-buckets-ctrl ctrl-buckets-prefetch ctrl-buckets-val-at ctrl-buckets-val-at-mut
    ctrl-buckets-val-get ctrl-buckets-val-get-mut
    ctrl-buckets-with-key ctrl-buckets-with-kv ctrl-buckets-with-kv-mut ctrl-buckets-insert!
    ctrl-buckets-replace! ctrl-buckets-remove! ctrl-buckets-move-to! ctrl-buckets-drain
    ctrl-buckets-clear!))
