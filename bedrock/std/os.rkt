#lang bedrock

;; Opt-in, Effect-Gated Operating System Library (`bedrock/std/os`).
;;
;; Zero Racket (`was_expanded == #f`) — uses native `define-syntax-rule` macros.
;; Every OS capability is gated by an un-swallowable `#:taint` capability effect:
;;   - `OsClock`, `OsRandom`, `OsEnv`, `OsFs`, `OsStdio`, `OsThread`, `OsNet`
;;
;; Programs that do not require `bedrock/std/os` emit ZERO `bedrock_os_*` C runtime
;; symbols and ZERO extra OS headers. Even within `bedrock/std/os`, each subsystem
;; (clock, fs, stdio, env, thread, net, poll) links its C runtime shims independently!

(require bedrock/unsafe
         bedrock/std/vec
         bedrock/std/option
         bedrock/std/result
         bedrock/std/sys)

(provide
 ;; Capability taint effects
 OsClock
 OsRandom
 OsEnv
 OsFs
 OsStdio
 OsThread
 OsNet
 OsProc

 ;; Error type & constants
 OsError
 os-error-code
 os-error-kind
 os-error-would-block?
 os-error-not-found?
 os-error-permission-denied?
 os-error-too-many-files?
 os-error-message!
 OS_ERR_OTHER
 OS_ERR_NOT_FOUND
 OS_ERR_PERMISSION_DENIED
 OS_ERR_WOULD_BLOCK
 OS_ERR_TOO_MANY_FILES
 OS_ERR_INVALID_INPUT
 OS_ERR_INTERRUPTED
 OS_ERR_ALREADY_EXISTS
 OS_ERR_BROKEN_PIPE
 OS_O_READ
 OS_O_WRITE
 OS_O_CREATE
 OS_O_TRUNC
 OS_O_APPEND
 OS_O_EXCL
 OS_O_NONBLOCK
 OS_FILE_UNKNOWN
 OS_FILE_REG
 OS_FILE_DIR
 OS_FILE_OTHER
 OS_POLL_READ
 OS_POLL_WRITE
 OS_POLL_ERR

 ;; Clock, random, sleep, time, args, env, stdio
 os-clock-realtime-s
 os-clock-monotonic-ns
 os-sleep-ns
 os-random-u64
 OsDateTime
 os-time-utc
 os-time-local
 OsArgs
 os-args-from-c
 os-args-count
 os-arg-view
 os-env-get
 os-env-get-raw
 os-stdout-write!
 os-stderr-write!
 os-stdin-read!
 os-isatty?

 ;; Files & directories (RAII OsFile, OsDir, OsStat)
 OsStat
 OsFile
 OsDir
 os-stat
 os-lstat
 os-file-open
 os-file-close!
 os-file-read!
 os-file-pread
 os-file-write!
 os-file-pwrite!
 os-file-fsync!
 os-file-size
 os-file-stat
 os-file-truncate!
 os-file-fd
 os-read-file
 os-write-file!
 os-file-exists?
 os-mkdir
 os-unlink
 os-rename
 os-dir-open
 os-dir-next!
 os-dir-next-typed!

 ;; Raw fs helpers for `with-os-fs`
 os-sys-fs-open
 os-sys-fs-close
 os-sys-fs-pread
 os-sys-fs-pwrite
 os-sys-fs-fsync
 os-sys-fs-size
 os-sys-fs-truncate
 os-sys-fs-write-atomic

 ;; Sockets, pipes & poller (RAII handles)
 TcpListener
 TcpStream
 UnixListener
 UnixStream
 OsPipe
 OsPoller
 tcp-listen
 tcp-local-port
 tcp-accept
 tcp-listener-fd
 tcp-connect
 tcp-read!
 tcp-write!
 tcp-write-all!
 tcp-sendfile!
 os-ignore-sigpipe!
 tcp-set-nonblock!
 tcp-set-nodelay!
 tcp-stream-fd
 unix-listen
 unix-accept
 unix-connect
 unix-read!
 unix-write!
 os-pipe
 os-pipe-read!
 os-pipe-write!
 os-pipe-read-fd
 os-pipe-write-fd
 os-poller-new
 os-poller-add!
 os-poller-del!
 os-poller-wait!

 ;; Threads & scoped threads (RAII OsThread<R>, linear ScopedTask<R> & non-Send OsScope; OsThread provided above)
 OsScope
 ScopedTask
 os-cpu-count
 os-thread-spawn
 os-thread-join
 os-thread-scope
 os-scope-spawn!
 os-scope-fork!
 os-task-join
 os-task-detach!

 ;; Native bridge macros from `bedrock/std/sys` effects to OS capabilities
 with-os-clock
 with-os-random
 with-os-env
 with-os-fs
 with-os

 ;; Subprocesses (`OsProc` capability, RAII `OsChild`)
 OS_STDIO_INHERIT
 OS_STDIO_PIPE
 OS_STDIO_NULL
 OsExitStatus
 os-exit-status-clone
 os-exit-status-eq?
 os-exit-status-hash
 os-exit-success?
 os-exit-code
 os-exit-signal
 OsCmd
 os-cmd-new
 os-cmd-arg!
 os-cmd-cwd!
 os-cmd-stdin!
 os-cmd-stdout!
 os-cmd-stderr!
 os-cmd-lit
 os-cmd-arg-lit!
 OsChild
 os-spawn
 os-child-pid
 os-child-write-stdin!
 os-child-close-stdin!
 os-child-read-stdout!
 os-child-read-stderr!
 os-child-wait!
 os-child-try-wait!
 os-child-kill!
 OsOutput
 os-cmd-status
 os-cmd-output)

;; ============================================================================
;; 1. Un-swallowable `#:taint` Capability Effects
;; ============================================================================

(define-effect OsClock  #:taint)
(define-effect OsRandom #:taint)
(define-effect OsEnv    #:taint)
(define-effect OsFs     #:taint)
(define-effect OsStdio  #:taint)
(define-effect OsThread #:taint)
(define-effect OsNet    #:taint)
(define-effect OsProc   #:taint)

;; ============================================================================
;; 2. Error Representation & Portable Flag Constants
;; ============================================================================

(define-struct OsError #:layout c
  [code : i32])

(define-fn (os-error-code [e : (Ref OsError)]) -> i32
  (field e code))

(define-fn (os-err-from-neg32 [rc : i32]) -> OsError
  (if (< rc 0) (OsError (- 0 rc)) (OsError rc)))

(define-fn (os-err-from-neg64 [rc : i64]) -> OsError
  (if (< rc 0) (OsError (trunc i32 (- 0 rc))) (OsError (trunc i32 rc))))

(define-const OS_ERR_OTHER             : i32 0)
(define-const OS_ERR_NOT_FOUND         : i32 1)
(define-const OS_ERR_PERMISSION_DENIED : i32 2)
(define-const OS_ERR_WOULD_BLOCK       : i32 3)
(define-const OS_ERR_TOO_MANY_FILES    : i32 4)
(define-const OS_ERR_INVALID_INPUT     : i32 5)
(define-const OS_ERR_INTERRUPTED       : i32 6)
(define-const OS_ERR_ALREADY_EXISTS    : i32 7)
(define-const OS_ERR_BROKEN_PIPE       : i32 8)

(define-const OS_O_READ     : u32 1)
(define-const OS_O_WRITE    : u32 2)
(define-const OS_O_CREATE   : u32 4)
(define-const OS_O_TRUNC    : u32 8)
(define-const OS_O_APPEND   : u32 16)
(define-const OS_O_EXCL     : u32 32)
(define-const OS_O_NONBLOCK : u32 64)

(define-const OS_FILE_UNKNOWN : i32 -1)
(define-const OS_FILE_REG     : i32 0)
(define-const OS_FILE_DIR     : i32 1)
(define-const OS_FILE_OTHER   : i32 2)

(define-const OS_POLL_READ  : u32 1)
(define-const OS_POLL_WRITE : u32 2)
(define-const OS_POLL_ERR   : u32 4)

(define-const OS_STDIO_INHERIT : i32 0)
(define-const OS_STDIO_PIPE    : i32 1)
(define-const OS_STDIO_NULL    : i32 2)

;; ============================================================================
;; 3. Granular C Runtime Imports (Independently Linked Only When Referenced!)
;; ============================================================================

;; Error classification & formatting (pure mappings from platform errno)
(import-c (bedrock_os_error_kind [code : i32]) -> i32)
(import-c (bedrock_os_strerror [code : i32] [out : (Ptr u8)] [cap : u64]) -> u64)

;; Clock, random & calendar time conversion
(import-c (bedrock_os_clock_realtime_s) -> i64 #:effects (OsClock))
(import-c (bedrock_os_clock_monotonic_ns) -> u64 #:effects (OsClock))
(import-c (bedrock_os_sleep_ns [ns : u64]) -> i32 #:effects (OsClock))
(import-c (bedrock_os_random_u64) -> u64 #:effects (OsRandom))
(import-c (bedrock_os_time_split [epoch-s : i64] [utc : i32] [out7 : (Ptr i32)]) -> i32)

;; Filesystem (close is used by RAII #:drop; acquisition/IO ops carry OsFs)
(import-c (bedrock_os_open [path : (Ptr u8)] [plen : u64] [flags : u32] [mode : u32]) -> i32 #:effects (OsFs))
(import-c (bedrock_os_close [fd : i32]) -> i32)
(import-c (bedrock_os_read [fd : i32] [buf : (Ptr u8)] [n : u64]) -> i64 #:effects (OsFs))
(import-c (bedrock_os_pread [fd : i32] [buf : (Ptr u8)] [n : u64] [off : u64]) -> i64 #:effects (OsFs))
(import-c (bedrock_os_write [fd : i32] [buf : (Ptr u8)] [n : u64]) -> i64 #:effects (OsFs))
(import-c (bedrock_os_pwrite [fd : i32] [buf : (Ptr u8)] [n : u64] [off : u64]) -> i64 #:effects (OsFs))
(import-c (bedrock_os_fsync [fd : i32]) -> i32 #:effects (OsFs))
(import-c (bedrock_os_fsize [fd : i32]) -> i64 #:effects (OsFs))
(import-c (bedrock_os_ftruncate [fd : i32] [size : u64]) -> i32 #:effects (OsFs))
(import-c (bedrock_os_stat [path : (Ptr u8)] [plen : u64] [follow : i32] [out-size : (Ptr i64)] [out-mtime : (Ptr i64)]) -> i32 #:effects (OsFs))
(import-c (bedrock_os_fstat [fd : i32] [out-size : (Ptr i64)] [out-mtime : (Ptr i64)]) -> i32 #:effects (OsFs))
(import-c (bedrock_os_exists [path : (Ptr u8)] [plen : u64]) -> i32 #:effects (OsFs))
(import-c (bedrock_os_mkdir [path : (Ptr u8)] [plen : u64] [mode : u32]) -> i32 #:effects (OsFs))
(import-c (bedrock_os_unlink [path : (Ptr u8)] [plen : u64]) -> i32 #:effects (OsFs))
(import-c (bedrock_os_rename [oldp : (Ptr u8)] [olen : u64] [newp : (Ptr u8)] [nlen : u64]) -> i32 #:effects (OsFs))
(import-c (bedrock_os_dir_open [path : (Ptr u8)] [plen : u64] [out-err : (Ptr i32)]) -> (Ptr u8) #:effects (OsFs))
(import-c (bedrock_os_dir_next [dir : (Ptr u8)] [out : (Ptr u8)] [cap : u64]) -> i64 #:effects (OsFs))
(import-c (bedrock_os_dir_next_typed [dir : (Ptr u8)] [out : (Ptr u8)] [cap : u64] [out-kind : (Ptr i32)]) -> i64 #:effects (OsFs))
(import-c (bedrock_os_dir_close [dir : (Ptr u8)]) -> Unit)

;; Stdio & Env
(import-c (bedrock_os_stdout_write [buf : (Ptr u8)] [n : u64]) -> i64 #:effects (OsStdio))
(import-c (bedrock_os_stderr_write [buf : (Ptr u8)] [n : u64]) -> i64 #:effects (OsStdio))
(import-c (bedrock_os_stdin_read [buf : (Ptr u8)] [n : u64]) -> i64 #:effects (OsStdio))
(import-c (bedrock_os_isatty [fd : i32]) -> i32 #:effects (OsStdio))
(import-c (bedrock_os_getenv [key : (Ptr u8)] [klen : u64] [out : (Ptr u8)] [cap : u64]) -> i64 #:effects (OsEnv))

;; Threads (join is used by RAII #:drop; spawn & cpu_count carry OsThread)
(import-c (bedrock_os_thread_spawn [entry : (CFn ((Ptr u8)) -> Unit)] [arg : (Ptr u8)]) -> i64 #:effects (OsThread))
(import-c (bedrock_os_thread_join [handle : i64]) -> i32)
(import-c (bedrock_os_cpu_count) -> u64 #:effects (OsThread))

;; Sockets, pipes & poller (close ops used by RAII #:drop; creation/IO carry OsNet)
(import-c (bedrock_os_tcp_listen [host : (Ptr u8)] [hlen : u64] [port : u16] [backlog : i32]) -> i32 #:effects (OsNet))
(import-c (bedrock_os_tcp_local_port [fd : i32]) -> i32 #:effects (OsNet))
(import-c (bedrock_os_tcp_accept [fd : i32]) -> i32 #:effects (OsNet))
(import-c (bedrock_os_tcp_connect [host : (Ptr u8)] [hlen : u64] [port : u16]) -> i32 #:effects (OsNet))
(import-c (bedrock_os_unix_listen [path : (Ptr u8)] [plen : u64] [backlog : i32]) -> i32 #:effects (OsNet))
(import-c (bedrock_os_unix_connect [path : (Ptr u8)] [plen : u64]) -> i32 #:effects (OsNet))
(import-c (bedrock_os_sock_read [fd : i32] [buf : (Ptr u8)] [n : u64]) -> i64 #:effects (OsNet))
(import-c (bedrock_os_sock_write [fd : i32] [buf : (Ptr u8)] [n : u64]) -> i64 #:effects (OsNet))
(import-c (bedrock_os_sock_close [fd : i32]) -> i32)
(import-c (bedrock_os_sock_set_nonblock [fd : i32] [nb : i32]) -> i32 #:effects (OsNet))
(import-c (bedrock_os_sock_set_nodelay [fd : i32] [nd : i32]) -> i32 #:effects (OsNet))
(import-c (bedrock_os_sendfile [sock-fd : i32] [file-fd : i32] [off : i64] [n : u64]) -> i64 #:effects (OsNet OsFs))
(import-c (bedrock_os_ignore_sigpipe) -> Unit #:effects (OsNet))
(import-c (bedrock_os_pipe [out-fds : (Ptr i32)]) -> i32 #:effects (OsNet))

(import-c (bedrock_os_poller_new) -> i32 #:effects (OsNet))
(import-c (bedrock_os_poller_close [pfd : i32]) -> i32)
(import-c (bedrock_os_poller_add [pfd : i32] [fd : i32] [interests : u32] [token : u64]) -> i32 #:effects (OsNet))
(import-c (bedrock_os_poller_del [pfd : i32] [fd : i32]) -> i32 #:effects (OsNet))
(import-c (bedrock_os_poller_wait [pfd : i32] [out-tokens : (Ptr u64)] [out-events : (Ptr u32)] [max-events : u32] [timeout-ms : i32]) -> i32 #:effects (OsNet))

;; Subprocesses (wait & close used by RAII #:drop; spawn/try_wait/kill/io carry OsProc)
(import-c (bedrock_os_proc_spawn [prog : (Ptr u8)] [prog-len : u64]
                                 [args-packed : (Ptr u8)] [args-len : u64] [argc : u64]
                                 [cwd : (Ptr u8)] [cwd-len : u64]
                                 [stdin-mode : i32] [stdout-mode : i32] [stderr-mode : i32]
                                 [out-pid : (Ptr i64)] [out-fds : (Ptr i32)]) -> i32 #:effects (OsProc))
(import-c (bedrock_os_proc_wait [pid : i64] [out-code : (Ptr i32)] [out-sig : (Ptr i32)]) -> i32)
(import-c (bedrock_os_proc_try_wait [pid : i64] [out-done : (Ptr i32)] [out-code : (Ptr i32)] [out-sig : (Ptr i32)]) -> i32 #:effects (OsProc))
(import-c (bedrock_os_proc_kill [pid : i64] [sig : i32]) -> i32 #:effects (OsProc))
(import-c (bedrock_os_proc_read [fd : i32] [buf : (Ptr u8)] [n : u64]) -> i64 #:effects (OsProc))
(import-c (bedrock_os_proc_write [fd : i32] [buf : (Ptr u8)] [n : u64]) -> i64 #:effects (OsProc))
(import-c (bedrock_os_proc_close [fd : i32]) -> i32)
(import-c (bedrock_os_proc_poll2 [fd0 : i32] [fd1 : i32] [timeout-ms : i32]) -> i32 #:effects (OsProc))

;; ============================================================================
;; 4. Clock, Random, Sleep, Env & Stdio Wrappers
;; ============================================================================

(define-fn (os-clock-realtime-s) -> i64
  #:effects (OsClock)
  (bedrock_os_clock_realtime_s))

(define-fn (os-clock-monotonic-ns) -> u64
  #:effects (OsClock)
  (bedrock_os_clock_monotonic_ns))

(define-fn (os-sleep-ns [ns : u64]) -> (Result Unit OsError)
  #:effects (OsClock)
  (let ([rc (bedrock_os_sleep_ns ns)])
    (if (< rc 0) (Err (os-err-from-neg32 rc)) (Ok (void)))))

(define-fn (os-random-u64) -> u64
  #:effects (OsRandom)
  (bedrock_os_random_u64))

;; Portable error classification & formatting
(define-fn (os-error-kind [e : (Ref OsError)]) -> i32
  (bedrock_os_error_kind (field e code)))

(define-fn (os-error-would-block? [e : (Ref OsError)]) -> bool
  (= (bedrock_os_error_kind (field e code)) OS_ERR_WOULD_BLOCK))

(define-fn (os-error-not-found? [e : (Ref OsError)]) -> bool
  (= (bedrock_os_error_kind (field e code)) OS_ERR_NOT_FOUND))

(define-fn (os-error-permission-denied? [e : (Ref OsError)]) -> bool
  (= (bedrock_os_error_kind (field e code)) OS_ERR_PERMISSION_DENIED))

(define-fn (os-error-too-many-files? [e : (Ref OsError)]) -> bool
  (= (bedrock_os_error_kind (field e code)) OS_ERR_TOO_MANY_FILES))

(define-fn (os-error-message! [code : i32] [out : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  #:ensures (<= result cap)
  (unsafe
    (let ([n (bedrock_os_strerror code (slice-as-ptr out) cap)])
      (if (<= n cap) n cap))))

;; Broken-down calendar time (month 1..12, day 1..31, hour 0..23, minute 0..59, second 0..60, weekday 0..6 Sun..Sat)
(define-struct OsDateTime #:layout c
  [year    : i32]
  [month   : u8]
  [day     : u8]
  [hour    : u8]
  [minute  : u8]
  [second  : u8]
  [weekday : u8])

(define-fn (os-time-split [epoch-s : i64] [utc : i32]) -> (Option OsDateTime)
  (var ([parts : (Array i32 7) (array-repeat (trunc i32 0) 7)])
    (let ([ok (let-view #:mut ([sl (array-slice parts)])
                (unsafe (bedrock_os_time_split epoch-s utc (slice-as-ptr sl))))])
      (if (!= ok 0)
          (Some (OsDateTime (array-ref parts 0)
                            (trunc u8 (array-ref parts 1))
                            (trunc u8 (array-ref parts 2))
                            (trunc u8 (array-ref parts 3))
                            (trunc u8 (array-ref parts 4))
                            (trunc u8 (array-ref parts 5))
                            (trunc u8 (array-ref parts 6))))
          (None)))))

(define-fn (os-time-utc [epoch-s : i64]) -> (Option OsDateTime)
  (os-time-split epoch-s 1))

(define-fn (os-time-local [epoch-s : i64]) -> (Option OsDateTime)
  (os-time-split epoch-s 0))

;; Safe command-line argument wrapper over C (argc, argv)
(define-struct OsArgs #:layout c
  [count : u64]
  [argv  : (Ptr (Ptr u8))])

(define-fn (os-args-from-c [argc : i32] [argv : (Ptr (Ptr u8))]) -> OsArgs
  (OsArgs (if (< argc 0) 0 (zext u64 argc)) argv))

(define-fn (os-args-count [a : (Ref OsArgs)]) -> u64
  (field a count))

(define-view (os-arg-view [a : (Ref OsArgs)] [i : u64]) -> ([s : (Ref (Slice u8 n))] [n : u64])
  (unsafe
    (let* ([p (if (< i (field a count)) (ptr-read (ptr-add (field a argv) i)) (null-ptr u8))]
           [n (if (ptr-null? p)
                  0
                  (loop ([k : u64 0]) (if (= (ptr-read (ptr-add p k)) 0) k (recur (+ k 1)))))]
           [s (slice-from-raw-parts p n)])
      (yield s n))))

(define-fn (os-env-get-raw [key : (Ref (Slice u8 klen))] [klen : u64]
                           [out : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  #:effects (OsEnv)
  (unsafe
    (bedrock_os_getenv (slice-as-ptr key) klen (slice-as-ptr out) cap)))

(define-fn (os-env-get [key : (Ref (Slice u8 klen))] [klen : u64]) -> (Option (Vec u8))
  #:effects (OsEnv)
  (unsafe
    (let ([probe (bedrock_os_getenv (slice-as-ptr key) klen (null-ptr u8) 0)])
      (cond
        [(= probe -1) (None)]
        [(= probe 0) (Some (vec-new #:types (u8)))]
        [(< probe -1)
         (let* ([need : u64 (zext u64 (- (- 0 probe) 1))]
                [buf : (Vec u8) (vec-repeat-u8 need 0)])
           (let ([got
                  (let-view ([(sl slen) (vec-mut-slice buf)])
                    (bedrock_os_getenv (slice-as-ptr key) klen (slice-as-ptr sl) slen))])
             (if (>= got 0)
                 (begin
                   (vec-truncate! buf (zext u64 got))
                   (Some buf))
                 (None))))]
        [else (None)]))))

(define-fn (os-stdout-write! [buf : (Ref (Slice u8 n))] [n : u64]) -> (Result u64 OsError)
  #:effects (OsStdio)
  (unsafe
    (let ([rc (bedrock_os_stdout_write (slice-as-ptr buf) n)])
      (if (< rc 0) (Err (os-err-from-neg64 rc)) (Ok (zext u64 rc))))))

(define-fn (os-stderr-write! [buf : (Ref (Slice u8 n))] [n : u64]) -> (Result u64 OsError)
  #:effects (OsStdio)
  (unsafe
    (let ([rc (bedrock_os_stderr_write (slice-as-ptr buf) n)])
      (if (< rc 0) (Err (os-err-from-neg64 rc)) (Ok (zext u64 rc))))))

(define-fn (os-stdin-read! [buf : (Mut (Slice u8 n))] [n : u64]) -> (Result u64 OsError)
  #:effects (OsStdio)
  (unsafe
    (let ([rc (bedrock_os_stdin_read (slice-as-ptr buf) n)])
      (if (< rc 0) (Err (os-err-from-neg64 rc)) (Ok (zext u64 rc))))))

(define-fn (os-isatty? [fd : i32]) -> bool
  #:effects (OsStdio)
  (!= (bedrock_os_isatty fd) 0))

;; ============================================================================
;; 5. Files & Directories (`OsStat`, `OsFile`, `OsDir` RAII Handles)
;; ============================================================================

(define-struct OsStat #:layout c
  [kind  : i32]
  [size  : i64]
  [mtime : i64])

(define-fn (os-stat-impl [path : (Ref (Slice u8 plen))] [plen : u64] [follow : i32]) -> (Result OsStat OsError)
  #:effects (OsFs)
  (var ([size : i64 0] [mtime : i64 0])
    (let ([rc (unsafe (bedrock_os_stat (slice-as-ptr path) plen follow (mut-as-ptr size) (mut-as-ptr mtime)))])
      (if (< rc 0)
          (Err (os-err-from-neg32 rc))
          (Ok (OsStat rc size mtime))))))

(define-fn (os-stat [path : (Ref (Slice u8 plen))] [plen : u64]) -> (Result OsStat OsError)
  #:effects (OsFs)
  (os-stat-impl path plen 1))

(define-fn (os-lstat [path : (Ref (Slice u8 plen))] [plen : u64]) -> (Result OsStat OsError)
  #:effects (OsFs)
  (os-stat-impl path plen 0))

(define-struct OsFile #:layout c #:drop os-file-drop #:send
  [fd : i32])

(define-fn (os-file-drop [f : (Mut OsFile)]) -> Unit
  (let ([fd (field f fd)])
    (when (>= fd 0)
      (set-field! f fd -1)
      (let ([_rc (bedrock_os_close fd)])
        (void)))))

(define-fn (os-file-fd [f : (Ref OsFile)]) -> i32
  (field f fd))

(define-fn (os-file-open [path : (Ref (Slice u8 plen))] [plen : u64]
                         [flags : u32] [mode : u32]) -> (Result OsFile OsError)
  #:effects (OsFs)
  (unsafe
    (let ([fd (bedrock_os_open (slice-as-ptr path) plen flags mode)])
      (if (< fd 0)
          (Err (os-err-from-neg32 fd))
          (Ok (OsFile fd))))))

(define-fn (os-file-close! [f : OsFile]) -> (Result Unit OsError)
  #:effects (OsFs)
  (let* ([owned f]
         [fd (field owned fd)])
    (set-field! owned fd -1)
    (if (< fd 0)
        (Ok (void))
        (let ([rc (bedrock_os_close fd)])
          (if (< rc 0) (Err (os-err-from-neg32 rc)) (Ok (void)))))))

(define-fn (os-file-read! [f : (Mut OsFile)]
                          [buf : (Mut (Slice u8 n))] [n : u64]) -> (Result u64 OsError)
  #:effects (OsFs)
  (unsafe
    (let ([rc (bedrock_os_read (field f fd) (slice-as-ptr buf) n)])
      (if (< rc 0) (Err (os-err-from-neg64 rc)) (Ok (zext u64 rc))))))

(define-fn (os-file-pread [f : (Ref OsFile)]
                          [buf : (Mut (Slice u8 n))] [n : u64]
                          [off : u64]) -> (Result u64 OsError)
  #:effects (OsFs)
  (unsafe
    (let ([rc (bedrock_os_pread (field f fd) (slice-as-ptr buf) n off)])
      (if (< rc 0) (Err (os-err-from-neg64 rc)) (Ok (zext u64 rc))))))

(define-fn (os-file-write! [f : (Mut OsFile)]
                           [buf : (Ref (Slice u8 n))] [n : u64]) -> (Result u64 OsError)
  #:effects (OsFs)
  (unsafe
    (let ([rc (bedrock_os_write (field f fd) (slice-as-ptr buf) n)])
      (if (< rc 0) (Err (os-err-from-neg64 rc)) (Ok (zext u64 rc))))))

(define-fn (os-file-pwrite! [f : (Mut OsFile)]
                            [buf : (Ref (Slice u8 n))] [n : u64]
                            [off : u64]) -> (Result u64 OsError)
  #:effects (OsFs)
  (unsafe
    (let ([rc (bedrock_os_pwrite (field f fd) (slice-as-ptr buf) n off)])
      (if (< rc 0) (Err (os-err-from-neg64 rc)) (Ok (zext u64 rc))))))

(define-fn (os-file-fsync! [f : (Ref OsFile)]) -> (Result Unit OsError)
  #:effects (OsFs)
  (let ([rc (bedrock_os_fsync (field f fd))])
    (if (< rc 0) (Err (os-err-from-neg32 rc)) (Ok (void)))))

(define-fn (os-file-size [f : (Ref OsFile)]) -> (Result u64 OsError)
  #:effects (OsFs)
  (let ([rc (bedrock_os_fsize (field f fd))])
    (if (< rc 0) (Err (os-err-from-neg64 rc)) (Ok (zext u64 rc)))))

(define-fn (os-file-stat [f : (Ref OsFile)]) -> (Result OsStat OsError)
  #:effects (OsFs)
  (var ([size : i64 0] [mtime : i64 0])
    (let ([rc (unsafe (bedrock_os_fstat (field f fd) (mut-as-ptr size) (mut-as-ptr mtime)))])
      (if (< rc 0)
          (Err (os-err-from-neg32 rc))
          (Ok (OsStat rc size mtime))))))

(define-fn (os-file-truncate! [f : (Mut OsFile)] [size : u64]) -> (Result Unit OsError)
  #:effects (OsFs)
  (let ([rc (bedrock_os_ftruncate (field f fd) size)])
    (if (< rc 0) (Err (os-err-from-neg32 rc)) (Ok (void)))))

(define-fn (os-read-file [path : (Ref (Slice u8 plen))] [plen : u64]) -> (Result (Vec u8) OsError)
  #:effects (OsFs)
  (match (os-file-open path plen OS_O_READ 0)
    [(Err e) (Err e)]
    [(Ok f)
     (let ([out : (Vec u8) (vec-new)])
       (let ([status
              (var ([chunk : (Array u8 4096) (array-repeat (trunc u8 0) 4096)])
                (loop ()
                  (let ([nread
                         (let-view #:mut ([sl (array-slice chunk)])
                           (unsafe
                             (bedrock_os_read (field f fd) (slice-as-ptr sl) 4096)))])
                    (cond
                      [(< nread 0) nread]
                      [(= nread 0) 0]
                      [else
                       (let ([got (zext u64 nread)])
                         (when (<= got 4096)
                           (let-view ([sl (array-slice chunk)])
                             (let-view ([sub (sub-slice sl 0 got)])
                               (vec-append-slice-u8! out sub got))))
                         (recur))]))))])
         (if (< status 0)
             (Err (os-err-from-neg64 status))
             (Ok out))))]))

(define-fn (os-write-file! [path : (Ref (Slice u8 plen))] [plen : u64]
                           [data : (Ref (Slice u8 dlen))] [dlen : u64]) -> (Result Unit OsError)
  #:effects (OsFs)
  (let ([flags (bitor (bitor OS_O_WRITE OS_O_CREATE) OS_O_TRUNC)])
    (match (os-file-open path plen flags 420)
      [(Err e) (Err e)]
      [(Ok f)
       (loop ([off : u64 0]) #:invariant (<= off dlen)
         (if (= off dlen)
             (Ok (void))
             (let ([rem-len (- dlen off)])
               (let ([w
                      (let-view ([sub (sub-slice data off rem-len)])
                        (unsafe
                          (bedrock_os_write (field f fd) (slice-as-ptr sub) rem-len)))])
                 (cond
                   [(< w 0) (Err (os-err-from-neg64 w))]
                   [(= w 0) (Err (OsError 5))]
                   [else
                    (let ([step (zext u64 w)])
                      (if (<= step rem-len)
                          (recur (+! off step))
                          (Ok (void))))])))))])))

(define-fn (os-file-exists? [path : (Ref (Slice u8 plen))] [plen : u64]) -> bool
  #:effects (OsFs)
  (unsafe
    (= (bedrock_os_exists (slice-as-ptr path) plen) 1)))

(define-fn (os-mkdir [path : (Ref (Slice u8 plen))] [plen : u64] [mode : u32]) -> (Result Unit OsError)
  #:effects (OsFs)
  (unsafe
    (let ([rc (bedrock_os_mkdir (slice-as-ptr path) plen mode)])
      (if (< rc 0) (Err (os-err-from-neg32 rc)) (Ok (void))))))

(define-fn (os-unlink [path : (Ref (Slice u8 plen))] [plen : u64]) -> (Result Unit OsError)
  #:effects (OsFs)
  (unsafe
    (let ([rc (bedrock_os_unlink (slice-as-ptr path) plen)])
      (if (< rc 0) (Err (os-err-from-neg32 rc)) (Ok (void))))))

(define-fn (os-rename [oldp : (Ref (Slice u8 olen))] [olen : u64]
                      [newp : (Ref (Slice u8 nlen))] [nlen : u64]) -> (Result Unit OsError)
  #:effects (OsFs)
  (unsafe
    (let ([rc (bedrock_os_rename (slice-as-ptr oldp) olen (slice-as-ptr newp) nlen)])
      (if (< rc 0) (Err (os-err-from-neg32 rc)) (Ok (void))))))

;; RAII directory iterator (`OsDir`) skipping "." and "..".
(define-struct OsDir #:layout c #:drop os-dir-drop #:send
  [raw : (Ptr u8)])

(define-fn (os-dir-drop [d : (Mut OsDir)]) -> Unit
  (unsafe
    (let ([p (field d raw)])
      (set-field! d raw (null-ptr u8))
      (unless (ptr-null? p)
        (bedrock_os_dir_close p)))))

(define-fn (os-dir-open [path : (Ref (Slice u8 plen))] [plen : u64]) -> (Result OsDir OsError)
  #:effects (OsFs)
  (var ([err : i32 0])
    (unsafe
      (let ([p (bedrock_os_dir_open (slice-as-ptr path) plen (mut-as-ptr err))])
        (if (ptr-null? p)
            (Err (OsError err))
            (Ok (OsDir p)))))))

(define-fn (os-dir-next! [d : (Mut OsDir)] [out : (Mut (Slice u8 cap))] [cap : u64]) -> (Option u64)
  #:effects (OsFs)
  (unsafe
    (let ([p (field d raw)])
      (if (ptr-null? p)
          (None)
          (let ([rc (bedrock_os_dir_next p (slice-as-ptr out) cap)])
            (if (and (>= rc 0) (<= (sext u64 rc) cap))
                (Some (sext u64 rc))
                (None)))))))

(define-fn (os-dir-next-typed! [d : (Mut OsDir)] [out : (Mut (Slice u8 cap))] [cap : u64]
                               [out-kind : (Mut i32)]) -> (Option u64)
  #:effects (OsFs)
  (mut-set! out-kind OS_FILE_UNKNOWN)
  (unsafe
    (let ([p (field d raw)])
      (if (ptr-null? p)
          (None)
          (let ([rc (bedrock_os_dir_next_typed p (slice-as-ptr out) cap (mut-as-ptr out-kind))])
            (if (and (>= rc 0) (<= (sext u64 rc) cap))
                (Some (sext u64 rc))
                (None)))))))

;; Bridge helpers for `with-os-fs` (matching `bedrock/std/sys` effect signatures)
(define-fn (os-sys-fs-open [path : (Ref (Slice u8 plen))] [plen : u64]) -> i32
  #:effects (OsFs)
  (unsafe
    (bedrock_os_open (slice-as-ptr path) plen 7 420)))

(define-fn (os-sys-fs-close [fd : i32]) -> i32
  #:effects (OsFs)
  (perform OsFs)
  (bedrock_os_close fd))

(define-fn (os-sys-fs-pread [fd : i32] [buf : (Mut (Slice u8 n))] [n : u64] [off : u64]) -> i64
  #:effects (OsFs)
  (unsafe
    (bedrock_os_pread fd (slice-as-ptr buf) n off)))

(define-fn (os-sys-fs-pwrite [fd : i32] [buf : (Ref (Slice u8 n))] [n : u64] [off : u64]) -> i64
  #:effects (OsFs)
  (unsafe
    (bedrock_os_pwrite fd (slice-as-ptr buf) n off)))

(define-fn (os-sys-fs-fsync [fd : i32]) -> i32
  #:effects (OsFs)
  (bedrock_os_fsync fd))

(define-fn (os-sys-fs-size [fd : i32]) -> i64
  #:effects (OsFs)
  (bedrock_os_fsize fd))

(define-fn (os-sys-fs-truncate [fd : i32] [size : u64]) -> i32
  #:effects (OsFs)
  (bedrock_os_ftruncate fd size))

(define-fn (os-sys-fs-write-atomic [path : (Ref (Slice u8 plen))] [plen : u64]
                                   [data : (Ref (Slice u8 dlen))] [dlen : u64]) -> i32
  #:effects (OsFs)
  (if (or (= plen 0) (> plen #xFFFFFFFFFFFFFFFB))
      -22
      (let ([tmp : (Vec u8) (vec-with-cap (+! plen 4))])
        (vec-append-slice-u8! tmp path plen)
        (vec-push! tmp 46)
        (vec-push! tmp 116)
        (vec-push! tmp 109)
        (vec-push! tmp 112)
        (let-view ([(tp tlen) (vec-slice tmp)])
          (let ([flags (bitor (bitor OS_O_WRITE OS_O_CREATE) OS_O_TRUNC)])
            (match (os-file-open tp tlen flags 420)
              [(Err e) (- 0 (field e code))]
              [(Ok f)
               (let* ([wrc
                       (loop ([off : u64 0]) #:invariant (<= off dlen)
                         (if (= off dlen)
                             0
                             (let ([rem-len (- dlen off)])
                               (let ([w (let-view ([sub (sub-slice data off rem-len)])
                                          (unsafe
                                            (bedrock_os_write (field f fd) (slice-as-ptr sub) rem-len)))])
                                 (cond
                                   [(< w 0) (- 0 (field (os-err-from-neg64 w) code))]
                                   [(= w 0) -5]
                                   [else
                                    (let ([step (zext u64 w)])
                                      (if (<= step rem-len)
                                          (recur (+! off step))
                                          0))])))))]
                      [frc (if (< wrc 0) wrc (bedrock_os_fsync (field f fd)))]
                      [crc (match (os-file-close! f)
                             [(Err e) (- 0 (field e code))]
                             [(Ok _u) 0])]
                      [rc (if (< frc 0) frc crc)])
                 (if (< rc 0)
                     (begin
                       (ignore (os-unlink tp tlen))
                       rc)
                     (match (os-rename tp tlen path plen)
                       [(Ok _u) 0]
                       [(Err e)
                        (ignore (os-unlink tp tlen))
                        (- 0 (field e code))])))]))))))

;; ============================================================================
;; 6. TCP / Unix Sockets, Pipes & Poller (`kqueue` / `epoll`)
;; ============================================================================

(define-struct TcpListener #:layout c #:drop tcp-listener-drop #:send
  [fd : i32])

(define-fn (tcp-listener-drop [l : (Mut TcpListener)]) -> Unit
  (let ([fd (field l fd)])
    (when (>= fd 0)
      (set-field! l fd -1)
      (let ([_rc (bedrock_os_sock_close fd)])
        (void)))))

(define-struct TcpStream #:layout c #:drop tcp-stream-drop #:send
  [fd : i32])

(define-fn (tcp-stream-drop [s : (Mut TcpStream)]) -> Unit
  (let ([fd (field s fd)])
    (when (>= fd 0)
      (set-field! s fd -1)
      (let ([_rc (bedrock_os_sock_close fd)])
        (void)))))

(define-fn (tcp-listen [host : (Ref (Slice u8 hlen))] [hlen : u64]
                       [port : u16] [backlog : i32]) -> (Result TcpListener OsError)
  #:effects (OsNet)
  (unsafe
    (let ([fd (bedrock_os_tcp_listen (slice-as-ptr host) hlen port backlog)])
      (if (< fd 0) (Err (os-err-from-neg32 fd)) (Ok (TcpListener fd))))))

(define-fn (tcp-local-port [l : (Ref TcpListener)]) -> (Result u16 OsError)
  #:effects (OsNet)
  (let ([rc (bedrock_os_tcp_local_port (field l fd))])
    (if (< rc 0) (Err (os-err-from-neg32 rc)) (Ok (trunc u16 rc)))))

(define-fn (tcp-accept [l : (Ref TcpListener)]) -> (Result TcpStream OsError)
  #:effects (OsNet)
  (let ([fd (bedrock_os_tcp_accept (field l fd))])
    (if (< fd 0) (Err (os-err-from-neg32 fd)) (Ok (TcpStream fd)))))

(define-fn (tcp-listener-fd [l : (Ref TcpListener)]) -> i32
  (field l fd))

(define-fn (tcp-connect [host : (Ref (Slice u8 hlen))] [hlen : u64]
                        [port : u16]) -> (Result TcpStream OsError)
  #:effects (OsNet)
  (unsafe
    (let ([fd (bedrock_os_tcp_connect (slice-as-ptr host) hlen port)])
      (if (< fd 0) (Err (os-err-from-neg32 fd)) (Ok (TcpStream fd))))))

(define-fn (tcp-read! [s : (Mut TcpStream)]
                      [buf : (Mut (Slice u8 n))] [n : u64]) -> (Result u64 OsError)
  #:effects (OsNet)
  (unsafe
    (let ([rc (bedrock_os_sock_read (field s fd) (slice-as-ptr buf) n)])
      (if (< rc 0) (Err (os-err-from-neg64 rc)) (Ok (zext u64 rc))))))

(define-fn (tcp-write! [s : (Mut TcpStream)]
                       [buf : (Ref (Slice u8 n))] [n : u64]) -> (Result u64 OsError)
  #:effects (OsNet)
  (unsafe
    (let ([rc (bedrock_os_sock_write (field s fd) (slice-as-ptr buf) n)])
      (if (< rc 0) (Err (os-err-from-neg64 rc)) (Ok (zext u64 rc))))))

(define-fn (tcp-write-all! [s : (Mut TcpStream)]
                           [buf : (Ref (Slice u8 n))] [n : u64]) -> (Result Unit OsError)
  #:effects (OsNet)
  (loop ([off : u64 0]) #:invariant (<= off n)
    (if (= off n)
        (Ok (void))
        (let ([rem-len (- n off)])
          (let ([w
                 (let-view ([sub (sub-slice buf off rem-len)])
                   (unsafe
                     (bedrock_os_sock_write (field s fd) (slice-as-ptr sub) rem-len)))])
            (cond
              [(< w 0) (Err (os-err-from-neg64 w))]
              [(= w 0) (Err (OsError 32))]
              [else
               (let ([step (zext u64 w)])
                 (if (<= step rem-len)
                     (recur (+! off step))
                     (Ok (void))))]))))))

(define-fn (tcp-set-nonblock! [s : (Mut TcpStream)] [nonblock? : bool]) -> (Result Unit OsError)
  #:effects (OsNet)
  (let ([rc (bedrock_os_sock_set_nonblock (field s fd) (if nonblock? 1 0))])
    (if (< rc 0) (Err (os-err-from-neg32 rc)) (Ok (void)))))

(define-fn (tcp-sendfile! [s : (Mut TcpStream)] [f : (Ref OsFile)] [off : u64] [n : u64]) -> (Result u64 OsError)
  #:effects (OsNet OsFs)
  (let ([rc (bedrock_os_sendfile (field s fd) (field f fd) (sext i64 off) n)])
    (if (< rc 0) (Err (os-err-from-neg64 rc)) (Ok (zext u64 rc)))))

(define-fn (os-ignore-sigpipe!) -> Unit
  #:effects (OsNet)
  (bedrock_os_ignore_sigpipe))

(define-fn (tcp-set-nodelay! [s : (Mut TcpStream)] [nodelay? : bool]) -> (Result Unit OsError)
  #:effects (OsNet)
  (let ([rc (bedrock_os_sock_set_nodelay (field s fd) (if nodelay? 1 0))])
    (if (< rc 0) (Err (os-err-from-neg32 rc)) (Ok (void)))))

(define-fn (tcp-stream-fd [s : (Ref TcpStream)]) -> i32
  (field s fd))

;; Unix domain sockets
(define-struct UnixListener #:layout c #:drop unix-listener-drop #:send
  [fd : i32])

(define-fn (unix-listener-drop [l : (Mut UnixListener)]) -> Unit
  (let ([fd (field l fd)])
    (when (>= fd 0)
      (set-field! l fd -1)
      (let ([_rc (bedrock_os_sock_close fd)])
        (void)))))

(define-struct UnixStream #:layout c #:drop unix-stream-drop #:send
  [fd : i32])

(define-fn (unix-stream-drop [s : (Mut UnixStream)]) -> Unit
  (let ([fd (field s fd)])
    (when (>= fd 0)
      (set-field! s fd -1)
      (let ([_rc (bedrock_os_sock_close fd)])
        (void)))))

(define-fn (unix-listen [path : (Ref (Slice u8 plen))] [plen : u64]
                        [backlog : i32]) -> (Result UnixListener OsError)
  #:effects (OsNet)
  (unsafe
    (let ([fd (bedrock_os_unix_listen (slice-as-ptr path) plen backlog)])
      (if (< fd 0) (Err (os-err-from-neg32 fd)) (Ok (UnixListener fd))))))

(define-fn (unix-accept [l : (Ref UnixListener)]) -> (Result UnixStream OsError)
  #:effects (OsNet)
  (let ([fd (bedrock_os_tcp_accept (field l fd))])
    (if (< fd 0) (Err (os-err-from-neg32 fd)) (Ok (UnixStream fd)))))

(define-fn (unix-connect [path : (Ref (Slice u8 plen))] [plen : u64]) -> (Result UnixStream OsError)
  #:effects (OsNet)
  (unsafe
    (let ([fd (bedrock_os_unix_connect (slice-as-ptr path) plen)])
      (if (< fd 0) (Err (os-err-from-neg32 fd)) (Ok (UnixStream fd))))))

(define-fn (unix-read! [s : (Mut UnixStream)]
                       [buf : (Mut (Slice u8 n))] [n : u64]) -> (Result u64 OsError)
  #:effects (OsNet)
  (unsafe
    (let ([rc (bedrock_os_sock_read (field s fd) (slice-as-ptr buf) n)])
      (if (< rc 0) (Err (os-err-from-neg64 rc)) (Ok (zext u64 rc))))))

(define-fn (unix-write! [s : (Mut UnixStream)]
                        [buf : (Ref (Slice u8 n))] [n : u64]) -> (Result u64 OsError)
  #:effects (OsNet)
  (unsafe
    (let ([rc (bedrock_os_sock_write (field s fd) (slice-as-ptr buf) n)])
      (if (< rc 0) (Err (os-err-from-neg64 rc)) (Ok (zext u64 rc))))))

;; OS Pipe
(define-struct OsPipe #:layout c #:drop os-pipe-drop #:send
  [read-fd  : i32]
  [write-fd : i32])

(define-fn (os-pipe-drop [p : (Mut OsPipe)]) -> Unit
  (let ([rfd (field p read-fd)]
        [wfd (field p write-fd)])
    (set-field! p read-fd -1)
    (set-field! p write-fd -1)
    (when (>= rfd 0)
      (let ([_r (bedrock_os_sock_close rfd)]) (void)))
    (when (>= wfd 0)
      (let ([_w (bedrock_os_sock_close wfd)]) (void)))))

(define-fn (os-pipe) -> (Result OsPipe OsError)
  #:effects (OsNet)
  (var ([fds : (Array i32 2) (array-repeat (trunc i32 -1) 2)])
    (let ([rc
           (let-view #:mut ([sl (array-slice fds)])
             (unsafe
               (bedrock_os_pipe (slice-as-ptr sl))))])
      (if (< rc 0)
          (Err (os-err-from-neg32 rc))
          (Ok (OsPipe (array-ref fds 0) (array-ref fds 1)))))))

(define-fn (os-pipe-read! [p : (Mut OsPipe)]
                          [buf : (Mut (Slice u8 n))] [n : u64]) -> (Result u64 OsError)
  #:effects (OsNet)
  (unsafe
    (let ([rc (bedrock_os_sock_read (field p read-fd) (slice-as-ptr buf) n)])
      (if (< rc 0) (Err (os-err-from-neg64 rc)) (Ok (zext u64 rc))))))

(define-fn (os-pipe-write! [p : (Mut OsPipe)]
                           [buf : (Ref (Slice u8 n))] [n : u64]) -> (Result u64 OsError)
  #:effects (OsNet)
  (unsafe
    (let ([rc (bedrock_os_sock_write (field p write-fd) (slice-as-ptr buf) n)])
      (if (< rc 0) (Err (os-err-from-neg64 rc)) (Ok (zext u64 rc))))))

(define-fn (os-pipe-read-fd [p : (Ref OsPipe)]) -> i32
  (field p read-fd))

(define-fn (os-pipe-write-fd [p : (Ref OsPipe)]) -> i32
  (field p write-fd))

;; OS Poller (kqueue on macOS/BSD, epoll on Linux)
(define-struct OsPoller #:layout c #:drop os-poller-drop #:send
  [pfd : i32])

(define-fn (os-poller-drop [p : (Mut OsPoller)]) -> Unit
  (let ([pfd (field p pfd)])
    (when (>= pfd 0)
      (set-field! p pfd -1)
      (let ([_rc (bedrock_os_poller_close pfd)])
        (void)))))

(define-fn (os-poller-new) -> (Result OsPoller OsError)
  #:effects (OsNet)
  (let ([pfd (bedrock_os_poller_new)])
    (if (< pfd 0) (Err (os-err-from-neg32 pfd)) (Ok (OsPoller pfd)))))

(define-fn (os-poller-add! [p : (Mut OsPoller)] [fd : i32]
                           [interests : u32] [token : u64]) -> (Result Unit OsError)
  #:effects (OsNet)
  (let ([rc (bedrock_os_poller_add (field p pfd) fd interests token)])
    (if (< rc 0) (Err (os-err-from-neg32 rc)) (Ok (void)))))

(define-fn (os-poller-del! [p : (Mut OsPoller)] [fd : i32]) -> (Result Unit OsError)
  #:effects (OsNet)
  (let ([rc (bedrock_os_poller_del (field p pfd) fd)])
    (if (< rc 0) (Err (os-err-from-neg32 rc)) (Ok (void)))))

(define-fn (os-poller-wait! [p : (Mut OsPoller)]
                            [out-tokens : (Mut (Slice u64 cap))]
                            [out-events : (Mut (Slice u32 cap))]
                            [cap : u64]
                            [timeout-ms : i32]) -> (Result u64 OsError)
  #:effects (OsNet)
  (let ([max-ev : u32 (if (> cap 4096) 4096 (trunc u32 cap))])
    (unsafe
      (let ([rc (bedrock_os_poller_wait (field p pfd)
                                        (slice-as-ptr out-tokens)
                                        (slice-as-ptr out-events)
                                        max-ev
                                        timeout-ms)])
        (if (< rc 0) (Err (os-err-from-neg32 rc)) (Ok (zext u64 rc)))))))

;; ============================================================================
;; 7. Threads (`OsThread<R>`) & Scoped Threads (`OsScope`)
;; ============================================================================

(define-fn (os-cpu-count) -> u64
  #:effects (OsThread)
  (bedrock_os_cpu_count))

;; Owned RAII thread handle returning `R` (sendable iff `R` is `#:send`).
;; If dropped without calling `os-thread-join`, joins the OS thread and drops `R`.
(define-struct OsThread #:forall (R) #:layout c #:drop os-thread-drop #:send
  [handle : i64]
  [result : (Ptr R)])

(define-fn (os-thread-drop #:forall (R) [t : (Mut (OsThread R))]) -> Unit
  (unsafe
    (let ([h (field t handle)]
          [p (field t result)])
      (set-field! t handle 0)
      (set-field! t result (null-ptr R))
      (when (> h 0)
        (let ([_rc (bedrock_os_thread_join h)])
          (void)))
      (unless (ptr-null? p)
        (ptr-drop! p)
        (ptr-free! p)))))

(define-fn (os-thread-spawn #:forall ([A #:send] [R #:send])
                            [arg : A]
                            [f : (Fn #:send #:static ([a : A]) -> R)]) -> (Result (OsThread R) OsError)
  #:effects (OsThread)
  (unsafe
    (let ([arg-ptr (ptr-alloc-uninit A 1)]
          [res-ptr (ptr-alloc-uninit R 1)])
      (ptr-write! arg-ptr arg)
      (let ([h (closure-pack-cfn
                 (lambda ()
                   (let ([a (ptr-read arg-ptr)])
                     (ptr-free! arg-ptr)
                     (let ([res (f a)])
                       (ptr-write! res-ptr res))))
                 (lambda ([entry : (CFn ((Ptr u8)) -> Unit)] [ctx : (Ptr u8)])
                   (bedrock_os_thread_spawn entry ctx)))])
        (if (< h 0)
            (begin
              (ptr-drop! arg-ptr)
              (ptr-free! arg-ptr)
              (ptr-free! res-ptr)
              (Err (os-err-from-neg64 h)))
            (Ok (OsThread h res-ptr)))))))

(define-fn (os-thread-join #:forall (R) [t : (OsThread R)]) -> (Result R OsError)
  #:effects (OsThread)
  (perform OsThread)
  (unsafe
    (let* ([owned t]
           [h (field owned handle)]
           [p (field owned result)])
      (set-field! owned handle 0)
      (set-field! owned result (null-ptr R))
      (if (<= h 0)
          (Err (OsError 22))
          (let ([rc (bedrock_os_thread_join h)])
            (if (< rc 0)
                (begin
                  (unless (ptr-null? p)
                    (ptr-drop! p)
                    (ptr-free! p))
                  (Err (os-err-from-neg32 rc)))
                (let ([val (ptr-read p)])
                  (ptr-free! p)
                  (Ok val))))))))

;; Coordination states for a 2-owner `ScopedTask<R>` slot shared between `OsScope` and `ScopedTask<R>`.
(define-const SCOPE_SLOT_RUNNING      : u64 0)
(define-const SCOPE_SLOT_JOINING      : u64 1)
(define-const SCOPE_SLOT_JOINED_READY : u64 2)
(define-const SCOPE_SLOT_JOINED_TAKEN : u64 3)
(define-const SCOPE_SLOT_JOIN_FAILED  : u64 4)

;; Heap-allocated 2-owner coordination header for a forked scoped task.
;; Owned jointly by `OsScope` (1 ref) and `ScopedTask<R>` (1 ref); whichever
;; releases the final reference invokes `drop-entry(drop-ctx)` (which drops `R`
;; iff `state == SCOPE_SLOT_JOINED_READY` and frees the result buffer) and frees this header.
(define-struct ScopeSlotHdr #:layout c
  [handle     : i64]
  [join-rc    : AtomicU64]
  [state      : AtomicU64]
  [refs       : AtomicU64]
  [drop-entry : (CFn ((Ptr u8)) -> Unit)]
  [drop-ctx   : (Ptr u8)])

;; Linear, sendable handle to a scoped thread computing `R`.
;; Must be explicitly consumed via `os-task-join` or `os-task-detach!`.
;; Even if returned out of `os-thread-scope`, `os-scope-drop` joins the OS thread
;; BEFORE `os-thread-scope` returns, guaranteeing stack borrows never dangle.
(define-struct ScopedTask #:forall (R) #:layout c #:linear #:send
  [hdr     : (Ptr ScopeSlotHdr)]
  [res-ptr : (Ptr R)])

(define-fn (scope-slot-release! [hdr : (Ptr ScopeSlotHdr)]) -> Unit
  (unsafe
    (unless (ptr-null? hdr)
      (let ([prev
             (let ([sl (slice-from-raw-parts hdr 1)])
               (let-view ([s (slice-at sl 0)])
                 (let-view ([rc (field s refs)])
                   (atomic-fetch-sub! rc 1 #:order acq-rel))))])
        (when (= prev 1)
          (let ([sl (slice-from-raw-parts hdr 1)])
            (let ([de (let-view ([s (slice-at sl 0)]) (field s drop-entry))]
                  [dc (let-view ([s (slice-at sl 0)]) (field s drop-ctx))])
              (unless (cfn-null? de)
                (cfn-call de dc))))
          (ptr-free! hdr))))))

(define-fn (scope-slot-ensure-joined! [hdr : (Ptr ScopeSlotHdr)]) -> u64
  (unsafe
    (let ([sl (slice-from-raw-parts hdr 1)])
      (let-view ([s (slice-at sl 0)])
        (let-view ([st (field s state)]
                   [jrc (field s join-rc)])
          (if (atomic-cas! st SCOPE_SLOT_RUNNING SCOPE_SLOT_JOINING #:order acq-rel)
              (let* ([h (field s handle)]
                     [rc (bedrock_os_thread_join h)])
                (if (< rc 0)
                    (begin
                      (atomic-store! jrc (zext u64 (- 0 rc)) #:order relaxed)
                      (atomic-store! st SCOPE_SLOT_JOIN_FAILED #:order release)
                      SCOPE_SLOT_JOIN_FAILED)
                    (begin
                      (atomic-store! jrc 0 #:order relaxed)
                      (atomic-store! st SCOPE_SLOT_JOINED_READY #:order release)
                      SCOPE_SLOT_JOINED_READY)))
              (loop ()
                (let ([cur (atomic-load st #:order acquire)])
                  (if (= cur SCOPE_SLOT_JOINING)
                      (recur)
                      cur)))))))))

;; Scoped thread joiner — intentionally NOT `#:send` (enforced by raw `(Ptr u8)` marker field)!
;; `#:drop` deterministically joins every child thread before `os-thread-scope` returns,
;; ensuring borrowed stack references passed into scoped closures always outlive children.
(define-struct OsScope #:layout c #:drop os-scope-drop
  [handles  : (Vec i64)]
  [tasks    : (Vec (Ptr ScopeSlotHdr))]
  [not-send : (Ptr u8)])

(define-fn (os-scope-drop [s : (Mut OsScope)]) -> Unit
  (let-view #:mut ([hs (field s handles)])
    (let ([n (vec-len hs)])
      (for-index ([i n])
        (let ([h (vec-with-ref hs i (lambda ([hp : (Ref i64)]) (deref hp)) 0)])
          (when (> h 0)
            (let ([_rc (bedrock_os_thread_join h)])
              (void)))))
      (vec-clear! hs)))
  (let-view #:mut ([ts (field s tasks)])
    (let ([n (vec-len ts)])
      (for-index ([i n])
        (let ([hdr (vec-with-ref ts i
                     (lambda ([hp : (Ref (Ptr ScopeSlotHdr))]) (deref hp))
                     (unsafe (null-ptr ScopeSlotHdr)))])
          (unless (unsafe (ptr-null? hdr))
            (let ([_st (scope-slot-ensure-joined! hdr)])
              (scope-slot-release! hdr)))))
      (vec-clear! ts))))

(define-fn (os-thread-scope #:forall ([R #:linear])
                            [body : (Fn ([scope : (Mut OsScope)]) -> R)]) -> R
  #:effects (OsThread)
  (perform OsThread)
  (let ([sc (unsafe (OsScope (vec-new #:types (i64))
                             (vec-new #:types ((Ptr ScopeSlotHdr)))
                             (null-ptr u8)))])
    (body sc)))

(define-fn (os-scope-spawn! [scope : (Mut OsScope)]
                            [f : (Fn #:send () -> Unit) #:scoped-to scope]) -> (Result Unit OsError)
  #:effects (OsThread)
  (unsafe
    (let ([h (closure-pack-cfn
               f
               (lambda ([entry : (CFn ((Ptr u8)) -> Unit)] [ctx : (Ptr u8)])
                 (bedrock_os_thread_spawn entry ctx)))])
      (if (< h 0)
          (Err (os-err-from-neg64 h))
          (begin
            (let-view #:mut ([hs (field scope handles)])
              (vec-push! hs h))
            (Ok (void)))))))

(define-fn (os-scope-fork! #:forall ([R #:send])
                           [scope : (Mut OsScope)]
                           [f : (Fn #:send () -> R) #:scoped-to scope]) -> (Result (ScopedTask R) OsError)
  #:effects (OsThread)
  (unsafe
    (let ([res-ptr (ptr-alloc-uninit R 1)])
      (let ([h (closure-pack-cfn
                 (lambda ()
                   (let ([val (f)])
                     (ptr-write! res-ptr val)))
                 (lambda ([entry : (CFn ((Ptr u8)) -> Unit)] [ctx : (Ptr u8)])
                   (bedrock_os_thread_spawn entry ctx)))])
        (if (< h 0)
            (begin
              (ptr-free! res-ptr)
              (Err (os-err-from-neg64 h)))
            (let ([hdr (ptr-alloc-uninit ScopeSlotHdr 1)])
              (let ([_init
                     (closure-pack-cfn
                       (lambda ()
                         (let ([st-val
                                (let ([sl (slice-from-raw-parts hdr 1)])
                                  (let-view ([s (slice-at sl 0)])
                                    (let-view ([st (field s state)])
                                      (atomic-load st #:order acquire))))])
                           (when (= st-val SCOPE_SLOT_JOINED_READY)
                             (ptr-drop! res-ptr))
                           (ptr-free! res-ptr)))
                       (lambda ([drop-entry : (CFn ((Ptr u8)) -> Unit)] [drop-ctx : (Ptr u8)])
                         (ptr-write! hdr
                           (ScopeSlotHdr h
                                         (atomic-u64-new 0)
                                         (atomic-u64-new SCOPE_SLOT_RUNNING)
                                         (atomic-u64-new 2)
                                         drop-entry
                                         drop-ctx))
                         (trunc i64 0)))])
                (let-view #:mut ([ts (field scope tasks)])
                  (vec-push! ts hdr))
                (Ok (ScopedTask hdr res-ptr)))))))))

(define-fn (os-task-join #:forall (R) [t : (ScopedTask R)]) -> (Result R OsError)
  #:effects (OsThread)
  (perform OsThread)
  (destruct-struct (ScopedTask hdr res-ptr) t
    (unsafe
      (let ([st-val (scope-slot-ensure-joined! hdr)])
        (if (= st-val SCOPE_SLOT_JOIN_FAILED)
            (let ([err-code
                   (let ([sl (slice-from-raw-parts hdr 1)])
                     (let-view ([s (slice-at sl 0)])
                       (let-view ([jrc (field s join-rc)])
                         (trunc i32 (atomic-load jrc #:order relaxed)))))])
              (scope-slot-release! hdr)
              (Err (OsError err-code)))
            (begin
              (let ([sl (slice-from-raw-parts hdr 1)])
                (let-view ([s (slice-at sl 0)])
                  (let-view ([st (field s state)])
                    (atomic-store! st SCOPE_SLOT_JOINED_TAKEN #:order release))))
              (let ([val (ptr-read res-ptr)])
                (scope-slot-release! hdr)
                (Ok val))))))))

(define-fn (os-task-detach! #:forall (R) [t : (ScopedTask R)]) -> Unit
  (destruct-struct (ScopedTask hdr _res-ptr) t
    (scope-slot-release! hdr)))

;; ============================================================================
;; 8. Native `define-syntax-rule` Bridge Macros from `bedrock/std/sys`
;; ============================================================================

(define-syntax-rule (with-os-clock body0 body ...)
  (handle (begin body0 body ...)
    [(Clock) (os-clock-realtime-s)]
    [(ClockNanos) (os-clock-monotonic-ns)]))

(define-syntax-rule (with-os-random body0 body ...)
  (handle (begin body0 body ...)
    [(Random) (zext i64 (os-random-u64))]))

(define-syntax-rule (with-os-env body0 body ...)
  (handle (begin body0 body ...)
    [(EnvGet key klen out cap) (os-env-get-raw key klen out cap)]))

(define-syntax-rule (with-os-fs body0 body ...)
  (handle (begin body0 body ...)
    [(FsOpen path plen) (os-sys-fs-open path plen)]
    [(FsClose fd) (os-sys-fs-close fd)]
    [(FsPread fd buf n off) (os-sys-fs-pread fd buf n off)]
    [(FsPwrite fd buf n off) (os-sys-fs-pwrite fd buf n off)]
    [(FsFsync fd) (os-sys-fs-fsync fd)]
    [(FsSize fd) (os-sys-fs-size fd)]
    [(FsTruncate fd sz) (os-sys-fs-truncate fd sz)]
    [(FsWriteAtomic path plen buf n) (os-sys-fs-write-atomic path plen buf n)]))

(define-syntax with-os
  (syntax-rules ()
    [(_ () body0 body ...)
     (begin body0 body ...)]
    [(_ (#:clock rest ...) body0 body ...)
     (with-os-clock (with-os (rest ...) body0 body ...))]
    [(_ (#:random rest ...) body0 body ...)
     (with-os-random (with-os (rest ...) body0 body ...))]
    [(_ (#:env rest ...) body0 body ...)
     (with-os-env (with-os (rest ...) body0 body ...))]
    [(_ (#:fs rest ...) body0 body ...)
     (with-os-fs (with-os (rest ...) body0 body ...))]))

;; ============================================================================
;; 9. Subprocess Spawning (`OsProc`, `OsCmd`, RAII `OsChild`, `OsOutput`)
;; ============================================================================

(define-struct OsExitStatus #:layout c #:derive (clone eq hash)
  [code   : i32]
  [signal : i32])

(define-fn (os-exit-success? [st : (Ref OsExitStatus)]) -> bool
  (and (= (field st code) 0) (= (field st signal) 0)))

(define-fn (os-exit-code [st : (Ref OsExitStatus)]) -> i32
  (field st code))

(define-fn (os-exit-signal [st : (Ref OsExitStatus)]) -> i32
  (field st signal))

(define-struct OsCmd #:layout c
  [prog        : (Vec u8)]
  [args-packed : (Vec u8)]
  [argc        : u64]
  [cwd         : (Vec u8)]
  [stdin-mode  : i32]
  [stdout-mode : i32]
  [stderr-mode : i32])

(define-fn (os-cmd-new [prog : (Ref (Slice u8 n))] [n : u64]) -> OsCmd
  (let ([p : (Vec u8) (vec-with-cap n)])
    (vec-append-slice-u8! p prog n)
    (OsCmd p (vec-new #:types (u8)) 0 (vec-new #:types (u8))
           OS_STDIO_INHERIT OS_STDIO_INHERIT OS_STDIO_INHERIT)))

(define-fn (os-cmd-arg! [cmd : (Mut OsCmd)] [arg : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (let-view #:mut ([ap (field cmd args-packed)])
    (vec-append-slice-u8-nul! ap arg n))
  (set-field! cmd argc (+ (field cmd argc) 1)))

(define-fn (os-cmd-cwd! [cmd : (Mut OsCmd)] [dir : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (let-view #:mut ([c (field cmd cwd)])
    (vec-clear! c)
    (vec-append-slice-u8! c dir n)))

(define-fn (os-cmd-stdin! [cmd : (Mut OsCmd)] [mode : i32]) -> Unit
  (set-field! cmd stdin-mode mode))

(define-fn (os-cmd-stdout! [cmd : (Mut OsCmd)] [mode : i32]) -> Unit
  (set-field! cmd stdout-mode mode))

(define-fn (os-cmd-stderr! [cmd : (Mut OsCmd)] [mode : i32]) -> Unit
  (set-field! cmd stderr-mode mode))

(define-syntax-rule (os-cmd-lit prog)
  (let-view ([(s n) (slice-lit prog)])
    (os-cmd-new s n)))

(define-syntax-rule (os-cmd-arg-lit! cmd arg)
  (let-view ([(s n) (slice-lit arg)])
    (os-cmd-arg! cmd s n)))

(define-struct OsChild #:layout c #:drop os-child-drop #:send
  [pid       : i64]
  [stdin-fd  : i32]
  [stdout-fd : i32]
  [stderr-fd : i32])

(define-fn (os-child-drop [c : (Mut OsChild)]) -> Unit
  (let ([in-fd (field c stdin-fd)]
        [out-fd (field c stdout-fd)]
        [err-fd (field c stderr-fd)]
        [pid (field c pid)])
    (set-field! c stdin-fd -1)
    (set-field! c stdout-fd -1)
    (set-field! c stderr-fd -1)
    (set-field! c pid -1)
    (when (>= in-fd 0)  (ignore (bedrock_os_proc_close in-fd)))
    (when (>= out-fd 0) (ignore (bedrock_os_proc_close out-fd)))
    (when (>= err-fd 0) (ignore (bedrock_os_proc_close err-fd)))
    (when (> pid 0)
      (var ([code : i32 0] [sig : i32 0])
        (ignore (unsafe (bedrock_os_proc_wait pid (mut-as-ptr code) (mut-as-ptr sig))))))))

(define-fn (os-spawn [cmd : (Ref OsCmd)]) -> (Result OsChild OsError)
  #:effects (OsProc)
  (var ([pid : i64 -1]
        [fds : (Array i32 3) (array-make (trunc i32 -1) (trunc i32 -1) (trunc i32 -1))])
    (let ([rc
           (let-view ([pv (field cmd prog)]
                      [(ps pn) (vec-slice pv)]
                      [av (field cmd args-packed)]
                      [(as an) (vec-slice av)]
                      [cv (field cmd cwd)]
                      [(cs cn) (vec-slice cv)])
             (let-view #:mut ([fd-sl (array-slice fds)])
               (unsafe
                 (bedrock_os_proc_spawn
                   (slice-as-ptr ps) pn
                   (slice-as-ptr as) an (field cmd argc)
                   (slice-as-ptr cs) cn
                   (field cmd stdin-mode) (field cmd stdout-mode) (field cmd stderr-mode)
                   (mut-as-ptr pid) (slice-as-ptr fd-sl)))))])
      (if (< rc 0)
          (Err (os-err-from-neg32 rc))
          (Ok (OsChild pid (array-ref fds 0) (array-ref fds 1) (array-ref fds 2)))))))

(define-fn (os-child-pid [c : (Ref OsChild)]) -> i64
  (field c pid))

(define-fn (os-child-write-stdin! [c : (Mut OsChild)]
                                  [buf : (Ref (Slice u8 n))] [n : u64]) -> (Result u64 OsError)
  #:effects (OsProc)
  (let ([fd (field c stdin-fd)])
    (if (< fd 0)
        (Err (OsError 9))
        (unsafe
          (let ([rc (bedrock_os_proc_write fd (slice-as-ptr buf) n)])
            (if (< rc 0) (Err (os-err-from-neg64 rc)) (Ok (zext u64 rc))))))))

(define-fn (os-child-close-stdin! [c : (Mut OsChild)]) -> Unit
  #:effects (OsProc)
  (perform OsProc)
  (let ([fd (field c stdin-fd)])
    (when (>= fd 0)
      (set-field! c stdin-fd -1)
      (ignore (bedrock_os_proc_close fd)))))

(define-fn (os-child-read-stdout! [c : (Mut OsChild)]
                                  [buf : (Mut (Slice u8 n))] [n : u64]) -> (Result u64 OsError)
  #:effects (OsProc)
  (let ([fd (field c stdout-fd)])
    (if (< fd 0)
        (Err (OsError 9))
        (unsafe
          (let ([rc (bedrock_os_proc_read fd (slice-as-ptr buf) n)])
            (if (< rc 0) (Err (os-err-from-neg64 rc)) (Ok (zext u64 rc))))))))

(define-fn (os-child-read-stderr! [c : (Mut OsChild)]
                                  [buf : (Mut (Slice u8 n))] [n : u64]) -> (Result u64 OsError)
  #:effects (OsProc)
  (let ([fd (field c stderr-fd)])
    (if (< fd 0)
        (Err (OsError 9))
        (unsafe
          (let ([rc (bedrock_os_proc_read fd (slice-as-ptr buf) n)])
            (if (< rc 0) (Err (os-err-from-neg64 rc)) (Ok (zext u64 rc))))))))

(define-fn (os-child-wait! [c : (Mut OsChild)]) -> (Result OsExitStatus OsError)
  #:effects (OsProc)
  (perform OsProc)
  (let ([pid (field c pid)])
    (if (<= pid 0)
        (Err (OsError 22))
        (var ([code : i32 0] [sig : i32 0])
          (let ([rc (unsafe (bedrock_os_proc_wait pid (mut-as-ptr code) (mut-as-ptr sig)))])
            (if (< rc 0)
                (Err (os-err-from-neg32 rc))
                (begin
                  (set-field! c pid -1)
                  (Ok (OsExitStatus code sig)))))))))

(define-fn (os-child-try-wait! [c : (Mut OsChild)]) -> (Result (Option OsExitStatus) OsError)
  #:effects (OsProc)
  (let ([pid (field c pid)])
    (if (<= pid 0)
        (Err (OsError 22))
        (var ([done : i32 0] [code : i32 0] [sig : i32 0])
          (let ([rc (unsafe (bedrock_os_proc_try_wait pid (mut-as-ptr done)
                                                      (mut-as-ptr code) (mut-as-ptr sig)))])
            (cond
              [(< rc 0) (Err (os-err-from-neg32 rc))]
              [(= done 0) (Ok (None))]
              [else
               (set-field! c pid -1)
               (Ok (Some (OsExitStatus code sig)))]))))))

(define-fn (os-child-kill! [c : (Ref OsChild)] [sig : i32]) -> (Result Unit OsError)
  #:effects (OsProc)
  (let ([pid (field c pid)])
    (if (<= pid 0)
        (Err (OsError 22))
        (let ([rc (bedrock_os_proc_kill pid sig)])
          (if (< rc 0) (Err (os-err-from-neg32 rc)) (Ok (void)))))))

(define-struct OsOutput #:layout c
  [status : OsExitStatus]
  [stdout : (Vec u8)]
  [stderr : (Vec u8)])

(define-fn (os-cmd-status [cmd : (Ref OsCmd)]) -> (Result OsExitStatus OsError)
  #:effects (OsProc)
  (var ([child : OsChild (try? (os-spawn cmd))])
    (os-child-wait! child)))

(define-fn (os-cmd-output [cmd : (Mut OsCmd)]) -> (Result OsOutput OsError)
  #:effects (OsProc)
  (let ([prev-out (field cmd stdout-mode)]
        [prev-err (field cmd stderr-mode)])
    (set-field! cmd stdout-mode OS_STDIO_PIPE)
    (set-field! cmd stderr-mode OS_STDIO_PIPE)
    (let ([spawn-res (os-spawn cmd)])
      (set-field! cmd stdout-mode prev-out)
      (set-field! cmd stderr-mode prev-err)
      (var ([child : OsChild (try? spawn-res)]
            [out-buf : (Vec u8) (vec-new #:types (u8))]
            [err-buf : (Vec u8) (vec-new #:types (u8))]
            [tmp : (Array u8 4096) (array-repeat (trunc u8 0) 4096)])
        (os-child-close-stdin! child)
        (loop ()
          (let ([ofd (field child stdout-fd)]
                [efd (field child stderr-fd)])
            (when (or (>= ofd 0) (>= efd 0))
              (let ([mask (bedrock_os_proc_poll2 ofd efd -1)])
                (when (< mask 0)
                  (return (Err (os-err-from-neg32 mask))))
                (when (and (>= ofd 0) (!= (bitand mask 1) 0))
                  (let ([got (let-view #:mut ([sl (array-slice tmp)])
                               (unsafe (bedrock_os_proc_read ofd (slice-as-ptr sl) 4096)))])
                    (cond
                      [(< got 0) (return (Err (os-err-from-neg64 got)))]
                      [(= got 0)
                       (set-field! child stdout-fd -1)
                       (ignore (bedrock_os_proc_close ofd))]
                      [else
                       (let ([k (min (zext u64 got) 4096)])
                         (let-view ([sl (array-slice tmp)]
                                    [sub (sub-slice sl 0 k)])
                           (vec-append-slice-u8! out-buf sub k)))])))
                (when (and (>= efd 0) (!= (bitand mask 2) 0))
                  (let ([got (let-view #:mut ([sl (array-slice tmp)])
                               (unsafe (bedrock_os_proc_read efd (slice-as-ptr sl) 4096)))])
                    (cond
                      [(< got 0) (return (Err (os-err-from-neg64 got)))]
                      [(= got 0)
                       (set-field! child stderr-fd -1)
                       (ignore (bedrock_os_proc_close efd))]
                      [else
                       (let ([k (min (zext u64 got) 4096)])
                         (let-view ([sl (array-slice tmp)]
                                    [sub (sub-slice sl 0 k)])
                           (vec-append-slice-u8! err-buf sub k)))])))
                (recur)))))
        (let ([st (try? (os-child-wait! child))])
          (Ok (OsOutput st out-buf err-buf)))))))
