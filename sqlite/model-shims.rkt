#lang racket/base

;; Racket Reference Model Shims for `sqlite/c_mem.c` C-imports.
;;
;; Installing `with-sqlite-model-shims` (or calling `install-sqlite-model-shims!`)
;; lets EVERY `#lang bedrock` / `#lang db/*` SQLite module execute directly in
;; pure Racket (REPL, unit tests, deterministic actor simulation, and crash-disk
;; fault injection) without needing to compile or load C!

(require racket/bytes
         racket/file
         racket/format
         racket/list
         racket/path
         racket/port
         racket/string
         bedrock/model/runtime
         (only-in "common/bytes.rkt" bytes-from-slice))

(provide make-sqlite-c-imports
         with-sqlite-model-shims
         install-sqlite-model-shims!
         make-virtual-disk
         vdisk-files
         vdisk-set-crash-after-writes!
         vdisk-reset-crash!
         vdisk-read-file-bytes
         vdisk-write-file-bytes!
         sqlite-model-bytes->racket-bytes
         racket-bytes->sqlite-model-bytes)

;; ============================================================================
;; Virtual Crash-Injectable Disk (for deterministic persistence & crash tests)
;; ============================================================================

(struct vshm-slot ([pid #:mutable]
                   [active #:mutable]
                   [snap-ver #:mutable])
  #:transparent)

(struct vshm (sema
              writer-sema
              [commit-seq #:mutable]
              [meta-slot #:mutable]
              [next-rowid #:mutable]
              [next-table-epoch #:mutable]
              [next-index-epoch #:mutable]
              [total-commits #:mutable]
              [durable-txid #:mutable]
              [meta #:mutable]
              [refcount #:mutable]
              [vacuum-pid #:mutable]
              readers)
  #:transparent)

(define U64-MAX #xFFFFFFFFFFFFFFFF)
(define SHM-SLOTS 254)

(define (make-vshm)
  (vshm (make-semaphore 1)
        (make-semaphore 1)
        0 0 1 1 1 0 0 #f 0 0
        (build-vector SHM-SLOTS (lambda (_) (vshm-slot 0 0 U64-MAX)))))

(define global-real-shms (make-hash))
(define global-real-shms-sema (make-semaphore 1))

(struct vdisk (files              ; hash: path-string -> bytes? (mutable growable via box)
               fds                ; hash: int -> (list path-string)
               next-fd            ; box of int
               write-count        ; box of int
               crash-after-writes ; box of (or/c #f exact-nonnegative-integer?)
               crash-partial-len  ; box of (or/c #f exact-nonnegative-integer?)
               shms               ; hash: shm-path-string -> vshm
               shm-sema)          ; semaphore(1) guarding shms hash
  #:transparent)

(define (make-virtual-disk)
  (vdisk (make-hash) (make-hash) (box 10) (box 0) (box #f) (box #f)
         (make-hash) (make-semaphore 1)))

(define (vdisk-set-crash-after-writes! vd n [partial-len #f])
  (set-box! (vdisk-write-count vd) 0)
  (set-box! (vdisk-crash-after-writes vd) n)
  (set-box! (vdisk-crash-partial-len vd) partial-len))

(define (vdisk-reset-crash! vd)
  (set-box! (vdisk-crash-after-writes vd) #f)
  (set-box! (vdisk-crash-partial-len vd) #f))

(define (vdisk-read-file-bytes vd path)
  (define b (hash-ref (vdisk-files vd) path #f))
  (if b (bytes-copy (unbox b)) #""))

(define (vdisk-write-file-bytes! vd path bs)
  (hash-set! (vdisk-files vd) path (box (bytes-copy bs))))

;; ============================================================================
;; Pointer extraction helpers over br:ptr / br:slice / bytes
;; ============================================================================

(define (ptr->bytes-and-off p)
  (define v (br:read-val p))
  (cond
    [(br:ptr? v)
     (define base (br:ptr-base v))
     (define off (br:ptr-offset v))
     (cond
       [(bytes? base) (values base off)]
       [(vector? base) (values base off)]
       [(br:slice? base)
        (define sb (br:slice-backing base))
        (values sb (+ (br:slice-offset base) off))]
       [(not base) (values #"" 0)]
       [else (error 'ptr->bytes-and-off "unsupported ptr base: ~v" base)])]
    [(br:slice? v)
     (values (br:slice-backing v) (br:slice-offset v))]
    [(bytes? v) (values v 0)]
    [(vector? v) (values v 0)]
    [else (error 'ptr->bytes-and-off "expected pointer/slice/bytes, got ~v" v)]))

(define (read-subbytes p len)
  (if (<= len 0)
      #""
      (let-values ([(bs off) (ptr->bytes-and-off p)])
        (cond
          [(bytes? bs) (subbytes bs off (+ off len))]
          [(vector? bs)
           (define out (make-bytes len 0))
           (for ([i (in-range len)])
             (bytes-set! out i (bitwise-and (or (vector-ref bs (+ off i)) 0) #xFF)))
           out]
          [else (error 'read-subbytes "unsupported backing: ~v" bs)]))))

(define (write-subbytes! p src len)
  (when (> len 0)
    (let-values ([(bs off) (ptr->bytes-and-off p)])
      (cond
        [(bytes? bs) (bytes-copy! bs off src 0 len)]
        [(vector? bs)
         (for ([i (in-range len)])
           (vector-set! bs (+ off i) (bytes-ref src i)))]
        [else (error 'write-subbytes! "unsupported backing: ~v" bs)]))))

;; Helper conversions between Racket bytes and bedrock `Bytes` struct
(define (sqlite-model-bytes->racket-bytes bstruct)
  (define v (br:field-ref (br:read-val bstruct) 'data))
  (read-subbytes (br:field-ref v 'ptr) (br:field-ref v 'len)))

(define (racket-bytes->sqlite-model-bytes bs)
  (bytes-from-slice (br:bytes->slice bs) (bytes-length bs)))

;; ============================================================================
;; C-Import Shim Table
;; ============================================================================

(define (make-sqlite-c-imports #:disk [vd #f] #:prng-seed [seed #x9e3779b97f4a7c15])
  (define prng-box (box seed))
  ;; Real OS fd map when vd is #f
  (define real-fds (make-hash))
  (define next-real-fd (box 100))

  ;; Per-instance SHM handle table (maps integer handle >= 1 -> vshm)
  (define shm-handles (make-hash))
  (define shm-handles-sema (make-semaphore 1))
  (define next-shm-handle (box 1))
  (define shm-table (if vd (vdisk-shms vd) global-real-shms))
  (define shm-table-sema (if vd (vdisk-shm-sema vd) global-real-shms-sema))

  ;; Deterministic I/O & ENOSPC fault injection countdown (-1 = disabled)
  (define io-fail-countdown (box -1))
  ;; Thread-local CoW page error latch (0 = OK, 1 = Corrupt, 2 = DiskIO)
  (define last-cow-page-err (make-thread-cell 0))
  (define (consume-io-fault!)
    (define cur (unbox io-fail-countdown))
    (cond
      [(< cur 0) #f]
      [(= cur 0) #t]
      [else
       (set-box! io-fail-countdown (- cur 1))
       #f]))

  ;; Per-instance Object-Store handle table (for Racket model S3/object-store simulation!)
  (define obj-stores (make-hash)) ; bucket-name -> (hash key -> (cons bytes etag-bytes))
  (define obj-etag-seq (box 1))
  ;; handle >= 1 -> (vector bucket-hash prefix stats-vec head-rel-key ref-kind ref-name)
  (define obj-handles (make-hash))
  (define next-obj-handle (box 1))
  (define obj-reqs (make-hash)) ; req-id >= 1 -> (list kind status data etag start-page)
  (define next-obj-req (box 1))
  (define obj-rand-seq (box #x123456789ABCDEF1))
  (define (obj-next-etag!)
    (define s (unbox obj-etag-seq))
    (set-box! obj-etag-seq (+ s 1))
    (string->bytes/utf-8 (format "e~a" s)))
  (define (obj-seg-key pref seg-id)
    (if (string=? pref "")
        (format "seg/~a.cow" (~r seg-id #:base 16 #:min-width 16 #:pad-string "0"))
        (format "~a/seg/~a.cow" pref (~r seg-id #:base 16 #:min-width 16 #:pad-string "0"))))
  (define (obj-meta-key pref rel)
    (if (string=? pref "") rel (format "~a/~a" pref rel)))
  (define (obj-head-key entry)
    (obj-meta-key (vector-ref entry 1) (vector-ref entry 3)))
  (define (write-i32-ptr! v val)
    (cond
      [(or (br:mut? v) (box? v)) (br:mut-set! v (br:wrap-int val 32 #t))]
      [(br:ptr? v)
       (define base (br:ptr-base v))
       (define off (br:ptr-offset v))
       (cond
         [(br:mut? base) (br:mut-set! base (br:wrap-int val 32 #t))]
         [(vector? base) (vector-set! base off (br:wrap-int val 32 #t))]
         [(bytes? base) (integer->integer-bytes (br:wrap-int val 32 #t) 4 #t #f base off)])]))
  (define (write-u64-ptr! v val)
    ;; Scalar Mut arguments name their output slot. Dereferencing them
    ;; here would discard the slot and leave the caller's request ID at 0.
    (cond
      [(or (br:mut? v) (box? v)) (br:mut-set! v (br:wrap-int val 64 #f))]
      [(br:ptr? v)
       (define base (br:ptr-base v))
       (define off (br:ptr-offset v))
       (cond
         [(br:mut? base) (br:mut-set! base (br:wrap-int val 64 #f))]
         [(vector? base) (vector-set! base off (br:wrap-int val 64 #f))]
         [(bytes? base) (integer->integer-bytes (br:wrap-int val 64 #f) 8 #f #f base off)])]))

  (define (lookup-shm handle)
    (if (<= handle 0)
        #f
        (call-with-semaphore shm-handles-sema
          (lambda () (hash-ref shm-handles handle #f)))))

  (define (io-size-impl fd)
    (if vd
        (let ([pstr (hash-ref (vdisk-fds vd) fd #f)])
          (if pstr (bytes-length (unbox (hash-ref (vdisk-files vd) pstr))) -1))
        (let ([pstr (hash-ref real-fds fd #f)])
          (if (and pstr (file-exists? pstr)) (file-size pstr) -1))))

  (hasheq
   ;; POSIX / Virtual Disk I/O
   'sqlite_io_is_sqlite_file
   (lambda (path-ptr path-len)
     (define (sqlite-hdr? bs)
       (and (bytes? bs)
            (or (and (>= (bytes-length bs) 16)
                     (bytes=? (subbytes bs 0 16) #"SQLite format 3\0"))
                (and (>= (bytes-length bs) 48)
                     (bytes=? (subbytes bs 0 48)
                              #"** This file contains an SQLite 2.1 database **\0")))))
     (define pstr (bytes->string/utf-8 (read-subbytes path-ptr path-len)))
     (cond
       [vd
        (define fbox (hash-ref (vdisk-files vd) pstr #f))
        (if (and fbox (sqlite-hdr? (unbox fbox))) 1 0)]
       [else
        (with-handlers ([exn:fail? (lambda (_) 0)])
          (if (file-exists? pstr)
              (let ([got (call-with-input-file pstr (lambda (in) (read-bytes 48 in)))])
                (if (sqlite-hdr? got) 1 0))
              0))]))

   'sqlite_io_open
   (lambda (path-ptr path-len)
     (define pstr (bytes->string/utf-8 (read-subbytes path-ptr path-len)))
     (if vd
         (let ([fd (unbox (vdisk-next-fd vd))])
           (set-box! (vdisk-next-fd vd) (+ fd 1))
           (unless (hash-has-key? (vdisk-files vd) pstr)
             (hash-set! (vdisk-files vd) pstr (box #"")))
           (hash-set! (vdisk-fds vd) fd pstr)
           fd)
         (let* ([fd (unbox next-real-fd)]
                [port (open-output-file pstr #:exists 'update)])
           (close-output-port port)
           (set-box! next-real-fd (+ fd 1))
           (hash-set! real-fds fd pstr)
           fd)))

   'sqlite_io_open_ro
   (lambda (path-ptr path-len)
     (if (<= path-len 0)
         -1
         (let ([pstr (bytes->string/utf-8 (read-subbytes path-ptr path-len))])
           (if vd
               (if (hash-has-key? (vdisk-files vd) pstr)
                   (let ([fd (unbox (vdisk-next-fd vd))])
                     (set-box! (vdisk-next-fd vd) (+ fd 1))
                     (hash-set! (vdisk-fds vd) fd pstr)
                     fd)
                   -1)
               (with-handlers ([exn:fail? (lambda (_) -1)])
                 (if (file-exists? pstr)
                     (let ()
                       (call-with-input-file pstr (lambda (_in) (void)))
                       (define fd (unbox next-real-fd))
                       (set-box! next-real-fd (+ fd 1))
                       (hash-set! real-fds fd pstr)
                       fd)
                     -1))))))

   'sqlite_io_close
   (lambda (fd)
     (if vd
         (hash-remove! (vdisk-fds vd) fd)
         (hash-remove! real-fds fd))
     0)

   'sqlite_io_pread
   (lambda (fd buf len off)
     (cond
       [vd
        (define pstr (hash-ref (vdisk-fds vd) fd #f))
        (if (not pstr)
            -1
            (let* ([fbox (hash-ref (vdisk-files vd) pstr)]
                   [fbs (unbox fbox)]
                   [flen (bytes-length fbs)])
              (if (>= off flen)
                  0
                  (let ([avail (min len (- flen off))])
                    (write-subbytes! buf (subbytes fbs off (+ off avail)) avail)
                    avail))))]
       [else
        (define pstr (hash-ref real-fds fd #f))
        (if (not pstr)
            -1
            (call-with-input-file pstr
              (lambda (in)
                (file-position in off)
                (define got (read-bytes len in))
                (if (eof-object? got)
                    0
                    (begin (write-subbytes! buf got (bytes-length got))
                           (bytes-length got))))))]))

   'sqlite_io_pwrite
   (lambda (fd buf len off)
     (cond
       [vd
        (define pstr (hash-ref (vdisk-fds vd) fd #f))
        (cond
          [(not pstr) -1]
          [(consume-io-fault!) -28]
          [else
           (let* ([wc (unbox (vdisk-write-count vd))]
                  [limit (unbox (vdisk-crash-after-writes vd))]
                  [plen (unbox (vdisk-crash-partial-len vd))])
             (set-box! (vdisk-write-count vd) (+ wc 1))
             (cond
               [(and limit (>= wc limit))
                ;; Simulate torn partial write if requested, then fail with I/O error!
                (when (and plen (> plen 0))
                  (define actual (min len plen))
                  (define data (read-subbytes buf actual))
                  (define fbox (hash-ref (vdisk-files vd) pstr))
                  (define old (unbox fbox))
                  (define need (max (bytes-length old) (+ off actual)))
                  (define nb (make-bytes need 0))
                  (bytes-copy! nb 0 old 0 (bytes-length old))
                  (bytes-copy! nb off data 0 actual)
                  (set-box! fbox nb))
                -1]
               [else
                (define data (read-subbytes buf len))
                (define fbox (hash-ref (vdisk-files vd) pstr))
                (define old (unbox fbox))
                (define need (max (bytes-length old) (+ off len)))
                (define nb (make-bytes need 0))
                (bytes-copy! nb 0 old 0 (bytes-length old))
                (bytes-copy! nb off data 0 len)
                (set-box! fbox nb)
                len]))])]
       [else
        (define pstr (hash-ref real-fds fd #f))
        (cond
          [(not pstr) -1]
          [(consume-io-fault!) -28]
          [else
           (let ([data (read-subbytes buf len)])
             (call-with-output-file pstr #:exists 'update
               (lambda (out)
                 (file-position out off)
                 (write-bytes data out)
                 (flush-output out)))
             len)])]))

   'sqlite_io_fsync
   (lambda (fd)
     (cond
       [(< fd 0) -1]
       [(consume-io-fault!) -28]
       [vd
        (let ([limit (unbox (vdisk-crash-after-writes vd))]
              [wc (unbox (vdisk-write-count vd))])
          (if (and limit (>= wc limit)) -1 0))]
       [else 0]))

   'sqlite_io_sync
   (lambda (fd mode)
     (cond
       [(<= mode 0) 0]
       [(< fd 0) -1]
       [(consume-io-fault!) -28]
       [vd
        (let ([limit (unbox (vdisk-crash-after-writes vd))]
              [wc (unbox (vdisk-write-count vd))])
          (if (and limit (>= wc limit)) -1 0))]
       [else 0]))

   'sqlite_io_dir_sync
   (lambda (_path _plen) 0)

   'sqlite_io_sim_crashed
   (lambda () 0)

   'sqlite_io_inject_fail_after
   (lambda (n)
     (set-box! io-fail-countdown n)
     (void))

   'sqlite_io_set_page_err
   (lambda (code)
     (cond
       [(= code 0) (thread-cell-set! last-cow-page-err 0)]
       [(= (thread-cell-ref last-cow-page-err) 0)
        (thread-cell-set! last-cow-page-err code)])
     (void))

   'sqlite_io_take_page_err
   (lambda ()
     (define err (thread-cell-ref last-cow-page-err))
     (thread-cell-set! last-cow-page-err 0)
     err)

   'sqlite_io_peek_page_err
   (lambda ()
     (thread-cell-ref last-cow-page-err))

   'sqlite_io_size
   io-size-impl

   'sqlite_io_file_size
   io-size-impl

   'sqlite_io_truncate
   (lambda (fd size)
     (cond
       [vd
        (define pstr (hash-ref (vdisk-fds vd) fd #f))
        (cond
          [(not pstr) -1]
          [(consume-io-fault!) -28]
          [else
           (let* ([fbox (hash-ref (vdisk-files vd) pstr)]
                  [old (unbox fbox)]
                  [nb (make-bytes size 0)])
             (bytes-copy! nb 0 old 0 (min size (bytes-length old)))
             (set-box! fbox nb)
             0)])]
       [else
        (define pstr (hash-ref real-fds fd #f))
        (cond
          [(not pstr) -1]
          [(consume-io-fault!) -28]
          [else
           (let ([old (file->bytes pstr)]
                 [nb (make-bytes size 0)])
             (bytes-copy! nb 0 old 0 (min size (bytes-length old)))
             (display-to-file nb pstr #:exists 'replace)
             0)])]))

   'sqlite_os_unixepoch
   (lambda () (current-seconds))

   'sqlite_os_unix_millis
   (lambda () (current-milliseconds))

   'sqlite_os_local_offset_seconds
   (lambda (sec)
     (with-handlers ([exn:fail? (lambda (_) 0)])
       (date-time-zone-offset (seconds->date sec))))

   ;; Model streams start directly at the explicitly supplied seed.
   'sqlite_os_random_state (lambda () (unbox prng-box))
   'sqlite_os_random_store (lambda (state) (set-box! prng-box state))
   'sqlite_os_random_sequence (lambda () 0)

   ;; Cross-process POSIX `.shm` & `fcntl` writer lock virtual simulation
   'sqlite_shm_open
   (lambda (path-ptr path-len)
     (if (<= path-len 0)
         0
         (let* ([pstr (bytes->string/utf-8 (read-subbytes path-ptr path-len))]
                [shm-key (string-append pstr "-shm")]
                [s (call-with-semaphore shm-table-sema
                     (lambda ()
                       (hash-ref! shm-table shm-key make-vshm)))])
           (call-with-semaphore (vshm-sema s)
             (lambda ()
               (set-vshm-refcount! s (+ (vshm-refcount s) 1))))
           (call-with-semaphore shm-handles-sema
             (lambda ()
               (define h (unbox next-shm-handle))
               (set-box! next-shm-handle (+ h 1))
               (hash-set! shm-handles h s)
               h)))))

   'sqlite_shm_open_ro
   (lambda (path-ptr path-len)
     (if (<= path-len 0)
         0
         (let* ([pstr (bytes->string/utf-8 (read-subbytes path-ptr path-len))]
                [shm-key (string-append pstr "-shm")]
                [s (call-with-semaphore shm-table-sema
                     (lambda ()
                       (define existing (hash-ref shm-table shm-key #f))
                       (cond
                         [existing existing]
                         [vd
                          (if (hash-has-key? (vdisk-files vd) pstr)
                              (let ([ns (make-vshm)])
                                (hash-set! shm-table shm-key ns)
                                ns)
                              #f)]
                         [else
                          (define can-write
                            (with-handlers ([exn:fail? (lambda (_) #f)])
                              (and (file-exists? pstr)
                                   (memq 'write (file-or-directory-permissions pstr))
                                   (let ([dir (or (path-only pstr) (current-directory))])
                                     (memq 'write (file-or-directory-permissions dir))))))
                          (if can-write
                              (let ([ns (make-vshm)])
                                (hash-set! shm-table shm-key ns)
                                ns)
                              #f)])))])
           (if (not s)
               0
               (begin
                 (call-with-semaphore (vshm-sema s)
                   (lambda ()
                     (set-vshm-refcount! s (+ (vshm-refcount s) 1))))
                 (call-with-semaphore shm-handles-sema
                   (lambda ()
                     (define h (unbox next-shm-handle))
                     (set-box! next-shm-handle (+ h 1))
                     (hash-set! shm-handles h s)
                     h)))))))

   'sqlite_shm_close
   (lambda (handle)
     (when (> handle 0)
       (define s
         (call-with-semaphore shm-handles-sema
           (lambda ()
             (define found (hash-ref shm-handles handle #f))
             (hash-remove! shm-handles handle)
             found)))
       (when s
         (call-with-semaphore (vshm-sema s)
           (lambda ()
             (when (> (vshm-refcount s) 0)
               (set-vshm-refcount! s (- (vshm-refcount s) 1)))))))
     (void))

   'sqlite_shm_lock_writer
   (lambda (handle)
     (define s (lookup-shm handle))
     (if (not s)
         -1
         (begin
           (semaphore-wait (vshm-writer-sema s))
           0)))

   'sqlite_shm_unlock_writer
   (lambda (handle)
     (define s (lookup-shm handle))
     (if (not s)
         -1
         (begin
           (semaphore-post (vshm-writer-sema s))
           0)))

   'sqlite_shm_commit_seq
   (lambda (handle)
     (define s (lookup-shm handle))
     (if (not s) 0
         (call-with-semaphore (vshm-sema s) (lambda () (vshm-commit-seq s)))))

   'sqlite_shm_meta_slot
   (lambda (handle)
     (define s (lookup-shm handle))
     (if (not s) 0
         (call-with-semaphore (vshm-sema s) (lambda () (vshm-meta-slot s)))))

   'sqlite_shm_next_rowid
   (lambda (handle)
     (define s (lookup-shm handle))
     (if (not s) 1
         (call-with-semaphore (vshm-sema s) (lambda () (vshm-next-rowid s)))))

   'sqlite_shm_next_table_epoch
   (lambda (handle)
     (define s (lookup-shm handle))
     (if (not s) 1
         (call-with-semaphore (vshm-sema s) (lambda () (vshm-next-table-epoch s)))))

   'sqlite_shm_next_index_epoch
   (lambda (handle)
     (define s (lookup-shm handle))
     (if (not s) 1
         (call-with-semaphore (vshm-sema s) (lambda () (vshm-next-index-epoch s)))))

   'sqlite_shm_publish
   (lambda (handle new-commit-seq new-meta-slot next-rowid next-tbl-ep next-idx-ep)
     (define s (lookup-shm handle))
     (when s
       (call-with-semaphore (vshm-sema s)
         (lambda ()
           (set-vshm-meta-slot! s new-meta-slot)
           (set-vshm-next-rowid! s next-rowid)
           (set-vshm-next-table-epoch! s next-tbl-ep)
           (set-vshm-next-index-epoch! s next-idx-ep)
           (set-vshm-total-commits! s (+ (vshm-total-commits s) 1))
           (set-vshm-commit-seq! s new-commit-seq))))
     (void))

   'sqlite_shm_sync_from_meta
   (lambda (handle disk-commit-seq disk-meta-slot next-rowid next-tbl-ep next-idx-ep)
     (define s (lookup-shm handle))
     (when s
       (call-with-semaphore (vshm-sema s)
         (lambda ()
           (define cur (vshm-commit-seq s))
           (cond
             [(> disk-commit-seq cur)
              (set-vshm-meta-slot! s disk-meta-slot)
              (set-vshm-next-rowid! s next-rowid)
              (set-vshm-next-table-epoch! s next-tbl-ep)
              (set-vshm-next-index-epoch! s next-idx-ep)
              (set-vshm-commit-seq! s disk-commit-seq)]
             [(and (< disk-commit-seq cur) (= (vshm-refcount s) 1))
              (define vec (vshm-readers s))
              (define has-active
                (for/or ([i (in-range SHM-SLOTS)])
                  (define sl (vector-ref vec i))
                  (and (not (= (vshm-slot-pid sl) 0))
                       (not (= (vshm-slot-active sl) 0)))))
              (unless has-active
                (when (> (vshm-durable-txid s) disk-commit-seq)
                  (set-vshm-durable-txid! s disk-commit-seq))
                (set-vshm-meta! s #f)
                (set-vshm-meta-slot! s disk-meta-slot)
                (set-vshm-next-rowid! s next-rowid)
                (set-vshm-next-table-epoch! s next-tbl-ep)
                (set-vshm-next-index-epoch! s next-idx-ep)
                (set-vshm-commit-seq! s disk-commit-seq))]))))
     (void))

   'sqlite_shm_pin_reader
   (lambda (handle snap-ver)
     (define s (lookup-shm handle))
     (if (not s)
         (begin
           (when (= (thread-cell-ref last-cow-page-err) 0)
             (thread-cell-set! last-cow-page-err 2))
           -1)
         (call-with-semaphore (vshm-sema s)
           (lambda ()
             (define vec (vshm-readers s))
             (let loop ([i 0])
               (cond
                 [(>= i SHM-SLOTS)
                  (when (= (thread-cell-ref last-cow-page-err) 0)
                    (thread-cell-set! last-cow-page-err 3))
                  -1]
                 [(= (vshm-slot-pid (vector-ref vec i)) 0)
                  (define sl (vector-ref vec i))
                  (set-vshm-slot-pid! sl handle)
                  (set-vshm-slot-snap-ver! sl snap-ver)
                  (set-vshm-slot-active! sl (if (= snap-ver U64-MAX) 0 1))
                  i]
                 [else (loop (+ i 1))]))))))

   'sqlite_shm_update_reader
   (lambda (handle raw-slot snap-ver)
     (define slot (if (>= raw-slot 0) (bitwise-and raw-slot #x3fffffff) raw-slot))
     (define s (lookup-shm handle))
     (when (and s (>= slot 0) (< slot SHM-SLOTS))
       (call-with-semaphore (vshm-sema s)
         (lambda ()
           (define sl (vector-ref (vshm-readers s) slot))
           (set-vshm-slot-snap-ver! sl snap-ver)
           (set-vshm-slot-active! sl (if (= snap-ver U64-MAX) 0 1)))))
     (void))

   'sqlite_shm_unpin_reader
   (lambda (handle slot)
     (define s (lookup-shm handle))
     (when (and s (>= slot 0) (< slot SHM-SLOTS))
       (call-with-semaphore (vshm-sema s)
         (lambda ()
           (define sl (vector-ref (vshm-readers s) slot))
           (set-vshm-slot-active! sl 0)
           (set-vshm-slot-snap-ver! sl U64-MAX)
           (set-vshm-slot-pid! sl 0))))
     (void))

   'sqlite_shm_fast_pin
   (lambda (handle snap-ver)
     (define s (lookup-shm handle))
     (if (not s)
         (begin
           (when (= (thread-cell-ref last-cow-page-err) 0)
             (thread-cell-set! last-cow-page-err 2))
           -1)
         (call-with-semaphore (vshm-sema s)
           (lambda ()
             (define vec (vshm-readers s))
             (let loop ([i 0])
               (cond
                 [(>= i SHM-SLOTS)
                  (when (= (thread-cell-ref last-cow-page-err) 0)
                    (thread-cell-set! last-cow-page-err 3))
                  -1]
                 [(= (vshm-slot-pid (vector-ref vec i)) 0)
                  (define sl (vector-ref vec i))
                  (set-vshm-slot-pid! sl handle)
                  (set-vshm-slot-snap-ver! sl snap-ver)
                  (set-vshm-slot-active! sl (if (= snap-ver U64-MAX) 0 1))
                  i]
                 [else (loop (+ i 1))]))))))

   'sqlite_shm_fast_unpin
   (lambda (handle raw-slot)
     (define slot (if (>= raw-slot 0) (bitwise-and raw-slot #x3fffffff) raw-slot))
     (define s (lookup-shm handle))
     (when (and s (>= slot 0) (< slot SHM-SLOTS))
       (call-with-semaphore (vshm-sema s)
         (lambda ()
           (define sl (vector-ref (vshm-readers s) slot))
           (set-vshm-slot-active! sl 0)
           (set-vshm-slot-snap-ver! sl U64-MAX)
           (set-vshm-slot-pid! sl 0))))
     (void))

   'sqlite_shm_fast_pin_current
   (lambda (handle expected-ver)
     (define s (lookup-shm handle))
     (if (not s)
         (begin
           (when (= (thread-cell-ref last-cow-page-err) 0)
             (thread-cell-set! last-cow-page-err 2))
           -1)
         (call-with-semaphore (vshm-sema s)
           (lambda ()
             (cond
               [(not (= (vshm-vacuum-pid s) 0)) -2]
               [(not (= (vshm-commit-seq s) expected-ver)) -3]
               [else
                (define vec (vshm-readers s))
                (let loop ([i 0])
                  (cond
                    [(>= i SHM-SLOTS)
                     (when (= (thread-cell-ref last-cow-page-err) 0)
                       (thread-cell-set! last-cow-page-err 3))
                     -1]
                    [(= (vshm-slot-pid (vector-ref vec i)) 0)
                     (define sl (vector-ref vec i))
                     (set-vshm-slot-pid! sl handle)
                     (set-vshm-slot-snap-ver! sl expected-ver)
                     (set-vshm-slot-active! sl (if (= expected-ver U64-MAX) 0 1))
                     i]
                    [else (loop (+ i 1))]))])))))

   'sqlite_shm_begin_vacuum
   (lambda (handle)
     (define s (lookup-shm handle))
     (when s
       (call-with-semaphore (vshm-sema s)
         (lambda () (set-vshm-vacuum-pid! s handle))))
     (void))

   'sqlite_shm_end_vacuum
   (lambda (handle)
     (define s (lookup-shm handle))
     (when s
       (call-with-semaphore (vshm-sema s)
         (lambda () (set-vshm-vacuum-pid! s 0))))
     (void))

   'sqlite_shm_is_vacuum_active
   (lambda (handle)
     (define s (lookup-shm handle))
     (if (not s)
         0
         (call-with-semaphore (vshm-sema s)
           (lambda () (if (= (vshm-vacuum-pid s) 0) 0 1)))))

   'sqlite_shm_durable_txid
   (lambda (handle)
     (define s (lookup-shm handle))
     (if (not s) 0
         (call-with-semaphore (vshm-sema s) (lambda () (vshm-durable-txid s)))))

   'sqlite_shm_publish_meta
   (lambda (handle meta len)
     (define s (lookup-shm handle))
     (when (and s (= len 4096))
       (define data (read-subbytes meta len))
       (call-with-semaphore (vshm-sema s)
         (lambda () (set-vshm-meta! s data))))
     (void))

   'sqlite_shm_read_meta
   (lambda (handle out len)
     (define s (lookup-shm handle))
     (define data (and s (= len 4096)
                       (call-with-semaphore (vshm-sema s) (lambda () (vshm-meta s)))))
     (if data
         (begin (write-subbytes! out data len) 0)
         -1))

   'sqlite_shm_forget_meta
   (lambda (handle)
     (define s (lookup-shm handle))
     (when s
       (call-with-semaphore (vshm-sema s) (lambda () (set-vshm-meta! s #f))))
     (void))

   'sqlite_shm_note_durable
   (lambda (handle txid)
     (define s (lookup-shm handle))
     (when s
       (call-with-semaphore (vshm-sema s)
         (lambda ()
           (when (> txid (vshm-durable-txid s))
             (set-vshm-durable-txid! s txid)))))
     (void))

   'sqlite_shm_min_reader_snap
   (lambda (handle fallback-ver)
     (define s (lookup-shm handle))
     (if (not s)
         fallback-ver
         (call-with-semaphore (vshm-sema s)
           (lambda ()
             (define vec (vshm-readers s))
             (for/fold ([min-v fallback-ver]) ([i (in-range SHM-SLOTS)])
               (define sl (vector-ref vec i))
               (if (and (not (= (vshm-slot-pid sl) 0))
                        (not (= (vshm-slot-active sl) 0)))
                   (min min-v (vshm-slot-snap-ver sl))
                   min-v))))))

   'sqlite_shm_check_alive
   (lambda (handle)
     (if (lookup-shm handle) 1 0))

   'sqlite_shm_is_valid
   (lambda (handle)
     (if (lookup-shm handle) 1 0))

   ;; Pure-Racket async Object-Store shims (supports `SuspendWait` / `br:run-fibers` simulation!)
   'sqlite_obj_open_uri
   (lambda (uri-ptr uri-len)
     (define uri (bytes->string/utf-8 (read-subbytes uri-ptr uri-len)))
     (define stripped
       (cond [(string-prefix? uri "s3://") (substring uri 5)]
             [(string-prefix? uri "mem://") (substring uri 6)]
             [(string-prefix? uri "gs://") (substring uri 5)]
             [else uri]))
     (define qparts (string-split stripped "?"))
     (define no-q (car qparts))
     (define qstr (if (pair? (cdr qparts)) (cadr qparts) ""))
     (define parts (string-split no-q "/"))
     (define bucket (if (pair? parts) (car parts) "default"))
     (define pref (if (and (pair? parts) (pair? (cdr parts))) (string-join (cdr parts) "/") ""))
     (define ref-kind 0)
     (define ref-name "")
     (for ([kv (in-list (if (string=? qstr "") '() (string-split qstr "&")))])
       (define eqp (string-split kv "="))
       (when (and (pair? eqp) (pair? (cdr eqp)))
         (cond
           [(string=? (car eqp) "branch")
            (set! ref-kind 0)
            (set! ref-name (cadr eqp))]
           [(string=? (car eqp) "snapshot")
            (set! ref-kind 1)
            (set! ref-name (cadr eqp))])))
     (define bmap (hash-ref! obj-stores bucket (lambda () (make-hash))))
     (define h (unbox next-obj-handle))
     (set-box! next-obj-handle (+ h 1))
     (hash-set! obj-handles h (vector bmap pref (make-vector 12 0) "meta/head" ref-kind ref-name))
     h)

   'sqlite_obj_open_custom
   (lambda (pref-ptr pref-len _ops _ctx _own _cdir _clen _cmb _cpages)
     (define pref (bytes->string/utf-8 (read-subbytes pref-ptr pref-len)))
     (define bmap (hash-ref! obj-stores "custom" (lambda () (make-hash))))
     (define h (unbox next-obj-handle))
     (set-box! next-obj-handle (+ h 1))
     (hash-set! obj-handles h (vector bmap pref (make-vector 12 0) "meta/head" 0 ""))
     h)

   'sqlite_obj_close
   (lambda (h)
     (hash-remove! obj-handles h)
     (void))

   'sqlite_obj_begin_read_page
   (lambda (h seg-id page-idx _out-buf _out-cap out-req-ptr)
     (define entry (hash-ref obj-handles h #f))
     (if (not entry)
         (begin (write-u64-ptr! out-req-ptr 0) -1)
         (let* ([bmap (vector-ref entry 0)]
                [pref (vector-ref entry 1)]
                [stats (vector-ref entry 2)]
                [k (obj-seg-key pref seg-id)]
                [obj (hash-ref bmap k #f)]
                [rid (unbox next-obj-req)])
           (set-box! next-obj-req (+ rid 1))
           (vector-set! stats 0 (+ (vector-ref stats 0) 1))
           (define-values (st data)
             (if (not obj)
                 (values -3 #"")
                 (let* ([bs (car obj)]
                        [off (* page-idx 4096)]
                        [len (bytes-length bs)])
                   (if (>= off len)
                       (values 0 #"")
                       (let ([sub (subbytes bs off (min len (+ off 4096)))])
                         (vector-set! stats 9 (+ (vector-ref stats 9) (bytes-length sub)))
                         (values 0 sub))))))
           (hash-set! obj-reqs rid (list 'read st data #"" page-idx))
           (write-u64-ptr! out-req-ptr rid)
           -100)))

   'sqlite_obj_finish_read_page
   (lambda (_h req-id _page-idx out-buf out-cap)
     (define r (hash-ref obj-reqs req-id #f))
     (hash-remove! obj-reqs req-id)
     (if (not r)
         -1
         (let ([st (second r)] [data (third r)])
           (if (< st 0)
               st
               (let ([n (min out-cap (bytes-length data))])
                 (write-subbytes! out-buf data n)
                 n)))))

   'sqlite_obj_copy_window_from_req
   (lambda (_h _req-id _start-page _max-pages _out-buf _out-cap) 0)

   'sqlite_obj_prefetch_page
   (lambda (h _seg-id _page-idx)
     (define entry (hash-ref obj-handles h #f))
     (when entry
       (define stats (vector-ref entry 2))
       (vector-set! stats 8 (+ (vector-ref stats 8) 1)))
     (void))

   'sqlite_obj_begin_put_seg
   (lambda (h seg-id data-ptr data-len out-req-ptr)
     (define entry (hash-ref obj-handles h #f))
     (if (not entry)
         (begin (write-u64-ptr! out-req-ptr 0) -1)
         (let* ([bmap (vector-ref entry 0)]
                [pref (vector-ref entry 1)]
                [stats (vector-ref entry 2)]
                [k (obj-seg-key pref seg-id)]
                [bs (read-subbytes data-ptr data-len)]
                [rid (unbox next-obj-req)])
           (set-box! next-obj-req (+ rid 1))
           (vector-set! stats 1 (+ (vector-ref stats 1) 1))
           (if (hash-has-key? bmap k)
               (begin
                 (vector-set! stats 3 (+ (vector-ref stats 3) 1))
                 (hash-set! obj-reqs rid (list 'put -2 #"" #"" 0)))
               (begin
                 (vector-set! stats 10 (+ (vector-ref stats 10) data-len))
                 (hash-set! bmap k (cons bs (obj-next-etag!)))
                 (hash-set! obj-reqs rid (list 'put 0 #"" #"" 0))))
           (write-u64-ptr! out-req-ptr rid)
           -100)))

   'sqlite_obj_finish_op
   (lambda (_h req-id)
     (define r (hash-ref obj-reqs req-id #f))
     (hash-remove! obj-reqs req-id)
     (if r (second r) -1))

   'sqlite_obj_begin_get_head
   (lambda (h out-req-ptr)
     (define entry (hash-ref obj-handles h #f))
     (if (not entry)
         (begin (write-u64-ptr! out-req-ptr 0) -1)
         (let* ([bmap (vector-ref entry 0)]
                [stats (vector-ref entry 2)]
                [obj (hash-ref bmap (obj-head-key entry) #f)]
                [rid (unbox next-obj-req)])
           (set-box! next-obj-req (+ rid 1))
           (vector-set! stats 0 (+ (vector-ref stats 0) 1))
           (if (not obj)
               (hash-set! obj-reqs rid (list 'head -3 #"" #"" 0))
               (begin
                 (vector-set! stats 9 (+ (vector-ref stats 9) (bytes-length (car obj))))
                 (hash-set! obj-reqs rid (list 'head 0 (car obj) (cdr obj) 0))))
           (write-u64-ptr! out-req-ptr rid)
           -100)))

   'sqlite_obj_begin_get_head_cond
   (lambda (h inm-ptr inm-len out-req-ptr)
     (define entry (hash-ref obj-handles h #f))
     (if (not entry)
         (begin (write-u64-ptr! out-req-ptr 0) -1)
         (let* ([bmap (vector-ref entry 0)]
                [stats (vector-ref entry 2)]
                [obj (hash-ref bmap (obj-head-key entry) #f)]
                [inm (if (> inm-len 0) (read-subbytes inm-ptr inm-len) #"")]
                [rid (unbox next-obj-req)])
           (set-box! next-obj-req (+ rid 1))
           (vector-set! stats 0 (+ (vector-ref stats 0) 1))
           (cond
             [(not obj)
              (hash-set! obj-reqs rid (list 'head -3 #"" #"" 0))]
             [(and (> inm-len 0) (bytes=? (cdr obj) inm))
              (hash-set! obj-reqs rid (list 'head -4 #"" (cdr obj) 0))]
             [else
              (vector-set! stats 9 (+ (vector-ref stats 9) (bytes-length (car obj))))
              (hash-set! obj-reqs rid (list 'head 0 (car obj) (cdr obj) 0))])
           (write-u64-ptr! out-req-ptr rid)
           -100)))

   'sqlite_obj_finish_get_head
   (lambda (_h req-id out-data dcap out-etag ecap out-elen-ptr)
     (define r (hash-ref obj-reqs req-id #f))
     (hash-remove! obj-reqs req-id)
     (if (not r)
         -1
         (let ([st (second r)] [data (third r)] [et (fourth r)])
           (if (< st 0)
               st
               (let ([dn (min dcap (bytes-length data))]
                     [en (min ecap (bytes-length et))])
                 (write-subbytes! out-data data dn)
                 (write-subbytes! out-etag et en)
                 (write-u64-ptr! out-elen-ptr en)
                 dn)))))

   'sqlite_obj_begin_cas_head
   (lambda (h exp-ptr exp-len data-ptr data-len out-req-ptr)
     (define entry (hash-ref obj-handles h #f))
     (if (not entry)
         (begin (write-u64-ptr! out-req-ptr 0) -1)
         (let* ([bmap (vector-ref entry 0)]
                [stats (vector-ref entry 2)]
                [k (obj-head-key entry)]
                [cur (hash-ref bmap k #f)]
                [exp (read-subbytes exp-ptr exp-len)]
                [bs (read-subbytes data-ptr data-len)]
                [rid (unbox next-obj-req)])
           (set-box! next-obj-req (+ rid 1))
           (vector-set! stats 2 (+ (vector-ref stats 2) 1))
           (define ok?
             (if (= exp-len 0)
                 (not cur)
                 (and cur (bytes=? (cdr cur) exp))))
           (if (not ok?)
               (begin
                 (vector-set! stats 3 (+ (vector-ref stats 3) 1))
                 (hash-set! obj-reqs rid (list 'cas -2 #"" #"" 0)))
               (let ([net (obj-next-etag!)])
                 (vector-set! stats 10 (+ (vector-ref stats 10) data-len))
                 (hash-set! bmap k (cons bs net))
                 (hash-set! obj-reqs rid (list 'cas 0 #"" net 0))))
           (write-u64-ptr! out-req-ptr rid)
           -100)))

   'sqlite_obj_finish_cas_head
   (lambda (_h req-id out-etag ecap)
     (define r (hash-ref obj-reqs req-id #f))
     (hash-remove! obj-reqs req-id)
     (if (not r)
         -1
         (let ([st (second r)] [et (fourth r)])
           (if (< st 0)
               st
               (let ([en (min ecap (bytes-length et))])
                 (write-subbytes! out-etag et en)
                 en)))))

   'sqlite_obj_begin_delete_seg
   (lambda (h seg-id out-req-ptr)
     (define entry (hash-ref obj-handles h #f))
     (if (not entry)
         (begin (write-u64-ptr! out-req-ptr 0) -1)
         (let* ([bmap (vector-ref entry 0)]
                [pref (vector-ref entry 1)]
                [stats (vector-ref entry 2)]
                [rid (unbox next-obj-req)])
           (set-box! next-obj-req (+ rid 1))
           (vector-set! stats 4 (+ (vector-ref stats 4) 1))
           (hash-remove! bmap (obj-seg-key pref seg-id))
           (hash-set! obj-reqs rid (list 'del 0 #"" #"" 0))
           (write-u64-ptr! out-req-ptr rid)
           -100)))

   'sqlite_obj_set_ref_info
   (lambda (h ref-kind name-ptr name-len)
     (define entry (hash-ref obj-handles h #f))
     (if (not entry)
         -1
         (begin
           (vector-set! entry 4 (if (= ref-kind 0) 0 1))
           (vector-set! entry 5 (bytes->string/utf-8 (read-subbytes name-ptr name-len)))
           0)))

   'sqlite_obj_get_ref_info
   (lambda (h out-kind-ptr out-name-ptr cap out-len-ptr)
     (define entry (hash-ref obj-handles h #f))
     (if (not entry)
         -1
         (let* ([bs (string->bytes/utf-8 (vector-ref entry 5))]
                [n (bytes-length bs)]
                [cp (min cap n)])
           (write-i32-ptr! out-kind-ptr (vector-ref entry 4))
           (write-subbytes! out-name-ptr bs cp)
           (write-u64-ptr! out-len-ptr n)
           0)))

   'sqlite_obj_set_head_rel_key
   (lambda (h rel-ptr rel-len)
     (define entry (hash-ref obj-handles h #f))
     (if (not entry)
         -1
         (begin
           (vector-set! entry 3 (bytes->string/utf-8 (read-subbytes rel-ptr rel-len)))
           0)))

   'sqlite_obj_begin_get_meta
   (lambda (h rel-ptr rel-len out-req-ptr)
     (define entry (hash-ref obj-handles h #f))
     (if (not entry)
         (begin (write-u64-ptr! out-req-ptr 0) -1)
         (let* ([bmap (vector-ref entry 0)]
                [pref (vector-ref entry 1)]
                [stats (vector-ref entry 2)]
                [rel (bytes->string/utf-8 (read-subbytes rel-ptr rel-len))]
                [obj (hash-ref bmap (obj-meta-key pref rel) #f)]
                [rid (unbox next-obj-req)])
           (set-box! next-obj-req (+ rid 1))
           (vector-set! stats 0 (+ (vector-ref stats 0) 1))
           (if (not obj)
               (hash-set! obj-reqs rid (list 'head -3 #"" #"" 0))
               (begin
                 (vector-set! stats 9 (+ (vector-ref stats 9) (bytes-length (car obj))))
                 (hash-set! obj-reqs rid (list 'head 0 (car obj) (cdr obj) 0))))
           (write-u64-ptr! out-req-ptr rid)
           -100)))

   'sqlite_obj_peek_req_len
   (lambda (_h req-id)
     (define r (hash-ref obj-reqs req-id #f))
     (if (not r)
         -1
         (let ([st (second r)] [data (third r)])
           (if (< st 0) st (bytes-length data)))))

   'sqlite_obj_finish_get_meta
   (lambda (_h req-id out-data dcap out-etag ecap out-elen-ptr)
     (define r (hash-ref obj-reqs req-id #f))
     (hash-remove! obj-reqs req-id)
     (if (not r)
         -1
         (let ([st (second r)] [data (third r)] [et (fourth r)])
           (if (< st 0)
               st
               (let ([dn (min dcap (bytes-length data))]
                     [en (min ecap (bytes-length et))])
                 (write-subbytes! out-data data dn)
                 (write-subbytes! out-etag et en)
                 (write-u64-ptr! out-elen-ptr en)
                 dn)))))

   'sqlite_obj_begin_cas_meta
   (lambda (h rel-ptr rel-len exp-ptr exp-len data-ptr data-len out-req-ptr)
     (define entry (hash-ref obj-handles h #f))
     (if (not entry)
         (begin (write-u64-ptr! out-req-ptr 0) -1)
         (let* ([bmap (vector-ref entry 0)]
                [pref (vector-ref entry 1)]
                [stats (vector-ref entry 2)]
                [rel (bytes->string/utf-8 (read-subbytes rel-ptr rel-len))]
                [k (obj-meta-key pref rel)]
                [cur (hash-ref bmap k #f)]
                [exp (read-subbytes exp-ptr exp-len)]
                [bs (read-subbytes data-ptr data-len)]
                [rid (unbox next-obj-req)])
           (set-box! next-obj-req (+ rid 1))
           (vector-set! stats 2 (+ (vector-ref stats 2) 1))
           (define ok?
             (if (= exp-len 0)
                 (not cur)
                 (and cur (bytes=? (cdr cur) exp))))
           (if (not ok?)
               (begin
                 (vector-set! stats 3 (+ (vector-ref stats 3) 1))
                 (hash-set! obj-reqs rid (list 'cas -2 #"" #"" 0)))
               (let ([net (obj-next-etag!)])
                 (vector-set! stats 10 (+ (vector-ref stats 10) data-len))
                 (hash-set! bmap k (cons bs net))
                 (hash-set! obj-reqs rid (list 'cas 0 #"" net 0))))
           (write-u64-ptr! out-req-ptr rid)
           -100)))

   'sqlite_obj_begin_delete_meta
   (lambda (h rel-ptr rel-len out-req-ptr)
     (define entry (hash-ref obj-handles h #f))
     (if (not entry)
         (begin (write-u64-ptr! out-req-ptr 0) -1)
         (let* ([bmap (vector-ref entry 0)]
                [pref (vector-ref entry 1)]
                [stats (vector-ref entry 2)]
                [rel (bytes->string/utf-8 (read-subbytes rel-ptr rel-len))]
                [rid (unbox next-obj-req)])
           (set-box! next-obj-req (+ rid 1))
           (vector-set! stats 4 (+ (vector-ref stats 4) 1))
           (hash-remove! bmap (obj-meta-key pref rel))
           (hash-set! obj-reqs rid (list 'del 0 #"" #"" 0))
           (write-u64-ptr! out-req-ptr rid)
           -100)))

   'sqlite_obj_mono_ms
   (lambda () (inexact->exact (truncate (current-inexact-monotonic-milliseconds))))

   'sqlite_obj_wall_ms
   (lambda () (inexact->exact (truncate (current-inexact-milliseconds))))

   'sqlite_obj_rand_u64
   (lambda ()
     (define s (bitwise-and (+ (unbox obj-rand-seq) #x9E3779B97F4A7C15) #xFFFFFFFFFFFFFFFF))
     (set-box! obj-rand-seq s)
     (if (= s 0) 1 s))

   'sqlite_obj_defer_gc_seg
   (lambda (_h _seg-id _retired-at) (void))

   'sqlite_obj_deferred_gc_count
   (lambda (_h) 0)

   'sqlite_obj_has_remote_readers
   (lambda (_h) 0)

   'sqlite_obj_take_deferred_gc_seg
   (lambda (_h _max-retired-at) 0)

   'sqlite_obj_peek_deferred_gc_seg
   (lambda (_h _idx out-ret)
     (write-u64-ptr! out-ret 0)
     0)

   'sqlite_obj_seg_salt
   (lambda (h)
     (bitwise-and
       (+ (* (bitwise-and h #xFFFFFFFF) #x9E3779B97F4A7C15)
          (inexact->exact (truncate (current-inexact-monotonic-milliseconds)))
          1)
       #xFFFFFFFFFFFFFFFF))

   'sqlite_obj_evict_page_cache
   (lambda (_h _seg-id _page-idx) (void))

   'sqlite_obj_get_stats_raw
   (lambda (h p0 p1 p2 p3 p4 p5 p6 p7 p8 p9 p10 p11)
     (define entry (hash-ref obj-handles h #f))
     (define stats (if entry (vector-ref entry 2) (make-vector 12 0)))
     (for ([p (in-list (list p0 p1 p2 p3 p4 p5 p6 p7 p8 p9 p10 p11))]
           [i (in-naturals)])
       (write-u64-ptr! p (vector-ref stats i)))
     (void))

   'sqlite_os_backoff
   (lambda (_spins) (void))

   'sqlite_thread_stripe
   (lambda () 0)))

(define (with-sqlite-model-shims thunk #:disk [vd #f])
  (with-c-imports (make-sqlite-c-imports #:disk vd) thunk))

(define (install-sqlite-model-shims! #:disk [vd #f])
  (current-c-import-impls (make-sqlite-c-imports #:disk vd)))
