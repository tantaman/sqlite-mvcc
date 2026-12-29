#lang bedrock

;; 0-Unsafe, Z3-Proven Binary Codec & Helpers for Object-Storage Persistent Branches & Snapshots.
;;
;; Stores the database-wide branch & snapshot registry at `<prefix>/meta/registry`:
;;   - Magic: `"LMRG"` (#x4C4D5247), format version 1, big-endian, trailing CRC32.
;;   - Branches (`branches[]`): map branch name -> opaque non-zero 64-bit `head-uid`,
;;     pointing to `<prefix>/meta/heads/<16-hex-uid>`. `"main"` is always implicitly live
;;     at `<prefix>/meta/head` (`head-uid = 0`) for 100% backwards compatibility.
;;   - Snapshots (`snapshots[]`): map immutable snapshot name -> opaque non-zero `snap-uid`,
;;     pointing to `<prefix>/meta/snaps/<16-hex-uid>`.
;;   - Retired Segment Queue (`retired-segs[]`) & Retired Head Queue (`retired-heads[]`):
;;     timestamped GC queue enabling branch-safe sweep WITHOUT requiring `ListObjectsV2`.

(require bedrock/std/vec
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../common/sql-text.rkt"
         "format.rkt")

(provide BRANCH_REG_MAGIC
         BRANCH_REG_VERSION
         BRANCH_DEFAULT_GRACE_TTL_MS
         BRANCH_MAX_NAME_LEN
         DB_REF_BRANCH
         DB_REF_SNAPSHOT
         RETIRED_HEAD_BRANCH
         RETIRED_HEAD_SNAPSHOT
         RETIRED_HEAD_BASE
         BranchEntry
         SnapshotEntry
         RetiredSegEntry
         RetiredHeadEntry
         BranchRegistry
         branch-valid-ref-name?
         branch-is-main?
         branch-format-hex16
         branch-format-head-rel-key
         branch-format-snap-rel-key
         branch-format-registry-rel-key
         branch-registry-empty
         branch-registry-encode
         branch-registry-decode
         branch-registry-find-branch-idx
         branch-registry-find-branch-uid
         branch-registry-find-branch-base-uid
         branch-registry-find-snap-idx
         branch-registry-find-snap-uid
         branch-registry-add-retired-seg!
         branch-registry-add-retired-head!
         branch-registry-has-refs?
         br-tvf-estimated-ncols)

;; ============================================================================
;; Constants
;; ============================================================================

;; "LMRG"
(define-fn (BRANCH_REG_MAGIC) -> u32
  #:ensures (= result #x4C4D5247)
  #x4C4D5247)

(define-fn (BRANCH_REG_VERSION) -> u32
  #:ensures (= result 2)
  2)

;; Default grace TTL: 15 minutes (900,000 ms).
(define-fn (BRANCH_DEFAULT_GRACE_TTL_MS) -> u64
  #:ensures (= result 900000)
  900000)

(define-fn (BRANCH_MAX_NAME_LEN) -> u64
  #:ensures (= result 128)
  128)

(define-fn (DB_REF_BRANCH) -> i32
  #:ensures (= result 0)
  0)

(define-fn (DB_REF_SNAPSHOT) -> i32
  #:ensures (= result 1)
  1)

(define-fn (RETIRED_HEAD_BRANCH) -> u8
  #:ensures (= result 0)
  0)

(define-fn (RETIRED_HEAD_SNAPSHOT) -> u8
  #:ensures (= result 1)
  1)

(define-fn (RETIRED_HEAD_BASE) -> u8
  #:ensures (= result 2)
  2)

;; ============================================================================
;; Structs
;; ============================================================================

(define-struct BranchEntry #:layout c
  [name           : Bytes]
  [head-uid       : u64]
  [parent-name    : Bytes]
  [parent-is-snap : u8]
  [fork-txid      : u64]
  [created-at-ms  : u64]
  [base-uid       : u64]
  [expires-at-ms  : u64])

(define-struct SnapshotEntry #:layout c
  [name          : Bytes]
  [snap-uid      : u64]
  [source-branch : Bytes]
  [txid          : u64]
  [created-at-ms : u64])

(define-struct RetiredSegEntry #:layout c
  [seg-id        : u64]
  [retired-at-ms : u64])

(define-struct RetiredHeadEntry #:layout c
  [kind          : u8]
  [uid           : u64]
  [retired-at-ms : u64])

(define-struct BranchRegistry #:layout c
  [gen           : u64]
  [grace-ttl-ms  : u64]
  [branches      : (Vec BranchEntry)]
  [snapshots     : (Vec SnapshotEntry)]
  [retired-segs  : (Vec RetiredSegEntry)]
  [retired-heads : (Vec RetiredHeadEntry)])

;; ============================================================================
;; Name Validation & Key Formatting Helpers
;; ============================================================================

(define-fn (branch-valid-ref-name? [b : (Ref Bytes)]) -> bool
  (bytes-with-slice #:types (bool) b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (s3-valid-ref-name-slice? s n))))

(define-fn (branch-is-main? [b : (Ref Bytes)]) -> bool
  (let ([n (bytes-len b)])
    (if (= n 0)
        #t
        (bytes-eq b (bytes-lit #"main")))))

(define-fn (hex-nibble [v : u64]) -> u8
  #:inline always
  (let ([d (bitand v 15)])
    (trunc u8 (if (< d 10) (+ 48 d) (+ 87 d)))))

(define-fn (branch-format-hex16 [v : u64]) -> Bytes
  (let ([arr (array-repeat (trunc u8 48) 16)])
    (let-view #:mut ([ms (array-slice arr)])
      (for-index ([i 16])
        (let ([shift (* (- 15 i) 4)])
          (slice-set! ms i (hex-nibble (shr v shift))))))
    (let-view ([rs (array-slice arr)])
      (bytes-from-slice rs 16))))

(define-fn (branch-format-head-rel-key [uid : u64]) -> Bytes
  (if (= uid 0)
      (bytes-lit #"meta/head")
      (let ([out (bytes-with-cap 32)]
            [hx  (branch-format-hex16 uid)])
        (bytes-append-lit! out #"meta/heads/")
        (bytes-append! out hx)
        out)))

(define-fn (branch-format-snap-rel-key [uid : u64]) -> Bytes
  (let ([out (bytes-with-cap 32)]
        [hx  (branch-format-hex16 uid)])
    (bytes-append-lit! out #"meta/snaps/")
    (bytes-append! out hx)
    out))

(define-fn (branch-format-registry-rel-key) -> Bytes
  (bytes-lit #"meta/registry"))

;; ============================================================================
;; Binary Cursor Helpers (Bounds-Checked, 0-Unsafe)
;; ============================================================================

(define-struct RegCursor #:layout c
  [pos : u64])

(define-fn (reg-read-u8 [buf : (Ref (Slice u8 n))] [n : u64] [cur : (Mut RegCursor)]) -> u8
  #:effects (Corrupt)
  (let ([p (field cur pos)])
    (when (or (>= p n) (< (- n p) 1))
      (perform Corrupt))
    (let ([v (slice-ref buf p)])
      (set-field! cur pos (+! p 1))
      v)))

(define-fn (reg-read-u16 [buf : (Ref (Slice u8 n))] [n : u64] [cur : (Mut RegCursor)]) -> u16
  #:effects (Corrupt)
  (let ([p (field cur pos)])
    (when (or (> p n) (< (- n p) 2))
      (perform Corrupt))
    (let ([v (load-be u16 buf p)])
      (set-field! cur pos (+! p 2))
      v)))

(define-fn (reg-read-u32 [buf : (Ref (Slice u8 n))] [n : u64] [cur : (Mut RegCursor)]) -> u32
  #:effects (Corrupt)
  (let ([p (field cur pos)])
    (when (or (> p n) (< (- n p) 4))
      (perform Corrupt))
    (let ([v (load-be u32 buf p)])
      (set-field! cur pos (+! p 4))
      v)))

(define-fn (reg-read-u64 [buf : (Ref (Slice u8 n))] [n : u64] [cur : (Mut RegCursor)]) -> u64
  #:effects (Corrupt)
  (let ([p (field cur pos)])
    (when (or (> p n) (< (- n p) 8))
      (perform Corrupt))
    (let ([v (load-be u64 buf p)])
      (set-field! cur pos (+! p 8))
      v)))

(define-fn (reg-read-short-bytes [buf : (Ref (Slice u8 n))] [n : u64] [cur : (Mut RegCursor)]) -> Bytes
  #:effects (Corrupt)
  (let ([blen (zext u64 (reg-read-u16 buf n cur))])
    (when (> blen 128)
      (perform Corrupt))
    (let ([p (field cur pos)])
      (when (or (> p n) (< (- n p) blen))
        (perform Corrupt))
      (let ([out (let-view ([sub (sub-slice buf p blen)])
                   (bytes-from-slice sub blen))])
        (set-field! cur pos (+! p blen))
        out))))

(define-fn (reg-push-short-bytes! [out : (Mut Bytes)] [b : (Ref Bytes)]) -> Unit
  (let* ([blen (bytes-len b)]
         [clamped (if (> blen 128) 128 blen)])
    (bytes-push-be-u16! out (trunc u16 clamped))
    (when (> clamped 0)
      (bytes-append-sub! out b 0 clamped))))

;; ============================================================================
;; Registry Construction, Encoding & Decoding
;; ============================================================================

(define-fn (branch-registry-empty) -> BranchRegistry
  (BranchRegistry 0
                  (BRANCH_DEFAULT_GRACE_TTL_MS)
                  (vec-new #:types (BranchEntry))
                  (vec-new #:types (SnapshotEntry))
                  (vec-new #:types (RetiredSegEntry))
                  (vec-new #:types (RetiredHeadEntry))))

;; Binary layout:
;;   [0..3]   magic             (u32 BE = "LMRG")
;;   [4..7]   version           (u32 BE = 1)
;;   [8..15]  gen               (u64 BE)
;;   [16..23] grace-ttl-ms      (u64 BE)
;;   [24..27] branch-count      (u32 BE)
;;   [28..31] snapshot-count    (u32 BE)
;;   [32..35] retired-seg-count (u32 BE)
;;   [36..39] retired-head-cnt  (u32 BE)
;;   branches[]:
;;     [name-len:u16][name][head-uid:u64][parent-len:u16][parent][parent-is-snap:u8][fork-txid:u64][created-at-ms:u64]
;;   snapshots[]:
;;     [name-len:u16][name][snap-uid:u64][src-len:u16][src][txid:u64][created-at-ms:u64]
;;   retired-segs[]:
;;     [seg-id:u64][retired-at-ms:u64]
;;   retired-heads[]:
;;     [kind:u8][uid:u64][retired-at-ms:u64]
;;   [end-4..end-1] crc32(bytes[0..end-5]) (u32 BE)
(define-fn (branch-registry-encode [reg : (Ref BranchRegistry)]) -> Bytes
  (let* ([bcnt (with-view ([v reg -> branches])      (vec-len v))]
         [scnt (with-view ([v reg -> snapshots])     (vec-len v))]
         [rcnt (with-view ([v reg -> retired-segs])  (vec-len v))]
         [hcnt (with-view ([v reg -> retired-heads]) (vec-len v))]
         [cap  (+ 44 (+ (* bcnt 80) (+ (* scnt 64) (+ (* rcnt 16) (* hcnt 17)))))]
         [out  (bytes-with-cap cap)])
    (bytes-push-be-u32! out (BRANCH_REG_MAGIC))
    (bytes-push-be-u32! out (BRANCH_REG_VERSION))
    (bytes-push-be-u64! out (field reg gen))
    (bytes-push-be-u64! out (field reg grace-ttl-ms))
    (bytes-push-be-u32! out (trunc u32 bcnt))
    (bytes-push-be-u32! out (trunc u32 scnt))
    (bytes-push-be-u32! out (trunc u32 rcnt))
    (bytes-push-be-u32! out (trunc u32 hcnt))
    (with-view ([bs reg -> branches])
      (vec-with-slice #:types (BranchEntry Unit) bs
        (lambda ([s : (Ref (Slice BranchEntry n))] [n : u64])
          (for-index ([i n])
            (let-view ([e (slice-at s i)])
              (with-view ([nm e -> name]
                          [pn e -> parent-name])
                (reg-push-short-bytes! out nm)
                (bytes-push-be-u64! out (field e head-uid))
                (reg-push-short-bytes! out pn)
                (bytes-push! out (field e parent-is-snap))
                (bytes-push-be-u64! out (field e fork-txid))
                (bytes-push-be-u64! out (field e created-at-ms))
                (bytes-push-be-u64! out (field e base-uid))
                (bytes-push-be-u64! out (field e expires-at-ms)))))
          (void))))
    (with-view ([ss reg -> snapshots])
      (vec-with-slice #:types (SnapshotEntry Unit) ss
        (lambda ([s : (Ref (Slice SnapshotEntry n))] [n : u64])
          (for-index ([i n])
            (let-view ([e (slice-at s i)])
              (with-view ([nm e -> name]
                          [sb e -> source-branch])
                (reg-push-short-bytes! out nm)
                (bytes-push-be-u64! out (field e snap-uid))
                (reg-push-short-bytes! out sb)
                (bytes-push-be-u64! out (field e txid))
                (bytes-push-be-u64! out (field e created-at-ms)))))
          (void))))
    (with-view ([rs reg -> retired-segs])
      (vec-with-slice #:types (RetiredSegEntry Unit) rs
        (lambda ([s : (Ref (Slice RetiredSegEntry n))] [n : u64])
          (for-index ([i n])
            (let-view ([e (slice-at s i)])
              (bytes-push-be-u64! out (field e seg-id))
              (bytes-push-be-u64! out (field e retired-at-ms))))
          (void))))
    (with-view ([hs reg -> retired-heads])
      (vec-with-slice #:types (RetiredHeadEntry Unit) hs
        (lambda ([s : (Ref (Slice RetiredHeadEntry n))] [n : u64])
          (for-index ([i n])
            (let-view ([e (slice-at s i)])
              (bytes-push! out (field e kind))
              (bytes-push-be-u64! out (field e uid))
              (bytes-push-be-u64! out (field e retired-at-ms))))
          (void))))
    (let ([crc (bytes-crc32 out (bytes-len out))])
      (bytes-push-be-u32! out crc))
    out))

(define-fn (branch-registry-decode-slice [buf : (Ref (Slice u8 n))] [n : u64] [calc-crc : u32]) -> BranchRegistry
  #:effects (Corrupt)
  (when (< n 44)
    (perform Corrupt))
  (let* ([body-len   (- n 4)]
         [stored-crc (load-be u32 buf body-len)])
    (when (!= stored-crc calc-crc)
      (perform Corrupt))
    (let-view ([body (sub-slice buf 0 body-len)])
      (let ([cur (RegCursor 0)])
        (let ([magic (reg-read-u32 body body-len cur)]
              [ver   (reg-read-u32 body body-len cur)])
          (when (or (!= magic (BRANCH_REG_MAGIC)) (and (!= ver 1) (!= ver (BRANCH_REG_VERSION))))
            (perform Corrupt))
          (let* ([gen   (reg-read-u64 body body-len cur)]
                 [grace (reg-read-u64 body body-len cur)]
                 [bcnt  (zext u64 (reg-read-u32 body body-len cur))]
                 [scnt  (zext u64 (reg-read-u32 body body-len cur))]
                 [rcnt  (zext u64 (reg-read-u32 body body-len cur))]
                 [hcnt  (zext u64 (reg-read-u32 body body-len cur))]
                 [rem   (if (<= (field cur pos) body-len) (- body-len (field cur pos)) 0)]
                 [min-b : u64 (if (= ver 1) 29 45)])
            ;; Lower-bound entry sizes to prevent OOM on malformed counts:
            ;; branch >= 29B (v1) / 45B (v2), snap >= 28B, retired-seg = 16B, retired-head = 17B.
            (when (or (> bcnt (/ rem min-b))
                      (> scnt (/ rem 28))
                      (> rcnt (/ rem 16))
                      (> hcnt (/ rem 17)))
              (perform Corrupt))
            (let ([branches (vec-with-cap #:types (BranchEntry) bcnt)]
                  [snaps    (vec-with-cap #:types (SnapshotEntry) scnt)]
                  [rsegs    (vec-with-cap #:types (RetiredSegEntry) rcnt)]
                  [rheads   (vec-with-cap #:types (RetiredHeadEntry) hcnt)])
              (for-index ([_i bcnt])
                (let ([nm  (reg-read-short-bytes body body-len cur)]
                      [uid (reg-read-u64 body body-len cur)]
                      [pn  (reg-read-short-bytes body body-len cur)]
                      [pis (reg-read-u8 body body-len cur)]
                      [ftx (reg-read-u64 body body-len cur)]
                      [cat (reg-read-u64 body body-len cur)]
                      [buid (if (>= ver 2) (reg-read-u64 body body-len cur) 0)]
                      [exp  (if (>= ver 2) (reg-read-u64 body body-len cur) 0)])
                  (when (or (= uid 0) (> pis 1) (not (branch-valid-ref-name? nm)) (branch-is-main? nm))
                    (perform Corrupt))
                  (vec-push! branches (BranchEntry nm uid pn pis ftx cat buid exp))))
              (for-index ([_j scnt])
                (let ([nm  (reg-read-short-bytes body body-len cur)]
                      [uid (reg-read-u64 body body-len cur)]
                      [sb  (reg-read-short-bytes body body-len cur)]
                      [tx  (reg-read-u64 body body-len cur)]
                      [cat (reg-read-u64 body body-len cur)])
                  (when (or (= uid 0) (not (branch-valid-ref-name? nm)))
                    (perform Corrupt))
                  (vec-push! snaps (SnapshotEntry nm uid sb tx cat))))
              (for-index ([_k rcnt])
                (let ([sid (reg-read-u64 body body-len cur)]
                      [rat (reg-read-u64 body body-len cur)])
                  (when (> sid 0)
                    (vec-push! rsegs (RetiredSegEntry sid rat)))))
              (for-index ([_m hcnt])
                (let ([knd (reg-read-u8 body body-len cur)]
                      [uid (reg-read-u64 body body-len cur)]
                      [rat (reg-read-u64 body body-len cur)])
                  (when (or (> knd 2) (= uid 0))
                    (perform Corrupt))
                  (vec-push! rheads (RetiredHeadEntry knd uid rat))))
              (when (!= (field cur pos) body-len)
                (perform Corrupt))
              (BranchRegistry gen grace branches snaps rsegs rheads))))))))

(define-fn (branch-registry-decode [buf : (Ref Bytes)]) -> BranchRegistry
  #:effects (Corrupt)
  (let ([n (bytes-len buf)])
    (when (< n 44)
      (perform Corrupt))
    (let ([calc-crc (bytes-crc32 buf (- n 4))])
      (bytes-with-slice #:types (BranchRegistry) buf
        (lambda ([s : (Ref (Slice u8 slen))] [slen : u64])
          (branch-registry-decode-slice s slen calc-crc))))))

;; ============================================================================
;; Lookup & Mutation Helpers
;; ============================================================================

(define-fn (branch-registry-find-branch-idx [reg : (Ref BranchRegistry)] [name : (Ref Bytes)]) -> i64
  (with-view ([bs reg -> branches])
    (vec-with-slice #:types (BranchEntry i64) bs
      (lambda ([s : (Ref (Slice BranchEntry n))] [n : u64])
        (loop ([i : u64 0]) #:invariant (<= i n)
          (cond
            [(= i n) -1]
            [(with-view ([e s -> (slice-at i)] [en e -> name])
               (bytes-eq en name))
             (zext i64 i)]
            [else (recur (+ i 1))]))))))

(define-fn (branch-registry-find-branch-uid [reg : (Ref BranchRegistry)] [name : (Ref Bytes)]) -> u64
  (with-view ([bs reg -> branches])
    (vec-with-slice #:types (BranchEntry u64) bs
      (lambda ([s : (Ref (Slice BranchEntry n))] [n : u64])
        (loop ([i : u64 0]) #:invariant (<= i n)
          (cond
            [(= i n) 0]
            [(with-view ([e s -> (slice-at i)] [en e -> name])
               (bytes-eq en name))
             (with-view ([e s -> (slice-at i)]) (field e head-uid))]
            [else (recur (+ i 1))]))))))

(define-fn (branch-registry-find-branch-base-uid [reg : (Ref BranchRegistry)] [name : (Ref Bytes)]) -> u64
  (with-view ([bs reg -> branches])
    (vec-with-slice #:types (BranchEntry u64) bs
      (lambda ([s : (Ref (Slice BranchEntry n))] [n : u64])
        (loop ([i : u64 0]) #:invariant (<= i n)
          (cond
            [(= i n) 0]
            [(with-view ([e s -> (slice-at i)] [en e -> name])
               (bytes-eq en name))
             (with-view ([e s -> (slice-at i)]) (field e base-uid))]
            [else (recur (+ i 1))]))))))

(define-fn (branch-registry-find-snap-idx [reg : (Ref BranchRegistry)] [name : (Ref Bytes)]) -> i64
  (with-view ([ss reg -> snapshots])
    (vec-with-slice #:types (SnapshotEntry i64) ss
      (lambda ([s : (Ref (Slice SnapshotEntry n))] [n : u64])
        (loop ([i : u64 0]) #:invariant (<= i n)
          (cond
            [(= i n) -1]
            [(with-view ([e s -> (slice-at i)] [en e -> name])
               (bytes-eq en name))
             (zext i64 i)]
            [else (recur (+ i 1))]))))))

(define-fn (branch-registry-find-snap-uid [reg : (Ref BranchRegistry)] [name : (Ref Bytes)]) -> u64
  (with-view ([ss reg -> snapshots])
    (vec-with-slice #:types (SnapshotEntry u64) ss
      (lambda ([s : (Ref (Slice SnapshotEntry n))] [n : u64])
        (loop ([i : u64 0]) #:invariant (<= i n)
          (cond
            [(= i n) 0]
            [(with-view ([e s -> (slice-at i)] [en e -> name])
               (bytes-eq en name))
             (with-view ([e s -> (slice-at i)]) (field e snap-uid))]
            [else (recur (+ i 1))]))))))

(define-fn (branch-registry-add-retired-seg! [reg : (Mut BranchRegistry)]
                                             [seg-id : u64]
                                             [retired-at-ms : u64]) -> Unit
  (when (> seg-id 0)
    (let ([found (with-view #:mut ([rs reg -> retired-segs])
                   (vec-with-mut-slice #:types (RetiredSegEntry bool) rs
                     (lambda ([s : (Mut (Slice RetiredSegEntry n))] [n : u64])
                       (loop ([i : u64 0]) #:invariant (<= i n)
                         (cond
                           [(= i n) #f]
                           [(= (with-view ([e s -> (slice-at i)]) (field e seg-id)) seg-id)
                            (with-view #:mut ([e s -> (slice-at i)])
                              (when (> retired-at-ms (field e retired-at-ms))
                                (set-field! e retired-at-ms retired-at-ms)))
                            #t]
                           [else (recur (+ i 1))])))))])
      (when (not found)
        (with-view #:mut ([rs reg -> retired-segs])
          (vec-push! rs (RetiredSegEntry seg-id retired-at-ms)))))))

(define-fn (branch-registry-add-retired-head! [reg : (Mut BranchRegistry)]
                                              [kind : u8]
                                              [uid : u64]
                                              [retired-at-ms : u64]) -> Unit
  (when (> uid 0)
    (let ([found (with-view #:mut ([hs reg -> retired-heads])
                   (vec-with-mut-slice #:types (RetiredHeadEntry bool) hs
                     (lambda ([s : (Mut (Slice RetiredHeadEntry n))] [n : u64])
                       (loop ([i : u64 0]) #:invariant (<= i n)
                         (cond
                           [(= i n) #f]
                           [(with-view ([e s -> (slice-at i)])
                              (and (= (field e kind) kind) (= (field e uid) uid)))
                            (with-view #:mut ([e s -> (slice-at i)])
                              (when (> retired-at-ms (field e retired-at-ms))
                                (set-field! e retired-at-ms retired-at-ms)))
                            #t]
                           [else (recur (+ i 1))])))))])
      (when (not found)
        (with-view #:mut ([hs reg -> retired-heads])
          (vec-push! hs (RetiredHeadEntry kind uid retired-at-ms)))))))

(define-fn (branch-registry-has-refs? [reg : (Ref BranchRegistry)]) -> bool
  (or (> (with-view ([bs reg -> branches])  (vec-len bs)) 0)
      (> (with-view ([ss reg -> snapshots]) (vec-len ss)) 0)))

(define-fn (br-tvf-estimated-ncols [name : (Ref (Slice u8 n))] [n : u64]) -> i32
  (slice-match-ci name n
    ["db_branches" 7]
    ["db_snapshots" 4]
    ["branch_diff" 5]
    ["branch_merge_preview" 6]
    ["json_each" 8]
    ["pragma_encoding" 1]
    [else 0]))
