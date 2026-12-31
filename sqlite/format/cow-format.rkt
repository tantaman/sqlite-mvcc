#lang bedrock

;; 100% Safe, Z3-Proven 4 KiB Copy-on-Write Page & Overflow-Chain Binary Codec
;; for Lang-maker MVCC SQLite (Path B: LMDB-style shared on-disk CoW pages).
;;
;; 100% Safe `#lang bedrock` (zero unsafe blocks): every slice read, big-endian load/store, array index,
;; and overflow check is statically proven safe by Bedrock's QF_BV Z3 checker.
;;
;; All codecs are decoupled via self-contained POD/value structs so downstream
;; B+Tree, KB+Tree, and CoW Pager modules can convert directly between in-memory
;; nodes and on-disk records with zero circular dependencies.
;;
;; On-disk structures:
;;   1. 4 KiB Page Frame Envelope ("LMCP", 28B header + up to 4064B payload + 4B CRC32)
;;      with transparent multi-page overflow chaining (`next_pid` -> `COW_PT_OVERFLOW`).
;;   2. Dual-Meta Header Page ("LMCM", format version 5, Pages 0 & 1, 4 KiB + CRC32).
;;   3. Primary B+Tree Node Codecs (`CowBLeafData`, `CowBInternalData`).
;;   4. Secondary KB+Tree Node Codecs (`CowKBLeafData`, `CowKBInternalData`).
;;   5. Catalog Page (`CowCatalogData`) & Epoch-Gated Freelist Page (`CowFreedPage`).

(require bedrock/std/vec
         "../common/bytes.rkt"
         "format.rkt")

(provide Corrupt
         SqliteFormat
         cow-is-sqlite-header?
         ;; Constants
         COW_PAGE_SIZE
         COW_FRAME_HDR_SIZE
         COW_FRAME_CRC_SIZE
         COW_FRAME_MAX_PAYLOAD
         COW_FRAME_MAGIC
         COW_META_MAGIC
         COW_FORMAT_VERSION
         COW_IDX_FLAG_CLUSTERED_PK
         COW_IDX_FLAG_WITHOUT_ROWID_SEC
         COW_PT_META
         COW_PT_BLEAF
         COW_PT_BINTERNAL
         COW_PT_KBLEAF
         COW_PT_KBINTERNAL
         COW_PT_CATALOG
         COW_PT_FREELIST
         COW_PT_OVERFLOW
         cow-node-ref
         cow-node-pid
         cow-node-leaf?
         cow-node-single?
         ;; Object-storage 52-bit `(seg_id:36 | page_idx:16)` address helpers
         OBJ_PAGE_BITS
         OBJ_MAX_PAGES_PER_SEG
         obj-make-pid
         obj-pid-seg
         obj-pid-page
         ;; 1. 4 KiB Page Frame Envelope
         CowFrameHdr
         cow-frame-pages-needed
         cow-frame-pack-page
         cow-frame-append-page!
         cow-frame-parse-header
         cow-frame-parse-header-slice
         cow-frame-parse-header-verified
         cow-frame-append-payload!
         ;; 2. Dual-Meta Header Page
         CowMetaHdr
         cow-meta-encode
         cow-meta-encode-anchored
         cow-meta-decode-anchor
         COW_DELTA_CAP
         CowDelta
         cow-delta-push!
         cow-delta-push-kv!
         cow-delta-replay
         ReplayDelta
         cow-meta-decode
         cow-meta-valid?
         ;; 3. Primary B+Tree Node Codecs
         CowBLeafData
         cow-bleaf-encode
         cow-bleaf-decode
         cow-bleaf-decode-slice
         CowBInternalData
         cow-binternal-encode
         cow-binternal-decode
         cow-binternal-decode-slice
         ;; 4. Secondary KB+Tree Node Codecs
         CowKBLeafData
         cow-kbleaf-encode
         cow-kbleaf-decode
         cow-kbleaf-decode-slice
         CowKBInternalData
         cow-kbinternal-encode
         cow-kbinternal-decode
         cow-kbinternal-decode-slice
         ;; 5. Catalog & Epoch-Gated Freelist Codecs
         CowCatalogTable
         CowCatalogIndex
         CowCatalogData
         cow-catalog-encode
         cow-catalog-decode
         CowFreedPage
         cow-freelist-encode
         cow-freelist-decode
         COW_FREELIST_V2_MAGIC
         COW_FREELIST_V2_ROOT_CAP
         COW_FREELIST_V2_BLOCK_CAP
         CowFreelistV2Root
         CowFreelistV2Block
         cow-freelist-is-v2?
         cow-freelist-v2-encode-root
         cow-freelist-v2-decode-root
         cow-freelist-v2-encode-block-range
         cow-freelist-v2-decode-block)

;; ============================================================================
;; Constants
;; ============================================================================

(define-effect SqliteFormat #:abort)

;; Detect standard SQLite 3 ("SQLite format 3\0") or SQLite 2.1 file headers.
(define-fn (cow-is-sqlite-header? [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (or (and (>= n 16)
           (= (load-be u64 s 0) #x53514C6974652066)
           (= (load-be u64 s 8) #x6F726D6174203300))
      (and (>= n 48)
           (= (load-be u64 s 0)  #x2A2A205468697320)
           (= (load-be u64 s 8)  #x66696C6520636F6E)
           (= (load-be u64 s 16) #x7461696E7320616E)
           (= (load-be u64 s 24) #x2053514C69746520)
           (= (load-be u64 s 32) #x322E312064617461)
           (= (load-be u64 s 40) #x62617365202A2A00))))

(define-fn (COW_PAGE_SIZE) -> u64
  #:ensures (= result 4096)
  4096)

(define-fn (COW_FRAME_HDR_SIZE) -> u64
  #:ensures (= result 28)
  28)

(define-fn (COW_FRAME_CRC_SIZE) -> u64
  #:ensures (= result 4)
  4)

(define-fn (COW_FRAME_MAX_PAYLOAD) -> u64
  #:ensures (= result 4064)
  4064)

;; "LMCP"
(define-fn (COW_FRAME_MAGIC) -> u32
  #:ensures (= result #x4C4D4350)
  #x4C4D4350)

;; "LMCM" (distinct from legacy WAL "SQLM" #x53514C4D / "MVSQ" #x4D565351)
(define-fn (COW_META_MAGIC) -> u32
  #:ensures (= result #x4C4D434D)
  #x4C4D434D)

;; Version 6 adds `CowCatalogIndex.flags` (for clustered WITHOUT ROWID PKs)
;; and inline delta kind 4 (`kbtree-put-val`). The decoder rejects other versions.
(define-fn (COW_FORMAT_VERSION) -> u32
  #:ensures (= result 6)
  6)

(define-fn (COW_IDX_FLAG_CLUSTERED_PK) -> u8
  #:ensures (= result 1)
  1)

(define-fn (COW_IDX_FLAG_WITHOUT_ROWID_SEC) -> u8
  #:ensures (= result 2)
  2)

;; Page type tags (`u8`)
(define-fn (COW_PT_META) -> u8
  #:ensures (= result 0)
  0)

(define-fn (COW_PT_BLEAF) -> u8
  #:ensures (= result 1)
  1)

(define-fn (COW_PT_BINTERNAL) -> u8
  #:ensures (= result 2)
  2)

(define-fn (COW_PT_KBLEAF) -> u8
  #:ensures (= result 3)
  3)

(define-fn (COW_PT_KBINTERNAL) -> u8
  #:ensures (= result 4)
  4)

(define-fn (COW_PT_CATALOG) -> u8
  #:ensures (= result 5)
  5)

(define-fn (COW_PT_FREELIST) -> u8
  #:ensures (= result 6)
  6)

(define-fn (COW_PT_OVERFLOW) -> u8
  #:ensures (= result 7)
  7)

;; A physical page number uses at most 52 bits (byte offset = pid << 12).
;; Only catalog roots and internal child references use bits 52 and 53,
;; recording whether a node is a leaf and whether it fits in one frame.
;; Those facts are covered by the parent checksum and checked on load.
;; Overflow links, metadata page numbers and freelist entries are untagged.
(define-fn (cow-node-ref [pid : u64] [pt : u8] [single? : bool]) -> u64
  #:inline always
  (let ([leaf? (or (= pt (COW_PT_BLEAF)) (= pt (COW_PT_KBLEAF)))])
    (bitor (if leaf? (bitor pid #x0010000000000000) pid)
           (if single? #x0020000000000000 0))))

(define-fn (cow-node-pid [r : u64]) -> u64
  #:inline always
  #:ensures (<= result #x000FFFFFFFFFFFFF)
  (bitand r #x000FFFFFFFFFFFFF))

(define-fn (cow-node-leaf? [r : u64]) -> bool
  #:inline always
  (!= (bitand r #x0010000000000000) 0))

(define-fn (cow-node-single? [r : u64]) -> bool
  #:inline always
  (!= (bitand r #x0020000000000000) 0))

;; Object-storage address encoding inside the 52-bit untagged `pid` space:
;;   bits [16..51] (36 bits): segment ID (`seg_id >= 1`, up to 68.7B segments)
;;   bits [0..15]  (16 bits): 4 KiB page index inside segment (up to 65,536 pages = 256 MiB/seg)
;; Because `seg_id >= 1`, every object `pid` is `>= 65536 >= 2` and `<= #x000FFFFFFFFFFFFF`,
;; fitting seamlessly into `BOnDisk`, `KBOnDisk`, `CowCatalogData`, and `cow-node-ref`!
(define-fn (OBJ_PAGE_BITS) -> u64
  #:ensures (= result 16)
  16)

(define-fn (OBJ_MAX_PAGES_PER_SEG) -> u64
  #:ensures (= result 65536)
  65536)

(define-fn (obj-make-pid [seg-id : u64] [page-idx : u64]) -> u64
  #:inline always
  #:requires (and (>= seg-id 1) (<= seg-id #x0000000FFFFFFFFF) (< page-idx 65536))
  #:ensures (and (>= result 65536) (<= result #x000FFFFFFFFFFFFF))
  (bitor (shl seg-id 16) page-idx))

(define-fn (obj-pid-seg [pid : u64]) -> u64
  #:inline always
  (shr (cow-node-pid pid) 16))

(define-fn (obj-pid-page [pid : u64]) -> u64
  #:inline always
  #:ensures (< result 65536)
  (bitand (cow-node-pid pid) #xFFFF))

;; ============================================================================
;; Internal Binary Encoding & Bounds-Checked Decoding Helpers
;; ============================================================================

(define-struct CowCursor #:layout c
  [pos : u64])

(define-struct PairU64 #:layout c
  [a : u64]
  [b : u64])

(define-fn (clamp-u64 [v : u64] [hi : u64]) -> u64
  #:ensures (<= result hi)
  (if (> v hi) hi v))

(define-fn (sep-count-bounded [cnt : u64] [max-seps : u64]) -> u64
  #:requires (and (< max-seps #xFFFFFFFFFFFFFFFF) (<= cnt (+ max-seps 1)))
  #:ensures (<= result max-seps)
  (if (> cnt 0) (- cnt 1) 0))

(define-fn (slot-clamped-len [plen : u64] [off : u64] [len : u64]) -> u64
  #:ensures (<= result len)
  (if (>= off plen)
      0
      (let ([avail (- plen off)])
        (if (<= len avail) len avail))))

(define-fn (bytes-crc32-all [buf : (Ref Bytes)]) -> u32
  #:inline always
  (bytes-crc32 buf (bytes-len buf)))

(define-fn (bytes-push-u16-be! [dst : (Mut Bytes)] [v : u16]) -> Unit
  #:inline always
  (bytes-push-be-u16! dst v))

(define-fn (bytes-push-u32-be! [dst : (Mut Bytes)] [v : u32]) -> Unit
  #:inline always
  (bytes-push-be-u32! dst v))

(define-fn (bytes-push-u64-be! [dst : (Mut Bytes)] [v : u64]) -> Unit
  #:inline always
  (bytes-push-be-u64! dst v))

(define-fn (bytes-push-i64-be! [dst : (Mut Bytes)] [v : i64]) -> Unit
  #:inline always
  (bytes-push-be-i64! dst v))

(define-fn (bytes-push-len-bytes! [dst : (Mut Bytes)] [src : (Ref Bytes)]) -> Unit
  (let ([n (bytes-len src)])
    (bytes-push-be-u32! dst (trunc u32 n))
    (bytes-append! dst src)))

(define-fn (read-u8 [buf : (Ref (Slice u8 n))] [n : u64] [cur : (Mut CowCursor)]) -> u8
  #:effects (Corrupt)
  (let ([p (field cur pos)])
    (when (unlikely (>= p n))
      (perform Corrupt))
    (let ([v (slice-ref buf p)])
      (set-field! cur pos (+! p 1))
      v)))

(define-fn (read-u16-be [buf : (Ref (Slice u8 n))] [n : u64] [cur : (Mut CowCursor)]) -> u16
  #:effects (Corrupt)
  (let ([p (field cur pos)])
    (when (unlikely (or (> p n) (< (- n p) 2)))
      (perform Corrupt))
    (let ([v (load-be u16 buf p)])
      (set-field! cur pos (+! p 2))
      v)))

(define-fn (read-u32-be [buf : (Ref (Slice u8 n))] [n : u64] [cur : (Mut CowCursor)]) -> u32
  #:effects (Corrupt)
  (let ([p (field cur pos)])
    (when (unlikely (or (> p n) (< (- n p) 4)))
      (perform Corrupt))
    (let ([v (load-be u32 buf p)])
      (set-field! cur pos (+! p 4))
      v)))

(define-fn (read-u64-be [buf : (Ref (Slice u8 n))] [n : u64] [cur : (Mut CowCursor)]) -> u64
  #:effects (Corrupt)
  (let ([p (field cur pos)])
    (when (unlikely (or (> p n) (< (- n p) 8)))
      (perform Corrupt))
    (let ([v (load-be u64 buf p)])
      (set-field! cur pos (+! p 8))
      v)))

(define-fn (read-i64-be [buf : (Ref (Slice u8 n))] [n : u64] [cur : (Mut CowCursor)]) -> i64
  #:effects (Corrupt)
  (let ([p (field cur pos)])
    (when (unlikely (or (> p n) (< (- n p) 8)))
      (perform Corrupt))
    (let ([v (load-be i64 buf p)])
      (set-field! cur pos (+! p 8))
      v)))

(define-fn (read-bytes-exact [buf : (Ref (Slice u8 n))]
                             [n : u64]
                             [cur : (Mut CowCursor)]
                             [blen : u64]) -> Bytes
  #:effects (Corrupt)
  (let ([p (field cur pos)])
    (when (unlikely (or (> p n) (< (- n p) blen)))
      (perform Corrupt))
    (let ([out (let-view ([sub (sub-slice buf p blen)])
                 (bytes-from-slice sub blen))])
      (set-field! cur pos (+! p blen))
      out)))

(define-fn (read-bytes-len-prefixed [buf : (Ref (Slice u8 n))]
                                    [n : u64]
                                    [cur : (Mut CowCursor)]) -> Bytes
  #:effects (Corrupt)
  (let ([blen (zext u64 (read-u32-be buf n cur))])
    (read-bytes-exact buf n cur blen)))

;; ============================================================================
;; 1. 4 KiB Page Frame Envelope (with Transparent Overflow Chains)
;; ============================================================================
;;
;; Layout (exact 4096 bytes):
;;   [0..3]                magic       (u32 BE = #x4C4D4350 "LMCP")
;;   [4]                   page_type   (u8, 0..7)
;;   [5]                   flags       (u8, 0)
;;   [6..7]                reserved    (u16 BE, 0)
;;   [8..15]               page_txid   (u64 BE)
;;   [16..19]              payload_len (u32 BE, <= 4064)
;;   [20..27]              next_pid    (u64 BE; 0 if single/final page)
;;   [28..28+payload_len-1] payload bytes (zero-padded through byte 4091)
;;   [4092..4095]          crc32(bytes[0..4091]) (u32 BE)

(define-struct CowFrameHdr #:layout c
  [page-type   : u8]
  [flags       : u8]
  [txid        : u64]
  [payload-len : u32]
  [next-pid    : u64])

(define-fn (cow-frame-pages-needed [payload-len : u64]) -> u64
  #:ensures (>= result 1)
  (if (= payload-len 0)
      1
      (let ([q (/ (- payload-len 1) 4064)])
        (if (< q #xFFFFFFFFFFFFFFFF)
            (+ q 1)
            1))))

(define-fn (cow-frame-pack-page [page-type : u8]
                                [txid : u64]
                                [next-pid : u64]
                                [payload : (Ref Bytes)]
                                [off : u64]
                                [len : u64]) -> Bytes
  (let ([out (bytes-with-cap 4096)])
    (cow-frame-append-page! out page-type txid next-pid payload off len)
    out))

(define-fn (cow-frame-append-page! [out : (Mut Bytes)]
                                   [page-type : u8]
                                   [txid : u64]
                                   [next-pid : u64]
                                   [payload : (Ref Bytes)]
                                   [off : u64]
                                   [len : u64]) -> Unit
  (let* ([start    (bytes-len out)]
         [plen     (bytes-len payload)]
         [safe-off (if (<= off plen) off plen)]
         [avail    (- plen safe-off)]
         [take0    (if (<= len avail) len avail)]
         [take     (if (<= take0 4064) take0 4064)]
         [hdr      (array-repeat (trunc u8 0) 28)])
    (let-view #:mut ([ms (array-slice hdr)])
      (store-be! u32 ms 0  #x4C4D4350)
      (store-be! u8  ms 4  page-type)
      (store-be! u8  ms 5  0)
      (store-be! u16 ms 6  0)
      (store-be! u64 ms 8  txid)
      (store-be! u32 ms 16 (trunc u32 take))
      (store-be! u64 ms 20 next-pid))
    (let-view ([rs (array-slice hdr)])
      (bytes-append-slice! out rs 28))
    (when (> take 0)
      (bytes-append-sub! out payload safe-off take))
    (bytes-append-zeros! out (- 4064 take))
    (let ([crc (bytes-crc32-range out start 4092)])
      (bytes-push-u32-be! out crc))))

(define-fn (cow-frame-parse-header-slice [s : (Ref (Slice u8 n))]
                                         [n : u64]
                                         [calc-crc : u32]) -> CowFrameHdr
  #:effects (Corrupt)
  (when (!= n 4096)
    (perform Corrupt))
  (let ([magic (load-be u32 s 0)])
    (when (!= magic #x4C4D4350)
      (perform Corrupt)))
  (let ([stored-crc (load-be u32 s 4092)])
    (when (!= stored-crc calc-crc)
      (perform Corrupt)))
  (let ([ptype (load-be u8  s 4)]
        [flags (load-be u8  s 5)]
        [txid  (load-be u64 s 8)]
        [plen  (load-be u32 s 16)]
        [npid  (load-be u64 s 20)])
    (when (> ptype 7)
      (perform Corrupt))
    (when (> plen 4064)
      (perform Corrupt))
    (CowFrameHdr ptype flags txid plen npid)))

(define-fn (cow-frame-parse-header [page : (Ref Bytes)]) -> CowFrameHdr
  #:effects (Corrupt)
  (when (!= (bytes-len page) 4096)
    (perform Corrupt))
  (let ([calc-crc (bytes-crc32 page 4092)])
    (bytes-with-slice
      page
      (lambda ([s : (Ref (Slice u8 n))] [n : u64])
        (cow-frame-parse-header-slice s n calc-crc)))))

;; Fast header parser for an already-CRC32-verified immutable `CachedPage` in RAM
;; (still validates exact length, magic, page type, and payload bounds).
(define-fn (cow-frame-parse-header-verified-slice [s : (Ref (Slice u8 n))] [n : u64]) -> CowFrameHdr
  #:effects (Corrupt)
  (when (!= n 4096)
    (perform Corrupt))
  (let ([magic (load-be u32 s 0)])
    (when (!= magic #x4C4D4350)
      (perform Corrupt)))
  (let ([ptype (load-be u8  s 4)]
        [flags (load-be u8  s 5)]
        [txid  (load-be u64 s 8)]
        [plen  (load-be u32 s 16)]
        [npid  (load-be u64 s 20)])
    (when (> ptype 7)
      (perform Corrupt))
    (when (> plen 4064)
      (perform Corrupt))
    (CowFrameHdr ptype flags txid plen npid)))

(define-fn (cow-frame-parse-header-verified [page : (Ref Bytes)]) -> CowFrameHdr
  #:effects (Corrupt)
  (bytes-with-slice
    page
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (cow-frame-parse-header-verified-slice s n))))

(define-fn (cow-frame-append-payload! [dst : (Mut Bytes)]
                                      [page : (Ref Bytes)]
                                      [hdr : (Ref CowFrameHdr)]) -> Unit
  (let* ([plen    (zext u64 (field hdr payload-len))]
         [clamped (if (<= plen 4064) plen 4064)])
    (when (> clamped 0)
      (bytes-append-sub! dst page 28 clamped))))

;; ============================================================================
;; 2. Dual-Meta Header Page (`CowMetaHdr`, Pages 0 & 1)
;; ============================================================================
;;
;; Layout (exact 4096 bytes):
;;   [0..3]       magic            (u32 BE = #x4C4D434D "LMCM")
;;   [4..7]       format_ver       (u32 BE = 5)
;;   [8..15]      txid             (u64 BE)
;;   [16..23]     prev-txid        (u64 BE)
;;   [24..31]     catalog-pid      (u64 BE)
;;   [32..39]     catalog-txid     (u64 BE)
;;   [40..47]     freelist-pid     (u64 BE)
;;   [48..55]     freelist-txid    (u64 BE)
;;   [56..63]     next-page-id     (u64 BE, >= 2)
;;   [64..71]     next-rowid       (u64 BE)
;;   [72..79]     next-table-epoch (u64 BE)
;;   [80..87]     next-index-epoch (u64 BE)
;;   [88..95]     anchor txid + 1  (u64 BE; 0 = absent: files written before the anchor
;;                                  existed, and self-anchored metas, see below)
;;   [96..167]    the anchor's prev-txid, catalog-pid, catalog-txid, freelist-pid,
;;                freelist-txid, next-page-id, next-rowid, next-table-epoch, next-index-epoch
;;   [168..171]   current and anchor delta byte counts (u16 BE each)
;;   [172..2131]  current delta, zero-padded
;;   [2132..4091] anchor delta, zero-padded (empty if self-anchored)
;;   [4092..4095] crc32(bytes[0..4091]) (u32 BE)
;;
;; The anchor is a copy of the newest meta known durable, with all its pages, when this meta
;; was written. A meta written after its own pages were fsynced is its own anchor ("self-
;; anchored": VACUUM, close, recovery, new files). A commit that has not fsynced its pages yet
;; (`synchronous=FULL` before its single fsync, or `NORMAL`) names an older anchor. Commits
;; never reuse the anchor's pages (see `cow-alloc-begin-io`), so after a power loss, if a page
;; this meta references with a txid above the anchor's is missing, open restores the anchor
;; from this copy. `CowMetaHdr.synced-txid` is the anchor's txid (`txid` when self-anchored).

(define-struct CowMetaHdr #:layout c
  [txid             : u64]
  [prev-txid        : u64]
  [catalog-pid      : u64]
  [catalog-txid     : u64]
  [freelist-pid     : u64]
  [freelist-txid    : u64]
  [next-page-id     : u64]
  [next-rowid       : u64]
  [next-table-epoch : u64]
  [next-index-epoch : u64]
  [synced-txid      : u64]
  [delta            : Bytes])

;; Each header can still be a recovery anchor for a different catalog and
;; delta stream. Keep both independently bounded, even across a full flush.
(define-fn (COW_DELTA_CAP) -> u64
  1960)

;; A transaction batch either fits whole or falls back to a normal tree
;; flush. Each record includes the actual commit version, even when several
;; transactions share a publication. SSI and per-key version tests on a
;; reloaded tree must see exactly the versions seen by local readers.
(define-struct CowDelta #:layout c
  [enabled : bool]
  [data    : Bytes])

(define-effect (ReplayDelta [index? : bool] [deleted? : bool] [id : u32]
                            [key : i64] [data : (Ref Bytes)] [val : (Ref Bytes)] [ver : u64]) -> Unit #:call)

;; 24-byte header followed by row bytes (primary) or encoded key (index).
(define-fn (cow-delta-push! [d : (Mut CowDelta)]
                           [index? : bool] [deleted? : bool] [id : u32]
                           [key : i64] [data : (Ref Bytes)] [ver : u64]) -> Unit
  (when (field d enabled)
    (let ([n (bytes-len data)]
          [used (let-view ([b (field d data)]) (bytes-len b))])
      (if (or (> n (COW_DELTA_CAP)) (> (+ (+ used n) 24) (COW_DELTA_CAP)))
          (set-field! d enabled #f)
          (let-view #:mut ([out (field d data)])
            (let ([tmp (array-repeat (trunc u8 0) 24)])
              (let-view #:mut ([ms (array-slice tmp)])
                (store-be! u16 ms 0 (trunc u16 (if index? (if deleted? 3 2) (if deleted? 1 0))))
                (store-be! u16 ms 2 (trunc u16 n))
                (store-be! u32 ms 4 id)
                (store-be! i64 ms 8 key)
                (store-be! u64 ms 16 ver))
              (let-view ([rs (array-slice tmp)])
                (bytes-append-slice! out rs 24)))
            (bytes-append! out data))))))

;; Kind 4 (Format v6): 24-byte header + [klen : u16 BE] + key + val for payloaded KB+Tree puts
;; (clustered WITHOUT ROWID tables and inline vector deltas).
(define-fn (cow-delta-push-kv! [d : (Mut CowDelta)]
                               [id : u32] [rowid : i64]
                               [key : (Ref Bytes)] [val : (Ref Bytes)] [ver : u64]) -> Unit
  (when (field d enabled)
    (let ([kn   (bytes-len key)]
          [vn   (bytes-len val)]
          [used (let-view ([b (field d data)]) (bytes-len b))])
      (if (or (> kn (COW_DELTA_CAP))
              (> vn (COW_DELTA_CAP))
              (> (+ (+ (+ used 26) kn) vn) (COW_DELTA_CAP)))
          (set-field! d enabled #f)
          (let ([payload-len (+ (+ 2 kn) vn)])
            (let-view #:mut ([out (field d data)])
              (let ([tmp (array-repeat (trunc u8 0) 26)])
                (let-view #:mut ([ms (array-slice tmp)])
                  (store-be! u16 ms 0  (trunc u16 4))
                  (store-be! u16 ms 2  (trunc u16 payload-len))
                  (store-be! u32 ms 4  id)
                  (store-be! i64 ms 8  rowid)
                  (store-be! u64 ms 16 ver)
                  (store-be! u16 ms 24 (trunc u16 kn)))
                (let-view ([rs (array-slice tmp)])
                  (bytes-append-slice! out rs 26)))
              (bytes-append! out key)
              (bytes-append! out val)))))))

(define-fn (cow-delta-replay [hdr : (Ref CowMetaHdr)]) -> Unit
  #:effects (Corrupt ReplayDelta)
  (let ([last (field hdr txid)] [base (field hdr catalog-txid)])
    (let-view ([d (field hdr delta)])
      (bytes-with-slice d
        (lambda ([s : (Ref (Slice u8 n))] [n : u64])
          (let ([c (CowCursor 0)])
            (loop ([prev : u64 0])
              (if (< (field c pos) n)
                  (let* ([kind (read-u16-be s n c)]
                         [size (zext u64 (read-u16-be s n c))]
                         [id   (read-u32-be s n c)]
                         [key  (read-i64-be s n c)]
                         [ver  (read-u64-be s n c)])
                    (when (or (> kind 4) (<= ver base) (> ver last) (< ver prev)
                              (and (!= prev 0) (> (- ver prev) 1)))
                      (perform Corrupt))
                    (if (= kind 4)
                        (begin
                          (when (< size 2) (perform Corrupt))
                          (let ([klen (zext u64 (read-u16-be s n c))])
                            (when (> (+ 2 klen) size) (perform Corrupt))
                            (let* ([vlen   (- (- size 2) klen)]
                                   [kbytes (read-bytes-exact s n c klen)]
                                   [vbytes (read-bytes-exact s n c vlen)])
                              (perform ReplayDelta #t #f id key kbytes vbytes ver))))
                        (let ([data  (read-bytes-exact s n c size)]
                              [empty (bytes-empty)])
                          (perform ReplayDelta (>= kind 2) (or (= kind 1) (= kind 3)) id key data empty ver)))
                    (recur ver))
                  (when (and (> n 0) (!= prev last)) (perform Corrupt))))))))))

(define-fn (cow-meta-append-delta! [out : (Mut Bytes)] [d : (Ref Bytes)]) -> Unit
  (let ([n (bytes-len d)])
    (when (<= n 1960)
      (bytes-append! out d)
      (bytes-append-zeros! out (- 1960 n)))))

(define-fn (cow-meta-read-delta [s : (Ref (Slice u8 n))] [n : u64] [anchor? : bool]) -> Bytes
  #:effects (Corrupt)
  (when (!= n 4096) (perform Corrupt))
  (let ([len (zext u64 (if anchor? (load-be u16 s 170) (load-be u16 s 168)))])
    (when (> len 1960) (perform Corrupt))
    (if (= len 0)
        (bytes-empty)
        (if anchor?
            (let-view ([v (sub-slice s 2132 len)]) (bytes-from-slice v len))
            (let-view ([v (sub-slice s 172 len)]) (bytes-from-slice v len))))))

(define-fn (cow-meta-encode [hdr : (Ref CowMetaHdr)]) -> Bytes
  (cow-meta-encode-anchored hdr hdr))

;; Encode `hdr` with anchor `anc` (pass `hdr` itself for a self-anchored meta).
(define-fn (cow-meta-encode-anchored [hdr : (Ref CowMetaHdr)] [anc : (Ref CowMetaHdr)]) -> Bytes
  (let ([tmp (array-repeat (trunc u8 0) 172)]
        [out (bytes-with-cap 4096)]
        [self? (= (field anc txid) (field hdr txid))])
    (let-view #:mut ([ms (array-slice tmp)])
      (store-be! u32 ms 0  #x4C4D434D)
      (store-be! u32 ms 4  (COW_FORMAT_VERSION))
      (store-be! u64 ms 8  (field hdr txid))
      (store-be! u64 ms 16 (field hdr prev-txid))
      (store-be! u64 ms 24 (field hdr catalog-pid))
      (store-be! u64 ms 32 (field hdr catalog-txid))
      (store-be! u64 ms 40 (field hdr freelist-pid))
      (store-be! u64 ms 48 (field hdr freelist-txid))
      (store-be! u64 ms 56 (field hdr next-page-id))
      (store-be! u64 ms 64 (field hdr next-rowid))
      (store-be! u64 ms 72 (field hdr next-table-epoch))
      (store-be! u64 ms 80 (field hdr next-index-epoch))
      (let-view ([d (field hdr delta)])
        (store-be! u16 ms 168 (trunc u16 (bytes-len d))))
      (unless self?
        (let-view ([d (field anc delta)])
          (store-be! u16 ms 170 (trunc u16 (bytes-len d))))
        (store-be! u64 ms 88  (+ (field anc txid) 1))
        (store-be! u64 ms 96  (field anc prev-txid))
        (store-be! u64 ms 104 (field anc catalog-pid))
        (store-be! u64 ms 112 (field anc catalog-txid))
        (store-be! u64 ms 120 (field anc freelist-pid))
        (store-be! u64 ms 128 (field anc freelist-txid))
        (store-be! u64 ms 136 (field anc next-page-id))
        (store-be! u64 ms 144 (field anc next-rowid))
        (store-be! u64 ms 152 (field anc next-table-epoch))
        (store-be! u64 ms 160 (field anc next-index-epoch))))
    (let-view ([rs (array-slice tmp)])
      (bytes-append-slice! out rs 172))
    (let-view ([d (field hdr delta)]) (cow-meta-append-delta! out d))
    (if self?
        (bytes-append-zeros! out 1960)
        (let-view ([d (field anc delta)]) (cow-meta-append-delta! out d)))
    (let ([crc (bytes-crc32-all out)])
      (bytes-push-u32-be! out crc))
    out))

(define-fn (cow-meta-decode-slice [s : (Ref (Slice u8 n))]
                                  [n : u64]
                                  [calc-crc : u32]) -> CowMetaHdr
  #:effects (Corrupt)
  (when (!= n 4096)
    (perform Corrupt))
  (let ([magic (load-be u32 s 0)]
        [ver   (load-be u32 s 4)])
    (when (or (!= magic #x4C4D434D) (!= ver (COW_FORMAT_VERSION)))
      (perform Corrupt)))
  (let ([stored-crc (load-be u32 s 4092)])
    (when (!= stored-crc calc-crc)
      (perform Corrupt)))
  (let ([txid         (load-be u64 s 8)]
        [prev-txid    (load-be u64 s 16)]
        [cat-pid      (load-be u64 s 24)]
        [cat-txid     (load-be u64 s 32)]
        [free-pid     (load-be u64 s 40)]
        [free-txid    (load-be u64 s 48)]
        [next-pid     (load-be u64 s 56)]
        [next-rowid   (load-be u64 s 64)]
        [next-tepoch  (load-be u64 s 72)]
        [next-iepoch  (load-be u64 s 80)]
        [synced0      (load-be u64 s 88)])
    (when (< next-pid 2)
      (perform Corrupt))
    (CowMetaHdr txid prev-txid cat-pid cat-txid free-pid free-txid
                next-pid next-rowid next-tepoch next-iepoch
                (if (or (= synced0 0) (> (- synced0 1) txid)) txid (- synced0 1))
                (cow-meta-read-delta s n #f))))

;; The anchor of a meta page (the meta itself, as `CowMetaHdr`, when it is self-anchored).
;; The caller has already checked the page with `cow-meta-decode`.
(define-fn (cow-meta-decode-anchor-slice [s : (Ref (Slice u8 n))] [n : u64]) -> CowMetaHdr
  #:effects (Corrupt)
  (when (!= n 4096)
    (perform Corrupt))
  (let ([raw (load-be u64 s 88)]
        [txid (load-be u64 s 8)])
    (if (or (= raw 0) (> (- raw 1) txid))
        (CowMetaHdr txid (load-be u64 s 16) (load-be u64 s 24) (load-be u64 s 32)
                    (load-be u64 s 40) (load-be u64 s 48) (load-be u64 s 56)
                    (load-be u64 s 64) (load-be u64 s 72) (load-be u64 s 80) txid
                    (cow-meta-read-delta s n #f))
        (let ([atx (- raw 1)])
          (CowMetaHdr atx (load-be u64 s 96) (load-be u64 s 104) (load-be u64 s 112)
                      (load-be u64 s 120) (load-be u64 s 128) (load-be u64 s 136)
                      (load-be u64 s 144) (load-be u64 s 152) (load-be u64 s 160) atx
                      (cow-meta-read-delta s n #t))))))

(define-fn (cow-meta-decode-anchor [page : (Ref Bytes)]) -> CowMetaHdr
  #:effects (Corrupt)
  (bytes-with-slice
    page
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (cow-meta-decode-anchor-slice s n))))

(define-fn (cow-meta-decode [page : (Ref Bytes)]) -> CowMetaHdr
  #:effects (Corrupt)
  (when (!= (bytes-len page) 4096)
    (perform Corrupt))
  (let ([calc-crc (bytes-crc32 page 4092)])
    (bytes-with-slice
      page
      (lambda ([s : (Ref (Slice u8 n))] [n : u64])
        (cow-meta-decode-slice s n calc-crc)))))

(define-fn (cow-meta-valid? [page : (Ref Bytes)]) -> bool
  (handle
    (let ([_hdr (cow-meta-decode page)])
      #t)
    [(Corrupt) #f]))

;; ============================================================================
;; 3. Primary B+Tree Node Codecs (`CowBLeafData`, `CowBInternalData`)
;; ============================================================================

(define-struct CowBLeafData #:layout c
  #:invariant (<= count 64)
  [count    : u64]                  ; <= 64
  [max-ver  : u64]
  [keys     : (Array i64 64)]
  [val-offs : (Array u32 64)]
  [val-lens : (Array u32 64)]
  [vers     : (Array u64 64)]
  [payload  : Bytes])

(define-fn (bleaf-vals-linear? [d : (Ref CowBLeafData)] [cnt : u64]) -> bool
  #:requires (<= cnt 64)
  (let ([plen (with-view ([p d -> payload]) (bytes-len p))])
    (with-view ([offs d -> val-offs]
                [lens d -> val-lens])
      (loop ([i : u64 0] [expect-off : u64 0]) #:invariant (<= i cnt)
        (if (< i cnt)
            (let ([o (zext u64 (array-ref offs i))]
                  [l (zext u64 (array-ref lens i))])
              (if (and (= o expect-off) (and (<= expect-off plen) (<= l (- plen expect-off))))
                  (recur (+ i 1) (+ expect-off l))
                  #f))
            (<= expect-off plen))))))

;; Layout:
;;   [count : u16 BE][max-ver : u64 BE]
;;   for i in 0..count-1: [key : i64 BE][ver : u64 BE][vlen : u32 BE]
;;   [payload-len : u32 BE][payload bytes]
(define-fn (cow-bleaf-encode [d : (Ref CowBLeafData)]) -> Bytes
  (let* ([cnt    (field d count)]
         [plen   (with-view ([p d -> payload]) (bytes-len p))]
         [linear (bleaf-vals-linear? d cnt)]
         [repacked-plen
          (if linear
              plen
              (with-view ([offs d -> val-offs]
                          [lens d -> val-lens])
                (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i cnt)
                  (if (< i cnt)
                      (let ([cl (slot-clamped-len plen
                                                  (zext u64 (array-ref offs i))
                                                  (zext u64 (array-ref lens i)))])
                        (recur (+ i 1) (+ acc cl)))
                      acc))))]
         [total-cap (+ 14 (+ (* cnt 20) repacked-plen))]
         [out       (bytes-with-cap total-cap)])
    (let ([hdr (array-repeat (trunc u8 0) 10)])
      (let-view #:mut ([ms (array-slice hdr)])
        (store-be! u16 ms 0 (trunc u16 cnt))
        (store-be! u64 ms 2 (field d max-ver)))
      (let-view ([rs (array-slice hdr)])
        (bytes-append-slice! out rs 10)))
    (let ([slot (array-repeat (trunc u8 0) 20)])
      (with-view ([ks   d -> keys]
                  [vs   d -> vers]
                  [offs d -> val-offs]
                  [lens d -> val-lens])
        (for-index ([i cnt])
          (let ([vl (if linear
                        (array-ref lens i)
                        (trunc u32 (slot-clamped-len plen
                                                     (zext u64 (array-ref offs i))
                                                     (zext u64 (array-ref lens i)))))])
            (let-view #:mut ([ms (array-slice slot)])
              (store-be! i64 ms 0  (array-ref ks i))
              (store-be! u64 ms 8  (array-ref vs i))
              (store-be! u32 ms 16 vl))
            (let-view ([rs (array-slice slot)])
              (bytes-append-slice! out rs 20))))))
    (bytes-push-u32-be! out (trunc u32 repacked-plen))
    (if linear
        (with-view ([p d -> payload])
          (bytes-append! out p))
        (with-view ([offs d -> val-offs]
                    [lens d -> val-lens]
                    [p    d -> payload])
          (for-index ([i cnt])
            (let* ([o  (zext u64 (array-ref offs i))]
                   [l  (zext u64 (array-ref lens i))]
                   [cl (slot-clamped-len plen o l)])
              (when (> cl 0)
                (bytes-append-sub! out p o cl))))))
    out))

(define-fn (cow-bleaf-decode-slice [buf : (Ref (Slice u8 n))] [n : u64]) -> CowBLeafData
  #:effects (Corrupt)
  (let ([cur (CowCursor 0)])
    (let ([cnt (zext u64 (read-u16-be buf n cur))])
      (when (> cnt 64)
        (perform Corrupt))
      (let ([max-ver (read-u64-be buf n cur)]
            [out     (CowBLeafData cnt 0
                                   (array-repeat 0 64)
                                   (array-repeat 0 64)
                                   (array-repeat 0 64)
                                   (array-repeat 0 64)
                                   (bytes-empty))])
        (set-field! out max-ver max-ver)
        (let ([total-vlen
               (loop ([i : u64 0] [acc : u64 0])
                 #:invariant (and (<= i cnt) (<= acc #xFFFFFFFF))
                 (if (< i cnt)
                     (let ([k  (read-i64-be buf n cur)]
                           [v  (read-u64-be buf n cur)]
                           [vl (read-u32-be buf n cur)])
                       (let ([vl64 (zext u64 vl)])
                         (when (> vl64 (- #xFFFFFFFF acc))
                           (perform Corrupt))
                         (with-view #:mut ([ks out -> keys])     (array-set! ks i k))
                         (with-view #:mut ([vs out -> vers])     (array-set! vs i v))
                         (with-view #:mut ([os out -> val-offs]) (array-set! os i (trunc u32 acc)))
                         (with-view #:mut ([ls out -> val-lens]) (array-set! ls i vl))
                         (recur (+ i 1) (+ acc vl64))))
                     acc))])
          (let ([plen (zext u64 (read-u32-be buf n cur))])
            (when (> total-vlen plen)
              (perform Corrupt))
            (let ([p (read-bytes-exact buf n cur plen)])
              (when (!= (field cur pos) n)
                (perform Corrupt))
              (set-field! out payload p)
              out)))))))

(define-fn (cow-bleaf-decode [buf : (Ref Bytes)]) -> CowBLeafData
  #:effects (Corrupt)
  (bytes-with-slice
    buf
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (cow-bleaf-decode-slice s n))))

(define-struct CowBInternalData #:layout c
  #:invariant (<= count 32)
  [count          : u64]
  [subtree-count  : u64]
  [max-ver        : u64]
  [sep-keys       : (Array i64 31)]
  [child-counts   : (Array u64 32)]
  [child-pids     : (Array u64 32)]
  [child-txids    : (Array u64 32)]
  [child-max-vers : (Array u64 32)])

;; Layout:
;;   [count : u16 BE][subtree-count : u64 BE][max-ver : u64 BE]
;;   (count - 1) sep-keys (i64 BE)
;;   count tuples of (child-count : u64 BE, child-pid : u64 BE, child-txid : u64 BE, child-max-ver : u64 BE)
(define-fn (cow-binternal-encode [d : (Ref CowBInternalData)]) -> Bytes
  (let* ([cnt     (field d count)]
         [sep-cnt (sep-count-bounded cnt 31)]
         [out     (bytes-with-cap (+ 18 (+ (* sep-cnt 8) (* cnt 32))))])
    (let ([hdr (array-repeat (trunc u8 0) 18)])
      (let-view #:mut ([ms (array-slice hdr)])
        (store-be! u16 ms 0  (trunc u16 cnt))
        (store-be! u64 ms 2  (field d subtree-count))
        (store-be! u64 ms 10 (field d max-ver)))
      (let-view ([rs (array-slice hdr)])
        (bytes-append-slice! out rs 18)))
    (with-view ([seps d -> sep-keys])
      (for-index ([i sep-cnt])
        (bytes-push-i64-be! out (array-ref seps i))))
    (let ([tup (array-repeat (trunc u8 0) 32)])
      (with-view ([ccs  d -> child-counts]
                  [pids d -> child-pids]
                  [txs  d -> child-txids]
                  [mvs  d -> child-max-vers])
        (for-index ([i cnt])
          (let-view #:mut ([ms (array-slice tup)])
            (store-be! u64 ms 0  (array-ref ccs  i))
            (store-be! u64 ms 8  (array-ref pids i))
            (store-be! u64 ms 16 (array-ref txs  i))
            (store-be! u64 ms 24 (array-ref mvs  i)))
          (let-view ([rs (array-slice tup)])
            (bytes-append-slice! out rs 32)))))
    out))

(define-fn (cow-binternal-decode-slice [buf : (Ref (Slice u8 n))] [n : u64]) -> CowBInternalData
  #:effects (Corrupt)
  (let ([cur (CowCursor 0)])
    (let ([cnt (zext u64 (read-u16-be buf n cur))])
      (when (or (< cnt 1) (> cnt 32))
        (perform Corrupt))
      (let ([sub-cnt (read-u64-be buf n cur)]
            [max-ver (read-u64-be buf n cur)]
            [sep-cnt (- cnt 1)]
            [out     (CowBInternalData cnt 0 0
                                       (array-repeat 0 31)
                                       (array-repeat 0 32)
                                       (array-repeat 0 32)
                                       (array-repeat 0 32)
                                       (array-repeat 0 32))])
        (set-field! out subtree-count sub-cnt)
        (set-field! out max-ver max-ver)
        (for-index ([i sep-cnt])
          (let ([sk (read-i64-be buf n cur)])
            (with-view #:mut ([seps out -> sep-keys]) (array-set! seps i sk))))
        (let ([sum-cc
               (loop ([i : u64 0] [acc : u64 0])
                 #:invariant (and (<= i cnt) (<= acc sub-cnt))
                 (if (< i cnt)
                     (let ([cc   (read-u64-be buf n cur)]
                           [pid  (read-u64-be buf n cur)]
                           [txid (read-u64-be buf n cur)]
                           [mver (read-u64-be buf n cur)])
                       (when (> cc (- sub-cnt acc))
                         (perform Corrupt))
                       (with-view #:mut ([ccs  out -> child-counts])   (array-set! ccs  i cc))
                       (with-view #:mut ([pids out -> child-pids])     (array-set! pids i pid))
                       (with-view #:mut ([txs  out -> child-txids])    (array-set! txs  i txid))
                       (with-view #:mut ([mvs  out -> child-max-vers]) (array-set! mvs  i mver))
                       (recur (+ i 1) (+ acc cc)))
                     acc))])
          (when (!= sum-cc sub-cnt)
            (perform Corrupt))
          (when (!= (field cur pos) n)
            (perform Corrupt))
          out)))))

(define-fn (cow-binternal-decode [buf : (Ref Bytes)]) -> CowBInternalData
  #:effects (Corrupt)
  (bytes-with-slice
    buf
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (cow-binternal-decode-slice s n))))

;; ============================================================================
;; 4. Secondary KB+Tree Node Codecs (`CowKBLeafData`, `CowKBInternalData`)
;; ============================================================================

(define-struct CowKBLeafData #:layout c
  #:invariant (<= count 64)
  [count       : u64]               ; <= 64
  [max-ver     : u64]
  [prefix-len  : u16]
  [key-offs    : (Array u32 64)]
  [key-lens    : (Array u32 64)]
  [rowids      : (Array i64 64)]
  [val-offs    : (Array u32 64)]
  [val-lens    : (Array u32 64)]
  [vers        : (Array u64 64)]
  [key-payload : Bytes]
  [val-payload : Bytes])

(define-fn (kbleaf-keys-linear? [d : (Ref CowKBLeafData)] [cnt : u64]) -> bool
  #:requires (<= cnt 64)
  (let ([plen (with-view ([p d -> key-payload]) (bytes-len p))])
    (with-view ([offs d -> key-offs]
                [lens d -> key-lens])
      (loop ([i : u64 0] [expect-off : u64 0]) #:invariant (<= i cnt)
        (if (< i cnt)
            (let ([o (zext u64 (array-ref offs i))]
                  [l (zext u64 (array-ref lens i))])
              (if (and (= o expect-off) (and (<= expect-off plen) (<= l (- plen expect-off))))
                  (recur (+ i 1) (+ expect-off l))
                  #f))
            (<= expect-off plen))))))

(define-fn (kbleaf-vals-linear? [d : (Ref CowKBLeafData)] [cnt : u64]) -> bool
  #:requires (<= cnt 64)
  (let ([plen (with-view ([p d -> val-payload]) (bytes-len p))])
    (with-view ([offs d -> val-offs]
                [lens d -> val-lens])
      (loop ([i : u64 0] [expect-off : u64 0]) #:invariant (<= i cnt)
        (if (< i cnt)
            (let ([o (zext u64 (array-ref offs i))]
                  [l (zext u64 (array-ref lens i))])
              (if (and (= o expect-off) (and (<= expect-off plen) (<= l (- plen expect-off))))
                  (recur (+ i 1) (+ expect-off l))
                  #f))
            (<= expect-off plen))))))

;; Layout:
;;   [count : u16 BE][prefix-len : u16 BE][max-ver : u64 BE]
;;   for i in 0..count-1: [rowid : i64 BE][ver : u64 BE][klen : u32 BE][vlen : u32 BE]
;;   [kp-len : u32 BE][key-payload bytes]
;;   [vp-len : u32 BE][val-payload bytes]
(define-fn (cow-kbleaf-encode [d : (Ref CowKBLeafData)]) -> Bytes
  (let* ([cnt     (field d count)]
         [kplen   (with-view ([p d -> key-payload]) (bytes-len p))]
         [vplen   (with-view ([p d -> val-payload]) (bytes-len p))]
         [klinear (kbleaf-keys-linear? d cnt)]
         [vlinear (kbleaf-vals-linear? d cnt)]
         [out-kplen
          (if klinear
              kplen
              (with-view ([offs d -> key-offs]
                          [lens d -> key-lens])
                (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i cnt)
                  (if (< i cnt)
                      (let ([cl (slot-clamped-len kplen
                                                  (zext u64 (array-ref offs i))
                                                  (zext u64 (array-ref lens i)))])
                        (recur (+ i 1) (+ acc cl)))
                      acc))))]
         [out-vplen
          (if vlinear
              vplen
              (with-view ([offs d -> val-offs]
                          [lens d -> val-lens])
                (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i cnt)
                  (if (< i cnt)
                      (let ([cl (slot-clamped-len vplen
                                                  (zext u64 (array-ref offs i))
                                                  (zext u64 (array-ref lens i)))])
                        (recur (+ i 1) (+ acc cl)))
                      acc))))]
         [out (bytes-with-cap (+ 20 (+ (* cnt 24) (+ out-kplen out-vplen))))])
    (let ([hdr (array-repeat (trunc u8 0) 12)])
      (let-view #:mut ([ms (array-slice hdr)])
        (store-be! u16 ms 0 (trunc u16 cnt))
        (store-be! u16 ms 2 (field d prefix-len))
        (store-be! u64 ms 4 (field d max-ver)))
      (let-view ([rs (array-slice hdr)])
        (bytes-append-slice! out rs 12)))
    (let ([slot (array-repeat (trunc u8 0) 24)])
      (with-view ([rids  d -> rowids]
                  [vs    d -> vers]
                  [koffs d -> key-offs]
                  [klens d -> key-lens]
                  [voffs d -> val-offs]
                  [vlens d -> val-lens])
        (for-index ([i cnt])
          (let ([kl (if klinear
                        (array-ref klens i)
                        (trunc u32 (slot-clamped-len kplen
                                                     (zext u64 (array-ref koffs i))
                                                     (zext u64 (array-ref klens i)))))]
                [vl (if vlinear
                        (array-ref vlens i)
                        (trunc u32 (slot-clamped-len vplen
                                                     (zext u64 (array-ref voffs i))
                                                     (zext u64 (array-ref vlens i)))))])
            (let-view #:mut ([ms (array-slice slot)])
              (store-be! i64 ms 0  (array-ref rids i))
              (store-be! u64 ms 8  (array-ref vs   i))
              (store-be! u32 ms 16 kl)
              (store-be! u32 ms 20 vl))
            (let-view ([rs (array-slice slot)])
              (bytes-append-slice! out rs 24))))))
    (bytes-push-u32-be! out (trunc u32 out-kplen))
    (if klinear
        (with-view ([kp d -> key-payload])
          (bytes-append! out kp))
        (with-view ([koffs d -> key-offs]
                    [klens d -> key-lens]
                    [kp    d -> key-payload])
          (for-index ([i cnt])
            (let* ([o  (zext u64 (array-ref koffs i))]
                   [l  (zext u64 (array-ref klens i))]
                   [cl (slot-clamped-len kplen o l)])
              (when (> cl 0)
                (bytes-append-sub! out kp o cl))))))
    (bytes-push-u32-be! out (trunc u32 out-vplen))
    (if vlinear
        (with-view ([vp d -> val-payload])
          (bytes-append! out vp))
        (with-view ([voffs d -> val-offs]
                    [vlens d -> val-lens]
                    [vp    d -> val-payload])
          (for-index ([i cnt])
            (let* ([o  (zext u64 (array-ref voffs i))]
                   [l  (zext u64 (array-ref vlens i))]
                   [cl (slot-clamped-len vplen o l)])
              (when (> cl 0)
                (bytes-append-sub! out vp o cl))))))
    out))

(define-fn (cow-kbleaf-decode-slice [buf : (Ref (Slice u8 n))] [n : u64]) -> CowKBLeafData
  #:effects (Corrupt)
  (let ([cur (CowCursor 0)])
    (let ([cnt (zext u64 (read-u16-be buf n cur))])
      (when (> cnt 64)
        (perform Corrupt))
      (let ([plen-u16 (read-u16-be buf n cur)]
            [max-ver  (read-u64-be buf n cur)]
            [out      (CowKBLeafData cnt 0 0
                                     (array-repeat 0 64)
                                     (array-repeat 0 64)
                                     (array-repeat 0 64)
                                     (array-repeat 0 64)
                                     (array-repeat 0 64)
                                     (array-repeat 0 64)
                                     (bytes-empty)
                                     (bytes-empty))])
        (set-field! out max-ver max-ver)
        (set-field! out prefix-len plen-u16)
        (let ([totals
               (loop ([i : u64 0] [kacc : u64 0] [vacc : u64 0])
                 #:invariant (and (<= i cnt)
                                  (and (<= kacc #xFFFFFFFF) (<= vacc #xFFFFFFFF)))
                 (if (< i cnt)
                     (let ([rid (read-i64-be buf n cur)]
                           [ver (read-u64-be buf n cur)]
                           [kl  (read-u32-be buf n cur)]
                           [vl  (read-u32-be buf n cur)])
                       (let ([kl64 (zext u64 kl)]
                             [vl64 (zext u64 vl)])
                         (when (> kl64 (- #xFFFFFFFF kacc))
                           (perform Corrupt))
                         (when (> vl64 (- #xFFFFFFFF vacc))
                           (perform Corrupt))
                         (with-view #:mut ([rs out -> rowids])   (array-set! rs i rid))
                         (with-view #:mut ([vs out -> vers])     (array-set! vs i ver))
                         (with-view #:mut ([ko out -> key-offs]) (array-set! ko i (trunc u32 kacc)))
                         (with-view #:mut ([kl-a out -> key-lens]) (array-set! kl-a i kl))
                         (with-view #:mut ([vo out -> val-offs]) (array-set! vo i (trunc u32 vacc)))
                         (with-view #:mut ([vl-a out -> val-lens]) (array-set! vl-a i vl))
                         (recur (+ i 1) (+ kacc kl64) (+ vacc vl64))))
                     (PairU64 kacc vacc)))])
          (let ([kp-len (zext u64 (read-u32-be buf n cur))])
            (when (> (field totals a) kp-len)
              (perform Corrupt))
            (let ([kp     (read-bytes-exact buf n cur kp-len)]
                  [vp-len (zext u64 (read-u32-be buf n cur))])
              (when (> (field totals b) vp-len)
                (perform Corrupt))
              (let ([vp (read-bytes-exact buf n cur vp-len)])
                (when (!= (field cur pos) n)
                  (perform Corrupt))
                (set-field! out key-payload kp)
                (set-field! out val-payload vp)
                out))))))))

(define-fn (cow-kbleaf-decode [buf : (Ref Bytes)]) -> CowKBLeafData
  #:effects (Corrupt)
  (bytes-with-slice
    buf
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (cow-kbleaf-decode-slice s n))))

(define-struct CowKBInternalData #:layout c
  #:invariant (<= count 16)
  [count          : u64]
  [subtree-count  : u64]
  [max-ver        : u64]
  [prefix-len     : u16]
  [sep-offs       : (Array u32 15)]
  [sep-lens       : (Array u32 15)]
  [sep-payload    : Bytes]
  [child-counts   : (Array u64 16)]
  [child-pids     : (Array u64 16)]
  [child-txids    : (Array u64 16)]
  [child-max-vers : (Array u64 16)])

(define-fn (kbinternal-seps-linear? [d : (Ref CowKBInternalData)] [sep-cnt : u64]) -> bool
  #:requires (<= sep-cnt 15)
  (let ([plen (with-view ([p d -> sep-payload]) (bytes-len p))])
    (with-view ([offs d -> sep-offs]
                [lens d -> sep-lens])
      (loop ([i : u64 0] [expect-off : u64 0]) #:invariant (<= i sep-cnt)
        (if (< i sep-cnt)
            (let ([o (zext u64 (array-ref offs i))]
                  [l (zext u64 (array-ref lens i))])
              (if (and (= o expect-off) (and (<= expect-off plen) (<= l (- plen expect-off))))
                  (recur (+ i 1) (+ expect-off l))
                  #f))
            (<= expect-off plen))))))

;; Layout:
;;   [count : u16 BE][prefix-len : u16 BE][subtree-count : u64 BE][max-ver : u64 BE]
;;   (count - 1) sep-lens (u32 BE)
;;   [sep-payload-len : u32 BE][sep-payload bytes]
;;   count tuples of (child-count : u64 BE, child-pid : u64 BE, child-txid : u64 BE, child-max-ver : u64 BE)
(define-fn (cow-kbinternal-encode [d : (Ref CowKBInternalData)]) -> Bytes
  (let* ([cnt     (field d count)]
         [sep-cnt (sep-count-bounded cnt 15)]
         [splen   (with-view ([p d -> sep-payload]) (bytes-len p))]
         [linear  (kbinternal-seps-linear? d sep-cnt)]
         [out-splen
          (if linear
              splen
              (with-view ([offs d -> sep-offs]
                          [lens d -> sep-lens])
                (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i sep-cnt)
                  (if (< i sep-cnt)
                      (let ([cl (slot-clamped-len splen
                                                  (zext u64 (array-ref offs i))
                                                  (zext u64 (array-ref lens i)))])
                        (recur (+ i 1) (+ acc cl)))
                      acc))))]
         [out (bytes-with-cap (+ 24 (+ (* sep-cnt 4) (+ out-splen (* cnt 32)))))])
    (let ([hdr (array-repeat (trunc u8 0) 20)])
      (let-view #:mut ([ms (array-slice hdr)])
        (store-be! u16 ms 0  (trunc u16 cnt))
        (store-be! u16 ms 2  (field d prefix-len))
        (store-be! u64 ms 4  (field d subtree-count))
        (store-be! u64 ms 12 (field d max-ver)))
      (let-view ([rs (array-slice hdr)])
        (bytes-append-slice! out rs 20)))
    (with-view ([soffs d -> sep-offs]
                [slens d -> sep-lens])
      (for-index ([i sep-cnt])
        (let ([sl (if linear
                      (array-ref slens i)
                      (trunc u32 (slot-clamped-len splen
                                                   (zext u64 (array-ref soffs i))
                                                   (zext u64 (array-ref slens i)))))])
          (bytes-push-u32-be! out sl))))
    (bytes-push-u32-be! out (trunc u32 out-splen))
    (if linear
        (with-view ([sp d -> sep-payload])
          (bytes-append! out sp))
        (with-view ([soffs d -> sep-offs]
                    [slens d -> sep-lens]
                    [sp    d -> sep-payload])
          (for-index ([i sep-cnt])
            (let* ([o  (zext u64 (array-ref soffs i))]
                   [l  (zext u64 (array-ref slens i))]
                   [cl (slot-clamped-len splen o l)])
              (when (> cl 0)
                (bytes-append-sub! out sp o cl))))))
    (let ([tup (array-repeat (trunc u8 0) 32)])
      (with-view ([ccs  d -> child-counts]
                  [pids d -> child-pids]
                  [txs  d -> child-txids]
                  [mvs  d -> child-max-vers])
        (for-index ([i cnt])
          (let-view #:mut ([ms (array-slice tup)])
            (store-be! u64 ms 0  (array-ref ccs  i))
            (store-be! u64 ms 8  (array-ref pids i))
            (store-be! u64 ms 16 (array-ref txs  i))
            (store-be! u64 ms 24 (array-ref mvs  i)))
          (let-view ([rs (array-slice tup)])
            (bytes-append-slice! out rs 32)))))
    out))

(define-fn (cow-kbinternal-decode-slice [buf : (Ref (Slice u8 n))] [n : u64]) -> CowKBInternalData
  #:effects (Corrupt)
  (let ([cur (CowCursor 0)])
    (let ([cnt (zext u64 (read-u16-be buf n cur))])
      (when (or (< cnt 1) (> cnt 16))
        (perform Corrupt))
      (let ([plen-u16 (read-u16-be buf n cur)]
            [sub-cnt  (read-u64-be buf n cur)]
            [max-ver  (read-u64-be buf n cur)]
            [sep-cnt  (- cnt 1)]
            [out      (CowKBInternalData cnt 0 0 0
                                         (array-repeat 0 15)
                                         (array-repeat 0 15)
                                         (bytes-empty)
                                         (array-repeat 0 16)
                                         (array-repeat 0 16)
                                         (array-repeat 0 16)
                                         (array-repeat 0 16))])
        (set-field! out subtree-count sub-cnt)
        (set-field! out max-ver max-ver)
        (set-field! out prefix-len plen-u16)
        (let ([total-slen
               (loop ([i : u64 0] [acc : u64 0])
                 #:invariant (and (<= i sep-cnt) (<= acc #xFFFFFFFF))
                 (if (< i sep-cnt)
                     (let ([sl (read-u32-be buf n cur)])
                       (let ([sl64 (zext u64 sl)])
                         (when (> sl64 (- #xFFFFFFFF acc))
                           (perform Corrupt))
                         (with-view #:mut ([so out -> sep-offs]) (array-set! so i (trunc u32 acc)))
                         (with-view #:mut ([sl-a out -> sep-lens]) (array-set! sl-a i sl))
                         (recur (+ i 1) (+ acc sl64))))
                     acc))])
          (let ([sp-len (zext u64 (read-u32-be buf n cur))])
            (when (> total-slen sp-len)
              (perform Corrupt))
            (let ([sp (read-bytes-exact buf n cur sp-len)])
              (set-field! out sep-payload sp)
              (let ([sum-cc
                     (loop ([i : u64 0] [acc : u64 0])
                       #:invariant (and (<= i cnt) (<= acc sub-cnt))
                       (if (< i cnt)
                           (let ([cc   (read-u64-be buf n cur)]
                                 [pid  (read-u64-be buf n cur)]
                                 [txid (read-u64-be buf n cur)]
                                 [mver (read-u64-be buf n cur)])
                             (when (> cc (- sub-cnt acc))
                               (perform Corrupt))
                             (with-view #:mut ([ccs  out -> child-counts])   (array-set! ccs  i cc))
                             (with-view #:mut ([pids out -> child-pids])     (array-set! pids i pid))
                             (with-view #:mut ([txs  out -> child-txids])    (array-set! txs  i txid))
                             (with-view #:mut ([mvs  out -> child-max-vers]) (array-set! mvs  i mver))
                             (recur (+ i 1) (+ acc cc)))
                           acc))])
                (when (!= sum-cc sub-cnt)
                  (perform Corrupt))
                (when (!= (field cur pos) n)
                  (perform Corrupt))
                out))))))))

(define-fn (cow-kbinternal-decode [buf : (Ref Bytes)]) -> CowKBInternalData
  #:effects (Corrupt)
  (bytes-with-slice
    buf
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (cow-kbinternal-decode-slice s n))))

;; ============================================================================
;; 5. Catalog Page & Epoch-Gated Freelist Page Codecs
;; ============================================================================

(define-struct CowCatalogTable #:layout c
  [table-id      : u32]
  [table-epoch   : u64]
  [name          : Bytes]
  [schema-blob   : Bytes]
  [root-pid      : u64]
  [root-txid     : u64]
  [root-count    : u64]
  [root-max-ver  : u64])

(define-struct CowCatalogIndex #:layout c
  [index-id      : u32]
  [index-epoch   : u64]
  [table-id      : u32]
  [flags         : u8]
  [name          : Bytes]
  [sql           : Bytes]
  [root-pid      : u64]
  [root-txid     : u64]
  [root-count    : u64]
  [root-max-ver  : u64])

(define-struct CowCatalogData #:layout c
  [table-count : u32]
  [index-count : u32]
  [tables      : (Vec CowCatalogTable)]
  [indexes     : (Vec CowCatalogIndex)])

(define-fn (encode-catalog-table! [out : (Mut Bytes)] [t : (Ref CowCatalogTable)]) -> Unit
  (let ([hdr (array-repeat (trunc u8 0) 44)])
    (let-view #:mut ([ms (array-slice hdr)])
      (store-be! u32 ms 0  (field t table-id))
      (store-be! u64 ms 4  (field t table-epoch))
      (store-be! u64 ms 12 (field t root-pid))
      (store-be! u64 ms 20 (field t root-txid))
      (store-be! u64 ms 28 (field t root-count))
      (store-be! u64 ms 36 (field t root-max-ver)))
    (let-view ([rs (array-slice hdr)])
      (bytes-append-slice! out rs 44)))
  (with-view ([nm t -> name]
              [sb t -> schema-blob])
    (bytes-push-len-bytes! out nm)
    (bytes-push-len-bytes! out sb)))

(define-fn (encode-catalog-index! [out : (Mut Bytes)] [idx : (Ref CowCatalogIndex)]) -> Unit
  (let ([hdr (array-repeat (trunc u8 0) 49)])
    (let-view #:mut ([ms (array-slice hdr)])
      (store-be! u32 ms 0  (field idx index-id))
      (store-be! u64 ms 4  (field idx index-epoch))
      (store-be! u32 ms 12 (field idx table-id))
      (store-be! u64 ms 16 (field idx root-pid))
      (store-be! u64 ms 24 (field idx root-txid))
      (store-be! u64 ms 32 (field idx root-count))
      (store-be! u64 ms 40 (field idx root-max-ver))
      (slice-set! ms 48 (field idx flags)))
    (let-view ([rs (array-slice hdr)])
      (bytes-append-slice! out rs 49)))
  (with-view ([nm idx -> name]
              [sq idx -> sql])
    (bytes-push-len-bytes! out nm)
    (bytes-push-len-bytes! out sq)))

(define-fn (encode-catalog-tables! [out : (Mut Bytes)] [ts : (Ref (Vec CowCatalogTable))]) -> Unit
  (vec-with-slice
    ts
    (lambda ([s : (Ref (Slice CowCatalogTable n))] [n : u64])
      (for-index ([i n])
        (let-view ([t (slice-at s i)])
          (encode-catalog-table! out t)))
      (void))))

(define-fn (encode-catalog-indexes! [out : (Mut Bytes)] [is : (Ref (Vec CowCatalogIndex))]) -> Unit
  (vec-with-slice
    is
    (lambda ([s : (Ref (Slice CowCatalogIndex n))] [n : u64])
      (for-index ([i n])
        (let-view ([idx (slice-at s i)])
          (encode-catalog-index! out idx)))
      (void))))

;; Layout:
;;   [table-count : u32 BE][index-count : u32 BE]
;;   for each table:
;;     [table-id:u32][table-epoch:u64][root-pid:u64][root-txid:u64][root-count:u64][root-max-ver:u64]
;;     [name-len:u32][name][schema-len:u32][schema-blob]
;;   for each index:
;;     [index-id:u32][index-epoch:u64][table-id:u32][root-pid:u64][root-txid:u64][root-count:u64][root-max-ver:u64]
;;     [name-len:u32][name][sql-len:u32][sql]
(define-fn (cow-catalog-encode [cat : (Ref CowCatalogData)]) -> Bytes
  (let* ([tcnt (with-view ([ts cat -> tables])  (vec-len ts))]
         [icnt (with-view ([is cat -> indexes]) (vec-len is))]
         [out  (bytes-with-cap (+ 8 (+ (* tcnt 64) (* icnt 64))))])
    (bytes-push-u32-be! out (trunc u32 tcnt))
    (bytes-push-u32-be! out (trunc u32 icnt))
    (with-view ([ts cat -> tables])
      (encode-catalog-tables! out ts))
    (with-view ([is cat -> indexes])
      (encode-catalog-indexes! out is))
    out))

(define-fn (cow-catalog-decode-slice [buf : (Ref (Slice u8 n))] [n : u64]) -> CowCatalogData
  #:effects (Corrupt)
  (let ([cur (CowCursor 0)])
    (let ([tcnt-u32 (read-u32-be buf n cur)]
          [icnt-u32 (read-u32-be buf n cur)])
      (let* ([tcnt (zext u64 tcnt-u32)]
             [icnt (zext u64 icnt-u32)]
             [p    (field cur pos)]
             [rem  (if (<= p n) (- n p) 0)])
        ;; Minimum encoded size is 52 bytes per table or index; bounds pre-allocation against OOM.
        (when (> (+ tcnt icnt) (/ rem 52))
          (perform Corrupt))
        (let ([tables  : (Vec CowCatalogTable) (vec-with-cap tcnt)]
              [indexes : (Vec CowCatalogIndex) (vec-with-cap icnt)])
          (for-index ([_i tcnt])
            (let ([tid    (read-u32-be buf n cur)]
                  [tepoch (read-u64-be buf n cur)]
                  [rpid   (read-u64-be buf n cur)]
                  [rtxid  (read-u64-be buf n cur)]
                  [rcnt   (read-u64-be buf n cur)]
                  [rmver  (read-u64-be buf n cur)]
                  [nm     (read-bytes-len-prefixed buf n cur)]
                  [sb     (read-bytes-len-prefixed buf n cur)])
              (vec-push! tables (CowCatalogTable tid tepoch nm sb rpid rtxid rcnt rmver))))
          (for-index ([_j icnt])
            (let ([iid    (read-u32-be buf n cur)]
                  [iepoch (read-u64-be buf n cur)]
                  [tid    (read-u32-be buf n cur)]
                  [rpid   (read-u64-be buf n cur)]
                  [rtxid  (read-u64-be buf n cur)]
                  [rcnt   (read-u64-be buf n cur)]
                  [rmver  (read-u64-be buf n cur)]
                  [iflags (read-u8 buf n cur)]
                  [nm     (read-bytes-len-prefixed buf n cur)]
                  [sq     (read-bytes-len-prefixed buf n cur)])
              (vec-push! indexes (CowCatalogIndex iid iepoch tid iflags nm sq rpid rtxid rcnt rmver))))
          (when (!= (field cur pos) n)
            (perform Corrupt))
          (CowCatalogData tcnt-u32 icnt-u32 tables indexes))))))

(define-fn (cow-catalog-decode [buf : (Ref Bytes)]) -> CowCatalogData
  #:effects (Corrupt)
  (bytes-with-slice
    buf
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (cow-catalog-decode-slice s n))))

(define-struct CowFreedPage #:layout c
  [pid        : u64]
  [retired-at : u64])

(define-fn (encode-freelist-entries-range! [out : (Mut Bytes)]
                                           [entries : (Ref (Vec CowFreedPage))]
                                           [start : u64]
                                           [end : u64]) -> Unit
  (let ([rec (array-repeat (trunc u8 0) 16)])
    (vec-with-slice
      entries
      (lambda ([s : (Ref (Slice CowFreedPage n))] [n : u64])
        (let* ([hi (if (<= end n) end n)]
               [lo (if (<= start hi) start hi)])
          (loop ([i : u64 lo]) #:invariant (<= i hi)
            (when (< i hi)
              (let-view ([e (slice-at s i)])
                (let-view #:mut ([ms (array-slice rec)])
                  (store-be! u64 ms 0 (field e pid))
                  (store-be! u64 ms 8 (field e retired-at)))
                (let-view ([rs (array-slice rec)])
                  (bytes-append-slice! out rs 16)))
              (recur (+ i 1))))
          (void))))))

(define-fn (encode-freelist-entries! [out : (Mut Bytes)] [entries : (Ref (Vec CowFreedPage))]) -> Unit
  (encode-freelist-entries-range! out entries 0 (vec-len entries)))

;; Layout:
;;   [count : u32 BE]
;;   for i in 0..count-1: [pid : u64 BE][retired-at : u64 BE]
(define-fn (cow-freelist-encode [entries : (Ref (Vec CowFreedPage))]) -> Bytes
  (let* ([cnt (vec-len entries)]
         [out (bytes-with-cap (+ 4 (* cnt 16)))])
    (bytes-push-u32-be! out (trunc u32 cnt))
    (encode-freelist-entries! out entries)
    out))

(define-fn (cow-freelist-decode-slice [buf : (Ref (Slice u8 n))] [n : u64]) -> (Vec CowFreedPage)
  #:effects (Corrupt)
  (let ([cur (CowCursor 0)])
    (let* ([cnt (zext u64 (read-u32-be buf n cur))]
           [p   (field cur pos)]
           [rem (if (<= p n) (- n p) 0)])
      (when (or (> cnt (/ rem 16)) (!= (* cnt 16) rem))
        (perform Corrupt))
      (let ([out : (Vec CowFreedPage) (vec-with-cap cnt)])
        (for-index ([_i cnt])
          (let ([pid (read-u64-be buf n cur)]
                [ret (read-u64-be buf n cur)])
            (vec-push! out (CowFreedPage pid ret))))
        (when (!= (field cur pos) n)
          (perform Corrupt))
        out))))

(define-fn (cow-freelist-decode [buf : (Ref Bytes)]) -> (Vec CowFreedPage)
  #:effects (Corrupt)
  (bytes-with-slice
    buf
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (cow-freelist-decode-slice s n))))

;; ============================================================================
;; V2 Chunked Persistent-Queue Freelist Codec (Local-File O(1) Commits)
;; ============================================================================
;;
;; Stored inside standard `COW_PT_FREELIST` (6) single-frame pages (<= 4060 B).
;; Distinguished from legacy flat freelist chains & object-store segment lists
;; by the leading sentinel u32 `#xFFFFFFFF` (impossible as a legacy entry count).
;;
;; V2 Root (60 + count*16 bytes, count <= 250 -> <= 4060 <= 4064 bytes):
;;   [0..3]   magic           = #xFFFFFFFF (u32 BE)
;;   [4..5]   version         = 1          (u16 BE)
;;   [6..7]   kind            = 1 (ROOT)   (u16 BE)
;;   [8..15]  front-pid       (u64 BE, oldest-first sealed block chain or 0)
;;   [16..23] front-txid      (u64 BE)
;;   [24..31] front-chain-min (u64 BE, min retired-at across entire front chain)
;;   [32..39] back-pid        (u64 BE, newest-first sealed block chain or 0)
;;   [40..47] back-txid       (u64 BE)
;;   [48..55] back-chain-min  (u64 BE, min retired-at across entire back chain)
;;   [56..57] count           (u16 BE, 0..250)
;;   [58..59] reserved        = 0 (u16 BE)
;;   [60..]   entries[0..count-1]: [pid : u64 BE][retired-at : u64 BE]
;;
;; V2 Block (44 + count*16 bytes, 1 <= count <= 251 -> <= 4060 <= 4064 bytes):
;;   [0..3]   magic          = #xFFFFFFFF (u32 BE)
;;   [4..5]   version        = 1          (u16 BE)
;;   [6..7]   kind           = 2 (BLOCK)  (u16 BE)
;;   [8..15]  next-pid       (u64 BE, next sealed block or 0)
;;   [16..23] next-txid      (u64 BE)
;;   [24..31] chain-min      (u64 BE, min retired-at across this block + tail)
;;   [32..39] next-chain-min (u64 BE, chain-min of next block or 0)
;;   [40..41] count          (u16 BE, 1..251)
;;   [42..43] reserved       = 0 (u16 BE)
;;   [44..]   entries[0..count-1]: [pid : u64 BE][retired-at : u64 BE]

(define-fn (COW_FREELIST_V2_MAGIC) -> u32
  #:ensures (= result #xFFFFFFFF)
  #xFFFFFFFF)

(define-fn (COW_FREELIST_V2_VERSION) -> u16
  #:ensures (= result 1)
  1)

(define-fn (COW_FREELIST_V2_KIND_ROOT) -> u16
  #:ensures (= result 1)
  1)

(define-fn (COW_FREELIST_V2_KIND_BLOCK) -> u16
  #:ensures (= result 2)
  2)

(define-fn (COW_FREELIST_V2_ROOT_CAP) -> u64
  #:ensures (= result 250)
  250)

(define-fn (COW_FREELIST_V2_BLOCK_CAP) -> u64
  #:ensures (= result 251)
  251)

(define-struct CowFreelistV2Root #:layout c
  [front-pid       : u64]
  [front-txid      : u64]
  [front-chain-min : u64]
  [back-pid        : u64]
  [back-txid       : u64]
  [back-chain-min  : u64]
  [entries         : (Vec CowFreedPage)])

(define-struct CowFreelistV2Block #:layout c
  [next-pid       : u64]
  [next-txid      : u64]
  [chain-min      : u64]
  [next-chain-min : u64]
  [entries        : (Vec CowFreedPage)])

(define-fn (cow-freelist-is-v2? [buf : (Ref Bytes)]) -> bool
  (bytes-with-slice #:types (bool) buf
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (and (>= n 8)
           (= (load-be u32 s 0) (COW_FREELIST_V2_MAGIC))))))

(define-fn (cow-freelist-v2-encode-root [front-pid : u64]
                                        [front-txid : u64]
                                        [front-chain-min : u64]
                                        [back-pid : u64]
                                        [back-txid : u64]
                                        [back-chain-min : u64]
                                        [entries : (Ref (Vec CowFreedPage))]) -> Bytes
  (let* ([cnt0 (vec-len entries)]
         [cnt  (if (<= cnt0 (COW_FREELIST_V2_ROOT_CAP)) cnt0 (COW_FREELIST_V2_ROOT_CAP))]
         [out  (bytes-with-cap (+ 60 (* cnt 16)))])
    (bytes-push-u32-be! out (COW_FREELIST_V2_MAGIC))
    (bytes-push-u16-be! out (COW_FREELIST_V2_VERSION))
    (bytes-push-u16-be! out (COW_FREELIST_V2_KIND_ROOT))
    (bytes-push-u64-be! out front-pid)
    (bytes-push-u64-be! out front-txid)
    (bytes-push-u64-be! out front-chain-min)
    (bytes-push-u64-be! out back-pid)
    (bytes-push-u64-be! out back-txid)
    (bytes-push-u64-be! out back-chain-min)
    (bytes-push-u16-be! out (trunc u16 cnt))
    (bytes-push-u16-be! out (trunc u16 0))
    (encode-freelist-entries-range! out entries 0 cnt)
    out))

(define-fn (cow-freelist-v2-decode-root-slice [buf : (Ref (Slice u8 n))] [n : u64]) -> CowFreelistV2Root
  #:effects (Corrupt)
  (let ([cur (CowCursor 0)])
    (let* ([magic (read-u32-be buf n cur)]
           [ver   (read-u16-be buf n cur)]
           [kind  (read-u16-be buf n cur)])
      (when (or (!= magic (COW_FREELIST_V2_MAGIC))
                (!= ver (COW_FREELIST_V2_VERSION))
                (!= kind (COW_FREELIST_V2_KIND_ROOT)))
        (perform Corrupt))
      (let* ([fpid (read-u64-be buf n cur)]
             [ftx  (read-u64-be buf n cur)]
             [fmin (read-u64-be buf n cur)]
             [bpid (read-u64-be buf n cur)]
             [btx  (read-u64-be buf n cur)]
             [bmin (read-u64-be buf n cur)]
             [cnt  (zext u64 (read-u16-be buf n cur))]
             [resv (read-u16-be buf n cur)]
             [p    (field cur pos)]
             [rem  (if (<= p n) (- n p) 0)])
        (when (or (!= resv (trunc u16 0))
                  (> cnt (COW_FREELIST_V2_ROOT_CAP))
                  (> cnt (/ rem 16))
                  (!= (* cnt 16) rem))
          (perform Corrupt))
        (let ([out : (Vec CowFreedPage) (vec-with-cap cnt)])
          (for-index ([_i cnt])
            (let ([pid (read-u64-be buf n cur)]
                  [ret (read-u64-be buf n cur)])
              (vec-push! out (CowFreedPage pid ret))))
          (when (!= (field cur pos) n)
            (perform Corrupt))
          (CowFreelistV2Root fpid ftx fmin bpid btx bmin out))))))

(define-fn (cow-freelist-v2-decode-root [buf : (Ref Bytes)]) -> CowFreelistV2Root
  #:effects (Corrupt)
  (bytes-with-slice
    buf
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (cow-freelist-v2-decode-root-slice s n))))

(define-fn (cow-freelist-v2-encode-block-range [next-pid : u64]
                                               [next-txid : u64]
                                               [chain-min : u64]
                                               [next-chain-min : u64]
                                               [entries : (Ref (Vec CowFreedPage))]
                                               [start : u64]
                                               [end : u64]) -> Bytes
  (let* ([vlen (vec-len entries)]
         [hi0  (if (<= end vlen) end vlen)]
         [lo   (if (<= start hi0) start hi0)]
         [cnt0 (- hi0 lo)]
         [cnt  (if (<= cnt0 (COW_FREELIST_V2_BLOCK_CAP)) cnt0 (COW_FREELIST_V2_BLOCK_CAP))]
         [hi   (+ lo cnt)]
         [out  (bytes-with-cap (+ 44 (* cnt 16)))])
    (bytes-push-u32-be! out (COW_FREELIST_V2_MAGIC))
    (bytes-push-u16-be! out (COW_FREELIST_V2_VERSION))
    (bytes-push-u16-be! out (COW_FREELIST_V2_KIND_BLOCK))
    (bytes-push-u64-be! out next-pid)
    (bytes-push-u64-be! out next-txid)
    (bytes-push-u64-be! out chain-min)
    (bytes-push-u64-be! out next-chain-min)
    (bytes-push-u16-be! out (trunc u16 cnt))
    (bytes-push-u16-be! out (trunc u16 0))
    (encode-freelist-entries-range! out entries lo hi)
    out))

(define-fn (cow-freelist-v2-decode-block-slice [buf : (Ref (Slice u8 n))] [n : u64]) -> CowFreelistV2Block
  #:effects (Corrupt)
  (let ([cur (CowCursor 0)])
    (let* ([magic (read-u32-be buf n cur)]
           [ver   (read-u16-be buf n cur)]
           [kind  (read-u16-be buf n cur)])
      (when (or (!= magic (COW_FREELIST_V2_MAGIC))
                (!= ver (COW_FREELIST_V2_VERSION))
                (!= kind (COW_FREELIST_V2_KIND_BLOCK)))
        (perform Corrupt))
      (let* ([npid (read-u64-be buf n cur)]
             [ntx  (read-u64-be buf n cur)]
             [cmin (read-u64-be buf n cur)]
             [nmin (read-u64-be buf n cur)]
             [cnt  (zext u64 (read-u16-be buf n cur))]
             [resv (read-u16-be buf n cur)]
             [p    (field cur pos)]
             [rem  (if (<= p n) (- n p) 0)])
        (when (or (!= resv (trunc u16 0))
                  (= cnt 0)
                  (> cnt (COW_FREELIST_V2_BLOCK_CAP))
                  (> cnt (/ rem 16))
                  (!= (* cnt 16) rem))
          (perform Corrupt))
        (let ([out : (Vec CowFreedPage) (vec-with-cap cnt)])
          (for-index ([_i cnt])
            (let ([pid (read-u64-be buf n cur)]
                  [ret (read-u64-be buf n cur)])
              (vec-push! out (CowFreedPage pid ret))))
          (when (!= (field cur pos) n)
            (perform Corrupt))
          (CowFreelistV2Block npid ntx cmin nmin out))))))

(define-fn (cow-freelist-v2-decode-block [buf : (Ref Bytes)]) -> CowFreelistV2Block
  #:effects (Corrupt)
  (bytes-with-slice
    buf
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (cow-freelist-v2-decode-block-slice s n))))
