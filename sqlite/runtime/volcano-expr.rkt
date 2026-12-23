#lang bedrock

;; ============================================================================
;; Bedrock Volcano Value, RowBuf, Record/Index Decoder & Bytecode Expression VM
;; (`sqlite/volcano-expr.rkt`)
;;
;; Zero-allocation hot-path value representation (`BvCell`), reusable flat row
;; buffers (`BvRowBuf`), single-pass SQLite 3 record & covering-index decoders,
;; exact SQLite comparison/affinity/collation/canonical-hashing/LIKE/key-codec,
;; and compact stack bytecode expression evaluator (`BvExprProg`).
;; ============================================================================

(require bedrock/std/vec
         "../common/bytes.rkt"
         "../common/sql-text.rkt"
         "../format/key-codec.rkt"
         "../common/decimal.rkt"
         "../common/aggregate.rkt"
         "../storage/btree.rkt"
         "../storage/kbtree.rkt"
         "../format/value.rkt"
         "funcs.rkt"
         "os-runtime.rkt")

(provide ;; Value tag & slab constants
         BV_TAG_INT BV_TAG_FLOAT BV_TAG_TEXT BV_TAG_BLOB BV_TAG_NULL
         BV_SLAB_ROW1 BV_SLAB_LIT BV_SLAB_SCRATCH BV_SLAB_ROW2
         ;; Core structs
         BvNum bv-num-of
         BvCell
         BvRowBuf
         BvTableMeta
         BvIdxMeta
         BvInstr
         BvExprProg
         BvEvalState
         StrictIntRes
         IdxColDec
         ;; Cell constructors & helpers
         bv-cell-null
         bv-cell-int
         bv-cell-real
         bv-cell-text
         bv-cell-blob
         bv-cell-is-null?
         bv-cell-truthy?
         bv-cell-to-i64
         bv-cell-to-f64
         bv-bytes-strict-int
         bv-sum-cell! bv-cell-arithmetic bv-int-arithmetic bv-real-arithmetic
         bv-real-remainder bv-bitwise bv-cast-real-prefix bv-negate-int
         bv-agg-cmp-vs-best
         bv-cell-to-exact-pk
         bv-cell-materialize!
         bv-cell-copy-into-row!
         ;; RowBuf helpers
         bv-rowbuf-new
         bv-rowbuf-reset!
         bv-rowbuf-unpin!
         bv-rowbuf-with-slab
         bv-rowbuf-copy-pin!
         bv-rowbuf-has-bytes?
         bv-rowbuf-get
         bv-rowbuf-set!
         bv-rowbuf-copy-from!
         bv-rowbuf-ncols
         bv-rowbuf-set-pk-slice!
         ;; Table & index meta helpers
         bv-table-meta-empty
         bv-idx-meta-empty
         bv-table-pk-mask
         bv-encode-pk-row!
         ;; Decoders (return 0 = OK, -1 = CORRUPT)
         RecordInfo bv-decode-record! bv-decode-table-slice!
         bv-decode-varint bv-decode-type bv-serial-type-len bv-ext-serial-type-len bv-decode-body-cell bv-decode-ext-cell
         bv-decode-table-row! bv-decode-table-column! bv-decode-projected-row!
         bv-idx-kbyte bv-idx-real bv-idx-col-len-at
         bv-decode-idx-col-at!
         bv-decode-idx-key! bv-decode-idx-slice! bv-idx-needs-row?
         ;; Exact SQLite comparisons, affinity, hashing, LIKE, index-key encoding
         bv-aff-is-num? bv-comparison-affinity
         bv-aff-needs-conv? bv-tag-needs-conv? bv-apply-numeric bv-exact-pk bv-value-to-exact-pk
         bv-cmp-i64-f64-exact bv-cmp-numbers
         bv-cmp-bytes-sub
         bv-cell-cmp
         bv-cell-cmp-aff
         bv-cell-apply-affinity!
         bv-hash-mix64 bv-hash-value bv-hash-mix-step
         bv-cell-hash
         bv-cell-hash-norm
         bv-row-hash-colls-slab
         bv-row-hash-colls
         bv-rows-equal-colls-slab?
         bv-rows-equal-colls?
         bv-like-bytes
         bv-key-encode-cell!
         bv-key-append-ff9!
         ;; Bytecode VM
         bv-expr-prog-empty
         bv-eval-state-new
         bv-eval-expr!
         bv-eval-truthy!
         ;; Opcodes
         BVOP_LIT BVOP_COL1 BVOP_COL2 BVOP_ROWID1 BVOP_ROWID2
         BVOP_NEG BVOP_UPLUS BVOP_BITNOT BVOP_NOT BVOP_IS_NULL BVOP_CAST
         BVOP_ADD BVOP_SUB BVOP_MUL BVOP_DIV BVOP_REM
         BVOP_BITAND BVOP_BITOR BVOP_LSHIFT BVOP_RSHIFT BVOP_CONCAT
         BVOP_EQ BVOP_NE BVOP_LT BVOP_LE BVOP_GT BVOP_GE BVOP_IS
         BVOP_JMP BVOP_JMP_IF_FALSE BVOP_AND_SC BVOP_AND_FIN BVOP_OR_SC BVOP_OR_FIN
         BVOP_DUP BVOP_POP
         BVOP_LIKE BVOP_BETWEEN BVOP_IN_START BVOP_IN_CHECK BVOP_IN_END
         BVOP_FUNC
         BVOP_COL1_CMP_LIT BVOP_COL1_LIKE_LIT BVOP_COL1_MOD_EQ_LIT BVOP_COL1_MOD_LIT)

;; ============================================================================
;; 1. Constants & Core POD / Reusable Buffer Structs
;; ============================================================================

(define-fn (BV_TAG_INT)   -> i32 1)
(define-fn (BV_TAG_FLOAT) -> i32 2)
(define-fn (BV_TAG_TEXT)  -> i32 3)
(define-fn (BV_TAG_BLOB)  -> i32 4)
(define-fn (BV_TAG_NULL)  -> i32 5)

(define-fn (BV_SLAB_ROW1)    -> u8 0)
(define-fn (BV_SLAB_LIT)     -> u8 1)
(define-fn (BV_SLAB_SCRATCH) -> u8 2)
(define-fn (BV_SLAB_ROW2)    -> u8 3)

;; Dense bytecode opcodes (1..46; 0 reserved for "no op") so `(switch op ...)`
;; lowers to a compact single-instruction LLVM jump table.
(define-const OP_LIT              : u8 1)
(define-const OP_COL1             : u8 2)
(define-const OP_COL2             : u8 3)
(define-const OP_ROWID1           : u8 4)
(define-const OP_ROWID2           : u8 5)
(define-const OP_NEG              : u8 6)
(define-const OP_UPLUS            : u8 7)
(define-const OP_BITNOT           : u8 8)
(define-const OP_NOT              : u8 9)
(define-const OP_IS_NULL          : u8 10)
(define-const OP_CAST             : u8 11)
(define-const OP_ADD              : u8 12)
(define-const OP_SUB              : u8 13)
(define-const OP_MUL              : u8 14)
(define-const OP_DIV              : u8 15)
(define-const OP_REM              : u8 16)
(define-const OP_BITAND           : u8 17)
(define-const OP_BITOR            : u8 18)
(define-const OP_LSHIFT           : u8 19)
(define-const OP_RSHIFT           : u8 20)
(define-const OP_CONCAT           : u8 21)
(define-const OP_EQ               : u8 22)
(define-const OP_NE               : u8 23)
(define-const OP_LT               : u8 24)
(define-const OP_LE               : u8 25)
(define-const OP_GT               : u8 26)
(define-const OP_GE               : u8 27)
(define-const OP_IS               : u8 28)
(define-const OP_JMP              : u8 29)
(define-const OP_JMP_IF_FALSE     : u8 30)
(define-const OP_AND_SC           : u8 31)
(define-const OP_AND_FIN          : u8 32)
(define-const OP_OR_SC            : u8 33)
(define-const OP_OR_FIN           : u8 34)
(define-const OP_DUP              : u8 35)
(define-const OP_POP              : u8 36)
(define-const OP_LIKE             : u8 37)
(define-const OP_BETWEEN          : u8 38)
(define-const OP_IN_START         : u8 39)
(define-const OP_IN_CHECK         : u8 40)
(define-const OP_IN_END           : u8 41)
(define-const OP_FUNC             : u8 42)
(define-const OP_COL1_CMP_LIT     : u8 43)
(define-const OP_COL1_LIKE_LIT    : u8 44)
(define-const OP_COL1_MOD_EQ_LIT  : u8 45)
(define-const OP_COL1_MOD_LIT     : u8 46)

(define-fn (BVOP_LIT)          -> u8 OP_LIT)
(define-fn (BVOP_COL1)         -> u8 OP_COL1)
(define-fn (BVOP_COL2)         -> u8 OP_COL2)
(define-fn (BVOP_ROWID1)       -> u8 OP_ROWID1)
(define-fn (BVOP_ROWID2)       -> u8 OP_ROWID2)
(define-fn (BVOP_NEG)          -> u8 OP_NEG)
(define-fn (BVOP_UPLUS)        -> u8 OP_UPLUS)
(define-fn (BVOP_BITNOT)       -> u8 OP_BITNOT)
(define-fn (BVOP_NOT)          -> u8 OP_NOT)
(define-fn (BVOP_IS_NULL)      -> u8 OP_IS_NULL)
(define-fn (BVOP_CAST)         -> u8 OP_CAST)
(define-fn (BVOP_ADD)          -> u8 OP_ADD)
(define-fn (BVOP_SUB)          -> u8 OP_SUB)
(define-fn (BVOP_MUL)          -> u8 OP_MUL)
(define-fn (BVOP_DIV)          -> u8 OP_DIV)
(define-fn (BVOP_REM)          -> u8 OP_REM)
(define-fn (BVOP_BITAND)       -> u8 OP_BITAND)
(define-fn (BVOP_BITOR)        -> u8 OP_BITOR)
(define-fn (BVOP_LSHIFT)       -> u8 OP_LSHIFT)
(define-fn (BVOP_RSHIFT)       -> u8 OP_RSHIFT)
(define-fn (BVOP_CONCAT)       -> u8 OP_CONCAT)
(define-fn (BVOP_EQ)           -> u8 OP_EQ)
(define-fn (BVOP_NE)           -> u8 OP_NE)
(define-fn (BVOP_LT)           -> u8 OP_LT)
(define-fn (BVOP_LE)           -> u8 OP_LE)
(define-fn (BVOP_GT)           -> u8 OP_GT)
(define-fn (BVOP_GE)           -> u8 OP_GE)
(define-fn (BVOP_IS)           -> u8 OP_IS)
(define-fn (BVOP_JMP)          -> u8 OP_JMP)
(define-fn (BVOP_JMP_IF_FALSE) -> u8 OP_JMP_IF_FALSE)
(define-fn (BVOP_AND_SC)       -> u8 OP_AND_SC)
(define-fn (BVOP_AND_FIN)      -> u8 OP_AND_FIN)
(define-fn (BVOP_OR_SC)        -> u8 OP_OR_SC)
(define-fn (BVOP_OR_FIN)       -> u8 OP_OR_FIN)
(define-fn (BVOP_DUP)          -> u8 OP_DUP)
(define-fn (BVOP_POP)          -> u8 OP_POP)
(define-fn (BVOP_LIKE)         -> u8 OP_LIKE)
(define-fn (BVOP_BETWEEN)      -> u8 OP_BETWEEN)
(define-fn (BVOP_IN_START)     -> u8 OP_IN_START)
(define-fn (BVOP_IN_CHECK)     -> u8 OP_IN_CHECK)
(define-fn (BVOP_IN_END)       -> u8 OP_IN_END)
(define-fn (BVOP_FUNC)            -> u8 OP_FUNC)
(define-fn (BVOP_COL1_CMP_LIT)    -> u8 OP_COL1_CMP_LIT)
(define-fn (BVOP_COL1_LIKE_LIT)   -> u8 OP_COL1_LIKE_LIT)
(define-fn (BVOP_COL1_MOD_EQ_LIT) -> u8 OP_COL1_MOD_EQ_LIT)
(define-fn (BVOP_COL1_MOD_LIT)    -> u8 OP_COL1_MOD_LIT)

(define-fn (BV_MAX_LEN) -> u64 100000000)

;; Compact 32-byte C-layout cell (exact power-of-2, pure POD — zero drop, zero alloc!
;; Overlaps ival/fval in BvNum and returns in 4 CPU registers on ARM64 with zero sret!)
(define-struct BvNum #:layout union
  [ival : i64]
  [fval : f64])

(define-fn (bv-num-of [tag : i32] [i : i64] [f : f64]) -> BvNum #:inline always
  (if (= tag 2) (BvNum #:fval f) (BvNum #:ival i)))

(define-struct BvCell #:layout c
  [tag     : i32]
  [slab-id : u8]
  [subtype : u8]
  [pad2    : u16]
  [num     : BvNum #:inline]
  [off     : u64]
  [len     : u64])

;; Reusable flat row buffer: `cells` grown once to `ncols`, `slab` cleared per row.
;; When `uses-pinned == #t`, every `slab-id == 0` TEXT/BLOB cell points directly into
;; `pinned-node`'s `BLeaf.payload` with ZERO byte copies (and `pinned-node` stays cached
;; across all rows of the same leaf via `(pinned-src, pinned-gen)` for 0 atomic ops/row!).
(define-struct BvRowBuf #:layout c
  [cells        : (Vec BvCell)]
  [slab         : Bytes]
  [pinned-node  : OptNode]
  [pinned-knode : KOptNode]
  [pinned-src   : u32]
  [pinned-gen   : u64]
  [uses-pinned  : bool]
  [rowid        : i64]
  [has-rowid    : bool]
  [pk           : Bytes])

;; Table metadata needed for single-pass record & covering-index decoding.
(define-struct BvTableMeta #:layout c
  [table-id         : u32]
  [ncols            : u32]
  [int-pk-col       : i32]
  [has-defaults     : bool]
  [def-cells        : (Vec BvCell)]
  [def-slab         : Bytes]
  [col-affs         : (Array u8 64)]
  [col-colls        : (Array u8 64)]
  [without-rowid    : bool]
  [clustered-idx-id : i32]
  [n-pk-cols        : u32]
  [pk-cols          : (Array i32 16)]
  [pk-colls         : (Array u8 16)]
  [pk-desc          : (Array u8 16)])

;; Secondary index metadata (<= 16 columns) for covering decode & INLJ key encoding.
(define-struct BvIdxMeta #:layout c
  [index-id         : u32]
  [ncols            : u32]
  [col-idxs         : (Array i32 16)]
  [col-affs         : (Array u8 16)]
  [colls            : (Array u8 16)]
  [desc             : (Array u8 16)]
  [coverage         : u64]
  [without-rowid    : bool]
  [is-clustered-pk  : bool]
  [clustered-idx-id : i32]
  [n-pk-cols        : u32]
  [pk-cols          : (Array i32 16)]
  [pk-affs          : (Array u8 16)]
  [pk-desc          : (Array u8 16)])

;; Single bytecode instruction (8 bytes POD).
(define-struct BvInstr #:layout c
  [op  : u8]
  [a8  : u8]
  [b8  : u8]
  [c8  : u8]
  [imm : i32])

;; Flat compiled SQL expression program.
(define-struct BvExprProg #:layout c
  [ops      : (Vec BvInstr)]
  [lits     : (Vec BvCell)]
  [lit-slab : Bytes])

;; Reusable VM evaluation state (zero per-expression heap allocations!).
;; `err`: 0 = OK, 1 = generic SQLITE_ERROR, 18 = SQLITE_TOOBIG, 11 = SQLITE_CORRUPT
(define-struct BvEvalState #:layout c
  [scratch : Bytes]
  [err     : i32])

;; Internal helper structs for multi-value returns (zero heap alloc)
(define-struct VarintDec #:layout c
  [ok   : bool]
  [val  : u64]
  [next : u64])

(define-struct IdxColDec #:layout c
  [ok   : bool]
  [cell : BvCell]
  [next : u64])

;; ============================================================================
;; 2. Cell & RowBuf Constructors / Accessors
;; ============================================================================

(define-fn (bv-cell-null) -> BvCell #:inline always
  (BvCell 5 0 0 0 (BvNum #:ival 0) 0 0))

(define-fn (bv-cell-int [v : i64]) -> BvCell #:inline always
  (BvCell 1 0 0 0 (BvNum #:ival v) 0 0))

(define-fn (bv-cell-real [d : f64]) -> BvCell #:inline always
  (if (f!= d d)
      (BvCell 5 0 0 0 (BvNum #:ival 0) 0 0)
      (BvCell 2 0 0 0 (BvNum #:fval d) 0 0)))

(define-fn (bv-cell-text [slab-id : u8] [off : u64] [len : u64]) -> BvCell #:inline always
  (BvCell 3 slab-id 0 0 (BvNum #:ival 0) off len))

(define-fn (bv-cell-blob [slab-id : u8] [off : u64] [len : u64]) -> BvCell #:inline always
  (BvCell 4 slab-id 0 0 (BvNum #:ival 0) off len))

(define-fn (bv-cell-is-null? [c : BvCell]) -> bool #:inline always
  (= (field c tag) 5))

(define-fn (bv-rowbuf-new [ncols : u64]) -> BvRowBuf
  (let ([cs (vec-with-cap #:types (BvCell) ncols)])
    (for-index ([_i ncols])
      (vec-push! cs (bv-cell-null)))
    (BvRowBuf cs (bytes-empty) (NoNode) (KNoNode) 0 0 #f 0 #f (bytes-empty))))

(define-fn (bv-rowbuf-reset! [r : (Mut BvRowBuf)]) -> Unit #:inline always
  (with-view #:mut ([sl r -> slab] [pk r -> pk])
    (bytes-clear! sl)
    (bytes-clear! pk))
  (set-field! r uses-pinned #f)
  (set-field! r rowid 0)
  (set-field! r has-rowid #f))

(define-fn (bv-rowbuf-set-pk-slice! [r : (Mut BvRowBuf)] [buf : (Ref Bytes)]
                                    [off : u64] [len : u64]) -> bool #:inline always
  (let-view ([(s n) (bytes-slice buf)])
    (if (and (<= off n) (<= len (- n off)))
        (let-view ([part (sub-slice s off len)])
          (with-view #:mut ([pk r -> pk])
            (bytes-clear! pk)
            (bytes-append-slice! pk part len))
          #t)
        #f)))

(define-fn (bv-rowbuf-unpin! [r : (Mut BvRowBuf)]) -> Unit #:inline always
  (set-field! r uses-pinned #f)
  (when (!= (field r pinned-src) 0)
    (set-field! r pinned-node (NoNode))
    (set-field! r pinned-knode (KNoNode))
    (set-field! r pinned-src 0)
    (set-field! r pinned-gen 0)))

;; Borrow `r`'s active TEXT/BLOB slab (`BLeaf.payload` or `KLeaf.val-payload` if `uses-pinned`, else `r.slab`).
(define-fn (bv-rowbuf-with-slab #:forall (R) [r : (Ref BvRowBuf)]
                                [f : (Fn ([sl : (Ref Bytes)]) -> R)]) -> R
  (if (field r uses-pinned)
      (with-view ([pn r -> pinned-node])
        (match pn
          [(SomeNode sh)
           (with-view ([bn (shared-deref sh)])
             (match bn
               [(BLeaf lf)
                (with-view ([p lf -> payload]) (f p))]
               [_ (with-view ([sl r -> slab]) (f sl))]))]
          [(NoNode)
           (with-view ([kpn r -> pinned-knode])
             (match kpn
               [(KSomeNode sh)
                (with-view ([kn (shared-deref sh)])
                  (match kn
                    [(KBLeaf lf)
                     (with-view ([p lf -> val-payload]) (f p))]
                    [_ (with-view ([sl r -> slab]) (f sl))]))]
               [(KNoNode) (with-view ([sl r -> slab]) (f sl))]))]))
      (with-view ([sl r -> slab]) (f sl))))

;; Share `src`'s pinned leaf onto `dst` (0 atomic refcount ops when already pointing at same leaf!).
(define-fn (bv-rowbuf-copy-pin! [dst : (Mut BvRowBuf)]
                                [src : (Ref BvRowBuf)]) -> Unit
  (if (field src uses-pinned)
      (let ([ssrc (field src pinned-src)]
            [sgen (field src pinned-gen)])
        (unless (and (= (field dst pinned-src) ssrc)
                     (= (field dst pinned-gen) sgen))
          (set-field! dst pinned-node
                      (with-view ([pn src -> pinned-node])
                        (match pn
                          [(SomeNode sh) (SomeNode (shared-clone sh))]
                          [(NoNode) (NoNode)])))
          (set-field! dst pinned-knode
                      (with-view ([kpn src -> pinned-knode])
                        (match kpn
                          [(KSomeNode sh) (KSomeNode (shared-clone sh))]
                          [(KNoNode) (KNoNode)])))
          (set-field! dst pinned-src ssrc)
          (set-field! dst pinned-gen sgen))
        (set-field! dst uses-pinned #t))
      (set-field! dst uses-pinned #f)))

(define-fn (bv-rowbuf-ncols [r : (Ref BvRowBuf)]) -> u64 #:inline always
  (with-view ([cs r -> cells])
    (vec-len cs)))

(define-fn (bv-rowbuf-has-bytes? [r : (Ref BvRowBuf)]) -> bool
  (with-view ([cs r -> cells])
    (vec-with-slice #:types (BvCell bool) cs
      (lambda ([sa : (Ref (Slice BvCell n))] [n : u64])
        (loop ([i : u64 0]) #:invariant (<= i n)
          (if (< i n)
              (let ([c (slice-ref sa i)])
                (if (and (or (= (field c tag) 3) (= (field c tag) 4)) (> (field c len) 0))
                    #t
                    (recur (+! i 1))))
              #f))))))

(define-fn (bv-rowbuf-get [r : (Ref BvRowBuf)] [idx : u64]) -> BvCell #:inline always
  (with-view ([cs r -> cells])
    (vec-with-slice #:types (BvCell BvCell) cs
      (lambda ([s : (Ref (Slice BvCell n))] [n : u64])
        (if (< idx n) (slice-ref s idx) (bv-cell-null))))))

(define-fn (bv-rowbuf-set! [r : (Mut BvRowBuf)] [idx : u64] [c : BvCell]) -> Unit #:inline always
  (with-view #:mut ([cs r -> cells])
    (vec-with-mut-slice #:types (BvCell Unit) cs
      (lambda ([s : (Mut (Slice BvCell n))] [n : u64])
        (when (< idx n)
          (slice-set! s idx c))))))

(define-fn (bv-table-meta-empty) -> BvTableMeta
  (BvTableMeta 0 0 -1 #f (vec-new #:types (BvCell)) (bytes-empty)
               (array-repeat (trunc u8 0) 64) (array-repeat (trunc u8 0) 64)
               #f -1 0
               (array-repeat (trunc i32 -1) 16)
               (array-repeat (trunc u8 0) 16)
               (array-repeat (trunc u8 0) 16)))

(define-fn (bv-idx-meta-empty) -> BvIdxMeta
  (BvIdxMeta 0 0 (array-repeat 0 16) (array-repeat (trunc u8 0) 16)
             (array-repeat (trunc u8 0) 16) (array-repeat (trunc u8 0) 16) 0
             #f #f -1
             0 (array-repeat 0 16) (array-repeat (trunc u8 0) 16)
             (array-repeat (trunc u8 0) 16)))

(define-fn (bv-table-pk-mask [tm : (Ref BvTableMeta)]) -> u64
  (if (field tm without-rowid)
      (let ([npk (min (zext u64 (field tm n-pk-cols)) 16)])
        (var [mask : u64 0])
        (for-index ([k npk])
          (let ([ci (array-ref (field tm pk-cols) k)])
            (when (and (>= ci 0) (< ci 64))
              (set! mask (bitor mask (shl (zext u64 1) (zext u64 ci)))))))
        mask)
      (let ([pk (field tm int-pk-col)])
        (if (and (>= pk 0) (< pk 64))
            (shl (zext u64 1) (zext u64 pk))
            0))))

;; Encode the clustered primary key of `row` into `out` according to `tm`'s PK columns,
;; collations, and ASC/DESC directions. Slab 0 = `s0` (source), slab 2 = `row.slab`.
(define-fn (bv-encode-pk-row! [tm : (Ref BvTableMeta)] [row : (Ref BvRowBuf)]
                              [s0 : (Ref Bytes)] [out : (Mut Bytes)]) -> bool
  (bytes-clear! out)
  (let ([npk (zext u64 (field tm n-pk-cols))]
        [ncols (bv-rowbuf-ncols row)])
    (when (or (= npk 0) (> npk 16)) (return #f))
    (with-view ([s2 row -> slab])
      (for-index ([k npk])
        (let ([ci (array-ref (field tm pk-cols) k)])
          (when (or (< ci 0) (>= (zext u64 ci) ncols)) (return #f))
          (let ([c (bv-rowbuf-get row (zext u64 ci))]
                [coll (array-ref (field tm pk-colls) k)]
                [desc (!= (array-ref (field tm pk-desc) k) 0)])
            (bv-key-encode-cell! out c coll desc s0 s0 s2 s2)))))
    #t))

(define-fn (bv-expr-prog-empty) -> BvExprProg
  (BvExprProg (vec-new #:types (BvInstr)) (vec-new #:types (BvCell)) (bytes-empty)))

(define-fn (bv-eval-state-new) -> BvEvalState
  (BvEvalState (bytes-empty) 0))

;; Materialize a cell's TEXT/BLOB bytes from whichever slab it points into into `dst-slab` (with trailing NUL),
;; returning a cell with `slab-id = 0`. Non-TEXT/BLOB cells are returned untouched.
(define-fn (bv-cell-materialize! [c : BvCell]
                                 [dst-slab : (Mut Bytes)]
                                 [s0 : (Ref Bytes)]
                                 [s1 : (Ref Bytes)]
                                 [s2 : (Ref Bytes)]
                                 [s3 : (Ref Bytes)]) -> BvCell #:inline always
  (let ([t (field c tag)])
    (if (or (= t 3) (= t 4))
        (let* ([sid (field c slab-id)]
               [off (field c off)]
               [len (field c len)]
               [noff (cond
                       [(= sid 0) (bytes-append-sub-nul! dst-slab s0 off len)]
                       [(= sid 1) (bytes-append-sub-nul! dst-slab s1 off len)]
                       [(= sid 2) (bytes-append-sub-nul! dst-slab s2 off len)]
                       [else      (bytes-append-sub-nul! dst-slab s3 off len)])])
          (BvCell t 0 (field c subtype) 0 (field c num) noff len))
        c)))

;; Copy a cell whose TEXT/BLOB lives in `src-slab` into `dst` at `dst-idx`.
(define-fn (bv-cell-copy-into-row! [dst : (Mut BvRowBuf)] [dst-idx : u64]
                                   [c : BvCell] [src-slab : (Ref Bytes)]) -> Unit #:inline always
  (let ([t (field c tag)])
    (if (or (= t 3) (= t 4))
        (let ([noff (with-view #:mut ([dsl dst -> slab])
                      (bytes-append-sub-nul! dsl src-slab (field c off) (field c len)))])
          (bv-rowbuf-set! dst dst-idx (BvCell t 0 (field c subtype) 0 (field c num) noff (field c len))))
        (bv-rowbuf-set! dst dst-idx c))))

;; Copy all columns of `src` into `dst` (preserving rowid, pk & zero-copy pinned leaf if active!).
(define-fn (bv-rowbuf-copy-from! [dst : (Mut BvRowBuf)] [src : (Ref BvRowBuf)]) -> Unit
  (bv-rowbuf-reset! dst)
  (set-field! dst rowid (field src rowid))
  (set-field! dst has-rowid (field src has-rowid))
  (with-view #:mut ([dpk dst -> pk])
    (with-view ([spk src -> pk])
      (when (> (bytes-len spk) 0)
        (bytes-append! dpk spk))))
  (if (field src uses-pinned)
      (begin
        (with-view ([scs src -> cells])
          (vec-with-slice #:types (BvCell Unit) scs
            (lambda ([sa : (Ref (Slice BvCell sn))] [sn : u64])
              (for-index ([i sn])
                (bv-rowbuf-set! dst i (slice-ref sa i))))))
        (bv-rowbuf-copy-pin! dst src))
      (with-view ([scs src -> cells]
                  [ssl src -> slab])
        (vec-with-slice #:types (BvCell Unit) scs
          (lambda ([sa : (Ref (Slice BvCell sn))] [sn : u64])
            (for-index ([i sn])
              (bv-cell-copy-into-row! dst i (slice-ref sa i) ssl)))))))

;; ============================================================================
;; 3. Low-Level Byte / Numeric / Text Conversion Helpers
;; ============================================================================

(define-fn (bv-ascii-lower [c : u8]) -> u8 #:inline always
  (if (and (>= c 65) (<= c 90)) (+ c 32) c))

(define-fn (bv-ascii-upper [c : u8]) -> u8 #:inline always
  (if (and (>= c 97) (<= c 122)) (- c 32) c))

(define-fn (bv-cell-to-i64 [c : BvCell]
                           [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                           [s2 : (Ref Bytes)] [s3 : (Ref Bytes)]) -> i64
  (let ([t (field c tag)])
    (cond
      [(= t 1) (field c ival)]
      [(= t 2) (decimal-f64-to-i64 (field c fval))]
      [(or (= t 3) (= t 4))
       (let ([sid (field c slab-id)]
             [off (field c off)]
             [len (field c len)])
         (cond
           [(= sid 0) (bytes-parse-sub-i64 s0 off len)]
           [(= sid 1) (bytes-parse-sub-i64 s1 off len)]
           [(= sid 2) (bytes-parse-sub-i64 s2 off len)]
           [else      (bytes-parse-sub-i64 s3 off len)]))]
      [else 0])))

(define-fn (bv-cell-to-f64 [c : BvCell]
                           [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                           [s2 : (Ref Bytes)] [s3 : (Ref Bytes)]) -> f64
  (let ([t (field c tag)])
    (cond
      [(= t 1) (i64->f64 (field c ival))]
      [(= t 2) (field c fval)]
      [(or (= t 3) (= t 4))
       (let ([sid (field c slab-id)]
             [off (field c off)]
             [len (field c len)])
         (cond
           [(= sid 0) (bytes-parse-sub-f64 s0 off len)]
           [(= sid 1) (bytes-parse-sub-f64 s1 off len)]
           [(= sid 2) (bytes-parse-sub-f64 s2 off len)]
           [else      (bytes-parse-sub-f64 s3 off len)]))]
      [else 0.0])))

(define-fn (bv-cell-truthy? [c : BvCell]
                            [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                            [s2 : (Ref Bytes)] [s3 : (Ref Bytes)]) -> bool #:inline always
  (let ([t (field c tag)])
    (cond
      [(= t 1) (!= (field c ival) 0)]
      [(= t 5) #f]
      [(= t 2) (f!= (field c fval) 0.0)]
      [else    (f!= (bv-cell-to-f64 c s0 s1 s2 s3) 0.0)])))

;; Strict base-10 integer parser on a slice (returns #t + parsed i64 iff entire trimmed string is an in-range i64).
(define-struct StrictIntRes #:layout c
  [ok  : bool]
  [val : i64])

(define-fn (bv-min-u64 [a : u64] [b : u64]) -> u64 #:inline always
  #:ensures (and (<= result a) (<= result b))
  (if (<= a b) a b))

(define-fn (bv-clamp-end [off : u64] [len : u64] [n : u64]) -> u64 #:inline always
  #:requires (<= off n)
  #:ensures (and (>= result off) (<= result n))
  (let* ([avail (- n off)]
         [slen  (if (<= len avail) len avail)]
         [e     (+ off slen)])
    (if (and (>= e off) (<= e n)) e off)))

(define-fn (bv-slice-strict-int [s : (Ref (Slice u8 n))] [n : u64]
                                [off : u64] [len : u64]) -> StrictIntRes
  (let* ([start (bv-min-u64 off n)] [k (bv-min-u64 len (-! n start))])
    (var ([v : i64 0])
      (let-view ([text (sub-slice s start k)])
        (let ([ok (!= (decimal-strict-int! text k v) 0)])
          (StrictIntRes ok v))))))

(define-fn (bv-bytes-strict-int [b : (Ref Bytes)] [off : u64] [len : u64]) -> StrictIntRes
  (bytes-with-slice #:types (StrictIntRes) b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (bv-slice-strict-int s n off len))))

(define-fn (bv-agg-cmp-vs-best [v : BvCell] [best0 : BvCell] [coll : u8]
                               [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                               [s2 : (Ref Bytes)] [s3 : (Ref Bytes)]
                               [agg-slab : (Ref Bytes)]) -> i32 #:inline always
  (if (bv-both-numbers? (field v tag) (field best0 tag))
      (bv-cmp-numbers v best0)
      (bv-agg-cmp-mixed v best0 coll s0 s1 s2 s3 agg-slab)))

(define-fn (bv-agg-cmp-mixed [v : BvCell] [best0 : BvCell] [coll : u8]
                               [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                               [s2 : (Ref Bytes)] [s3 : (Ref Bytes)]
                               [agg-slab : (Ref Bytes)]) -> i32
  (let* ([vt   (field v tag)]
         [bt   (field best0 tag)]
         [best (if (or (= bt 3) (= bt 4))
                   (BvCell bt 3 (field best0 subtype) 0 (field best0 num) (field best0 off) (field best0 len))
                   best0)])
    (if (or (= vt 3) (= vt 4))
        (let ([vn  (BvCell vt 0 (field v subtype) 0 (field v num) (field v off) (field v len))]
              [sid (field v slab-id)])
          (cond
            [(= sid 0) (bv-cell-cmp vn best coll s0 s0 s0 agg-slab)]
            [(= sid 1) (bv-cell-cmp vn best coll s1 s1 s1 agg-slab)]
            [(= sid 2) (bv-cell-cmp vn best coll s2 s2 s2 agg-slab)]
            [else      (bv-cell-cmp vn best coll s3 s3 s3 agg-slab)]))
        (bv-cell-cmp v best coll s0 s1 s2 agg-slab))))

;; Sum one non-NULL cell. A decimal integer in TEXT preserves integer
;; accumulation. Even an ASCII integer in a BLOB forces REAL.
(define-fn (bv-sum-cell! [sum : (Mut SqlSum)] [v : BvCell]
                         [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                         [s2 : (Ref Bytes)] [s3 : (Ref Bytes)]) -> Unit #:inline always
  (let ([vt (field v tag)])
    (cond
      [(= vt 1) (sum-add-int! sum (field v ival))]
      [(= vt 2) (sum-add-real! sum (field v fval))]
      [(= vt 3)
       (let* ([sid (field v slab-id)]
              [off (field v off)]
              [len (field v len)]
              [sr  (cond
                     [(= sid 0) (bv-bytes-strict-int s0 off len)]
                     [(= sid 1) (bv-bytes-strict-int s1 off len)]
                     [(= sid 2) (bv-bytes-strict-int s2 off len)]
                     [else      (bv-bytes-strict-int s3 off len)])])
         (if (field sr ok)
             (sum-add-int! sum (field sr val))
             (sum-add-real! sum (bv-cell-to-f64 v s0 s1 s2 s3))))]
      [else (sum-add-real! sum (bv-cell-to-f64 v s0 s1 s2 s3))])))

(define-fn (bv-slice-is-float-arith? [s : (Ref (Slice u8 n))] [n : u64]
                                     [off : u64] [len : u64]) -> bool
  (let* ([start (bv-min-u64 off n)] [k (bv-min-u64 len (-! n start))])
    (let-view ([text (sub-slice s start k)])
      (decimal-float-arith? text k))))

(define-fn (bv-cell-is-float-arith? [c : BvCell]
                                    [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                                    [s2 : (Ref Bytes)] [s3 : (Ref Bytes)]) -> bool
  (let ([t (field c tag)])
    (cond
      [(= t 2) #t]
      [(= t 1) #f]
      [(or (= t 3) (= t 4))
       (let ([sid (field c slab-id)]
             [off (field c off)]
             [len (field c len)])
         (cond
           [(= sid 0) (bytes-with-slice s0 (lambda ([sl : (Ref (Slice u8 n))] [n : u64])
                                             (bv-slice-is-float-arith? sl n off len)))]
           [(= sid 1) (bytes-with-slice s1 (lambda ([sl : (Ref (Slice u8 n))] [n : u64])
                                             (bv-slice-is-float-arith? sl n off len)))]
           [(= sid 2) (bytes-with-slice s2 (lambda ([sl : (Ref (Slice u8 n))] [n : u64])
                                             (bv-slice-is-float-arith? sl n off len)))]
           [else      (bytes-with-slice s3 (lambda ([sl : (Ref (Slice u8 n))] [n : u64])
                                             (bv-slice-is-float-arith? sl n off len)))]))]
      [else #f])))

(define-fn (bv-int-arithmetic [op : u8] [a : i64] [b : i64]) -> BvCell #:inline always
  (cond
    [(= op (BVOP_ADD))
     (let ([r (+ a b)])
       (if (< (bitand (bitxor r a) (bitxor r b)) 0)
           (bv-cell-real (f+ (i64->f64 a) (i64->f64 b)))
           (bv-cell-int r)))]
    [(= op (BVOP_SUB))
     (let ([r (- a b)])
       (if (< (bitand (bitxor a b) (bitxor r a)) 0)
           (bv-cell-real (f- (i64->f64 a) (i64->f64 b)))
           (bv-cell-int r)))]
    [(= op (BVOP_MUL))
     (let ([r (* a b)])
       (if (!= (mul-hi a b) (shr r 63))
           (bv-cell-real (f* (i64->f64 a) (i64->f64 b)))
           (bv-cell-int r)))]
    [(= b 0) (bv-cell-null)]
    [(and (= a -9223372036854775808) (= b -1))
     (if (= op (BVOP_DIV)) (bv-cell-real 9223372036854775808.0) (bv-cell-int 0))]
    [(= op (BVOP_DIV)) (bv-cell-int (/ a b))]
    [else (bv-cell-int (rem a b))]))

(define-fn (bv-real-arithmetic [op : u8] [x : f64] [y : f64]) -> BvCell #:inline always
  (cond
    [(= op (BVOP_ADD)) (bv-cell-real (f+ x y))]
    [(= op (BVOP_SUB)) (bv-cell-real (f- x y))]
    [(= op (BVOP_MUL)) (bv-cell-real (f* x y))]
    [(f= y 0.0) (bv-cell-null)]
    [else (bv-cell-real (f/ x y))]))

(define-fn (bv-real-remainder [x : i64] [y : i64]) -> BvCell #:inline always
  (cond [(= y 0) (bv-cell-null)]
        [(and (= x -9223372036854775808) (= y -1)) (bv-cell-real 0.0)]
        [else (bv-cell-real (i64->f64 (rem x y)))]))

(define-fn (bv-negate-int [v : i64]) -> BvCell #:inline always
  (if (= v -9223372036854775808) (bv-cell-real 9223372036854775808.0)
      (bv-cell-int (- 0 v))))

;; For CAST AS NUMERIC, a floating-point prefix becomes an integer
;; only when it is exactly representable in SQLite's 51-bit range.
(define-fn (bv-cast-real-prefix [d : f64]) -> BvCell #:inline always
  (if (and (f>= d -2251799813685248.0) (f< d 2251799813685248.0))
      (let ([v (decimal-f64-to-i64 d)])
        (if (f= (i64->f64 v) d) (bv-cell-int v) (bv-cell-real d)))
      (bv-cell-real d)))

;; Negative shifts reverse direction. Clamp before negating the count
;; so that even INT64_MIN follows the saturating shift rules.
(define-fn (bv-bitwise [op : u8] [v : i64] [b : i64]) -> BvCell #:inline always
  (cond
    [(= op (BVOP_BITAND)) (bv-cell-int (bitand v b))]
    [(= op (BVOP_BITOR)) (bv-cell-int (bitor v b))]
    [else
     (let* ([shift (max -64 (min b 64))] [left (if (= op (BVOP_LSHIFT)) shift (- 0 shift))])
       (cond [(>= left 64) (bv-cell-int 0)]
             [(<= left -64) (bv-cell-int (if (< v 0) -1 0))]
             [(>= left 0) (bv-cell-int (sext i64 (shl (zext u64 v) (zext u64 left))))]
             [else (bv-cell-int (shr v (- 0 left)))]))]))

;; The expression VM and aggregate scans use the same arithmetic. REAL
;; remainder truncates each operand separately and returns a REAL.
(define-fn (bv-cell-arithmetic [op : u8] [a : BvCell] [b : BvCell]
                               [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                               [s2 : (Ref Bytes)] [s3 : (Ref Bytes)]) -> BvCell #:inline always
  (let ([ta (field a tag)] [tb (field b tag)])
    (cond
      [(or (= ta 5) (= tb 5)) (bv-cell-null)]
      [(and (= ta 1) (= tb 1)) (bv-int-arithmetic op (field a ival) (field b ival))]
      [(or (bv-cell-is-float-arith? a s0 s1 s2 s3) (bv-cell-is-float-arith? b s0 s1 s2 s3))
       (if (= op (BVOP_REM))
           (bv-real-remainder (bv-cell-to-i64 a s0 s1 s2 s3)
                              (bv-cell-to-i64 b s0 s1 s2 s3))
           (let ([x (bv-cell-to-f64 a s0 s1 s2 s3)]
                 [y (bv-cell-to-f64 b s0 s1 s2 s3)])
             (bv-real-arithmetic op x y)))]
      [else (bv-int-arithmetic op (bv-cell-to-i64 a s0 s1 s2 s3)
                                   (bv-cell-to-i64 b s0 s1 s2 s3))])))

;; ============================================================================
;; 4. Exact SQLite Comparison, Affinity, Collation, Hashing & LIKE
;; ============================================================================

;; Exact SQLite cross-type i64 vs f64 comparison (matches `cmp_i64_f64_exact`).
(define-fn (bv-cmp-i64-f64-exact [i : i64] [r : f64]) -> i32 #:inline always
  (sql-cmp-i64-f64 i r))

;; Compare two byte slices `a[aoff..aoff+alen)` and `b[boff..boff+blen)` under collation `coll`.
(define-fn (bv-cmp-slices [a : (Ref (Slice u8 an))] [an : u64] [aoff : u64] [alen : u64]
                          [b : (Ref (Slice u8 bn))] [bn : u64] [boff : u64] [blen : u64]
                          [coll : u8]) -> i32
  (let* ([sa  (bv-min-u64 aoff an)]
         [aa  (- an sa)]
         [la0 (bv-min-u64 alen aa)]
         [sb  (bv-min-u64 boff bn)]
         [ab  (- bn sb)]
         [lb0 (bv-min-u64 blen ab)])
    (slice-cmp-collated a an sa la0 b bn sb lb0 (if (> coll 1) 2 coll))))

(define-fn (bv-cmp-bytes-sub [ba : (Ref Bytes)] [aoff : u64] [alen : u64]
                             [bb : (Ref Bytes)] [boff : u64] [blen : u64]
                             [coll : u8]) -> i32 #:inline always
  (bytes-with-slice ba
    (lambda ([sa : (Ref (Slice u8 an))] [an : u64])
      (bytes-with-slice bb
        (lambda ([sb : (Ref (Slice u8 bn))] [bn : u64])
          (bv-cmp-slices sa an aoff alen sb bn boff blen coll))))))

(define-fn (bv-cmp-cell-bytes [a : BvCell] [b : BvCell] [coll : u8]
                              [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                              [s2 : (Ref Bytes)] [s3 : (Ref Bytes)]) -> i32
  (let ([sa (field a slab-id)] [ao (field a off)] [al (field a len)]
        [sb (field b slab-id)] [bo (field b off)] [bl (field b len)])
    (cond
      [(= sa 0)
       (cond
         [(= sb 0) (bv-cmp-bytes-sub s0 ao al s0 bo bl coll)]
         [(= sb 1) (bv-cmp-bytes-sub s0 ao al s1 bo bl coll)]
         [(= sb 2) (bv-cmp-bytes-sub s0 ao al s2 bo bl coll)]
         [else     (bv-cmp-bytes-sub s0 ao al s3 bo bl coll)])]
      [(= sa 1)
       (cond
         [(= sb 0) (bv-cmp-bytes-sub s1 ao al s0 bo bl coll)]
         [(= sb 1) (bv-cmp-bytes-sub s1 ao al s1 bo bl coll)]
         [(= sb 2) (bv-cmp-bytes-sub s1 ao al s2 bo bl coll)]
         [else     (bv-cmp-bytes-sub s1 ao al s3 bo bl coll)])]
      [(= sa 2)
       (cond
         [(= sb 0) (bv-cmp-bytes-sub s2 ao al s0 bo bl coll)]
         [(= sb 1) (bv-cmp-bytes-sub s2 ao al s1 bo bl coll)]
         [(= sb 2) (bv-cmp-bytes-sub s2 ao al s2 bo bl coll)]
         [else     (bv-cmp-bytes-sub s2 ao al s3 bo bl coll)])]
      [else
       (cond
         [(= sb 0) (bv-cmp-bytes-sub s3 ao al s0 bo bl coll)]
         [(= sb 1) (bv-cmp-bytes-sub s3 ao al s1 bo bl coll)]
         [(= sb 2) (bv-cmp-bytes-sub s3 ao al s2 bo bl coll)]
         [else     (bv-cmp-bytes-sub s3 ao al s3 bo bl coll)])])))

(define-fn (bv-both-numbers? [ta : i32] [tb : i32]) -> bool #:inline always
  (and (or (= ta 1) (= ta 2)) (or (= tb 1) (= tb 2))))

;; The common numeric comparison needs neither slabs nor collations.
(define-fn (bv-cmp-numbers [a : BvCell] [b : BvCell]) -> i32 #:inline always
  (sql-cmp-numbers (field a tag) (field a ival) (field a fval)
                   (field b tag) (field b ival) (field b fval)))

;; Exact SQLite value comparison on `BvCell` (NULL < INT/REAL < TEXT < BLOB).
(define-fn (bv-cell-cmp [a : BvCell] [b : BvCell] [coll : u8]
                        [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                        [s2 : (Ref Bytes)] [s3 : (Ref Bytes)]) -> i32
  (let ([ta (field a tag)]
        [tb (field b tag)])
    (cond
      [(bv-both-numbers? ta tb) (bv-cmp-numbers a b)]
      [(= ta 5) (if (= tb 5) 0 -1)]
      [(= tb 5) 1]
      [(and (= ta 3) (= tb 3))
       (if (and (= (field a subtype) 69) (= (field b subtype) 69)
                (= (shr (zext u64 (field a ival)) 32) (shr (zext u64 (field b ival)) 32)))
           (let ([ia (field a ival)] [ib (field b ival)])
             (cond [(< ia ib) -1] [(> ia ib) 1] [else 0]))
           (bv-cmp-cell-bytes a b coll s0 s1 s2 s3))]
      [(and (= ta 4) (= tb 4))
       (bv-cmp-cell-bytes a b 0 s0 s1 s2 s3)]
      [else
       (let ([ca (sql-sort-class ta)]
             [cb (sql-sort-class tb)])
         (cond [(< ca cb) -1] [(> ca cb) 1] [else 0]))])))

;; NUMERIC affinity keeps a REAL at either binary64 endpoint. An exact
;; primary-key lookup below also accepts the representable lower endpoint.
(define-fn (bv-numeric-real [d : f64] [aff : u8]) -> BvCell #:inline always
  (when (and (!= aff 4) (f> d -9223372036854775808.0) (f< d 9223372036854775808.0))
    (let ([i (f64->i64 d)])
      (when (f= (i64->f64 i) d) (return (bv-cell-int i)))))
  (bv-cell-real d))

(define-fn (bv-apply-numeric [c : BvCell] [aff : u8]
                             [s : (Ref (Slice u8 n))] [n : u64]) -> BvCell
  (cond
    [(= (field c tag) 1) (if (= aff 4) (bv-cell-real (i64->f64 (field c ival))) c)]
    [(= (field c tag) 2) (bv-numeric-real (field c fval) aff)]
    [(= (field c tag) 3)
     (var ([iv : i64 0] [dv : f64 0.0])
       (cond
         [(and (!= aff 4) (!= (decimal-strict-int! s n iv) 0)) (bv-cell-int iv)]
         [(= (decimal-strict-real! s n dv) 0) c]
         [else (bv-numeric-real dv aff)]))]
    [else c]))

(define-fn (bv-apply-aff-text-to-num [b : (Ref Bytes)] [off : u64] [len : u64]
                                     [aff : u8] [orig : BvCell]) -> BvCell
  (bytes-with-slice #:types (BvCell) b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (let* ([start (bv-min-u64 off n)] [k (bv-min-u64 len (-! n start))])
        (let-view ([text (sub-slice s start k)])
          (bv-apply-numeric orig aff text k))))))

;; Write any newly formatted TEXT into scratch (slab-id=2).
(define-fn (bv-cell-apply-affinity! [c : BvCell] [aff : u8]
                                    [scratch : (Mut Bytes)]
                                    [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                                    [s3 : (Ref Bytes)]) -> BvCell
  (let ([t (field c tag)])
    (cond
      [(or (= t 5) (= aff 0)) c]
      [(= aff 1)
       ;; AFF_TEXT
       (cond
         [(or (= t 3) (= t 4)) c]
         [(= t 1)
          (let* ([off0 (bytes-len scratch)]
                 [n    (bytes-append-i64-text-nul! scratch (field c ival))])
            (bv-cell-text 2 off0 n))]
         [else
          (let* ([off0 (bytes-len scratch)]
                 [n    (bytes-append-f64-text-nul! scratch (field c fval))])
            (bv-cell-text 2 off0 n))])]
      [(= t 1) (if (= aff 4) (bv-cell-real (i64->f64 (field c ival))) c)]
      [(= t 2) (bv-numeric-real (field c fval) aff)]
      [(= t 3)
       (let ([sid (field c slab-id)] [off (field c off)] [len (field c len)])
         (cond
           [(= sid 0) (bv-apply-aff-text-to-num s0 off len aff c)]
           [(= sid 1) (bv-apply-aff-text-to-num s1 off len aff c)]
           [(= sid 2) (bv-apply-aff-text-to-num scratch off len aff c)]
           [else      (bv-apply-aff-text-to-num s3 off len aff c)]))]
      [else c])))

(define-fn (bv-aff-is-num? [aff : u8]) -> bool #:inline always
  (or (= aff 2) (or (= aff 3) (= aff 4))))

;; Which conversion does the other operand impose on this one? An
;; expression with no affinity (5) is distinct from a BLOB column (0).
(define-fn (bv-comparison-affinity [own : u8] [other : u8]) -> u8 #:inline always
  (cond [(and (bv-aff-is-num? other) (not (bv-aff-is-num? own))) other]
        [(and (= own 5) (= other 1)) 1]
        [else 0]))

(define-fn (bv-tag-needs-conv? [t : i32] [aff : u8]) -> bool #:inline always
  (cond
    [(bv-aff-is-num? aff) (= t 3)]
    [(= aff 1) (or (= t 1) (= t 2))]
    [else #f]))

(define-fn (bv-aff-needs-conv? [c : BvCell] [aff : u8]) -> bool #:inline always
  (bv-tag-needs-conv? (field c tag) aff))

;; Exact port of `cmp_with_expr_affinity` (zero mallocs!).
(define-fn (bv-cell-cmp-aff [a : BvCell] [aff-a : u8]
                            [b : BvCell] [aff-b : u8]
                            [coll : u8]
                            [scratch : (Mut Bytes)]
                            [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                            [s3 : (Ref Bytes)]) -> i32
  ;; Fast path: both integers (most common comparison!)
  (if (and (= (field a tag) 1) (= (field b tag) 1))
      (let ([ia (field a ival)] [ib (field b ival)])
        (cond [(< ia ib) -1] [(> ia ib) 1] [else 0]))
      (let ([na (bv-comparison-affinity aff-a aff-b)]
            [nb (bv-comparison-affinity aff-b aff-a)])
        (cond
          [(bv-aff-needs-conv? b nb)
           (let ([v (bv-cell-apply-affinity! b nb scratch s0 s1 s3)])
             (bv-cell-cmp a v coll s0 s1 scratch s3))]
          [(bv-aff-needs-conv? a na)
           (let ([v (bv-cell-apply-affinity! a na scratch s0 s1 s3)])
             (bv-cell-cmp v b coll s0 s1 scratch s3))]
          [else (bv-cell-cmp a b coll s0 s1 scratch s3)]))))

(define-fn (bv-exact-pk [c : BvCell]) -> StrictIntRes
  (when (= (field c tag) 1) (return (StrictIntRes #t (field c ival))))
  (when (= (field c tag) 2)
    (let ([fv (field c fval)])
      (when (and (f>= fv -9223372036854775808.0) (f< fv 9223372036854775808.0))
        (let ([iv (f64->i64 fv)])
          (when (f= (i64->f64 iv) fv) (return (StrictIntRes #t iv)))))))
  (StrictIntRes #f 0))

(define-fn (bv-value-to-exact-pk [c : BvCell] [aff : u8]
                                 [data : (Ref (Slice u8 n))] [n : u64]) -> StrictIntRes
  (if (and (= (field c tag) 3) (not (bv-aff-is-num? aff)))
      (let ([conv (bv-apply-numeric c 3 data n)])
        (StrictIntRes (= (field conv tag) 1) (field conv ival)))
      (bv-exact-pk c)))

;; A converted text must have acquired an integer tag to qualify as a PK.
(define-fn (bv-cell-to-exact-pk [c : BvCell] [aff-other : u8]
                                [scratch : (Mut Bytes)]
                                [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                                [s3 : (Ref Bytes)]) -> StrictIntRes
  (if (and (= (field c tag) 3) (not (bv-aff-is-num? aff-other)))
      (let ([conv (bv-cell-apply-affinity! c 3 scratch s0 s1 s3)])
        (StrictIntRes (= (field conv tag) 1) (field conv ival)))
      (bv-exact-pk c)))

;; ============================================================================
;; 5. Canonical SQL Value & Row Hashing (INT 5 == REAL 5.0, Collation-Aware)
;; ============================================================================

(define-fn (bv-hash-mix64 [x0 : u64]) -> u64 #:inline always
  (let* ([x1 (* (bitxor x0 (shr x0 30)) #xBF58476D1CE4E5B9)]
         [x2 (* (bitxor x1 (shr x1 27)) #x94D049BB133111EB)])
    (bitxor x2 (shr x2 31))))

(define-fn (bv-hash-bytes [s : (Ref (Slice u8 n))] [n : u64]
                          [off : u64] [len : u64] [coll : u8] [is-blob : bool]) -> u64
  (let* ([so   (bv-min-u64 off n)]
         [av   (- n so)]
         [l0   (bv-min-u64 len av)]
         [l    (if (and (not is-blob) (= coll 2)) (slice-rtrim-space-len s n so l0) l0)]
         [l-safe (bv-min-u64 l av)]
         [seed : u64 (if is-blob (bitxor 14695981039346656037 #x4444)
                                 (bitxor 14695981039346656037 #x3333))])
    (loop ([i : u64 0] [h : u64 seed]) #:invariant (<= i l-safe)
      (if (< i l-safe)
          (let* ([raw (slice-ref s (+ so i))]
                 [b (if (and (not is-blob) (= coll 1)) (bv-ascii-lower raw) raw)])
            (recur (+! i 1) (* (bitxor h (zext u64 b)) 1099511628211)))
          h))))

(define-fn (bv-hash-number [t : i32] [i : i64] [f : f64]) -> u64 #:inline always
  (let ([d (if (= t 1) (i64->f64 i) f)])
    (bitxor (f64->bits (if (f= d 0.0) 0.0 d)) #x1111111111111111)))

(define-fn (bv-hash-slice [s : (Ref (Slice u8 n))] [n : u64]
                          [off : u64] [len : u64] [coll : u8] [is-blob : bool]) -> u64
  (bv-hash-mix64 (bv-hash-bytes s n off len coll is-blob)))

;; The scalar engine uses one SplitMix64 step, while the streaming engine
;; uses just its finalizer. Retain both bucket layouts during the transition.
(define-fn (bv-hash-mix-step [x : u64]) -> u64 #:inline always
  (bv-hash-mix64 (+ x #x9E3779B97F4A7C15)))

(define-fn (bv-hash-value [t : i32] [i : i64] [f : f64]
                          [s : (Ref (Slice u8 n))] [n : u64] [coll : u8]) -> u64
  (cond
    [(= t 5) #x5A172839]
    [(or (= t 1) (= t 2)) (bv-hash-mix-step (bv-hash-number t i f))]
    ;; A custom comparator may equate arbitrary strings. Use one bucket.
    [(and (= t 3) (> coll 2)) #x7777777712345678]
    [(or (= t 3) (= t 4)) (bv-hash-mix-step (bv-hash-bytes s n 0 n coll (= t 4)))]
    [else 0]))

(define-fn (bv-cell-hash [c : BvCell] [coll : u8]
                         [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                         [s2 : (Ref Bytes)] [s3 : (Ref Bytes)]) -> u64
  (let ([t (field c tag)])
    (cond
      [(= t 5) #x5A172839]
      [(or (= t 1) (= t 2))
       (bv-hash-mix64 (bv-hash-number t (field c ival) (field c fval)))]
      [(or (= t 3) (= t 4))
       (let ([is-blob (= t 4)]
             [sid (field c slab-id)]
             [off (field c off)]
             [len (field c len)])
         (cond
           [(= sid 0) (bytes-with-slice s0 (lambda ([sl : (Ref (Slice u8 n))] [n : u64])
                                             (bv-hash-slice sl n off len coll is-blob)))]
           [(= sid 1) (bytes-with-slice s1 (lambda ([sl : (Ref (Slice u8 n))] [n : u64])
                                             (bv-hash-slice sl n off len coll is-blob)))]
           [(= sid 2) (bytes-with-slice s2 (lambda ([sl : (Ref (Slice u8 n))] [n : u64])
                                             (bv-hash-slice sl n off len coll is-blob)))]
           [else      (bytes-with-slice s3 (lambda ([sl : (Ref (Slice u8 n))] [n : u64])
                                             (bv-hash-slice sl n off len coll is-blob)))]))]
      [else 0])))

(define-fn (bv-cell-hash-norm [c : BvCell] [norm-aff : u8] [coll : u8]
                              [scratch : (Mut Bytes)]
                              [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                              [s3 : (Ref Bytes)]) -> u64
  (if (and (!= norm-aff 0) (bv-aff-needs-conv? c norm-aff))
      (let ([conv (bv-cell-apply-affinity! c norm-aff scratch s0 s1 s3)])
        (bv-cell-hash conv coll s0 s1 scratch s3))
      (bv-cell-hash c coll s0 s1 scratch s3)))

(define-fn (bv-row-hash-colls-slab [r : (Ref BvRowBuf)] [sl : (Ref Bytes)]
                                   [colls : (Ref (Vec u8))]) -> u64
  (with-view ([cs r -> cells])
    (vec-with-slice #:types (BvCell u64) cs
      (lambda ([ca : (Ref (Slice BvCell nc))] [nc : u64])
        (vec-with-slice #:types (u8 u64) colls
          (lambda ([cl : (Ref (Slice u8 nl))] [nl : u64])
            (loop ([i : u64 0] [h : u64 #x243F6A8885A308D3]) #:invariant (<= i nc)
              (if (< i nc)
                  (let ([coll (if (< i nl) (slice-ref cl i) (trunc u8 0))]
                        [c    (slice-ref ca i)])
                    (recur (+! i 1) (bv-hash-mix64 (bitxor h (bv-cell-hash c coll sl sl sl sl)))))
                  h))))))))

(define-fn (bv-row-hash-colls [r : (Ref BvRowBuf)] [colls : (Ref (Vec u8))]) -> u64
  (bv-rowbuf-with-slab #:types (u64) r
    (lambda ([sl : (Ref Bytes)])
      (bv-row-hash-colls-slab r sl colls))))

;; Compare row `r` (whose TEXT/BLOB slab is `rsl`) against stored row starting at `base` in `seen-cells` / `seen-slab`.
(define-fn (bv-rows-equal-colls-slab? [r : (Ref BvRowBuf)] [rsl : (Ref Bytes)]
                                      [seen-cells : (Ref (Vec BvCell))]
                                      [seen-slab : (Ref Bytes)]
                                      [base : u64]
                                      [colls : (Ref (Vec u8))]) -> bool
  (with-view ([rcs r -> cells])
    (vec-with-slice #:types (BvCell bool) rcs
      (lambda ([ra : (Ref (Slice BvCell nc))] [nc : u64])
        (vec-with-slice #:types (BvCell bool) seen-cells
          (lambda ([sa : (Ref (Slice BvCell sn))] [sn : u64])
            (vec-with-slice #:types (u8 bool) colls
              (lambda ([cl : (Ref (Slice u8 nl))] [nl : u64])
                (if (or (> base sn) (< (- sn base) nc))
                    #f
                    (loop ([i : u64 0]) #:invariant (<= i nc)
                      (if (< i nc)
                          (let* ([coll (if (< i nl) (slice-ref cl i) (trunc u8 0))]
                                 [ca   (slice-ref ra i)]
                                 [cb0  (slice-ref sa (+ base i))]
                                 ;; Mark `cb` as slab-id=3 so it reads `seen-slab`!
                                 [cb   (BvCell (field cb0 tag) 3 0 0 (field cb0 num)
                                               (field cb0 off) (field cb0 len))])
                            (if (= (bv-cell-cmp ca cb coll rsl rsl rsl seen-slab) 0)
                                (recur (+! i 1))
                                #f))
                          #t)))))))))))

;; Compare row `r` against stored row starting at `base` in `seen-cells` / `seen-slab`.
(define-fn (bv-rows-equal-colls? [r : (Ref BvRowBuf)]
                                 [seen-cells : (Ref (Vec BvCell))]
                                 [seen-slab : (Ref Bytes)]
                                 [base : u64]
                                 [colls : (Ref (Vec u8))]) -> bool
  (bv-rowbuf-with-slab #:types (bool) r
    (lambda ([rsl : (Ref Bytes)])
      (bv-rows-equal-colls-slab? r rsl seen-cells seen-slab base colls))))

;; ============================================================================
;; 6. Zero-Alloc Inline SQLite ASCII Case-Insensitive LIKE Matcher
;; ============================================================================

(define-fn (bv-like-bytes [bs : (Ref Bytes)] [soff : u64] [slen : u64]
                          [bp : (Ref Bytes)] [poff : u64] [plen : u64]
                          [esc : i32]) -> bool #:inline always
  (bytes-with-slice bs
    (lambda ([s : (Ref (Slice u8 sn))] [sn : u64])
      (bytes-with-slice bp
        (lambda ([p : (Ref (Slice u8 pn))] [pn : u64])
          (let* ([so (min soff sn)] [sl (min slen (- sn so))]
                 [po (min poff pn)] [pl (min plen (- pn po))])
            (let-view ([str (sub-slice s so sl)] [pat (sub-slice p po pl)])
              (sql-like? str sl pat pl esc))))))))

;; ============================================================================
;; 7. Zero-Alloc Order-Preserving Index Key Encoder on `BvCell`
;; ============================================================================

(define-fn (bv-key-encode-cell! [out : (Mut Bytes)] [c : BvCell]
                                [coll : u8] [desc : bool]
                                [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                                [s2 : (Ref Bytes)] [s3 : (Ref Bytes)]) -> Unit
  (let ([start (bytes-len out)] [t (field c tag)])
    (cond
      [(or (= t 1) (and (= t 2) (f= (field c fval) (field c fval))))
       (key-append-number! out (= t 1) (field c ival) (field c fval))]
      [(and (= t 3) (= (field c subtype) 69))
       (bytes-push! out #x21)
       (bytes-push-be-u64! out (zext u64 (field c ival)))]
      [(or (= t 3) (= t 4))
       (let ([sid (field c slab-id)] [off (field c off)] [len (field c len)])
         (cond
           [(= sid 0) (key-append-bytes! out s0 off len (= t 3) coll)]
           [(= sid 1) (key-append-bytes! out s1 off len (= t 3) coll)]
           [(= sid 2) (key-append-bytes! out s2 off len (= t 3) coll)]
           [else      (key-append-bytes! out s3 off len (= t 3) coll)]))]
      [else (bytes-push! out #x05)])
    (when desc (key-invert-tail! out start))))

(define-fn (bv-key-append-ff9! [out : (Mut Bytes)]) -> Unit #:inline always
  (bytes-push-be-u64! out #xFFFFFFFFFFFFFFFF)
  (bytes-push! out #xFF))

;; ============================================================================
;; 8. Fast Single-Pass SQLite 3 Binary Record Decoder (`bv-decode-table-row!`)
;; ============================================================================

;; Multi-byte SQLite 1-9 byte big-endian varint decoder on `rec[pos..end)`.
(define-fn (bv-decode-varint-slow [rec : (Ref (Slice u8 n))] [n : u64]
                                  [pos : u64] [end : u64]) -> VarintDec
  #:requires (and (<= end n) (<= pos end))
  (loop ([i : u64 0] [p : u64 pos] [v : u64 0])
    #:invariant (and (<= i 9) (<= p end))
    (if (or (>= p end) (>= i 9))
        (VarintDec #f 0 p)
        (let ([b (slice-ref rec p)])
          (if (= i 8)
              (VarintDec #t (bitor (shl v 8) (zext u64 b)) (+! p 1))
              (let ([nv (bitor (shl v 7) (zext u64 (bitand b 127)))])
                (if (= (bitand b 128) 0)
                    (VarintDec #t nv (+! p 1))
                    (recur (+! i 1) (+! p 1) nv))))))))

(define-fn (bv-decode-varint [rec : (Ref (Slice u8 n))] [n : u64]
                             [pos : u64] [end : u64]) -> VarintDec #:inline always
  #:requires (and (<= end n) (<= pos end))
  (if (< pos end)
      (let ([b0 (slice-ref rec pos)])
        (if (likely (< b0 128))
            (VarintDec #t (zext u64 b0) (+! pos 1))
            (bv-decode-varint-slow rec n pos end)))
      (VarintDec #f 0 pos)))

;; The type of a TEXT or BLOB is often two bytes long.
(define-fn (bv-decode-type [rec : (Ref (Slice u8 n))] [n : u64]
                           [pos : u64] [end : u64]) -> VarintDec #:inline always
  #:requires (and (<= end n) (<= pos end))
  (if (and (< pos end) (< (+! pos 1) end))
      (let ([b0 (zext u64 (slice-ref rec pos))] [b1 (zext u64 (slice-ref rec (+! pos 1)))])
        (cond
          [(< b0 128) (VarintDec #t b0 (+! pos 1))]
          [(< b1 128) (VarintDec #t (bitor (shl (bitand b0 127) 7) b1) (+! pos 2))]
          [else (bv-decode-varint-slow rec n pos end)]))
      (bv-decode-varint rec n pos end)))

(define-const SERIAL_TYPE_WIDTHS : (Array u8 12) (array-make 0 1 2 3 4 6 8 8 0 0 0 0))

(define-fn (bv-serial-type-len [st : u64]) -> u64 #:inline always
  ;; The guard proves the lookup in bounds directly against `.rodata`.
  (if (< st 12)
      (zext u64 (array-ref SERIAL_TYPE_WIDTHS st))
      (shr (- st 12) 1)))

(define-fn (bv-ext-serial-type-len [ext : u64]) -> u64 #:inline always
  (cond
    [(= ext 0) 0]
    [(= ext 1) 16]
    [(>= ext 8) (shr (- ext 8) 2)]
    [else 0]))

;; Decode an extended Format 5 record column (`st == 11`, second header varint `ext`).
(define-fn (bv-decode-ext-cell [rec : (Ref (Slice u8 n))] [n : u64]
                               [ext : u64] [off : u64] [blen : u64]
                               [base-rec-off : u64]
                               [copy-to-slab : bool]
                               [out-slab : (Mut Bytes)]) -> BvCell #:inline always
  #:requires (and (<= off n) (>= (- n off) blen))
  (cond
    [(= ext 0)
     (BvCell 1 0 66 0 (BvNum #:ival 1) 0 0)]
    [(and (= ext 1) (= blen 16))
     (if copy-to-slab
         (let-view ([sub (sub-slice rec off 16)])
           (let ([noff (bytes-append-slice-nul! out-slab sub 16)])
             (BvCell 4 0 85 0 (BvNum #:ival 0) noff 16)))
         (BvCell 4 0 85 0 (BvNum #:ival 0) (+ base-rec-off off) 16))]
    [(>= ext 8)
     (let ([ekind (bitand (- ext 8) 3)])
       (cond
         [(and (= ekind 3) (>= blen 8))
          (let ([packed (load-be i64 rec off)]
                [llen   (- blen 8)])
            (if copy-to-slab
                (let-view ([sub (sub-slice rec (+ off 8) llen)])
                  (let ([noff (bytes-append-slice-nul! out-slab sub llen)])
                    (BvCell 3 0 69 0 (BvNum #:ival packed) noff llen)))
                (BvCell 3 0 69 0 (BvNum #:ival packed) (+ base-rec-off (+ off 8)) llen)))]
         [else
          (let ([tag : i32 (if (= ekind 0) 3 4)]
                [subt : u8 (cond [(= ekind 0) 74] [(= ekind 1) 98] [else 65])])
            (if copy-to-slab
                (let-view ([sub (sub-slice rec off blen)])
                  (let ([noff (bytes-append-slice-nul! out-slab sub blen)])
                    (BvCell tag 0 subt 0 (BvNum #:ival 0) noff blen)))
                (BvCell tag 0 subt 0 (BvNum #:ival 0) (+ base-rec-off off) blen)))]))]
    [else (bv-cell-null)]))

;; Decode a single SQLite record column body at `rec[off .. off+blen)`.
(define-fn (bv-decode-body-cell [rec : (Ref (Slice u8 n))] [n : u64]
                                [st : u64] [off : u64] [blen : u64]
                                [base-rec-off : u64]
                                [copy-to-slab : bool]
                                [out-slab : (Mut Bytes)]) -> BvCell #:inline always
  #:requires (and (<= off n) (>= (- n off) blen))
  (if (>= st 12)
      (let ([tag : i32 (if (!= (bitand st 1) 0) 3 4)])
        (if copy-to-slab
            (let-view ([sub (sub-slice rec off blen)])
              (let ([noff (bytes-append-slice-nul! out-slab sub blen)])
                (BvCell tag 0 0 0 (BvNum #:ival 0) noff blen)))
            (BvCell tag 0 0 0 (BvNum #:ival 0) (+ base-rec-off off) blen)))
      (switch st
        [0 (bv-cell-null)]
        [1 (if (>= blen 1) (bv-cell-int (sext i64 (sext i8 (slice-ref rec off)))) (bv-cell-null))]
        [2 (if (>= blen 2) (bv-cell-int (sext i64 (sext i16 (load-be u16 rec off)))) (bv-cell-null))]
        [3 (if (>= blen 3)
               (let* ([b0 (zext u32 (slice-ref rec off))]
                      [b1 (zext u32 (slice-ref rec (+! off 1)))]
                      [b2 (zext u32 (slice-ref rec (+! off 2)))]
                      [u0 (bitor (shl b0 16) (bitor (shl b1 8) b2))]
                      [u  (if (!= (bitand u0 #x800000) 0) (bitor u0 #xFF000000) u0)])
                 (bv-cell-int (sext i64 (sext i32 u))))
               (bv-cell-null))]
        [4 (if (>= blen 4) (bv-cell-int (sext i64 (sext i32 (load-be u32 rec off)))) (bv-cell-null))]
        [5 (if (and (>= blen 6) (>= n 6) (<= off (- n 6)))
               (let* ([hi (zext u64 (load-be u16 rec off))]
                      [lo (zext u64 (load-be u32 rec (+! off 2)))]
                      [u0 (bitor (shl hi 32) lo)]
                      [u  (if (!= (bitand u0 #x800000000000) 0) (bitor u0 #xFFFF000000000000) u0)])
                 (bv-cell-int (sext i64 u)))
               (bv-cell-null))]
        [6 (if (>= blen 8) (bv-cell-int (sext i64 (load-be u64 rec off))) (bv-cell-null))]
        [7 (if (>= blen 8) (bv-cell-real (bits->f64 (load-be u64 rec off))) (bv-cell-null))]
        [8 (bv-cell-int 0)]
        [9 (bv-cell-int 1)]
        [10 (BvCell 1 0 66 0 (BvNum #:ival 0) 0 0)]
        [else (bv-cell-null)])))

;; Read a single physical column, without materializing a whole BvRowBuf.
;; Tag 0 denotes a malformed record. A missing trailing physical column
;; means NULL. The caller resolves rowid aliases and schema defaults.
(define-fn (bv-decode-table-column! [rec : (Ref (Slice u8 n))] [n : u64]
                                     [base : u64] [column : u64]
                                     [scratch : (Mut Bytes)]) -> BvCell #:inline always
  (let* ([bad (BvCell 0 0 0 0 (BvNum #:ival 0) 0 0)]
         [hv (bv-decode-varint rec n 0 n)]
         [hs (field hv val)]
         [h0 (field hv next)])
    (if (or (not (field hv ok)) (> hs n) (> h0 hs))
        bad
        (loop ([left : u64 column] [hp : u64 h0] [bo : u64 hs])
          #:invariant (and (<= hp hs) (<= bo n))
          (if (= hp hs)
              (bv-cell-null)
              (let* ([sv (bv-decode-varint rec n hp hs)]
                     [st (field sv val)]
                     [nhp (field sv next)])
                (if (or (not (field sv ok)) (> nhp hs))
                    bad
                    (if (= st 11)
                        (let* ([ev (bv-decode-varint rec n nhp hs)]
                               [ex (field ev val)]
                               [nhp2 (field ev next)]
                               [width (bv-ext-serial-type-len ex)])
                          (cond
                            [(or (not (field ev ok)) (> nhp2 hs) (> width (- n bo))) bad]
                            [(= left 0)
                             (bv-decode-ext-cell rec n ex bo width base #f scratch)]
                            [else (recur (- left 1) nhp2 (+ bo width))]))
                        (let ([width (bv-serial-type-len st)])
                          (cond
                            [(> width (- n bo)) bad]
                            [(= left 0)
                             (bv-decode-body-cell rec n st bo width base #f scratch)]
                            [else (recur (- left 1) nhp (+ bo width))]))))))))))

;; A projection or filter reads only the slots in its fixed mask. Leave
;; the other slots of its private work row alone. The public decoder also
;; clears unselected slots, handles wide schemas and copies default values.
(define-fn (bv-decode-projected-row! [tm : (Ref BvTableMeta)] [rid : i64]
                                     [buf : (Ref Bytes)] [base : u64] [len : u64]
                                     [mask : u64] [out : (Mut BvRowBuf)]) -> i32
  #:requires (and (<= base (field (field buf data) len))
                  (<= len (- (field (field buf data) len) base)))
  (let* ([pk (field tm int-pk-col)]
         [physical (if (and (>= pk 0) (< pk 64))
                       (bitand mask (bitnot (shl 1 (zext u64 pk))))
                       mask)])
    (set-field! out rowid rid)
    (set-field! out has-rowid (not (field tm without-rowid)))
    (set-field! out uses-pinned #f)
    (with-view #:mut ([cs out -> cells] [sl out -> slab])
      (let-view #:mut ([(oc ocap) (vec-mut-slice cs)])
        (when (and (>= pk 0) (< (zext u64 pk) ocap))
          (slice-set! oc (zext u64 pk) (bv-cell-int rid)))
        (let-view ([(p _n) (bytes-slice buf)])
          (let-view ([rec (sub-slice p base len)])
            (let* ([hv (bv-decode-varint rec len 0 len)]
                   [hs (field hv val)] [h0 (field hv next)])
              (if (or (not (field hv ok)) (> hs len) (> h0 hs))
                  -1
                  (loop ([i : u64 0] [hp : u64 h0] [bo : u64 hs] [bits : u64 physical])
                    #:invariant (and (<= hp hs) (<= bo len))
                    (cond
                      [(= bits 0) 0]
                      ;; An old record can be shorter after ALTER TABLE.
                      [(= hp hs)
                       (when (and (!= (bitand bits 1) 0) (< i ocap))
                         (slice-set! oc i (bv-cell-null)))
                       (recur (+ i 1) hp bo (shr bits 1))]
                      [else
                       (let* ([sv (bv-decode-varint rec len hp hs)]
                              [st (field sv val)] [next (field sv next)])
                         (if (or (not (field sv ok)) (> next hs))
                             -1
                             (if (unlikely (= st 11))
                                 (let* ([ev (bv-decode-varint rec len next hs)]
                                        [ex (field ev val)] [next2 (field ev next)]
                                        [width (bv-ext-serial-type-len ex)])
                                   (if (or (not (field ev ok)) (> next2 hs) (> width (- len bo)))
                                       -1
                                       (begin
                                         (when (and (!= (bitand bits 1) 0) (< i ocap))
                                           (slice-set! oc i (bv-decode-ext-cell rec len ex bo width base #f sl)))
                                         (recur (+ i 1) next2 (+! bo width) (shr bits 1)))))
                                 (let ([width (bv-serial-type-len st)])
                                   (if (> width (- len bo))
                                       -1
                                       (begin
                                         (when (and (!= (bitand bits 1) 0) (< i ocap))
                                           (slice-set! oc i (bv-decode-body-cell rec len st bo width base #f sl)))
                                         (recur (+ i 1) next (+! bo width) (shr bits 1))))))))]))))))))))

;; The scalar executor can patch one physical field in place. A projected
;; prefix alone cannot justify this optimization. Only set stored when
;; the header and body both ended on the final field examined.
(define-struct RecordInfo #:layout c
  [edit-col : i32] [stored : i32] [type-pos : u64] [body-pos : u64] [prior : u64])

;; Single-pass record reader shared by streaming and materialized rows.
;; Return the first unfilled column, or UINT64_MAX for a malformed record.
;; A short row can have schema defaults, so callers fill the tail. The
;; rowid alias is always present, even if it falls outside the prefix.
(define-fn (bv-decode-record! [rec : (Ref (Slice u8 n))] [n : u64]
                              [rowid : i64] [pk : i32] [mask : u64]
                              [base : u64] [copy? : bool] [slab : (Mut Bytes)]
                              [out : (Mut (Slice BvCell cols))] [cols : u64]
                              [info : (Mut RecordInfo)]) -> u64
  #:inline always
  (set-field! info stored -1)
  (let* ([pk-col (if (>= pk 0) (zext u64 pk) cols)]
         [clipped (if (< cols 64) (bitand mask (- (shl 1 cols) 1)) mask)]
         [physical (if (and (< pk-col cols) (< pk-col 64))
                       (bitand clipped (bitnot (shl 1 pk-col))) clipped)])
    (when (< pk-col cols) (slice-set! out pk-col (bv-cell-int rowid)))
    (when (= physical 0)
      (for-index ([i cols])
        (unless (= i pk-col) (slice-set! out i (bv-cell-null))))
      (return cols))
    (let* ([header (bv-decode-varint rec n 0 n)]
           [size (field header val)] [start (field header next)]
           [edit-col (field info edit-col)]
           [has-edit (>= edit-col 0)])
      (when (or (not (field header ok)) (> size n) (> start size))
        (return #xffffffffffffffff))
      (loop ([i : u64 0] [hp : u64 start] [body : u64 size] [bits : u64 physical])
        #:invariant (and (<= i cols) (<= hp size) (<= body n))
        (if (and (< hp size) (< i cols) (!= bits 0))
            (let* ([serial (bv-decode-varint rec n hp size)]
                   [st (field serial val)] [next (field serial next)])
              (when (or (not (field serial ok)) (> next size))
                (return #xffffffffffffffff))
              (if (unlikely (= st 11))
                  (let* ([ev (bv-decode-varint rec n next size)]
                         [ex (field ev val)] [next2 (field ev next)]
                         [width (bv-ext-serial-type-len ex)])
                    (when (or (not (field ev ok)) (> next2 size) (> width (- n body)))
                      (return #xffffffffffffffff))
                    (when (and (unlikely has-edit) (= i (zext u64 edit-col)))
                      (set-field! info type-pos hp)
                      (set-field! info body-pos body)
                      (set-field! info prior width))
                    (unless (= i pk-col)
                      (slice-set! out i
                        (if (= (bitand bits 1) 0)
                            (bv-cell-null)
                            (bv-decode-ext-cell rec n ex body width base copy? slab))))
                    (recur (+! i 1) next2 (+! body width) (shr bits 1)))
                  (let ([width (bv-serial-type-len st)])
                    (when (> width (- n body))
                      (return #xffffffffffffffff))
                    (when (and (unlikely has-edit) (= i (zext u64 edit-col)))
                      (set-field! info type-pos hp)
                      (set-field! info body-pos body)
                      (set-field! info prior width))
                    (unless (= i pk-col)
                      (slice-set! out i
                        (if (= (bitand bits 1) 0)
                            (bv-cell-null)
                            (bv-decode-body-cell rec n st body width base copy? slab))))
                    (recur (+! i 1) next (+! body width) (shr bits 1)))))
            (begin
              (when (and (= hp size) (= body n) (<= i #x7fffffff))
                (set-field! info stored (trunc i32 i)))
              i))))))

;; Streaming plans store the ALTER TABLE defaults in their own slab.
(define-fn (bv-decode-table-slice! [tm : (Ref BvTableMeta)] [rowid : i64]
                                   [rec : (Ref (Slice u8 rlen))] [rlen : u64]
                                   [base-rec-off : u64] [col-mask : u64] [copy-to-slab : bool]
                                   [out-cells : (Mut (Slice BvCell ocap))] [ocap : u64]
                                   [out-slab : (Mut Bytes)] [info : (Mut RecordInfo)]) -> i32
  (let* ([ncols (min (zext u64 (field tm ncols)) ocap)]
         [pk (field tm int-pk-col)]
         [fin-c (let-view #:mut ([dst (sub-slice out-cells 0 ncols)])
                  (bv-decode-record! rec rlen rowid pk col-mask base-rec-off copy-to-slab
                                     out-slab dst ncols info))])
    (when (> fin-c ncols) (return -1))
    (when (< fin-c ncols)
      (with-view ([dcs tm -> def-cells] [dsl tm -> def-slab])
        (vec-with-slice #:types (BvCell Unit) dcs
          (lambda ([da : (Ref (Slice BvCell dn))] [dn : u64])
            (loop ([i : u64 fin-c]) #:invariant (<= i ncols)
              (when (< i ncols)
                (unless (and (>= pk 0) (= i (zext u64 pk)))
                  (if (and (field tm has-defaults) (< i dn)
                           (or (>= i 64) (!= (bitand col-mask (shl 1 i)) 0)))
                      (let ([dc (slice-ref da i)])
                        (if (and copy-to-slab (or (= (field dc tag) 3) (= (field dc tag) 4)))
                            (let ([off (bytes-append-sub-nul! out-slab dsl (field dc off) (field dc len))])
                              (slice-set! out-cells i (BvCell (field dc tag) 0 (field dc subtype) 0 (field dc num) off (field dc len))))
                            (slice-set! out-cells i dc)))
                      (slice-set! out-cells i (bv-cell-null))))
                (recur (+! i 1))))))))
    0))

;; Public table row decoder: decodes `buf[off .. off+len)` directly into `out`.
;; When `copy-to-slab == #f`, TEXT/BLOB cells point directly into `buf` with `slab-id = 0` (ZERO copy!).
(define-fn (bv-decode-table-row! [tm : (Ref BvTableMeta)]
                                 [rowid : i64]
                                 [buf : (Ref Bytes)] [off : u64] [len : u64]
                                 [col-mask : u64]
                                 [copy-to-slab : bool]
                                 [out : (Mut BvRowBuf)]) -> i32
  #:requires (and (<= off (field (field buf data) len))
                  (<= len (- (field (field buf data) len) off)))
  (set-field! out rowid rowid)
  (set-field! out has-rowid (not (field tm without-rowid)))
  (set-field! out uses-pinned #f)
  (when copy-to-slab
    (with-view #:mut ([sl out -> slab])
      (bytes-clear! sl)))
  (let-view ([(full _fn) (bytes-slice buf)])
    (let-view ([rec (sub-slice full off len)])
      (with-view #:mut ([cs out -> cells]
                        [sl out -> slab])
        (let-view #:mut ([(oc ocap) (vec-mut-slice cs)])
          (let ([info (RecordInfo -1 -1 0 0 0)])
            (bv-decode-table-slice! tm rowid rec len off col-mask copy-to-slab oc ocap sl info)))))))

;; ============================================================================
;; 9. Covering Secondary Index Key Decoder (`bv-decode-idx-key!`)
;; ============================================================================

(define-fn (bv-idx-kbyte [k : (Ref (Slice u8 kn))] [kn : u64] [pos : u64] [desc : bool]) -> u8 #:inline always
  #:requires (< pos kn)
  (let ([b (slice-ref k pos)])
    (if desc (bitxor b #xFF) b)))

(define-fn (bv-idx-be64 [k : (Ref (Slice u8 kn))] [kn : u64] [pos : u64] [desc : bool]) -> u64 #:inline always
  #:requires (and (<= pos kn) (>= (- kn pos) 8))
  (let ([u (load-be u64 k pos)])
    (if desc (bitxor u #xFFFFFFFFFFFFFFFF) u)))

(define-fn (bv-idx-real [k : (Ref (Slice u8 kn))] [kn : u64] [pos : u64] [desc : bool]) -> f64
  #:inline always
  #:requires (and (<= pos kn) (>= (- kn pos) 8))
  (let ([ord (bv-idx-be64 k kn pos desc)])
    (bits->f64 (if (!= (bitand ord #x8000000000000000) 0)
                   (bitxor ord #x8000000000000000)
                   (bitxor ord #xFFFFFFFFFFFFFFFF)))))

(define-fn (bv-idx-col-len-at [k : (Ref (Slice u8 kn))] [kn : u64] [pos : u64] [desc : bool]) -> u64
  (if (>= pos kn)
      0
      (let ([tag (bv-idx-kbyte k kn pos desc)])
        (cond
          [(= tag #x05) 1]
          [(= tag #x10)
           (if (< (- kn pos) 10)
               0
               (let ([sub (bv-idx-kbyte k kn (+ pos 9) desc)])
                 (cond
                   [(= sub #x80) 10]
                   [(and (or (= sub #x7F) (= sub #x81)) (>= (- kn pos) 18)) 18]
                   [else 0])))]
          [(= tag #x21) (if (>= (- kn pos) 9) 9 0)]
          [(or (= tag #x20) (= tag #x30))
           (let ([end (field (key-escaped-span k kn (+! pos 1) desc) next)])
             (if (and (> end pos) (<= end kn)) (-! end pos) 0))]
          [else 0]))))

(define-fn (bv-decode-idx-col-at! [k : (Ref (Slice u8 kn))] [kn : u64]
                                  [pos : u64] [base-koff : u64]
                                  [desc : bool] [col-aff : u8]
                                  [copy-to-slab : bool]
                                  [out-slab : (Mut Bytes)]) -> IdxColDec
  (if (>= pos kn)
      (IdxColDec #f (bv-cell-null) pos)
      (let ([tag (bv-idx-kbyte k kn pos desc)])
        (cond
          [(= tag #x05)
           (IdxColDec #t (bv-cell-null) (+ pos 1))]
          [(= tag #x10)
           (if (< (- kn pos) 10)
               (IdxColDec #f (bv-cell-null) pos)
               (let ([sub (bv-idx-kbyte k kn (+ pos 9) desc)])
                 (cond
                   [(= sub #x80)
                    (let ([d (bv-idx-real k kn (+ pos 1) desc)])
                      (if (and (or (= col-aff 3) (= col-aff 2))
                               (f= d d)
                               (f>= d -9223372036854775808.0)
                               (f< d 9223372036854775808.0))
                          (let ([iv (f64->i64 d)])
                            (if (f= (i64->f64 iv) d)
                                (IdxColDec #t (bv-cell-int iv) (+ pos 10))
                                (IdxColDec #t (bv-cell-real d) (+ pos 10))))
                          (IdxColDec #t (bv-cell-real d) (+ pos 10))))]
                   [(and (or (= sub #x7F) (= sub #x81)) (>= (- kn pos) 18))
                    (let* ([ord-i (bv-idx-be64 k kn (+ pos 10) desc)]
                           [iv    (sext i64 (bitxor ord-i #x8000000000000000))])
                      (IdxColDec #t (bv-cell-int iv) (+ pos 18)))]
                   [else
                    (IdxColDec #f (bv-cell-null) pos)])))]
          [(or (= tag #x20) (= tag #x30))
           (let ([vtag : i32 (if (= tag #x20) 3 4)])
             (let* ([span (key-escaped-span k kn (+! pos 1) desc)]
                    [next-p (field span next)])
               (if (or (<= next-p pos) (> next-p kn) (< (- next-p pos) 3))
                   (IdxColDec #f (bv-cell-null) pos)
                   (let ([has-esc (field span escaped)] [end-pos (-! next-p 2)])
                     (if (and (not desc) (not has-esc) (<= end-pos kn) (>= end-pos (+ pos 1)))
                         (let ([dlen (- end-pos (+ pos 1))])
                           (if copy-to-slab
                               (let-view ([sub (sub-slice k (+ pos 1) dlen)])
                                 (let ([noff (bytes-append-slice-nul! out-slab sub dlen)])
                                   (IdxColDec #t (BvCell vtag 0 0 0 (BvNum #:ival 0) noff dlen) next-p)))
                               (IdxColDec #t (BvCell vtag 0 0 0 (BvNum #:ival 0) (+ base-koff (+ pos 1)) dlen) next-p)))
                         ;; DESC or escaped NUL: unescape directly into out-slab + NUL
                         (let ([off0 (bytes-len out-slab)]
                               [safe-end (bv-min-u64 end-pos kn)])
                           (when (<= (+ pos 1) safe-end)
                             (loop ([r : u64 (+ pos 1)]) #:invariant (<= r safe-end)
                               (when (< r safe-end)
                                 (let ([b0 (bv-idx-kbyte k kn r desc)])
                                   (if (!= b0 0)
                                       (begin (bytes-push! out-slab b0) (recur (+! r 1)))
                                       (begin (bytes-push! out-slab 0)
                                              (if (and (>= (- safe-end r) 2)) (recur (+ r 2)) (recur safe-end))))))))
                           (let ([dlen (- (bytes-len out-slab) off0)])
                             (bytes-push! out-slab 0)
                             ;; Copied rows own slab 0. Borrowed rows use scratch slab 2.
                             (IdxColDec #t (BvCell vtag (if copy-to-slab 0 2) 0 0 (BvNum #:ival 0) off0 dlen) next-p))))))))]
          [else (IdxColDec #f (bv-cell-null) pos)]))))

;; The key canonicalizes integer and real -2^63. INTEGER affinity can
;; retain either representation, so the record must decide the type.
(define-fn (bv-idx-needs-row? [cell : BvCell]) -> bool #:inline always
  (and (= (field cell tag) 1) (= (field cell ival) -9223372036854775808)))

;; Decode a covering key into caller-owned cells. Ordinary ASC values
;; can borrow the source. Escaped or reversed values use the destination
;; slab, as do all TEXT/BLOB values when copy-to-slab is set.
(define-fn (bv-decode-idx-slice! [ncols-u64 : u64] [pk-i32 : i32] [im : (Ref BvIdxMeta)]
                                 [rowid : i64] [ks : (Ref (Slice u8 kl))] [kl : u64]
                                 [base : u64] [col-mask : u64] [copy-to-slab : bool]
                                 [oc : (Mut (Slice BvCell ocap))] [ocap : u64]
                                 [slab : (Mut Bytes)]) -> i32
  (with-view ([cidxs im -> col-idxs array-slice]
              [caffs im -> col-affs array-slice]
              [descs im -> desc array-slice])
    (let* ([ncols     (bv-min-u64 ncols-u64 ocap)]
           [has-pk    (and (>= pk-i32 0) (< (zext u64 pk-i32) ncols))]
           [pk-u64    (bv-min-u64 (if (>= pk-i32 0) (zext u64 pk-i32) ncols) ncols)]
           [mask0     (if (< ncols 64)
                          (bitand col-mask (- (shl 1 ncols) 1))
                          col-mask)]
           [incols0   (zext u64 (field im ncols))]
           [incols    (bv-min-u64 incols0 16)])
      (for-index ([i ncols])
        (slice-set! oc i (bv-cell-null)))
      (when (and has-pk (< pk-u64 ncols))
        (slice-set! oc pk-u64 (bv-cell-int rowid)))
      (let ([rem0 (if (and has-pk (< pk-u64 64))
                      (bitand mask0 (bitnot (shl 1 pk-u64)))
                      mask0)])
        (if (= rem0 0)
            0
            (loop ([k : u64 0] [pos : u64 0] [rem : u64 rem0])
              #:invariant (and (<= k incols) (<= pos kl))
              (if (and (< k incols) (!= rem 0))
                  (let* ([ci-i32 (slice-ref cidxs k)]
                         [desc   (!= (slice-ref descs k) 0)])
                    (if (and (>= ci-i32 0)
                             (< (zext u64 ci-i32) ncols)
                             (< (zext u64 ci-i32) 64)
                             (!= (bitand rem (shl 1 (zext u64 ci-i32))) 0))
                        (let* ([ci   (zext u64 ci-i32)]
                               [aff  (slice-ref caffs k)]
                               [dec  (bv-decode-idx-col-at! ks kl pos base desc aff copy-to-slab slab)]
                               [dnext (field dec next)])
                          (cond
                            [(or (not (field dec ok)) (> dnext kl)) -1]
                            [(bv-idx-needs-row? (field dec cell)) 1]
                            [else
                             (slice-set! oc ci (field dec cell))
                             (recur (+! k 1) dnext (bitand rem (bitnot (shl 1 ci))))]))
                        (let ([clen (bv-idx-col-len-at ks kl pos desc)])
                          (if (or (= clen 0) (> clen (- kl pos)))
                              -1
                              (recur (+! k 1) (+ pos clen) rem)))))
                  (cond
                    [(= rem 0) 0]
                    [(and (field im without-rowid) (not (field im is-clustered-pk))
                          (>= rowid 0) (<= (zext u64 rowid) kl))
                     (let ([npk (bv-min-u64 (zext u64 (field im n-pk-cols)) 16)]
                           [ppos0 (zext u64 rowid)])
                       (with-view ([pidxs im -> pk-cols array-slice]
                                   [paffs im -> pk-affs array-slice]
                                   [pdescs im -> pk-desc array-slice])
                         (loop ([pk-k : u64 0] [ppos : u64 ppos0] [prem : u64 rem])
                           #:invariant (and (<= pk-k npk) (<= ppos kl))
                           (if (and (< pk-k npk) (!= prem 0))
                               (let* ([ci-i32 (slice-ref pidxs pk-k)]
                                      [desc   (!= (slice-ref pdescs pk-k) 0)])
                                 (if (and (>= ci-i32 0)
                                          (< (zext u64 ci-i32) ncols)
                                          (< (zext u64 ci-i32) 64)
                                          (!= (bitand prem (shl 1 (zext u64 ci-i32))) 0))
                                     (let* ([ci    (zext u64 ci-i32)]
                                            [aff   (slice-ref paffs pk-k)]
                                            [dec   (bv-decode-idx-col-at! ks kl ppos base desc aff copy-to-slab slab)]
                                            [dnext (field dec next)])
                                       (cond
                                         [(or (not (field dec ok)) (> dnext kl)) -1]
                                         [(bv-idx-needs-row? (field dec cell)) 1]
                                         [else
                                          (slice-set! oc ci (field dec cell))
                                          (recur (+! pk-k 1) dnext (bitand prem (bitnot (shl 1 ci))))]))
                                     (let ([clen (bv-idx-col-len-at ks kl ppos desc)])
                                       (if (or (= clen 0) (> clen (- kl ppos)))
                                           -1
                                           (recur (+! pk-k 1) (+ ppos clen) prem)))))
                               (if (!= prem 0) -1 0)))))]
                    [else -1]))))))))

;; Decode covering secondary-index key `kbuf[koff..koff+klen)` into `out`.
;; Return 1 to fetch the original row, 0 for a complete row, -1 on error.
;; NOTE: When `copy-to-slab == #f`, DESC or escaped-NUL strings write into `scratch-slab` (slab-id=2),
;; while plain ASC strings borrow directly from `kbuf` (slab-id=0)!
(define-fn (bv-decode-idx-key! [tm : (Ref BvTableMeta)]
                               [im : (Ref BvIdxMeta)]
                               [rowid : i64]
                               [kbuf : (Ref Bytes)] [koff : u64] [klen : u64]
                               [col-mask : u64]
                               [copy-to-slab : bool]
                               [out : (Mut BvRowBuf)]
                               [scratch-slab : (Mut Bytes)]) -> i32
  #:requires (and (<= koff (field (field kbuf data) len))
                  (<= klen (- (field (field kbuf data) len) koff)))
  (set-field! out rowid rowid)
  (set-field! out has-rowid (not (field tm without-rowid)))
  (set-field! out uses-pinned #f)
  (when copy-to-slab
    (with-view #:mut ([sl out -> slab])
      (bytes-clear! sl)))
  (let-view ([(full _n) (bytes-slice kbuf)])
    (let* ([cols (zext u64 (field tm ncols))] [pk (field tm int-pk-col)])
      (let-view ([key (sub-slice full koff klen)])
        (with-view #:mut ([cells out -> cells] [slab out -> slab])
          (let-view ([(oc cap) (vec-mut-slice cells)])
            (if copy-to-slab
                (bv-decode-idx-slice! cols pk im rowid key klen koff col-mask #t oc cap slab)
                (bv-decode-idx-slice! cols pk im rowid key klen koff col-mask #f oc cap scratch-slab))))))))

;; ============================================================================
;; 10. Bytecode Expression VM (`bv-eval-expr!`, `bv-eval-truthy!`)
;; ============================================================================

;; Convert any `BvCell` to a TEXT `BvCell` in `scratch` (if INT/FLOAT) or return unchanged if already TEXT/BLOB.
(define-fn (bv-cell-ensure-text! [c : BvCell] [scratch : (Mut Bytes)]) -> BvCell
  (let ([t (field c tag)])
    (cond
      [(or (= t 3) (= t 4)) c]
      [(= t 1)
       (let* ([off0 (bytes-len scratch)]
              [n    (bytes-append-i64-text-nul! scratch (field c ival))])
         (bv-cell-text 2 off0 n))]
      [(= t 2)
       (let* ([off0 (bytes-len scratch)]
              [n    (bytes-append-f64-text-nul! scratch (field c fval))])
         (bv-cell-text 2 off0 n))]
      [else (bv-cell-text 2 0 0)])))

;; Append a cell's raw bytes (assuming TEXT/BLOB) into `dst` (without trailing NUL).
(define-fn (bv-append-cell-raw! [dst : (Mut Bytes)] [c : BvCell]
                                [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                                [s3 : (Ref Bytes)]) -> Unit
  (let ([sid (field c slab-id)] [off (field c off)] [len (field c len)])
    (cond
      [(= sid 0) (bytes-append-sub! dst s0 off len)]
      [(= sid 1) (bytes-append-sub! dst s1 off len)]
      [(= sid 3) (bytes-append-sub! dst s3 off len)]
      [else
       ;; sid == 2: self-append from `dst[off .. off+len)` safely via byte copy
       (let* ([dn (bytes-len dst)]
              [so (if (<= off dn) off dn)]
              [av (- dn so)]
              [tk (if (<= len av) len av)])
         (bytes-reserve! dst (+ dn tk))
         (loop ([i : u64 0]) #:invariant (<= i tk)
           (when (< i tk)
             (bytes-push! dst (bytes-get dst (+ so i)))
             (recur (+! i 1)))))])))

;; Helper: transform ASCII bytes (mode 0 = lower, 1 = upper) directly into `scratch` + NUL.
(define-fn (bv-transform-ascii! [dst : (Mut Bytes)] [src : (Ref Bytes)]
                                [off : u64] [len : u64] [to-upper : bool]) -> BvCell
  (bytes-with-slice #:types (BvCell) src
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (let* ([start (bv-min-u64 off n)] [k (bv-min-u64 len (- n start))])
        (let-view ([part (sub-slice s start k)])
          (bv-cell-text 2 (bytes-append-case-nul! dst part k to-upper) k))))))

;; Self-transform ASCII bytes when source is already in `scratch` (slab-id=2).
(define-fn (bv-transform-ascii-self! [dst : (Mut Bytes)]
                                     [off : u64] [len : u64] [to-upper : bool]) -> BvCell
  (let* ([dn   (bytes-len dst)]
         [so   (if (<= off dn) off dn)]
         [av   (- dn so)]
         [tk   (if (<= len av) len av)]
         [off0 dn])
    (bytes-reserve! dst (+ (+ off0 tk) 1))
    (loop ([i : u64 0]) #:invariant (<= i tk)
      (when (< i tk)
        (let ([b (bytes-get dst (+ so i))])
          (bytes-push! dst (if to-upper (bv-ascii-upper b) (bv-ascii-lower b))))
        (recur (+! i 1))))
    (bytes-push! dst 0)
    (bv-cell-text 2 off0 tk)))

;; Helper: convert a `BvCell` to an owned `SqlVal` for rare/complex built-ins (`replace`, `trim`, `instr`, `hex`, etc.).
(define-fn (bv-cell->sqlval [c : BvCell]
                            [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                            [s2 : (Ref Bytes)] [s3 : (Ref Bytes)]) -> SqlVal
  (let ([t (field c tag)])
    (cond
      [(= t 1) (SqlInt (field c ival))]
      [(= t 2) (SqlReal (field c fval))]
      [(or (= t 3) (= t 4))
       (let* ([sid (field c slab-id)] [off (field c off)] [len (field c len)]
              [bs  (cond
                     [(= sid 0) (bytes-sub-copy s0 off len)]
                     [(= sid 1) (bytes-sub-copy s1 off len)]
                     [(= sid 2) (bytes-sub-copy s2 off len)]
                     [else      (bytes-sub-copy s3 off len)])])
         (if (= t 3) (SqlText bs) (SqlBlob bs)))]
      [else (SqlNull)])))

;; Helper: convert a `SqlVal` result back into a `BvCell` (writing TEXT/BLOB into `scratch` + NUL).
(define-fn (sqlval->bv-cell! [v : (Ref SqlVal)] [scratch : (Mut Bytes)]) -> BvCell
  (match v
    [(SqlNull)   (bv-cell-null)]
    [(SqlInt x)  (bv-cell-int (deref x))]
    [(SqlReal r) (bv-cell-real (deref r))]
    [(SqlText s)
     (let* ([len  (bytes-len s)]
            [off0 (bytes-append-sub-nul! scratch s 0 len)])
       (bv-cell-text 2 off0 len))]
    [(SqlBlob b)
     (let* ([len  (bytes-len b)]
            [off0 (bytes-append-sub-nul! scratch b 0 len)])
       (bv-cell-blob 2 off0 len))]))

;; Execute `OP_CAST` (matches `c_api.c:6880-6915`).
(define-fn (bv-exec-cast! [a : BvCell] [aff : u8]
                          [scratch : (Mut Bytes)]
                          [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                          [s3 : (Ref Bytes)]) -> BvCell
  (let ([t (field a tag)])
    (if (= t 5)
        a
        (cond
          [(= aff 3) ; INTEGER
           (bv-cell-int (bv-cell-to-i64 a s0 s1 scratch s3))]
          [(= aff 4) ; REAL
           (bv-cell-real (bv-cell-to-f64 a s0 s1 scratch s3))]
          [(= aff 1) ; TEXT
           (cond
             [(= t 3) a]
             [(= t 4) (BvCell 3 (field a slab-id) 0 0 (BvNum #:ival 0) (field a off) (field a len))]
             [else    (bv-cell-ensure-text! a scratch)])]
          [(= aff 0) ; BLOB
           (cond
             [(= t 4) a]
             [(= t 3) (BvCell 4 (field a slab-id) 0 0 (BvNum #:ival 0) (field a off) (field a len))]
             [else
              (let ([tc (bv-cell-ensure-text! a scratch)])
                (BvCell 4 (field tc slab-id) 0 0 (BvNum #:ival 0) (field tc off) (field tc len)))])]
          ;; CAST accepts prefixes in both TEXT and BLOB. Column
          ;; affinity instead requires the whole text to be numeric.
          [(or (= t 1) (= t 2)) a]
          [(bv-cell-is-float-arith? a s0 s1 scratch s3)
           (bv-cast-real-prefix (bv-cell-to-f64 a s0 s1 scratch s3))]
          [else (bv-cell-int (bv-cell-to-i64 a s0 s1 scratch s3))]))))

;; Execute built-in scalar function `fn-id` with `argc` arguments in `stk[base .. base+argc)`.
;; Characters of the TEXT cell `c` (SQLite length()), read from its slab.
(define-fn (bv-cell-utf8-count [c : BvCell] [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                               [sc : (Ref Bytes)] [s3 : (Ref Bytes)]) -> u64
  (let ([sid (field c slab-id)] [off (field c off)] [len (field c len)])
    (cond
      [(= sid 0) (bytes-utf8-sub-count s0 off len)]
      [(= sid 1) (bytes-utf8-sub-count s1 off len)]
      [(= sid 2) (bytes-utf8-sub-count sc off len)]
      [else      (bytes-utf8-sub-count s3 off len)])))

;; In the TEXT cell `c`, the byte offset `k` characters after byte offset `from`.
(define-fn (bv-cell-utf8-skip [c : BvCell] [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                              [sc : (Ref Bytes)] [s3 : (Ref Bytes)] [from : u64] [k : u64]) -> u64
  (let ([sid (field c slab-id)] [off (field c off)] [len (field c len)])
    (cond
      [(= sid 0) (bytes-utf8-sub-skip s0 off len from k)]
      [(= sid 1) (bytes-utf8-sub-skip s1 off len from k)]
      [(= sid 2) (bytes-utf8-sub-skip sc off len from k)]
      [else      (bytes-utf8-sub-skip s3 off len from k)])))

;; Keep the one-argument operations out of the general function handler.
;; They only need the top cell, with no extra argument lookups.
(define-fn (bv-exec-unary! [st : (Mut BvEvalState)] [fn-id : u8] [a0 : BvCell]
                           [s0 : (Ref Bytes)] [s1 : (Ref Bytes)] [s3 : (Ref Bytes)]) -> BvCell
  (cond
    ;; FN_LENGTH (2) — zero-alloc hot path! Characters of TEXT, bytes of a BLOB.
    [(= fn-id 2)
     (let ([t (field a0 tag)])
       (cond
         [(= t 5) (bv-cell-null)]
         [(= t 4) (bv-cell-int (sext i64 (field a0 len)))]
         [(= t 3)
          (with-view #:mut ([sc st -> scratch])
            (bv-cell-int (sext i64 (bv-cell-utf8-count a0 s0 s1 sc s3))))]
         [else
          (with-view #:mut ([sc st -> scratch])
            (let* ([old-len (bytes-len sc)]
                   [tc      (bv-cell-ensure-text! a0 sc)]
                   [res     (bv-cell-int (sext i64 (field tc len)))])
              (bytes-truncate! sc old-len)
              res))]))]

    ;; FN_ABS (1) — zero-alloc hot path!
    [(= fn-id 1)
     (let ([t (field a0 tag)])
       (cond
         [(= t 5) (bv-cell-null)]
         [(= t 1)
          (let ([v (field a0 ival)])
            (if (= v -9223372036854775808)
                (begin (set-field! st err 1) (bv-cell-null))
                (bv-cell-int (if (< v 0) (- 0 v) v))))]
         [(= t 2)
          (let ([d (field a0 fval)])
            (bv-cell-real (if (f< d 0.0) (fneg d) d)))]
         [else
          (let ([d (with-view ([sc st -> scratch]) (bv-cell-to-f64 a0 s0 s1 sc s3))])
            (bv-cell-real (if (f< d 0.0) (fneg d) d)))]))]

    ;; FN_LOWER (3) / FN_UPPER (4) — zero-alloc direct slab write!
    [else
     (if (= (field a0 tag) 5)
         (bv-cell-null)
         (let ([up (= fn-id 4)])
           (with-view #:mut ([sc st -> scratch])
             (let* ([tc  (bv-cell-ensure-text! a0 sc)]
                    [sid (field tc slab-id)]
                    [off (field tc off)]
                    [len (field tc len)])
               (cond
                 [(= sid 0) (bv-transform-ascii! sc s0 off len up)]
                 [(= sid 1) (bv-transform-ascii! sc s1 off len up)]
                 [(= sid 2) (bv-transform-ascii-self! sc off len up)]
                 [else      (bv-transform-ascii! sc s3 off len up)])))))]))

(define-fn (bv-exec-func! [st : (Mut BvEvalState)]
                          [stk : (Ref (Slice BvCell sn))] [sn : u64]
                          [fn-id : u8] [argc : u64] [coll : u8]
                          [base : u64]
                          [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                          [s3 : (Ref Bytes)]) -> BvCell
  (let* ([a0 (if (and (> argc 0) (< base sn)) (slice-ref stk base) (bv-cell-null))]
         [a1 (if (and (> argc 1) (< (+ base 1) sn)) (slice-ref stk (+ base 1)) (bv-cell-null))]
         [a2 (if (and (> argc 2) (< (+ base 2) sn)) (slice-ref stk (+ base 2)) (bv-cell-null))])
    (cond

      ;; FN_SUBSTR (5), 2 or 3 args — zero-alloc direct slice!
      [(and (= fn-id 5) (or (= argc 2) (= argc 3)))
       (if (or (= (field a0 tag) 5) (= (field a1 tag) 5) (and (= argc 3) (= (field a2 tag) 5)))
           (bv-cell-null)
           (with-view #:mut ([sc st -> scratch])
             (let* ([is-blob (= (field a0 tag) 4)]
                    [tc      (bv-cell-ensure-text! a0 sc)]
                    [slen    (sext i64 (field tc len))]
                    [p1      (bv-cell-to-i64 a1 s0 s1 sc s3)]
                    [narg    (if (= argc 3) (bv-cell-to-i64 a2 s0 s1 sc s3) slen)]
                    ;; TEXT counts characters: its byte range [cs-t .. ce-t)
                    [nch     (if (and (not is-blob) (< p1 0))
                                 (sext i64 (bv-cell-utf8-count tc s0 s1 sc s3))
                                 0)]
                    [cf      (sqlite-substr-first nch p1 narg (= argc 3))]
                    [cc      (sqlite-substr-count nch p1 narg (= argc 3))]
                    [cs-t    (if is-blob 0 (bv-cell-utf8-skip tc s0 s1 sc s3 0 (zext u64 cf)))]
                    [ce-t    (if is-blob 0 (bv-cell-utf8-skip tc s0 s1 sc s3 cs-t (zext u64 cc)))]
                    ;; Exact SQLite 1-based substr indexing (negative start / negative len)
                    [p1-adj  (if (< p1 0) (+ (+ slen p1) 1) p1)]
                    [p-start (if (< narg 0) (+ p1-adj narg) p1-adj)]
                    [n-abs   (if (< narg 0) (- 0 narg) narg)]
                    ;; Convert 1-based [p-start .. p-start+n-abs) to 0-based clamped [s0 .. s1)
                    [raw-s   (- p-start 1)]
                    [raw-e   (+ raw-s n-abs)]
                    [cs      (cond [(< raw-s 0) 0] [(> raw-s slen) slen] [else raw-s])]
                    [ce      (cond [(< raw-e 0) 0] [(> raw-e slen) slen] [else raw-e])]
                    [clen    (if is-blob
                                 (if (> ce cs) (zext u64 (- ce cs)) 0)
                                 (if (> ce-t cs-t) (- ce-t cs-t) 0))]
                    [coff    (+ (field tc off) (if is-blob (zext u64 cs) cs-t))]
                    [out-tag : i32 (if is-blob 4 3)])
               (BvCell out-tag (field tc slab-id) 0 0 (BvNum #:ival 0) coff clen))))]

      ;; FN_COALESCE / IFNULL (10)
      [(and (= fn-id 10) (>= argc 2))
       (loop ([i : u64 0]) #:invariant (<= i argc)
         (if (and (< i argc) (< (+ base i) sn))
             (let ([v (slice-ref stk (+ base i))])
               (if (!= (field v tag) 5) v (recur (+! i 1))))
             (bv-cell-null)))]

      ;; FN_NULLIF (11)
      [(and (= fn-id 11) (= argc 2))
       (cond
         [(= (field a0 tag) 5) (bv-cell-null)]
         [(= (field a1 tag) 5) a0]
         [else
          (let ([eq (with-view ([sc st -> scratch])
                      (= (bv-cell-cmp a0 a1 coll s0 s1 sc s3) 0))])
            (if eq (bv-cell-null) a0))])]

      ;; FN_IIF (12)
      [(and (= fn-id 12) (= argc 3))
       (let ([ok (with-view ([sc st -> scratch])
                   (bv-cell-truthy? a0 s0 s1 sc s3))])
         (if ok a1 a2))]

      ;; FN_SIGN (14)
      [(and (= fn-id 14) (= argc 1))
       (let ([t (field a0 tag)])
         (cond
           [(= t 5) (bv-cell-null)]
           [(= t 1)
            (let ([v (field a0 ival)])
              (bv-cell-int (cond [(< v 0) -1] [(> v 0) 1] [else 0])))]
           [(= t 2)
            (let ([d (field a0 fval)])
              (bv-cell-int (cond [(f< d 0.0) -1] [(f> d 0.0) 1] [else 0])))]
           [else
            (let ([d (with-view ([sc st -> scratch]) (bv-cell-to-f64 a0 s0 s1 sc s3))])
              (bv-cell-int (cond [(f< d 0.0) -1] [(f> d 0.0) 1] [else 0])))]))]

      ;; FN_ROUND (13)
      [(and (= fn-id 13) (or (= argc 1) (= argc 2)))
       (if (or (= (field a0 tag) 5) (and (= argc 2) (= (field a1 tag) 5)))
           (bv-cell-null)
           (with-view ([sc st -> scratch])
             (let* ([x (bv-cell-to-f64 a0 s0 s1 sc s3)]
                    [d (if (= argc 2) (bv-cell-to-i64 a1 s0 s1 sc s3) 0)])
               (bv-cell-real (decimal-round x d)))))]

      ;; FN_MIN (18) / FN_MAX (24), 2+ args (returns NULL if any arg is NULL!)
      [(and (or (= fn-id 18) (= fn-id 24)) (>= argc 2))
       (let ([is-max (= fn-id 24)])
         (with-view ([sc st -> scratch])
           (if (or (>= base sn) (= (field a0 tag) 5))
               (bv-cell-null)
               (loop ([i : u64 1] [best : BvCell a0]) #:invariant (<= i argc)
                 (if (and (< i argc) (< (+ base i) sn))
                     (let ([cur (slice-ref stk (+ base i))])
                       (if (= (field cur tag) 5)
                           (bv-cell-null)
                           (let ([c (bv-cell-cmp cur best 0 s0 s1 sc s3)])
                             (if (if is-max (> c 0) (< c 0))
                                 (recur (+! i 1) cur)
                                 (recur (+! i 1) best)))))
                     best)))))]

      ;; FN_LIKE (19), 2 or 3 args: like(pat, str [, esc]) -> NOTE arg order!
      [(and (= fn-id 19) (or (= argc 2) (= argc 3)))
       (if (or (= (field a0 tag) 5) (= (field a1 tag) 5) (and (= argc 3) (= (field a2 tag) 5)))
           (bv-cell-null)
           (let ([esc-ch : i32
                  (if (= argc 3)
                      (with-view #:mut ([sc st -> scratch])
                        (let ([et (bv-cell-ensure-text! a2 sc)])
                          (if (!= (field et len) 1)
                              -2
                              (let ([esid (field et slab-id)] [eo (field et off)])
                                (zext i32 (cond
                                            [(= esid 0) (bytes-get s0 eo)]
                                            [(= esid 1) (bytes-get s1 eo)]
                                            [(= esid 2) (bytes-get sc eo)]
                                            [else       (bytes-get s3 eo)]))))))
                      -1)])
             (if (= esc-ch -2)
                 (begin (set-field! st err 1) (bv-cell-null))
                 (with-view #:mut ([sc st -> scratch])
                   (let* ([pt  (bv-cell-ensure-text! a0 sc)]
                          [st2 (bv-cell-ensure-text! a1 sc)]
                          [ss  (field st2 slab-id)] [so (field st2 off)] [sl (field st2 len)]
                          [ps  (field pt slab-id)]  [po (field pt off)]  [pl (field pt len)]
                          [m   (cond
                                 [(= ss 0)
                                  (cond [(= ps 0) (bv-like-bytes s0 so sl s0 po pl esc-ch)]
                                        [(= ps 1) (bv-like-bytes s0 so sl s1 po pl esc-ch)]
                                        [(= ps 2) (bv-like-bytes s0 so sl sc po pl esc-ch)]
                                        [else     (bv-like-bytes s0 so sl s3 po pl esc-ch)])]
                                 [(= ss 1)
                                  (cond [(= ps 0) (bv-like-bytes s1 so sl s0 po pl esc-ch)]
                                        [(= ps 1) (bv-like-bytes s1 so sl s1 po pl esc-ch)]
                                        [(= ps 2) (bv-like-bytes s1 so sl sc po pl esc-ch)]
                                        [else     (bv-like-bytes s1 so sl s3 po pl esc-ch)])]
                                 [(= ss 2)
                                  (cond [(= ps 0) (bv-like-bytes sc so sl s0 po pl esc-ch)]
                                        [(= ps 1) (bv-like-bytes sc so sl s1 po pl esc-ch)]
                                        [(= ps 2) (bv-like-bytes sc so sl sc po pl esc-ch)]
                                        [else     (bv-like-bytes sc so sl s3 po pl esc-ch)])]
                                 [else
                                  (cond [(= ps 0) (bv-like-bytes s3 so sl s0 po pl esc-ch)]
                                        [(= ps 1) (bv-like-bytes s3 so sl s1 po pl esc-ch)]
                                        [(= ps 2) (bv-like-bytes s3 so sl sc po pl esc-ch)]
                                        [else     (bv-like-bytes s3 so sl s3 po pl esc-ch)])])])
                     (bv-cell-int (if m 1 0)))))))]

      ;; Remaining deterministic Bedrock `sqlite/funcs.rkt` built-ins (typeof, trim, ltrim, rtrim,
      ;; replace, instr, hex, unicode, char) — delegate cleanly via `SqlVal` into `scratch`!
      [else
       (with-view #:mut ([sc st -> scratch])
         (let ([sv0 (bv-cell->sqlval a0 s0 s1 sc s3)]
               [sv1 (bv-cell->sqlval a1 s0 s1 sc s3)]
               [sv2 (bv-cell->sqlval a2 s0 s1 sc s3)])
           (let ([res
                  (cond
                    [(= argc 0) (call-sql-fn-0-os (zext u32 fn-id))]
                    [(= argc 1) (call-sql-fn-1-os (zext u32 fn-id) sv0)]
                    [(= argc 2) (call-sql-fn-2-os (zext u32 fn-id) sv0 sv1)]
                    [else       (call-sql-fn-3-os (zext u32 fn-id) sv0 sv1 sv2)])])
             (sqlval->bv-cell! res sc))))])))

;; Stack-pointer clamping helpers (SMT-friendly, zero runtime branch overhead)
(define-fn (bv-sp-inc [sp : u64]) -> u64 #:inline always
  #:requires (<= sp 32)
  #:ensures (<= result 32)
  (if (< sp 32) (+! sp 1) 32))

(define-fn (bv-sp-dec [sp : u64]) -> u64 #:inline always
  #:requires (<= sp 32)
  #:ensures (and (<= result 32) (or (= sp 0) (< result sp)))
  (if (> sp 0) (- sp 1) 0))

(define-fn (bv-sp-dec-if [sp : u64] [flag : u8]) -> u64 #:inline always
  #:requires (<= sp 32)
  #:ensures (and (<= result 32) (or (= flag 0) (= sp 0) (< result sp)))
  (if (and (!= flag 0) (> sp 0)) (- sp 1) sp))

(define-fn (bv-sp-sub [sp : u64] [argc : u64]) -> u64 #:inline always
  #:requires (<= sp 32)
  #:ensures (<= result 32)
  (if (>= sp argc) (- sp argc) 0))

;; Fast superinstruction helper: `COL1 cmp LIT`.
;; Returns: 1 = true, 0 = false, -1 = NULL.
;; `a8` = cmp_op (0..5) | (aff_a << 3), `b8` = aff_b | (coll << 3).
(define-fn (bv-exec-col1-cmp-lit! [a : BvCell] [b : BvCell]
                                  [a8 : u8] [b8 : u8]
                                  [clear-sc? : bool]
                                  [st : (Mut BvEvalState)]
                                  [r1-slab : (Ref Bytes)] [lslab : (Ref Bytes)]
                                  [r2-slab : (Ref Bytes)]) -> i32 #:inline always
  (let ([ta (field a tag)]
        [tb (field b tag)])
    (if (or (= ta 5) (= tb 5))
        -1
        (let ([cop   (bitand a8 7)]
              [aff-a (shr a8 3)]
              [aff-b (bitand b8 7)]
              [coll  (shr b8 3)])
          (cond
            ;; Hot INT vs INT fast path (no TEXT affinity)
            [(and (= ta 1) (= tb 1) (!= aff-a 1) (!= aff-b 1))
             (let ([av (field a ival)] [bv (field b ival)])
               (let ([ok (cond
                           [(= cop 0) (= av bv)]
                           [(= cop 1) (!= av bv)]
                           [(= cop 2) (< av bv)]
                           [(= cop 3) (<= av bv)]
                           [(= cop 4) (> av bv)]
                           [else      (>= av bv)])])
                 (if ok 1 0)))]
            ;; Hot FLOAT vs FLOAT fast path (no TEXT affinity)
            [(and (= ta 2) (= tb 2) (!= aff-a 1) (!= aff-b 1))
             (let ([av (field a fval)] [bv (field b fval)])
               (let ([ok (cond
                           [(= cop 0) (f= av bv)]
                           [(= cop 1) (f!= av bv)]
                           [(= cop 2) (f< av bv)]
                           [(= cop 3) (f<= av bv)]
                           [(= cop 4) (f> av bv)]
                           [else      (f>= av bv)])])
                 (if ok 1 0)))]
            ;; Hot TEXT vs TEXT BINARY EQ/NE fast path (length check first!)
            [(and (= ta 3) (= tb 3) (= coll 0) (or (= cop 0) (= cop 1))
                  (not (bv-aff-is-num? aff-a)) (not (bv-aff-is-num? aff-b)))
             (let ([al (field a len)] [bl (field b len)])
               (if (!= al bl)
                   (if (= cop 0) 0 1)
                   (let ([eq (= (bv-cmp-bytes-sub r1-slab (field a off) al lslab (field b off) bl 0) 0)])
                     (if (= cop 0) (if eq 1 0) (if eq 0 1)))))]
            [else
             (let ([cmp (with-view #:mut ([sc st -> scratch])
                          (when clear-sc? (bytes-clear! sc))
                          (bv-cell-cmp-aff a aff-a b aff-b coll sc r1-slab lslab r2-slab))])
               (let ([ok (cond
                           [(= cop 0) (= cmp 0)]
                           [(= cop 1) (!= cmp 0)]
                           [(= cop 2) (< cmp 0)]
                           [(= cop 3) (<= cmp 0)]
                           [(= cop 4) (> cmp 0)]
                           [else      (>= cmp 0)])])
                 (if ok 1 0)))])))))

;; Fast superinstruction helper: `COL1 [NOT] LIKE LIT` (no ESCAPE).
;; Returns: 1 = true, 0 = false, -1 = NULL.
(define-fn (bv-exec-col1-like-lit! [a : BvCell] [b : BvCell] [negated : bool]
                                   [clear-sc? : bool]
                                   [st : (Mut BvEvalState)]
                                   [r1-slab : (Ref Bytes)] [lslab : (Ref Bytes)]) -> i32 #:inline always
  (let ([ta (field a tag)]
        [tb (field b tag)])
    (if (or (= ta 5) (= tb 5))
        -1
        (let ([m (if (and (= ta 3) (= tb 3))
                     (bv-like-bytes r1-slab (field a off) (field a len) lslab (field b off) (field b len) -1)
                     (with-view #:mut ([sc st -> scratch])
                       (when clear-sc? (bytes-clear! sc))
                       (let* ([sv (bv-cell-ensure-text! a sc)]
                              [pv (bv-cell-ensure-text! b sc)]
                              [ss (field sv slab-id)] [so (field sv off)] [sl (field sv len)]
                              [ps (field pv slab-id)] [po (field pv off)] [pl (field pv len)])
                         (if (= ss 0)
                             (if (= ps 1)
                                 (bv-like-bytes r1-slab so sl lslab po pl -1)
                                 (bv-like-bytes r1-slab so sl sc po pl -1))
                             (if (= ps 1)
                                 (bv-like-bytes sc so sl lslab po pl -1)
                                 (bv-like-bytes sc so sl sc po pl -1))))))])
          (if (if negated (not m) m) 1 0)))))

;; Fast superinstruction helper: `(COL1 % div) = eq-target` (both INT literals, div != 0).
;; Returns: 1 = true, 0 = false, -1 = NULL.
(define-fn (bv-exec-col1-mod-eq-lit! [a : BvCell] [div-c : BvCell] [eq-c : BvCell]
                                     [st : (Mut BvEvalState)]
                                     [r1-slab : (Ref Bytes)] [lslab : (Ref Bytes)]
                                     [r2-slab : (Ref Bytes)]) -> i32 #:inline always
  (let ([ta (field a tag)]
        [dv (field div-c ival)]
        [ev (field eq-c ival)])
    (cond
      [(or (= ta 5) (= dv 0)) -1]
      [(= ta 1)
       (let ([av (field a ival)])
         (let ([rv (if (and (= av -9223372036854775808) (= dv -1)) 0 (rem av dv))])
           (if (= rv ev) 1 0)))]
      [else
       (with-view ([sc st -> scratch])
         (let* ([av (bv-cell-to-i64 a r1-slab lslab sc r2-slab)]
                [rv (if (and (= av -9223372036854775808) (= dv -1)) 0 (rem av dv))])
           (if (= rv ev) 1 0)))])))

;; A chain of loads and binary arithmetic can keep its accumulator in
;; registers. Tag zero means the program needs the general VM. We only
;; inspect literals and the current row, so restarting has no side effects.
(define-fn (bv-chain-load [ins : BvInstr] [cells : (Ref (Vec BvCell))]
                          [lits : (Ref (Vec BvCell))] [rowid : i64] [has-rowid : bool]) -> BvCell
  #:inline always
  (let ([op (field ins op)] [idx (zext u64 (field ins imm))])
    (cond
      [(= op (BVOP_COL1))
       (vec-with-slice #:types (BvCell BvCell) cells
         (lambda ([s : (Ref (Slice BvCell n))] [n : u64])
           (if (< idx n) (slice-ref s idx) (bv-cell-null))))]
      [(= op (BVOP_LIT))
       (vec-with-slice #:types (BvCell BvCell) lits
         (lambda ([s : (Ref (Slice BvCell n))] [n : u64])
           (if (< idx n) (slice-ref s idx) (bv-cell-null))))]
      [(and (= op (BVOP_ROWID1)) has-rowid) (bv-cell-int rowid)]
      [else (bv-cell-null)])))

(define-fn (bv-numeric-chain [prog : (Ref BvExprProg)] [cells : (Ref (Vec BvCell))]
                             [rowid : i64] [has-rowid : bool]) -> BvCell
  (let ([miss (BvCell 0 0 0 0 (BvNum #:ival 0) 0 0)])
    (with-view ([ops prog -> ops] [lits prog -> lits])
      (vec-with-slice #:types (BvInstr BvCell) ops
        (lambda ([code : (Ref (Slice BvInstr n))] [n : u64])
          (if (or (< n 3) (= (bitand n 1) 0))
              miss
              (loop ([pc : u64 1]
                     [a : BvCell (bv-chain-load (slice-ref code 0) cells lits rowid has-rowid)])
                #:invariant (<= pc n)
                (cond
                  [(= pc n) a]
                  [(< (- n pc) 2) miss]
                  [else
                   (let* ([op (field (slice-ref code (+! pc 1)) op)]
                          [b (bv-chain-load (slice-ref code pc) cells lits rowid has-rowid)]
                          [ta (field a tag)] [tb (field b tag)])
                     (if (and (>= op (BVOP_ADD)) (<= op (BVOP_DIV)) (bv-both-numbers? ta tb))
                         (let ([v (if (and (= ta 1) (= tb 1))
                                      (bv-int-arithmetic op (field a ival) (field b ival))
                                      (bv-real-arithmetic op
                                        (if (= ta 1) (i64->f64 (field a ival)) (field a fval))
                                        (if (= tb 1) (i64->f64 (field b ival)) (field b fval))))])
                           (recur (+! pc 2) v))
                         miss))]))))))))

;; Evaluate a compiled `BvExprProg` against `(row1, row1-slab)` and optional `(row2, row2-slab)`.
;; Uses a caller-owned reusable `(Slice BvCell sn)` (`sn >= 32`) + register `sp` — ZERO alloc, ZERO memset per call!
(define-fn (bv-eval-expr! [prog : (Ref BvExprProg)]
                          [st : (Mut BvEvalState)]
                          [stk : (Mut (Slice BvCell sn))] [sn : u64]
                          [r1-cells : (Ref (Vec BvCell))] [r1-slab : (Ref Bytes)]
                          [r1-rowid : i64] [r1-has-rowid : bool]
                          [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                          [r2-rowid : i64] [r2-has-rowid : bool]) -> BvCell
  #:requires (>= sn 32)
  (set-field! st err 0)
  (let ([v (bv-numeric-chain prog r1-cells r1-rowid r1-has-rowid)])
    (if (!= (field v tag) 0)
        v
        (bv-eval-vm! prog st stk sn r1-cells r1-slab r1-rowid r1-has-rowid
                     r2-cells r2-slab r2-rowid r2-has-rowid))))

(define-struct BvRowids #:layout c
  [r1-rowid : i64] [r2-rowid : i64] [r1-has : bool] [r2-has : bool])

;; ============================================================================
;; Direct-Threaded `#:cc preserve-none` + `musttail` Bytecode VM Handlers
;; ============================================================================
;; All 16 parameters stay in ARM64 `preserve_nonecc` registers (zero stack
;; spills), `BvCell` returns in 4 registers (`x0..x3`), and every hot opcode
;; terminates in its own dedicated indirect tail jump (`tail-dispatch`) for
;; per-opcode BTB branch prediction and zero cold-path register interference.

(define-fn (bv-cell-arithmetic-slow [op : u8] [a : (Ref BvCell)] [b : (Ref BvCell)]
                                    [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                                    [s2 : (Ref Bytes)] [s3 : (Ref Bytes)]) -> BvCell
  #:inline never
  #:cold
  (bv-cell-arithmetic op (deref a) (deref b) s0 s1 s2 s3))

(define-fn (bv-cell-cmp-aff-slow [a : (Ref BvCell)] [aff-a : u8]
                                 [b : (Ref BvCell)] [aff-b : u8]
                                 [coll : u8]
                                 [scratch : (Mut Bytes)]
                                 [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                                 [s3 : (Ref Bytes)]) -> i32
  #:inline never
  #:cold
  (bv-cell-cmp-aff (deref a) aff-a (deref b) aff-b coll scratch s0 s1 s3))

(define-fn (bv-cell-truthy-slow [c : (Ref BvCell)]
                                [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                                [s2 : (Ref Bytes)] [s3 : (Ref Bytes)]) -> bool
  #:inline never
  #:cold
  (f!= (bv-cell-to-f64 (deref c) s0 s1 s2 s3) 0.0))

(define-fn (bv-cell-truthy-ref [c : (Ref BvCell)]
                               [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                               [s2 : (Ref Bytes)] [s3 : (Ref Bytes)]) -> bool #:inline always
  (let ([t (field c tag)])
    (cond
      [(= t 1) (!= (field c ival) 0)]
      [(= t 5) #f]
      [(= t 2) (f!= (field c fval) 0.0)]
      [else    (bv-cell-truthy-slow c s0 s1 s2 s3)])))

(define-fn (bv-col1-mod-lit-slow [a : (Ref BvCell)] [dv : i64]
                                 [s0 : (Ref Bytes)] [s1 : (Ref Bytes)]
                                 [s2 : (Ref Bytes)] [s3 : (Ref Bytes)]) -> BvCell
  #:requires (!= dv 0)
  #:inline never
  #:cold
  (let* ([ac (deref a)]
         [av (bv-cell-to-i64 ac s0 s1 s2 s3)]
         [rv (if (and (= av -9223372036854775808) (= dv -1)) 0 (rem av dv))])
    (if (bv-cell-is-float-arith? ac s0 s1 s2 s3)
        (bv-cell-real (i64->f64 rv))
        (bv-cell-int rv))))

(define-fn (bv-op-lit [pc : u64] [sp : u64]
                      [code : (Ref (Slice BvInstr nops))] [nops : u64]
                      [lit-arr : (Ref (Slice BvCell nlits))] [nlits : u64]
                      [c1 : (Ref (Slice BvCell nc1))] [nc1 : u64]
                      [stk : (Mut (Slice BvCell sn))] [sn : u64]
                      [st : (Mut BvEvalState)]
                      [lslab : (Ref Bytes)] [r1-slab : (Ref Bytes)]
                      [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                      [rids : (Ref BvRowids)]) -> BvCell
  #:requires (and (< pc nops) (<= sp 32) (>= sn 32))
  #:cc preserve-none
  (let* ([ins (slice-ref code pc)]
         [idx (zext u64 (field ins imm))]
         [nsp (bv-sp-inc sp)]
         [npc (+! pc 1)])
    (when (< sp 32)
      (if (< idx nlits)
          (slice-set! stk sp (slice-ref lit-arr idx))
          (slice-set! stk sp (bv-cell-null))))
    (if (< npc nops)
        (let ([nop (field (slice-ref code npc) op)])
          (if (< nop 47)
              (tail-dispatch BvVmOps nop npc nsp code nops lit-arr nlits c1 nc1 stk sn st lslab r1-slab r2-cells r2-slab rids)
              (begin (set-field! st err 1) (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))
        (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))

(define-fn (bv-op-col1 [pc : u64] [sp : u64]
                       [code : (Ref (Slice BvInstr nops))] [nops : u64]
                       [lit-arr : (Ref (Slice BvCell nlits))] [nlits : u64]
                       [c1 : (Ref (Slice BvCell nc1))] [nc1 : u64]
                       [stk : (Mut (Slice BvCell sn))] [sn : u64]
                       [st : (Mut BvEvalState)]
                       [lslab : (Ref Bytes)] [r1-slab : (Ref Bytes)]
                       [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                       [rids : (Ref BvRowids)]) -> BvCell
  #:requires (and (< pc nops) (<= sp 32) (>= sn 32))
  #:cc preserve-none
  (let* ([ins (slice-ref code pc)]
         [idx (zext u64 (field ins imm))]
         [nsp (bv-sp-inc sp)]
         [npc (+! pc 1)])
    (when (< sp 32)
      (if (< idx nc1)
          (slice-set! stk sp (slice-ref c1 idx))
          (slice-set! stk sp (bv-cell-null))))
    (if (< npc nops)
        (let ([nop (field (slice-ref code npc) op)])
          (if (< nop 47)
              (tail-dispatch BvVmOps nop npc nsp code nops lit-arr nlits c1 nc1 stk sn st lslab r1-slab r2-cells r2-slab rids)
              (begin (set-field! st err 1) (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))
        (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))

(define-fn (bv-op-add [pc : u64] [sp : u64]
                      [code : (Ref (Slice BvInstr nops))] [nops : u64]
                      [lit-arr : (Ref (Slice BvCell nlits))] [nlits : u64]
                      [c1 : (Ref (Slice BvCell nc1))] [nc1 : u64]
                      [stk : (Mut (Slice BvCell sn))] [sn : u64]
                      [st : (Mut BvEvalState)]
                      [lslab : (Ref Bytes)] [r1-slab : (Ref Bytes)]
                      [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                      [rids : (Ref BvRowids)]) -> BvCell
  #:requires (and (< pc nops) (<= sp 32) (>= sn 32))
  #:cc preserve-none
  (let* ([sp1 (bv-sp-dec sp)]
         [sp2 (bv-sp-dec sp1)]
         [nsp (bv-sp-inc sp2)]
         [npc (+! pc 1)])
    (if (and (>= sp 2) (< sp1 32) (< sp2 32))
        (let ([fast-ok (let-view ([av (slice-at stk sp2)] [bv (slice-at stk sp1)])
                         (and (= (field av tag) 1) (= (field bv tag) 1)))])
          (if fast-ok
              (let ([ai (let-view ([av (slice-at stk sp2)]) (field av ival))]
                    [bi (let-view ([bv (slice-at stk sp1)]) (field bv ival))])
                (slice-set! stk sp2 (bv-int-arithmetic OP_ADD ai bi)))
              (let ([res (let-view ([av (slice-at stk sp2)] [bv (slice-at stk sp1)])
                           (with-view ([sc st -> scratch])
                             (bv-cell-arithmetic-slow OP_ADD av bv r1-slab lslab sc r2-slab)))])
                (slice-set! stk sp2 res))))
        (when (< sp2 32) (slice-set! stk sp2 (bv-cell-null))))
    (if (< npc nops)
        (let ([nop (field (slice-ref code npc) op)])
          (if (< nop 47)
              (tail-dispatch BvVmOps nop npc nsp code nops lit-arr nlits c1 nc1 stk sn st lslab r1-slab r2-cells r2-slab rids)
              (begin (set-field! st err 1) (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))
        (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))

(define-fn (bv-op-sub [pc : u64] [sp : u64]
                      [code : (Ref (Slice BvInstr nops))] [nops : u64]
                      [lit-arr : (Ref (Slice BvCell nlits))] [nlits : u64]
                      [c1 : (Ref (Slice BvCell nc1))] [nc1 : u64]
                      [stk : (Mut (Slice BvCell sn))] [sn : u64]
                      [st : (Mut BvEvalState)]
                      [lslab : (Ref Bytes)] [r1-slab : (Ref Bytes)]
                      [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                      [rids : (Ref BvRowids)]) -> BvCell
  #:requires (and (< pc nops) (<= sp 32) (>= sn 32))
  #:cc preserve-none
  (let* ([sp1 (bv-sp-dec sp)]
         [sp2 (bv-sp-dec sp1)]
         [nsp (bv-sp-inc sp2)]
         [npc (+! pc 1)])
    (if (and (>= sp 2) (< sp1 32) (< sp2 32))
        (let ([fast-ok (let-view ([av (slice-at stk sp2)] [bv (slice-at stk sp1)])
                         (and (= (field av tag) 1) (= (field bv tag) 1)))])
          (if fast-ok
              (let ([ai (let-view ([av (slice-at stk sp2)]) (field av ival))]
                    [bi (let-view ([bv (slice-at stk sp1)]) (field bv ival))])
                (slice-set! stk sp2 (bv-int-arithmetic OP_SUB ai bi)))
              (let ([res (let-view ([av (slice-at stk sp2)] [bv (slice-at stk sp1)])
                           (with-view ([sc st -> scratch])
                             (bv-cell-arithmetic-slow OP_SUB av bv r1-slab lslab sc r2-slab)))])
                (slice-set! stk sp2 res))))
        (when (< sp2 32) (slice-set! stk sp2 (bv-cell-null))))
    (if (< npc nops)
        (let ([nop (field (slice-ref code npc) op)])
          (if (< nop 47)
              (tail-dispatch BvVmOps nop npc nsp code nops lit-arr nlits c1 nc1 stk sn st lslab r1-slab r2-cells r2-slab rids)
              (begin (set-field! st err 1) (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))
        (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))

(define-fn (bv-op-mul [pc : u64] [sp : u64]
                      [code : (Ref (Slice BvInstr nops))] [nops : u64]
                      [lit-arr : (Ref (Slice BvCell nlits))] [nlits : u64]
                      [c1 : (Ref (Slice BvCell nc1))] [nc1 : u64]
                      [stk : (Mut (Slice BvCell sn))] [sn : u64]
                      [st : (Mut BvEvalState)]
                      [lslab : (Ref Bytes)] [r1-slab : (Ref Bytes)]
                      [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                      [rids : (Ref BvRowids)]) -> BvCell
  #:requires (and (< pc nops) (<= sp 32) (>= sn 32))
  #:cc preserve-none
  (let* ([sp1 (bv-sp-dec sp)]
         [sp2 (bv-sp-dec sp1)]
         [nsp (bv-sp-inc sp2)]
         [npc (+! pc 1)])
    (if (and (>= sp 2) (< sp1 32) (< sp2 32))
        (let ([fast-ok (let-view ([av (slice-at stk sp2)] [bv (slice-at stk sp1)])
                         (and (= (field av tag) 1) (= (field bv tag) 1)))])
          (if fast-ok
              (let ([ai (let-view ([av (slice-at stk sp2)]) (field av ival))]
                    [bi (let-view ([bv (slice-at stk sp1)]) (field bv ival))])
                (slice-set! stk sp2 (bv-int-arithmetic OP_MUL ai bi)))
              (let ([res (let-view ([av (slice-at stk sp2)] [bv (slice-at stk sp1)])
                           (with-view ([sc st -> scratch])
                             (bv-cell-arithmetic-slow OP_MUL av bv r1-slab lslab sc r2-slab)))])
                (slice-set! stk sp2 res))))
        (when (< sp2 32) (slice-set! stk sp2 (bv-cell-null))))
    (if (< npc nops)
        (let ([nop (field (slice-ref code npc) op)])
          (if (< nop 47)
              (tail-dispatch BvVmOps nop npc nsp code nops lit-arr nlits c1 nc1 stk sn st lslab r1-slab r2-cells r2-slab rids)
              (begin (set-field! st err 1) (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))
        (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))

(define-fn (bv-op-div [pc : u64] [sp : u64]
                      [code : (Ref (Slice BvInstr nops))] [nops : u64]
                      [lit-arr : (Ref (Slice BvCell nlits))] [nlits : u64]
                      [c1 : (Ref (Slice BvCell nc1))] [nc1 : u64]
                      [stk : (Mut (Slice BvCell sn))] [sn : u64]
                      [st : (Mut BvEvalState)]
                      [lslab : (Ref Bytes)] [r1-slab : (Ref Bytes)]
                      [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                      [rids : (Ref BvRowids)]) -> BvCell
  #:requires (and (< pc nops) (<= sp 32) (>= sn 32))
  #:cc preserve-none
  (let* ([sp1 (bv-sp-dec sp)]
         [sp2 (bv-sp-dec sp1)]
         [nsp (bv-sp-inc sp2)]
         [npc (+! pc 1)])
    (if (and (>= sp 2) (< sp1 32) (< sp2 32))
        (let ([fast-ok (let-view ([av (slice-at stk sp2)] [bv (slice-at stk sp1)])
                         (and (= (field av tag) 1) (= (field bv tag) 1)))])
          (if fast-ok
              (let ([ai (let-view ([av (slice-at stk sp2)]) (field av ival))]
                    [bi (let-view ([bv (slice-at stk sp1)]) (field bv ival))])
                (slice-set! stk sp2 (bv-int-arithmetic OP_DIV ai bi)))
              (let ([res (let-view ([av (slice-at stk sp2)] [bv (slice-at stk sp1)])
                           (with-view ([sc st -> scratch])
                             (bv-cell-arithmetic-slow OP_DIV av bv r1-slab lslab sc r2-slab)))])
                (slice-set! stk sp2 res))))
        (when (< sp2 32) (slice-set! stk sp2 (bv-cell-null))))
    (if (< npc nops)
        (let ([nop (field (slice-ref code npc) op)])
          (if (< nop 47)
              (tail-dispatch BvVmOps nop npc nsp code nops lit-arr nlits c1 nc1 stk sn st lslab r1-slab r2-cells r2-slab rids)
              (begin (set-field! st err 1) (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))
        (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))

(define-fn (bv-op-rem [pc : u64] [sp : u64]
                      [code : (Ref (Slice BvInstr nops))] [nops : u64]
                      [lit-arr : (Ref (Slice BvCell nlits))] [nlits : u64]
                      [c1 : (Ref (Slice BvCell nc1))] [nc1 : u64]
                      [stk : (Mut (Slice BvCell sn))] [sn : u64]
                      [st : (Mut BvEvalState)]
                      [lslab : (Ref Bytes)] [r1-slab : (Ref Bytes)]
                      [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                      [rids : (Ref BvRowids)]) -> BvCell
  #:requires (and (< pc nops) (<= sp 32) (>= sn 32))
  #:cc preserve-none
  (let* ([sp1 (bv-sp-dec sp)]
         [sp2 (bv-sp-dec sp1)]
         [nsp (bv-sp-inc sp2)]
         [npc (+! pc 1)])
    (if (and (>= sp 2) (< sp1 32) (< sp2 32))
        (let ([fast-ok (let-view ([av (slice-at stk sp2)] [bv (slice-at stk sp1)])
                         (and (= (field av tag) 1) (= (field bv tag) 1)))])
          (if fast-ok
              (let ([ai (let-view ([av (slice-at stk sp2)]) (field av ival))]
                    [bi (let-view ([bv (slice-at stk sp1)]) (field bv ival))])
                (slice-set! stk sp2 (bv-int-arithmetic OP_REM ai bi)))
              (let ([res (let-view ([av (slice-at stk sp2)] [bv (slice-at stk sp1)])
                           (with-view ([sc st -> scratch])
                             (bv-cell-arithmetic-slow OP_REM av bv r1-slab lslab sc r2-slab)))])
                (slice-set! stk sp2 res))))
        (when (< sp2 32) (slice-set! stk sp2 (bv-cell-null))))
    (if (< npc nops)
        (let ([nop (field (slice-ref code npc) op)])
          (if (< nop 47)
              (tail-dispatch BvVmOps nop npc nsp code nops lit-arr nlits c1 nc1 stk sn st lslab r1-slab r2-cells r2-slab rids)
              (begin (set-field! st err 1) (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))
        (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))

(define-fn (bv-op-cmp [pc : u64] [sp : u64]
                      [code : (Ref (Slice BvInstr nops))] [nops : u64]
                      [lit-arr : (Ref (Slice BvCell nlits))] [nlits : u64]
                      [c1 : (Ref (Slice BvCell nc1))] [nc1 : u64]
                      [stk : (Mut (Slice BvCell sn))] [sn : u64]
                      [st : (Mut BvEvalState)]
                      [lslab : (Ref Bytes)] [r1-slab : (Ref Bytes)]
                      [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                      [rids : (Ref BvRowids)]) -> BvCell
  #:requires (and (< pc nops) (<= sp 32) (>= sn 32))
  #:cc preserve-none
  (let* ([ins (slice-ref code pc)]
         [op  (field ins op)]
         [sp1 (bv-sp-dec sp)]
         [sp2 (bv-sp-dec sp1)]
         [nsp (bv-sp-inc sp2)]
         [npc (+! pc 1)])
    (if (and (>= sp 2) (< sp1 32) (< sp2 32))
        (let ([r (let-view ([av (slice-at stk sp2)] [bv (slice-at stk sp1)])
                   (let ([ta (field av tag)] [tb (field bv tag)])
                     (cond
                       [(and (= ta 1) (= tb 1))
                        (let ([ia (field av ival)] [ib (field bv ival)])
                          (let ([ok (switch op
                                      [OP_EQ (= ia ib)]
                                      [OP_NE (!= ia ib)]
                                      [OP_LT (< ia ib)]
                                      [OP_LE (<= ia ib)]
                                      [OP_GT (> ia ib)]
                                      [else  (>= ia ib)])])
                            (if ok 1 0)))]
                       [(or (= ta 5) (= tb 5)) -1]
                       [else
                        (let ([cmp (with-view #:mut ([sc st -> scratch])
                                     (bv-cell-cmp-aff-slow av (field ins a8) bv (field ins b8) (field ins c8) sc r1-slab lslab r2-slab))])
                          (let ([ok (switch op
                                      [OP_EQ (= cmp 0)]
                                      [OP_NE (!= cmp 0)]
                                      [OP_LT (< cmp 0)]
                                      [OP_LE (<= cmp 0)]
                                      [OP_GT (> cmp 0)]
                                      [else  (>= cmp 0)])])
                            (if ok 1 0)))])))])
          (if (< r 0)
              (slice-set! stk sp2 (bv-cell-null))
              (slice-set! stk sp2 (bv-cell-int (sext i64 r)))))
        (when (< sp2 32) (slice-set! stk sp2 (bv-cell-null))))
    (if (< npc nops)
        (let ([nop (field (slice-ref code npc) op)])
          (if (< nop 47)
              (tail-dispatch BvVmOps nop npc nsp code nops lit-arr nlits c1 nc1 stk sn st lslab r1-slab r2-cells r2-slab rids)
              (begin (set-field! st err 1) (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))
        (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))

(define-fn (bv-op-jmp [pc : u64] [sp : u64]
                      [code : (Ref (Slice BvInstr nops))] [nops : u64]
                      [lit-arr : (Ref (Slice BvCell nlits))] [nlits : u64]
                      [c1 : (Ref (Slice BvCell nc1))] [nc1 : u64]
                      [stk : (Mut (Slice BvCell sn))] [sn : u64]
                      [st : (Mut BvEvalState)]
                      [lslab : (Ref Bytes)] [r1-slab : (Ref Bytes)]
                      [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                      [rids : (Ref BvRowids)]) -> BvCell
  #:requires (and (< pc nops) (<= sp 32) (>= sn 32))
  #:cc preserve-none
  (let* ([ins (slice-ref code pc)]
         [nt  (bv-min-u64 (zext u64 (field ins imm)) nops)])
    (if (< nt nops)
        (let ([nop (field (slice-ref code nt) op)])
          (if (< nop 47)
              (tail-dispatch BvVmOps nop nt sp code nops lit-arr nlits c1 nc1 stk sn st lslab r1-slab r2-cells r2-slab rids)
              (begin (set-field! st err 1) (if (> sp 0) (slice-ref stk (- sp 1)) (bv-cell-null)))))
        (if (> sp 0) (slice-ref stk (- sp 1)) (bv-cell-null)))))

(define-fn (bv-op-jmp-if-false [pc : u64] [sp : u64]
                               [code : (Ref (Slice BvInstr nops))] [nops : u64]
                               [lit-arr : (Ref (Slice BvCell nlits))] [nlits : u64]
                               [c1 : (Ref (Slice BvCell nc1))] [nc1 : u64]
                               [stk : (Mut (Slice BvCell sn))] [sn : u64]
                               [st : (Mut BvEvalState)]
                               [lslab : (Ref Bytes)] [r1-slab : (Ref Bytes)]
                               [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                               [rids : (Ref BvRowids)]) -> BvCell
  #:requires (and (< pc nops) (<= sp 32) (>= sn 32))
  #:cc preserve-none
  (let* ([ins (slice-ref code pc)]
         [sp1 (bv-sp-dec sp)]
         [ok  (if (and (> sp 0) (< sp1 32))
                  (let-view ([v (slice-at stk sp1)])
                    (with-view ([sc st -> scratch])
                      (bv-cell-truthy-ref v r1-slab lslab sc r2-slab)))
                  #f)]
         [nt  (if ok (+! pc 1) (bv-min-u64 (zext u64 (field ins imm)) nops))])
    (if (< nt nops)
        (let ([nop (field (slice-ref code nt) op)])
          (if (< nop 47)
              (tail-dispatch BvVmOps nop nt sp1 code nops lit-arr nlits c1 nc1 stk sn st lslab r1-slab r2-cells r2-slab rids)
              (begin (set-field! st err 1) (if (> sp1 0) (slice-ref stk (- sp1 1)) (bv-cell-null)))))
        (if (> sp1 0) (slice-ref stk (- sp1 1)) (bv-cell-null)))))

(define-fn (bv-op-and-sc [pc : u64] [sp : u64]
                         [code : (Ref (Slice BvInstr nops))] [nops : u64]
                         [lit-arr : (Ref (Slice BvCell nlits))] [nlits : u64]
                         [c1 : (Ref (Slice BvCell nc1))] [nc1 : u64]
                         [stk : (Mut (Slice BvCell sn))] [sn : u64]
                         [st : (Mut BvEvalState)]
                         [lslab : (Ref Bytes)] [r1-slab : (Ref Bytes)]
                         [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                         [rids : (Ref BvRowids)]) -> BvCell
  #:requires (and (< pc nops) (<= sp 32) (>= sn 32))
  #:cc preserve-none
  (let* ([ins     (slice-ref code pc)]
         [top-idx (bv-sp-dec sp)]
         [sc?     (if (and (> sp 0) (< top-idx 32))
                      (let-view ([a (slice-at stk top-idx)])
                        (and (!= (field a tag) 5)
                             (not (with-view ([sc st -> scratch])
                                    (bv-cell-truthy-ref a r1-slab lslab sc r2-slab)))))
                      #f)]
         [nt      (if sc?
                      (begin
                        (when (> sp 0) (slice-set! stk top-idx (bv-cell-int 0)))
                        (bv-min-u64 (zext u64 (field ins imm)) nops))
                      (+! pc 1))])
    (if (< nt nops)
        (let ([nop (field (slice-ref code nt) op)])
          (if (< nop 47)
              (tail-dispatch BvVmOps nop nt sp code nops lit-arr nlits c1 nc1 stk sn st lslab r1-slab r2-cells r2-slab rids)
              (begin (set-field! st err 1) (if (> sp 0) (slice-ref stk (- sp 1)) (bv-cell-null)))))
        (if (> sp 0) (slice-ref stk (- sp 1)) (bv-cell-null)))))

(define-fn (bv-op-and-fin [pc : u64] [sp : u64]
                          [code : (Ref (Slice BvInstr nops))] [nops : u64]
                          [lit-arr : (Ref (Slice BvCell nlits))] [nlits : u64]
                          [c1 : (Ref (Slice BvCell nc1))] [nc1 : u64]
                          [stk : (Mut (Slice BvCell sn))] [sn : u64]
                          [st : (Mut BvEvalState)]
                          [lslab : (Ref Bytes)] [r1-slab : (Ref Bytes)]
                          [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                          [rids : (Ref BvRowids)]) -> BvCell
  #:requires (and (< pc nops) (<= sp 32) (>= sn 32))
  #:cc preserve-none
  (let* ([sp1 (bv-sp-dec sp)]
         [sp2 (bv-sp-dec sp1)]
         [r   (if (and (>= sp 2) (< sp1 32) (< sp2 32))
                  (let-view ([a (slice-at stk sp2)] [b (slice-at stk sp1)])
                    (let ([bf (and (!= (field b tag) 5)
                                   (not (with-view ([sc st -> scratch])
                                          (bv-cell-truthy-ref b r1-slab lslab sc r2-slab))))])
                      (cond
                        [bf 0]
                        [(or (= (field a tag) 5) (= (field b tag) 5)) -1]
                        [else 1])))
                  -1)]
         [nsp (bv-sp-inc sp2)]
         [npc (+! pc 1)])
    (when (< sp2 32)
      (if (< r 0)
          (slice-set! stk sp2 (bv-cell-null))
          (slice-set! stk sp2 (bv-cell-int r))))
    (if (< npc nops)
        (let ([nop (field (slice-ref code npc) op)])
          (if (< nop 47)
              (tail-dispatch BvVmOps nop npc nsp code nops lit-arr nlits c1 nc1 stk sn st lslab r1-slab r2-cells r2-slab rids)
              (begin (set-field! st err 1) (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))
        (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))

(define-fn (bv-op-or-sc [pc : u64] [sp : u64]
                        [code : (Ref (Slice BvInstr nops))] [nops : u64]
                        [lit-arr : (Ref (Slice BvCell nlits))] [nlits : u64]
                        [c1 : (Ref (Slice BvCell nc1))] [nc1 : u64]
                        [stk : (Mut (Slice BvCell sn))] [sn : u64]
                        [st : (Mut BvEvalState)]
                        [lslab : (Ref Bytes)] [r1-slab : (Ref Bytes)]
                        [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                        [rids : (Ref BvRowids)]) -> BvCell
  #:requires (and (< pc nops) (<= sp 32) (>= sn 32))
  #:cc preserve-none
  (let* ([ins     (slice-ref code pc)]
         [top-idx (bv-sp-dec sp)]
         [sc?     (if (and (> sp 0) (< top-idx 32))
                      (let-view ([a (slice-at stk top-idx)])
                        (and (!= (field a tag) 5)
                             (with-view ([sc st -> scratch])
                               (bv-cell-truthy-ref a r1-slab lslab sc r2-slab))))
                      #f)]
         [nt      (if sc?
                      (begin
                        (when (> sp 0) (slice-set! stk top-idx (bv-cell-int 1)))
                        (bv-min-u64 (zext u64 (field ins imm)) nops))
                      (+! pc 1))])
    (if (< nt nops)
        (let ([nop (field (slice-ref code nt) op)])
          (if (< nop 47)
              (tail-dispatch BvVmOps nop nt sp code nops lit-arr nlits c1 nc1 stk sn st lslab r1-slab r2-cells r2-slab rids)
              (begin (set-field! st err 1) (if (> sp 0) (slice-ref stk (- sp 1)) (bv-cell-null)))))
        (if (> sp 0) (slice-ref stk (- sp 1)) (bv-cell-null)))))

(define-fn (bv-op-or-fin [pc : u64] [sp : u64]
                         [code : (Ref (Slice BvInstr nops))] [nops : u64]
                         [lit-arr : (Ref (Slice BvCell nlits))] [nlits : u64]
                         [c1 : (Ref (Slice BvCell nc1))] [nc1 : u64]
                         [stk : (Mut (Slice BvCell sn))] [sn : u64]
                         [st : (Mut BvEvalState)]
                         [lslab : (Ref Bytes)] [r1-slab : (Ref Bytes)]
                         [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                         [rids : (Ref BvRowids)]) -> BvCell
  #:requires (and (< pc nops) (<= sp 32) (>= sn 32))
  #:cc preserve-none
  (let* ([sp1 (bv-sp-dec sp)]
         [sp2 (bv-sp-dec sp1)]
         [r   (if (and (>= sp 2) (< sp1 32) (< sp2 32))
                  (let-view ([a (slice-at stk sp2)] [b (slice-at stk sp1)])
                    (let ([bt (and (!= (field b tag) 5)
                                   (with-view ([sc st -> scratch])
                                     (bv-cell-truthy-ref b r1-slab lslab sc r2-slab)))])
                      (cond
                        [bt 1]
                        [(or (= (field a tag) 5) (= (field b tag) 5)) -1]
                        [else 0])))
                  -1)]
         [nsp (bv-sp-inc sp2)]
         [npc (+! pc 1)])
    (when (< sp2 32)
      (if (< r 0)
          (slice-set! stk sp2 (bv-cell-null))
          (slice-set! stk sp2 (bv-cell-int r))))
    (if (< npc nops)
        (let ([nop (field (slice-ref code npc) op)])
          (if (< nop 47)
              (tail-dispatch BvVmOps nop npc nsp code nops lit-arr nlits c1 nc1 stk sn st lslab r1-slab r2-cells r2-slab rids)
              (begin (set-field! st err 1) (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))
        (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))

(define-fn (bv-op-dup [pc : u64] [sp : u64]
                      [code : (Ref (Slice BvInstr nops))] [nops : u64]
                      [lit-arr : (Ref (Slice BvCell nlits))] [nlits : u64]
                      [c1 : (Ref (Slice BvCell nc1))] [nc1 : u64]
                      [stk : (Mut (Slice BvCell sn))] [sn : u64]
                      [st : (Mut BvEvalState)]
                      [lslab : (Ref Bytes)] [r1-slab : (Ref Bytes)]
                      [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                      [rids : (Ref BvRowids)]) -> BvCell
  #:requires (and (< pc nops) (<= sp 32) (>= sn 32))
  #:cc preserve-none
  (let* ([top-idx (bv-sp-dec sp)]
         [nsp     (bv-sp-inc sp)]
         [npc     (+! pc 1)])
    (when (< sp 32)
      (if (> sp 0)
          (slice-set! stk sp (slice-ref stk top-idx))
          (slice-set! stk sp (bv-cell-null))))
    (if (< npc nops)
        (let ([nop (field (slice-ref code npc) op)])
          (if (< nop 47)
              (tail-dispatch BvVmOps nop npc nsp code nops lit-arr nlits c1 nc1 stk sn st lslab r1-slab r2-cells r2-slab rids)
              (begin (set-field! st err 1) (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))
        (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))

(define-fn (bv-op-pop [pc : u64] [sp : u64]
                      [code : (Ref (Slice BvInstr nops))] [nops : u64]
                      [lit-arr : (Ref (Slice BvCell nlits))] [nlits : u64]
                      [c1 : (Ref (Slice BvCell nc1))] [nc1 : u64]
                      [stk : (Mut (Slice BvCell sn))] [sn : u64]
                      [st : (Mut BvEvalState)]
                      [lslab : (Ref Bytes)] [r1-slab : (Ref Bytes)]
                      [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                      [rids : (Ref BvRowids)]) -> BvCell
  #:requires (and (< pc nops) (<= sp 32) (>= sn 32))
  #:cc preserve-none
  (let* ([nsp (bv-sp-dec sp)]
         [npc (+! pc 1)])
    (if (< npc nops)
        (let ([nop (field (slice-ref code npc) op)])
          (if (< nop 47)
              (tail-dispatch BvVmOps nop npc nsp code nops lit-arr nlits c1 nc1 stk sn st lslab r1-slab r2-cells r2-slab rids)
              (begin (set-field! st err 1) (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))
        (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))

(define-fn (bv-op-func [pc : u64] [sp : u64]
                       [code : (Ref (Slice BvInstr nops))] [nops : u64]
                       [lit-arr : (Ref (Slice BvCell nlits))] [nlits : u64]
                       [c1 : (Ref (Slice BvCell nc1))] [nc1 : u64]
                       [stk : (Mut (Slice BvCell sn))] [sn : u64]
                       [st : (Mut BvEvalState)]
                       [lslab : (Ref Bytes)] [r1-slab : (Ref Bytes)]
                       [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                       [rids : (Ref BvRowids)]) -> BvCell
  #:requires (and (< pc nops) (<= sp 32) (>= sn 32))
  #:cc preserve-none
  (let* ([ins  (slice-ref code pc)]
         [a8   (field ins a8)]
         [b8   (field ins b8)]
         [c8   (field ins c8)]
         [argc (zext u64 a8)]
         [base (bv-sp-sub sp argc)]
         [res  (if (and (= argc 1) (>= b8 1) (<= b8 4) (< base sn))
                   (bv-exec-unary! st b8 (slice-ref stk base) r1-slab lslab r2-slab)
                   (bv-exec-func! st stk sn b8 argc c8 base r1-slab lslab r2-slab))]
         [nsp  (bv-sp-inc base)]
         [npc  (+! pc 1)])
    (when (< base 32) (slice-set! stk base res))
    (if (and (< npc nops) (= (field st err) 0))
        (let ([nop (field (slice-ref code npc) op)])
          (if (< nop 47)
              (tail-dispatch BvVmOps nop npc nsp code nops lit-arr nlits c1 nc1 stk sn st lslab r1-slab r2-cells r2-slab rids)
              (begin (set-field! st err 1) (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))
        (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))

(define-fn (bv-op-col1-cmp-lit [pc : u64] [sp : u64]
                               [code : (Ref (Slice BvInstr nops))] [nops : u64]
                               [lit-arr : (Ref (Slice BvCell nlits))] [nlits : u64]
                               [c1 : (Ref (Slice BvCell nc1))] [nc1 : u64]
                               [stk : (Mut (Slice BvCell sn))] [sn : u64]
                               [st : (Mut BvEvalState)]
                               [lslab : (Ref Bytes)] [r1-slab : (Ref Bytes)]
                               [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                               [rids : (Ref BvRowids)]) -> BvCell
  #:requires (and (< pc nops) (<= sp 32) (>= sn 32))
  #:cc preserve-none
  (let* ([ins (slice-ref code pc)]
         [ci  (zext u64 (field ins c8))]
         [li  (zext u64 (field ins imm))]
         [a   (if (< ci nc1) (slice-ref c1 ci) (bv-cell-null))]
         [b   (if (< li nlits) (slice-ref lit-arr li) (bv-cell-null))]
         [r   (bv-exec-col1-cmp-lit! a b (field ins a8) (field ins b8) #f st r1-slab lslab r2-slab)]
         [res (if (< r 0) (bv-cell-null) (bv-cell-int (sext i64 r)))]
         [nsp (bv-sp-inc sp)]
         [npc (+! pc 1)])
    (when (< sp 32) (slice-set! stk sp res))
    (if (and (< npc nops) (= (field st err) 0))
        (let ([nop (field (slice-ref code npc) op)])
          (if (< nop 47)
              (tail-dispatch BvVmOps nop npc nsp code nops lit-arr nlits c1 nc1 stk sn st lslab r1-slab r2-cells r2-slab rids)
              (begin (set-field! st err 1) (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))
        (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))

(define-fn (bv-op-col1-mod-lit [pc : u64] [sp : u64]
                               [code : (Ref (Slice BvInstr nops))] [nops : u64]
                               [lit-arr : (Ref (Slice BvCell nlits))] [nlits : u64]
                               [c1 : (Ref (Slice BvCell nc1))] [nc1 : u64]
                               [stk : (Mut (Slice BvCell sn))] [sn : u64]
                               [st : (Mut BvEvalState)]
                               [lslab : (Ref Bytes)] [r1-slab : (Ref Bytes)]
                               [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                               [rids : (Ref BvRowids)]) -> BvCell
  #:requires (and (< pc nops) (<= sp 32) (>= sn 32))
  #:cc preserve-none
  (let* ([ins (slice-ref code pc)]
         [ci  (zext u64 (field ins a8))]
         [dv  (sext i64 (field ins imm))]
         [nsp (bv-sp-inc sp)]
         [npc (+! pc 1)])
    (when (< sp 32)
      (if (and (< ci nc1) (!= dv 0))
          (let-view ([a (slice-at c1 ci)])
            (let ([ta (field a tag)])
              (cond
                [(= ta 1)
                 (let ([av (field a ival)])
                   (slice-set! stk sp (bv-cell-int (if (and (= av -9223372036854775808) (= dv -1)) 0 (rem av dv)))))]
                [(= ta 5)
                 (slice-set! stk sp (bv-cell-null))]
                [else
                 (slice-set! stk sp (with-view ([sc st -> scratch])
                                      (bv-col1-mod-lit-slow a dv r1-slab lslab sc r2-slab)))])))
          (slice-set! stk sp (bv-cell-null))))
    (if (< npc nops)
        (let ([nop (field (slice-ref code npc) op)])
          (if (< nop 47)
              (tail-dispatch BvVmOps nop npc nsp code nops lit-arr nlits c1 nc1 stk sn st lslab r1-slab r2-cells r2-slab rids)
              (begin (set-field! st err 1) (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))
        (if (> nsp 0) (slice-ref stk (- nsp 1)) (bv-cell-null)))))

;; Cold / secondary opcodes (keeps hot handler register pressure minimal!)
(define-fn (bv-op-slow [pc : u64] [sp : u64]
                       [code : (Ref (Slice BvInstr nops))] [nops : u64]
                       [lit-arr : (Ref (Slice BvCell nlits))] [nlits : u64]
                       [c1 : (Ref (Slice BvCell nc1))] [nc1 : u64]
                       [stk : (Mut (Slice BvCell sn))] [sn : u64]
                       [st : (Mut BvEvalState)]
                       [lslab : (Ref Bytes)] [r1-slab : (Ref Bytes)]
                       [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                       [rids : (Ref BvRowids)]) -> BvCell
  #:requires (and (< pc nops) (<= sp 32) (>= sn 32))
  #:cc preserve-none
  #:inline never
  (let* ([ins (slice-ref code pc)]
         [op  (field ins op)]
         [a8  (field ins a8)]
         [b8  (field ins b8)]
         [c8  (field ins c8)]
         [imm (field ins imm)])
    (var ([npc : u64 (+! pc 1)]
          [nsp : u64 sp])
      (switch op
        [OP_COL2
         (let* ([idx (zext u64 imm)]
                [v   (vec-with-slice #:types (BvCell BvCell) r2-cells
                       (lambda ([c2 : (Ref (Slice BvCell nc2))] [nc2 : u64])
                         (if (< idx nc2)
                             (let ([v0 (slice-ref c2 idx)])
                               (if (or (= (field v0 tag) 3) (= (field v0 tag) 4))
                                   (BvCell (field v0 tag) 3 0 0 (BvNum #:ival 0) (field v0 off) (field v0 len))
                                   v0))
                             (bv-cell-null))))])
           (when (< sp 32) (slice-set! stk sp v))
           (set! nsp (bv-sp-inc sp)))]

        [OP_ROWID1
         (let ([v (if (field rids r1-has) (bv-cell-int (field rids r1-rowid)) (bv-cell-null))])
           (when (< sp 32) (slice-set! stk sp v))
           (set! nsp (bv-sp-inc sp)))]

        [OP_ROWID2
         (let ([v (if (field rids r2-has) (bv-cell-int (field rids r2-rowid)) (bv-cell-null))])
           (when (< sp 32) (slice-set! stk sp v))
           (set! nsp (bv-sp-inc sp)))]

        [OP_COL1_LIKE_LIT
         (let* ([ci  (zext u64 c8)]
                [li  (zext u64 imm)]
                [a   (if (< ci nc1) (slice-ref c1 ci) (bv-cell-null))]
                [b   (if (< li nlits) (slice-ref lit-arr li) (bv-cell-null))]
                [r   (bv-exec-col1-like-lit! a b (!= a8 0) #f st r1-slab lslab)]
                [res (if (< r 0) (bv-cell-null) (bv-cell-int (sext i64 r)))])
           (when (< sp 32) (slice-set! stk sp res))
           (set! nsp (bv-sp-inc sp)))]

        [OP_COL1_MOD_EQ_LIT
         (let* ([ci  (zext u64 a8)]
                [di  (zext u64 b8)]
                [ei  (zext u64 c8)]
                [a   (if (< ci nc1) (slice-ref c1 ci) (bv-cell-null))]
                [dc  (if (< di nlits) (slice-ref lit-arr di) (bv-cell-int 1))]
                [ec  (if (< ei nlits) (slice-ref lit-arr ei) (bv-cell-int 0))]
                [r   (bv-exec-col1-mod-eq-lit! a dc ec st r1-slab lslab r2-slab)]
                [res (if (< r 0) (bv-cell-null) (bv-cell-int (sext i64 r)))])
           (when (< sp 32) (slice-set! stk sp res))
           (set! nsp (bv-sp-inc sp)))]

        [OP_IS
         (let* ([sp1 (bv-sp-dec sp)]
                [b   (if (> sp 0) (slice-ref stk sp1) (bv-cell-null))]
                [sp2 (bv-sp-dec sp1)]
                [a   (if (> sp1 0) (slice-ref stk sp2) (bv-cell-null))]
                [eq  (cond
                       [(and (= (field a tag) 5) (= (field b tag) 5)) #t]
                       [(or (= (field a tag) 5) (= (field b tag) 5)) #f]
                       [else (with-view #:mut ([sc st -> scratch])
                               (= (bv-cell-cmp-aff a a8 b b8 c8 sc r1-slab lslab r2-slab) 0))])]
                [res (bv-cell-int (if (if (!= imm 0) (not eq) eq) 1 0))])
           (when (< sp2 32) (slice-set! stk sp2 res))
           (set! nsp (bv-sp-inc sp2)))]

        [(OP_BITAND OP_BITOR OP_LSHIFT OP_RSHIFT)
         (let* ([sp1 (bv-sp-dec sp)]
                [b   (if (> sp 0) (slice-ref stk sp1) (bv-cell-null))]
                [sp2 (bv-sp-dec sp1)]
                [a   (if (> sp1 0) (slice-ref stk sp2) (bv-cell-null))]
                [res (if (or (= (field a tag) 5) (= (field b tag) 5))
                         (bv-cell-null)
                         (with-view ([sc st -> scratch])
                           (let ([av (bv-cell-to-i64 a r1-slab lslab sc r2-slab)]
                                 [bv (bv-cell-to-i64 b r1-slab lslab sc r2-slab)])
                             (bv-bitwise op av bv))))])
           (when (< sp2 32) (slice-set! stk sp2 res))
           (set! nsp (bv-sp-inc sp2)))]

        [OP_CONCAT
         (let* ([sp1 (bv-sp-dec sp)]
                [b   (if (> sp 0) (slice-ref stk sp1) (bv-cell-null))]
                [sp2 (bv-sp-dec sp1)]
                [a   (if (> sp1 0) (slice-ref stk sp2) (bv-cell-null))])
           (if (or (= (field a tag) 5) (= (field b tag) 5))
               (when (< sp2 32) (slice-set! stk sp2 (bv-cell-null)))
               (let ([res
                      (with-view #:mut ([sc st -> scratch])
                        (let* ([ta  (bv-cell-ensure-text! a sc)]
                               [tb  (bv-cell-ensure-text! b sc)]
                               [la  (field ta len)]
                               [lb  (field tb len)])
                          (if (or (> la (BV_MAX_LEN)) (> lb (- (BV_MAX_LEN) la)))
                              (BvCell 5 255 0 0 (BvNum #:ival 0) 0 0)
                              (let ([off0 (bytes-len sc)])
                                (bv-append-cell-raw! sc ta r1-slab lslab r2-slab)
                                (bv-append-cell-raw! sc tb r1-slab lslab r2-slab)
                                (bytes-push! sc 0)
                                (bv-cell-text 2 off0 (+ la lb))))))])
                 (if (and (= (field res tag) 5) (= (field res slab-id) 255))
                     (begin
                       (set-field! st err 18)
                       (when (< sp2 32) (slice-set! stk sp2 (bv-cell-null))))
                     (when (< sp2 32) (slice-set! stk sp2 res)))))
           (set! nsp (bv-sp-inc sp2)))]

        [OP_NEG
         (let* ([sp1 (bv-sp-dec sp)]
                [a   (if (> sp 0) (slice-ref stk sp1) (bv-cell-null))]
                [res (cond
                       [(= (field a tag) 5) a]
                       [(= (field a tag) 1) (bv-negate-int (field a ival))]
                       [else
                        (with-view ([sc st -> scratch])
                          (if (bv-cell-is-float-arith? a r1-slab lslab sc r2-slab)
                              (bv-cell-real (fneg (bv-cell-to-f64 a r1-slab lslab sc r2-slab)))
                              (bv-negate-int (bv-cell-to-i64 a r1-slab lslab sc r2-slab))))])])
           (when (< sp1 32) (slice-set! stk sp1 res))
           (set! nsp (bv-sp-inc sp1)))]

        [OP_UPLUS (void)]

        [OP_BITNOT
         (let* ([sp1 (bv-sp-dec sp)]
                [a   (if (> sp 0) (slice-ref stk sp1) (bv-cell-null))]
                [res (if (= (field a tag) 5)
                         a
                         (let ([v (with-view ([sc st -> scratch])
                                    (bv-cell-to-i64 a r1-slab lslab sc r2-slab))])
                           (bv-cell-int (bitnot v))))])
           (when (< sp1 32) (slice-set! stk sp1 res))
           (set! nsp (bv-sp-inc sp1)))]

        [OP_NOT
         (let* ([sp1 (bv-sp-dec sp)]
                [a   (if (> sp 0) (slice-ref stk sp1) (bv-cell-null))]
                [res (if (= (field a tag) 5)
                         a
                         (let ([ok (with-view ([sc st -> scratch])
                                     (bv-cell-truthy? a r1-slab lslab sc r2-slab))])
                           (bv-cell-int (if ok 0 1))))])
           (when (< sp1 32) (slice-set! stk sp1 res))
           (set! nsp (bv-sp-inc sp1)))]

        [OP_IS_NULL
         (let* ([sp1  (bv-sp-dec sp)]
                [a    (if (> sp 0) (slice-ref stk sp1) (bv-cell-null))]
                [is-n (= (field a tag) 5)]
                [res  (bv-cell-int (if (if (!= a8 0) (not is-n) is-n) 1 0))])
           (when (< sp1 32) (slice-set! stk sp1 res))
           (set! nsp (bv-sp-inc sp1)))]

        [OP_CAST
         (let* ([sp1 (bv-sp-dec sp)]
                [a   (if (> sp 0) (slice-ref stk sp1) (bv-cell-null))]
                [res (with-view #:mut ([sc st -> scratch])
                       (bv-exec-cast! a a8 sc r1-slab lslab r2-slab))])
           (when (< sp1 32) (slice-set! stk sp1 res))
           (set! nsp (bv-sp-inc sp1)))]

        [OP_LIKE
         (let* ([sp-e  (bv-sp-dec-if sp c8)]
                [esc-v (if (and (!= c8 0) (> sp 0)) (slice-ref stk sp-e) (bv-cell-null))]
                [sp-p  (bv-sp-dec sp-e)]
                [pat-v (if (> sp-e 0) (slice-ref stk sp-p) (bv-cell-null))]
                [sp-s  (bv-sp-dec sp-p)]
                [str-v (if (> sp-p 0) (slice-ref stk sp-s) (bv-cell-null))]
                [res   (if (and (!= c8 0) (= (field esc-v tag) 5))
                           (bv-cell-null)
                           (let ([esc-ch : i32
                                  (if (!= c8 0)
                                      (with-view #:mut ([sc st -> scratch])
                                        (let ([et (bv-cell-ensure-text! esc-v sc)])
                                          (if (!= (field et len) 1)
                                              -2
                                              (let ([esid (field et slab-id)] [eo (field et off)])
                                                (zext i32 (cond
                                                            [(= esid 0) (bytes-get r1-slab eo)]
                                                            [(= esid 1) (bytes-get lslab eo)]
                                                            [(= esid 2) (bytes-get sc eo)]
                                                            [else       (bytes-get r2-slab eo)]))))))
                                      -1)])
                             (cond
                               [(= esc-ch -2)
                                (set-field! st err 1)
                                (bv-cell-null)]
                               [(or (= (field str-v tag) 5) (= (field pat-v tag) 5))
                                (bv-cell-null)]
                               [else
                                (let ([m (with-view #:mut ([sc st -> scratch])
                                           (let* ([sv (bv-cell-ensure-text! str-v sc)]
                                                  [pv (bv-cell-ensure-text! pat-v sc)]
                                                  [ss (field sv slab-id)] [so (field sv off)] [sl (field sv len)]
                                                  [ps (field pv slab-id)] [po (field pv off)] [pl (field pv len)])
                                             (cond
                                               [(= ss 0)
                                                (cond [(= ps 0) (bv-like-bytes r1-slab so sl r1-slab po pl esc-ch)]
                                                      [(= ps 1) (bv-like-bytes r1-slab so sl lslab po pl esc-ch)]
                                                      [(= ps 2) (bv-like-bytes r1-slab so sl sc po pl esc-ch)]
                                                      [else     (bv-like-bytes r1-slab so sl r2-slab po pl esc-ch)])]
                                               [(= ss 1)
                                                (cond [(= ps 0) (bv-like-bytes lslab so sl r1-slab po pl esc-ch)]
                                                      [(= ps 1) (bv-like-bytes lslab so sl lslab po pl esc-ch)]
                                                      [(= ps 2) (bv-like-bytes lslab so sl sc po pl esc-ch)]
                                                      [else     (bv-like-bytes lslab so sl r2-slab po pl esc-ch)])]
                                               [(= ss 2)
                                                (cond [(= ps 0) (bv-like-bytes sc so sl r1-slab po pl esc-ch)]
                                                      [(= ps 1) (bv-like-bytes sc so sl lslab po pl esc-ch)]
                                                      [(= ps 2) (bv-like-bytes sc so sl sc po pl esc-ch)]
                                                      [else     (bv-like-bytes sc so sl r2-slab po pl esc-ch)])]
                                               [else
                                                (cond [(= ps 0) (bv-like-bytes r2-slab so sl r1-slab po pl esc-ch)]
                                                      [(= ps 1) (bv-like-bytes r2-slab so sl lslab po pl esc-ch)]
                                                      [(= ps 2) (bv-like-bytes r2-slab so sl sc po pl esc-ch)]
                                                      [else     (bv-like-bytes r2-slab so sl r2-slab po pl esc-ch)])])))])
                                  (bv-cell-int (if (if (!= a8 0) (not m) m) 1 0)))])))])
           (when (< sp-s 32) (slice-set! stk sp-s res))
           (set! nsp (bv-sp-inc sp-s)))]

        [OP_BETWEEN
         (let* ([sp1     (bv-sp-dec sp)]
                [hi      (if (> sp 0) (slice-ref stk sp1) (bv-cell-null))]
                [sp2     (bv-sp-dec sp1)]
                [lo      (if (> sp1 0) (slice-ref stk sp2) (bv-cell-null))]
                [sp3     (bv-sp-dec sp2)]
                [x       (if (> sp2 0) (slice-ref stk sp3) (bv-cell-null))]
                [neg     (!= (bitand imm 1) 0)]
                [aff-hi  (trunc u8 (bitand (shr (zext u32 imm) 1) 7))]
                [coll-hi (trunc u8 (bitand (shr (zext u32 imm) 8) 255))]
                [ge-st   (if (or (= (field x tag) 5) (= (field lo tag) 5))
                             -1
                             (if (with-view #:mut ([sc st -> scratch])
                                   (>= (bv-cell-cmp-aff x a8 lo b8 c8 sc r1-slab lslab r2-slab) 0))
                                 1 0))]
                [le-st   (if (or (= (field x tag) 5) (= (field hi tag) 5))
                             -1
                             (if (with-view #:mut ([sc st -> scratch])
                                   (<= (bv-cell-cmp-aff x a8 hi aff-hi coll-hi sc r1-slab lslab r2-slab) 0))
                                 1 0))]
                [res     (cond
                           [(or (= ge-st 0) (= le-st 0)) (bv-cell-int (if neg 1 0))]
                           [(and (= ge-st 1) (= le-st 1)) (bv-cell-int (if neg 0 1))]
                           [else (bv-cell-null)])])
           (when (< sp3 32) (slice-set! stk sp3 res))
           (set! nsp (bv-sp-inc sp3)))]

        [OP_IN_START
         (let* ([top-idx (bv-sp-dec sp)]
                [lhs     (if (> sp 0) (slice-ref stk top-idx) (bv-cell-null))])
           (if (= (field lhs tag) 5)
               (set! npc (bv-min-u64 (zext u64 imm) nops))
               (begin
                 (when (< sp 32) (slice-set! stk sp (bv-cell-int 0)))
                 (set! nsp (bv-sp-inc sp)))))]

        [OP_IN_CHECK
         (let* ([sp1      (bv-sp-dec sp)]
                [item     (if (> sp 0) (slice-ref stk sp1) (bv-cell-null))]
                [sp2      (bv-sp-dec sp1)]
                [saw-null (if (> sp1 0) (slice-ref stk sp2) (bv-cell-int 0))]
                [lhs-idx  (bv-sp-dec sp2)]
                [lhs      (if (> sp2 0) (slice-ref stk lhs-idx) (bv-cell-null))])
           (if (= (field item tag) 5)
               (begin
                 (when (< sp2 32) (slice-set! stk sp2 (bv-cell-int 1)))
                 (set! nsp (bv-sp-inc sp2)))
               (let ([eq (with-view #:mut ([sc st -> scratch])
                           (= (bv-cell-cmp-aff lhs a8 item b8 c8 sc r1-slab lslab r2-slab) 0))])
                 (if eq
                     (begin
                       (set! npc (bv-min-u64 (zext u64 imm) nops))
                       (set! nsp lhs-idx))
                     (begin
                       (when (< sp2 32) (slice-set! stk sp2 saw-null))
                       (set! nsp (bv-sp-inc sp2)))))))]

        [OP_IN_END
         (let* ([sp1      (bv-sp-dec sp)]
                [saw-null (if (> sp 0) (slice-ref stk sp1) (bv-cell-int 0))]
                [sp2      (bv-sp-dec sp1)]
                [res      (if (!= (field saw-null ival) 0)
                              (bv-cell-null)
                              (bv-cell-int (if (!= a8 0) 1 0)))])
           (when (< sp2 32) (slice-set! stk sp2 res))
           (set! nsp (bv-sp-inc sp2)))]

        [else
         (set-field! st err 1)
         (set! npc nops)])
      (let ([fpc npc] [fsp (bv-min-u64 nsp 32)])
        (if (and (< fpc nops) (= (field st err) 0))
            (let ([nop (field (slice-ref code fpc) op)])
              (if (< nop 47)
                  (tail-dispatch BvVmOps nop fpc fsp code nops lit-arr nlits c1 nc1 stk sn st lslab r1-slab r2-cells r2-slab rids)
                  (begin (set-field! st err 1) (if (> fsp 0) (slice-ref stk (- fsp 1)) (bv-cell-null)))))
            (if (> fsp 0) (slice-ref stk (- fsp 1)) (bv-cell-null)))))))

;; 47-entry direct-threaded opcode table (indices 0..46 matching OP_* dense constants)
(define-dispatch-table BvVmOps
  #:cc preserve-none
  (bv-op-slow           ;; 0:  invalid
   bv-op-lit            ;; 1:  OP_LIT
   bv-op-col1           ;; 2:  OP_COL1
   bv-op-slow           ;; 3:  OP_COL2
   bv-op-slow           ;; 4:  OP_ROWID1
   bv-op-slow           ;; 5:  OP_ROWID2
   bv-op-slow           ;; 6:  OP_NEG
   bv-op-slow           ;; 7:  OP_UPLUS
   bv-op-slow           ;; 8:  OP_BITNOT
   bv-op-slow           ;; 9:  OP_NOT
   bv-op-slow           ;; 10: OP_IS_NULL
   bv-op-slow           ;; 11: OP_CAST
   bv-op-add            ;; 12: OP_ADD
   bv-op-sub            ;; 13: OP_SUB
   bv-op-mul            ;; 14: OP_MUL
   bv-op-div            ;; 15: OP_DIV
   bv-op-rem            ;; 16: OP_REM
   bv-op-slow           ;; 17: OP_BITAND
   bv-op-slow           ;; 18: OP_BITOR
   bv-op-slow           ;; 19: OP_LSHIFT
   bv-op-slow           ;; 20: OP_RSHIFT
   bv-op-slow           ;; 21: OP_CONCAT
   bv-op-cmp            ;; 22: OP_EQ
   bv-op-cmp            ;; 23: OP_NE
   bv-op-cmp            ;; 24: OP_LT
   bv-op-cmp            ;; 25: OP_LE
   bv-op-cmp            ;; 26: OP_GT
   bv-op-cmp            ;; 27: OP_GE
   bv-op-slow           ;; 28: OP_IS
   bv-op-jmp            ;; 29: OP_JMP
   bv-op-jmp-if-false   ;; 30: OP_JMP_IF_FALSE
   bv-op-and-sc         ;; 31: OP_AND_SC
   bv-op-and-fin        ;; 32: OP_AND_FIN
   bv-op-or-sc          ;; 33: OP_OR_SC
   bv-op-or-fin         ;; 34: OP_OR_FIN
   bv-op-dup            ;; 35: OP_DUP
   bv-op-pop            ;; 36: OP_POP
   bv-op-slow           ;; 37: OP_LIKE
   bv-op-slow           ;; 38: OP_BETWEEN
   bv-op-slow           ;; 39: OP_IN_START
   bv-op-slow           ;; 40: OP_IN_CHECK
   bv-op-slow           ;; 41: OP_IN_END
   bv-op-func           ;; 42: OP_FUNC
   bv-op-col1-cmp-lit   ;; 43: OP_COL1_CMP_LIT
   bv-op-slow           ;; 44: OP_COL1_LIKE_LIT
   bv-op-slow           ;; 45: OP_COL1_MOD_EQ_LIT
   bv-op-col1-mod-lit)) ;; 46: OP_COL1_MOD_LIT

(define-fn (bv-eval-vm! [prog : (Ref BvExprProg)]
                          [st : (Mut BvEvalState)]
                          [stk : (Mut (Slice BvCell sn))] [sn : u64]
                          [r1-cells : (Ref (Vec BvCell))] [r1-slab : (Ref Bytes)]
                          [r1-rowid : i64] [r1-has-rowid : bool]
                          [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                          [r2-rowid : i64] [r2-has-rowid : bool]) -> BvCell
  #:requires (>= sn 32)
  (with-view ([ops   prog -> ops]
              [lits  prog -> lits]
              [lslab prog -> lit-slab])
      (vec-with-slice #:types (BvInstr BvCell) ops
        (lambda ([code : (Ref (Slice BvInstr nops))] [nops : u64])
          ;; Fast 1-instruction superinstruction bypass (`OP_COL1_MOD_LIT`: `COL1 % i32_lit` — e.g. V12 `b % 1000`!)
          (if (and (= nops 1) (= (field (slice-ref code 0) op) OP_COL1_MOD_LIT))
              (let* ([ins (slice-ref code 0)]
                     [ci  (zext u64 (field ins a8))]
                     [dv  (sext i64 (field ins imm))]
                     [a   (vec-with-slice #:types (BvCell BvCell) r1-cells
                            (lambda ([c1 : (Ref (Slice BvCell nc1))] [nc1 : u64])
                              (if (< ci nc1) (slice-ref c1 ci) (bv-cell-null))))]
                     [ta  (field a tag)])
                (cond
                  [(or (= ta 5) (= dv 0)) (bv-cell-null)]
                  [(= ta 1)
                   (let ([av (field a ival)])
                     (bv-cell-int (if (and (= av -9223372036854775808) (= dv -1)) 0 (rem av dv))))]
                  [else
                   (with-view ([sc st -> scratch])
                     (let* ([av (bv-cell-to-i64 a r1-slab lslab sc r2-slab)]
                            [rv (if (and (= av -9223372036854775808) (= dv -1)) 0 (rem av dv))])
                       (if (bv-cell-is-float-arith? a r1-slab lslab sc r2-slab)
                           (bv-cell-real (i64->f64 rv))
                           (bv-cell-int rv))))]))
          (if (or (= nops 0) (!= (field st err) 0))
              (bv-cell-null)
              (let ([op0 (field (slice-ref code 0) op)])
                (if (< op0 47)
                    (let ([rids (BvRowids r1-rowid r2-rowid r1-has-rowid r2-has-rowid)])
                      (vec-with-slice #:types (BvCell BvCell) lits
                        (lambda ([lit-arr : (Ref (Slice BvCell nlits))] [nlits : u64])
                          (vec-with-slice #:types (BvCell BvCell) r1-cells
                            (lambda ([c1 : (Ref (Slice BvCell nc1))] [nc1 : u64])
                              (dispatch BvVmOps op0 0 0 code nops lit-arr nlits c1 nc1 stk sn st lslab r1-slab r2-cells r2-slab rids))))))
                    (begin
                      (set-field! st err 1)
                      (bv-cell-null))))))))))

;; Ultra-fast WHERE predicate evaluator:
;; Bypasses the VM stack frame completely for 1-op superinstructions!
(define-fn (bv-eval-truthy! [prog : (Ref BvExprProg)]
                            [st : (Mut BvEvalState)]
                            [stk : (Mut (Slice BvCell sn))] [sn : u64]
                            [r1-cells : (Ref (Vec BvCell))] [r1-slab : (Ref Bytes)]
                            [r1-rowid : i64] [r1-has-rowid : bool]
                            [r2-cells : (Ref (Vec BvCell))] [r2-slab : (Ref Bytes)]
                            [r2-rowid : i64] [r2-has-rowid : bool]) -> bool
  #:requires (>= sn 32)
  (let ([nops (with-view ([ops prog -> ops]) (vec-len ops))])
    (if (= nops 1)
        (let ([ins (with-view ([ops prog -> ops])
                     (vec-with-slice #:types (BvInstr BvInstr) ops
                       (lambda ([s : (Ref (Slice BvInstr n))] [n : u64])
                         (if (> n 0) (slice-ref s 0) (BvInstr 0 0 0 0 0)))))])
          (let ([op (field ins op)])
            (switch op
              [OP_COL1_CMP_LIT ; 0 stack, 0 scratch clear unless needed!
               (set-field! st err 0)
               (with-view ([lits prog -> lits] [lslab prog -> lit-slab])
                 (let ([ci (zext u64 (field ins c8))]
                       [li (zext u64 (field ins imm))])
                   (let ([a (vec-with-slice #:types (BvCell BvCell) r1-cells
                              (lambda ([c1 : (Ref (Slice BvCell nc1))] [nc1 : u64])
                                (if (< ci nc1) (slice-ref c1 ci) (bv-cell-null))))]
                         [b (vec-with-slice #:types (BvCell BvCell) lits
                              (lambda ([la : (Ref (Slice BvCell nl))] [nl : u64])
                                (if (< li nl) (slice-ref la li) (bv-cell-null))))])
                     (= (bv-exec-col1-cmp-lit! a b (field ins a8) (field ins b8) #t st r1-slab lslab r2-slab) 1))))]
              [OP_COL1_LIKE_LIT
               (set-field! st err 0)
               (with-view ([lits prog -> lits] [lslab prog -> lit-slab])
                 (let ([ci (zext u64 (field ins c8))]
                       [li (zext u64 (field ins imm))])
                   (let ([a (vec-with-slice #:types (BvCell BvCell) r1-cells
                              (lambda ([c1 : (Ref (Slice BvCell nc1))] [nc1 : u64])
                                (if (< ci nc1) (slice-ref c1 ci) (bv-cell-null))))]
                         [b (vec-with-slice #:types (BvCell BvCell) lits
                              (lambda ([la : (Ref (Slice BvCell nl))] [nl : u64])
                                (if (< li nl) (slice-ref la li) (bv-cell-null))))])
                     (= (bv-exec-col1-like-lit! a b (!= (field ins a8) 0) #t st r1-slab lslab) 1))))]
              [OP_COL1_MOD_EQ_LIT
               (set-field! st err 0)
               (with-view ([lits prog -> lits] [lslab prog -> lit-slab])
                 (let ([ci (zext u64 (field ins a8))]
                       [di (zext u64 (field ins b8))]
                       [ei (zext u64 (field ins c8))])
                   (let ([a  (vec-with-slice #:types (BvCell BvCell) r1-cells
                               (lambda ([c1 : (Ref (Slice BvCell nc1))] [nc1 : u64])
                                 (if (< ci nc1) (slice-ref c1 ci) (bv-cell-null))))]
                         [dc (vec-with-slice #:types (BvCell BvCell) lits
                               (lambda ([la : (Ref (Slice BvCell nl))] [nl : u64])
                                 (if (< di nl) (slice-ref la di) (bv-cell-int 1))))]
                         [ec (vec-with-slice #:types (BvCell BvCell) lits
                               (lambda ([la : (Ref (Slice BvCell nl))] [nl : u64])
                                 (if (< ei nl) (slice-ref la ei) (bv-cell-int 0))))])
                     (= (bv-exec-col1-mod-eq-lit! a dc ec st r1-slab lslab r2-slab) 1))))]
              [else
               (with-view #:mut ([sc st -> scratch]) (bytes-clear! sc))
               (let ([v (bv-eval-expr! prog st stk sn r1-cells r1-slab r1-rowid r1-has-rowid
                                       r2-cells r2-slab r2-rowid r2-has-rowid)])
                 (if (!= (field st err) 0)
                     #f
                     (with-view ([lslab prog -> lit-slab] [sc st -> scratch])
                       (bv-cell-truthy? v r1-slab lslab sc r2-slab))))])))
        (begin
          (with-view #:mut ([sc st -> scratch]) (bytes-clear! sc))
          (let ([v (bv-eval-expr! prog st stk sn r1-cells r1-slab r1-rowid r1-has-rowid
                                  r2-cells r2-slab r2-rowid r2-has-rowid)])
            (if (!= (field st err) 0)
                #f
                (with-view ([lslab prog -> lit-slab] [sc st -> scratch])
                  (bv-cell-truthy? v r1-slab lslab sc r2-slab))))))))
