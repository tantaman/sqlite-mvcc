#lang bedrock

;; 0-Unsafe, Z3-Verified ENUM Type Catalog & DDL Engine (`sqlite/sql-enums.rkt`).
;;
;; Owns `SqlEnum` and `SqlEnums` (matching `SqlDefinitions` in `sql-catalog.rkt`),
;; direct effect handlers for `sql-rich-types.rkt` (`RichEnumLookup`,
;; `RichEnumFindByName`, `RichEnumGetInfo`), `table-meta-bind-enums`, index-key
;; ENUM decoding, ENUM-vs-TEXT comparison, CREATE/ALTER/DROP TYPE staging, and
;; ENUM column/array cell rewriting.

(require bedrock/std/vec
         bedrock/std/bytes-sugar
         "bytes.rkt"
         "mvcc.rkt"
         "sql-text.rkt"
         "sql-cell.rkt"
         "sql-catalog.rkt"
         "sql-table.rkt"
         "sql-parser-ast.rkt"
         "sql-parser.rkt"
         "sql-alter-rewrite.rkt"
         (only-in "sql-rich-types.rkt"
                  RichEnumLookup RichEnumFindByName RichEnumGetInfo
                  SUBTYPE_NONE SUBTYPE_ENUM
                  rich-type-name-is-rich? rich-val-is-array? rich-array-read-count
                  rich-array-decode-one! rich-array-pack! rich-coerce-col-val!)
         "sql-repl-engine.rkt"
         "repl-format.rkt")

(provide SqlEnum
         SqlEnums
         sql-enums-new
         sql-enums-copy!
         sql-enums-count
         sql-enums-find
         sql-enums-find-by-id
         sql-enums-find-id
         sql-enums-copy-name-by-id!
         sql-enums-put!
         sql-enums-drop!
         sql-enum-parse-sql
         sql-enums-parse-and-put!
         sql-enums-rich-lookup
         sql-enums-rich-find-by-name
         sql-enums-rich-get-info
         sql-enums-cmp-enum-text
         sql-enums-decode-idx-key!
         sql-table-bind-enums!
         sql-enum-create-from-sql-tx!
         sql-enum-drop-stage-tx!
         sql-enum-alter-tx!
         sql-table-rewrite-enum-defaults!
         sql-enum-rewrite-cell!)

;; ============================================================================
;; Data Structures & Error Helpers
;; ============================================================================

;; Strings exposed to SQL (`name`, `lower-name`, `sql`, each label) include a
;; trailing NUL byte (matching `SqlDefinition`). `slot` is length-delimited
;; `"__mvcc_enum_<lower>"` without a trailing NUL (matching `DbRoot`).
(define-struct SqlEnum #:layout c
  [name       : Bytes]
  [lower-name : Bytes]
  [slot       : Bytes]
  [sql        : Bytes]
  [type-id    : u32]
  [labels     : (Vec Bytes)])

(define-struct SqlEnums #:layout c
  [entries : (Vec (Shared SqlEnum))])

(define-const EN_SQLITE_OK       : i32 0)
(define-const EN_SQLITE_ERROR    : i32 1)
(define-const EN_SQLITE_READONLY : i32 8)
(define-const EN_SQLITE_FULL     : i32 13)

(define-fn (en-cstr-len [b : (Ref Bytes)]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (< i n) (!= (slice-ref s i) 0))
          (recur (+! i 1))
          i))))

(define-fn (en-write-err! [err : (Mut (Slice u8 cap))] [cap : u64]
                          [msg : (Ref Bytes)]) -> Unit
  (when (> cap 0)
    (let-view ([(s n) (bytes-slice msg)])
      (let ([take (min n (- cap 1))])
        (slice-copy! err 0 s 0 take)
        (slice-set! err take 0)))))

(define-fn (en-bytes-append-cstr! [out : (Mut Bytes)] [b : (Ref Bytes)]) -> Unit
  (let ([clen (en-cstr-len b)])
    (when (> clen 0)
      (let-view ([(s n) (bytes-slice b)])
        (let ([take (min clen n)])
          (let-view ([sub (sub-slice s 0 take)])
            (bytes-append-slice! out sub take)))))))

(define-fn (en-make-enum-cell [tid : u32] [ord : u32]
                              [lbl : (Ref (Slice u8 n))] [n : u64]) -> SqlResultCell
  (let ([c (sql-result-copy 3 SUBTYPE_ENUM lbl n)])
    (set-field! c i (zext i64 (bitor (shl (zext u64 tid) 32) (zext u64 ord))))
    c))

;; ============================================================================
;; Enum Construction, SQL Formatting & Parsing
;; ============================================================================

(define-fn (enum-empty) -> SqlEnum
  (SqlEnum (bytes-empty) (bytes-empty) (bytes-empty) (bytes-empty) 0 (vec-new #:types (Bytes))))

(define-fn (enum-format-sql [name : (Ref Bytes)] [labels : (Ref (Vec Bytes))]) -> Bytes
  (let ([out (bytes-lit "CREATE TYPE ")])
    (en-bytes-append-cstr! out name)
    (let ([mid (bytes-lit " AS ENUM (")]) (bytes-append! out mid))
    (let-view ([(ls nl) (vec-slice labels)])
      (for-index ([i nl])
        (when (> i 0)
          (let ([sep (bytes-lit ", ")]) (bytes-append! out sep)))
        (let-view ([lb (slice-at ls i)])
          (let ([clen (en-cstr-len lb)])
            (let-view ([(s n) (bytes-slice lb)])
              (let ([take (min clen n)])
                (let-view ([sub (sub-slice s 0 take)])
                  (sql-enum-append-quoted! out sub take))))))))
    (bytes-push! out 41) ;; ')'
    (bytes-push! out 0)
    out))

(define-fn (enum-build [name-nul : Bytes] [labels-nul : (Vec Bytes)]) -> SqlEnum
  (let* ([lower (bytes-lower name-nul)]
         [slot  (bytes-lit "__mvcc_enum_")]
         [tid   (let ([llen (en-cstr-len lower)])
                  (let-view ([(s n) (bytes-slice lower)])
                    (let ([take (min llen n)])
                      (let-view ([sub (sub-slice s 0 take)])
                        (sql-enum-type-id-hash sub take)))))]
         [sql   (enum-format-sql name-nul labels-nul)])
    (en-bytes-append-cstr! slot lower)
    (SqlEnum name-nul lower slot sql tid labels-nul)))

(define-fn (sql-enum-find-label [em : (Ref SqlEnum)]
                                [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (with-view ([ls em -> labels])
    (let-view ([(xs count) (vec-slice ls)])
      (loop ([i : u64 0]) #:invariant (<= i count)
        (if (>= i count)
            -1
            (let ([hit (let-view ([lb (slice-at xs i)])
                         (let ([clen (en-cstr-len lb)])
                           (and (= clen n)
                                (let-view ([(bs bn) (bytes-slice lb)])
                                  (and (<= n bn)
                                       (let-view ([sub (sub-slice bs 0 n)])
                                         (slice-equal? sub 0 s 0 n)))))))])
              (if hit (trunc i32 i) (recur (+! i 1)))))))))

(define-fn (sql-enum-parse-sql [sql : (Ref (Slice u8 n))] [n : u64]) -> SqlEnum
  (when (= n 0) (return (enum-empty)))
  (let ([a (sql-ast-arena-new)])
    (var [eof : i32 0])
    (var [s0 : u64 0])
    (var [e0 : u64 0])
    (var [nxt : u64 0])
    (let ([root (sql-parse-stmt! sql n 0 a eof s0 e0 nxt)])
      (when (or (!= (field a err) 0) (< root 0)) (return (enum-empty)))
      (let ([st (ast-entry a stmts root (ast-stmt-empty))])
        (when (or (!= (field st kind) STMT_CREATE_TYPE)
                  (span-is-null? (field st table-name))
                  (<= (field st n-col-names) 0))
          (return (enum-empty)))
        (let ([name (schema-name a sql n (field st table-name))]
              [labels (schema-columns a sql n (field st col-names-off) (field st n-col-names))])
          (enum-build name labels))))))

;; ============================================================================
;; SqlEnums Collection API (matches SqlDefinitions)
;; ============================================================================

(define-fn (sql-enums-new) -> SqlEnums
  (SqlEnums (vec-new #:types ((Shared SqlEnum)))))

(define-fn (sql-enums-copy! [dst : (Mut SqlEnums)] [src : (Ref SqlEnums)]) -> Unit
  (with-view #:mut ([out dst -> entries])
    (with-view ([items src -> entries]) (schema-copy! out items))))

(define-fn (sql-enums-count [e : (Ref SqlEnums)]) -> i32
  (trunc i32 (with-view ([items e -> entries]) (vec-len items))))

(define-fn (sql-enums-find [e : (Ref SqlEnums)]
                           [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (with-view ([items e -> entries])
    (schema-find items (lambda (x) (with-view ([nm x -> name]) (schema-identifier=? nm s n))))))

(define-fn (sql-enums-find-by-id [e : (Ref SqlEnums)] [tid : u32]) -> i32
  (when (= tid 0) (return -1))
  (with-view ([items e -> entries])
    (schema-find items (lambda (x) (= (field x type-id) tid)))))

(define-fn (sql-enums-find-id [e : (Ref SqlEnums)]
                              [s : (Ref (Slice u8 n))] [n : u64]) -> u32
  (let ([idx (sql-enums-find e s n)])
    (if (< idx 0)
        0
        (with-view ([items e -> entries])
          (schema-visit items (zext u64 idx) (lambda (x) (field x type-id)) 0)))))

(define-fn (sql-enums-copy-name-by-id! [e : (Ref SqlEnums)] [tid : u32]
                                       [out : (Mut (Slice u8 cap))] [cap : u64]) -> bool
  (let ([buf (bytes-empty)])
    (when (= (sql-enums-rich-get-info e tid -1 buf) 0) (return #f))
    (en-write-err! out cap buf)
    #t))

(define-fn (sql-enums-put! [e : (Mut SqlEnums)] [x : SqlEnum]) -> Unit
  (let ([idx (with-view ([nm x -> name])
               (let ([clen (en-cstr-len nm)])
                 (if (= clen 0)
                     -1
                     (let-view ([(s n) (bytes-slice nm)])
                       (let ([take (min clen n)])
                         (let-view ([sub (sub-slice s 0 take)])
                           (sql-enums-find e sub take)))))))])
    (with-view #:mut ([items e -> entries]) (schema-put! items idx x))))

(define-fn (sql-enums-drop! [e : (Mut SqlEnums)]
                            [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (with-view #:mut ([items e -> entries])
    (schema-drop! items (lambda (x) (with-view ([nm x -> name]) (schema-identifier=? nm s n))))))

(define-fn (sql-enums-parse-and-put! [e : (Mut SqlEnums)]
                                     [sql : (Ref (Slice u8 n))] [n : u64]) -> bool
  (let ([em (sql-enum-parse-sql sql n)])
    (if (with-view ([nm em -> name]) (> (en-cstr-len nm) 0))
        (begin (sql-enums-put! e em) #t)
        #f)))

;; ============================================================================
;; Direct Rich-Type Effect Handlers (Eliminates 3 C Reverse-FFI Callbacks!)
;; ============================================================================

(define-fn (sql-enums-rich-lookup [e : (Ref SqlEnums)] [tid : u32]
                                  [lbl : (Ref (Slice u8 n))] [n : u64]) -> i32
  (let ([idx (sql-enums-find-by-id e tid)])
    (if (< idx 0)
        -1
        (with-view ([items e -> entries])
          (schema-visit items (zext u64 idx)
                        (lambda (em) (sql-enum-find-label em lbl n)) -1)))))

(define-fn (sql-enums-rich-find-by-name [e : (Ref SqlEnums)]
                                        [name : (Ref (Slice u8 n))] [n : u64]) -> u32
  (sql-enums-find-id e name n))

(define-fn (sql-enums-rich-get-info [e : (Ref SqlEnums)] [tid : u32]
                                    [idx : i32] [out : (Mut Bytes)]) -> i32
  (let ([ei (sql-enums-find-by-id e tid)])
    (if (< ei 0)
        0
        (with-view ([items e -> entries])
          (schema-visit items (zext u64 ei)
            (lambda (em)
              (if (< idx 0)
                  (begin (with-view ([nm em -> name]) (en-bytes-append-cstr! out nm)) 1)
                  (with-view ([ls em -> labels])
                    (let ([ui (zext u64 idx)])
                      (if (>= ui (vec-len ls))
                          0
                          (begin
                            (let-view ([(xs cnt) (vec-slice ls)])
                              (when (< ui cnt)
                                (let-view ([lb (slice-at xs ui)])
                                  (en-bytes-append-cstr! out lb))))
                            1))))))
            0)))))

;; ============================================================================
;; ENUM vs TEXT Comparison & Index-Key ENUM Decoding
;; ============================================================================

;; Declaration-order comparison when comparing an ENUM value against plain TEXT.
;; Returns -1/0/1 when compared in declaration order, or 2 if not applicable.
(define-fn (sql-enums-cmp-enum-text [e : (Ref SqlEnums)]
                                    [a : (Ref SqlResultCell)]
                                    [b : (Ref SqlResultCell)]) -> i32
  (when (or (!= (field a tag) 3) (!= (field b tag) 3)
            (= (field a subtype) (field b subtype)))
    (return 2))
  (when (and (= (field a subtype) SUBTYPE_ENUM) (= (field b subtype) SUBTYPE_NONE))
    (let* ([meta (zext u64 (field a i))]
           [tid  (trunc u32 (shr meta 32))]
           [aord (trunc u32 (bitand meta #xFFFFFFFF))]
           [bord (let-view ([(bs bn) (sql-cell-bytes b)])
                   (sql-enums-rich-lookup e tid bs bn))])
      (when (>= bord 0)
        (let ([bu (zext u32 bord)])
          (return (if (< aord bu) -1 (if (> aord bu) 1 0)))))))
  (when (and (= (field b subtype) SUBTYPE_ENUM) (= (field a subtype) SUBTYPE_NONE))
    (let* ([meta (zext u64 (field b i))]
           [tid  (trunc u32 (shr meta 32))]
           [bord (trunc u32 (bitand meta #xFFFFFFFF))]
           [aord (let-view ([(as an) (sql-cell-bytes a)])
                   (sql-enums-rich-lookup e tid as an))])
      (when (>= aord 0)
        (let ([au (zext u32 aord)])
          (return (if (< au bord) -1 (if (> au bord) 1 0)))))))
  2)

;; Decode a 9-byte `#x21` ENUM index key column at `kptr[pos..pos+9)`.
;; Returns 1 on success (writing `out-val`), 0 if truncated/unknown enum/ordinal.
(define-fn (sql-enums-decode-idx-key! [e : (Ref SqlEnums)]
                                      [kptr : (Ref (Slice u8 klen))] [klen : u64]
                                      [pos : u64] [desc : bool]
                                      [out-val : (Mut SqlResultCell)]) -> i32
  (when (or (> pos klen) (< (- klen pos) 9)) (return 0))
  (let* ([raw  (load-be u64 kptr (+ pos 1))]
         [meta (if desc (bitnot raw) raw)]
         [etid (trunc u32 (shr meta 32))]
         [eord (trunc u32 (bitand meta #xFFFFFFFF))]
         [ei   (sql-enums-find-by-id e etid)])
    (when (< ei 0) (return 0))
    (let ([lbl (bytes-empty)])
      (when (= (sql-enums-rich-get-info e etid (zext i32 eord) lbl) 0) (return 0))
      (let-view ([(ls ln) (bytes-slice lbl)])
        (mut-set! out-val (en-make-enum-cell etid eord ls ln)))
      1)))

;; ============================================================================
;; Table Schema Enum Binding (`table-meta-bind-enums`)
;; ============================================================================

(define-fn (en-format-unknown-type-err! [tname : (Ref Bytes)] [cname : (Ref Bytes)]
                                        [tyname : (Ref Bytes)]
                                        [err : (Mut (Slice u8 cap))] [cap : u64]) -> Unit
  (let ([m (bytes-lit "unknown datatype for ")])
    (en-bytes-append-cstr! m tname)
    (bytes-push! m 46) ;; '.'
    (en-bytes-append-cstr! m cname)
    (let ([mid (bytes-lit ": \"")]) (bytes-append! m mid))
    (en-bytes-append-cstr! m tyname)
    (bytes-push! m 34) ;; '"'
    (en-write-err! err cap m)))

(define-fn (bind-coerce-default! [enums : (Ref SqlEnums)] [has-enums : bool]
                                 [rt : u8] [elem-rt : u8] [etid : u32]
                                 [cname : (Ref Bytes)] [ename : (Ref Bytes)]
                                 [dval : (Ref SqlResultCell)]
                                 [out : (Mut SqlResultCell)]
                                 [err : (Mut (Slice u8 cap))] [cap : u64]) -> i32
  (let ([clen (en-cstr-len cname)]
        [elen (en-cstr-len ename)])
    (let-view ([(cs cn) (bytes-slice cname)] [(es en) (bytes-slice ename)])
      (let ([ctake (min clen cn)] [etake (min elen en)])
        (let-view ([csub (sub-slice cs 0 ctake)] [esub (sub-slice es 0 etake)])
          (handle
            (rich-coerce-col-val! rt elem-rt etid csub ctake esub etake dval out err cap)
            [(RichEnumLookup tid lbl ln)
             (if has-enums (sql-enums-rich-lookup enums tid lbl ln) -1)]
            [(RichEnumFindByName nm nl)
             (if has-enums (sql-enums-rich-find-by-name enums nm nl) 0)]
            [(RichEnumGetInfo tid idx ob)
             (if has-enums (sql-enums-rich-get-info enums tid idx ob) 0)]))))))

(define-fn (sql-table-bind-enums! [tm : (Mut SqlTable)] [enums : (Ref SqlEnums)]
                                  [has-enums : bool]
                                  [err : (Mut (Slice u8 cap))] [cap : u64]) -> i32
  (let ([is-strict (!= (field (field tm layout) is-strict) 0)]
        [ncols (with-view ([cs tm -> cols]) (vec-len cs))]
        [tbl-name (with-view ([nm tm -> name]) (bytes-clone nm))])
    (loop ([i : u64 0]) #:invariant (<= i ncols)
      (when (< i ncols)
        (var [rt : u8 0])
        (var [ert : u8 0])
        (var [st : u8 0])
        (var [aff : u8 0])
        (var [etid : u32 0])
        (var [has-def : bool #f])
        (var [dyn-def : bool #f])
        (var [def-tag : i32 5])
        (var [cname : Bytes (bytes-empty)])
        (var [tname : Bytes (bytes-empty)])
        (var [ename : Bytes (bytes-empty)])
        (with-view ([cs tm -> cols])
          (let-view ([(xs n) (vec-slice cs)])
            (when (< i n)
              (let-view ([c (slice-at xs i)])
                (set! rt (field c rich-type))
                (set! ert (field c elem-rich-type))
                (set! st (field c strict-type))
                (set! aff (field c affinity))
                (set! etid (field c enum-type-id))
                (set! has-def (field c has-default))
                (set! dyn-def (sql-field-dynamic-default? c))
                (set! def-tag (field (field c default-val) tag))
                (set! cname (with-view ([cn c -> name]) (bytes-clone cn)))
                (set! tname (with-view ([tn c -> type-name]) (bytes-clone tn)))
                (set! ename (with-view ([en c -> enum-type-name]) (bytes-clone en)))))))
        (let ([tlen (en-cstr-len tname)])
          ;; 1. Bare ENUM column: `col my_enum`
          (when (and (= rt RICH_NONE) (> tlen 0) has-enums)
            (let ([ei (let-view ([(ts tn) (bytes-slice tname)])
                        (let ([take (min tlen tn)])
                          (let-view ([sub (sub-slice ts 0 take)])
                            (sql-enums-find enums sub take))))])
              (when (>= ei 0)
                (let ([found-tid (with-view ([items enums -> entries])
                                   (schema-visit items (zext u64 ei)
                                                 (lambda (x) (field x type-id)) 0))]
                      [found-name (bytes-empty)])
                  (with-view ([items enums -> entries])
                    (ignore (schema-visit items (zext u64 ei)
                                          (lambda (x)
                                            (with-view ([xn x -> name]) (en-bytes-append-cstr! found-name xn))
                                            0)
                                          0)))
                  (let-view ([(fn fnn) (bytes-slice found-name)])
                    (sql-table-set-col-enum! tm i RICH_ENUM ert STRICT_ENUM AFF_TEXT found-tid fn fnn))
                  (set! rt RICH_ENUM)
                  (set! st STRICT_ENUM)
                  (set! aff AFF_TEXT)
                  (set! etid found-tid)
                  (set! ename found-name)
                  (bytes-push! ename 0)
                  (when (and has-def (not dyn-def) (!= def-tag 5))
                    (let ([dv (with-view ([cs tm -> cols])
                                (let-view ([(xs n) (vec-slice cs)])
                                  (if (< i n)
                                      (let-view ([c (slice-at xs i)])
                                        (with-view ([d c -> default-val]) (sql-cell-clone d)))
                                      (sql-null-cell))))])
                      (var [co : SqlResultCell (sql-null-cell)])
                      (let ([crc (bind-coerce-default! enums has-enums rt ert etid cname ename dv co err cap)])
                        (when (and (!= crc EN_SQLITE_OK) (!= crc 1)) (return crc))
                        (when (= crc EN_SQLITE_OK) (sql-table-set-col-default! tm i co)))))))))
          ;; 2. Custom array element type: `col my_enum[]`
          (when (and (= rt RICH_ARRAY) (= ert ELEM_CUSTOM) (> tlen 0))
            (var [found-enum : bool #f])
            (when (and has-enums (>= tlen 3))
              (let ([is-arr (let-view ([(ts tn) (bytes-slice tname)])
                              (and (<= tlen tn)
                                   (= (slice-ref ts (- tlen 2)) 91)  ;; '['
                                   (= (slice-ref ts (- tlen 1)) 93)))]) ;; ']'
                (when is-arr
                  (let ([ei (let-view ([(ts tn) (bytes-slice tname)])
                              (let ([blen (- tlen 2)])
                                (if (<= blen tn)
                                    (let-view ([bsub (sub-slice ts 0 blen)])
                                      (sql-enums-find enums bsub blen))
                                    -1)))])
                    (when (>= ei 0)
                      (let ([found-tid (with-view ([items enums -> entries])
                                         (schema-visit items (zext u64 ei)
                                                       (lambda (x) (field x type-id)) 0))]
                            [found-name (bytes-empty)])
                        (with-view ([items enums -> entries])
                          (ignore (schema-visit items (zext u64 ei)
                                                (lambda (x)
                                                  (with-view ([xn x -> name]) (en-bytes-append-cstr! found-name xn))
                                                  0)
                                                0)))
                        (let-view ([(fn fnn) (bytes-slice found-name)])
                          (sql-table-set-col-enum! tm i rt RICH_ENUM st aff found-tid fn fnn))
                        (set! ert RICH_ENUM)
                        (set! etid found-tid)
                        (set! ename found-name)
                        (bytes-push! ename 0)
                        (set! found-enum #t)))))))
            (when (not found-enum)
              (if is-strict
                  (begin
                    (en-format-unknown-type-err! tbl-name cname tname err cap)
                    (return EN_SQLITE_ERROR))
                  (let ([empty : (Array u8 1) (array-make 0)])
                    (let-view ([es (array-slice empty)] [z (sub-slice es 0 0)])
                      (sql-table-set-col-enum! tm i rt ELEM_ANY st aff 0 z 0))
                    (set! ert ELEM_ANY)))))
          ;; 3. Coerce constant ARRAY default
          (when (and (= rt RICH_ARRAY) has-def (not dyn-def) (!= def-tag 5))
            (let ([dv (with-view ([cs tm -> cols])
                        (let-view ([(xs n) (vec-slice cs)])
                          (if (< i n)
                              (let-view ([c (slice-at xs i)])
                                (with-view ([d c -> default-val]) (sql-cell-clone d)))
                              (sql-null-cell))))])
              (var [co : SqlResultCell (sql-null-cell)])
              (let ([crc (bind-coerce-default! enums has-enums rt ert etid cname ename dv co err cap)])
                (when (and (!= crc EN_SQLITE_OK) (!= crc 1)) (return crc))
                (when (= crc EN_SQLITE_OK) (sql-table-set-col-default! tm i co)))))
          ;; 4. STRICT table unknown custom type rejection
          (when (and is-strict (= st STRICT_CUSTOM))
            (en-format-unknown-type-err! tbl-name cname tname err cap)
            (return EN_SQLITE_ERROR)))
        (recur (+! i 1))))
    EN_SQLITE_OK))

;; ============================================================================
;; Enum DDL Staging (`CREATE TYPE`, `DROP TYPE`, `ALTER TYPE`) & Value Rewriting
;; ============================================================================

(define-fn (en-slice-ci-eq? [s : (Ref (Slice u8 n))] [n : u64] [lit : Bytes]) -> bool
  (let-view ([(ls ln) (bytes-slice lit)])
    (and (= n ln) (= (slice-cmp-nocase s ls n) 0))))

(define-fn (en-is-builtin-type? [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (or (rich-type-name-is-rich? s n)
      (en-slice-ci-eq? s n (bytes-lit "INT"))
      (en-slice-ci-eq? s n (bytes-lit "INTEGER"))
      (en-slice-ci-eq? s n (bytes-lit "REAL"))
      (en-slice-ci-eq? s n (bytes-lit "TEXT"))
      (en-slice-ci-eq? s n (bytes-lit "BLOB"))
      (en-slice-ci-eq? s n (bytes-lit "ANY"))))

(define-fn (sql-enum-create-from-sql-tx! [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                                         [cur-enums : (Ref SqlEnums)]
                                         [new-enums : (Mut SqlEnums)]
                                         [raw-sql : (Ref (Slice u8 slen))] [slen : u64]
                                         [repl-active : bool]
                                         [out-changed : (Mut bool)]
                                         [err : (Mut (Slice u8 cap))] [cap : u64]) -> i32
  (mut-set! out-changed #f)
  (let ([a (sql-ast-arena-new)])
    (var [eof : i32 0])
    (var [s0 : u64 0])
    (var [e0 : u64 0])
    (var [nxt : u64 0])
    (let ([root (sql-parse-stmt! raw-sql slen 0 a eof s0 e0 nxt)])
      (when (or (!= (field a err) 0) (< root 0))
        (let ([m (bytes-lit "invalid type name")]) (en-write-err! err cap m))
        (return EN_SQLITE_ERROR))
      (let ([st (ast-entry a stmts root (ast-stmt-empty))])
        (when (or (!= (field st kind) STMT_CREATE_TYPE) (span-is-null? (field st table-name)))
          (let ([m (bytes-lit "invalid type name")]) (en-write-err! err cap m))
          (return EN_SQLITE_ERROR))
        (let* ([if-not-exists (!= (bitand (field st flags) STMT_FLAG_IF_NOT_EXISTS) 0)]
               [name-nul (schema-name a raw-sql slen (field st table-name))]
               [nlen (en-cstr-len name-nul)])
          (when (= nlen 0)
            (let ([m (bytes-lit "invalid type name")]) (en-write-err! err cap m))
            (return EN_SQLITE_ERROR))
          (let ([builtin (let-view ([(ns nn) (bytes-slice name-nul)])
                           (let ([take (min nlen nn)])
                             (let-view ([sub (sub-slice ns 0 take)])
                               (en-is-builtin-type? sub take))))])
            (when builtin
              (let ([m (bytes-lit "cannot redefine built-in type ")])
                (en-bytes-append-cstr! m name-nul)
                (en-write-err! err cap m))
              (return EN_SQLITE_ERROR)))
          (let ([exists (let-view ([(ns nn) (bytes-slice name-nul)])
                          (let ([take (min nlen nn)])
                            (let-view ([sub (sub-slice ns 0 take)])
                              (>= (sql-enums-find cur-enums sub take) 0))))])
            (when exists
              (when if-not-exists (return EN_SQLITE_OK))
              (let ([m (bytes-lit "type ")])
                (en-bytes-append-cstr! m name-nul)
                (let ([tail (bytes-lit " already exists")]) (bytes-append! m tail))
                (en-write-err! err cap m))
              (return EN_SQLITE_ERROR)))
          (let ([n-lbls (field st n-col-names)])
            (when (<= n-lbls 0)
              (let ([m (bytes-lit "enum type ")])
                (en-bytes-append-cstr! m name-nul)
                (let ([tail (bytes-lit " must have at least one label")]) (bytes-append! m tail))
                (en-write-err! err cap m))
              (return EN_SQLITE_ERROR))
            (let ([labels (schema-columns a raw-sql slen (field st col-names-off) n-lbls)])
              ;; Reject duplicate labels
              (let-view ([(ls cnt) (vec-slice labels)])
                (for-index ([i cnt])
                  (loop ([j : u64 (+ i 1)]) #:invariant (<= j cnt)
                    (when (< j cnt)
                      (let ([dup (let-view ([li (slice-at ls i)] [lj (slice-at ls j)])
                                   (bytes-eq li lj))])
                        (when dup
                          (let ([m (bytes-lit "duplicate enum label \"")])
                            (let-view ([li (slice-at ls i)]) (en-bytes-append-cstr! m li))
                            (let ([mid (bytes-lit "\" in type ")]) (bytes-append! m mid))
                            (en-bytes-append-cstr! m name-nul)
                            (en-write-err! err cap m))
                          (return EN_SQLITE_ERROR)))
                      (recur (+! j 1))))))
              (let* ([em (enum-build name-nul labels)]
                     [sql-body (with-view ([sq em -> sql]) (schema-contents sq))]
                     [etid (with-view ([slot em -> slot])
                             (tx-stage-create-table! eng tx slot sql-body))])
                (when (< etid 0)
                  (let ([erc (if (field tx read-only) EN_SQLITE_READONLY EN_SQLITE_FULL)]
                        [m (bytes-lit "failed to create enum type ")])
                    (with-view ([nm em -> name]) (en-bytes-append-cstr! m nm))
                    (en-write-err! err cap m)
                    (return erc)))
                (when repl-active
                  (with-view ([nm em -> name])
                    (let ([nl (en-cstr-len nm)])
                      (let-view ([(ns nn) (bytes-slice nm)] [(ss sn) (bytes-slice sql-body)])
                        (let ([ntake (min nl nn)])
                          (let-view ([nsub (sub-slice ns 0 ntake)])
                            (sql-repl-stage-ddl-type! tx (REPL_DDL_CREATE_TYPE) nsub ntake ss sn)))))))
                (sql-enums-copy! new-enums cur-enums)
                (sql-enums-put! new-enums em)
                (mut-set! out-changed #t)
                EN_SQLITE_OK))))))))

(define-fn (sql-enum-drop-stage-tx! [tx : (Mut TxState)] [enums : (Ref SqlEnums)]
                                    [tid : u32]) -> i32
  (let ([ei (sql-enums-find-by-id enums tid)])
    (when (< ei 0) (return EN_SQLITE_ERROR))
    (let ([slot (bytes-empty)])
      (with-view ([items enums -> entries])
        (ignore (schema-visit items (zext u64 ei)
                              (lambda (x) (with-view ([sl x -> slot]) (bytes-append! slot sl)) 0)
                              0)))
      (if (tx-stage-drop-table! tx slot)
          EN_SQLITE_OK
          (if (field tx read-only) EN_SQLITE_READONLY EN_SQLITE_FULL)))))

(define-fn (sql-enum-alter-tx! [tx : (Mut TxState)]
                               [cur-enums : (Ref SqlEnums)]
                               [new-enums : (Mut SqlEnums)]
                               [tname : (Ref (Slice u8 tlen))] [tlen : u64]
                               [subkind : i32] [if-not-exists : bool]
                               [enum-before : bool] [enum-after : bool]
                               [old-lbl : (Ref (Slice u8 olen))] [olen : u64] [has-old : bool]
                               [new-lbl : (Ref (Slice u8 nlen))] [nlen : u64] [has-new : bool]
                               [out-changed : (Mut bool)]
                               [out-need-rewrite : (Mut bool)]
                               [out-tid : (Mut u32)]
                               [err : (Mut (Slice u8 cap))] [cap : u64]) -> i32
  (mut-set! out-changed #f)
  (mut-set! out-need-rewrite #f)
  (mut-set! out-tid 0)
  (let ([ei (sql-enums-find cur-enums tname tlen)])
    (when (< ei 0)
      (let ([m (bytes-lit "no such type: ")])
        (bytes-append-slice! m tname tlen)
        (en-write-err! err cap m))
      (return EN_SQLITE_ERROR))
    (var [existing-name : Bytes (bytes-empty)])
    (var [existing-slot : Bytes (bytes-empty)])
    (var [existing-tid : u32 0])
    (var [existing-labels : (Vec Bytes) (vec-new #:types (Bytes))])
    (with-view ([items cur-enums -> entries])
      (ignore (schema-visit items (zext u64 ei)
                (lambda (em)
                  (set! existing-tid (field em type-id))
                  (set! existing-name (with-view ([nm em -> name]) (bytes-clone nm)))
                  (set! existing-slot (with-view ([sl em -> slot]) (bytes-clone sl)))
                  (with-view ([ls em -> labels])
                    (let-view ([(xs cnt) (vec-slice ls)])
                      (for-index ([i cnt])
                        (let-view ([lb (slice-at xs i)])
                          (vec-push! existing-labels (bytes-clone lb))))))
                  0)
                0)))
    (mut-set! out-tid existing-tid)
    (let ([cur-n (vec-len existing-labels)]
          [new-labels (vec-with-cap #:types (Bytes) (+ (vec-len existing-labels) 1))])
      (var [need-rw : bool #f])
      (cond
        [(= subkind ALTER_TYPE_ADD_VALUE)
         (when (not has-old)
           (let ([m (bytes-lit "missing enum label")]) (en-write-err! err cap m))
           (return EN_SQLITE_ERROR))
         (let ([dup (sql-enums-rich-lookup cur-enums existing-tid old-lbl olen)])
           (when (>= dup 0)
             (when if-not-exists (return EN_SQLITE_OK))
             (let ([m (bytes-lit "enum label \"")])
               (bytes-append-slice! m old-lbl olen)
               (let ([mid (bytes-lit "\" already exists in type ")]) (bytes-append! m mid))
               (en-bytes-append-cstr! m existing-name)
               (en-write-err! err cap m))
             (return EN_SQLITE_ERROR)))
         (var [ins-pos : u64 cur-n])
         (when (or enum-before enum-after)
           (let ([tpos (if has-new (sql-enums-rich-lookup cur-enums existing-tid new-lbl nlen) -1)])
             (when (< tpos 0)
               (let ([m (bytes-lit "enum label \"")])
                 (when has-new (bytes-append-slice! m new-lbl nlen))
                 (let ([mid (bytes-lit "\" does not exist in type ")]) (bytes-append! m mid))
                 (en-bytes-append-cstr! m existing-name)
                 (en-write-err! err cap m))
               (return EN_SQLITE_ERROR))
             (set! ins-pos (if enum-before (zext u64 tpos) (+ (zext u64 tpos) 1)))))
         (set! need-rw (< ins-pos cur-n))
         (let ([added (bytes-from-slice old-lbl olen)])
           (bytes-push! added 0)
           (let-view ([(xs cnt) (vec-slice existing-labels)])
             (let ([split (min ins-pos cnt)])
               (for-index ([i split])
                 (let-view ([lb (slice-at xs i)]) (vec-push! new-labels (bytes-clone lb))))
               (vec-push! new-labels added)
               (loop ([i : u64 split]) #:invariant (<= i cnt)
                 (when (< i cnt)
                   (let-view ([lb (slice-at xs i)]) (vec-push! new-labels (bytes-clone lb)))
                   (recur (+! i 1)))))))]
        [(= subkind ALTER_TYPE_RENAME_VALUE)
         (when (or (not has-old) (not has-new))
           (let ([m (bytes-lit "missing enum label in RENAME VALUE")]) (en-write-err! err cap m))
           (return EN_SQLITE_ERROR))
         (let ([opos (sql-enums-rich-lookup cur-enums existing-tid old-lbl olen)])
           (when (< opos 0)
             (let ([m (bytes-lit "enum label \"")])
               (bytes-append-slice! m old-lbl olen)
               (let ([mid (bytes-lit "\" does not exist in type ")]) (bytes-append! m mid))
               (en-bytes-append-cstr! m existing-name)
               (en-write-err! err cap m))
             (return EN_SQLITE_ERROR))
           (let ([npos (sql-enums-rich-lookup cur-enums existing-tid new-lbl nlen)])
             (when (>= npos 0)
               (let ([m (bytes-lit "enum label \"")])
                 (bytes-append-slice! m new-lbl nlen)
                 (let ([mid (bytes-lit "\" already exists in type ")]) (bytes-append! m mid))
                 (en-bytes-append-cstr! m existing-name)
                 (en-write-err! err cap m))
               (return EN_SQLITE_ERROR)))
           (set! need-rw #t)
           (let ([rep (bytes-from-slice new-lbl nlen)]
                 [ou (zext u64 opos)])
             (bytes-push! rep 0)
             (let-view ([(xs cnt) (vec-slice existing-labels)])
               (for-index ([i cnt])
                 (if (= i ou)
                     (vec-push! new-labels (bytes-clone rep))
                     (let-view ([lb (slice-at xs i)]) (vec-push! new-labels (bytes-clone lb))))))))]
        [else
         (let ([m (bytes-lit "unsupported ALTER TYPE operation")]) (en-write-err! err cap m))
         (return EN_SQLITE_ERROR)])
      (let ([etid (tx-find-table tx existing-slot)])
        (when (< etid 0)
          (let ([m (bytes-lit "enum catalog slot missing for ")])
            (en-bytes-append-cstr! m existing-name)
            (en-write-err! err cap m))
          (return EN_SQLITE_ERROR))
        (let* ([new-em (enum-build existing-name new-labels)]
               [sql-body (with-view ([sq new-em -> sql]) (schema-contents sq))])
          (unless (tx-stage-update-schema! tx (zext u32 etid) sql-body)
            (let ([erc (if (field tx read-only) EN_SQLITE_READONLY EN_SQLITE_FULL)]
                  [m (bytes-lit "failed to stage ALTER TYPE")])
              (en-write-err! err cap m)
              (return erc)))
          (sql-enums-copy! new-enums cur-enums)
          (sql-enums-put! new-enums new-em)
          (mut-set! out-changed #t)
          (mut-set! out-need-rewrite need-rw)
          EN_SQLITE_OK)))))

(define-fn (rewrite-one-enum-cell! [new-enums : (Ref SqlEnums)] [tid : u32]
                                   [is-drop : bool]
                                   [ren-old : (Ref (Slice u8 ol))] [ol : u64]
                                   [ren-new : (Ref (Slice u8 nl))] [nl : u64]
                                   [has-ren : bool]
                                   [v : (Mut SqlResultCell)]) -> Unit
  (when (and (= (field v tag) 3) (= (field v subtype) SUBTYPE_ENUM))
    (if is-drop
        (begin
          (set-field! v subtype SUBTYPE_NONE)
          (set-field! v i 0))
        (let ([nord (let-view ([(sp sl) (sql-cell-bytes v)])
                      (let ([is-old (and has-ren (= sl ol) (slice-equal? sp 0 ren-old 0 ol))])
                        (if is-old
                            (sql-enums-rich-lookup new-enums tid ren-new nl)
                            (sql-enums-rich-lookup new-enums tid sp sl))))])
          (when (>= nord 0)
            (let ([lbl (bytes-empty)])
              (when (!= (sql-enums-rich-get-info new-enums tid nord lbl) 0)
                (let-view ([(ls ln) (bytes-slice lbl)])
                  (mut-set! v (en-make-enum-cell tid (zext u32 nord) ls ln))))))))))

(define-fn (sql-enum-rewrite-cell! [new-enums : (Ref SqlEnums)] [tid : u32]
                                   [is-drop : bool]
                                   [ren-old : (Ref (Slice u8 ol))] [ol : u64]
                                   [ren-new : (Ref (Slice u8 nl))] [nl : u64]
                                   [has-ren : bool]
                                   [v : (Mut SqlResultCell)]) -> Unit
  (rewrite-one-enum-cell! new-enums tid is-drop ren-old ol ren-new nl has-ren v)
  (when (rich-val-is-array? v)
    (let ([cnt-i (rich-array-read-count v)])
      (when (>= cnt-i 0)
        (let ([cnt (zext u64 cnt-i)]
              [els (vec-with-cap #:types (SqlResultCell) (zext u64 cnt-i))])
          (var [pos : u64 6])
          (var [ok : bool #t])
          (let-view ([(bs bn) (sql-cell-bytes v)])
            (loop ([i : u64 0]) #:invariant (<= i cnt)
              (when (and ok (< i cnt))
                (var [el : SqlResultCell (sql-null-cell)])
                (if (rich-array-decode-one! bs bn pos el)
                    (begin
                      (rewrite-one-enum-cell! new-enums tid is-drop ren-old ol ren-new nl has-ren el)
                      (vec-push! els el)
                      (recur (+! i 1)))
                    (set! ok #f)))))
          (when ok
            (var [packed : SqlResultCell (sql-null-cell)])
            (let-view ([(es en) (vec-slice els)])
              (rich-array-pack! (if is-drop ELEM_TEXT RICH_ENUM) es en packed))
            (mut-set! v packed)))))))

(define-fn (sql-table-rewrite-enum-defaults! [tm : (Mut SqlTable)] [new-enums : (Ref SqlEnums)]
                                             [tid : u32] [col-mask : u64]
                                             [ren-old : (Ref (Slice u8 ol))] [ol : u64]
                                             [ren-new : (Ref (Slice u8 nl))] [nl : u64]
                                             [has-ren : bool]) -> Unit
  (let ([ncols (with-view ([cs tm -> cols]) (vec-len cs))])
    (loop ([c : u64 0]) #:invariant (<= c ncols)
      (when (< c ncols)
        (when (and (< c 64) (!= (bitand col-mask (shl (zext u64 1) c)) 0))
          (var [need : bool #f])
          (var [dv : SqlResultCell (sql-null-cell)])
          (with-view ([cs tm -> cols])
            (let-view ([(xs n) (vec-slice cs)])
              (when (< c n)
                (let-view ([cm (slice-at xs c)])
                  (when (and (field cm has-default)
                             (not (sql-field-dynamic-default? cm))
                             (= (field (field cm default-val) tag) 3)
                             (= (field (field cm default-val) subtype) SUBTYPE_ENUM))
                    (set! need #t)
                    (set! dv (with-view ([d cm -> default-val]) (sql-cell-clone d))))))))
          (when need
            (rewrite-one-enum-cell! new-enums tid #f ren-old ol ren-new nl has-ren dv)
            (sql-table-set-col-default! tm c dv)))
        (recur (+! c 1))))))
