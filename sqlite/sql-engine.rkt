#lang racket/base

;; Pure-Racket SQLite MVCC Reference Model Engine (`sqlite/sql-engine.rkt`).
;;
;; Executes full SQL directly on top of the checked `#lang bedrock` / `#lang db/*`
;; Wave 1 reference model modules:
;;   - `sqlite/mvcc.rkt`      : Multi-table MVCC `DbEngine`, snapshots, SSI read/write sets
;;   - `sqlite/btree.rkt`     : Multi-level Copy-on-Write `(Shared BNode)` B+Trees
;;   - `sqlite/format.rkt`    : SQLite 3 binary record codec + CRC32
;;   - `sqlite/cow-pager.rkt` : LMDB-style 4 KiB CoW page store + dual-meta recovery + `.shm`
;;   - `sqlite/value.rkt`     : `SqlVal` dynamic values, affinities, comparisons, arithmetic
;;   - `sqlite/funcs.rkt`     : Deterministic & effectful SQL scalar and aggregate functions
;;   - `sqlite/rewrite.rkt`   : Constant folding & expression simplification rewrite rules

(require racket/bytes
         racket/flonum
         racket/format
         racket/list
         racket/match
         racket/math
         racket/path
         racket/port
         racket/string
         racket/vector
         bedrock/model/runtime
         "model-shims.rkt"
         (prefix-in br: "common/bytes.rkt")
         "format/value.rkt"
         "format/format.rkt"
         "storage/cow-pager.rkt"
         "storage/btree.rkt"
         "format/key-codec.rkt"
         "storage/kbtree.rkt"
         "storage/mvcc.rkt"
         "runtime/funcs.rkt"
         "runtime/os-runtime.rkt"
         "runtime/rewrite.rkt")

(provide (struct-out exn:fail:sql)
         sql-db?
         sql-conn?
         sql-conn-db
         sql-open
         sql-connect
         sql-close
         sql-exec
         sql-exec-formatted
         sql-db-stats
         sql-checkpoint
         sql-table-btree
         sql-index-kbtree)

;; ============================================================================
;; 1. Exceptions & Core Data Structures
;; ============================================================================

;; code: 'conflict | 'corrupt | 'constraint | 'disk-io | 'syntax | 'error
(struct exn:fail:sql exn:fail (code) #:transparent)

(define (raise-sql-error code fmt . args)
  (raise (exn:fail:sql (apply format fmt args)
                       (current-continuation-marks)
                       code)))

(struct col-def (name           ; string? (original case)
                 name-lc        ; string? (lowercased)
                 type-name      ; string? (original declared type)
                 affinity       ; exact-integer? (0..4)
                 not-null?      ; boolean?
                 primary-key?   ; boolean?
                 autoincrement? ; boolean?
                 unique?        ; boolean?
                 default-expr   ; expr AST or #f
                 check-expr     ; expr AST or #f
                 collate)       ; symbol? ('binary | 'nocase | 'rtrim)
  #:transparent)

(struct table-def (id              ; exact-nonnegative-integer? (Bedrock table-id)
                   name            ; string? (original case)
                   name-lc         ; string? (lowercased)
                   eng-name-lc     ; string? (lowercased TableSlot.name in DbEngine)
                   cols            ; (listof col-def?)
                   pk-col-indices  ; (listof exact-nonnegative-integer?)
                   rowid-alias-idx ; (or/c #f exact-nonnegative-integer?)
                   unique-groups   ; (listof (listof exact-nonnegative-integer?))
                   check-exprs     ; (listof expr?)
                   sql-text        ; string?
                   ddl-history)    ; (listof (list kind payload-datum))
  #:transparent)

(struct index-col-spec (col-name-lc ; string?
                        coll        ; symbol? ('binary | 'nocase | 'rtrim | #f before resolution)
                        desc?)      ; boolean?
  #:transparent)

(struct index-def (name       ; string?
                   name-lc    ; string?
                   table-name ; string?
                   table-lc   ; string?
                   col-names  ; (listof string?) (lowercased)
                   col-specs  ; (listof index-col-spec?)
                   col-idxs   ; (listof exact-nonnegative-integer?)
                   unique?    ; boolean?
                   sql-text)  ; string?
  #:transparent)

(struct tx-idx-state (read-only?   ; boolean?
                      snap-ver     ; exact-nonnegative-integer? (mutable via box for DDL sync)
                      snap-roots   ; (box immutable-hash: idx-lc -> (Shared KBNode))
                      work-roots   ; (box immutable-hash: idx-lc -> (Shared KBNode))
                      dirty-idxs   ; (box (listof (list op idx-lc key-bytes rowid))) ; rev-chron
                      read-ranges) ; (box (listof (list idx-lc lo-bytes hi-bytes)))
  #:transparent)

(struct sql-db (path              ; string?
                vdisk             ; (or/c #f any/c)
                reg-key           ; (or/c #f any/c)
                c-imports         ; hasheq?
                eng               ; br:mut of DbEngine
                checkpoints       ; (box exact-nonnegative-integer?)
                ckpt-written-base ; (box exact-nonnegative-integer?)
                catalog           ; mutable hash: name-lc -> table-def
                indexes           ; mutable hash: idx-lc -> index-def
                idx-roots         ; (box immutable-hash: idx-lc -> (Shared KBNode))
                idx-ver           ; (box exact-nonnegative-integer?)
                rowid-seqs        ; mutable hash: table-id -> (box exact-integer?)
                refcount          ; (box exact-nonnegative-integer?)
                crashed?          ; (box boolean?)
                closed?)          ; (box boolean?)
  #:transparent)

(struct savepoint-frame (name-lc
                         writes-snap       ; list of (list act tid is-del key val-bytes)
                         ddl-sp            ; exact-nonnegative-integer? (tx-ddl-savepoint)
                         catalog-snap      ; mutable hash copy
                         indexes-snap      ; mutable hash copy
                         idx-work-snap     ; immutable hash copy (tx work-roots)
                         idx-dirty-snap    ; list copy (tx dirty-idxs)
                         db-idx-roots-snap ; immutable hash copy (db idx-roots)
                         db-idx-ver-snap)  ; exact-nonnegative-integer?
  #:transparent)

(struct sql-conn (db            ; sql-db?
                  in-tx?        ; (box boolean?)
                  implicit-sp?  ; (box boolean?) ; #t if tx started implicitly by SAVEPOINT
                  tx            ; (box (or/c #f br:mut-of-TxState))
                  tx-idx        ; (box (or/c #f tx-idx-state?))
                  tx-pre-ddl    ; (box (or/c #f (list catalog indexes idx-roots idx-ver)))
                  savepoints    ; (box (listof savepoint-frame?))
                  closed?)      ; (box boolean?)
  #:transparent)

;; Active shared DB registry: (cons (or vdisk 'real-fs) normalized-path) -> sql-db
(define open-db-registry (make-hash))

(define (with-db-shims db thunk)
  (with-c-imports (sql-db-c-imports db) thunk))

;; ============================================================================
;; 2. Value Conversion, Bedrock Record Codec & SQLite Output Formatting
;; ============================================================================

(define I64_MIN -9223372036854775808)
(define I64_MAX  9223372036854775807)

(define (str->model-bytes s)
  (racket-bytes->sqlite-model-bytes (string->bytes/utf-8 s)))

(define (racket->sqlval v)
  (cond
    [(eq? v 'null) (SqlNull)]
    [(exact-integer? v) (SqlInt (br:wrap-int v 64 #t))]
    [(flonum? v) (if (nan? v) (SqlNull) (SqlReal v))]
    [(real? v)
     (define f (exact->inexact v))
     (if (nan? f) (SqlNull) (SqlReal f))]
    [(string? v) (SqlText (str->model-bytes v))]
    [(bytes? v) (SqlBlob (racket-bytes->sqlite-model-bytes v))]
    [(boolean? v) (SqlInt (if v 1 0))]
    [else (raise-sql-error 'error "unsupported SQL value: ~v" v)]))

(define (sqlval->racket sv)
  (define u (br:read-val sv))
  (case (br:union-tag u)
    [(SqlNull) 'null]
    [(SqlInt)  (vector-ref (br:union-values u) 0)]
    [(SqlReal)
     (define f (vector-ref (br:union-values u) 0))
     (if (nan? f) 'null f)]
    [(SqlText)
     (bytes->string/utf-8 (sqlite-model-bytes->racket-bytes (vector-ref (br:union-values u) 0)) #\uFFFD)]
    [(SqlBlob)
     (sqlite-model-bytes->racket-bytes (vector-ref (br:union-values u) 0))]
    [else (raise-sql-error 'error "unexpected SqlVal tag: ~v" (br:union-tag u))]))

;; Encode a list/vector of Racket values into SQLite 3 binary record format via Bedrock `sqlite/format.rkt`
(define (encode-row-record rvals)
  (define vec (for/vector ([v (if (vector? rvals) (in-vector rvals) (in-list rvals))])
                (racket->sqlval v)))
  (record-builder-encode (br:vector->slice vec) (vector-length vec)))

;; Decode a Bedrock `Bytes` SQLite 3 binary record via Bedrock `sqlite/format.rkt`
(define (decode-row-record rec-bytes ncols [col-defaults #f])
  (br:handle
   (lambda ()
     (define actual (record-col-count rec-bytes))
     (for/vector #:length ncols ([i (in-range ncols)])
       (if (< i actual)
           (sqlval->racket (record-decode-col rec-bytes i))
           (if (and col-defaults (< i (vector-length col-defaults)))
               (vector-ref col-defaults i)
               'null))))
   (list (cons Corrupt
               (lambda ()
                 (raise-sql-error 'corrupt "corrupt SQLite binary record"))))))

;; Exact SQLite `%!.15g` float formatter matching `/usr/bin/sqlite3 3.51.0`!
(define (format-sqlite-float x)
  (cond
    [(nan? x) ""]
    [(infinite? x) (if (> x 0.0) "Inf" "-Inf")]
    [(fl= x 0.0) "0.0"]
    [else
     (define neg? (< x 0.0))
     (define r (inexact->exact (abs x)))
     ;; Find integer exponent e such that 10^e <= r < 10^(e+1)
     (define e0 (inexact->exact (floor (/ (log (abs x)) (log 10.0)))))
     (define e
       (let loop ([ev e0])
         (cond
           [(< r (expt 10 ev)) (loop (- ev 1))]
           [(>= r (expt 10 (+ ev 1))) (loop (+ ev 1))]
           [else ev])))
     ;; Round r to 15 significant digits (exact rational round-half-to-even)
     (define scaled (* r (expt 10 (- 14 e))))
     (define d0 (inexact->exact (round scaled)))
     (define-values (d final-e)
       (if (>= d0 (expt 10 15))
           (values (quotient d0 10) (+ e 1))
           (values d0 e)))
     (define digits (number->string d)) ; exactly 15 characters
     ;; Strip trailing zeros (keeping at least 1 digit)
     (define trimmed
       (let loop ([i (string-length digits)])
         (if (and (> i 1) (char=? (string-ref digits (- i 1)) #\0))
             (loop (- i 1))
             (substring digits 0 i))))
     (define body
       (cond
         ;; Fixed notation when -4 <= final-e <= 14
         [(and (>= final-e -4) (<= final-e 14))
          (cond
            [(< final-e 0)
             ;; 0.000...<trimmed>
             (string-append "0." (make-string (- (- final-e) 1) #\0) trimmed)]
            [else
             (define int-digits (+ final-e 1))
             (define tlen (string-length trimmed))
             (cond
               [(>= int-digits tlen)
                (string-append trimmed (make-string (- int-digits tlen) #\0) ".0")]
               [else
                (string-append (substring trimmed 0 int-digits)
                               "."
                               (substring trimmed int-digits))])])]
         ;; Scientific notation with forced decimal point (`1.0e+15`, `1.0e-05`)
         [else
          (define mantissa
            (if (= (string-length trimmed) 1)
                (string-append trimmed ".0")
                (string-append (substring trimmed 0 1) "." (substring trimmed 1))))
          (define sign-str (if (< final-e 0) "-" "+"))
          (define abs-e (abs final-e))
          (define exp-str
            (if (< abs-e 10)
                (string-append "0" (number->string abs-e))
                (number->string abs-e)))
          (string-append mantissa "e" sign-str exp-str)]))
     (if neg? (string-append "-" body) body)]))

(define (format-sql-cell v)
  (cond
    [(eq? v 'null) ""]
    [(exact-integer? v) (number->string v)]
    [(flonum? v) (format-sqlite-float v)]
    [(string? v) v]
    [(bytes? v) (bytes->string/utf-8 v #\uFFFD)]
    [else (~a v)]))

(define (format-result-rows rows)
  (if (null? rows)
      ""
      (string-append
       (string-join
        (for/list ([row (in-list rows)])
          (string-join (map format-sql-cell row) "|"))
        "\n")
       "\n")))

;; SQLite column type -> affinity code (exact SQLite 3 Section 3.1 rules)
(define (type-name->affinity type-str)
  (define u (string-upcase (string-trim type-str)))
  (cond
    [(string=? u "") 0]                                                          ; BLOB (NONE)
    [(string-contains? u "INT") 3]                                               ; INTEGER
    [(or (string-contains? u "CHAR")
         (string-contains? u "CLOB")
         (string-contains? u "TEXT")) 1]                                         ; TEXT
    [(string-contains? u "BLOB") 0]                                              ; BLOB
    [(or (string-contains? u "REAL")
         (string-contains? u "FLOA")
         (string-contains? u "DOUB")) 4]                                         ; REAL
    [else 2]))                                                                   ; NUMERIC

;; Check strict well-formed integer / numeric strings (for SQLite affinity coercion)
(define (string-well-formed-int? s)
  (regexp-match? #px"^\\s*[+-]?[0-9]+\\s*$" s))

(define (string-well-formed-numeric? s)
  (regexp-match? #px"^\\s*[+-]?([0-9]+(\\.[0-9]*)?|\\.[0-9]+)([eE][+-]?[0-9]+)?\\s*$" s))

;; Apply SQLite column affinity using Bedrock `sql-val-apply-affinity` while preserving
;; SQLite's exact rule that non-numeric TEXT stays TEXT under INTEGER/NUMERIC/REAL affinity.
(define (apply-column-affinity rval aff)
  (cond
    [(eq? rval 'null) 'null]
    [(= aff 0) rval] ; BLOB / NONE
    [(= aff 1)       ; TEXT
     (if (or (string? rval) (bytes? rval))
         rval
         (if (flonum? rval)
             (format-sqlite-float rval)
             (sqlval->racket (sql-val-apply-affinity (racket->sqlval rval) 1))))]
    [(or (= aff 2) (= aff 3)) ; NUMERIC or INTEGER
     (cond
       [(exact-integer? rval) rval]
       [(flonum? rval)
        (sqlval->racket (sql-val-apply-affinity (racket->sqlval rval) 3))]
       [(string? rval)
        (cond
          [(string-well-formed-int? rval)
           (define n (string->number (string-trim rval)))
           (if (and (exact-integer? n) (>= n I64_MIN) (<= n I64_MAX))
               (sqlval->racket (sql-val-apply-affinity (racket->sqlval rval) 3))
               (sqlval->racket (sql-val-apply-affinity (racket->sqlval rval) 4)))]
          [(string-well-formed-numeric? rval)
           (define f (exact->inexact (string->number (string-trim rval))))
           (sqlval->racket (sql-val-apply-affinity (SqlReal f) 3))]
          [else rval])]
       [else rval])]
    [(= aff 4) ; REAL
     (cond
       [(flonum? rval) rval]
       [(exact-integer? rval)
        (sqlval->racket (sql-val-apply-affinity (racket->sqlval rval) 4))]
       [(string? rval)
        (if (string-well-formed-numeric? rval)
            (sqlval->racket (sql-val-apply-affinity (racket->sqlval rval) 4))
            rval)]
       [else rval])]
    [else rval]))

;; Bedrock-backed value comparison with collation
(define (rval-cmp a b [coll 'binary])
  (define sa (racket->sqlval a))
  (define sb (racket->sqlval b))
  (case coll
    [(nocase) (sql-val-cmp-nocase sa sb)]
    [(rtrim)  (sql-val-cmp-rtrim sa sb)]
    [else     (sql-val-cmp sa sb)]))

(define (rval-truthy? v)
  (sql-val-truthy? (racket->sqlval v)))

(define (rval-list-cmp xs ys)
  (let loop ([as xs] [bs ys])
    (cond
      [(and (null? as) (null? bs)) 0]
      [(null? as) -1]
      [(null? bs) 1]
      [else
       (define c (rval-cmp (car as) (car bs)))
       (if (= c 0) (loop (cdr as) (cdr bs)) c)])))

(define (rval-list=? xs ys)
  (= (rval-list-cmp xs ys) 0))

;; ============================================================================
;; 3. SQL Lexer
;; ============================================================================

;; Token: (tok kind val start-pos end-pos)
;; kind: 'id | 'quoted-id | 'int | 'float | 'string | 'blob | 'op | 'punct | 'eof
(struct tok (kind val start end) #:transparent)

(define (ident-start-char? c)
  (or (char-alphabetic? c) (char=? c #\_)))

(define (ident-cont-char? c)
  (or (char-alphabetic? c) (char-numeric? c) (char=? c #\_) (char=? c #\$)))

(define (hex-digit-char? c)
  (or (char-numeric? c)
      (and (char>=? c #\a) (char<=? c #\f))
      (and (char>=? c #\A) (char<=? c #\F))))

(define (hex-bytes-from-string s)
  (unless (even? (string-length s))
    (raise-sql-error 'syntax "odd-length hex blob literal: X'~a'" s))
  (define out (make-bytes (quotient (string-length s) 2)))
  (for ([i (in-range (bytes-length out))])
    (define pair (substring s (* i 2) (+ (* i 2) 2)))
    (define n (string->number pair 16))
    (unless n
      (raise-sql-error 'syntax "invalid hex blob literal: X'~a'" s))
    (bytes-set! out i n))
  out)

(define (tokenize-sql src)
  (define n (string-length src))
  (define tokens '())
  (define (emit! k v s e)
    (set! tokens (cons (tok k v s e) tokens)))
  (let loop ([i 0])
    (cond
      [(>= i n)
       (emit! 'eof #f n n)
       (list->vector (reverse tokens))]
      [else
       (define c (string-ref src i))
       (cond
         ;; Whitespace
         [(char-whitespace? c) (loop (+ i 1))]
         ;; Line comment `-- ...`
         [(and (char=? c #\-) (< (+ i 1) n) (char=? (string-ref src (+ i 1)) #\-))
          (let skip ([j (+ i 2)])
            (if (or (>= j n) (char=? (string-ref src j) #\newline))
                (loop (if (< j n) (+ j 1) j))
                (skip (+ j 1))))]
         ;; Block comment `/* ... */`
         [(and (char=? c #\/) (< (+ i 1) n) (char=? (string-ref src (+ i 1)) #\*))
          (let skip ([j (+ i 2)])
            (cond
              [(>= (+ j 1) n)
               (raise-sql-error 'syntax "unterminated block comment")]
              [(and (char=? (string-ref src j) #\*) (char=? (string-ref src (+ j 1)) #\/))
               (loop (+ j 2))]
              [else (skip (+ j 1))]))]
         ;; Hex blob literal X'...' or x'...'
         [(and (or (char=? c #\X) (char=? c #\x))
               (< (+ i 1) n)
               (char=? (string-ref src (+ i 1)) #\'))
          (let scan ([j (+ i 2)] [chars '()])
            (cond
              [(>= j n) (raise-sql-error 'syntax "unterminated blob literal")]
              [(char=? (string-ref src j) #\')
               (emit! 'blob (hex-bytes-from-string (list->string (reverse chars))) i (+ j 1))
               (loop (+ j 1))]
              [else (scan (+ j 1) (cons (string-ref src j) chars))]))]
         ;; String literal '...'
         [(char=? c #\')
          (let scan ([j (+ i 1)] [chars '()])
            (cond
              [(>= j n) (raise-sql-error 'syntax "unterminated string literal")]
              [(char=? (string-ref src j) #\')
               (if (and (< (+ j 1) n) (char=? (string-ref src (+ j 1)) #\'))
                   (scan (+ j 2) (cons #\' chars))
                   (begin
                     (emit! 'string (list->string (reverse chars)) i (+ j 1))
                     (loop (+ j 1))))]
              [else (scan (+ j 1) (cons (string-ref src j) chars))]))]
         ;; Double-quoted identifier "..."
         [(char=? c #\")
          (let scan ([j (+ i 1)] [chars '()])
            (cond
              [(>= j n) (raise-sql-error 'syntax "unterminated double-quoted identifier")]
              [(char=? (string-ref src j) #\")
               (if (and (< (+ j 1) n) (char=? (string-ref src (+ j 1)) #\"))
                   (scan (+ j 2) (cons #\" chars))
                   (begin
                     (emit! 'quoted-id (list->string (reverse chars)) i (+ j 1))
                     (loop (+ j 1))))]
              [else (scan (+ j 1) (cons (string-ref src j) chars))]))]
         ;; Backtick-quoted identifier `...`
         [(char=? c #\`)
          (let scan ([j (+ i 1)] [chars '()])
            (cond
              [(>= j n) (raise-sql-error 'syntax "unterminated backtick identifier")]
              [(char=? (string-ref src j) #\`)
               (if (and (< (+ j 1) n) (char=? (string-ref src (+ j 1)) #\`))
                   (scan (+ j 2) (cons #\` chars))
                   (begin
                     (emit! 'quoted-id (list->string (reverse chars)) i (+ j 1))
                     (loop (+ j 1))))]
              [else (scan (+ j 1) (cons (string-ref src j) chars))]))]
         ;; Bracket-quoted identifier [...]
         [(char=? c #\[)
          (let scan ([j (+ i 1)] [chars '()])
            (cond
              [(>= j n) (raise-sql-error 'syntax "unterminated bracket identifier")]
              [(char=? (string-ref src j) #\])
               (emit! 'quoted-id (list->string (reverse chars)) i (+ j 1))
               (loop (+ j 1))]
              [else (scan (+ j 1) (cons (string-ref src j) chars))]))]
         ;; Number literal (int, hex int, or float)
         [(or (char-numeric? c)
              (and (char=? c #\.) (< (+ i 1) n) (char-numeric? (string-ref src (+ i 1)))))
          (cond
            ;; Hex integer 0x...
            [(and (char=? c #\0) (< (+ i 2) n)
                  (or (char=? (string-ref src (+ i 1)) #\x)
                      (char=? (string-ref src (+ i 1)) #\X))
                  (hex-digit-char? (string-ref src (+ i 2))))
             (let scan ([j (+ i 2)])
               (if (and (< j n) (hex-digit-char? (string-ref src j)))
                   (scan (+ j 1))
                   (let ([num (string->number (substring src (+ i 2) j) 16)])
                     (emit! 'int (br:wrap-int num 64 #t) i j)
                     (loop j))))]
            [else
             (define is-float? #f)
             (define j i)
             (when (and (< j n) (char-numeric? (string-ref src j)))
               (let dloop ()
                 (when (and (< j n) (char-numeric? (string-ref src j)))
                   (set! j (+ j 1))
                   (dloop))))
             (when (and (< j n) (char=? (string-ref src j) #\.))
               (set! is-float? #t)
               (set! j (+ j 1))
               (let floop ()
                 (when (and (< j n) (char-numeric? (string-ref src j)))
                   (set! j (+ j 1))
                   (floop))))
             (when (and (< j n) (or (char=? (string-ref src j) #\e)
                                    (char=? (string-ref src j) #\E)))
               (set! is-float? #t)
               (set! j (+ j 1))
               (when (and (< j n) (or (char=? (string-ref src j) #\+)
                                      (char=? (string-ref src j) #\-)))
                 (set! j (+ j 1)))
               (let eloop ()
                 (when (and (< j n) (char-numeric? (string-ref src j)))
                   (set! j (+ j 1))
                   (eloop))))
             (define lexeme (substring src i j))
             (define parsed (string->number lexeme))
             (unless parsed
               (raise-sql-error 'syntax "invalid numeric literal: ~a" lexeme))
             (if is-float?
                 (emit! 'float (exact->inexact parsed) i j)
                 (if (and (exact-integer? parsed) (>= parsed I64_MIN) (<= parsed I64_MAX))
                     (emit! 'int parsed i j)
                     (emit! 'float (exact->inexact parsed) i j)))
             (loop j)])]
         ;; Identifier or keyword
         [(ident-start-char? c)
          (let scan ([j (+ i 1)])
            (if (and (< j n) (ident-cont-char? (string-ref src j)))
                (scan (+ j 1))
                (begin
                  (emit! 'id (substring src i j) i j)
                  (loop j))))]
         ;; Two-char operators
         [(and (< (+ i 1) n)
               (member (substring src i (+ i 2)) '("||" "!=" "<>" "<=" ">=" "==" "<<" ">>")))
          (emit! 'op (substring src i (+ i 2)) i (+ i 2))
          (loop (+ i 2))]
         ;; Single-char punctuation
         [(memv c '(#\( #\) #\, #\; #\.))
          (emit! 'punct (string c) i (+ i 1))
          (loop (+ i 1))]
         ;; Single-char operators
         [(memv c '(#\+ #\- #\* #\/ #\% #\= #\< #\> #\& #\| #\~))
          (emit! 'op (string c) i (+ i 1))
          (loop (+ i 1))]
         [else
          (raise-sql-error 'syntax "unexpected character '~a' at position ~a" c i)])])))

;; ============================================================================
;; 4. SQL AST Nodes
;; ============================================================================

;; Statements
(struct stmt-begin (mode) #:transparent)
(struct stmt-commit () #:transparent)
(struct stmt-rollback () #:transparent)
(struct stmt-savepoint (name) #:transparent)
(struct stmt-release (name) #:transparent)
(struct stmt-rollback-to (name) #:transparent)

(struct stmt-create-table (name if-not-exists? cols table-constraints as-select sql-text) #:transparent)
(struct stmt-drop-table (name if-exists?) #:transparent)
(struct stmt-create-index (name table-name col-specs unique? if-not-exists? sql-text) #:transparent)
(struct stmt-drop-index (name if-exists?) #:transparent)
(struct stmt-alter-add-col (table-name col-spec col-sql) #:transparent)
(struct stmt-alter-rename (table-name new-name) #:transparent)
(struct stmt-pragma (name-lc arg-or-#f) #:transparent)
(struct stmt-explain (query-plan? inner) #:transparent)

(struct stmt-insert (table-name col-names source conflict-action) #:transparent)
(struct stmt-update (table-name alias assignments where-expr conflict-action) #:transparent)
(struct stmt-delete (table-name alias where-expr) #:transparent)
(struct stmt-with-dml (ctes inner) #:transparent)

;; Query AST
(struct cte-def (name col-names query recursive?) #:transparent)
(struct query-stmt (ctes body order-by limit offset) #:transparent)
(struct compound-query (op left right) #:transparent) ; op: 'union | 'union-all | 'intersect | 'except
(struct select-core (distinct? result-cols from-item where-expr group-by having-expr) #:transparent)
(struct values-core (rows) #:transparent) ; list of list of expr

;; Result columns
(struct rcol-star (table-or-#f) #:transparent)
(struct rcol-expr (expr alias-or-#f raw-name) #:transparent)

;; FROM items
(struct from-table (name alias-or-#f) #:transparent)
(struct from-subquery (query alias-or-#f) #:transparent)
(struct from-join (kind left right on-expr using-cols natural?) #:transparent)
;; kind: 'inner | 'left | 'cross

;; ORDER BY item
(struct order-item (expr dir nulls-order) #:transparent) ; dir: 'asc|'desc, nulls-order: #f|'first|'last

;; Expressions
(struct expr-lit (val) #:transparent) ; 'null | int | float | string | bytes
(struct expr-col (table-or-#f col-name) #:transparent)
(struct expr-unary (op arg) #:transparent) ; op: '- | '+ | '~ | 'not
(struct expr-bin (op left right) #:transparent)
(struct expr-is (left right negated?) #:transparent)
(struct expr-between (val lo hi negated?) #:transparent)
(struct expr-in-list (val items negated?) #:transparent)
(struct expr-in-subquery (val query negated?) #:transparent)
(struct expr-like (val pat esc-or-#f negated? glob?) #:transparent)
(struct expr-case (base-or-#f when-pairs else-or-#f) #:transparent)
(struct expr-cast (arg type-name) #:transparent)
(struct expr-call (name-lc args distinct? star? filter-expr) #:transparent)
(struct expr-subquery (query) #:transparent)
(struct expr-exists (query negated?) #:transparent)
(struct expr-collate (arg coll) #:transparent)

;; ============================================================================
;; 5. Recursive-Descent + Pratt SQL Parser
;; ============================================================================

(struct parser (src toks pos) #:mutable)

(define (p-peek p [offset 0])
  (define idx (+ (parser-pos p) offset))
  (define tv (parser-toks p))
  (if (< idx (vector-length tv))
      (vector-ref tv idx)
      (vector-ref tv (- (vector-length tv) 1))))

(define (p-advance! p)
  (define t (p-peek p))
  (when (< (parser-pos p) (- (vector-length (parser-toks p)) 1))
    (set-parser-pos! p (+ (parser-pos p) 1)))
  t)

(define (p-eof? p)
  (eq? (tok-kind (p-peek p)) 'eof))

(define (tok-kw? t kw-up)
  (and (eq? (tok-kind t) 'id)
       (string=? (string-upcase (tok-val t)) kw-up)))

(define (p-kw? p kw-up [offset 0])
  (tok-kw? (p-peek p offset) kw-up))

(define (p-punct? p s [offset 0])
  (define t (p-peek p offset))
  (and (eq? (tok-kind t) 'punct) (string=? (tok-val t) s)))

(define (p-op? p s [offset 0])
  (define t (p-peek p offset))
  (and (eq? (tok-kind t) 'op) (string=? (tok-val t) s)))

(define (p-match-kw! p kw-up)
  (if (p-kw? p kw-up) (begin (p-advance! p) #t) #f))

(define (p-expect-kw! p kw-up)
  (if (p-kw? p kw-up)
      (p-advance! p)
      (raise-sql-error 'syntax "expected keyword ~a, got ~v" kw-up (tok-val (p-peek p)))))

(define (p-match-punct! p s)
  (if (p-punct? p s) (begin (p-advance! p) #t) #f))

(define (p-expect-punct! p s)
  (if (p-punct? p s)
      (p-advance! p)
      (raise-sql-error 'syntax "expected '~a', got ~v" s (tok-val (p-peek p)))))

(define (p-expect-op! p s)
  (if (p-op? p s)
      (p-advance! p)
      (raise-sql-error 'syntax "expected operator '~a', got ~v" s (tok-val (p-peek p)))))

(define (p-expect-ident! p)
  (define t (p-peek p))
  (cond
    [(memq (tok-kind t) '(id quoted-id))
     (p-advance! p)
     (tok-val t)]
    [else
     (raise-sql-error 'syntax "expected identifier, got ~v" (tok-val t))]))

;; Clause keywords that must NOT be implicitly consumed as bare table/column aliases
(define CLAUSE_STOP_KWS
  '("FROM" "WHERE" "GROUP" "HAVING" "ORDER" "LIMIT" "OFFSET"
    "JOIN" "INNER" "LEFT" "RIGHT" "FULL" "OUTER" "CROSS" "NATURAL"
    "ON" "USING" "UNION" "INTERSECT" "EXCEPT" "SET" "VALUES"
    "INTO" "SELECT" "WITH" "END" "THEN" "ELSE" "WHEN" "AND" "OR"
    "AS" "ASC" "DESC" "NULLS" "BETWEEN" "IN" "LIKE" "GLOB" "IS" "NOT"))

(define (p-parse-optional-alias p)
  (cond
    [(p-match-kw! p "AS")
     (define t (p-peek p))
     (if (memq (tok-kind t) '(id quoted-id string))
         (begin (p-advance! p) (tok-val t))
         (raise-sql-error 'syntax "expected alias after AS, got ~v" (tok-val t)))]
    [(eq? (tok-kind (p-peek p)) 'quoted-id)
     (tok-val (p-advance! p))]
    [(and (eq? (tok-kind (p-peek p)) 'id)
          (not (member (string-upcase (tok-val (p-peek p))) CLAUSE_STOP_KWS)))
     (tok-val (p-advance! p))]
    [else #f]))

(define (parse-sql-script src)
  (define toks (tokenize-sql src))
  (define p (parser src toks 0))
  (define stmts '())
  (let loop ()
    (let skip-semi ()
      (when (p-match-punct! p ";") (skip-semi)))
    (unless (p-eof? p)
      (set! stmts (cons (parse-stmt p) stmts))
      (unless (p-eof? p)
        (unless (p-match-punct! p ";")
          (raise-sql-error 'syntax "expected ';' or end of input near ~v" (tok-val (p-peek p)))))
      (loop)))
  (reverse stmts))

(define (parse-stmt p)
  (cond
    [(p-kw? p "BEGIN")    (parse-begin p)]
    [(p-kw? p "COMMIT")   (p-advance! p) (p-match-kw! p "TRANSACTION") (stmt-commit)]
    [(p-kw? p "END")      (p-advance! p) (p-match-kw! p "TRANSACTION") (stmt-commit)]
    [(p-kw? p "ROLLBACK") (parse-rollback p)]
    [(p-kw? p "SAVEPOINT") (p-advance! p) (stmt-savepoint (p-expect-ident! p))]
    [(p-kw? p "RELEASE")
     (p-advance! p)
     (p-match-kw! p "SAVEPOINT")
     (stmt-release (p-expect-ident! p))]
    [(p-kw? p "CREATE")   (parse-create p)]
    [(p-kw? p "DROP")     (parse-drop p)]
    [(p-kw? p "ALTER")    (parse-alter p)]
    [(or (p-kw? p "INSERT") (p-kw? p "REPLACE")) (parse-insert p)]
    [(p-kw? p "UPDATE")   (parse-update p)]
    [(p-kw? p "DELETE")   (parse-delete p)]
    [(p-kw? p "WITH")
     (define ctes (parse-cte-list p))
     (cond
       [(or (p-kw? p "INSERT") (p-kw? p "REPLACE")) (stmt-with-dml ctes (parse-insert p))]
       [(p-kw? p "UPDATE") (stmt-with-dml ctes (parse-update p))]
       [(p-kw? p "DELETE") (stmt-with-dml ctes (parse-delete p))]
       [else (parse-query-after-ctes p ctes)])]
    [(p-kw? p "PRAGMA")   (parse-pragma p)]
    [(p-kw? p "EXPLAIN")  (parse-explain p)]
    [(or (p-kw? p "SELECT") (p-kw? p "VALUES"))
     (parse-query p)]
    [else
     (raise-sql-error 'syntax "unexpected token starting statement: ~v" (tok-val (p-peek p)))]))

(define (parse-pragma p)
  (p-expect-kw! p "PRAGMA")
  (define pname (string-downcase (p-expect-ident! p)))
  ;; Support optional schema prefix e.g. main.wal_checkpoint
  (define final-name
    (if (p-match-punct! p ".")
        (string-downcase (p-expect-ident! p))
        pname))
  (define arg
    (cond
      [(p-match-punct! p "(")
       (define a
         (if (p-punct? p ")")
             #f
             (let ([t (p-advance! p)])
               (tok-val t))))
       (p-expect-punct! p ")")
       a]
      [(p-op? p "=")
       (p-advance! p)
       (tok-val (p-advance! p))]
      [else #f]))
  (stmt-pragma final-name arg))

(define (parse-explain p)
  (p-expect-kw! p "EXPLAIN")
  (define qp?
    (if (p-match-kw! p "QUERY")
        (begin (p-expect-kw! p "PLAN") #t)
        #f))
  (define inner (parse-stmt p))
  (stmt-explain qp? inner))

(define (parse-begin p)
  (p-expect-kw! p "BEGIN")
  (define mode
    (cond
      [(p-match-kw! p "CONCURRENT") 'concurrent]
      [(p-match-kw! p "DEFERRED")   'deferred]
      [(p-match-kw! p "IMMEDIATE")  'immediate]
      [(p-match-kw! p "EXCLUSIVE")  'exclusive]
      [(p-match-kw! p "READONLY")   'read-only]
      [(and (p-kw? p "READ") (p-kw? p "ONLY" 1))
       (p-advance! p) (p-advance! p) 'read-only]
      [else 'deferred]))
  (p-match-kw! p "TRANSACTION")
  (stmt-begin mode))

(define (parse-rollback p)
  (p-expect-kw! p "ROLLBACK")
  (p-match-kw! p "TRANSACTION")
  (if (p-match-kw! p "TO")
      (begin
        (p-match-kw! p "SAVEPOINT")
        (stmt-rollback-to (p-expect-ident! p)))
      (stmt-rollback)))

;; --- DDL Parsing ---

(define (parse-create p)
  (define start-pos (tok-start (p-peek p)))
  (p-expect-kw! p "CREATE")
  (define unique? (p-match-kw! p "UNIQUE"))
  (when (not unique?)
    (or (p-match-kw! p "TEMP") (p-match-kw! p "TEMPORARY")))
  (cond
    [(p-match-kw! p "TABLE")
     (define if-ne?
       (if (p-match-kw! p "IF")
           (begin (p-expect-kw! p "NOT") (p-expect-kw! p "EXISTS") #t)
           #f))
     (define tname (p-expect-ident! p))
     (cond
       [(p-match-kw! p "AS")
        (define q (parse-query p))
        (define end-pos (tok-start (p-peek p)))
        (stmt-create-table tname if-ne? '() '() q (string-trim (substring (parser-src p) start-pos end-pos)))]
       [else
        (p-expect-punct! p "(")
        (define cols '())
        (define tcons '())
        (let loop ()
          (if (or (p-kw? p "CONSTRAINT")
                  (p-kw? p "PRIMARY")
                  (p-kw? p "UNIQUE")
                  (p-kw? p "CHECK")
                  (p-kw? p "FOREIGN"))
              (set! tcons (cons (parse-table-constraint p) tcons))
              (set! cols (cons (parse-col-def p) cols)))
          (when (p-match-punct! p ",")
            (unless (p-punct? p ")")
              (loop))))
        (p-expect-punct! p ")")
        ;; Optional WITHOUT ROWID / STRICT
        (when (p-match-kw! p "WITHOUT") (p-expect-kw! p "ROWID"))
        (p-match-kw! p "STRICT")
        (define end-pos (tok-start (p-peek p)))
        (define raw-sql (string-trim (substring (parser-src p) start-pos end-pos)))
        (stmt-create-table tname if-ne? (reverse cols) (reverse tcons) #f raw-sql)])]
    [(p-match-kw! p "INDEX")
     (define if-ne?
       (if (p-match-kw! p "IF")
           (begin (p-expect-kw! p "NOT") (p-expect-kw! p "EXISTS") #t)
           #f))
     (define iname (p-expect-ident! p))
     (p-expect-kw! p "ON")
     (define tname (p-expect-ident! p))
     (p-expect-punct! p "(")
     (define ispecs '())
     (let loop ()
       (define cn (p-expect-ident! p))
       (define coll
         (if (p-match-kw! p "COLLATE")
             (let ([c (string-downcase (p-expect-ident! p))])
               (cond [(string=? c "nocase") 'nocase]
                     [(string=? c "rtrim")  'rtrim]
                     [else 'binary]))
             #f))
       (define desc?
         (cond
           [(p-match-kw! p "DESC") #t]
           [(p-match-kw! p "ASC")  #f]
           [else #f]))
       (set! ispecs (cons (index-col-spec (string-downcase cn) coll desc?) ispecs))
       (when (p-match-punct! p ",") (loop)))
     (p-expect-punct! p ")")
     (define end-pos (tok-start (p-peek p)))
     (define raw-sql (string-trim (substring (parser-src p) start-pos end-pos)))
     (stmt-create-index iname tname (reverse ispecs) unique? if-ne? raw-sql)]
    [else
     (raise-sql-error 'syntax "expected TABLE or INDEX after CREATE, got ~v" (tok-val (p-peek p)))]))

(define COL_CONSTR_KWS
  '("CONSTRAINT" "PRIMARY" "NOT" "NULL" "UNIQUE" "CHECK" "DEFAULT" "COLLATE" "REFERENCES" "GENERATED" "AS"))

(define (parse-type-name p)
  (define parts '())
  (let loop ()
    (define t (p-peek p))
    (when (and (eq? (tok-kind t) 'id)
               (not (member (string-upcase (tok-val t)) COL_CONSTR_KWS)))
      (set! parts (cons (tok-val (p-advance! p)) parts))
      (loop)))
  ;; Optional type length like VARCHAR(255) or DECIMAL(10, 2)
  (when (p-match-punct! p "(")
    (let skip ([depth 1])
      (when (> depth 0)
        (cond
          [(p-eof? p) (raise-sql-error 'syntax "unterminated type parameter list")]
          [(p-match-punct! p "(") (skip (+ depth 1))]
          [(p-match-punct! p ")") (skip (- depth 1))]
          [else (p-advance! p) (skip depth)]))))
  (string-join (reverse parts) " "))

(define (skip-conflict-clause! p)
  (when (p-match-kw! p "ON")
    (p-expect-kw! p "CONFLICT")
    (p-advance! p)))

(define (parse-col-def p)
  (define cname (p-expect-ident! p))
  (define tname (parse-type-name p))
  (define aff (type-name->affinity tname))
  (define not-null? #f)
  (define pk? #f)
  (define autoinc? #f)
  (define uniq? #f)
  (define def-expr #f)
  (define chk-expr #f)
  (define coll 'binary)
  (let loop ()
    (when (p-match-kw! p "CONSTRAINT")
      (p-expect-ident! p))
    (cond
      [(p-match-kw! p "PRIMARY")
       (p-expect-kw! p "KEY")
       (or (p-match-kw! p "ASC") (p-match-kw! p "DESC"))
       (skip-conflict-clause! p)
       (when (p-match-kw! p "AUTOINCREMENT") (set! autoinc? #t))
       (set! pk? #t)
       (loop)]
      [(p-match-kw! p "NOT")
       (p-expect-kw! p "NULL")
       (skip-conflict-clause! p)
       (set! not-null? #t)
       (loop)]
      [(p-match-kw! p "NULL")
       (loop)]
      [(p-match-kw! p "UNIQUE")
       (skip-conflict-clause! p)
       (set! uniq? #t)
       (loop)]
      [(p-match-kw! p "DEFAULT")
       (set! def-expr
             (cond
               [(p-match-punct! p "(")
                (define e (parse-expr p))
                (p-expect-punct! p ")")
                e]
               [(p-op? p "-")
                (p-advance! p)
                (expr-unary '- (parse-primary p))]
               [(p-op? p "+")
                (p-advance! p)
                (parse-primary p)]
               [else (parse-primary p)]))
       (loop)]
      [(p-match-kw! p "CHECK")
       (p-expect-punct! p "(")
       (set! chk-expr (parse-expr p))
       (p-expect-punct! p ")")
       (loop)]
      [(p-match-kw! p "COLLATE")
       (define cn (string-downcase (p-expect-ident! p)))
       (set! coll (cond [(string=? cn "nocase") 'nocase]
                        [(string=? cn "rtrim") 'rtrim]
                        [else 'binary]))
       (loop)]
      [(p-match-kw! p "REFERENCES")
       (p-expect-ident! p)
       (when (p-match-punct! p "(")
         (let rloop ()
           (p-expect-ident! p)
           (when (p-match-punct! p ",") (rloop)))
         (p-expect-punct! p ")"))
       ;; Skip optional ON DELETE / ON UPDATE / MATCH / DEFERRABLE
       (let fkloop ()
         (cond
           [(p-match-kw! p "ON")
            (p-advance! p)
            (cond
              [(p-match-kw! p "SET") (p-advance! p)]
              [(p-match-kw! p "NO") (p-advance! p)]
              [else (p-advance! p)])
            (fkloop)]
           [else (void)]))
       (loop)]
      [else (void)]))
  (col-def cname (string-downcase cname) tname aff not-null? pk? autoinc? uniq? def-expr chk-expr coll))

(define (parse-table-constraint p)
  (when (p-match-kw! p "CONSTRAINT")
    (p-expect-ident! p))
  (cond
    [(p-match-kw! p "PRIMARY")
     (p-expect-kw! p "KEY")
     (p-expect-punct! p "(")
     (define cols (parse-ident-list p))
     (p-expect-punct! p ")")
     (skip-conflict-clause! p)
     (list 'primary-key cols)]
    [(p-match-kw! p "UNIQUE")
     (p-expect-punct! p "(")
     (define cols (parse-ident-list p))
     (p-expect-punct! p ")")
     (skip-conflict-clause! p)
     (list 'unique cols)]
    [(p-match-kw! p "CHECK")
     (p-expect-punct! p "(")
     (define e (parse-expr p))
     (p-expect-punct! p ")")
     (list 'check e)]
    [(p-match-kw! p "FOREIGN")
     (p-expect-kw! p "KEY")
     (p-expect-punct! p "(")
     (define _cols (parse-ident-list p))
     (p-expect-punct! p ")")
     (p-expect-kw! p "REFERENCES")
     (p-expect-ident! p)
     (when (p-match-punct! p "(")
       (parse-ident-list p)
       (p-expect-punct! p ")"))
     (let fkloop ()
       (when (p-match-kw! p "ON")
         (p-advance! p)
         (if (or (p-match-kw! p "SET") (p-match-kw! p "NO"))
             (p-advance! p)
             (p-advance! p))
         (fkloop)))
     (list 'foreign-key)]
    [else
     (raise-sql-error 'syntax "unexpected table constraint near ~v" (tok-val (p-peek p)))]))

(define (parse-ident-list p)
  (define cols '())
  (let loop ()
    (define cn (p-expect-ident! p))
    (when (p-match-kw! p "COLLATE") (p-expect-ident! p))
    (or (p-match-kw! p "ASC") (p-match-kw! p "DESC"))
    (set! cols (cons cn cols))
    (when (p-match-punct! p ",") (loop)))
  (reverse cols))

(define (parse-drop p)
  (p-expect-kw! p "DROP")
  (cond
    [(p-match-kw! p "TABLE")
     (define if-ex?
       (if (p-match-kw! p "IF") (begin (p-expect-kw! p "EXISTS") #t) #f))
     (stmt-drop-table (p-expect-ident! p) if-ex?)]
    [(p-match-kw! p "INDEX")
     (define if-ex?
       (if (p-match-kw! p "IF") (begin (p-expect-kw! p "EXISTS") #t) #f))
     (stmt-drop-index (p-expect-ident! p) if-ex?)]
    [else
     (raise-sql-error 'syntax "expected TABLE or INDEX after DROP")]))

(define (parse-alter p)
  (p-expect-kw! p "ALTER")
  (p-expect-kw! p "TABLE")
  (define tname (p-expect-ident! p))
  (cond
    [(p-match-kw! p "ADD")
     (p-match-kw! p "COLUMN")
     (define cstart (tok-start (p-peek p)))
     (define cdef (parse-col-def p))
     (define cend (tok-start (p-peek p)))
     (stmt-alter-add-col tname cdef (string-trim (substring (parser-src p) cstart cend)))]
    [(p-match-kw! p "RENAME")
     (p-expect-kw! p "TO")
     (stmt-alter-rename tname (p-expect-ident! p))]
    [else
     (raise-sql-error 'syntax "unsupported ALTER TABLE operation near ~v" (tok-val (p-peek p)))]))

;; --- DML Parsing ---

(define (parse-or-conflict p)
  (if (p-match-kw! p "OR")
      (cond
        [(p-match-kw! p "REPLACE")  'replace]
        [(p-match-kw! p "IGNORE")   'ignore]
        [(p-match-kw! p "ABORT")    'abort]
        [(p-match-kw! p "FAIL")     'fail]
        [(p-match-kw! p "ROLLBACK") 'rollback]
        [else (raise-sql-error 'syntax "expected conflict action after OR")])
      'abort))

(define (parse-insert p)
  (define action
    (if (p-match-kw! p "REPLACE")
        'replace
        (begin
          (p-expect-kw! p "INSERT")
          (parse-or-conflict p))))
  (p-expect-kw! p "INTO")
  (define tname (p-expect-ident! p))
  (define col-names
    (if (p-match-punct! p "(")
        (let ([cs (parse-ident-list p)])
          (p-expect-punct! p ")")
          cs)
        #f))
  (define source
    (cond
      [(p-match-kw! p "DEFAULT")
       (p-expect-kw! p "VALUES")
       'default-values]
      [(p-kw? p "VALUES")
       (parse-values-core p)]
      [(or (p-kw? p "SELECT") (p-kw? p "WITH"))
       (parse-query p)]
      [else
       (raise-sql-error 'syntax "expected VALUES, SELECT, or DEFAULT VALUES in INSERT")]))
  (stmt-insert tname col-names source action))

(define (parse-update p)
  (p-expect-kw! p "UPDATE")
  (define action (parse-or-conflict p))
  (define tname (p-expect-ident! p))
  (define alias (p-parse-optional-alias p))
  (p-expect-kw! p "SET")
  (define assigns '())
  (let loop ()
    (define col (p-expect-ident! p))
    (p-expect-op! p "=")
    (define val (parse-expr p))
    (set! assigns (cons (cons col val) assigns))
    (when (p-match-punct! p ",") (loop)))
  (define where-e
    (if (p-match-kw! p "WHERE") (parse-expr p) #f))
  (stmt-update tname alias (reverse assigns) where-e action))

(define (parse-delete p)
  (p-expect-kw! p "DELETE")
  (p-expect-kw! p "FROM")
  (define tname (p-expect-ident! p))
  (define alias (p-parse-optional-alias p))
  (define where-e
    (if (p-match-kw! p "WHERE") (parse-expr p) #f))
  (stmt-delete tname alias where-e))

;; --- Query / SELECT Parsing ---

(define (parse-cte-list p)
  (p-expect-kw! p "WITH")
  (define rec? (p-match-kw! p "RECURSIVE"))
  (define lst '())
  (let loop ()
    (define cname (p-expect-ident! p))
    (define ccols
      (if (p-match-punct! p "(")
          (let ([cs (parse-ident-list p)])
            (p-expect-punct! p ")")
            cs)
          #f))
    (p-expect-kw! p "AS")
    ;; Optional NOT MATERIALIZED / MATERIALIZED
    (when (p-match-kw! p "NOT") (p-expect-kw! p "MATERIALIZED"))
    (p-match-kw! p "MATERIALIZED")
    (p-expect-punct! p "(")
    (define q (parse-query p))
    (p-expect-punct! p ")")
    (set! lst (cons (cte-def cname ccols q rec?) lst))
    (when (p-match-punct! p ",") (loop)))
  (reverse lst))

(define (parse-query p)
  (define ctes (if (p-kw? p "WITH") (parse-cte-list p) '()))
  (parse-query-after-ctes p ctes))

(define (parse-query-after-ctes p ctes)
  (define body (parse-compound-core p))
  (define order-by
    (if (p-match-kw! p "ORDER")
        (let ()
          (p-expect-kw! p "BY")
          (define items '())
          (let loop ()
            (define e (parse-expr p))
            (define dir
              (cond
                [(p-match-kw! p "ASC")  'asc]
                [(p-match-kw! p "DESC") 'desc]
                [else 'asc]))
            (define nulls-ord
              (if (p-match-kw! p "NULLS")
                  (cond
                    [(p-match-kw! p "FIRST") 'first]
                    [(p-match-kw! p "LAST")  'last]
                    [else (raise-sql-error 'syntax "expected FIRST or LAST after NULLS")])
                  #f))
            (set! items (cons (order-item e dir nulls-ord) items))
            (when (p-match-punct! p ",") (loop)))
          (reverse items))
        '()))
  (define-values (limit-e offset-e)
    (if (p-match-kw! p "LIMIT")
        (let ([e1 (parse-expr p)])
          (cond
            [(p-match-kw! p "OFFSET") (values e1 (parse-expr p))]
            [(p-match-punct! p ",")   (values (parse-expr p) e1)] ; LIMIT offset, count
            [else                     (values e1 #f)]))
        (values #f #f)))
  (query-stmt ctes body order-by limit-e offset-e))

(define (parse-compound-core p)
  (let loop ([left (parse-select-or-values p)])
    (cond
      [(p-match-kw! p "UNION")
       (define op (if (p-match-kw! p "ALL") 'union-all 'union))
       (loop (compound-query op left (parse-select-or-values p)))]
      [(p-match-kw! p "INTERSECT")
       (loop (compound-query 'intersect left (parse-select-or-values p)))]
      [(p-match-kw! p "EXCEPT")
       (loop (compound-query 'except left (parse-select-or-values p)))]
      [else left])))

(define (parse-select-or-values p)
  (cond
    [(p-kw? p "VALUES") (parse-values-core p)]
    [(p-kw? p "SELECT") (parse-select-core p)]
    [else (raise-sql-error 'syntax "expected SELECT or VALUES, got ~v" (tok-val (p-peek p)))]))

(define (parse-values-core p)
  (p-expect-kw! p "VALUES")
  (define rows '())
  (let loop ()
    (p-expect-punct! p "(")
    (define row '())
    (unless (p-punct? p ")")
      (let eloop ()
        (set! row (cons (parse-expr p) row))
        (when (p-match-punct! p ",") (eloop))))
    (p-expect-punct! p ")")
    (set! rows (cons (reverse row) rows))
    (when (p-match-punct! p ",") (loop)))
  (values-core (reverse rows)))

(define (parse-select-core p)
  (p-expect-kw! p "SELECT")
  (define distinct?
    (cond
      [(p-match-kw! p "DISTINCT") #t]
      [(p-match-kw! p "ALL")      #f]
      [else                       #f]))
  ;; Result columns
  (define rcols '())
  (let loop ()
    (cond
      [(p-op? p "*")
       (p-advance! p)
       (set! rcols (cons (rcol-star #f) rcols))]
      [(and (memq (tok-kind (p-peek p 0)) '(id quoted-id))
            (p-punct? p "." 1)
            (p-op? p "*" 2))
       (define tn (p-expect-ident! p))
       (p-advance! p) ; '.'
       (p-advance! p) ; '*'
       (set! rcols (cons (rcol-star tn) rcols))]
      [else
       (define estart (tok-start (p-peek p)))
       (define e (parse-expr p))
       (define eend (tok-start (p-peek p)))
       (define raw (string-trim (substring (parser-src p) estart eend)))
       (define alias (p-parse-optional-alias p))
       (set! rcols (cons (rcol-expr e alias raw) rcols))])
    (when (p-match-punct! p ",") (loop)))
  (define from-item
    (if (p-match-kw! p "FROM")
        (parse-from-clause p)
        #f))
  (define where-e
    (if (p-match-kw! p "WHERE") (parse-expr p) #f))
  (define-values (group-by having-e)
    (if (p-match-kw! p "GROUP")
        (let ()
          (p-expect-kw! p "BY")
          (define gexprs '())
          (let gloop ()
            (set! gexprs (cons (parse-expr p) gexprs))
            (when (p-match-punct! p ",") (gloop)))
          (define hav (if (p-match-kw! p "HAVING") (parse-expr p) #f))
          (values (reverse gexprs) hav))
        (let ([hav (if (p-match-kw! p "HAVING") (parse-expr p) #f)])
          (values '() hav))))
  (select-core distinct? (reverse rcols) from-item where-e group-by having-e))

(define (parse-from-clause p)
  (let loop ([left (parse-from-factor p)])
    (cond
      ;; Comma join -> CROSS JOIN
      [(p-match-punct! p ",")
       (loop (from-join 'cross left (parse-from-factor p) #f #f #f))]
      ;; Explicit joins
      [(or (p-kw? p "JOIN") (p-kw? p "INNER") (p-kw? p "LEFT")
           (p-kw? p "CROSS") (p-kw? p "NATURAL"))
       (define natural? (p-match-kw! p "NATURAL"))
       (define kind
         (cond
           [(p-match-kw! p "LEFT")  (p-match-kw! p "OUTER") (p-expect-kw! p "JOIN") 'left]
           [(p-match-kw! p "INNER") (p-expect-kw! p "JOIN") 'inner]
           [(p-match-kw! p "CROSS") (p-expect-kw! p "JOIN") 'cross]
           [else                    (p-expect-kw! p "JOIN") 'inner]))
       (define rhs (parse-from-factor p))
       (define-values (on-e using-cols)
         (cond
           [(p-match-kw! p "ON")
            (values (parse-expr p) #f)]
           [(p-match-kw! p "USING")
            (p-expect-punct! p "(")
            (define cs (parse-ident-list p))
            (p-expect-punct! p ")")
            (values #f cs)]
           [else (values #f #f)]))
       (loop (from-join kind left rhs on-e using-cols natural?))]
      [else left])))

(define (parse-from-factor p)
  (cond
    [(p-match-punct! p "(")
     (cond
       [(or (p-kw? p "SELECT") (p-kw? p "WITH") (p-kw? p "VALUES"))
        (define q (parse-query p))
        (p-expect-punct! p ")")
        (define alias (p-parse-optional-alias p))
        (from-subquery q alias)]
       [else
        (define sub (parse-from-clause p))
        (p-expect-punct! p ")")
        sub])]
    [else
     (define tname (p-expect-ident! p))
     (define alias (p-parse-optional-alias p))
     (from-table tname alias)]))

;; --- Expression Parser (Exact SQLite Operator Precedence) ---

(define (parse-expr p) (parse-or p))

(define (parse-or p)
  (let loop ([left (parse-and p)])
    (if (p-match-kw! p "OR")
        (loop (expr-bin 'or left (parse-and p)))
        left)))

(define (parse-and p)
  (let loop ([left (parse-not p)])
    (if (p-match-kw! p "AND")
        (loop (expr-bin 'and left (parse-not p)))
        left)))

(define (parse-not p)
  (if (p-match-kw! p "NOT")
      (if (p-match-kw! p "EXISTS")
          (let ()
            (p-expect-punct! p "(")
            (define q (parse-query p))
            (p-expect-punct! p ")")
            (expr-exists q #t))
          (expr-unary 'not (parse-not p)))
      (parse-eq p)))

(define (parse-eq p)
  (let loop ([left (parse-rel p)])
    (cond
      [(or (p-op? p "=") (p-op? p "=="))
       (p-advance! p)
       (loop (expr-bin '= left (parse-rel p)))]
      [(or (p-op? p "!=") (p-op? p "<>"))
       (p-advance! p)
       (loop (expr-bin '!= left (parse-rel p)))]
      [(p-match-kw! p "ISNULL")
       (loop (expr-is left (expr-lit 'null) #f))]
      [(p-match-kw! p "NOTNULL")
       (loop (expr-is left (expr-lit 'null) #t))]
      [(p-match-kw! p "IS")
       (define neg? (p-match-kw! p "NOT"))
       (define rhs (if (p-match-kw! p "NULL") (expr-lit 'null) (parse-rel p)))
       (loop (expr-is left rhs neg?))]
      [(p-match-kw! p "IN")
       (loop (parse-in-rhs p left #f))]
      [(p-match-kw! p "BETWEEN")
       (define lo (parse-rel p))
       (p-expect-kw! p "AND")
       (define hi (parse-rel p))
       (loop (expr-between left lo hi #f))]
      [(p-match-kw! p "LIKE")
       (define pat (parse-rel p))
       (define esc (if (p-match-kw! p "ESCAPE") (parse-rel p) #f))
       (loop (expr-like left pat esc #f #f))]
      [(p-match-kw! p "GLOB")
       (define pat (parse-rel p))
       (loop (expr-like left pat #f #f #t))]
      [(and (p-kw? p "NOT")
            (or (p-kw? p "IN" 1)
                (p-kw? p "BETWEEN" 1)
                (p-kw? p "LIKE" 1)
                (p-kw? p "GLOB" 1)
                (p-kw? p "NULL" 1)))
       (p-advance! p) ; consume NOT
       (cond
         [(p-match-kw! p "NULL")
          (loop (expr-is left (expr-lit 'null) #t))]
         [(p-match-kw! p "IN")
          (loop (parse-in-rhs p left #t))]
         [(p-match-kw! p "BETWEEN")
          (define lo (parse-rel p))
          (p-expect-kw! p "AND")
          (define hi (parse-rel p))
          (loop (expr-between left lo hi #t))]
         [(p-match-kw! p "LIKE")
          (define pat (parse-rel p))
          (define esc (if (p-match-kw! p "ESCAPE") (parse-rel p) #f))
          (loop (expr-like left pat esc #t #f))]
         [(p-match-kw! p "GLOB")
          (define pat (parse-rel p))
          (loop (expr-like left pat #f #t #t))])]
      [else left])))

(define (parse-in-rhs p left neg?)
  (p-expect-punct! p "(")
  (cond
    [(p-match-punct! p ")")
     (expr-in-list left '() neg?)]
    [(or (p-kw? p "SELECT") (p-kw? p "WITH") (p-kw? p "VALUES"))
     (define q (parse-query p))
     (p-expect-punct! p ")")
     (expr-in-subquery left q neg?)]
    [else
     (define items '())
     (let iloop ()
       (set! items (cons (parse-expr p) items))
       (when (p-match-punct! p ",") (iloop)))
     (p-expect-punct! p ")")
     (expr-in-list left (reverse items) neg?)]))

(define (parse-rel p)
  (let loop ([left (parse-bit p)])
    (cond
      [(p-op? p "<")  (p-advance! p) (loop (expr-bin '<  left (parse-bit p)))]
      [(p-op? p "<=") (p-advance! p) (loop (expr-bin '<= left (parse-bit p)))]
      [(p-op? p ">")  (p-advance! p) (loop (expr-bin '>  left (parse-bit p)))]
      [(p-op? p ">=") (p-advance! p) (loop (expr-bin '>= left (parse-bit p)))]
      [else left])))

(define (parse-bit p)
  (let loop ([left (parse-add p)])
    (cond
      [(p-op? p "|")  (p-advance! p) (loop (expr-bin 'bitor  left (parse-add p)))]
      [(p-op? p "&")  (p-advance! p) (loop (expr-bin 'bitand left (parse-add p)))]
      [(p-op? p "<<") (p-advance! p) (loop (expr-bin 'shl    left (parse-add p)))]
      [(p-op? p ">>") (p-advance! p) (loop (expr-bin 'shr    left (parse-add p)))]
      [else left])))

(define (parse-add p)
  (let loop ([left (parse-mul p)])
    (cond
      [(p-op? p "+") (p-advance! p) (loop (expr-bin '+ left (parse-mul p)))]
      [(p-op? p "-") (p-advance! p) (loop (expr-bin '- left (parse-mul p)))]
      [else left])))

(define (parse-mul p)
  (let loop ([left (parse-concat p)])
    (cond
      [(p-op? p "*") (p-advance! p) (loop (expr-bin '* left (parse-concat p)))]
      [(p-op? p "/") (p-advance! p) (loop (expr-bin '/ left (parse-concat p)))]
      [(p-op? p "%") (p-advance! p) (loop (expr-bin '% left (parse-concat p)))]
      [else left])))

(define (parse-concat p)
  (let loop ([left (parse-collate p)])
    (if (p-op? p "||")
        (begin (p-advance! p) (loop (expr-bin 'concat left (parse-collate p))))
        left)))

(define (parse-collate p)
  (let loop ([e (parse-unary p)])
    (if (p-match-kw! p "COLLATE")
        (let ([cn (string-downcase (p-expect-ident! p))])
          (loop (expr-collate e (cond [(string=? cn "nocase") 'nocase]
                                      [(string=? cn "rtrim") 'rtrim]
                                      [else 'binary]))))
        e)))

(define (parse-unary p)
  (cond
    [(p-op? p "-") (p-advance! p) (expr-unary '- (parse-unary p))]
    [(p-op? p "+") (p-advance! p) (expr-unary '+ (parse-unary p))]
    [(p-op? p "~") (p-advance! p) (expr-unary '~ (parse-unary p))]
    [else (parse-primary p)]))

(define (parse-primary p)
  (define t (p-peek p))
  (cond
    [(memq (tok-kind t) '(int float string blob))
     (p-advance! p)
     (expr-lit (tok-val t))]
    [(p-match-kw! p "NULL")  (expr-lit 'null)]
    [(p-match-kw! p "TRUE")  (expr-lit 1)]
    [(p-match-kw! p "FALSE") (expr-lit 0)]
    [(p-match-kw! p "CASE")
     (define base (if (p-kw? p "WHEN") #f (parse-expr p)))
     (define pairs '())
     (let wloop ()
       (when (p-match-kw! p "WHEN")
         (define cond-e (parse-expr p))
         (p-expect-kw! p "THEN")
         (define then-e (parse-expr p))
         (set! pairs (cons (cons cond-e then-e) pairs))
         (wloop)))
     (define else-e (if (p-match-kw! p "ELSE") (parse-expr p) #f))
     (p-expect-kw! p "END")
     (expr-case base (reverse pairs) else-e)]
    [(p-match-kw! p "CAST")
     (p-expect-punct! p "(")
     (define e (parse-expr p))
     (p-expect-kw! p "AS")
     (define tn (parse-type-name p))
     (p-expect-punct! p ")")
     (expr-cast e tn)]
    [(p-match-kw! p "EXISTS")
     (p-expect-punct! p "(")
     (define q (parse-query p))
     (p-expect-punct! p ")")
     (expr-exists q #f)]
    [(p-match-punct! p "(")
     (cond
       [(or (p-kw? p "SELECT") (p-kw? p "WITH") (p-kw? p "VALUES"))
        (define q (parse-query p))
        (p-expect-punct! p ")")
        (expr-subquery q)]
       [else
        (define e (parse-expr p))
        (p-expect-punct! p ")")
        e])]
    [(memq (tok-kind t) '(id quoted-id))
     (define nm (tok-val (p-advance! p)))
     (cond
       ;; Function call
       [(and (eq? (tok-kind t) 'id) (p-match-punct! p "("))
        (define fn-lc (string-downcase nm))
        (cond
          [(p-match-punct! p ")")
           (define filt (parse-optional-filter p))
           (expr-call fn-lc '() #f #f filt)]
          [(and (p-op? p "*") (p-punct? p ")" 1))
           (p-advance! p) ; '*'
           (p-advance! p) ; ')'
           (define filt (parse-optional-filter p))
           (expr-call fn-lc '() #f #t filt)]
          [else
           (define dist? (p-match-kw! p "DISTINCT"))
           (define args '())
           (let aloop ()
             (set! args (cons (parse-expr p) args))
             (when (p-match-punct! p ",") (aloop)))
           (p-expect-punct! p ")")
           (define filt (parse-optional-filter p))
           (expr-call fn-lc (reverse args) dist? #f filt)])]
       ;; Qualified column ref `table.col`
       [(p-match-punct! p ".")
        (define col (p-expect-ident! p))
        (expr-col nm col)]
       ;; Bare column ref
       [else
        (expr-col #f nm)])]
    [else
     (raise-sql-error 'syntax "unexpected token in expression: ~v" (tok-val t))]))

(define (parse-optional-filter p)
  (if (p-match-kw! p "FILTER")
      (let ()
        (p-expect-punct! p "(")
        (p-expect-kw! p "WHERE")
        (define e (parse-expr p))
        (p-expect-punct! p ")")
        e)
      #f))

;; ============================================================================
;; 6. Constant Simplification via Bedrock `sqlite/rewrite.rkt`
;; ============================================================================

;; Attempts to fold constant integer/NULL expressions via Bedrock's verified
;; `simplify-expr-fixpoint` rewrite rules (`sqlite/rewrite.rkt`).
(define (expr->plan-atom e)
  (match e
    [(expr-lit 'null) (EANull)]
    [(expr-lit (? exact-integer? n)) (EAInt (br:wrap-int n 64 #t))]
    [_ #f]))

(define (try-rewrite-const-expr e)
  (define pe
    (match e
      [(expr-bin '+ a b)
       (define aa (expr->plan-atom a))
       (define bb (expr->plan-atom b))
       (and aa bb (PEAdd aa bb))]
      [(expr-bin '- a b)
       (define aa (expr->plan-atom a))
       (define bb (expr->plan-atom b))
       (and aa bb (PESub aa bb))]
      [(expr-bin '* a b)
       (define aa (expr->plan-atom a))
       (define bb (expr->plan-atom b))
       (and aa bb (PEMul aa bb))]
      [(expr-bin '= a b)
       (define aa (expr->plan-atom a))
       (define bb (expr->plan-atom b))
       (and aa bb (PEEq aa bb))]
      [(expr-bin '< a b)
       (define aa (expr->plan-atom a))
       (define bb (expr->plan-atom b))
       (and aa bb (PELt aa bb))]
      [_ #f]))
  (if pe
      (let ([res (simplify-expr-fixpoint pe)])
        (if (eq? (br:union-tag res) 'PEAtom)
            (expr-lit (sqlval->racket (atom-literal->sql-val (vector-ref (br:union-values res) 0))))
            e))
      e))

;; ============================================================================
;; 7. Database Open / Connect / Close & CoW Catalog Reconstruction (`sqlite/cow-pager.rkt`)
;; ============================================================================

(define (normalize-db-path p)
  (if (string=? p ":memory:")
      ":memory:"
      (path->string (simplify-path (path->complete-path p)))))

(define (make-table-def-from-ast tid st)
  (define cols (stmt-create-table-cols st))
  (define tcons (stmt-create-table-table-constraints st))
  (define col-index-map
    (for/hash ([c (in-list cols)] [i (in-naturals)])
      (values (col-def-name-lc c) i)))
  (define (resolve-col-idx nm)
    (or (hash-ref col-index-map (string-downcase nm) #f)
        (raise-sql-error 'error "table ~a has no column named ~a" (stmt-create-table-name st) nm)))
  ;; Collect PK columns from column-level and table-level constraints
  (define col-pk-idxs
    (for/list ([c (in-list cols)] [i (in-naturals)] #:when (col-def-primary-key? c)) i))
  (define tbl-pk-idxs
    (for/fold ([acc '()]) ([tc (in-list tcons)])
      (if (eq? (car tc) 'primary-key)
          (map resolve-col-idx (cadr tc))
          acc)))
  (define pk-idxs (if (not (null? col-pk-idxs)) col-pk-idxs tbl-pk-idxs))
  ;; SQLite rule: single-column `INTEGER PRIMARY KEY` is the rowid alias!
  (define rowid-alias-idx
    (and (= (length pk-idxs) 1)
         (let* ([idx (car pk-idxs)]
                [c (list-ref cols idx)])
           (and (string=? (string-upcase (string-trim (col-def-type-name c))) "INTEGER")
                idx))))
  ;; Collect UNIQUE groups (column-level + table-level)
  (define col-uniques
    (for/list ([c (in-list cols)] [i (in-naturals)] #:when (col-def-unique? c))
      (list i)))
  (define tbl-uniques
    (for/list ([tc (in-list tcons)] #:when (eq? (car tc) 'unique))
      (map resolve-col-idx (cadr tc))))
  ;; Collect CHECK expressions
  (define tbl-checks
    (for/list ([tc (in-list tcons)] #:when (eq? (car tc) 'check))
      (cadr tc)))
  (define tlc (string-downcase (stmt-create-table-name st)))
  (table-def tid
             (stmt-create-table-name st)
             tlc
             tlc
             cols
             pk-idxs
             rowid-alias-idx
             (append col-uniques tbl-uniques)
             tbl-checks
             (stmt-create-table-sql-text st)
             (list (list 0 (list 'v1 (stmt-create-table-name st) (stmt-create-table-sql-text st))))))

(define (make-index-def-from-ast st tdef [override-tname #f])
  (define eff-tname (or override-tname (stmt-create-index-table-name st)))
  (define raw-specs (stmt-create-index-col-specs st))
  (define cols (table-def-cols tdef))
  (define resolved-idxs
    (for/list ([sp (in-list raw-specs)])
      (define cn (index-col-spec-col-name-lc sp))
      (or (for/first ([c (in-list cols)] [i (in-naturals)]
                      #:when (string=? (col-def-name-lc c) cn))
            i)
          (raise-sql-error 'error "no such column ~a in table ~a" cn (table-def-name tdef)))))
  (define resolved-specs
    (for/list ([sp (in-list raw-specs)] [cidx (in-list resolved-idxs)])
      (define col-coll (col-def-collate (list-ref cols cidx)))
      (index-col-spec (index-col-spec-col-name-lc sp)
                      (or (index-col-spec-coll sp) col-coll)
                      (index-col-spec-desc? sp))))
  (index-def (stmt-create-index-name st)
             (string-downcase (stmt-create-index-name st))
             eff-tname
             (string-downcase eff-tname)
             (map index-col-spec-col-name-lc resolved-specs)
             resolved-specs
             resolved-idxs
             (stmt-create-index-unique? st)
             (stmt-create-index-sql-text st)))

;; ============================================================================
;; 7b. Secondary Index CoW `kbtree` & `key-codec` Machinery
;; ============================================================================

(define (coll->u8 coll)
  (case coll
    [(nocase) (COLL_NOCASE)]
    [(rtrim)  (COLL_RTRIM)]
    [else     (COLL_BINARY)]))

;; Encode a full secondary index entry key: (indexed-cols... || ordered-rowid-suffix)
;; Returns Racket `bytes?`.
(define (encode-index-full-key-bytes idef val-vec rowid)
  (define out (br:make-mut (br:bytes-with-cap 40)))
  (for ([spec (in-list (index-def-col-specs idef))]
        [cidx (in-list (index-def-col-idxs idef))])
    (define v (if (< cidx (vector-length val-vec)) (vector-ref val-vec cidx) 'null))
    (key-encode-val! out
                     (racket->sqlval v)
                     (coll->u8 (index-col-spec-coll spec))
                     (index-col-spec-desc? spec)))
  (key-encode-rowid-suffix! out rowid)
  (sqlite-model-bytes->racket-bytes (br:read-val out)))

;; Encode exact inclusive `[lo-bs, hi-bs]` byte range matching ALL entries with
;; exact indexed column values from `val-vec` (used for UNIQUE index enforcement!).
(define (encode-index-unique-prefix-range idef val-vec)
  (define lo-buf (br:make-mut (br:bytes-with-cap 40)))
  (define hi-buf (br:make-mut (br:bytes-with-cap 40)))
  (for ([spec (in-list (index-def-col-specs idef))]
        [cidx (in-list (index-def-col-idxs idef))])
    (define v (if (< cidx (vector-length val-vec)) (vector-ref val-vec cidx) 'null))
    (define cu8 (coll->u8 (index-col-spec-coll spec)))
    (define desc? (index-col-spec-desc? spec))
    (key-encode-val! lo-buf (racket->sqlval v) cu8 desc?)
    (key-encode-val! hi-buf (racket->sqlval v) cu8 desc?))
  (key-encode-rowid-suffix! lo-buf I64_MIN)
  (key-encode-rowid-suffix! hi-buf I64_MAX)
  (values (sqlite-model-bytes->racket-bytes (br:read-val lo-buf))
          (sqlite-model-bytes->racket-bytes (br:read-val hi-buf))))

(define (make-tx-idx-state db read-only?)
  (define snap-r (unbox (sql-db-idx-roots db)))
  (tx-idx-state read-only?
                (box (unbox (sql-db-idx-ver db)))
                (box snap-r)
                (box snap-r)
                (box '())
                (box '())))

(define (record-idx-read-range! tx-idx ilc lo-bs hi-bs)
  (unless (tx-idx-state-read-only? tx-idx)
    (define rr (tx-idx-state-read-ranges tx-idx))
    (define entry (list ilc lo-bs hi-bs))
    (unless (member entry (unbox rr))
      (set-box! rr (cons entry (unbox rr))))))

;; Scan a secondary index `kbtree` in the active transaction via Bedrock `kbtree-scan-range`.
;; Captures `KTrackRange` (for SSI!) and `KEmitKv` (returns matching rowids in index order).
(define (kbtree-scan-rowids-in-tx tx-idx ilc lo-bs hi-bs)
  (define kt (and tx-idx (hash-ref (unbox (tx-idx-state-work-roots tx-idx)) ilc #f)))
  (cond
    [(not kt) '()]
    [else
     (define rowids '())
     (define ro? (tx-idx-state-read-only? tx-idx))
     (br:handle
      (lambda ()
        (kbtree-scan-range kt
                           (racket-bytes->sqlite-model-bytes lo-bs)
                           (racket-bytes->sqlite-model-bytes hi-bs)))
      (list
       (cons KTrackRange
             (lambda (lo-br hi-br)
               (unless ro?
                 (record-idx-read-range! tx-idx
                                         ilc
                                         (sqlite-model-bytes->racket-bytes lo-br)
                                         (sqlite-model-bytes->racket-bytes hi-br)))))
       (cons KEmitKv
             (lambda (_k-br rid _v-br)
               (set! rowids (cons rid rowids))))))
     (reverse rowids)]))

(define (table-indexes-for-table db tdef)
  (define tlc (table-def-name-lc tdef))
  (sort (for/list ([ix (in-hash-values (sql-db-indexes db))]
                   #:when (string=? (index-def-table-lc ix) tlc))
          ix)
        string<? #:key index-def-name-lc))

;; Apply a single secondary index put into the active tx's private CoW `work-roots`
(define (tx-idx-put-entry! tx-idx ilc key-bs rowid)
  (when tx-idx
    (define wr (unbox (tx-idx-state-work-roots tx-idx)))
    (define cur-kt (hash-ref wr ilc #f))
    (when cur-kt
      (define tmp-ver (+ (unbox (tx-idx-state-snap-ver tx-idx)) 1))
      (define next-kt (kbtree-put cur-kt
                                  (racket-bytes->sqlite-model-bytes key-bs)
                                  rowid
                                  (br:bytes-empty)
                                  tmp-ver))
      (set-box! (tx-idx-state-work-roots tx-idx) (hash-set wr ilc next-kt))
      (set-box! (tx-idx-state-dirty-idxs tx-idx)
                (cons (list 'put ilc key-bs rowid)
                      (unbox (tx-idx-state-dirty-idxs tx-idx)))))))

;; Apply a single secondary index delete into the active tx's private CoW `work-roots`
(define (tx-idx-del-entry! tx-idx ilc key-bs rowid)
  (when tx-idx
    (define wr (unbox (tx-idx-state-work-roots tx-idx)))
    (define cur-kt (hash-ref wr ilc #f))
    (when cur-kt
      (define tmp-ver (+ (unbox (tx-idx-state-snap-ver tx-idx)) 1))
      (define next-kt (kbtree-delete cur-kt
                                     (racket-bytes->sqlite-model-bytes key-bs)
                                     tmp-ver))
      (set-box! (tx-idx-state-work-roots tx-idx) (hash-set wr ilc next-kt))
      (set-box! (tx-idx-state-dirty-idxs tx-idx)
                (cons (list 'del ilc key-bs rowid)
                      (unbox (tx-idx-state-dirty-idxs tx-idx)))))))

(define (tx-idx-insert-row! db tx-idx tdef rowid val-vec)
  (when tx-idx
    (for ([idef (in-list (table-indexes-for-table db tdef))])
      (define kbs (encode-index-full-key-bytes idef val-vec rowid))
      (tx-idx-put-entry! tx-idx (index-def-name-lc idef) kbs rowid))))

(define (tx-idx-delete-row! db tx-idx tdef rowid val-vec)
  (when tx-idx
    (for ([idef (in-list (table-indexes-for-table db tdef))])
      (define kbs (encode-index-full-key-bytes idef val-vec rowid))
      (tx-idx-del-entry! tx-idx (index-def-name-lc idef) kbs rowid))))

(define (tx-idx-update-row! db tx-idx tdef old-rowid old-vec new-rowid new-vec)
  (when tx-idx
    (for ([idef (in-list (table-indexes-for-table db tdef))])
      (define old-kbs (encode-index-full-key-bytes idef old-vec old-rowid))
      (define new-kbs (encode-index-full-key-bytes idef new-vec new-rowid))
      (unless (and (= old-rowid new-rowid) (bytes=? old-kbs new-kbs))
        (tx-idx-del-entry! tx-idx (index-def-name-lc idef) old-kbs old-rowid)
        (tx-idx-put-entry! tx-idx (index-def-name-lc idef) new-kbs new-rowid)))))

;; Validate secondary-index SSI read-ranges via Bedrock `kbtree-range-modified-since?`
;; before committing a write transaction. Returns #t if a conflict is detected.
(define (check-tx-idx-ssi-conflict? db tx-idx)
  (cond
    [(not tx-idx) #f]
    [else
     (define cur-ver (unbox (sql-db-idx-ver db)))
     (define snap-ver (unbox (tx-idx-state-snap-ver tx-idx)))
     (define cur-roots (unbox (sql-db-idx-roots db)))
     (define snap-roots (unbox (tx-idx-state-snap-roots tx-idx)))
     ;; 1. Verify every dirty index still exists in committed db
     (define dirty-dropped?
       (for/or ([op (in-list (unbox (tx-idx-state-dirty-idxs tx-idx)))])
         (not (hash-has-key? cur-roots (cadr op)))))
     (cond
       [dirty-dropped? #t]
       [(<= cur-ver snap-ver) #f]
       [else
        ;; 2. Check every KTrackRange recorded during index scans / UNIQUE checks
        (for/or ([rr (in-list (unbox (tx-idx-state-read-ranges tx-idx)))])
          (match-define (list ilc lo-bs hi-bs) rr)
          (define snap-kt (hash-ref snap-roots ilc #f))
          (define cur-kt (hash-ref cur-roots ilc #f))
          (or (not snap-kt)
              (not cur-kt)
              (kbtree-range-modified-since? snap-kt
                                            cur-kt
                                            snap-ver
                                            (racket-bytes->sqlite-model-bytes lo-bs)
                                            (racket-bytes->sqlite-model-bytes hi-bs))))])]))

;; Publish a transaction's secondary-index mutations onto `sql-db-idx-roots` via CoW!
(define (publish-tx-idx-writes! db tx-idx)
  (when tx-idx
    (define ops (reverse (unbox (tx-idx-state-dirty-idxs tx-idx))))
    (unless (null? ops)
      (define new-ver (+ (unbox (sql-db-idx-ver db)) 1))
      (define updated-roots
        (for/fold ([roots (unbox (sql-db-idx-roots db))]) ([op (in-list ops)])
          (match-define (list kind ilc key-bs rid) op)
          (define cur-kt (hash-ref roots ilc #f))
          (if (not cur-kt)
              roots
              (case kind
                [(put)
                 (hash-set roots ilc
                           (kbtree-put cur-kt
                                       (racket-bytes->sqlite-model-bytes key-bs)
                                       rid
                                       (br:bytes-empty)
                                       new-ver))]
                [(del)
                 (hash-set roots ilc
                           (kbtree-delete cur-kt
                                          (racket-bytes->sqlite-model-bytes key-bs)
                                          new-ver))]
                [else roots]))))
      (set-box! (sql-db-idx-roots db) updated-roots)
      (set-box! (sql-db-idx-ver db) new-ver))))

;; Build a fresh Bedrock `kbtree` for `idef` from a list of `(cons rowid val-vec)` rows,
;; enforcing UNIQUE via `kbtree-scan-range` prefix check if requested.
(define (build-kbtree-for-index idef rows ver #:check-unique? [check-unique? #t])
  (define col-idxs (index-def-col-idxs idef))
  (define uniq? (index-def-unique? idef))
  (for/fold ([kt (kbtree-empty)]) ([pair (in-list rows)])
    (define rid (car pair))
    (define rv (cdr pair))
    (when (and check-unique? uniq?)
      (define key-vals (map (lambda (i) (vector-ref rv i)) col-idxs))
      (unless (ormap (lambda (v) (eq? v 'null)) key-vals)
        (define-values (lo-bs hi-bs) (encode-index-unique-prefix-range idef rv))
        (define dup? #f)
        (br:handle
         (lambda ()
           (kbtree-scan-range kt
                              (racket-bytes->sqlite-model-bytes lo-bs)
                              (racket-bytes->sqlite-model-bytes hi-bs)))
         (list (cons KTrackRange (lambda (_l _h) (void)))
               (cons KEmitKv (lambda (_k _r _v) (set! dup? #t)))))
        (when dup?
          (raise-sql-error 'constraint "UNIQUE constraint failed while creating index ~a"
                           (index-def-name idef)))))
    (define kbs (encode-index-full-key-bytes idef rv rid))
    (kbtree-put kt
                (racket-bytes->sqlite-model-bytes kbs)
                rid
                (br:bytes-empty)
                ver)))

;; Compatibility helpers for DbEngine / DbRoot / TxState across both legacy and
;; lock-free chunked `sqlite/mvcc.rkt` layouts (zero dependence on new mvcc exports!).
(define (eng-get-root eng)
  (db-engine-snapshot-clone eng))

(define (eng-set-root! eng new-root)
  (define eng-s (br:read-val eng))
  (if (hash-has-key? (br:struct-field-map eng-s) 'root-ptr)
      (br:atomic-ptr-store! (br:field-ref eng 'root-ptr) new-root)
      (br:field-set! eng 'current-root new-root)))

(define (eng-get-counter eng field-sym)
  (define v (br:field-ref eng field-sym))
  (if (br:atomic-u64? v) (br:atomic-load v) v))

(define (eng-set-counter! eng field-sym val)
  (define v (br:field-ref eng field-sym))
  (if (br:atomic-u64? v)
      (br:atomic-store! v val)
      (br:field-set! eng field-sym val)))

(define (eng-inc-counter! eng field-sym)
  (define v (br:field-ref eng field-sym))
  (if (br:atomic-u64? v)
      (br:atomic-fetch-add! v 1)
      (br:field-set! eng field-sym (+ v 1))))

(define (db-root-table-tree root tid)
  (define r-val (br:shared-deref root))
  (define tbls (br:read-val (br:field-ref r-val 'tables)))
  (cond
    [(br:array? tbls)
     (br:field-ref (br:array-ref tbls tid) 'tree)]
    [else
     (let loop ([chunk tbls] [rem tid])
       (define slots (br:field-ref chunk 'slots))
       (define n (vector-length (br:array-values (br:read-val slots))))
       (if (< rem n)
           (br:field-ref (br:array-ref slots rem) 'tree)
           (let ([nxt (br:read-val (br:field-ref chunk 'next))])
             (if (and (br:union? nxt) (eq? (br:union-tag nxt) 'SomeTableChunk))
                 (loop (br:box-deref (vector-ref (br:union-values nxt) 0)) (- rem n))
                 (raise-sql-error 'error "table id ~a not found in DbRoot" tid)))))]))

;; Rebuild all committed secondary index `kbtree`s in `db` after CoW reopen
(define (rebuild-all-indexes-in-db! db)
  (define eng (sql-db-eng db))
  (define ver (max 1 (db-root-commit-seq (eng-get-root eng))))
  (define fake-conn (sql-conn db (box #f) (box #f) (box #f) (box #f) (box #f) (box '()) (box #f)))
  (define tx (br:make-mut (tx-begin eng #t)))
  (dynamic-wind
    void
    (lambda ()
      (define new-roots
        (for/hash ([(ilc idef) (in-hash (sql-db-indexes db))])
          (define tdef (hash-ref (sql-db-catalog db) (index-def-table-lc idef) #f))
          (define rows (if tdef (scan-table-all fake-conn tx tdef) '()))
          (values ilc (build-kbtree-for-index idef rows ver #:check-unique? #f))))
      (set-box! (sql-db-idx-roots db) new-roots)
      (set-box! (sql-db-idx-ver db) ver))
    (lambda ()
      (br:drop! tx))))

(define (serialize-schema-datum d)
  (with-output-to-bytes (lambda () (write d))))

(define (deserialize-schema-datum bs)
  (with-handlers ([exn:fail? (lambda (_) (raise-sql-error 'corrupt "corrupt schema metadata in CoW catalog"))])
    (read (open-input-bytes bs))))

(define (bump-table-rowid-seq! db tid min-next)
  (define b (hash-ref! (sql-db-rowid-seqs db) tid (lambda () (box 1))))
  (when (> min-next (unbox b))
    (set-box! b min-next)))

(define (alloc-table-rowid! db tid)
  (define b (hash-ref! (sql-db-rowid-seqs db) tid (lambda () (box 1))))
  (define rid (unbox b))
  (set-box! b (+ rid 1))
  ;; Also advance Bedrock's outside-MVCC atomic `rowid-seq` for pager durability!
  (define eng (sql-db-eng db))
  (define gr (db-engine-alloc-rowid eng))
  (when (< gr rid)
    (br:atomic-store! (br:field-ref eng 'rowid-seq) (+ rid 1)))
  rid)

(define (opt-bytes->racket-bytes ob)
  (if (and (br:union? ob) (eq? (br:union-tag ob) 'SomeBytes))
      (sqlite-model-bytes->racket-bytes (vector-ref (br:union-values ob) 0))
      #""))

;; Reconstruct Racket SQL catalog, secondary index metadata, and rowid sequences
;; directly from the persisted CoW `DbEngine` catalog (`CowCatalogData`).
(define (rebuild-catalog-from-cow! db)
  (define eng (sql-db-eng db))
  (define next-rid (max 1 (db-engine-get-next-rowid eng)))
  ;; 1. Reconstruct active tables from CoW catalog schema-blobs
  (define tbound (db-engine-table-slot-bound eng))
  (for ([tid (in-range tbound)])
    (define name-bs (opt-bytes->racket-bytes (db-engine-get-table-name eng tid)))
    (define schema-bs (opt-bytes->racket-bytes (db-engine-get-table-schema eng tid)))
    (when (and (> (bytes-length name-bs) 0) (> (bytes-length schema-bs) 0))
      (define eng-name-lc (bytes->string/utf-8 name-bs))
      (define meta (deserialize-schema-datum schema-bs))
      (define ddl-items
        (if (and (pair? meta) (pair? (car meta)))
            meta
            (list (list 0 meta))))
      (define cur-tdef #f)
      (for ([item (in-list ddl-items)])
        (match item
          [(list _ (list 'v1 name sql-text))
           (define st (car (parse-sql-script sql-text)))
           (set! cur-tdef
                 (struct-copy table-def (make-table-def-from-ast tid st)
                              [eng-name-lc eng-name-lc]))]
          [(list _ (list 'v1-alter tbl-name col-sql))
           (when cur-tdef
             (define fake-st (car (parse-sql-script (format "ALTER TABLE \"~a\" ADD COLUMN ~a" tbl-name col-sql))))
             (define new-col (stmt-alter-add-col-col-spec fake-st))
             (set! cur-tdef
                   (struct-copy table-def cur-tdef
                                [cols (append (table-def-cols cur-tdef) (list new-col))]
                                [ddl-history (append (table-def-ddl-history cur-tdef) (list item))])))]
          [(list _ (list 'v1-rename _old-name new-name))
           (when cur-tdef
             (set! cur-tdef
                   (struct-copy table-def cur-tdef
                                [name new-name]
                                [name-lc (string-downcase new-name)]
                                [ddl-history (append (table-def-ddl-history cur-tdef) (list item))])))]
          [_ (raise-sql-error 'corrupt "unknown table schema entry in CoW catalog: ~v" item)]))
      (when cur-tdef
        (hash-set! (sql-db-catalog db) (table-def-name-lc cur-tdef) cur-tdef)
        (bump-table-rowid-seq! db tid next-rid)
        (define max-k #f)
        (br:handle
         (lambda ()
           (db-engine-table-range-edge-span-fast eng tid -9223372036854775808 9223372036854775807 #t))
         (list (cons TableNotFound (lambda () #f))
               (cons EmitKvSpan (lambda (k _buf _off _len) (set! max-k k)))))
        (when (and max-k (>= max-k 0))
          (bump-table-rowid-seq! db tid (+ max-k 1))))))
  ;; 2. Reconstruct active secondary indexes from CoW catalog index SQL blobs
  (define ibound (db-engine-index-slot-bound eng))
  (for ([iid (in-range ibound)])
    (define iname-bs (opt-bytes->racket-bytes (db-engine-get-index-name eng iid)))
    (define isql-bs (opt-bytes->racket-bytes (db-engine-get-index-sql eng iid)))
    (when (and (> (bytes-length iname-bs) 0) (> (bytes-length isql-bs) 0))
      (define meta (deserialize-schema-datum isql-bs))
      (match meta
        [(list 'v1-idx _iname tname-meta sql-text)
         (define st (car (parse-sql-script sql-text)))
         (define tid (db-engine-get-index-table-id eng iid))
         (define tdef
           (or (for/first ([td (in-hash-values (sql-db-catalog db))]
                           #:when (= (table-def-id td) tid))
                 td)
               (hash-ref (sql-db-catalog db) (string-downcase tname-meta) #f)
               (hash-ref (sql-db-catalog db) (string-downcase (stmt-create-index-table-name st)) #f)))
         (when tdef
           (define idef (make-index-def-from-ast st tdef (table-def-name tdef)))
           (hash-set! (sql-db-indexes db) (index-def-name-lc idef) idef))]
        [_ (void)])))
  ;; 3. Rebuild live secondary-index CoW kbtrees from persisted tables
  (rebuild-all-indexes-in-db! db))

(define (make-connection-for-db db)
  (set-box! (sql-db-refcount db) (+ (unbox (sql-db-refcount db)) 1))
  (sql-conn db
            (box #f)
            (box #f)
            (box #f)
            (box #f)
            (box #f)
            (box '())
            (box #f)))

(define (mark-db-crashed! db)
  (set-box! (sql-db-crashed? db) #t)
  (when (and (sql-db-reg-key db)
             (eq? (hash-ref open-db-registry (sql-db-reg-key db) #f) db))
    (hash-remove! open-db-registry (sql-db-reg-key db))))

(define (sql-open [path ":memory:"] #:disk [vd #f])
  (cond
    [(sql-db? path)   (sql-connect path)]
    [(sql-conn? path) (sql-connect path)]
    [else
     (define is-mem? (and (not vd) (or (string=? path ":memory:") (string=? path ""))))
     (define norm-path (if is-mem? ":memory:" (if vd path (normalize-db-path path))))
     (define reg-key (if is-mem? #f (cons (or vd 'real-fs) norm-path)))
     (define existing (and reg-key (hash-ref open-db-registry reg-key #f)))
     (cond
       [(and existing (not (unbox (sql-db-closed? existing))) (not (unbox (sql-db-crashed? existing))))
        (make-connection-for-db existing)]
       [else
        (when (and (not is-mem?) (not vd) (not (file-exists? norm-path)))
          (with-handlers ([exn:fail:filesystem?
                           (lambda (e)
                             (raise-sql-error 'disk-io "failed to create database file ~a: ~a"
                                              norm-path (exn-message e)))])
            (close-output-port (open-output-file norm-path #:exists 'can-update))))
        (define c-imports (make-sqlite-c-imports #:disk vd))
        (define db
          (with-c-imports c-imports
            (lambda ()
              (define eng
                (br:make-mut
                 (if is-mem?
                     (db-engine-new)
                     (br:handle
                      (lambda () (db-engine-open-cow (str->model-bytes norm-path) 16))
                      (list (cons DiskIO       (lambda () (raise-sql-error 'disk-io "failed to open database file: ~a" norm-path)))
                            (cons Corrupt      (lambda () (raise-sql-error 'corrupt "corrupt database header: ~a" norm-path)))
                            (cons SqliteFormat (lambda () (raise-sql-error 'notadb "SQLite file format is not supported (API-compatible only): ~a" norm-path))))))))
              (define d (sql-db norm-path vd reg-key c-imports eng
                                (box 0) (box 0)
                                (make-hash) (make-hash) (box (hash)) (box 0)
                                (make-hash)
                                (box 0) (box #f) (box #f)))
              (unless is-mem?
                (rebuild-catalog-from-cow! d))
              d)))
        (when reg-key
          (hash-set! open-db-registry reg-key db))
        (make-connection-for-db db)])]))

(define (sql-connect conn-or-db)
  (define db
    (cond
      [(sql-db? conn-or-db) conn-or-db]
      [(sql-conn? conn-or-db) (sql-conn-db conn-or-db)]
      [else (raise-sql-error 'error "sql-connect expected sql-conn? or sql-db?, got ~v" conn-or-db)]))
  (when (unbox (sql-db-closed? db))
    (raise-sql-error 'error "cannot connect to closed database"))
  (make-connection-for-db db))

(define (sql-close conn)
  (unless (unbox (sql-conn-closed? conn))
    ;; Roll back any active uncommitted transaction on this connection
    (when (unbox (sql-conn-in-tx? conn))
      (with-handlers ([exn:fail? (lambda (_) (void))])
        (exec-rollback! conn)))
    (set-box! (sql-conn-closed? conn) #t)
    (define db (sql-conn-db conn))
    (define new-rc (max 0 (- (unbox (sql-db-refcount db)) 1)))
    (set-box! (sql-db-refcount db) new-rc)
    (when (= new-rc 0)
      (set-box! (sql-db-closed? db) #t)
      (when (sql-db-reg-key db)
        (when (eq? (hash-ref open-db-registry (sql-db-reg-key db) #f) db)
          (hash-remove! open-db-registry (sql-db-reg-key db))))
      (with-db-shims db
        (lambda ()
          (br:drop! (sql-db-eng db))))))
  (void))

(define (sql-db-stats conn-or-db)
  (define db (if (sql-conn? conn-or-db) (sql-conn-db conn-or-db) conn-or-db))
  (with-db-shims db
    (lambda ()
      (define eng (sql-db-eng db))
      (define root (eng-get-root eng))
      (define cow? (db-engine-is-cow? eng))
      (define cst (and cow? (db-engine-cow-stats eng)))
      (define written (if cst (br:field-ref cst 'pages-written) 0))
      (define base (unbox (sql-db-ckpt-written-base db)))
      (hasheq 'commits        (eng-get-counter eng 'total-commits)
              'conflicts      (eng-get-counter eng 'total-conflicts)
              'commit-seq     (db-root-commit-seq root)
              'tables         (db-root-table-count root)
              'wal-bytes      (if cow? (* (max 0 (- written base)) 4096) 0)
              'fsyncs         (if cst (br:field-ref cst 'fsyncs) 0)
              'checkpoints    (unbox (sql-db-checkpoints db))
              'group-commits  (eng-get-counter eng 'total-group-commits)
              'pages-written  written
              'pages-recycled (if cst (br:field-ref cst 'pages-recycled) 0)))))

;; Crash-safe 2-phase CoW compaction & file truncation via Bedrock `db-engine-vacuum!`.
;; Returns `(values compacted-bytes pages-written-delta)`.
(define (exec-checkpoint-db! db)
  (when (unbox (sql-db-closed? db))
    (raise-sql-error 'error "database is closed"))
  (when (unbox (sql-db-crashed? db))
    (raise-sql-error 'disk-io "database is in crashed state"))
  (with-db-shims db
    (lambda ()
      (define eng (sql-db-eng db))
      (cond
        [(not (db-engine-is-cow? eng))
         (values 0 0)]
        [else
         (define rc (db-engine-vacuum! eng))
         (cond
           [(< rc 0)
            (mark-db-crashed! db)
            (raise-sql-error 'disk-io "disk I/O failure during CoW compaction/checkpoint")]
           [(> rc 0)
            (values 0 0)]
           [else
            (define cst (db-engine-cow-stats eng))
            (define written (br:field-ref cst 'pages-written))
            (define base (unbox (sql-db-ckpt-written-base db)))
            (define delta (max 1 (if (> written base) (- written base) 0)))
            (set-box! (sql-db-ckpt-written-base db) written)
            (set-box! (sql-db-checkpoints db) (+ (unbox (sql-db-checkpoints db)) 1))
            (values (* delta 4096) delta)])]))))

;; Public programmatic compaction/checkpoint entrypoint: returns compacted byte length
(define (sql-checkpoint conn-or-db)
  (when (and (sql-conn? conn-or-db) (unbox (sql-conn-closed? conn-or-db)))
    (raise-sql-error 'error "cannot checkpoint on closed connection"))
  (define db (if (sql-conn? conn-or-db) (sql-conn-db conn-or-db) conn-or-db))
  (define-values (compacted-len _fcnt) (exec-checkpoint-db! db))
  compacted-len)

;; Introspection helper: return the underlying committed Bedrock `(Shared BNode)` for table `table-name`
(define (sql-table-btree conn-or-db table-name)
  (define db (if (sql-conn? conn-or-db) (sql-conn-db conn-or-db) conn-or-db))
  (define tdef (hash-ref (sql-db-catalog db) (string-downcase table-name) #f))
  (unless tdef
    (raise-sql-error 'error "no such table: ~a" table-name))
  (with-db-shims db
    (lambda ()
      (db-root-table-tree (eng-get-root (sql-db-eng db)) (table-def-id tdef)))))

;; Introspection helper: return the underlying committed Bedrock `(Shared KBNode)` for index `index-name`
(define (sql-index-kbtree conn-or-db index-name)
  (define db (if (sql-conn? conn-or-db) (sql-conn-db conn-or-db) conn-or-db))
  (define ilc (string-downcase index-name))
  (or (hash-ref (unbox (sql-db-idx-roots db)) ilc #f)
      (raise-sql-error 'error "no such index: ~a" index-name)))

;; ============================================================================
;; 8. Transaction, Savepoint & Durable WAL Commit Machinery
;; ============================================================================

(define (snapshot-tx-writes tx)
  (define wc (tx-write-count tx))
  (for/list ([i (in-range wc)])
    (define opt (tx-get-write-at tx i))
    (if (and (br:union? opt) (eq? (br:union-tag opt) 'SomeWriteEntry))
        (let ([e (vector-ref (br:union-values opt) 0)])
          (list (br:field-ref e 'active)
                (br:field-ref e 'table-id)
                (br:field-ref e 'is-delete)
                (br:field-ref e 'key)
                (sqlite-model-bytes->racket-bytes (br:field-ref e 'val))))
        (list #f 0 #f 0 #""))))

(define (restore-tx-writes! tx snap-list)
  (tx-clear-writes! tx)
  (for ([entry (in-list snap-list)])
    (match-define (list act tid is-del key val-bs) entry)
    (when act
      (br:handle
       (lambda ()
         (if is-del
             (tx-delete tx tid key)
             (tx-put tx tid key (racket-bytes->sqlite-model-bytes val-bs))))
       (list (cons Conflict (lambda () (raise-sql-error 'conflict "write-set restore failed"))))))))

(define (hash-shallow-copy h)
  (define nh (make-hash))
  (for ([(k v) (in-hash h)]) (hash-set! nh k v))
  nh)

(define (restore-hash! dst src)
  (hash-clear! dst)
  (for ([(k v) (in-hash src)]) (hash-set! dst k v)))

(define (clear-conn-tx! conn)
  (define old-tx (unbox (sql-conn-tx conn)))
  (when old-tx
    (with-db-shims (sql-conn-db conn)
      (lambda () (br:drop! old-tx))))
  (set-box! (sql-conn-in-tx? conn) #f)
  (set-box! (sql-conn-implicit-sp? conn) #f)
  (set-box! (sql-conn-tx conn) #f)
  (set-box! (sql-conn-tx-idx conn) #f)
  (set-box! (sql-conn-tx-pre-ddl conn) #f)
  (set-box! (sql-conn-savepoints conn) '()))

(define (exec-begin! conn [mode 'deferred])
  (when (unbox (sql-conn-in-tx? conn))
    (raise-sql-error 'error "cannot start a transaction within a transaction"))
  (define db (sql-conn-db conn))
  (define eng (sql-db-eng db))
  (define ro? (eq? mode 'read-only))
  (set-box! (sql-conn-tx conn) (br:make-mut (tx-begin eng ro?)))
  (set-box! (sql-conn-tx-idx conn) (make-tx-idx-state db ro?))
  (set-box! (sql-conn-in-tx? conn) #t)
  (set-box! (sql-conn-implicit-sp? conn) #f)
  (set-box! (sql-conn-tx-pre-ddl conn) #f)
  (set-box! (sql-conn-savepoints conn) '()))

(define (restore-pre-ddl! db pre-ddl)
  (when pre-ddl
    (match-define (list saved-cat saved-idx saved-idx-roots saved-idx-ver) pre-ddl)
    (restore-hash! (sql-db-catalog db) saved-cat)
    (restore-hash! (sql-db-indexes db) saved-idx)
    (set-box! (sql-db-idx-roots db) saved-idx-roots)
    (set-box! (sql-db-idx-ver db) saved-idx-ver)))

(define (exec-commit! conn)
  (unless (unbox (sql-conn-in-tx? conn))
    (raise-sql-error 'error "cannot commit - no transaction is active"))
  (define db (sql-conn-db conn))
  (define eng (sql-db-eng db))
  (define tx (unbox (sql-conn-tx conn)))
  (define tx-idx (unbox (sql-conn-tx-idx conn)))
  (define pre-ddl (unbox (sql-conn-tx-pre-ddl conn)))
  (define has-writes? (or (> (tx-write-count tx) 0)
                          (> (tx-ddl-savepoint tx) 0)
                          (and tx-idx (not (null? (unbox (tx-idx-state-dirty-idxs tx-idx)))))))
  ;; Step 1: Validate secondary-index SSI BEFORE touching primary DbEngine!
  (when (and has-writes? (check-tx-idx-ssi-conflict? db tx-idx))
    (eng-inc-counter! eng 'total-conflicts)
    (restore-pre-ddl! db pre-ddl)
    (clear-conn-tx! conn)
    (raise-sql-error 'conflict "SSI serialization conflict on secondary index COMMIT (SQLITE_BUSY_SNAPSHOT)"))
  ;; Step 2: Validate & durably publish primary CoW B+Trees + staged DDL via Bedrock `db-engine-commit-cow`
  (define outcome 'ok)
  (br:handle
   (lambda ()
     (db-engine-commit-cow eng tx))
   (list (cons Conflict (lambda () (set! outcome 'conflict)))
         (cons DiskIO   (lambda () (set! outcome 'disk-io)))))
  (cond
    [(eq? outcome 'conflict)
     (restore-pre-ddl! db pre-ddl)
     (clear-conn-tx! conn)
     (raise-sql-error 'conflict "SSI serialization conflict on COMMIT (SQLITE_BUSY_SNAPSHOT)")]
    [(eq? outcome 'disk-io)
     (mark-db-crashed! db)
     (restore-pre-ddl! db pre-ddl)
     (clear-conn-tx! conn)
     (raise-sql-error 'disk-io "disk I/O failure during durable CoW commit")])
  ;; Step 3: Publish secondary-index CoW kbtrees atomically
  (publish-tx-idx-writes! db tx-idx)
  (clear-conn-tx! conn))

(define (exec-rollback! conn)
  (unless (unbox (sql-conn-in-tx? conn))
    (raise-sql-error 'error "cannot rollback - no transaction is active"))
  (define db (sql-conn-db conn))
  (restore-pre-ddl! db (unbox (sql-conn-tx-pre-ddl conn)))
  (clear-conn-tx! conn))

(define (exec-savepoint! conn name)
  (unless (unbox (sql-conn-in-tx? conn))
    (exec-begin! conn)
    (set-box! (sql-conn-implicit-sp? conn) #t))
  (define db (sql-conn-db conn))
  (define tx (unbox (sql-conn-tx conn)))
  (define tx-idx (unbox (sql-conn-tx-idx conn)))
  (define frame
    (savepoint-frame (string-downcase name)
                     (snapshot-tx-writes tx)
                     (tx-ddl-savepoint tx)
                     (hash-shallow-copy (sql-db-catalog db))
                     (hash-shallow-copy (sql-db-indexes db))
                     (if tx-idx (unbox (tx-idx-state-work-roots tx-idx)) (hash))
                     (if tx-idx (unbox (tx-idx-state-dirty-idxs tx-idx)) '())
                     (unbox (sql-db-idx-roots db))
                     (unbox (sql-db-idx-ver db))))
  (set-box! (sql-conn-savepoints conn) (cons frame (unbox (sql-conn-savepoints conn)))))

(define (exec-rollback-to! conn name)
  (define nl (string-downcase name))
  (define sps (unbox (sql-conn-savepoints conn)))
  (define tail
    (let loop ([lst sps])
      (cond
        [(null? lst) (raise-sql-error 'error "no such savepoint: ~a" name)]
        [(string=? (savepoint-frame-name-lc (car lst)) nl) lst]
        [else (loop (cdr lst))])))
  (define frame (car tail))
  (define db (sql-conn-db conn))
  (define eng (sql-db-eng db))
  (define tx (unbox (sql-conn-tx conn)))
  (define tx-idx (unbox (sql-conn-tx-idx conn)))
  (tx-ddl-rollback-to! eng tx (savepoint-frame-ddl-sp frame))
  (restore-tx-writes! tx (savepoint-frame-writes-snap frame))
  (set-box! (sql-db-idx-roots db) (savepoint-frame-db-idx-roots-snap frame))
  (set-box! (sql-db-idx-ver db) (savepoint-frame-db-idx-ver-snap frame))
  (restore-hash! (sql-db-catalog db) (savepoint-frame-catalog-snap frame))
  (restore-hash! (sql-db-indexes db) (savepoint-frame-indexes-snap frame))
  (when tx-idx
    (set-box! (tx-idx-state-work-roots tx-idx) (savepoint-frame-idx-work-snap frame))
    (set-box! (tx-idx-state-dirty-idxs tx-idx) (savepoint-frame-idx-dirty-snap frame)))
  ;; SQLite semantics: ROLLBACK TO sp keeps sp on the stack!
  (set-box! (sql-conn-savepoints conn) tail))

(define (exec-release! conn name)
  (define nl (string-downcase name))
  (define sps (unbox (sql-conn-savepoints conn)))
  (define rest
    (let loop ([lst sps])
      (cond
        [(null? lst) (raise-sql-error 'error "no such savepoint: ~a" name)]
        [(string=? (savepoint-frame-name-lc (car lst)) nl) (cdr lst)]
        [else (loop (cdr lst))])))
  (set-box! (sql-conn-savepoints conn) rest)
  (when (and (null? rest) (unbox (sql-conn-implicit-sp? conn)))
    (exec-commit! conn)))

;; Sync newly created/dropped secondary index roots into an active transaction's `tx-idx-state`
(define (sync-tx-idx-after-ddl! conn)
  (when (unbox (sql-conn-in-tx? conn))
    (define db (sql-conn-db conn))
    (define tx-idx (unbox (sql-conn-tx-idx conn)))
    (when tx-idx
      (define db-roots (unbox (sql-db-idx-roots db)))
      (set-box! (tx-idx-state-snap-ver tx-idx) (unbox (sql-db-idx-ver db)))
      (set-box! (tx-idx-state-snap-roots tx-idx) db-roots)
      ;; Merge new/dropped index entries while preserving uncommitted tx work-roots for surviving indexes
      (define old-wr (unbox (tx-idx-state-work-roots tx-idx)))
      (define merged-wr
        (for/hash ([(ilc kt) (in-hash db-roots)])
          (values ilc (hash-ref old-wr ilc kt))))
      (set-box! (tx-idx-state-work-roots tx-idx) merged-wr))))

;; Run a write DML statement with autocommit (when outside BEGIN) or statement-level
;; rollback protection (when inside BEGIN)!
(define (with-dml-tx conn proc)
  (cond
    [(unbox (sql-conn-in-tx? conn))
     (define tx (unbox (sql-conn-tx conn)))
     (define tx-idx (unbox (sql-conn-tx-idx conn)))
     (define saved-writes (snapshot-tx-writes tx))
     (define saved-idx-work (and tx-idx (unbox (tx-idx-state-work-roots tx-idx))))
     (define saved-idx-dirty (and tx-idx (unbox (tx-idx-state-dirty-idxs tx-idx))))
     (with-handlers ([exn:fail? (lambda (e)
                                  (restore-tx-writes! tx saved-writes)
                                  (when tx-idx
                                    (set-box! (tx-idx-state-work-roots tx-idx) saved-idx-work)
                                    (set-box! (tx-idx-state-dirty-idxs tx-idx) saved-idx-dirty))
                                  (raise e))])
       (proc tx))]
    [else
     (define db (sql-conn-db conn))
     (define eng (sql-db-eng db))
     (define tx (br:make-mut (tx-begin eng #f)))
     (define tx-idx (make-tx-idx-state db #f))
     (define prev-tx-idx (unbox (sql-conn-tx-idx conn)))
     (dynamic-wind
       (lambda () (set-box! (sql-conn-tx-idx conn) tx-idx))
       (lambda ()
         (define res (proc tx))
         (define has-writes? (or (> (tx-write-count tx) 0)
                                 (not (null? (unbox (tx-idx-state-dirty-idxs tx-idx))))))
         (when (and has-writes? (check-tx-idx-ssi-conflict? db tx-idx))
           (eng-inc-counter! eng 'total-conflicts)
           (raise-sql-error 'conflict "SSI serialization conflict on secondary index (SQLITE_BUSY_SNAPSHOT)"))
         (define outcome 'ok)
         (br:handle
          (lambda () (db-engine-commit-cow eng tx))
          (list (cons Conflict (lambda () (set! outcome 'conflict)))
                (cons DiskIO   (lambda () (set! outcome 'disk-io)))))
         (cond
           [(eq? outcome 'conflict)
            (raise-sql-error 'conflict "SSI serialization conflict (SQLITE_BUSY_SNAPSHOT)")]
           [(eq? outcome 'disk-io)
            (mark-db-crashed! db)
            (raise-sql-error 'disk-io "disk I/O failure during durable CoW commit")])
         (publish-tx-idx-writes! db tx-idx)
         res)
       (lambda ()
         (set-box! (sql-conn-tx-idx conn) prev-tx-idx)
         (br:drop! tx)))]))

;; Obtain transaction handle for read queries:
;; - Inside active tx: use connection's SSI-tracked `TxState` & `tx-idx-state`!
;; - Outside active tx: use short-lived zero-overhead read-only `(tx-begin eng #t)` & read-only `tx-idx-state`!
(define (with-read-tx conn proc)
  (if (unbox (sql-conn-in-tx? conn))
      (proc (unbox (sql-conn-tx conn)))
      (let* ([db (sql-conn-db conn)]
             [eng (sql-db-eng db)]
             [tx (br:make-mut (tx-begin eng #t))]
             [tx-idx (make-tx-idx-state db #t)]
             [prev-tx-idx (unbox (sql-conn-tx-idx conn))])
        (dynamic-wind
          (lambda () (set-box! (sql-conn-tx-idx conn) tx-idx))
          (lambda () (proc tx))
          (lambda ()
            (set-box! (sql-conn-tx-idx conn) prev-tx-idx)
            (br:drop! tx))))))

;; ============================================================================
;; 9. DDL Execution
;; ============================================================================

(define (ensure-tx-pre-ddl-saved! conn)
  (when (and (unbox (sql-conn-in-tx? conn))
             (not (unbox (sql-conn-tx-pre-ddl conn))))
    (define db (sql-conn-db conn))
    (set-box! (sql-conn-tx-pre-ddl conn)
              (list (hash-shallow-copy (sql-db-catalog db))
                    (hash-shallow-copy (sql-db-indexes db))
                    (unbox (sql-db-idx-roots db))
                    (unbox (sql-db-idx-ver db))))))

(define (exec-create-table! conn st)
  (define db (sql-conn-db conn))
  (define eng (sql-db-eng db))
  (define tlc (string-downcase (stmt-create-table-name st)))
  (cond
    [(hash-has-key? (sql-db-catalog db) tlc)
     (unless (stmt-create-table-if-not-exists? st)
       (raise-sql-error 'error "table ~a already exists" (stmt-create-table-name st)))]
    [(stmt-create-table-as-select st)
     ;; CREATE TABLE t AS SELECT ...
     (define-values (col-names rows)
       (with-read-tx conn (lambda (tx) (eval-query conn tx (stmt-create-table-as-select st) (hash) #f))))
     (define cdefs
       (for/list ([cn (in-list col-names)])
         (col-def cn (string-downcase cn) "" 0 #f #f #f #f #f #f 'binary)))
     (define synth-sql
       (format "CREATE TABLE \"~a\" (~a)"
               (stmt-create-table-name st)
               (string-join (for/list ([cn (in-list col-names)]) (format "\"~a\"" cn)) ", ")))
     (define synth-st (stmt-create-table (stmt-create-table-name st)
                                         (stmt-create-table-if-not-exists? st)
                                         cdefs '() #f synth-sql))
     (exec-create-table! conn synth-st)
     (unless (null? rows)
       (define tdef (hash-ref (sql-db-catalog db) tlc))
       (with-dml-tx conn
         (lambda (tx)
           (for ([row (in-list rows)])
             (insert-one-row! conn tx tdef #f row 'abort)))))]
    [else
     (ensure-tx-pre-ddl-saved! conn)
     (define init-history (list (list 0 (list 'v1 (stmt-create-table-name st) (stmt-create-table-sql-text st)))))
     (define schema-bs (serialize-schema-datum init-history))
     (define tid
       (if (unbox (sql-conn-in-tx? conn))
           (tx-stage-create-table! eng (unbox (sql-conn-tx conn))
                                   (str->model-bytes tlc)
                                   (racket-bytes->sqlite-model-bytes schema-bs))
           (db-engine-create-table eng
                                   (str->model-bytes tlc)
                                   (racket-bytes->sqlite-model-bytes schema-bs))))
     (when (< tid 0)
       (when (and (not (unbox (sql-conn-in-tx? conn))) (db-engine-is-cow? eng))
         (mark-db-crashed! db)
         (raise-sql-error 'disk-io "disk I/O failure during CREATE TABLE"))
       (raise-sql-error 'error "failed to create table ~a" (stmt-create-table-name st)))
     (define tdef (make-table-def-from-ast tid st))
     (hash-set! (sql-db-catalog db) tlc tdef)
     (hash-set! (sql-db-rowid-seqs db) tid (box 1))]))

(define (exec-drop-table! conn st)
  (define db (sql-conn-db conn))
  (define eng (sql-db-eng db))
  (define tlc (string-downcase (stmt-drop-table-name st)))
  (define tdef (hash-ref (sql-db-catalog db) tlc #f))
  (cond
    [(not tdef)
     (unless (stmt-drop-table-if-exists? st)
       (raise-sql-error 'error "no such table: ~a" (stmt-drop-table-name st)))]
    [else
     (ensure-tx-pre-ddl-saved! conn)
     (define eng-nm (str->model-bytes (table-def-eng-name-lc tdef)))
     (define ok
       (if (unbox (sql-conn-in-tx? conn))
           (tx-stage-drop-table! (unbox (sql-conn-tx conn)) eng-nm)
           (db-engine-drop-table eng eng-nm)))
     (when (and (not ok) (not (unbox (sql-conn-in-tx? conn))) (db-engine-is-cow? eng))
       (mark-db-crashed! db)
       (raise-sql-error 'disk-io "disk I/O failure during DROP TABLE"))
     (define old-idx-ver (unbox (sql-db-idx-ver db)))
     (hash-remove! (sql-db-catalog db) tlc)
     (hash-remove! (sql-db-rowid-seqs db) (table-def-id tdef))
     (define dropped-any-idx? #f)
     (for ([k (in-list (hash-keys (sql-db-indexes db)))])
       (when (string=? (index-def-table-lc (hash-ref (sql-db-indexes db) k)) tlc)
         (hash-remove! (sql-db-indexes db) k)
         (set-box! (sql-db-idx-roots db) (hash-remove (unbox (sql-db-idx-roots db)) k))
         (set! dropped-any-idx? #t)))
     (when dropped-any-idx?
       (set-box! (sql-db-idx-ver db) (+ old-idx-ver 1)))
     (sync-tx-idx-after-ddl! conn)]))

(define (exec-create-index! conn st)
  (define db (sql-conn-db conn))
  (define eng (sql-db-eng db))
  (define ilc (string-downcase (stmt-create-index-name st)))
  (define tlc (string-downcase (stmt-create-index-table-name st)))
  (define tdef (hash-ref (sql-db-catalog db) tlc #f))
  (unless tdef
    (raise-sql-error 'error "no such table: ~a" (stmt-create-index-table-name st)))
  (cond
    [(hash-has-key? (sql-db-indexes db) ilc)
     (unless (stmt-create-index-if-not-exists? st)
       (raise-sql-error 'error "index ~a already exists" (stmt-create-index-name st)))]
    [else
     (define idef (make-index-def-from-ast st tdef))
     ;; Populate real Bedrock CoW `kbtree` from existing table rows & enforce UNIQUE!
     (define new-ver (+ (unbox (sql-db-idx-ver db)) 1))
     (define rows (with-read-tx conn (lambda (tx) (scan-table-all conn tx tdef))))
     (define kt (build-kbtree-for-index idef rows new-ver #:check-unique? #t))
     (ensure-tx-pre-ddl-saved! conn)
     (define payload-bs
       (serialize-schema-datum (list 'v1-idx (index-def-name idef) (index-def-table-name idef) (index-def-sql-text idef))))
     (define iid
       (if (unbox (sql-conn-in-tx? conn))
           (tx-stage-create-index! eng (unbox (sql-conn-tx conn))
                                   (table-def-id tdef)
                                   (str->model-bytes ilc)
                                   (racket-bytes->sqlite-model-bytes payload-bs))
           (db-engine-create-index-with-sql eng
                                            (table-def-id tdef)
                                            (str->model-bytes ilc)
                                            (racket-bytes->sqlite-model-bytes payload-bs))))
     (when (< iid 0)
       (when (and (not (unbox (sql-conn-in-tx? conn))) (db-engine-is-cow? eng))
         (mark-db-crashed! db)
         (raise-sql-error 'disk-io "disk I/O failure during CREATE INDEX"))
       (raise-sql-error 'error "failed to create index ~a" (stmt-create-index-name st)))
     (hash-set! (sql-db-indexes db) ilc idef)
     (set-box! (sql-db-idx-roots db) (hash-set (unbox (sql-db-idx-roots db)) ilc kt))
     (set-box! (sql-db-idx-ver db) new-ver)
     (sync-tx-idx-after-ddl! conn)]))

(define (exec-drop-index! conn st)
  (define db (sql-conn-db conn))
  (define eng (sql-db-eng db))
  (define ilc (string-downcase (stmt-drop-index-name st)))
  (define idef (hash-ref (sql-db-indexes db) ilc #f))
  (cond
    [(not idef)
     (unless (stmt-drop-index-if-exists? st)
       (raise-sql-error 'error "no such index: ~a" (stmt-drop-index-name st)))]
    [else
     (ensure-tx-pre-ddl-saved! conn)
     (define ok
       (if (unbox (sql-conn-in-tx? conn))
           (tx-stage-drop-index! (unbox (sql-conn-tx conn)) (str->model-bytes ilc))
           (db-engine-drop-index eng (str->model-bytes ilc))))
     (when (and (not ok) (not (unbox (sql-conn-in-tx? conn))) (db-engine-is-cow? eng))
       (mark-db-crashed! db)
       (raise-sql-error 'disk-io "disk I/O failure during DROP INDEX"))
     (hash-remove! (sql-db-indexes db) ilc)
     (set-box! (sql-db-idx-roots db) (hash-remove (unbox (sql-db-idx-roots db)) ilc))
     (set-box! (sql-db-idx-ver db) (+ (unbox (sql-db-idx-ver db)) 1))
     (sync-tx-idx-after-ddl! conn)]))

(define (exec-alter-add-col! conn st)
  (define db (sql-conn-db conn))
  (define eng (sql-db-eng db))
  (define tlc (string-downcase (stmt-alter-add-col-table-name st)))
  (define tdef (hash-ref (sql-db-catalog db) tlc #f))
  (unless tdef
    (raise-sql-error 'error "no such table: ~a" (stmt-alter-add-col-table-name st)))
  (define new-col (stmt-alter-add-col-col-spec st))
  (when (ormap (lambda (c) (string=? (col-def-name-lc c) (col-def-name-lc new-col)))
               (table-def-cols tdef))
    (raise-sql-error 'error "duplicate column name: ~a" (col-def-name new-col)))
  (when (and (col-def-not-null? new-col) (not (col-def-default-expr new-col)))
    (raise-sql-error 'error "Cannot add a NOT NULL column with default value NULL"))
  (ensure-tx-pre-ddl-saved! conn)
  (define alter-datum (list 'v1-alter (table-def-name tdef) (stmt-alter-add-col-col-sql st)))
  (define updated (struct-copy table-def tdef
                               [cols (append (table-def-cols tdef) (list new-col))]
                               [ddl-history (append (table-def-ddl-history tdef)
                                                    (list (list 1 alter-datum)))]))
  (define schema-bs (serialize-schema-datum (table-def-ddl-history updated)))
  (define ok
    (if (unbox (sql-conn-in-tx? conn))
        (tx-stage-update-schema! (unbox (sql-conn-tx conn))
                                 (table-def-id tdef)
                                 (racket-bytes->sqlite-model-bytes schema-bs))
        (db-engine-update-schema eng
                                 (table-def-id tdef)
                                 (racket-bytes->sqlite-model-bytes schema-bs))))
  (when (and (not ok) (not (unbox (sql-conn-in-tx? conn))) (db-engine-is-cow? eng))
    (mark-db-crashed! db)
    (raise-sql-error 'disk-io "disk I/O failure during ALTER TABLE ADD COLUMN"))
  (hash-set! (sql-db-catalog db) tlc updated))

(define (exec-alter-rename! conn st)
  (define db (sql-conn-db conn))
  (define eng (sql-db-eng db))
  (define old-lc (string-downcase (stmt-alter-rename-table-name st)))
  (define new-name (stmt-alter-rename-new-name st))
  (define new-lc (string-downcase new-name))
  (define tdef (hash-ref (sql-db-catalog db) old-lc #f))
  (unless tdef
    (raise-sql-error 'error "no such table: ~a" (stmt-alter-rename-table-name st)))
  (when (hash-has-key? (sql-db-catalog db) new-lc)
    (raise-sql-error 'error "there is already another table named ~a" new-name))
  (ensure-tx-pre-ddl-saved! conn)
  (define rename-datum (list 'v1-rename (table-def-name tdef) new-name))
  (define updated (struct-copy table-def tdef
                               [name new-name]
                               [name-lc new-lc]
                               [ddl-history (append (table-def-ddl-history tdef)
                                                    (list (list 0 rename-datum)))]))
  (define schema-bs (serialize-schema-datum (table-def-ddl-history updated)))
  (define ok
    (if (unbox (sql-conn-in-tx? conn))
        (tx-stage-update-schema! (unbox (sql-conn-tx conn))
                                 (table-def-id tdef)
                                 (racket-bytes->sqlite-model-bytes schema-bs))
        (db-engine-update-schema eng
                                 (table-def-id tdef)
                                 (racket-bytes->sqlite-model-bytes schema-bs))))
  (when (and (not ok) (not (unbox (sql-conn-in-tx? conn))) (db-engine-is-cow? eng))
    (mark-db-crashed! db)
    (raise-sql-error 'disk-io "disk I/O failure during ALTER TABLE RENAME"))
  (hash-remove! (sql-db-catalog db) old-lc)
  (hash-set! (sql-db-catalog db) new-lc updated)
  ;; Keep secondary indexes linked to the renamed table
  (for ([k (in-list (hash-keys (sql-db-indexes db)))])
    (define ix (hash-ref (sql-db-indexes db) k))
    (when (string=? (index-def-table-lc ix) old-lc)
      (hash-set! (sql-db-indexes db) k
                 (struct-copy index-def ix
                              [table-name new-name]
                              [table-lc new-lc])))))

;; ============================================================================
;; 10. Bedrock B+Tree Point Lookup (`tx-get`) & Range Scan (`tx-scan-range`)
;; ============================================================================

(define (table-default-vec conn tx tdef)
  (for/vector ([c (in-list (table-def-cols tdef))])
    (if (col-def-default-expr c)
        (apply-column-affinity (eval-expr conn tx (col-def-default-expr c) #f (hash)) (col-def-affinity c))
        'null)))

(define (decode-table-row conn tx tdef rowid rec-bytes)
  (define cols (table-def-cols tdef))
  (define def-vec (table-default-vec conn tx tdef))
  (define rv (decode-row-record rec-bytes (length cols) def-vec))
  ;; Ensure INTEGER PRIMARY KEY alias reflects the authoritative B+Tree key
  (when (table-def-rowid-alias-idx tdef)
    (vector-set! rv (table-def-rowid-alias-idx tdef) rowid))
  rv)

;; Point lookup via Bedrock `tx-get` (exercises `Track` SSI point read-set!)
(define (get-table-row-by-key conn tx tdef key)
  (define tid (table-def-id tdef))
  (define res
    (br:handle
     (lambda () (tx-get tx tid key))
     (list (cons TableNotFound
                 (lambda () (raise-sql-error 'error "table ~a not found in snapshot" (table-def-name tdef)))))))
  (case (br:union-tag res)
    [(NoBytes) #f]
    [(SomeBytes)
     (define rec-bytes (vector-ref (br:union-values res) 0))
     (cons key (decode-table-row conn tx tdef key rec-bytes))]
    [else #f]))

;; Range scan via Bedrock `tx-scan-range` (exercises `TrackRange` SSI range read-set!)
(define (scan-table-range conn tx tdef lo hi)
  (define tid (table-def-id tdef))
  (define out '())
  (br:handle
   (lambda () (tx-scan-range tx tid lo hi))
   (list (cons TableNotFound
               (lambda () (raise-sql-error 'error "table ~a not found in snapshot" (table-def-name tdef))))
         (cons EmitKv
               (lambda (k val-bytes)
                 (set! out (cons (cons k (decode-table-row conn tx tdef k val-bytes)) out))))))
  (reverse out))

;; Full scan via Bedrock `tx-scan-all`
(define (scan-table-all conn tx tdef)
  (define tid (table-def-id tdef))
  (define out '())
  (br:handle
   (lambda () (tx-scan-all tx tid))
   (list (cons TableNotFound
               (lambda () (raise-sql-error 'error "table ~a not found in snapshot" (table-def-name tdef))))
         (cons EmitKv
               (lambda (k val-bytes)
                 (set! out (cons (cons k (decode-table-row conn tx tdef k val-bytes)) out))))))
  (reverse out))

;; ============================================================================
;; 11. PK & Secondary-Index Predicate Extraction & Query Planning (Bedrock SSI!)
;; ============================================================================

(define (is-pk-rowid-ref? e tdef alias-lc)
  (match e
    [(expr-col tbl-or-#f col-name)
     (define clc (string-downcase col-name))
     (define tbl-ok?
       (or (not tbl-or-#f)
           (string=? (string-downcase tbl-or-#f) alias-lc)
           (string=? (string-downcase tbl-or-#f) (table-def-name-lc tdef))))
     (and tbl-ok?
          (or (member clc '("rowid" "_rowid_" "oid"))
              (and (table-def-rowid-alias-idx tdef)
                   (string=? clc (col-def-name-lc (list-ref (table-def-cols tdef)
                                                            (table-def-rowid-alias-idx tdef)))))))]
    [_ #f]))

(define (is-table-col-ref? e col-lc tdef alias-lc)
  (match e
    [(expr-col tbl-or-#f col-name)
     (and (string=? (string-downcase col-name) col-lc)
          (or (not tbl-or-#f)
              (string=? (string-downcase tbl-or-#f) alias-lc)
              (string=? (string-downcase tbl-or-#f) (table-def-name-lc tdef))))]
    [_ #f]))

(define (unwrap-expr-coll e)
  (match e
    [(expr-collate inner c) (values inner c)]
    [_ (values e #f)]))

;; Check if expression is a pure constant (no column refs, no subqueries, no non-det fns)
(define (expr-is-const? e)
  (match e
    [(expr-lit _) #t]
    [(expr-unary _ a) (expr-is-const? a)]
    [(expr-bin _ a b) (and (expr-is-const? a) (expr-is-const? b))]
    [(expr-cast a _) (expr-is-const? a)]
    [(expr-collate a _) (expr-is-const? a)]
    [_ #f]))

(define (eval-const-int conn tx e)
  (and (expr-is-const? e)
       (let ([v (eval-expr conn tx (try-rewrite-const-expr e) #f (hash))])
         (cond
           [(exact-integer? v) v]
           [(and (flonum? v) (not (nan? v)) (not (infinite? v)) (= v (truncate v)))
            (inexact->exact (truncate v))]
           [else #f]))))

;; Flatten top-level AND conjuncts
(define (flatten-and-conjuncts e)
  (match e
    [(expr-bin 'and l r) (append (flatten-and-conjuncts l) (flatten-and-conjuncts r))]
    [_ (list e)]))

;; Inspect `where-expr` for a single-table scan of `tdef` (aliased as `alias-lc`):
;; Returns one of:
;;   '(empty)
;;   (list 'point key)
;;   (list 'points key-list)
;;   (list 'range lo hi)
;;   '(full)
(define (plan-pk-access conn tx tdef alias-lc where-expr)
  (cond
    [(not where-expr) '(full)]
    [else
     (define exact-keys #f) ; #f | (listof i64)
     (define lo I64_MIN)
     (define hi I64_MAX)
     (define has-bound? #f)
     (define empty? #f)
     (for ([conj (in-list (flatten-and-conjuncts where-expr))])
       (match conj
         ;; id = const or const = id
         [(expr-bin '= a b)
          (cond
            [(and (is-pk-rowid-ref? a tdef alias-lc) (expr-is-const? b))
             (define k (eval-const-int conn tx b))
             (cond
               [(eq? (eval-expr conn tx b #f (hash)) 'null) (set! empty? #t)]
               [k (if exact-keys
                      (unless (member k exact-keys) (set! empty? #t))
                      (set! exact-keys (list k)))])]
            [(and (is-pk-rowid-ref? b tdef alias-lc) (expr-is-const? a))
             (define k (eval-const-int conn tx a))
             (cond
               [(eq? (eval-expr conn tx a #f (hash)) 'null) (set! empty? #t)]
               [k (if exact-keys
                      (unless (member k exact-keys) (set! empty? #t))
                      (set! exact-keys (list k)))])])]
         ;; id BETWEEN lo AND hi
         [(expr-between a blo bhi #f)
          (when (is-pk-rowid-ref? a tdef alias-lc)
            (define klo (eval-const-int conn tx blo))
            (define khi (eval-const-int conn tx bhi))
            (when (and klo khi)
              (set! lo (max lo klo))
              (set! hi (min hi khi))
              (set! has-bound? #t)))]
         ;; id >= k, id > k, id <= k, id < k (and reversed)
         [(expr-bin op a b)
          #:when (memq op '(>= > <= <))
          (define-values (rev-op k)
            (cond
              [(and (is-pk-rowid-ref? a tdef alias-lc) (expr-is-const? b))
               (values op (eval-const-int conn tx b))]
              [(and (is-pk-rowid-ref? b tdef alias-lc) (expr-is-const? a))
               (values (case op [(>=) '<=] [(>) '<] [(<=) '>=] [(<) '>])
                       (eval-const-int conn tx a))]
              [else (values #f #f)]))
          (when k
            (case rev-op
              [(>=) (set! lo (max lo k)) (set! has-bound? #t)]
              [(>)  (if (= k I64_MAX) (set! empty? #t) (begin (set! lo (max lo (+ k 1))) (set! has-bound? #t)))]
              [(<=) (set! hi (min hi k)) (set! has-bound? #t)]
              [(<)  (if (= k I64_MIN) (set! empty? #t) (begin (set! hi (min hi (- k 1))) (set! has-bound? #t)))]))]
         ;; id IN (k1, k2, ...)
         [(expr-in-list a items #f)
          (when (and (is-pk-rowid-ref? a tdef alias-lc)
                     (andmap expr-is-const? items))
            (define ks (filter values (map (lambda (it) (eval-const-int conn tx it)) items)))
            (when (= (length ks) (length items))
              (define uniq-ks (remove-duplicates ks))
              (if (null? uniq-ks)
                  (set! empty? #t)
                  (set! exact-keys (if exact-keys
                                       (filter (lambda (x) (member x uniq-ks)) exact-keys)
                                       uniq-ks)))))]
         [_ (void)]))
     (cond
       [empty? '(empty)]
       [exact-keys
        (define filtered (if has-bound? (filter (lambda (k) (and (>= k lo) (<= k hi))) exact-keys) exact-keys))
        (cond
          [(null? filtered) '(empty)]
          [(= (length filtered) 1) (list 'point (car filtered))]
          [else (list 'points (sort filtered <))])]
       [has-bound?
        (cond
          [(> lo hi) '(empty)]
          [(= lo hi) (list 'point lo)]
          [else (list 'range lo hi)])]
       [else '(full)])]))

;; Evaluate whether a candidate secondary index `idef` can satisfy `conjuncts` via `kbtree-scan-range`.
;; Returns `(cons score plan)` or `#f`.
(define (plan-one-index conn tx tdef alias-lc idef conjuncts)
  (define specs (index-def-col-specs idef))
  (define cidxs (index-def-col-idxs idef))
  (cond
    [(null? specs) #f]
    [else
     (define spec0 (car specs))
     (define cidx0 (car cidxs))
     (define col0 (list-ref (table-def-cols tdef) cidx0))
     (define col0-lc (col-def-name-lc col0))
     (define col0-name (col-def-name col0))
     (define aff0 (col-def-affinity col0))
     (define idx-coll (index-col-spec-coll spec0))
     (define cu8 (coll->u8 idx-coll))
     (define desc? (index-col-spec-desc? spec0))
     (define eq-val #f)  ; #f or (box rval)
     (define in-vals #f) ; #f or (listof rval)
     (define sql-lo #f)  ; #f or (cons rval inclusive?)
     (define sql-hi #f)  ; #f or (cons rval inclusive?)
     (define empty? #f)

     (define (tighten-lo! v inc?)
       (if (not sql-lo)
           (set! sql-lo (cons v inc?))
           (let ([c (rval-cmp v (car sql-lo) idx-coll)])
             (cond
               [(> c 0) (set! sql-lo (cons v inc?))]
               [(= c 0) (set! sql-lo (cons (car sql-lo) (and (cdr sql-lo) inc?)))]))))

     (define (tighten-hi! v inc?)
       (if (not sql-hi)
           (set! sql-hi (cons v inc?))
           (let ([c (rval-cmp v (car sql-hi) idx-coll)])
             (cond
               [(< c 0) (set! sql-hi (cons v inc?))]
               [(= c 0) (set! sql-hi (cons (car sql-hi) (and (cdr sql-hi) inc?)))]))))

     (define (val-in-bounds? v)
       (and (or (not sql-lo)
                (let ([c (rval-cmp v (car sql-lo) idx-coll)])
                  (if (cdr sql-lo) (>= c 0) (> c 0))))
            (or (not sql-hi)
                (let ([c (rval-cmp v (car sql-hi) idx-coll)])
                  (if (cdr sql-hi) (<= c 0) (< c 0))))))

     (for ([conj (in-list conjuncts)])
       (match conj
         ;; col = const or const = col
         [(expr-bin '= a b)
          (define-values (a0 ac) (unwrap-expr-coll a))
          (define-values (b0 bc) (unwrap-expr-coll b))
          (define eff-coll (or ac bc 'binary))
          (when (eq? eff-coll idx-coll)
            (define const-e
              (cond
                [(and (is-table-col-ref? a0 col0-lc tdef alias-lc) (expr-is-const? b0)) b0]
                [(and (is-table-col-ref? b0 col0-lc tdef alias-lc) (expr-is-const? a0)) a0]
                [else #f]))
            (when const-e
              (define raw (eval-expr conn tx (try-rewrite-const-expr const-e) #f (hash)))
              (if (eq? raw 'null)
                  (set! empty? #t)
                  (let ([v (apply-column-affinity raw aff0)])
                    (if eq-val
                        (unless (= (rval-cmp (unbox eq-val) v idx-coll) 0)
                          (set! empty? #t))
                        (set! eq-val (box v)))))))]
         ;; col BETWEEN blo AND bhi
         [(expr-between a blo bhi #f)
          (when (and (eq? idx-coll 'binary)
                     (is-table-col-ref? a col0-lc tdef alias-lc)
                     (expr-is-const? blo)
                     (expr-is-const? bhi))
            (define rlo (eval-expr conn tx (try-rewrite-const-expr blo) #f (hash)))
            (define rhi (eval-expr conn tx (try-rewrite-const-expr bhi) #f (hash)))
            (if (or (eq? rlo 'null) (eq? rhi 'null))
                (set! empty? #t)
                (begin
                  (tighten-lo! (apply-column-affinity rlo aff0) #t)
                  (tighten-hi! (apply-column-affinity rhi aff0) #t))))]
         ;; col >= k, col > k, col <= k, col < k (and reversed)
         [(expr-bin op a b)
          #:when (memq op '(>= > <= <))
          (define-values (a0 ac) (unwrap-expr-coll a))
          (define-values (b0 bc) (unwrap-expr-coll b))
          (define eff-coll (or ac bc 'binary))
          (when (eq? eff-coll idx-coll)
            (define-values (rev-op const-e)
              (cond
                [(and (is-table-col-ref? a0 col0-lc tdef alias-lc) (expr-is-const? b0))
                 (values op b0)]
                [(and (is-table-col-ref? b0 col0-lc tdef alias-lc) (expr-is-const? a0))
                 (values (case op [(>=) '<=] [(>) '<] [(<=) '>=] [(<) '>]) a0)]
                [else (values #f #f)]))
            (when const-e
              (define raw (eval-expr conn tx (try-rewrite-const-expr const-e) #f (hash)))
              (if (eq? raw 'null)
                  (set! empty? #t)
                  (let ([v (apply-column-affinity raw aff0)])
                    (case rev-op
                      [(>=) (tighten-lo! v #t)]
                      [(>)  (tighten-lo! v #f)]
                      [(<=) (tighten-hi! v #t)]
                      [(<)  (tighten-hi! v #f)])))))]
         ;; col IN (v1, v2, ...)
         [(expr-in-list a items #f)
          (when (and (eq? idx-coll 'binary)
                     (is-table-col-ref? a col0-lc tdef alias-lc)
                     (andmap expr-is-const? items))
            (define raw-vs
              (for/list ([it (in-list items)])
                (eval-expr conn tx (try-rewrite-const-expr it) #f (hash))))
            (define non-null
              (for/list ([rv (in-list raw-vs)] #:unless (eq? rv 'null))
                (apply-column-affinity rv aff0)))
            ;; Deduplicate using idx-coll
            (define dedup
              (let loop ([vs non-null] [acc '()])
                (cond
                  [(null? vs) (reverse acc)]
                  [(ormap (lambda (s) (= (rval-cmp s (car vs) idx-coll) 0)) acc)
                   (loop (cdr vs) acc)]
                  [else (loop (cdr vs) (cons (car vs) acc))])))
            (if (null? dedup)
                (set! empty? #t)
                (set! in-vals
                      (if in-vals
                          (filter (lambda (x) (ormap (lambda (y) (= (rval-cmp x y idx-coll) 0)) dedup)) in-vals)
                          dedup))))]
         [_ (void)]))

     ;; Helper: check additional equality predicates on trailing columns of composite indexes
     (define (find-eq-for-col spec cidx)
       (define col (list-ref (table-def-cols tdef) cidx))
       (define clc (col-def-name-lc col))
       (define aff (col-def-affinity col))
       (define icoll (index-col-spec-coll spec))
       (for/first ([conj (in-list conjuncts)]
                   #:when (match conj
                            [(expr-bin '= a b)
                             (define-values (a0 ac) (unwrap-expr-coll a))
                             (define-values (b0 bc) (unwrap-expr-coll b))
                             (and (eq? (or ac bc 'binary) icoll)
                                  (or (and (is-table-col-ref? a0 clc tdef alias-lc) (expr-is-const? b0))
                                      (and (is-table-col-ref? b0 clc tdef alias-lc) (expr-is-const? a0))))]
                            [_ #f]))
         (match-define (expr-bin '= a b) conj)
         (define-values (a0 _ac) (unwrap-expr-coll a))
         (define-values (b0 _bc) (unwrap-expr-coll b))
         (define ce (if (is-table-col-ref? a0 clc tdef alias-lc) b0 a0))
         (define raw (eval-expr conn tx (try-rewrite-const-expr ce) #f (hash)))
         (if (eq? raw 'null) 'null (apply-column-affinity raw aff))))

     (define (encode-eq-prefix-bounds matched-cols)
       ;; matched-cols: non-empty list of (list spec rval col-name)
       (define init-cols (drop-right matched-cols 1))
       (define last-col (last matched-cols))
       (define pref-buf (br:make-mut (br:bytes-with-cap 32)))
       (for ([mc (in-list init-cols)])
         (match-define (list sp rv _cn) mc)
         (key-encode-val! pref-buf (racket->sqlval rv) (coll->u8 (index-col-spec-coll sp)) (index-col-spec-desc? sp)))
       (define pref-bs (sqlite-model-bytes->racket-bytes (br:read-val pref-buf)))
       (match-define (list lsp lrv _lcn) last-col)
       (define lcu8 (coll->u8 (index-col-spec-coll lsp)))
       (define ldesc? (index-col-spec-desc? lsp))
       (define lo-tail (sqlite-model-bytes->racket-bytes (key-encode-prefix-lo-with (racket->sqlval lrv) lcu8 ldesc?)))
       (define hi-tail (sqlite-model-bytes->racket-bytes (key-encode-prefix-hi-with (racket->sqlval lrv) lcu8 ldesc?)))
       (values (bytes-append pref-bs lo-tail) (bytes-append pref-bs hi-tail)))

     (cond
       [empty? (cons 1000 '(empty))]
       [eq-val
        (define v0 (unbox eq-val))
        (cond
          [(not (val-in-bounds? v0)) (cons 1000 '(empty))]
          [else
           ;; Extend match to trailing composite columns if present
           (define null-hit? #f)
           (define extra
             (let loop ([sps (cdr specs)] [cis (cdr cidxs)] [acc '()])
               (cond
                 [(null? sps) (reverse acc)]
                 [else
                  (define v (find-eq-for-col (car sps) (car cis)))
                  (cond
                    [(not v) (reverse acc)]
                    [(eq? v 'null) (set! null-hit? #t) (reverse acc)]
                    [else
                     (define cn (col-def-name (list-ref (table-def-cols tdef) (car cis))))
                     (loop (cdr sps) (cdr cis) (cons (list (car sps) v cn) acc))])])))
           (if null-hit?
               (cons 1000 '(empty))
               (let* ([matched (cons (list spec0 v0 col0-name) extra)]
                      [desc-str (string-join (for/list ([mc (in-list matched)])
                                               (format "~a=?" (caddr mc)))
                                             " AND ")]
                      [score (+ (if (index-def-unique? idef) 100 50) (length matched))])
                 (define-values (lo-bs hi-bs) (encode-eq-prefix-bounds matched))
                 (cons score (list 'idx-eq idef desc-str lo-bs hi-bs))))])]
       [in-vals
        (define filtered (filter val-in-bounds? in-vals))
        (cond
          [(null? filtered) (cons 1000 '(empty))]
          [(= (length filtered) 1)
           (define-values (lo-bs hi-bs) (encode-eq-prefix-bounds (list (list spec0 (car filtered) col0-name))))
           (cons (if (index-def-unique? idef) 100 50)
                 (list 'idx-eq idef (format "~a=?" col0-name) lo-bs hi-bs))]
          [else
           (define pairs
             (for/list ([v (in-list filtered)])
               (define-values (lo-bs hi-bs) (encode-eq-prefix-bounds (list (list spec0 v col0-name))))
               (cons lo-bs hi-bs)))
           (cons 40 (list 'idx-in idef (format "~a=?" col0-name) pairs))])]
       [(or sql-lo sql-hi)
        (define contra?
          (and sql-lo sql-hi
               (let ([c (rval-cmp (car sql-lo) (car sql-hi) idx-coll)])
                 (or (> c 0) (and (= c 0) (not (and (cdr sql-lo) (cdr sql-hi))))))))
        (define single-eq?
          (and sql-lo sql-hi
               (= (rval-cmp (car sql-lo) (car sql-hi) idx-coll) 0)
               (cdr sql-lo) (cdr sql-hi)))
        (cond
          [contra? (cons 1000 '(empty))]
          [single-eq?
           (define-values (lo-bs hi-bs) (encode-eq-prefix-bounds (list (list spec0 (car sql-lo) col0-name))))
           (cons (if (index-def-unique? idef) 100 50)
                 (list 'idx-eq idef (format "~a=?" col0-name) lo-bs hi-bs))]
          [else
           (define-values (lo-bs hi-bs)
             (if (not desc?)
                 (values
                  (if sql-lo
                      (sqlite-model-bytes->racket-bytes
                       (if (cdr sql-lo)
                           (key-encode-prefix-lo-with (racket->sqlval (car sql-lo)) cu8 #f)
                           (key-encode-prefix-hi-with (racket->sqlval (car sql-lo)) cu8 #f)))
                      #"\x10")
                  (if sql-hi
                      (sqlite-model-bytes->racket-bytes
                       (if (cdr sql-hi)
                           (key-encode-prefix-hi-with (racket->sqlval (car sql-hi)) cu8 #f)
                           (key-encode-prefix-lo-with (racket->sqlval (car sql-hi)) cu8 #f)))
                      #"\xFF\xFF\xFF\xFF"))
                 (values
                  (if sql-hi
                      (sqlite-model-bytes->racket-bytes
                       (if (cdr sql-hi)
                           (key-encode-prefix-lo-with (racket->sqlval (car sql-hi)) cu8 #t)
                           (key-encode-prefix-hi-with (racket->sqlval (car sql-hi)) cu8 #t)))
                      #"\x00")
                  (if sql-lo
                      (sqlite-model-bytes->racket-bytes
                       (if (cdr sql-lo)
                           (key-encode-prefix-hi-with (racket->sqlval (car sql-lo)) cu8 #t)
                           (key-encode-prefix-lo-with (racket->sqlval (car sql-lo)) cu8 #t)))
                      #"\xF9\xFF\xFF\xFF"))))
           (define desc-str
             (cond
               [(and sql-lo sql-hi) (format "~a>? AND ~a<?" col0-name col0-name)]
               [sql-lo              (format "~a>?" col0-name)]
               [else                (format "~a<?" col0-name)]))
           (cons (+ 20 (if (and sql-lo sql-hi) 10 0))
                 (list 'idx-range idef desc-str lo-bs hi-bs))])]
       [else #f])]))

;; Unified access planner choosing between INTEGER PRIMARY KEY, Secondary `kbtree` Index, or Full Scan!
(define (plan-table-access conn tx tdef alias-lc where-expr)
  (define pk-plan (plan-pk-access conn tx tdef alias-lc where-expr))
  (cond
    [(not (equal? pk-plan '(full))) pk-plan]
    [(not where-expr) '(full)]
    [else
     (define db (sql-conn-db conn))
     (define idxs (table-indexes-for-table db tdef))
     (cond
       [(null? idxs) '(full)]
       [else
        (define conjuncts (flatten-and-conjuncts where-expr))
        (define best #f) ; #f or (cons score plan)
        (for ([idef (in-list idxs)])
          (define cand (plan-one-index conn tx tdef alias-lc idef conjuncts))
          (when (and cand (or (not best) (> (car cand) (car best))))
            (set! best cand)))
        (if best (cdr best) '(full))])]))

;; Fetch rows from `tdef` using optimal Bedrock MVCC access method
;; (`tx-get` / `tx-scan-range` / secondary-index `kbtree-scan-range` / `tx-scan-all`)
(define (fetch-table-rows conn tx tdef alias-lc where-expr)
  (match (plan-table-access conn tx tdef alias-lc where-expr)
    ['(empty) '()]
    [(list 'point k)
     (define hit (get-table-row-by-key conn tx tdef k))
     (if hit (list hit) '())]
    [(list 'points ks)
     (filter values (for/list ([k (in-list ks)]) (get-table-row-by-key conn tx tdef k)))]
    [(list 'range lo hi)
     (scan-table-range conn tx tdef lo hi)]
    [(or (list 'idx-eq idef _desc lo-bs hi-bs)
         (list 'idx-range idef _desc lo-bs hi-bs))
     (define tx-idx (unbox (sql-conn-tx-idx conn)))
     (define rowids (kbtree-scan-rowids-in-tx tx-idx (index-def-name-lc idef) lo-bs hi-bs))
     (filter values (for/list ([rid (in-list rowids)]) (get-table-row-by-key conn tx tdef rid)))]
    [(list 'idx-in idef _desc pairs)
     (define tx-idx (unbox (sql-conn-tx-idx conn)))
     (define ilc (index-def-name-lc idef))
     (define seen (make-hash))
     (define rowids-rev '())
     (for ([p (in-list pairs)])
       (for ([rid (in-list (kbtree-scan-rowids-in-tx tx-idx ilc (car p) (cdr p)))])
         (unless (hash-has-key? seen rid)
           (hash-set! seen rid #t)
           (set! rowids-rev (cons rid rowids-rev)))))
     (filter values (for/list ([rid (in-list (reverse rowids-rev))]) (get-table-row-by-key conn tx tdef rid)))]
    ['(full)
     (scan-table-all conn tx tdef)]))

;; ============================================================================
;; 12. Row Environment & Expression Evaluator (Backed by `sqlite/value.rkt` & `sqlite/funcs.rkt`)
;; ============================================================================

;; col-desc: metadata for one column in a working row
(struct col-desc (tbl-alias-lc col-name col-name-lc affinity) #:transparent)

;; row-env:
;;   descs   : (vectorof col-desc?)
;;   vals    : (vectorof rval?)
;;   rowids  : (listof (cons tbl-alias-lc rowid))
;;   outer   : (or/c #f row-env?)         ; for correlated subqueries
;;   group   : (or/c #f (listof row-env?)); non-#f when evaluating aggregate/HAVING/SELECT over a group
(struct row-env (descs vals rowids outer group) #:transparent)

(define (make-table-row-env tdef alias-lc rowid val-vec [outer #f])
  (define descs
    (for/vector ([c (in-list (table-def-cols tdef))])
      (col-desc alias-lc (col-def-name c) (col-def-name-lc c) (col-def-affinity c))))
  (row-env descs val-vec (list (cons alias-lc rowid)) outer #f))

(define (make-virtual-row-env alias-lc col-names val-vec [outer #f])
  (define descs
    (for/vector ([cn (in-list col-names)])
      (col-desc alias-lc cn (string-downcase cn) 0)))
  (row-env descs val-vec '() outer #f))

(define (concat-row-envs left right [outer #f])
  (row-env (vector-append (row-env-descs left) (row-env-descs right))
           (vector-append (row-env-vals left) (row-env-vals right))
           (append (row-env-rowids left) (row-env-rowids right))
           outer
           #f))

(define (lookup-col-in-env env tbl-or-#f col-name)
  (define tlc (and tbl-or-#f (string-downcase tbl-or-#f)))
  (define clc (string-downcase col-name))
  (define hit
    (let search ([cur env])
      (cond
        [(not cur) #f]
        [else
         (define descs (row-env-descs cur))
         (define vals (row-env-vals cur))
         (define n (vector-length descs))
         (or
          ;; 1. Match regular columns
          (for/first ([i (in-range n)]
                      #:when (let ([d (vector-ref descs i)])
                               (and (string=? (col-desc-col-name-lc d) clc)
                                    (or (not tlc) (string=? (col-desc-tbl-alias-lc d) tlc)))))
            (cons (vector-ref vals i) (col-desc-affinity (vector-ref descs i))))
          ;; 2. Match implicit rowid / _rowid_ / oid
          (and (member clc '("rowid" "_rowid_" "oid"))
               (let ([rids (row-env-rowids cur)])
                 (cond
                   [tlc
                    (define p (assoc tlc rids))
                    (and p (cons (cdr p) 3))]
                   [(= (length rids) 1)
                    (cons (cdar rids) 3)]
                   [else #f])))
          ;; 3. Search outer correlated environment
          (search (row-env-outer cur)))])))
  (unless hit
    (raise-sql-error 'error "no such column: ~a"
                     (if tbl-or-#f (format "~a.~a" tbl-or-#f col-name) col-name)))
  (values (car hit) (cdr hit)))

;; Check if expression is a bare/qualified column reference (for affinity hints)
(define (expr-col-affinity env e)
  (match e
    [(expr-col tbl col)
     (with-handlers ([exn:fail:sql? (lambda (_) 0)])
       (define-values (_v aff) (lookup-col-in-env env tbl col))
       aff)]
    [_ 0]))

;; Coerce string to numeric for arithmetic if it looks like a float
(define (arith-operand->sqlval v)
  (cond
    [(eq? v 'null) (SqlNull)]
    [(exact-integer? v) (SqlInt (br:wrap-int v 64 #t))]
    [(flonum? v) (SqlReal v)]
    [(string? v)
     (define t (string-trim v))
     (cond
       [(regexp-match? #px"^[+-]?[0-9]+(\\.[0-9]*|[eE][+-]?[0-9]+)" t)
        (SqlReal (exact->inexact (or (string->number (car (regexp-match #px"^[+-]?([0-9]+(\\.[0-9]*)?|\\.[0-9]+)([eE][+-]?[0-9]+)?" t))) 0.0)))]
       [(regexp-match? #px"^[+-]?\\.[0-9]+" t)
        (SqlReal (exact->inexact (or (string->number (car (regexp-match #px"^[+-]?\\.[0-9]+([eE][+-]?[0-9]+)?" t))) 0.0)))]
       [else (racket->sqlval v)])]
    [else (racket->sqlval v)]))

;; SQLite GLOB matching (case-sensitive `*`, `?`, `[abc]`)
(define (sql-glob-match? str pat)
  (define sl (string-length str))
  (define pl (string-length pat))
  (let loop ([si 0] [pi 0])
    (cond
      [(= pi pl) (= si sl)]
      [(char=? (string-ref pat pi) #\*)
       (or (loop si (+ pi 1))
           (and (< si sl) (loop (+ si 1) pi)))]
      [(= si sl) #f]
      [(char=? (string-ref pat pi) #\?)
       (loop (+ si 1) (+ pi 1))]
      [(char=? (string-ref pat pi) #\[)
       (define close-idx
         (let find-c ([j (+ pi 1)])
           (cond
             [(>= j pl) #f]
             [(and (char=? (string-ref pat j) #\]) (> j (+ pi 1))) j]
             [else (find-c (+ j 1))])))
       (if (not close-idx)
           (and (char=? (string-ref str si) #\[) (loop (+ si 1) (+ pi 1)))
           (let* ([sc (string-ref str si)]
                  [neg? (and (< (+ pi 1) close-idx) (char=? (string-ref pat (+ pi 1)) #\^))]
                  [start (if neg? (+ pi 2) (+ pi 1))]
                  [hit?
                   (let cloop ([j start])
                     (cond
                       [(>= j close-idx) #f]
                       [(and (< (+ j 2) close-idx) (char=? (string-ref pat (+ j 1)) #\-))
                        (if (and (char>=? sc (string-ref pat j)) (char<=? sc (string-ref pat (+ j 2))))
                            #t
                            (cloop (+ j 3)))]
                       [(char=? sc (string-ref pat j)) #t]
                       [else (cloop (+ j 1))]))])
             (and (if neg? (not hit?) hit?) (loop (+ si 1) (+ close-idx 1)))))]
      [(char=? (string-ref str si) (string-ref pat pi))
       (loop (+ si 1) (+ pi 1))]
      [else #f])))

;; LIKE with custom ESCAPE character (standard 2-arg LIKE calls Bedrock `sql-like`!)
(define (sql-like-escape-match? str pat esc-char)
  (define s (string-downcase str))
  (define p (string-downcase pat))
  (define sl (string-length s))
  (define pl (string-length p))
  (let loop ([si 0] [pi 0])
    (cond
      [(= pi pl) (= si sl)]
      [(char=? (string-ref p pi) esc-char)
       (if (< (+ pi 1) pl)
           (and (< si sl)
                (char=? (string-ref s si) (string-ref p (+ pi 1)))
                (loop (+ si 1) (+ pi 2)))
           #f)]
      [(char=? (string-ref p pi) #\%)
       (or (loop si (+ pi 1))
           (and (< si sl) (loop (+ si 1) pi)))]
      [(= si sl) #f]
      [(char=? (string-ref p pi) #\_)
       (loop (+ si 1) (+ pi 1))]
      [(char=? (string-ref s si) (string-ref p pi))
       (loop (+ si 1) (+ pi 1))]
      [else #f])))

;; 3-valued SQL NOT
(define (sql-not-val v)
  (cond
    [(eq? v 'null) 'null]
    [(rval-truthy? v) 0]
    [else 1]))

;; Detect whether an expression contains an aggregate call (excluding nested subqueries!)
(define (is-agg-call-expr? e)
  (and (expr-call? e)
       (let ([fn (expr-call-name-lc e)]
             [argc (length (expr-call-args e))])
         (or (string=? fn "count")
             (string=? fn "sum")
             (string=? fn "total")
             (string=? fn "avg")
             (string=? fn "group_concat")
             (and (or (string=? fn "min") (string=? fn "max")) (= argc 1))))))

(define (expr-has-aggregate? e)
  (match e
    [(? is-agg-call-expr?) #t]
    [(expr-call _ args _ _ filt)
     (or (ormap expr-has-aggregate? args) (and filt (expr-has-aggregate? filt)))]
    [(expr-unary _ a) (expr-has-aggregate? a)]
    [(expr-bin _ a b) (or (expr-has-aggregate? a) (expr-has-aggregate? b))]
    [(expr-is a b _) (or (expr-has-aggregate? a) (expr-has-aggregate? b))]
    [(expr-between a b c _) (or (expr-has-aggregate? a) (expr-has-aggregate? b) (expr-has-aggregate? c))]
    [(expr-in-list a items _) (or (expr-has-aggregate? a) (ormap expr-has-aggregate? items))]
    [(expr-in-subquery a _ _) (expr-has-aggregate? a)]
    [(expr-like a b c _ _) (or (expr-has-aggregate? a) (expr-has-aggregate? b) (and c (expr-has-aggregate? c)))]
    [(expr-case base pairs el)
     (or (and base (expr-has-aggregate? base))
         (ormap (lambda (p) (or (expr-has-aggregate? (car p)) (expr-has-aggregate? (cdr p)))) pairs)
         (and el (expr-has-aggregate? el)))]
    [(expr-cast a _) (expr-has-aggregate? a)]
    [(expr-collate a _) (expr-has-aggregate? a)]
    [_ #f]))

;; Evaluate an aggregate call over `group-rows` using Bedrock `sqlite/funcs.rkt`!
(define (eval-agg-call conn tx e env ctes)
  (define fn (expr-call-name-lc e))
  (define args (expr-call-args e))
  (define dist? (expr-call-distinct? e))
  (define star? (expr-call-star? e))
  (define filt (expr-call-filter-expr e))
  (define raw-rows (or (and env (row-env-group env)) (if env (list env) '())))
  ;; Apply optional FILTER (WHERE ...) clause
  (define rows
    (if filt
        (filter (lambda (r) (rval-truthy? (eval-expr conn tx filt r ctes))) raw-rows)
        raw-rows))
  ;; Optional DISTINCT dedup helper (using Bedrock `sql-val-cmp`)
  (define seen-vals '())
  (define (seen-before? rv)
    (if (ormap (lambda (s) (= (rval-cmp s rv) 0)) seen-vals)
        #t
        (begin (set! seen-vals (cons rv seen-vals)) #f)))
  (cond
    [(and (string=? fn "count") star?)
     (define st (br:make-mut (agg-count-star-init)))
     (for ([_r (in-list rows)])
       (agg-count-star-step st))
     (sqlval->racket (agg-count-star-final st))]
    [(string=? fn "count")
     (unless (= (length args) 1) (raise-sql-error 'error "count() expects 1 argument"))
     (define st (br:make-mut (agg-count-init)))
     (for ([r (in-list rows)])
       (define v (eval-expr conn tx (car args) r ctes))
       (when (or (not dist?) (and (not (eq? v 'null)) (not (seen-before? v))))
         (agg-count-step st (racket->sqlval v))))
     (sqlval->racket (agg-count-final st))]
    [(string=? fn "sum")
     (unless (= (length args) 1) (raise-sql-error 'error "sum() expects 1 argument"))
     (define st (br:make-mut (agg-sum-init)))
     (for ([r (in-list rows)])
       (define v (eval-expr conn tx (car args) r ctes))
       (when (or (not dist?) (and (not (eq? v 'null)) (not (seen-before? v))))
         (agg-sum-step st (racket->sqlval v))))
     (sqlval->racket (agg-sum-final st))]
    [(string=? fn "total")
     (unless (= (length args) 1) (raise-sql-error 'error "total() expects 1 argument"))
     (define st (br:make-mut (agg-total-init)))
     (for ([r (in-list rows)])
       (define v (eval-expr conn tx (car args) r ctes))
       (when (or (not dist?) (and (not (eq? v 'null)) (not (seen-before? v))))
         (agg-total-step st (racket->sqlval v))))
     (sqlval->racket (agg-total-final st))]
    [(string=? fn "avg")
     (unless (= (length args) 1) (raise-sql-error 'error "avg() expects 1 argument"))
     (define st (br:make-mut (agg-avg-init)))
     (for ([r (in-list rows)])
       (define v (eval-expr conn tx (car args) r ctes))
       (when (or (not dist?) (and (not (eq? v 'null)) (not (seen-before? v))))
         (agg-avg-step st (racket->sqlval v))))
     (sqlval->racket (agg-avg-final st))]
    [(string=? fn "min")
     (define st (br:make-mut (agg-min-init)))
     (for ([r (in-list rows)])
       (define v (eval-expr conn tx (car args) r ctes))
       (agg-min-step st (racket->sqlval v)))
     (sqlval->racket (agg-min-final st))]
    [(string=? fn "max")
     (define st (br:make-mut (agg-max-init)))
     (for ([r (in-list rows)])
       (define v (eval-expr conn tx (car args) r ctes))
       (agg-max-step st (racket->sqlval v)))
     (sqlval->racket (agg-max-final st))]
    [(string=? fn "group_concat")
     (cond
       [(= (length args) 1)
        (define st (br:make-mut (agg-group-concat1-init)))
        (for ([r (in-list rows)])
          (define v (eval-expr conn tx (car args) r ctes))
          (when (or (not dist?) (and (not (eq? v 'null)) (not (seen-before? v))))
            (agg-group-concat1-step st (racket->sqlval v))))
        (sqlval->racket (agg-group-concat1-final st))]
       [(= (length args) 2)
        (define st (br:make-mut (agg-group-concat-init)))
        (for ([r (in-list rows)])
          (define v (eval-expr conn tx (car args) r ctes))
          (define sep (eval-expr conn tx (cadr args) r ctes))
          (when (or (not dist?) (and (not (eq? v 'null)) (not (seen-before? v))))
            (agg-group-concat-step st (racket->sqlval v) (racket->sqlval sep))))
        (sqlval->racket (agg-group-concat-final st))]
       [else (raise-sql-error 'error "group_concat() expects 1 or 2 arguments")])]
    [else (raise-sql-error 'error "unknown aggregate function: ~a" fn)]))

;; Evaluate a scalar SQL function using Bedrock `sqlite/funcs.rkt`!
(define (eval-scalar-call fn args)
  (define argc (length args))
  (define svs (map racket->sqlval args))
  (define (arg i) (list-ref svs i))
  (define (check-argc . allowed)
    (unless (member argc allowed)
      (raise-sql-error 'error "wrong number of arguments to function ~a()" fn)))
  (sqlval->racket
   (cond
     [(string=? fn "abs")       (check-argc 1) (sql-abs (arg 0))]
     [(string=? fn "length")    (check-argc 1) (sql-length (arg 0))]
     [(string=? fn "lower")     (check-argc 1) (sql-lower (arg 0))]
     [(string=? fn "upper")     (check-argc 1) (sql-upper (arg 0))]
     [(or (string=? fn "substr") (string=? fn "substring"))
      (check-argc 2 3)
      (if (= argc 2) (sql-substr2 (arg 0) (arg 1)) (sql-substr (arg 0) (arg 1) (arg 2)))]
     [(string=? fn "trim")
      (check-argc 1 2)
      (if (= argc 1) (sql-trim-space (arg 0)) (sql-trim (arg 0) (arg 1)))]
     [(string=? fn "ltrim")
      (check-argc 1 2)
      (if (= argc 1) (sql-ltrim-space (arg 0)) (sql-ltrim (arg 0) (arg 1)))]
     [(string=? fn "rtrim")
      (check-argc 1 2)
      (if (= argc 1) (sql-rtrim-space (arg 0)) (sql-rtrim (arg 0) (arg 1)))]
     [(string=? fn "replace")   (check-argc 3) (sql-replace (arg 0) (arg 1) (arg 2))]
     [(string=? fn "instr")     (check-argc 2) (sql-instr (arg 0) (arg 1))]
     [(string=? fn "typeof")    (check-argc 1) (sql-typeof (arg 0))]
     [(string=? fn "ifnull")    (check-argc 2) (sql-ifnull (arg 0) (arg 1))]
     [(string=? fn "coalesce")
      (when (< argc 2) (raise-sql-error 'error "coalesce() requires at least 2 arguments"))
      (let loop ([acc (sql-ifnull (car svs) (cadr svs))] [rest (cddr svs)])
        (if (null? rest) acc (loop (sql-ifnull acc (car rest)) (cdr rest))))]
     [(string=? fn "nullif")    (check-argc 2) (sql-nullif (arg 0) (arg 1))]
     [(string=? fn "iif")       (check-argc 3) (sql-iif (arg 0) (arg 1) (arg 2))]
     [(string=? fn "round")
      (check-argc 1 2)
      (if (= argc 1) (sql-round1 (arg 0)) (sql-round (arg 0) (arg 1)))]
     [(string=? fn "sign")      (check-argc 1) (sql-sign (arg 0))]
     [(string=? fn "hex")       (check-argc 1) (sql-hex (arg 0))]
     [(string=? fn "unicode")   (check-argc 1) (sql-unicode (arg 0))]
     [(string=? fn "char")
      (if (= argc 0)
          (SqlText (br:bytes-empty))
          (let loop ([acc (sql-char1 (car svs))] [rest (cdr svs)])
            (if (null? rest) acc (loop (sql-val-concat acc (sql-char1 (car rest))) (cdr rest)))))]
     [(string=? fn "min")
      (when (< argc 2) (raise-sql-error 'error "scalar min() requires at least 2 arguments"))
      (let loop ([acc (sql-min2 (car svs) (cadr svs))] [rest (cddr svs)])
        (if (null? rest) acc (loop (sql-min2 acc (car rest)) (cdr rest))))]
     [(string=? fn "max")
      (when (< argc 2) (raise-sql-error 'error "scalar max() requires at least 2 arguments"))
      (let loop ([acc (sql-max2 (car svs) (cadr svs))] [rest (cddr svs)])
        (if (null? rest) acc (loop (sql-max2 acc (car rest)) (cdr rest))))]
     [(string=? fn "like")
      (check-argc 2 3)
      (if (= argc 2)
          (sql-like (arg 0) (arg 1))
          (let ([p (car args)] [s (cadr args)] [e (caddr args)])
            (if (or (eq? p 'null) (eq? s 'null) (eq? e 'null))
                (SqlNull)
                (let ([es (format-sql-cell e)])
                  (if (= (string-length es) 1)
                      (SqlInt (if (sql-like-escape-match? (format-sql-cell s) (format-sql-cell p) (string-ref es 0)) 1 0))
                      (raise-sql-error 'error "ESCAPE expression must be a single character"))))))]
     [(string=? fn "random")    (check-argc 0) (sql-random-os)]
     [(string=? fn "unixepoch") (check-argc 0) (sql-unixepoch-os)]
     [(string=? fn "zeroblob")
      (check-argc 1)
      (define n (max 0 (sql-val-to-i64 (arg 0))))
      (SqlBlob (racket-bytes->sqlite-model-bytes (make-bytes n 0)))]
     [(string=? fn "printf")
      ;; Basic support if ever encountered
      (if (null? args) (SqlNull) (arg 0))]
     [else (raise-sql-error 'error "no such function: ~a" fn)])))

;; Compare two values applying column affinity if one side is a column reference
(define (eval-sql-cmp-op op lv rv laff raff [coll 'binary])
  (cond
    [(or (eq? lv 'null) (eq? rv 'null)) 'null]
    [else
     (define lv2 (if (and (= laff 0) (> raff 0)) (apply-column-affinity lv raff) lv))
     (define rv2 (if (and (= raff 0) (> laff 0)) (apply-column-affinity rv laff) rv))
     (define sa (racket->sqlval lv2))
     (define sb (racket->sqlval rv2))
     (if (eq? coll 'binary)
         (sqlval->racket
          (case op
            [(=)  (sql-val-sql-eq sa sb)]
            [(!=) (sql-val-sql-ne sa sb)]
            [(<)  (sql-val-sql-lt sa sb)]
            [(<=) (sql-val-sql-le sa sb)]
            [(>)  (sql-val-sql-gt sa sb)]
            [(>=) (sql-val-sql-ge sa sb)]))
         (let ([c (rval-cmp lv2 rv2 coll)])
           (if (case op
                 [(=)  (= c 0)]
                 [(!=) (not (= c 0))]
                 [(<)  (< c 0)]
                 [(<=) (<= c 0)]
                 [(>)  (> c 0)]
                 [(>=) (>= c 0)])
               1 0)))]))

(define (eval-expr conn tx e env ctes [coll 'binary])
  (match e
    [(expr-lit v) v]
    [(expr-col tbl col)
     (define-values (v _aff) (lookup-col-in-env env tbl col))
     v]
    [(expr-collate inner c)
     (eval-expr conn tx inner env ctes c)]
    [(expr-unary op a)
     (define av (eval-expr conn tx a env ctes))
     (case op
       [(not) (sql-not-val av)]
       [(+)   av]
       [(-)   (if (eq? av 'null) 'null (sqlval->racket (sql-val-neg (arith-operand->sqlval av))))]
       [(~)   (if (eq? av 'null) 'null (br:bitnot (sql-val-to-i64 (racket->sqlval av)) 64 #t))])]
    [(expr-bin 'and l r)
     (define lv (eval-expr conn tx l env ctes))
     (cond
       [(and (not (eq? lv 'null)) (not (rval-truthy? lv))) 0]
       [else
        (define rv (eval-expr conn tx r env ctes))
        (cond
          [(and (not (eq? rv 'null)) (not (rval-truthy? rv))) 0]
          [(or (eq? lv 'null) (eq? rv 'null)) 'null]
          [else 1])])]
    [(expr-bin 'or l r)
     (define lv (eval-expr conn tx l env ctes))
     (cond
       [(and (not (eq? lv 'null)) (rval-truthy? lv)) 1]
       [else
        (define rv (eval-expr conn tx r env ctes))
        (cond
          [(and (not (eq? rv 'null)) (rval-truthy? rv)) 1]
          [(or (eq? lv 'null) (eq? rv 'null)) 'null]
          [else 0])])]
    [(expr-bin op l r)
     #:when (memq op '(= != < <= > >=))
     ;; Determine collation if either side has explicit COLLATE
     (define eff-coll
       (cond
         [(expr-collate? l) (expr-collate-coll l)]
         [(expr-collate? r) (expr-collate-coll r)]
         [else coll]))
     (define lv (eval-expr conn tx l env ctes eff-coll))
     (define rv (eval-expr conn tx r env ctes eff-coll))
     (define laff (if env (expr-col-affinity env l) 0))
     (define raff (if env (expr-col-affinity env r) 0))
     (eval-sql-cmp-op op lv rv laff raff eff-coll)]
    [(expr-bin op l r)
     #:when (memq op '(+ - * / %))
     ;; Try Bedrock `sqlite/rewrite.rkt` constant folding on literal ops
     (define e2 (try-rewrite-const-expr e))
     (if (expr-lit? e2)
         (expr-lit-val e2)
         (let ([lv (eval-expr conn tx l env ctes)]
               [rv (eval-expr conn tx r env ctes)])
           (if (or (eq? lv 'null) (eq? rv 'null))
               'null
               (let ([sa (arith-operand->sqlval lv)]
                     [sb (arith-operand->sqlval rv)])
                 (sqlval->racket
                  (case op
                    [(+) (sql-val-add sa sb)]
                    [(-) (sql-val-sub sa sb)]
                    [(*) (sql-val-mul sa sb)]
                    [(/) (sql-val-div sa sb)]
                    [(%) (sql-val-rem sa sb)]))))))]
    [(expr-bin 'concat l r)
     (define lv (eval-expr conn tx l env ctes))
     (define rv (eval-expr conn tx r env ctes))
     (if (or (eq? lv 'null) (eq? rv 'null))
         'null
         (let ([sa (if (flonum? lv) (SqlText (str->model-bytes (format-sqlite-float lv))) (racket->sqlval lv))]
               [sb (if (flonum? rv) (SqlText (str->model-bytes (format-sqlite-float rv))) (racket->sqlval rv))])
           (sqlval->racket (sql-val-concat sa sb))))]
    [(expr-bin op l r)
     #:when (memq op '(bitand bitor shl shr))
     (define lv (eval-expr conn tx l env ctes))
     (define rv (eval-expr conn tx r env ctes))
     (if (or (eq? lv 'null) (eq? rv 'null))
         'null
         (let ([ai (sql-val-to-i64 (racket->sqlval lv))]
               [bi (sql-val-to-i64 (racket->sqlval rv))])
           (case op
             [(bitand) (br:bitand ai bi 64 #t)]
             [(bitor)  (br:bitor ai bi 64 #t)]
             [(shl)    (if (or (< bi 0) (>= bi 64)) 0 (br:shl ai bi 64 #t))]
             [(shr)    (if (or (< bi 0) (>= bi 64)) (if (< ai 0) -1 0) (br:shr ai bi 64 #t))])))]
    [(expr-is l r neg?)
     (define lv (eval-expr conn tx l env ctes))
     (define rv (eval-expr conn tx r env ctes))
     (define same?
       (cond
         [(and (eq? lv 'null) (eq? rv 'null)) #t]
         [(or (eq? lv 'null) (eq? rv 'null)) #f]
         [else (= (rval-cmp lv rv coll) 0)]))
     (if (if neg? (not same?) same?) 1 0)]
    [(expr-between a blo bhi neg?)
     (define av (eval-expr conn tx a env ctes))
     (define lov (eval-expr conn tx blo env ctes))
     (define hiv (eval-expr conn tx bhi env ctes))
     (define aff (if env (expr-col-affinity env a) 0))
     (define ge (eval-sql-cmp-op '>= av lov aff 0 coll))
     (define le (eval-sql-cmp-op '<= av hiv aff 0 coll))
     (define inside
       (cond
         [(or (equal? ge 0) (equal? le 0)) 0]
         [(or (eq? ge 'null) (eq? le 'null)) 'null]
         [else 1]))
     (if neg? (sql-not-val inside) inside)]
    [(expr-in-list a items neg?)
     (define av (eval-expr conn tx a env ctes))
     (define aff (if env (expr-col-affinity env a) 0))
     (define res
       (cond
         [(null? items) 0]
         [(eq? av 'null) 'null]
         [else
          (let loop ([its items] [saw-null? #f])
            (cond
              [(null? its) (if saw-null? 'null 0)]
              [else
               (define iv (eval-expr conn tx (car its) env ctes))
               (cond
                 [(eq? iv 'null) (loop (cdr its) #t)]
                 [(equal? (eval-sql-cmp-op '= av iv aff 0 coll) 1) 1]
                 [else (loop (cdr its) saw-null?)])]))]))
     (if neg? (sql-not-val res) res)]
    [(expr-in-subquery a q neg?)
     (define av (eval-expr conn tx a env ctes))
     (define aff (if env (expr-col-affinity env a) 0))
     (define-values (_cols rows) (eval-query conn tx q ctes env))
     (define res
       (cond
         [(null? rows) 0]
         [(eq? av 'null) 'null]
         [else
          (let loop ([rs rows] [saw-null? #f])
            (cond
              [(null? rs) (if saw-null? 'null 0)]
              [else
               (define iv (caar rs))
               (cond
                 [(eq? iv 'null) (loop (cdr rs) #t)]
                 [(equal? (eval-sql-cmp-op '= av iv aff 0 coll) 1) 1]
                 [else (loop (cdr rs) saw-null?)])]))]))
     (if neg? (sql-not-val res) res)]
    [(expr-like a pat esc neg? glob?)
     (define av (eval-expr conn tx a env ctes))
     (define pv (eval-expr conn tx pat env ctes))
     (define ev (if esc (eval-expr conn tx esc env ctes) #f))
     (define res
       (cond
         [(or (eq? av 'null) (eq? pv 'null) (eq? ev 'null)) 'null]
         [glob?
          (if (sql-glob-match? (format-sql-cell av) (format-sql-cell pv)) 1 0)]
         [esc
          (define es (format-sql-cell ev))
          (unless (= (string-length es) 1)
            (raise-sql-error 'error "ESCAPE expression must be a single character"))
          (if (sql-like-escape-match? (format-sql-cell av) (format-sql-cell pv) (string-ref es 0)) 1 0)]
         [else
          ;; Standard SQLite LIKE via Bedrock `sqlite/funcs.rkt` `sql-like` (pattern first, str second!)
          (sqlval->racket (sql-like (racket->sqlval pv) (racket->sqlval av)))]))
     (if neg? (sql-not-val res) res)]
    [(expr-case base pairs else-e)
     (if base
         (let ([bv (eval-expr conn tx base env ctes)])
           (if (eq? bv 'null)
               (if else-e (eval-expr conn tx else-e env ctes) 'null)
               (let loop ([ps pairs])
                 (cond
                   [(null? ps) (if else-e (eval-expr conn tx else-e env ctes) 'null)]
                   [else
                    (define wv (eval-expr conn tx (caar ps) env ctes))
                    (if (and (not (eq? wv 'null)) (= (rval-cmp bv wv coll) 0))
                        (eval-expr conn tx (cdar ps) env ctes)
                        (loop (cdr ps)))]))))
         (let loop ([ps pairs])
           (cond
             [(null? ps) (if else-e (eval-expr conn tx else-e env ctes) 'null)]
             [(rval-truthy? (eval-expr conn tx (caar ps) env ctes))
              (eval-expr conn tx (cdar ps) env ctes)]
             [else (loop (cdr ps))])))]
    [(expr-cast a type-name)
     (define av (eval-expr conn tx a env ctes))
     (if (eq? av 'null)
         'null
         (let ([aff (type-name->affinity type-name)])
           (case aff
             [(0) ; BLOB
              (cond
                [(bytes? av) av]
                [(string? av) (string->bytes/utf-8 av)]
                [(flonum? av) (string->bytes/utf-8 (format-sqlite-float av))]
                [else (sqlite-model-bytes->racket-bytes (sql-val-to-text (racket->sqlval av)))])]
             [(1) ; TEXT
              (if (flonum? av)
                  (format-sqlite-float av)
                  (bytes->string/utf-8 (sqlite-model-bytes->racket-bytes (sql-val-to-text (racket->sqlval av))) #\uFFFD))]
             [(3) ; INTEGER
              (sql-val-to-i64 (racket->sqlval av))]
             [(4) ; REAL
              (sql-val-to-f64 (racket->sqlval av))]
             [(2) ; NUMERIC
              (define f (sql-val-to-f64 (racket->sqlval av)))
              (define i (sql-val-to-i64 (racket->sqlval av)))
              (if (= (exact->inexact i) f) i f)])))]
    [(expr-exists q neg?)
     (define-values (_cols rows) (eval-query conn tx q ctes env))
     (define has? (not (null? rows)))
     (if (if neg? (not has?) has?) 1 0)]
    [(expr-subquery q)
     (define-values (_cols rows) (eval-query conn tx q ctes env))
     (if (null? rows) 'null (caar rows))]
    [(? is-agg-call-expr?)
     (eval-agg-call conn tx e env ctes)]
    [(expr-call fn args _dist? _star? _filt)
     (define vals (for/list ([a (in-list args)]) (eval-expr conn tx a env ctes)))
     (eval-scalar-call fn vals)]))

;; ============================================================================
;; 13. Query Execution Engine (`SELECT`, `JOIN`, `GROUP BY`, `HAVING`, `ORDER BY`,
;;     `LIMIT`/`OFFSET`, `UNION`/`INTERSECT`/`EXCEPT`, `WITH` CTEs, `sqlite_master`)
;; ============================================================================

;; Evaluate `sqlite_master` / `sqlite_schema` virtual table
(define (eval-sqlite-master conn alias-lc outer-env)
  (define db (sql-conn-db conn))
  (define col-names '("type" "name" "tbl_name" "rootpage" "sql"))
  (define tbls (sort (hash-values (sql-db-catalog db)) < #:key table-def-id))
  (define tbl-rows
    (for/list ([t (in-list tbls)])
      (make-virtual-row-env alias-lc col-names
                            (vector "table" (table-def-name t) (table-def-name t)
                                    (+ 2 (table-def-id t)) (table-def-sql-text t))
                            outer-env)))
  (define idxs (sort (hash-values (sql-db-indexes db)) string<? #:key index-def-name))
  (define idx-rows
    (for/list ([ix (in-list idxs)] [k (in-naturals)])
      (make-virtual-row-env alias-lc col-names
                            (vector "index" (index-def-name ix) (index-def-table-name ix)
                                    (+ 100 k) (index-def-sql-text ix))
                            outer-env)))
  (define descs (for/vector ([cn (in-list col-names)]) (col-desc alias-lc cn cn 1)))
  (values descs (append tbl-rows idx-rows)))

;; Evaluate a FROM tree; returns `(values col-descs-vector (listof row-env?))`.
;; Passes `where-hint` down to single base tables so Bedrock `tx-get` / `tx-scan-range` are used!
(define (eval-from conn tx from-node ctes outer-env [where-hint #f])
  (match from-node
    [(from-table name alias-or-#f)
     (define tlc (string-downcase name))
     (define alc (string-downcase (or alias-or-#f name)))
     (cond
       [(or (string=? tlc "sqlite_master") (string=? tlc "sqlite_schema"))
        (eval-sqlite-master conn alc outer-env)]
       [(hash-ref ctes tlc #f)
        => (lambda (cte-entry)
             (match-define (cons col-names rows) cte-entry)
             (define descs (for/vector ([cn (in-list col-names)])
                             (col-desc alc cn (string-downcase cn) 0)))
             (define envs
               (for/list ([r (in-list rows)])
                 (row-env descs (list->vector r) '() outer-env #f)))
             (values descs envs))]
       [else
        (define tdef (hash-ref (sql-db-catalog (sql-conn-db conn)) tlc #f))
        (unless tdef
          (raise-sql-error 'error "no such table: ~a" name))
        (define pairs (fetch-table-rows conn tx tdef alc where-hint))
        (define descs
          (for/vector ([c (in-list (table-def-cols tdef))])
            (col-desc alc (col-def-name c) (col-def-name-lc c) (col-def-affinity c))))
        (define envs
          (for/list ([p (in-list pairs)])
            (row-env descs (cdr p) (list (cons alc (car p))) outer-env #f)))
        (values descs envs)])]
    [(from-subquery q alias-or-#f)
     (define alc (string-downcase (or alias-or-#f "__subq")))
     (define-values (col-names rows) (eval-query conn tx q ctes outer-env))
     (define descs (for/vector ([cn (in-list col-names)])
                     (col-desc alc cn (string-downcase cn) 0)))
     (define envs
       (for/list ([r (in-list rows)])
         (row-env descs (list->vector r) '() outer-env #f)))
     (values descs envs)]
    [(from-join kind left-node right-node on-expr using-cols natural?)
     (define-values (ldescs lrows) (eval-from conn tx left-node ctes outer-env #f))
     (define-values (rdescs rrows) (eval-from conn tx right-node ctes outer-env #f))
     ;; Determine join key columns for NATURAL JOIN or USING(...)
     (define eff-using
       (cond
         [natural?
          (define rnames (for/list ([d (in-vector rdescs)]) (col-desc-col-name-lc d)))
          (remove-duplicates
           (for/list ([d (in-vector ldescs)] #:when (member (col-desc-col-name-lc d) rnames))
             (col-desc-col-name-lc d)))]
         [using-cols (map string-downcase using-cols)]
         [else #f]))
     (define (make-null-right)
       (row-env rdescs (make-vector (vector-length rdescs) 'null) '() outer-env #f))
     (define combined-descs (vector-append ldescs rdescs))
     ;; If USING / NATURAL, coalesce duplicate right columns out of the output descs
     (define drop-right-idxs
       (if eff-using
           (for/list ([i (in-range (vector-length rdescs))]
                      #:when (member (col-desc-col-name-lc (vector-ref rdescs i)) eff-using))
             i)
           '()))
     (define (project-join-row combined)
       (if (null? drop-right-idxs)
           combined
           (let* ([ln (vector-length ldescs)]
                  [rn (vector-length rdescs)]
                  [keep-r (for/list ([i (in-range rn)] #:unless (member i drop-right-idxs)) i)]
                  [new-descs (for/vector ([idx (in-list (append (build-list ln values)
                                                                (map (lambda (i) (+ ln i)) keep-r)))])
                               (vector-ref (row-env-descs combined) idx))]
                  [new-vals (for/vector ([idx (in-list (append (build-list ln values)
                                                               (map (lambda (i) (+ ln i)) keep-r)))])
                              (vector-ref (row-env-vals combined) idx))])
             (row-env new-descs new-vals (row-env-rowids combined) outer-env #f))))
     (define out-descs
       (if (null? drop-right-idxs)
           combined-descs
           (let* ([ln (vector-length ldescs)]
                  [rn (vector-length rdescs)]
                  [keep-r (for/list ([i (in-range rn)] #:unless (member i drop-right-idxs)) i)])
             (for/vector ([idx (in-list (append (build-list ln values)
                                                (map (lambda (i) (+ ln i)) keep-r)))])
               (vector-ref combined-descs idx)))))
     (define (join-match? lr rr combined)
       (cond
         [eff-using
          (andmap (lambda (cn)
                    (define lidx (for/first ([i (in-range (vector-length ldescs))]
                                             #:when (string=? (col-desc-col-name-lc (vector-ref ldescs i)) cn))
                                   i))
                    (define ridx (for/first ([i (in-range (vector-length rdescs))]
                                             #:when (string=? (col-desc-col-name-lc (vector-ref rdescs i)) cn))
                                   i))
                    (unless (and lidx ridx)
                      (raise-sql-error 'error "cannot join using column ~a - column not present in both tables" cn))
                    (define lv (vector-ref (row-env-vals lr) lidx))
                    (define rv (vector-ref (row-env-vals rr) ridx))
                    (and (not (eq? lv 'null)) (not (eq? rv 'null)) (= (rval-cmp lv rv) 0)))
                  eff-using)]
         [on-expr
          (rval-truthy? (eval-expr conn tx on-expr combined ctes))]
         [else #t]))
     (define out-rows '())
     (for ([lr (in-list lrows)])
       (define matched? #f)
       (for ([rr (in-list rrows)])
         (define comb (concat-row-envs lr rr outer-env))
         (when (join-match? lr rr comb)
           (set! matched? #t)
           (set! out-rows (cons (project-join-row comb) out-rows))))
       (when (and (eq? kind 'left) (not matched?))
         (define comb (concat-row-envs lr (make-null-right) outer-env))
         (set! out-rows (cons (project-join-row comb) out-rows))))
     (values out-descs (reverse out-rows))]))

;; Expand SELECT result columns (`*`, `t.*`, expressions) into `(listof (list col-name expr-or-idx))`
(define (expand-result-cols rcols descs)
  (define out '())
  (for ([rc (in-list rcols)])
    (match rc
      [(rcol-star #f)
       (when (= (vector-length descs) 0)
         (raise-sql-error 'error "no tables specified for SELECT *"))
       (for ([i (in-range (vector-length descs))])
         (define d (vector-ref descs i))
         (set! out (cons (list (col-desc-col-name d) (cons 'col-idx i) #f) out)))]
      [(rcol-star tbl)
       (define tlc (string-downcase tbl))
       (define found? #f)
       (for ([i (in-range (vector-length descs))])
         (define d (vector-ref descs i))
         (when (string=? (col-desc-tbl-alias-lc d) tlc)
           (set! found? #t)
           (set! out (cons (list (col-desc-col-name d) (cons 'col-idx i) #f) out))))
       (unless found?
         (raise-sql-error 'error "no such table: ~a" tbl))]
      [(rcol-expr e alias raw)
       (define cname
         (or alias
             (match e
               [(expr-col _ col) col]
               [_ raw])))
       (set! out (cons (list cname (cons 'expr e) (and alias (string-downcase alias))) out))]))
  (reverse out))

;; Evaluate a single `select-core` or `values-core`.
;; Returns `(values col-names (listof (cons result-row-list sort-env)))`!
(define (eval-select-core conn tx core ctes outer-env)
  (match core
    [(values-core vrows)
     (define evaled
       (for/list ([vr (in-list vrows)])
         (define vals (for/list ([e (in-list vr)]) (eval-expr conn tx e outer-env ctes)))
         (cons vals (make-virtual-row-env "" (for/list ([i (in-naturals 1)] [_ (in-list vals)])
                                               (format "column~a" i))
                                          (list->vector vals) outer-env))))
     (define cnames (if (null? evaled) '()
                        (for/list ([i (in-naturals 1)] [_ (in-list (caar evaled))])
                          (format "column~a" i))))
     (values cnames evaled)]
    [(select-core distinct? rcols from-item where-expr group-by having-expr)
     ;; 1. FROM + WHERE
     (define-values (descs raw-rows)
       (if from-item
           (let ([hint (if (from-table? from-item) where-expr #f)])
             (eval-from conn tx from-item ctes outer-env hint))
           (values (vector) (list (row-env (vector) (vector) '() outer-env #f)))))
     (define filtered-rows
       (if where-expr
           (filter (lambda (r) (rval-truthy? (eval-expr conn tx where-expr r ctes))) raw-rows)
           raw-rows))
     (define expanded (expand-result-cols rcols descs))
     (define col-names (map car expanded))
     ;; Build alias -> expr map so GROUP BY / ORDER BY can resolve SELECT aliases
     (define alias-expr-map
       (for/hash ([item (in-list expanded)] #:when (caddr item))
         (values (caddr item) (cdadr item))))
     ;; 2. Check if aggregate query
     (define is-agg?
       (or (not (null? group-by))
           (and having-expr #t)
           (ormap (lambda (item)
                    (and (eq? (caadr item) 'expr) (expr-has-aggregate? (cdadr item))))
                  expanded)))
     ;; Helper to project one row (or group-env)
     (define (project-one r)
       (for/list ([item (in-list expanded)])
         (match (cadr item)
           [(cons 'col-idx i)
            (if (and r (< i (vector-length (row-env-vals r))))
                (vector-ref (row-env-vals r) i)
                'null)]
           [(cons 'expr e)
            (eval-expr conn tx e r ctes)])))
     ;; Attach output aliases onto the row-env for ORDER BY resolution
     (define (attach-output-env base-env out-vals)
       (define out-descs
         (for/vector ([cn (in-list col-names)])
           (col-desc "" cn (string-downcase cn) 0)))
       (define out-vec (list->vector out-vals))
       (if base-env
           (row-env (vector-append out-descs (row-env-descs base-env))
                    (vector-append out-vec (row-env-vals base-env))
                    (row-env-rowids base-env)
                    outer-env
                    (row-env-group base-env))
           (row-env out-descs out-vec '() outer-env #f)))
     ;; 3. Group / Aggregate or Plain Projection
     (define projected-pairs
       (cond
         [(not is-agg?)
          (for/list ([r (in-list filtered-rows)])
            (define vals (project-one r))
            (cons vals (attach-output-env r vals)))]
         [(null? group-by)
          ;; Un-grouped aggregate: ALWAYS produces 1 group (even on 0 rows!)
          (define rep (if (null? filtered-rows)
                          (row-env descs (make-vector (vector-length descs) 'null) '() outer-env '())
                          (struct-copy row-env (car filtered-rows) [group filtered-rows])))
          (if (or (not having-expr)
                  (rval-truthy? (eval-expr conn tx having-expr rep ctes)))
              (let ([vals (project-one rep)])
                (list (cons vals (attach-output-env rep vals))))
              '())]
         [else
          ;; GROUP BY: resolve 1-based ordinal or alias or expression
          (define (eval-group-key gexpr r)
            (match gexpr
              [(expr-lit (? exact-integer? idx))
               (when (or (< idx 1) (> idx (length expanded)))
                 (raise-sql-error 'error "GROUP BY term out of range: ~a" idx))
               (define item (list-ref expanded (- idx 1)))
               (match (cadr item)
                 [(cons 'col-idx i) (vector-ref (row-env-vals r) i)]
                 [(cons 'expr e) (eval-expr conn tx e r ctes)])]
              [(expr-col #f cn)
               (with-handlers ([exn:fail:sql?
                                (lambda (e)
                                  (define ae (hash-ref alias-expr-map (string-downcase cn) #f))
                                  (if ae (eval-expr conn tx ae r ctes) (raise e)))])
                 (eval-expr conn tx gexpr r ctes))]
              [_ (eval-expr conn tx gexpr r ctes)]))
          ;; Collect groups preserving key comparison via Bedrock `sql-val-cmp`
          (define groups '()) ; list of (cons key-list (box (listof row-env)))
          (for ([r (in-list filtered-rows)])
            (define key (for/list ([ge (in-list group-by)]) (eval-group-key ge r)))
            (define hit (findf (lambda (g) (rval-list=? (car g) key)) groups))
            (if hit
                (set-box! (cdr hit) (cons r (unbox (cdr hit))))
                (set! groups (cons (cons key (box (list r))) groups))))
          ;; Sort groups by SQLite sort order on group keys (matches sqlite3 GROUP BY order!)
          (define sorted-groups
            (sort groups (lambda (a b) (< (rval-list-cmp (car a) (car b)) 0))))
          (filter
           values
           (for/list ([g (in-list sorted-groups)])
             (define grows (reverse (unbox (cdr g))))
             (define rep (struct-copy row-env (car grows) [group grows]))
             (if (or (not having-expr)
                     (rval-truthy? (eval-expr conn tx having-expr rep ctes)))
                 (let ([vals (project-one rep)])
                   (cons vals (attach-output-env rep vals)))
                 #f)))]))
     ;; 4. DISTINCT
     (define final-pairs
       (if distinct?
           (let loop ([ps projected-pairs] [acc '()])
             (cond
               [(null? ps) (reverse acc)]
               [(ormap (lambda (a) (rval-list=? (car a) (caar ps))) acc)
                (loop (cdr ps) acc)]
               [else (loop (cdr ps) (cons (car ps) acc))]))
           projected-pairs))
     (values col-names final-pairs)]))

;; Deduplicate & sort rows for UNION / INTERSECT / EXCEPT
(define (sort-and-dedup-rows rows)
  (define sorted (sort rows (lambda (a b) (< (rval-list-cmp a b) 0))))
  (let loop ([rs sorted] [acc '()])
    (cond
      [(null? rs) (reverse acc)]
      [(and (not (null? acc)) (rval-list=? (car acc) (car rs)))
       (loop (cdr rs) acc)]
      [else (loop (cdr rs) (cons (car rs) acc))])))

(define (eval-compound conn tx node ctes outer-env)
  (match node
    [(compound-query op left right)
     (define-values (lcols lpairs) (eval-compound conn tx left ctes outer-env))
     (define-values (rcols rpairs) (eval-compound conn tx right ctes outer-env))
     (unless (= (length lcols) (length rcols))
       (raise-sql-error 'error "SELECTs to the left and right of ~a do not have the same number of result columns" op))
     (define lrows (map car lpairs))
     (define rrows (map car rpairs))
     (define out-rows
       (case op
         [(union-all) (append lrows rrows)]
         [(union)     (sort-and-dedup-rows (append lrows rrows))]
         [(intersect)
          (define rdedup (sort-and-dedup-rows rrows))
          (sort-and-dedup-rows
           (filter (lambda (lr) (ormap (lambda (rr) (rval-list=? lr rr)) rdedup)) lrows))]
         [(except)
          (define rdedup (sort-and-dedup-rows rrows))
          (sort-and-dedup-rows
           (filter (lambda (lr) (not (ormap (lambda (rr) (rval-list=? lr rr)) rdedup))) lrows))]))
     (define out-pairs
       (for/list ([r (in-list out-rows)])
         (cons r (make-virtual-row-env "" lcols (list->vector r) outer-env))))
     (values lcols out-pairs)]
    [_ (eval-select-core conn tx node ctes outer-env)]))

;; Evaluate WITH CTEs (both non-recursive and WITH RECURSIVE!)
(define (eval-ctes conn tx cte-list base-ctes outer-env)
  (for/fold ([ctes base-ctes]) ([c (in-list cte-list)])
    (define clc (string-downcase (cte-def-name c)))
    (define q (cte-def-query c))
    (cond
      [(and (cte-def-recursive? c)
            (compound-query? (query-stmt-body q))
            (memq (compound-query-op (query-stmt-body q)) '(union union-all)))
       ;; Recursive CTE: initial term UNION [ALL] recursive term
       (define cq (query-stmt-body q))
       (define op (compound-query-op cq))
       (define-values (base-cnames base-pairs)
         (eval-compound conn tx (compound-query-left cq) ctes outer-env))
       (define eff-cnames (or (cte-def-col-names c) base-cnames))
       (define all-rows (map car base-pairs))
       (define working (if (eq? op 'union) (sort-and-dedup-rows all-rows) all-rows))
       (set! all-rows working)
       (let rloop ([iter 0] [work working])
         (when (and (not (null? work)) (< iter 10000))
           (define step-ctes (hash-set ctes clc (cons eff-cnames work)))
           (define-values (_rc new-pairs)
             (eval-compound conn tx (compound-query-right cq) step-ctes outer-env))
           (define new-rows (map car new-pairs))
           (define next-work
             (if (eq? op 'union)
                 (filter (lambda (nr) (not (ormap (lambda (ar) (rval-list=? ar nr)) all-rows)))
                         (sort-and-dedup-rows new-rows))
                 new-rows))
           (set! all-rows (append all-rows next-work))
           (rloop (+ iter 1) next-work)))
       (hash-set ctes clc (cons eff-cnames all-rows))]
      [else
       (define-values (qcols qrows) (eval-query conn tx q ctes outer-env))
       (define eff-cnames (or (cte-def-col-names c) qcols))
       (hash-set ctes clc (cons eff-cnames qrows))])))

;; Evaluate a complete `query-stmt` (WITH + compound body + ORDER BY + LIMIT/OFFSET)
(define (eval-query conn tx q base-ctes outer-env)
  (define ctes (eval-ctes conn tx (query-stmt-ctes q) base-ctes outer-env))
  (define-values (col-names pairs) (eval-compound conn tx (query-stmt-body q) ctes outer-env))
  ;; ORDER BY
  (define ordered-pairs
    (if (null? (query-stmt-order-by q))
        pairs
        (let ()
          (define oitems (query-stmt-order-by q))
          (define keyed
            (for/list ([p (in-list pairs)])
              (define row-vals (car p))
              (define renv (cdr p))
              (define keys
                (for/list ([oi (in-list oitems)])
                  (define oe (order-item-expr oi))
                  (define coll (if (expr-collate? oe) (expr-collate-coll oe) 'binary))
                  (define val
                    (match oe
                      [(expr-lit (? exact-integer? idx))
                       (when (or (< idx 1) (> idx (length row-vals)))
                         (raise-sql-error 'error "ORDER BY term out of range: ~a" idx))
                       (list-ref row-vals (- idx 1))]
                      [_ (eval-expr conn tx oe renv ctes coll)]))
                  (list val (order-item-dir oi) (order-item-nulls-order oi) coll)))
              (cons keys p)))
          (define (key-list-less? ka kb)
            (let loop ([as ka] [bs kb])
              (cond
                [(null? as) #f]
                [else
                 (match-define (list va dir nulls-ord coll) (car as))
                 (match-define (list vb _ _ _) (car bs))
                 (define c
                   (cond
                     [(and (eq? va 'null) (eq? vb 'null)) 0]
                     [(and (eq? va 'null) nulls-ord) (if (eq? nulls-ord 'first) -1 1)]
                     [(and (eq? vb 'null) nulls-ord) (if (eq? nulls-ord 'first) 1 -1)]
                     [else
                      (define raw (rval-cmp va vb coll))
                      (if (eq? dir 'desc) (- raw) raw)]))
                 (cond
                   [(< c 0) #t]
                   [(> c 0) #f]
                   [else (loop (cdr as) (cdr bs))])])))
          (map cdr (sort keyed (lambda (a b) (key-list-less? (car a) (car b))))))))
  ;; LIMIT & OFFSET
  (define rows (map car ordered-pairs))
  (define offset-n
    (if (query-stmt-offset q)
        (max 0 (sql-val-to-i64 (racket->sqlval (eval-expr conn tx (query-stmt-offset q) outer-env ctes))))
        0))
  (define after-offset
    (if (>= offset-n (length rows)) '() (drop rows offset-n)))
  (define final-rows
    (if (query-stmt-limit q)
        (let ([lim (sql-val-to-i64 (racket->sqlval (eval-expr conn tx (query-stmt-limit q) outer-env ctes)))])
          (cond
            [(< lim 0) after-offset]
            [(= lim 0) '()]
            [(>= lim (length after-offset)) after-offset]
            [else (take after-offset lim)]))
        after-offset))
  (values col-names final-rows))

;; ============================================================================
;; 14. DML Execution (`INSERT`, `UPDATE`, `DELETE`) with Constraints, Secondary
;;     `kbtree` Index Maintenance & MVCC Writes
;; ============================================================================

;; Table-level / column-level UNIQUE groups that are NOT backed by explicit `CREATE UNIQUE INDEX`
;; (`CREATE UNIQUE INDEX` is enforced directly via O(log N) `kbtree-scan-range` prefix check!)
(define (table-non-indexed-unique-groups tdef)
  (define non-rowid-pk
    (if (and (not (null? (table-def-pk-col-indices tdef)))
             (not (table-def-rowid-alias-idx tdef)))
        (list (table-def-pk-col-indices tdef))
        '()))
  (append non-rowid-pk (table-def-unique-groups tdef)))

;; Check all `CREATE UNIQUE INDEX`es on `tdef` for `val-vec` via Bedrock `kbtree-scan-range`!
;; Records SSI `KTrackRange` on each UNIQUE index prefix so concurrent duplicate inserts conflict.
;; Returns `(values skip? to-delete-rowids)`.
(define (check-unique-indexes-via-kbtree! db tx-idx tdef val-vec ignore-rowid conflict-action)
  (define uidxs (filter index-def-unique? (table-indexes-for-table db tdef)))
  (define skip? #f)
  (define to-delete '())
  (for ([idef (in-list uidxs)] #:break skip?)
    (define key-vals (map (lambda (i) (vector-ref val-vec i)) (index-def-col-idxs idef)))
    ;; In SQLite, NULLs are distinct in UNIQUE indexes
    (unless (ormap (lambda (v) (eq? v 'null)) key-vals)
      (define-values (lo-bs hi-bs) (encode-index-unique-prefix-range idef val-vec))
      (define raw-hits (kbtree-scan-rowids-in-tx tx-idx (index-def-name-lc idef) lo-bs hi-bs))
      (define hits (if ignore-rowid (filter (lambda (r) (not (= r ignore-rowid))) raw-hits) raw-hits))
      (unless (null? hits)
        (case conflict-action
          [(ignore)  (set! skip? #t)]
          [(replace) (set! to-delete (append hits to-delete))]
          [else (raise-sql-error 'constraint "UNIQUE constraint failed: ~a.~a"
                                 (table-def-name tdef)
                                 (string-join (index-def-col-names idef) ", "))]))))
  (values skip? (remove-duplicates to-delete)))

;; Validate NOT NULL and CHECK constraints on `val-vec`
(define (check-row-not-null-and-checks! conn tx tdef rowid val-vec)
  (define cols (table-def-cols tdef))
  (define pk-alias (table-def-rowid-alias-idx tdef))
  (for ([c (in-list cols)] [i (in-naturals)])
    (define v (vector-ref val-vec i))
    (when (and (col-def-not-null? c) (eq? v 'null) (not (equal? i pk-alias)))
      (raise-sql-error 'constraint "NOT NULL constraint failed: ~a.~a"
                       (table-def-name tdef) (col-def-name c))))
  ;; Evaluate column-level and table-level CHECK constraints
  (define has-checks? (or (ormap col-def-check-expr cols) (not (null? (table-def-check-exprs tdef)))))
  (when has-checks?
    (define renv (make-table-row-env tdef (table-def-name-lc tdef) rowid val-vec))
    (for ([c (in-list cols)] #:when (col-def-check-expr c))
      (define cv (eval-expr conn tx (col-def-check-expr c) renv (hash)))
      (when (and (not (eq? cv 'null)) (not (rval-truthy? cv)))
        (raise-sql-error 'constraint "CHECK constraint failed on column ~a.~a"
                         (table-def-name tdef) (col-def-name c))))
    (for ([ce (in-list (table-def-check-exprs tdef))])
      (define cv (eval-expr conn tx ce renv (hash)))
      (when (and (not (eq? cv 'null)) (not (rval-truthy? cv)))
        (raise-sql-error 'constraint "CHECK constraint failed on table ~a"
                         (table-def-name tdef))))))

;; Insert a single row into `tdef` inside Bedrock `tx`, enforcing PK/UNIQUE/NOT NULL/CHECK,
;; checking UNIQUE indexes via O(log N) `kbtree-scan-range`, and updating all secondary `kbtree`s!
(define (insert-one-row! conn tx tdef target-col-idxs raw-vals conflict-action)
  (define db (sql-conn-db conn))
  (define tx-idx (unbox (sql-conn-tx-idx conn)))
  (define tid (table-def-id tdef))
  (define cols (table-def-cols tdef))
  (define ncols (length cols))
  (define val-vec (table-default-vec conn tx tdef))
  (cond
    [target-col-idxs
     (unless (= (length raw-vals) (length target-col-idxs))
       (raise-sql-error 'error "~a values for ~a columns" (length raw-vals) (length target-col-idxs)))
     (for ([idx (in-list target-col-idxs)] [rv (in-list raw-vals)])
       (vector-set! val-vec idx (apply-column-affinity rv (col-def-affinity (list-ref cols idx)))))]
    [else
     (unless (= (length raw-vals) ncols)
       (raise-sql-error 'error "table ~a has ~a columns but ~a values were supplied"
                        (table-def-name tdef) ncols (length raw-vals)))
     (for ([i (in-range ncols)] [rv (in-list raw-vals)])
       (vector-set! val-vec i (apply-column-affinity rv (col-def-affinity (list-ref cols i)))))])
  ;; Determine B+Tree i64 rowid
  (define pk-alias (table-def-rowid-alias-idx tdef))
  (define explicit-pk? #f)
  (define rowid
    (cond
      [pk-alias
       (define pv (vector-ref val-vec pk-alias))
       (cond
         [(eq? pv 'null)
          (define nid (alloc-table-rowid! db tid))
          (vector-set! val-vec pk-alias nid)
          nid]
         [(exact-integer? pv)
          (set! explicit-pk? #t)
          (bump-table-rowid-seq! db tid (+ pv 1))
          (define eng (sql-db-eng db))
          (when (>= pv (br:atomic-load (br:field-ref eng 'rowid-seq)))
            (br:atomic-store! (br:field-ref eng 'rowid-seq) (+ pv 1)))
          pv]
         [else (raise-sql-error 'constraint "datatype mismatch on INTEGER PRIMARY KEY")])]
      [else (alloc-table-rowid! db tid)]))
  ;; Validate NOT NULL & CHECK
  (define skip? #f)
  (define replaced-pk-row #f)
  (define to-delete '())
  (with-handlers ([exn:fail:sql?
                   (lambda (e)
                     (if (and (eq? (exn:fail:sql-code e) 'constraint) (eq? conflict-action 'ignore))
                         (set! skip? #t)
                         (raise e)))])
    (check-row-not-null-and-checks! conn tx tdef rowid val-vec))
  (unless skip?
    ;; 1. Check primary key collision via Bedrock point lookup `tx-get` (ZERO full-table scan!)
    (when explicit-pk?
      (define existing (get-table-row-by-key conn tx tdef rowid))
      (when existing
        (case conflict-action
          [(ignore)  (set! skip? #t)]
          [(replace) (set! replaced-pk-row existing)]
          [else (raise-sql-error 'constraint "UNIQUE constraint failed: ~a.~a"
                                 (table-def-name tdef) (col-def-name (list-ref cols pk-alias)))])))
    ;; 2. Check UNIQUE secondary indexes via O(log N) `kbtree-scan-range` prefix check!
    (unless skip?
      (define-values (idx-skip? idx-del)
        (check-unique-indexes-via-kbtree! db tx-idx tdef val-vec (and explicit-pk? rowid) conflict-action))
      (when idx-skip? (set! skip? #t))
      (set! to-delete (append idx-del to-delete)))
    ;; 3. Check non-indexed table-level UNIQUE / composite PK constraints (if any)
    (unless skip?
      (define ugroups (table-non-indexed-unique-groups tdef))
      (unless (null? ugroups)
        (define all-rows (scan-table-all conn tx tdef))
        (for ([ug (in-list ugroups)] #:break skip?)
          (define new-key (map (lambda (i) (vector-ref val-vec i)) ug))
          ;; In SQLite, NULLs are distinct in UNIQUE constraints
          (unless (ormap (lambda (v) (eq? v 'null)) new-key)
            (for ([pair (in-list all-rows)] #:break skip?)
              (define ek (car pair))
              (define ev (cdr pair))
              (unless (and explicit-pk? (= ek rowid))
                (define old-key (map (lambda (i) (vector-ref ev i)) ug))
                (when (rval-list=? new-key old-key)
                  (case conflict-action
                    [(ignore)  (set! skip? #t)]
                    [(replace) (set! to-delete (cons ek to-delete))]
                    [else (raise-sql-error 'constraint "UNIQUE constraint failed on table ~a"
                                           (table-def-name tdef))]))))))))
    ;; Delete any replaced rows from both secondary indexes and primary table
    (unless skip?
      (define del-set (remove-duplicates to-delete))
      (for ([dk (in-list del-set)])
        (define old-p (get-table-row-by-key conn tx tdef dk))
        (when old-p
          (tx-idx-delete-row! db tx-idx tdef dk (cdr old-p)))
        (br:handle
         (lambda () (tx-delete tx tid dk))
         (list (cons Conflict (lambda () (raise-sql-error 'conflict "write-set limit exceeded"))))))
      (when (and replaced-pk-row (not (member (car replaced-pk-row) del-set)))
        (tx-idx-delete-row! db tx-idx tdef (car replaced-pk-row) (cdr replaced-pk-row)))))
  (unless skip?
    (define rec (encode-row-record val-vec))
    (br:handle
     (lambda () (tx-put tx tid rowid rec))
     (list (cons Conflict (lambda () (raise-sql-error 'conflict "write-set limit exceeded")))))
    (tx-idx-insert-row! db tx-idx tdef rowid val-vec)))

(define (exec-insert! conn st [cte-defs '()])
  (define db (sql-conn-db conn))
  (define tlc (string-downcase (stmt-insert-table-name st)))
  (define tdef (hash-ref (sql-db-catalog db) tlc #f))
  (unless tdef
    (raise-sql-error 'error "no such table: ~a" (stmt-insert-table-name st)))
  (define cols (table-def-cols tdef))
  (define target-idxs
    (and (stmt-insert-col-names st)
         (for/list ([cn (in-list (stmt-insert-col-names st))])
           (or (for/first ([c (in-list cols)] [i (in-naturals)]
                           #:when (string=? (col-def-name-lc c) (string-downcase cn)))
                 i)
               (raise-sql-error 'error "table ~a has no column named ~a" (table-def-name tdef) cn)))))
  (define action (stmt-insert-conflict-action st))
  (with-dml-tx conn
    (lambda (tx)
      (define ctes (eval-ctes conn tx cte-defs (hash) #f))
      (match (stmt-insert-source st)
        ['default-values
         (insert-one-row! conn tx tdef '() '() action)]
        [(values-core expr-rows)
         ;; Materialize all rows before mutating
         (define mat-rows
           (for/list ([er (in-list expr-rows)])
             (for/list ([e (in-list er)]) (eval-expr conn tx e #f ctes))))
         (for ([row (in-list mat-rows)])
           (insert-one-row! conn tx tdef target-idxs row action))]
        [(? query-stmt? q)
         (define-values (_cnames rows) (eval-query conn tx q ctes #f))
         (for ([row (in-list rows)])
           (insert-one-row! conn tx tdef target-idxs row action))]))))

(define (exec-update! conn st [cte-defs '()])
  (define db (sql-conn-db conn))
  (define tlc (string-downcase (stmt-update-table-name st)))
  (define tdef (hash-ref (sql-db-catalog db) tlc #f))
  (unless tdef
    (raise-sql-error 'error "no such table: ~a" (stmt-update-table-name st)))
  (define alc (string-downcase (or (stmt-update-alias st) (table-def-name tdef))))
  (define cols (table-def-cols tdef))
  (define tid (table-def-id tdef))
  (define pk-alias (table-def-rowid-alias-idx tdef))
  (define action (stmt-update-conflict-action st))
  (define assign-idxs
    (for/list ([a (in-list (stmt-update-assignments st))])
      (define clc (string-downcase (car a)))
      (define idx
        (or (for/first ([c (in-list cols)] [i (in-naturals)]
                        #:when (string=? (col-def-name-lc c) clc))
              i)
            (raise-sql-error 'error "no such column: ~a" (car a))))
      (cons idx (cdr a))))
  (with-dml-tx conn
    (lambda (tx)
      (define tx-idx (unbox (sql-conn-tx-idx conn)))
      (define ctes (eval-ctes conn tx cte-defs (hash) #f))
      ;; Use PK or secondary-index access when WHERE constrains PK or an indexed column!
      (define candidates (fetch-table-rows conn tx tdef alc (stmt-update-where-expr st)))
      (define matched
        (for/list ([p (in-list candidates)]
                   #:when (let ([renv (make-table-row-env tdef alc (car p) (cdr p))])
                            (or (not (stmt-update-where-expr st))
                                (rval-truthy? (eval-expr conn tx (stmt-update-where-expr st) renv ctes)))))
          p))
      (define ugroups (table-non-indexed-unique-groups tdef))
      ;; Compute updated rows first (so multi-row updates see pre-update values properly)
      (define updates
        (for/list ([p (in-list matched)])
          (define old-key (car p))
          (define old-vec (cdr p))
          (define renv (make-table-row-env tdef alc old-key old-vec))
          (define new-vec (vector-copy old-vec))
          (for ([ai (in-list assign-idxs)])
            (define idx (car ai))
            (define val (eval-expr conn tx (cdr ai) renv ctes))
            (vector-set! new-vec idx (apply-column-affinity val (col-def-affinity (list-ref cols idx)))))
          (define new-key
            (if pk-alias
                (let ([pv (vector-ref new-vec pk-alias)])
                  (unless (exact-integer? pv)
                    (raise-sql-error 'constraint "datatype mismatch on INTEGER PRIMARY KEY"))
                  (bump-table-rowid-seq! db tid (+ pv 1))
                  pv)
                old-key))
          (list old-key old-vec new-key new-vec)))
      ;; Apply each update
      (for ([u (in-list updates)])
        (match-define (list old-key old-vec new-key new-vec) u)
        (define skip? #f)
        (define replaced-pk-row #f)
        (define to-delete '())
        (with-handlers ([exn:fail:sql?
                         (lambda (e)
                           (if (and (eq? (exn:fail:sql-code e) 'constraint) (eq? action 'ignore))
                               (set! skip? #t)
                               (raise e)))])
          (check-row-not-null-and-checks! conn tx tdef new-key new-vec))
        (unless skip?
          (when (not (= old-key new-key))
            (define coll (get-table-row-by-key conn tx tdef new-key))
            (when coll
              (case action
                [(ignore)  (set! skip? #t)]
                [(replace) (set! replaced-pk-row coll)]
                [else (raise-sql-error 'constraint "UNIQUE constraint failed on PRIMARY KEY")])))
          (unless skip?
            (define-values (idx-skip? idx-del)
              (check-unique-indexes-via-kbtree! db tx-idx tdef new-vec old-key action))
            (when idx-skip? (set! skip? #t))
            (set! to-delete (append idx-del to-delete)))
          (unless skip?
            (unless (null? ugroups)
              (define all-rows (scan-table-all conn tx tdef))
              (for ([ug (in-list ugroups)] #:break skip?)
                (define nk (map (lambda (i) (vector-ref new-vec i)) ug))
                (unless (ormap (lambda (v) (eq? v 'null)) nk)
                  (for ([pair (in-list all-rows)] #:break skip?)
                    (unless (= (car pair) old-key)
                      (when (rval-list=? nk (map (lambda (i) (vector-ref (cdr pair) i)) ug))
                        (case action
                          [(ignore)  (set! skip? #t)]
                          [(replace) (set! to-delete (cons (car pair) to-delete))]
                          [else (raise-sql-error 'constraint "UNIQUE constraint failed on table ~a" (table-def-name tdef))]))))))))
          (unless skip?
            (define del-set (remove-duplicates to-delete))
            (for ([dk (in-list del-set)])
              (unless (= dk old-key)
                (define old-p (get-table-row-by-key conn tx tdef dk))
                (when old-p
                  (tx-idx-delete-row! db tx-idx tdef dk (cdr old-p)))
                (br:handle (lambda () (tx-delete tx tid dk))
                           (list (cons Conflict (lambda () (raise-sql-error 'conflict "write-set limit exceeded")))))))
            (when (and replaced-pk-row (not (member (car replaced-pk-row) del-set)))
              (tx-idx-delete-row! db tx-idx tdef (car replaced-pk-row) (cdr replaced-pk-row)))
            (when (not (= old-key new-key))
              (br:handle
               (lambda () (tx-delete tx tid old-key))
               (list (cons Conflict (lambda () (raise-sql-error 'conflict "write-set limit exceeded"))))))
            (define rec (encode-row-record new-vec))
            (br:handle
             (lambda () (tx-put tx tid new-key rec))
             (list (cons Conflict (lambda () (raise-sql-error 'conflict "write-set limit exceeded")))))
            (tx-idx-update-row! db tx-idx tdef old-key old-vec new-key new-vec)))))))

(define (exec-delete! conn st [cte-defs '()])
  (define db (sql-conn-db conn))
  (define tlc (string-downcase (stmt-delete-table-name st)))
  (define tdef (hash-ref (sql-db-catalog db) tlc #f))
  (unless tdef
    (raise-sql-error 'error "no such table: ~a" (stmt-delete-table-name st)))
  (define alc (string-downcase (or (stmt-delete-alias st) (table-def-name tdef))))
  (define tid (table-def-id tdef))
  (with-dml-tx conn
    (lambda (tx)
      (define tx-idx (unbox (sql-conn-tx-idx conn)))
      (define ctes (eval-ctes conn tx cte-defs (hash) #f))
      (define candidates (fetch-table-rows conn tx tdef alc (stmt-delete-where-expr st)))
      (define to-del
        (for/list ([p (in-list candidates)]
                   #:when (let ([renv (make-table-row-env tdef alc (car p) (cdr p))])
                            (or (not (stmt-delete-where-expr st))
                                (rval-truthy? (eval-expr conn tx (stmt-delete-where-expr st) renv ctes)))))
          p))
      (for ([p (in-list to-del)])
        (define k (car p))
        (define old-vec (cdr p))
        (br:handle
         (lambda () (tx-delete tx tid k))
         (list (cons Conflict (lambda () (raise-sql-error 'conflict "write-set limit exceeded")))))
        (tx-idx-delete-row! db tx-idx tdef k old-vec)))))

;; ============================================================================
;; 15. PRAGMA, EXPLAIN [QUERY PLAN] & Public Execution Entrypoints
;; ============================================================================

(define (exec-pragma! conn st)
  (define db (sql-conn-db conn))
  (define pname (stmt-pragma-name-lc st))
  (cond
    [(string=? pname "wal_checkpoint")
     (define-values (_compacted-len fcnt) (exec-checkpoint-db! db))
     (list (list 0 fcnt fcnt))]
    [(string=? pname "journal_mode")
     (list (list (if (db-engine-is-cow? (sql-db-eng db)) "mvcc-cow" "memory")))]
    [(string=? pname "synchronous")
     (define arg (stmt-pragma-arg-or-#f st))
     (define eng (sql-db-eng db))
     (if arg
         (let* ([s (if (string? arg) (string-downcase arg) (format "~a" arg))]
                [m (cond
                     [(or (string=? s "off") (string=? s "0") (string=? s "false")) 0]
                     [(or (string=? s "normal") (string=? s "1") (string=? s "true")) 1]
                     [(or (string=? s "full") (string=? s "2")) 2]
                     [(or (string=? s "extra") (string=? s "3")) 3]
                     [else #f])])
           (when m (db-engine-set-sync-mode! eng m))
           '())
         (list (list (db-engine-get-sync-mode eng))))]
    [(string=? pname "table_info")
     (define arg (stmt-pragma-arg-or-#f st))
     (define tdef (and (string? arg) (hash-ref (sql-db-catalog db) (string-downcase arg) #f)))
     (if (not tdef)
         '()
         (for/list ([c (in-list (table-def-cols tdef))] [i (in-naturals)])
           (list i (col-def-name c) (col-def-type-name c)
                 (if (col-def-not-null? c) 1 0)
                 'null
                 (if (col-def-primary-key? c) 1 0))))]
    [(string=? pname "index_list")
     (define arg (stmt-pragma-arg-or-#f st))
     (define tdef (and (string? arg) (hash-ref (sql-db-catalog db) (string-downcase arg) #f)))
     (if (not tdef)
         '()
         (for/list ([ix (in-list (table-indexes-for-table db tdef))] [i (in-naturals)])
           (list i (index-def-name ix) (if (index-def-unique? ix) 1 0) "c" 0)))]
    [else '()]))

(define (format-access-plan-detail tdef plan)
  (define tname (table-def-name tdef))
  (match plan
    ['(empty)
     (format "SEARCH ~a USING INTEGER PRIMARY KEY (rowid=?)" tname)]
    [(or (list 'point _) (list 'points _))
     (format "SEARCH ~a USING INTEGER PRIMARY KEY (rowid=?)" tname)]
    [(list 'range _ _)
     (format "SEARCH ~a USING INTEGER PRIMARY KEY (rowid>? AND rowid<?)" tname)]
    [(or (list 'idx-eq idef desc-str _ _)
         (list 'idx-range idef desc-str _ _)
         (list 'idx-in idef desc-str _))
     (format "SEARCH ~a USING INDEX ~a (~a)" tname (index-def-name idef) desc-str)]
    ['(full)
     (format "SCAN ~a" tname)]))

(define (exec-explain-qp conn inner)
  (define db (sql-conn-db conn))
  (with-read-tx conn
    (lambda (tx)
      (define rows-rev '())
      (define next-id 2)
      (define (add! detail)
        (set! rows-rev (cons (list next-id 0 0 detail) rows-rev))
        (set! next-id (+ next-id 1)))
      (define (plan-from-node node where-hint)
        (match node
          [(from-table name alias-or-#f)
           (define tlc (string-downcase name))
           (define alc (string-downcase (or alias-or-#f name)))
           (define tdef (hash-ref (sql-db-catalog db) tlc #f))
           (if tdef
               (let ([plan (plan-table-access conn tx tdef alc where-hint)])
                 (add! (format-access-plan-detail tdef plan)))
               (add! (format "SCAN ~a" name)))]
          [(from-subquery _ _)
           (add! "SCAN SUBQUERY")]
          [(from-join _ left right _ _ _)
           (plan-from-node left #f)
           (plan-from-node right #f)]))
      (match inner
        [(query-stmt _ctes body order-by _lim _off)
         (let walk-body ([b body])
           (match b
             [(select-core distinct? _rcols from-item where-expr group-by _having)
              (when from-item
                (plan-from-node from-item (if (from-table? from-item) where-expr #f)))
              (unless (null? group-by)
                (add! "USE TEMP B-TREE FOR GROUP BY"))
              (when distinct?
                (add! "USE TEMP B-TREE FOR DISTINCT"))]
             [(compound-query _op l r)
              (add! "COMPOUND QUERY")
              (walk-body l)
              (walk-body r)]
             [(values-core _)
              (add! "SCAN CONSTANT ROW")]))
         (unless (null? order-by)
           (add! "USE TEMP B-TREE FOR ORDER BY"))]
        [(stmt-update tname alias _assigns where-e _act)
         (define tdef (hash-ref (sql-db-catalog db) (string-downcase tname) #f))
         (if tdef
             (let* ([alc (string-downcase (or alias (table-def-name tdef)))]
                    [plan (plan-table-access conn tx tdef alc where-e)])
               (add! (format-access-plan-detail tdef plan)))
             (add! (format "SCAN ~a" tname)))]
        [(stmt-delete tname alias where-e)
         (define tdef (hash-ref (sql-db-catalog db) (string-downcase tname) #f))
         (if tdef
             (let* ([alc (string-downcase (or alias (table-def-name tdef)))]
                    [plan (plan-table-access conn tx tdef alc where-e)])
               (add! (format-access-plan-detail tdef plan)))
             (add! (format "SCAN ~a" tname)))]
        [_ (add! "EXECUTE STATEMENT")])
      (reverse rows-rev))))

(define (exec-explain conn inner)
  (define qp (exec-explain-qp conn inner))
  (for/list ([r (in-list qp)] [addr (in-naturals)])
    (list addr "QueryPlan" 0 0 0 (list-ref r 3) 0 "")))

(define (exec-one-stmt! conn st)
  (match st
    [(stmt-begin mode)     (exec-begin! conn mode) #f]
    [(stmt-commit)         (exec-commit! conn) #f]
    [(stmt-rollback)       (exec-rollback! conn) #f]
    [(stmt-savepoint nm)   (exec-savepoint! conn nm) #f]
    [(stmt-release nm)     (exec-release! conn nm) #f]
    [(stmt-rollback-to nm) (exec-rollback-to! conn nm) #f]
    [(? stmt-create-table?)  (exec-create-table! conn st) #f]
    [(? stmt-drop-table?)    (exec-drop-table! conn st) #f]
    [(? stmt-create-index?)  (exec-create-index! conn st) #f]
    [(? stmt-drop-index?)    (exec-drop-index! conn st) #f]
    [(? stmt-alter-add-col?) (exec-alter-add-col! conn st) #f]
    [(? stmt-alter-rename?)  (exec-alter-rename! conn st) #f]
    [(? stmt-insert?)        (exec-insert! conn st) #f]
    [(? stmt-update?)        (exec-update! conn st) #f]
    [(? stmt-delete?)        (exec-delete! conn st) #f]
    [(stmt-with-dml ctes inner)
     (match inner
       [(? stmt-insert?) (exec-insert! conn inner ctes) #f]
       [(? stmt-update?) (exec-update! conn inner ctes) #f]
       [(? stmt-delete?) (exec-delete! conn inner ctes) #f])]
    [(? stmt-pragma?)        (exec-pragma! conn st)]
    [(stmt-explain qp? inner)
     (if qp? (exec-explain-qp conn inner) (exec-explain conn inner))]
    [(? query-stmt?)
     (with-read-tx conn
       (lambda (tx)
         (define-values (_cnames rows) (eval-query conn tx st (hash) #f))
         rows))]))

(define (sql-exec conn sql-str)
  (when (unbox (sql-conn-closed? conn))
    (raise-sql-error 'error "cannot execute SQL on closed connection"))
  (define db (sql-conn-db conn))
  (when (unbox (sql-db-closed? db))
    (raise-sql-error 'error "database is closed"))
  (define stmts (parse-sql-script sql-str))
  (with-db-shims db
    (lambda ()
      (define last-rows '())
      (for ([st (in-list stmts)])
        (define r (exec-one-stmt! conn st))
        (when r
          (set! last-rows r)))
      last-rows)))

(define (sql-exec-formatted conn sql-str)
  (format-result-rows (sql-exec conn sql-str)))
