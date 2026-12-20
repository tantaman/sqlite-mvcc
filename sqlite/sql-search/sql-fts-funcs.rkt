#lang bedrock

;; Pure FTS & Hybrid SQL scalar functions and stemmer parser
;; (`sqlite/sql-fts-funcs.rkt`).
;;
;; Migrated from `sqlite/engine/fts.brk` into 0-unsafe `#lang bedrock`,
;; calling `sqlite/fts.rkt` directly without C-ABI buffer-sizing roundtrips.

(require bedrock/std/vec
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../common/sql-cell.rkt"
         "../common/sql-text.rkt"
         "../sql-core/sql-eval.rkt"
         (only-in "../grammar/sql-parser-ast.rkt" AFF_TEXT)
         (only-in "../sql-core/sql-rich-types.rkt" SUBTYPE_NONE rich-val-format-text!)
         "../json/ext-values.rkt"
         "../search/fts.rkt")

(provide fts-parse-stemmer-arg
         fts-eval-pure-func!)

(define-const FF_INT : i32 1)
(define-const FF_FLOAT : i32 2)
(define-const FF_TEXT : i32 3)
(define-const FF_NULL : i32 5)

(define-fn (ff-eq-ci? [s : (Ref (Slice u8 n))] [n : u64] [lit : (Ref Bytes)]) -> bool #:inline always
  (let-view ([(lb ln) (bytes-slice lit)])
    (and (= n ln)
         (let-view ([sa (sub-slice s 0 n)] [sb (sub-slice lb 0 n)])
           (= (slice-cmp-nocase sa sb n) 0)))))

(define-fn (ff-cell-real [d : f64]) -> SqlResultCell #:inline always
  (if (f-nan? d)
      (sql-null-cell)
      (SqlResultCell FF_FLOAT #f 0 #f (ValNum #:f d)
                     (vec-into-boxed-slice (vec-new #:types (u8))))))

(define-fn (ff-cell-text [b : (Mut Bytes)]) -> SqlResultCell
  (sql-result-buffer FF_TEXT 0 (replace-field! b data (vec-new #:types (u8)))))

(define-fn (ff-to-text-bytes [v : (Ref SqlResultCell)]) -> Bytes
  (if (= (field v tag) FF_TEXT)
      (let-view ([(s n) (sql-cell-bytes v)])
        (bytes-from-slice s n))
      (let ([tv (if (!= (field v subtype) SUBTYPE_NONE)
                    (let ([rv (sql-null-cell)])
                      (if (rich-val-format-text! v rv) rv (sql-cast AFF_TEXT v)))
                    (sql-cast AFF_TEXT v))])
        (let-view ([(s n) (sql-cell-bytes tv)])
          (bytes-from-slice s n)))))

;; Parse optional stemmer/tokenizer name arg (`'porter'` -> 1, `'code'` -> 2, `'none'` -> 0).
(define-fn (fts-parse-stemmer-arg [v : (Ref SqlResultCell)] [def-stem : u8]) -> u8
  (let ([tag (field v tag)])
    (cond
      [(= tag FF_NULL) def-stem]
      [(= tag FF_INT)
       (let ([iv (field v i)])
         (cond [(= iv 2) FTS_STEM_CODE]
               [(!= iv 0) FTS_STEM_PORTER]
               [else FTS_STEM_NONE]))]
      [(= tag FF_TEXT)
       (let-view ([(s n) (sql-cell-bytes v)])
         (slice-match-ci s n
           ["none"      FTS_STEM_NONE]
           ["unicode61" FTS_STEM_NONE]
           ["ascii"     FTS_STEM_NONE]
           ["raw"       FTS_STEM_NONE]
           ["code"      FTS_STEM_CODE]
           ["porter"    FTS_STEM_PORTER]
           [else        def-stem]))]
      [else def-stem])))

;; ============================================================================
;; Pure FTS & Hybrid SQL Scalar Function Evaluator
;;
;; Returns: 0 = not handled (fall through to fts_match / fts_bm25 / fts_rank),
;;          1 = handled OK (`*out` populated),
;;         -1 = error (NUL-terminated message in `err`).
;; ============================================================================

(define-fn (fts-pure-fn-id [fn-name : (Ref (Slice u8 fn-len))] [fn-len : u64]) -> i32
  (slice-match-ci fn-name fn-len
    ["fts_tokens"    1]
    ["fts_highlight" 2]
    ["fts_snippet"   3]
    ["hybrid_rrf"    4]
    ["hybrid_linear" 5]
    [else            0]))

(define-fn (fts-eval-pure-func! [fn-name : (Ref (Slice u8 fn-len))] [fn-len : u64]
                                [args : (Ref (Slice SqlResultCell argc))] [argc : u64]
                                [out : (Mut SqlResultCell)]
                                [err : (Mut (Slice u8 ecap))] [ecap : u64]) -> i32
  (when (= fn-len 0) (return 0))
  (let ([fid (fts-pure-fn-id fn-name fn-len)])
    (when (= fid 0) (return 0))

    ;; 4. `fts_tokens(text [, stemmer])`
    (when (= fid 1)
    (when (or (< argc 1) (> argc 2))
      (return (ext-error! err ecap (bytes-lit "fts_tokens() requires 1 or 2 arguments"))))
    (let-view ([a0 (slice-at args 0)])
      (when (= (field a0 tag) FF_NULL)
        (mut-set! out (sql-null-cell))
        (return 1))
      (let* ([tb (ff-to-text-bytes a0)]
             [stem (if (= argc 2)
                       (let-view ([a1 (slice-at args 1)]) (fts-parse-stemmer-arg a1 FTS_STEM_PORTER))
                       FTS_STEM_PORTER)]
             [res (let-view ([(s n) (bytes-slice tb)])
                    (if (= n 0) (bytes-empty) (fts-tokens-string s n stem)))])
        (mut-set! out (ff-cell-text res))
        (return 1))))

    ;; 5. `fts_highlight(text, query [, open [, close [, stemmer]]])`
    (when (= fid 2)
    (when (or (< argc 2) (> argc 5))
      (return (ext-error! err ecap (bytes-lit "fts_highlight() requires 2 to 5 arguments"))))
    (let-view ([a0 (slice-at args 0)]
               [a1 (slice-at args 1)])
      (when (or (= (field a0 tag) FF_NULL) (= (field a1 tag) FF_NULL))
        (mut-set! out (sql-null-cell))
        (return 1))
      (let* ([tb (ff-to-text-bytes a0)]
             [qb (ff-to-text-bytes a1)]
             [ob (if (and (>= argc 3) (let-view ([a2 (slice-at args 2)]) (!= (field a2 tag) FF_NULL)))
                     (let-view ([a2 (slice-at args 2)]) (ff-to-text-bytes a2))
                     (bytes-lit "<b>"))]
             [cb (if (and (>= argc 4) (let-view ([a3 (slice-at args 3)]) (!= (field a3 tag) FF_NULL)))
                     (let-view ([a3 (slice-at args 3)]) (ff-to-text-bytes a3))
                     (bytes-lit "</b>"))]
             [stem (if (>= argc 5)
                       (let-view ([a4 (slice-at args 4)]) (fts-parse-stemmer-arg a4 FTS_STEM_PORTER))
                       FTS_STEM_PORTER)]
             [res (let-view ([(ts tn) (bytes-slice tb)]
                             [(qs qn) (bytes-slice qb)])
                    (cond
                      [(= tn 0) (bytes-empty)]
                      [(= qn 0) (bytes-from-slice ts tn)]
                      [else (fts-highlight ts tn qs qn stem ob cb)]))])
        (mut-set! out (ff-cell-text res))
        (return 1))))

    ;; 6. `fts_snippet(text, query [, open [, close [, ellipsis [, max_tokens [, stemmer]]]]])`
    (when (= fid 3)
    (when (or (< argc 2) (> argc 7))
      (return (ext-error! err ecap (bytes-lit "fts_snippet() requires 2 to 7 arguments"))))
    (let-view ([a0 (slice-at args 0)]
               [a1 (slice-at args 1)])
      (when (or (= (field a0 tag) FF_NULL) (= (field a1 tag) FF_NULL))
        (mut-set! out (sql-null-cell))
        (return 1))
      (let* ([tb (ff-to-text-bytes a0)]
             [qb (ff-to-text-bytes a1)]
             [ob (if (and (>= argc 3) (let-view ([a2 (slice-at args 2)]) (!= (field a2 tag) FF_NULL)))
                     (let-view ([a2 (slice-at args 2)]) (ff-to-text-bytes a2))
                     (bytes-lit "<b>"))]
             [cb (if (and (>= argc 4) (let-view ([a3 (slice-at args 3)]) (!= (field a3 tag) FF_NULL)))
                     (let-view ([a3 (slice-at args 3)]) (ff-to-text-bytes a3))
                     (bytes-lit "</b>"))]
             [eb (if (and (>= argc 5) (let-view ([a4 (slice-at args 4)]) (!= (field a4 tag) FF_NULL)))
                     (let-view ([a4 (slice-at args 4)]) (ff-to-text-bytes a4))
                     (bytes-lit "..."))]
             [max-toks : u64
              (if (and (>= argc 6) (let-view ([a5 (slice-at args 5)]) (!= (field a5 tag) FF_NULL)))
                  (let ([mt (let-view ([a5 (slice-at args 5)]) (sql-cell-integer a5))])
                    (if (> mt 0) (zext u64 mt) 16))
                  16)]
             [stem (if (>= argc 7)
                       (let-view ([a6 (slice-at args 6)]) (fts-parse-stemmer-arg a6 FTS_STEM_PORTER))
                       FTS_STEM_PORTER)]
             [res (let-view ([(ts tn) (bytes-slice tb)]
                             [(qs qn) (bytes-slice qb)])
                    (cond
                      [(= tn 0) (bytes-empty)]
                      [(= qn 0) (bytes-from-slice ts tn)]
                      [else (fts-snippet ts tn qs qn stem ob cb eb max-toks)]))])
        (mut-set! out (ff-cell-text res))
        (return 1))))

    ;; 7. `hybrid_rrf(rank_a, rank_b [, k])` -> Reciprocal Rank Fusion score
    (when (= fid 4)
    (when (or (< argc 2) (> argc 3))
      (return (ext-error! err ecap (bytes-lit "hybrid_rrf() requires 2 or 3 arguments"))))
    (let* ([k0 (if (and (= argc 3) (let-view ([a2 (slice-at args 2)]) (!= (field a2 tag) FF_NULL)))
                   (let-view ([a2 (slice-at args 2)]) (sql-cell-real a2))
                   60.0)]
           [k (if (f<= k0 0.0) 60.0 k0)]
           [t0 (let-view ([a0 (slice-at args 0)])
                 (if (!= (field a0 tag) FF_NULL)
                     (let ([ra (sql-cell-real a0)])
                       (if (f> ra 0.0) (f/ 1.0 (f+ k ra)) 0.0))
                     0.0))]
           [t1 (let-view ([a1 (slice-at args 1)])
                 (if (!= (field a1 tag) FF_NULL)
                     (let ([rb (sql-cell-real a1)])
                       (if (f> rb 0.0) (f/ 1.0 (f+ k rb)) 0.0))
                     0.0))])
      (mut-set! out (ff-cell-real (f+ t0 t1)))
      (return 1)))

    ;; 8. `hybrid_linear(score_a, score_b [, alpha])`
    (when (= fid 5)
      (when (or (< argc 2) (> argc 3))
        (return (ext-error! err ecap (bytes-lit "hybrid_linear() requires 2 or 3 arguments"))))
      (let* ([alpha (if (and (= argc 3) (let-view ([a2 (slice-at args 2)]) (!= (field a2 tag) FF_NULL)))
                        (let-view ([a2 (slice-at args 2)]) (sql-cell-real a2))
                        0.5)]
             [sa (let-view ([a0 (slice-at args 0)])
                   (if (!= (field a0 tag) FF_NULL) (sql-cell-real a0) 0.0))]
             [sb (let-view ([a1 (slice-at args 1)])
                   (if (!= (field a1 tag) FF_NULL) (sql-cell-real a1) 0.0))])
        (mut-set! out (ff-cell-real (f+ (f* alpha sa) (f* (f- 1.0 alpha) sb))))
        (return 1)))

    0))
