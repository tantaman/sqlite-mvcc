#lang bedrock

;; A pipeline keeps one flat row in FROM order while visiting inputs in
;; join order. All references in this plan are ordinals or catalog IDs.
;; Each execution binds them to its own live catalog and statement.
(require "../sql-core/sql-join.rkt" "../common/bytes.rkt" "../sql-core/sql-key-buffer.rkt" "../runtime/volcano-expr.rkt")
(provide SqlPipelineSource SqlPipelineLookup SqlPipelineStep SqlPipeline SqlPipelineCache
         sql-join-bounds! sql-pipeline! sql-pipeline-bind! sql-pipeline-cache! sql-pipeline-valid?)

(define-struct SqlPipelineSource #:layout c
  [id : i32] [width : i32] [mask : u64])

(define-struct SqlPipelineLookup #:layout c
  [source : i32] [method : i32] [driver : i32] [index-id : i32]
  [column : i32] [coll : u8] [desc : bool])

(define-struct SqlPipelineStep #:layout c
  [source : i32] [table-id : i32] [width : i32] [offset : i32] [mask : u64]
  [method : i32] [index-id : i32] [column : i32] [coll : u8] [desc : bool]
  [direct : i32] [left-aff : u8] [right-aff : u8]
  [push-start : i32] [pushed : i32] [res-start : i32] [terms : SqlJoinTerms])

(define-struct SqlPipeline #:layout c
  [count : i32] [width : i32] [items : i32] [predicates : i32]
  [steps : (Array SqlPipelineStep 16)] [columns : (Array i32 32)]
  [pushed : (Array i32 128)] [residual : (Array i32 128)]
  [leaf-scope : bool] [rhs-left : bool] [catalog : u64] [sequence : u64])

(define-struct SqlPipelineCache #:layout c
  [catalog : u64] [sequence : u64] [estimate : i64]
  [equal : i32] [residual : i32] [has-range : bool] [covered : bool] [unique-key : bool]
  [index-id : i32] [column : i32] [coll : u8] [desc : bool]
  [rhs-left : bool] [left-aff : u8] [right-aff : u8])

(define-fn (empty-terms) -> SqlJoinTerms #:inline always
  (SqlJoinTerms (array-repeat 0 16) (array-repeat #f 16) 0 -1 0 0))

(define-fn (empty-step) -> SqlPipelineStep
  (SqlPipelineStep 0 0 0 0 0 0 -1 -1 0 #f -1 0 0 0 0 0 (empty-terms)))

;; Validate the permutation and compute offsets in canonical column
;; order. The first input can use any scan. All later probes must have
;; an equality driving a primary or secondary index lookup.
(define-fn (pipeline-layout! [sources : (Ref (Slice SqlPipelineSource n))]
                              [order : (Ref (Slice SqlPipelineLookup n))] [n : u64]
                              [out : (Mut SqlPipeline)]) -> bool
  (when (> n 16) (return #f))
  (var [total : i32 0])
  (let ([offsets (array-repeat (trunc i32 0) 16)])
    (for-index ([i n])
      (let* ([src (slice-ref sources i)] [w (field src width)])
        (when (or (< (field src id) 0) (<= w 0) (> w 64)) (return #f))
        (array-set! offsets i total)
        (set! total (+ total w))))
    (when (or (< total 0) (> total 256)) (return #f))
    (set-field! out width total)
    (var [seen : u64 0])
    (for-index ([i n])
      (let* ([look (slice-ref order i)] [src (field look source)] [j (zext u64 src)])
        (when (or (< src 0) (>= j n)) (return #f))
        (let* ([bit (shl (zext u64 1) j)] [t (slice-ref sources j)]
               [width (field t width)] [idx (field look index-id)] [col (field look column)]
               [method (if (= i 0) SCAN (field look method))]
               [mask (field t mask)])
          (when (!= (bitand seen bit) 0) (return #f))
          (set! seen (bitor seen bit))
          (when (and (> i 0) (!= method PK_LOOKUP) (!= method INDEX_LOOKUP)) (return #f))
          (when (and (= method INDEX_LOOKUP) (or (< idx 0) (< col 0) (>= col width))) (return #f))
          (let ([decode (if (and (= method INDEX_LOOKUP) (>= col 0) (< col 64))
                            (bitor mask (shl 1 (zext u64 col))) mask)])
            (with-view #:mut ([steps out -> steps])
              (array-set! steps i
                (SqlPipelineStep src (field t id) width (array-ref offsets j) decode
                                 method idx col (field look coll) (field look desc)
                                 -1 0 0 0 0 0 (empty-terms)))))))))
  #t)

;; Gather the pushed predicates before the step scheduler reuses the
;; target and slot fields for residuals. The adapter binds only ordinals
;; and does not retain any scratch arrays across statement resets.
(define-fn (pipeline-push! [preds : (Ref (Slice SqlJoinPredicate np))] [np : u64]
                            [n : u64] [out : (Mut SqlPipeline)]) -> bool
  (when (or (> n 16) (> np 128)) (return #f))
  (for-index ([p np])
    (let* ([fact (slice-ref preds p)] [dst (field fact target)])
      (when (or (field fact subquery)
                (and (field fact used) (or (< dst 0) (>= (zext u64 dst) n))))
        (return #f))))
  (var [pos : u64 0])
  (for-index ([i n])
    (let* ([st (with-view ([steps out -> steps]) (array-ref steps i))]
           [start pos])
      (for-index ([p np])
        (let ([fact (slice-ref preds p)])
          (when (and (field fact used) (= (field fact target) (field st source)))
            (let ([k pos])
              (when (>= k 128) (return #f))
              (with-view #:mut ([push out -> pushed]) (array-set! push k (trunc i32 p)))
              (set! pos (+! k 1))))))
      (let ([count (- pos start)])
        (when (and (= i 0) (> count 32)) (return #f))
        (set-field! st push-start (trunc i32 start))
        (set-field! st pushed (trunc i32 count))
        (with-view #:mut ([steps out -> steps]) (array-set! steps i st)))))
  #t)

(define-fn (pipeline-terms! [order : (Ref (Slice SqlPipelineLookup n))] [n : u64]
                            [preds : (Mut (Slice SqlJoinPredicate np))] [np : u64]
                            [out : (Mut SqlPipeline)]) -> bool
  (when (or (> n 16) (> np 128)) (return #f))
  (var [joined : u64 0])
  (var [pos : u64 0])
  (for-index ([i n])
    (let* ([st (with-view ([steps out -> steps]) (array-ref steps i))]
           [src (field st source)] [driver (field (slice-ref order i) driver)])
      (when (or (< src 0) (>= src 16)) (return #f))
      (when (> i 0)
        (let ([terms (empty-terms)])
          (unless (and (sql-join-step! preds np joined joined src driver #f #f terms)
                       (= (field terms driver) 0) (<= (field terms residual) 32))
            (return #f))
          (set-field! st terms terms)
          (set-field! st res-start (trunc i32 pos))
          (for-index ([p np])
            (when (>= (field (slice-ref preds p) slot) 0)
              (let ([k pos])
                (when (>= k 128) (return #f))
                (with-view #:mut ([res out -> residual]) (array-set! res k (trunc i32 p)))
                (set! pos (+! k 1)))))
          (with-view #:mut ([steps out -> steps]) (array-set! steps i st))))
      (set! joined (bitor joined (shl 1 (zext u64 src))))))
  (for-index ([p np]) (unless (field (slice-ref preds p) used) (return #f)))
  #t)

(define-fn (sql-pipeline! [sources : (Ref (Slice SqlPipelineSource n))]
                           [order : (Ref (Slice SqlPipelineLookup n))] [n : u64]
                           [preds : (Mut (Slice SqlJoinPredicate np))] [np : u64]
                           [items : i32] [estimate : f64] [out : (Mut SqlPipeline)]) -> bool
  (when (or (< n 2) (> n 16) (= np 0) (> np 128) (<= items 0) (> items 32)
            (not (f<= estimate 500.0)))
    (return #f))
  (mut-set! out (SqlPipeline (trunc i32 n) 0 items (trunc i32 np)
                             (array-repeat (empty-step) 16) (array-repeat -1 32)
                             (array-repeat 0 128) (array-repeat 0 128)
                             #f #f 0 0))
  (and (pipeline-layout! sources order n out)
       (pipeline-push! preds np n out)
       (pipeline-terms! order n preds np out)))

;; A driving key can only come from a source which is already bound.
;; A projection can read any input. Complex expressions use the scope
;; evaluator, indicated by a negative slot.
(define-fn (pipeline-column [plan : (Ref SqlPipeline)] [limit : u64]
                            [src : i32] [col : i32]) -> i32
  (when (or (< src 0) (< col 0) (> limit 16)) (return -1))
  (for-index ([i limit])
    (let ([s (with-view ([steps plan -> steps]) (array-ref steps i))])
      (when (and (= (field s source) src) (< col (field s width)))
        (return (+ (field s offset) col)))))
  -1)

(define-fn (sql-pipeline-bind! [plan : (Mut SqlPipeline)] [driver : bool] [slot : u64]
                               [src : i32] [col : i32] [left : u8] [right : u8]) -> bool
  (let ([n (zext u64 (field plan count))] [m (zext u64 (field plan items))])
    (when (or (> n 16) (> m 32)) (return #f))
    (if driver
        (begin
          (when (or (= slot 0) (>= slot n)) (return #f))
          (let ([direct (pipeline-column plan slot src col)])
            (with-view #:mut ([steps plan -> steps])
              (let ([s (array-ref steps slot)])
                (set-field! s direct direct)
                (set-field! s left-aff left)
                (set-field! s right-aff right)
                (array-set! steps slot s)))))
        (begin
          (when (>= slot m) (return #f))
          (let ([direct (pipeline-column plan n src col)])
            (when (< direct 0) (set-field! plan leaf-scope #t))
            (with-view #:mut ([columns plan -> columns])
              (array-set! columns slot direct))))))
  #t)

;; Only a single fully enforced equality can be rebound. A positive
;; sql-stats-estimate rules out a hot key. Unique keys need no sample.
(define-fn (sql-pipeline-cache! [plan : (Mut SqlPipeline)] [k : (Ref SqlPipelineCache)]) -> bool
  (let ([n (zext u64 (field plan count))]
        [first (with-view ([steps plan -> steps]) (array-ref steps 0))])
    (when (or (< n 2) (> n 16) (!= (field first pushed) 1)
              (!= (field k equal) 1) (!= (field k residual) 0)
              (field k has-range) (not (field k covered))
              (!= (bitand (field k sequence) 1) 0)
              (< (field k index-id) 0) (< (field k column) 0)
              (>= (field k column) (field first width)))
      (return #f))
    (unless (or (field k unique-key) (> (field k estimate) 0)) (return #f))
    (for-index ([i n])
      (let ([step (with-view ([steps plan -> steps]) (array-ref steps i))])
        (when (> (field step pushed) 8) (return #f))))
    (set-field! first index-id (field k index-id))
    (set-field! first column (field k column))
    (set-field! first coll (field k coll))
    (set-field! first desc (field k desc))
    (set-field! first left-aff (field k left-aff))
    (set-field! first right-aff (field k right-aff))
    (with-view #:mut ([steps plan -> steps]) (array-set! steps 0 first))
    (set-field! plan rhs-left (field k rhs-left))
    (set-field! plan catalog (field k catalog))
    (set-field! plan sequence (field k sequence))
    #t))

(define-fn (sql-pipeline-valid? [plan : (Ref SqlPipeline)] [catalog : u64] [sequence : u64]
                                [sources : i32] [items : i32]) -> bool
  (and (= (field plan catalog) catalog) (= (field plan sequence) sequence)
       (= (bitand sequence 1) 0)
       (= (field plan count) sources) (= (field plan items) items)))

;; Equality probes use the same affinity rules as row comparisons. Form
;; one encoded prefix, including direction and collation, then append a
;; rowid sentinel to the upper bound. Reuse both buffers between probes.
(define-fn (sql-join-bounds! [lo : (Mut SqlIndexKey)] [hi : (Mut SqlIndexKey)]
                             [tag : i32] [i : i64] [f : f64] [data : (Ref (Slice u8 n))] [n : u64]
                             [left : u8] [right : u8] [coll : u8] [desc : bool]) -> bool
  (index-key-truncate! lo 0)
  (index-key-truncate! hi 0)
  (let* ([aff (bv-comparison-affinity left right)]
         [ok (cond
               [(= tag (BV_TAG_NULL)) #f]
               [(not (bv-tag-needs-conv? tag aff))
                (index-key-value! lo tag i f data n coll desc)]
               [(= aff 1)
                (let ([text (if (= tag (BV_TAG_INT)) (bytes-from-i64-text i) (bytes-from-f64-text f))])
                  (bytes-with-slice #:types (bool) text
                    (lambda ([s : (Ref (Slice u8 m))] [m : u64])
                      (index-key-value! lo (BV_TAG_TEXT) 0 0.0 s m coll desc))))]
               [else
                (let ([v (bv-apply-numeric (bv-cell-text 0 0 n) aff data n)])
                  (index-key-value! lo (field v tag) (field v ival) (field v fval) data n coll desc))])])
    (and ok (index-key-append-prefix! hi lo (field lo len)) (index-key-ff9! hi))))
