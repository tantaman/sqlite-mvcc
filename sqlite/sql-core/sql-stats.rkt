#lang bedrock

;; Per-connection, direct-mapped planner statistics. The ABI supplies a
;; database identity token and the publication state it observed. No cache
;; entry owns a reference to a database, catalog, snapshot, or transaction.
(require "../storage/mvcc.rkt")
(provide SqlStats sql-stats-empty sql-stats-table! sql-stats-clustered-table! sql-stats-index!
         sql-stats-tx-index! sql-stats-estimate sql-stats-skip? sql-loose-skip? sql-stats-fanout)

(define-struct StatsKey #:layout c
  [source : u64] [generation : u64] [version : u64] [id : u32]
  [transaction : bool] [desc : bool])

(define-struct TableCount #:layout c
  [key : StatsKey] [rows : i64])

(define-struct IndexSample #:layout c
  [key : StatsKey] [sample : IdxSampleStats])

(define-struct SqlStats #:layout c
  [tables : (Array TableCount 64)] [indexes : (Array IndexSample 64)])

(define-fn (sql-stats-empty) -> SqlStats
  (let ([key (StatsKey 0 0 0 0 #f #f)])
    (SqlStats (array-repeat (TableCount key -1) 64)
              (array-repeat (IndexSample key (IdxSampleStats #f 0 0 100 0)) 64))))

;; Store the complete 64-bit version. A pinned transaction and an
;; autocommit read can have the same version and different visible data.
(define-fn (same-key? [a : StatsKey] [b : StatsKey]) -> bool #:inline always
  (and (= (field a source) (field b source))
       (= (field a generation) (field b generation))
       (= (field a version) (field b version))
       (= (field a id) (field b id))
       (= (field a transaction) (field b transaction))
       (= (field a desc) (field b desc))))

(define-fn (sql-stats-table! [s : (Mut SqlStats)] [eng : (Ref DbEngine)]
                              [source : u64] [generation : u64] [published : u64]
                              [id : u32]) -> i64
  (when (!= (bitand published 1) 0) (return (max 0 (db-engine-table-count-fast eng id))))
  (let* ([slot (bitand (zext u64 id) 63)]
         [key (StatsKey source generation (db-engine-commit-seq eng) id #f #f)]
         [old (array-ref (field s tables) slot)])
    (if (and (>= (field old rows) 0) (same-key? key (field old key)))
        (field old rows)
        (let ([rows (max 0 (db-engine-table-count-fast eng id))])
          (array-set! (field s tables) slot (TableCount key rows))
          rows))))

(define-fn (sql-stats-clustered-table! [s : (Mut SqlStats)] [eng : (Ref DbEngine)]
                                       [source : u64] [generation : u64] [published : u64]
                                       [cid : u32]) -> i64
  (when (!= (bitand published 1) 0) (return (max 0 (db-engine-idx-count-fast eng cid))))
  (let* ([slot (bitand (zext u64 cid) 63)]
         [key (StatsKey source generation (db-engine-commit-seq eng) cid #f #t)]
         [old (array-ref (field s tables) slot)])
    (if (and (>= (field old rows) 0) (same-key? key (field old key)))
        (field old rows)
        (let ([rows (max 0 (db-engine-idx-count-fast eng cid))])
          (array-set! (field s tables) slot (TableCount key rows))
          rows))))

(define-fn (cached-sample! [s : (Mut SqlStats)] [key : StatsKey]
                            [read : (Fn () -> IdxSampleStats)]) -> IdxSampleStats
  (let* ([slot (bitand (zext u64 (field key id)) 63)]
         [old (array-ref (field s indexes) slot)])
    (if (and (field (field old sample) valid) (same-key? key (field old key)))
        (field old sample)
        (let ([st (read)])
          (when (field st valid)
            (array-set! (field s indexes) slot (IndexSample key st)))
          st))))

(define-fn (sql-stats-index! [s : (Mut SqlStats)] [eng : (Ref DbEngine)]
                              [source : u64] [generation : u64] [published : u64]
                              [id : u32] [desc : bool]) -> IdxSampleStats
  (if (!= (bitand published 1) 0)
      (db-engine-idx-sample-stats eng id desc)
      (cached-sample! s (StatsKey source generation (db-engine-commit-seq eng) id #f desc)
        (lambda () (db-engine-idx-sample-stats eng id desc)))))

(define-fn (sql-stats-tx-index! [s : (Mut SqlStats)] [tx : (Mut TxState)]
                                 [source : u64] [generation : u64]
                                 [id : u32] [desc : bool]) -> IdxSampleStats
  ;; Private changes are invisible in the snapshot version. Sample them
  ;; directly and never let a dirty estimate displace the clean one.
  (if (or (> (tx-idx-write-count tx) 0) (> (tx-trunc-count tx) 0))
      (tx-idx-sample-stats tx id desc)
      (cached-sample! s (StatsKey source generation (field tx snap-ver) id #t desc)
        (lambda () (tx-idx-sample-stats tx id desc)))))

(define-fn (sql-stats-fanout [st : (Ref IdxSampleStats)]) -> f64
  (cond [(not (field st valid)) 10.0]
        [(= (field st total-rows) 0) 1.0]
        [else (let ([f (f/ (u64->f64 (field st avg-fanout-x100)) 100.0)])
                (if (f< f 1.0) 1.0 f))]))

;; A zero estimate asks for the exact range count. Bound skew and the
;; fraction of table rows sought before using the average. Division in
;; the guards keeps large fanouts and probe counts from wrapping.
(define-fn (sql-stats-estimate [st : (Ref IdxSampleStats)] [rows : i64]
                                [probes : i32] [equal : i32]) -> i64
  (when (or (not (field st valid)) (< rows 1) (< probes 1) (< equal 1)) (return 0))
  (let ([total (field st total-rows)] [mult (field st max-sample-mult)]
        [count (zext u64 probes)] [fan (field st avg-fanout-x100)])
    (when (or (< total 64) (= mult 0) (> mult (/ total 16))
              (> mult (/ (/ (zext u64 rows) 4) count))
              (> fan (/ #xffffffffffffff9c count)))
      (return 0))
    (let* ([est (/ (+ (* count fan) 99) 100)]
           [terms (zext u64 equal)])
      (zext i64 (max (trunc u64 1) (/ (+ est (- terms 1)) terms))))))

(define-fn (sql-loose-skip? [n : u64] [ndv : u64]) -> bool
  (and (>= n 64) (> ndv 0) (<= ndv (/ n 8))))

;; A skip scan seeks once per distinct prefix. The counted form must
;; also beat the best ordinary scan by a factor of eight.
(define-fn (sql-stats-skip? [st : (Ref IdxSampleStats)] [counted : bool] [best : i64]) -> bool
  (let ([n (field st total-rows)] [ndv (field st est-ndv)])
    (and (field st valid) (> ndv 0)
         (if counted
             (and (>= n 256) (<= ndv (/ n 16)) (> best 0)
                  (<= ndv (/ (- (zext u64 best) 1) 8)))
             (sql-loose-skip? n ndv)))))
