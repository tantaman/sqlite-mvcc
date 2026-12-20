#lang bedrock

;; A statement owns a fixed number of slots and reusable byte buffers
;; from prepare to finalize. The evaluator borrows the stable slot slice
;; until reset. C input bytes, including explicit-length strings, are
;; copied into the slot's buffer before the caller's destructor can run.
(require bedrock/std/vec "../common/bytes.rkt" "../common/sql-cell.rkt"
         (only-in "../grammar/sql-parser-ast.rkt" SQLITE_TEXT SQLITE_BLOB SQLITE_FLOAT SQLITE_NULL))
(provide SqlParameters sql-parameters sql-parameters-clear! sql-parameter-set! sql-parameter-zeros!)

(define-struct SqlParameters #:forall (T) #:layout c
  [values : (BoxedSlice T)]
  [buffers : (BoxedSlice Bytes)])

(define-fn (sql-parameters #:forall (T) [count : u64] [make-null : (Fn () -> T)]) -> (SqlParameters T)
  (let ([args (vec-with-cap #:types (T) count)]
        [bufs (vec-with-cap #:types (Bytes) count)])
    (for-index ([_i count])
      (vec-push! args (make-null))
      (vec-push! bufs (bytes-empty)))
    (SqlParameters (vec-into-boxed-slice args) (vec-into-boxed-slice bufs))))

(define-fn (sql-parameters-clear! #:forall (T) [args : (Mut (SqlParameters T))]
                                  [make-null : (Fn () -> T)]) -> Unit
  (with-view #:mut ([vs args -> values] [bs args -> buffers])
    (let-view ([(s n) (boxed-slice-mut-view vs)] [(bufs m) (boxed-slice-mut-view bs)])
      (for-index ([i n]) (slice-set! s i (make-null)))
      (for-index ([i m])
        (let-view #:mut ([b (slice-at bufs i)])
          (if (> (bytes-len b) 65536) (mut-set! b (bytes-empty)) (bytes-clear! b)))))))

(define-fn (byte-value? [tag : i32]) -> bool #:inline always
  (or (= tag SQLITE_TEXT) (= tag SQLITE_BLOB)))

;; Parameter numbers in SQL are one-based. Reuse each slot's Bytes
;; capacity across varying-length rebindings so repeated binds allocate
;; nothing once warmed up. Keep a trailing NUL outside logical length.
(define-fn (sql-parameter-set! #:forall (T) [args : (Mut (SqlParameters T))] [idx : i32]
                               [v : (Ref SqlResultCell)]
                               [publish : (Fn ([dst : (Mut T)] [tag : i32] [subtype : u8]
                                               [i : i64] [f : f64]
                                               [s : (Ref (Slice u8 n))] [n : u64]) -> Unit)]) -> bool
  #:inline always
  (with-view #:mut ([vs args -> values] [bs args -> buffers])
    (let-view ([(s n) (boxed-slice-mut-view vs)] [(bufs m) (boxed-slice-mut-view bs)])
      (let ([slot (- (zext u64 idx) 1)])
        (and (> idx 0) (< slot n) (< slot m)
             (let-view #:mut ([dst (slice-at s slot)] [buf (slice-at bufs slot)])
               (let ([tag (field v tag)])
                 (cond
                   [(byte-value? tag)
                    (let-view ([(src len) (sql-cell-bytes v)])
                      (if (= len 0)
                          (let-view ([zero (sub-slice src 0 0)])
                            (publish dst tag (field v subtype) 0 0.0 zero 0))
                          (begin
                            (when (and (> (bytes-len buf) 65536) (<= len 4096))
                              (mut-set! buf (bytes-empty)))
                            (bytes-clear! buf)
                            (when (< len #xffffffffffffffff)
                              (ignore (bytes-append-slice-nul! buf src len))
                              (bytes-truncate! buf len))
                            (let-view ([(out olen) (bytes-slice buf)])
                              (publish dst tag (field v subtype) 0 0.0 out olen)))))]
                   [(and (= tag SQLITE_FLOAT) (f-nan? (field v f)))
                    (let-view ([(empty _k) (bytes-slice buf)])
                      (let-view ([zero (sub-slice empty 0 0)])
                        (publish dst SQLITE_NULL 0 0 0.0 zero 0)))]
                   [else
                    (let-view ([(empty _k) (bytes-slice buf)])
                      (let-view ([zero (sub-slice empty 0 0)])
                        (publish dst tag (field v subtype) (field v i) (field v f) zero 0)))])
                 #t)))))))

(define-fn (sql-parameter-zeros! #:forall (T) [args : (Mut (SqlParameters T))] [idx : i32] [n : u64]
                                 [publish : (Fn ([dst : (Mut T)] [tag : i32] [subtype : u8]
                                                 [i : i64] [f : f64]
                                                 [s : (Ref (Slice u8 k))] [k : u64]) -> Unit)]) -> bool
  #:inline always
  (when (= n #xffffffffffffffff) (return #f))
  (with-view #:mut ([vs args -> values] [bs args -> buffers])
    (let-view ([(s nv) (boxed-slice-mut-view vs)] [(bufs nb) (boxed-slice-mut-view bs)])
      (let ([slot (- (zext u64 idx) 1)])
        (and (> idx 0) (< slot nv) (< slot nb)
             (let-view #:mut ([dst (slice-at s slot)] [buf (slice-at bufs slot)])
               (if (= n 0)
                   (let-view ([(empty _k) (bytes-slice buf)])
                     (let-view ([zero (sub-slice empty 0 0)])
                       (publish dst SQLITE_BLOB 0 0 0.0 zero 0)))
                   (begin
                     (bytes-clear! buf)
                     (bytes-append-zeros! buf (+! n 1))
                     (bytes-truncate! buf n)
                     (let-view ([(out olen) (bytes-slice buf)])
                       (publish dst SQLITE_BLOB 0 0 0.0 out olen))))
               #t))))))
