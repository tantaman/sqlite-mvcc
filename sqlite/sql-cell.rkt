#lang bedrock

;; Values shared by SQL execution, materialized rows and extension functions.
;; Only owned cells can be moved or dropped. The ABI may also lend a cell
;; by reference, including bytes without a trailing terminator.
(require bedrock/std/vec)
(provide ValNum val-num-of SqlResultCell sql-cell-clone sql-null-cell sql-cell-bytes sql-result-buffer sql-result-copy sql-result-zeros)

(define-struct ValNum #:layout union
  [i : i64]
  [f : f64])

(define-fn (val-num-of [tag : i32] [i : i64] [f : f64]) -> ValNum #:inline always
  (if (= tag 2) (ValNum #:f f) (ValNum #:i i)))

(define-struct SqlResultCell #:layout c
  [tag : i32] [borrowed : bool] [subtype : u8] [raw : bool]
  [num : ValNum #:inline] [data : (BoxedSlice u8)])

(define-fn (sql-null-cell) -> SqlResultCell #:inline always
  (SqlResultCell 5 #f 0 #f (ValNum #:i 0) (vec-into-boxed-slice (vec-new #:types (u8)))))

(define-view (sql-cell-bytes [v : (Ref SqlResultCell)])
  -> ([s : (Ref (Slice u8 n))] [n : u64])
  (with-view ([data v -> data])
    (let-view ([(s n) (boxed-slice-view data)]) (yield s n))))

;; An owned TEXT or BLOB has a terminator outside the counted bytes.
;; This also gives an empty, non-NULL value a distinct buffer.
(define-fn (sql-result-buffer [tag : i32] [subtype : u8] [buf : (Vec u8)]) -> SqlResultCell
  (let ([size (vec-len buf)])
    (vec-push! buf 0)
    (vec-truncate! buf size)
    (SqlResultCell tag #f subtype #f (ValNum #:i 0) (vec-into-boxed-slice buf))))

(define-fn (sql-result-copy [tag : i32] [subtype : u8] [s : (Ref (Slice u8 n))] [n : u64])
  -> SqlResultCell
  (let ([buf (vec-with-cap #:types (u8) (+ n 1))])
    (vec-append-slice-u8! buf s n)
    (sql-result-buffer tag subtype buf)))

(define-fn (sql-cell-clone [v : (Ref SqlResultCell)]) -> SqlResultCell #:inline always
  (let ([tag (field v tag)])
    (if (or (= tag 3) (= tag 4))
        (let-view ([(s n) (sql-cell-bytes v)])
          (let ([res (sql-result-copy tag (field v subtype) s n)])
            (set-field! res i (field v i))
            res))
        (SqlResultCell tag #f (field v subtype) #f (field v num)
                       (vec-into-boxed-slice (vec-new #:types (u8)))))))

(define-fn (sql-result-zeros [n : u64]) -> SqlResultCell
  (let ([v (vec-repeat-u8 (+ n 1) 0)])
    (vec-truncate! v n)
    (SqlResultCell 4 #f 0 #f (ValNum #:i 0) (vec-into-boxed-slice v))))
