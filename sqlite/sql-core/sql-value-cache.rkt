#lang bedrock

;; sqlite3_value_dup owns an independent cell. Callback and statement
;; handles instead borrow a cell and own only their conversion buffers.
;; T is the non-owning native descriptor with its checked text cache.
(require bedrock/std/vec
         (only-in "../common/sql-cell.rkt" SqlResultCell sql-cell-clone)
         (only-in "sql-eval.rkt" sql-cast)
         (only-in "../grammar/sql-parser-ast.rkt" AFF_TEXT))
(provide SqlValueText SqlOwnedValue SqlColumnCache
         sql-empty-text sql-copy-text sql-format-value sql-duplicate-value
         sql-cache-drop! sql-cache-clear! sql-cache-text! sql-cache-peek-text
         sql-cache-store-text! sql-cache-value!)

(define-struct SqlValueText #:layout c [data : (BoxedSlice u8)])
(define-struct SqlOwnedValue #:layout c
  [value : SqlResultCell] [text : SqlValueText] [owned : bool])
(define-struct SqlColumnCache #:forall (T) #:layout c
  [texts : (BoxedSlice SqlValueText)] [values : (BoxedSlice T)])

(define-fn (sql-empty-text) -> SqlValueText
  (SqlValueText (vec-into-boxed-slice (vec-new #:types (u8)))))

;; Store an explicit UTF-8 text payload with a trailing NUL byte (kept outside `len`
;; via `vec-pop!` so `boxed-slice-len` equals `n` while `ptr[n] == 0`, matching `sql-cast`).
(define-fn (sql-copy-text [src : (Ref (Slice u8 n))] [n : u64]) -> SqlValueText
  (let ([buf (vec-with-cap #:types (u8) (+ n 1))])
    (for-index ([i n]) (vec-push! buf (slice-ref src i)))
    (vec-push! buf 0)
    (ignore (vec-pop! buf))
    (SqlValueText (vec-into-boxed-slice buf))))

(define-fn (sql-format-value [v : (Ref SqlResultCell)]) -> SqlValueText
  (let ([formatted (sql-cast AFF_TEXT v)])
    (SqlValueText (replace-field! formatted data (vec-into-boxed-slice (vec-new #:types (u8)))))))

(define-fn (sql-duplicate-value [v : (Ref SqlResultCell)]) -> SqlOwnedValue
  (SqlOwnedValue (sql-cell-clone v) (sql-empty-text) #t))

(define-fn (sql-cache-drop! #:forall (T) [cache : (Mut (SqlColumnCache T))]) -> Unit
  (set-field! cache texts (vec-into-boxed-slice (vec-new #:types (SqlValueText))))
  (set-field! cache values (vec-into-boxed-slice (vec-new #:types (T)))))

(define-fn (clear-slots! #:forall (T) [slots : (Mut (BoxedSlice T))] [empty : (Fn () -> T)]) -> Unit
  (let-view ([(xs n) (boxed-slice-mut-view slots)])
    (for-index ([i n])
      (let-view #:mut ([slot (slice-at xs i)])
        (mut-set! slot (empty))))))

(define-fn (sql-cache-clear! #:forall (T) [cache : (Mut (SqlColumnCache T))]
                             [empty : (Fn () -> T)]) -> Unit
  (with-view #:mut ([texts cache -> texts] [values cache -> values])
    (clear-slots! texts sql-empty-text)
    (clear-slots! values empty)))

;; Allocate each cache lazily for the whole row. A request for one
;; column cannot move an earlier column's borrowed address on this row.
(define-fn (ensure-slots! #:forall (T) [slots : (Mut (BoxedSlice T))] [width : u64]
                          [empty : (Fn () -> T)]) -> Unit
  (when (< (boxed-slice-len slots) width)
    (let ([items (vec-with-cap #:types (T) width)])
      (for-index ([_i width]) (vec-push! items (empty)))
      (mut-set! slots (vec-into-boxed-slice items)))))

(define-fn (sql-cache-text! #:forall (T R)
             [cache : (Mut (SqlColumnCache T))] [width : u64] [index : u64] [v : (Ref SqlResultCell)]
             [lend : (Fn ([data : (Ref (Slice u8 n))] [n : u64]) -> R)] [missing : (Fn () -> R)]) -> R
  (when (>= index width) (return (missing)))
  (with-view #:mut ([texts cache -> texts])
    (ensure-slots! texts width sql-empty-text)
    (let-view ([(xs n) (boxed-slice-mut-view texts)])
      (if (< index n)
          (let-view #:mut ([text (slice-at xs index)])
            (when (with-view ([data text -> data]) (= (boxed-slice-len data) 0))
              (mut-set! text (sql-format-value v)))
            (with-view ([data text -> data])
              (let-view ([(s m) (boxed-slice-view data)]) (lend s m))))
          (missing)))))

(define-fn (sql-cache-peek-text #:forall (T R)
             [cache : (Ref (SqlColumnCache T))] [index : u64]
             [lend : (Fn ([data : (Ref (Slice u8 n))] [n : u64]) -> R)] [missing : (Fn () -> R)]) -> R
  (with-view ([texts cache -> texts])
    (let-view ([(xs n) (boxed-slice-view texts)])
      (if (< index n)
          (let-view ([text (slice-at xs index)])
            (with-view ([data text -> data])
              (let-view ([(s m) (boxed-slice-view data)])
                (if (> m 0) (lend s m) (missing)))))
          (missing)))))

(define-fn (sql-cache-store-text! #:forall (T R)
             [cache : (Mut (SqlColumnCache T))] [width : u64] [index : u64]
             [src : (Ref (Slice u8 sn))] [sn : u64]
             [lend : (Fn ([data : (Ref (Slice u8 n))] [n : u64]) -> R)] [missing : (Fn () -> R)]) -> R
  (when (>= index width) (return (missing)))
  (with-view #:mut ([texts cache -> texts])
    (ensure-slots! texts width sql-empty-text)
    (let-view ([(xs n) (boxed-slice-mut-view texts)])
      (if (< index n)
          (let-view #:mut ([text (slice-at xs index)])
            (mut-set! text (sql-copy-text src sn))
            (with-view ([data text -> data])
              (let-view ([(s m) (boxed-slice-view data)]) (lend s m))))
          (missing)))))

(define-fn (sql-cache-value! #:forall (T R)
             [cache : (Mut (SqlColumnCache T))] [width : u64] [index : u64] [v : (Ref SqlResultCell)]
             [empty : (Fn () -> T)] [borrow : (Fn ([cell : (Ref SqlResultCell)]) -> T)]
             [lend : (Fn ([slot : (Mut T)]) -> R)] [missing : (Fn () -> R)]) -> R
  (when (>= index width) (return (missing)))
  (with-view #:mut ([values cache -> values])
    (ensure-slots! values width empty)
    (let-view ([(xs n) (boxed-slice-mut-view values)])
      (if (< index n)
          (let-view #:mut ([slot (slice-at xs index)])
            (mut-set! slot (borrow v))
            (lend slot))
          (missing)))))
