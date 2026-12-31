#lang bedrock

;; 0-Unsafe User-Defined Functions (`sqlite3_create_function*`, `sqlite3_value_*`,
;; `sqlite3_result_*`, `sqlite3_aggregate_context`, `sqlite3_{get,set}_auxdata`),
;; UDF Execution Engine, and `db_engine_*` / `db_conn_*` Lifecycle Wrappers
;; (`sqlite/rt-udf.rkt`).
;;
;; Replaces `sqlite/engine/functions.brk`, `sqlite3_create_function_v2` in
;; `sqlite/engine/step.brk`, and `db_engine_*` / `db_conn_*` in
;; `sqlite/engine/worker.brk`.

(require (for-syntax racket/base)
         bedrock/std/vec
         bedrock/std/optional-box
         bedrock/std/sync
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../common/decimal.rkt"
         "../storage/mvcc.rkt"
         "../storage/branch.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-eval.rkt"
         "../sql-core/sql-value-cache.rkt"
         "../sql-core/sql-functions.rkt"
         "../sql-core/sql-aggregate-callbacks.rkt"
         "../sql-branch/sql-branch-api.rkt"
         "sql-library.rkt"
         (only-in "../sql-core/sql-rich-types.rkt" SUBTYPE_NONE rich-val-format-text!)
         "rt-ffi.rkt"
         "rt-types.rkt"
         "rt-shared-db.rkt"
         "rt-conn.rkt")

(provide
  ;; UDF registration & callback C API
  rt-sqlite3-create-function-v2!
  rt-sqlite3-create-function!
  rt-sqlite3-value-type
  rt-sqlite3-value-numeric-type
  rt-sqlite3-value-int
  rt-sqlite3-value-int64
  rt-sqlite3-value-double
  rt-sqlite3-value-text!
  rt-sqlite3-value-blob!
  rt-sqlite3-value-bytes!
  rt-sqlite3-value-subtype
  rt-sqlite3-value-dup
  rt-sqlite3-value-free!
  rt-sqlite3-result-null!
  rt-sqlite3-result-int!
  rt-sqlite3-result-int64!
  rt-sqlite3-result-double!
  rt-sqlite3-result-text64!
  rt-sqlite3-result-text!
  rt-sqlite3-result-blob64!
  rt-sqlite3-result-blob!
  rt-sqlite3-result-zeroblob!
  rt-sqlite3-result-value!
  rt-sqlite3-result-subtype!
  rt-sqlite3-result-error!
  rt-sqlite3-result-error-code!
  rt-sqlite3-result-error-nomem!
  rt-sqlite3-result-error-toobig!
  rt-sqlite3-user-data
  rt-sqlite3-context-db-handle
  rt-sqlite3-aggregate-context!
  rt-sqlite3-get-auxdata
  rt-sqlite3-set-auxdata!

  ;; Engine-internal UDF invocation helpers
  rt-udf-enter!
  rt-udf-leave!
  rt-call-user-agg!
  rt-call-user-scalar!

  ;; `db_engine_*` & `db_conn_*` helpers
  rt-sqlite-rc-to-db-rc
  rt-db-engine-open!
  rt-db-engine-close!
  rt-db-engine-open-object-ex!
  rt-db-engine-open-object!
  rt-db-engine-sync-remote!
  rt-db-engine-set-sync-policy!
  rt-db-engine-head-etag
  rt-db-engine-notify-etag!
  rt-db-engine-apply-remote-head!
  rt-db-engine-set-commit-notify!
  rt-db-engine-set-remote-sync-notify!
  rt-db-engine-gc-objects!
  rt-db-engine-set-commit-policy!
  rt-db-engine-flush!
  rt-db-engine-obj-stats
  rt-db-engine-evict-cache!
  rt-db-engine-checkpoint!
  rt-db-engine-set-max-snapshot-lag!
  rt-db-engine-stats
  rt-db-engine-reclaim-epoch!
  rt-db-engine-branch-create!
  rt-db-engine-branch-delete!
  rt-db-engine-branch-list
  rt-db-engine-branch-reset!
  rt-db-engine-branch-promote!
  rt-db-engine-snapshot-create!
  rt-db-engine-snapshot-delete!
  rt-db-engine-snapshot-list
  rt-db-engine-diff
  rt-db-engine-pin-current-root!
  rt-db-root-pin-txid
  rt-db-root-pin-lineage
  rt-db-root-pin-release!
  rt-db-engine-diff-pins
  rt-db-conn-open-pinned!
  rt-db-tx-diff-watched
  rt-db-engine-sweep-objects!
  rt-db-conn-open!
  rt-db-conn-close!
  rt-db-conn-begin!
  rt-db-conn-rollback!
  rt-db-conn-errmsg
  rt-db-conn-errcode
  rt-db-conn-last-insert-rowid
  rt-db-conn-changes
  rt-db-conn-sqlite3)

;; ============================================================================
;; 1. UDF Registration (`sqlite3_create_function*`)
;; ============================================================================

(define-fn (rt-sqlite3-create-function-v2!
             [dbh : u64] [zFunctionName : (Ptr u8)]
             [nArg : i32] [eTextRep : i32] [pApp : (Ptr u8)]
             [xFunc : (CFn ((Ptr u8) i32 (Ptr (Ptr u8))) -> Unit)]
             [xStep : (CFn ((Ptr u8) i32 (Ptr (Ptr u8))) -> Unit)]
             [xFinal : (CFn ((Ptr u8)) -> Unit)]
             [xDestroy : (CFn ((Ptr u8)) -> Unit)]) -> i32
  (var [incoming : RtUdfDef (rt-udf-def-make (rt-udf-target-make pApp xFunc xStep xFinal) xDestroy)])
  (when (or (= dbh 0) (rt-ptr-null? zFunctionName))
    ;; `incoming` drops here, invoking `xDestroy(pApp)` if non-null.
    (return RT_SQLITE_MISUSE))
  (var [retired : RtUdfDef (rt-udf-def-empty)])
  (var [rc : i32 RT_SQLITE_MISUSE])
  (let ([has-scalar (not (cfn-null? xFunc))]
        [has-step   (not (cfn-null? xStep))]
        [has-final  (not (cfn-null? xFinal))])
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (let-view ([(ns nn) (rt-cstr-view zFunctionName)])
            (set! rc
              (with-view #:mut ([udfs db -> udfs])
                (sql-function-edit! udfs ns nn nArg eTextRep has-scalar has-step has-final
                  (lambda ()
                    (var [taken : RtUdfDef (rt-udf-def-empty)])
                    (swap! taken incoming)
                    taken)
                  (lambda ([old : RtUdfDef])
                    (set! retired old))
                  rt-udf-def-empty)))
            (when (= rc RT_SQLITE_BUSY)
              (let ([msg (bytes-lit "unable to delete/modify user-function due to active statements")])
                (rt-db-set-error-bytes! db rc msg)))
            (when (and (= rc RT_SQLITE_MISUSE) (> nn 0) (>= nArg -1) (<= nArg 127))
              (let ([msg (bytes-lit "invalid function callback combination")])
                (rt-db-set-error-bytes! db rc msg))))))))
  ;; Both `retired` (replaced/removed entry) and `incoming` (if rejected)
  ;; drop safely here after releasing the mutable borrow on `db.udfs`.
  rc)

(define-fn (rt-sqlite3-create-function!
             [dbh : u64] [zFunctionName : (Ptr u8)]
             [nArg : i32] [eTextRep : i32] [pApp : (Ptr u8)]
             [xFunc : (CFn ((Ptr u8) i32 (Ptr (Ptr u8))) -> Unit)]
             [xStep : (CFn ((Ptr u8) i32 (Ptr (Ptr u8))) -> Unit)]
             [xFinal : (CFn ((Ptr u8)) -> Unit)]) -> i32
  (rt-sqlite3-create-function-v2! dbh zFunctionName nArg eTextRep pApp xFunc xStep xFinal
    (cfn-null (CFn ((Ptr u8)) -> Unit))))

;; ============================================================================
;; 2. `sqlite3_value_*` Inspection & Duplication
;; ============================================================================

(define-fn (rt-sqlite3-value-type [pVal : (Ptr u8)]) -> i32
  (let ([vh (rt-handle-from-ptr pVal)])
    (when (= vh 0) (return RT_SQLITE_NULL))
    (let-view ([(xs xn) (rt-handle-view #:types (RtValue) vh)])
      (if (= xn 0)
          RT_SQLITE_NULL
          (let-view ([rv (slice-at xs 0)])
            (field (field rv val) tag))))))

(define-fn (rt-sqlite3-value-numeric-type [pVal : (Ptr u8)]) -> i32
  (let ([vh (rt-handle-from-ptr pVal)])
    (when (= vh 0) (return RT_SQLITE_NULL))
    (let-view ([(xs xn) (rt-handle-view #:types (RtValue) vh)])
      (if (= xn 0)
          RT_SQLITE_NULL
          (let-view ([rv (slice-at xs 0)])
            (let ([t (field (field rv val) tag)])
              (if (!= t RT_SQLITE_TEXT)
                  t
                  (with-view ([v rv -> val])
                    (let-view ([c (rt-val-as-cell-view v)])
                      (let-view ([(s n) (sql-cell-bytes c)])
                        (var [iv : i64 0])
                        (if (!= (decimal-strict-int! s n iv) 0)
                            RT_SQLITE_INTEGER
                            (begin
                              (var [dv : f64 0.0])
                              (if (!= (decimal-strict-real! s n dv) 0)
                                  RT_SQLITE_FLOAT
                                  RT_SQLITE_TEXT)))))))))))))

(define-fn (rt-sqlite3-value-int64 [pVal : (Ptr u8)]) -> i64
  (let ([vh (rt-handle-from-ptr pVal)])
    (when (= vh 0) (return 0))
    (let-view ([(xs xn) (rt-handle-view #:types (RtValue) vh)])
      (if (= xn 0)
          0
          (let-view ([rv (slice-at xs 0)])
            (with-view ([v rv -> val])
              (let-view ([c (rt-val-as-cell-view v)])
                (sql-cell-integer c))))))))

(define-fn (rt-sqlite3-value-int [pVal : (Ptr u8)]) -> i32
  (trunc i32 (rt-sqlite3-value-int64 pVal)))

(define-fn (rt-sqlite3-value-double [pVal : (Ptr u8)]) -> f64
  (let ([vh (rt-handle-from-ptr pVal)])
    (when (= vh 0) (return 0.0))
    (let-view ([(xs xn) (rt-handle-view #:types (RtValue) vh)])
      (if (= xn 0)
          0.0
          (let-view ([rv (slice-at xs 0)])
            (with-view ([v rv -> val])
              (let-view ([c (rt-val-as-cell-view v)])
                (sql-cell-real c))))))))

(define-fn (rt-sqlite3-value-text! [pVal : (Ptr u8)]) -> (Ptr u8)
  (let ([vh (rt-handle-from-ptr pVal)])
    (when (= vh 0) (return (rt-null-ptr)))
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtValue) vh)])
      (if (= xn 0)
          (rt-null-ptr)
          (let-view #:mut ([rv (slice-at xs 0)])
            (let ([t (field (field rv val) tag)]
                  [raw (field (field rv val) raw)]
                  [st (field (field rv val) subtype)]
                  [bin-rich (with-view ([v rv -> val]) (rt-val-is-binary-rich? v))])
              (cond
                [(= t RT_SQLITE_NULL) (rt-null-ptr)]
                [(and (or (= t RT_SQLITE_TEXT) (= t RT_SQLITE_BLOB))
                      (not raw) (not bin-rich))
                 (with-view ([v rv -> val]) (rt-val-data-or-empty-ptr v))]
                [else
                 (let ([existing (with-view ([tx rv -> text]) (rt-value-text-ptr tx))])
                   (when (rt-ptr-null? existing)
                     (var [fmt : SqlValueText (sql-empty-text)])
                     (var [did-rich : bool #f])
                     (when (!= st SUBTYPE_NONE)
                       (var [tmp : SqlResultCell (sql-null-cell)])
                       (when (with-view ([v rv -> val])
                               (let-view ([c (rt-val-as-cell-view v)])
                                 (rich-val-format-text! c tmp)))
                         (set! fmt (let-view ([(s n) (sql-cell-bytes tmp)])
                                     (sql-copy-text s n)))
                         (set! did-rich #t)))
                     (when (not did-rich)
                       (set! fmt (with-view ([v rv -> val])
                                   (let-view ([c (rt-val-as-cell-view v)])
                                     (sql-format-value c)))))
                     (set-field! rv text fmt))
                   (let ([p (with-view ([tx rv -> text]) (rt-value-text-ptr tx))])
                     (if (rt-ptr-null? p) (rt-empty-cstr-ptr) p)))])))))))

(define-fn (rt-sqlite3-value-blob! [pVal : (Ptr u8)]) -> (Ptr u8)
  (let ([vh (rt-handle-from-ptr pVal)])
    (when (= vh 0) (return (rt-null-ptr)))
    (var [direct : (Ptr u8) (rt-null-ptr)])
    (var [need-text : bool #f])
    (let-view ([(xs xn) (rt-handle-view #:types (RtValue) vh)])
      (when (> xn 0)
        (let-view ([rv (slice-at xs 0)])
          (let ([t (field (field rv val) tag)])
            (cond
              [(= t RT_SQLITE_NULL) (set! direct (rt-null-ptr))]
              [(or (= t RT_SQLITE_BLOB) (= t RT_SQLITE_TEXT))
               (set! direct (with-view ([v rv -> val]) (rt-val-data-or-empty-ptr v)))]
              [else (set! need-text #t)])))))
    (if need-text (rt-sqlite3-value-text! pVal) direct)))

(define-fn (rt-sqlite3-value-bytes! [pVal : (Ptr u8)]) -> i32
  (let ([vh (rt-handle-from-ptr pVal)])
    (when (= vh 0) (return 0))
    (var [need-fmt : bool #f])
    (var [res : i32 0])
    (let-view ([(xs xn) (rt-handle-view #:types (RtValue) vh)])
      (when (> xn 0)
        (let-view ([rv (slice-at xs 0)])
          (let ([t (field (field rv val) tag)]
                [bin-rich (with-view ([v rv -> val]) (rt-val-is-binary-rich? v))]
                [tptr (with-view ([tx rv -> text]) (rt-value-text-ptr tx))]
                [tlen (with-view ([tx rv -> text])
                        (with-view ([d tx -> data]) (boxed-slice-len d)))])
            (cond
              [(= t RT_SQLITE_NULL) (set! res 0)]
              [(and bin-rich (not (rt-ptr-null? tptr))) (set! res (trunc i32 tlen))]
              [(or (= t RT_SQLITE_TEXT) (= t RT_SQLITE_BLOB))
               (set! res (trunc i32 (field (field rv val) len)))]
              [else (set! need-fmt #t)])))))
    (when need-fmt
      (ignore (rt-sqlite3-value-text! pVal))
      (let-view ([(xs xn) (rt-handle-view #:types (RtValue) vh)])
        (when (> xn 0)
          (let-view ([rv (slice-at xs 0)])
            (set! res (trunc i32 (with-view ([tx rv -> text])
                                   (with-view ([d tx -> data]) (boxed-slice-len d)))))))))
    res))

(define-fn (rt-sqlite3-value-subtype [pVal : (Ptr u8)]) -> u32
  (let ([vh (rt-handle-from-ptr pVal)])
    (when (= vh 0) (return 0))
    (let-view ([(xs xn) (rt-handle-view #:types (RtValue) vh)])
      (if (= xn 0)
          0
          (let-view ([rv (slice-at xs 0)])
            (zext u32 (field (field rv val) subtype)))))))

(define-fn (rt-sqlite3-value-dup [pVal : (Ptr u8)]) -> (Ptr u8)
  (let ([vh (rt-handle-from-ptr pVal)])
    (when (= vh 0) (return (rt-null-ptr)))
    (let-view ([(xs xn) (rt-handle-view #:types (RtValue) vh)])
      (if (= xn 0)
          (rt-null-ptr)
          (let-view ([rv (slice-at xs 0)])
            (rt-value-dup-ptr rv))))))

(define-fn (rt-sqlite3-value-free! [pVal : (Ptr u8)]) -> Unit
  (rt-value-free-ptr! pVal))

;; ============================================================================
;; 3. `sqlite3_result_*` & Context Accessors
;; ============================================================================

(define-fn (rt-user-length-limit [dbh : u64]) -> u64
  (when (= dbh 0) (return RT_MVCC_MAX_LENGTH))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (if (= xn 0)
        RT_MVCC_MAX_LENGTH
        (let-view ([db (slice-at xs 0)])
          (let ([lim (array-ref (field db limits) (zext u64 RT_SQLITE_LIMIT_LENGTH))])
            (if (> lim 0) (zext u64 lim) RT_MVCC_MAX_LENGTH))))))

(define-fn (rt-ctx-set-result-scalar! [ctxh : u64] [tag : i32] [iv : i64] [fv : f64]) -> Unit
  (when (= ctxh 0) (return))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtUserCtx) ctxh)])
    (when (> xn 0)
      (let-view #:mut ([ctx (slice-at xs 0)])
        (with-view #:mut ([stopt ctx -> state])
          (let-view ([(ss sn) (optional-box-mut-view stopt)])
            (when (> sn 0)
              (let-view #:mut ([st (slice-at ss 0)])
                (let ([empty-b (bytes-empty)])
                  (let-view ([(es en) (bytes-slice empty-b)])
                    (sql-user-result! st tag 0 iv fv es en)))))))))))

(define-fn (rt-sqlite3-result-null! [pCtx : (Ptr u8)]) -> Unit
  (rt-ctx-set-result-scalar! (rt-handle-from-ptr pCtx) RT_SQLITE_NULL 0 0.0))

(define-fn (rt-sqlite3-result-int64! [pCtx : (Ptr u8)] [val : i64]) -> Unit
  (rt-ctx-set-result-scalar! (rt-handle-from-ptr pCtx) RT_SQLITE_INTEGER val 0.0))

(define-fn (rt-sqlite3-result-int! [pCtx : (Ptr u8)] [val : i32]) -> Unit
  (rt-sqlite3-result-int64! pCtx (sext i64 val)))

(define-fn (rt-sqlite3-result-double! [pCtx : (Ptr u8)] [val : f64]) -> Unit
  (rt-ctx-set-result-scalar! (rt-handle-from-ptr pCtx) RT_SQLITE_FLOAT 0 val))

(define-fn (rt-sqlite3-result-error-toobig! [pCtx : (Ptr u8)]) -> Unit
  (let ([ctxh (rt-handle-from-ptr pCtx)])
    (when (= ctxh 0) (return))
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtUserCtx) ctxh)])
      (when (> xn 0)
        (let-view #:mut ([ctx (slice-at xs 0)])
          (set-field! ctx errcode RT_SQLITE_TOOBIG)
          (set-field! ctx errmsg (bytes-lit "string or blob too big")))))))

(define-fn (rt-sqlite3-result-error-nomem! [pCtx : (Ptr u8)]) -> Unit
  (let ([ctxh (rt-handle-from-ptr pCtx)])
    (when (= ctxh 0) (return))
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtUserCtx) ctxh)])
      (when (> xn 0)
        (let-view #:mut ([ctx (slice-at xs 0)])
          (set-field! ctx errcode RT_SQLITE_NOMEM)
          (set-field! ctx errmsg (bytes-lit "out of memory")))))))

(define-fn (rt-sqlite3-result-error-code! [pCtx : (Ptr u8)] [code : i32]) -> Unit
  (let ([ctxh (rt-handle-from-ptr pCtx)])
    (when (= ctxh 0) (return))
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtUserCtx) ctxh)])
      (when (> xn 0)
        (let-view #:mut ([ctx (slice-at xs 0)])
          (set-field! ctx errcode code)
          (when (with-view ([em ctx -> errmsg]) (= (bytes-len em) 0))
            (set-field! ctx errmsg (rt-cstr-to-bytes (sql-lib-errstr code)))))))))

(define-fn (rt-sqlite3-result-error! [pCtx : (Ptr u8)] [z : (Ptr u8)] [n : i32]) -> Unit
  (let ([ctxh (rt-handle-from-ptr pCtx)])
    (when (= ctxh 0) (return))
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtUserCtx) ctxh)])
      (when (> xn 0)
        (let-view #:mut ([ctx (slice-at xs 0)])
          (set-field! ctx errcode RT_SQLITE_ERROR)
          (cond
            [(rt-ptr-null? z) (set-field! ctx errmsg (bytes-lit "user function error"))]
            [(< n 0) (set-field! ctx errmsg (rt-cstr-to-bytes z))]
            [else
             (let ([take (min (zext u64 n) 511)])
               (set-field! ctx errmsg (rt-ptr-to-bytes z take)))]))))))

(define-fn (rt-user-result-bytes! [pCtx : (Ptr u8)] [tag : i32] [p : (Ptr u8)] [n : u64]
                                  [xDel : (CFn ((Ptr u8)) -> Unit)]) -> Unit
  (var [large : bool #f])
  (let ([ctxh (rt-handle-from-ptr pCtx)]
        [p-null (rt-ptr-null? p)])
    (when (!= ctxh 0)
      (var [dbh : u64 0])
      (let-view ([(xs xn) (rt-handle-view #:types (RtUserCtx) ctxh)])
        (when (> xn 0)
          (let-view ([ctx (slice-at xs 0)]) (set! dbh (field ctx db-handle)))))
      (let ([lim (rt-user-length-limit dbh)])
        (set! large (and (or (not p-null) (= tag RT_SQLITE_BLOB)) (> n lim)))
        (if (or large (and p-null (or (= tag RT_SQLITE_TEXT) (> n 0))))
            (rt-sqlite3-result-null! pCtx)
            (let-view ([(xs xn) (rt-handle-mut-view #:types (RtUserCtx) ctxh)])
              (when (> xn 0)
                (let-view #:mut ([ctx (slice-at xs 0)])
                  (with-view #:mut ([stopt ctx -> state])
                    (let-view ([(ss sn) (optional-box-mut-view stopt)])
                      (when (> sn 0)
                        (let-view #:mut ([st (slice-at ss 0)])
                          (let-view ([(bs bn) (rt-raw-bytes-view p n)])
                            (sql-user-result! st tag 0 0 0.0 bs bn)))))))))))))
  ;; Always reclaim application buffer outside borrow, matching SQLite contract.
  (rt-invoke-destroy! xDel p)
  (when large (rt-sqlite3-result-error-toobig! pCtx)))

(define-fn (rt-sqlite3-result-text64! [pCtx : (Ptr u8)] [z : (Ptr u8)] [n : u64]
                                      [xDel : (CFn ((Ptr u8)) -> Unit)] [_enc : u8]) -> Unit
  (rt-user-result-bytes! pCtx RT_SQLITE_TEXT z n xDel))

(define-fn (rt-sqlite3-result-text! [pCtx : (Ptr u8)] [z : (Ptr u8)] [n : i32]
                                    [xDel : (CFn ((Ptr u8)) -> Unit)]) -> Unit
  (let ([len : u64 (cond [(rt-ptr-null? z) 0]
                         [(< n 0) (rt-cstr-len z)]
                         [else (zext u64 n)])])
    (rt-user-result-bytes! pCtx RT_SQLITE_TEXT z len xDel)))

(define-fn (rt-sqlite3-result-blob64! [pCtx : (Ptr u8)] [p : (Ptr u8)] [n : u64]
                                      [xDel : (CFn ((Ptr u8)) -> Unit)]) -> Unit
  (rt-user-result-bytes! pCtx RT_SQLITE_BLOB p n xDel))

(define-fn (rt-sqlite3-result-blob! [pCtx : (Ptr u8)] [p : (Ptr u8)] [n : i32]
                                    [xDel : (CFn ((Ptr u8)) -> Unit)]) -> Unit
  (when (< n 0)
    (rt-invoke-destroy! xDel p)
    (rt-sqlite3-result-error-code! pCtx RT_SQLITE_MISUSE)
    (return))
  (rt-user-result-bytes! pCtx RT_SQLITE_BLOB p (zext u64 n) xDel))

(define-fn (rt-sqlite3-result-zeroblob! [pCtx : (Ptr u8)] [n : i32]) -> Unit
  (let ([ctxh (rt-handle-from-ptr pCtx)])
    (when (= ctxh 0) (return))
    (var [dbh : u64 0])
    (let-view ([(xs xn) (rt-handle-view #:types (RtUserCtx) ctxh)])
      (when (> xn 0)
        (let-view ([ctx (slice-at xs 0)]) (set! dbh (field ctx db-handle)))))
    (if (and (> n 0) (> (zext u64 n) (rt-user-length-limit dbh)))
        (begin
          (rt-sqlite3-result-null! pCtx)
          (rt-sqlite3-result-error-toobig! pCtx))
        (let-view ([(xs xn) (rt-handle-mut-view #:types (RtUserCtx) ctxh)])
          (when (> xn 0)
            (let-view #:mut ([ctx (slice-at xs 0)])
              (with-view #:mut ([stopt ctx -> state])
                (let-view ([(ss sn) (optional-box-mut-view stopt)])
                  (when (> sn 0)
                    (let-view #:mut ([st (slice-at ss 0)])
                      (sql-user-zeros! st n)))))))))))

(define-fn (rt-sqlite3-result-value! [pCtx : (Ptr u8)] [pVal : (Ptr u8)]) -> Unit
  (let ([ctxh (rt-handle-from-ptr pCtx)]
        [vh   (rt-handle-from-ptr pVal)])
    (when (= ctxh 0) (return))
    (when (= vh 0)
      (rt-sqlite3-result-null! pCtx)
      (return))
    (let-view ([(cxs cxn) (rt-handle-mut-view #:types (RtUserCtx) ctxh)]
               [(vxs vxn) (rt-handle-view #:types (RtValue) vh)])
      (when (and (> cxn 0) (> vxn 0))
        (let-view #:mut ([ctx (slice-at cxs 0)])
          (let-view ([rv (slice-at vxs 0)])
            (with-view #:mut ([stopt ctx -> state])
              (let-view ([(ss sn) (optional-box-mut-view stopt)])
                (when (> sn 0)
                  (let-view #:mut ([st (slice-at ss 0)])
                    (with-view ([v rv -> val])
                      (let-view ([c (rt-val-as-cell-view v)])
                        (let-view ([(bs bn) (sql-cell-bytes c)])
                          (sql-user-result! st (field c tag) (field c subtype)
                                            (field c i) (field c f) bs bn))))))))))))))

(define-fn (rt-sqlite3-result-subtype! [pCtx : (Ptr u8)] [subtype : u32]) -> Unit
  (let ([ctxh (rt-handle-from-ptr pCtx)])
    (when (= ctxh 0) (return))
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtUserCtx) ctxh)])
      (when (> xn 0)
        (let-view #:mut ([ctx (slice-at xs 0)])
          (with-view #:mut ([stopt ctx -> state])
            (let-view ([(ss sn) (optional-box-mut-view stopt)])
              (when (> sn 0)
                (let-view #:mut ([st (slice-at ss 0)])
                  (sql-user-subtype! st subtype))))))))))

(define-fn (rt-sqlite3-user-data [pCtx : (Ptr u8)]) -> (Ptr u8)
  (let ([ctxh (rt-handle-from-ptr pCtx)])
    (when (= ctxh 0) (return (rt-null-ptr)))
    (let-view ([(xs xn) (rt-handle-view #:types (RtUserCtx) ctxh)])
      (if (= xn 0) (rt-null-ptr) (let-view ([ctx (slice-at xs 0)]) (field ctx user-data))))))

(define-fn (rt-sqlite3-context-db-handle [pCtx : (Ptr u8)]) -> (Ptr u8)
  (let ([ctxh (rt-handle-from-ptr pCtx)])
    (when (= ctxh 0) (return (rt-null-ptr)))
    (let-view ([(xs xn) (rt-handle-view #:types (RtUserCtx) ctxh)])
      (if (= xn 0)
          (rt-null-ptr)
          (let-view ([ctx (slice-at xs 0)]) (rt-handle-to-ptr (field ctx db-handle)))))))

(define-fn (rt-sqlite3-aggregate-context! [pCtx : (Ptr u8)] [nBytes : i32]) -> (Ptr u8)
  (let ([ctxh (rt-handle-from-ptr pCtx)])
    (when (= ctxh 0) (return (rt-null-ptr)))
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtUserCtx) ctxh)])
      (if (= xn 0)
          (rt-null-ptr)
          (let-view #:mut ([ctx (slice-at xs 0)])
            (with-view #:mut ([stopt ctx -> state])
              (let-view ([(ss sn) (optional-box-mut-view stopt)])
                (if (= sn 0)
                    (rt-null-ptr)
                    (let-view #:mut ([st (slice-at ss 0)])
                      (when (> nBytes 0) (sql-user-buffer! st nBytes))
                      (rt-user-state-buf-ptr st))))))))))

(define-fn (rt-sqlite3-get-auxdata [pCtx : (Ptr u8)] [idx : i32]) -> (Ptr u8)
  (let ([ctxh (rt-handle-from-ptr pCtx)])
    (when (= ctxh 0) (return (rt-null-ptr)))
    (let-view ([(xs xn) (rt-handle-view #:types (RtUserCtx) ctxh)])
      (if (= xn 0)
          (rt-null-ptr)
          (let-view ([ctx (slice-at xs 0)])
            (with-view ([stopt ctx -> state])
              (let-view ([(ss sn) (optional-box-view stopt)])
                (if (= sn 0)
                    (rt-null-ptr)
                    (let-view ([st (slice-at ss 0)])
                      (sql-user-aux-get st idx rt-native-aux-data (rt-null-ptr)))))))))))

(define-fn (rt-sqlite3-set-auxdata! [pCtx : (Ptr u8)] [idx : i32] [pAux : (Ptr u8)]
                                    [xDelete : (CFn ((Ptr u8)) -> Unit)]) -> Unit
  (let ([aux (rt-native-aux-make pAux xDelete)]
        [ctxh (rt-handle-from-ptr pCtx)])
    (when (= ctxh 0)
      ;; `aux` drops here and invokes `xDelete(pAux)` if present.
      (return))
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtUserCtx) ctxh)])
      (when (> xn 0)
        (let-view #:mut ([ctx (slice-at xs 0)])
          (with-view #:mut ([stopt ctx -> state])
            (let-view ([(ss sn) (optional-box-mut-view stopt)])
              (when (> sn 0)
                (let-view #:mut ([st (slice-at ss 0)])
                  (sql-user-aux-set! st idx aux))))))))))

;; ============================================================================
;; 4. Engine-Internal UDF Invocation (Scalar & Aggregate)
;; ============================================================================

(define-fn (rt-udf-enter! [dbh : u64] [name : (Ref (Slice u8 n))] [n : u64]
                          [argc : i32] [aggregate : bool]
                          [out-target : (Mut RtUdfTarget)]) -> bool
  (when (= dbh 0) (return #f))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (if (= xn 0)
        #f
        (let-view #:mut ([db (slice-at xs 0)])
          (with-view #:mut ([udfs db -> udfs])
            (sql-function-enter! udfs name n argc aggregate
              (lambda ([def : (Ref RtUdfDef)])
                (mut-set! out-target (rt-udf-def-target def)))))))))

(define-fn (rt-udf-leave! [dbh : u64]) -> Unit
  (when (= dbh 0) (return))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (with-view #:mut ([udfs db -> udfs])
          (sql-function-leave! udfs))))))

(define-fn (rt-invoke-user-args! [udf : (Ref RtUdfTarget)] [ctx-ptr : (Ptr u8)]
                                 [args : (Ref (Slice SqlResultCell n))] [n : u64]
                                 [scalar : bool]) -> Unit
  (when (= n 0)
    (let ([empty-ptrs (vec-new #:types ((Ptr u8)))])
      (let-view ([(ps pn) (vec-slice empty-ptrs)])
        (if scalar
            (rt-udf-invoke-scalar! udf ctx-ptr 0 ps pn)
            (rt-udf-invoke-step! udf ctx-ptr 0 ps pn))))
    (return))
  ;; Allocate transient `RtValue` argument descriptors and pointer table.
  ;; Every `RtValue` drops automatically after the callback returns.
  (var [uvals : (Vec RtValue) (vec-with-cap #:types (RtValue) n)])
  (for-index ([i n])
    (let-view ([c (slice-at args i)])
      (vec-push! uvals (rt-value-from-cell-borrowed c))))
  (var [uptrs : (Vec (Ptr u8)) (vec-with-cap #:types ((Ptr u8)) n)])
  (let-view ([(vs vn) (vec-slice uvals)])
    (for-index ([i vn])
      (let-view ([rv (slice-at vs i)])
        (vec-push! uptrs (rt-value-as-ptr rv))))
    (let-view ([(ps pn) (vec-slice uptrs)])
      (if scalar
          (rt-udf-invoke-scalar! udf ctx-ptr (trunc i32 vn) ps pn)
          (rt-udf-invoke-step! udf ctx-ptr (trunc i32 vn) ps pn)))))

;; Invoke an aggregate step (`final = #f`) or finalizer (`final = #t`) against
;; a group's `(Mut (SqlUserState RtNativeAux))`. Records any UDF error into
;; `out-err` / `out-errmsg` (first-error-wins). On `final = #t` and success,
;; writes the result cell into `out-val`.
(define-fn (rt-call-user-agg! [dbh : u64] [udf : (Ref RtUdfTarget)]
                              [state : (Mut (SqlUserState RtNativeAux))]
                              [args : (Ref (Slice SqlResultCell n))] [n : u64]
                              [final : bool] [out-val : (Mut SqlResultCell)]
                              [out-err : (Mut i32)] [out-errmsg : (Mut Bytes)]) -> Unit
  (var [moved : (SqlUserState RtNativeAux) (sql-user-new #:types (RtNativeAux))])
  (swap! moved state)
  (var [ctx : RtUserCtx
         (RtUserCtx dbh (rt-udf-target-user-data udf) (box-present moved)
                    RT_SQLITE_OK (bytes-empty))])
  (rt-with-mut-handle ctx
    (lambda ([ctxh : u64])
      (let ([cptr (rt-handle-to-ptr ctxh)])
        (if final
            (begin
              (rt-sqlite3-result-null! cptr)
              (rt-udf-invoke-final! udf cptr))
            (rt-invoke-user-args! udf cptr args n #f)))))
  ;; Restore the group's `SqlUserState` back out of `ctx`.
  (let ([stopt (replace-field! ctx state (box-empty #:types ((SqlUserState RtNativeAux))))])
    (var [back : (OptionalBox (SqlUserState RtNativeAux)) stopt])
    (let-view ([(ss sn) (optional-box-mut-view back)])
      (when (> sn 0)
        (let-view #:mut ([s0 (slice-at ss 0)])
          (swap! s0 state)))))
  (let ([ec (field ctx errcode)])
    (if (!= ec RT_SQLITE_OK)
        (when (= out-err RT_SQLITE_OK)
          (mut-set! out-err ec)
          (let ([em (replace-field! ctx errmsg (bytes-empty))])
            (if (> (bytes-len em) 0)
                (mut-set! out-errmsg em)
                (mut-set! out-errmsg (rt-cstr-to-bytes (sql-lib-errstr ec))))))
        (when final
          (sql-user-take! state out-val)))))

;; Invoke a scalar UDF (`xFunc`), leaving the UDF registry immediately afterward.
;; Caller must have already entered the registry via `rt-udf-enter!`.
(define-fn (rt-call-user-scalar! [dbh : u64] [udf : (Ref RtUdfTarget)]
                                 [args : (Ref (Slice SqlResultCell n))] [n : u64]
                                 [out-val : (Mut SqlResultCell)]
                                 [out-err : (Mut i32)] [out-errmsg : (Mut Bytes)]) -> Unit
  (var [ctx : RtUserCtx
         (RtUserCtx dbh (rt-udf-target-user-data udf)
                    (box-present (sql-user-new #:types (RtNativeAux)))
                    RT_SQLITE_OK (bytes-empty))])
  (rt-with-mut-handle ctx
    (lambda ([ctxh : u64])
      (rt-invoke-user-args! udf (rt-handle-to-ptr ctxh) args n #t)))
  (let ([ec (field ctx errcode)])
    (if (!= ec RT_SQLITE_OK)
        (when (= out-err RT_SQLITE_OK)
          (mut-set! out-err ec)
          (let ([em (replace-field! ctx errmsg (bytes-empty))])
            (if (> (bytes-len em) 0)
                (mut-set! out-errmsg em)
                (mut-set! out-errmsg (rt-cstr-to-bytes (sql-lib-errstr ec))))))
        (with-view #:mut ([stopt ctx -> state])
          (let-view ([(ss sn) (optional-box-mut-view stopt)])
            (when (> sn 0)
              (let-view #:mut ([st (slice-at ss 0)])
                (sql-user-take! st out-val)))))))
  (rt-udf-leave! dbh))

;; ============================================================================
;; 5. Concurrency-First MVCC C API (`db_engine_*` & `db_conn_*`)
;; ============================================================================

(define-fn (rt-sqlite-rc-to-db-rc [rc : i32]) -> i32 #:inline always
  (if (= rc RT_SQLITE_BUSY_SNAPSHOT) RT_DB_CONFLICT rc))

(define-fn (rt-db-engine-wrap! [sdb-sh : (Shared RtSharedDb)] [use-flags : i32]
                               [out-engine : (Ptr u8)]) -> i32
  (let* ([ro (let-view ([s (shared-deref sdb-sh)]) (field s is-readonly))]
         [ef (if ro
                 (bitor (bitand use-flags (bitnot (bitor RT_SQLITE_OPEN_READWRITE RT_SQLITE_OPEN_CREATE)))
                        RT_SQLITE_OPEN_READONLY)
                 use-flags)]
         [eh (rt-handle-alloc (RtDbEngine sdb-sh ef))])
    (rt-write-ptr-ptr! out-engine (rt-handle-to-ptr eh))
    RT_DB_OK))

(define-fn (rt-db-engine-open! [path : (Ptr u8)] [flags : i32] [out-engine : (Ptr u8)]) -> i32
  (when (rt-ptr-null? out-engine) (return RT_DB_MISUSE))
  (rt-write-ptr-ptr! out-engine (rt-null-ptr))
  (let ([use-flags (if (= flags 0) (bitor RT_SQLITE_OPEN_READWRITE RT_SQLITE_OPEN_CREATE) flags)])
    (var [out-sdb : OptSharedDb (SdbNone)])
    (let ([rc (let-view ([(ps pn) (rt-cstr-view path)])
                (rt-sdb-acquire! ps pn use-flags out-sdb))])
      (when (!= rc RT_SQLITE_OK) (return (rt-sqlite-rc-to-db-rc rc)))
      (match out-sdb
        [(SdbNone) RT_DB_ERROR]
        [(SdbSome sdb-sh) (rt-db-engine-wrap! sdb-sh use-flags out-engine)]))))

(define-fn (rt-db-engine-close! [eh : u64]) -> i32
  (when (= eh 0) (return RT_DB_OK))
  (var [rel : OptSharedDb (SdbNone)])
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (when (> xn 0)
      (let-view ([eng (slice-at xs 0)])
        (set! rel (SdbSome (shared-clone (field eng sdb)))))))
  (rt-handle-free! #:types (RtDbEngine) eh)
  (match rel
    [(SdbSome sdb-sh) (rt-sdb-release! sdb-sh)]
    [(SdbNone) (void)])
  RT_DB_OK)

(define-fn (rt-db-engine-open-object-ex! [prefix : (Ptr u8)] [ops : (Ptr u8)] [ops-ctx : (Ptr u8)]
                                         [take-ownership : i32] [cache-dir : (Ptr u8)]
                                         [cache-mb : u64] [chunk-pages : u64]
                                         [ref-kind : i32] [ref-name : (Ptr u8)]
                                         [flags : i32] [out-engine : (Ptr u8)]) -> i32
  (when (or (rt-ptr-null? out-engine) (rt-ptr-null? ops)) (return RT_DB_MISUSE))
  (rt-write-ptr-ptr! out-engine (rt-null-ptr))
  (let ([use-flags (if (= ref-kind 1)
                       RT_SQLITE_OPEN_READONLY
                       (if (= flags 0) (bitor RT_SQLITE_OPEN_READWRITE RT_SQLITE_OPEN_CREATE) flags))])
    (var [out-sdb : OptSharedDb (SdbNone)])
    (let ([rc (rt-sdb-open-object-custom-ex! prefix ops ops-ctx take-ownership cache-dir
                                             cache-mb chunk-pages ref-kind ref-name
                                             (!= (bitand use-flags RT_SQLITE_OPEN_CREATE) 0) out-sdb)])
      (when (!= rc RT_SQLITE_OK) (return (rt-sqlite-rc-to-db-rc rc)))
      (match out-sdb
        [(SdbNone) RT_DB_ERROR]
        [(SdbSome sdb-sh) (rt-db-engine-wrap! sdb-sh use-flags out-engine)]))))

(define-fn (rt-db-engine-open-object! [prefix : (Ptr u8)] [ops : (Ptr u8)] [ops-ctx : (Ptr u8)]
                                      [take-ownership : i32] [cache-dir : (Ptr u8)]
                                      [cache-mb : u64] [chunk-pages : u64] [flags : i32]
                                      [out-engine : (Ptr u8)]) -> i32
  (rt-db-engine-open-object-ex! prefix ops ops-ctx take-ownership cache-dir cache-mb chunk-pages
                                0 (rt-null-ptr) flags out-engine))

(define-fn (rt-db-engine-sync-remote! [eh : u64] [out-updated : (Ptr u8)]) -> i32
  (when (= eh 0) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        RT_DB_MISUSE
        (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
          (var [upd : i32 0])
          (let ([rc (rt-sdb-sync-object-remote! sdb upd)])
            (rt-write-i32-ptr! out-updated upd)
            (rt-sqlite-rc-to-db-rc rc))))))

(define-fn (rt-db-engine-set-sync-policy! [eh : u64] [sync-ms : u32] [max-stale-ms : u32]) -> i32
  (when (= eh 0) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        RT_DB_MISUSE
        (let-view ([de (slice-at xs 0)])
          (rt-sqlite-rc-to-db-rc (rt-sdb-set-sync-policy! (field de sdb) sync-ms max-stale-ms))))))

(define-fn (rt-db-engine-head-etag [eh : u64] [out-etag : (Ptr u8)] [ecap : u64]
                                   [out-etag-len : (Ptr u8)]) -> i32
  (rt-write-u64-ptr! out-etag-len 0)
  (when (and (not (rt-ptr-null? out-etag)) (> ecap 0))
    (let ([eb (bytes-empty)])
      (let-view ([(es en) (bytes-slice eb)])
        (ignore (rt-copy-slice-to-ptr! out-etag ecap es en #t)))))
  (when (= eh 0) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        RT_DB_MISUSE
        (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
          (when (not (field sdb is-object)) (return RT_DB_ERROR))
          (let ([ok (with-view ([eng sdb -> engine])
                      (br-engine-head-snapshot-cstr! eng (rt-null-u64-ptr)
                        out-etag ecap (rt-ptr-as-u64-ptr out-etag-len)
                        (rt-null-ptr) 0 (rt-null-u64-ptr)))])
            (if (!= ok 0) RT_DB_OK RT_DB_ERROR))))))

(define-fn (rt-db-engine-notify-etag! [eh : u64] [remote-etag : (Ptr u8)] [etag-len : u64]
                                      [out-updated : (Ptr u8)]) -> i32
  (when (= eh 0) (return RT_DB_MISUSE))
  (let ([eff-len (if (and (not (rt-ptr-null? remote-etag)) (= etag-len 0))
                     (rt-cstr-len remote-etag)
                     etag-len)])
    (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
      (if (= xn 0)
          RT_DB_MISUSE
          (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
            (var [upd : i32 0])
            (let ([rc (let-view ([(es en) (rt-raw-bytes-view remote-etag eff-len)])
                        (rt-sdb-notify-etag! sdb es en upd))])
              (rt-write-i32-ptr! out-updated upd)
              (rt-sqlite-rc-to-db-rc rc)))))))

(define-fn (rt-db-engine-apply-remote-head! [eh : u64] [head-bytes : (Ptr u8)] [head-len : u64]
                                            [etag : (Ptr u8)] [etag-len : u64]
                                            [out-updated : (Ptr u8)]) -> i32
  (when (= eh 0) (return RT_DB_MISUSE))
  (let ([eff-elen (if (and (not (rt-ptr-null? etag)) (= etag-len 0))
                      (rt-cstr-len etag)
                      etag-len)])
    (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
      (if (= xn 0)
          RT_DB_MISUSE
          (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
            (var [upd : i32 0])
            (let ([rc (let-view ([(hs hn) (rt-raw-bytes-view head-bytes head-len)]
                                 [(es en) (rt-raw-bytes-view etag eff-elen)])
                        (rt-sdb-apply-remote-head! sdb hs hn es en upd))])
              (rt-write-i32-ptr! out-updated upd)
              (rt-sqlite-rc-to-db-rc rc)))))))

(define-fn (rt-db-engine-set-notify! [eh : u64] [is-sync : bool]
                                     [cb : (CFn ((Ptr u8) u64 (Ptr u8) u64 (Ptr u8) u64) -> Unit)]
                                     [user-data : (Ptr u8)]) -> i32
  (when (= eh 0) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        RT_DB_MISUSE
        (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
          (with-view ([pol sdb -> obj-policy])
            (let-view #:mut ([p (mutex-lock-view pol)])
              (if is-sync
                  (set-field! p sync-cb (rt-head-notify-make cb user-data))
                  (set-field! p commit-cb (rt-head-notify-make cb user-data)))))
          RT_DB_OK))))

(define-fn (rt-db-engine-set-commit-notify!
             [eh : u64]
             [cb : (CFn ((Ptr u8) u64 (Ptr u8) u64 (Ptr u8) u64) -> Unit)]
             [user-data : (Ptr u8)]) -> i32
  (rt-db-engine-set-notify! eh #f cb user-data))

(define-fn (rt-db-engine-set-remote-sync-notify!
             [eh : u64]
             [cb : (CFn ((Ptr u8) u64 (Ptr u8) u64 (Ptr u8) u64) -> Unit)]
             [user-data : (Ptr u8)]) -> i32
  (rt-db-engine-set-notify! eh #t cb user-data))

(define-fn (rt-db-engine-gc-objects! [eh : u64] [compact : i32] [min-keep-txid : u64]) -> i64
  (when (= eh 0) (return -1))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        -1
        (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
          (rt-sdb-gc-objects! sdb compact min-keep-txid)))))

(define-fn (rt-db-engine-set-commit-policy! [eh : u64] [linger-ms : u32]
                                            [flush-ms : u32] [flush-max-commits : u32]) -> i32
  (when (= eh 0) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        RT_DB_MISUSE
        (let-view ([de (slice-at xs 0)])
          (rt-sqlite-rc-to-db-rc
            (rt-sdb-set-commit-policy! (field de sdb) linger-ms flush-ms flush-max-commits))))))

(define-fn (rt-db-engine-flush! [eh : u64]) -> i32
  (when (= eh 0) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        RT_DB_MISUSE
        (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
          (rt-sqlite-rc-to-db-rc (rt-sdb-flush-object! sdb #t))))))

(define-fn (rt-db-engine-obj-stats [eh : u64] [out-stats : (Ptr u8)]) -> i32
  (when (or (= eh 0) (rt-ptr-null? out-stats)) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        RT_DB_MISUSE
        (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
          (with-view ([eng sdb -> engine])
            (br-engine-obj-stats! eng out-stats))))))

(define-fn (rt-db-engine-evict-cache! [eh : u64]) -> u64
  (when (= eh 0) (return 0))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        0
        (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
          (if (not (field sdb is-cow))
              0
              (with-view ([eng sdb -> engine])
                (db-engine-cow-evict-all! eng)))))))

(define-fn (rt-db-engine-checkpoint! [eh : u64] [out-frames-written : (Ptr u8)]) -> i32
  (when (= eh 0) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        RT_DB_MISUSE
        (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
          (var [frames : u64 0])
          (let ([rc (rt-sdb-checkpoint! sdb frames)])
            (rt-write-u64-ptr! out-frames-written frames)
            (rt-sqlite-rc-to-db-rc rc))))))

(define-fn (rt-db-engine-set-max-snapshot-lag! [eh : u64] [max-lag : u64]) -> i32
  (when (= eh 0) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        RT_DB_MISUSE
        (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
          (with-view ([eng sdb -> engine])
            (db-engine-set-max-snapshot-lag! eng max-lag))
          RT_DB_OK))))

(define-fn (rt-db-engine-stats [eh : u64] [out-stats : (Ptr u8)]) -> i32
  (when (or (= eh 0) (rt-ptr-null? out-stats)) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        RT_DB_MISUSE
        (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
          (let ([extra (rt-sdb-active-snapshots sdb)]
                [ckpts (with-view ([c sdb -> cow-checkpoints]) (atomic-load c #:order acquire))]
                [cbase (with-view ([c sdb -> cow-ckpt-written-base]) (atomic-load c #:order acquire))])
            (with-view ([eng sdb -> engine])
              (br-engine-stats! eng (field sdb is-cow) extra ckpts cbase out-stats)))))))

(define-fn (rt-db-engine-reclaim-epoch!) -> Unit
  (rt-epoch-reclaim!))

;; --- Object-Storage Persistent Branching, Snapshots, Diff & Sweep ---

(define-fn (rt-db-engine-pre-flush! [sdb : (Ref RtSharedDb)]) -> i32
  (when (not (field sdb is-object)) (return RT_DB_ERROR))
  (when (not (field sdb is-readonly))
    (let ([frc (rt-sdb-flush-object! sdb #t)])
      (when (!= frc RT_SQLITE_OK) (return (rt-sqlite-rc-to-db-rc frc)))))
  RT_DB_OK)

(define-fn (rt-db-engine-mut-lock! [sdb : (Ref RtSharedDb)]) -> Unit
  (rt-commit-exec-lock! sdb)
  (when (not (field sdb is-readonly))
    (ignore (rt-sdb-flush-object-ex! sdb #t #t))
    (rt-sdb-obj-flush-lock! sdb)))

(define-fn (rt-db-engine-mut-unlock! [sdb : (Ref RtSharedDb)] [rc : i32]) -> i32
  (when (not (field sdb is-readonly)) (rt-sdb-obj-flush-unlock! sdb))
  (rt-commit-exec-unlock! sdb)
  (when (= rc 0) (rt-sdb-finish-remote-sync! sdb 1))
  (br-rc-to-db-rc rc))

(define-fn (rt-db-engine-branch-create! [eh : u64] [new-name : (Ptr u8)]
                                        [src-ref-kind : i32] [src-name : (Ptr u8)]) -> i32
  (when (or (= eh 0) (rt-ptr-null? new-name)) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        RT_DB_MISUSE
        (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
          (let ([prc (rt-db-engine-pre-flush! sdb)])
            (when (!= prc RT_DB_OK) (return prc))
            (let ([nb (rt-cstr-to-bytes new-name)]
                  [sb (rt-cstr-to-bytes src-name)])
              (br-rc-to-db-rc
                (with-view ([eng sdb -> engine])
                  (db-engine-branch-create! eng nb src-ref-kind sb)))))))))

(define-fn (rt-db-engine-branch-delete! [eh : u64] [name : (Ptr u8)]) -> i32
  (when (or (= eh 0) (rt-ptr-null? name)) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        RT_DB_MISUSE
        (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
          (when (not (field sdb is-object)) (return RT_DB_ERROR))
          (let ([nb (rt-cstr-to-bytes name)])
            (br-rc-to-db-rc
              (with-view ([eng sdb -> engine])
                (db-engine-branch-delete! eng nb))))))))

(define-fn (rt-db-engine-branch-list [eh : u64]
                                     [cb : (CFn ((Ptr u8) (Ptr BrAbiBranchInfo)) -> i32)]
                                     [user-data : (Ptr u8)]) -> i32
  (when (= eh 0) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        RT_DB_MISUSE
        (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
          (when (not (field sdb is-object)) (return RT_DB_ERROR))
          (with-view ([eng sdb -> engine])
            (br-engine-branch-list! eng cb user-data))))))

(define-fn (rt-db-engine-branch-reset! [eh : u64] [target-branch : (Ptr u8)]
                                       [src-ref-kind : i32] [src-name : (Ptr u8)]) -> i32
  (when (= eh 0) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        RT_DB_MISUSE
        (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
          (when (not (field sdb is-object)) (return RT_DB_ERROR))
          (rt-db-engine-mut-lock! sdb)
          (let* ([tb (rt-cstr-to-bytes target-branch)]
                 [sb (rt-cstr-to-bytes src-name)]
                 [rc (with-view ([eng sdb -> engine])
                       (db-engine-branch-reset! eng tb src-ref-kind sb))])
            (rt-db-engine-mut-unlock! sdb rc))))))

(define-fn (rt-db-engine-branch-promote! [eh : u64] [src-branch : (Ptr u8)]
                                         [target-branch : (Ptr u8)] [flags : i32]) -> i32
  (when (or (= eh 0) (rt-ptr-null? src-branch)) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        RT_DB_MISUSE
        (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
          (when (not (field sdb is-object)) (return RT_DB_ERROR))
          (rt-db-engine-mut-lock! sdb)
          (let* ([sb (rt-cstr-to-bytes src-branch)]
                 [tb (rt-cstr-to-bytes target-branch)]
                 [rc (with-view ([eng sdb -> engine])
                       (db-engine-branch-promote! eng sb tb (!= (bitand flags 1) 0)))])
            (rt-db-engine-mut-unlock! sdb rc))))))

(define-fn (rt-db-engine-snapshot-create! [eh : u64] [snap-name : (Ptr u8)]
                                          [src-branch : (Ptr u8)]) -> i32
  (when (or (= eh 0) (rt-ptr-null? snap-name)) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        RT_DB_MISUSE
        (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
          (let ([prc (rt-db-engine-pre-flush! sdb)])
            (when (!= prc RT_DB_OK) (return prc))
            (let ([sn (rt-cstr-to-bytes snap-name)]
                  [sb (rt-cstr-to-bytes src-branch)])
              (br-rc-to-db-rc
                (with-view ([eng sdb -> engine])
                  (db-engine-snapshot-create! eng sn sb)))))))))

(define-fn (rt-db-engine-snapshot-delete! [eh : u64] [snap-name : (Ptr u8)]) -> i32
  (when (or (= eh 0) (rt-ptr-null? snap-name)) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        RT_DB_MISUSE
        (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
          (when (not (field sdb is-object)) (return RT_DB_ERROR))
          (let ([sn (rt-cstr-to-bytes snap-name)])
            (br-rc-to-db-rc
              (with-view ([eng sdb -> engine])
                (db-engine-snapshot-delete! eng sn))))))))

(define-fn (rt-db-engine-snapshot-list [eh : u64]
                                       [cb : (CFn ((Ptr u8) (Ptr BrAbiSnapshotInfo)) -> i32)]
                                       [user-data : (Ptr u8)]) -> i32
  (when (= eh 0) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        RT_DB_MISUSE
        (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
          (when (not (field sdb is-object)) (return RT_DB_ERROR))
          (with-view ([eng sdb -> engine])
            (br-engine-snapshot-list! eng cb user-data))))))

(define-fn (rt-db-engine-diff [eh : u64]
                              [a-ref-kind : i32] [a-name : (Ptr u8)]
                              [b-ref-kind : i32] [b-name : (Ptr u8)]
                              [flags : i32]
                              [cb : (CFn ((Ptr u8) (Ptr BrAbiDiffEntry)) -> i32)]
                              [user-data : (Ptr u8)]
                              [out-stats : (Ptr u8)]) -> i32
  (when (= eh 0) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        RT_DB_MISUSE
        (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
          (let ([prc (rt-db-engine-pre-flush! sdb)])
            (when (!= prc RT_DB_OK) (return prc))
            (let-view ([(as al) (rt-cstr-view a-name)]
                       [(bs bl) (rt-cstr-view b-name)])
              (with-view ([eng sdb -> engine])
                (br-engine-diff! eng a-ref-kind as al b-ref-kind bs bl
                                 flags cb user-data out-stats))))))))

;; --- Pinned-Root MVCC Diff & Snapshot Read API (Delta-over-MVCC IVM) ---

(define-fn (rt-db-engine-pin-current-root! [eh : u64] [out-pin : (Ptr u8)]) -> i32
  (when (or (= eh 0) (rt-ptr-null? out-pin)) (return RT_DB_MISUSE))
  (rt-write-ptr-ptr! out-pin (rt-null-ptr))
  (var [sdb-opt : OptSharedDb (SdbNone)])
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (when (> xn 0)
      (let-view ([de (slice-at xs 0)])
        (set! sdb-opt (SdbSome (rt-sdb-retain (field de sdb)))))))
  (match sdb-opt
    [(SdbNone) RT_DB_MISUSE]
    [(SdbSome sdb-sh)
     (var [cached-cat : OptCatalogSnap (CatNone)])
     (var [cached-gen : u64 0])
     (var [stripe : u8 0])
     (var [cat-opt : OptCatalogSnap (CatNone)])
     (let ([tx-opt (let-view ([sdb (shared-deref sdb-sh)])
                     (when (field sdb is-cow)
                       (rt-sdb-sync-cow-if-needed! sdb))
                     (rt-begin-catalog-tx-slot! sdb cached-cat cached-gen #t stripe cat-opt))])
       (if (box-empty? tx-opt)
           (begin
             (rt-sdb-release! sdb-sh)
             RT_DB_CONFLICT)
           (match cat-opt
             [(CatNone)
              (var [tx-tmp : (OptionalBox TxState) tx-opt])
              (let-view ([sdb (shared-deref sdb-sh)])
                (rt-engine-tx-free! sdb tx-tmp stripe))
              (rt-sdb-release! sdb-sh)
              RT_DB_ERROR]
             [(CatSome cat)
              (let ([ph (rt-handle-alloc (RtRootPin eh sdb-sh tx-opt stripe cat))])
                (rt-write-ptr-ptr! out-pin (rt-handle-to-ptr ph))
                RT_DB_OK)])))]))

(define-fn (rt-db-root-pin-txid [ph : u64]) -> u64
  (when (= ph 0) (return 0))
  (let-view ([(xs xn) (rt-handle-view #:types (RtRootPin) ph)])
    (if (= xn 0)
        0
        (let-view ([p (slice-at xs 0)])
          (with-view ([tb p -> tx])
            (let-view ([(ts tn) (optional-box-view tb)])
              (if (= tn 0)
                  0
                  (let-view ([t (slice-at ts 0)])
                    (with-view ([sn t -> snapshot])
                      (db-root-commit-seq sn))))))))))

(define-fn (rt-db-root-pin-lineage [ph : u64]) -> u64
  (when (= ph 0) (return 0))
  (let-view ([(xs xn) (rt-handle-view #:types (RtRootPin) ph)])
    (if (= xn 0)
        0
        (let-view ([p (slice-at xs 0)])
          (with-view ([tb p -> tx])
            (let-view ([(ts tn) (optional-box-view tb)])
              (if (= tn 0)
                  0
                  (let-view ([t (slice-at ts 0)])
                    (with-view ([sn t -> snapshot])
                      (db-root-lineage sn))))))))))

(define-fn (rt-db-root-pin-release! [ph : u64]) -> Unit
  (when (= ph 0) (return))
  (var [sdb-opt : OptSharedDb (SdbNone)])
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtRootPin) ph)])
    (when (> xn 0)
      (let-view #:mut ([p (slice-at xs 0)])
        (let ([st (field p stripe)]
              [s-sh (shared-clone (field p sdb))])
          (with-view #:mut ([tb p -> tx])
            (let-view ([sdb (shared-deref s-sh)])
              (rt-engine-tx-free! sdb tb st)))
          (set! sdb-opt (SdbSome s-sh))))))
  (rt-handle-free! #:types (RtRootPin) ph)
  (match sdb-opt
    [(SdbSome sdb-sh) (rt-sdb-release! sdb-sh)]
    [(SdbNone) (void)]))

(define-fn (rt-db-engine-diff-pins [eh : u64]
                                   [pa : u64] [pb : u64]
                                   [flags : i32]
                                   [cb : (CFn ((Ptr u8) (Ptr BrAbiDiffEntry)) -> i32)]
                                   [user-data : (Ptr u8)]
                                   [out-stats : (Ptr u8)]) -> i32
  (when (or (= eh 0) (= pa 0) (= pb 0)) (return RT_DB_MISUSE))
  (var [ra-opt : OptDbRoot (NoDbRoot)])
  (var [rb-opt : OptDbRoot (NoDbRoot)])
  (let-view ([(xs xn) (rt-handle-view #:types (RtRootPin) pa)])
    (when (> xn 0)
      (let-view ([p (slice-at xs 0)])
        (when (= (field p engine-handle) eh)
          (with-view ([tb p -> tx])
            (let-view ([(ts tn) (optional-box-view tb)])
              (when (> tn 0)
                (let-view ([t (slice-at ts 0)])
                  (with-view ([sn t -> snapshot])
                    (set! ra-opt (SomeDbRoot (shared-clone sn))))))))))))
  (let-view ([(xs xn) (rt-handle-view #:types (RtRootPin) pb)])
    (when (> xn 0)
      (let-view ([p (slice-at xs 0)])
        (when (= (field p engine-handle) eh)
          (with-view ([tb p -> tx])
            (let-view ([(ts tn) (optional-box-view tb)])
              (when (> tn 0)
                (let-view ([t (slice-at ts 0)])
                  (with-view ([sn t -> snapshot])
                    (set! rb-opt (SomeDbRoot (shared-clone sn))))))))))))
  (match ra-opt
    [(NoDbRoot) RT_DB_MISUSE]
    [(SomeDbRoot ra)
     (match rb-opt
       [(NoDbRoot) RT_DB_MISUSE]
       [(SomeDbRoot rb)
        (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
          (if (= xn 0)
              RT_DB_MISUSE
              (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
                (with-view ([eng sdb -> engine])
                  (br-engine-diff-roots! eng ra rb flags cb user-data out-stats)))))])]))

(define-fn (rt-db-conn-open-pinned! [eh : u64]
                                    [worker-ptr : (Ptr u8)]
                                    [ph : u64]
                                    [out-conn : (Ptr u8)]) -> i32
  (when (or (= eh 0) (= ph 0) (rt-ptr-null? out-conn)) (return RT_DB_MISUSE))
  (rt-write-ptr-ptr! out-conn (rt-null-ptr))
  (var [sdb-opt : OptSharedDb (SdbNone)])
  (var [oflags : i32 0])
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (when (> xn 0)
      (let-view ([de (slice-at xs 0)])
        (set! sdb-opt (SdbSome (rt-sdb-retain (field de sdb))))
        (set! oflags (field de open-flags)))))
  (var [snap-opt : OptDbRoot (NoDbRoot)])
  (var [cat-opt  : OptCatalogSnap (CatNone)])
  (let-view ([(xs xn) (rt-handle-view #:types (RtRootPin) ph)])
    (when (> xn 0)
      (let-view ([p (slice-at xs 0)])
        (when (= (field p engine-handle) eh)
          (with-view ([tb p -> tx] [ct p -> cat])
            (let-view ([(ts tn) (optional-box-view tb)])
              (when (> tn 0)
                (let-view ([t (slice-at ts 0)])
                  (with-view ([sn t -> snapshot])
                    (set! snap-opt (SomeDbRoot (shared-clone sn)))
                    (set! cat-opt (CatSome (shared-clone ct))))))))))))
  (match sdb-opt
    [(SdbNone) RT_DB_MISUSE]
    [(SdbSome sdb-sh)
     (match snap-opt
       [(NoDbRoot)
        (rt-sdb-release! sdb-sh)
        RT_DB_MISUSE]
       [(SomeDbRoot snap)
        (let* ([ro-flags (bitor oflags RT_SQLITE_OPEN_READONLY)]
               [ro-tx    (let-view ([sdb (shared-deref sdb-sh)])
                           (with-view ([eng sdb -> engine])
                             (tx-begin-pinned-ro eng snap)))])
          (if (not (tx-shm-pin-ok? ro-tx))
              (begin
                (rt-sdb-release! sdb-sh)
                RT_DB_CONFLICT)
              (begin
                (var [st : u8 0])
                (let-view ([sdb (shared-deref sdb-sh)])
                  (rt-sdb-snap-inc! sdb st))
                (let ([dbh (rt-conn-alloc-handle! sdb-sh ro-flags)])
                  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                    (when (> xn 0)
                      (let-view #:mut ([db (slice-at xs 0)])
                        (set-field! db tx (box-present ro-tx))
                        (set-field! db tx-stripe st)
                        (rt-db-set-tx-cat! db cat-opt))))
                  (let ([ch (rt-handle-alloc (RtDbConn dbh eh worker-ptr))])
                    (rt-write-ptr-ptr! out-conn (rt-handle-to-ptr ch))
                    RT_DB_OK)))))])]))

(define-fn (rt-db-tx-diff-watched [ch : u64]
                                  [table-names : (Ptr u8)]
                                  [table-count : u64]
                                  [cb : (CFn ((Ptr u8) (Ptr BrAbiDiffEntry)) -> i32)]
                                  [user-data : (Ptr u8)]
                                  [out-stats : (Ptr u8)]) -> i32
  (when (= ch 0) (return RT_DB_MISUSE))
  (var [dbh : u64 0])
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbConn) ch)])
    (when (> xn 0)
      (let-view ([c (slice-at xs 0)]) (set! dbh (field c db-handle)))))
  (when (= dbh 0) (return RT_DB_MISUSE))
  (let ([watched (vec-new #:types (Bytes))])
    (when (and (> table-count 0) (not (rt-ptr-null? table-names)))
      (loop ([i : u64 0]) #:invariant (<= i table-count)
        (when (< i table-count)
          (let ([p (rt-read-ptr-ptr (rt-ptr-add table-names (* i 8)))])
            (when (not (rt-ptr-null? p))
              (let-view ([(s n) (rt-cstr-view p)])
                (when (> n 0)
                  (vec-push! watched (bytes-from-slice s n))))))
          (recur (+ i 1)))))
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (if (= xn 0)
          RT_DB_MISUSE
          (let-view #:mut ([db (slice-at xs 0)])
            (with-view #:mut ([t db -> tx])
              (let-view ([(ts tn) (optional-box-mut-view t)])
                (if (= tn 0)
                    RT_DB_MISUSE
                    (let-view #:mut ([tx (slice-at ts 0)])
                      (br-tx-diff-watched! tx watched cb user-data out-stats))))))))))

(define-fn (rt-db-engine-sweep-objects! [eh : u64] [grace-ttl-ms : i64]
                                        [out-stats : (Ptr u8)]) -> i32
  (when (= eh 0) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        RT_DB_MISUSE
        (let-view ([de (slice-at xs 0)] [sdb (shared-deref (field de sdb))])
          (when (not (field sdb is-object)) (return RT_DB_ERROR))
          (with-view ([eng sdb -> engine])
            (br-engine-sweep! eng grace-ttl-ms out-stats))))))

;; --- `db_conn_*` Lifecycle & Accessors ---

(define-fn (rt-db-conn-open! [eh : u64] [worker-ptr : (Ptr u8)] [out-conn : (Ptr u8)]) -> i32
  (when (or (= eh 0) (rt-ptr-null? out-conn)) (return RT_DB_MISUSE))
  (rt-write-ptr-ptr! out-conn (rt-null-ptr))
  (var [sdb-opt : OptSharedDb (SdbNone)])
  (var [oflags : i32 0])
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (when (> xn 0)
      (let-view ([de (slice-at xs 0)])
        (set! sdb-opt (SdbSome (rt-sdb-retain (field de sdb))))
        (set! oflags (field de open-flags)))))
  (match sdb-opt
    [(SdbNone) RT_DB_MISUSE]
    [(SdbSome sdb-sh)
     (let* ([dbh (rt-conn-alloc-handle! sdb-sh oflags)]
            [ch  (rt-handle-alloc (RtDbConn dbh eh worker-ptr))])
       (rt-write-ptr-ptr! out-conn (rt-handle-to-ptr ch))
       RT_DB_OK)]))

(define-fn (rt-db-conn-close! [ch : u64]) -> i32
  (when (= ch 0) (return RT_DB_OK))
  (var [dbh : u64 0])
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbConn) ch)])
    (when (> xn 0)
      (let-view ([c (slice-at xs 0)]) (set! dbh (field c db-handle)))))
  (let ([rc (rt-sqlite3-close! dbh)])
    (when (!= rc RT_SQLITE_OK) (return (rt-sqlite-rc-to-db-rc rc)))
    (rt-handle-free! #:types (RtDbConn) ch)
    RT_DB_OK))

(define-fn (rt-db-conn-begin! [ch : u64] [mode : i32]) -> i32
  (when (= ch 0) (return RT_DB_MISUSE))
  (var [dbh : u64 0])
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbConn) ch)])
    (when (> xn 0)
      (let-view ([c (slice-at xs 0)]) (set! dbh (field c db-handle)))))
  (when (= dbh 0) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (if (= xn 0)
        RT_DB_MISUSE
        (let-view #:mut ([db (slice-at xs 0)])
          (when (with-view ([t db -> tx]) (not (box-empty? t)))
            (let ([msg (bytes-lit "cannot start a transaction within a transaction")])
              (rt-db-set-error-bytes! db RT_SQLITE_ERROR msg))
            (return RT_DB_ERROR))
          (let* ([ro-flag (!= (bitand (field db open-flags) RT_SQLITE_OPEN_READONLY) 0)]
                 [ro (or (= mode RT_DB_READ_ONLY) ro-flag)])
            (when (and (= mode RT_DB_READ_WRITE) ro-flag)
              (let ([msg (bytes-lit "attempt to start write transaction on readonly database")])
                (rt-db-set-error-bytes! db RT_SQLITE_READONLY msg))
              (return RT_DB_READONLY))
            (match (rt-db-active-sdb db)
              [(SdbNone) RT_DB_MISUSE]
              [(SdbSome sdb-sh)
               (let-view ([sdb (shared-deref sdb-sh)])
                 (when (field sdb is-object)
                   (let ([syrc (rt-sdb-sync-object-if-stale! sdb)])
                     (when (!= syrc RT_SQLITE_OK)
                       (let ([em (rt-cstr-to-bytes (sql-lib-errstr syrc))])
                         (rt-db-set-error-bytes! db syrc em))
                       (return (rt-sqlite-rc-to-db-rc syrc)))))
                 (when (field sdb is-cow)
                   (rt-sdb-sync-cow-if-needed! sdb))
                 (var [stripe : u8 0])
                 (var [unused-cat : OptCatalogSnap (CatNone)])
                 (let ([tx-opt (rt-begin-catalog-tx! db sdb #f -1 ro stripe unused-cat)])
                   (when (box-empty? tx-opt)
                     (var [emsg : Bytes (bytes-empty)])
                     (let ([erc (rt-take-tx-begin-err emsg)])
                       (rt-db-set-error-bytes! db erc emsg)
                       (return (rt-sqlite-rc-to-db-rc erc))))
                   (set-field! db tx tx-opt)
                   (set-field! db tx-stripe stripe)
                   (let ([arc (rt-db-begin-attached-txs! db ro)])
                     (when (!= arc RT_SQLITE_OK)
                       (with-view #:mut ([t db -> tx])
                         (rt-engine-tx-free! sdb t (field db tx-stripe)))
                       (rt-db-set-tx-cat! db (CatNone))
                       (let ([em (rt-cstr-to-bytes (sql-lib-errstr arc))])
                         (rt-db-set-error-bytes! db arc em))
                       (return (rt-sqlite-rc-to-db-rc arc))))
                   (rt-db-clear-error! db)
                   RT_DB_OK))]))))))

(define-fn (rt-db-conn-rollback! [ch : u64]) -> i32
  #:effects (RtMaterializeCursors)
  (when (= ch 0) (return RT_DB_MISUSE))
  (var [dbh : u64 0])
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbConn) ch)])
    (when (> xn 0)
      (let-view ([c (slice-at xs 0)]) (set! dbh (field c db-handle)))))
  (when (= dbh 0) (return RT_DB_MISUSE))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (if (with-view ([t db -> tx]) (box-empty? t))
            (rt-db-clear-error! db)
            (begin
              (rt-db-abort-main-tx! db)
              (rt-db-clear-error! db))))))
  RT_DB_OK)

(define-fn (rt-db-conn-errmsg [ch : u64]) -> (Ptr u8)
  (when (= ch 0) (return (rt-db-errmsg-ptr 0)))
  (var [dbh : u64 0])
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbConn) ch)])
    (when (> xn 0)
      (let-view ([c (slice-at xs 0)]) (set! dbh (field c db-handle)))))
  (rt-db-errmsg-ptr dbh))

(define-fn (rt-db-conn-errcode [ch : u64]) -> i32
  (when (= ch 0) (return RT_DB_NOMEM))
  (var [dbh : u64 0])
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbConn) ch)])
    (when (> xn 0)
      (let-view ([c (slice-at xs 0)]) (set! dbh (field c db-handle)))))
  (if (= dbh 0)
      RT_DB_NOMEM
      (rt-sqlite-rc-to-db-rc (rt-db-errcode dbh))))

(define-fn (rt-db-conn-last-insert-rowid [ch : u64]) -> i64
  (when (= ch 0) (return 0))
  (var [dbh : u64 0])
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbConn) ch)])
    (when (> xn 0)
      (let-view ([c (slice-at xs 0)]) (set! dbh (field c db-handle)))))
  (rt-db-last-insert-rowid dbh))

(define-fn (rt-db-conn-changes [ch : u64]) -> i32
  (when (= ch 0) (return 0))
  (var [dbh : u64 0])
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbConn) ch)])
    (when (> xn 0)
      (let-view ([c (slice-at xs 0)]) (set! dbh (field c db-handle)))))
  (rt-db-changes dbh))

(define-fn (rt-db-conn-sqlite3 [ch : u64]) -> (Ptr u8)
  (when (= ch 0) (return (rt-null-ptr)))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbConn) ch)])
    (if (= xn 0)
        (rt-null-ptr)
        (let-view ([c (slice-at xs 0)]) (rt-handle-to-ptr (field c db-handle))))))
