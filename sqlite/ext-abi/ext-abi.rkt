#lang bedrock

;; Native sql_ext.h boundary. A borrowed input is never freed, copied out
;; by a consumer or changed to point at a longer range. The private drop
;; hook makes the C descriptor affine and seals its fields across modules.
(require bedrock/unsafe bedrock/std/bytes-sugar bedrock/std/vec "../common/bytes.rkt"
         "../common/ext-syntax.rkt" "../json/ext-result.rkt" "../ext/ext-api.rkt" "../common/sql-cell.rkt")
(provide ExtArg ext-c-id ext-c-find ext-c-known ext-c-token
         ext-c-dispatch! ext-c-numeric! ext-c-arrow! ext-c-free!
         ext-c-json-valid ext-c-jsonb-valid ext-c-json-to-jsonb! ext-c-jsonb-to-text!)

(define-struct ExtArg #:layout c #:drop end-borrow
  [kind : i32] [ival : i64] [real : f64] [text : (Ptr u8)] [len : u64] [subtype : u8])
(define-fn (end-borrow [v : (Mut ExtArg)]) -> Unit #:inline always (void))
(define-fn (null-input) -> ExtArg #:inline always
  (ExtArg 0 0 0.0 (unsafe (null-ptr u8)) 0 0))

(define-view (ext-blob [a : (Ref ExtArg)]) -> ([s : (Ref (Slice u8 n))] [n : u64])
  (unsafe
    (let* ([p (field a text)]
           [n : u64 (if (and (or (= (field a kind) 3) (= (field a kind) 4))
                             (not (ptr-null? p))) (field a len) 0)]
           [s (slice-from-raw-parts p n)])
      (yield s n))))

(define-fn (ext-c-length [name : (Ptr u8)]) -> u64
  (unsafe
    (loop ([i : u64 0])
      (if (= (ptr-read (ptr-add name i)) 0) i (recur (+ i 1))))))

(define-fn (ext-c-id [name : (Ptr u8)]) -> i32
  (unsafe
    (if (ptr-null? name) 0
        (let* ([n (ext-c-length name)] [s (slice-from-raw-parts name n)])
          (ext-lookup-code s n)))))

(define-fn (ext-c-find [name : (Ptr u8)]) -> (Ptr u8)
  (unsafe (int-to-ptr u8 (zext u64 (ext-c-id name)))))

(define-fn (ext-c-known [name : (Ptr u8)]) -> i32
  (if (= (ext-c-id name) 0) 0 1))

(define-fn (ext-c-token [fn : (Ptr u8)]) -> i32 #:inline always
  (unsafe
    (let ([i (ptr-to-int fn)])
      (if (<= i (ext-id format)) (trunc i32 i) 0))))

(define-fn (ext-c-free! [p : (Ptr ExtArg)]) -> Unit
  (unsafe
    (unless (ptr-null? p)
      (let* ([v (ptr-read p)] [text (field v text)])
        (unless (ptr-null? text) (ptr-free! text))
        (ptr-write! p (null-input))))))

;; Transfer once, after the checked call has succeeded and all borrows
;; of the C arguments have ended. Text includes a trailing zero outside
;; the length reported to the caller, including for an empty result.
(define-fn (publish! [v : (Mut SqlResultCell)] [dst : (Ptr ExtArg)]) -> Unit
  (unsafe
    (var [p : (Ptr u8) (null-ptr u8)])
    (var [len : u64 0])
    (let ([k (field v tag)])
      (when (or (= k 3) (= k 4))
        (with-view #:mut ([data v -> data])
          (set! len (field data len))
          (set! p (replace-field! data ptr (null-ptr u8)))
          (set-field! data len 0)))
      (ptr-write! dst (ExtArg (if (= k 5) 0 k) (field v i) (field v f) p len (field v subtype))))))

;; Standalone sql_ext.h callers supply a different layout and can alias
;; the input and output descriptors. Own these bytes until dispatch ends.
;; SQL expressions already supply a borrowed slice of SqlResultCell.
(define-fn (copy-input [v : (Ref ExtArg)]) -> SqlResultCell
  (let ([k (field v kind)])
    (cond
      [(or (= k 3) (= k 4))
       (let-view ([(s n) (ext-blob v)]) (sql-result-copy k (field v subtype) s n))]
      [(or (= k 1) (= k 2))
       (SqlResultCell k #f (field v subtype) #f (val-num-of k (field v ival) (field v real))
                      (vec-into-boxed-slice (vec-new #:types (u8))))]
      [else (sql-null-cell)])))

(define-fn (ext-c-unknown! [name : (Ptr u8)] [err : (Mut (Slice u8 cap))] [cap : u64]) -> i32
  (let ([msg (bytes-lit "no such function: ")])
    (unsafe
      (if (ptr-null? name)
          (put-lit! msg "(null)")
          (let* ([n (min cap (ext-c-length name))] [s (slice-from-raw-parts name n)])
            (bytes-append-slice! msg s n))))
    (ext-error! err cap msg)))

(define-fn (ext-c-dispatch! [id : i32] [name : (Ptr u8)] [argv : (Ptr ExtArg)] [argc : i32]
                            [dst : (Ptr ExtArg)] [error : (Ptr u8)] [capacity : u64]
                            [run : (Fn ([id : i32] [args : (Ref (Slice SqlResultCell n))] [n : u64]
                                        [result : (Mut SqlResultCell)] [msg : (Mut (Slice u8 cap))]
                                        [cap : u64]) -> i32)]) -> i32
  (unsafe
    (let* ([out (sql-null-cell)] [cap : u64 (if (ptr-null? error) 0 capacity)]
           [err (slice-from-raw-parts error cap)])
      (when (> cap 0) (slice-set! err 0 0))
      (let ([rc : i32
                (cond
                  [(= id 0) (ext-c-unknown! name err cap)]
                  [(or (< argc 0) (and (> argc 0) (ptr-null? argv)))
                   (let ([msg (bytes-lit "invalid arguments to function ")] [func (ext-name id)])
                     (bytes-append! msg func)
                     (put-lit! msg "()")
                     (ext-error! err cap msg))]
                  [else
                   (let* ([n (zext u64 argc)] [args (slice-from-raw-parts argv n)]
                          [cells (vec-with-cap #:types (SqlResultCell) n)])
                     (for-index ([i n])
                       (let-view ([v (slice-at args i)]) (vec-push! cells (copy-input v))))
                     (let-view ([(vs count) (vec-slice cells)])
                       (run id vs count out err cap)))])])
        (unless (ptr-null? dst)
          (if (= rc 0) (publish! out dst) (ptr-write! dst (null-input))))
        rc))))

(define-fn (ext-c-numeric! [id : i32] [format : (Ptr u8)] [n : u64] [input : f64]
                           [dst : (Ptr ExtArg)]
                           [run : (Fn ([id : i32] [s : (Ref (Slice u8 len))] [len : u64]
                                       [x : f64] [out : (Mut SqlResultCell)]) -> i32)]) -> i32
  #:inline always
  (unsafe
    (if (or (ptr-null? format) (ptr-null? dst)) 0
        (let* ([fmt (slice-from-raw-parts format n)] [out (sql-null-cell)]
               [ok (run id fmt n input out)])
          (when (!= ok 0) (publish! out dst))
          ok))))

(define-fn (ext-c-arrow! [lhs : (Ptr ExtArg)] [rhs : (Ptr ExtArg)] [unquote : i32]
                         [dst : (Ptr ExtArg)] [err : (Ptr u8)] [cap : u64]
                         [run : (Fn ([id : i32] [args : (Ref (Slice SqlResultCell n))] [n : u64]
                                     [result : (Mut SqlResultCell)] [msg : (Mut (Slice u8 cap))]
                                     [cap : u64]) -> i32)]) -> i32
  (unsafe
    (let* ([left (if (ptr-null? lhs) (null-input) (ptr-read lhs))]
           [right (if (ptr-null? rhs) (null-input) (ptr-read rhs))]
           [args : (Array ExtArg 2) (array-make left right)]
           [id : i32 (if (= unquote 0) (ext-id json_arrow) (ext-id json_arrow2))])
      (let-view ([s (array-slice args)])
        (ext-c-dispatch! id (null-ptr u8) (slice-as-ptr s) 2 dst err cap run)))))

(define-fn (ext-c-json-valid [ptr : (Ptr u8)] [len : u64]) -> i32
  (unsafe
    (if (ptr-null? ptr) 0
        (let ([s (slice-from-raw-parts ptr len)])
          (ext-json-valid? s len)))))

(define-fn (ext-c-jsonb-valid [ptr : (Ptr u8)] [len : u64]) -> i32
  (unsafe
    (if (ptr-null? ptr) 0
        (let ([s (slice-from-raw-parts ptr len)])
          (ext-jsonb-valid? s len)))))

(define-fn (ext-c-json-to-jsonb! [ptr : (Ptr u8)] [len : u64] [dst : (Ptr ExtArg)]) -> i32
  (unsafe
    (if (or (ptr-null? ptr) (ptr-null? dst)) -1
        (let* ([s (slice-from-raw-parts ptr len)]
               [out (sql-null-cell)]
               [rc (ext-json-to-jsonb! s len out)])
          (when (= rc 0) (publish! out dst))
          rc))))

(define-fn (ext-c-jsonb-to-text! [ptr : (Ptr u8)] [len : u64] [dst : (Ptr ExtArg)]) -> i32
  (unsafe
    (if (or (ptr-null? ptr) (ptr-null? dst)) -1
        (let* ([s (slice-from-raw-parts ptr len)]
               [out (sql-null-cell)]
               [rc (ext-jsonb-to-text! s len out)])
          (when (= rc 0) (publish! out dst))
          rc))))
