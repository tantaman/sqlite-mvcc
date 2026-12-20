#lang bedrock

;; Most index keys fit inline. Larger keys keep their allocation between
;; rows. The active prefix is [0,len) of spill when spill is nonempty,
;; or [0,len) of local otherwise. No field points back into this struct.
(require "../common/bytes.rkt" "../format/key-codec.rkt")

(provide SqlIndexKey index-key-release! index-key-truncate! index-key-value!
         index-key-enum! index-key-rowid! index-key-ff9! index-key-push! index-key-append!
         index-key-copy-span! index-key-append-prefix! index-key-compare index-key-bytes)

(define-struct SqlIndexKey #:layout c
  [local : (Array u8 256)] [spill : Bytes] [len : u64])

(define-fn (index-key-release! [s : (Mut SqlIndexKey)]) -> Unit
  (set-field! s len 0)
  (set-field! s spill (bytes-empty)))

(define-fn (index-key-truncate! [s : (Mut SqlIndexKey)] [n : u64]) -> Unit
  (set-field! s len (min n (field s len))))

(define-fn (index-key-with-buffer #:forall (R)
             [s : (Ref SqlIndexKey)]
             [f : (Fn ([src : (Ref (Slice u8 n))] [n : u64]) -> R)]) -> R
  #:inline always
  (with-view ([spill s -> spill])
    (if (bytes-is-empty spill)
        (let-view ([buf (array-slice (field s local))]) (f buf 256))
        (bytes-with-slice spill f))))

(define-fn (index-key-bytes [s : (Ref SqlIndexKey)]) -> Bytes
  (index-key-with-buffer #:types (Bytes) s
    (lambda ([xs : (Ref (Slice u8 n))] [n : u64])
      (let ([k (min n (field s len))])
        (let-view ([part (sub-slice xs 0 k)]) (bytes-from-slice part k))))))

(define-fn (index-key-compare [a : (Ref SqlIndexKey)] [b : (Ref SqlIndexKey)]) -> i32
  (index-key-with-buffer #:types (i32) a
    (lambda ([xs : (Ref (Slice u8 n))] [n : u64])
      (index-key-with-buffer #:types (i32) b
        (lambda ([ys : (Ref (Slice u8 m))] [m : u64])
          (slice-cmp-collated xs n 0 (min n (field a len)) ys m 0 (min m (field b len)) 0))))))

;; Grow only after a short write. Writers report the required length and
;; leave a short destination unchanged. Bytes tracks the initialized extent.
(define-fn (index-key-grow! [s : (Mut SqlIndexKey)] [need : u64]) -> Unit
  (let ([used (field s len)])
    (with-view #:mut ([local s -> local] [spill s -> spill])
      (let ([old (bytes-len spill)])
        (when (= old 0)
          (let-view ([src (array-slice local)])
            (let ([n (min used 256)])
              (let-view ([part (sub-slice src 0 n)])
                (bytes-append-slice! spill part n)))))
        (let ([have (bytes-len spill)])
          (when (< have need) (bytes-append-zeros! spill (- need have))))))))

(define-fn (write-tail! [dst : (Mut (Slice u8 n))] [n : u64] [off : u64]
                        [write : (Fn ([out : (Mut (Slice u8 cap))] [cap : u64]) -> u64)]) -> u64
  #:inline always
  (if (<= off n)
      (let-view #:mut ([tail (sub-slice dst off (- n off))])
        (write tail (- n off)))
      0))

(define-fn (index-key-write! [s : (Mut SqlIndexKey)]
                            [write : (Fn ([out : (Mut (Slice u8 cap))] [cap : u64]) -> u64)]) -> bool
  #:inline always
  (let ([off (field s len)])
    (loop ([retry : bool #f])
      (let* ([size (with-view ([spill s -> spill]) (bytes-len spill))]
             [cap : u64 (if (= size 0) 256 size)]
             [added (if (= size 0)
                        (let-view #:mut ([buf (array-slice (field s local))])
                          (write-tail! buf 256 off write))
                        (with-view #:mut ([spill s -> spill])
                          (bytes-with-mut-slice #:types (u64) spill
                            (lambda ([dst : (Mut (Slice u8 m))] [m : u64])
                              (write-tail! dst m off write)))))])
        (cond
          [(or (= added 0) (> off cap) (> off #x7fffffffffffffff) (> added (- #x7fffffffffffffff off))) #f]
          [(<= added (- cap off)) (set-field! s len (+! off added)) #t]
          [retry #f]
          [else (index-key-grow! s (+! off added)) (recur #t)])))))

(define-fn (index-key-value! [s : (Mut SqlIndexKey)] [tag : i32] [i : i64] [f : f64]
                             [data : (Ref (Slice u8 n))] [n : u64] [coll : u8] [desc : bool]) -> bool
  (index-key-write! s
    (lambda ([dst : (Mut (Slice u8 cap))] [cap : u64])
      (key-write-value! tag i f data n coll desc dst cap))))

(define-fn (index-key-enum! [s : (Mut SqlIndexKey)] [v : i64] [desc : bool]) -> bool
  (index-key-write! s
    (lambda ([dst : (Mut (Slice u8 cap))] [cap : u64])
      (when (>= cap 9)
        (let ([u (zext u64 v)])
          (slice-set! dst 0 (if desc (bitxor (trunc u8 #x21) (trunc u8 #xFF)) (trunc u8 #x21)))
          (store-be! u64 dst 1 (if desc (bitnot u) u))))
      (zext u64 9))))

(define-fn (index-key-rowid! [s : (Mut SqlIndexKey)] [id : i64]) -> bool
  (index-key-write! s
    (lambda ([dst : (Mut (Slice u8 cap))] [cap : u64])
      (key-write-rowid! dst cap id)
      (zext u64 8))))

(define-fn (index-key-ff9! [s : (Mut SqlIndexKey)]) -> bool
  (index-key-write! s
    (lambda ([dst : (Mut (Slice u8 cap))] [cap : u64])
      (when (>= cap 9) (store-be! u64 dst 0 #xffffffffffffffff) (slice-set! dst 8 #xff))
      (zext u64 9))))

(define-fn (index-key-push! [s : (Mut SqlIndexKey)] [v : u8]) -> bool
  (index-key-write! s
    (lambda ([dst : (Mut (Slice u8 cap))] [cap : u64])
      (when (> cap 0) (slice-set! dst 0 v))
      (zext u64 1))))

(define-fn (index-key-append! [s : (Mut SqlIndexKey)] [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (or (= n 0)
      (index-key-write! s
        (lambda ([dst : (Mut (Slice u8 cap))] [cap : u64])
          (when (>= cap n) (slice-copy! dst 0 data 0 n))
          n))))

(define-fn (index-key-append-prefix! [s : (Mut SqlIndexKey)] [src : (Ref SqlIndexKey)]
                                     [len : u64]) -> bool
  (and (<= len (field src len))
       (index-key-with-buffer #:types (bool) src
         (lambda ([data : (Ref (Slice u8 n))] [n : u64])
           (and (<= len n)
                (let-view ([part (sub-slice data 0 len)])
                  (index-key-append! s part len)))))))

;; A tree edge emits a borrowed span. Copy it before releasing the page,
;; without a second traversal for keys larger than the inline buffer.
(define-fn (index-key-copy-span! [s : (Mut SqlIndexKey)] [src : (Ref Bytes)]
                                 [off : u64] [len : u64]) -> bool
  (index-key-truncate! s 0)
  (bytes-with-slice #:types (bool) src
    (lambda ([data : (Ref (Slice u8 n))] [n : u64])
      (and (<= off n) (<= len (- n off))
           (let-view ([part (sub-slice data off len)])
             (index-key-append! s part len))))))
