#lang bedrock

;; Safe Owned Byte Buffer (`ByteBuf`) and Byte Slice Utilities.
;;
;; Built entirely on `bedrock/std/vec` and `bedrock/std/option` with ZERO `unsafe`.
;; `ByteBuf` inherits automatic deterministic drop and sendability from `(Vec u8)`,
;; and exposes `define-view` scoped slices (`bytebuf-slice`, `bytebuf-mut-slice`).

(require bedrock/std/vec
         bedrock/std/option)

(provide ByteBuf
         bytebuf-new
         bytebuf-with-cap
         bytebuf-len
         bytebuf-cap
         bytebuf-is-empty?
         bytebuf-reserve!
         bytebuf-push!
         bytebuf-push-u16-le!
         bytebuf-push-u32-le!
         bytebuf-push-u64-le!
         bytebuf-append-slice!
         bytebuf-clear!
         bytebuf-slice
         bytebuf-mut-slice
         bytebuf-clone
         bytebuf-eq?
         bytebuf-hash
         bytes-eq?
         bytes-hash
         bytes-cmp
         bytes-starts-with?
         bytes-find-byte)

(define-struct ByteBuf #:layout c
  [data : (Vec u8)])

(define-fn (bytebuf-new) -> ByteBuf
  (ByteBuf (vec-new #:types (u8))))

(define-fn (bytebuf-with-cap [cap : u64]) -> ByteBuf
  (ByteBuf (vec-with-cap #:types (u8) cap)))

(define-fn (bytebuf-len [b : (Ref ByteBuf)]) -> u64
  (let-view ([v (field b data)])
    (vec-len v)))

(define-fn (bytebuf-cap [b : (Ref ByteBuf)]) -> u64
  (let-view ([v (field b data)])
    (vec-cap v)))

(define-fn (bytebuf-is-empty? [b : (Ref ByteBuf)]) -> bool
  (let-view ([v (field b data)])
    (vec-is-empty v)))

(define-fn (bytebuf-reserve! [b : (Mut ByteBuf)] [additional : u64]) -> Unit
  (let-view #:mut ([v (field b data)])
    (vec-reserve! v additional)))

(define-fn (bytebuf-push! [b : (Mut ByteBuf)] [byte : u8]) -> Unit
  (let-view #:mut ([v (field b data)])
    (vec-push! v byte)))

(define-fn (bytebuf-push-u16-le! [b : (Mut ByteBuf)] [val : u16]) -> Unit
  (let-view #:mut ([v (field b data)])
    (vec-reserve! v 2)
    (vec-push! v (trunc u8 val))
    (vec-push! v (trunc u8 (shr val (trunc u16 8))))))

(define-fn (bytebuf-push-u32-le! [b : (Mut ByteBuf)] [val : u32]) -> Unit
  (let-view #:mut ([v (field b data)])
    (vec-reserve! v 4)
    (vec-push! v (trunc u8 val))
    (vec-push! v (trunc u8 (shr val (trunc u32 8))))
    (vec-push! v (trunc u8 (shr val (trunc u32 16))))
    (vec-push! v (trunc u8 (shr val (trunc u32 24))))))

(define-fn (bytebuf-push-u64-le! [b : (Mut ByteBuf)] [val : u64]) -> Unit
  (let-view #:mut ([v (field b data)])
    (vec-reserve! v 8)
    (vec-push! v (trunc u8 val))
    (vec-push! v (trunc u8 (shr val 8)))
    (vec-push! v (trunc u8 (shr val 16)))
    (vec-push! v (trunc u8 (shr val 24)))
    (vec-push! v (trunc u8 (shr val 32)))
    (vec-push! v (trunc u8 (shr val 40)))
    (vec-push! v (trunc u8 (shr val 48)))
    (vec-push! v (trunc u8 (shr val 56)))))

(define-fn (bytebuf-append-slice! [b : (Mut ByteBuf)]
                                  [src : (Ref (Slice u8 n))]
                                  [n : u64]) -> Unit
  (let-view #:mut ([v (field b data)])
    (vec-append-slice-u8! v src n)))

(define-fn (bytebuf-clear! [b : (Mut ByteBuf)]) -> Unit
  (let-view #:mut ([v (field b data)])
    (vec-clear! v)))

(define-view (bytebuf-slice [b : (Ref ByteBuf)])
  -> ([s : (Ref (Slice u8 n))] [n : u64])
  (let-view ([v (field b data)]
             [(s n) (vec-slice v)])
    (yield s n)))

(define-view (bytebuf-mut-slice [b : (Mut ByteBuf)])
  -> ([s : (Mut (Slice u8 n))] [n : u64])
  (let-view #:mut ([v (field b data)])
    (let-view ([(s n) (vec-mut-slice v)])
      (yield s n))))

(define-fn (bytes-eq? [a : (Ref (Slice u8 na))] [na : u64]
                      [b : (Ref (Slice u8 nb))] [nb : u64]) -> bool
  (and (= na nb)
       (slice-equal? a 0 b 0 na)))

;; Fast 64-bit byte-slice hash (8-byte word stride + byte tail, finalized).
(define-fn (bytes-hash [s : (Ref (Slice u8 n))] [n : u64]) -> u64
  (let ([h0 (bitxor #x517cc1b727220a95 n)])
    (let ([h1
           (loop ([i : u64 0] [h : u64 h0]) #:invariant (<= i n)
             (if (and (>= n 8) (<= i (- n 8)))
                 (let ([w (load-le u64 s i)])
                   (recur (+! i 8) (rotr (* (bitxor h w) #x9e3779b97f4a7c15) 27)))
                 (loop ([j : u64 i] [ht : u64 h]) #:invariant (<= j n)
                   (if (< j n)
                       (recur (+! j 1)
                              (rotr (* (bitxor ht (zext u64 (slice-ref s j))) #x9e3779b97f4a7c15) 27))
                       ht))))])
      (rotr (* h1 #xd1342543de82ef95) 32))))

(define-fn (bytebuf-clone [b : (Ref ByteBuf)]) -> ByteBuf
  (let-view ([(s n) (bytebuf-slice b)])
    (let ([out (bytebuf-with-cap n)])
      (bytebuf-append-slice! out s n)
      out)))

(define-fn (bytebuf-eq? [a : (Ref ByteBuf)] [b : (Ref ByteBuf)]) -> bool
  (let-view ([(sa na) (bytebuf-slice a)]
             [(sb nb) (bytebuf-slice b)])
    (bytes-eq? sa na sb nb)))

(define-fn (bytebuf-hash [b : (Ref ByteBuf)]) -> u64
  (let-view ([(s n) (bytebuf-slice b)])
    (bytes-hash s n)))

(define-fn (bytes-cmp [a : (Ref (Slice u8 na))] [na : u64]
                      [b : (Ref (Slice u8 nb))] [nb : u64]) -> i64
  (let* ([m (min na nb)]
         [c (slice-compare a 0 b 0 m)])
    (cond
      [(< c 0) -1]
      [(> c 0) 1]
      [(< na nb) -1]
      [(> na nb) 1]
      [else 0])))

(define-fn (bytes-starts-with? [hay : (Ref (Slice u8 nh))] [nh : u64]
                               [pfx : (Ref (Slice u8 np))] [np : u64]) -> bool
  (and (<= np nh)
       (slice-equal? hay 0 pfx 0 np)))

(define-fn (bytes-find-byte [s : (Ref (Slice u8 n))] [n : u64] [needle : u8]) -> (Option u64)
  (let ([vneedle (simd-splat (Simd u8 16) needle)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (>= n 16) (<= i (- n 16)))
          (let* ([chunk (simd-load (Simd u8 16) s i)]
                 [mask  (simd-movemask (simd-eq chunk vneedle))])
            (if (!= mask 0)
                (Some (+! i (ctz mask)))
                (recur (+! i 16))))
          (if (< i n)
              (if (= (slice-ref s i) needle)
                  (Some i)
                  (recur (+! i 1)))
              (None))))))
