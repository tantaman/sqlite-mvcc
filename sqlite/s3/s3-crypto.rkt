#lang bedrock

;; 0-Unsafe, Z3-Verified Cryptography & AWS Signature V4 for S3 Object Storage.
;;
;; Replaces Section 2 of `sqlite/s3_store.c` (SHA-256, HMAC-SHA256, hex encoding,
;; SigV4 URI encoding, canonical URI builder, and AWS4-HMAC-SHA256 signing) with
;; 100% safe `#lang bedrock`:
;;   - ZERO unsafe code, ZERO `import-c`, 100% freestanding & WASM-compatible
;;   - Static `.rodata` round constants via `define-const`
;;   - Every slice/array index and bit shift statically proven in-bounds by Z3

(require "../common/bytes.rkt"
         bedrock/std/bytes-sugar)

(provide S3Sha256Ctx
         s3-sha256-ctx-new
         s3-sha256-update!
         s3-sha256-final-into!
         s3-sha256-slice
         s3-sha256-bytes
         s3-hex-val
         s3-hex-lower-slice
         s3-hex-lower-bytes
         s3-hmac-sha256-slice
         s3-hmac-sha256-bytes
         s3-sigv4-uri-encode-append!
         s3-build-canonical-uri-bytes
         s3-sigv4-sign-into!
         s3-goog4-sign-into!)

;; ============================================================================
;; Static .rodata Constants
;; ============================================================================

(define-const S3_SHA256_K : (Array u32 64)
  (array-make
    #x428a2f98 #x71374491 #xb5c0fbcf #xe9b5dba5
    #x3956c25b #x59f111f1 #x923f82a4 #xab1c5ed5
    #xd807aa98 #x12835b01 #x243185be #x550c7dc3
    #x72be5d74 #x80deb1fe #x9bdc06a7 #xc19bf174
    #xe49b69c1 #xefbe4786 #x0fc19dc6 #x240ca1cc
    #x2de92c6f #x4a7484aa #x5cb0a9dc #x76f988da
    #x983e5152 #xa831c66d #xb00327c8 #xbf597fc7
    #xc6e00bf3 #xd5a79147 #x06ca6351 #x14292967
    #x27b70a85 #x2e1b2138 #x4d2c6dfc #x53380d13
    #x650a7354 #x766a0abb #x81c2c92e #x92722c85
    #xa2bfe8a1 #xa81a664b #xc24b8b70 #xc76c51a3
    #xd192e819 #xd6990624 #xf40e3585 #x106aa070
    #x19a4c116 #x1e376c08 #x2748774c #x34b0bcb5
    #x391c0cb3 #x4ed8aa4a #x5b9cca4f #x682e6ff3
    #x748f82ee #x78a5636f #x84c87814 #x8cc70208
    #x90befffa #xa4506ceb #xbef9a3f7 #xc67178f2))

(define-const S3_HEX_LOWER : (Array u8 16)
  (array-make 48 49 50 51 52 53 54 55 56 57 97 98 99 100 101 102))

(define-const S3_HEX_UPPER : (Array u8 16)
  (array-make 48 49 50 51 52 53 54 55 56 57 65 66 67 68 69 70))

;; ============================================================================
;; Hex Helpers
;; ============================================================================

(define-fn (s3-hex-val [c : u8]) -> i32
  (cond
    [(and (>= c 48) (<= c 57))  (zext i32 (- c 48))]
    [(and (>= c 97) (<= c 102)) (+ (zext i32 (- c 97)) 10)]
    [(and (>= c 65) (<= c 70))  (+ (zext i32 (- c 65)) 10)]
    [else -1]))

(define-fn (s3-hex-lower-slice [src : (Ref (Slice u8 n))] [n : u64]
                               [dst : (Mut (Slice u8 dcap))] [dcap : u64]) -> Unit
  #:requires (and (<= n 4096) (>= dcap (* n 2)))
  (loop ([i : u64 0]) #:invariant (<= i n)
    (when (< i n)
      (let* ([b (slice-ref src i)]
             [hi (zext u64 (bitand (shr b 4) 15))]
             [lo (zext u64 (bitand b 15))]
             [di (* i 2)])
        (slice-set! dst di (array-ref S3_HEX_LOWER hi))
        (slice-set! dst (+ di 1) (array-ref S3_HEX_LOWER lo))
        (recur (+ i 1))))))

(define-fn (s3-hex-lower-bytes [src : (Ref Bytes)]) -> Bytes
  (let* ([n (bytes-len src)]
         [out (bytes-with-cap (if (<= n 4096) (* n 2) 64))])
    (bytes-with-slice src
      (lambda ([s : (Ref (Slice u8 slen))] [slen : u64])
        (loop ([i : u64 0]) #:invariant (<= i slen)
          (when (< i slen)
            (let* ([b (slice-ref s i)]
                   [hi (zext u64 (bitand (shr b 4) 15))]
                   [lo (zext u64 (bitand b 15))])
              (bytes-push! out (array-ref S3_HEX_LOWER hi))
              (bytes-push! out (array-ref S3_HEX_LOWER lo))
              (recur (+ i 1)))))))
    out))

;; ============================================================================
;; FIPS 180-4 SHA-256
;; ============================================================================

(define-struct S3Sha256Ctx #:layout c
  [state  : (Array u32 8)]
  [bitlen : u64]
  [buf    : (Array u8 64)]
  [buflen : u64])

(define-fn (rotr32 [x : u32] [n : u32]) -> u32
  #:inline always
  #:requires (and (> n 0) (< n 32))
  (bitor (shr x n) (shl x (- 32 n))))

(define-fn (sha256-transform-slice! [st : (Mut (Array u32 8))]
                                    [blk : (Ref (Slice u8 blen))] [blen : u64]
                                    [off : u64]) -> Unit
  #:requires (and (<= off blen) (>= (- blen off) 64))
  (let ([w : (Array u32 64) (array-repeat 0 64)])
    (loop ([i : u64 0]) #:invariant (<= i 16)
      (when (< i 16)
        (let ([pos (+ off (* i 4))])
          (array-set! w i (load-be u32 blk pos)))
        (recur (+ i 1))))
    (loop ([i : u64 16]) #:invariant (and (>= i 16) (<= i 64))
      (when (< i 64)
        (let* ([w15 (array-ref w (- i 15))]
               [w2  (array-ref w (- i 2))]
               [w16 (array-ref w (- i 16))]
               [w7  (array-ref w (- i 7))]
               [s0 (bitxor (bitxor (rotr32 w15 7) (rotr32 w15 18)) (shr w15 3))]
               [s1 (bitxor (bitxor (rotr32 w2 17) (rotr32 w2 19)) (shr w2 10))])
          (array-set! w i (+ (+ (+ w16 s0) w7) s1)))
        (recur (+ i 1))))
    (var [a : u32 (array-ref st 0)]
         [b : u32 (array-ref st 1)]
         [c : u32 (array-ref st 2)]
         [d : u32 (array-ref st 3)]
         [e : u32 (array-ref st 4)]
         [f : u32 (array-ref st 5)]
         [g : u32 (array-ref st 6)]
         [h : u32 (array-ref st 7)])
    (loop ([i : u64 0]) #:invariant (<= i 64)
      (when (< i 64)
        (let* ([S1 (bitxor (bitxor (rotr32 e 6) (rotr32 e 11)) (rotr32 e 25))]
               [ch (bitxor (bitand e f) (bitand (bitnot e) g))]
               [temp1 (+ (+ (+ (+ h S1) ch) (array-ref S3_SHA256_K i)) (array-ref w i))]
               [S0 (bitxor (bitxor (rotr32 a 2) (rotr32 a 13)) (rotr32 a 22))]
               [maj (bitxor (bitxor (bitand a b) (bitand a c)) (bitand b c))]
               [temp2 (+ S0 maj)])
          (set! h g)
          (set! g f)
          (set! f e)
          (set! e (+ d temp1))
          (set! d c)
          (set! c b)
          (set! b a)
          (set! a (+ temp1 temp2)))
        (recur (+ i 1))))
    (array-set! st 0 (+ (array-ref st 0) a))
    (array-set! st 1 (+ (array-ref st 1) b))
    (array-set! st 2 (+ (array-ref st 2) c))
    (array-set! st 3 (+ (array-ref st 3) d))
    (array-set! st 4 (+ (array-ref st 4) e))
    (array-set! st 5 (+ (array-ref st 5) f))
    (array-set! st 6 (+ (array-ref st 6) g))
    (array-set! st 7 (+ (array-ref st 7) h))))

(define-fn (sha256-transform-ctx-buf! [ctx : (Mut S3Sha256Ctx)]) -> Unit
  (let ([tmp : (Array u8 64) (array-repeat 0 64)])
    (with-view ([b (field ctx buf)])
      (loop ([i : u64 0]) #:invariant (<= i 64)
        (when (< i 64)
          (array-set! tmp i (array-ref b i))
          (recur (+ i 1)))))
    (with-view ([ts (array-slice tmp)])
      (with-view #:mut ([st (field ctx state)])
        (sha256-transform-slice! st ts 64 0)))))

(define-fn (s3-sha256-ctx-new) -> S3Sha256Ctx
  (S3Sha256Ctx
    (array-make #x6a09e667 #xbb67ae85 #x3c6ef372 #xa54ff53a
                #x510e527f #x9b05688c #x1f83d9ab #x5be0cd19)
    0
    (array-repeat 0 64)
    0))

(define-fn (s3-sha256-update! [ctx : (Mut S3Sha256Ctx)]
                              [data : (Ref (Slice u8 len))] [len : u64]) -> Unit
  (let ([blen0 (field ctx buflen)])
    (let ([start : u64
            (if (and (> blen0 0) (< blen0 64) (> len 0))
                (let* ([need (- 64 blen0)]
                       [take (if (< len need) len need)])
                  (with-view #:mut ([b (field ctx buf)])
                    (loop ([k : u64 0]) #:invariant (<= k take)
                      (when (< k take)
                        (array-set! b (+ blen0 k) (slice-ref data k))
                        (recur (+ k 1)))))
                  (set-field! ctx buflen (+ blen0 take))
                  (when (= (field ctx buflen) 64)
                    (sha256-transform-ctx-buf! ctx)
                    (set-field! ctx bitlen (+ (field ctx bitlen) 512))
                    (set-field! ctx buflen 0))
                  take)
                0)])
      (when (<= start len)
        (loop ([pos : u64 start]) #:invariant (<= pos len)
          (if (>= (- len pos) 64)
              (begin
                (with-view #:mut ([st (field ctx state)])
                  (sha256-transform-slice! st data len pos))
                (set-field! ctx bitlen (+ (field ctx bitlen) 512))
                (recur (+ pos 64)))
              (let ([rem (- len pos)])
                (when (> rem 0)
                  (with-view #:mut ([b (field ctx buf)])
                    (loop ([k : u64 0]) #:invariant (<= k rem)
                      (when (< k rem)
                        (array-set! b k (slice-ref data (+ pos k)))
                        (recur (+ k 1)))))
                  (set-field! ctx buflen rem)))))))))

(define-fn (s3-sha256-final-into! [ctx : (Mut S3Sha256Ctx)]
                                  [out : (Mut (Slice u8 outlen))] [outlen : u64]) -> Unit
  #:requires (>= outlen 32)
  (let* ([blen (bitand (field ctx buflen) 63)]
         [total-bits (+ (field ctx bitlen) (* blen 8))])
    (with-view #:mut ([b (field ctx buf)])
      (array-set! b blen #x80))
    (let ([idx0 (+ blen 1)])
      (when (> idx0 56)
        (with-view #:mut ([b (field ctx buf)])
          (loop ([k : u64 idx0]) #:invariant (<= k 64)
            (when (< k 64)
              (array-set! b k 0)
              (recur (+ k 1)))))
        (sha256-transform-ctx-buf! ctx))
      (let ([idx : u64 (if (> idx0 56) 0 idx0)])
        (when (<= idx 56)
          (with-view #:mut ([b (field ctx buf)])
            (loop ([k : u64 idx]) #:invariant (<= k 56)
              (when (< k 56)
                (array-set! b k 0)
                (recur (+ k 1))))
            (array-set! b 56 (trunc u8 (shr total-bits 56)))
            (array-set! b 57 (trunc u8 (shr total-bits 48)))
            (array-set! b 58 (trunc u8 (shr total-bits 40)))
            (array-set! b 59 (trunc u8 (shr total-bits 32)))
            (array-set! b 60 (trunc u8 (shr total-bits 24)))
            (array-set! b 61 (trunc u8 (shr total-bits 16)))
            (array-set! b 62 (trunc u8 (shr total-bits 8)))
            (array-set! b 63 (trunc u8 total-bits)))
          (sha256-transform-ctx-buf! ctx)
          (with-view ([st (field ctx state)])
            (loop ([j : u64 0]) #:invariant (<= j 8)
              (when (< j 8)
                (let ([w (array-ref st j)]
                      [p (* j 4)])
                  (slice-set! out p       (trunc u8 (shr w 24)))
                  (slice-set! out (+ p 1) (trunc u8 (shr w 16)))
                  (slice-set! out (+ p 2) (trunc u8 (shr w 8)))
                  (slice-set! out (+ p 3) (trunc u8 w)))
                (recur (+ j 1))))))))))

(define-fn (s3-sha256-slice [data : (Ref (Slice u8 len))] [len : u64]
                            [out : (Mut (Slice u8 outlen))] [outlen : u64]) -> Unit
  #:requires (>= outlen 32)
  (let ([ctx (s3-sha256-ctx-new)])
    (s3-sha256-update! ctx data len)
    (s3-sha256-final-into! ctx out outlen)))

(define-fn (s3-sha256-bytes [data : (Ref Bytes)]) -> Bytes
  (let ([out (bytes-zeroed 32)])
    (bytes-with-slice data
      (lambda ([ds : (Ref (Slice u8 dlen))] [dlen : u64])
        (bytes-with-mut-slice out
          (lambda ([os : (Mut (Slice u8 olen))] [olen : u64])
            (when (>= olen 32)
              (s3-sha256-slice ds dlen os olen))))))
    out))

;; ============================================================================
;; RFC 2104 HMAC-SHA256
;; ============================================================================

(define-fn (s3-hmac-sha256-slice [key : (Ref (Slice u8 klen))] [klen : u64]
                                 [msg : (Ref (Slice u8 mlen))] [mlen : u64]
                                 [out : (Mut (Slice u8 outlen))] [outlen : u64]) -> Unit
  #:requires (>= outlen 32)
  (let ([kblock : (Array u8 64) (array-repeat 0 64)]
        [ipad   : (Array u8 64) (array-repeat 0 64)]
        [opad   : (Array u8 64) (array-repeat 0 64)]
        [inner  : (Array u8 32) (array-repeat 0 32)])
    (if (> klen 64)
        (with-view #:mut ([ks (array-slice kblock)])
          (s3-sha256-slice key klen ks 64))
        (loop ([i : u64 0]) #:invariant (<= i klen)
          (when (< i klen)
            (array-set! kblock i (slice-ref key i))
            (recur (+ i 1)))))
    (loop ([i : u64 0]) #:invariant (<= i 64)
      (when (< i 64)
        (let ([kb (array-ref kblock i)])
          (array-set! ipad i (bitxor kb #x36))
          (array-set! opad i (bitxor kb #x5c)))
        (recur (+ i 1))))
    (let ([ctx1 (s3-sha256-ctx-new)])
      (with-view ([is (array-slice ipad)])
        (s3-sha256-update! ctx1 is 64))
      (s3-sha256-update! ctx1 msg mlen)
      (with-view #:mut ([ins (array-slice inner)])
        (s3-sha256-final-into! ctx1 ins 32)))
    (let ([ctx2 (s3-sha256-ctx-new)])
      (with-view ([os (array-slice opad)])
        (s3-sha256-update! ctx2 os 64))
      (with-view ([ins (array-slice inner)])
        (s3-sha256-update! ctx2 ins 32))
      (s3-sha256-final-into! ctx2 out outlen))))

(define-fn (s3-hmac-sha256-bytes-slice [key : (Ref Bytes)]
                                       [ms : (Ref (Slice u8 mlen))] [mlen : u64]) -> Bytes
  (let ([out (bytes-zeroed 32)])
    (let-view ([(ks klen) (bytes-slice key)])
      (let-view #:mut ([(os olen) (bytes-mut-slice out)])
        (when (>= olen 32)
          (s3-hmac-sha256-slice ks klen ms mlen os olen))))
    out))

(define-fn (s3-hmac-sha256-bytes [key : (Ref Bytes)] [msg : (Ref Bytes)]) -> Bytes
  (let ([out (bytes-zeroed 32)])
    (bytes-with-slice key
      (lambda ([ks : (Ref (Slice u8 klen))] [klen : u64])
        (bytes-with-slice msg
          (lambda ([ms : (Ref (Slice u8 mlen))] [mlen : u64])
            (bytes-with-mut-slice out
              (lambda ([os : (Mut (Slice u8 olen))] [olen : u64])
                (when (>= olen 32)
                  (s3-hmac-sha256-slice ks klen ms mlen os olen))))))))
    out))

;; ============================================================================
;; AWS SigV4 URI Encoding & Canonical URI Builder
;; ============================================================================

(define-fn (sigv4-unreserved? [c : u8] [encode-slash? : bool]) -> bool
  #:inline always
  (or (and (>= c 65) (<= c 90))
      (and (>= c 97) (<= c 122))
      (and (>= c 48) (<= c 57))
      (= c 45)  ;; '-'
      (= c 95)  ;; '_'
      (= c 46)  ;; '.'
      (= c 126) ;; '~'
      (and (not encode-slash?) (= c 47)))) ;; '/'

(define-fn (s3-sigv4-uri-encode-append! [out : (Mut Bytes)]
                                        [src : (Ref (Slice u8 n))] [n : u64]
                                        [encode-slash? : bool]) -> Unit
  (loop ([i : u64 0]) #:invariant (<= i n)
    (when (< i n)
      (let ([c (slice-ref src i)])
        (if (sigv4-unreserved? c encode-slash?)
            (bytes-push! out c)
            (let ([hi (zext u64 (bitand (shr c 4) 15))]
                  [lo (zext u64 (bitand c 15))])
              (bytes-push! out 37) ;; '%'
              (bytes-push! out (array-ref S3_HEX_UPPER hi))
              (bytes-push! out (array-ref S3_HEX_UPPER lo)))))
      (recur (+ i 1)))))

(define-fn (s3-build-canonical-uri-bytes
             [base-path : (Ref (Slice u8 bplen))] [bplen : u64]
             [bucket    : (Ref (Slice u8 bklen))] [bklen : u64]
             [path-style? : bool]
             [key       : (Ref (Slice u8 klen))]  [klen  : u64]) -> Bytes
  (let ([out (bytes-with-cap 256)])
    (when (> bplen 0)
      (when (!= (slice-ref base-path 0) 47)
        (bytes-push! out 47))
      (s3-sigv4-uri-encode-append! out base-path bplen #f))
    (when path-style?
      (bytes-push! out 47)
      (s3-sigv4-uri-encode-append! out bucket bklen #t))
    (bytes-push! out 47)
    (let ([kstart (loop ([i : u64 0]) #:invariant (<= i klen)
                    (if (and (< i klen) (= (slice-ref key i) 47))
                        (recur (+ i 1))
                        i))])
      (when (< kstart klen)
        (let ([rem (- klen kstart)])
          (with-view ([ksub (sub-slice key kstart rem)])
            (s3-sigv4-uri-encode-append! out ksub rem #f)))))
    out))

;; ============================================================================
;; AWS Signature V4 Request Signing (AWS4-HMAC-SHA256)
;; ============================================================================

;; Copy `src` bytes + NUL terminator into `dst` if it fits (`len + 1 <= cap`).
;; Returns `#t` on success, `#f` if `dst` is too small.
(define-fn (copy-bytes-cstr! [src : (Ref Bytes)]
                             [dst : (Mut (Slice u8 cap))] [cap : u64]) -> bool
  (let ([n (bytes-len src)])
    (if (or (= cap 0) (> n (- cap 1)))
        #f
        (begin
          (bytes-with-slice src
            (lambda ([s : (Ref (Slice u8 slen))] [slen : u64])
              (when (< slen cap)
                (loop ([i : u64 0]) #:invariant (<= i slen)
                  (when (< i slen)
                    (slice-set! dst i (slice-ref s i))
                    (recur (+ i 1))))
                (slice-set! dst slen 0))))
          #t))))

;; Sign an S3 request with AWS Signature Version 4.
;; Writes 64-char lowercase hex payload SHA-256 (+ NUL) into `out-payload-hex` (`cap >= 65`).
;; If `ak-len > 0` and `sk-len > 0`, writes full `Authorization` header value (+ NUL) into
;; `out-auth` and returns `1` (signed). If anonymous (`ak-len == 0` or `sk-len == 0`), sets
;; `out-auth[0] = 0` and returns `0`. Returns `-1` on invalid `amz-date` (`< 16`) or buffer overflow.
(define-fn (s3-sigv4-sign-into!
             [method          : (Ref (Slice u8 mlen))]   [mlen  : u64]
             [canonical-uri   : (Ref (Slice u8 ulen))]   [ulen  : u64]
             [canonical-query : (Ref (Slice u8 qlen))]   [qlen  : u64]
             [host-hdr        : (Ref (Slice u8 hlen))]   [hlen  : u64]
             [region          : (Ref (Slice u8 rlen))]   [rlen  : u64]
             [access-key      : (Ref (Slice u8 aklen))]  [aklen : u64]
             [secret-key      : (Ref (Slice u8 sklen))]  [sklen : u64]
             [session-token   : (Ref (Slice u8 stlen))]  [stlen : u64]
             [range-hdr       : (Ref (Slice u8 rglen))]  [rglen : u64]
             [if-match        : (Ref (Slice u8 imlen))]  [imlen : u64]
             [if-none-match   : (Ref (Slice u8 inmlen))] [inmlen : u64]
             [body            : (Ref (Slice u8 blen))]   [blen  : u64]
             [amz-date        : (Ref (Slice u8 dlen))]   [dlen  : u64]
             [out-payload-hex : (Mut (Slice u8 phcap))]  [phcap : u64]
             [out-auth        : (Mut (Slice u8 acap))]   [acap  : u64]) -> i32
  (when (or (< dlen 16) (< phcap 65) (= acap 0))
    (return -1))
  ;; 1. Payload SHA-256 hex
  (let ([p-digest : (Array u8 32) (array-repeat 0 32)]
        [p-hex    (bytes-with-cap 64)])
    (with-view #:mut ([pds (array-slice p-digest)])
      (s3-sha256-slice body blen pds 32))
    (with-view ([pds (array-slice p-digest)])
      (s3-hex-lower-slice pds 32 out-payload-hex phcap)
      (slice-set! out-payload-hex 64 0)
      (loop ([i : u64 0]) #:invariant (<= i 32)
        (when (< i 32)
          (let* ([b (slice-ref pds i)]
                 [hi (zext u64 (bitand (shr b 4) 15))]
                 [lo (zext u64 (bitand b 15))])
            (bytes-push! p-hex (array-ref S3_HEX_LOWER hi))
            (bytes-push! p-hex (array-ref S3_HEX_LOWER lo))
            (recur (+ i 1))))))
    (when (or (= aklen 0) (= sklen 0))
      (slice-set! out-auth 0 0)
      (return 0))

    ;; 2. Canonical headers & signed headers (strict alphabetical order)
    (let ([ch (bytes-with-cap 256)]
          [sh (bytes-with-cap 128)]
          [creq (bytes-with-cap 512)])
      (bytes-append-lit! ch #"host:")
      (bytes-append-slice! ch host-hdr hlen)
      (bytes-push! ch 10)
      (bytes-append-lit! sh #"host")

      (when (> imlen 0)
        (bytes-append-lit! ch #"if-match:")
        (bytes-append-slice! ch if-match imlen)
        (bytes-push! ch 10)
        (bytes-append-lit! sh #";if-match"))
      (when (> inmlen 0)
        (bytes-append-lit! ch #"if-none-match:")
        (bytes-append-slice! ch if-none-match inmlen)
        (bytes-push! ch 10)
        (bytes-append-lit! sh #";if-none-match"))
      (when (> rglen 0)
        (bytes-append-lit! ch #"range:")
        (bytes-append-slice! ch range-hdr rglen)
        (bytes-push! ch 10)
        (bytes-append-lit! sh #";range"))

      (bytes-append-lit! ch #"x-amz-content-sha256:")
      (bytes-append! ch p-hex)
      (bytes-push! ch 10)
      (bytes-append-lit! sh #";x-amz-content-sha256")

      (bytes-append-lit! ch #"x-amz-date:")
      (with-view ([ad16 (sub-slice amz-date 0 16)])
        (bytes-append-slice! ch ad16 16))
      (bytes-push! ch 10)
      (bytes-append-lit! sh #";x-amz-date")

      (when (> stlen 0)
        (bytes-append-lit! ch #"x-amz-security-token:")
        (bytes-append-slice! ch session-token stlen)
        (bytes-push! ch 10)
        (bytes-append-lit! sh #";x-amz-security-token"))

      ;; 3. Canonical request
      (bytes-append-slice! creq method mlen)
      (bytes-push! creq 10)
      (bytes-append-slice! creq canonical-uri ulen)
      (bytes-push! creq 10)
      (bytes-append-slice! creq canonical-query qlen)
      (bytes-push! creq 10)
      (bytes-append! creq ch)
      (bytes-push! creq 10)
      (bytes-append! creq sh)
      (bytes-push! creq 10)
      (bytes-append! creq p-hex)

      (let* ([creq-digest (s3-sha256-bytes creq)]
             [creq-hex    (s3-hex-lower-bytes creq-digest)]
             [reg-bytes   (if (> rlen 0)
                              (bytes-from-slice region rlen)
                              (bytes-lit #"us-east-1"))]
             [date8       (with-view ([d8 (sub-slice amz-date 0 8)])
                            (bytes-from-slice d8 8))]
             [scope       (bytes-with-cap 96)]
             [sts         (bytes-with-cap 256)])
        ;; 4. Scope & string to sign
        (bytes-append! scope date8)
        (bytes-push! scope 47)
        (bytes-append! scope reg-bytes)
        (bytes-append-lit! scope #"/s3/aws4_request")

        (bytes-append-lit! sts #"AWS4-HMAC-SHA256\n")
        (with-view ([ad16 (sub-slice amz-date 0 16)])
          (bytes-append-slice! sts ad16 16))
        (bytes-push! sts 10)
        (bytes-append! sts scope)
        (bytes-push! sts 10)
        (bytes-append! sts creq-hex)

        ;; 5. Derive signing key & signature
        (let ([ksecret (bytes-with-cap 64)])
          (bytes-append-lit! ksecret #"AWS4")
          (bytes-append-slice! ksecret secret-key sklen)
          (let* ([kdate    (s3-hmac-sha256-bytes ksecret date8)]
                 [kregion  (s3-hmac-sha256-bytes kdate reg-bytes)]
                 [kservice (let-view ([s (slice-lit #"s3")])
                             (s3-hmac-sha256-bytes-slice kregion s 2))]
                 [ksigning (let-view ([s (slice-lit #"aws4_request")])
                             (s3-hmac-sha256-bytes-slice kservice s 12))]
                 [sig      (s3-hmac-sha256-bytes ksigning sts)]
                 [sig-hex  (s3-hex-lower-bytes sig)]
                 [auth     (bytes-with-cap 512)])
            (bytes-append-lit! auth #"AWS4-HMAC-SHA256 Credential=")
            (bytes-append-slice! auth access-key aklen)
            (bytes-push! auth 47)
            (bytes-append! auth scope)
            (bytes-append-lit! auth #", SignedHeaders=")
            (bytes-append! auth sh)
            (bytes-append-lit! auth #", Signature=")
            (bytes-append! auth sig-hex)
            (if (copy-bytes-cstr! auth out-auth acap)
                1
                -1)))))))

;; Sign a native GCS XML API request with GOOG4-HMAC-SHA256.
;; Uses native `x-goog-content-sha256` and `x-goog-date` headers (never `x-amz-*`),
;; signs `x-goog-if-generation-match` and `x-goog-user-project` whenever present,
;; and derives the key with `"GOOG4" + secret` / `<region>` (default `"auto"`) / `"storage"` / `"goog4_request"`.
(define-fn (s3-goog4-sign-into!
             [method          : (Ref (Slice u8 mlen))]   [mlen  : u64]
             [canonical-uri   : (Ref (Slice u8 ulen))]   [ulen  : u64]
             [canonical-query : (Ref (Slice u8 qlen))]   [qlen  : u64]
             [host-hdr        : (Ref (Slice u8 hlen))]   [hlen  : u64]
             [region          : (Ref (Slice u8 rlen))]   [rlen  : u64]
             [access-key      : (Ref (Slice u8 aklen))]  [aklen : u64]
             [secret-key      : (Ref (Slice u8 sklen))]  [sklen : u64]
             [range-hdr       : (Ref (Slice u8 rglen))]  [rglen : u64]
             [if-none-match   : (Ref (Slice u8 inmlen))] [inmlen : u64]
             [goog-gen-match  : (Ref (Slice u8 gmlen))]  [gmlen : u64]
             [goog-user-proj  : (Ref (Slice u8 uplen))]  [uplen : u64]
             [body            : (Ref (Slice u8 blen))]   [blen  : u64]
             [goog-date       : (Ref (Slice u8 dlen))]   [dlen  : u64]
             [out-payload-hex : (Mut (Slice u8 phcap))]  [phcap : u64]
             [out-auth        : (Mut (Slice u8 acap))]   [acap  : u64]) -> i32
  (when (or (< dlen 16) (< phcap 65) (= acap 0))
    (return -1))
  ;; 1. Payload SHA-256 hex
  (let ([p-digest : (Array u8 32) (array-repeat 0 32)]
        [p-hex    (bytes-with-cap 64)])
    (with-view #:mut ([pds (array-slice p-digest)])
      (s3-sha256-slice body blen pds 32))
    (with-view ([pds (array-slice p-digest)])
      (s3-hex-lower-slice pds 32 out-payload-hex phcap)
      (slice-set! out-payload-hex 64 0)
      (loop ([i : u64 0]) #:invariant (<= i 32)
        (when (< i 32)
          (let* ([b (slice-ref pds i)]
                 [hi (zext u64 (bitand (shr b 4) 15))]
                 [lo (zext u64 (bitand b 15))])
            (bytes-push! p-hex (array-ref S3_HEX_LOWER hi))
            (bytes-push! p-hex (array-ref S3_HEX_LOWER lo))
            (recur (+ i 1))))))
    (when (or (= aklen 0) (= sklen 0))
      (slice-set! out-auth 0 0)
      (return 0))

    ;; 2. Canonical headers & signed headers (strict lexicographical order)
    (let ([ch (bytes-with-cap 320)]
          [sh (bytes-with-cap 192)]
          [creq (bytes-with-cap 512)])
      (bytes-append-lit! ch #"host:")
      (bytes-append-slice! ch host-hdr hlen)
      (bytes-push! ch 10)
      (bytes-append-lit! sh #"host")

      (when (> inmlen 0)
        (bytes-append-lit! ch #"if-none-match:")
        (bytes-append-slice! ch if-none-match inmlen)
        (bytes-push! ch 10)
        (bytes-append-lit! sh #";if-none-match"))
      (when (> rglen 0)
        (bytes-append-lit! ch #"range:")
        (bytes-append-slice! ch range-hdr rglen)
        (bytes-push! ch 10)
        (bytes-append-lit! sh #";range"))

      (bytes-append-lit! ch #"x-goog-content-sha256:")
      (bytes-append! ch p-hex)
      (bytes-push! ch 10)
      (bytes-append-lit! sh #";x-goog-content-sha256")

      (bytes-append-lit! ch #"x-goog-date:")
      (with-view ([gd16 (sub-slice goog-date 0 16)])
        (bytes-append-slice! ch gd16 16))
      (bytes-push! ch 10)
      (bytes-append-lit! sh #";x-goog-date")

      (when (> gmlen 0)
        (bytes-append-lit! ch #"x-goog-if-generation-match:")
        (bytes-append-slice! ch goog-gen-match gmlen)
        (bytes-push! ch 10)
        (bytes-append-lit! sh #";x-goog-if-generation-match"))
      (when (> uplen 0)
        (bytes-append-lit! ch #"x-goog-user-project:")
        (bytes-append-slice! ch goog-user-proj uplen)
        (bytes-push! ch 10)
        (bytes-append-lit! sh #";x-goog-user-project"))

      ;; 3. Canonical request
      (bytes-append-slice! creq method mlen)
      (bytes-push! creq 10)
      (bytes-append-slice! creq canonical-uri ulen)
      (bytes-push! creq 10)
      (bytes-append-slice! creq canonical-query qlen)
      (bytes-push! creq 10)
      (bytes-append! creq ch)
      (bytes-push! creq 10)
      (bytes-append! creq sh)
      (bytes-push! creq 10)
      (bytes-append! creq p-hex)

      (let* ([creq-digest (s3-sha256-bytes creq)]
             [creq-hex    (s3-hex-lower-bytes creq-digest)]
             [reg-bytes   (if (> rlen 0)
                              (bytes-from-slice region rlen)
                              (bytes-lit #"auto"))]
             [date8       (with-view ([d8 (sub-slice goog-date 0 8)])
                            (bytes-from-slice d8 8))]
             [scope       (bytes-with-cap 96)]
             [sts         (bytes-with-cap 256)])
        ;; 4. Scope & string to sign
        (bytes-append! scope date8)
        (bytes-push! scope 47)
        (bytes-append! scope reg-bytes)
        (bytes-append-lit! scope #"/storage/goog4_request")

        (bytes-append-lit! sts #"GOOG4-HMAC-SHA256\n")
        (with-view ([gd16 (sub-slice goog-date 0 16)])
          (bytes-append-slice! sts gd16 16))
        (bytes-push! sts 10)
        (bytes-append! sts scope)
        (bytes-push! sts 10)
        (bytes-append! sts creq-hex)

        ;; 5. Derive signing key & signature
        (let ([ksecret (bytes-with-cap 64)])
          (bytes-append-lit! ksecret #"GOOG4")
          (bytes-append-slice! ksecret secret-key sklen)
          (let* ([kdate    (s3-hmac-sha256-bytes ksecret date8)]
                 [kregion  (s3-hmac-sha256-bytes kdate reg-bytes)]
                 [kservice (let-view ([s (slice-lit #"storage")])
                             (s3-hmac-sha256-bytes-slice kregion s 7))]
                 [ksigning (let-view ([s (slice-lit #"goog4_request")])
                             (s3-hmac-sha256-bytes-slice kservice s 13))]
                 [sig      (s3-hmac-sha256-bytes ksigning sts)]
                 [sig-hex  (s3-hex-lower-bytes sig)]
                 [auth     (bytes-with-cap 512)])
            (bytes-append-lit! auth #"GOOG4-HMAC-SHA256 Credential=")
            (bytes-append-slice! auth access-key aklen)
            (bytes-push! auth 47)
            (bytes-append! auth scope)
            (bytes-append-lit! auth #", SignedHeaders=")
            (bytes-append! auth sh)
            (bytes-append-lit! auth #", Signature=")
            (bytes-append! auth sig-hex)
            (if (copy-bytes-cstr! auth out-auth acap)
                1
                -1)))))))
