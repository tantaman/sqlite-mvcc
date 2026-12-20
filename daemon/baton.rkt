#lang bedrock

;; 0-Unsafe, Z3-Verified Base64/Base64URL, Constant-Time Comparison, and
;; HMAC-SHA256 Signed Session Baton Codec for `sqlite-mvccd` (`daemon/baton.rkt`).
;;
;; Baton binary layout (44 bytes -> 59 base64url chars, no padding):
;;   [0]      version    : u8  (1)
;;   [1]      flags      : u8  (bit 0 = read-only session)
;;   [2..3]   worker_id  : u16 big-endian (owning db_worker shard index)
;;   [4..7]   slot_id    : u32 big-endian (O(1) session table slot on worker)
;;   [8..15]  generation : u64 big-endian (unique slot incarnation)
;;   [16..23] seq        : u64 big-endian (monotonic rotating turn counter)
;;   [24..27] db_hash    : u32 big-endian (target db+ref binding tag)
;;   [28..43] mac        : 16-byte truncated HMAC-SHA256(secret, bytes[0..28])

(require "../sqlite/common/bytes.rkt"
         "../sqlite/s3/s3-crypto.rkt"
         bedrock/std/bytes-sugar)

(provide BATON_VERSION
         BATON_VERSION_V2
         BATON_RAW_LEN
         BATON_PAYLOAD_LEN
         BATON_MAC_LEN
         BATON_STR_LEN
         BATON_V2_RAW_LEN
         BATON_V2_PAYLOAD_LEN
         BATON_V2_STR_LEN
         BATON_FLAG_READONLY
         BadBase64
         BadBaton
         BatonInfo
         daemon-ct-eq-bytes
         daemon-ct-eq-slice
         daemon-target-hash
         daemon-b64-encode
         daemon-b64-decode
         daemon-b64url-encode
         daemon-b64url-decode
         daemon-baton-sign
         daemon-baton-verify
         daemon-baton-peek-v2-node-id
         daemon-hmac-sha256-verify)

(define-const BATON_VERSION       : u8  1)
(define-const BATON_VERSION_V2    : u8  2)
(define-const BATON_PAYLOAD_LEN   : u64 28)
(define-const BATON_MAC_LEN       : u64 16)
(define-const BATON_RAW_LEN       : u64 44)
(define-const BATON_STR_LEN       : u64 59)
(define-const BATON_V2_PAYLOAD_LEN : u64 32)
(define-const BATON_V2_RAW_LEN    : u64 48)
(define-const BATON_V2_STR_LEN    : u64 64)
(define-const BATON_FLAG_READONLY : u8  1)

(define-effect BadBase64 #:abort)
(define-effect BadBaton  #:abort)

(define-const B64_STD : (Array u8 64)
  (array-make
    65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80
    81 82 83 84 85 86 87 88 89 90 97 98 99 100 101 102
    103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118
    119 120 121 122 48 49 50 51 52 53 54 55 56 57 43 47))

(define-const B64_URL : (Array u8 64)
  (array-make
    65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80
    81 82 83 84 85 86 87 88 89 90 97 98 99 100 101 102
    103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118
    119 120 121 122 48 49 50 51 52 53 54 55 56 57 45 95))

(define-struct BatonInfo #:layout c
  [worker-id  : u16]
  [flags      : u8]
  [pad        : u8]
  [slot-id    : u32]
  [generation : u64]
  [seq        : u64]
  [db-hash    : u32]
  [node-id    : u32])

;; ============================================================================
;; Constant-Time Equality & Target Binding Hash
;; ============================================================================

(define-fn (daemon-ct-eq-slice [a : (Ref (Slice u8 alen))] [alen : u64]
                               [b : (Ref (Slice u8 blen))] [blen : u64]) -> bool
  (if (!= alen blen)
      #f
      (loop ([i : u64 0] [diff : u8 0]) #:invariant (<= i alen)
        (if (= i alen)
            (= diff 0)
            (recur (+ i 1) (bitor diff (bitxor (slice-ref a i) (slice-ref b i))))))))

(define-fn (daemon-ct-eq-bytes [a : (Ref Bytes)] [b : (Ref Bytes)]) -> bool
  (let ([la (bytes-len a)] [lb (bytes-len b)])
    (if (!= la lb)
        #f
        (bytes-with-slice #:types (bool) a
          (lambda ([sa : (Ref (Slice u8 na))] [na : u64])
            (bytes-with-slice #:types (bool) b
              (lambda ([sb : (Ref (Slice u8 nb))] [nb : u64])
                (daemon-ct-eq-slice sa na sb nb))))))))

;; Domain-separated 32-bit target hash binding a baton to (db, ref_kind, ref_name).
(define-fn (daemon-target-hash [db : (Ref Bytes)] [ref-kind : u8] [ref-name : (Ref Bytes)]) -> u32
  (let ([buf (bytes-with-cap (+ (+ (bytes-len db) (bytes-len ref-name)) 4))])
    (bytes-append! buf db)
    (bytes-push! buf 0)
    (bytes-push! buf ref-kind)
    (bytes-push! buf 0)
    (bytes-append! buf ref-name)
    (let ([h (bytes-hash64 buf)])
      (trunc u32 (bitxor h (shr h 32))))))

;; ============================================================================
;; Standard Base64 (for BLOB values) & Unpadded Base64URL (for Batons)
;; ============================================================================

(define-fn (b64-encode-impl [src : (Ref Bytes)] [url-safe : bool] [pad : bool]) -> Bytes
  (let* ([n (bytes-len src)]
         [groups (/ (+ n 2) 3)]
         [out (bytes-with-cap (if (<= groups 1048576) (* groups 4) 64))])
    (bytes-with-slice src
      (lambda ([s : (Ref (Slice u8 slen))] [slen : u64])
        (loop ([i : u64 0]) #:invariant (<= i slen)
          (when (< i slen)
            (let* ([rem (- slen i)]
                   [b0 (zext u32 (slice-ref s i))]
                   [b1 : u32 (if (>= rem 2) (zext u32 (slice-ref s (+ i 1))) 0)]
                   [b2 : u32 (if (>= rem 3) (zext u32 (slice-ref s (+ i 2))) 0)]
                   [v (bitor (bitor (shl b0 16) (shl b1 8)) b2)]
                   [i0 (zext u64 (bitand (shr v 18) 63))]
                   [i1 (zext u64 (bitand (shr v 12) 63))]
                   [i2 (zext u64 (bitand (shr v 6) 63))]
                   [i3 (zext u64 (bitand v 63))])
              (if url-safe
                  (begin
                    (bytes-push! out (array-ref B64_URL i0))
                    (bytes-push! out (array-ref B64_URL i1))
                    (if (>= rem 2)
                        (bytes-push! out (array-ref B64_URL i2))
                        (when pad (bytes-push! out 61)))
                    (if (>= rem 3)
                        (bytes-push! out (array-ref B64_URL i3))
                        (when pad (bytes-push! out 61))))
                  (begin
                    (bytes-push! out (array-ref B64_STD i0))
                    (bytes-push! out (array-ref B64_STD i1))
                    (if (>= rem 2)
                        (bytes-push! out (array-ref B64_STD i2))
                        (when pad (bytes-push! out 61)))
                    (if (>= rem 3)
                        (bytes-push! out (array-ref B64_STD i3))
                        (when pad (bytes-push! out 61)))))
              (recur (if (>= rem 3) (+ i 3) slen)))))))
    out))

(define-fn (daemon-b64-encode [src : (Ref Bytes)]) -> Bytes
  (b64-encode-impl src #f #t))

(define-fn (daemon-b64url-encode [src : (Ref Bytes)]) -> Bytes
  (b64-encode-impl src #t #f))

(define-fn (b64-char-val [c : u8] [url-safe : bool]) -> i32
  #:inline always
  (cond
    [(and (>= c 65) (<= c 90))  (zext i32 (- c 65))]
    [(and (>= c 97) (<= c 122)) (+ (zext i32 (- c 97)) 26)]
    [(and (>= c 48) (<= c 57))  (+ (zext i32 (- c 48)) 52)]
    [(and (not url-safe) (= c 43)) 62]
    [(and (not url-safe) (= c 47)) 63]
    [(and url-safe (= c 45))       62]
    [(and url-safe (= c 95))       63]
    [else -1]))

(define-fn (b64-decode-slice! [s : (Ref (Slice u8 slen))] [slen : u64] [lim : u64]
                              [url-safe : bool] [out : (Mut Bytes)]) -> bool
  #:requires (<= lim slen)
  (loop ([i : u64 0]) #:invariant (<= i lim)
    (if (= i lim)
        #t
        (let ([rem (- lim i)])
          (cond
            [(>= rem 4)
             (let ([v0 (b64-char-val (slice-ref s i) url-safe)]
                   [v1 (b64-char-val (slice-ref s (+ i 1)) url-safe)]
                   [v2 (b64-char-val (slice-ref s (+ i 2)) url-safe)]
                   [v3 (b64-char-val (slice-ref s (+ i 3)) url-safe)])
               (if (or (< v0 0) (< v1 0) (< v2 0) (< v3 0))
                   #f
                   (let ([t (bitor (bitor (shl (trunc u32 v0) 18) (shl (trunc u32 v1) 12))
                                   (bitor (shl (trunc u32 v2) 6) (trunc u32 v3)))])
                     (bytes-push! out (trunc u8 (shr t 16)))
                     (bytes-push! out (trunc u8 (shr t 8)))
                     (bytes-push! out (trunc u8 t))
                     (recur (+ i 4)))))]
            [(= rem 3)
             (let ([v0 (b64-char-val (slice-ref s i) url-safe)]
                   [v1 (b64-char-val (slice-ref s (+ i 1)) url-safe)]
                   [v2 (b64-char-val (slice-ref s (+ i 2)) url-safe)])
               (if (or (< v0 0) (< v1 0) (< v2 0) (!= (bitand v2 3) 0))
                   #f
                   (let ([t (bitor (bitor (shl (trunc u32 v0) 18) (shl (trunc u32 v1) 12))
                                   (shl (trunc u32 v2) 6))])
                     (bytes-push! out (trunc u8 (shr t 16)))
                     (bytes-push! out (trunc u8 (shr t 8)))
                     #t)))]
            [(= rem 2)
             (let ([v0 (b64-char-val (slice-ref s i) url-safe)]
                   [v1 (b64-char-val (slice-ref s (+ i 1)) url-safe)])
               (if (or (< v0 0) (< v1 0) (!= (bitand v1 15) 0))
                   #f
                   (let ([t (bitor (shl (trunc u32 v0) 18) (shl (trunc u32 v1) 12))])
                     (bytes-push! out (trunc u8 (shr t 16)))
                     #t)))]
            [else #f])))))

(define-fn (b64-decode-impl [src : (Ref Bytes)] [url-safe : bool]) -> Bytes #:effects (BadBase64)
  (let* ([raw-n (bytes-len src)]
         ;; Strip optional trailing '=' padding (at most 2) for standard base64
         [n : u64 (if (and (not url-safe) (> raw-n 0))
                      (let ([n1 (if (= (bytes-get src (- raw-n 1)) 61) (- raw-n 1) raw-n)])
                        (if (and (> n1 0) (= (bytes-get src (- n1 1)) 61))
                            (- n1 1)
                            n1))
                      raw-n)])
    (when (and (not url-safe) (!= (bitand raw-n 3) 0) (!= n raw-n))
      (perform BadBase64))
    (when (= (bitand n 3) 1)
      (perform BadBase64))
    (let* ([out (bytes-with-cap (if (<= n 4194304) (* (shr (+ n 3) 2) 3) 64))]
           [ok (bytes-with-slice #:types (bool) src
                 (lambda ([s : (Ref (Slice u8 slen))] [slen : u64])
                   (let ([lim (if (<= n slen) n slen)])
                     (b64-decode-slice! s slen lim url-safe out))))])
      (unless ok (perform BadBase64))
      out)))

(define-fn (daemon-b64-decode [src : (Ref Bytes)]) -> Bytes #:effects (BadBase64)
  (b64-decode-impl src #f))

(define-fn (daemon-b64url-decode [src : (Ref Bytes)]) -> Bytes #:effects (BadBase64)
  (b64-decode-impl src #t))

;; ============================================================================
;; Signed Session Baton Encode / Verify
;; ============================================================================

(define-fn (read-be-u16 [b : (Ref Bytes)] [off : u64]) -> u16
  (bitor (shl (zext u16 (bytes-get b off)) 8)
         (zext u16 (bytes-get b (+ off 1)))))

(define-fn (read-be-u32 [b : (Ref Bytes)] [off : u64]) -> u32
  (bitor (bitor (shl (zext u32 (bytes-get b off)) 24)
                (shl (zext u32 (bytes-get b (+ off 1))) 16))
         (bitor (shl (zext u32 (bytes-get b (+ off 2))) 8)
                (zext u32 (bytes-get b (+ off 3))))))

(define-fn (read-be-u64 [b : (Ref Bytes)] [off : u64]) -> u64
  (bitor (shl (zext u64 (read-be-u32 b off)) 32)
         (zext u64 (read-be-u32 b (+ off 4)))))

(define-fn (daemon-baton-sign [secret : (Ref Bytes)] [info : (Ref BatonInfo)]) -> Bytes
  (let* ([has-node (!= (field info node-id) 0)]
         [payload (bytes-with-cap (if has-node BATON_V2_RAW_LEN BATON_RAW_LEN))])
    (bytes-push! payload (if has-node BATON_VERSION_V2 BATON_VERSION))
    (bytes-push! payload (field info flags))
    (bytes-push-be-u16! payload (field info worker-id))
    (bytes-push-be-u32! payload (field info slot-id))
    (bytes-push-be-u64! payload (field info generation))
    (bytes-push-be-u64! payload (field info seq))
    (bytes-push-be-u32! payload (field info db-hash))
    (when has-node
      (bytes-push-be-u32! payload (field info node-id)))
    (let ([mac (s3-hmac-sha256-bytes secret payload)])
      (bytes-append-sub! payload mac 0 BATON_MAC_LEN))
    (daemon-b64url-encode payload)))

(define-fn (daemon-baton-verify [secret : (Ref Bytes)] [token : (Ref Bytes)]) -> BatonInfo
  #:effects (BadBaton)
  (let ([tlen (bytes-len token)])
    (when (and (!= tlen BATON_STR_LEN) (!= tlen BATON_V2_STR_LEN))
      (perform BadBaton))
    (let ([raw (handle (daemon-b64url-decode token)
                 [(BadBase64) (perform BadBaton)])])
      (let ([rlen (bytes-len raw)])
        (cond
          [(and (= tlen BATON_STR_LEN) (= rlen BATON_RAW_LEN))
           (when (!= (bytes-get raw 0) BATON_VERSION)
             (perform BadBaton))
           (let* ([payload (bytes-sub-copy raw 0 BATON_PAYLOAD_LEN)]
                  [got-mac (bytes-sub-copy raw BATON_PAYLOAD_LEN BATON_MAC_LEN)]
                  [full-mac (s3-hmac-sha256-bytes secret payload)]
                  [exp-mac (bytes-sub-copy full-mac 0 BATON_MAC_LEN)])
             (unless (daemon-ct-eq-bytes got-mac exp-mac)
               (perform BadBaton))
             (BatonInfo (read-be-u16 raw 2)
                        (bytes-get raw 1)
                        0
                        (read-be-u32 raw 4)
                        (read-be-u64 raw 8)
                        (read-be-u64 raw 16)
                        (read-be-u32 raw 24)
                        0))]
          [(and (= tlen BATON_V2_STR_LEN) (= rlen BATON_V2_RAW_LEN))
           (when (!= (bytes-get raw 0) BATON_VERSION_V2)
             (perform BadBaton))
           (let* ([payload (bytes-sub-copy raw 0 BATON_V2_PAYLOAD_LEN)]
                  [got-mac (bytes-sub-copy raw BATON_V2_PAYLOAD_LEN BATON_MAC_LEN)]
                  [full-mac (s3-hmac-sha256-bytes secret payload)]
                  [exp-mac (bytes-sub-copy full-mac 0 BATON_MAC_LEN)])
             (unless (daemon-ct-eq-bytes got-mac exp-mac)
               (perform BadBaton))
             (BatonInfo (read-be-u16 raw 2)
                        (bytes-get raw 1)
                        0
                        (read-be-u32 raw 4)
                        (read-be-u64 raw 8)
                        (read-be-u64 raw 16)
                        (read-be-u32 raw 24)
                        (read-be-u32 raw 28)))]
          [else (perform BadBaton)])))))

(define-fn (daemon-baton-peek-v2-node-id [token : (Ref Bytes)]) -> u32
  (when (!= (bytes-len token) BATON_V2_STR_LEN)
    (return 0))
  (let ([raw (handle (daemon-b64url-decode token)
               [(BadBase64) (return 0)])])
    (if (and (= (bytes-len raw) BATON_V2_RAW_LEN)
             (= (bytes-get raw 0) BATON_VERSION_V2))
        (read-be-u32 raw 28)
        0)))

(define-fn (daemon-hmac-sha256-verify [secret : (Ref Bytes)]
                                      [msg : (Ref Bytes)]
                                      [sig-b64url : (Ref Bytes)]) -> bool
  (let* ([mac (s3-hmac-sha256-bytes secret msg)]
         [exp (daemon-b64url-encode mac)])
    (daemon-ct-eq-bytes exp sig-b64url)))
