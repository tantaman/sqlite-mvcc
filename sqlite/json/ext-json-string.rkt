#lang bedrock

;; Preserve the spelling of strings while parsing and minifying. Decode only
;; on extraction, comparison of escaped keys, or creation of a new path label.
(require "../common/bytes.rkt" "../common/ext-syntax.rkt" "ext-values.rkt")
(provide JsonString BadJSON json-string json-string-end json-decode
         json-quote! json-quote-slice! json-same-label?)

(define-effect BadJSON #:abort)

;; The byte range excludes the quotes. An unquoted path label is a range
;; with escaped = false, even when it contains a literal backslash.
(define-struct JsonString #:layout c
  [off : u64] [len : u64] [escaped : bool])

(define-fn (json-string-end [str : (Ref JsonString)]) -> u64 #:inline always
  (+ (+ (field str off) (field str len)) 1))

;; Return an out-of-range codepoint for a short or invalid hex sequence.
(define-fn (json-hex4 [src : (Ref (Slice u8 src-len))] [src-len : u64] [at : u64]) -> u32
  (loop ([i : u64 0] [value : u32 0])
    (if (= i 4) value
        (let* ([c (ext-at src src-len (+ at i))] [lower (ext-lower c)]
               [x : u8 (cond [(ext-digit? c) (- c 48)]
                             [(and (>= lower 97) (<= lower 102)) (- lower 87)]
                             [else 16])])
          (if (= x 16) #x110000
              (recur (+ i 1) (+ (shl value 4) (zext u32 x))))))))

(define-fn (json-string [src : (Ref (Slice u8 src-len))] [src-len : u64] [at : u64]) -> JsonString #:effects (BadJSON)
  (unless (= (ext-at src src-len at) 34) (perform BadJSON))
  (let ([start (+ at 1)])
    (loop ([p : u64 start] [escaped : bool #f])
      (let ([c (ext-at src src-len p)])
        (cond
          [(= c 34) (JsonString start (- p start) escaped)]
          [(< c 32) (perform BadJSON)]  ;; Includes the end-of-input sentinel.
          [(= c 92)
           (let ([e (ext-at src src-len (+ p 1))])
             (cond
               [(byte-in? e "\"\\/bfnrt") (recur (+ p 2) #t)]
               [(and (= e 117) (<= (json-hex4 src src-len (+ p 2)) #xffff)) (recur (+ p 6) #t)]
               [else (perform BadJSON)]))]
          [else (recur (+ p 1) escaped)])))))

(define-fn (json-cont! [dst : (Mut Bytes)] [cp : u32]) -> Unit #:inline always
  (bytes-push! dst (bitor 128 (trunc u8 (bitand cp 63)))))

(define-fn (json-utf8! [dst : (Mut Bytes)] [cp : u32]) -> Unit
  (cond
    [(< cp 128) (bytes-push! dst (trunc u8 cp))]
    [(< cp 2048)
     (bytes-push! dst (bitor 192 (trunc u8 (shr cp 6))))
     (json-cont! dst cp)]
    [else
     (if (< cp 65536)
         (bytes-push! dst (bitor 224 (trunc u8 (shr cp 12))))
         (begin
           (bytes-push! dst (bitor 240 (trunc u8 (shr cp 18))))
           (json-cont! dst (shr cp 12))))
     (json-cont! dst (shr cp 6))
     (json-cont! dst cp)]))

;; Emission and decoding take ranges from nodes in the parsed tree.
;; A missing range contributes no bytes, even for an empty document.
(provide json-append-range!)
(define-fn (json-append-range! [dst : (Mut Bytes)] [src : (Ref (Slice u8 src-len))] [src-len : u64]
                         [off : u64] [len : u64]) -> Unit
  (let* ([start (min off src-len)] [k (min len (- src-len start))])
    (let-view ([span (sub-slice src start k)])
      (bytes-append-slice! dst span k))))

(define-fn (json-decode [src : (Ref (Slice u8 src-len))] [src-len : u64] [str : JsonString]) -> Bytes
  (let ([off (field str off)] [len (field str len)])
    (if (not (field str escaped))
        (let ([dst (bytes-empty)])
          (json-append-range! dst src src-len off len)
          dst)
        (let ([dst (bytes-with-cap len)] [end (+ off len)])
          (loop ([i : u64 off])
            (when (< i end)
              (let ([c (ext-at src src-len i)])
                (if (!= c 92)
                    (begin (bytes-push! dst c) (recur (+ i 1)))
                    (let ([e (ext-at src src-len (+ i 1))])
                      (if (= e 117)
                          (let* ([cp (json-hex4 src src-len (+ i 2))] [j (+ i 6)]
                                 [lo : u32 (if (and (>= cp #xd800) (<= cp #xdbff)
                                                    (<= (+ j 6) end) (lit-at? src src-len j "\\u"))
                                               (json-hex4 src src-len (+ j 2)) 0)])
                            (if (and (>= lo #xdc00) (<= lo #xdfff))
                                (begin
                                  (json-utf8! dst (+ #x10000 (+ (shl (- cp #xd800) 10) (- lo #xdc00))))
                                  (recur (+ j 6)))
                                (begin (json-utf8! dst cp) (recur j))))
                          (begin
                            (bytes-push! dst (cond [(= e 98) 8] [(= e 102) 12] [(= e 110) 10]
                                                   [(= e 114) 13] [(= e 116) 9] [else e]))
                            (recur (+ i 2)))))))))
          dst))))

(define-fn (json-same-label? [src : (Ref (Slice u8 src-len))] [src-len : u64] [a : JsonString]
                             [path : (Ref (Slice u8 path-len))] [path-len : u64] [b : JsonString]) -> bool
  (if (or (field a escaped) (field b escaped))
      (let ([x (json-decode src src-len a)] [y (json-decode path path-len b)]) (bytes-eq x y))
      (let ([ao (field a off)] [bo (field b off)] [len (field a len)])
        (and (= len (field b len))
             (<= ao src-len) (<= len (- src-len ao))
             (<= bo path-len) (<= len (- path-len bo))
             (slice-equal? src ao path bo len)))))

(define-fn (json-hex-digit [n : u8]) -> u8 #:inline always
  (+ n (if (< n 10) 48 87)))

;; Append unescaped runs in one copy, including non-ASCII UTF-8.
(define-fn (json-quote-slice! [dst : (Mut Bytes)]
                              [s : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (bytes-push! dst 34)
  (loop ([i : u64 0] [start : u64 0]) #:invariant (and (<= start i) (<= i n))
    (if (and (< i n) (>= (slice-ref s i) 32) (not (byte-in? (slice-ref s i) "\"\\")))
        (recur (+ i 1) start)
        (begin
          (when (> i start)
            (let ([size (- i start)])
              (let-view ([run (sub-slice s start size)]) (bytes-append-slice! dst run size))))
          (when (< i n)
            (let ([c (slice-ref s i)])
              (bytes-push! dst 92)
              (cond
                [(or (= c 92) (= c 34)) (bytes-push! dst c)]
                [(= c 8) (bytes-push! dst 98)]
                [(= c 12) (bytes-push! dst 102)]
                [(= c 10) (bytes-push! dst 110)]
                [(= c 13) (bytes-push! dst 114)]
                [(= c 9) (bytes-push! dst 116)]
                [else (put-lit! dst "u00")
                      (bytes-push! dst (json-hex-digit (shr c 4)))
                      (bytes-push! dst (json-hex-digit (bitand c 15)))])
              (recur (+ i 1) (+ i 1)))))))
  (bytes-push! dst 34))

(define-fn (json-quote! [dst : (Mut Bytes)] [s : (Ref Bytes)]) -> Unit
  (bytes-with-slice #:types (Unit) s
    (lambda ([text : (Ref (Slice u8 n))] [n : u64])
      (json-quote-slice! dst text n))))
