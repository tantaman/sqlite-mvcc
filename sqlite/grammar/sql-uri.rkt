#lang bedrock

;; SQLite file: URI options. The caller owns the terminated path and opens
;; it only after both the authority and all recognized options validate.
(require (for-syntax racket/base) "sql-lexer-safe.rkt" "../common/bytes.rkt")
(provide sql-file-uri!)

;; Literal comparisons expand to bounds-checked loads without building a
;; temporary Bytes value for every query parameter.
(define-syntax (starts-with? stx)
  (syntax-case stx ()
    [(_ s n str)
     (let* ([bs (string->bytes/utf-8 (syntax-e #'str))]
            [checks (for/list ([b (in-bytes bs)] [i (in-naturals)])
                      #`(= (slice-ref s #,(datum->syntax stx i)) #,(datum->syntax stx b)))])
       #`(and (>= n #,(datum->syntax stx (bytes-length bs))) #,@checks))]))

(define-syntax (equals? stx)
  (syntax-case stx ()
    [(_ s n str)
     (let ([len (bytes-length (string->bytes/utf-8 (syntax-e #'str)))])
       #`(and (= n #,(datum->syntax stx len)) (starts-with? s n str)))]))

(define-const OPEN_READONLY : i32 #x01)
(define-const OPEN_READWRITE : i32 #x02)
(define-const OPEN_CREATE : i32 #x04)
(define-const OPEN_MEMORY : i32 #x80)
(define-const OPEN_SHAREDCACHE : i32 #x20000)
(define-const OPEN_PRIVATECACHE : i32 #x40000)

(define-fn (uri-option! [s : (Ref (Slice u8 n))] [n : u64] [flags : (Mut i32)]) -> bool
  (let ([f (deref flags)])
    (cond
      [(starts-with? s n "mode=")
       (let ([base (bitand f (bitnot (bitor OPEN_READONLY (bitor OPEN_READWRITE OPEN_CREATE))))])
         (cond
           [(equals? s n "mode=ro") (mut-set! flags (bitor base OPEN_READONLY))]
           [(equals? s n "mode=rw") (mut-set! flags (bitor base OPEN_READWRITE))]
           [(equals? s n "mode=rwc") (mut-set! flags (bitor base (bitor OPEN_READWRITE OPEN_CREATE)))]
           [(equals? s n "mode=memory") (mut-set! flags (bitor f OPEN_MEMORY))]
           [else (return #f)]))]
      [(starts-with? s n "cache=")
       (cond
         [(equals? s n "cache=shared")
          (mut-set! flags (bitor (bitand f (bitnot OPEN_PRIVATECACHE)) OPEN_SHAREDCACHE))]
         [(equals? s n "cache=private")
          (mut-set! flags (bitor (bitand f (bitnot OPEN_SHAREDCACHE)) OPEN_PRIVATECACHE))]
         [else (return #f)])]
      [else (void)]))
  #t)

(define-fn (uri-options! [s : (Ref (Slice u8 n))] [n : u64] [flags : (Mut i32)]) -> bool
  (loop ([p : u64 0]) #:invariant (<= p n)
    (let ([end (slice-find-byte s n p 38)])
      (let-view ([item (sub-slice s p (- end p))])
        (when (not (uri-option! item (- end p) flags)) (return #f)))
      (if (< end n) (recur (+! end 1)) #t))))

(define-fn (uri-path! [s : (Ref (Slice u8 n))] [n : u64]
                       [dst : (Mut (Slice u8 cap))] [cap : u64]) -> Unit
  #:requires (< n cap)
  (loop ([i : u64 0] [j : u64 0]) #:invariant (and (<= i n) (<= j i))
    (cond
      [(= i n) (slice-set! dst j 0)]
      [(and (= (slice-ref s i) 37) (>= (- n i) 3))
       (let ([a (sql-hex-val (slice-ref s (+ i 1)))]
             [b (sql-hex-val (slice-ref s (+ i 2)))])
         (if (and (>= a 0) (>= b 0))
             (begin
               (slice-set! dst j (trunc u8 (bitor (shl a 4) b)))
               (recur (+! i 3) (+! j 1)))
             (begin (slice-set! dst j 37) (recur (+! i 1) (+! j 1)))))]
      [else (slice-set! dst j (slice-ref s i)) (recur (+! i 1) (+! j 1))])))

;; Return SQLITE_CANTOPEN for an unsupported authority, SQLITE_ERROR
;; for an invalid option and SQLITE_TOOBIG for insufficient output space.
(define-fn (sql-file-uri! [s : (Ref (Slice u8 n))] [n : u64]
                           [dst : (Mut (Slice u8 cap))] [cap : u64]
                           [flags : (Mut i32)]) -> i32
  (let ([start : u64
         (cond
           [(starts-with? s n "file://localhost/") 16]
           [(starts-with? s n "file:///") 7]
           [(starts-with? s n "file://") (return 14)]
           [(starts-with? s n "file:") 5]
           [else (return 14)])])
    (when (> start n) (return 14))
    (let* ([hash (slice-find-byte s n start 35)]
           [q (slice-find-byte s n start 63)]
           [end (min hash q)]
           [len (-! end start)])
      (when (>= len cap) (return 18))
      (when (< q hash)
        (let* ([off (+! q 1)] [size (-! hash off)])
          (let-view ([prefix (sub-slice s 0 hash)])
            (let-view ([opts (sub-slice prefix off size)])
              (var ([f : i32 (deref flags)])
                (when (not (uri-options! opts size f)) (return 1))
                (mut-set! flags f))))))
      (let-view ([prefix (sub-slice s 0 end)])
        (let-view ([path (sub-slice prefix start len)])
          (uri-path! path len dst cap)))
      0)))
