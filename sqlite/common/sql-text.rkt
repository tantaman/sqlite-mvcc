#lang bedrock

;; Shared, allocation-free text operations for the scalar and streaming engines.
;; Every position is a byte offset in a borrowed slice.

(provide ascii-lower-byte ascii-lower16 slice-cmp-nocase sql-contains-nocase
         sql-utf8-next slice-utf8-count slice-utf8-skip
         sql-like? sql-glob?
         s3-valid-ref-name-slice?)

(define-fn (ascii-lower16 [v : (Simd u8 16)]) -> (Simd u8 16) #:inline always
  (let ([m (simd-lt (simd-sub v (simd-splat (Simd u8 16) 65))
                    (simd-splat (Simd u8 16) 26))])
    (simd-add v (simd-select m (simd-splat (Simd u8 16) 32) (simd-splat (Simd u8 16) 0)))))

(define-fn (ascii-lower-byte [c : u8]) -> u8 #:inline always
  (if (< (- c 65) 26) (+ c 32) c))

;; NOCASE folds ASCII capital letters only. Compare full 16-byte runs
;; in parallel, then inspect the first unequal folded byte in input order.
(define-fn (slice-cmp-nocase [a : (Ref (Slice u8 n))] [b : (Ref (Slice u8 n))]
                              [n : u64]) -> i32 #:inline always
  (loop ([i : u64 0]) #:invariant (<= i n)
    (if (>= (- n i) 16)
        (let* ([va (ascii-lower16 (simd-load (Simd u8 16) a i))]
               [vb (ascii-lower16 (simd-load (Simd u8 16) b i))]
               [eq-mask (simd-movemask (simd-eq va vb))])
          (if (= eq-mask #xFFFF)
              (recur (+! i 16))
              (let* ([lane (min (ctz (bitnot eq-mask)) 15)]
                     [j (+ i lane)])
                (if (< (ascii-lower-byte (slice-ref a j)) (ascii-lower-byte (slice-ref b j)))
                    -1 1))))
        (loop ([j : u64 i]) #:invariant (<= j n)
          (if (< j n)
              (let ([ca (ascii-lower-byte (slice-ref a j))]
                    [cb (ascii-lower-byte (slice-ref b j))])
                (cond [(< ca cb) -1] [(> ca cb) 1] [else (recur (+! j 1))]))
              0)))))

;; Literal search for LIKE '%...%'. Compare the two ends of sixteen
;; candidate substrings together. A letter accepts its two ASCII cases.
;; Punctuation, embedded NULs and bytes above ASCII match exactly.
(define-fn (sql-contains-nocase [s : (Ref (Slice u8 n))] [n : u64]
                                  [pat : (Ref (Slice u8 m))] [m : u64]) -> bool
  (cond
    [(= m 0) #t]
    [(> m n) #f]
    [else
     (let* ([last (- m 1)] [limit (- n last)]
            [a (ascii-lower-byte (slice-ref pat 0))]
            [b (ascii-lower-byte (slice-ref pat last))]
            [va (simd-splat (Simd u8 16) a)]
            [vb (simd-splat (Simd u8 16) b)]
            [fa (simd-splat (Simd u8 16) (if (< (- a 97) 26) 32 0))]
            [fb (simd-splat (Simd u8 16) (if (< (- b 97) 26) 32 0))])
       (let-view ([heads (sub-slice s 0 limit)] [tails (sub-slice s last limit)])
         (loop ([i : u64 0]) #:invariant (<= i limit)
           (if (>= i limit)
               #f
               (let ([mask : u64
                       (if (>= (- limit i) 16)
                           (let ([x (simd-or (simd-load (Simd u8 16) heads i) fa)]
                                 [y (simd-or (simd-load (Simd u8 16) tails i) fb)])
                             (simd-movemask (simd-and (simd-eq x va) (simd-eq y vb))))
                           (if (and (= a (ascii-lower-byte (slice-ref heads i)))
                                    (= b (ascii-lower-byte (slice-ref tails i)))) 1 0))])
                 (cond
                   [(= mask 0)
                    (if (>= (- limit i) 16) (recur (+! i 16)) (recur (+! i 1)))]
                   [(<= m 2) #t]
                   [else
                    (let ([pos (+ i (ctz mask))])
                      (if (and (>= pos i) (< pos limit) (<= pos n) (<= m (- n pos)))
                          (let-view ([span (sub-slice s pos m)])
                            (if (= (slice-cmp-nocase span pat m) 0)
                                #t
                                (recur (+! pos 1))))
                          #f))]))))))]))

;; ----------------------------------------------------------------------------
;; UTF-8 characters, read as SQLite reads them: a byte >= 0xC0 and the continuation
;; bytes (10xxxxxx) after it are one character; any other byte is one character.
;; length and substr of TEXT also stop at the first NUL byte.

;; End of the continuation bytes in `s[start .. end)`.
(define-fn (slice-utf8-cont-end [s : (Ref (Slice u8 n))] [n : u64] [start : u64] [end : u64]) -> u64
  #:requires (and (<= start end) (<= end n))
  #:ensures (and (>= result start) (<= result end))
  (loop ([j : u64 start]) #:invariant (and (>= j start) (<= j end))
    (if (and (< j end) (= (bitand (slice-ref s j) 192) 128))
        (recur (+! j 1))
        j)))

;; The byte after the character at `i` in `s[.. end)`.
(define-fn (sql-utf8-next [s : (Ref (Slice u8 n))] [n : u64] [i : u64] [end : u64]) -> u64
  #:inline always
  #:requires (and (< i end) (<= end n))
  #:ensures (and (> result i) (<= result end))
  (let ([j (+! i 1)])
    (if (< (slice-ref s i) 192)
        j
        (let ([r (slice-utf8-cont-end s n j end)]) r))))

;; Whether the 16 bytes at `i` are all ASCII and none is NUL: 16 characters.
;; `(b - 1) < 127` (unsigned wrapping) holds iff `1 <= b <= 127`.
(define-fn (slice-ascii16-no-nul? [s : (Ref (Slice u8 n))] [n : u64] [i : u64]) -> bool
  #:inline always
  #:requires (and (<= i n) (>= (- n i) 16))
  (let* ([v  (simd-load (Simd u8 16) s i)]
         [ok (simd-lt (simd-sub v (simd-splat (Simd u8 16) 1))
                      (simd-splat (Simd u8 16) 127))])
    (= (simd-movemask ok) #xFFFF)))

;; Whether the 8 bytes at `i` are all ASCII and none is NUL: 8 characters.
(define-fn (slice-ascii8-no-nul? [s : (Ref (Slice u8 n))] [n : u64] [i : u64]) -> bool
  #:inline always
  #:requires (and (<= i n) (>= (- n i) 8))
  (let* ([v    (load-le u64 s i)]
         [hi   (bitand v #x8080808080808080)]
         [zero (bitand (bitand (- v #x0101010101010101) (bitnot v)) #x8080808080808080)])
    (= (bitor hi zero) 0)))

;; Characters in `s[start .. end)` before the first NUL byte.
(define-fn (slice-utf8-count [s : (Ref (Slice u8 n))] [n : u64] [start : u64] [end : u64]) -> u64
  #:requires (and (<= start end) (<= end n))
  (loop ([i : u64 start] [cnt : u64 0]) #:invariant (and (>= i start) (<= i end))
    (if (and (>= (- end i) 16) (slice-ascii16-no-nul? s n i))
        (recur (+! i 16) (+ cnt 16))
        (if (and (>= (- end i) 8) (slice-ascii8-no-nul? s n i))
            (recur (+! i 8) (+ cnt 8))
            (if (and (< i end) (!= (slice-ref s i) 0))
                (let ([nx (sql-utf8-next s n i end)]) (recur nx (+ cnt 1)))
                cnt)))))

;; The byte `k` characters after `from` in `s[.. end)`, stopping at a NUL byte or `end`.
(define-fn (slice-utf8-skip [s : (Ref (Slice u8 n))] [n : u64] [from : u64] [end : u64] [k : u64]) -> u64
  #:requires (and (<= from end) (<= end n))
  #:ensures (and (>= result from) (<= result end))
  (loop ([i : u64 from] [left : u64 k]) #:invariant (and (>= i from) (<= i end))
    (cond
      [(and (>= left 16) (>= (- end i) 16) (slice-ascii16-no-nul? s n i))
       (recur (+! i 16) (- left 16))]
      [(and (>= left 8) (>= (- end i) 8) (slice-ascii8-no-nul? s n i))
       (recur (+! i 8) (- left 8))]
      [(or (< left 8) (< (- end i) 8))
       (loop ([j : u64 i] [rem : u64 left]) #:invariant (and (>= j from) (<= j end))
         (if (and (< j end) (> rem 0))
             (let ([b (slice-ref s j)])
               (cond
                 [(= b 0) j]
                 [(< b 128) (recur (+! j 1) (- rem 1))]
                 [else (let ([nx (sql-utf8-next s n j end)]) (recur nx (- rem 1)))]))
             j))]
      [(and (< i end) (> left 0))
       (let ([b (slice-ref s i)])
         (cond
           [(= b 0) i]
           [(< b 128) (recur (+! i 1) (- left 1))]
           [else (let ([nx (sql-utf8-next s n i end)]) (recur nx (- left 1)))]))]
      [else i])))

;; The caller has already converted numbers to text. '%' consumes zero or
;; more characters and '_' consumes one. A saved position is always the
;; character boundary at which to retry the last '%'.
(define-fn (like-literal? [p : (Ref (Slice u8 n))] [n : u64]) -> bool
  (for-index ([i n])
    (let ([c (slice-ref p i)])
      (when (or (= c 37) (= c 95)) (return #f))))
  #t)

(define-fn (sql-like? [s : (Ref (Slice u8 n))] [n : u64]
                      [p : (Ref (Slice u8 m))] [m : u64] [escape : i32]) -> bool
  ;; Keep both the scalar engine's vector search and Volcano's prefix shortcut.
  (when (and (< escape 0) (>= m 2) (= (slice-ref p (- m 1)) 37))
    (if (= (slice-ref p 0) 37)
        (let-view ([lit (sub-slice p 1 (- m 2))])
          (when (like-literal? lit (- m 2))
            (return (sql-contains-nocase s n lit (- m 2)))))
        (let-view ([lit (sub-slice p 0 (- m 1))])
          (when (like-literal? lit (- m 1))
            (when (< n (- m 1)) (return #f))
            (let-view ([prefix (sub-slice s 0 (- m 1))])
              (return (= (slice-cmp-nocase prefix lit (- m 1)) 0)))))))
  (loop ([i : u64 0] [j : u64 0] [star : u64 m] [retry : u64 0])
    #:invariant (and (<= i n) (<= j m) (<= star m) (<= retry n))
    (if (= i n)
        (loop ([k : u64 j]) #:invariant (<= k m)
          (if (and (< k m) (= (slice-ref p k) 37))
              (recur (+! k 1))
              (= k m)))
        (let ([a (ascii-lower-byte (slice-ref s i))])
          (when (< j m)
            (let* ([b (slice-ref p j)] [next (+! j 1)])
              (cond
                [(and (>= escape 0) (= b (trunc u8 escape)) (< next m))
                 (when (= a (ascii-lower-byte (slice-ref p next)))
                   (recur (+! i 1) (+! next 1) star retry))]
                [(= b 37) (recur i next j i)]
                [(= b 95) (recur (sql-utf8-next s n i n) next star retry)]
                [(= a (ascii-lower-byte b)) (recur (+! i 1) next star retry)]
                [else (void)])))
          (if (and (< star m) (< retry n))
              (let ([k (sql-utf8-next s n retry n)])
                (recur k (+! star 1) star k))
              #f)))))

;; GLOB classes compare decoded code points. A stray continuation byte
;; denotes itself. Consume an invalid multibyte sequence as one replacement.
(define-fn (glob-code [s : (Ref (Slice u8 n))] [n : u64] [i : u64] [end : u64]) -> u32
  #:requires (and (< i end) (<= end n))
  (let ([b (slice-ref s i)])
    (when (< b 192) (return (zext u32 b)))
    (when (or (>= b 248) (= end (+ i 1))) (return #xfffd))
    (let* ([mask : u8 (cond [(< b 224) 31] [(< b 240) 15] [else 7])]
           [v (loop ([j : u64 (+! i 1)] [v : u32 (zext u32 (bitand b mask))])
                #:invariant (<= j end)
                (if (< j end)
                    (recur (+! j 1) (bitor (shl v 6) (zext u32 (bitand (slice-ref s j) 63))))
                    v))])
      (if (or (< v 128) (and (>= b 224) (< v #x800)) (and (>= b 240) (< v #x10000))
              (> v #x10ffff) (and (>= v #xd800) (<= v #xdfff)))
          #xfffd v))))

(define-fn (glob-skip-marker [at : u64] [n : u64] [present : bool]) -> u64
  #:inline always
  #:requires (<= at n)
  #:ensures (and (>= result at) (<= result n))
  (if (and (< at n) present) (+! at 1) at))

;; Return the position after ']' on a match and 0 otherwise. An initial
;; ']' is a member, and a final '-' is literal. Unterminated classes fail.
(define-fn (glob-class [p : (Ref (Slice u8 m))] [m : u64] [at : u64] [cp : u32]) -> u64
  #:requires (<= at m)
  #:ensures (<= result m)
  (let* ([invert (and (< at m) (= (slice-ref p at) 94))]
         [start (glob-skip-marker at m invert)]
         [bracket (and (< start m) (= (slice-ref p start) 93))]
         [from (glob-skip-marker start m bracket)])
    (loop ([j : u64 from] [last : u32 0] [hit : bool (and bracket (= cp 93))])
      #:invariant (<= j m)
      (if (= j m)
          0
          (let* ([k (sql-utf8-next p m j m)] [c (glob-code p m j k)])
            (cond
              [(= c 93) (if (!= hit invert) k 0)]
              [(and (= c 45) (!= last 0) (< k m) (!= (slice-ref p k) 93))
               (let* ([next (sql-utf8-next p m k m)] [hi (glob-code p m k next)])
                 (recur next 0 (or hit (and (>= cp last) (<= cp hi)))))]
              [else (recur k c (or hit (= cp c)))]))))))

;; Match one atom, returning 0 on failure. The caller supplies slices
;; ending at the first NUL, matching SQLite GLOB string semantics.
(define-fn (glob-atom [s : (Ref (Slice u8 n))] [n : u64] [i : u64] [end : u64]
                      [p : (Ref (Slice u8 m))] [m : u64] [j : u64]) -> u64
  #:requires (and (< i end) (<= end n) (< j m))
  #:ensures (<= result m)
  (let ([c (slice-ref p j)])
    (cond
      [(= c 63) (+! j 1)]
      [(= c 91) (glob-class p m (+! j 1) (glob-code s n i end))]
      [(< c 128) (if (= c (slice-ref s i)) (+! j 1) 0)]
      [else
       (let ([k (sql-utf8-next p m j m)])
         (if (= (glob-code p m j k) (glob-code s n i end)) k 0))])))

(define-fn (sql-glob? [s : (Ref (Slice u8 n))] [n : u64]
                      [p : (Ref (Slice u8 m))] [m : u64]) -> bool
  (loop ([i : u64 0] [j : u64 0] [star : u64 m] [retry : u64 0])
    #:invariant (and (<= i n) (<= j m) (<= star m) (<= retry n))
    (cond
      [(and (< j m) (= (slice-ref p j) 42)) (recur i (+! j 1) j i)]
      [(= i n) (= j m)]
      [else
       (let* ([end (sql-utf8-next s n i n)]
              [next (if (< j m) (glob-atom s n i end p m j) 0)])
         (cond
           [(!= next 0) (recur end next star retry)]
           [(and (< star m) (< retry n))
            (let ([k (sql-utf8-next s n retry n)])
              (recur k (+! star 1) star k))]
           [else #f]))])))

;; Strict branch/snapshot ref name validator:
;; length 1..128, ASCII [A-Za-z0-9._-], rejecting "." and "..".
(define-fn (s3-ref-char-ok? [c : u8]) -> bool
  #:inline always
  (or (and (>= c 48) (<= c 57))
      (and (>= c 65) (<= c 90))
      (and (>= c 97) (<= c 122))
      (= c 46)
      (= c 95)
      (= c 45)))

(define-fn (s3-valid-ref-name-slice? [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (cond
    [(or (= n 0) (> n 128)) #f]
    [(and (= n 1) (= (slice-ref s 0) 46)) #f]
    [(and (= n 2) (= (slice-ref s 0) 46) (= (slice-ref s 1) 46)) #f]
    [else
     (loop ([i : u64 0]) #:invariant (<= i n)
       (cond
         [(= i n) #t]
         [(not (s3-ref-char-ok? (slice-ref s i))) #f]
         [else (recur (+ i 1))]))]))
