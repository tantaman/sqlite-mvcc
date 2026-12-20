#lang bedrock

;; 0-Unsafe, Z3-Verified CoW Full-Text Search (FTS) & Okapi BM25 Engine (`sqlite/fts.rkt`).
;;
;; Storage layout inside a Format 5 `IndexSlot` (`(Shared KBNode)` in `DbRoot.indexes`):
;;   - `0x01 | term_utf8 | 0x00 | ordered_be64(rowid)` -> packed i64:
;;       bits 48..63: tf (u16, clamped to 65535)
;;       bits 32..47: col_mask (u16, bit c = term appeared in indexed column c)
;;       bits  0..31: doc_len (u32, total tokens across indexed columns of this row)
;;   - `0x02 | ordered_be64(rowid)` -> doc_len (i64)
;;
;; Zero shared-counter write contention:
;;   - Corpus size N = `kbtree-count-range([0x02|0x00*8], [0x02|0xFF*8])` in O(log N)
;;   - Document frequency DF(t) = `kbtree-count-range([0x01|t|0x00|0x00*8], [0x01|t|0x00|0xFF*8])` in O(log N)
;;   - `avgdl` = exact for N <= 256; deterministic 8-point stratified `kbtree-nth` sample for N > 256.
;;   - Disjoint document inserts write disjoint keys -> zero SSI conflicts across concurrent writers.
;;
;; 100% safe `#lang bedrock`, freestanding & WASM-compatible.

(require bedrock/std/vec
         bedrock/std/hashmap
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../storage/kbtree.rkt"
         "../storage/mvcc.rkt")

(provide FTS_TAG_POSTING
         FTS_TAG_DOCLEN
         FTS_TAG_BMW
         FTS_TAG_BMW_WM
         FTS_TAG_BMW_DIRTY
         FTS_BMW_BLOCK_SIZE
         FTS_STEM_NONE
         FTS_STEM_PORTER
         FTS_STEM_CODE
         FTS_MAX_TOKEN_LEN
         FTS_MAX_COLS
         FTS_Q_EMPTY
         FTS_Q_TERM
         FTS_Q_PHRASE
         FTS_Q_AND
         FTS_Q_OR
         FTS_Q_NOT
         FtsRangeCount
         FtsScanPostings
         FtsScanPrefixPostings
         FtsSampleDocLen
         FtsScanAllDocLens
         FtsDocTerm
         FtsDocPostings
         FtsDocBuilder
         FtsPosting
         FtsPrefixPosting
         FtsQNode
         FtsPhraseCheck
         FtsQuery
         FtsSearchOpts
         FtsHit
         FtsSearchResult
         FtsBmwStats
         fts-ln
         fts-bm25-idf
         fts-bm25-term-score
         fts-ordered-rowid
         fts-unorder-rowid
         fts-pack-payload
         fts-unpack-tf
         fts-unpack-col-mask
         fts-unpack-doc-len
         fts-encode-posting-key
         fts-decode-posting-rowid
         fts-encode-doclen-key
         fts-encode-term-lo
         fts-encode-term-hi
         fts-encode-prefix-lo
         fts-encode-prefix-hi
         fts-encode-doclen-lo
         fts-encode-doclen-hi
         fts-porter-stem-bytes
         fts-tokenize-slice
         fts-tokens-string
         fts-doc-builder-new
         fts-doc-builder-add-col!
         fts-doc-builder-finish
         fts-tx-insert-doc!
         fts-tx-delete-doc!
         fts-build-add-doc!
         fts-optimize-wand-tx!
         fts-stats-tx
         fts-stats-engine
         fts-parse-query
         fts-search-opts-default
         fts-eval-query
         fts-search-tx
         fts-search-engine
         fts-text-matches-phrase?
         fts-highlight
         fts-snippet)

;; ============================================================================
;; Constants
;; ============================================================================

(define-const FTS_TAG_POSTING    : u8  1)
(define-const FTS_TAG_DOCLEN     : u8  2)
(define-const FTS_TAG_BMW        : u8  3)
(define-const FTS_TAG_BMW_WM     : u8  4)
(define-const FTS_TAG_BMW_DIRTY  : u8  5)
(define-const FTS_BMW_BLOCK_SIZE : u64 64)
(define-const FTS_STEM_NONE      : u8  0)
(define-const FTS_STEM_PORTER   : u8  1)
(define-const FTS_STEM_CODE     : u8  2)
(define-const FTS_MAX_TOKEN_LEN : u64 64)
(define-const FTS_MAX_COLS      : u64 16)
(define-const FTS_MAX_Q_DEPTH   : u64 32)

(define-const FTS_Q_EMPTY  : u8 0)
(define-const FTS_Q_TERM   : u8 1)
(define-const FTS_Q_PHRASE : u8 2)
(define-const FTS_Q_AND    : u8 3)
(define-const FTS_Q_OR     : u8 4)
(define-const FTS_Q_NOT    : u8 5)

;; ============================================================================
;; Pure Freestanding IEEE-754 Natural Logarithm (Zero libm, Native + WASM)
;; ============================================================================

;; Accurate to < 1e-15 across all positive normal finite f64 inputs.
(define-fn (fts-ln [x : f64]) -> f64
  (when (f<= x 0.0) (return 0.0))
  (let* ([bits (f64->bits x)]
         [raw-exp (bitand (shr bits 52) #x7FF)])
    (when (= raw-exp #x7FF) (return 0.0))
    (var [exp : i64 (- (zext i64 raw-exp) 1023)])
    (var [m : f64 (bits->f64 (bitor (bitand bits #x000FFFFFFFFFFFFF) #x3FF0000000000000))])
    ;; Normalize subnormals if raw-exp == 0
    (when (= raw-exp 0)
      (let* ([x2 (f* x 4503599627370496.0)] ;; 2^52
             [b2 (f64->bits x2)]
             [re2 (bitand (shr b2 52) #x7FF)])
        (set! exp (- (- (zext i64 re2) 1023) 52))
        (set! m (bits->f64 (bitor (bitand b2 #x000FFFFFFFFFFFFF) #x3FF0000000000000)))))
    ;; Reduce m into [sqrt(1/2), sqrt(2)) so |u| <= 0.171573
    (when (f>= m 1.4142135623730951)
      (set! m (f* m 0.5))
      (set! exp (+ exp 1)))
    (let* ([u  (f/ (f- m 1.0) (f+ m 1.0))]
           [u2 (f* u u)]
           [p7 (f+ 0.07692307692307693 (f* u2 0.06666666666666667))]  ;; 1/13 + u2/15
           [p6 (f+ 0.09090909090909091 (f* u2 p7))]                   ;; 1/11
           [p5 (f+ 0.11111111111111110 (f* u2 p6))]                   ;; 1/9
           [p4 (f+ 0.14285714285714285 (f* u2 p5))]                   ;; 1/7
           [p3 (f+ 0.20000000000000000 (f* u2 p4))]                   ;; 1/5
           [p2 (f+ 0.33333333333333333 (f* u2 p3))]                   ;; 1/3
           [p1 (f+ 1.0                 (f* u2 p2))]
           [ln-m (f* (f* 2.0 u) p1)])
      (f+ (f* (i64->f64 exp) 0.6931471805599453) ln-m))))

;; Non-negative Lucene/BM25+ IDF: ln(1 + (N - df + 0.5) / (df + 0.5)).
(define-fn (fts-bm25-idf [n-docs : u64] [df : u64]) -> f64
  (when (or (= n-docs 0) (= df 0)) (return 0.0))
  (let* ([nf  (u64->f64 n-docs)]
         [dff (u64->f64 df)]
         [num (f+ (f- nf dff) 0.5)]
         [den (f+ dff 0.5)]
         [arg (f+ 1.0 (f/ (if (f> num 0.0) num 0.0) den))])
    (fts-ln arg)))

(define-fn (fts-bm25-term-score [idf : f64] [tf : f64] [dl : f64]
                                [avgdl : f64] [k1 : f64] [b : f64]) -> f64
  (when (or (f<= tf 0.0) (f<= idf 0.0)) (return 0.0))
  (let* ([safe-avg (if (f> avgdl 0.0) avgdl 1.0)]
         [norm (f+ (f- 1.0 b) (f* b (f/ dl safe-avg)))]
         [den  (f+ tf (f* k1 norm))])
    (if (f<= den 0.0)
        0.0
        (f* idf (f/ (f* tf (f+ k1 1.0)) den)))))

;; ============================================================================
;; Key & Payload Codecs (`0x01` Postings, `0x02` Doc Lengths)
;; ============================================================================

(define-fn (fts-ordered-rowid [rid : i64]) -> u64 #:inline always
  (bitxor (zext u64 rid) #x8000000000000000))

(define-fn (fts-unorder-rowid [u : u64]) -> i64 #:inline always
  (trunc i64 (bitxor u #x8000000000000000)))

(define-fn (fts-pack-payload [tf : u16] [col-mask : u16] [doc-len : u32]) -> i64 #:inline always
  (trunc i64
    (bitor (shl (zext u64 tf) 48)
           (bitor (shl (zext u64 col-mask) 32)
                  (zext u64 doc-len)))))

(define-fn (fts-unpack-tf [p : i64]) -> u16 #:inline always
  (trunc u16 (shr (zext u64 p) 48)))

(define-fn (fts-unpack-col-mask [p : i64]) -> u16 #:inline always
  (trunc u16 (bitand (shr (zext u64 p) 32) #xFFFF)))

(define-fn (fts-unpack-doc-len [p : i64]) -> u32 #:inline always
  (trunc u32 (bitand (zext u64 p) #xFFFFFFFF)))

(define-fn (fts-encode-posting-key [term : (Ref Bytes)] [rowid : i64]) -> Bytes
  (let* ([tlen (bytes-len term)]
         [out  (bytes-with-cap (+ tlen 10))])
    (bytes-push! out FTS_TAG_POSTING)
    (bytes-append! out term)
    (bytes-push! out 0)
    (bytes-push-be-u64! out (fts-ordered-rowid rowid))
    out))

(define-fn (fts-decode-posting-rowid [kbuf : (Ref Bytes)] [koff : u64] [klen : u64]) -> i64
  (if (< klen 8)
      0
      (bytes-with-slice #:types (i64) kbuf
        (lambda ([s : (Ref (Slice u8 slen))] [slen : u64])
          (if (and (<= koff slen) (<= klen (- slen koff)))
              (let ([pos (+ koff (- klen 8))])
                (if (and (<= pos slen) (<= 8 (- slen pos)))
                    (let-view ([tail (sub-slice s pos 8)])
                      (fts-unorder-rowid (load-be u64 tail 0)))
                    0))
              0)))))

(define-fn (fts-encode-doclen-key [rowid : i64]) -> Bytes
  (let ([out (bytes-with-cap 9)])
    (bytes-push! out FTS_TAG_DOCLEN)
    (bytes-push-be-u64! out (fts-ordered-rowid rowid))
    out))

(define-fn (fts-encode-term-lo [term : (Ref Bytes)]) -> Bytes
  (let* ([tlen (bytes-len term)]
         [out  (bytes-with-cap (+ tlen 10))])
    (bytes-push! out FTS_TAG_POSTING)
    (bytes-append! out term)
    (bytes-push! out 0)
    (bytes-push-be-u64! out 0)
    out))

(define-fn (fts-encode-term-hi [term : (Ref Bytes)]) -> Bytes
  (let* ([tlen (bytes-len term)]
         [out  (bytes-with-cap (+ tlen 10))])
    (bytes-push! out FTS_TAG_POSTING)
    (bytes-append! out term)
    (bytes-push! out 0)
    (bytes-push-be-u64! out #xFFFFFFFFFFFFFFFF)
    out))

(define-fn (fts-encode-prefix-lo [pfx : (Ref Bytes)]) -> Bytes
  (let* ([plen (bytes-len pfx)]
         [out  (bytes-with-cap (+ plen 1))])
    (bytes-push! out FTS_TAG_POSTING)
    (bytes-append! out pfx)
    out))

;; Normalized tokens never contain 0xFF (UTF-8 max byte is 0xF4), so `0x01 | pfx | 0xFF`
;; is strictly greater than every key beginning with `0x01 | pfx` and strictly less than
;; any subsequent lexicographic prefix.
(define-fn (fts-encode-prefix-hi [pfx : (Ref Bytes)]) -> Bytes
  (let* ([plen (bytes-len pfx)]
         [out  (bytes-with-cap (+ plen 2))])
    (bytes-push! out FTS_TAG_POSTING)
    (bytes-append! out pfx)
    (bytes-push! out #xFF)
    out))

(define-fn (fts-encode-doclen-lo) -> Bytes
  (let ([out (bytes-with-cap 9)])
    (bytes-push! out FTS_TAG_DOCLEN)
    (bytes-push-be-u64! out 0)
    out))

(define-fn (fts-encode-doclen-hi) -> Bytes
  (let ([out (bytes-with-cap 9)])
    (bytes-push! out FTS_TAG_DOCLEN)
    (bytes-push-be-u64! out #xFFFFFFFFFFFFFFFF)
    out))

(define-fn (fts-encode-tag-hi [tag : u8]) -> Bytes
  (let ([out (bytes-with-cap 2)])
    (bytes-push! out tag)
    (bytes-push! out #xFF)
    out))

;; Block-Max WAND (`0x03`) summary keys, watermark (`0x04`), and dirty-override (`0x05`) keys.
(define-fn (fts-encode-bmw-key [term : (Ref Bytes)] [max-rowid : i64]) -> Bytes
  (let* ([tlen (bytes-len term)]
         [out  (bytes-with-cap (+ tlen 10))])
    (bytes-push! out FTS_TAG_BMW)
    (bytes-append! out term)
    (bytes-push! out 0)
    (bytes-push-be-u64! out (fts-ordered-rowid max-rowid))
    out))

(define-fn (fts-encode-bmw-lo [term : (Ref Bytes)]) -> Bytes
  (let* ([tlen (bytes-len term)]
         [out  (bytes-with-cap (+ tlen 10))])
    (bytes-push! out FTS_TAG_BMW)
    (bytes-append! out term)
    (bytes-push! out 0)
    (bytes-push-be-u64! out 0)
    out))

(define-fn (fts-encode-bmw-hi [term : (Ref Bytes)]) -> Bytes
  (let* ([tlen (bytes-len term)]
         [out  (bytes-with-cap (+ tlen 10))])
    (bytes-push! out FTS_TAG_BMW)
    (bytes-append! out term)
    (bytes-push! out 0)
    (bytes-push-be-u64! out #xFFFFFFFFFFFFFFFF)
    out))

(define-fn (fts-encode-wm-key) -> Bytes
  (bytes-from-u8 FTS_TAG_BMW_WM))

(define-fn (fts-encode-dirty-key [rowid : i64]) -> Bytes
  (let ([out (bytes-with-cap 10)])
    (bytes-push! out FTS_TAG_BMW_DIRTY)
    (bytes-push! out 0)
    (bytes-push-be-u64! out (fts-ordered-rowid rowid))
    out))

(define-fn (fts-encode-dirty-lo) -> Bytes
  (let ([out (bytes-with-cap 10)])
    (bytes-push! out FTS_TAG_BMW_DIRTY)
    (bytes-push! out 0)
    (bytes-push-be-u64! out 0)
    out))

(define-fn (fts-encode-dirty-hi) -> Bytes
  (let ([out (bytes-with-cap 10)])
    (bytes-push! out FTS_TAG_BMW_DIRTY)
    (bytes-push! out 0)
    (bytes-push-be-u64! out #xFFFFFFFFFFFFFFFF)
    out))

;; ============================================================================
;; Byte Classification & Classic Porter 1 Stemmer (0-Unsafe, Zero-Alloc)
;; ============================================================================

(define-fn (fts-ascii-alpha? [c : u8]) -> bool #:inline always
  (or (and (>= c 97) (<= c 122))
      (and (>= c 65) (<= c 90))))

(define-fn (fts-ascii-digit? [c : u8]) -> bool #:inline always
  (and (>= c 48) (<= c 57)))

;; Valid token byte: ASCII alphanumeric or valid UTF-8 multibyte (0x80..0xF4).
;; Never accepts 0x00 or 0xFF.
(define-fn (fts-token-byte? [c : u8]) -> bool #:inline always
  (or (and (>= c 97) (<= c 122))
      (and (>= c 65) (<= c 90))
      (and (>= c 48) (<= c 57))
      (and (>= c #x80) (<= c #xF4))))

(define-fn (fts-lower-byte [c : u8]) -> u8 #:inline always
  (if (and (>= c 65) (<= c 90)) (+ c 32) c))

;; Porter stemmer helpers over a fixed 64-byte lowercase ASCII buffer `w[0..len)`.
(define-fn (porter-all-lower-alpha? [w : (Ref (Array u8 64))] [len : u64]) -> bool
  #:requires (<= len 64)
  (loop ([i : u64 0]) #:invariant (<= i len)
    (if (< i len)
        (let ([c (array-ref w i)])
          (if (and (>= c 97) (<= c 122))
              (recur (+! i 1))
              #f))
        #t)))

;; True iff `w[i]` is a consonant in Porter's definition (`y` is consonant at i==0 or after vowel).
(define-fn (porter-cons? [w : (Ref (Array u8 64))] [len : u64] [i : u64]) -> bool
  #:requires (and (<= len 64) (< i len))
  (let ([c (array-ref w i)])
    (cond
      [(or (= c 97) (= c 101) (= c 105) (= c 111) (= c 117)) #f] ;; a e i o u
      [(= c 121)                                                 ;; y
       (if (= i 0)
           #t
           ;; `y` is consonant iff `w[i-1]` is a vowel (i.e. NOT a consonant).
           ;; Since we only look back one step (previous `y` cannot be preceded by `y` infinitely),
           ;; check iteratively: find contiguous run of y's backwards.
           (loop ([j : u64 (- i 1)] [flip : bool #f]) #:invariant (< j len)
             (let ([cj (array-ref w j)])
               (cond
                 [(or (= cj 97) (= cj 101) (= cj 105) (= cj 111) (= cj 117)) (not flip)]
                 [(= cj 121)
                  (if (= j 0) flip (recur (- j 1) (not flip)))]
                 [else flip]))))]
      [else #t])))

;; Porter measure m of prefix `w[0..stem-len)`: count of VC sequences via 3-state DFA
;; (state 0 = leading C*, state 1 = inside V+, state 2 = inside C+ after V).
(define-fn (porter-m [w : (Ref (Array u8 64))] [stem-len : u64]) -> u64
  #:requires (<= stem-len 64)
  (loop ([i : u64 0] [state : u8 0] [n : u64 0]) #:invariant (<= i stem-len)
    (if (< i stem-len)
        (let ([is-c (porter-cons? w stem-len i)])
          (cond
            [(= state 0) (recur (+! i 1) (if is-c 0 1) n)]
            [(= state 1) (if is-c (recur (+! i 1) 2 (+ n 1)) (recur (+! i 1) 1 n))]
            [else        (recur (+! i 1) (if is-c 2 1) n)]))
        n)))

;; True iff `w[0..stem-len)` contains a vowel.
(define-fn (porter-has-vowel? [w : (Ref (Array u8 64))] [stem-len : u64]) -> bool
  #:requires (<= stem-len 64)
  (loop ([i : u64 0]) #:invariant (<= i stem-len)
    (if (< i stem-len)
        (if (not (porter-cons? w stem-len i)) #t (recur (+! i 1)))
        #f)))

;; True iff `w[0..len)` ends with double consonant.
(define-fn (porter-double-c? [w : (Ref (Array u8 64))] [len : u64]) -> bool
  #:requires (<= len 64)
  (if (< len 2)
      #f
      (and (= (array-ref w (- len 1)) (array-ref w (- len 2)))
           (porter-cons? w len (- len 1)))))

;; True iff `w[0..len)` ends with CVC where second C is not w, x, or y.
(define-fn (porter-cvc? [w : (Ref (Array u8 64))] [len : u64]) -> bool
  #:requires (<= len 64)
  (if (< len 3)
      #f
      (let ([c (array-ref w (- len 1))])
        (and (porter-cons? w len (- len 1))
             (not (porter-cons? w len (- len 2)))
             (porter-cons? w len (- len 3))
             (!= c 119) (!= c 120) (!= c 121))))) ;; not w, x, y

(define-fn (porter-ends? [w : (Ref (Array u8 64))] [len : u64] [suf : (Ref Bytes)]) -> bool
  #:requires (<= len 64)
  (let ([sl (bytes-len suf)])
    (if (> sl len)
        #f
        (let ([off (- len sl)])
          (bytes-with-slice #:types (bool) suf
            (lambda ([ss : (Ref (Slice u8 sn))] [sn : u64])
              (if (!= sn sl)
                  #f
                  (loop ([i : u64 0]) #:invariant (<= i sl)
                    (if (< i sl)
                        (if (= (array-ref w (+ off i)) (slice-ref ss i))
                            (recur (+! i 1))
                            #f)
                        #t)))))))))

(define-fn (porter-set-suffix! [w : (Mut (Array u8 64))] [stem-len : u64]
                               [rep : (Ref Bytes)]) -> u64
  #:requires (<= stem-len 64)
  #:ensures (<= result 64)
  (let ([rl (bytes-len rep)])
    (if (> rl (- 64 stem-len))
        stem-len
        (begin
          (bytes-with-slice #:types (Unit) rep
            (lambda ([rs : (Ref (Slice u8 rn))] [rn : u64])
              (when (= rn rl)
                (loop ([i : u64 0]) #:invariant (<= i rl)
                  (when (< i rl)
                    (array-set! w (+ stem-len i) (slice-ref rs i))
                    (recur (+! i 1)))))))
          (+ stem-len rl)))))

;; Try replacing `suf` with `rep` if `w[0..len)` ends with `suf` and `m(stem) > min-m`.
;; Returns `(matched? . new-len)` packed into `out-matched` + returned length.
(define-fn (porter-try-replace! [w : (Mut (Array u8 64))] [len : u64]
                                [suf : (Ref Bytes)] [rep : (Ref Bytes)]
                                [min-m : u64] [matched : (Mut bool)]) -> u64
  #:requires (<= len 64)
  #:ensures (<= result 64)
  (let ([sl (bytes-len suf)])
    (if (or (> sl len) (not (porter-ends? w len suf)))
        len
        (begin
          (mut-set! matched #t)
          (let ([stem (- len sl)])
            (if (> (porter-m w stem) min-m)
                (porter-set-suffix! w stem rep)
                len))))))

(define-fn (porter-step1b-fix! [w : (Mut (Array u8 64))] [st : u64]) -> u64
  #:requires (<= st 64)
  #:ensures (<= result 64)
  (let ([at (bytes-lit "at")]
        [bl (bytes-lit "bl")]
        [iz (bytes-lit "iz")]
        [e1 (bytes-lit "e")])
    (cond
      [(or (porter-ends? w st at) (porter-ends? w st bl) (porter-ends? w st iz))
       (porter-set-suffix! w st e1)]
      [(and (>= st 2) (porter-double-c? w st))
       (let ([last (array-ref w (- st 1))])
         (if (and (!= last 108) (!= last 115) (!= last 122))
             (- st 1)
             st))]
      [(and (= (porter-m w st) 1) (porter-cvc? w st))
       (porter-set-suffix! w st e1)]
      [else st])))

(define-fn (porter-step1ab! [w : (Mut (Array u8 64))] [len0 : u64]) -> u64
  #:requires (<= len0 64)
  #:ensures (<= result 64)
  ;; Step 1a
  (let ([l1a
         (if (and (> len0 0) (= (array-ref w (- len0 1)) 115)) ;; 's'
             (let ([sses (bytes-lit "sses")]
                   [ies  (bytes-lit "ies")]
                   [ss   (bytes-lit "ss")])
               (cond
                 [(and (>= len0 4) (porter-ends? w len0 sses)) (- len0 2)]
                 [(and (>= len0 3) (porter-ends? w len0 ies))  (- len0 2)]
                 [(and (>= len0 2) (porter-ends? w len0 ss))   len0]
                 [else                                         (- len0 1)]))
             len0)])
    ;; Step 1b
    (let ([eed (bytes-lit "eed")]
          [ed  (bytes-lit "ed")]
          [ing (bytes-lit "ing")])
      (let ([l1b
             (cond
               [(and (>= l1a 3) (porter-ends? w l1a eed))
                (if (> (porter-m w (- l1a 3)) 0) (- l1a 1) l1a)]
               [(and (>= l1a 2) (porter-ends? w l1a ed) (porter-has-vowel? w (- l1a 2)))
                (porter-step1b-fix! w (- l1a 2))]
               [(and (>= l1a 3) (porter-ends? w l1a ing) (porter-has-vowel? w (- l1a 3)))
                (porter-step1b-fix! w (- l1a 3))]
               [else l1a])])
        ;; Step 1c: (*v*) y -> i
        (when (and (> l1b 1) (= (array-ref w (- l1b 1)) 121))
          (when (porter-has-vowel? w (- l1b 1))
            (array-set! w (- l1b 1) 105))) ;; 'i'
        l1b))))

(define-fn (porter-step2! [w : (Mut (Array u8 64))] [len : u64]) -> u64
  #:requires (<= len 64)
  #:ensures (<= result 64)
  (when (< len 3) (return len))
  (var [hit : bool #f])
  (let ([c (array-ref w (- len 2))])
    (cond
      [(= c 97) ;; 'a': ational, tional
       (let ([s1 (bytes-lit "ational")] [r1 (bytes-lit "ate")]
             [s2 (bytes-lit "tional")]  [r2 (bytes-lit "tion")])
         (let ([l1 (porter-try-replace! w len s1 r1 0 hit)])
           (if hit l1 (porter-try-replace! w len s2 r2 0 hit))))]
      [(= c 99) ;; 'c': enci, anci
       (let ([s1 (bytes-lit "enci")] [r1 (bytes-lit "ence")]
             [s2 (bytes-lit "anci")] [r2 (bytes-lit "ance")])
         (let ([l1 (porter-try-replace! w len s1 r1 0 hit)])
           (if hit l1 (porter-try-replace! w len s2 r2 0 hit))))]
      [(= c 101) ;; 'e': izer
       (let ([s1 (bytes-lit "izer")] [r1 (bytes-lit "ize")])
         (porter-try-replace! w len s1 r1 0 hit))]
      [(= c 108) ;; 'l': bli, alli, entli, eli, ousli
       (let ([s1 (bytes-lit "bli")]   [r1 (bytes-lit "ble")]
             [s2 (bytes-lit "alli")]  [r2 (bytes-lit "al")]
             [s3 (bytes-lit "entli")] [r3 (bytes-lit "ent")]
             [s4 (bytes-lit "eli")]   [r4 (bytes-lit "e")]
             [s5 (bytes-lit "ousli")] [r5 (bytes-lit "ous")])
         (let* ([l1 (porter-try-replace! w len s1 r1 0 hit)]
                [l2 (if hit l1 (porter-try-replace! w len s2 r2 0 hit))]
                [l3 (if hit l2 (porter-try-replace! w len s3 r3 0 hit))]
                [l4 (if hit l3 (porter-try-replace! w len s4 r4 0 hit))])
           (if hit l4 (porter-try-replace! w len s5 r5 0 hit))))]
      [(= c 111) ;; 'o': ization, ation, ator
       (let ([s1 (bytes-lit "ization")] [r1 (bytes-lit "ize")]
             [s2 (bytes-lit "ation")]   [r2 (bytes-lit "ate")]
             [s3 (bytes-lit "ator")]    [r3 (bytes-lit "ate")])
         (let* ([l1 (porter-try-replace! w len s1 r1 0 hit)]
                [l2 (if hit l1 (porter-try-replace! w len s2 r2 0 hit))])
           (if hit l2 (porter-try-replace! w len s3 r3 0 hit))))]
      [(= c 115) ;; 's': alism, iveness, fulness, ousness
       (let ([s1 (bytes-lit "alism")]   [r1 (bytes-lit "al")]
             [s2 (bytes-lit "iveness")] [r2 (bytes-lit "ive")]
             [s3 (bytes-lit "fulness")] [r3 (bytes-lit "ful")]
             [s4 (bytes-lit "ousness")] [r4 (bytes-lit "ous")])
         (let* ([l1 (porter-try-replace! w len s1 r1 0 hit)]
                [l2 (if hit l1 (porter-try-replace! w len s2 r2 0 hit))]
                [l3 (if hit l2 (porter-try-replace! w len s3 r3 0 hit))])
           (if hit l3 (porter-try-replace! w len s4 r4 0 hit))))]
      [(= c 116) ;; 't': aliti, iviti, biliti
       (let ([s1 (bytes-lit "aliti")]  [r1 (bytes-lit "al")]
             [s2 (bytes-lit "iviti")]  [r2 (bytes-lit "ive")]
             [s3 (bytes-lit "biliti")] [r3 (bytes-lit "ble")])
         (let* ([l1 (porter-try-replace! w len s1 r1 0 hit)]
                [l2 (if hit l1 (porter-try-replace! w len s2 r2 0 hit))])
           (if hit l2 (porter-try-replace! w len s3 r3 0 hit))))]
      [(= c 103) ;; 'g': logi -> log
       (let ([s1 (bytes-lit "logi")] [r1 (bytes-lit "log")])
         (porter-try-replace! w len s1 r1 0 hit))]
      [else len])))

(define-fn (porter-step3! [w : (Mut (Array u8 64))] [len : u64]) -> u64
  #:requires (<= len 64)
  #:ensures (<= result 64)
  (when (< len 3) (return len))
  (var [hit : bool #f])
  (let ([c (array-ref w (- len 1))]
        [empty (bytes-empty)])
    (cond
      [(= c 101) ;; 'e': icate, ative, alize
       (let ([s1 (bytes-lit "icate")] [r1 (bytes-lit "ic")]
             [s2 (bytes-lit "ative")]
             [s3 (bytes-lit "alize")] [r3 (bytes-lit "al")])
         (let* ([l1 (porter-try-replace! w len s1 r1 0 hit)]
                [l2 (if hit l1 (porter-try-replace! w len s2 empty 0 hit))])
           (if hit l2 (porter-try-replace! w len s3 r3 0 hit))))]
      [(= c 105) ;; 'i': iciti
       (let ([s1 (bytes-lit "iciti")] [r1 (bytes-lit "ic")])
         (porter-try-replace! w len s1 r1 0 hit))]
      [(= c 108) ;; 'l': ical, ful
       (let ([s1 (bytes-lit "ical")] [r1 (bytes-lit "ic")]
             [s2 (bytes-lit "ful")])
         (let ([l1 (porter-try-replace! w len s1 r1 0 hit)])
           (if hit l1 (porter-try-replace! w len s2 empty 0 hit))))]
      [(= c 115) ;; 's': ness
       (let ([s1 (bytes-lit "ness")])
         (porter-try-replace! w len s1 empty 0 hit))]
      [else len])))

(define-fn (porter-step4! [w : (Mut (Array u8 64))] [len : u64]) -> u64
  #:requires (<= len 64)
  #:ensures (<= result 64)
  (when (< len 3) (return len))
  (var [hit : bool #f])
  (let ([c (array-ref w (- len 2))]
        [empty (bytes-empty)])
    (cond
      [(= c 97) ;; 'a': al
       (let ([s1 (bytes-lit "al")]) (porter-try-replace! w len s1 empty 1 hit))]
      [(= c 99) ;; 'c': ance, ence
       (let ([s1 (bytes-lit "ance")] [s2 (bytes-lit "ence")])
         (let ([l1 (porter-try-replace! w len s1 empty 1 hit)])
           (if hit l1 (porter-try-replace! w len s2 empty 1 hit))))]
      [(= c 101) ;; 'e': er
       (let ([s1 (bytes-lit "er")]) (porter-try-replace! w len s1 empty 1 hit))]
      [(= c 105) ;; 'i': ic
       (let ([s1 (bytes-lit "ic")]) (porter-try-replace! w len s1 empty 1 hit))]
      [(= c 108) ;; 'l': able, ible
       (let ([s1 (bytes-lit "able")] [s2 (bytes-lit "ible")])
         (let ([l1 (porter-try-replace! w len s1 empty 1 hit)])
           (if hit l1 (porter-try-replace! w len s2 empty 1 hit))))]
      [(= c 110) ;; 'n': ant, ement, ment, ent
       (let ([s1 (bytes-lit "ant")]
             [s2 (bytes-lit "ement")]
             [s3 (bytes-lit "ment")]
             [s4 (bytes-lit "ent")])
         (let* ([l1 (porter-try-replace! w len s1 empty 1 hit)]
                [l2 (if hit l1 (porter-try-replace! w len s2 empty 1 hit))]
                [l3 (if hit l2 (porter-try-replace! w len s3 empty 1 hit))])
           (if hit l3 (porter-try-replace! w len s4 empty 1 hit))))]
      [(= c 111) ;; 'o': (s|t)ion, ou
       (let ([sion (bytes-lit "ion")] [ou (bytes-lit "ou")])
         (cond
           [(and (>= len 4) (porter-ends? w len sion))
            (let* ([stem (- len 3)]
                   [prev (array-ref w (- stem 1))])
              (if (and (or (= prev 115) (= prev 116)) (> (porter-m w stem) 1))
                  stem
                  len))]
           [else (porter-try-replace! w len ou empty 1 hit)]))]
      [(= c 115) ;; 's': ism
       (let ([s1 (bytes-lit "ism")]) (porter-try-replace! w len s1 empty 1 hit))]
      [(= c 116) ;; 't': ate, iti
       (let ([s1 (bytes-lit "ate")] [s2 (bytes-lit "iti")])
         (let ([l1 (porter-try-replace! w len s1 empty 1 hit)])
           (if hit l1 (porter-try-replace! w len s2 empty 1 hit))))]
      [(= c 117) ;; 'u': ous
       (let ([s1 (bytes-lit "ous")]) (porter-try-replace! w len s1 empty 1 hit))]
      [(= c 118) ;; 'v': ive
       (let ([s1 (bytes-lit "ive")]) (porter-try-replace! w len s1 empty 1 hit))]
      [(= c 122) ;; 'z': ize
       (let ([s1 (bytes-lit "ize")]) (porter-try-replace! w len s1 empty 1 hit))]
      [else len])))

(define-fn (porter-step5! [w : (Mut (Array u8 64))] [len0 : u64]) -> u64
  #:requires (<= len0 64)
  #:ensures (<= result 64)
  ;; Step 5a: remove trailing 'e' if m > 1, or (m == 1 and not *o)
  (let ([l5a
         (if (and (> len0 1) (= (array-ref w (- len0 1)) 101))
             (let* ([stem (- len0 1)]
                    [m (porter-m w stem)])
               (if (or (> m 1) (and (= m 1) (not (porter-cvc? w stem))))
                   stem
                   len0))
             len0)])
    ;; Step 5b: m > 1 and *d and *L -> single l
    (if (and (> l5a 1) (= (array-ref w (- l5a 1)) 108)
             (porter-double-c? w l5a) (> (porter-m w (- l5a 1)) 1))
        (- l5a 1)
        l5a)))

(define-fn (porter-stem-buf! [w : (Mut (Array u8 64))] [len0 : u64]) -> u64
  #:requires (<= len0 64)
  #:ensures (<= result 64)
  (when (or (< len0 3) (not (porter-all-lower-alpha? w len0)))
    (return len0))
  (let* ([l1 (porter-step1ab! w len0)]
         [l2 (porter-step2! w l1)]
         [l3 (porter-step3! w l2)]
         [l4 (porter-step4! w l3)])
    (porter-step5! w l4)))

(define-fn (fts-porter-stem-bytes [tok : (Ref Bytes)]) -> Bytes
  (let ([n (bytes-len tok)])
    (if (or (< n 3) (> n 64))
        (bytes-clone tok)
        (let ([buf (array-repeat (trunc u8 0) 64)])
          (bytes-with-slice #:types (Unit) tok
            (lambda ([s : (Ref (Slice u8 sn))] [sn : u64])
              (let ([lim (min sn 64)])
                (loop ([i : u64 0]) #:invariant (<= i lim)
                  (when (< i lim)
                    (array-set! buf i (fts-lower-byte (slice-ref s i)))
                    (recur (+! i 1)))))))
          (let ([nlen (porter-stem-buf! buf n)])
            (let-view ([as (array-slice buf)])
              (let-view ([sub (sub-slice as 0 nlen)])
                (bytes-from-slice sub nlen))))))))

;; Normalize a raw token slice `s[start..end)` into a `Bytes` (with optional Porter stemming).
(define-fn (fts-normalize-token [s : (Ref (Slice u8 n))] [n : u64]
                                [start : u64] [end : u64] [stemmer : u8]) -> Bytes
  #:requires (and (<= start end) (<= end n))
  (let ([raw-len (- end start)]
        [buf (array-repeat (trunc u8 0) 64)])
    (let* ([tlen0 (if (<= raw-len 64) raw-len 64)]
           [tlen  (if (<= tlen0 (- n start)) tlen0 (- n start))])
      (let-view ([tok (sub-slice s start tlen)])
        (loop ([i : u64 0]) #:invariant (<= i tlen)
          (when (< i tlen)
            (array-set! buf i (fts-lower-byte (slice-ref tok i)))
            (recur (+! i 1)))))
      (let ([flen (if (= stemmer FTS_STEM_PORTER)
                      (porter-stem-buf! buf tlen)
                      tlen)])
        (let-view ([as (array-slice buf)])
          (let-view ([sub (sub-slice as 0 flen)])
            (bytes-from-slice sub flen)))))))

(define-fn (fts-skip-non-tok [s : (Ref (Slice u8 n))] [n : u64] [start : u64]) -> u64
  #:requires (<= start n)
  #:ensures (and (>= result start) (<= result n))
  (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i n))
    (if (and (< i n) (not (fts-token-byte? (slice-ref s i))))
        (recur (+! i 1))
        i)))

(define-fn (fts-scan-tok-end [s : (Ref (Slice u8 n))] [n : u64] [start : u64]) -> u64
  #:requires (<= start n)
  #:ensures (and (>= result start) (<= result n))
  (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i n))
    (if (and (< i n) (fts-token-byte? (slice-ref s i)))
        (recur (+! i 1))
        i)))

(define-fn (fts-ascii-upper? [c : u8]) -> bool #:inline always
  (and (>= c 65) (<= c 90)))

(define-fn (fts-ascii-lower? [c : u8]) -> bool #:inline always
  (and (>= c 97) (<= c 122)))

(define-fn (fts-code-ident-byte? [c : u8]) -> bool #:inline always
  (or (fts-token-byte? c) (= c 95))) ;; '_' = 95

(define-fn (fts-skip-non-code [s : (Ref (Slice u8 n))] [n : u64] [start : u64]) -> u64
  #:requires (<= start n)
  #:ensures (and (>= result start) (<= result n))
  (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i n))
    (if (and (< i n) (not (fts-code-ident-byte? (slice-ref s i))))
        (recur (+! i 1))
        i)))

(define-fn (fts-scan-code-end [s : (Ref (Slice u8 n))] [n : u64] [start : u64]) -> u64
  #:requires (<= start n)
  #:ensures (and (>= result start) (<= result n))
  (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i n))
    (if (and (< i n) (fts-code-ident-byte? (slice-ref s i)))
        (recur (+! i 1))
        i)))

(define-fn (fts-skip-underscores [s : (Ref (Slice u8 n))] [n : u64]
                                 [start : u64] [end : u64]) -> u64
  #:requires (and (<= start end) (<= end n))
  #:ensures (and (>= result start) (<= result end))
  (loop ([u : u64 start]) #:invariant (and (>= u start) (<= u end))
    (if (and (< u end) (= (slice-ref s u) 95))
        (recur (+! u 1))
        u)))

(define-fn (fts-scan-code-sub-end [s : (Ref (Slice u8 n))] [n : u64]
                                  [p0 : u64] [end : u64]) -> u64
  #:requires (and (< p0 end) (<= end n))
  #:ensures (and (> result p0) (<= result end))
  (loop ([j : u64 (+! p0 1)]) #:invariant (and (> j p0) (<= j end))
    (if (>= j end)
        j
        (let ([prev (slice-ref s (- j 1))]
              [cur  (slice-ref s j)])
          (cond
            [(= cur 95) j]
            [(and (fts-ascii-lower? prev) (fts-ascii-upper? cur)) j]
            [(and (fts-ascii-upper? prev) (fts-ascii-upper? cur)
                  (< (+! j 1) end) (fts-ascii-lower? (slice-ref s (+! j 1)))) j]
            [(and (fts-ascii-digit? prev) (fts-ascii-alpha? cur)) j]
            [else (recur (+! j 1))])))))

;; Emit normalized code identifier + sub-tokens (snake_case, camelCase, PascalCase,
;; HTTPRequest acronyms, and digit->alpha transitions) into `out` (zero stemming).
(define-fn (fts-code-emit-ident! [s : (Ref (Slice u8 n))] [n : u64]
                                 [start : u64] [end : u64]
                                 [out : (Mut (Vec Bytes))]) -> Unit
  #:requires (and (<= start end) (<= end n))
  ;; Verify identifier has at least one non-underscore byte (skip pure `___`).
  (let ([has-alnum
         (loop ([k : u64 start]) #:invariant (and (>= k start) (<= k end))
           (cond
             [(= k end) #f]
             [(!= (slice-ref s k) 95) #t]
             [else (recur (+! k 1))]))])
    (when (not has-alnum) (return))
    ;; 1. Emit full lowercased compound identifier (`parsehttprequest_v2`, `kbtree_scan_range`)
    (let ([full-len (- end start)])
      (vec-push! out (fts-normalize-token s n start end FTS_STEM_NONE))
      ;; 2. Emit sub-tokens split on `_`, lower->UPPER, UPPER->UPPER+lower, digit->alpha
      (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i end))
        (let ([p0 (fts-skip-underscores s n i end)])
          (when (< p0 end)
            (let ([p1 (fts-scan-code-sub-end s n p0 end)])
              (when (< (- p1 p0) full-len)
                (vec-push! out (fts-normalize-token s n p0 p1 FTS_STEM_NONE)))
              (recur p1))))))))

(define-fn (fts-tokenize-slice [s : (Ref (Slice u8 n))] [n : u64] [stemmer : u8]) -> (Vec Bytes)
  (let ([out (vec-new #:types (Bytes))])
    (if (= stemmer FTS_STEM_CODE)
        (loop ([i : u64 0]) #:invariant (<= i n)
          (let ([start (fts-skip-non-code s n i)])
            (when (< start n)
              (let ([end (fts-scan-code-end s n start)])
                (when (> end start)
                  (fts-code-emit-ident! s n start end out))
                (recur end)))))
        (loop ([i : u64 0]) #:invariant (<= i n)
          (let ([start (fts-skip-non-tok s n i)])
            (when (< start n)
              (let ([end (fts-scan-tok-end s n start)])
                (when (> end start)
                  (vec-push! out (fts-normalize-token s n start end stemmer)))
                (recur end))))))
    out))

(define-fn (fts-tokens-string [s : (Ref (Slice u8 n))] [n : u64] [stemmer : u8]) -> Bytes
  (let ([toks (fts-tokenize-slice s n stemmer)]
        [out  (bytes-with-cap n)])
    (vec-with-slice #:types (Bytes Unit) toks
      (lambda ([ts : (Ref (Slice Bytes tn))] [tn : u64])
        (loop ([i : u64 0]) #:invariant (<= i tn)
          (when (< i tn)
            (when (> i 0) (bytes-push! out 32))
            (with-view ([t ts -> (slice-at i)])
              (bytes-append! out t))
            (recur (+! i 1))))))
    out))

;; ============================================================================
;; Document Posting Builder & MVCC Tx Insert / Delete Helpers
;; ============================================================================

(define-struct FtsTermAcc #:layout c
  [tf       : u16]
  [col-mask : u16])

(define-struct FtsDocTerm #:layout c
  [term     : Bytes]
  [tf       : u16]
  [col-mask : u16])

(define-struct FtsDocPostings #:layout c
  [doc-len : u32]
  [terms   : (Vec FtsDocTerm)])

(define-struct FtsDocBuilder #:layout c
  [stemmer : u8]
  [doc-len : u32]
  [terms   : (HashMap Bytes FtsTermAcc)])

(define-fn (fts-bytes-hash [b : (Ref Bytes)]) -> u64 #:inline always
  (bytes-hash64 b))

(define-fn (fts-bytes-eq [a : (Ref Bytes)] [b : (Ref Bytes)]) -> bool #:inline always
  (bytes-eq a b))

(define-fn (fts-doc-builder-new [stemmer : u8]) -> FtsDocBuilder
  (FtsDocBuilder stemmer 0 (hashmap-new #:types (Bytes FtsTermAcc))))

(define-fn (fts-doc-builder-push-tok! [b : (Mut FtsDocBuilder)] [bit : u16] [tok : Bytes]) -> Unit
  (when (= (bytes-len tok) 0) (return))
  (when (< (field b doc-len) #xFFFFFFFF)
    (set-field! b doc-len (+ (field b doc-len) 1)))
  (var [updated : bool #f])
  (with-view #:mut ([m (field b terms)])
    (set! updated
      (hashmap-with-mut #:types (Bytes FtsTermAcc bool) m tok fts-bytes-hash fts-bytes-eq
        (lambda ([acc : (Mut FtsTermAcc)])
          (when (< (field acc tf) #xFFFF)
            (set-field! acc tf (+ (field acc tf) 1)))
          (set-field! acc col-mask (bitor (field acc col-mask) bit))
          #t)
        #f))
    (unless updated
      (let ([_prev (hashmap-insert! m tok (FtsTermAcc 1 bit) fts-bytes-hash fts-bytes-eq)])
        (void)))))

(define-fn (fts-doc-builder-add-col! [b : (Mut FtsDocBuilder)] [col-idx : u8]
                                     [s : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (let ([stemmer (field b stemmer)]
        [bit     (if (< col-idx 16) (shl (trunc u16 1) (zext u16 col-idx)) (trunc u16 0))])
    (if (= stemmer FTS_STEM_CODE)
        (let ([toks (fts-tokenize-slice s n FTS_STEM_CODE)])
          (let ([nt (vec-len toks)])
            (loop ([i : u64 0]) #:invariant (<= i nt)
              (when (< i nt)
                (let ([tb (vec-with-ref #:types (Bytes Bytes) toks i
                            (lambda ([x : (Ref Bytes)]) (bytes-clone x))
                            (bytes-empty))])
                  (fts-doc-builder-push-tok! b bit tb))
                (recur (+! i 1))))))
        (loop ([i : u64 0]) #:invariant (<= i n)
          (let ([start (fts-skip-non-tok s n i)])
            (when (< start n)
              (let ([end (fts-scan-tok-end s n start)])
                (when (> end start)
                  (fts-doc-builder-push-tok! b bit (fts-normalize-token s n start end stemmer)))
                (recur end))))))))

(define-fn (fts-doc-builder-finish [b : FtsDocBuilder]) -> FtsDocPostings
  (let ([dl  (field b doc-len)]
        [out (vec-new #:types (FtsDocTerm))])
    (with-view ([m (field b terms)])
      (hashmap-for-each m
        (lambda ([k : (Ref Bytes)] [acc : (Ref FtsTermAcc)])
          (vec-push! out (FtsDocTerm (bytes-clone k) (field acc tf) (field acc col-mask))))))
    (FtsDocPostings dl out)))

(define-fn (fts-tx-insert-doc! [tx : (Mut TxState)] [index-id : u32]
                               [rowid : i64] [doc : (Ref FtsDocPostings)]) -> Unit
  #:effects (Conflict)
  (let ([dl (field doc doc-len)])
    (when (> dl 0)
      (tx-idx-put tx index-id (fts-encode-doclen-key rowid) (zext i64 dl))
      (with-view ([ts (field doc terms)])
        (vec-with-slice #:types (FtsDocTerm Unit) ts
          (lambda ([s : (Ref (Slice FtsDocTerm n))] [n : u64])
            (loop ([i : u64 0]) #:invariant (<= i n)
              (when (< i n)
                (with-view ([dt s -> (slice-at i)]
                            [tb dt -> term])
                  (let ([key (fts-encode-posting-key tb rowid)]
                        [pay (fts-pack-payload (field dt tf) (field dt col-mask) dl)])
                    (tx-idx-put tx index-id key pay)))
                (recur (+! i 1)))))))
      ;; Contention-free WAND soundness: only mark `0x05 | 0x00 | rowid` if `0x04` watermark exists
      ;; AND `rowid <= watermark` (auto-incrementing inserts with `rowid > watermark` need 0 writes!).
      (let* ([wmk   (fts-encode-wm-key)]
             [probe (handle (tx-idx-first-in-range tx index-id wmk wmk)
                      [(TableNotFound) (KNoEntry)])])
        (match probe
          [(KNoEntry) (void)]
          [(KSomeEntry wm fk)
           (when (and (bytes-eq fk wmk) (<= rowid wm))
             (tx-idx-put tx index-id (fts-encode-dirty-key rowid) 1))])))))

(define-fn (fts-tx-delete-doc! [tx : (Mut TxState)] [index-id : u32]
                               [rowid : i64] [doc : (Ref FtsDocPostings)]) -> Unit
  #:effects (Conflict)
  (let ([dl (field doc doc-len)])
    (when (> dl 0)
      (tx-idx-delete tx index-id (fts-encode-doclen-key rowid))
      (with-view ([ts (field doc terms)])
        (vec-with-slice #:types (FtsDocTerm Unit) ts
          (lambda ([s : (Ref (Slice FtsDocTerm n))] [n : u64])
            (loop ([i : u64 0]) #:invariant (<= i n)
              (when (< i n)
                (with-view ([dt s -> (slice-at i)]
                            [tb dt -> term])
                  (tx-idx-delete tx index-id (fts-encode-posting-key tb rowid)))
                (recur (+! i 1))))))))))

;; Bulk-populate an FTS document into `IndexBuild` during `CREATE INDEX ... USING fts(...)`.
(define-fn (fts-build-add-doc! [build : (Mut IndexBuild)] [rowid : i64]
                               [doc : (Ref FtsDocPostings)]) -> bool
  (let ([dl (field doc doc-len)])
    (when (= dl 0) (return #t))
    (let ([dk (fts-encode-doclen-key rowid)])
      (let ([ok0 (bytes-with-slice #:types (bool) dk
                   (lambda ([ks : (Ref (Slice u8 kn))] [kn : u64])
                     (index-build-add! build ks kn (zext i64 dl))))])
        (unless ok0 (return #f))))
    (var [all-ok : bool #t])
    (with-view ([ts (field doc terms)])
      (vec-with-slice #:types (FtsDocTerm Unit) ts
        (lambda ([s : (Ref (Slice FtsDocTerm n))] [n : u64])
          (loop ([i : u64 0]) #:invariant (<= i n)
            (when (and (< i n) all-ok)
              (with-view ([dt s -> (slice-at i)]
                          [tb dt -> term])
                (let ([key (fts-encode-posting-key tb rowid)]
                      [pay (fts-pack-payload (field dt tf) (field dt col-mask) dl)])
                  (let ([ok (bytes-with-slice #:types (bool) key
                              (lambda ([ks : (Ref (Slice u8 kn))] [kn : u64])
                                (index-build-add! build ks kn pay)))])
                    (unless ok (set! all-ok #f)))))
              (recur (+! i 1)))))))
    all-ok))

;; ============================================================================
;; FTS Query AST & Recursive-Descent Parser
;; ============================================================================

;; Lexer token kinds for FTS query strings
(define-const FTK_EOF    : u8 0)
(define-const FTK_WORD   : u8 1)
(define-const FTK_PHRASE : u8 2)
(define-const FTK_AND    : u8 3)
(define-const FTK_OR     : u8 4)
(define-const FTK_NOT    : u8 5)
(define-const FTK_LPAREN : u8 6)
(define-const FTK_RPAREN : u8 7)

(define-struct FtsQTok #:layout c
  [kind      : u8]
  [prefix    : bool]
  [has-col   : bool]
  [col-name  : Bytes]
  [text      : Bytes])

(define-struct FtsQNode #:layout c
  [kind         : u8]
  [prefix       : bool]
  [col-filter   : i32]   ;; -1 = any column, 0..15 = specific column, -2 = unknown col (match nothing)
  [term         : Bytes] ;; for FTS_Q_TERM
  [phrase-start : u64]   ;; into FtsQuery.phrase-terms for FTS_Q_PHRASE
  [phrase-len   : u64]
  [left         : i32]   ;; child index in FtsQuery.nodes
  [right        : i32])

(define-struct FtsPhraseCheck #:layout c
  [col-filter : i32]
  [start      : u64]
  [len        : u64])

(define-struct FtsQuery #:layout c
  [nodes        : (Vec FtsQNode)]
  [phrase-terms : (Vec Bytes)]
  [root         : i32]
  [has-phrases  : bool])

(define-fn (fts-resolve-col [col-names : (Ref (Vec Bytes))] [want : (Ref Bytes)]) -> i32
  (vec-with-slice #:types (Bytes i32) col-names
    (lambda ([cs : (Ref (Slice Bytes cn))] [cn : u64])
      (loop ([i : u64 0]) #:invariant (<= i cn)
        (if (< i cn)
            (let ([hit (with-view ([c cs -> (slice-at i)])
                         (= (bytes-cmp-nocase c want) 0))])
              (if hit
                  (if (< i 16) (trunc i32 i) -2)
                  (recur (+! i 1))))
            -2)))))

(define-fn (fts-skip-q-sep [s : (Ref (Slice u8 n))] [n : u64] [start : u64] [code? : bool]) -> u64
  #:requires (<= start n)
  #:ensures (and (>= result start) (<= result n))
  (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i n))
    (if (and (< i n)
             (let ([c (slice-ref s i)])
               (and (not (if code? (fts-code-ident-byte? c) (fts-token-byte? c)))
                    (!= c 34) (!= c 40) (!= c 41))))
        (recur (+! i 1))
        i)))

(define-fn (fts-scan-until-quote [s : (Ref (Slice u8 n))] [n : u64] [start : u64]) -> u64
  #:requires (<= start n)
  #:ensures (and (>= result start) (<= result n))
  (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i n))
    (if (and (< i n) (!= (slice-ref s i) 34))
        (recur (+! i 1))
        i)))

(define-fn (fts-scan-word-end [s : (Ref (Slice u8 n))] [n : u64]
                              [start : u64] [code? : bool]) -> u64
  #:requires (<= start n)
  #:ensures (and (>= result start) (<= result n))
  (if code? (fts-scan-code-end s n start) (fts-scan-tok-end s n start)))

(define-fn (fts-lex-query [s : (Ref (Slice u8 n))] [n : u64] [stemmer : u8]) -> (Vec FtsQTok)
  (let ([out   (vec-new #:types (FtsQTok))]
        [code? (= stemmer FTS_STEM_CODE)])
    (loop ([i0 : u64 0]) #:invariant (<= i0 n)
      (let ([i (fts-skip-q-sep s n i0 code?)])
        (when (< i n)
          (let ([c (slice-ref s i)])
            (cond
              [(= c 40) ;; '('
               (vec-push! out (FtsQTok FTK_LPAREN #f #f (bytes-empty) (bytes-empty)))
               (recur (+! i 1))]
              [(= c 41) ;; ')'
               (vec-push! out (FtsQTok FTK_RPAREN #f #f (bytes-empty) (bytes-empty)))
               (recur (+! i 1))]
              [(= c 34) ;; '"' phrase literal
               (let* ([pstart (+! i 1)]
                      [pend   (fts-scan-until-quote s n pstart)]
                      [plen   (- pend pstart)])
                 (let-view ([psub (sub-slice s pstart plen)])
                   (vec-push! out (FtsQTok FTK_PHRASE #f #f (bytes-empty)
                                           (bytes-from-slice psub plen))))
                 (recur (if (< pend n) (+! pend 1) pend)))]
              [else
               (let* ([wstart i]
                      [wend   (fts-scan-word-end s n wstart code?)]
                      [wlen   (- wend wstart)])
                 ;; Check for `col:term` or `col:"phrase"` (skip C++/Rust `::` namespace separator!)
                 (if (and (< wend n)
                          (= (slice-ref s wend) 58)
                          (not (and (< (+! wend 1) n) (= (slice-ref s (+! wend 1)) 58))))
                     (let ([cname (let-view ([cs (sub-slice s wstart wlen)])
                                    (bytes-from-slice cs wlen))]
                           [after (+! wend 1)])
                       (cond
                         [(and (< after n) (= (slice-ref s after) 34)) ;; col:"phrase"
                          (let* ([pstart (+! after 1)]
                                 [pend   (fts-scan-until-quote s n pstart)]
                                 [plen   (- pend pstart)])
                            (let-view ([psub (sub-slice s pstart plen)])
                              (vec-push! out (FtsQTok FTK_PHRASE #f #t cname
                                                      (bytes-from-slice psub plen))))
                            (recur (if (< pend n) (+! pend 1) pend)))]
                         [(and (< after n) (if code? (fts-code-ident-byte? (slice-ref s after)) (fts-token-byte? (slice-ref s after)))) ;; col:word[*]
                          (let* ([tstart after]
                                 [tend   (fts-scan-word-end s n tstart code?)]
                                 [tlen   (- tend tstart)]
                                 [is-pfx (and (< tend n) (= (slice-ref s tend) 42))]) ;; '*'
                            (let-view ([tsub (sub-slice s tstart tlen)])
                              (vec-push! out (FtsQTok FTK_WORD is-pfx #t cname
                                                      (bytes-from-slice tsub tlen))))
                            (recur (if (and is-pfx (< tend n)) (+! tend 1) tend)))]
                         [else
                          (vec-push! out (FtsQTok FTK_WORD #f #f (bytes-empty) cname))
                          (recur after)]))
                     ;; Normal word or operator (AND / OR / NOT) or prefix word*
                     (let ([is-pfx (and (< wend n) (= (slice-ref s wend) 42))])
                       (let-view ([wsub (sub-slice s wstart wlen)])
                         (let ([wb (bytes-from-slice wsub wlen)])
                           (cond
                             [(and (not is-pfx) (= wlen 3) (bytes-eq-lit? wb "AND"))
                              (vec-push! out (FtsQTok FTK_AND #f #f (bytes-empty) (bytes-empty)))]
                             [(and (not is-pfx) (= wlen 2) (bytes-eq-lit? wb "OR"))
                              (vec-push! out (FtsQTok FTK_OR #f #f (bytes-empty) (bytes-empty)))]
                             [(and (not is-pfx) (= wlen 3) (bytes-eq-lit? wb "NOT"))
                              (vec-push! out (FtsQTok FTK_NOT #f #f (bytes-empty) (bytes-empty)))]
                             [else
                              (vec-push! out (FtsQTok FTK_WORD is-pfx #f (bytes-empty) wb))])))
                       (recur (if (and is-pfx (< wend n)) (+! wend 1) wend)))))])))))
    out))

(define-fn (qtok-kind [toks : (Ref (Vec FtsQTok))] [pos : u64]) -> u8
  (vec-with-ref #:types (FtsQTok u8) toks pos
    (lambda ([t : (Ref FtsQTok)]) (field t kind))
    FTK_EOF))

(define-fn (fts-add-qnode! [q : (Mut FtsQuery)] [nd : FtsQNode]) -> i32
  (with-view #:mut ([ns (field q nodes)])
    (let ([idx (trunc i32 (vec-len ns))])
      (vec-push! ns nd)
      idx)))

;; Grammar (precedence low -> high):
;;   expr     := and_expr ( OR and_expr )*
;;   and_expr := not_expr ( [AND] not_expr )*
;;   not_expr := primary ( NOT primary )*
;;   primary  := '(' expr ')' | WORD | PHRASE
(define-fn (fts-parse-primary! [toks : (Ref (Vec FtsQTok))] [pos : (Mut u64)]
                               [q : (Mut FtsQuery)] [col-names : (Ref (Vec Bytes))]
                               [stemmer : u8] [depth : u64]) -> i32
  (when (> depth FTS_MAX_Q_DEPTH) (return -1))
  (let ([k (qtok-kind toks (deref pos))])
    (cond
      [(= k FTK_LPAREN)
       (mut-set! pos (+ (deref pos) 1))
       (let ([inner (fts-parse-or! toks pos q col-names stemmer (+ depth 1))])
         (when (= (qtok-kind toks (deref pos)) FTK_RPAREN)
           (mut-set! pos (+ (deref pos) 1)))
         inner)]
      [(= k FTK_WORD)
       (let ([cur (deref pos)])
         (mut-set! pos (+ cur 1))
         (var [is-pfx : bool #f])
         (var [cf     : i32  -1])
         (var [norm   : Bytes (bytes-empty)])
         (vec-with-ref #:types (FtsQTok Unit) toks cur
           (lambda ([t : (Ref FtsQTok)])
             (set! is-pfx (field t prefix))
             (when (field t has-col)
               (with-view ([cn (field t col-name)])
                 (set! cf (fts-resolve-col col-names cn))))
             ;; Do not stem prefix queries (`snap*` must match `snapshot` before stemming)
             (let ([st (if is-pfx FTS_STEM_NONE stemmer)])
               (with-view ([tx (field t text)])
                 (bytes-with-slice #:types (Unit) tx
                   (lambda ([ts : (Ref (Slice u8 tn))] [tn : u64])
                     (when (> tn 0)
                       (set! norm (fts-normalize-token ts tn 0 tn st))))))))
           (void))
         (if (= (bytes-len norm) 0)
             -1
             (fts-add-qnode! q (FtsQNode FTS_Q_TERM is-pfx cf norm 0 0 -1 -1))))]
      [(= k FTK_PHRASE)
       (let ([cur (deref pos)])
         (mut-set! pos (+ cur 1))
         (var [cf : i32 -1])
         (var [ptoks : (Vec Bytes) (vec-new #:types (Bytes))])
         (vec-with-ref #:types (FtsQTok Unit) toks cur
           (lambda ([t : (Ref FtsQTok)])
             (when (field t has-col)
               (with-view ([cn (field t col-name)])
                 (set! cf (fts-resolve-col col-names cn))))
             (with-view ([tx (field t text)])
               (bytes-with-slice #:types (Unit) tx
                 (lambda ([ts : (Ref (Slice u8 tn))] [tn : u64])
                   (set! ptoks (fts-tokenize-slice ts tn stemmer))))))
           (void))
         (let ([plen (vec-len ptoks)])
           (cond
             [(= plen 0) -1]
             [(= plen 1)
              ;; Single-word phrase degrades to exact term
              (let ([only (vec-with-ref #:types (Bytes Bytes) ptoks 0
                            (lambda ([b : (Ref Bytes)]) (bytes-clone b))
                            (bytes-empty))])
                (fts-add-qnode! q (FtsQNode FTS_Q_TERM #f cf only 0 0 -1 -1)))]
             [else
              (let ([start (with-view ([pt (field q phrase-terms)]) (vec-len pt))])
                (with-view #:mut ([pt (field q phrase-terms)])
                  (vec-with-slice #:types (Bytes Unit) ptoks
                    (lambda ([ps : (Ref (Slice Bytes pn))] [pn : u64])
                      (loop ([i : u64 0]) #:invariant (<= i pn)
                        (when (< i pn)
                          (with-view ([b ps -> (slice-at i)])
                            (vec-push! pt (bytes-clone b)))
                          (recur (+! i 1)))))))
                (set-field! q has-phrases #t)
                (fts-add-qnode! q (FtsQNode FTS_Q_PHRASE #f cf (bytes-empty) start plen -1 -1)))])))]
      [else -1])))

(define-fn (fts-parse-not! [toks : (Ref (Vec FtsQTok))] [pos : (Mut u64)]
                           [q : (Mut FtsQuery)] [col-names : (Ref (Vec Bytes))]
                           [stemmer : u8] [depth : u64]) -> i32
  (var [lhs : i32 (fts-parse-primary! toks pos q col-names stemmer depth)])
  (when (< lhs 0) (return -1))
  (while (= (qtok-kind toks (deref pos)) FTK_NOT)
    (mut-set! pos (+ (deref pos) 1))
    (let ([rhs (fts-parse-primary! toks pos q col-names stemmer depth)])
      (when (>= rhs 0)
        (set! lhs (fts-add-qnode! q (FtsQNode FTS_Q_NOT #f -1 (bytes-empty) 0 0 lhs rhs))))))
  lhs)

(define-fn (fts-starts-primary? [k : u8]) -> bool #:inline always
  (or (= k FTK_WORD) (= k FTK_PHRASE) (= k FTK_LPAREN)))

(define-fn (fts-parse-and! [toks : (Ref (Vec FtsQTok))] [pos : (Mut u64)]
                           [q : (Mut FtsQuery)] [col-names : (Ref (Vec Bytes))]
                           [stemmer : u8] [depth : u64]) -> i32
  (var [lhs : i32 (fts-parse-not! toks pos q col-names stemmer depth)])
  (when (< lhs 0) (return -1))
  (while (let ([k (qtok-kind toks (deref pos))])
           (or (= k FTK_AND) (fts-starts-primary? k)))
    (when (= (qtok-kind toks (deref pos)) FTK_AND)
      (mut-set! pos (+ (deref pos) 1)))
    (let ([rhs (fts-parse-not! toks pos q col-names stemmer depth)])
      (when (>= rhs 0)
        (set! lhs (fts-add-qnode! q (FtsQNode FTS_Q_AND #f -1 (bytes-empty) 0 0 lhs rhs))))))
  lhs)

(define-fn (fts-parse-or! [toks : (Ref (Vec FtsQTok))] [pos : (Mut u64)]
                          [q : (Mut FtsQuery)] [col-names : (Ref (Vec Bytes))]
                          [stemmer : u8] [depth : u64]) -> i32
  (var [lhs : i32 (fts-parse-and! toks pos q col-names stemmer depth)])
  (when (< lhs 0) (return -1))
  (while (= (qtok-kind toks (deref pos)) FTK_OR)
    (mut-set! pos (+ (deref pos) 1))
    (let ([rhs (fts-parse-and! toks pos q col-names stemmer depth)])
      (when (>= rhs 0)
        (set! lhs (fts-add-qnode! q (FtsQNode FTS_Q_OR #f -1 (bytes-empty) 0 0 lhs rhs))))))
  lhs)

(define-fn (fts-parse-query [s : (Ref (Slice u8 n))] [n : u64]
                            [col-names : (Ref (Vec Bytes))] [stemmer : u8]) -> FtsQuery
  (let ([toks (fts-lex-query s n stemmer)]
        [q    (FtsQuery (vec-new #:types (FtsQNode)) (vec-new #:types (Bytes)) -1 #f)])
    (var [pos : u64 0])
    (let ([root (fts-parse-or! toks pos q col-names stemmer 0)])
      (set-field! q root root))
    q))

;; ============================================================================
;; Storage-Agnostic BM25 & Boolean Posting Evaluator (Algebraic Call Effects)
;; ============================================================================

(define-struct FtsPosting #:layout c
  [rowid   : i64]
  [payload : i64])

(define-struct FtsPrefixPosting #:layout c
  [term-group : u32]
  [rowid      : i64]
  [payload    : i64])

(define-effect (FtsRangeCount [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> i64 #:call)
(define-effect (FtsScanPostings [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> (Vec FtsPosting) #:call)
(define-effect (FtsScanPrefixPostings [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> (Vec FtsPrefixPosting) #:call)
(define-effect (FtsSampleDocLen [rank : u64]) -> i64 #:call)
(define-effect (FtsScanAllDocLens) -> (Vec i64) #:call)

(define-struct FtsSearchOpts #:layout c
  [k1        : f64]
  [b         : f64]
  [stemmer   : u8]
  [limit     : u64]
  [n-weights : u8]
  [weights   : (Array f64 16)])

(define-fn (fts-search-opts-default [stemmer : u8] [limit : u64]) -> FtsSearchOpts
  (FtsSearchOpts 1.2 0.75 stemmer limit 0 (array-repeat 1.0 16)))

(define-struct FtsHit #:layout c
  [rowid : i64]
  [score : f64])

(define-struct FtsSearchResult #:layout c
  [hits           : (Vec FtsHit)]
  [phrases        : (Vec FtsPhraseCheck)]
  [blocks-scanned : u64]
  [blocks-skipped : u64])

(define-struct FtsBmwStats #:layout c
  [n-docs      : u64]
  [n-wand-blks : u64]
  [n-dirty     : u64])

(define-fn (fts-col-weight [opts : (Ref FtsSearchOpts)] [col-mask : u16]) -> f64
  (let ([nw (field opts n-weights)])
    (if (or (= nw 0) (= col-mask 0))
        1.0
        (let ([lim (min (zext u64 nw) 16)])
          (var [best : f64 0.0])
          (var [any  : bool #f])
          (with-view ([ws (field opts weights)])
            (loop ([c : u64 0]) #:invariant (<= c lim)
              (when (< c lim)
                (when (!= (bitand (zext u64 col-mask) (shl (trunc u64 1) c)) 0)
                  (let ([w (array-ref ws c)])
                    (when (or (not any) (f> w best))
                      (set! best w)
                      (set! any #t))))
                (recur (+! c 1)))))
          (if any best 1.0)))))

(define-fn (fts-map-add-score! [m : (Mut (HashMap i64 f64))] [rid : i64] [delta : f64]) -> Unit
  (let ([hit (hashmap-with-mut #:types (i64 f64 bool) m rid hash-i64 eq-i64
               (lambda ([cur : (Mut f64)])
                 (mut-set! cur (f+ (deref cur) delta))
                 #t)
               #f)])
    (unless hit
      (let ([_p (hashmap-insert! m rid delta hash-i64 eq-i64)])
        (void)))))

(define-fn (fts-eval-exact-term [term : (Ref Bytes)] [col-filter : i32]
                                [n-docs : u64] [avgdl : f64]
                                [opts : (Ref FtsSearchOpts)]) -> (HashMap i64 f64)
  #:effects (FtsRangeCount FtsScanPostings)
  (let ([out (hashmap-new #:types (i64 f64))])
    (when (= col-filter -2) (return out))
    (let* ([lo (fts-encode-term-lo term)]
           [hi (fts-encode-term-hi term)]
           [df-raw (perform FtsRangeCount lo hi)])
      (when (<= df-raw 0) (return out))
      (let ([idf (fts-bm25-idf n-docs (zext u64 df-raw))]
            [k1  (field opts k1)]
            [b   (field opts b)]
            [ps  (perform FtsScanPostings lo hi)])
        (vec-with-slice #:types (FtsPosting Unit) ps
          (lambda ([s : (Ref (Slice FtsPosting pn))] [pn : u64])
            (loop ([i : u64 0]) #:invariant (<= i pn)
              (when (< i pn)
                (with-view ([p s -> (slice-at i)])
                  (let* ([rid (field p rowid)]
                         [pay (field p payload)]
                         [tf  (fts-unpack-tf pay)]
                         [cm  (fts-unpack-col-mask pay)]
                         [dl  (fts-unpack-doc-len pay)]
                         [col-ok (if (< col-filter 0)
                                     #t
                                     (and (< col-filter 16)
                                          (!= (bitand (zext u64 cm)
                                                      (shl (trunc u64 1) (zext u64 col-filter)))
                                              0)))])
                    (when col-ok
                      (let* ([w   (fts-col-weight opts cm)]
                             [sc  (fts-bm25-term-score idf (f* (u64->f64 (zext u64 tf)) w)
                                                       (u64->f64 (zext u64 dl)) avgdl k1 b)])
                        (fts-map-add-score! out rid sc)))))
                (recur (+! i 1))))))))
    out))

(define-fn (fts-prefix-group-end [s : (Ref (Slice FtsPrefixPosting pn))] [pn : u64]
                                 [start : u64] [grp : u32]) -> u64
  #:requires (<= start pn)
  #:ensures (and (>= result start) (<= result pn))
  (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i pn))
    (if (and (< i pn) (= (with-view ([p s -> (slice-at i)]) (field p term-group)) grp))
        (recur (+! i 1))
        i)))

(define-fn (fts-eval-prefix-term [pfx : (Ref Bytes)] [col-filter : i32]
                                 [n-docs : u64] [avgdl : f64]
                                 [opts : (Ref FtsSearchOpts)]) -> (HashMap i64 f64)
  #:effects (FtsScanPrefixPostings)
  (let ([out (hashmap-new #:types (i64 f64))])
    (when (= col-filter -2) (return out))
    (let* ([lo (fts-encode-prefix-lo pfx)]
           [hi (fts-encode-prefix-hi pfx)]
           [k1 (field opts k1)]
           [b  (field opts b)]
           [ps (perform FtsScanPrefixPostings lo hi)])
      (vec-with-slice #:types (FtsPrefixPosting Unit) ps
        (lambda ([s : (Ref (Slice FtsPrefixPosting pn))] [pn : u64])
          (loop ([start : u64 0]) #:invariant (<= start pn)
            (when (< start pn)
              (let* ([grp (with-view ([p s -> (slice-at start)]) (field p term-group))]
                     [end (fts-prefix-group-end s pn (+! start 1) grp)]
                     [df  (- end start)]
                     [idf (fts-bm25-idf n-docs df)])
                (loop ([j : u64 start]) #:invariant (<= j end)
                  (when (< j end)
                    (with-view ([p s -> (slice-at j)])
                      (let* ([rid (field p rowid)]
                             [pay (field p payload)]
                             [tf  (fts-unpack-tf pay)]
                             [cm  (fts-unpack-col-mask pay)]
                             [dl  (fts-unpack-doc-len pay)]
                             [col-ok (if (< col-filter 0)
                                         #t
                                         (and (< col-filter 16)
                                              (!= (bitand (zext u64 cm)
                                                          (shl (trunc u64 1) (zext u64 col-filter)))
                                                  0)))])
                        (when col-ok
                          (let* ([w  (fts-col-weight opts cm)]
                                 [sc (fts-bm25-term-score idf (f* (u64->f64 (zext u64 tf)) w)
                                                          (u64->f64 (zext u64 dl)) avgdl k1 b)])
                            (fts-map-add-score! out rid sc)))))
                    (recur (+! j 1))))
                (recur end)))))))
    out))

(define-fn (fts-intersect-maps [a : (Ref (HashMap i64 f64))]
                               [b : (Ref (HashMap i64 f64))]) -> (HashMap i64 f64)
  (let ([out (hashmap-new #:types (i64 f64))])
    (if (<= (hashmap-len a) (hashmap-len b))
        (hashmap-for-each a
          (lambda ([k : (Ref i64)] [sa : (Ref f64)])
            (let ([rid (deref k)]
                  [va  (deref sa)])
              (hashmap-with-ref #:types (i64 f64 Unit) b rid hash-i64 eq-i64
                (lambda ([sb : (Ref f64)])
                  (let ([_p (hashmap-insert! out rid (f+ va (deref sb)) hash-i64 eq-i64)])
                    (void)))
                (void)))))
        (hashmap-for-each b
          (lambda ([k : (Ref i64)] [sb : (Ref f64)])
            (let ([rid (deref k)]
                  [vb  (deref sb)])
              (hashmap-with-ref #:types (i64 f64 Unit) a rid hash-i64 eq-i64
                (lambda ([sa : (Ref f64)])
                  (let ([_p (hashmap-insert! out rid (f+ (deref sa) vb) hash-i64 eq-i64)])
                    (void)))
                (void))))))
    out))

(define-fn (fts-eval-node [q : (Ref FtsQuery)] [idx : i32]
                          [n-docs : u64] [avgdl : f64]
                          [opts : (Ref FtsSearchOpts)]
                          [phrases-out : (Mut (Vec FtsPhraseCheck))]
                          [depth : u64]) -> (HashMap i64 f64)
  #:effects (FtsRangeCount FtsScanPostings FtsScanPrefixPostings)
  (when (or (< idx 0) (> depth FTS_MAX_Q_DEPTH))
    (return (hashmap-new #:types (i64 f64))))
  (var [kind : u8 FTS_Q_EMPTY])
  (var [pfx  : bool #f])
  (var [cf   : i32 -1])
  (var [term : Bytes (bytes-empty)])
  (var [ps   : u64 0])
  (var [pl   : u64 0])
  (var [lidx : i32 -1])
  (var [ridx : i32 -1])
  (with-view ([ns (field q nodes)])
    (vec-with-ref #:types (FtsQNode Unit) ns (zext u64 idx)
      (lambda ([nd : (Ref FtsQNode)])
        (set! kind (field nd kind))
        (set! pfx  (field nd prefix))
        (set! cf   (field nd col-filter))
        (set! term (with-view ([t (field nd term)]) (bytes-clone t)))
        (set! ps   (field nd phrase-start))
        (set! pl   (field nd phrase-len))
        (set! lidx (field nd left))
        (set! ridx (field nd right)))
      (void)))
  (cond
    [(= kind FTS_Q_TERM)
     (if pfx
         (fts-eval-prefix-term term cf n-docs avgdl opts)
         (fts-eval-exact-term  term cf n-docs avgdl opts))]
    [(= kind FTS_Q_PHRASE)
     (let ([psv ps] [plv pl])
       (if (or (= plv 0) (= cf -2))
           (hashmap-new #:types (i64 f64))
           (begin
             (vec-push! phrases-out (FtsPhraseCheck cf psv plv))
             (var [acc : (HashMap i64 f64) (hashmap-new #:types (i64 f64))])
             (var [first : bool #t])
             (var [empty : bool #f])
             (loop ([i : u64 0]) #:invariant (<= i plv)
               (when (and (< i plv) (not empty))
                 (let ([pt (with-view ([pts (field q phrase-terms)])
                             (vec-with-ref #:types (Bytes Bytes) pts (+ psv i)
                               (lambda ([b : (Ref Bytes)]) (bytes-clone b))
                               (bytes-empty)))])
                   (let ([cur (fts-eval-exact-term pt cf n-docs avgdl opts)])
                     (if first
                         (begin (set! acc cur) (set! first #f))
                         (set! acc (fts-intersect-maps acc cur)))
                     (when (= (hashmap-len acc) 0) (set! empty #t))))
                 (recur (+! i 1))))
             acc)))]
    [(= kind FTS_Q_AND)
     (let ([lm (fts-eval-node q lidx n-docs avgdl opts phrases-out (+ depth 1))])
       (if (= (hashmap-len lm) 0)
           lm
           (let ([rm (fts-eval-node q ridx n-docs avgdl opts phrases-out (+ depth 1))])
             (if (= (hashmap-len rm) 0)
                 rm
                 (fts-intersect-maps lm rm)))))]
    [(= kind FTS_Q_OR)
     (let ([lm (fts-eval-node q lidx n-docs avgdl opts phrases-out (+ depth 1))]
           [rm (fts-eval-node q ridx n-docs avgdl opts phrases-out (+ depth 1))])
       (hashmap-for-each rm
         (lambda ([k : (Ref i64)] [sr : (Ref f64)])
           (fts-map-add-score! lm (deref k) (deref sr))))
       lm)]
    [(= kind FTS_Q_NOT)
     (let ([lm (fts-eval-node q lidx n-docs avgdl opts phrases-out (+ depth 1))])
       (if (= (hashmap-len lm) 0)
           lm
           (let ([rm (fts-eval-node q ridx n-docs avgdl opts phrases-out (+ depth 1))])
             (hashmap-for-each rm
               (lambda ([k : (Ref i64)] [_sr : (Ref f64)])
                 (let ([_removed (hashmap-remove! lm (deref k) hash-i64 eq-i64)])
                   (void))))
             lm)))]
    [else (hashmap-new #:types (i64 f64))]))

;; Descending score comparator (tie-break ascending by rowid for determinism).
(define-fn (fts-hit-better? [a : (Ref FtsHit)] [b : (Ref FtsHit)]) -> bool #:inline always
  (let ([sa (field a score)] [sb (field b score)])
    (or (f> sa sb)
        (and (f= sa sb) (< (field a rowid) (field b rowid))))))

;; In-place heapsort (O(N log N) worst-case, 0 recursion, 0 unsafe) for `Vec FtsHit`.
;; Builds a min-heap (under `fts-hit-better?`) so popping leaves hits sorted best-first!
(define-fn (fts-sift-down! [v : (Mut (Vec FtsHit))] [start : u64] [end : u64]) -> Unit
  (var [root : u64 start])
  (while (< (+ (* root 2) 1) end)
    (let ([left (+ (* root 2) 1)]
          [right (+ (* root 2) 2)])
      (var [worst : u64 root])
      (let ([left-worse
             (let ([w worst])
               (vec-with-slice #:types (FtsHit bool) v
                 (lambda ([s : (Ref (Slice FtsHit n))] [n : u64])
                   (if (and (< left n) (< w n))
                       (with-view ([a s -> (slice-at w)]
                                   [b s -> (slice-at left)])
                         (fts-hit-better? a b))
                       #f))))])
        (when left-worse (set! worst left)))
      (when (< right end)
        (let ([right-worse
               (let ([w worst])
                 (vec-with-slice #:types (FtsHit bool) v
                   (lambda ([s : (Ref (Slice FtsHit n))] [n : u64])
                     (if (and (< right n) (< w n))
                         (with-view ([a s -> (slice-at w)]
                                     [b s -> (slice-at right)])
                           (fts-hit-better? a b))
                         #f))))])
          (when right-worse (set! worst right))))
      (if (= worst root)
          (break)
          (begin
            (let ([_sw (vec-swap! v root worst)]) (void))
            (set! root worst))))))

(define-fn (fts-sort-hits! [v : (Mut (Vec FtsHit))]) -> Unit
  (let ([n (vec-len v)])
    (when (<= n 1) (return))
    ;; Heapify
    (var [i : u64 (shr n 1)])
    (while (> i 0)
      (set! i (- i 1))
      (fts-sift-down! v i n))
    ;; Extract worst to end -> ascending worst-to-best? Wait: putting worst at end leaves best at 0!
    (var [end : u64 n])
    (while (> end 1)
      (set! end (- end 1))
      (let ([_sw (vec-swap! v 0 end)]) (void))
      (fts-sift-down! v 0 end))))

(define-fn (fts-compute-avgdl [n-docs : u64]) -> f64
  #:effects (FtsSampleDocLen FtsScanAllDocLens)
  (when (= n-docs 0) (return 1.0))
  (if (<= n-docs 256)
      (let ([dls (perform FtsScanAllDocLens)])
        (var [sum : u64 0])
        (var [cnt : u64 0])
        (vec-with-slice #:types (i64 Unit) dls
          (lambda ([s : (Ref (Slice i64 m))] [m : u64])
            (loop ([i : u64 0]) #:invariant (<= i m)
              (when (< i m)
                (let ([v (slice-ref s i)])
                  (when (> v 0) (set! sum (+ sum (zext u64 v))))
                  (set! cnt (+ cnt 1)))
                (recur (+! i 1))))))
        (if (or (= cnt 0) (= sum 0)) 1.0 (f/ (u64->f64 sum) (u64->f64 cnt))))
      ;; Deterministic 8-point stratified sample across [0..n-docs) (keeps cold S3/R2 GETs low)
      (begin
        (var [sum : u64 0])
        (var [cnt : u64 0])
        (loop ([i : u64 0]) #:invariant (<= i 8)
          (when (< i 8)
            (let* ([rank (/ (* i n-docs) 8)]
                   [v    (perform FtsSampleDocLen rank)])
              (when (>= v 0)
                (set! sum (+ sum (zext u64 v)))
                (set! cnt (+ cnt 1))))
            (recur (+! i 1))))
        (if (or (= cnt 0) (= sum 0)) 1.0 (f/ (u64->f64 sum) (u64->f64 cnt))))))

;; ============================================================================
;; Phase 1b: Block-Max WAND (`0x03`) Top-K Posting Block Skipping & Builder
;; ============================================================================

(define-struct FtsBmwBlock #:layout c
  [lo-rid : i64]
  [hi-rid : i64]
  [ub     : f64])

(define-struct FtsWandTerm #:layout c
  [term       : Bytes]
  [col-filter : i32])

;; Collect flat exact term(s) from a single-term or flat `OR` AST (returns `#t` if WAND-eligible).
(define-fn (fts-collect-wand-or-terms [q : (Ref FtsQuery)] [idx : i32]
                                      [out : (Mut (Vec FtsWandTerm))]
                                      [depth : u64]) -> bool
  (when (or (< idx 0) (> depth FTS_MAX_Q_DEPTH) (>= (vec-len out) 16))
    (return #f))
  (var [kind : u8 FTS_Q_EMPTY])
  (var [pfx  : bool #f])
  (var [cf   : i32 -1])
  (var [term : Bytes (bytes-empty)])
  (var [lidx : i32 -1])
  (var [ridx : i32 -1])
  (with-view ([ns (field q nodes)])
    (vec-with-ref #:types (FtsQNode Unit) ns (zext u64 idx)
      (lambda ([nd : (Ref FtsQNode)])
        (set! kind (field nd kind))
        (set! pfx  (field nd prefix))
        (set! cf   (field nd col-filter))
        (set! term (with-view ([t (field nd term)]) (bytes-clone t)))
        (set! lidx (field nd left))
        (set! ridx (field nd right)))
      (void)))
  (cond
    [(and (= kind FTS_Q_TERM) (not pfx) (!= cf -2))
     (vec-push! out (FtsWandTerm term cf))
     #t]
    [(= kind FTS_Q_OR)
     (and (fts-collect-wand-or-terms q lidx out (+ depth 1))
          (fts-collect-wand-or-terms q ridx out (+ depth 1)))]
    [else #f]))

;; True iff sorted `dirty[0..n)` contains any rowid in `[lo-rid, hi-rid]`.
(define-fn (fts-dirty-in-range? [dirty : (Ref (Vec FtsPosting))]
                                [lo-rid : i64] [hi-rid : i64]) -> bool
  (if (= (vec-len dirty) 0)
      #f
      (vec-with-slice #:types (FtsPosting bool) dirty
        (lambda ([s : (Ref (Slice FtsPosting n))] [n : u64])
          ;; Binary search for first dirty entry with `rowid >= lo-rid`
          (let ([pos (loop ([lo : u64 0] [hi : u64 n]) #:invariant (and (<= lo hi) (<= hi n))
                       (if (< lo hi)
                           (let* ([mid (+ lo (shr (- hi lo) 1))]
                                  [mr  (with-view ([p s -> (slice-at mid)]) (field p rowid))])
                             (if (< mr lo-rid)
                                 (recur (+ mid 1) hi)
                                 (recur lo mid)))
                           lo))])
            (if (< pos n)
                (with-view ([p s -> (slice-at pos)]) (<= (field p rowid) hi-rid))
                #f))))))

;; Sort `FtsBmwBlock` descending by `ub` (highest upper-bound blocks first!).
(define-fn (fts-sort-bmw-blocks-desc! [v : (Mut (Vec FtsBmwBlock))]) -> Unit
  (let ([n (vec-len v)])
    (when (<= n 1) (return))
    (loop ([i : u64 1]) #:invariant (<= i n)
      (when (< i n)
        (loop ([j : u64 i]) #:invariant (<= j i)
          (when (> j 0)
            (let ([swap? (vec-with-slice #:types (FtsBmwBlock bool) v
                           (lambda ([s : (Ref (Slice FtsBmwBlock vn))] [vn : u64])
                             (if (and (< j vn) (< (- j 1) vn))
                                 (with-view ([a s -> (slice-at (- j 1))]
                                             [b s -> (slice-at j)])
                                   (f< (field a ub) (field b ub)))
                                 #f)))])
              (when swap?
                (let ([_sw (vec-swap! v (- j 1) j)]) (void))
                (recur (- j 1))))))
        (recur (+ i 1))))))

;; Maintain bounded top-K min-heap of `FtsHit` (root `heap[0]` is WORST hit: smallest score, largest rowid).
(define-fn (fts-topk-sift-up! [heap : (Mut (Vec FtsHit))] [start : u64]) -> Unit
  (let ([n (vec-len heap)])
    (when (< start n)
      (loop ([idx : u64 start]) #:invariant (< idx n)
        (when (> idx 0)
          (let ([par (shr (- idx 1) 1)])
            (let ([worse? (vec-with-slice #:types (FtsHit bool) heap
                            (lambda ([s : (Ref (Slice FtsHit hn))] [hn : u64])
                              (if (and (< idx hn) (< par hn))
                                  (with-view ([ci s -> (slice-at idx)]
                                              [cp s -> (slice-at par)])
                                    (fts-hit-better? cp ci))
                                  #f)))])
              (when worse?
                (let ([_sw (vec-swap! heap idx par)]) (void))
                (recur par)))))))))

(define-fn (fts-topk-push! [heap : (Mut (Vec FtsHit))] [k : u64]
                           [rid : i64] [sc : f64]) -> Unit
  (when (> k 0)
    (let ([len (vec-len heap)])
      (cond
        [(< len k)
         (vec-push! heap (FtsHit rid sc))
         (fts-topk-sift-up! heap len)]
        [(> len 0)
         (let ([cand (FtsHit rid sc)])
           (let ([better? (vec-with-ref #:types (FtsHit bool) heap 0
                            (lambda ([top : (Ref FtsHit)]) (fts-hit-better? cand top))
                            #f)])
             (when better?
               (let ([_ov (vec-set! heap 0 (FtsHit rid sc))]) (void))
               (fts-sift-down! heap 0 len))))]
        [else (void)]))))

(define-fn (fts-topk-threshold [heap : (Ref (Vec FtsHit))] [k : u64]) -> f64
  (if (or (= k 0) (< (vec-len heap) k))
      -1.0
      (vec-with-ref #:types (FtsHit f64) heap 0
        (lambda ([top : (Ref FtsHit)]) (field top score))
        -1.0)))

;; Helper: score a posting slice for one term into a top-K heap (for single-term WAND).
(define-fn (fts-wand-score-postings-topk! [term : (Ref Bytes)] [cf : i32]
                                          [idf : f64] [avgdl : f64] [k1 : f64] [b : f64]
                                          [opts : (Ref FtsSearchOpts)] [k : u64]
                                          [lo-r : i64] [hi-r : i64]
                                          [out-hits : (Mut (Vec FtsHit))]) -> Unit
  #:effects (FtsScanPostings)
  (let* ([klo (fts-encode-posting-key term lo-r)]
         [khi (fts-encode-posting-key term hi-r)]
         [ps  (perform FtsScanPostings klo khi)])
    (vec-with-slice #:types (FtsPosting Unit) ps
      (lambda ([pps : (Ref (Slice FtsPosting pn))] [pn : u64])
        (loop ([j : u64 0]) #:invariant (<= j pn)
          (when (< j pn)
            (with-view ([p pps -> (slice-at j)])
              (let* ([rid (field p rowid)]
                     [pay (field p payload)]
                     [tf  (fts-unpack-tf pay)]
                     [cm  (fts-unpack-col-mask pay)]
                     [dl  (fts-unpack-doc-len pay)]
                     [col-ok (or (< cf 0)
                                 (and (< cf 16)
                                      (!= (bitand (zext u64 cm) (shl (trunc u64 1) (zext u64 cf))) 0)))])
                (when col-ok
                  (let* ([w  (fts-col-weight opts cm)]
                         [sc (fts-bm25-term-score idf (f* (u64->f64 (zext u64 tf)) w)
                                                  (u64->f64 (zext u64 dl)) avgdl k1 b)])
                    (fts-topk-push! out-hits k rid sc)))))
            (recur (+! j 1))))))))

;; Helper: score a posting slice for one term into a window score accumulator map (multi-term OR WAND).
(define-fn (fts-wand-score-postings-map! [term : (Ref Bytes)] [cf : i32]
                                         [idf : f64] [avgdl : f64] [k1 : f64] [b : f64]
                                         [opts : (Ref FtsSearchOpts)]
                                         [lo-r : i64] [hi-r : i64]
                                         [acc : (Mut (HashMap i64 f64))]) -> Unit
  #:effects (FtsScanPostings)
  (let* ([klo (fts-encode-posting-key term lo-r)]
         [khi (fts-encode-posting-key term hi-r)]
         [ps  (perform FtsScanPostings klo khi)])
    (vec-with-slice #:types (FtsPosting Unit) ps
      (lambda ([pps : (Ref (Slice FtsPosting pn))] [pn : u64])
        (loop ([j : u64 0]) #:invariant (<= j pn)
          (when (< j pn)
            (with-view ([p pps -> (slice-at j)])
              (let* ([rid (field p rowid)]
                     [pay (field p payload)]
                     [tf  (fts-unpack-tf pay)]
                     [cm  (fts-unpack-col-mask pay)]
                     [dl  (fts-unpack-doc-len pay)]
                     [col-ok (or (< cf 0)
                                 (and (< cf 16)
                                      (!= (bitand (zext u64 cm) (shl (trunc u64 1) (zext u64 cf))) 0)))])
                (when col-ok
                  (let* ([w  (fts-col-weight opts cm)]
                         [sc (fts-bm25-term-score idf (f* (u64->f64 (zext u64 tf)) w)
                                                  (u64->f64 (zext u64 dl)) avgdl k1 b)])
                    (fts-map-add-score! acc rid sc)))))
            (recur (+! j 1))))))))

;; Single-term exact Block-Max WAND top-K evaluator.
;; Returns `#t` if WAND ran (populating `hits`, `scanned`, `skipped`), `#f` if < 2 blocks exist.
(define-fn (fts-try-wand-single [term : (Ref Bytes)] [cf : i32]
                                [n-docs : u64] [avgdl : f64]
                                [opts : (Ref FtsSearchOpts)] [k : u64]
                                [out-hits : (Mut (Vec FtsHit))]
                                [out-scanned : (Mut u64)]
                                [out-skipped : (Mut u64)]) -> bool
  #:effects (FtsRangeCount FtsScanPostings)
  (let ([k1 (field opts k1)] [b (field opts b)])
    (when (or (f< k1 0.0) (f< b 0.0) (f> b 1.0)) (return #f)))
  (let* ([blo (fts-encode-bmw-lo term)]
         [bhi (fts-encode-bmw-hi term)]
         [raw (perform FtsScanPostings blo bhi)]
         [nb  (vec-len raw)])
    (when (< nb 2) (return #f))
    (let* ([tlo    (fts-encode-term-lo term)]
           [thi    (fts-encode-term-hi term)]
           [df-raw (perform FtsRangeCount tlo thi)])
      (when (<= df-raw 0) (return #t))
      (let* ([idf    (fts-bm25-idf n-docs (zext u64 df-raw))]
             [k1     (field opts k1)]
             [b      (field opts b)]
             [max-ub (f+ (f* idf (f+ k1 1.0)) 1.0)]
             [dirty  (perform FtsScanPostings (fts-encode-dirty-lo) (fts-encode-dirty-hi))]
             [blks   (vec-with-cap #:types (FtsBmwBlock) nb)])
        (var [prev-hi : i64 -9223372036854775808])
        (var [has-prev : bool #f])
        (vec-with-slice #:types (FtsPosting Unit) raw
          (lambda ([s : (Ref (Slice FtsPosting rn))] [rn : u64])
            (loop ([i : u64 0]) #:invariant (<= i rn)
              (when (< i rn)
                (with-view ([p s -> (slice-at i)])
                  (let* ([hi-r   (field p rowid)]
                         [pay    (field p payload)]
                         [mtf    (fts-unpack-tf pay)]
                         [mcm    (fts-unpack-col-mask pay)]
                         [mdl    (fts-unpack-doc-len pay)]
                         [lo-r   (if has-prev (if (< prev-hi 9223372036854775807) (+ prev-hi 1) prev-hi) -9223372036854775808)]
                         [col-ok (or (< cf 0)
                                     (and (< cf 16)
                                          (!= (bitand (zext u64 mcm) (shl (trunc u64 1) (zext u64 cf))) 0)))]
                         [w      (fts-col-weight opts mcm)]
                         [base-ub (if col-ok
                                      (fts-bm25-term-score idf (f* (u64->f64 (zext u64 mtf)) w)
                                                           (u64->f64 (zext u64 (if (> mdl 0) mdl 1)))
                                                           avgdl k1 b)
                                      0.0)]
                         [ub     (if (fts-dirty-in-range? dirty lo-r hi-r) max-ub base-ub)])
                    (vec-push! blks (FtsBmwBlock lo-r hi-r ub))
                    (set! prev-hi hi-r)
                    (set! has-prev #t)))
                (recur (+! i 1))))))
        ;; 1. Scan trailing unblocked tail `(prev-hi, INT64_MAX]` first to seed threshold
        (when (and has-prev (< prev-hi 9223372036854775807))
          (fts-wand-score-postings-topk! term cf idf avgdl k1 b opts k
                                         (+ prev-hi 1) 9223372036854775807 out-hits))
        ;; 2. Sort blocks by `ub DESC` (dirty blocks have `max-ub` so they run first!)
        (fts-sort-bmw-blocks-desc! blks)
        (var [scanned : u64 0])
        (var [skipped : u64 0])
        (vec-with-slice #:types (FtsBmwBlock Unit) blks
          (lambda ([bs : (Ref (Slice FtsBmwBlock bn))] [bn : u64])
            (loop ([i : u64 0]) #:invariant (<= i bn)
              (when (< i bn)
                (let ([lo-r (with-view ([bk bs -> (slice-at i)]) (field bk lo-rid))]
                      [hi-r (with-view ([bk bs -> (slice-at i)]) (field bk hi-rid))]
                      [ub   (with-view ([bk bs -> (slice-at i)]) (field bk ub))])
                  (let ([thresh (fts-topk-threshold out-hits k)])
                    (if (or (f<= ub 0.0)
                            (and (f>= thresh 0.0) (f< ub thresh)))
                        ;; Exact skip: sorted descending by ub, so ALL remaining blocks skip!
                        (set! skipped (+ skipped (- bn i)))
                        (begin
                          (set! scanned (+ scanned 1))
                          (fts-wand-score-postings-topk! term cf idf avgdl k1 b opts k
                                                         lo-r hi-r out-hits)
                          (recur (+! i 1))))))))))
        (fts-sort-hits! out-hits)
        (mut-set! out-scanned scanned)
        (mut-set! out-skipped skipped)
        #t))))

(define-struct FtsWandTermState #:layout c
  [term    : Bytes]
  [cf      : i32]
  [idf     : f64]
  [max-ub  : f64]
  [last-hi : i64]
  [blks    : (Vec FtsBmwBlock)])

;; Multi-term `OR` exact Block-Max WAND top-K evaluator (`m >= 2` flat OR terms).
;; Partitions `(-inf, max_last_hi]` into disjoint windows with exact sum upper bounds,
;; sorts windows by `sum_ub DESC`, and terminates early once `sum_ub < heap_threshold`.
(define-fn (fts-try-wand-or [wterms : (Ref (Vec FtsWandTerm))]
                            [n-docs : u64] [avgdl : f64]
                            [opts : (Ref FtsSearchOpts)] [k : u64]
                            [out-hits : (Mut (Vec FtsHit))]
                            [out-scanned : (Mut u64)]
                            [out-skipped : (Mut u64)]) -> bool
  #:effects (FtsRangeCount FtsScanPostings)
  (let ([k1 (field opts k1)] [b (field opts b)])
    (when (or (f< k1 0.0) (f< b 0.0) (f> b 1.0)) (return #f))
    (let* ([dirty  (perform FtsScanPostings (fts-encode-dirty-lo) (fts-encode-dirty-hi))]
           [states (vec-new #:types (FtsWandTermState))]
           [nw     (vec-len wterms)])
      (var [global-hi : i64 -9223372036854775808])
      (var [has-any   : bool #f])
      ;; 1. Load `0x03` block summaries for each active term
      (var [ok : bool #t])
      (loop ([ti : u64 0]) #:invariant (<= ti nw)
        (when (and (< ti nw) ok)
          (let ([tb (vec-with-ref #:types (FtsWandTerm Bytes) wterms ti
                      (lambda ([wt : (Ref FtsWandTerm)]) (with-view ([t wt -> term]) (bytes-clone t)))
                      (bytes-empty))]
                [cf (vec-with-ref #:types (FtsWandTerm i32) wterms ti
                      (lambda ([wt : (Ref FtsWandTerm)]) (field wt col-filter))
                      -1)])
            (let* ([tlo    (fts-encode-term-lo tb)]
                   [thi    (fts-encode-term-hi tb)]
                   [df-raw (perform FtsRangeCount tlo thi)])
              (when (> df-raw 0)
                (let* ([blo (fts-encode-bmw-lo tb)]
                       [bhi (fts-encode-bmw-hi tb)]
                       [raw (perform FtsScanPostings blo bhi)]
                       [nb  (vec-len raw)])
                  (if (< nb 2)
                      (set! ok #f)
                      (let* ([idf    (fts-bm25-idf n-docs (zext u64 df-raw))]
                             [max-ub (f+ (f* idf (f+ k1 1.0)) 1.0)]
                             [blks   (vec-with-cap #:types (FtsBmwBlock) (+ nb 1))])
                        (var [prev-hi  : i64 -9223372036854775808])
                        (var [has-prev : bool #f])
                        (vec-with-slice #:types (FtsPosting Unit) raw
                          (lambda ([s : (Ref (Slice FtsPosting rn))] [rn : u64])
                            (loop ([i : u64 0]) #:invariant (<= i rn)
                              (when (< i rn)
                                (with-view ([p s -> (slice-at i)])
                                  (let* ([hi-r   (field p rowid)]
                                         [pay    (field p payload)]
                                         [mtf    (fts-unpack-tf pay)]
                                         [mcm    (fts-unpack-col-mask pay)]
                                         [mdl    (fts-unpack-doc-len pay)]
                                         [lo-r   (if has-prev (if (< prev-hi 9223372036854775807) (+ prev-hi 1) prev-hi) -9223372036854775808)]
                                         [col-ok (or (< cf 0)
                                                     (and (< cf 16)
                                                          (!= (bitand (zext u64 mcm) (shl (trunc u64 1) (zext u64 cf))) 0)))]
                                         [w      (fts-col-weight opts mcm)]
                                         [base-ub (if col-ok
                                                      (fts-bm25-term-score idf (f* (u64->f64 (zext u64 mtf)) w)
                                                                           (u64->f64 (zext u64 (if (> mdl 0) mdl 1)))
                                                                           avgdl k1 b)
                                                      0.0)]
                                         [ub     (if (fts-dirty-in-range? dirty lo-r hi-r) max-ub base-ub)])
                                    (vec-push! blks (FtsBmwBlock lo-r hi-r ub))
                                    (set! prev-hi hi-r)
                                    (set! has-prev #t)))
                                (recur (+! i 1))))))
                        (when (or (not has-any) (> prev-hi global-hi))
                          (set! global-hi prev-hi)
                          (set! has-any #t))
                        (vec-push! states (FtsWandTermState tb cf idf max-ub prev-hi blks))))))))
          (recur (+! ti 1))))
      (unless ok (return #f))
      (let ([ns (vec-len states)])
        (when (= ns 0) (return #t))
        ;; 2. Append a bridging tail block `(last-hi, global-hi]` for any term ending earlier than `global-hi`
        (loop ([ti : u64 0]) #:invariant (<= ti ns)
          (when (< ti ns)
            (vec-with-mut #:types (FtsWandTermState Unit) states ti
              (lambda ([st : (Mut FtsWandTermState)])
                (let ([lh (field st last-hi)]
                      [mu (field st max-ub)])
                  (when (< lh global-hi)
                    (with-view #:mut ([bs (field st blks)])
                      (vec-push! bs (FtsBmwBlock (+ lh 1) global-hi mu))))))
              (void))
            (recur (+! ti 1))))
        ;; 3. Score trailing unblocked tail `(global-hi, INT64_MAX]` across all terms to seed threshold
        (when (and has-any (< global-hi 9223372036854775807))
          (let ([tail-acc (hashmap-new #:types (i64 f64))]
                [tlo-r (+ global-hi 1)])
            (loop ([ti : u64 0]) #:invariant (<= ti ns)
              (when (< ti ns)
                (vec-with-ref #:types (FtsWandTermState Unit) states ti
                  (lambda ([st : (Ref FtsWandTermState)])
                    (with-view ([tb st -> term])
                      (fts-wand-score-postings-map! tb (field st cf) (field st idf)
                                                    avgdl k1 b opts tlo-r 9223372036854775807 tail-acc)))
                  (void))
                (recur (+! ti 1))))
            (hashmap-for-each tail-acc
              (lambda ([rk : (Ref i64)] [sc : (Ref f64)])
                (fts-topk-push! out-hits k (deref rk) (deref sc))))))
        ;; 4. Sweep per-term block lists in ascending `hi-rid` order to build disjoint windows
        (let ([cur-idx (vec-with-cap #:types (u64) ns)]
              [windows (vec-new #:types (FtsBmwBlock))])
          (loop ([ti : u64 0]) #:invariant (<= ti ns)
            (when (< ti ns)
              (vec-push! cur-idx 0)
              (recur (+! ti 1))))
          (var [cur-rid : i64 -9223372036854775808])
          (var [done    : bool #f])
          (while (not done)
            ;; Find minimum `hi-rid` across all active terms
            (var [win-hi  : i64 9223372036854775807])
            (var [any-act : bool #f])
            (var [win-ub  : f64 0.0])
            (loop ([ti : u64 0]) #:invariant (<= ti ns)
              (when (< ti ns)
                (let ([ci (vec-with-ref #:types (u64 u64) cur-idx ti (lambda ([r : (Ref u64)]) (deref r)) 0)])
                  (vec-with-ref #:types (FtsWandTermState Unit) states ti
                    (lambda ([st : (Ref FtsWandTermState)])
                      (with-view ([bs st -> blks])
                        (when (< ci (vec-len bs))
                          (vec-with-ref #:types (FtsBmwBlock Unit) bs ci
                            (lambda ([bk : (Ref FtsBmwBlock)])
                              (let ([bh (field bk hi-rid)])
                                (when (or (not any-act) (< bh win-hi))
                                  (set! win-hi bh)
                                  (set! any-act #t)))
                              (set! win-ub (f+ win-ub (field bk ub))))
                            (void)))))
                    (void)))
                (recur (+! ti 1))))
            (if (not any-act)
                (set! done #t)
                (begin
                  (vec-push! windows (FtsBmwBlock cur-rid win-hi win-ub))
                  ;; Advance terms whose current block ends at `win-hi`
                  (loop ([ti : u64 0]) #:invariant (<= ti ns)
                    (when (< ti ns)
                      (let ([ci (vec-with-ref #:types (u64 u64) cur-idx ti (lambda ([r : (Ref u64)]) (deref r)) 0)])
                        (let ([adv (vec-with-ref #:types (FtsWandTermState bool) states ti
                                     (lambda ([st : (Ref FtsWandTermState)])
                                       (with-view ([bs st -> blks])
                                         (vec-with-ref #:types (FtsBmwBlock bool) bs ci
                                           (lambda ([bk : (Ref FtsBmwBlock)]) (= (field bk hi-rid) win-hi))
                                           #f)))
                                     #f)])
                          (when adv
                            (let ([_ov (vec-set! cur-idx ti (+ ci 1))]) (void)))))
                      (recur (+! ti 1))))
                  (if (= win-hi 9223372036854775807)
                      (set! done #t)
                      (set! cur-rid (+ win-hi 1))))))
          ;; 5. Sort disjoint windows by `win-ub DESC` and evaluate with exact early termination!
          (fts-sort-bmw-blocks-desc! windows)
          (var [scanned : u64 0])
          (var [skipped : u64 0])
          (vec-with-slice #:types (FtsBmwBlock Unit) windows
            (lambda ([ws : (Ref (Slice FtsBmwBlock wn))] [wn : u64])
              (loop ([i : u64 0]) #:invariant (<= i wn)
                (when (< i wn)
                  (let ([lo-r (with-view ([bk ws -> (slice-at i)]) (field bk lo-rid))]
                        [hi-r (with-view ([bk ws -> (slice-at i)]) (field bk hi-rid))]
                        [ub   (with-view ([bk ws -> (slice-at i)]) (field bk ub))])
                    (let ([thresh (fts-topk-threshold out-hits k)])
                      (if (or (f<= ub 0.0)
                              (and (f>= thresh 0.0) (f< ub thresh)))
                          (set! skipped (+ skipped (- wn i)))
                          (begin
                            (set! scanned (+ scanned 1))
                            (let ([acc (hashmap-new #:types (i64 f64))])
                              (loop ([ti : u64 0]) #:invariant (<= ti ns)
                                (when (< ti ns)
                                  (vec-with-ref #:types (FtsWandTermState Unit) states ti
                                    (lambda ([st : (Ref FtsWandTermState)])
                                      (with-view ([tb st -> term])
                                        (fts-wand-score-postings-map! tb (field st cf) (field st idf)
                                                                      avgdl k1 b opts lo-r hi-r acc)))
                                    (void))
                                  (recur (+! ti 1))))
                              (hashmap-for-each acc
                                (lambda ([rk : (Ref i64)] [sc : (Ref f64)])
                                  (fts-topk-push! out-hits k (deref rk) (deref sc)))))
                            (recur (+! i 1))))))))))
          (fts-sort-hits! out-hits)
          (mut-set! out-scanned scanned)
          (mut-set! out-skipped skipped)
          #t)))))

(define-fn (fts-eval-query [q : (Ref FtsQuery)] [opts : (Ref FtsSearchOpts)]) -> FtsSearchResult
  #:effects (FtsRangeCount FtsScanPostings FtsScanPrefixPostings FtsSampleDocLen FtsScanAllDocLens)
  (let ([hits    (vec-new #:types (FtsHit))]
        [phrases (vec-new #:types (FtsPhraseCheck))])
    (when (< (field q root) 0)
      (return (FtsSearchResult hits phrases 0 0)))
    (let* ([dlo   (fts-encode-doclen-lo)]
           [dhi   (fts-encode-doclen-hi)]
           [n-raw (perform FtsRangeCount dlo dhi)])
      (when (<= n-raw 0)
        (return (FtsSearchResult hits phrases 0 0)))
      (let* ([n-docs (zext u64 n-raw)]
             [avgdl  (fts-compute-avgdl n-docs)]
             [lim    (field opts limit)])
        ;; Fast path: Block-Max WAND (`0x03`) top-K skipping when `limit > 0` and no phrases!
        (when (and (> lim 0) (not (field q has-phrases)))
          (let ([wterms (vec-new #:types (FtsWandTerm))])
            (when (and (fts-collect-wand-or-terms q (field q root) wterms 0)
                       (> (vec-len wterms) 0))
              (var [scanned : u64 0])
              (var [skipped : u64 0])
              (let ([ran (if (= (vec-len wterms) 1)
                             (vec-with-ref #:types (FtsWandTerm bool) wterms 0
                               (lambda ([wt : (Ref FtsWandTerm)])
                                 (with-view ([tb wt -> term])
                                   (fts-try-wand-single tb (field wt col-filter) n-docs avgdl opts lim
                                                        hits scanned skipped)))
                               #f)
                             (fts-try-wand-or wterms n-docs avgdl opts lim hits scanned skipped))])
                (when ran
                  (return (FtsSearchResult hits phrases scanned skipped)))))))
        (let ([scores (fts-eval-node q (field q root) n-docs avgdl opts phrases 0)])
          (hashmap-for-each scores
            (lambda ([k : (Ref i64)] [sc : (Ref f64)])
              (vec-push! hits (FtsHit (deref k) (deref sc)))))
          (fts-sort-hits! hits)
          (when (and (> lim 0) (not (field q has-phrases)) (> (vec-len hits) lim))
            (vec-truncate! hits lim))
          (FtsSearchResult hits phrases 0 0))))))

;; Build `0x03` Block-Max WAND summary blocks (per 64 postings per term) + `0x04` watermark
;; inside an active MVCC transaction (`PRAGMA fts_optimize` / post-`CREATE INDEX`).
(define-fn (fts-optimize-wand-tx! [tx : (Mut TxState)] [index-id : u32]) -> u64
  #:effects (Conflict)
  ;; 1. Clear any existing `0x03`, `0x04`, `0x05` keys
  (let ([old-keys (vec-new #:types (Bytes))]
        [clo      (bytes-from-u8 FTS_TAG_BMW)]
        [chi      (fts-encode-tag-hi FTS_TAG_BMW_DIRTY)])
    (handle
      (tx-idx-scan-range-span tx index-id clo chi)
      [(TableNotFound) (void)]
      [(KEmitKeySpan kbuf koff klen _pay)
       (vec-push! old-keys (bytes-sub-copy kbuf koff klen))])
    (let ([nk (vec-len old-keys)])
      (loop ([i : u64 0]) #:invariant (<= i nk)
        (when (< i nk)
          (let ([dk (vec-with-ref #:types (Bytes Bytes) old-keys i
                      (lambda ([b : (Ref Bytes)]) (bytes-clone b)) (bytes-empty))])
            (tx-idx-delete tx index-id dk))
          (recur (+ i 1))))))
  ;; 2. Stream all `[0x01, 0x01|0xFF]` postings in sorted `(term, rowid)` order and emit 64-posting blocks
  (let ([plo (bytes-from-u8 FTS_TAG_POSTING)]
        [phi (fts-encode-tag-hi FTS_TAG_POSTING)]
        [out-keys (vec-new #:types (Bytes))]
        [out-pays (vec-new #:types (i64))])
    (var [cur-term : Bytes (bytes-empty)])
    (var [has-term : bool #f])
    (var [cnt : u64 0])
    (var [term-blks : u64 0])
    (var [max-tf : u16 0])
    (var [max-cm : u16 0])
    (var [min-dl : u32 #xFFFFFFFF])
    (var [last-rid : i64 0])
    (var [global-max : i64 -9223372036854775808])
    (var [has-any : bool #f])
    (handle
      (tx-idx-scan-range-span tx index-id plo phi)
      [(TableNotFound) (void)]
      [(KEmitKeySpan kbuf koff klen pay)
       (when (>= klen 10)
         (let ([rid (fts-decode-posting-rowid kbuf koff klen)]
               [tf  (fts-unpack-tf pay)]
               [cm  (fts-unpack-col-mask pay)]
               [dl  (fts-unpack-doc-len pay)])
           (when (or (not has-any) (> rid global-max))
             (set! global-max rid)
             (set! has-any #t))
           (when (or (not has-term) (not (fts-term-span-eq? kbuf koff klen cur-term)))
             ;; Flush trailing partial block of previous term if it already emitted >= 1 block
             (when (and has-term (> term-blks 0) (> cnt 0))
               (vec-push! out-keys (fts-encode-bmw-key cur-term last-rid))
               (vec-push! out-pays (fts-pack-payload max-tf max-cm (if (= min-dl #xFFFFFFFF) 1 min-dl))))
             (fts-term-span-copy! cur-term kbuf koff klen)
             (set! has-term #t)
             (set! cnt 0)
             (set! term-blks 0)
             (set! max-tf 0)
             (set! max-cm 0)
             (set! min-dl #xFFFFFFFF))
           (when (> tf max-tf) (set! max-tf tf))
           (set! max-cm (bitor max-cm cm))
           (when (and (> dl 0) (< dl min-dl)) (set! min-dl dl))
           (set! last-rid rid)
           (set! cnt (+ cnt 1))
           (when (= cnt FTS_BMW_BLOCK_SIZE)
             (vec-push! out-keys (fts-encode-bmw-key cur-term last-rid))
             (vec-push! out-pays (fts-pack-payload max-tf max-cm (if (= min-dl #xFFFFFFFF) 1 min-dl)))
             (set! term-blks (+ term-blks 1))
             (set! cnt 0)
             (set! max-tf 0)
             (set! max-cm 0)
             (set! min-dl #xFFFFFFFF))))])
    ;; Flush final term's partial tail block if it had >= 1 full block
    (when (and has-term (> term-blks 0) (> cnt 0))
      (vec-push! out-keys (fts-encode-bmw-key cur-term last-rid))
      (vec-push! out-pays (fts-pack-payload max-tf max-cm (if (= min-dl #xFFFFFFFF) 1 min-dl))))
    (let ([nb (vec-len out-keys)])
      (loop ([i : u64 0]) #:invariant (<= i nb)
        (when (< i nb)
          (let ([k (vec-with-ref #:types (Bytes Bytes) out-keys i
                     (lambda ([b : (Ref Bytes)]) (bytes-clone b)) (bytes-empty))]
                [p (vec-with-ref #:types (i64 i64) out-pays i
                     (lambda ([r : (Ref i64)]) (deref r)) 0)])
            (tx-idx-put tx index-id k p))
          (recur (+ i 1))))
      (when (and (> nb 0) has-any)
        (tx-idx-put tx index-id (fts-encode-wm-key) global-max))
      nb)))

(define-fn (fts-stats-tx [tx : (Mut TxState)] [index-id : u32]) -> FtsBmwStats
  (let* ([nd (let ([c (tx-idx-range-count-plan tx index-id (fts-encode-doclen-lo) (fts-encode-doclen-hi))])
               (if (> c 0) (zext u64 c) 0))]
         [nb (let ([c (tx-idx-range-count-plan tx index-id (bytes-from-u8 FTS_TAG_BMW) (fts-encode-tag-hi FTS_TAG_BMW))])
               (if (> c 0) (zext u64 c) 0))]
         [dr (let ([c (tx-idx-range-count-plan tx index-id (fts-encode-dirty-lo) (fts-encode-dirty-hi))])
               (if (> c 0) (zext u64 c) 0))])
    (FtsBmwStats nd nb dr)))

(define-fn (fts-stats-engine [eng : (Ref DbEngine)] [index-id : u32]) -> FtsBmwStats
  (let* ([nd (let ([c (db-engine-idx-range-count-fast eng index-id (fts-encode-doclen-lo) (fts-encode-doclen-hi))])
               (if (> c 0) (zext u64 c) 0))]
         [nb (let ([c (db-engine-idx-range-count-fast eng index-id (bytes-from-u8 FTS_TAG_BMW) (fts-encode-tag-hi FTS_TAG_BMW))])
               (if (> c 0) (zext u64 c) 0))]
         [dr (let ([c (db-engine-idx-range-count-fast eng index-id (fts-encode-dirty-lo) (fts-encode-dirty-hi))])
               (if (> c 0) (zext u64 c) 0))])
    (FtsBmwStats nd nb dr)))

;; ============================================================================
;; Concrete MVCC Handlers (`fts-search-tx` and `fts-search-engine`)
;; ============================================================================

;; Helper: compare term slice inside `kbuf[koff+1 .. koff+klen-9)` against `prev`.
(define-fn (fts-term-span-eq? [kbuf : (Ref Bytes)] [koff : u64] [klen : u64]
                              [prev : (Ref Bytes)]) -> bool
  (if (< klen 10)
      #f
      (let ([tlen (- klen 10)])
        (if (!= tlen (bytes-len prev))
            #f
            (bytes-with-slice #:types (bool) kbuf
              (lambda ([ks : (Ref (Slice u8 kn))] [kn : u64])
                (if (and (<= (+ koff 1) kn) (<= tlen (- kn (+ koff 1))))
                    (bytes-with-slice #:types (bool) prev
                      (lambda ([ps : (Ref (Slice u8 pn))] [pn : u64])
                        (if (!= pn tlen)
                            #f
                            (slice-equal? ks (+ koff 1) ps 0 tlen))))
                    #f)))))))

(define-fn (fts-term-span-copy! [dst : (Mut Bytes)] [kbuf : (Ref Bytes)]
                                [koff : u64] [klen : u64]) -> Unit
  (bytes-clear! dst)
  (when (>= klen 10)
    (let ([tlen (- klen 10)])
      (bytes-with-slice #:types (Unit) kbuf
        (lambda ([ks : (Ref (Slice u8 kn))] [kn : u64])
          (when (and (<= (+ koff 1) kn) (<= tlen (- kn (+ koff 1))))
            (let-view ([sub (sub-slice ks (+ koff 1) tlen)])
              (bytes-append-slice! dst sub tlen))))))))

;; Execute FTS query inside an active MVCC transaction (sees uncommitted writes + records SSI reads).
(define-fn (fts-search-tx [tx : (Mut TxState)] [index-id : u32]
                          [q : (Ref FtsQuery)] [opts : (Ref FtsSearchOpts)]) -> FtsSearchResult
  (handle
    (fts-eval-query q opts)
    [(FtsRangeCount lo hi)
     (tx-idx-range-count tx index-id lo hi)]
    [(FtsScanPostings lo hi)
     (let ([out (vec-new #:types (FtsPosting))])
       (handle
         (tx-idx-scan-range-span tx index-id lo hi)
         [(TableNotFound) (void)]
         [(KEmitKeySpan kbuf koff klen payload)
          (when (>= klen 10)
            (let ([rid (fts-decode-posting-rowid kbuf koff klen)])
              (vec-push! out (FtsPosting rid payload))))])
       out)]
    [(FtsScanPrefixPostings lo hi)
     (let ([out (vec-new #:types (FtsPrefixPosting))])
       (var [prev : Bytes (bytes-empty)])
       (var [grp  : u32 0])
       (var [any  : bool #f])
       (handle
         (tx-idx-scan-range-span tx index-id lo hi)
         [(TableNotFound) (void)]
         [(KEmitKeySpan kbuf koff klen payload)
          (when (>= klen 10)
            (when (or (not any) (not (fts-term-span-eq? kbuf koff klen prev)))
              (set! grp (+ grp 1))
              (fts-term-span-copy! prev kbuf koff klen)
              (set! any #t))
            (let ([rid (fts-decode-posting-rowid kbuf koff klen)])
              (vec-push! out (FtsPrefixPosting grp rid payload))))])
       out)]
    [(FtsSampleDocLen rank)
     (let ([dlo (fts-encode-doclen-lo)]
           [dhi (fts-encode-doclen-hi)])
       (var [res : i64 -1])
       (handle
         (let ([_c (tx-idx-scan-keys-offset-span tx index-id dlo dhi rank 1 #f)]) (void))
         [(TableNotFound) (void)]
         [(KEmitKeySpan _kb _ko _kl payload) (set! res payload)])
       res)]
    [(FtsScanAllDocLens)
     (let ([dlo (fts-encode-doclen-lo)]
           [dhi (fts-encode-doclen-hi)]
           [out (vec-new #:types (i64))])
       (handle
         (tx-idx-scan-range-span tx index-id dlo dhi)
         [(TableNotFound) (void)]
         [(KEmitKeySpan _kb _ko _kl payload)
          (vec-push! out payload)])
       out)]))

;; Execute FTS query wait-free on `DbEngine` (autocommit read-only fast path).
(define-fn (fts-search-engine [eng : (Ref DbEngine)] [index-id : u32]
                              [q : (Ref FtsQuery)] [opts : (Ref FtsSearchOpts)]) -> FtsSearchResult
  (handle
    (fts-eval-query q opts)
    [(FtsRangeCount lo hi)
     (db-engine-idx-range-count-fast eng index-id lo hi)]
    [(FtsScanPostings lo hi)
     (let ([out (vec-new #:types (FtsPosting))])
       (handle
         (db-engine-idx-scan-range-span-fast eng index-id lo hi)
         [(TableNotFound) (void)]
         [(KEmitKeySpan kbuf koff klen payload)
          (when (>= klen 10)
            (let ([rid (fts-decode-posting-rowid kbuf koff klen)])
              (vec-push! out (FtsPosting rid payload))))])
       out)]
    [(FtsScanPrefixPostings lo hi)
     (let ([out (vec-new #:types (FtsPrefixPosting))])
       (var [prev : Bytes (bytes-empty)])
       (var [grp  : u32 0])
       (var [any  : bool #f])
       (handle
         (db-engine-idx-scan-range-span-fast eng index-id lo hi)
         [(TableNotFound) (void)]
         [(KEmitKeySpan kbuf koff klen payload)
          (when (>= klen 10)
            (when (or (not any) (not (fts-term-span-eq? kbuf koff klen prev)))
              (set! grp (+ grp 1))
              (fts-term-span-copy! prev kbuf koff klen)
              (set! any #t))
            (let ([rid (fts-decode-posting-rowid kbuf koff klen)])
              (vec-push! out (FtsPrefixPosting grp rid payload))))])
       out)]
    [(FtsSampleDocLen rank)
     (let ([dlo (fts-encode-doclen-lo)]
           [dhi (fts-encode-doclen-hi)])
       (var [res : i64 -1])
       (handle
         (let ([_c (db-engine-idx-scan-keys-offset-span-fast eng index-id dlo dhi rank 1 #f)]) (void))
         [(TableNotFound) (void)]
         [(KEmitKeySpan _kb _ko _kl payload) (set! res payload)])
       res)]
    [(FtsScanAllDocLens)
     (let ([dlo (fts-encode-doclen-lo)]
           [dhi (fts-encode-doclen-hi)]
           [out (vec-new #:types (i64))])
       (handle
         (db-engine-idx-scan-range-span-fast eng index-id dlo dhi)
         [(TableNotFound) (void)]
         [(KEmitKeySpan _kb _ko _kl payload)
          (vec-push! out payload)])
       out)]))

;; ============================================================================
;; Phrase Verification, Highlight & Best-Window Snippet
;; ============================================================================

;; True iff normalized token stream of `text` contains the exact contiguous sequence
;; `phrase-terms[pstart .. pstart + plen)`.
(define-fn (fts-text-matches-phrase? [text : (Ref (Slice u8 n))] [n : u64]
                                     [phrase-terms : (Ref (Vec Bytes))]
                                     [pstart : u64] [plen : u64]
                                     [stemmer : u8]) -> bool
  (when (= plen 0) (return #t))
  (let ([toks (fts-tokenize-slice text n stemmer)])
    (let ([tlen (vec-len toks)])
      (if (< tlen plen)
          #f
          (let ([max-start (- tlen plen)])
            (loop ([i : u64 0]) #:invariant (<= i (+ max-start 1))
              (if (<= i max-start)
                  (let ([matched
                         (loop ([j : u64 0]) #:invariant (<= j plen)
                           (if (< j plen)
                               (let ([ok (vec-with-ref #:types (Bytes bool) toks (+ i j)
                                           (lambda ([tb : (Ref Bytes)])
                                             (vec-with-ref #:types (Bytes bool) phrase-terms (+ pstart j)
                                               (lambda ([pb : (Ref Bytes)]) (bytes-eq tb pb))
                                               #f))
                                           #f)])
                                 (if ok (recur (+! j 1)) #f))
                               #t))])
                    (if matched #t (recur (+! i 1))))
                  #f)))))))

;; Collect positive query terms & prefixes for highlight/snippet matching.
(define-struct FtsMatchTerm #:layout c
  [term   : Bytes]
  [prefix : bool])

(define-fn (fts-collect-query-terms! [q : (Ref FtsQuery)] [idx : i32]
                                     [out : (Mut (Vec FtsMatchTerm))] [depth : u64]) -> Unit
  (when (or (< idx 0) (> depth FTS_MAX_Q_DEPTH)) (return))
  (var [kind : u8 FTS_Q_EMPTY])
  (var [pfx  : bool #f])
  (var [term : Bytes (bytes-empty)])
  (var [ps   : u64 0])
  (var [pl   : u64 0])
  (var [lidx : i32 -1])
  (var [ridx : i32 -1])
  (with-view ([ns (field q nodes)])
    (vec-with-ref #:types (FtsQNode Unit) ns (zext u64 idx)
      (lambda ([nd : (Ref FtsQNode)])
        (set! kind (field nd kind))
        (set! pfx  (field nd prefix))
        (set! term (with-view ([t (field nd term)]) (bytes-clone t)))
        (set! ps   (field nd phrase-start))
        (set! pl   (field nd phrase-len))
        (set! lidx (field nd left))
        (set! ridx (field nd right)))
      (void)))
  (cond
    [(= kind FTS_Q_TERM)
     (when (> (bytes-len term) 0)
       (vec-push! out (FtsMatchTerm term pfx)))]
    [(= kind FTS_Q_PHRASE)
     (let ([psv ps] [plv pl])
       (loop ([i : u64 0]) #:invariant (<= i plv)
         (when (< i plv)
           (let ([pt (with-view ([pts (field q phrase-terms)])
                       (vec-with-ref #:types (Bytes Bytes) pts (+ psv i)
                         (lambda ([b : (Ref Bytes)]) (bytes-clone b))
                         (bytes-empty)))])
             (when (> (bytes-len pt) 0)
               (vec-push! out (FtsMatchTerm pt #f))))
           (recur (+! i 1)))))]
    [(or (= kind FTS_Q_AND) (= kind FTS_Q_OR))
     (fts-collect-query-terms! q lidx out (+ depth 1))
     (fts-collect-query-terms! q ridx out (+ depth 1))]
    [(= kind FTS_Q_NOT)
     ;; Only highlight the positive left branch
     (fts-collect-query-terms! q lidx out (+ depth 1))]
    [else (void)]))

(define-fn (fts-bytes-starts-with? [hay : (Ref Bytes)] [pfx : (Ref Bytes)]) -> bool
  (let ([hl (bytes-len hay)] [pl (bytes-len pfx)])
    (if (< hl pl)
        #f
        (bytes-with-slice #:types (bool) hay
          (lambda ([hs : (Ref (Slice u8 hn))] [hn : u64])
            (if (< hn pl)
                #f
                (bytes-with-slice #:types (bool) pfx
                  (lambda ([ps : (Ref (Slice u8 pn))] [pn : u64])
                    (if (!= pn pl) #f (slice-equal? hs 0 ps 0 pl))))))))))

;; Returns index of matching query term in `terms` or -1.
(define-fn (fts-match-term-idx [tok-raw : (Ref Bytes)] [tok-stem : (Ref Bytes)]
                               [terms : (Ref (Vec FtsMatchTerm))]) -> i32
  (vec-with-slice #:types (FtsMatchTerm i32) terms
    (lambda ([ts : (Ref (Slice FtsMatchTerm tn))] [tn : u64])
      (loop ([i : u64 0]) #:invariant (<= i tn)
        (if (< i tn)
            (let ([hit (with-view ([mt ts -> (slice-at i)]
                                   [tb mt -> term])
                         (if (field mt prefix)
                             (fts-bytes-starts-with? tok-raw tb)
                             (bytes-eq tok-stem tb)))])
              (if hit (trunc i32 i) (recur (+! i 1))))
            -1)))))

(define-struct FtsTokSpan #:layout c
  [start     : u64]
  [end       : u64]
  [match-idx : i32])

(define-fn (fts-scan-text-spans [text : (Ref (Slice u8 n))] [n : u64]
                                [terms : (Ref (Vec FtsMatchTerm))]
                                [stemmer : u8]) -> (Vec FtsTokSpan)
  (let ([spans (vec-new #:types (FtsTokSpan))])
    (if (= stemmer FTS_STEM_CODE)
        (loop ([i : u64 0]) #:invariant (<= i n)
          (let ([start (fts-skip-non-code text n i)])
            (when (< start n)
              (let ([end (fts-scan-code-end text n start)])
                (when (> end start)
                  (let ([ctoks (vec-new #:types (Bytes))])
                    (fts-code-emit-ident! text n start end ctoks)
                    (var [midx : i32 -1])
                    (let ([nc (vec-len ctoks)])
                      (loop ([k : u64 0]) #:invariant (<= k nc)
                        (when (and (< k nc) (< midx 0))
                          (set! midx
                            (vec-with-ref #:types (Bytes i32) ctoks k
                              (lambda ([ct : (Ref Bytes)]) (fts-match-term-idx ct ct terms))
                              -1))
                          (recur (+! k 1)))))
                    (vec-push! spans (FtsTokSpan start end midx))))
                (recur end)))))
        (loop ([i : u64 0]) #:invariant (<= i n)
          (let ([start (fts-skip-non-tok text n i)])
            (when (< start n)
              (let ([end (fts-scan-tok-end text n start)])
                (when (> end start)
                  (let* ([raw  (fts-normalize-token text n start end FTS_STEM_NONE)]
                         [st   (if (= stemmer FTS_STEM_PORTER)
                                   (fts-normalize-token text n start end FTS_STEM_PORTER)
                                   (bytes-clone raw))]
                         [midx (fts-match-term-idx raw st terms)])
                    (vec-push! spans (FtsTokSpan start end midx))))
                (recur end))))))
    spans))

(define-fn (fts-render-window [text : (Ref (Slice u8 n))] [n : u64]
                              [spans : (Ref (Vec FtsTokSpan))]
                              [tok-start : u64] [tok-end : u64]
                              [open-tag : (Ref Bytes)] [close-tag : (Ref Bytes)]
                              [ellipsis : (Ref Bytes)]
                              [prefix-ell : bool] [suffix-ell : bool]) -> Bytes
  (let ([out (bytes-with-cap 128)])
    (when (and prefix-ell (> (bytes-len ellipsis) 0))
      (bytes-append! out ellipsis))
    (let ([nspans (vec-len spans)])
      (when (and (< tok-start tok-end) (<= tok-end nspans))
        (var [cursor : u64
              (vec-with-ref #:types (FtsTokSpan u64) spans tok-start
                (lambda ([sp : (Ref FtsTokSpan)]) (field sp start))
                0)])
        (loop ([i : u64 tok-start]) #:invariant (<= i tok-end)
          (when (< i tok-end)
            (var [s0 : u64 0])
            (var [e0 : u64 0])
            (var [mi : i32 -1])
            (vec-with-ref #:types (FtsTokSpan Unit) spans i
              (lambda ([sp : (Ref FtsTokSpan)])
                (set! s0 (field sp start))
                (set! e0 (field sp end))
                (set! mi (field sp match-idx)))
              (void))
            (let ([cur cursor] [sv s0] [ev e0])
              (when (and (<= cur sv) (<= sv n))
                (let ([glen (- sv cur)])
                  (let-view ([gap (sub-slice text cur glen)])
                    (bytes-append-slice! out gap glen))))
              (when (and (<= sv ev) (<= ev n))
                (when (>= mi 0) (bytes-append! out open-tag))
                (let ([tlen (- ev sv)])
                  (let-view ([tok (sub-slice text sv tlen)])
                    (bytes-append-slice! out tok tlen)))
                (when (>= mi 0) (bytes-append! out close-tag)))
              (set! cursor ev))
            (recur (+! i 1))))))
    (when (and suffix-ell (> (bytes-len ellipsis) 0))
      (bytes-append! out ellipsis))
    out))

(define-fn (fts-highlight [text : (Ref (Slice u8 n))] [n : u64]
                          [query : (Ref (Slice u8 qn))] [qn : u64]
                          [stemmer : u8]
                          [open-tag : (Ref Bytes)] [close-tag : (Ref Bytes)]) -> Bytes
  (let* ([empty-cols (vec-new #:types (Bytes))]
         [q     (fts-parse-query query qn empty-cols stemmer)]
         [terms (vec-new #:types (FtsMatchTerm))])
    (fts-collect-query-terms! q (field q root) terms 0)
    (let* ([spans (fts-scan-text-spans text n terms stemmer)]
           [ns    (vec-len spans)]
           [out   (bytes-with-cap (+ n 32))])
      (var [cursor : u64 0])
      (loop ([i : u64 0]) #:invariant (<= i ns)
        (when (< i ns)
          (var [s0 : u64 0])
          (var [e0 : u64 0])
          (var [mi : i32 -1])
          (vec-with-ref #:types (FtsTokSpan Unit) spans i
            (lambda ([sp : (Ref FtsTokSpan)])
              (set! s0 (field sp start))
              (set! e0 (field sp end))
              (set! mi (field sp match-idx)))
            (void))
          (let ([cur cursor] [sv s0] [ev e0])
            (when (and (<= cur sv) (<= sv n))
              (let ([glen (- sv cur)])
                (let-view ([gap (sub-slice text cur glen)])
                  (bytes-append-slice! out gap glen))))
            (when (and (<= sv ev) (<= ev n))
              (when (>= mi 0) (bytes-append! out open-tag))
              (let ([tlen (- ev sv)])
                (let-view ([tok (sub-slice text sv tlen)])
                  (bytes-append-slice! out tok tlen)))
              (when (>= mi 0) (bytes-append! out close-tag)))
            (set! cursor ev))
          (recur (+! i 1))))
      (let ([cur cursor])
        (when (<= cur n)
          (let ([tlen (- n cur)])
            (let-view ([tail (sub-slice text cur tlen)])
              (bytes-append-slice! out tail tlen)))))
      out)))

(define-fn (fts-snippet [text : (Ref (Slice u8 n))] [n : u64]
                        [query : (Ref (Slice u8 qn))] [qn : u64]
                        [stemmer : u8]
                        [open-tag : (Ref Bytes)] [close-tag : (Ref Bytes)]
                        [ellipsis : (Ref Bytes)] [max-tokens : u64]) -> Bytes
  (let* ([empty-cols (vec-new #:types (Bytes))]
         [q     (fts-parse-query query qn empty-cols stemmer)]
         [terms (vec-new #:types (FtsMatchTerm))]
         [win   (if (= max-tokens 0) 16 max-tokens)])
    (fts-collect-query-terms! q (field q root) terms 0)
    (let* ([spans (fts-scan-text-spans text n terms stemmer)]
           [ns    (vec-len spans)])
      (when (= ns 0)
        (return (bytes-from-slice text n)))
      (when (<= ns win)
        (return (fts-highlight text n query qn stemmer open-tag close-tag)))
      ;; Slide window of length `win`, score = (distinct_matches << 16) + total_matches
      (var [best-start : u64 0])
      (var [best-score : u64 0])
      (let ([max-s (- ns win)])
        (loop ([s0 : u64 0]) #:invariant (<= s0 (+ max-s 1))
          (when (<= s0 max-s)
            (var [mask : u64 0])
            (var [hits : u64 0])
            (loop ([j : u64 0]) #:invariant (<= j win)
              (when (< j win)
                (let ([mi (vec-with-ref #:types (FtsTokSpan i32) spans (+ s0 j)
                            (lambda ([sp : (Ref FtsTokSpan)]) (field sp match-idx))
                            -1)])
                  (when (>= mi 0)
                    (set! hits (+ hits 1))
                    (when (< mi 64)
                      (set! mask (bitor mask (shl (trunc u64 1) (zext u64 mi)))))))
                (recur (+! j 1))))
            (let* ([uniq  (popcnt mask)]
                   [score (+ (shl uniq 16) hits)])
              (when (> score best-score)
                (set! best-score score)
                (set! best-start s0)))
            (recur (+! s0 1)))))
      (fts-render-window text n spans best-start (+ best-start win)
                         open-tag close-tag ellipsis
                         (> best-start 0) (< (+ best-start win) ns)))))

;; ============================================================================
;; Built-in Kernel Unit Tests (`./bin/lang-maker test sqlite/fts.rkt`)
;; ============================================================================

(define-test fts-ln-accuracy
  (let ([l1  (fts-ln 1.0)]
        [l2  (fts-ln 2.0)]
        [le  (fts-ln 2.718281828459045)]
        [l10 (fts-ln 10.0)])
    (and (f> l1 -1e-12) (f< l1 1e-12)
         (f> (f- l2 0.6931471805599453) -1e-12)
         (f< (f- l2 0.6931471805599453)  1e-12)
         (f> (f- le 1.0) -1e-12)
         (f< (f- le 1.0)  1e-12)
         (f> (f- l10 2.302585092994046) -1e-12)
         (f< (f- l10 2.302585092994046)  1e-12))))

(define-test fts-porter-stemming
  (let ([w1 (bytes-lit "caresses")]   [e1 (bytes-lit "caress")]
        [w2 (bytes-lit "ponies")]     [e2 (bytes-lit "poni")]
        [w3 (bytes-lit "running")]    [e3 (bytes-lit "run")]
        [w4 (bytes-lit "databases")]  [e4 (bytes-lit "databas")]
        [w5 (bytes-lit "indexed")]    [e5 (bytes-lit "index")]
        [w6 (bytes-lit "relational")] [e6 (bytes-lit "relat")])
    (and (bytes-eq (fts-porter-stem-bytes w1) e1)
         (bytes-eq (fts-porter-stem-bytes w2) e2)
         (bytes-eq (fts-porter-stem-bytes w3) e3)
         (bytes-eq (fts-porter-stem-bytes w4) e4)
         (bytes-eq (fts-porter-stem-bytes w5) e5)
         (bytes-eq (fts-porter-stem-bytes w6) e6))))

(define-test fts-payload-and-rowid-roundtrip
  (let* ([p  (fts-pack-payload 42 5 123456)]
         [k  (fts-encode-posting-key (bytes-lit "mvcc") -99)]
         [kn (fts-encode-posting-key (bytes-lit "mvcc") -5)]
         [k0 (fts-encode-posting-key (bytes-lit "mvcc") 0)]
         [kp (fts-encode-posting-key (bytes-lit "mvcc") 5)])
    (and (= (fts-unpack-tf p) 42)
         (= (fts-unpack-col-mask p) 5)
         (= (fts-unpack-doc-len p) 123456)
         (= (fts-decode-posting-rowid k 0 (bytes-len k)) -99)
         (< (bytes-cmp kn k0) 0)
         (< (bytes-cmp k0 kp) 0))))

(define-test fts-highlight-and-snippet
  (let ([txt (bytes-lit "Copy-on-write MVCC databases support concurrent writers and instant branching.")]
        [qry (bytes-lit "mvcc branch*")]
        [op  (bytes-lit "[")]
        [cl  (bytes-lit "]")]
        [el  (bytes-lit "...")])
    (let ([hi (bytes-with-slice #:types (Bytes) txt
                (lambda ([ts : (Ref (Slice u8 tn))] [tn : u64])
                  (bytes-with-slice #:types (Bytes) qry
                    (lambda ([qs : (Ref (Slice u8 qn))] [qn : u64])
                      (fts-highlight ts tn qs qn FTS_STEM_PORTER op cl)))))]
          [exp (bytes-lit "Copy-on-write [MVCC] databases support concurrent writers and instant [branching].")]
          [sn (bytes-with-slice #:types (Bytes) txt
                (lambda ([ts : (Ref (Slice u8 tn))] [tn : u64])
                  (bytes-with-slice #:types (Bytes) qry
                    (lambda ([qs : (Ref (Slice u8 qn))] [qn : u64])
                      (fts-snippet ts tn qs qn FTS_STEM_PORTER op cl el 4)))))])
      (and (bytes-eq hi exp)
           (> (bytes-len sn) 0)))))

(define-fn (fts-test-kbtree-insert [tr0 : (Shared KBNode)] [rid : i64]
                                   [title : (Ref Bytes)] [body : (Ref Bytes)]) -> (Shared KBNode)
  (let ([b (fts-doc-builder-new FTS_STEM_PORTER)])
    (bytes-with-slice #:types (Unit) title
      (lambda ([s : (Ref (Slice u8 n))] [n : u64])
        (fts-doc-builder-add-col! b 0 s n)))
    (bytes-with-slice #:types (Unit) body
      (lambda ([s : (Ref (Slice u8 n))] [n : u64])
        (fts-doc-builder-add-col! b 1 s n)))
    (let* ([doc (fts-doc-builder-finish b)]
           [dl  (field doc doc-len)]
           [eb  (bytes-empty)])
      (var [tr : (Shared KBNode) (kbtree-put-ref tr0 (fts-encode-doclen-key rid) (zext i64 dl) eb 1)])
      (with-view ([ts (field doc terms)])
        (vec-with-slice #:types (FtsDocTerm Unit) ts
          (lambda ([s : (Ref (Slice FtsDocTerm n))] [n : u64])
            (loop ([i : u64 0]) #:invariant (<= i n)
              (when (< i n)
                (with-view ([dt s -> (slice-at i)]
                            [tb dt -> term])
                  (let ([key (fts-encode-posting-key tb rid)]
                        [pay (fts-pack-payload (field dt tf) (field dt col-mask) dl)])
                    (set! tr (kbtree-put-ref tr key pay eb 1))))
                (recur (+! i 1)))))))
      tr)))

(define-fn (fts-test-kbtree-delete [tr0 : (Shared KBNode)] [rid : i64]
                                   [title : (Ref Bytes)] [body : (Ref Bytes)]) -> (Shared KBNode)
  (let ([b (fts-doc-builder-new FTS_STEM_PORTER)])
    (bytes-with-slice #:types (Unit) title
      (lambda ([s : (Ref (Slice u8 n))] [n : u64])
        (fts-doc-builder-add-col! b 0 s n)))
    (bytes-with-slice #:types (Unit) body
      (lambda ([s : (Ref (Slice u8 n))] [n : u64])
        (fts-doc-builder-add-col! b 1 s n)))
    (let ([doc (fts-doc-builder-finish b)])
      (var [tr : (Shared KBNode) (kbtree-delete tr0 (fts-encode-doclen-key rid) 2)])
      (with-view ([ts (field doc terms)])
        (vec-with-slice #:types (FtsDocTerm Unit) ts
          (lambda ([s : (Ref (Slice FtsDocTerm n))] [n : u64])
            (loop ([i : u64 0]) #:invariant (<= i n)
              (when (< i n)
                (with-view ([dt s -> (slice-at i)]
                            [tb dt -> term])
                  (set! tr (kbtree-delete tr (fts-encode-posting-key tb rid) 2)))
                (recur (+! i 1)))))))
      tr)))

(define-fn (fts-test-search-kbtree [tr : (Ref (Shared KBNode))]
                                   [q : (Ref FtsQuery)] [opts : (Ref FtsSearchOpts)]) -> FtsSearchResult
  (handle
    (fts-eval-query q opts)
    [(FtsRangeCount lo hi)
     (zext i64 (kbtree-count-range tr lo hi))]
    [(FtsScanPostings lo hi)
     (let ([out (vec-new #:types (FtsPosting))])
       (handle
         (kbtree-scan-range-span tr lo hi)
         [(KTrackRange _lo _hi) (void)]
         [(KEmitKeySpan kbuf koff klen payload)
          (when (>= klen 10)
            (let ([rid (fts-decode-posting-rowid kbuf koff klen)])
              (vec-push! out (FtsPosting rid payload))))])
       out)]
    [(FtsScanPrefixPostings lo hi)
     (let ([out (vec-new #:types (FtsPrefixPosting))])
       (var [prev : Bytes (bytes-empty)])
       (var [grp  : u32 0])
       (var [any  : bool #f])
       (handle
         (kbtree-scan-range-span tr lo hi)
         [(KTrackRange _lo _hi) (void)]
         [(KEmitKeySpan kbuf koff klen payload)
          (when (>= klen 10)
            (when (or (not any) (not (fts-term-span-eq? kbuf koff klen prev)))
              (set! grp (+ grp 1))
              (fts-term-span-copy! prev kbuf koff klen)
              (set! any #t))
            (let ([rid (fts-decode-posting-rowid kbuf koff klen)])
              (vec-push! out (FtsPrefixPosting grp rid payload))))])
       out)]
    [(FtsSampleDocLen rank)
     (let* ([dlo (fts-encode-doclen-lo)]
            [base (kbtree-rank-lt tr dlo)])
       (var [res : i64 -1])
       (handle
         (let ([_ok (kbtree-nth-span tr (+ base rank))]) (void))
         [(KEmitKeySpan _kb _ko _kl payload) (set! res payload)])
       res)]
    [(FtsScanAllDocLens)
     (let ([dlo (fts-encode-doclen-lo)]
           [dhi (fts-encode-doclen-hi)]
           [out (vec-new #:types (i64))])
       (handle
         (kbtree-scan-range-span tr dlo dhi)
         [(KTrackRange _lo _hi) (void)]
         [(KEmitKeySpan _kb _ko _kl payload) (vec-push! out payload)])
       out)]))

(define-test fts-kbtree-bm25-and-boolean-e2e
  (let* ([t1 (bytes-lit "MVCC Storage Engine")]
         [b1 (bytes-lit "Copy on write B-trees enable MVCC snapshots and concurrent writers.")]
         [t2 (bytes-lit "Vector Indexing")]
         [b2 (bytes-lit "Quantized IVF clusters work great on R2 object storage with branching.")]
         [t3 (bytes-lit "Hybrid Search Guide")]
         [b3 (bytes-lit "Combine BM25 full text search with MVCC MVCC MVCC snapshots and branching.")]
         [tr1 (fts-test-kbtree-insert (kbtree-empty) 1 t1 b1)]
         [tr2 (fts-test-kbtree-insert tr1 2 t2 b2)]
         [tr3 (fts-test-kbtree-insert tr2 3 t3 b3)]
         [cols (vec-new #:types (Bytes))])
    (vec-push! cols (bytes-lit "title"))
    (vec-push! cols (bytes-lit "body"))
    (let* ([opts (fts-search-opts-default FTS_STEM_PORTER 10)]
           ;; Query 1: "mvcc" -> doc 3 (tf=3) should outrank doc 1 (tf=2)
           [q1s  (bytes-lit "mvcc")]
           [q1   (bytes-with-slice #:types (FtsQuery) q1s
                   (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                     (fts-parse-query s n cols FTS_STEM_PORTER)))]
           [r1   (fts-test-search-kbtree tr3 q1 opts)]
           [n1   (with-view ([h (field r1 hits)]) (vec-len h))]
           [top1 (with-view ([h (field r1 hits)])
                   (vec-with-ref #:types (FtsHit i64) h 0
                     (lambda ([x : (Ref FtsHit)]) (field x rowid)) -1))]
           [sec1 (with-view ([h (field r1 hits)])
                   (vec-with-ref #:types (FtsHit i64) h 1
                     (lambda ([x : (Ref FtsHit)]) (field x rowid)) -1))]
           ;; Query 2: column filter `title:mvcc` -> only doc 1
           [q2s  (bytes-lit "title:mvcc")]
           [q2   (bytes-with-slice #:types (FtsQuery) q2s
                   (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                     (fts-parse-query s n cols FTS_STEM_PORTER)))]
           [r2   (fts-test-search-kbtree tr3 q2 opts)]
           [n2   (with-view ([h (field r2 hits)]) (vec-len h))]
           [top2 (with-view ([h (field r2 hits)])
                   (vec-with-ref #:types (FtsHit i64) h 0
                     (lambda ([x : (Ref FtsHit)]) (field x rowid)) -1))]
           ;; Query 3: prefix + NOT `branch* NOT vector` -> only doc 3
           [q3s  (bytes-lit "branch* NOT vector")]
           [q3   (bytes-with-slice #:types (FtsQuery) q3s
                   (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                     (fts-parse-query s n cols FTS_STEM_PORTER)))]
           [r3   (fts-test-search-kbtree tr3 q3 opts)]
           [n3   (with-view ([h (field r3 hits)]) (vec-len h))]
           [top3 (with-view ([h (field r3 hits)])
                   (vec-with-ref #:types (FtsHit i64) h 0
                     (lambda ([x : (Ref FtsHit)]) (field x rowid)) -1))]
           ;; Query 4: phrase `"copy on write"` -> matches b1, not b2
           [q4s  (bytes-lit "\"copy on write\"")]
           [q4   (bytes-with-slice #:types (FtsQuery) q4s
                   (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                     (fts-parse-query s n cols FTS_STEM_PORTER)))]
           [p-ok1 (with-view ([pts (field q4 phrase-terms)])
                    (bytes-with-slice #:types (bool) b1
                      (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                        (fts-text-matches-phrase? s n pts 0 3 FTS_STEM_PORTER))))]
           [p-ok2 (with-view ([pts (field q4 phrase-terms)])
                    (bytes-with-slice #:types (bool) b2
                      (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                        (fts-text-matches-phrase? s n pts 0 3 FTS_STEM_PORTER))))]
           ;; Delete doc 3 and re-query "mvcc" -> only doc 1 remains
           [tr4  (fts-test-kbtree-delete tr3 3 t3 b3)]
           [r4   (fts-test-search-kbtree tr4 q1 opts)]
           [n4   (with-view ([h (field r4 hits)]) (vec-len h))]
           [top4 (with-view ([h (field r4 hits)])
                   (vec-with-ref #:types (FtsHit i64) h 0
                     (lambda ([x : (Ref FtsHit)]) (field x rowid)) -1))])
      (and (= n1 2) (= top1 3) (= sec1 1)
           (= n2 1) (= top2 1)
           (= n3 1) (= top3 3)
           p-ok1 (not p-ok2)
           (= n4 1) (= top4 1)))))

;; Build `0x03` WAND blocks + `0x04` watermark directly on a `Shared KBNode` for kernel tests.
(define-fn (fts-test-optimize-wand-kbtree [tr0 : (Shared KBNode)]) -> (Shared KBNode)
  (let ([plo (bytes-from-u8 FTS_TAG_POSTING)]
        [phi (fts-encode-tag-hi FTS_TAG_POSTING)]
        [out-keys (vec-new #:types (Bytes))]
        [out-pays (vec-new #:types (i64))]
        [eb (bytes-empty)])
    (var [cur-term : Bytes (bytes-empty)])
    (var [has-term : bool #f])
    (var [cnt : u64 0])
    (var [term-blks : u64 0])
    (var [max-tf : u16 0])
    (var [max-cm : u16 0])
    (var [min-dl : u32 #xFFFFFFFF])
    (var [last-rid : i64 0])
    (var [global-max : i64 -9223372036854775808])
    (var [has-any : bool #f])
    (handle
      (kbtree-scan-range-span tr0 plo phi)
      [(KTrackRange _lo _hi) (void)]
      [(KEmitKeySpan kbuf koff klen pay)
       (when (>= klen 10)
         (let ([rid (fts-decode-posting-rowid kbuf koff klen)]
               [tf  (fts-unpack-tf pay)]
               [cm  (fts-unpack-col-mask pay)]
               [dl  (fts-unpack-doc-len pay)])
           (when (or (not has-any) (> rid global-max))
             (set! global-max rid)
             (set! has-any #t))
           (when (or (not has-term) (not (fts-term-span-eq? kbuf koff klen cur-term)))
             (when (and has-term (> term-blks 0) (> cnt 0))
               (vec-push! out-keys (fts-encode-bmw-key cur-term last-rid))
               (vec-push! out-pays (fts-pack-payload max-tf max-cm (if (= min-dl #xFFFFFFFF) 1 min-dl))))
             (fts-term-span-copy! cur-term kbuf koff klen)
             (set! has-term #t)
             (set! cnt 0)
             (set! term-blks 0)
             (set! max-tf 0)
             (set! max-cm 0)
             (set! min-dl #xFFFFFFFF))
           (when (> tf max-tf) (set! max-tf tf))
           (set! max-cm (bitor max-cm cm))
           (when (and (> dl 0) (< dl min-dl)) (set! min-dl dl))
           (set! last-rid rid)
           (set! cnt (+ cnt 1))
           (when (= cnt FTS_BMW_BLOCK_SIZE)
             (vec-push! out-keys (fts-encode-bmw-key cur-term last-rid))
             (vec-push! out-pays (fts-pack-payload max-tf max-cm (if (= min-dl #xFFFFFFFF) 1 min-dl)))
             (set! term-blks (+ term-blks 1))
             (set! cnt 0)
             (set! max-tf 0)
             (set! max-cm 0)
             (set! min-dl #xFFFFFFFF))))])
    (when (and has-term (> term-blks 0) (> cnt 0))
      (vec-push! out-keys (fts-encode-bmw-key cur-term last-rid))
      (vec-push! out-pays (fts-pack-payload max-tf max-cm (if (= min-dl #xFFFFFFFF) 1 min-dl))))
    (let ([nb (vec-len out-keys)])
      (let ([tr1 (loop ([i : u64 0] [tr : (Shared KBNode) tr0]) #:invariant (<= i nb)
                   (if (< i nb)
                       (let ([k (vec-with-ref #:types (Bytes Bytes) out-keys i
                                  (lambda ([b : (Ref Bytes)]) (bytes-clone b)) (bytes-empty))]
                             [p (vec-with-ref #:types (i64 i64) out-pays i
                                  (lambda ([r : (Ref i64)]) (deref r)) 0)])
                         (recur (+ i 1) (kbtree-put-ref tr k p eb 1)))
                       tr))])
        (if (and (> nb 0) has-any)
            (kbtree-put-ref tr1 (fts-encode-wm-key) global-max eb 1)
            tr1)))))

(define-fn (fts-test-hits-prefix-eq? [a : (Ref (Vec FtsHit))] [b : (Ref (Vec FtsHit))] [k : u64]) -> bool
  (if (or (< (vec-len a) k) (< (vec-len b) k))
      #f
      (loop ([i : u64 0]) #:invariant (<= i k)
        (if (< i k)
            (let ([ra (vec-with-ref #:types (FtsHit i64) a i (lambda ([x : (Ref FtsHit)]) (field x rowid)) -1)]
                  [rb (vec-with-ref #:types (FtsHit i64) b i (lambda ([x : (Ref FtsHit)]) (field x rowid)) -2)]
                  [sa (vec-with-ref #:types (FtsHit f64) a i (lambda ([x : (Ref FtsHit)]) (field x score)) 0.0)]
                  [sb (vec-with-ref #:types (FtsHit f64) b i (lambda ([x : (Ref FtsHit)]) (field x score)) 1.0)])
              (let ([diff (f- sa sb)])
                (if (and (= ra rb) (f> diff -1e-12) (f< diff 1e-12))
                    (recur (+! i 1))
                    #f)))
            #t))))

(define-test fts-wand-block-skip-exact-parity
  (let ([lo-title (bytes-lit "filler document")]
        [lo-body  (bytes-lit "common alpha filler words padding padding padding padding padding padding padding padding")]
        [hi-title (bytes-lit "common common common")]
        [hi-body  (bytes-lit "common common common common common alpha alpha alpha")]
        [cols     (vec-new #:types (Bytes))])
    (vec-push! cols (bytes-lit "title"))
    (vec-push! cols (bytes-lit "body"))
    ;; Insert 600 docs: docs 550..554 have very high TF + short length; all others have low TF + long length
    (let* ([tr0 (loop ([i : i64 1] [acc : (Shared KBNode) (kbtree-empty)])
                  #:invariant (and (>= i 1) (<= i 601))
                  (if (<= i 600)
                      (let ([nxt (if (and (>= i 550) (<= i 554))
                                     (fts-test-kbtree-insert acc i hi-title hi-body)
                                     (fts-test-kbtree-insert acc i lo-title lo-body))])
                        (recur (+ i 1) nxt))
                      acc))]
           ;; Build 0x03 WAND blocks (10 blocks for `common`, 10 blocks for `alpha`)
           [tr1 (fts-test-optimize-wand-kbtree tr0)]
           [q1s (bytes-lit "common")]
           [q1  (bytes-with-slice #:types (FtsQuery) q1s
                  (lambda ([s : (Ref (Slice u8 n))] [n : u64]) (fts-parse-query s n cols FTS_STEM_PORTER)))]
           [q2s (bytes-lit "common OR alpha")]
           [q2  (bytes-with-slice #:types (FtsQuery) q2s
                  (lambda ([s : (Ref (Slice u8 n))] [n : u64]) (fts-parse-query s n cols FTS_STEM_PORTER)))]
           [opts-wand (fts-search-opts-default FTS_STEM_PORTER 5)]
           [opts-full (fts-search-opts-default FTS_STEM_PORTER 0)]
           [r1w (fts-test-search-kbtree tr1 q1 opts-wand)]
           [r1f (fts-test-search-kbtree tr1 q1 opts-full)]
           [r2w (fts-test-search-kbtree tr1 q2 opts-wand)]
           [r2f (fts-test-search-kbtree tr1 q2 opts-full)]
           [eq1 (with-view ([hw r1w -> hits] [hf r1f -> hits])
                  (fts-test-hits-prefix-eq? hw hf 5))]
           [eq2 (with-view ([hw r2w -> hits] [hf r2f -> hits])
                  (fts-test-hits-prefix-eq? hw hf 5))]
           [sk1 (field r1w blocks-skipped)]
           [sk2 (field r2w blocks-skipped)])
      ;; Now insert tail doc 601 (> watermark) + dirty override doc 5 (<= watermark) with huge TF
      (let* ([super-t (bytes-lit "common common common common common")]
             [super-b (bytes-lit "common common common common common common common common")]
             [eb      (bytes-empty)]
             [tr2 (fts-test-kbtree-insert tr1 601 super-t super-b)]
             [tr3 (fts-test-kbtree-insert tr2 5 super-t super-b)]
             [tr4 (kbtree-put-ref tr3 (fts-encode-dirty-key 5) 1 eb 1)]
             [r3w (fts-test-search-kbtree tr4 q1 opts-wand)]
             [r3f (fts-test-search-kbtree tr4 q1 opts-full)]
             [eq3 (with-view ([hw r3w -> hits] [hf r3f -> hits])
                    (fts-test-hits-prefix-eq? hw hf 5))]
             [top3 (with-view ([hw r3w -> hits])
                     (vec-with-ref #:types (FtsHit i64) hw 0
                       (lambda ([x : (Ref FtsHit)]) (field x rowid)) -1))]
             [sec3 (with-view ([hw r3w -> hits])
                     (vec-with-ref #:types (FtsHit i64) hw 1
                       (lambda ([x : (Ref FtsHit)]) (field x rowid)) -1))])
        (and eq1 eq2 eq3
             (>= sk1 5)
             (>= sk2 4)
             (= top3 5)
             (= sec3 601))))))

(define-test fts-code-tokenizer-and-search
  (let* ([src (bytes-lit "parseHTTPRequest_v2 sqlite/engine/vec.brk std::vec::Vec kbtree_scan_range")]
         [out (bytes-with-slice #:types (Bytes) src
                (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                  (fts-tokens-string s n FTS_STEM_CODE)))]
         [exp (bytes-lit "parsehttprequest_v2 parse http request v2 sqlite engine vec brk std vec vec kbtree_scan_range kbtree scan range")]
         [hi-q (bytes-lit "http kbtree_scan*")]
         [hi   (bytes-with-slice #:types (Bytes) src
                 (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                   (bytes-with-slice #:types (Bytes) hi-q
                     (lambda ([qs : (Ref (Slice u8 qn))] [qn : u64])
                       (fts-highlight s n qs qn FTS_STEM_CODE (bytes-lit "[") (bytes-lit "]"))))))]
         [hi-exp (bytes-lit "[parseHTTPRequest_v2] sqlite/engine/vec.brk std::vec::Vec [kbtree_scan_range]")])
    (and (bytes-eq out exp)
         (bytes-eq hi hi-exp))))
