#lang bedrock

;; 0-Unsafe, Z3-Verified Binary JSONB Codec & Semantic Operations (`sqlite/ext-jsonb.rkt`).
;;
;; Format (v1):
;;   byte 0: 0x01 (JSONB_MAGIC)
;;   followed by one binary value node:
;;     0x00 : null
;;     0x01 : false
;;     0x02 : true
;;     0x03 : i64 (unsigned LEB128 varint of zigzag-encoded signed i64)
;;     0x04 : raw JSON number (uvarint len + ASCII RFC 8259 number bytes)
;;     0x05 : UTF-8 string (uvarint len + unescaped UTF-8 bytes)
;;     0x06 : array (uvarint body_len + uvarint count + count encoded child values)
;;     0x07 : object (uvarint body_len + uvarint count + count * [uvarint klen + UTF-8 key + child value])

(require bedrock/std/vec bedrock/std/bytes-sugar
         "../common/bytes.rkt" "../common/decimal.rkt" "ext-values.rkt" "../common/ext-syntax.rkt"
         "ext-json-string.rkt" "ext-json-tree.rkt")

(provide JSONB_SUBTYPE
         JSONB_MAGIC
         jsonb-encode-node!
         jsonb-from-text
         jsonb-to-text!
         jsonb-to-text
         jsonb-valid?
         jsonb-has-key?
         jsonb-contains?)

(define-const JSONB_SUBTYPE : u8 98) ;; 'b'
(define-const JSONB_MAGIC   : u8 1)

(define-const JB_NULL   : u8 0)
(define-const JB_FALSE  : u8 1)
(define-const JB_TRUE   : u8 2)
(define-const JB_INT    : u8 3)
(define-const JB_NUM    : u8 4)
(define-const JB_STR    : u8 5)
(define-const JB_ARRAY  : u8 6)
(define-const JB_OBJECT : u8 7)

(define-const JB_MAX_DEPTH : u64 256)

;; ============================================================================
;; LEB128 Unsigned Varint & Zigzag Helpers
;; ============================================================================

(define-fn (jb-put-uvarint! [dst : (Mut Bytes)] [val : u64]) -> Unit
  (loop ([v : u64 val])
    (if (< v 128)
        (bytes-push! dst (trunc u8 v))
        (begin
          (bytes-push! dst (bitor (trunc u8 (bitand v 127)) 128))
          (recur (shr v 7))))))

(define-struct JbVarint #:layout c [val : u64] [next : u64])

(define-fn (jb-read-uvarint [src : (Ref Bytes)] [pos : u64] [end : u64])
  -> JbVarint #:effects (BadJSON)
  (loop ([p : u64 pos] [acc : u64 0] [shift : u64 0])
    (when (or (>= p end) (> shift 63)) (perform BadJSON))
    (let ([b (bytes-get src p)])
      (when (and (= shift 63) (> b 1)) (perform BadJSON))
      (let ([nacc (bitor acc (shl (zext u64 (bitand b 127)) shift))])
        (if (= (bitand b 128) 0)
            (JbVarint nacc (+ p 1))
            (recur (+ p 1) nacc (+ shift 7)))))))

(define-fn (jb-zigzag-enc [x : i64]) -> u64 #:inline always
  (let ([u (shl (zext u64 x) 1)])
    (if (< x 0) (bitxor u #xFFFFFFFFFFFFFFFF) u)))

(define-fn (jb-zigzag-dec [u : u64]) -> i64 #:inline always
  (let ([h (shr u 1)])
    (if (= (bitand u 1) 0)
        (zext i64 h)
        (zext i64 (bitxor h #xFFFFFFFFFFFFFFFF)))))

;; ============================================================================
;; JSON Tree -> Binary JSONB Encoder
;; ============================================================================

(define-fn (jsonb-encode-node! [dst : (Mut Bytes)] [nodes : (Ref (Vec JsonNode))]
                               [src : (Ref Bytes)] [id : u64] [depth : u64])
  -> Unit #:effects (BadJSON)
  (when (> depth JB_MAX_DEPTH) (perform BadJSON))
  (let* ([nd (json-node nodes id)]
         [tag (field nd tag)]
         [off (field nd first)]
         [last (field nd last)])
    (cond
      [(= tag (jt-null))  (bytes-push! dst JB_NULL)]
      [(= tag (jt-false)) (bytes-push! dst JB_FALSE)]
      [(= tag (jt-true))  (bytes-push! dst JB_TRUE)]
      [(= tag (jt-int))
       (let ([len (if (>= last off) (- last off) 0)])
         ;; Preserve exact spelling of -0 as JB_NUM; encode all other i64s compactly as JB_INT
         (var [as-i64 : bool #f])
         (var [iv : i64 0])
         (unless (and (>= len 2) (= (bytes-get src off) 45) (= (bytes-get src (+ off 1)) 48))
           (bytes-with-slice #:types (Unit) src
             (lambda ([s : (Ref (Slice u8 n))] [n : u64])
               (when (and (<= off n) (<= len (- n off)))
                 (let-view ([num (sub-slice s off len)])
                   (when (!= (decimal-strict-int! num len iv) 0)
                     (set! as-i64 #t)))))))
         (if as-i64
             (begin
               (bytes-push! dst JB_INT)
               (jb-put-uvarint! dst (jb-zigzag-enc iv)))
             (begin
               (bytes-push! dst JB_NUM)
               (jb-put-uvarint! dst len)
               (bytes-append-sub! dst src off len))))]
      [(= tag (jt-real))
       (let ([len (if (>= last off) (- last off) 0)])
         (bytes-push! dst JB_NUM)
         (jb-put-uvarint! dst len)
         (bytes-append-sub! dst src off len))]
      [(= tag (jt-string))
       (let ([len (if (>= last off) (- last off) 0)])
         (when (< len 2) (perform BadJSON))
         (let ([dec (let-view ([(s n) (bytes-slice src)])
                      (json-decode s n (JsonString (+ off 1) (- len 2) (field nd escaped))))])
           (bytes-push! dst JB_STR)
           (jb-put-uvarint! dst (bytes-len dec))
           (bytes-append! dst dec)))]
      [(= tag (jt-array))
       (let ([body (bytes-empty)])
         (jb-put-uvarint! body (field nd count))
         (loop ([cid : u64 (field nd first)])
           (when (!= cid 0)
             (jsonb-encode-node! body nodes src cid (+ depth 1))
             (recur (field (json-node nodes cid) next))))
         (bytes-push! dst JB_ARRAY)
         (jb-put-uvarint! dst (bytes-len body))
         (bytes-append! dst body))]
      [(= tag (jt-object))
       (let ([body (bytes-empty)])
         (jb-put-uvarint! body (field nd count))
         (loop ([cid : u64 (field nd first)])
           (when (!= cid 0)
             (let* ([ch (json-node nodes cid)]
                    [kdec (let-view ([(s n) (bytes-slice src)])
                            (json-decode s n (field ch key)))])
               (jb-put-uvarint! body (bytes-len kdec))
               (bytes-append! body kdec)
               (jsonb-encode-node! body nodes src cid (+ depth 1))
               (recur (field ch next)))))
         (bytes-push! dst JB_OBJECT)
         (jb-put-uvarint! dst (bytes-len body))
         (bytes-append! dst body))]
      [else (perform BadJSON)])))

(define-fn (jsonb-from-text [src : (Ref Bytes)]) -> Bytes #:effects (BadJSON)
  (let* ([nodes (vec-new #:types (JsonNode))]
         [root (let-view ([(s n) (bytes-slice src)]) (json-parse! nodes s n 0))]
         [out (bytes-with-cap (+ (bytes-len src) 8))])
    (bytes-push! out JSONB_MAGIC)
    (jsonb-encode-node! out nodes src root 0)
    out))

;; ============================================================================
;; Binary JSONB Validator & Single-Value Scanner (O(1) Subtree Skipping)
;; ============================================================================

;; Validates one value starting at `pos` within `[pos, end)`, returning the byte offset just past it.
(define-fn (jb-validate-val [bin : (Ref Bytes)] [pos : u64] [end : u64] [depth : u64])
  -> u64 #:effects (BadJSON)
  (when (or (>= pos end) (> depth JB_MAX_DEPTH)) (perform BadJSON))
  (let ([tag (bytes-get bin pos)]
        [p (+ pos 1)])
    (cond
      [(or (= tag JB_NULL) (= tag JB_FALSE) (= tag JB_TRUE)) p]
      [(= tag JB_INT)
       (let ([v (jb-read-uvarint bin p end)])
         (field v next))]
      [(or (= tag JB_NUM) (= tag JB_STR))
       (let* ([lv (jb-read-uvarint bin p end)]
              [dlen (field lv val)]
              [dpos (field lv next)])
         (when (or (> dlen (- end dpos))
                   (and (= tag JB_NUM) (= dlen 0)))
           (perform BadJSON))
         (+ dpos dlen))]
      [(= tag JB_ARRAY)
       (let* ([bv (jb-read-uvarint bin p end)]
              [blen (field bv val)]
              [bstart (field bv next)])
         (when (> blen (- end bstart)) (perform BadJSON))
         (let* ([bend (+ bstart blen)]
                [cv (jb-read-uvarint bin bstart bend)]
                [cnt (field cv val)]
                [cur (loop ([i : u64 0] [q : u64 (field cv next)])
                       (if (= i cnt)
                           q
                           (recur (+ i 1) (jb-validate-val bin q bend (+ depth 1)))))])
           (unless (= cur bend) (perform BadJSON))
           bend))]
      [(= tag JB_OBJECT)
       (let* ([bv (jb-read-uvarint bin p end)]
              [blen (field bv val)]
              [bstart (field bv next)])
         (when (> blen (- end bstart)) (perform BadJSON))
         (let* ([bend (+ bstart blen)]
                [cv (jb-read-uvarint bin bstart bend)]
                [cnt (field cv val)]
                [cur (loop ([i : u64 0] [q : u64 (field cv next)])
                       (if (= i cnt)
                           q
                           (let* ([kv (jb-read-uvarint bin q bend)]
                                  [klen (field kv val)]
                                  [kstart (field kv next)])
                             (when (> klen (- bend kstart)) (perform BadJSON))
                             (recur (+ i 1)
                                    (jb-validate-val bin (+ kstart klen) bend (+ depth 1))))))])
           (unless (= cur bend) (perform BadJSON))
           bend))]
      [else (perform BadJSON)])))

(define-fn (jsonb-valid? [bin : (Ref Bytes)]) -> bool
  (let ([n (bytes-len bin)])
    (if (or (< n 2) (!= (bytes-get bin 0) JSONB_MAGIC))
        #f
        (handle
          (= (jb-validate-val bin 1 n 0) n)
          [(BadJSON) #f]))))

;; Fast O(1) skip past a single value starting at `pos` (assumes valid or checks bounds strictly).
(define-fn (jb-skip-val [bin : (Ref Bytes)] [pos : u64] [end : u64]) -> u64 #:effects (BadJSON)
  (when (>= pos end) (perform BadJSON))
  (let ([tag (bytes-get bin pos)]
        [p (+ pos 1)])
    (cond
      [(or (= tag JB_NULL) (= tag JB_FALSE) (= tag JB_TRUE)) p]
      [(= tag JB_INT) (field (jb-read-uvarint bin p end) next)]
      [(or (= tag JB_NUM) (= tag JB_STR) (= tag JB_ARRAY) (= tag JB_OBJECT))
       (let* ([lv (jb-read-uvarint bin p end)]
              [dlen (field lv val)]
              [dpos (field lv next)])
         (when (> dlen (- end dpos)) (perform BadJSON))
         (+ dpos dlen))]
      [else (perform BadJSON)])))

;; ============================================================================
;; Binary JSONB -> Canonical RFC 8259 JSON Text Decoder
;; ============================================================================

(define-fn (jb-decode-val! [dst : (Mut Bytes)] [bin : (Ref Bytes)]
                           [pos : u64] [end : u64] [depth : u64])
  -> u64 #:effects (BadJSON)
  (when (or (>= pos end) (> depth JB_MAX_DEPTH)) (perform BadJSON))
  (let ([tag (bytes-get bin pos)]
        [p (+ pos 1)])
    (cond
      [(= tag JB_NULL)  (put-lit! dst "null") p]
      [(= tag JB_FALSE) (put-lit! dst "false") p]
      [(= tag JB_TRUE)  (put-lit! dst "true") p]
      [(= tag JB_INT)
       (let* ([v (jb-read-uvarint bin p end)]
              [iv (jb-zigzag-dec (field v val))])
         (when (< iv 0) (bytes-push! dst 45))
         (ext-uint! dst (ext-mag iv) 1)
         (field v next))]
      [(= tag JB_NUM)
       (let* ([lv (jb-read-uvarint bin p end)]
              [dlen (field lv val)]
              [dpos (field lv next)])
         (when (or (= dlen 0) (> dlen (- end dpos))) (perform BadJSON))
         (bytes-append-sub! dst bin dpos dlen)
         (+ dpos dlen))]
      [(= tag JB_STR)
       (let* ([lv (jb-read-uvarint bin p end)]
              [dlen (field lv val)]
              [dpos (field lv next)])
         (when (> dlen (- end dpos)) (perform BadJSON))
         (bytes-with-slice #:types (Unit) bin
           (lambda ([s : (Ref (Slice u8 n))] [n : u64])
             (when (and (<= dpos n) (<= dlen (- n dpos)))
               (let-view ([sub (sub-slice s dpos dlen)])
                 (json-quote-slice! dst sub dlen)))))
         (+ dpos dlen))]
      [(= tag JB_ARRAY)
       (let* ([bv (jb-read-uvarint bin p end)]
              [blen (field bv val)]
              [bstart (field bv next)])
         (when (> blen (- end bstart)) (perform BadJSON))
         (let* ([bend (+ bstart blen)]
                [cv (jb-read-uvarint bin bstart bend)]
                [cnt (field cv val)])
           (bytes-push! dst 91)
           (let ([cur (loop ([i : u64 0] [q : u64 (field cv next)])
                        (if (= i cnt)
                            q
                            (begin
                              (when (> i 0) (bytes-push! dst 44))
                              (recur (+ i 1) (jb-decode-val! dst bin q bend (+ depth 1))))))])
             (unless (= cur bend) (perform BadJSON))
             (bytes-push! dst 93)
             bend)))]
      [(= tag JB_OBJECT)
       (let* ([bv (jb-read-uvarint bin p end)]
              [blen (field bv val)]
              [bstart (field bv next)])
         (when (> blen (- end bstart)) (perform BadJSON))
         (let* ([bend (+ bstart blen)]
                [cv (jb-read-uvarint bin bstart bend)]
                [cnt (field cv val)])
           (bytes-push! dst 123)
           (let ([cur (loop ([i : u64 0] [q : u64 (field cv next)])
                        (if (= i cnt)
                            q
                            (let* ([kv (jb-read-uvarint bin q bend)]
                                   [klen (field kv val)]
                                   [kstart (field kv next)])
                              (when (> klen (- bend kstart)) (perform BadJSON))
                              (when (> i 0) (bytes-push! dst 44))
                              (bytes-with-slice #:types (Unit) bin
                                (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                                  (when (and (<= kstart n) (<= klen (- n kstart)))
                                    (let-view ([ksub (sub-slice s kstart klen)])
                                      (json-quote-slice! dst ksub klen)))))
                              (bytes-push! dst 58)
                              (recur (+ i 1)
                                     (jb-decode-val! dst bin (+ kstart klen) bend (+ depth 1))))))])
             (unless (= cur bend) (perform BadJSON))
             (bytes-push! dst 125)
             bend)))]
      [else (perform BadJSON)])))

(define-fn (jsonb-to-text! [dst : (Mut Bytes)] [bin : (Ref Bytes)]) -> Unit #:effects (BadJSON)
  (let ([n (bytes-len bin)])
    (when (or (< n 2) (!= (bytes-get bin 0) JSONB_MAGIC)) (perform BadJSON))
    (let ([end (jb-decode-val! dst bin 1 n 0)])
      (unless (= end n) (perform BadJSON)))))

(define-fn (jsonb-to-text [bin : (Ref Bytes)]) -> Bytes #:effects (BadJSON)
  (let ([dst (bytes-with-cap (+ (bytes-len bin) 16))])
    (jsonb-to-text! dst bin)
    dst))

;; ============================================================================
;; Semantic JSONB Operations: `jsonb_has_key` & `jsonb_contains` (`@>`)
;; ============================================================================

(define-fn (jb-bytes-eq-sub? [a : (Ref Bytes)] [aoff : u64] [alen : u64]
                             [b : (Ref Bytes)] [boff : u64] [blen : u64]) -> bool
  (if (!= alen blen)
      #f
      (loop ([i : u64 0]) #:invariant (<= i alen)
        (if (= i alen)
            #t
            (if (!= (bytes-get a (+ aoff i)) (bytes-get b (+ boff i)))
                #f
                (recur (+ i 1)))))))

;; Find value offset for key `key[koff..koff+klen)` in object starting at `obj-pos` (tag byte).
;; Returns 0 if not found, or byte offset (>= 1) of the matching value's tag byte.
(define-fn (jb-object-find [bin : (Ref Bytes)] [obj-pos : u64] [end : u64]
                           [key : (Ref Bytes)] [koff : u64] [klen : u64])
  -> u64 #:effects (BadJSON)
  (when (or (>= obj-pos end) (!= (bytes-get bin obj-pos) JB_OBJECT)) (return 0))
  (let* ([bv (jb-read-uvarint bin (+ obj-pos 1) end)]
         [blen (field bv val)]
         [bstart (field bv next)])
    (when (> blen (- end bstart)) (perform BadJSON))
    (let* ([bend (+ bstart blen)]
           [cv (jb-read-uvarint bin bstart bend)]
           [cnt (field cv val)])
      (loop ([i : u64 0] [q : u64 (field cv next)] [found : u64 0])
        (if (= i cnt)
            found
            (let* ([kv (jb-read-uvarint bin q bend)]
                   [clen (field kv val)]
                   [cstart (field kv next)])
              (when (> clen (- bend cstart)) (perform BadJSON))
              (let* ([vpos (+ cstart clen)]
                     [vnext (jb-skip-val bin vpos bend)]
                     [matched (jb-bytes-eq-sub? bin cstart clen key koff klen)])
                ;; Last duplicate key wins if any
                (recur (+ i 1) vnext (if matched vpos found)))))))))

(define-fn (jsonb-has-key? [bin : (Ref Bytes)] [key : (Ref Bytes)]) -> bool #:effects (BadJSON)
  (let ([n (bytes-len bin)])
    (when (or (< n 2) (!= (bytes-get bin 0) JSONB_MAGIC)) (perform BadJSON))
    (!= (jb-object-find bin 1 n key 0 (bytes-len key)) 0)))

(define-fn (jb-read-num-f64 [bin : (Ref Bytes)] [pos : u64] [end : u64]) -> f64 #:effects (BadJSON)
  (let ([tag (bytes-get bin pos)])
    (if (= tag JB_INT)
        (i64->f64 (jb-zigzag-dec (field (jb-read-uvarint bin (+ pos 1) end) val)))
        (let* ([lv (jb-read-uvarint bin (+ pos 1) end)]
               [dlen (field lv val)]
               [dpos (field lv next)])
          (when (> dlen (- end dpos)) (perform BadJSON))
          (bytes-with-slice #:types (f64) bin
            (lambda ([s : (Ref (Slice u8 n))] [n : u64])
              (if (and (<= dpos n) (<= dlen (- n dpos)))
                  (let-view ([sub (sub-slice s dpos dlen)])
                    (decimal-parse-real sub dlen))
                  0.0)))))))

(define-fn (jb-num-eq? [a : (Ref Bytes)] [apos : u64] [aend : u64]
                       [b : (Ref Bytes)] [bpos : u64] [bend : u64]) -> bool #:effects (BadJSON)
  (let ([atag (bytes-get a apos)]
        [btag (bytes-get b bpos)])
    (if (and (= atag JB_INT) (= btag JB_INT))
        (= (jb-zigzag-dec (field (jb-read-uvarint a (+ apos 1) aend) val))
           (jb-zigzag-dec (field (jb-read-uvarint b (+ bpos 1) bend) val)))
        (f= (jb-read-num-f64 a apos aend) (jb-read-num-f64 b bpos bend)))))

(define-fn (jb-contains-node? [a : (Ref Bytes)] [apos : u64] [aend : u64]
                              [b : (Ref Bytes)] [bpos : u64] [bend : u64]
                              [depth : u64]) -> bool #:effects (BadJSON)
  (when (or (>= apos aend) (>= bpos bend) (> depth JB_MAX_DEPTH)) (perform BadJSON))
  (let ([atag (bytes-get a apos)]
        [btag (bytes-get b bpos)])
    (cond
      [(or (= btag JB_NULL) (= btag JB_FALSE) (= btag JB_TRUE))
       (= atag btag)]
      [(or (= btag JB_INT) (= btag JB_NUM))
       (and (or (= atag JB_INT) (= atag JB_NUM))
            (jb-num-eq? a apos aend b bpos bend))]
      [(= btag JB_STR)
       (if (!= atag JB_STR)
           #f
           (let* ([av (jb-read-uvarint a (+ apos 1) aend)]
                  [bv (jb-read-uvarint b (+ bpos 1) bend)]
                  [alen (field av val)] [astart (field av next)]
                  [blen (field bv val)] [bstart (field bv next)])
             (when (or (> alen (- aend astart)) (> blen (- bend bstart))) (perform BadJSON))
             (jb-bytes-eq-sub? a astart alen b bstart blen)))]
      [(= btag JB_OBJECT)
       (if (!= atag JB_OBJECT)
           #f
           (let* ([bbv (jb-read-uvarint b (+ bpos 1) bend)]
                  [bblen (field bbv val)]
                  [bbstart (field bbv next)])
             (when (> bblen (- bend bbstart)) (perform BadJSON))
             (let* ([bbend (+ bbstart bblen)]
                    [bcv (jb-read-uvarint b bbstart bbend)]
                    [bcnt (field bcv val)])
               (loop ([i : u64 0] [q : u64 (field bcv next)])
                 (if (= i bcnt)
                     #t
                     (let* ([kv (jb-read-uvarint b q bbend)]
                            [klen (field kv val)]
                            [kstart (field kv next)])
                       (when (> klen (- bbend kstart)) (perform BadJSON))
                       (let* ([bvpos (+ kstart klen)]
                              [bvnext (jb-skip-val b bvpos bbend)]
                              [avpos (jb-object-find a apos aend b kstart klen)])
                         (if (and (!= avpos 0)
                                  (jb-contains-node? a avpos aend b bvpos bbend (+ depth 1)))
                             (recur (+ i 1) bvnext)
                             #f))))))))]
      [(= btag JB_ARRAY)
       (if (!= atag JB_ARRAY)
           #f
           (let* ([abv (jb-read-uvarint a (+ apos 1) aend)]
                  [ablen (field abv val)] [abstart (field abv next)]
                  [bbv (jb-read-uvarint b (+ bpos 1) bend)]
                  [bblen (field bbv val)] [bbstart (field bbv next)])
             (when (or (> ablen (- aend abstart)) (> bblen (- bend bbstart))) (perform BadJSON))
             (let* ([abend (+ abstart ablen)]
                    [acv (jb-read-uvarint a abstart abend)]
                    [acnt (field acv val)] [afirst (field acv next)]
                    [bbend (+ bbstart bblen)]
                    [bcv (jb-read-uvarint b bbstart bbend)]
                    [bcnt (field bcv val)])
               ;; Every element of B must be contained by at least one element of A
               (loop ([bi : u64 0] [bq : u64 (field bcv next)])
                 (if (= bi bcnt)
                     #t
                     (let* ([bnext (jb-skip-val b bq bbend)]
                            [found (loop ([ai : u64 0] [aq : u64 afirst])
                                     (if (= ai acnt)
                                         #f
                                         (let ([anext (jb-skip-val a aq abend)])
                                           (if (jb-contains-node? a aq abend b bq bbend (+ depth 1))
                                               #t
                                               (recur (+ ai 1) anext)))))])
                       (if found (recur (+ bi 1) bnext) #f)))))))]
      [else (perform BadJSON)])))

(define-fn (jsonb-contains? [a : (Ref Bytes)] [b : (Ref Bytes)]) -> bool #:effects (BadJSON)
  (let ([an (bytes-len a)]
        [bn (bytes-len b)])
    (when (or (< an 2) (!= (bytes-get a 0) JSONB_MAGIC)
              (< bn 2) (!= (bytes-get b 0) JSONB_MAGIC))
      (perform BadJSON))
    (jb-contains-node? a 1 an b 1 bn 0)))
