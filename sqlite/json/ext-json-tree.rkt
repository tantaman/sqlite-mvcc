#lang bedrock

;; Nodes live in one growable vector. All links are one-based indices, so
;; vector growth never invalidates an in-progress parse or path traversal.
;; A zero link means missing, distinct from a node with JSON type null.
;; Leaf text and object keys are ranges into one contiguous byte buffer.
(require bedrock/std/vec bedrock/std/bytes-sugar
         "../common/bytes.rkt" "../common/decimal.rkt" "ext-values.rkt" "../common/ext-syntax.rkt" "ext-json-string.rkt")
(provide JsonNode jt-null jt-false jt-true jt-int jt-real jt-string jt-array jt-object
         json-empty json-node json-store! json-alloc! json-set-next! json-link!
         json-parse! json-valid? json-emit! json-result! json-type!)

(define-fn (jt-null) -> u8 #:inline always 0)
(define-fn (jt-false) -> u8 #:inline always 1)
(define-fn (jt-true) -> u8 #:inline always 2)
(define-fn (jt-int) -> u8 #:inline always 3)
(define-fn (jt-real) -> u8 #:inline always 4)
(define-fn (jt-string) -> u8 #:inline always 5)
(define-fn (jt-array) -> u8 #:inline always 6)
(define-fn (jt-object) -> u8 #:inline always 7)

;; Container first/last are child links. Scalar first/last delimit a
;; half-open byte range including any quotes.
(define-struct JsonNode #:layout c
  [tag : u8] [escaped : bool] [key : JsonString] [next : u64]
  [first : u64] [last : u64] [count : u64])

(define-fn (json-empty [tag : u8]) -> JsonNode #:inline always
  (JsonNode tag #f (JsonString 0 0 #f) 0 0 0 0))

(define-fn (json-node [nodes : (Ref (Vec JsonNode))] [id : u64]) -> JsonNode #:inline always
  (vec-with-slice #:types (JsonNode JsonNode) nodes
    (lambda ([s : (Ref (Slice JsonNode n))] [n : u64])
      (if (and (> id 0) (<= id n)) (slice-ref s (- id 1)) (json-empty (jt-null))))))

(define-fn (json-store! [nodes : (Mut (Vec JsonNode))] [id : u64] [v : JsonNode]) -> Unit #:inline always
  (let ([_ok (vec-set! nodes (- id 1) v)]) (void)))

(define-fn (json-alloc! [nodes : (Mut (Vec JsonNode))] [v : JsonNode]) -> u64 #:inline always
  (vec-push! nodes v)
  (vec-len nodes))

(define-fn (json-set-next! [nodes : (Mut (Vec JsonNode))] [id : u64] [next : u64]) -> Unit
  #:inline always
  (vec-with-mut #:types (JsonNode Unit) nodes (- id 1)
    (lambda ([v : (Mut JsonNode)]) (set-field! v next next)) (void)))

(define-fn (json-link! [nodes : (Mut (Vec JsonNode))] [parent : (Mut JsonNode)] [id : u64]) -> Unit
  (if (= (field parent last) 0)
      (set-field! parent first id)
      (json-set-next! nodes (field parent last) id))
  (set-field! parent last id)
  (set-field! parent count (+ (field parent count) 1)))

(define-fn (json-skip [src : (Ref (Slice u8 src-len))] [src-len : u64] [start : u64]) -> u64 #:inline always
  (loop ([i : u64 start])
    (if (byte-in? (ext-at src src-len i) " \r\n\t") (recur (+ i 1)) i)))

(define-fn (json-digits [src : (Ref (Slice u8 src-len))] [src-len : u64] [start : u64]) -> u64 #:effects (BadJSON)
  (unless (ext-digit? (ext-at src src-len start)) (perform BadJSON))
  (loop ([i : u64 (+ start 1)])
    (if (ext-digit? (ext-at src src-len i)) (recur (+ i 1)) i)))

;; Defer numeric conversion until a scalar is actually requested by SQL.
;; This also retains -0, trailing fractional zeros, and exact exponent spelling.
(define-fn (json-number [src : (Ref (Slice u8 src-len))] [src-len : u64] [at : u64]) -> JsonNode #:effects (BadJSON)
  (let* ([p (if (= (ext-at src src-len at) 45) (+ at 1) at)]
         [i (if (= (ext-at src src-len p) 48) (+ p 1) (json-digits src src-len p))]
         [j (if (= (ext-at src src-len i) 46) (json-digits src src-len (+ i 1)) i)]
         [k (if (byte-in? (ext-at src src-len j) "eE")
                (json-digits src src-len (+ j (if (byte-in? (ext-at src src-len (+ j 1)) "+-") 2 1))) j)])
    (JsonNode (if (= i k) (jt-int) (jt-real)) #f (JsonString 0 0 #f) 0 at k 0)))

(define-fn (json-atom [src : (Ref (Slice u8 src-len))] [src-len : u64] [at : u64]) -> JsonNode #:effects (BadJSON)
  (let ([c (ext-at src src-len at)] [key (JsonString 0 0 #f)])
    (cond
      [(= c 34)
       (let ([str (json-string src src-len at)])
         (JsonNode (jt-string) (field str escaped) key 0 at (json-string-end str) 0))]
      [(or (= c 45) (ext-digit? c)) (json-number src src-len at)]
      [(lit-at? src src-len at "true") (JsonNode (jt-true) #f key 0 at (+ at 4) 0)]
      [(lit-at? src src-len at "false") (JsonNode (jt-false) #f key 0 at (+ at 5) 0)]
      [(lit-at? src src-len at "null") (JsonNode (jt-null) #f key 0 at (+ at 4) 0)]
      [else (perform BadJSON)])))

(define-struct JsonParsed #:layout c [id : u64] [end : u64])

;; One strict RFC 8259 parser handles documents, embedded JSON values and
;; validation. Validation performs the same grammar and depth checks but
;; does not allocate a tree. A comma always requires another value.
(define-fn (json-value! [nodes : (Mut (Vec JsonNode))] [src : (Ref (Slice u8 src-len))] [src-len : u64]
                        [at : u64] [depth : u64] [key : JsonString] [build : bool])
  -> JsonParsed #:effects (BadJSON)
  (let* ([c (ext-at src src-len at)] [obj (= c 123)])
    (if (or obj (= c 91))
        (begin
          (when (>= depth 256) (perform BadJSON))
          (let* ([close : u8 (if obj 125 93)]
                 [parent (json-empty (if obj (jt-object) (jt-array)))]
                 [p (json-skip src src-len (+ at 1))]
                 [end (if (= (ext-at src src-len p) close) (+ p 1)
                          (loop ([i : u64 p])
                            (let* ([label (if obj (json-string src src-len i) (JsonString 0 0 #f))]
                                   [start (if obj
                                              (let ([colon (json-skip src src-len (json-string-end label))])
                                                (unless (= (ext-at src src-len colon) 58) (perform BadJSON))
                                                (json-skip src src-len (+ colon 1))) i)]
                                   [child (json-value! nodes src src-len start (+ depth 1) label build)]
                                   [j (json-skip src src-len (field child end))]
                                   [sep (ext-at src src-len j)])
                              (when build (json-link! nodes parent (field child id)))
                              (cond [(= sep close) (+ j 1)]
                                    [(= sep 44) (recur (json-skip src src-len (+ j 1)))]
                                    [else (perform BadJSON)]))))])
            (set-field! parent key key)
            (JsonParsed (if build (json-alloc! nodes parent) 0) end)))
        (let ([atom (json-atom src src-len at)])
          (set-field! atom key key)
          (JsonParsed (if build (json-alloc! nodes atom) 0) (field atom last))))))

(define-fn (json-document! [nodes : (Mut (Vec JsonNode))] [src : (Ref (Slice u8 src-len))] [src-len : u64]
                           [start : u64] [build : bool]) -> u64 #:effects (BadJSON)
  (let ([v (json-value! nodes src src-len (json-skip src src-len start) 0 (JsonString 0 0 #f) build)])
    (unless (= (json-skip src src-len (field v end)) src-len) (perform BadJSON))
    (field v id)))

(define-fn (json-parse! [nodes : (Mut (Vec JsonNode))] [src : (Ref (Slice u8 src-len))] [src-len : u64] [start : u64])
  -> u64 #:effects (BadJSON)
  (json-document! nodes src src-len start #t))

(define-fn (json-valid? [src : (Ref (Slice u8 src-len))] [src-len : u64]) -> bool
  (let ([nodes (vec-new #:types (JsonNode))])
    (handle (let ([_id (json-document! nodes src src-len 0 #f)]) #t)
      [(BadJSON) #f])))

;; A generated path can be much deeper than a parsed document. Keep an
;; explicit stack of open containers to avoid recursive serialization.
(define-struct JsonFrame #:layout c [next : u64] [object : bool])

(define-fn (json-emit! [dst : (Mut Bytes)] [nodes : (Ref (Vec JsonNode))]
                       [src : (Ref (Slice u8 src-len))] [src-len : u64] [root : u64]) -> Unit
  (let ([stack (vec-new #:types (JsonFrame))])
    (loop ([id : u64 root] [obj : bool #f] [closing : bool #f])
      (if closing
          (match (vec-pop! stack)
            [(VecNone) (void)]
            [(VecSome f)
             (if (= (field f next) 0)
                 (begin
                   (bytes-push! dst (if (field f object) 125 93))
                   (recur 0 #f #t))
                 (begin
                   (bytes-push! dst 44)
                   (recur (field f next) (field f object) #f)))])
          (let* ([v (json-node nodes id)] [tag (field v tag)]
                 [container (or (= tag (jt-object)) (= tag (jt-array)))])
            (when (!= id root)
              (vec-push! stack (JsonFrame (field v next) obj))
              (when obj
                (let ([key (field v key)])
                  (json-append-range! dst src src-len (- (field key off) 1) (+ (field key len) 2))
                  (bytes-push! dst 58))))
            (if container
                (let ([object (= tag (jt-object))])
                  (bytes-push! dst (if object 123 91))
                  (if (= (field v first) 0)
                      (begin (bytes-push! dst (if object 125 93)) (recur 0 #f #t))
                      (recur (field v first) object #f)))
                (begin
                  (if (= id 0) (put-lit! dst "null")
                      (json-append-range! dst src src-len (field v first) (- (field v last) (field v first))))
                  (recur 0 #f #t))))))))

(define-fn (json-result! [out : (Mut SqlResultCell)] [nodes : (Ref (Vec JsonNode))]
                         [src : (Ref (Slice u8 src-len))] [src-len : u64] [id : u64] [quoted : bool] [subtype : bool]) -> Unit
  (when (!= id 0)
    (let* ([v (json-node nodes id)] [tag (field v tag)]
           [off (field v first)] [len (- (field v last) off)])
      (cond
        [(or quoted (= tag (jt-array)) (= tag (jt-object)))
         (let ([dst (bytes-empty)])
           (json-emit! dst nodes src src-len id)
           (ext-text! out dst subtype))]
        [(= tag (jt-null)) (void)]
        [(= tag (jt-true)) (ext-int! out 1)]
        [(= tag (jt-false)) (ext-int! out 0)]
        [(= tag (jt-string))
         (let ([dst (json-decode src src-len (JsonString (+ off 1) (- len 2) (field v escaped)))])
           (ext-text! out dst #f))]
        [else
         (when (and (<= off src-len) (<= len (- src-len off)))
           (let-view ([number (sub-slice src off len)])
             (var ([i : i64 0])
               (if (and (= tag (jt-int)) (!= (decimal-strict-int! number len i) 0))
                   (ext-int! out i)
                   (ext-real! out (decimal-parse-real number len))))))]))))

(define-fn (json-type! [out : (Mut SqlResultCell)] [v : JsonNode]) -> Unit
  (let* ([tag (field v tag)]
         [name (cond [(= tag (jt-null)) (bytes-lit "null")]
                     [(= tag (jt-false)) (bytes-lit "false")]
                     [(= tag (jt-true)) (bytes-lit "true")]
                     [(= tag (jt-int)) (bytes-lit "integer")]
                     [(= tag (jt-real)) (bytes-lit "real")]
                     [(= tag (jt-string)) (bytes-lit "text")]
                     [(= tag (jt-array)) (bytes-lit "array")]
                     [else (bytes-lit "object")])])
    (ext-text! out name #f)))
