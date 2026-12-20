#lang bedrock

;; Paths and RFC 7396 merge patches share the object-key comparison, append
;; and unlink operations. They edit links in the parsed document. Discarded
;; subtrees are reclaimed when the owning vector goes out of scope.
(require bedrock/std/vec "../common/bytes.rkt" "../common/ext-syntax.rkt" "ext-values.rkt"
         "ext-json-string.rkt" "ext-json-tree.rkt")
(provide JsonStep json-path! json-lookup json-arrow-index json-arrow-label
         json-edit! json-merge!)

(define-fn (jp-key) -> u8 #:inline always 0)
(define-fn (jp-index) -> u8 #:inline always 1)
(define-fn (jp-append) -> u8 #:inline always 2)
(define-fn (jp-reverse) -> u8 #:inline always 3)

(define-struct JsonStep #:layout c [kind : u8] [index : u64] [key : JsonString])
(define-struct JsonFound #:layout c [id : u64] [prev : u64] [append : bool])

(define-fn (json-path-slot [steps : (Ref (Vec JsonStep))] [i : u64]) -> JsonStep #:inline always
  (vec-with-slice #:types (JsonStep JsonStep) steps
    (lambda ([s : (Ref (Slice JsonStep n))] [n : u64])
      (if (< i n) (slice-ref s i)
          (JsonStep (jp-reverse) 0 (JsonString 0 0 #f))))))

(define-fn (json-path-label! [steps : (Mut (Vec JsonStep))] [path : (Ref (Slice u8 path-len))] [path-len : u64] [p : u64])
  -> u64 #:effects (BadJSON)
  (if (= (ext-at path path-len p) 34)
      (let ([key (json-string path path-len p)])
        (vec-push! steps (JsonStep (jp-key) 0 key))
        (json-string-end key))
      (let ([end (loop ([i : u64 p])
                   (if (byte-in? (ext-at path path-len i) ".[]\"\0") i (recur (+ i 1))))])
        (when (= end p) (perform BadJSON))
        (vec-push! steps (JsonStep (jp-key) 0 (JsonString p (- end p) #f)))
        end)))

(define-fn (json-path-index! [steps : (Mut (Vec JsonStep))] [path : (Ref (Slice u8 path-len))] [path-len : u64] [p : u64])
  -> u64 #:effects (BadJSON)
  (let* ([from-end (= (ext-at path path-len p) 35)] [key (JsonString 0 0 #f)])
    (if (and from-end (= (ext-at path path-len (+ p 1)) 93))
        (begin (vec-push! steps (JsonStep (jp-append) 0 key)) (+ p 2))
        (let ([start (if from-end (+ p 2) p)])
          (when (and from-end (!= (ext-at path path-len (+ p 1)) 45)) (perform BadJSON))
          (unless (ext-digit? (ext-at path path-len start)) (perform BadJSON))
          (loop ([i : u64 start] [index : u64 0])
            (let ([c (ext-at path path-len i)])
              (cond
                [(ext-digit? c)
                 (let ([d (zext u64 (- c 48))])
                   ;; Oversized indices must miss, including after wraparound.
                   (recur (+ i 1) (if (> index (/ (- #xffffffffffffffff d) 10))
                                      #xffffffffffffffff (+ (* index 10) d))))]
                [(= c 93)
                 (vec-push! steps (JsonStep (if from-end (jp-reverse) (jp-index)) index key))
                 (+ i 1)]
                [else (perform BadJSON)])))))))

;; Parse all steps even if the first misses. An invalid suffix is an error.
(define-fn (json-path! [steps : (Mut (Vec JsonStep))] [path : (Ref (Slice u8 path-len))] [path-len : u64])
  -> Unit #:effects (BadJSON)
  (unless (= (ext-at path path-len 0) 36) (perform BadJSON))
  (loop ([i : u64 1])
    (when (< i path-len)
      (let ([c (ext-at path path-len i)])
        (cond [(= c 46) (recur (json-path-label! steps path path-len (+ i 1)))]
              [(= c 91) (recur (json-path-index! steps path path-len (+ i 1)))]
              [else (perform BadJSON)])))))

(define-fn (json-find-key [nodes : (Ref (Vec JsonNode))] [src : (Ref (Slice u8 src-len))] [src-len : u64]
                          [parent : JsonNode] [path : (Ref (Slice u8 path-len))] [path-len : u64] [key : JsonString]) -> JsonFound
  (loop ([id : u64 (field parent first)] [prev : u64 0])
    (if (= id 0) (JsonFound 0 prev #t)
        (let ([v (json-node nodes id)])
          (if (json-same-label? src src-len (field v key) path path-len key)
              (JsonFound id prev #f)
              (recur (field v next) id))))))

(define-fn (json-find [nodes : (Ref (Vec JsonNode))] [src : (Ref (Slice u8 src-len))] [src-len : u64] [id : u64]
                      [path : (Ref (Slice u8 path-len))] [path-len : u64] [step : JsonStep]) -> JsonFound
  (let* ([v (json-node nodes id)] [tag (field v tag)] [kind (field step kind)]
         [count (field v count)] [i (field step index)])
    (cond
      [(and (= kind (jp-key)) (= tag (jt-object)))
       (json-find-key nodes src src-len v path path-len (field step key))]
      [(or (!= tag (jt-array)) (= kind (jp-key))) (JsonFound 0 0 #f)]
      [(or (= kind (jp-append)) (and (= kind (jp-index)) (= i count)))
       (JsonFound 0 (field v last) #t)]
      [(if (= kind (jp-index)) (>= i count) (or (> i count) (= i 0))) (JsonFound 0 0 #f)]
      [else
       (let ([index (if (= kind (jp-index)) i (- count i))])
         (loop ([pos : u64 0] [current : u64 (field v first)] [prev : u64 0])
           (if (= pos index) (JsonFound current prev #f)
               (recur (+ pos 1) (field (json-node nodes current) next) current))))])))

(define-fn (json-lookup [nodes : (Ref (Vec JsonNode))] [src : (Ref (Slice u8 src-len))] [src-len : u64] [root : u64]
                        [path : (Ref (Slice u8 path-len))] [path-len : u64] [steps : (Ref (Vec JsonStep))]) -> u64
  (loop ([i : u64 0] [id : u64 root])
    (if (or (= id 0) (= i (vec-len steps))) id
        (recur (+ i 1) (field (json-find nodes src src-len id path path-len (json-path-slot steps i)) id)))))

;; The arrow operator treats an integer as an index and any text not
;; beginning with $ as a single literal key, even when it contains dots.
(define-fn (json-arrow-index [nodes : (Ref (Vec JsonNode))] [src : (Ref (Slice u8 src-len))] [src-len : u64]
                             [root : u64] [index : i64]) -> u64
  (let ([step (JsonStep (if (< index 0) (jp-reverse) (jp-index)) (ext-mag index)
                        (JsonString 0 0 #f))])
    (field (json-find nodes src src-len root src src-len step) id)))

(define-fn (json-arrow-label [nodes : (Ref (Vec JsonNode))] [src : (Ref (Slice u8 src-len))] [src-len : u64]
                             [root : u64] [path : (Ref (Slice u8 path-len))] [path-len : u64]) -> u64
  (let ([step (JsonStep (jp-key) 0 (JsonString 0 path-len #f))])
    (field (json-find nodes src src-len root path path-len step) id)))

;; Store a newly created key in the document with JSON escaping. Original
;; object keys retain their exact spelling when their values are replaced.
(define-fn (json-new-key! [src : (Mut Bytes)] [path : (Ref (Slice u8 path-len))] [path-len : u64] [step : JsonStep]) -> JsonString
  (if (= (field step kind) (jp-key))
      (let* ([plain (json-decode path path-len (field step key))] [start (bytes-len src)])
        (json-quote! src plain)
        (let ([len (- (- (bytes-len src) start) 2)])
          (JsonString (+ start 1) len (!= len (bytes-len plain)))))
      (JsonString 0 0 #f)))

(define-fn (json-append! [nodes : (Mut (Vec JsonNode))] [parent : u64] [key : JsonString]
                         [id : u64]) -> Unit
  (let ([p (json-node nodes parent)] [child (json-node nodes id)])
    (set-field! child key key)
    (set-field! child next 0)
    (json-store! nodes id child)
    (json-link! nodes p id)
    (json-store! nodes parent p)))

(define-fn (json-replace! [nodes : (Mut (Vec JsonNode))] [id : u64] [new : u64]) -> Unit
  (let ([old (json-node nodes id)] [v (json-node nodes new)])
    (set-field! v key (field old key))
    (set-field! v next (field old next))
    (json-store! nodes id v)))

(define-fn (json-unlink! [nodes : (Mut (Vec JsonNode))] [parent : u64] [found : JsonFound]) -> Unit
  (let* ([p (json-node nodes parent)] [prev (field found prev)]
         [next (field (json-node nodes (field found id)) next)])
    (if (= prev 0) (set-field! p first next) (json-set-next! nodes prev next))
    (when (= next 0) (set-field! p last prev))
    (set-field! p count (- (field p count) 1))
    (json-store! nodes parent p)))

;; Build the missing suffix from the leaf upwards. Only [0] and [#] can
;; create the first element of a new array. An impossible suffix is a no-op.
(define-fn (json-build-tail! [nodes : (Mut (Vec JsonNode))] [src : (Mut Bytes)]
                             [path : (Ref (Slice u8 path-len))] [path-len : u64] [steps : (Ref (Vec JsonStep))]
                             [start : u64] [leaf : u64]) -> u64
  (loop ([i : u64 (vec-len steps)] [id : u64 leaf])
    (if (= i start) id
        (let* ([step (json-path-slot steps (- i 1))] [kind (field step kind)])
          (if (or (= kind (jp-reverse)) (and (= kind (jp-index)) (!= (field step index) 0)))
              0
              (let* ([tag (if (= kind (jp-key)) (jt-object) (jt-array))]
                     [parent (json-alloc! nodes (json-empty tag))]
                     [key (json-new-key! src path path-len step)])
                (json-append! nodes parent key id)
                (recur (- i 1) parent)))))))

(define-fn (json-edit! [nodes : (Mut (Vec JsonNode))] [src : (Mut Bytes)] [root : u64]
                       [path : (Ref (Slice u8 path-len))] [path-len : u64] [steps : (Ref (Vec JsonStep))]
                       [mode : i32] [leaf : u64]) -> u64
  (let ([len (vec-len steps)] [insert (= mode (ext-id json_insert))]
        [remove (= mode (ext-id json_remove))] [replace (= mode (ext-id json_replace))])
    (cond
      [(= root 0) 0]
      [(= len 0) (if insert root leaf)]
      [else
       (loop ([i : u64 0] [parent : u64 root])
         (let* ([step (json-path-slot steps i)] [found (let-view ([(buf len) (bytes-slice src)])
                           (json-find nodes buf len parent path path-len step))]
                [id (field found id)])
           (cond
             [(= id 0)
              (when (and (field found append) (not remove) (not replace))
                (let ([tail (json-build-tail! nodes src path path-len steps (+ i 1) leaf)])
                  (when (!= tail 0)
                    (let ([key (json-new-key! src path path-len step)])
                      (json-append! nodes parent key tail)))))
              root]
             [(< (+ i 1) len) (recur (+ i 1) id)]
             [remove (json-unlink! nodes parent found) root]
             [insert root]
             [else (json-replace! nodes id leaf) root])))])))

;; RFC 7396. Both inputs have already passed the parser's nesting bound.
;; A non-object patch can donate its subtree. Snapshot its sibling link
;; before appending it to the target. NULL deletes all matching keys.
(define-fn (json-merge! [nodes : (Mut (Vec JsonNode))] [src : (Ref (Slice u8 src-len))] [src-len : u64]
                        [target : u64] [patch : u64]) -> u64
  (let ([p (json-node nodes patch)])
    (if (!= (field p tag) (jt-object))
        (if (= target 0) patch (begin (json-replace! nodes target patch) target))
        (let ([root (if (= target 0) (json-alloc! nodes (json-empty (jt-object))) target)])
          (when (!= (field (json-node nodes root) tag) (jt-object))
            (let ([empty (json-alloc! nodes (json-empty (jt-object)))])
              (json-replace! nodes root empty)))
          (loop ([item : u64 (field p first)])
            (when (!= item 0)
              (let* ([v (json-node nodes item)] [key (field v key)]
                     [found (json-find-key nodes src src-len (json-node nodes root) src src-len key)])
                (if (= (field v tag) (jt-null))
                    (loop ([hit : JsonFound found])
                      (when (!= (field hit id) 0)
                        (json-unlink! nodes root hit)
                        (recur (json-find-key nodes src src-len (json-node nodes root) src src-len key))))
                    (let ([merged (json-merge! nodes src src-len (field found id) item)])
                      (when (= (field found id) 0) (json-append! nodes root key merged))))
                (recur (field v next)))))
          root))))
