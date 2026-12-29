#lang bedrock

;; SQL JSON1 & JSONB constructors, accessors and modifiers.
;; Both J (JSON text) and b (binary JSONB) subtypes contribute JSON structure
;; without double-escaping. Ordinary text values are always quoted.
(require bedrock/std/vec bedrock/std/bytes-sugar
         "../common/bytes.rkt" "../common/sql-cell.rkt" "../common/ext-syntax.rkt" "ext-values.rkt"
         "ext-json-string.rkt" "ext-json-tree.rkt" "ext-json-path.rkt" "ext-jsonb.rkt")
(provide ext-json! json-each! JsonCheckInterrupt ext-json-valid? ext-jsonb-valid? ext-json-to-jsonb! ext-jsonb-to-text!)

(define-effect JsonBlob #:abort)
(define-effect JsonLabel #:abort)
(define-effect BadPath #:abort)
(define-effect NullPath #:abort)
(define-effect (JsonCheckInterrupt) -> bool #:call)

(define-fn (json-is-jsonb? [a : (Ref SqlResultCell)]) -> bool #:inline always
  (and (= (field a tag) 4) (= (field a subtype) JSONB_SUBTYPE)))

(define-fn (json-arg-to-text [a : (Ref SqlResultCell)]) -> Bytes #:effects (BadJSON)
  (if (json-is-jsonb? a)
      (let ([src (ext-to-text a)]) (jsonb-to-text src))
      (ext-to-text a)))

(define-fn (json-arg-to-jsonb [a : (Ref SqlResultCell)]) -> Bytes #:effects (BadJSON)
  (let ([src (ext-to-text a)])
    (if (json-is-jsonb? a)
        (begin
          (unless (jsonb-valid? src) (perform BadJSON))
          src)
        (jsonb-from-text src))))

(define-fn (json-emit-jsonb! [out : (Mut SqlResultCell)] [nodes : (Ref (Vec JsonNode))]
                             [src : (Ref (Slice u8 src-len))] [src-len : u64] [id : u64]) -> Unit
  #:effects (BadJSON)
  (when (!= id 0)
    (let ([sbuf (bytes-from-slice src src-len)]
          [dst (bytes-with-cap 32)])
      (bytes-push! dst JSONB_MAGIC)
      (jsonb-encode-node! dst nodes sbuf id 0)
      (ext-blob! out dst JSONB_SUBTYPE))))

(define-fn (json-arg-quoted! [dst : (Mut Bytes)] [a : (Ref SqlResultCell)]) -> Unit
  (ext-with-text #:types (Unit) a
    (lambda ([s : (Ref (Slice u8 n))] [n : u64]) (json-quote-slice! dst s n))))

(define-fn (json-hex-nibble [n : u8]) -> u8 #:inline always
  (if (< n 10) (+ n 48) (+ n 87)))

(define-fn (json-put-uuid! [dst : (Mut Bytes)] [src : (Ref (Slice u8 slen))] [slen : u64]) -> Unit
  (bytes-push! dst 34)
  (loop ([i : u64 0]) #:invariant (<= i 16)
    (when (< i 16)
      (when (or (= i 4) (= i 6) (= i 8) (= i 10))
        (bytes-push! dst 45))
      (let ([b (if (< i slen) (slice-ref src i) 0)])
        (bytes-push! dst (json-hex-nibble (shr b 4)))
        (bytes-push! dst (json-hex-nibble (bitand b 15))))
      (recur (+ i 1))))
  (bytes-push! dst 34))

(define-fn (json-arr-be32 [src : (Ref (Slice u8 n))] [n : u64] [off : u64]) -> u64 #:inline always
  (if (and (<= off n) (<= 4 (- n off)))
      (bitor (shl (zext u64 (slice-ref src off)) 24)
             (bitor (shl (zext u64 (slice-ref src (+ off 1))) 16)
                    (bitor (shl (zext u64 (slice-ref src (+ off 2))) 8)
                           (zext u64 (slice-ref src (+ off 3))))))
      0))

(define-fn (json-arr-be64 [src : (Ref (Slice u8 n))] [n : u64] [off : u64]) -> u64 #:inline always
  (bitor (shl (json-arr-be32 src n off) 32)
         (json-arr-be32 src n (+ off 4))))

(define-fn (json-put-array! [dst : (Mut Bytes)] [src : (Ref (Slice u8 slen))] [slen : u64] [depth : u64]) -> Unit
  #:effects (JsonBlob)
  (when (or (> depth 64) (< slen 6))
    (perform JsonBlob))
  (when (!= (slice-ref src 0) 1)
    (perform JsonBlob))
  (let ([cnt (json-arr-be32 src slen 2)])
    (bytes-push! dst 91)
    (loop ([i : u64 0] [pos : u64 6]) #:invariant (<= pos slen)
      (when (< i cnt)
        (when (> i 0) (bytes-push! dst 44))
        (when (< (- slen pos) 2) (perform JsonBlob))
        (let ([et (slice-ref src pos)]
              [es (slice-ref src (+ pos 1))]
              [p  (+ pos 2)])
          (let ([next-pos
                 (cond
                   [(= et 5)
                    (put-lit! dst "null")
                    p]
                   [(= et 1)
                    (when (< (- slen p) 8) (perform JsonBlob))
                    (let ([iv (zext i64 (json-arr-be64 src slen p))])
                      (if (= es 66)
                          (if (!= iv 0) (put-lit! dst "true") (put-lit! dst "false"))
                          (begin
                            (when (< iv 0) (bytes-push! dst 45))
                            (ext-uint! dst (ext-mag iv) 1))))
                    (+ p 8)]
                   [(= et 2)
                    (when (< (- slen p) 8) (perform JsonBlob))
                    (let ([r (bits->f64 (json-arr-be64 src slen p))])
                      (if (f-nan? r)
                          (put-lit! dst "null")
                          (if (= (f64->bits (ext-abs r)) #x7ff0000000000000)
                              (begin (when (f< r 0.0) (bytes-push! dst 45)) (put-lit! dst "9.0e+999"))
                              (let ([text (ext-real-text r)]) (bytes-append! dst text)))))
                    (+ p 8)]
                   [(= et 3)
                    (let ([p2 (if (= es 69)
                                  (begin
                                    (when (< (- slen p) 8) (perform JsonBlob))
                                    (+ p 8))
                                  p)])
                      (when (< (- slen p2) 4) (perform JsonBlob))
                      (let ([blen (json-arr-be32 src slen p2)]
                            [p3   (+ p2 4)])
                        (when (or (> p3 slen) (> blen (- slen p3))) (perform JsonBlob))
                        (let-view ([sub (sub-slice src p3 blen)])
                          (if (= es 74)
                              (let ([nodes (vec-new #:types (JsonNode))])
                                (handle
                                  (let ([root (json-parse! nodes sub blen 0)]) (json-emit! dst nodes sub blen root))
                                  [(BadJSON) (json-quote-slice! dst sub blen)]))
                              (json-quote-slice! dst sub blen)))
                        (+ p3 blen)))]
                   [(= et 4)
                    (when (< (- slen p) 4) (perform JsonBlob))
                    (let ([blen (json-arr-be32 src slen p)]
                          [p2   (+ p 4)])
                      (when (or (> p2 slen) (> blen (- slen p2))) (perform JsonBlob))
                      (let-view ([sub (sub-slice src p2 blen)])
                        (cond
                          [(and (= es 85) (= blen 16)) (json-put-uuid! dst sub blen)]
                          [(= es JSONB_SUBTYPE)
                           (let ([jb (bytes-from-slice sub blen)])
                             (handle (jsonb-to-text! dst jb)
                               [(BadJSON) (perform JsonBlob)]))]
                          [(= es 65) (json-put-array! dst sub blen (+ depth 1))]
                          [else (perform JsonBlob)]))
                      (+ p2 blen))]
                   [else (perform JsonBlob) p])])
            (when (> next-pos slen) (perform JsonBlob))
            (recur (+ i 1) next-pos)))))
    (bytes-push! dst 93)))

(define-fn (json-put-arg! [dst : (Mut Bytes)] [a : (Ref SqlResultCell)]) -> Unit #:effects (JsonBlob)
  (let ([kind (field a tag)]
        [sub  (field a subtype)])
    (cond
      [(= kind 4)
       (cond
         [(= sub 85)
          (let-view ([(src slen) (sql-cell-bytes a)]) (json-put-uuid! dst src slen))]
         [(= sub JSONB_SUBTYPE)
          (let ([jb (ext-to-text a)])
            (handle (jsonb-to-text! dst jb)
              [(BadJSON) (perform JsonBlob)]))]
         [(= sub 65)
          (let-view ([(src slen) (sql-cell-bytes a)]) (json-put-array! dst src slen 0))]
         [else (perform JsonBlob)])]
      [(= kind 3)
       (if (= sub 74)
           (let-view ([(src src-len) (ext-slice a)])
             (let ([nodes (vec-new #:types (JsonNode))])
               (handle
                 (let ([root (json-parse! nodes src src-len 0)]) (json-emit! dst nodes src src-len root))
                 [(BadJSON) (json-quote-slice! dst src src-len)])))
           (json-arg-quoted! dst a))]
      [(= kind 1)
       (if (= sub 66)
           (if (!= (field a i) 0)
               (put-lit! dst "true")
               (put-lit! dst "false"))
           (let ([v (field a i)])
             (when (< v 0) (bytes-push! dst 45))
             (ext-uint! dst (ext-mag v) 1)))]
      [(and (= kind 2) (not (f-nan? (field a f))))
       (let ([r (field a f)])
         (if (= (f64->bits (ext-abs r)) #x7ff0000000000000)
             (begin (when (f< r 0.0) (bytes-push! dst 45)) (put-lit! dst "9.0e+999"))
             (let ([text (ext-real-text r)]) (bytes-append! dst text))))]
      [else (put-lit! dst "null")])))

(define-fn (json-construct! [id : i32] [args : (Ref (Slice SqlResultCell n))] [n : u64]
                            [out : (Mut SqlResultCell)]) -> Unit #:effects (JsonLabel JsonBlob BadJSON)
  (let ([dst (bytes-empty)]
        [obj (or (= id (ext-id json_object)) (= id (ext-id jsonb_object)))]
        [as-jsonb (or (= id (ext-id jsonb_array)) (= id (ext-id jsonb_object)))])
    (if (= id (ext-id json_quote))
        (let-view ([a (ext-arg args n 0)]) (json-put-arg! dst a))
        (begin
          (bytes-push! dst (if obj 123 91))
          (loop ([i : u64 0])
            (when (< i n)
              (when (> i 0) (bytes-push! dst 44))
              (when obj
                (let-view ([key (slice-at args i)])
                  (unless (= (field key tag) 3) (perform JsonLabel))
                  (json-arg-quoted! dst key)
                  (bytes-push! dst 58)))
              (let ([j (if obj (+ i 1) i)])
                (let-view ([a (ext-arg args n j)]) (json-put-arg! dst a))
                (recur (+ j 1)))))
          (bytes-push! dst (if obj 125 93))))
    (if as-jsonb
        (let ([jb (jsonb-from-text dst)])
          (ext-blob! out jb JSONB_SUBTYPE))
        (ext-text! out dst #t))))

(define-fn (json-read-path! [steps : (Mut (Vec JsonStep))] [path : (Ref (Slice u8 path-len))] [path-len : u64]
                            [err : (Mut (Slice u8 cap))] [cap : u64]) -> Unit #:effects (BadPath)
  (handle (json-path! steps path path-len)
    [(BadJSON)
     (let* ([msg (bytes-lit "bad JSON path: '")]
            [len (loop ([i : u64 0])
                   (if (and (< i 64) (!= (ext-at path path-len i) 0)) (recur (+ i 1)) i))])
       (json-append-range! msg path path-len 0 len)
       (bytes-push! msg 39)
       (let ([_rc (ext-error! err cap msg)]) (perform BadPath)))]))

(define-fn (json-find-arg [nodes : (Ref (Vec JsonNode))] [src : (Ref (Slice u8 src-len))] [src-len : u64] [root : u64]
                          [a : (Ref SqlResultCell)] [arrow : bool]
                          [err : (Mut (Slice u8 cap))] [cap : u64]) -> u64 #:effects (BadPath)
  (cond
    [(= (field a tag) 5) 0]
    [(and arrow (= (field a tag) 1)) (json-arrow-index nodes src src-len root (field a i))]
    [else
     (let-view ([(path path-len) (ext-slice a)])
       (if (and arrow (!= (ext-at path path-len 0) 36))
           (json-arrow-label nodes src src-len root path path-len)
           (let ([steps (vec-new #:types (JsonStep))])
             (json-read-path! steps path path-len err cap)
             (json-lookup nodes src src-len root path path-len steps))))]))

(define-fn (json-extract-many! [nodes : (Ref (Vec JsonNode))] [src : (Ref (Slice u8 src-len))] [src-len : u64] [root : u64]
                               [args : (Ref (Slice SqlResultCell n))] [n : u64] [out : (Mut SqlResultCell)]
                               [as-jsonb : bool]
                               [err : (Mut (Slice u8 cap))] [cap : u64]) -> Unit
  #:effects (BadPath BadJSON)
  (let ([dst (bytes-empty)])
    (bytes-push! dst 91)
    (loop ([i : u64 1])
      (if (< i n)
          (let-view ([a (slice-at args i)])
            ;; A NULL path makes the entire result NULL. A missing member
            ;; contributes JSON null at only that position in the array.
            (unless (= (field a tag) 5)
              (let ([found (json-find-arg nodes src src-len root a #f err cap)])
                (when (> i 1) (bytes-push! dst 44))
                (json-emit! dst nodes src src-len found)
                (recur (+ i 1)))))
          (begin
            (bytes-push! dst 93)
            (if as-jsonb
                (let ([jb (jsonb-from-text dst)])
                  (ext-blob! out jb JSONB_SUBTYPE))
                (ext-text! out dst #t)))))))

(define-fn (json-edit-op-id [id : i32]) -> i32 #:inline always
  (cond
    [(= id (ext-id jsonb_set))     (ext-id json_set)]
    [(= id (ext-id jsonb_insert))  (ext-id json_insert)]
    [(= id (ext-id jsonb_replace)) (ext-id json_replace)]
    [(= id (ext-id jsonb_remove))  (ext-id json_remove)]
    [else id]))

(define-fn (json-modify! [nodes : (Mut (Vec JsonNode))] [src : (Mut Bytes)] [root : u64]
                         [id : i32] [args : (Ref (Slice SqlResultCell n))] [n : u64] [out : (Mut SqlResultCell)]
                         [as-jsonb : bool]
                         [err : (Mut (Slice u8 cap))] [cap : u64]) -> Unit
  #:effects (BadJSON BadPath JsonBlob NullPath)
  (let* ([op-id (json-edit-op-id id)]
         [remove (= op-id (ext-id json_remove))])
    (loop ([i : u64 1] [doc : u64 root])
      (if (>= i n)
          (let-view ([(buf len) (bytes-slice src)])
            (if as-jsonb
                (json-emit-jsonb! out nodes buf len doc)
                (json-result! out nodes buf len doc #t #t)))
          (let ([next (let-view ([a (slice-at args i)] [value (ext-arg args n (+ i 1))])
                        (cond
                          [(= (field a tag) 5)
                           (when (and (not remove)
                                      (= (field value tag) 4)
                                      (!= (field value subtype) 85)
                                      (!= (field value subtype) JSONB_SUBTYPE)
                                      (!= (field value subtype) 65))
                             (perform JsonBlob))
                           (if remove (perform NullPath) doc)]
                          [else
                           (let-view ([(path path-len) (ext-slice a)])
                             (let ([steps (vec-new #:types (JsonStep))])
                               (json-read-path! steps path path-len err cap)
                               (let* ([start (bytes-len src)]
                                      [leaf : u64
                                       (if remove 0
                                           (begin
                                             (json-put-arg! src value)
                                             (let-view ([(buf len) (bytes-slice src)])
                                               (json-parse! nodes buf len start))))])
                                 (json-edit! nodes src doc path path-len steps op-id leaf))))]))])
            (recur (+ i (if remove 1 2)) next))))))

(define-fn (json-query-on-src! [id : i32] [nodes : (Mut (Vec JsonNode))]
                               [src : (Ref (Slice u8 src-len))] [src-len : u64]
                               [args : (Ref (Slice SqlResultCell n))] [n : u64]
                               [arg : (Ref SqlResultCell)] [arrow : bool]
                               [out : (Mut SqlResultCell)] [err : (Mut (Slice u8 cap))] [cap : u64])
  -> Unit #:effects (BadJSON BadPath)
  (let ([root (json-parse! nodes src src-len 0)])
    (cond
      [(= id (ext-id json))  (json-result! out nodes src src-len root #t #t)]
      [(= id (ext-id jsonb)) (json-emit-jsonb! out nodes src src-len root)]
      [(and (or (= id (ext-id json_extract)) (= id (ext-id jsonb_extract))) (= n 1)) (void)]
      [(> n 2) (json-extract-many! nodes src src-len root args n out (= id (ext-id jsonb_extract)) err cap)]
      [else
       (let ([found (if (= n 1) root (json-find-arg nodes src src-len root arg arrow err cap))])
         (when (!= found 0)
           (cond
             [(= id (ext-id json_type)) (json-type! out (json-node nodes found))]
             [(= id (ext-id json_array_length))
              (let ([v (json-node nodes found)])
                (ext-int! out (if (= (field v tag) (jt-array))
                                  (sext i64 (field v count)) 0)))]
             [(= id (ext-id jsonb_extract))
              (let ([tag (field (json-node nodes found) tag)])
                (if (or (= tag (jt-array)) (= tag (jt-object)))
                    (json-emit-jsonb! out nodes src src-len found)
                    (json-result! out nodes src src-len found #f #f)))]
             [else (json-result! out nodes src src-len found (= id (ext-id json_arrow))
                                 (!= id (ext-id json_arrow2)))])))])))

(define-fn (json-document-call! [id : i32] [args : (Ref (Slice SqlResultCell n))] [n : u64]
                                [out : (Mut SqlResultCell)] [err : (Mut (Slice u8 cap))] [cap : u64])
  -> Unit #:effects (BadJSON BadPath JsonBlob NullPath)
  (when (= n 0) (perform NullPath))
  (let ([arrow (or (= id (ext-id json_arrow)) (= id (ext-id json_arrow2)))]
        [is-patch (or (= id (ext-id json_patch)) (= id (ext-id jsonb_patch)))]
        [is-mod (or (and (>= id (ext-id json_set)) (<= id (ext-id json_remove)))
                    (and (>= id (ext-id jsonb_set)) (<= id (ext-id jsonb_remove))))]
        [out-jsonb (and (>= id (ext-id jsonb)) (<= id (ext-id jsonb_patch)))])
    (let-view ([doc (slice-at args 0)] [arg (ext-arg args n 1)])
      (cond
        [(= id (ext-id jsonb_contains))
         (unless (or (= (field doc tag) 5) (= (field arg tag) 5))
           (let* ([ba (json-arg-to-jsonb doc)]
                  [bb (json-arg-to-jsonb arg)])
             (ext-int! out (if (jsonb-contains? ba bb) 1 0))))]
        [(= id (ext-id jsonb_has_key))
         (unless (or (= (field doc tag) 5) (= (field arg tag) 5))
           (let ([jb (json-arg-to-jsonb doc)]
                 [key (ext-to-text arg)])
             (ext-int! out (if (jsonb-has-key? jb key) 1 0))))]
        [(or (= (field doc tag) 5)
             (and (or arrow is-patch) (= (field arg tag) 5)))
         (void)]
        [(or is-patch is-mod)
         (let* ([nodes (vec-new #:types (JsonNode))]
                [src (json-arg-to-text doc)]
                [root (let-view ([(buf len) (bytes-slice src)]) (json-parse! nodes buf len 0))])
           (if is-patch
               (let ([start (bytes-len src)]
                     [pbuf (json-arg-to-text arg)])
                 (bytes-append! src pbuf)
                 (let-view ([(buf len) (bytes-slice src)])
                   (let* ([rhs (json-parse! nodes buf len start)]
                          [result (json-merge! nodes buf len root rhs)])
                     (if out-jsonb
                         (json-emit-jsonb! out nodes buf len result)
                         (json-result! out nodes buf len result #t #t)))))
               (json-modify! nodes src root id args n out out-jsonb err cap)))]
        [(and (= id (ext-id jsonb)) (json-is-jsonb? doc))
         (let ([jb (json-arg-to-jsonb doc)])
           (ext-blob! out jb JSONB_SUBTYPE))]
        [(and (= id (ext-id json)) (json-is-jsonb? doc))
         (let ([txt (json-arg-to-text doc)])
           (ext-text! out txt #t))]
        [else
         (let ([nodes (vec-new #:types (JsonNode))])
           (if (json-is-jsonb? doc)
               (let ([src (json-arg-to-text doc)])
                 (let-view ([(buf len) (bytes-slice src)])
                   (json-query-on-src! id nodes buf len args n arg arrow out err cap)))
               (let-view ([(buf len) (ext-slice doc)])
                 (json-query-on-src! id nodes buf len args n arg arrow out err cap))))]))))

(define-fn (json-plain-label? [label : (Ref Bytes)]) -> bool
  (let-view ([(s n) (bytes-slice label)])
    (and (> n 0) (not (ext-digit? (ext-at s n 0)))
         (loop ([i : u64 0])
           (cond [(= i n) #t]
                 [(let ([c (ext-lower (ext-at s n i))])
                    (or (ext-digit? c) (and (>= c 97) (<= c 122))))
                  (recur (+ i 1))]
                 [else #f])))))

;; The rows of `json_each(doc)` or `json_each(doc, path)`, eight cells for each: key, value, type, atom, id, parent, fullkey, path.
;; False if it is not JSON, interrupted, or the path is wrong; only then `err` says why. `id` tells the rows of one document apart, and is not the number SQLite gives.
(define-fn (json-each! [doc : (Ref SqlResultCell)] [at : (Ref SqlResultCell)] [out : (Mut (Vec SqlResultCell))]
                       [err : (Mut (Slice u8 cap))] [cap : u64]) -> bool
  #:effects (JsonCheckInterrupt)
  (when (= (field doc tag) 5) (return #t))
  ;; Reject raw non-JSONB BLOBs as malformed JSON (only TEXT, numeric, NULL, or valid JSONB allowed).
  (when (and (= (field doc tag) 4) (not (json-is-jsonb? doc))) (return #f))
  (handle
    (let* ([nodes (vec-new #:types (JsonNode))]
           [src (json-arg-to-text doc)]
           [begin-path (ext-to-text at)])
      (let-view ([(buf len) (bytes-slice src)])
        (let* ([top (json-parse! nodes buf len 0)]
               [root (json-find-arg nodes buf len top at #f err cap)]
               [tag (field (json-node nodes root) tag)]
               [nested (or (= tag (jt-array)) (= tag (jt-object)))])
          (loop ([id : u64 (if nested (field (json-node nodes root) first) root)] [index : i64 0])
            (when (!= id 0)
              (when (and (= (bitand (zext u64 index) 255) 0) (perform JsonCheckInterrupt))
                (return #f))
              (let* ([v (json-node nodes id)] [vtag (field v tag)]
                     [full (bytes-clone begin-path)] [path (bytes-clone begin-path)])
                (var [key : SqlResultCell (sql-null-cell)])
                (var [value : SqlResultCell (sql-null-cell)])
                (var [type : SqlResultCell (sql-null-cell)])
                (var [atom : SqlResultCell (sql-null-cell)])
                (var [number : SqlResultCell (sql-null-cell)])
                (var [full-cell : SqlResultCell (sql-null-cell)])
                (var [path-cell : SqlResultCell (sql-null-cell)])
                (cond
                  [(= tag (jt-array))
                   (ext-int! key index)
                   (let ([digits (ext-to-text key)])
                     (put-lit! full "[")
                     (bytes-append! full digits)
                     (put-lit! full "]"))]
                  [(= tag (jt-object))
                   (let ([label (json-decode buf len (field v key))])
                     (put-lit! full ".")
                     (if (json-plain-label? label) (bytes-append! full label) (json-quote! full label))
                     (ext-text! key label #f))]
                  [else (void)])
                (json-result! value nodes buf len id #f #t)
                (json-type! type v)
                (unless (or (= vtag (jt-array)) (= vtag (jt-object)))
                  (json-result! atom nodes buf len id #f #f))
                (ext-int! number (sext i64 id))
                (ext-text! full-cell full #f)
                (ext-text! path-cell path #f)
                (vec-push! out key)
                (vec-push! out value)
                (vec-push! out type)
                (vec-push! out atom)
                (vec-push! out number)
                (vec-push! out (sql-null-cell))
                (vec-push! out full-cell)
                (vec-push! out path-cell)
                (recur (if nested (field v next) 0) (+ index 1)))))
          #t)))
    [(BadJSON) #f]
    [(BadPath) #f]))

(define-fn (json-wrong-arity? [id : i32] [n : u64]) -> bool
  (cond
    [(or (= id (ext-id json)) (= id (ext-id jsonb)) (= id (ext-id json_quote))) (!= n 1)]
    [(or (= id (ext-id json_type)) (= id (ext-id json_valid)) (= id (ext-id json_array_length)))
     (or (= n 0) (> n 2))]
    [(or (= id (ext-id json_extract)) (= id (ext-id jsonb_extract))
         (= id (ext-id json_remove)) (= id (ext-id jsonb_remove)))
     (= n 0)]
    [(or (= id (ext-id json_arrow)) (= id (ext-id json_arrow2))
         (= id (ext-id json_patch)) (= id (ext-id jsonb_patch))
         (= id (ext-id jsonb_contains)) (= id (ext-id jsonb_has_key)))
     (!= n 2)]
    [else #f]))

(define-fn (ext-json! [id : i32] [args : (Ref (Slice SqlResultCell n))] [n : u64]
                      [out : (Mut SqlResultCell)] [err : (Mut (Slice u8 cap))] [cap : u64]) -> i32
  (handle
    (cond
      [(json-wrong-arity? id n)
       (let ([msg (bytes-lit "wrong number of arguments to function ")] [name (ext-name id)])
         (bytes-append! msg name)
         (put-lit! msg "()")
         (ext-error! err cap msg))]
      [(and (or (= id (ext-id json_object)) (= id (ext-id jsonb_object)))
            (!= (bitand n 1) 0))
       (let ([msg (bytes-lit "json_object() requires an even number of arguments")])
         (ext-error! err cap msg))]
      [(and (or (and (>= id (ext-id json_set)) (<= id (ext-id json_replace)))
                (and (>= id (ext-id jsonb_set)) (<= id (ext-id jsonb_replace))))
            (= (bitand n 1) 0))
       (let ([msg (bytes-lit "wrong number of arguments to JSON modify function")])
         (ext-error! err cap msg))]
      [(or (= id (ext-id json_array)) (= id (ext-id json_object)) (= id (ext-id json_quote))
           (= id (ext-id jsonb_array)) (= id (ext-id jsonb_object)))
       (json-construct! id args n out) 0]
      [(= id (ext-id json_valid))
       (let-view ([doc (ext-arg args n 0)])
         (let ([flags : i64 (if (= n 1) 1 (let-view ([arg (ext-arg args n 1)]) (ext-to-int arg)))])
           (cond
             [(or (< flags 1) (> flags 15))
              (let ([msg (bytes-lit "FLAGS parameter to json_valid() must be between 1 and 15")])
                (ext-error! err cap msg))]
             [(= (field doc tag) 5) 0]
             [else
              (let ([valid
                     (if (json-is-jsonb? doc)
                         (let ([b (ext-to-text doc)]) (jsonb-valid? b))
                         (if (and (= (field doc tag) 4) (!= (bitand flags 12) 0))
                             (let ([b (ext-to-text doc)]) (jsonb-valid? b))
                             (and (!= (bitand flags 1) 0)
                                  (let-view ([(src src-len) (ext-slice doc)]) (json-valid? src src-len)))))])
                (ext-int! out (if valid 1 0)) 0)])))]
      [else (json-document-call! id args n out err cap) 0])
    [(BadJSON) (let ([msg (bytes-lit "malformed JSON")]) (ext-error! err cap msg))]
    [(JsonLabel) (let ([msg (bytes-lit "json_object() labels must be TEXT")]) (ext-error! err cap msg))]
    [(JsonBlob) (let ([msg (bytes-lit "JSON cannot hold BLOB values")]) (ext-error! err cap msg))]
    [(NullPath) 0]
    [(BadPath) -1]))

(define-fn (ext-json-valid? [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (if (json-valid? s n) 1 0))

(define-fn (ext-jsonb-valid? [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (let ([b (bytes-from-slice s n)])
    (if (jsonb-valid? b) 1 0)))

(define-fn (ext-json-to-jsonb! [s : (Ref (Slice u8 n))] [n : u64] [out : (Mut SqlResultCell)]) -> i32
  (let ([b (bytes-from-slice s n)])
    (handle
      (let ([jb (jsonb-from-text b)])
        (ext-blob! out jb JSONB_SUBTYPE)
        0)
      [(BadJSON) -1])))

(define-fn (ext-jsonb-to-text! [s : (Ref (Slice u8 n))] [n : u64] [out : (Mut SqlResultCell)]) -> i32
  (let ([b (bytes-from-slice s n)])
    (handle
      (let ([txt (jsonb-to-text b)])
        (ext-text! out txt #t)
        0)
      [(BadJSON) -1])))
