#lang bedrock

;; 0-Unsafe, Z3-Verified JSON Request Parser & Tagged Value Codec (`daemon/json.rkt`).
;;
;; Parses untrusted HTTP JSON bodies using `sqlite/ext-json-tree.rkt` (RFC 8259) into
;; typed, bounds-checked pipeline operations, tagged SQLite values, and admin requests.
;; Also formats tagged SQLite values and JSON-escaped strings safely for responses.
;; What it writes is always valid JSON in UTF-8, whatever bytes a value has.

(require bedrock/std/vec
         bedrock/std/option
         bedrock/std/str
         bedrock/std/bytes-sugar
         "../sqlite/common/bytes.rkt"
         "../sqlite/common/decimal.rkt"
         "../sqlite/json/ext-json-string.rkt"
         "../sqlite/json/ext-json-tree.rkt"
         "../sqlite/s3/s3-http.rkt"
         "baton.rkt")

(provide VAL_NULL
         VAL_INTEGER
         VAL_FLOAT
         VAL_TEXT
         VAL_BLOB
         VAL_BOOL
         VAL_UUID
         VAL_JSON
         VAL_ARRAY
         OP_BEGIN
         OP_EXECUTE
         OP_COMMIT
         OP_ROLLBACK
         OP_CLOSE
         CONSISTENCY_DEFAULT
         CONSISTENCY_EVENTUAL
         CONSISTENCY_SESSION
         CONSISTENCY_STRONG
         DaemonArg
         DaemonOp
         ParsedPipeline
         ParsedAdminReq
         ParsedMemberReq
         MEMBER_ROLE_LEARNER
         MEMBER_ROLE_VOTER
         MEMBER_ROLE_DEMOTE
         daemon-parse-pipeline-json
         daemon-parse-execute-json
         daemon-parse-admin-json
         daemon-parse-member-json
         daemon-json-quote-bytes
         daemon-json-format-tagged-val)

(define-const VAL_NULL    : i32 0)
(define-const VAL_INTEGER : i32 1)
(define-const VAL_FLOAT   : i32 2)
(define-const VAL_TEXT    : i32 3)
(define-const VAL_BLOB    : i32 4)
(define-const VAL_BOOL    : i32 5)
(define-const VAL_UUID    : i32 6)
(define-const VAL_JSON    : i32 7)
(define-const VAL_ARRAY   : i32 8)

(define-const OP_BEGIN    : i32 1)
(define-const OP_EXECUTE  : i32 2)
(define-const OP_COMMIT   : i32 3)
(define-const OP_ROLLBACK : i32 4)
(define-const OP_CLOSE    : i32 5)

(define-const CONSISTENCY_DEFAULT  : i32 0)
(define-const CONSISTENCY_EVENTUAL : i32 1)
(define-const CONSISTENCY_SESSION  : i32 2)
(define-const CONSISTENCY_STRONG   : i32 3)

(define-const MEMBER_ROLE_LEARNER  : i32 0)
(define-const MEMBER_ROLE_VOTER    : i32 1)
(define-const MEMBER_ROLE_DEMOTE   : i32 2)

(define-const MAX_PIPELINE_OPS  : u64 256)
(define-const MAX_PIPELINE_ARGS : u64 8192)

;; Written as the strings "Infinity" and "-Infinity".
(define-const F64_POS_INF_BITS : u64 #x7ff0000000000000)
(define-const F64_NEG_INF_BITS : u64 #xfff0000000000000)

(define-effect ParseErr #:abort)

(define-struct DaemonArg #:layout c
  [kind     : i32]
  [is-named : i32]
  [ival     : i64]
  [fval     : f64]
  [name     : Bytes]
  [data     : Bytes])

(define-struct DaemonOp #:layout c
  [op-kind   : i32]
  [tx-mode   : i32]   ;; 0 = read_only, 1 = read_write
  [want-rows : i32]   ;; 1 = include rows, 0 = omit rows
  [pad       : i32]
  [arg-start : u64]
  [arg-count : u64]
  [sql       : Bytes])

(define-struct ParsedPipeline #:layout c
  [ok             : i32]
  [has-baton      : i32]
  [has-ref        : i32]
  [ref-kind       : i32]   ;; 0 = branch, 1 = snapshot
  [consistency    : i32]   ;; 0=default, 1=eventual, 2=session, 3=strong
  [pad            : i32]
  [min-raft-index : u64]
  [baton          : Bytes]
  [ref-name       : Bytes]
  [ops            : (Vec DaemonOp)]
  [args           : (Vec DaemonArg)]
  [err-msg        : Bytes])

(define-struct ParsedAdminReq #:layout c
  [ok           : i32]
  [has-name     : i32]
  [has-from     : i32]
  [from-kind    : i32] ;; 0 = branch, 1 = snapshot
  [has-target   : i32]
  [force        : i32]
  [has-grace-ms : i32]
  [pad          : i32]
  [grace-ms     : i64]
  [name         : Bytes]
  [from-name    : Bytes]
  [target-name  : Bytes]
  [err-msg      : Bytes])

(define-struct ParsedMemberReq #:layout c
  [ok        : i32]
  [role      : i32] ;; 0 = learner (add/update), 1 = voter (promote/add), 2 = demote
  [node-id   : u64]
  [raft-addr : Bytes]
  [http-url  : Bytes]
  [tls-pin   : Bytes]
  [err-msg   : Bytes])

;; ============================================================================
;; Strict JSON Tree Navigation & Scalar Decoding Helpers
;; ============================================================================

(define-fn (json-obj-get [nodes : (Ref (Vec JsonNode))] [src : (Ref Bytes)]
                         [obj-id : u64] [key-lit : (Ref Bytes)]) -> u64
  (let ([obj (json-node nodes obj-id)])
    (if (!= (field obj tag) (jt-object))
        0
        (let ([want (JsonString 0 (bytes-len key-lit) #f)])
          (bytes-with-slice #:types (u64) src
            (lambda ([ss : (Ref (Slice u8 sn))] [sn : u64])
              (bytes-with-slice #:types (u64) key-lit
                (lambda ([ks : (Ref (Slice u8 kn))] [kn : u64])
                  (loop ([cid : u64 (field obj first)])
                    (if (= cid 0)
                        0
                        (let ([ch (json-node nodes cid)])
                          (if (json-same-label? ss sn (field ch key) ks kn want)
                              cid
                              (recur (field ch next))))))))))))))

(define-fn (json-node-string-bytes [nodes : (Ref (Vec JsonNode))] [src : (Ref Bytes)]
                                   [id : u64]) -> Bytes #:effects (ParseErr)
  (let ([nd (json-node nodes id)])
    (when (!= (field nd tag) (jt-string))
      (perform ParseErr))
    (let* ([f (field nd first)]
           [l (field nd last)])
      (when (< l (+ f 2)) (perform ParseErr))
      (let ([js (JsonString (+ f 1) (- (- l f) 2) (field nd escaped))])
        (bytes-with-slice #:types (Bytes) src
          (lambda ([ss : (Ref (Slice u8 sn))] [sn : u64])
            (json-decode ss sn js)))))))

(define-fn (json-parse-bytes! [nodes : (Mut (Vec JsonNode))] [body : (Ref Bytes)]) -> u64
  #:effects (BadJSON)
  (bytes-with-slice #:types (u64) body
    (lambda ([ss : (Ref (Slice u8 sn))] [sn : u64])
      (json-parse! nodes ss sn 0))))

;; Strict signed 64-bit decimal parser (no whitespace, rejects overflow & trailing chars).
(define-fn (strict-parse-i64 [b : (Ref Bytes)] [out : (Mut i64)]) -> bool
  (let ([n (bytes-len b)])
    (if (= n 0)
        #f
        (let* ([neg (= (bytes-get b 0) 45)]
               [start : u64 (if neg 1 0)])
          (if (>= start n)
              #f
              (loop ([i : u64 start] [acc : u64 0]) #:invariant (<= i n)
                (if (= i n)
                    (if neg
                        (if (> acc 9223372036854775808)
                            #f
                            (begin
                              (mut-set! out (if (= acc 9223372036854775808)
                                                -9223372036854775808
                                                (- 0 (zext i64 acc))))
                              #t))
                        (if (> acc 9223372036854775807)
                            #f
                            (begin (mut-set! out (zext i64 acc)) #t)))
                    (let ([c (bytes-get b i)])
                      (if (or (< c 48) (> c 57))
                          #f
                          (let ([d (zext u64 (- c 48))])
                            (if (or (> acc 922337203685477580)
                                    (and (= acc 922337203685477580) (> d 8)))
                                #f
                                (recur (+ i 1) (+ (* acc 10) d)))))))))))))

(define-fn (json-node-i64 [nodes : (Ref (Vec JsonNode))] [src : (Ref Bytes)]
                          [id : u64]) -> i64 #:effects (ParseErr)
  (let ([nd (json-node nodes id)])
    (var [v : i64 0])
    (cond
      [(= (field nd tag) (jt-int))
       (let ([raw (bytes-sub-copy src (field nd first) (- (field nd last) (field nd first)))])
         (unless (strict-parse-i64 raw v) (perform ParseErr))
         v)]
      [(= (field nd tag) (jt-string))
       (let ([s (json-node-string-bytes nodes src id)])
         (unless (strict-parse-i64 s v) (perform ParseErr))
         v)]
      [else (perform ParseErr)])))

(define-fn (json-node-f64 [nodes : (Ref (Vec JsonNode))] [src : (Ref Bytes)]
                          [id : u64]) -> f64 #:effects (ParseErr)
  (let ([nd (json-node nodes id)])
    (if (or (= (field nd tag) (jt-int)) (= (field nd tag) (jt-real)))
        (let ([raw (bytes-sub-copy src (field nd first) (- (field nd last) (field nd first)))])
          (bytes-parse-f64 raw))
        ;; JSON has no numbers for these two.
        (let ([s (json-node-string-bytes nodes src id)])
          (cond
            [(bytes-eq s (bytes-lit #"Infinity"))  (bits->f64 F64_POS_INF_BITS)]
            [(bytes-eq s (bytes-lit #"-Infinity")) (bits->f64 F64_NEG_INF_BITS)]
            [else (perform ParseErr)])))))

;; The bytes in an object's `base64` member.
(define-fn (json-obj-base64 [nodes : (Ref (Vec JsonNode))] [src : (Ref Bytes)]
                            [obj-id : u64]) -> Bytes #:effects (ParseErr)
  (let ([id (json-obj-get nodes src obj-id (bytes-lit #"base64"))])
    (when (= id 0) (perform ParseErr))
    (let ([b64 (json-node-string-bytes nodes src id)])
      (handle (daemon-b64-decode b64)
        [(BadBase64) (perform ParseErr)]))))

(define-fn (valid-ref-bytes? [b : (Ref Bytes)]) -> bool
  (bytes-with-slice #:types (bool) b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (s3-valid-ref-name-slice? s n))))

;; ============================================================================
;; Tagged Value Parsing (`{"type":"null"|"integer"|"float"|"text"|"blob", ...}`)
;; ============================================================================

(define-fn (parse-tagged-value [nodes : (Ref (Vec JsonNode))] [src : (Ref Bytes)]
                               [val-id : u64] [is-named : i32] [arg-name : Bytes])
  -> DaemonArg #:effects (ParseErr)
  (let ([nd (json-node nodes val-id)])
    (when (= (field nd tag) (jt-null))
      (return (DaemonArg VAL_NULL is-named 0 0.0 arg-name (bytes-empty))))
    (when (!= (field nd tag) (jt-object))
      (perform ParseErr))
    (let ([tid (json-obj-get nodes src val-id (bytes-lit #"type"))])
      (when (= tid 0) (perform ParseErr))
      (let ([tstr (json-node-string-bytes nodes src tid)])
        (cond
          [(bytes-eq tstr (bytes-lit #"null"))
           (DaemonArg VAL_NULL is-named 0 0.0 arg-name (bytes-empty))]
          [(bytes-eq tstr (bytes-lit #"integer"))
           (let ([vid (json-obj-get nodes src val-id (bytes-lit #"value"))])
             (when (= vid 0) (perform ParseErr))
             (let ([iv (json-node-i64 nodes src vid)])
               (DaemonArg VAL_INTEGER is-named iv 0.0 arg-name (bytes-empty))))]
          [(bytes-eq tstr (bytes-lit #"float"))
           (let ([vid (json-obj-get nodes src val-id (bytes-lit #"value"))])
             (when (= vid 0) (perform ParseErr))
             (let ([fv (json-node-f64 nodes src vid)])
               (DaemonArg VAL_FLOAT is-named 0 fv arg-name (bytes-empty))))]
          [(bytes-eq tstr (bytes-lit #"text"))
           ;; Text that is not valid UTF-8 has `base64` instead of `value`.
           (let* ([vid (json-obj-get nodes src val-id (bytes-lit #"value"))]
                  [tv (if (= vid 0)
                          (json-obj-base64 nodes src val-id)
                          (json-node-string-bytes nodes src vid))])
             (DaemonArg VAL_TEXT is-named 0 0.0 arg-name tv))]
          [(bytes-eq tstr (bytes-lit #"blob"))
           (let ([raw (json-obj-base64 nodes src val-id)])
             (DaemonArg VAL_BLOB is-named 0 0.0 arg-name raw))]
          [(bytes-eq tstr (bytes-lit #"boolean"))
           (let ([vid (json-obj-get nodes src val-id (bytes-lit #"value"))])
             (when (= vid 0) (perform ParseErr))
             (let ([vt (field (json-node nodes vid) tag)])
               (cond
                 [(= vt (jt-true))  (DaemonArg VAL_BOOL is-named 1 0.0 arg-name (bytes-empty))]
                 [(= vt (jt-false)) (DaemonArg VAL_BOOL is-named 0 0.0 arg-name (bytes-empty))]
                 [else (perform ParseErr)])))]
          [(bytes-eq tstr (bytes-lit #"uuid"))
           (let ([vid (json-obj-get nodes src val-id (bytes-lit #"value"))])
             (when (= vid 0) (perform ParseErr))
             (let ([uv (json-node-string-bytes nodes src vid)])
               (DaemonArg VAL_UUID is-named 0 0.0 arg-name uv)))]
          [(bytes-eq tstr (bytes-lit #"json"))
           (let ([vid (json-obj-get nodes src val-id (bytes-lit #"value"))])
             (when (= vid 0) (perform ParseErr))
             (let ([raw (bytes-empty)])
               (let-view ([(ss sn) (bytes-slice src)])
                 (json-emit! raw nodes ss sn vid))
               (DaemonArg VAL_JSON is-named 0 0.0 arg-name raw)))]
          [(bytes-eq tstr (bytes-lit #"array"))
           (let ([vid (json-obj-get nodes src val-id (bytes-lit #"value"))])
             (when (= vid 0) (perform ParseErr))
             (when (!= (field (json-node nodes vid) tag) (jt-array)) (perform ParseErr))
             (let ([raw (bytes-empty)])
               (let-view ([(ss sn) (bytes-slice src)])
                 (json-emit! raw nodes ss sn vid))
               (DaemonArg VAL_ARRAY is-named 0 0.0 arg-name raw)))]
          [else (perform ParseErr)])))))

;; Append positional `args` and named `named_args` from a statement JSON object into `out-args`.
(define-fn (parse-stmt-args! [nodes : (Ref (Vec JsonNode))] [src : (Ref Bytes)]
                             [stmt-id : u64] [out-args : (Mut (Vec DaemonArg))])
  -> Unit #:effects (ParseErr)
  (let ([aid (json-obj-get nodes src stmt-id (bytes-lit #"args"))])
    (when (!= aid 0)
      (let ([arr (json-node nodes aid)])
        (when (!= (field arr tag) (jt-array)) (perform ParseErr))
        (loop ([cid : u64 (field arr first)])
          (when (!= cid 0)
            (when (>= (vec-len out-args) MAX_PIPELINE_ARGS) (perform ParseErr))
            (let ([a (parse-tagged-value nodes src cid 0 (bytes-empty))])
              (vec-push! out-args a))
            (recur (field (json-node nodes cid) next)))))))
  (let ([naid (json-obj-get nodes src stmt-id (bytes-lit #"named_args"))])
    (when (!= naid 0)
      (let ([arr (json-node nodes naid)])
        (when (!= (field arr tag) (jt-array)) (perform ParseErr))
        (loop ([cid : u64 (field arr first)])
          (when (!= cid 0)
            (when (>= (vec-len out-args) MAX_PIPELINE_ARGS) (perform ParseErr))
            (let ([item (json-node nodes cid)])
              (when (!= (field item tag) (jt-object)) (perform ParseErr))
              (let ([nid (json-obj-get nodes src cid (bytes-lit #"name"))]
                    [vid (json-obj-get nodes src cid (bytes-lit #"value"))])
                (when (or (= nid 0) (= vid 0)) (perform ParseErr))
                (let ([nstr (json-node-string-bytes nodes src nid)])
                  (when (= (bytes-len nstr) 0) (perform ParseErr))
                  (let ([a (parse-tagged-value nodes src vid 1 nstr)])
                    (vec-push! out-args a)))))
            (recur (field (json-node nodes cid) next))))))))

;; Parse `baton`, `branch`, and `snapshot` envelope fields on top-level object.
(define-fn (parse-envelope-fields! [nodes : (Ref (Vec JsonNode))] [src : (Ref Bytes)]
                                   [root-id : u64] [res : (Mut ParsedPipeline)])
  -> Unit #:effects (ParseErr)
  (let ([bid (json-obj-get nodes src root-id (bytes-lit #"baton"))])
    (when (!= bid 0)
      (let ([bn (json-node nodes bid)])
        (unless (= (field bn tag) (jt-null))
          (let ([bs (json-node-string-bytes nodes src bid)])
            (when (> (bytes-len bs) 0)
              (set-field! res has-baton 1)
              (let-view #:mut ([outb (field res baton)])
                (bytes-clear! outb)
                (bytes-append! outb bs))))))))
  (let ([brid (json-obj-get nodes src root-id (bytes-lit #"branch"))]
        [snid (json-obj-get nodes src root-id (bytes-lit #"snapshot"))])
    (var [got-b : i32 0])
    (var [got-s : i32 0])
    (when (!= brid 0)
      (unless (= (field (json-node nodes brid) tag) (jt-null))
        (let ([bs (json-node-string-bytes nodes src brid)])
          (unless (valid-ref-bytes? bs) (perform ParseErr))
          (set! got-b 1)
          (set-field! res has-ref 1)
          (set-field! res ref-kind 0)
          (let-view #:mut ([outr (field res ref-name)])
            (bytes-clear! outr)
            (bytes-append! outr bs)))))
    (when (!= snid 0)
      (unless (= (field (json-node nodes snid) tag) (jt-null))
        (let ([ss (json-node-string-bytes nodes src snid)])
          (unless (valid-ref-bytes? ss) (perform ParseErr))
          (set! got-s 1)
          (set-field! res has-ref 1)
          (set-field! res ref-kind 1)
          (let-view #:mut ([outr (field res ref-name)])
            (bytes-clear! outr)
            (bytes-append! outr ss)))))
    (when (and (!= got-b 0) (!= got-s 0))
      (perform ParseErr)))
  ;; Optional Raft consistency & session read-your-writes bookmark
  (let ([cid (json-obj-get nodes src root-id (bytes-lit #"consistency"))])
    (when (!= cid 0)
      (unless (= (field (json-node nodes cid) tag) (jt-null))
        (let ([cs (json-node-string-bytes nodes src cid)])
          (cond
            [(bytes-eq cs (bytes-lit #"eventual")) (set-field! res consistency CONSISTENCY_EVENTUAL)]
            [(bytes-eq cs (bytes-lit #"session"))  (set-field! res consistency CONSISTENCY_SESSION)]
            [(bytes-eq cs (bytes-lit #"strong"))   (set-field! res consistency CONSISTENCY_STRONG)]
            [else (perform ParseErr)])))))
  (let ([mid (json-obj-get nodes src root-id (bytes-lit #"min_raft_index"))])
    (when (!= mid 0)
      (unless (= (field (json-node nodes mid) tag) (jt-null))
        (let ([mv (json-node-i64 nodes src mid)])
          (when (< mv 0) (perform ParseErr))
          (set-field! res min-raft-index (sext u64 mv)))))))

(define-fn (pipeline-empty-err [msg : Bytes]) -> ParsedPipeline
  (ParsedPipeline 0 0 0 0 0 0 0 (bytes-empty) (bytes-empty)
                  (vec-new #:types (DaemonOp))
                  (vec-new #:types (DaemonArg))
                  msg))

(define-fn (parse-tx-mode-field [nodes : (Ref (Vec JsonNode))] [src : (Ref Bytes)]
                                [id : u64]) -> i32 #:effects (ParseErr)
  (if (= id 0)
      1
      (let ([nd (json-node nodes id)])
        (cond
          [(= (field nd tag) (jt-true)) 1]
          [(= (field nd tag) (jt-string))
           (let ([ms (json-node-string-bytes nodes src id)])
             (cond
               [(or (bytes-eq ms (bytes-lit #"read_write")) (bytes-eq ms (bytes-lit #"rw"))) 1]
               [(or (bytes-eq ms (bytes-lit #"read_only")) (bytes-eq ms (bytes-lit #"ro"))) 0]
               [else (perform ParseErr)]))]
          [else (perform ParseErr)]))))

(define-fn (parse-want-rows-field [nodes : (Ref (Vec JsonNode))] [src : (Ref Bytes)]
                                  [obj-id : u64]) -> i32 #:effects (ParseErr)
  (let ([wid (json-obj-get nodes src obj-id (bytes-lit #"want_rows"))])
    (if (= wid 0)
        1
        (let ([t (field (json-node nodes wid) tag)])
          (cond
            [(= t (jt-true))  1]
            [(= t (jt-false)) 0]
            [else (perform ParseErr)])))))

;; ============================================================================
;; 1. Unified Pipeline Parser (`POST /v1/dbs/{db}/pipeline`)
;; ============================================================================

(define-fn (daemon-parse-pipeline-json [body : (Ref Bytes)]) -> ParsedPipeline
  (let ([nodes (vec-new #:types (JsonNode))])
    (handle
      (let ([root (json-parse-bytes! nodes body)])
        (when (!= (field (json-node nodes root) tag) (jt-object))
          (return (pipeline-empty-err (bytes-lit #"request body must be a JSON object"))))
        (var [res : ParsedPipeline
                   (ParsedPipeline 1 0 0 0 0 0 0 (bytes-empty) (bytes-empty)
                                   (vec-new #:types (DaemonOp))
                                   (vec-new #:types (DaemonArg))
                                   (bytes-empty))])
        (handle
          (begin
            (parse-envelope-fields! nodes body root res)
            (let ([req-id (json-obj-get nodes body root (bytes-lit #"requests"))])
              (when (= req-id 0) (perform ParseErr))
              (let ([rarr (json-node nodes req-id)])
                (when (!= (field rarr tag) (jt-array)) (perform ParseErr))
                (loop ([cid : u64 (field rarr first)])
                  (when (!= cid 0)
                    (when (>= (vec-len (field res ops)) MAX_PIPELINE_OPS) (perform ParseErr))
                    (let ([item (json-node nodes cid)])
                      (when (!= (field item tag) (jt-object)) (perform ParseErr))
                      (let ([tid (json-obj-get nodes body cid (bytes-lit #"type"))])
                        (when (= tid 0) (perform ParseErr))
                        (let ([tstr (json-node-string-bytes nodes body tid)])
                          (cond
                            [(bytes-eq tstr (bytes-lit #"begin"))
                             (let* ([mid (json-obj-get nodes body cid (bytes-lit #"mode"))]
                                    [mode (parse-tx-mode-field nodes body mid)])
                               (let-view #:mut ([ops (field res ops)])
                                 (vec-push! ops (DaemonOp OP_BEGIN mode 0 0 0 0 (bytes-empty)))))]
                            [(bytes-eq tstr (bytes-lit #"execute"))
                             (let* ([sid0 (json-obj-get nodes body cid (bytes-lit #"stmt"))]
                                    [sobj (if (!= sid0 0) sid0 cid)])
                               (when (!= (field (json-node nodes sobj) tag) (jt-object))
                                 (perform ParseErr))
                               (let ([sql-id (json-obj-get nodes body sobj (bytes-lit #"sql"))])
                                 (when (= sql-id 0) (perform ParseErr))
                                 (let* ([sql (json-node-string-bytes nodes body sql-id)]
                                        [want-rows (parse-want-rows-field nodes body sobj)]
                                        [astart (vec-len (field res args))])
                                   (let-view #:mut ([args (field res args)])
                                     (parse-stmt-args! nodes body sobj args))
                                   (let ([acount (- (vec-len (field res args)) astart)])
                                     (let-view #:mut ([ops (field res ops)])
                                       (vec-push! ops
                                         (DaemonOp OP_EXECUTE 0 want-rows 0 astart acount sql)))))))]
                            [(bytes-eq tstr (bytes-lit #"commit"))
                             (let-view #:mut ([ops (field res ops)])
                               (vec-push! ops (DaemonOp OP_COMMIT 0 0 0 0 0 (bytes-empty))))]
                            [(bytes-eq tstr (bytes-lit #"rollback"))
                             (let-view #:mut ([ops (field res ops)])
                               (vec-push! ops (DaemonOp OP_ROLLBACK 0 0 0 0 0 (bytes-empty))))]
                            [(bytes-eq tstr (bytes-lit #"close"))
                             (let-view #:mut ([ops (field res ops)])
                               (vec-push! ops (DaemonOp OP_CLOSE 0 0 0 0 0 (bytes-empty))))]
                            [else (perform ParseErr)]))))
                    (recur (field (json-node nodes cid) next))))))
            res)
          [(ParseErr) (pipeline-empty-err (bytes-lit #"invalid pipeline request schema or argument"))]))
      [(BadJSON) (pipeline-empty-err (bytes-lit #"malformed JSON body"))])))

;; ============================================================================
;; 2. Ergonomic Single-Statement Shorthand (`POST /v1/dbs/{db}/execute`)
;; ============================================================================

(define-fn (json-opt-bool [nodes : (Ref (Vec JsonNode))] [src : (Ref Bytes)]
                          [obj-id : u64] [key : (Ref Bytes)]) -> i32 #:effects (ParseErr)
  (let ([id (json-obj-get nodes src obj-id key)])
    (if (= id 0)
        0
        (let ([t (field (json-node nodes id) tag)])
          (cond
            [(= t (jt-true))  1]
            [(= t (jt-false)) 0]
            [else (perform ParseErr)])))))

(define-fn (daemon-parse-execute-json [body : (Ref Bytes)]) -> ParsedPipeline
  (let ([nodes (vec-new #:types (JsonNode))])
    (handle
      (let ([root (json-parse-bytes! nodes body)])
        (when (!= (field (json-node nodes root) tag) (jt-object))
          (return (pipeline-empty-err (bytes-lit #"request body must be a JSON object"))))
        (var [res : ParsedPipeline
                   (ParsedPipeline 1 0 0 0 0 0 0 (bytes-empty) (bytes-empty)
                                   (vec-new #:types (DaemonOp))
                                   (vec-new #:types (DaemonArg))
                                   (bytes-empty))])
        (handle
          (begin
            (parse-envelope-fields! nodes body root res)
            ;; Optional piggybacked `begin`: true | "read_write" | "read_only"
            (let ([bgid (json-obj-get nodes body root (bytes-lit #"begin"))])
              (when (!= bgid 0)
                (let ([bt (field (json-node nodes bgid) tag)])
                  (unless (or (= bt (jt-false)) (= bt (jt-null)))
                    (let ([mode (parse-tx-mode-field nodes body bgid)])
                      (let-view #:mut ([ops (field res ops)])
                        (vec-push! ops (DaemonOp OP_BEGIN mode 0 0 0 0 (bytes-empty)))))))))
            ;; Optional `sql` (may be omitted if only committing/rolling back/closing!)
            (let ([sql-id (json-obj-get nodes body root (bytes-lit #"sql"))])
              (when (!= sql-id 0)
                (let* ([sql (json-node-string-bytes nodes body sql-id)]
                       [want-rows (parse-want-rows-field nodes body root)]
                       [astart (vec-len (field res args))])
                  (let-view #:mut ([args (field res args)])
                    (parse-stmt-args! nodes body root args))
                  (let ([acount (- (vec-len (field res args)) astart)])
                    (let-view #:mut ([ops (field res ops)])
                      (vec-push! ops
                        (DaemonOp OP_EXECUTE 0 want-rows 0 astart acount sql)))))))
            ;; Optional piggybacked `commit` / `rollback` / `close`
            (let ([do-commit   (json-opt-bool nodes body root (bytes-lit #"commit"))]
                  [do-rollback (json-opt-bool nodes body root (bytes-lit #"rollback"))]
                  [do-close    (json-opt-bool nodes body root (bytes-lit #"close"))])
              (when (and (!= do-commit 0) (!= do-rollback 0)) (perform ParseErr))
              (when (!= do-commit 0)
                (let-view #:mut ([ops (field res ops)])
                  (vec-push! ops (DaemonOp OP_COMMIT 0 0 0 0 0 (bytes-empty)))))
              (when (!= do-rollback 0)
                (let-view #:mut ([ops (field res ops)])
                  (vec-push! ops (DaemonOp OP_ROLLBACK 0 0 0 0 0 (bytes-empty)))))
              (when (!= do-close 0)
                (let-view #:mut ([ops (field res ops)])
                  (vec-push! ops (DaemonOp OP_CLOSE 0 0 0 0 0 (bytes-empty))))))
            (when (= (vec-len (field res ops)) 0)
              (perform ParseErr))
            res)
          [(ParseErr) (pipeline-empty-err (bytes-lit #"invalid execute request schema or argument"))]))
      [(BadJSON) (pipeline-empty-err (bytes-lit #"malformed JSON body"))])))

;; ============================================================================
;; 3. Admin Request Body Parser (Branches, Snapshots, Sweep)
;; ============================================================================

(define-fn (admin-empty-err [msg : Bytes]) -> ParsedAdminReq
  (ParsedAdminReq 0 0 0 0 0 0 0 0 -1
                  (bytes-empty) (bytes-empty) (bytes-empty) msg))

(define-fn (daemon-parse-admin-json [body : (Ref Bytes)]) -> ParsedAdminReq
  (when (= (bytes-len body) 0)
    (return (ParsedAdminReq 1 0 0 0 0 0 0 0 -1
                            (bytes-empty) (bytes-empty) (bytes-empty) (bytes-empty))))
  (let ([nodes (vec-new #:types (JsonNode))])
    (handle
      (let ([root (json-parse-bytes! nodes body)])
        (when (!= (field (json-node nodes root) tag) (jt-object))
          (return (admin-empty-err (bytes-lit #"request body must be a JSON object"))))
        (var [res : ParsedAdminReq
                   (ParsedAdminReq 1 0 0 0 0 0 0 0 -1
                                   (bytes-empty) (bytes-empty) (bytes-empty) (bytes-empty))])
        (handle
          (begin
            (let ([nid (json-obj-get nodes body root (bytes-lit #"name"))])
              (when (!= nid 0)
                (let ([ns (json-node-string-bytes nodes body nid)])
                  (unless (valid-ref-bytes? ns) (perform ParseErr))
                  (set-field! res has-name 1)
                  (let-view #:mut ([on (field res name)])
                    (bytes-clear! on)
                    (bytes-append! on ns)))))
            (let ([fid (json-obj-get nodes body root (bytes-lit #"from"))]
                  [fsid (json-obj-get nodes body root (bytes-lit #"from_snapshot"))]
                  [fkid (json-obj-get nodes body root (bytes-lit #"from_kind"))])
              (when (and (!= fid 0) (!= fsid 0)) (perform ParseErr))
              (when (!= fid 0)
                (let ([fs (json-node-string-bytes nodes body fid)])
                  (unless (valid-ref-bytes? fs) (perform ParseErr))
                  (set-field! res has-from 1)
                  (set-field! res from-kind 0)
                  (let-view #:mut ([of (field res from-name)])
                    (bytes-clear! of)
                    (bytes-append! of fs))))
              (when (!= fsid 0)
                (let ([fs (json-node-string-bytes nodes body fsid)])
                  (unless (valid-ref-bytes? fs) (perform ParseErr))
                  (set-field! res has-from 1)
                  (set-field! res from-kind 1)
                  (let-view #:mut ([of (field res from-name)])
                    (bytes-clear! of)
                    (bytes-append! of fs))))
              (when (!= fkid 0)
                (let ([fks (json-node-string-bytes nodes body fkid)])
                  (cond
                    [(bytes-eq fks (bytes-lit #"branch"))   (set-field! res from-kind 0)]
                    [(bytes-eq fks (bytes-lit #"snapshot")) (set-field! res from-kind 1)]
                    [else (perform ParseErr)]))))
            (let ([tid (json-obj-get nodes body root (bytes-lit #"target"))])
              (when (!= tid 0)
                (let ([ts (json-node-string-bytes nodes body tid)])
                  (unless (valid-ref-bytes? ts) (perform ParseErr))
                  (set-field! res has-target 1)
                  (let-view #:mut ([ot (field res target-name)])
                    (bytes-clear! ot)
                    (bytes-append! ot ts)))))
            (set-field! res force (json-opt-bool nodes body root (bytes-lit #"force")))
            (let ([gid (json-obj-get nodes body root (bytes-lit #"grace_ms"))])
              (when (!= gid 0)
                (let ([gv (json-node-i64 nodes body gid)])
                  (set-field! res has-grace-ms 1)
                  (set-field! res grace-ms gv))))
            res)
          [(ParseErr) (admin-empty-err (bytes-lit #"invalid admin request field or ref name"))]))
      [(BadJSON) (admin-empty-err (bytes-lit #"malformed JSON body"))])))

;; ============================================================================
;; 3b. Dynamic Raft Cluster Member Request Parser (`POST /v1/cluster/members`)
;; ============================================================================

(define-fn (is-hex-char [c : u8]) -> bool #:inline always
  (or (and (>= c 48) (<= c 57))
      (and (>= c 65) (<= c 70))
      (and (>= c 97) (<= c 102))))

(define-fn (normalize-tls-pin [raw : (Ref Bytes)]) -> Bytes #:effects (ParseErr)
  (let ([n (bytes-len raw)])
    (when (= n 0)
      (return (bytes-empty)))
    ;; Accept either raw 64-hex or "sha256:<64-hex>"
    (let* ([has-pfx (and (= n 71)
                         (= (bytes-get raw 0) 115) (= (bytes-get raw 1) 104)
                         (= (bytes-get raw 2) 97)  (= (bytes-get raw 3) 50)
                         (= (bytes-get raw 4) 53)  (= (bytes-get raw 5) 54)
                         (= (bytes-get raw 6) 58))]
           [off : u64 (if has-pfx 7 0)]
           [hlen (- n off)])
      (when (!= hlen 64)
        (perform ParseErr))
      (let ([out (bytes-with-cap 64)])
        (loop ([i : u64 0]) #:invariant (<= i 64)
          (when (< i 64)
            (let ([c (bytes-get raw (+ off i))])
              (unless (is-hex-char c) (perform ParseErr))
              (bytes-push! out (if (and (>= c 65) (<= c 70)) (+ c 32) c)))
            (recur (+ i 1))))
        out))))

(define-fn (member-empty-err [msg : Bytes]) -> ParsedMemberReq
  (ParsedMemberReq 0 MEMBER_ROLE_LEARNER 0 (bytes-empty) (bytes-empty) (bytes-empty) msg))

(define-fn (daemon-parse-member-json [body : (Ref Bytes)]) -> ParsedMemberReq
  (when (= (bytes-len body) 0)
    (return (member-empty-err (bytes-lit #"empty membership request body"))))
  (let ([nodes (vec-new #:types (JsonNode))])
    (handle
      (let ([root (json-parse-bytes! nodes body)])
        (when (!= (field (json-node nodes root) tag) (jt-object))
          (return (member-empty-err (bytes-lit #"request body must be a JSON object"))))
        (var [res : ParsedMemberReq
                   (ParsedMemberReq 1 MEMBER_ROLE_LEARNER 0
                                    (bytes-empty) (bytes-empty) (bytes-empty) (bytes-empty))])
        (handle
          (begin
            (let ([nid-id (json-obj-get nodes body root (bytes-lit #"node_id"))])
              (when (= nid-id 0) (perform ParseErr))
              (let ([nid (json-node-i64 nodes body nid-id)])
                (when (<= nid 0) (perform ParseErr))
                (set-field! res node-id (sext u64 nid))))
            (let ([rid (json-obj-get nodes body root (bytes-lit #"role"))])
              (when (!= rid 0)
                (unless (= (field (json-node nodes rid) tag) (jt-null))
                  (let ([rs (json-node-string-bytes nodes body rid)])
                    (cond
                      [(bytes-eq rs (bytes-lit #"learner")) (set-field! res role MEMBER_ROLE_LEARNER)]
                      [(bytes-eq rs (bytes-lit #"voter"))   (set-field! res role MEMBER_ROLE_VOTER)]
                      [(bytes-eq rs (bytes-lit #"demote"))  (set-field! res role MEMBER_ROLE_DEMOTE)]
                      [else (perform ParseErr)])))))
            (let ([aid (json-obj-get nodes body root (bytes-lit #"raft_addr"))])
              (when (!= aid 0)
                (unless (= (field (json-node nodes aid) tag) (jt-null))
                  (let ([as (json-node-string-bytes nodes body aid)])
                    (when (> (bytes-len as) 290) (perform ParseErr))
                    (set-field! res raft-addr as)))))
            (let ([uid (json-obj-get nodes body root (bytes-lit #"http_url"))])
              (when (!= uid 0)
                (unless (= (field (json-node nodes uid) tag) (jt-null))
                  (let ([us (json-node-string-bytes nodes body uid)])
                    (when (> (bytes-len us) 250) (perform ParseErr))
                    (set-field! res http-url us)))))
            (let ([pid (json-obj-get nodes body root (bytes-lit #"tls_pin"))])
              (when (!= pid 0)
                (unless (= (field (json-node nodes pid) tag) (jt-null))
                  (let* ([ps (json-node-string-bytes nodes body pid)]
                         [norm (normalize-tls-pin ps)])
                    (set-field! res tls-pin norm)))))
            res)
          [(ParseErr) (member-empty-err (bytes-lit #"invalid cluster member request field"))]))
      [(BadJSON) (member-empty-err (bytes-lit #"malformed JSON body"))])))

;; ============================================================================
;; 4. Safe JSON Output Formatters (Quoted String & Tagged Value)
;; ============================================================================

(define-fn (bytes-utf8? [b : (Ref Bytes)]) -> bool
  (let-view ([(s n) (bytes-slice b)]) (str-utf8-valid? s n)))

;; Appends `src` with U+FFFD in place of each byte that is not part of valid UTF-8. ASCII never
;; changes, so JSON stays the same JSON.
(define-fn (bytes-append-utf8-lossy! [dst : (Mut Bytes)] [src : (Ref Bytes)]) -> Unit
  (if (bytes-utf8? src)
      (bytes-append! dst src)
      (let-view ([(s n) (bytes-slice src)])
        (loop ([i : u64 0])
          (when (< i n)
            (let ([next : u64 (match (str-decode-char s n i)
                                [(Some step) (field step next)]
                                [(None) 0])])
              (if (and (> next i) (<= next n))
                  (let ([k (- next i)])
                    (let-view ([ch (sub-slice s i k)]) (bytes-append-slice! dst ch k))
                    (recur next))
                  (begin
                    (bytes-append-lit! dst #"\357\277\275")
                    (recur (+ i 1))))))))))

;; A JSON string for names, messages and SQL. A value goes through
;; daemon-json-format-tagged-val, which keeps bytes that are not UTF-8.
(define-fn (daemon-json-quote-bytes [src : (Ref Bytes)]) -> Bytes
  (let ([dst (bytes-with-cap (+ (bytes-len src) 16))])
    (if (bytes-utf8? src)
        (json-quote! dst src)
        (let ([text (bytes-with-cap (+ (bytes-len src) 16))])
          (bytes-append-utf8-lossy! text src)
          (json-quote! dst text)))
    dst))

(define-fn (append-base64-member! [dst : (Mut Bytes)] [data : (Ref Bytes)]) -> Unit
  (bytes-append-lit! dst #"\"base64\":\"")
  (let ([b64 (daemon-b64-encode data)])
    (bytes-append! dst b64))
  (bytes-append-lit! dst #"\"}"))

(define-fn (daemon-json-format-tagged-val [kind : i32] [ival : i64] [fval : f64]
                                          [data : (Ref Bytes)]) -> Bytes
  (let ([dst (bytes-with-cap 48)])
    (cond
      [(= kind VAL_NULL)
       (bytes-append-lit! dst #"{\"type\":\"null\"}")]
      [(= kind VAL_INTEGER)
       (bytes-append-lit! dst #"{\"type\":\"integer\",\"value\":\"")
       (let ([txt (bytes-from-i64-text ival)])
         (bytes-append! dst txt))
       (bytes-append-lit! dst #"\"}")]
      [(= kind VAL_FLOAT)
       (cond
         [(f-nan? fval) (bytes-append-lit! dst #"{\"type\":\"null\"}")]
         [(= (f64->bits fval) F64_POS_INF_BITS)
          (bytes-append-lit! dst #"{\"type\":\"float\",\"value\":\"Infinity\"}")]
         [(= (f64->bits fval) F64_NEG_INF_BITS)
          (bytes-append-lit! dst #"{\"type\":\"float\",\"value\":\"-Infinity\"}")]
         [else
          (bytes-append-lit! dst #"{\"type\":\"float\",\"value\":")
          (let ([txt (bytes-from-f64-exact-text fval)])
            (bytes-append! dst txt))
          (bytes-append-lit! dst #"}")])]
      [(= kind VAL_TEXT)
       (if (bytes-utf8? data)
           (begin
             (bytes-append-lit! dst #"{\"type\":\"text\",\"value\":")
             (json-quote! dst data)
             (bytes-append-lit! dst #"}"))
           (begin
             (bytes-append-lit! dst #"{\"type\":\"text\",")
             (append-base64-member! dst data)))]
      [(= kind VAL_BLOB)
       (bytes-append-lit! dst #"{\"type\":\"blob\",")
       (append-base64-member! dst data)]
      [(= kind VAL_BOOL)
       (if (!= ival 0)
           (bytes-append-lit! dst #"{\"type\":\"boolean\",\"value\":true}")
           (bytes-append-lit! dst #"{\"type\":\"boolean\",\"value\":false}"))]
      [(= kind VAL_UUID)
       (bytes-append-lit! dst #"{\"type\":\"uuid\",\"value\":")
       (let ([txt (daemon-json-quote-bytes data)])
         (bytes-append! dst txt))
       (bytes-append-lit! dst #"}")]
      [(= kind VAL_JSON)
       (bytes-append-lit! dst #"{\"type\":\"json\",\"value\":")
       (if (let-view ([(ds dn) (bytes-slice data)]) (json-valid? ds dn))
           (bytes-append-utf8-lossy! dst data)
           (bytes-append-lit! dst #"null"))
       (bytes-append-lit! dst #"}")]
      [(= kind VAL_ARRAY)
       (bytes-append-lit! dst #"{\"type\":\"array\",\"value\":")
       (if (let-view ([(ds dn) (bytes-slice data)]) (json-valid? ds dn))
           (bytes-append-utf8-lossy! dst data)
           (bytes-append-lit! dst #"[]"))
       (bytes-append-lit! dst #"}")]
      [else
       (bytes-append-lit! dst #"{\"type\":\"null\"}")])
    dst))
