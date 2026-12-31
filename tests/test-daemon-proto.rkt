#lang racket/base

;; Unit tests for the 0-unsafe `#lang bedrock` daemon protocol kernel:
;;   - `daemon/baton.rkt`: Base64/Base64URL, constant-time equality, HMAC-SHA256 batons
;;   - `daemon/http.rkt`:  HTTP/1.1 incremental parser, chunked decoding, smuggling defenses, router
;;   - `daemon/json.rkt`:  Tagged value JSON parser/formatter, pipeline/execute/admin schemas

(require racket/bytes
         racket/format
         racket/math
         bedrock/model/runtime
         bedrock/std/vec
         (only-in "../sqlite/common/bytes.rkt" bytes-empty bytes-len bytes-with-slice)
         "../sqlite/model-shims.rkt"
         "../daemon/baton.rkt"
         "../daemon/http.rkt"
         "../daemon/json.rkt")

(provide run-daemon-proto-tests)

(define pass-count 0)
(define fail-count 0)

(define (check label cond-val [detail ""])
  (if cond-val
      (begin
        (set! pass-count (+ pass-count 1))
        (printf "  [PASS] ~a\n" label))
      (begin
        (set! fail-count (+ fail-count 1))
        (printf "  [FAIL] ~a~a\n" label (if (string=? detail "") "" (format " (~a)" detail))))))

(define (mk-bytes bs)
  (racket-bytes->sqlite-model-bytes bs))

(define (bytes->racket b)
  (sqlite-model-bytes->racket-bytes b))

(define (feed-bytes! p bs)
  (bytes-with-slice (mk-bytes bs)
    (lambda (s n) (http-req-feed! p s n))))

(define (vec-ref-at v idx)
  (vec-with-ref v idx (lambda (x) x) #f))

;; The tagged JSON of a value.
(define (format-val kind fval data)
  (bytes->racket (daemon-json-format-tagged-val kind 0 fval (mk-bytes data))))

;; The argument in a request with this tagged JSON, or #f if the request is refused.
(define (parse-val json)
  (define pp (daemon-parse-execute-json
               (mk-bytes (bytes-append #"{\"sql\":\"SELECT ?1\",\"args\":[" json #"]}"))))
  (and (= (br:field-ref pp 'ok) 1)
       (vec-ref-at (br:field-ref pp 'args) 0)))

;; Eight random bytes as a double, so any exponent, subnormals, infinities and NaNs.
(define (random-double)
  (floating-point-bytes->real (apply bytes (for/list ([_ 8]) (random 256)))))

(define (run-daemon-proto-tests)
  (set! pass-count 0)
  (set! fail-count 0)
  (with-sqlite-model-shims
    (lambda () (run-daemon-proto-tests-body)))
  (printf "Daemon proto tests: ~a passed, ~a failed\n" pass-count fail-count)
  (values pass-count fail-count))

(define (run-daemon-proto-tests-body)

  (printf "--- Baton, Base64 & Constant-Time Auth Tests ---\n")
  (let ()
    ;; Base64 round-trip with binary NUL bytes
    (define raw #"\x00\x01\x02hello\xff\xfe\x80\x00")
    (define enc (daemon-b64-encode (mk-bytes raw)))
    (define dec (daemon-b64-decode enc))
    (check "base64 binary round-trip" (equal? (bytes->racket dec) raw))

    ;; Invalid base64 rejected
    (define bad-b64?
      (with-handlers ([exn:fail? (lambda (_) #t)]
                      [(lambda (_) #t) (lambda (_) #t)])
        (daemon-b64-decode (mk-bytes #"not!valid!base64"))
        #f))
    (check "invalid base64 aborts" bad-b64?)

    ;; Constant-time equality
    (check "ct-eq equal" (daemon-ct-eq-bytes (mk-bytes #"secret-tok") (mk-bytes #"secret-tok")))
    (check "ct-eq unequal same len"
           (not (daemon-ct-eq-bytes (mk-bytes #"secret-tok") (mk-bytes #"secret-toK"))))
    (check "ct-eq unequal diff len"
           (not (daemon-ct-eq-bytes (mk-bytes #"secret") (mk-bytes #"secret2"))))

    ;; HMAC-SHA256 baton sign & verify
    (define sec (mk-bytes #"0123456789abcdef0123456789abcdef"))
    (define h (daemon-target-hash (mk-bytes #"appdb") 0 (mk-bytes #"feat")))
    (define info (BatonInfo 3 BATON_FLAG_READONLY 0 42 9999999999 7 h 0))
    (define tok (daemon-baton-sign sec info))
    (check "baton exact 59 chars" (= (bytes-len tok) BATON_STR_LEN))
    (define verified (daemon-baton-verify sec tok))
    (check "baton round-trip worker_id" (= (br:field-ref verified 'worker-id) 3))
    (check "baton round-trip flags" (= (br:field-ref verified 'flags) BATON_FLAG_READONLY))
    (check "baton round-trip slot_id" (= (br:field-ref verified 'slot-id) 42))
    (check "baton round-trip generation" (= (br:field-ref verified 'generation) 9999999999))
    (check "baton round-trip seq" (= (br:field-ref verified 'seq) 7))
    (check "baton round-trip db_hash" (= (br:field-ref verified 'db-hash) h))

    ;; Tampering detection (flip 1 char)
    (define tampered-bs (bytes-copy (bytes->racket tok)))
    (bytes-set! tampered-bs 10 (if (= (bytes-ref tampered-bs 10) 65) 66 65))
    (define tampered-rejected?
      (with-handlers ([(lambda (_) #t) (lambda (_) #t)])
        (daemon-baton-verify sec (mk-bytes tampered-bs))
        #f))
    (check "tampered baton rejected" tampered-rejected?)

    ;; Wrong secret rejected
    (define wrong-sec-rejected?
      (with-handlers ([(lambda (_) #t) (lambda (_) #t)])
        (daemon-baton-verify (mk-bytes #"wrong-secret-key-0123456789abcdef") tok)
        #f))
    (check "wrong-secret baton rejected" wrong-sec-rejected?))

  (printf "--- HTTP/1.1 Request Parser & Smuggling Defense Tests ---\n")
  (let ()
    ;; Incremental byte-by-byte POST with Content-Length + Bearer token + keep-alive pipelining
    (define req1
      (bytes-append
        #"POST /v1/dbs/app/pipeline?branch=feat HTTP/1.1\r\n"
        #"Host: localhost:8080\r\n"
        #"Authorization: Bearer my-secret-token\r\n"
        #"Content-Length: 15\r\n"
        #"Connection: keep-alive\r\n"
        #"\r\n"
        #"{\"requests\":[]}"
        #"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n"))
    (define p (http-req-new 4096 65536))
    (define rc1 (feed-bytes! p req1))
    (check "http feed pipelined req1 done" (= rc1 1))
    (check "http method POST" (= (br:field-ref p 'method) HTTP_METHOD_POST))
    (check "http keep-alive 1" (= (br:field-ref p 'keep-alive) 1))
    (check "http target extracted"
           (equal? (bytes->racket (br:field-ref p 'target))
                   #"/v1/dbs/app/pipeline?branch=feat"))
    (check "http bearer extracted"
           (equal? (bytes->racket (http-req-extract-bearer (br:field-ref p 'auth-header)))
                   #"my-secret-token"))
    (check "http body extracted"
           (equal? (bytes->racket (br:field-ref p 'body)) #"{\"requests\":[]}"))
    ;; Parse second pipelined request from leftover bytes
    (define rem (subbytes req1 (br:field-ref p 'last-consumed)))
    (http-req-reset! p)
    (define rc2 (feed-bytes! p rem))
    (check "http feed pipelined req2 done" (= rc2 1))
    (check "http req2 method GET" (= (br:field-ref p 'method) HTTP_METHOD_GET))
    (check "http req2 target /healthz"
           (equal? (bytes->racket (br:field-ref p 'target)) #"/healthz"))

    ;; Chunked Transfer-Encoding (split into tiny 3-byte slices!)
    (define chunked-raw
      (bytes-append
        #"POST /v1/dbs/app/execute HTTP/1.1\r\n"
        #"Host: localhost\r\n"
        #"Transfer-Encoding: chunked\r\n\r\n"
        #"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"))
    (http-req-reset! p)
    (define last-rc 0)
    (for ([off (in-range 0 (bytes-length chunked-raw) 3)])
      (define piece (subbytes chunked-raw off (min (+ off 3) (bytes-length chunked-raw))))
      (set! last-rc (feed-bytes! p piece)))
    (check "chunked incremental decode done" (= last-rc 1))
    (check "chunked body exact"
           (equal? (bytes->racket (br:field-ref p 'body)) #"hello world"))

    ;; Smuggling defense: reject simultaneous Content-Length + Transfer-Encoding
    (define smuggle-cl-te
      #"POST /v1/dbs/a/execute HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
    (http-req-reset! p)
    (check "reject CL + TE smuggling"
           (and (= (feed-bytes! p smuggle-cl-te) -1)
                (= (br:field-ref p 'err-status) 400)))

    ;; Smuggling defense: reject duplicate Content-Length
    (define dup-cl
      #"POST /v1/dbs/a/execute HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nhi")
    (http-req-reset! p)
    (check "reject duplicate Content-Length"
           (and (= (feed-bytes! p dup-cl) -1)
                (= (br:field-ref p 'err-status) 400)))

    ;; Missing Host on HTTP/1.1 rejected
    (define no-host #"GET /healthz HTTP/1.1\r\n\r\n")
    (http-req-reset! p)
    (check "reject HTTP/1.1 without Host"
           (and (= (feed-bytes! p no-host) -1)
                (= (br:field-ref p 'err-status) 400)))

    ;; Payload too large -> 413
    (define p-small (http-req-new 512 8))
    (define too-big #"POST /v1/dbs/a/execute HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n")
    (check "reject body > max_body_bytes with 413"
           (and (= (feed-bytes! p-small too-big) -1)
                (= (br:field-ref p-small 'err-status) 413))))

  (printf "--- Strict Router & Path Traversal Tests ---\n")
  (let ()
    (check "valid db name" (daemon-valid-db-name? (mk-bytes #"prod_db-1.0")))
    (check "reject traversal .." (not (daemon-valid-db-name? (mk-bytes #"../etc"))))
    (check "reject embedded .." (not (daemon-valid-db-name? (mk-bytes #"a..b"))))
    (check "reject slash in db" (not (daemon-valid-db-name? (mk-bytes #"a/b"))))
    (check "reject leading dot" (not (daemon-valid-db-name? (mk-bytes #".hidden"))))

    (define r1 (daemon-parse-route HTTP_METHOD_POST (mk-bytes #"/v1/dbs/mydb/pipeline?branch=feat-1")))
    (check "route pipeline + branch"
           (and (= (br:field-ref r1 'route-id) ROUTE_DB_PIPELINE)
                (equal? (bytes->racket (br:field-ref r1 'db-name)) #"mydb")
                (= (br:field-ref r1 'ref-kind) 0)
                (equal? (bytes->racket (br:field-ref r1 'ref-name)) #"feat-1")))

    (define r-both (daemon-parse-route HTTP_METHOD_POST
                                       (mk-bytes #"/v1/dbs/mydb/pipeline?branch=a&snapshot=b")))
    (check "reject simultaneous branch & snapshot query"
           (= (br:field-ref r-both 'route-id) ROUTE_BAD_REQUEST))

    (define r-trav (daemon-parse-route HTTP_METHOD_POST (mk-bytes #"/v1/dbs/%2e%2e/execute")))
    (check "reject percent-encoded path traversal db"
           (= (br:field-ref r-trav 'route-id) ROUTE_BAD_REQUEST))

    (define r-prom (daemon-parse-route HTTP_METHOD_POST
                                       (mk-bytes #"/v1/dbs/mydb/branches/feat/promote")))
    (check "route branch promote"
           (and (= (br:field-ref r-prom 'route-id) ROUTE_BRANCH_PROMOTE)
                (equal? (bytes->racket (br:field-ref r-prom 'ref-name)) #"feat")))

    (define r-diff (daemon-parse-route HTTP_METHOD_GET
                                       (mk-bytes #"/v1/dbs/mydb/diff?from=v1&from_kind=snapshot&to=feat&include_add_drop_rows=1")))
    (check "route diff query params"
           (and (= (br:field-ref r-diff 'route-id) ROUTE_DB_DIFF)
                (= (br:field-ref r-diff 'from-kind) 1)
                (equal? (bytes->racket (br:field-ref r-diff 'from-name)) #"v1")
                (= (br:field-ref r-diff 'to-kind) 0)
                (equal? (bytes->racket (br:field-ref r-diff 'to-name)) #"feat")
                (= (br:field-ref r-diff 'include-add-drop) 1))))

  (printf "--- Tagged Value JSON & Pipeline Parser Tests ---\n")
  (let ()
    (define pipe-json
      (bytes-append
        #"{\"requests\":["
        #"{\"type\":\"begin\",\"mode\":\"read_write\"},"
        #"{\"type\":\"execute\",\"stmt\":{"
        #"\"sql\":\"INSERT INTO t VALUES (?1, ?2, ?3, ?4, ?5)\","
        #"\"args\":["
        #"{\"type\":\"null\"},"
        #"{\"type\":\"integer\",\"value\":\"9223372036854775807\"},"
        #"{\"type\":\"float\",\"value\":3.5},"
        #"{\"type\":\"text\",\"value\":\"hi\\n\\\"world\\\"\"},"
        #"{\"type\":\"blob\",\"base64\":\"AAEC/w==\"}"
        #"]}},"
        #"{\"type\":\"commit\"}]}"))
    (define pp (daemon-parse-pipeline-json (mk-bytes pipe-json)))
    (check "pipeline parsed ok" (= (br:field-ref pp 'ok) 1))
    (check "pipeline op count 3" (= (vec-len (br:field-ref pp 'ops)) 3))
    (check "pipeline arg count 5" (= (vec-len (br:field-ref pp 'args)) 5))

    ;; Check exact 64-bit integer precision (INT64_MAX) and binary blob decode
    (define a1 (vec-ref-at (br:field-ref pp 'args) 1))
    (check "tagged INT64_MAX exact"
           (and (= (br:field-ref a1 'kind) VAL_INTEGER)
                (= (br:field-ref a1 'ival) 9223372036854775807)))
    (define a3 (vec-ref-at (br:field-ref pp 'args) 3))
    (check "tagged text escape decode"
           (and (= (br:field-ref a3 'kind) VAL_TEXT)
                (equal? (bytes->racket (br:field-ref a3 'data)) #"hi\n\"world\"")))
    (define a4 (vec-ref-at (br:field-ref pp 'args) 4))
    (check "tagged blob base64 decode"
           (and (= (br:field-ref a4 'kind) VAL_BLOB)
                (equal? (bytes->racket (br:field-ref a4 'data)) #"\x00\x01\x02\xff")))

    ;; Overflow integer > INT64_MAX rejected!
    (define ovf-json
      #"{\"sql\":\"SELECT ?1\",\"args\":[{\"type\":\"integer\",\"value\":\"9223372036854775808\"}]}")
    (define pp-ovf (daemon-parse-execute-json (mk-bytes ovf-json)))
    (check "tagged integer overflow rejected" (= (br:field-ref pp-ovf 'ok) 0))

    ;; INT64_MIN accepted and formatted back identically!
    (define min-json
      #"{\"sql\":\"SELECT ?1\",\"args\":[{\"type\":\"integer\",\"value\":\"-9223372036854775808\"}]}")
    (define pp-min (daemon-parse-execute-json (mk-bytes min-json)))
    (check "tagged INT64_MIN accepted"
           (and (= (br:field-ref pp-min 'ok) 1)
                (= (br:field-ref (vec-ref-at (br:field-ref pp-min 'args) 0) 'ival)
                   -9223372036854775808)))

    ;; Tagged value formatting
    (define fmt-i (daemon-json-format-tagged-val VAL_INTEGER -9223372036854775808 0.0 (bytes-empty)))
    (check "format INT64_MIN tagged"
           (equal? (bytes->racket fmt-i) #"{\"type\":\"integer\",\"value\":\"-9223372036854775808\"}"))
    (define fmt-b (daemon-json-format-tagged-val VAL_BLOB 0 0.0 (mk-bytes #"\x00\x01\x02\xff")))
    (check "format blob tagged"
           (equal? (bytes->racket fmt-b) #"{\"type\":\"blob\",\"base64\":\"AAEC/w==\"}"))
    (define fmt-t (daemon-json-format-tagged-val VAL_BOOL 1 0.0 (bytes-empty)))
    (check "format bool true tagged"
           (equal? (bytes->racket fmt-t) #"{\"type\":\"boolean\",\"value\":true}"))
    (define fmt-f (daemon-json-format-tagged-val VAL_BOOL 0 0.0 (bytes-empty)))
    (check "format bool false tagged"
           (equal? (bytes->racket fmt-f) #"{\"type\":\"boolean\",\"value\":false}"))
    (define fmt-u (daemon-json-format-tagged-val VAL_UUID 0 0.0 (mk-bytes #"550e8400-e29b-41d4-a716-446655440000")))
    (check "format uuid tagged"
           (equal? (bytes->racket fmt-u) #"{\"type\":\"uuid\",\"value\":\"550e8400-e29b-41d4-a716-446655440000\"}"))
    (define fmt-j (daemon-json-format-tagged-val VAL_JSON 0 0.0 (mk-bytes #"{\"a\":1,\"ok\":true}")))
    (check "format json raw tagged"
           (equal? (bytes->racket fmt-j) #"{\"type\":\"json\",\"value\":{\"a\":1,\"ok\":true}}"))
    (define fmt-a (daemon-json-format-tagged-val VAL_ARRAY 0 0.0 (mk-bytes #"[1,\"two\",true,null]")))
    (check "format array raw tagged"
           (equal? (bytes->racket fmt-a) #"{\"type\":\"array\",\"value\":[1,\"two\",true,null]}"))
    (check "format JSON that is not UTF-8"
           (equal? (format-val VAL_JSON 0.0 #"[\"\303\251\377\",1]") #"{\"type\":\"json\",\"value\":[\"\303\251\357\277\275\",1]}"))
    (check "format array that is not UTF-8"
           (equal? (format-val VAL_ARRAY 0.0 #"[\"\355\240\200\"]")
                   #"{\"type\":\"array\",\"value\":[\"\357\277\275\357\277\275\357\277\275\"]}"))
    (check "quote a name that is not UTF-8"
           (equal? (bytes->racket (daemon-json-quote-bytes (mk-bytes #"a\377\"\303"))) #"\"a\357\277\275\\\"\357\277\275\""))
    (define rich-json
      #"{\"sql\":\"SELECT ?1, ?2, ?3, ?4, ?5\",\"args\":[{\"type\":\"boolean\",\"value\":true},{\"type\":\"boolean\",\"value\":false},{\"type\":\"uuid\",\"value\":\"550e8400-e29b-41d4-a716-446655440000\"},{\"type\":\"json\",\"value\":{\"k\":[1,true]}},{\"type\":\"array\",\"value\":[10,\"hi\",false]}]}")
    (define pp-rich (daemon-parse-execute-json (mk-bytes rich-json)))
    (check "rich bool/uuid/json/array args parsed ok"
           (and (= (br:field-ref pp-rich 'ok) 1)
                (= (vec-len (br:field-ref pp-rich 'args)) 5)
                (= (br:field-ref (vec-ref-at (br:field-ref pp-rich 'args) 0) 'kind) VAL_BOOL)
                (= (br:field-ref (vec-ref-at (br:field-ref pp-rich 'args) 0) 'ival) 1)
                (= (br:field-ref (vec-ref-at (br:field-ref pp-rich 'args) 1) 'kind) VAL_BOOL)
                (= (br:field-ref (vec-ref-at (br:field-ref pp-rich 'args) 1) 'ival) 0)
                (= (br:field-ref (vec-ref-at (br:field-ref pp-rich 'args) 2) 'kind) VAL_UUID)
                (equal? (bytes->racket (br:field-ref (vec-ref-at (br:field-ref pp-rich 'args) 2) 'data))
                        #"550e8400-e29b-41d4-a716-446655440000")
                (= (br:field-ref (vec-ref-at (br:field-ref pp-rich 'args) 3) 'kind) VAL_JSON)
                (equal? (bytes->racket (br:field-ref (vec-ref-at (br:field-ref pp-rich 'args) 3) 'data))
                        #"{\"k\":[1,true]}")
                (= (br:field-ref (vec-ref-at (br:field-ref pp-rich 'args) 4) 'kind) VAL_ARRAY)
                (equal? (bytes->racket (br:field-ref (vec-ref-at (br:field-ref pp-rich 'args) 4) 'data))
                        #"[10,\"hi\",false]"))))

  (printf "--- Exact REAL & TEXT Values ---\n")
  (let ()
    (define (check-real name d json)
      (define tagged (bytes-append #"{\"type\":\"float\",\"value\":" json #"}"))
      (define back (parse-val tagged))
      (check (format "format ~a" name) (equal? (format-val VAL_FLOAT d #"") tagged)
             (format "~a" (format-val VAL_FLOAT d #"")))
      (check (format "parse ~a" name)
             (and back (= (br:field-ref back 'kind) VAL_FLOAT) (eqv? (br:field-ref back 'fval) d))))
    (check-real "0.1+0.2" (+ 0.1 0.2) #"0.30000000000000004")
    (check-real "0.1" 0.1 #"0.1")
    (check-real "3.25" 3.25 #"3.25")
    (check-real "a whole number" 1.0 #"1.0")
    (check-real "1.0/3" (/ 1.0 3) #"0.3333333333333333")
    (check-real "the largest double" 1.7976931348623157e308 #"1.7976931348623157e+308")
    (check-real "the smallest double" 5e-324 #"4.94065645841247e-324")
    (check-real "0.0" 0.0 #"0.0")
    (check-real "-0.0" -0.0 #"-0.0")
    (check-real "Infinity" +inf.0 #"\"Infinity\"")
    (check-real "-Infinity" -inf.0 #"\"-Infinity\"")
    (check "NaN is null" (equal? (format-val VAL_FLOAT +nan.0 #"") #"{\"type\":\"null\"}"))
    (check "no other string is a float"
           (not (or (parse-val #"{\"type\":\"float\",\"value\":\"NaN\"}")
                    (parse-val #"{\"type\":\"float\",\"value\":\"0.5\"}")
                    (parse-val #"{\"type\":\"float\",\"value\":\"infinity\"}"))))
    (check "the shortest spelling of the smallest double"
           (eqv? (br:field-ref (parse-val #"{\"type\":\"float\",\"value\":5e-324}") 'fval) 5e-324))

    ;; Racket reads the digits independently of the daemon's own parser.
    (define seed 20261226)
    (random-seed seed)
    (define changed
      (for*/list ([_ 300]
                  [d (in-value (random-double))]
                  #:unless (or (nan? d) (infinite? d))
                  [tagged (in-value (format-val VAL_FLOAT d #""))]
                  [digits (in-value (cadr (regexp-match #rx#"\"value\":(.*)}$" tagged)))]
                  #:unless (and (eqv? (exact->inexact (string->number (bytes->string/latin-1 digits) 10 'read 'decimal-as-exact)) d)
                                (eqv? (br:field-ref (parse-val tagged) 'fval) d)))
        d))
    (check "random doubles keep all their bits" (null? changed) (format "seed ~a: ~a" seed changed))

    (define (check-text name data tagged)
      (define back (parse-val tagged))
      (check (format "format ~a" name) (equal? (format-val VAL_TEXT 0.0 data) tagged)
             (format "~a" (format-val VAL_TEXT 0.0 data)))
      (check (format "parse ~a" name)
             (and back (= (br:field-ref back 'kind) VAL_TEXT) (equal? (bytes->racket (br:field-ref back 'data)) data))))
    (check-text "UTF-8 with a NUL" #"\303\251\0\360\237\230\200" #"{\"type\":\"text\",\"value\":\"\303\251\\u0000\360\237\230\200\"}")
    (check-text "text that is not UTF-8" #"\377" #"{\"type\":\"text\",\"base64\":\"/w==\"}")
    (check-text "char(0xD800)" #"\355\240\200" #"{\"type\":\"text\",\"base64\":\"7aCA\"}")
    (check-text "an unfinished character" #"abcdefgh\303" #"{\"type\":\"text\",\"base64\":\"YWJjZGVmZ2jD\"}")
    (check "text needs its value or valid base64"
           (not (or (parse-val #"{\"type\":\"text\"}")
                    (parse-val #"{\"type\":\"text\",\"base64\":\"*\"}")
                    (parse-val #"{\"type\":\"text\",\"base64\":1}"))))))

(module+ main
  (define-values (p f) (run-daemon-proto-tests))
  (unless (= f 0) (exit 1)))
