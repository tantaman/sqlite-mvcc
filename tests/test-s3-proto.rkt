#lang racket/base

;; Verification Suite for 0-Unsafe, Z3-Proven S3 Crypto, SigV4, HTTP/1.1 & URI Parsers
;; (`sqlite/s3-crypto.rkt` & `sqlite/s3-http.rkt`).

(require racket/bytes
         racket/format
         racket/string
         bedrock/model/runtime
         sqlite/model-shims
         (except-in sqlite/common/bytes bytes-set!)
         sqlite/s3/s3-crypto
         sqlite/s3/s3-http
         sqlite/s3/s3-cache
         sqlite/format/branch-format
         bedrock/std/vec)

(provide run-s3-proto-tests)

(define passed 0)
(define failed 0)

(define (check-eq label got expected)
  (if (equal? got expected)
      (begin
        (set! passed (add1 passed))
        (printf "  [PASS] ~a\n" label))
      (begin
        (set! failed (add1 failed))
        (printf "  [FAIL] ~a: got ~s, expected ~s\n" label got expected))))

(define (make-u8-slice n)
  (br:bytes->slice (make-bytes n 0)))

(define (bs->bytes bstr)
  (define sl (br:bytes->slice (bytes-copy bstr)))
  (bytes-from-slice sl (bytes-length bstr)))

(define (bedrock-bytes->bstr bb)
  (define n (bytes-len bb))
  (define out (make-bytes n 0))
  (for ([i (in-range n)])
    (bytes-set! out i (bytes-get bb i)))
  out)

(define (bstr->slice bstr)
  (values (br:bytes->slice (bytes-copy bstr)) (bytes-length bstr)))

(define (slice->cstr-bstr sl max-n)
  (define end
    (for/first ([i (in-range max-n)]
                #:when (= (br:slice-ref sl i) 0))
      i))
  (define n (or end max-n))
  (define out (make-bytes n 0))
  (for ([i (in-range n)])
    (bytes-set! out i (br:slice-ref sl i)))
  out)

(define (sha256-hex-str bstr)
  (define bb (bs->bytes bstr))
  (define dg (s3-sha256-bytes bb))
  (define hx (s3-hex-lower-bytes dg))
  (bytes->string/utf-8 (bedrock-bytes->bstr hx)))

(define (hmac-hex-str key-bstr msg-bstr)
  (define kb (bs->bytes key-bstr))
  (define mb (bs->bytes msg-bstr))
  (define mac (s3-hmac-sha256-bytes kb mb))
  (define hx (s3-hex-lower-bytes mac))
  (bytes->string/utf-8 (bedrock-bytes->bstr hx)))

(define (run-s3-proto-tests)
  (set! passed 0)
  (set! failed 0)
  (with-sqlite-model-shims
    (lambda ()
    (printf "\n=== 1. FIPS 180-4 SHA-256 & RFC 4231 HMAC-SHA256 Vectors ===\n")
    (check-eq "SHA-256 empty string"
              (sha256-hex-str #"")
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    (check-eq "SHA-256 \"abc\""
              (sha256-hex-str #"abc")
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    (check-eq "SHA-256 56-byte (boundary pad across 2 blocks)"
              (sha256-hex-str #"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
    (check-eq "SHA-256 112-byte multi-block"
              (sha256-hex-str #"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu")
              "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1")
    ;; Incremental SHA-256 update split across odd chunk sizes
    (let ()
      (define ctx (br:make-mut (s3-sha256-ctx-new)))
      (for ([part (in-list (list #"abcd" #"bcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnop" #"nopq"))])
        (define-values (sl n) (bstr->slice part))
        (s3-sha256-update! ctx sl n))
      (define out (make-u8-slice 32))
      (s3-sha256-final-into! ctx out 32)
      (define hx (make-u8-slice 64))
      (s3-hex-lower-slice out 32 hx 64)
      (check-eq "SHA-256 incremental chunked update"
                (bytes->string/utf-8 (slice->cstr-bstr hx 64))
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"))

    ;; RFC 4231 Test Case 2 ("Jefe" / "what do ya want for nothing?")
    (check-eq "HMAC-SHA256 RFC 4231 Case 2"
              (hmac-hex-str #"Jefe" #"what do ya want for nothing?")
              "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    ;; RFC 4231 Test Case 6 (131-byte key > 64 bytes -> hashed key path)
    (check-eq "HMAC-SHA256 RFC 4231 Case 6 (131-byte key)"
              (hmac-hex-str (make-bytes 131 #xaa)
                            #"Test Using Larger Than Block-Size Key - Hash Key First")
              "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")

    (printf "\n=== 2. AWS SigV4 Canonical URI & Request Signing ===\n")
    (let ()
      (define-values (bp bpl) (bstr->slice #"v1/api"))
      (define-values (bk bkl) (bstr->slice #"my bucket"))
      (define-values (ky kyl) (bstr->slice #"///seg/a b~c.cow"))
      (define u (s3-build-canonical-uri-bytes bp bpl bk bkl #t ky kyl))
      (check-eq "SigV4 canonical URI path-style encoding"
                (bytes->string/utf-8 (bedrock-bytes->bstr u))
                "/v1/api/my%20bucket/seg/a%20b~c.cow"))

    ;; AWS SigV4 official S3 GET example (with Range header)
    (let ()
      (define-values (m ml)     (bstr->slice #"GET"))
      (define-values (u ul)     (bstr->slice #"/test.txt"))
      (define-values (q ql)     (bstr->slice #""))
      (define-values (h hl)     (bstr->slice #"examplebucket.s3.amazonaws.com"))
      (define-values (r rl)     (bstr->slice #"us-east-1"))
      (define-values (ak akl)   (bstr->slice #"AKIAIOSFODNN7EXAMPLE"))
      (define-values (sk skl)   (bstr->slice #"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"))
      (define-values (st stl)   (bstr->slice #""))
      (define-values (rg rgl)   (bstr->slice #"bytes=0-9"))
      (define-values (im iml)   (bstr->slice #""))
      (define-values (inm inml) (bstr->slice #""))
      (define-values (bd bdl)   (bstr->slice #""))
      (define-values (dt dtl)   (bstr->slice #"20130524T000000Z"))
      (define ph (make-u8-slice 65))
      (define au (make-u8-slice 1024))
      (define rc (s3-sigv4-sign-into! m ml u ul q ql h hl r rl ak akl sk skl st stl
                                      rg rgl im iml inm inml bd bdl dt dtl ph 65 au 1024))
      (check-eq "SigV4 official S3 GET rc == 1" rc 1)
      (check-eq "SigV4 official S3 GET payload hash"
                (bytes->string/utf-8 (slice->cstr-bstr ph 65))
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
      (check-eq "SigV4 official S3 GET Authorization header"
                (bytes->string/utf-8 (slice->cstr-bstr au 1024))
                "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"))

    ;; Native GCS GOOG4-HMAC-SHA256 signing (default region "auto", signs x-goog-if-generation-match & x-goog-user-project)
    (let ()
      (define-values (m ml)     (bstr->slice #"PUT"))
      (define-values (u ul)     (bstr->slice #"/test-bucket/meta/head"))
      (define-values (q ql)     (bstr->slice #""))
      (define-values (h hl)     (bstr->slice #"storage.googleapis.com"))
      (define-values (r rl)     (bstr->slice #""))
      (define-values (ak akl)   (bstr->slice #"GOOG1TESTKEY"))
      (define-values (sk skl)   (bstr->slice #"testsecret123"))
      (define-values (rg rgl)   (bstr->slice #"bytes=0-8"))
      (define-values (inm inml) (bstr->slice #"\"e1\""))
      (define-values (gm gml)   (bstr->slice #"42"))
      (define-values (up upl)   (bstr->slice #"proj-1"))
      (define-values (bd bdl)   (bstr->slice #"hello gcs"))
      (define-values (dt dtl)   (bstr->slice #"20260401T120000Z"))
      (define ph (make-u8-slice 65))
      (define au (make-u8-slice 1024))
      (define rc (s3-goog4-sign-into! m ml u ul q ql h hl r rl ak akl sk skl
                                      rg rgl inm inml gm gml up upl bd bdl dt dtl ph 65 au 1024))
      (check-eq "GOOG4 PUT rc == 1" rc 1)
      (check-eq "GOOG4 PUT payload hash"
                (bytes->string/utf-8 (slice->cstr-bstr ph 65))
                "e9a788a8050dc96ec5da22a3086c3ff337d83a1bf6271d9e44487dae28d95dca")
      (check-eq "GOOG4 PUT Authorization header (default region auto, zero x-amz-*)"
                (bytes->string/utf-8 (slice->cstr-bstr au 1024))
                "GOOG4-HMAC-SHA256 Credential=GOOG1TESTKEY/20260401/auto/storage/goog4_request, SignedHeaders=host;if-none-match;range;x-goog-content-sha256;x-goog-date;x-goog-if-generation-match;x-goog-user-project, Signature=514fd36bda42aca74d1b8f1554ef48cc0eab58663a244e214318a009fcfc84c1")
      ;; Anonymous returns 0 and empty Authorization
      (define-values (e0 l0) (bstr->slice #""))
      (define rc-anon (s3-goog4-sign-into! m ml u ul q ql h hl r rl e0 l0 sk skl
                                           rg rgl inm inml gm gml up upl bd bdl dt dtl ph 65 au 1024))
      (check-eq "GOOG4 anonymous rc == 0" rc-anon 0)
      (check-eq "GOOG4 anonymous empty auth" (bytes->string/utf-8 (slice->cstr-bstr au 1024)) ""))

    (printf "\n=== 3. HTTP/1.1 Response & Chunked Parser (Trickle + Adversarial) ===\n")
    ;; Byte-by-byte trickle of 100 Continue + 200 OK chunked with trailer
    (let ()
      (define p (br:make-mut (s3-http-resp-new)))
      (check-eq "fresh parser is pristine" (s3-http-resp-is-pristine p) 1)
      (define raw
        (bytes-append
         #"HTTP/1.1 100 Continue\r\n\r\n"
         #"HTTP/1.1 200 OK\r\n"
         #"ETag: \"abc-123\"\r\n"
         #"Transfer-Encoding: chunked\r\n"
         #"\r\n"
         #"5\r\nHello\r\n"
         #"7;ext=1\r\n, world\r\n"
         #"0\r\nX-Trailer: ok\r\n\r\n"))
      (define last-rc 0)
      (for ([i (in-range (bytes-length raw))])
        (define one (make-u8-slice 1))
        (br:slice-set! one 0 (bytes-ref raw i))
        (set! last-rc (s3-http-resp-feed! p one 1)))
      (check-eq "100 Continue + chunked trickle completes (rc=1)" last-rc 1)
      (check-eq "status == 200" (s3-http-resp-status p) 200)
      (check-eq "keep-alive conn_close == 0" (s3-http-resp-conn-close p) 0)
      (define bbuf (make-u8-slice 32))
      (define blen (s3-http-resp-copy-body p bbuf 32))
      (check-eq "chunked decoded body == Hello, world"
                (bytes->string/utf-8 (slice->cstr-bstr bbuf blen))
                "Hello, world")
      (define ebuf (make-u8-slice 64))
      (define elen (s3-http-resp-copy-etag p ebuf 64))
      (check-eq "ETag extracted"
                (bytes->string/utf-8 (slice->cstr-bstr ebuf elen))
                "\"abc-123\""))

    ;; Adversarial: Content-Length u64 overflow MUST be rejected (-1)
    (let ()
      (define p (br:make-mut (s3-http-resp-new)))
      (define-values (sl n)
        (bstr->slice #"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n\r\n"))
      (check-eq "Content-Length u64 overflow rejected"
                (s3-http-resp-feed! p sl n) -1))

    ;; Adversarial: chunked hex u64 overflow MUST be rejected (-1)
    (let ()
      (define p (br:make-mut (s3-http-resp-new)))
      (define-values (sl n)
        (bstr->slice #"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff1\r\n"))
      (check-eq "Chunked size hex overflow rejected"
                (s3-http-resp-feed! p sl n) -1))

    ;; HTTP/1.0 EOF-delimited response
    (let ()
      (define p (br:make-mut (s3-http-resp-new)))
      (define-values (sl n)
        (bstr->slice #"HTTP/1.0 200 OK\r\n\r\npayload"))
      (check-eq "HTTP/1.0 EOF response needs EOF (rc=0)" (s3-http-resp-feed! p sl n) 0)
      (check-eq "HTTP/1.0 eof-complete == 1" (s3-http-resp-eof-complete p) 1)
      (check-eq "HTTP/1.0 conn-close == 1" (s3-http-resp-conn-close p) 1)
      (check-eq "HTTP/1.0 retry-after-ms == 0" (s3-http-resp-retry-after-ms p) 0))

    ;; Retry-After delta-seconds parsing, clamping, non-numeric tolerance & reset
    (let ()
      (define p (br:make-mut (s3-http-resp-new)))
      (define-values (sl1 n1)
        (bstr->slice #"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 2\r\nContent-Length: 0\r\n\r\n"))
      (check-eq "429 Retry-After: 2 parses (rc=1)" (s3-http-resp-feed! p sl1 n1) 1)
      (check-eq "429 status" (s3-http-resp-status p) 429)
      (check-eq "429 Retry-After == 2000 ms" (s3-http-resp-retry-after-ms p) 2000)

      (s3-http-resp-reset! p)
      (check-eq "reset clears retry-after-ms" (s3-http-resp-retry-after-ms p) 0)
      (define-values (sl2 n2)
        (bstr->slice #"HTTP/1.1 503 Service Unavailable\r\nretry-after: 999999999\r\nContent-Length: 0\r\n\r\n"))
      (check-eq "503 large Retry-After parses (rc=1)" (s3-http-resp-feed! p sl2 n2) 1)
      (check-eq "503 large Retry-After clamped to 3600000 ms" (s3-http-resp-retry-after-ms p) 3600000)

      (s3-http-resp-reset! p)
      (define-values (sl3 n3)
        (bstr->slice #"HTTP/1.1 503 Service Unavailable\r\nRetry-After: Wed, 21 Oct 2026 07:28:00 GMT\r\nContent-Length: 0\r\n\r\n"))
      (check-eq "503 HTTP-date Retry-After tolerated (rc=1)" (s3-http-resp-feed! p sl3 n3) 1)
      (check-eq "503 HTTP-date Retry-After ignored (0 ms)" (s3-http-resp-retry-after-ms p) 0))

    ;; GCS x-goog-generation alongside ETag, 304, 412, and reset
    (let ()
      (define p (br:make-mut (s3-http-resp-new)))
      (define-values (sl1 n1)
        (bstr->slice #"HTTP/1.1 200 OK\r\nETag: \"abc123\"\r\nX-Goog-Generation: 1735430400123456\r\nContent-Length: 4\r\n\r\ntest"))
      (check-eq "GCS 200 response completes (rc=1)" (s3-http-resp-feed! p sl1 n1) 1)
      (check-eq "GCS 200 status" (s3-http-resp-status p) 200)
      (define gbuf (make-u8-slice 64))
      (define glen (s3-http-resp-copy-goog-gen p gbuf 64))
      (check-eq "GCS x-goog-generation extracted"
                (bytes->string/utf-8 (slice->cstr-bstr gbuf glen)) "1735430400123456")
      (define ebuf (make-u8-slice 64))
      (define elen (s3-http-resp-copy-etag p ebuf 64))
      (check-eq "GCS ETag extracted"
                (bytes->string/utf-8 (slice->cstr-bstr ebuf elen)) "\"abc123\"")
      (s3-http-resp-reset! p)
      (check-eq "GCS reset clears x-goog-generation" (s3-http-resp-goog-gen-len p) 0)
      (define-values (sl2 n2)
        (bstr->slice #"HTTP/1.1 304 Not Modified\r\nETag: \"abc123\"\r\n\r\n"))
      (check-eq "GCS 304 completes immediately (rc=1)" (s3-http-resp-feed! p sl2 n2) 1)
      (check-eq "GCS 304 status" (s3-http-resp-status p) 304)
      (s3-http-resp-reset! p)
      (define-values (sl3 n3)
        (bstr->slice #"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\n\r\n"))
      (check-eq "GCS 412 completes (rc=1)" (s3-http-resp-feed! p sl3 n3) 1)
      (check-eq "GCS 412 status" (s3-http-resp-status p) 412))

    (printf "\n=== 4. Endpoint URL, Open-URI & Policy Parsers ===\n")
    (let ()
      (define-values (sl n) (bstr->slice #"https://[::1]:9000/base/api///"))
      (define ep (s3-parse-endpoint-url sl n))
      (check-eq "IPv6 endpoint ok" (br:field-ref ep 'ok) 1)
      (check-eq "IPv6 endpoint is-https" (br:field-ref ep 'is-https) 1)
      (check-eq "IPv6 endpoint port" (br:field-ref ep 'port) 9000)
      (check-eq "IPv6 endpoint host" (bytes->string/utf-8 (bedrock-bytes->bstr (br:field-ref ep 'host))) "::1")
      (check-eq "IPv6 endpoint base-path trimmed"
                (bytes->string/utf-8 (bedrock-bytes->bstr (br:field-ref ep 'base-path))) "/base/api"))

    (let ()
      (define-values (sl n) (bstr->slice #"http://127.0.0.1:99999999999999999999/"))
      (define ep (s3-parse-endpoint-url sl n))
      (check-eq "Overflowed endpoint port rejected" (br:field-ref ep 'ok) 0))

    (let ()
      (define-values (sl n)
        (bstr->slice #"s3://my-bucket///db/prod///?endpoint=http%3A%2F%2F127.0.0.1%3A9000&secret_key=a+b%2Fc&path_style=1&cache_mb=128&chunk_pages=32&sync_ms=250&max_stale_ms=off&linger_ms=15&flush_ms=5000&flush_max_commits=500"))
      (define u (s3-parse-open-uri sl n))
      (check-eq "open URI ok" (br:field-ref u 'ok) 1)
      (check-eq "open URI bucket" (bytes->string/utf-8 (bedrock-bytes->bstr (br:field-ref u 'bucket))) "my-bucket")
      (check-eq "open URI prefix trimmed" (bytes->string/utf-8 (bedrock-bytes->bstr (br:field-ref u 'prefix))) "db/prod")
      (check-eq "open URI endpoint percent-decoded"
                (bytes->string/utf-8 (bedrock-bytes->bstr (br:field-ref u 'endpoint))) "http://127.0.0.1:9000")
      (check-eq "open URI secret_key preserves '+' and decodes '%2F'"
                (bytes->string/utf-8 (bedrock-bytes->bstr (br:field-ref u 'secret-key))) "a+b/c")
      (check-eq "open URI cache_mb" (br:field-ref u 'cache-mb) 128)
      (check-eq "open URI chunk_pages" (br:field-ref u 'chunk-pages) 32)
      (check-eq "open URI path_style" (br:field-ref u 'path-style) 1)
      (define sp (s3-parse-uri-sync-policy sl n))
      (check-eq "sync policy sync_ms" (br:field-ref sp 'sync-ms) 250)
      (check-eq "sync policy max_stale_ms=off" (br:field-ref sp 'max-stale-ms) #xffffffff)
      (define cp (s3-parse-uri-commit-policy sl n))
      (check-eq "commit policy linger_ms" (br:field-ref cp 'linger-ms) 15)
      (check-eq "commit policy flush_ms" (br:field-ref cp 'flush-ms) 5000)
      (check-eq "commit policy flush_max_commits" (br:field-ref cp 'flush-max-commits) 500))

    ;; GCS gs:// URI parsing + new query params + policy parsers + invalid cases
    (let ()
      (define-values (sl n)
        (bstr->slice #"gs://example-bucket///team/app/store///?auth=token_file&token_file=%2Frun%2Fsecrets%2Fgcs-token&bearer_token=tok%2B1%2F2&user_project=my-billing-proj&endpoint=http%3A%2F%2F127.0.0.1%3A4443&linger_ms=100&flush_ms=250&flush_max_commits=256&sync_ms=500&max_stale_ms=1000"))
      (define u (s3-parse-open-uri sl n))
      (check-eq "gs:// URI ok" (br:field-ref u 'ok) 1)
      (check-eq "gs:// URI scheme == URI_SCHEME_GCS" (br:field-ref u 'scheme) URI_SCHEME_GCS)
      (check-eq "gs:// URI is-mem == 0" (br:field-ref u 'is-mem) 0)
      (check-eq "gs:// URI bucket" (bytes->string/utf-8 (bedrock-bytes->bstr (br:field-ref u 'bucket))) "example-bucket")
      (check-eq "gs:// URI prefix trimmed" (bytes->string/utf-8 (bedrock-bytes->bstr (br:field-ref u 'prefix))) "team/app/store")
      (check-eq "gs:// URI auth" (bytes->string/utf-8 (bedrock-bytes->bstr (br:field-ref u 'auth))) "token_file")
      (check-eq "gs:// URI token_file decoded" (bytes->string/utf-8 (bedrock-bytes->bstr (br:field-ref u 'token-file))) "/run/secrets/gcs-token")
      (check-eq "gs:// URI bearer_token decoded" (bytes->string/utf-8 (bedrock-bytes->bstr (br:field-ref u 'bearer-token))) "tok+1/2")
      (check-eq "gs:// URI user_project" (bytes->string/utf-8 (bedrock-bytes->bstr (br:field-ref u 'user-project))) "my-billing-proj")
      (check-eq "gs:// URI endpoint decoded" (bytes->string/utf-8 (bedrock-bytes->bstr (br:field-ref u 'endpoint))) "http://127.0.0.1:4443")
      (define sp (s3-parse-uri-sync-policy sl n))
      (check-eq "gs:// sync_ms" (br:field-ref sp 'sync-ms) 500)
      (check-eq "gs:// max_stale_ms" (br:field-ref sp 'max-stale-ms) 1000)
      (define cp (s3-parse-uri-commit-policy sl n))
      (check-eq "gs:// linger_ms" (br:field-ref cp 'linger-ms) 100)
      (check-eq "gs:// flush_ms" (br:field-ref cp 'flush-ms) 250)
      (check-eq "gs:// flush_max_commits" (br:field-ref cp 'flush-max-commits) 256)
      (define-values (b1 l1) (bstr->slice #"gs:///only-prefix"))
      (check-eq "gs:// empty bucket rejected" (br:field-ref (s3-parse-open-uri b1 l1) 'ok) 0)
      (define-values (b2 l2) (bstr->slice #"gs://bkt/p?branch=a&snapshot=b"))
      (check-eq "gs:// branch+snapshot rejected" (br:field-ref (s3-parse-open-uri b2 l2) 'ok) 0))

    (printf "\n=== 5. S3 Ring Cache, Single-Flight, Disk LRU & Readahead (s3-cache.rkt) ===\n")
    ;; Ring cache: put, hit + page extract, short-tail zero-fill, seg eviction
    (let ()
      (define c (br:make-mut (s3-cache-new 16 1024)))
      (check-eq "empty ring miss returns -2"
                (s3-cache-ring-get-page! c 1 0 0 0 (make-u8-slice 4096) 4096) -2)
      ;; Put a 6000-byte chunk (page 0 full 4096 bytes, page 1 partial 1904 bytes)
      (define raw (make-bytes 6000 0))
      (for ([i (in-range 6000)]) (bytes-set! raw i (modulo (+ (* i 7) 3) 251)))
      (define-values (rsl rlen) (bstr->slice raw))
      (s3-cache-ring-put! c 1 0 rsl rlen)
      (check-eq "ring contains (1, 0)" (s3-cache-ring-contains? c 1 0) #t)
      (check-eq "ring count == 1" (s3-cache-ring-count c) 1)
      (check-eq "ring bytes == 6000" (s3-cache-ring-bytes c) 6000)
      (define p0 (make-u8-slice 4096))
      (check-eq "page 0 extract returns 4096"
                (s3-cache-ring-get-page! c 1 0 0 0 p0 4096) 4096)
      (check-eq "page 0 byte 0 matches" (br:slice-ref p0 0) (bytes-ref raw 0))
      (check-eq "page 0 byte 4095 matches" (br:slice-ref p0 4095) (bytes-ref raw 4095))
      (define p1 (make-u8-slice 4096))
      (br:slice-set! p1 2000 99)
      (check-eq "page 1 partial extract returns 1904"
                (s3-cache-ring-get-page! c 1 0 0 1 p1 4096) 1904)
      (check-eq "page 1 byte 1903 matches" (br:slice-ref p1 1903) (bytes-ref raw 5999))
      (check-eq "page 1 tail zero-padded" (br:slice-ref p1 2000) 0)
      (define p2 (make-u8-slice 4096))
      (br:slice-set! p2 0 77)
      (check-eq "page 2 past-EOF returns 0"
                (s3-cache-ring-get-page! c 1 0 0 2 p2 4096) 0)
      (check-eq "page 2 past-EOF zero-padded" (br:slice-ref p2 0) 0)
      ;; Put another seg and evict seg 1
      (s3-cache-ring-put! c 2 0 rsl rlen)
      (s3-cache-ring-evict-seg! c 1)
      (check-eq "seg 1 evicted" (s3-cache-ring-contains? c 1 0) #f)
      (check-eq "seg 2 retained" (s3-cache-ring-contains? c 2 0) #t)
      (check-eq "ring count == 1 after seg evict" (s3-cache-ring-count c) 1))

    ;; Single-flight insert/find/remove-if tag check
    (let ()
      (define c (br:make-mut (s3-cache-new 16 1024)))
      (check-eq "sf empty find == 0" (s3-cache-sf-find c 9 3) 0)
      (s3-cache-sf-insert! c 9 3 12345)
      (check-eq "sf finds inserted tag" (s3-cache-sf-find c 9 3) 12345)
      (s3-cache-sf-remove-if! c 9 3 99999)
      (check-eq "sf remove-if ignores mismatched tag" (s3-cache-sf-find c 9 3) 12345)
      (s3-cache-sf-remove-if! c 9 3 12345)
      (check-eq "sf remove-if removes matching tag" (s3-cache-sf-find c 9 3) 0))

    ;; Tier-2 disk LRU: touch promotion + budget eviction + pop evicted
    (let ()
      (define c (br:make-mut (s3-cache-new 16 100)))
      (define-values (f1 l1) (bstr->slice #"a.chk"))
      (define-values (f2 l2) (bstr->slice #"b.chk"))
      (define-values (f3 l3) (bstr->slice #"c.chk"))
      (check-eq "disk record a (60)" (s3-cache-disk-record-and-evict! c f1 l1 60) 0)
      (check-eq "disk record b (40)" (s3-cache-disk-record-and-evict! c f2 l2 40) 0)
      ;; Touch a.chk so b.chk becomes LRU victim
      (s3-cache-disk-touch! c f1 l1)
      (check-eq "disk record c (40) evicts 1" (s3-cache-disk-record-and-evict! c f3 l3 40) 1)
      (check-eq "disk total bytes == 100" (s3-cache-disk-total-bytes c) 100)
      (define ev (make-u8-slice 64))
      (define evlen (s3-cache-disk-pop-evicted! c ev 64))
      (check-eq "disk evicted LRU victim b.chk"
                (bytes->string/utf-8 (slice->cstr-bstr ev evlen)) "b.chk")
      (check-eq "disk evicted queue now empty" (s3-cache-disk-pop-evicted! c ev 64) 0))

    ;; Adaptive sequential readahead + EOF clamping + ring/sf filtering
    (let ()
      (define c (br:make-mut (s3-cache-new 16 1024)))
      (define out (br:slice (make-vector 12 0) 0 12 #f))
      ;; First touch on seg 7 chunk 0 -> initializes slot, plans 0
      (check-eq "ra first touch plans 0" (s3-cache-ra-plan! c 7 0 0 out 12) 0)
      ;; Mark chunk 3 as already in single-flight & EOF at chunk 4
      (s3-cache-sf-insert! c 7 3 777)
      (s3-cache-ra-note-eof! c 7 4)
      ;; Sequential step 0 -> 1 (streak=1, win=2 => candidates 2,3; 3 is in sf => plans [2])
      (check-eq "ra streak 1 filters sf chunk" (s3-cache-ra-plan! c 7 1 0 out 12) 1)
      (check-eq "ra planned chunk[0] == 2" (br:slice-ref out 0) 2)
      ;; Sequential step 1 -> 2 (streak=2, win=4 => candidates 3(sf), 4(ok), 5(>eof) => plans [4])
      (check-eq "ra streak 2 clamps at EOF" (s3-cache-ra-plan! c 7 2 0 out 12) 1)
      (check-eq "ra planned chunk[0] == 4" (br:slice-ref out 0) 4)
      ;; Random jump 2 -> 10 resets streak, plans 0
      (check-eq "ra random jump plans 0" (s3-cache-ra-plan! c 7 10 0 out 12) 0))

    (printf "\n=== 6. Branch/Snapshot URI Params & LMRG Registry Codec ===\n")
    ;; Valid ?branch= URI
    (let ()
      (define-values (sl n) (bstr->slice #"s3://bkt/app?branch=feat-1.2_ok&cache_mb=64"))
      (define u (s3-parse-open-uri sl n))
      (check-eq "URI with ?branch= ok" (br:field-ref u 'ok) 1)
      (check-eq "URI branch extracted" (bytes->string/utf-8 (bedrock-bytes->bstr (br:field-ref u 'branch))) "feat-1.2_ok")
      (check-eq "URI snapshot empty" (bytes-len (br:field-ref u 'snapshot)) 0))
    ;; Valid ?snapshot= URI
    (let ()
      (define-values (sl n) (bstr->slice #"mem://bkt/app?snapshot=release_2026.12"))
      (define u (s3-parse-open-uri sl n))
      (check-eq "URI with ?snapshot= ok" (br:field-ref u 'ok) 1)
      (check-eq "URI snapshot extracted" (bytes->string/utf-8 (bedrock-bytes->bstr (br:field-ref u 'snapshot))) "release_2026.12")
      (check-eq "URI branch empty" (bytes-len (br:field-ref u 'branch)) 0))
    ;; Mutually exclusive ?branch= and ?snapshot= MUST be rejected
    (let ()
      (define-values (sl n) (bstr->slice #"s3://bkt/app?branch=dev&snapshot=v1"))
      (define u (s3-parse-open-uri sl n))
      (check-eq "URI with both ?branch= and ?snapshot= rejected" (br:field-ref u 'ok) 0))
    ;; Invalid ref slugs MUST be rejected
    (for ([bad (in-list (list #"s3://bkt/app?branch=.."
                              #"s3://bkt/app?branch=."
                              #"s3://bkt/app?branch=a/b"
                              #"s3://bkt/app?branch="
                              #"s3://bkt/app?snapshot=bad%20name"))])
      (define-values (sl n) (bstr->slice bad))
      (define u (s3-parse-open-uri sl n))
      (check-eq (format "Invalid ref URI rejected: ~a" (bytes->string/utf-8 bad))
                (br:field-ref u 'ok) 0))

    ;; Key formatting helpers
    (check-eq "head rel key for main (uid=0)"
              (bytes->string/utf-8 (bedrock-bytes->bstr (branch-format-head-rel-key 0)))
              "meta/head")
    (check-eq "head rel key for non-zero uid"
              (bytes->string/utf-8 (bedrock-bytes->bstr (branch-format-head-rel-key #x0123456789abcdef)))
              "meta/heads/0123456789abcdef")
    (check-eq "snap rel key for uid"
              (bytes->string/utf-8 (bedrock-bytes->bstr (branch-format-snap-rel-key #xfedcba9876543210)))
              "meta/snaps/fedcba9876543210")
    (check-eq "registry rel key"
              (bytes->string/utf-8 (bedrock-bytes->bstr (branch-format-registry-rel-key)))
              "meta/registry")

    ;; LMRG binary encode/decode roundtrip + CRC/truncation rejection
    (let ()
      (define reg (br:make-mut (branch-registry-empty)))
      (br:field-set! (br:deref reg) 'gen 7)
      (br:field-set! (br:deref reg) 'grace-ttl-ms 60000)
      (vec-push! (br:make-mut (br:field-ref (br:deref reg) 'branches))
                 (BranchEntry (bs->bytes #"feat") #x1122334455667788 (bs->bytes #"main") 0 42 1700000001 #x2233445566778899 1800000000))
      (vec-push! (br:make-mut (br:field-ref (br:deref reg) 'snapshots))
                 (SnapshotEntry (bs->bytes #"v1") #x8877665544332211 (bs->bytes #"main") 40 1700000000))
      (branch-registry-add-retired-seg! reg 99 1700000005)
      (branch-registry-add-retired-seg! reg 99 1700000009) ; dedup!
      (branch-registry-add-retired-head! reg 0 #xaabbccdd 1700000010)
      (branch-registry-add-retired-head! reg 2 #xdeadbeef 1700000011)
      (define enc (branch-registry-encode (br:deref reg)))
      (define dec (branch-registry-decode enc))
      (check-eq "LMRG roundtrip gen" (br:field-ref dec 'gen) 7)
      (check-eq "LMRG roundtrip grace-ttl-ms" (br:field-ref dec 'grace-ttl-ms) 60000)
      (check-eq "LMRG roundtrip branches len" (vec-len (br:field-ref dec 'branches)) 1)
      (check-eq "LMRG roundtrip snapshots len" (vec-len (br:field-ref dec 'snapshots)) 1)
      (check-eq "LMRG roundtrip retired-segs dedup len" (vec-len (br:field-ref dec 'retired-segs)) 1)
      (check-eq "LMRG roundtrip retired-heads len" (vec-len (br:field-ref dec 'retired-heads)) 2)
      (check-eq "LMRG find branch uid"
                (branch-registry-find-branch-uid dec (bs->bytes #"feat"))
                #x1122334455667788)
      (check-eq "LMRG find branch base-uid"
                (branch-registry-find-branch-base-uid dec (bs->bytes #"feat"))
                #x2233445566778899)
      (check-eq "LMRG find snap uid"
                (branch-registry-find-snap-uid dec (bs->bytes #"v1"))
                #x8877665544332211)
      ;; Hand-crafted legacy v1 LMRG payload (no base-uid / expires-at-ms fields) must decode cleanly!
      (let ()
        (define v1 (bytes-with-cap 128))
        (bytes-push-be-u32! v1 #x4C4D5247) ; magic "LMRG"
        (bytes-push-be-u32! v1 1)          ; version 1
        (bytes-push-be-u64! v1 3)          ; gen
        (bytes-push-be-u64! v1 900000)     ; grace-ttl-ms
        (bytes-push-be-u32! v1 1)          ; branch-count = 1
        (bytes-push-be-u32! v1 0)          ; snapshot-count = 0
        (bytes-push-be-u32! v1 0)          ; retired-seg-count = 0
        (bytes-push-be-u32! v1 0)          ; retired-head-count = 0
        ;; BranchEntry v1: name="oldb", head-uid=#x1234, parent="main", pis=0, fork-txid=11, created=1600000000
        (bytes-push-be-u16! v1 4) (bytes-append! v1 (bs->bytes #"oldb"))
        (bytes-push-be-u64! v1 #x1234)
        (bytes-push-be-u16! v1 4) (bytes-append! v1 (bs->bytes #"main"))
        (bytes-push! v1 0)
        (bytes-push-be-u64! v1 11)
        (bytes-push-be-u64! v1 1600000000)
        (define v1-crc (bytes-crc32 v1 (bytes-len v1)))
        (bytes-push-be-u32! v1 v1-crc)
        (define d1 (branch-registry-decode v1))
        (check-eq "LMRG v1 compat gen" (br:field-ref d1 'gen) 3)
        (check-eq "LMRG v1 compat branch uid"
                  (branch-registry-find-branch-uid d1 (bs->bytes #"oldb"))
                  #x1234)
        (check-eq "LMRG v1 compat base-uid defaults to 0"
                  (branch-registry-find-branch-base-uid d1 (bs->bytes #"oldb"))
                  0))
      ;; Flip 1 bit -> CRC32 must reject with error!
      (define raw (bytes-copy (bedrock-bytes->bstr enc)))
      (bytes-set! raw 5 (bitwise-xor (bytes-ref raw 5) 1))
      (define bad-crc
        (with-handlers ([exn:fail? (lambda (_) 'corrupt)])
          (branch-registry-decode (bs->bytes raw))))
      (check-eq "LMRG bit-flip rejected" bad-crc 'corrupt)
      ;; Truncated buffer -> must reject!
      (define trunc-b (subbytes (bedrock-bytes->bstr enc) 0 12))
      (define bad-trunc
        (with-handlers ([exn:fail? (lambda (_) 'corrupt)])
          (branch-registry-decode (bs->bytes trunc-b))))
      (check-eq "LMRG truncation rejected" bad-trunc 'corrupt))))

  (printf "\nS3 Protocol & Crypto Suite Summary: ~a passed, ~a failed\n" passed failed)
  (values passed failed))

(module+ main
  (define-values (_p f) (run-s3-proto-tests))
  (unless (= f 0) (exit 1)))
