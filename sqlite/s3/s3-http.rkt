#lang bedrock

;; 0-Unsafe, Z3-Verified HTTP/1.1 Response Parser, Chunked Decoder, and S3 URI Parser.
;;
;; Replaces all untrusted network-byte and URI parsing in `sqlite/s3_store.c`:
;;   - `S3HttpRespParser` : stateful HTTP/1.1 status-line, header, 1xx interim,
;;                          Content-Length (with overflow rejection), and incremental
;;                          chunked transfer-encoding parser (with hex-overflow rejection)
;;   - `s3-url-decode-bytes` : `%XX` percent-decoder (preserves `+` for AWS secrets)
;;   - `s3-parse-endpoint-url` : `http(s)://[ipv6|host][:port][/base_path]` parser
;;   - `s3-parse-open-uri` : `s3://` and `mem://` URI + query-parameter parser
;;   - `s3-parse-uri-sync-policy` & `s3-parse-uri-commit-policy`
;;
;; ZERO unsafe code, ZERO `import-c`, 100% freestanding & WASM-compatible.

(require "../common/bytes.rkt"
         "../common/sql-text.rkt"
         "s3-crypto.rkt"
         bedrock/std/bytes-sugar)

(provide URI_SCHEME_S3
         URI_SCHEME_MEM
         URI_SCHEME_GCS
         S3HttpRespParser
         s3-http-resp-new
         s3-http-resp-reset!
         s3-http-resp-feed!
         s3-http-resp-status
         s3-http-resp-conn-close
         s3-http-resp-body-len
         s3-http-resp-copy-body
         s3-http-resp-etag-len
         s3-http-resp-copy-etag
         s3-http-resp-goog-gen-len
         s3-http-resp-copy-goog-gen
         s3-http-resp-is-pristine
         s3-http-resp-eof-complete
         s3-http-resp-retry-after-ms
         s3-http-find-header-end
         s3-url-decode-bytes
         S3EndpointParsed
         s3-parse-endpoint-url
         S3UriParsed
         s3-valid-ref-name-slice?
         s3-parse-open-uri
         S3SyncPolicy
         s3-parse-uri-sync-policy
         S3CommitPolicy
         s3-parse-uri-commit-policy)

;; ============================================================================
;; Constants
;; ============================================================================

(define-const HTTP_MAX_HEADER_BYTES   : u64 65536)
(define-const HTTP_MAX_CHUNK_LINE     : u64 4096)
(define-const HTTP_MAX_TRAILER_LINE   : u64 8192)
(define-const HTTP_MAX_ETAG_BYTES     : u64 255)
(define-const HTTP_MAX_GOOG_GEN_BYTES : u64 64)
(define-const DB_SYNC_STALE_DISABLED  : u32 #xffffffff)

;; Object-storage URI schemes
(define-const URI_SCHEME_S3  : i32 0)
(define-const URI_SCHEME_MEM : i32 1)
(define-const URI_SCHEME_GCS : i32 2)

;; Response parser states
(define-const RESP_RECV_HEADERS : i32 0)
(define-const RESP_RECV_BODY    : i32 1)
(define-const RESP_DONE         : i32 2)
(define-const RESP_ERROR        : i32 3)

;; Chunked decoder states
(define-const CHUNK_SIZE_LINE : i32 0)
(define-const CHUNK_DATA      : i32 1)
(define-const CHUNK_DATA_CR   : i32 2)
(define-const CHUNK_DATA_LF   : i32 3)
(define-const CHUNK_TRAILERS  : i32 4)
(define-const CHUNK_DONE      : i32 5)
(define-const CHUNK_ERROR     : i32 6)

;; ============================================================================
;; ASCII Case-Insensitive & Decimal Parsing Helpers (Bounds-Proven)
;; ============================================================================

(define-fn (ascii-lower-u8 [c : u8]) -> u8
  #:inline always
  (if (and (>= c 65) (<= c 90)) (+ c 32) c))

(define-fn (ascii-digit? [c : u8]) -> bool
  #:inline always
  (and (>= c 48) (<= c 57)))

(define-fn (slice-eq-ci [a : (Ref (Slice u8 alen))] [alen : u64]
                        [b : (Ref (Slice u8 blen))] [blen : u64]) -> bool
  (if (!= alen blen)
      #f
      (loop ([i : u64 0]) #:invariant (<= i alen)
        (cond
          [(= i alen) #t]
          [(!= (ascii-lower-u8 (slice-ref a i)) (ascii-lower-u8 (slice-ref b i))) #f]
          [else (recur (+ i 1))]))))

(define-fn (slice-starts-with-ci [s : (Ref (Slice u8 slen))] [slen : u64]
                                 [pfx : (Ref (Slice u8 plen))] [plen : u64]) -> bool
  (if (< slen plen)
      #f
      (with-view ([sub (sub-slice s 0 plen)])
        (slice-eq-ci sub plen pfx plen))))

(define-fn (slice-contains-ci [hay : (Ref (Slice u8 hlen))] [hlen : u64]
                              [ns : (Ref (Slice u8 nlen))] [nlen : u64]) -> bool
  (cond
    [(= nlen 0) #t]
    [(> nlen hlen) #f]
    [else
     (loop ([i : u64 0]) #:invariant (<= i hlen)
       (cond
         [(or (>= i hlen) (> nlen (- hlen i))) #f]
         [(with-view ([sub (sub-slice hay i nlen)])
            (slice-eq-ci sub nlen ns nlen))
          #t]
         [else (recur (+ i 1))]))]))

;; Parse unsigned base-10 integer with overflow check.
;; Returns `#t` and stores parsed value in `out` if non-empty, all ASCII digits, and no u64 overflow.
(define-fn (parse-u64-strict [s : (Ref (Slice u8 len))] [len : u64]
                             [out : (Mut u64)]) -> bool
  (when (= len 0) (return #f))
  (var [acc : u64 0])
  (let ([ok (loop ([i : u64 0]) #:invariant (<= i len)
              (cond
                [(= i len) #t]
                [else
                 (let ([c (slice-ref s i)])
                   (if (not (ascii-digit? c))
                       #f
                       (let ([d (zext u64 (- c 48))])
                         (if (or (> acc 1844674407370955161)
                                 (and (= acc 1844674407370955161) (> d 5)))
                             #f
                             (begin
                               (set! acc (+ (* acc 10) d))
                               (recur (+ i 1)))))))]))])
    (when ok (mut-set! out acc))
    ok))

;; Parse leading base-10 digits (like strtoull on non-negative integer, clamping on overflow).
;; Returns 0 if no leading digit.
(define-fn (parse-u64-prefix-clamped [s : (Ref (Slice u8 len))] [len : u64]
                                     [max-val : u64]) -> u64
  (var [acc : u64 0])
  (loop ([i : u64 0]) #:invariant (<= i len)
    (if (= i len)
        acc
        (let ([c (slice-ref s i)])
          (if (not (ascii-digit? c))
              acc
              (let ([d (zext u64 (- c 48))])
                (if (or (> acc 1844674407370955161)
                        (and (= acc 1844674407370955161) (> d 5)))
                    max-val
                    (let ([nv (+ (* acc 10) d)])
                      (if (>= nv max-val)
                          max-val
                          (begin
                            (set! acc nv)
                            (recur (+ i 1))))))))))))

;; ============================================================================
;; Bounds-Guaranteed Slice Scanning Helpers (`#:ensures`)
;; ============================================================================

(define-fn (scan-until-byte [s : (Ref (Slice u8 len))] [len : u64]
                            [start : u64] [end : u64] [target : u8]) -> u64
  #:requires (and (<= start end) (<= end len))
  #:ensures  (and (>= result start) (<= result end))
  (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i end))
    (if (and (< i end) (!= (slice-ref s i) target))
        (recur (+ i 1))
        i)))

(define-fn (scan-until-crlf [s : (Ref (Slice u8 len))] [len : u64]
                            [start : u64] [end : u64]) -> u64
  #:requires (and (<= start end) (<= end len))
  #:ensures  (and (>= result start) (<= result end))
  (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i end))
    (if (and (< i end) (!= (slice-ref s i) 13) (!= (slice-ref s i) 10))
        (recur (+ i 1))
        i)))

(define-fn (scan-while-crlf [s : (Ref (Slice u8 len))] [len : u64]
                            [start : u64] [end : u64]) -> u64
  #:requires (and (<= start end) (<= end len))
  #:ensures  (and (>= result start) (<= result end))
  (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i end))
    (if (and (< i end) (or (= (slice-ref s i) 13) (= (slice-ref s i) 10)))
        (recur (+ i 1))
        i)))

(define-fn (scan-while-hws [s : (Ref (Slice u8 len))] [len : u64]
                           [start : u64] [end : u64]) -> u64
  #:requires (and (<= start end) (<= end len))
  #:ensures  (and (>= result start) (<= result end))
  (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i end))
    (if (and (< i end) (or (= (slice-ref s i) 32) (= (slice-ref s i) 9)))
        (recur (+ i 1))
        i)))

(define-fn (scan-rtrim-hws [s : (Ref (Slice u8 len))] [len : u64]
                           [start : u64] [end : u64]) -> u64
  #:requires (and (<= start end) (<= end len))
  #:ensures  (and (>= result start) (<= result end))
  (loop ([i : u64 end]) #:invariant (and (>= i start) (<= i end))
    (if (and (> i start)
             (or (= (slice-ref s (- i 1)) 32) (= (slice-ref s (- i 1)) 9)))
        (recur (- i 1))
        i)))

(define-fn (scan-while-byte [s : (Ref (Slice u8 len))] [len : u64]
                            [start : u64] [end : u64] [b : u8]) -> u64
  #:requires (and (<= start end) (<= end len))
  #:ensures  (and (>= result start) (<= result end))
  (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i end))
    (if (and (< i end) (= (slice-ref s i) b))
        (recur (+ i 1))
        i)))

(define-fn (scan-rtrim-byte [s : (Ref (Slice u8 len))] [len : u64]
                            [start : u64] [end : u64] [b : u8]) -> u64
  #:requires (and (<= start end) (<= end len))
  #:ensures  (and (>= result start) (<= result end))
  (loop ([i : u64 end]) #:invariant (and (>= i start) (<= i end))
    (if (and (> i start) (= (slice-ref s (- i 1)) b))
        (recur (- i 1))
        i)))

(define-fn (scan-until-host-delim [s : (Ref (Slice u8 len))] [len : u64]
                                  [start : u64] [end : u64]) -> u64
  #:requires (and (<= start end) (<= end len))
  #:ensures  (and (>= result start) (<= result end))
  (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i end))
    (if (and (< i end) (!= (slice-ref s i) 58) (!= (slice-ref s i) 47))
        (recur (+ i 1))
        i)))

(define-fn (scan-while-digits [s : (Ref (Slice u8 len))] [len : u64]
                              [start : u64] [end : u64]) -> u64
  #:requires (and (<= start end) (<= end len))
  #:ensures  (and (>= result start) (<= result end))
  (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i end))
    (if (and (< i end) (ascii-digit? (slice-ref s i)))
        (recur (+ i 1))
        i)))

;; ============================================================================
;; HTTP/1.1 Header Terminator Search & Header Parser
;; ============================================================================

;; Locate `\r\n\r\n` inside `buf[0..len)`. Returns index >= 0 or -1 if not found.
(define-fn (s3-http-find-header-end [buf : (Ref (Slice u8 len))] [len : u64]) -> i64
  (if (< len 4)
      -1
      (let ([limit (- len 3)])
        (loop ([i : u64 0]) #:invariant (<= i limit) #:decreases (- limit i)
          (cond
            [(= i limit) -1]
            [(and (= (slice-ref buf i) 13)
                  (= (slice-ref buf (+ i 1)) 10)
                  (= (slice-ref buf (+ i 2)) 13)
                  (= (slice-ref buf (+ i 3)) 10))
             (zext i64 i)]
            [else (recur (+ i 1))])))))

(define-struct S3HttpRespParser #:layout c
  #:invariant (or (!= chunk-state CHUNK_DATA) (> chunk-rem 0))
  [state              : i32]
  [http-status        : i64]
  [is-http10          : i32]
  [has-content-length : i32]
  [content-length     : u64]
  [is-chunked         : i32]
  [conn-close         : i32]
  [retry-after-ms     : u64]
  [chunk-state        : i32]
  [chunk-rem          : u64]
  [hdr-buf            : Bytes]
  [body-buf           : Bytes]
  [etag-buf           : Bytes]
  [goog-gen-buf       : Bytes]
  [chunk-line         : Bytes])

(define-fn (s3-http-resp-new) -> S3HttpRespParser
  (S3HttpRespParser
    RESP_RECV_HEADERS
    0 0 0 0 0 0 0
    CHUNK_SIZE_LINE 0
    (bytes-empty)
    (bytes-empty)
    (bytes-empty)
    (bytes-empty)
    (bytes-empty)))

(define-fn (s3-http-resp-reset! [p : (Mut S3HttpRespParser)]) -> Unit
  (set-field! p state RESP_RECV_HEADERS)
  (set-field! p http-status 0)
  (set-field! p is-http10 0)
  (set-field! p has-content-length 0)
  (set-field! p content-length 0)
  (set-field! p is-chunked 0)
  (set-field! p conn-close 0)
  (set-field! p retry-after-ms 0)
  (set-field! p chunk-state CHUNK_SIZE_LINE)
  (set-field! p chunk-rem 0)
  (with-view #:mut ([hb (field p hdr-buf)])      (bytes-clear! hb))
  (with-view #:mut ([bb (field p body-buf)])     (bytes-clear! bb))
  (with-view #:mut ([eb (field p etag-buf)])     (bytes-clear! eb))
  (with-view #:mut ([gb (field p goog-gen-buf)]) (bytes-clear! gb))
  (with-view #:mut ([cl (field p chunk-line)])   (bytes-clear! cl)))

(define-fn (s3-http-resp-status [p : (Ref S3HttpRespParser)]) -> i64
  (field p http-status))

(define-fn (s3-http-resp-conn-close [p : (Ref S3HttpRespParser)]) -> i32
  (field p conn-close))

(define-fn (s3-http-resp-body-len [p : (Ref S3HttpRespParser)]) -> u64
  (with-view ([bb (field p body-buf)])
    (bytes-len bb)))

(define-fn (s3-http-resp-copy-body [p : (Ref S3HttpRespParser)]
                                   [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (with-view ([bb (field p body-buf)])
    (bytes-with-slice bb
      (lambda ([s : (Ref (Slice u8 slen))] [slen : u64])
        (let ([n (if (< slen cap) slen cap)])
          (loop ([i : u64 0]) #:invariant (<= i n)
            (when (< i n)
              (slice-set! dst i (slice-ref s i))
              (recur (+ i 1))))
          n)))))

(define-fn (s3-http-resp-etag-len [p : (Ref S3HttpRespParser)]) -> u64
  (with-view ([eb (field p etag-buf)])
    (bytes-len eb)))

(define-fn (s3-http-resp-copy-etag [p : (Ref S3HttpRespParser)]
                                   [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (when (= cap 0) (return 0))
  (with-view ([eb (field p etag-buf)])
    (bytes-with-slice eb
      (lambda ([s : (Ref (Slice u8 slen))] [slen : u64])
        (let* ([max-copy (- cap 1)]
               [n (if (< slen max-copy) slen max-copy)])
          (loop ([i : u64 0]) #:invariant (<= i n)
            (when (< i n)
              (slice-set! dst i (slice-ref s i))
              (recur (+ i 1))))
          (slice-set! dst n 0)
          n)))))

(define-fn (s3-http-resp-goog-gen-len [p : (Ref S3HttpRespParser)]) -> u64
  (with-view ([gb (field p goog-gen-buf)])
    (bytes-len gb)))

(define-fn (s3-http-resp-copy-goog-gen [p : (Ref S3HttpRespParser)]
                                       [dst : (Mut (Slice u8 cap))] [cap : u64]) -> u64
  (when (= cap 0) (return 0))
  (with-view ([gb (field p goog-gen-buf)])
    (bytes-with-slice gb
      (lambda ([s : (Ref (Slice u8 slen))] [slen : u64])
        (let* ([max-copy (- cap 1)]
               [n (if (< slen max-copy) slen max-copy)])
          (loop ([i : u64 0]) #:invariant (<= i n)
            (when (< i n)
              (slice-set! dst i (slice-ref s i))
              (recur (+ i 1))))
          (slice-set! dst n 0)
          n)))))

(define-fn (s3-http-resp-is-pristine [p : (Ref S3HttpRespParser)]) -> i32
  (if (and (= (field p state) RESP_RECV_HEADERS)
           (= (with-view ([hb (field p hdr-buf)]) (bytes-len hb)) 0))
      1
      0))

(define-fn (s3-http-resp-eof-complete [p : (Ref S3HttpRespParser)]) -> i32
  (if (and (= (field p state) RESP_RECV_BODY)
           (= (field p is-chunked) 0)
           (= (field p has-content-length) 0))
      1
      0))

(define-fn (s3-http-resp-retry-after-ms [p : (Ref S3HttpRespParser)]) -> u64
  (field p retry-after-ms))

;; Parse header block `hdr[0..hdr-end)`.
;; Returns 0 on final headers, 1 on 1xx interim (e.g. 100 Continue), -1 on protocol error.
(define-fn (http-parse-headers-slice! [p : (Mut S3HttpRespParser)]
                                      [hdr : (Ref (Slice u8 hlen))] [hlen : u64]
                                      [hdr-end : u64]) -> i32
  #:requires (<= hdr-end hlen)
  ;; 1. Status line
  (let ([eol (scan-until-crlf hdr hlen 0 hdr-end)])
    (when (< eol 12) (return -1))
    (with-view ([sline (sub-slice hdr 0 eol)])
      (when (not (let-view ([p (slice-lit #"HTTP/")]) (slice-starts-with-ci sline eol p 5)))
        (return -1))
      (if (let-view ([p (slice-lit #"HTTP/1.0")]) (slice-starts-with-ci sline eol p 8))
          (begin
            (set-field! p is-http10 1)
            (set-field! p conn-close 1))
          (begin
            (set-field! p is-http10 0)
            (set-field! p conn-close 0)))
      ;; Skip to first space, then past spaces
      (let* ([sp0 (scan-until-byte sline eol 0 eol 32)]
             [sp1 (scan-while-byte sline eol sp0 eol 32)])
        (when (or (>= sp1 eol) (not (ascii-digit? (slice-ref sline sp1))))
          (return -1))
        (var [code : i64 0])
        (let ([code-ok
               (loop ([i : u64 sp1]) #:invariant (<= i eol)
                 (if (and (< i eol) (ascii-digit? (slice-ref sline i)))
                     (if (> code 9999)
                         #f
                         (begin
                           (set! code (+ (* code 10) (zext i64 (- (slice-ref sline i) 48))))
                           (recur (+ i 1))))
                     #t))])
          (when (not code-ok) (return -1))
          (set-field! p http-status code)
          (when (and (>= code 100) (< code 200))
            (return 1)))))

    ;; 2. Reset per-response header fields
    (set-field! p has-content-length 0)
    (set-field! p content-length 0)
    (set-field! p is-chunked 0)
    (set-field! p retry-after-ms 0)
    (with-view #:mut ([eb (field p etag-buf)]) (bytes-clear! eb))
    (with-view #:mut ([gb (field p goog-gen-buf)]) (bytes-clear! gb))

    ;; 3. Parse header lines after status line
    (loop ([cur0 : u64 eol]) #:invariant (<= cur0 hdr-end) #:decreases (- hdr-end cur0)
      (let ([cur (scan-while-crlf hdr hlen cur0 hdr-end)])
        (if (>= cur hdr-end)
            0
            (let* ([line-end (scan-until-crlf hdr hlen cur hdr-end)]
                   [next-cur (if (> line-end cur0) line-end (+ cur 1))]
                   [colon    (scan-until-byte hdr hlen cur line-end 58)])
              (assert (and (> next-cur cur0) (<= next-cur hdr-end)))
              (if (< colon line-end)
                  (let* ([name-len  (- colon cur)]
                         [val-start (scan-while-hws hdr hlen (+ colon 1) line-end)]
                         [val-end   (scan-rtrim-hws hdr hlen val-start line-end)]
                         [val-len   (- val-end val-start)])
                    (let ([hdr-ok
                           (with-view ([nm (sub-slice hdr cur name-len)]
                                       [vl (sub-slice hdr val-start val-len)])
                             (slice-match-ci nm name-len
                               [#"Content-Length"
                                (var [cl : u64 0])
                                (if (parse-u64-strict vl val-len cl)
                                    (begin
                                      (set-field! p has-content-length 1)
                                      (set-field! p content-length cl)
                                      #t)
                                    #f)]
                               [#"Transfer-Encoding"
                                (when (let-view ([nd (slice-lit #"chunked")]) (slice-contains-ci vl val-len nd 7))
                                  (set-field! p is-chunked 1))
                                #t]
                               [#"Connection"
                                (cond
                                  [(let-view ([nd (slice-lit #"close")]) (slice-contains-ci vl val-len nd 5))
                                   (set-field! p conn-close 1)]
                                  [(and (!= (field p is-http10) 0)
                                        (let-view ([nd (slice-lit #"keep-alive")]) (slice-contains-ci vl val-len nd 10)))
                                   (set-field! p conn-close 0)])
                                #t]
                               [#"ETag"
                                (let ([copy-len (if (< val-len HTTP_MAX_ETAG_BYTES) val-len HTTP_MAX_ETAG_BYTES)])
                                  (with-view #:mut ([eb (field p etag-buf)])
                                    (bytes-clear! eb)
                                    (when (> copy-len 0)
                                      (with-view ([ev (sub-slice vl 0 copy-len)])
                                        (bytes-append-slice! eb ev copy-len)))))
                                #t]
                               [#"x-goog-generation"
                                (let ([copy-len (if (< val-len HTTP_MAX_GOOG_GEN_BYTES) val-len HTTP_MAX_GOOG_GEN_BYTES)])
                                  (with-view #:mut ([gb (field p goog-gen-buf)])
                                    (bytes-clear! gb)
                                    (when (> copy-len 0)
                                      (with-view ([gv (sub-slice vl 0 copy-len)])
                                        (bytes-append-slice! gb gv copy-len)))))
                                #t]
                               [#"Retry-After"
                                (var [ra-secs : u64 0])
                                (when (parse-u64-strict vl val-len ra-secs)
                                  (let ([clamped (if (> ra-secs 3600) 3600 ra-secs)])
                                    (set-field! p retry-after-ms (* clamped 1000))))
                                #t]
                               [else #t]))])
                      (if hdr-ok
                          (recur next-cur)
                          -1)))
                  (recur next-cur))))))))

;; ============================================================================
;; Incremental Chunked Transfer-Encoding Decoder (Hex Overflow-Checked)
;; ============================================================================

;; Parse hex chunk size from `chunk-line` (ignoring optional `;ext` after hex digits).
;; Returns `#t` and writes size to `out-sz` if valid, `#f` on missing digits or u64 overflow.
(define-fn (parse-chunk-size-line [line : (Ref Bytes)] [out-sz : (Mut u64)]) -> bool
  (bytes-with-slice line
    (lambda ([s : (Ref (Slice u8 raw-len))] [raw-len : u64])
      (let* ([llen (if (and (> raw-len 0) (= (slice-ref s (- raw-len 1)) 13))
                       (- raw-len 1)
                       raw-len)]
             [start (scan-while-hws s raw-len 0 llen)])
        (var [sz : u64 0])
        (var [digits : i32 0])
        (let ([ok (loop ([i : u64 start]) #:invariant (<= i llen) #:decreases (- llen i)
                    (if (= i llen)
                        (!= digits 0)
                        (let ([hv (s3-hex-val (slice-ref s i))])
                          (if (< hv 0)
                              (!= digits 0)
                              (if (> sz #x0fffffffffffffff)
                                  #f
                                  (begin
                                    (set! sz (bitor (shl sz 4) (zext u64 (trunc u32 hv))))
                                    (set! digits 1)
                                    (recur (+ i 1))))))))])
          (when ok (mut-set! out-sz sz))
          ok)))))

;; Feed chunked bytes. Returns 1 done, 0 need more, -1 protocol error.
(define-fn (http-feed-chunked! [p : (Mut S3HttpRespParser)]
                               [buf : (Ref (Slice u8 len))] [len : u64]) -> i32
  (loop ([i : u64 0]) #:invariant (<= i len) #:decreases (- len i)
    (if (= i len)
        0
        (let ([cs (field p chunk-state)])
          (cond
            [(= cs CHUNK_SIZE_LINE)
             (let ([ch (slice-ref buf i)])
               (if (= ch 10)
                   (begin
                     (var [sz : u64 0])
                     (let ([ok (with-view ([cl (field p chunk-line)])
                                 (parse-chunk-size-line cl sz))])
                       (with-view #:mut ([cl (field p chunk-line)]) (bytes-clear! cl))
                       (if (not ok)
                           (begin
                             (set-field! p chunk-state CHUNK_ERROR)
                             (set-field! p state RESP_ERROR)
                             -1)
                           (let ([chunk-sz sz])
                             (if (= chunk-sz 0)
                                 (set-field! p chunk-state CHUNK_TRAILERS)
                                 (begin
                                   (set-field! p chunk-rem chunk-sz)
                                   (set-field! p chunk-state CHUNK_DATA)))
                             (recur (+ i 1))))))
                   (let ([clen (with-view ([cl (field p chunk-line)]) (bytes-len cl))])
                     (if (> clen HTTP_MAX_CHUNK_LINE)
                         (begin
                           (set-field! p chunk-state CHUNK_ERROR)
                           (set-field! p state RESP_ERROR)
                           -1)
                         (begin
                           (with-view #:mut ([cl (field p chunk-line)]) (bytes-push! cl ch))
                           (recur (+ i 1)))))))]
            [(= cs CHUNK_DATA)
             (let* ([avail (- len i)]
                    [rem   (field p chunk-rem)]
                    [take  (if (< avail rem) avail rem)])
               (assert (and (> take 0) (<= take avail)))
               (with-view ([sub (sub-slice buf i take)])
                 (with-view #:mut ([bb (field p body-buf)])
                   (bytes-append-slice! bb sub take)))
               (let ([nrem (- rem take)])
                 (set-field! p chunk-rem nrem)
                 (when (= nrem 0)
                   (set-field! p chunk-state CHUNK_DATA_CR))
                 (recur (+ i take))))]
            [(= cs CHUNK_DATA_CR)
             (let ([ch (slice-ref buf i)])
               (cond
                 [(= ch 13)
                  (set-field! p chunk-state CHUNK_DATA_LF)
                  (recur (+ i 1))]
                 [(= ch 10)
                  (set-field! p chunk-state CHUNK_SIZE_LINE)
                  (recur (+ i 1))]
                 [else
                  (set-field! p chunk-state CHUNK_ERROR)
                  (set-field! p state RESP_ERROR)
                  -1]))]
            [(= cs CHUNK_DATA_LF)
             (let ([ch (slice-ref buf i)])
               (if (!= ch 10)
                   (begin
                     (set-field! p chunk-state CHUNK_ERROR)
                     (set-field! p state RESP_ERROR)
                     -1)
                   (begin
                     (set-field! p chunk-state CHUNK_SIZE_LINE)
                     (recur (+ i 1)))))]
            [(= cs CHUNK_TRAILERS)
             (let ([ch (slice-ref buf i)])
               (if (= ch 10)
                   (let ([empty-line
                          (with-view ([cl (field p chunk-line)])
                            (bytes-with-slice cl
                              (lambda ([s : (Ref (Slice u8 raw-len))] [raw-len : u64])
                                (let ([llen (if (and (> raw-len 0) (= (slice-ref s (- raw-len 1)) 13))
                                                (- raw-len 1)
                                                raw-len)])
                                  (= llen 0)))))])
                     (with-view #:mut ([cl (field p chunk-line)]) (bytes-clear! cl))
                     (if empty-line
                         (begin
                           (set-field! p chunk-state CHUNK_DONE)
                           (set-field! p state RESP_DONE)
                           1)
                         (recur (+ i 1))))
                   (let ([clen (with-view ([cl (field p chunk-line)]) (bytes-len cl))])
                     (if (> clen HTTP_MAX_TRAILER_LINE)
                         (begin
                           (set-field! p chunk-state CHUNK_ERROR)
                           (set-field! p state RESP_ERROR)
                           -1)
                         (begin
                           (with-view #:mut ([cl (field p chunk-line)]) (bytes-push! cl ch))
                           (recur (+ i 1)))))))]
            [(= cs CHUNK_DONE) 1]
            [else -1])))))

;; Feed body bytes once headers are parsed. Returns 1 done, 0 need more, -1 error.
(define-fn (http-feed-body! [p : (Mut S3HttpRespParser)]
                            [buf : (Ref (Slice u8 len))] [len : u64]) -> i32
  (cond
    [(!= (field p is-chunked) 0)
     (http-feed-chunked! p buf len)]
    [(!= (field p has-content-length) 0)
     (let* ([cur-len (with-view ([bb (field p body-buf)]) (bytes-len bb))]
            [cl      (field p content-length)]
            [need    (if (> cl cur-len) (- cl cur-len) 0)]
            [take    (if (< len need) len need)])
       (when (> take 0)
         (with-view ([sub (sub-slice buf 0 take)])
           (with-view #:mut ([bb (field p body-buf)])
             (bytes-append-slice! bb sub take))))
       (let ([new-len (with-view ([bb (field p body-buf)]) (bytes-len bb))])
         (if (>= new-len cl)
             (begin
               (set-field! p state RESP_DONE)
               1)
             0)))]
    [else
     (when (> len 0)
       (with-view #:mut ([bb (field p body-buf)])
         (bytes-append-slice! bb buf len)))
     0]))

;; Feed raw bytes from the network into `S3HttpRespParser`.
;; Returns 1 if response is complete, 0 if more bytes needed, -1 on protocol error.
(define-fn (s3-http-resp-feed! [p : (Mut S3HttpRespParser)]
                               [buf : (Ref (Slice u8 len))] [len : u64]) -> i32
  (let ([st (field p state)])
    (cond
      [(= st RESP_DONE) 1]
      [(= st RESP_ERROR) -1]
      [(= st RESP_RECV_BODY)
       (http-feed-body! p buf len)]
      [(= st RESP_RECV_HEADERS)
       (let ([hlen0 (with-view ([hb (field p hdr-buf)]) (bytes-len hb))])
         (when (> hlen0 HTTP_MAX_HEADER_BYTES)
           (set-field! p state RESP_ERROR)
           (return -1))
         (when (> len 0)
           (with-view #:mut ([hb (field p hdr-buf)])
             (bytes-append-slice! hb buf len)))
         ;; Process one or more header blocks (looping over 1xx interim responses)
         (loop ([rounds : u64 0]) #:invariant (<= rounds 16)
           (if (= rounds 16)
               (begin
                 (set-field! p state RESP_ERROR)
                 -1)
               (let ([found (with-view ([hb (field p hdr-buf)])
                              (bytes-with-slice hb
                                (lambda ([hs : (Ref (Slice u8 hlen))] [hlen : u64])
                                  (s3-http-find-header-end hs hlen))))])
                 (if (< found 0)
                     (let ([cur-hlen (with-view ([hb (field p hdr-buf)]) (bytes-len hb))])
                       (if (> cur-hlen HTTP_MAX_HEADER_BYTES)
                           (begin
                             (set-field! p state RESP_ERROR)
                             -1)
                           0))
                     (let* ([hdr-end (zext u64 found)]
                            [hb-copy (with-view ([hb (field p hdr-buf)]) (bytes-clone hb))]
                            [hb-len  (bytes-len hb-copy)]
                            [body-start (+ hdr-end 4)])
                       (if (> body-start hb-len)
                           (begin
                             (set-field! p state RESP_ERROR)
                             -1)
                           (let ([prc (bytes-with-slice hb-copy
                                        (lambda ([hs : (Ref (Slice u8 slen))] [slen : u64])
                                          (if (<= hdr-end slen)
                                              (http-parse-headers-slice! p hs slen hdr-end)
                                              -1)))])
                             (cond
                               [(< prc 0)
                                (set-field! p state RESP_ERROR)
                                -1]
                               [(= prc 1)
                                ;; Discard 1xx interim header block and keep remaining bytes
                                (let ([rem (- hb-len body-start)])
                                  (with-view #:mut ([hb (field p hdr-buf)])
                                    (bytes-clear! hb)
                                    (when (> rem 0)
                                      (bytes-append-sub! hb hb-copy body-start rem))))
                                (recur (+ rounds 1))]
                               [else
                                ;; Final headers parsed!
                                (let ([status (field p http-status)]
                                      [is-ch  (!= (field p is-chunked) 0)]
                                      [has-cl (!= (field p has-content-length) 0)]
                                      [cl     (field p content-length)])
                                  (with-view #:mut ([hb (field p hdr-buf)]) (bytes-clear! hb))
                                  (cond
                                    [(or (= status 204) (= status 304)
                                         (and (not is-ch) has-cl (= cl 0)))
                                     (set-field! p state RESP_DONE)
                                     1]
                                    [else
                                     (when (and (not is-ch) (not has-cl))
                                       (set-field! p conn-close 1))
                                     (when (and (not is-ch) has-cl (> cl 0) (<= cl 134217728))
                                       (with-view #:mut ([bb (field p body-buf)])
                                         (bytes-reserve! bb cl)))
                                     (set-field! p state RESP_RECV_BODY)
                                     (let ([rem (- hb-len body-start)])
                                       (if (> rem 0)
                                           (bytes-with-slice hb-copy
                                             (lambda ([hs : (Ref (Slice u8 slen))] [slen : u64])
                                               (if (and (<= body-start slen) (<= rem (- slen body-start)))
                                                   (with-view ([sub (sub-slice hs body-start rem)])
                                                     (http-feed-body! p sub rem))
                                                   -1)))
                                           0))]))])))))))))]
      [else -1])))

;; ============================================================================
;; URL Percent-Decoding (Preserves `+` for AWS Secrets)
;; ============================================================================

(define-fn (s3-url-decode-bytes [src : (Ref (Slice u8 len))] [len : u64]) -> Bytes
  (let ([out (bytes-with-cap len)])
    (loop ([i : u64 0]) #:invariant (<= i len)
      (when (< i len)
        (let ([c (slice-ref src i)])
          (if (and (= c 37) (>= (- len i) 3))
              (let ([hi (s3-hex-val (slice-ref src (+ i 1)))]
                    [lo (s3-hex-val (slice-ref src (+ i 2)))])
                (if (and (>= hi 0) (>= lo 0))
                    (begin
                      (bytes-push! out (trunc u8 (bitor (shl (trunc u32 hi) 4) (trunc u32 lo))))
                      (recur (+ i 3)))
                    (begin
                      (bytes-push! out c)
                      (recur (+ i 1)))))
              (begin
                (bytes-push! out c)
                (recur (+ i 1)))))))
    out))

;; ============================================================================
;; Endpoint URL Parser (`http(s)://[ipv6|host][:port][/base_path]`)
;; ============================================================================

(define-struct S3EndpointParsed #:layout c
  [ok        : i32]
  [is-https  : i32]
  [port      : i32]
  [host      : Bytes]
  [base-path : Bytes])

(define-fn (s3-endpoint-err) -> S3EndpointParsed
  (S3EndpointParsed 0 0 0 (bytes-empty) (bytes-empty)))

(define-fn (s3-parse-endpoint-url [url : (Ref (Slice u8 len))] [len : u64]) -> S3EndpointParsed
  (when (= len 0) (return (s3-endpoint-err)))
  (var [is-https : i32 0])
  (var [port : i32 80])
  (let ([p0 : u64
          (cond
            [(let-view ([p (slice-lit #"https://")]) (slice-starts-with-ci url len p 8))
             (set! is-https 1)
             (set! port 443)
             8]
            [(let-view ([p (slice-lit #"http://")]) (slice-starts-with-ci url len p 7))
             (set! is-https 0)
             (set! port 80)
             7]
            [else 0])])
    (when (or (= p0 0) (>= p0 len))
      (return (s3-endpoint-err)))
    (var [host-start : u64 p0])
    (var [host-end   : u64 p0])
    (var [p1         : u64 p0])
    (if (= (slice-ref url p0) 91) ;; '[' IPv6 literal
        (let* ([hs (+ p0 1)]
               [rb (scan-until-byte url len hs len 93)]) ;; ']'
          (when (>= rb len) (return (s3-endpoint-err)))
          (set! host-start hs)
          (set! host-end rb)
          (set! p1 (+ rb 1)))
        (let ([he (scan-until-host-delim url len p0 len)])
          (set! host-start p0)
          (set! host-end he)
          (set! p1 he)))
    (let ([hs : u64 host-start]
          [he : u64 host-end]
          [cur1 : u64 p1])
      (when (or (> hs he) (> he len) (> cur1 len))
        (return (s3-endpoint-err)))
      (let ([hlen (- he hs)])
        (when (or (= hlen 0) (>= hlen 256))
          (return (s3-endpoint-err)))
        (let ([host-bytes (with-view ([hslice (sub-slice url hs hlen)])
                            (bytes-from-slice hslice hlen))])
          ;; Optional :port
          (var [p2 : u64 cur1])
          (when (and (< cur1 len) (= (slice-ref url cur1) 58))
            (let* ([ps (+ cur1 1)]
                   [pe (scan-while-digits url len ps len)]
                   [plen (- pe ps)])
              (var [pv : u64 0])
              (when (or (= plen 0)
                        (not (with-view ([pstr (sub-slice url ps plen)])
                               (parse-u64-strict pstr plen pv)))
                        (= pv 0)
                        (> pv 65535))
                (return (s3-endpoint-err)))
              (set! port (trunc i32 pv))
              (set! p2 pe)))
          (let ([cur2 : u64 p2])
            (when (> cur2 len) (return (s3-endpoint-err)))
            ;; Optional /base_path (strip trailing slashes)
            (let ([bp-bytes (bytes-empty)])
              (when (and (< cur2 len) (= (slice-ref url cur2) 47))
                (let* ([bp-end (scan-rtrim-byte url len cur2 len 47)]
                       [blen   (- bp-end cur2)])
                  (when (>= blen 256) (return (s3-endpoint-err)))
                  (when (> blen 0)
                    (with-view ([bps (sub-slice url cur2 blen)])
                      (bytes-append-slice! bp-bytes bps blen)))))
              (S3EndpointParsed 1 is-https port host-bytes bp-bytes))))))))

;; ============================================================================
;; S3/Mem URI Policy & Open-URI Parsers
;; ============================================================================

(define-struct S3SyncPolicy #:layout c
  [sync-ms      : u32]
  [max-stale-ms : u32])

(define-struct S3CommitPolicy #:layout c
  [linger-ms         : u32]
  [flush-ms          : u32]
  [flush-max-commits : u32])

(define-fn (uri-scheme-offset [uri : (Ref (Slice u8 len))] [len : u64]) -> u64
  (cond
    [(let-view ([p (slice-lit #"s3://")]) (slice-starts-with-ci uri len p 5))  5]
    [(let-view ([p (slice-lit #"mem://")]) (slice-starts-with-ci uri len p 6)) 6]
    [(let-view ([p (slice-lit #"gs://")]) (slice-starts-with-ci uri len p 5))  5]
    [else 0]))

(define-fn (uri-scheme-kind [uri : (Ref (Slice u8 len))] [len : u64]) -> i32
  (cond
    [(let-view ([p (slice-lit #"s3://")]) (slice-starts-with-ci uri len p 5))  URI_SCHEME_S3]
    [(let-view ([p (slice-lit #"mem://")]) (slice-starts-with-ci uri len p 6)) URI_SCHEME_MEM]
    [(let-view ([p (slice-lit #"gs://")]) (slice-starts-with-ci uri len p 5))  URI_SCHEME_GCS]
    [else -1]))

(define-fn (find-byte-from [s : (Ref (Slice u8 len))] [len : u64]
                           [start : u64] [target : u8]) -> u64
  #:requires (<= start len)
  #:ensures  (and (>= result start) (<= result len))
  (scan-until-byte s len start len target))

(define-fn (parse-clamped-u32-encoded [vs : (Ref (Slice u8 vlen))] [vlen : u64]
                                      [max-val : u32]) -> u32
  (let ([dec (s3-url-decode-bytes vs vlen)])
    (bytes-with-slice dec
      (lambda ([s : (Ref (Slice u8 slen))] [slen : u64])
        (if (or (= slen 0) (not (ascii-digit? (slice-ref s 0))))
            0
            (trunc u32 (parse-u64-prefix-clamped s slen (zext u64 max-val))))))))

(define-fn (s3-parse-uri-sync-policy [uri : (Ref (Slice u8 len))] [len : u64]) -> S3SyncPolicy
  (var [sync-ms : u32 0])
  (var [max-stale-ms : u32 DB_SYNC_STALE_DISABLED])
  (let ([rest (uri-scheme-offset uri len)])
    (when (and (> rest 0) (<= rest len))
      (let ([qpos (find-byte-from uri len rest 63)]) ;; '?'
        (when (< qpos len)
          (loop ([p : u64 (+ qpos 1)]) #:invariant (<= p len)
            (when (< p len)
              (let* ([amp (scan-until-byte uri len p len 38)] ;; '&'
                     [eqp (scan-until-byte uri len p amp 61)]) ;; '='
                (when (< eqp amp)
                  (let ([klen (- eqp p)]
                        [vs-off (+ eqp 1)])
                    (when (and (<= vs-off amp) (<= amp len))
                      (let ([vlen (- amp vs-off)])
                        (with-view ([ks (sub-slice uri p klen)]
                                    [vs (sub-slice uri vs-off vlen)])
                          (slice-match ks klen
                            [#"sync_ms"
                             (set! sync-ms (parse-clamped-u32-encoded vs vlen 3600000))]
                            [#"max_stale_ms"
                             (let ([dec (s3-url-decode-bytes vs vlen)])
                               (bytes-with-slice dec
                                 (lambda ([ds : (Ref (Slice u8 dlen))] [dlen : u64])
                                   (cond
                                     [(or (= dlen 0)
                                          (slice-match-ci ds dlen
                                            [(#"off" #"none" #"disabled") #t]
                                            [else #f])
                                          (= (slice-ref ds 0) 45)) ;; '-'
                                      (set! max-stale-ms DB_SYNC_STALE_DISABLED)]
                                     [(ascii-digit? (slice-ref ds 0))
                                      (set! max-stale-ms
                                            (trunc u32 (parse-u64-prefix-clamped ds dlen 3600000)))]))))]
                            [else (void)]))))))
                (when (< amp len)
                  (recur (+ amp 1))))))))))
  (S3SyncPolicy sync-ms max-stale-ms))

(define-fn (s3-parse-uri-commit-policy [uri : (Ref (Slice u8 len))] [len : u64]) -> S3CommitPolicy
  (var [linger-ms : u32 0])
  (var [flush-ms : u32 0])
  (var [flush-max-commits : u32 0])
  (let ([rest (uri-scheme-offset uri len)])
    (when (and (> rest 0) (<= rest len))
      (let ([qpos (find-byte-from uri len rest 63)])
        (when (< qpos len)
          (loop ([p : u64 (+ qpos 1)]) #:invariant (<= p len)
            (when (< p len)
              (let* ([amp (scan-until-byte uri len p len 38)]
                     [eqp (scan-until-byte uri len p amp 61)])
                (when (< eqp amp)
                  (let ([klen (- eqp p)]
                        [vs-off (+ eqp 1)])
                    (when (and (<= vs-off amp) (<= amp len))
                      (let ([vlen (- amp vs-off)])
                        (with-view ([ks (sub-slice uri p klen)]
                                    [vs (sub-slice uri vs-off vlen)])
                          (slice-match ks klen
                            [#"linger_ms"
                             (set! linger-ms (parse-clamped-u32-encoded vs vlen 60000))]
                            [#"flush_ms"
                             (set! flush-ms (parse-clamped-u32-encoded vs vlen 3600000))]
                            [#"flush_max_commits"
                             (set! flush-max-commits (parse-clamped-u32-encoded vs vlen 1000000))]
                            [else (void)]))))))
                (when (< amp len)
                  (recur (+ amp 1))))))))))
  (S3CommitPolicy linger-ms flush-ms flush-max-commits))

;; Full `s3://`, `mem://`, or `gs://` URI parse result.
(define-struct S3UriParsed #:layout c
  [ok             : i32]
  [is-mem         : i32]
  [scheme         : i32]
  [bucket         : Bytes]
  [prefix         : Bytes]
  [endpoint       : Bytes]
  [region         : Bytes]
  [access-key     : Bytes]
  [secret-key     : Bytes]
  [session-token  : Bytes]
  [cache-dir      : Bytes]
  [branch         : Bytes]
  [snapshot       : Bytes]
  [auth           : Bytes]
  [bearer-token   : Bytes]
  [token-file     : Bytes]
  [user-project   : Bytes]
  [cache-mb       : u64]
  [chunk-pages    : u64]
  [path-style-set : i32]
  [path-style     : i32]
  [has-latency    : i32]
  [latency-us     : u64])

(define-fn (s3-uri-err) -> S3UriParsed
  (S3UriParsed 0 0 URI_SCHEME_S3
    (bytes-empty) (bytes-empty) (bytes-empty) (bytes-empty)
    (bytes-empty) (bytes-empty) (bytes-empty) (bytes-empty)
    (bytes-empty) (bytes-empty)
    (bytes-empty) (bytes-empty) (bytes-empty) (bytes-empty)
    64 16 0 0 0 0))

(define-fn (parse-u64-decoded [vs : (Ref (Slice u8 vlen))] [vlen : u64]) -> u64
  (let ([dec (s3-url-decode-bytes vs vlen)])
    (bytes-with-slice dec
      (lambda ([s : (Ref (Slice u8 slen))] [slen : u64])
        (parse-u64-prefix-clamped s slen #xffffffffffffffff)))))

(define-fn (s3-parse-open-uri [uri : (Ref (Slice u8 len))] [len : u64]) -> S3UriParsed
  (let ([rest   (uri-scheme-offset uri len)]
        [scheme (uri-scheme-kind uri len)])
    (when (or (= rest 0) (> rest len) (< scheme 0))
      (return (s3-uri-err)))
    (let* ([is-mem : i32 (if (= scheme URI_SCHEME_MEM) 1 0)]
           [qpos     (scan-until-byte uri len rest len 63)]
           [path-end qpos]
           [slash    (scan-until-byte uri len rest path-end 47)]
           [bk-len   (- slash rest)])
      (when (or (= bk-len 0) (>= bk-len 256))
        (return (s3-uri-err)))
      (let ([bucket (with-view ([bs (sub-slice uri rest bk-len)])
                      (bytes-from-slice bs bk-len))]
            [prefix (bytes-empty)]
            [endpoint (bytes-empty)]
            [region (bytes-empty)]
            [access-key (bytes-empty)]
            [secret-key (bytes-empty)]
            [session-token (bytes-empty)]
            [cache-dir (bytes-empty)]
            [branch (bytes-empty)]
            [snapshot (bytes-empty)]
            [auth (bytes-empty)]
            [bearer-token (bytes-empty)]
            [token-file (bytes-empty)]
            [user-project (bytes-empty)])
        (when (< slash path-end)
          (let* ([ps0 (+ slash 1)]
                 [ps  (scan-while-byte uri len ps0 path-end 47)]
                 [pe  (scan-rtrim-byte uri len ps path-end 47)]
                 [plen (- pe ps)])
            (when (>= plen 512) (return (s3-uri-err)))
            (when (> plen 0)
              (with-view ([pview (sub-slice uri ps plen)])
                (bytes-append-slice! prefix pview plen)))))
        (var [cache-mb : u64 64])
        (var [chunk-pages : u64 16])
        (var [path-style-set : i32 0])
        (var [path-style : i32 0])
        (var [has-latency : i32 0])
        (var [latency-us : u64 0])
        (var [has-branch : i32 0])
        (var [has-snapshot : i32 0])
        (when (< qpos len)
          (loop ([p : u64 (+ qpos 1)]) #:invariant (<= p len)
            (when (< p len)
              (let* ([amp (scan-until-byte uri len p len 38)]
                     [eqp (scan-until-byte uri len p amp 61)])
                (when (< eqp amp)
                  (let ([klen (- eqp p)]
                        [vs-off (+ eqp 1)])
                    (when (and (<= vs-off amp) (<= amp len))
                      (let ([vlen (- amp vs-off)])
                        (with-view ([ks (sub-slice uri p klen)]
                                    [vs (sub-slice uri vs-off vlen)])
                          (slice-match ks klen
                            [#"endpoint"
                             (bytes-clear! endpoint)
                             (let ([d (s3-url-decode-bytes vs vlen)])
                               (bytes-append! endpoint d))]
                            [#"region"
                             (bytes-clear! region)
                             (let ([d (s3-url-decode-bytes vs vlen)])
                               (bytes-append! region d))]
                            [#"access_key"
                             (bytes-clear! access-key)
                             (let ([d (s3-url-decode-bytes vs vlen)])
                               (bytes-append! access-key d))]
                            [#"secret_key"
                             (bytes-clear! secret-key)
                             (let ([d (s3-url-decode-bytes vs vlen)])
                               (bytes-append! secret-key d))]
                            [#"session_token"
                             (bytes-clear! session-token)
                             (let ([d (s3-url-decode-bytes vs vlen)])
                               (bytes-append! session-token d))]
                            [#"cache_dir"
                             (bytes-clear! cache-dir)
                             (let ([d (s3-url-decode-bytes vs vlen)])
                               (bytes-append! cache-dir d))]
                            [#"branch"
                             (set! has-branch 1)
                             (bytes-clear! branch)
                             (let ([d (s3-url-decode-bytes vs vlen)])
                               (bytes-append! branch d))]
                            [#"snapshot"
                             (set! has-snapshot 1)
                             (bytes-clear! snapshot)
                             (let ([d (s3-url-decode-bytes vs vlen)])
                               (bytes-append! snapshot d))]
                            [#"auth"
                             (bytes-clear! auth)
                             (let ([d (s3-url-decode-bytes vs vlen)])
                               (bytes-append! auth d))]
                            [#"bearer_token"
                             (bytes-clear! bearer-token)
                             (let ([d (s3-url-decode-bytes vs vlen)])
                               (bytes-append! bearer-token d))]
                            [#"token_file"
                             (bytes-clear! token-file)
                             (let ([d (s3-url-decode-bytes vs vlen)])
                               (bytes-append! token-file d))]
                            [#"user_project"
                             (bytes-clear! user-project)
                             (let ([d (s3-url-decode-bytes vs vlen)])
                               (bytes-append! user-project d))]
                            [#"cache_mb"
                             (set! cache-mb (parse-u64-decoded vs vlen))]
                            [#"chunk_pages"
                             (set! chunk-pages (parse-u64-decoded vs vlen))]
                            [#"path_style"
                             (set! path-style-set 1)
                             (set! path-style (if (!= (parse-u64-decoded vs vlen) 0) 1 0))]
                            [#"latency_us"
                             (set! has-latency 1)
                             (set! latency-us (parse-u64-decoded vs vlen))]
                            [else (void)]))))))
                (when (< amp len)
                  (recur (+ amp 1)))))))
        (when (and (!= has-branch 0) (!= has-snapshot 0))
          (return (s3-uri-err)))
        (when (!= has-branch 0)
          (let ([bok (bytes-with-slice #:types (bool) branch
                       (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                         (s3-valid-ref-name-slice? s n)))])
            (when (not bok)
              (return (s3-uri-err)))))
        (when (!= has-snapshot 0)
          (let ([sok (bytes-with-slice #:types (bool) snapshot
                       (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                         (s3-valid-ref-name-slice? s n)))])
            (when (not sok)
              (return (s3-uri-err)))))
        (S3UriParsed 1 is-mem scheme bucket prefix endpoint region
                     access-key secret-key session-token cache-dir
                     branch snapshot auth bearer-token token-file user-project
                     cache-mb chunk-pages path-style-set path-style
                     has-latency latency-us)))))
