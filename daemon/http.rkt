#lang bedrock

;; 0-Unsafe, Z3-Verified HTTP/1.1 Request Parser & Strict Router (`daemon/http.rkt`).
;;
;; Parses untrusted network bytes incrementally with strict RFC 9112 smuggling guards:
;;   - Rejects obs-fold, NUL bytes, bare LF, missing Host on HTTP/1.1
;;   - Rejects duplicate Content-Length and simultaneous Content-Length + Transfer-Encoding
;;   - Supports Content-Length and Transfer-Encoding: chunked request bodies
;;   - Enforces configurable max header and max body size limits
;;   - Extracts Method, Path, Query, Authorization (Bearer), Connection (keep-alive)
;;   - Validates DB names ([A-Za-z0-9][A-Za-z0-9._-]{0,63}, no "..") and branch/snapshot
;;     ref names (`s3-valid-ref-name-slice?`)

(require "../sqlite/common/bytes.rkt"
         "../sqlite/s3/s3-http.rkt"
         "../sqlite/s3/s3-crypto.rkt"
         bedrock/std/bytes-sugar)

(provide HTTP_METHOD_UNKNOWN
         HTTP_METHOD_GET
         HTTP_METHOD_POST
         HTTP_METHOD_PUT
         HTTP_METHOD_DELETE
         HTTP_METHOD_HEAD
         HTTP_METHOD_OPTIONS
         HTTP_METHOD_PATCH
         REQ_RECV_HEADERS
         REQ_RECV_BODY
         REQ_DONE
         REQ_ERROR
         ROUTE_NOT_FOUND
         ROUTE_BAD_REQUEST
         ROUTE_METHOD_NOT_ALLOWED
         ROUTE_HEALTHZ
         ROUTE_READYZ
         ROUTE_METRICS
         ROUTE_DBS_LIST
         ROUTE_CLUSTER
         ROUTE_CLUSTER_MEMBERS
         ROUTE_CLUSTER_MEMBER_DELETE
         ROUTE_MANIFESTS_LIST
         ROUTE_MANIFESTS_UPLOAD
         ROUTE_MANIFEST_DELETE
         ROUTE_DB_PIPELINE
         ROUTE_DB_EXECUTE
         ROUTE_DB_STATS
         ROUTE_DB_CHECKPOINT
         ROUTE_DB_SYNC
         ROUTE_DB_SWEEP
         ROUTE_DB_EXEC
         ROUTE_DB_IVM_STEP
         ROUTE_IVM_EVENTS
         ROUTE_DB_IVM_SUBS
         ROUTE_IVM_SUB_POLL
         ROUTE_IVM_SUB_DELETE
         ROUTE_BRANCH_LIST
         ROUTE_BRANCH_CREATE
         ROUTE_BRANCH_DELETE
         ROUTE_BRANCH_PROMOTE
         ROUTE_BRANCH_RESET
         ROUTE_SNAP_LIST
         ROUTE_SNAP_CREATE
         ROUTE_SNAP_DELETE
         ROUTE_DB_DIFF
         ROUTE_OPTIONS
         HttpReqParser
         http-req-new
         http-req-new-with-extra-header
         http-req-reset!
         http-req-feed!
         http-req-extract-bearer
         DaemonRoute
         daemon-valid-db-name?
         valid-ref-name-bytes?
         daemon-parse-route)

;; ============================================================================
;; Constants
;; ============================================================================

(define-const HTTP_METHOD_UNKNOWN : i32 0)
(define-const HTTP_METHOD_GET     : i32 1)
(define-const HTTP_METHOD_POST    : i32 2)
(define-const HTTP_METHOD_PUT     : i32 3)
(define-const HTTP_METHOD_DELETE  : i32 4)
(define-const HTTP_METHOD_HEAD    : i32 5)
(define-const HTTP_METHOD_OPTIONS : i32 6)
(define-const HTTP_METHOD_PATCH   : i32 7)

(define-const REQ_RECV_HEADERS : i32 0)
(define-const REQ_RECV_BODY    : i32 1)
(define-const REQ_DONE         : i32 2)
(define-const REQ_ERROR        : i32 3)

(define-const RCHUNK_SIZE_LINE : i32 0)
(define-const RCHUNK_DATA      : i32 1)
(define-const RCHUNK_DATA_CR   : i32 2)
(define-const RCHUNK_DATA_LF   : i32 3)
(define-const RCHUNK_TRAILERS  : i32 4)
(define-const RCHUNK_DONE      : i32 5)
(define-const RCHUNK_ERROR     : i32 6)

(define-const MAX_URI_BYTES    : u64 8192)
(define-const MAX_CHUNK_LINE   : u64 4096)
(define-const MAX_TRAILER_LINE : u64 8192)
(define-const MAX_AUTH_BYTES   : u64 2048)

(define-const ROUTE_NOT_FOUND          : i32 0)
(define-const ROUTE_BAD_REQUEST        : i32 1)
(define-const ROUTE_METHOD_NOT_ALLOWED : i32 2)
(define-const ROUTE_HEALTHZ            : i32 10)
(define-const ROUTE_READYZ             : i32 11)
(define-const ROUTE_METRICS            : i32 12)
(define-const ROUTE_DBS_LIST              : i32 13)
(define-const ROUTE_CLUSTER               : i32 14)
(define-const ROUTE_CLUSTER_MEMBERS       : i32 15)
(define-const ROUTE_CLUSTER_MEMBER_DELETE : i32 16)
(define-const ROUTE_MANIFESTS_LIST        : i32 17)
(define-const ROUTE_MANIFESTS_UPLOAD      : i32 18)
(define-const ROUTE_MANIFEST_DELETE       : i32 19)
(define-const ROUTE_DB_PIPELINE           : i32 20)
(define-const ROUTE_DB_EXECUTE         : i32 21)
(define-const ROUTE_DB_STATS           : i32 22)
(define-const ROUTE_DB_CHECKPOINT      : i32 23)
(define-const ROUTE_DB_SYNC            : i32 24)
(define-const ROUTE_DB_SWEEP           : i32 25)
(define-const ROUTE_DB_EXEC            : i32 26)
(define-const ROUTE_DB_IVM_STEP        : i32 27)
(define-const ROUTE_IVM_EVENTS         : i32 28)
(define-const ROUTE_DB_IVM_SUBS        : i32 29)
(define-const ROUTE_BRANCH_LIST        : i32 30)
(define-const ROUTE_BRANCH_CREATE      : i32 31)
(define-const ROUTE_BRANCH_DELETE      : i32 32)
(define-const ROUTE_BRANCH_PROMOTE     : i32 33)
(define-const ROUTE_BRANCH_RESET       : i32 34)
(define-const ROUTE_IVM_SUB_POLL       : i32 35)
(define-const ROUTE_IVM_SUB_DELETE     : i32 36)
(define-const ROUTE_SNAP_LIST          : i32 40)
(define-const ROUTE_SNAP_CREATE        : i32 41)
(define-const ROUTE_SNAP_DELETE        : i32 42)
(define-const ROUTE_DB_DIFF            : i32 45)
(define-const ROUTE_OPTIONS            : i32 50)

;; ============================================================================
;; ASCII Helpers
;; ============================================================================

(define-fn (ascii-low [c : u8]) -> u8 #:inline always
  (if (and (>= c 65) (<= c 90)) (+ c 32) c))

(define-fn (is-ows [c : u8]) -> bool #:inline always
  (or (= c 32) (= c 9)))

(define-fn (is-tchar [c : u8]) -> bool #:inline always
  (or (and (>= c 48) (<= c 57))
      (and (>= c 65) (<= c 90))
      (and (>= c 97) (<= c 122))
      (= c 33) (= c 35) (= c 36) (= c 37) (= c 38) (= c 39) (= c 42)
      (= c 43) (= c 45) (= c 46) (= c 94) (= c 95) (= c 96) (= c 124) (= c 126)))

(define-fn (sub-eq-ci [b : (Ref Bytes)] [off : u64] [len : u64] [lit : (Ref Bytes)]) -> bool
  (if (!= len (bytes-len lit))
      #f
      (loop ([i : u64 0]) #:invariant (<= i len)
        (cond
          [(= i len) #t]
          [(!= (ascii-low (bytes-get b (+ off i))) (ascii-low (bytes-get lit i))) #f]
          [else (recur (+ i 1))]))))

(define-fn (sub-eq-exact [b : (Ref Bytes)] [off : u64] [len : u64] [lit : (Ref Bytes)]) -> bool
  (if (!= len (bytes-len lit))
      #f
      (loop ([i : u64 0]) #:invariant (<= i len)
        (cond
          [(= i len) #t]
          [(!= (bytes-get b (+ off i)) (bytes-get lit i)) #f]
          [else (recur (+ i 1))]))))

(define-fn (sub-contains-ci [b : (Ref Bytes)] [off : u64] [len : u64] [needle : (Ref Bytes)]) -> bool
  (let ([nlen (bytes-len needle)])
    (cond
      [(= nlen 0) #t]
      [(> nlen len) #f]
      [else
       (let ([lim (- len nlen)])
         (loop ([i : u64 0]) #:invariant (<= i (+ lim 1))
           (cond
             [(> i lim) #f]
             [(sub-eq-ci b (+ off i) nlen needle) #t]
             [else (recur (+ i 1))])))])))

;; Strict decimal u64 parse on b[off..off+len); returns #f on empty, non-digit, or overflow.
(define-fn (parse-u64-sub [b : (Ref Bytes)] [off : u64] [len : u64] [out : (Mut u64)]) -> bool
  (if (= len 0)
      #f
      (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i len)
        (if (= i len)
            (begin (mut-set! out acc) #t)
            (let ([c (bytes-get b (+ off i))])
              (if (or (< c 48) (> c 57))
                  #f
                  (let ([d (zext u64 (- c 48))])
                    (if (or (> acc 1844674407370955161)
                            (and (= acc 1844674407370955161) (> d 5)))
                        #f
                        (recur (+ i 1) (+ (* acc 10) d))))))))))

;; Strict signed i64 parse on Bytes (for grace_ms etc.)
(define-fn (parse-i64-bytes [b : (Ref Bytes)] [out : (Mut i64)]) -> bool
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

;; ============================================================================
;; Streaming HTTP/1.1 Request Parser
;; ============================================================================

(define-struct HttpReqParser #:layout c
  [state           : i32]
  [err-status      : i32]
  [method          : i32]
  [http-minor      : i32]
  [keep-alive      : i32]
  [has-host        : i32]
  [has-cl          : i32]
  [chunked         : i32]
  [chunk-state     : i32]
  [req-consistency : i32]   ;; 0=default, 1=eventual, 2=session, 3=strong
  [req-routing     : i32]   ;; 0=default, 1=forward, 2=reject
  [pad             : i32]
  [max-hdr-bytes   : u64]
  [max-body-bytes  : u64]
  [content-length  : u64]
  [body-received   : u64]
  [chunk-rem       : u64]
  [last-consumed   : u64]
  [req-hop         : u64]
  [req-min-raft    : u64]
  [hdr-buf         : Bytes]
  [target          : Bytes]
  [auth-header     : Bytes]
  [content-type    : Bytes]
  [extra-hdr-name  : Bytes]
  [extra-hdr-val   : Bytes]
  [chunk-line      : Bytes]
  [body            : Bytes])

(define-fn (http-req-new-with-extra-header [max-hdr : u64] [max-body : u64] [extra-hdr-name : Bytes]) -> HttpReqParser
  (HttpReqParser REQ_RECV_HEADERS 0 HTTP_METHOD_UNKNOWN 1 1 0 0 0 RCHUNK_SIZE_LINE 0 0 0
                 (if (= max-hdr 0) 16384 max-hdr)
                 (if (= max-body 0) 16777216 max-body)
                 0 0 0 0 0 0
                 (bytes-with-cap 512)
                 (bytes-with-cap 128)
                 (bytes-with-cap 128)
                 (bytes-with-cap 64)
                 extra-hdr-name
                 (bytes-with-cap 64)
                 (bytes-with-cap 64)
                 (bytes-with-cap 1024)))

(define-fn (http-req-new [max-hdr : u64] [max-body : u64]) -> HttpReqParser
  (http-req-new-with-extra-header max-hdr max-body (bytes-empty)))

(define-fn (http-req-reset! [p : (Mut HttpReqParser)]) -> Unit
  (set-field! p state REQ_RECV_HEADERS)
  (set-field! p err-status 0)
  (set-field! p method HTTP_METHOD_UNKNOWN)
  (set-field! p http-minor 1)
  (set-field! p keep-alive 1)
  (set-field! p has-host 0)
  (set-field! p has-cl 0)
  (set-field! p chunked 0)
  (set-field! p chunk-state RCHUNK_SIZE_LINE)
  (set-field! p req-consistency 0)
  (set-field! p req-routing 0)
  (set-field! p content-length 0)
  (set-field! p body-received 0)
  (set-field! p chunk-rem 0)
  (set-field! p last-consumed 0)
  (set-field! p req-hop 0)
  (set-field! p req-min-raft 0)
  (let-view #:mut ([hb (field p hdr-buf)]) (bytes-clear! hb))
  (let-view #:mut ([tg (field p target)]) (bytes-clear! tg))
  (let-view #:mut ([ah (field p auth-header)]) (bytes-clear! ah))
  (let-view #:mut ([ct (field p content-type)]) (bytes-clear! ct))
  (let-view #:mut ([ev (field p extra-hdr-val)]) (bytes-clear! ev))
  (let-view #:mut ([cl (field p chunk-line)]) (bytes-clear! cl))
  (let-view #:mut ([bd (field p body)]) (bytes-clear! bd)))

(define-fn (req-fail! [p : (Mut HttpReqParser)] [status : i32]) -> i32
  (set-field! p state REQ_ERROR)
  (set-field! p err-status status)
  -1)

(define-fn (find-crlf-in [b : (Ref Bytes)] [from : u64] [end : u64]) -> i64
  (if (or (>= from end) (< (- end from) 2))
      -1
      (let ([lim (- end 1)])
        (loop ([i : u64 from]) #:invariant (<= i lim)
          (cond
            [(>= i lim) -1]
            [(and (= (bytes-get b i) 13) (= (bytes-get b (+ i 1)) 10)) (zext i64 i)]
            [else (recur (+ i 1))])))))

(define-fn (find-hdr-end-in [b : (Ref Bytes)]) -> i64
  (let ([n (bytes-len b)])
    (if (< n 4)
        -1
        (let ([lim (- n 3)])
          (loop ([i : u64 0]) #:invariant (<= i lim)
            (cond
              [(>= i lim) -1]
              [(and (= (bytes-get b i) 13)
                    (= (bytes-get b (+ i 1)) 10)
                    (= (bytes-get b (+ i 2)) 13)
                    (= (bytes-get b (+ i 3)) 10))
               (zext i64 (+ i 4))]
              [else (recur (+ i 1))]))))))

(define-fn (parse-method-sub [b : (Ref Bytes)] [off : u64] [len : u64]) -> i32
  (cond
    [(sub-eq-exact b off len (bytes-lit #"GET"))     HTTP_METHOD_GET]
    [(sub-eq-exact b off len (bytes-lit #"POST"))    HTTP_METHOD_POST]
    [(sub-eq-exact b off len (bytes-lit #"PUT"))     HTTP_METHOD_PUT]
    [(sub-eq-exact b off len (bytes-lit #"DELETE"))  HTTP_METHOD_DELETE]
    [(sub-eq-exact b off len (bytes-lit #"HEAD"))    HTTP_METHOD_HEAD]
    [(sub-eq-exact b off len (bytes-lit #"OPTIONS")) HTTP_METHOD_OPTIONS]
    [(sub-eq-exact b off len (bytes-lit #"PATCH"))   HTTP_METHOD_PATCH]
    [else HTTP_METHOD_UNKNOWN]))

(define-fn (has-nul-or-bad-ctl? [b : (Ref Bytes)] [off : u64] [len : u64]) -> bool
  (loop ([i : u64 0]) #:invariant (<= i len)
    (if (= i len)
        #f
        (let ([c (bytes-get b (+ off i))])
          (if (or (= c 0) (= c 13) (= c 10))
              #t
              (recur (+ i 1)))))))

;; Parse request headers stored in p.hdr-buf[0..hdr-len).
(define-fn (parse-request-headers! [p : (Mut HttpReqParser)] [hdr-len : u64]) -> i32
  (when (> hdr-len #x1000000) (return (req-fail! p 431)))
  (let ([hb (bytes-sub-copy (field p hdr-buf) 0 hdr-len)])
    ;; 1. Request line: METHOD SP TARGET SP HTTP/1.x CRLF
    (let ([line-end (find-crlf-in hb 0 hdr-len)])
      (when (< line-end 0) (return (req-fail! p 400)))
      (let ([llen (zext u64 line-end)])
        (when (has-nul-or-bad-ctl? hb 0 llen) (return (req-fail! p 400)))
        ;; Find first space
        (let ([sp1 (loop ([i : u64 0]) #:invariant (<= i llen)
                     (cond [(= i llen) llen]
                           [(= (bytes-get hb i) 32) i]
                           [else (recur (+ i 1))]))])
          (when (or (= sp1 0) (>= sp1 llen)) (return (req-fail! p 400)))
          (let ([m (parse-method-sub hb 0 sp1)])
            (set-field! p method m))
          ;; Find second space
          (let* ([tstart (+ sp1 1)]
                 [sp2 (loop ([i : u64 tstart]) #:invariant (<= i llen)
                        (cond [(= i llen) llen]
                              [(= (bytes-get hb i) 32) i]
                              [else (recur (+ i 1))]))])
            (when (or (<= sp2 tstart) (>= sp2 llen)) (return (req-fail! p 400)))
            (let ([tlen (- sp2 tstart)])
              (when (> tlen MAX_URI_BYTES) (return (req-fail! p 414)))
              (let-view #:mut ([tg (field p target)])
                (bytes-clear! tg)
                (bytes-append-sub! tg hb tstart tlen)))
            ;; Version: exact "HTTP/1.1" or "HTTP/1.0"
            (let* ([vstart (+ sp2 1)]
                   [vlen (- llen vstart)])
              (cond
                [(sub-eq-exact hb vstart vlen (bytes-lit #"HTTP/1.1"))
                 (set-field! p http-minor 1)
                 (set-field! p keep-alive 1)]
                [(sub-eq-exact hb vstart vlen (bytes-lit #"HTTP/1.0"))
                 (set-field! p http-minor 0)
                 (set-field! p keep-alive 0)]
                [(and (>= vlen 5) (sub-eq-exact hb vstart 5 (bytes-lit #"HTTP/")))
                 (return (req-fail! p 505))]
                [else (return (req-fail! p 400))])))))
      ;; 2. Header lines until empty line
      (var [pos : u64 (+ (zext u64 line-end) 2)])
      (var [has-te : i32 0])
      (while (< pos hdr-len)
        (let* ([p0 pos]
               [eol (find-crlf-in hb p0 hdr-len)])
          (when (< eol 0) (return (req-fail! p 400)))
          (let ([eol-u (zext u64 eol)])
            (when (or (< eol-u p0) (> eol-u hdr-len)) (return (req-fail! p 400)))
            (let ([elen (- eol-u p0)])
              (when (= elen 0) (break))
              ;; Reject obs-fold (leading SP or HTAB) and NUL/bare CR/LF
              (when (is-ows (bytes-get hb p0)) (return (req-fail! p 400)))
              (when (has-nul-or-bad-ctl? hb p0 elen) (return (req-fail! p 400)))
              ;; Find ':' and validate header field name tokens (no spaces before ':')
              (let ([colon (loop ([i : u64 0]) #:invariant (<= i elen)
                             (cond
                               [(= i elen) elen]
                               [(= (bytes-get hb (+ p0 i)) 58) i]
                               [(not (is-tchar (bytes-get hb (+ p0 i)))) (+ elen 1)]
                               [else (recur (+ i 1))]))])
                (when (or (= colon 0) (>= colon elen)) (return (req-fail! p 400)))
                ;; Trim OWS around value
                (let* ([vraw (+ (+ p0 colon) 1)]
                       [vend eol-u]
                       [vstart (loop ([i : u64 vraw]) #:invariant (<= i vend)
                                 (if (and (< i vend) (is-ows (bytes-get hb i)))
                                     (recur (+ i 1))
                                     i))]
                       [vtrim-end (loop ([j : u64 vend]) #:invariant (<= j vend)
                                    (if (and (> j vstart) (is-ows (bytes-get hb (- j 1))))
                                        (recur (- j 1))
                                        j))]
                       [vlen (- vtrim-end vstart)])
                  (cond
                    [(sub-eq-ci hb p0 colon (bytes-lit #"host"))
                     (when (= vlen 0) (return (req-fail! p 400)))
                     (set-field! p has-host 1)]
                    [(sub-eq-ci hb p0 colon (bytes-lit #"content-length"))
                     ;; Reject duplicate Content-Length or simultaneous Transfer-Encoding
                     (when (or (!= (field p has-cl) 0) (!= has-te 0))
                       (return (req-fail! p 400)))
                     (var [cl-val : u64 0])
                     (unless (parse-u64-sub hb vstart vlen cl-val)
                       (return (req-fail! p 400)))
                     (when (> cl-val (field p max-body-bytes))
                       (return (req-fail! p 413)))
                     (set-field! p has-cl 1)
                     (set-field! p content-length cl-val)]
                    [(sub-eq-ci hb p0 colon (bytes-lit #"transfer-encoding"))
                     (when (or (!= (field p has-cl) 0) (!= has-te 0))
                       (return (req-fail! p 400)))
                     (unless (sub-eq-ci hb vstart vlen (bytes-lit #"chunked"))
                       (return (req-fail! p 400)))
                     (set! has-te 1)
                     (set-field! p chunked 1)
                     (set-field! p chunk-state RCHUNK_SIZE_LINE)]
                    [(sub-eq-ci hb p0 colon (bytes-lit #"connection"))
                     (cond
                       [(sub-contains-ci hb vstart vlen (bytes-lit #"close"))
                        (set-field! p keep-alive 0)]
                       [(sub-contains-ci hb vstart vlen (bytes-lit #"keep-alive"))
                        (set-field! p keep-alive 1)]
                       [else (void)])]
                    [(sub-eq-ci hb p0 colon (bytes-lit #"authorization"))
                     (when (<= vlen MAX_AUTH_BYTES)
                       (let-view #:mut ([ah (field p auth-header)])
                         (bytes-clear! ah)
                         (bytes-append-sub! ah hb vstart vlen)))]
                    [(sub-eq-ci hb p0 colon (bytes-lit #"content-type"))
                     (when (<= vlen 256)
                       (let-view #:mut ([ct (field p content-type)])
                         (bytes-clear! ct)
                         (bytes-append-sub! ct hb vstart vlen)))]
                    [(sub-eq-ci hb p0 colon (bytes-lit #"x-mvcc-consistency"))
                     (cond
                       [(sub-eq-ci hb vstart vlen (bytes-lit #"eventual"))
                        (set-field! p req-consistency 1)]
                       [(sub-eq-ci hb vstart vlen (bytes-lit #"session"))
                        (set-field! p req-consistency 2)]
                       [(sub-eq-ci hb vstart vlen (bytes-lit #"strong"))
                        (set-field! p req-consistency 3)]
                       [else (return (req-fail! p 400))])]
                    [(sub-eq-ci hb p0 colon (bytes-lit #"x-mvcc-routing"))
                     (cond
                       [(sub-eq-ci hb vstart vlen (bytes-lit #"forward"))
                        (set-field! p req-routing 1)]
                       [(sub-eq-ci hb vstart vlen (bytes-lit #"reject"))
                        (set-field! p req-routing 2)]
                       [else (return (req-fail! p 400))])]
                    [(sub-eq-ci hb p0 colon (bytes-lit #"x-mvcc-hop"))
                     (var [hv : u64 0])
                     (unless (parse-u64-sub hb vstart vlen hv)
                       (return (req-fail! p 400)))
                     (set-field! p req-hop hv)]
                    [(or (sub-eq-ci hb p0 colon (bytes-lit #"x-mvcc-min-raft-index"))
                         (sub-eq-ci hb p0 colon (bytes-lit #"x-mvcc-bookmark")))
                     (var [mv : u64 0])
                     (unless (parse-u64-sub hb vstart vlen mv)
                       (return (req-fail! p 400)))
                     (set-field! p req-min-raft mv)]
                    [(and (> (bytes-len (field p extra-hdr-name)) 0)
                          (sub-eq-ci hb p0 colon (field p extra-hdr-name)))
                     (when (<= vlen MAX_AUTH_BYTES)
                       (let-view #:mut ([ev (field p extra-hdr-val)])
                         (bytes-clear! ev)
                         (bytes-append-sub! ev hb vstart vlen)))]
                    [else (void)])))
              (set! pos (+ eol-u 2))))))
      ;; HTTP/1.1 requires Host header
      (when (and (= (field p http-minor) 1) (= (field p has-host) 0))
        (return (req-fail! p 400)))
      ;; Transition to body or done
      (cond
        [(!= (field p chunked) 0)
         (set-field! p state REQ_RECV_BODY)
         0]
        [(> (field p content-length) 0)
         (set-field! p state REQ_RECV_BODY)
         0]
        [else
         (set-field! p state REQ_DONE)
         1]))))

;; Parse hex chunk size line (with optional `;ext`) ending in CRLF.
(define-fn (parse-chunk-size-line [line : (Ref Bytes)] [out : (Mut u64)]) -> bool
  (let ([n (bytes-len line)])
    (if (= n 0)
        #f
        ;; Strip optional chunk-ext after ';'
        (let* ([semi (loop ([i : u64 0]) #:invariant (<= i n)
                       (cond [(= i n) n]
                             [(= (bytes-get line i) 59) i]
                             [else (recur (+ i 1))]))]
               ;; Trim trailing OWS before ';'
               [end (loop ([j : u64 semi]) #:invariant (<= j semi)
                      (if (and (> j 0) (is-ows (bytes-get line (- j 1))))
                          (recur (- j 1))
                          j))])
          (if (= end 0)
              #f
              (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i end)
                (if (= i end)
                    (begin (mut-set! out acc) #t)
                    (let ([v (s3-hex-val (bytes-get line i))])
                      (if (< v 0)
                          #f
                          (if (> acc #x0fffffffffffffff)
                              #f
                              (recur (+ i 1) (+ (shl acc 4) (zext u64 (trunc u32 v))))))))))))))

;; Incremental chunked body decoder on slice data[start..n).
;; Returns new offset; updates p.state to REQ_DONE or REQ_ERROR when finished.
(define-fn (feed-chunked-body! [p : (Mut HttpReqParser)]
                               [data : (Ref (Slice u8 n))] [n : u64] [start : u64]) -> u64
  #:requires (<= start n)
  #:ensures (<= result n)
  (loop ([pos : u64 start]) #:invariant (<= pos n)
    (if (or (>= pos n) (!= (field p state) REQ_RECV_BODY))
        pos
        (let ([cs (field p chunk-state)])
          (cond
            [(= cs RCHUNK_SIZE_LINE)
             (let ([c (slice-ref data pos)])
               (if (= c 10)
                   (let* ([clen (bytes-len (field p chunk-line))]
                          [had-cr (and (> clen 0) (= (bytes-get (field p chunk-line) (- clen 1)) 13))])
                     (if (not had-cr)
                         (let ([_e (req-fail! p 400)]) (set-field! p chunk-state RCHUNK_ERROR))
                         (let ([trimmed (bytes-sub-copy (field p chunk-line) 0 (- clen 1))])
                           (let-view #:mut ([cl (field p chunk-line)]) (bytes-clear! cl))
                           (var [sz : u64 0])
                           (if (not (parse-chunk-size-line trimmed sz))
                               (let ([_e (req-fail! p 400)]) (set-field! p chunk-state RCHUNK_ERROR))
                               (if (= sz 0)
                                   (set-field! p chunk-state RCHUNK_TRAILERS)
                                   (if (or (> sz (field p max-body-bytes))
                                           (> (+ (field p body-received) sz) (field p max-body-bytes)))
                                       (let ([_e (req-fail! p 413)]) (set-field! p chunk-state RCHUNK_ERROR))
                                       (begin
                                         (set-field! p chunk-rem sz)
                                         (set-field! p chunk-state RCHUNK_DATA))))))))
                   (if (>= (bytes-len (field p chunk-line)) MAX_CHUNK_LINE)
                       (let ([_e (req-fail! p 400)]) (set-field! p chunk-state RCHUNK_ERROR))
                       (let-view #:mut ([cl (field p chunk-line)]) (bytes-push! cl c))))
               (recur (+ pos 1)))]
            [(= cs RCHUNK_DATA)
             (let* ([avail (- n pos)]
                    [rem (field p chunk-rem)]
                    [take (if (< avail rem) avail rem)])
               (when (> take 0)
                 (let-view #:mut ([bd (field p body)])
                   (loop ([i : u64 0]) #:invariant (<= i take)
                     (when (< i take)
                       (bytes-push! bd (slice-ref data (+ pos i)))
                       (recur (+ i 1)))))
                 (set-field! p body-received (+ (field p body-received) take))
                 (set-field! p chunk-rem (- rem take)))
               (when (= (field p chunk-rem) 0)
                 (set-field! p chunk-state RCHUNK_DATA_CR))
               (recur (+ pos take)))]
            [(= cs RCHUNK_DATA_CR)
             (let ([c (slice-ref data pos)])
               (if (= c 13)
                   (set-field! p chunk-state RCHUNK_DATA_LF)
                   (let ([_e (req-fail! p 400)]) (set-field! p chunk-state RCHUNK_ERROR)))
               (recur (+ pos 1)))]
            [(= cs RCHUNK_DATA_LF)
             (let ([c (slice-ref data pos)])
               (if (= c 10)
                   (set-field! p chunk-state RCHUNK_SIZE_LINE)
                   (let ([_e (req-fail! p 400)]) (set-field! p chunk-state RCHUNK_ERROR)))
               (recur (+ pos 1)))]
            [(= cs RCHUNK_TRAILERS)
             (let ([c (slice-ref data pos)])
               (if (= c 10)
                   (let* ([clen (bytes-len (field p chunk-line))]
                          [had-cr (and (> clen 0) (= (bytes-get (field p chunk-line) (- clen 1)) 13))])
                     (if (not had-cr)
                         (let ([_e (req-fail! p 400)]) (set-field! p chunk-state RCHUNK_ERROR))
                         (begin
                           (let-view #:mut ([cl (field p chunk-line)]) (bytes-clear! cl))
                           (when (= clen 1)
                             (set-field! p chunk-state RCHUNK_DONE)
                             (set-field! p state REQ_DONE)))))
                   (if (>= (bytes-len (field p chunk-line)) MAX_TRAILER_LINE)
                       (let ([_e (req-fail! p 431)]) (set-field! p chunk-state RCHUNK_ERROR))
                       (let-view #:mut ([cl (field p chunk-line)]) (bytes-push! cl c))))
               (recur (+ pos 1)))]
            [else
             (let ([_e (req-fail! p 400)]) pos)])))))

;; Feed `n` bytes into the request parser.
;; Returns: 0 = need more bytes, 1 = complete (check `p.last-consumed`), -1 = error (`p.err-status`).
(define-fn (http-req-feed! [p : (Mut HttpReqParser)]
                           [data : (Ref (Slice u8 n))] [n : u64]) -> i32
  (set-field! p last-consumed 0)
  (when (= (field p state) REQ_DONE) (return 1))
  (when (= (field p state) REQ_ERROR) (return -1))
  (let* ([pos1 : u64
           (if (= (field p state) REQ_RECV_HEADERS)
               (loop ([i : u64 0]) #:invariant (<= i n)
                 (if (or (>= i n) (!= (field p state) REQ_RECV_HEADERS))
                     i
                     (let ([c (slice-ref data i)])
                       (if (>= (bytes-len (field p hdr-buf)) (field p max-hdr-bytes))
                           (let ([_e (req-fail! p 431)]) (+ i 1))
                           (begin
                             (let-view #:mut ([hb (field p hdr-buf)]) (bytes-push! hb c))
                             (when (and (= c 10) (>= (bytes-len (field p hdr-buf)) 4))
                               (let ([hend (find-hdr-end-in (field p hdr-buf))])
                                 (when (> hend 0)
                                   (let ([_rc (parse-request-headers! p (zext u64 hend))])
                                     (void)))))
                             (recur (+ i 1)))))))
               0)]
         [pos2 : u64
           (if (and (= (field p state) REQ_RECV_BODY) (<= pos1 n))
               (if (!= (field p chunked) 0)
                   (feed-chunked-body! p data n pos1)
                   (let* ([need (- (field p content-length) (field p body-received))]
                          [avail (- n pos1)]
                          [take (if (< avail need) avail need)])
                     (when (> take 0)
                       (let-view #:mut ([bd (field p body)])
                         (loop ([i : u64 0]) #:invariant (<= i take)
                           (when (< i take)
                             (bytes-push! bd (slice-ref data (+ pos1 i)))
                             (recur (+ i 1)))))
                       (set-field! p body-received (+ (field p body-received) take)))
                     (when (= (field p body-received) (field p content-length))
                       (set-field! p state REQ_DONE))
                     (+ pos1 take)))
               pos1)])
    (set-field! p last-consumed pos2)
    (cond
      [(= (field p state) REQ_DONE)  1]
      [(= (field p state) REQ_ERROR) -1]
      [else 0])))

;; Extract `Bearer <token>` (case-insensitive scheme) from `Authorization` header.
;; Returns empty Bytes if missing or non-Bearer.
(define-fn (http-req-extract-bearer [auth : (Ref Bytes)]) -> Bytes
  (let ([n (bytes-len auth)])
    (if (< n 8)
        (bytes-empty)
        (if (sub-eq-ci auth 0 7 (bytes-lit #"bearer "))
            (let ([start (loop ([i : u64 7]) #:invariant (<= i n)
                           (if (and (< i n) (is-ows (bytes-get auth i)))
                               (recur (+ i 1))
                               i))])
              (if (< start n)
                  (bytes-sub-copy auth start (- n start))
                  (bytes-empty)))
            (bytes-empty)))))

;; ============================================================================
;; Strict DB Name Validator & URL Route Parser
;; ============================================================================

;; DB names: length 1..64, starts with [A-Za-z0-9], remaining [A-Za-z0-9._-],
;; never contains ".." (eliminating any path traversal by construction).
(define-fn (is-alnum [c : u8]) -> bool #:inline always
  (or (and (>= c 48) (<= c 57))
      (and (>= c 65) (<= c 90))
      (and (>= c 97) (<= c 122))))

(define-fn (is-db-char [c : u8]) -> bool #:inline always
  (or (is-alnum c) (= c 46) (= c 95) (= c 45)))

(define-fn (daemon-valid-db-name? [name : (Ref Bytes)]) -> bool
  (let ([n (bytes-len name)])
    (cond
      [(or (= n 0) (> n 64)) #f]
      [(not (is-alnum (bytes-get name 0))) #f]
      [else
       (loop ([i : u64 0]) #:invariant (<= i n)
         (cond
           [(= i n) #t]
           [(not (is-db-char (bytes-get name i))) #f]
           [(and (> i 0) (= (bytes-get name i) 46) (= (bytes-get name (- i 1)) 46)) #f]
           [else (recur (+ i 1))]))])))

(define-fn (valid-ref-name-bytes? [name : (Ref Bytes)]) -> bool
  (bytes-with-slice #:types (bool) name
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (s3-valid-ref-name-slice? s n))))

(define-fn (is-hex-lower [c : u8]) -> bool #:inline always
  (or (and (>= c 48) (<= c 57))
      (and (>= c 97) (<= c 102))))

(define-fn (is-sha256-hex-bytes? [b : (Ref Bytes)]) -> bool
  (let ([n (bytes-len b)])
    (if (!= n 64)
        #f
        (loop ([i : u64 0]) #:invariant (<= i 64)
          (cond
            [(= i 64) #t]
            [(not (is-hex-lower (bytes-get b i))) #f]
            [else (recur (+ i 1))])))))

(define-struct DaemonRoute #:layout c
  [route-id           : i32]
  [ref-kind           : i32]   ;; 0 = branch (default main), 1 = snapshot
  [from-kind          : i32]   ;; diff `from` ref kind (0=branch, 1=snapshot)
  [to-kind            : i32]   ;; diff `to` ref kind (0=branch, 1=snapshot)
  [include-add-drop   : i32]   ;; diff flag
  [has-grace-ms       : i32]
  [ready-leader       : i32]   ;; 1 when `/readyz?role=leader`
  [pad                : i32]
  [grace-ms           : i64]
  [member-id          : u64]   ;; positive node_id for DELETE /v1/cluster/members/{id}
  [ivm-after          : u64]   ;; GET /v1/ivm/events?after=<seq>
  [ivm-wait-ms        : u64]   ;; GET /v1/ivm/events?wait_ms=<ms>
  [db-name            : Bytes]
  [ref-name           : Bytes] ;; branch or snapshot from query or path
  [from-name          : Bytes]
  [to-name            : Bytes])

(define-fn (route-empty [rid : i32]) -> DaemonRoute
  (DaemonRoute rid 0 0 0 0 0 0 0 -1 0 0 0
               (bytes-empty) (bytes-empty) (bytes-empty) (bytes-empty)))

;; Split path segment starting at `pos` up to next `/` or `end`.
(define-fn (next-slash [b : (Ref Bytes)] [pos : u64] [end : u64]) -> u64
  (if (>= pos end)
      end
      (loop ([i : u64 pos]) #:invariant (<= i end)
        (cond
          [(>= i end) end]
          [(= (bytes-get b i) 47) i]
          [else (recur (+ i 1))]))))

(define-fn (url-decode-sub [b : (Ref Bytes)] [off : u64] [len : u64]) -> Bytes
  (let ([sub (bytes-sub-copy b off len)])
    (bytes-with-slice #:types (Bytes) sub
      (lambda ([s : (Ref (Slice u8 slen))] [slen : u64])
        (s3-url-decode-bytes s slen)))))

;; Parse query string on target[qstart..qend) into route fields.
;; Returns #f on invalid branch/snapshot/diff query parameters.
(define-fn (parse-route-query! [r : (Mut DaemonRoute)] [target : (Ref Bytes)]
                               [qstart : u64] [qend : u64]) -> bool
  (var [has-branch : i32 0])
  (var [has-snap   : i32 0])
  (var [pos : u64 qstart])
  (while (< pos qend)
    (let* ([p0 pos]
           [amp (if (>= p0 qend) qend
                    (loop ([i : u64 p0]) #:invariant (and (>= i p0) (<= i qend))
                      (cond [(= i qend) qend]
                            [(= (bytes-get target i) 38) i]
                            [else (recur (+ i 1))])))]
           [eq (if (>= p0 amp) amp
                   (loop ([i : u64 p0]) #:invariant (and (>= i p0) (<= i amp))
                     (cond [(= i amp) amp]
                           [(= (bytes-get target i) 61) i]
                           [else (recur (+ i 1))])))])
      (when (< eq amp)
        (let ([klen (- eq p0)]
              [voff (+ eq 1)]
              [vlen (- amp (+ eq 1))])
          (cond
            [(sub-eq-exact target p0 klen (bytes-lit #"branch"))
             (set! has-branch 1)
             (let ([dec (url-decode-sub target voff vlen)])
               (unless (valid-ref-name-bytes? dec) (return #f))
               (set-field! r ref-kind 0)
               (let-view #:mut ([rn (field r ref-name)])
                 (bytes-clear! rn)
                 (bytes-append! rn dec)))]
            [(sub-eq-exact target p0 klen (bytes-lit #"snapshot"))
             (set! has-snap 1)
             (let ([dec (url-decode-sub target voff vlen)])
               (unless (valid-ref-name-bytes? dec) (return #f))
               (set-field! r ref-kind 1)
               (let-view #:mut ([rn (field r ref-name)])
                 (bytes-clear! rn)
                 (bytes-append! rn dec)))]
            [(sub-eq-exact target p0 klen (bytes-lit #"from"))
             (let ([dec (url-decode-sub target voff vlen)])
               (unless (valid-ref-name-bytes? dec) (return #f))
               (let-view #:mut ([fn (field r from-name)])
                 (bytes-clear! fn)
                 (bytes-append! fn dec)))]
            [(sub-eq-exact target p0 klen (bytes-lit #"to"))
             (let ([dec (url-decode-sub target voff vlen)])
               (unless (valid-ref-name-bytes? dec) (return #f))
               (let-view #:mut ([tn (field r to-name)])
                 (bytes-clear! tn)
                 (bytes-append! tn dec)))]
            [(sub-eq-exact target p0 klen (bytes-lit #"from_kind"))
             (let ([dec (url-decode-sub target voff vlen)])
               (cond
                 [(bytes-eq dec (bytes-lit #"branch"))   (set-field! r from-kind 0)]
                 [(bytes-eq dec (bytes-lit #"snapshot")) (set-field! r from-kind 1)]
                 [else (return #f)]))]
            [(sub-eq-exact target p0 klen (bytes-lit #"to_kind"))
             (let ([dec (url-decode-sub target voff vlen)])
               (cond
                 [(bytes-eq dec (bytes-lit #"branch"))   (set-field! r to-kind 0)]
                 [(bytes-eq dec (bytes-lit #"snapshot")) (set-field! r to-kind 1)]
                 [else (return #f)]))]
            [(sub-eq-exact target p0 klen (bytes-lit #"include_add_drop_rows"))
             (let ([dec (url-decode-sub target voff vlen)])
               (when (or (bytes-eq dec (bytes-lit #"1"))
                         (bytes-eq dec (bytes-lit #"true")))
                 (set-field! r include-add-drop 1)))]
            [(sub-eq-exact target p0 klen (bytes-lit #"grace_ms"))
             (let ([dec (url-decode-sub target voff vlen)])
               (var [gv : i64 -1])
               (unless (parse-i64-bytes dec gv) (return #f))
               (set-field! r has-grace-ms 1)
               (set-field! r grace-ms gv))]
            [(sub-eq-exact target p0 klen (bytes-lit #"after"))
             (var [av : u64 0])
             (unless (parse-u64-sub target voff vlen av) (return #f))
             (set-field! r ivm-after av)]
            [(sub-eq-exact target p0 klen (bytes-lit #"wait_ms"))
             (var [wv : u64 0])
             (unless (parse-u64-sub target voff vlen wv) (return #f))
             (set-field! r ivm-wait-ms wv)]
            [(sub-eq-exact target p0 klen (bytes-lit #"role"))
             (let ([dec (url-decode-sub target voff vlen)])
               (cond
                 [(bytes-eq dec (bytes-lit #"leader")) (set-field! r ready-leader 1)]
                 [(or (bytes-eq dec (bytes-lit #"any")) (bytes-eq dec (bytes-lit #"follower")))
                  (set-field! r ready-leader 0)]
                 [else (return #f)]))]
            [else (void)])))
      (set! pos (if (< amp qend) (+ amp 1) qend))))
  (when (and (!= has-branch 0) (!= has-snap 0))
    (return #f))
  #t)

(define-fn (daemon-parse-route [method : i32] [target : (Ref Bytes)]) -> DaemonRoute
  (let ([tlen (bytes-len target)])
    (when (or (= tlen 0) (!= (bytes-get target 0) 47))
      (return (route-empty ROUTE_BAD_REQUEST)))
    (when (= method HTTP_METHOD_OPTIONS)
      (return (route-empty ROUTE_OPTIONS)))
    ;; Split path and query at '?'
    (let* ([qpos (loop ([i : u64 0]) #:invariant (<= i tlen)
                   (cond [(= i tlen) tlen]
                         [(= (bytes-get target i) 63) i]
                         [else (recur (+ i 1))]))]
           [plen qpos]
           [r (route-empty ROUTE_NOT_FOUND)])
      ;; Parse query first if present
      (when (< (+ qpos 1) tlen)
        (unless (parse-route-query! r target (+ qpos 1) tlen)
          (set-field! r route-id ROUTE_BAD_REQUEST)
          (return r)))
      ;; Strip single trailing '/' except root "/"
      (let ([pe (if (and (> plen 1) (= (bytes-get target (- plen 1)) 47)) (- plen 1) plen)])
        ;; Exact top-level operational routes
        (cond
          [(sub-eq-exact target 0 pe (bytes-lit #"/healthz"))
           (set-field! r route-id
             (if (or (= method HTTP_METHOD_GET) (= method HTTP_METHOD_HEAD))
                 ROUTE_HEALTHZ ROUTE_METHOD_NOT_ALLOWED))
           (return r)]
          [(sub-eq-exact target 0 pe (bytes-lit #"/readyz"))
           (set-field! r route-id
             (if (or (= method HTTP_METHOD_GET) (= method HTTP_METHOD_HEAD))
                 ROUTE_READYZ ROUTE_METHOD_NOT_ALLOWED))
           (return r)]
          [(sub-eq-exact target 0 pe (bytes-lit #"/metrics"))
           (set-field! r route-id
             (if (= method HTTP_METHOD_GET) ROUTE_METRICS ROUTE_METHOD_NOT_ALLOWED))
           (return r)]
          [(sub-eq-exact target 0 pe (bytes-lit #"/v1/dbs"))
           (set-field! r route-id
             (if (= method HTTP_METHOD_GET) ROUTE_DBS_LIST ROUTE_METHOD_NOT_ALLOWED))
           (return r)]
          [(sub-eq-exact target 0 pe (bytes-lit #"/v1/cluster"))
           (set-field! r route-id
             (if (= method HTTP_METHOD_GET) ROUTE_CLUSTER ROUTE_METHOD_NOT_ALLOWED))
           (return r)]
          [(sub-eq-exact target 0 pe (bytes-lit #"/v1/cluster/members"))
           (set-field! r route-id
             (if (= method HTTP_METHOD_POST) ROUTE_CLUSTER_MEMBERS ROUTE_METHOD_NOT_ALLOWED))
           (return r)]
          [(sub-eq-exact target 0 pe (bytes-lit #"/v1/ivm/events"))
           (set-field! r route-id
             (if (= method HTTP_METHOD_GET) ROUTE_IVM_EVENTS ROUTE_METHOD_NOT_ALLOWED))
           (return r)]
          [(and (> pe 13) (sub-eq-exact target 0 13 (bytes-lit #"/v1/ivm/subs/")))
           (let* ([id-end (next-slash target 13 pe)]
                  [id-dec (url-decode-sub target 13 (- id-end 13))])
             (if (not (valid-ref-name-bytes? id-dec))
                 (set-field! r route-id ROUTE_BAD_REQUEST)
                 (begin
                   (let-view #:mut ([rn (field r ref-name)])
                     (bytes-clear! rn)
                     (bytes-append! rn id-dec))
                   (if (= id-end pe)
                       (set-field! r route-id
                         (if (= method HTTP_METHOD_DELETE)
                             ROUTE_IVM_SUB_DELETE ROUTE_METHOD_NOT_ALLOWED))
                       (let* ([s2-start (+ id-end 1)]
                              [s2-end (next-slash target s2-start pe)]
                              [s2-len (- s2-end s2-start)])
                         (if (and (= s2-end pe) (sub-eq-exact target s2-start s2-len (bytes-lit #"poll")))
                             (set-field! r route-id
                               (if (= method HTTP_METHOD_GET)
                                   ROUTE_IVM_SUB_POLL ROUTE_METHOD_NOT_ALLOWED))
                             (set-field! r route-id ROUTE_NOT_FOUND)))))))
           (return r)]
          [(sub-eq-exact target 0 pe (bytes-lit #"/v1/manifests"))
           (set-field! r route-id
             (cond [(= method HTTP_METHOD_GET)  ROUTE_MANIFESTS_LIST]
                   [(= method HTTP_METHOD_POST) ROUTE_MANIFESTS_UPLOAD]
                   [else ROUTE_METHOD_NOT_ALLOWED]))
           (return r)]
          [(and (> pe 14) (sub-eq-exact target 0 14 (bytes-lit #"/v1/manifests/")))
           (let* ([sha-end (next-slash target 14 pe)]
                  [sha-dec (url-decode-sub target 14 (- sha-end 14))])
             (if (!= sha-end pe)
                 (set-field! r route-id ROUTE_NOT_FOUND)
                 (if (is-sha256-hex-bytes? sha-dec)
                     (begin
                       (let-view #:mut ([rn (field r ref-name)])
                         (bytes-clear! rn)
                         (bytes-append! rn sha-dec))
                       (set-field! r route-id
                         (if (= method HTTP_METHOD_DELETE)
                             ROUTE_MANIFEST_DELETE
                             ROUTE_METHOD_NOT_ALLOWED)))
                     (set-field! r route-id ROUTE_BAD_REQUEST))))
           (return r)]
          [(and (> pe 20) (sub-eq-exact target 0 20 (bytes-lit #"/v1/cluster/members/")))
           (let* ([id-end (next-slash target 20 pe)]
                  [id-len (- id-end 20)])
             (if (!= id-end pe)
                 (set-field! r route-id ROUTE_NOT_FOUND)
                 (begin
                   (var [mid : u64 0])
                   (if (and (parse-u64-sub target 20 id-len mid) (> mid 0))
                       (begin
                         (set-field! r member-id mid)
                         (set-field! r route-id
                           (if (= method HTTP_METHOD_DELETE)
                               ROUTE_CLUSTER_MEMBER_DELETE
                               ROUTE_METHOD_NOT_ALLOWED)))
                       (set-field! r route-id ROUTE_BAD_REQUEST)))))
           (return r)]
          [(and (> pe 8) (sub-eq-exact target 0 8 (bytes-lit #"/v1/dbs/")))
           ;; Parse `/v1/dbs/{db}/...`
           (let* ([s1-end (next-slash target 8 pe)]
                  [db-dec (url-decode-sub target 8 (- s1-end 8))])
             (unless (daemon-valid-db-name? db-dec)
               (set-field! r route-id ROUTE_BAD_REQUEST)
               (return r))
             (let-view #:mut ([dn (field r db-name)])
               (bytes-clear! dn)
               (bytes-append! dn db-dec))
             (when (>= s1-end pe)
               (set-field! r route-id ROUTE_NOT_FOUND)
               (return r))
             ;; Second segment after `/v1/dbs/{db}/`
             (let* ([s2-start (+ s1-end 1)]
                    [s2-end (next-slash target s2-start pe)]
                    [s2-len (- s2-end s2-start)])
               (if (= s2-end pe)
                   ;; 2-segment DB routes: /v1/dbs/{db}/{action}
                   (cond
                     [(sub-eq-exact target s2-start s2-len (bytes-lit #"pipeline"))
                      (set-field! r route-id
                        (if (= method HTTP_METHOD_POST) ROUTE_DB_PIPELINE ROUTE_METHOD_NOT_ALLOWED))]
                     [(sub-eq-exact target s2-start s2-len (bytes-lit #"execute"))
                      (set-field! r route-id
                        (if (= method HTTP_METHOD_POST) ROUTE_DB_EXECUTE ROUTE_METHOD_NOT_ALLOWED))]
                     [(sub-eq-exact target s2-start s2-len (bytes-lit #"exec"))
                      (set-field! r route-id
                        (if (= method HTTP_METHOD_POST) ROUTE_DB_EXEC ROUTE_METHOD_NOT_ALLOWED))]
                     [(sub-eq-exact target s2-start s2-len (bytes-lit #"stats"))
                      (set-field! r route-id
                        (if (= method HTTP_METHOD_GET) ROUTE_DB_STATS ROUTE_METHOD_NOT_ALLOWED))]
                     [(sub-eq-exact target s2-start s2-len (bytes-lit #"checkpoint"))
                      (set-field! r route-id
                        (if (= method HTTP_METHOD_POST) ROUTE_DB_CHECKPOINT ROUTE_METHOD_NOT_ALLOWED))]
                     [(sub-eq-exact target s2-start s2-len (bytes-lit #"sync"))
                      (set-field! r route-id
                        (if (= method HTTP_METHOD_POST) ROUTE_DB_SYNC ROUTE_METHOD_NOT_ALLOWED))]
                     [(sub-eq-exact target s2-start s2-len (bytes-lit #"sweep"))
                      (set-field! r route-id
                        (if (= method HTTP_METHOD_POST) ROUTE_DB_SWEEP ROUTE_METHOD_NOT_ALLOWED))]
                     [(sub-eq-exact target s2-start s2-len (bytes-lit #"branches"))
                      (set-field! r route-id
                        (cond [(= method HTTP_METHOD_GET)  ROUTE_BRANCH_LIST]
                              [(= method HTTP_METHOD_POST) ROUTE_BRANCH_CREATE]
                              [else ROUTE_METHOD_NOT_ALLOWED]))]
                     [(sub-eq-exact target s2-start s2-len (bytes-lit #"snapshots"))
                      (set-field! r route-id
                        (cond [(= method HTTP_METHOD_GET)  ROUTE_SNAP_LIST]
                              [(= method HTTP_METHOD_POST) ROUTE_SNAP_CREATE]
                              [else ROUTE_METHOD_NOT_ALLOWED]))]
                     [(sub-eq-exact target s2-start s2-len (bytes-lit #"diff"))
                      (set-field! r route-id
                        (if (= method HTTP_METHOD_GET) ROUTE_DB_DIFF ROUTE_METHOD_NOT_ALLOWED))]
                     [else (set-field! r route-id ROUTE_NOT_FOUND)])
                   ;; 3- or 4-segment routes: branches/{name}[/promote|/reset] or snapshots/{name}
                   (let* ([s3-start (+ s2-end 1)]
                          [s3-end (next-slash target s3-start pe)]
                          [name-dec (url-decode-sub target s3-start (- s3-end s3-start))])
                     (unless (valid-ref-name-bytes? name-dec)
                       (set-field! r route-id ROUTE_BAD_REQUEST)
                       (return r))
                     (cond
                       [(sub-eq-exact target s2-start s2-len (bytes-lit #"branches"))
                        (set-field! r ref-kind 0)
                        (let-view #:mut ([rn (field r ref-name)])
                          (bytes-clear! rn)
                          (bytes-append! rn name-dec))
                        (if (= s3-end pe)
                            (set-field! r route-id
                              (if (= method HTTP_METHOD_DELETE)
                                  ROUTE_BRANCH_DELETE ROUTE_METHOD_NOT_ALLOWED))
                            (let* ([s4-start (+ s3-end 1)]
                                   [s4-end (next-slash target s4-start pe)]
                                   [s4-len (- s4-end s4-start)])
                              (if (!= s4-end pe)
                                  (set-field! r route-id ROUTE_NOT_FOUND)
                                  (cond
                                    [(sub-eq-exact target s4-start s4-len (bytes-lit #"promote"))
                                     (set-field! r route-id
                                       (if (= method HTTP_METHOD_POST)
                                           ROUTE_BRANCH_PROMOTE ROUTE_METHOD_NOT_ALLOWED))]
                                    [(sub-eq-exact target s4-start s4-len (bytes-lit #"reset"))
                                     (set-field! r route-id
                                       (if (= method HTTP_METHOD_POST)
                                           ROUTE_BRANCH_RESET ROUTE_METHOD_NOT_ALLOWED))]
                                    [else (set-field! r route-id ROUTE_NOT_FOUND)]))))]
                       [(sub-eq-exact target s2-start s2-len (bytes-lit #"snapshots"))
                        (set-field! r ref-kind 1)
                        (let-view #:mut ([rn (field r ref-name)])
                          (bytes-clear! rn)
                          (bytes-append! rn name-dec))
                        (if (= s3-end pe)
                            (set-field! r route-id
                              (if (= method HTTP_METHOD_DELETE)
                                  ROUTE_SNAP_DELETE ROUTE_METHOD_NOT_ALLOWED))
                            (set-field! r route-id ROUTE_NOT_FOUND))]
                       [(sub-eq-exact target s2-start s2-len (bytes-lit #"ivm"))
                        (cond
                          [(and (= s3-end pe) (bytes-eq name-dec (bytes-lit #"step")))
                           (set-field! r route-id
                             (if (= method HTTP_METHOD_POST)
                                 ROUTE_DB_IVM_STEP ROUTE_METHOD_NOT_ALLOWED))]
                          [(and (= s3-end pe) (bytes-eq name-dec (bytes-lit #"subs")))
                           (set-field! r route-id
                             (if (= method HTTP_METHOD_POST)
                                 ROUTE_DB_IVM_SUBS ROUTE_METHOD_NOT_ALLOWED))]
                          [else (set-field! r route-id ROUTE_NOT_FOUND)])]
                       [else (set-field! r route-id ROUTE_NOT_FOUND)]))))
             (return r))]
          [else (return r)])))))
