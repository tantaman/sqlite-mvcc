#lang bedrock

;; 0-Unsafe, Z3-Verified HTTP/1.1 Dispatch, RBAC, Baton Routing, Raft Routing & Wire Framing
;; for `sqlite-mvccd` (`daemon/dispatch.rkt`).

(require bedrock/std/vec
         bedrock/std/bytes-sugar
         "../sqlite/common/bytes.rkt"
         "baton.rkt"
         "http.rkt"
         "json.rkt"
         "sqlite-client.rkt"
         "core.rkt")

(provide DISPATCH_SYNC_RESP
         DISPATCH_ASYNC_TASK
         DISPATCH_FORWARD
         DISPATCH_READY_LEADER
         DISPATCH_RYW_WAIT
         DISPATCH_STRONG_TASK
         DISPATCH_EXEC_LANE
         DISPATCH_IVM_EVENTS_WAIT
         DISPATCH_IVM_SUB_POLL_WAIT
         ROUTING_DEFAULT
         ROUTING_FORWARD
         ROUTING_REJECT
         OptTask
         TaskNone
         TaskSome
         DispatchResult
         http-reason-phrase
         format-http-wire-resp
         format-http-wire-resp-raft
         format-http-wire-error
         format-http-wire-error-raft
         daemon-dispatch-http!)

(define-const DISPATCH_SYNC_RESP    : i32 0)
(define-const DISPATCH_ASYNC_TASK   : i32 1)
(define-const DISPATCH_FORWARD      : i32 2)
(define-const DISPATCH_READY_LEADER : i32 3)
(define-const DISPATCH_RYW_WAIT     : i32 4)
(define-const DISPATCH_STRONG_TASK     : i32 5)
(define-const DISPATCH_EXEC_LANE         : i32 6)
(define-const DISPATCH_IVM_EVENTS_WAIT   : i32 7)
(define-const DISPATCH_IVM_SUB_POLL_WAIT : i32 8)

(define-const ROUTING_DEFAULT : i32 0)
(define-const ROUTING_FORWARD : i32 1)
(define-const ROUTING_REJECT  : i32 2)

(define-union OptTask
  (TaskNone)
  (TaskSome [val : DaemonTask]))

(define-struct DispatchResult #:layout c
  [kind              : i32]
  [keep-alive-out?   : bool]
  [close-after?      : bool]
  [is-head?          : bool]
  [allow-forward?    : bool]
  [has-fwd?          : bool]
  [target-worker-id  : u16]
  [min-raft-index    : u64]
  [peer-url          : Bytes]
  [fwd-method        : i32]
  [fwd-consistency   : i32]
  [fwd-routing       : i32]
  [fwd-hop           : u64]
  [fwd-min-raft      : u64]
  [fwd-target        : Bytes]
  [fwd-bearer        : Bytes]
  [fwd-body          : Bytes]
  [wire-resp         : Bytes]
  [task              : OptTask]
  [exec-ref-kind     : i32]
  [exec-consistency  : i32]
  [exec-readonly?    : bool]
  [exec-is-tx?       : bool]
  [exec-db-name      : Bytes]
  [exec-ref-name     : Bytes]
  [exec-body         : Bytes]
  [ivm-after         : u64]
  [ivm-wait-ms       : u64])

(define-fn (make-sync-result [keep-alive? : bool] [close-after? : bool] [wire : Bytes]) -> DispatchResult
  (DispatchResult DISPATCH_SYNC_RESP keep-alive? close-after? #f #f #f 0 0
                  (bytes-empty) 0 0 0 0 0
                  (bytes-empty) (bytes-empty) (bytes-empty)
                  wire (TaskNone)
                  0 0 #f #f (bytes-empty) (bytes-empty) (bytes-empty)
                  0 0))

(define-fn (make-forward-result [peer-url : Bytes]
                                [keep-alive? : bool]
                                [method : i32]
                                [consistency : i32]
                                [routing : i32]
                                [hop : u64]
                                [min-raft : u64]
                                [target : Bytes]
                                [bearer : Bytes]
                                [body : Bytes]) -> DispatchResult
  (DispatchResult DISPATCH_FORWARD keep-alive? #f (= method HTTP_METHOD_HEAD) #t #t 0 min-raft
                  peer-url method consistency routing hop min-raft
                  target bearer body
                  (bytes-empty) (TaskNone)
                  0 0 #f #f (bytes-empty) (bytes-empty) (bytes-empty)
                  0 0))

(define-fn (http-reason-phrase [status : i32]) -> Bytes
  (switch status
    [200 (bytes-lit "OK")]
    [201 (bytes-lit "Created")]
    [204 (bytes-lit "No Content")]
    [400 (bytes-lit "Bad Request")]
    [401 (bytes-lit "Unauthorized")]
    [403 (bytes-lit "Forbidden")]
    [404 (bytes-lit "Not Found")]
    [405 (bytes-lit "Method Not Allowed")]
    [409 (bytes-lit "Conflict")]
    [410 (bytes-lit "Gone")]
    [413 (bytes-lit "Payload Too Large")]
    [414 (bytes-lit "URI Too Long")]
    [422 (bytes-lit "Unprocessable Entity")]
    [431 (bytes-lit "Request Header Fields Too Large")]
    [500 (bytes-lit "Internal Server Error")]
    [501 (bytes-lit "Not Implemented")]
    [503 (bytes-lit "Service Unavailable")]
    [504 (bytes-lit "Gateway Timeout")]
    [505 (bytes-lit "HTTP Version Not Supported")]
    [else (bytes-lit "Error")]))

(define-fn (format-http-wire-resp-ex [status : i32]
                                     [content-type : (Ref Bytes)]
                                     [body : (Ref Bytes)]
                                     [keep-alive? : bool]
                                     [add-www-auth? : bool]
                                     [is-head? : bool]
                                     [extra-hdrs : (Ref Bytes)]) -> Bytes
  (let* ([blen (bytes-len body)]
         [send-body (if is-head? 0 blen)]
         [out (bytes-with-cap (+ (+ send-body (bytes-len extra-hdrs)) 256))]
         [reason (http-reason-phrase status)])
    (bytes-append-lit! out "HTTP/1.1 ")
    (bytes-append-i64-text! out (sext i64 status))
    (bytes-push! out 32)
    (bytes-append! out reason)
    (bytes-append-lit! out "\r\nContent-Type: ")
    (if (> (bytes-len content-type) 0)
        (bytes-append! out content-type)
        (bytes-append-lit! out "application/json"))
    (bytes-append-lit! out "\r\nContent-Length: ")
    (bytes-append-u64-text! out blen)
    (if keep-alive?
        (bytes-append-lit! out "\r\nConnection: keep-alive\r\nAccess-Control-Allow-Origin: *\r\n")
        (bytes-append-lit! out "\r\nConnection: close\r\nAccess-Control-Allow-Origin: *\r\n"))
    (when add-www-auth?
      (bytes-append-lit! out "WWW-Authenticate: Bearer\r\n"))
    (when (> (bytes-len extra-hdrs) 0)
      (bytes-append! out extra-hdrs))
    (bytes-append-lit! out "\r\n")
    (when (and (not is-head?) (> blen 0))
      (bytes-append! out body))
    out))

(define-fn (format-http-wire-resp [status : i32]
                                  [content-type : (Ref Bytes)]
                                  [body : (Ref Bytes)]
                                  [keep-alive? : bool]
                                  [add-www-auth? : bool]
                                  [is-head? : bool]) -> Bytes
  (format-http-wire-resp-ex status content-type body keep-alive? add-www-auth? is-head? (bytes-empty)))

(define-fn (build-raft-extra-hdrs [core : (Ref DaemonCoreState)]
                                  [retry-after? : bool]
                                  [retry-safe? : bool]
                                  [has-raft-idx? : bool]
                                  [raft-idx : u64]) -> Bytes
  (unless (daemon-core-raft-enabled? core)
    (return (bytes-empty)))
  (let* ([rptr (daemon-core-raft-ptr core)]
         [role (daemon-raft-role-str core)]
         [lurl (daemon-raft-leader-url core)]
         [idx  (if has-raft-idx? raft-idx (dsql-raft-last-applied rptr))]
         [out  (bytes-with-cap 288)])
    (bytes-append-lit! out "X-MVCC-Role: ")
    (bytes-append! out role)
    (bytes-append-lit! out "\r\nX-MVCC-Raft-Index: ")
    (bytes-append-u64-text! out idx)
    (bytes-append-lit! out "\r\n")
    (when (> (bytes-len lurl) 0)
      (bytes-append-lit! out "X-MVCC-Leader-URL: ")
      (bytes-append! out lurl)
      (bytes-append-lit! out "\r\n"))
    (when retry-after?
      (bytes-append-lit! out "Retry-After: 1\r\n"))
    (cond
      [retry-safe? (bytes-append-lit! out "X-MVCC-Retry-Safe: 1\r\n")]
      ;; As in http_server.c: the statements may have run, so a commit must not be sent again.
      [retry-after? (bytes-append-lit! out "X-MVCC-Retry-Safe: 0\r\n")]
      [else (void)])
    out))

(define-fn (format-http-wire-resp-raft [core : (Ref DaemonCoreState)]
                                       [status : i32]
                                       [content-type : (Ref Bytes)]
                                       [body : (Ref Bytes)]
                                       [keep-alive? : bool]
                                       [add-www-auth? : bool]
                                       [is-head? : bool]
                                       [retry-after? : bool]
                                       [retry-safe? : bool]
                                       [has-raft-idx? : bool]
                                       [raft-idx : u64]) -> Bytes
  (let ([eh (build-raft-extra-hdrs core retry-after? retry-safe? has-raft-idx? raft-idx)])
    (format-http-wire-resp-ex status content-type body keep-alive? add-www-auth? is-head? eh)))

(define-fn (format-http-wire-error [status : i32]
                                   [code : (Ref Bytes)]
                                   [msg : (Ref Bytes)]
                                   [keep-alive? : bool]) -> Bytes
  (var [eb : BoundedBuf (bbuf-new 256 0)])
  (daemon-format-error-json! eb code 0 msg)
  (let-view ([b (field eb buf)])
    (format-http-wire-resp status (bytes-lit "application/json") b keep-alive? (= status 401) #f)))

(define-fn (format-http-wire-error-raft [core : (Ref DaemonCoreState)]
                                        [status : i32]
                                        [code : (Ref Bytes)]
                                        [msg : (Ref Bytes)]
                                        [keep-alive? : bool]) -> Bytes
  (var [eb : BoundedBuf (bbuf-new 256 0)])
  (daemon-format-error-json! eb code 0 msg)
  (let-view ([b (field eb buf)])
    (format-http-wire-resp-raft core status (bytes-lit "application/json")
                                b keep-alive? (= status 401) #f #f #f #f 0)))

(define-fn (sync-error-result! [core : (Ref DaemonCoreState)]
                               [status : i32]
                               [code : (Ref Bytes)]
                               [msg : (Ref Bytes)]
                               [keep-alive? : bool]) -> DispatchResult
  (let-view ([et (field (field core metrics) errors-total)])
    (atomic-fetch-add! et 1 #:order relaxed))
  (let ([wire (format-http-wire-error-raft core status code msg keep-alive?)])
    (make-sync-result keep-alive? (not keep-alive?) wire)))

(define-fn (sync-not-leader-result! [core : (Ref DaemonCoreState)]
                                    [msg : (Ref Bytes)]
                                    [keep-alive? : bool]) -> DispatchResult
  (let-view ([nl (field (field core metrics) raft-not-leader-total)]
             [et (field (field core metrics) errors-total)])
    (atomic-fetch-add! nl 1 #:order relaxed)
    (atomic-fetch-add! et 1 #:order relaxed))
  (var [eb : BoundedBuf (bbuf-new 256 0)])
  (daemon-format-not-leader-json! core eb msg)
  ;; Pre-execution rejection: request never touched SQLite, so client may safely retry on leader.
  (let ([wire (let-view ([b (field eb buf)])
                (format-http-wire-resp-raft core 503 (bytes-lit "application/json")
                                            b keep-alive? #f #f #t #t #f 0))])
    (make-sync-result keep-alive? (not keep-alive?) wire)))

(define-fn (daemon-dispatch-http! [core : (Ref DaemonCoreState)]
                                  [parser : (Mut HttpReqParser)]
                                  [origin-worker-id : u16]
                                  [conn-id : u64]
                                  [req-id : u64]
                                  [keep-alive-in? : bool]) -> DispatchResult
  (let-view ([rt (field (field core metrics) requests-total)])
    (atomic-fetch-add! rt 1 #:order relaxed))

  ;; Extract request fields from parser before resetting it for the next keep-alive turn
  (let* ([method          (field parser method)]
         [req-consistency (field parser req-consistency)]
         [req-routing     (field parser req-routing)]
         [req-hop         (field parser req-hop)]
         [req-min-raft    (field parser req-min-raft)]
         [target          (let-view ([tg (field parser target)]) (bytes-clone tg))]
         [bearer          (let-view ([ah (field parser auth-header)]) (http-req-extract-bearer ah))]
         [body            (replace-field! parser body (bytes-empty))])
    (http-req-reset! parser)

    (let* ([route    (daemon-parse-route method target)]
           [rid      (field route route-id)]
           [is-head? (= method HTTP_METHOD_HEAD)]
           [raft-on  (daemon-core-raft-enabled? core)]
           [rptr     (daemon-core-raft-ptr core)]
           [self-id  (field (field core cfg) raft-id)])
      ;; 1. CORS Preflight & Unauthenticated Health Probes
      (when (= rid ROUTE_OPTIONS)
        (let ([wire (bytes-lit
                      "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Authorization, Content-Type, X-MVCC-Consistency, X-MVCC-Min-Raft-Index, X-MVCC-Bookmark, X-MVCC-Routing\r\nAccess-Control-Max-Age: 86400\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n")])
          (return (make-sync-result keep-alive-in? #f wire))))

      (when (= rid ROUTE_HEALTHZ)
        (let ([wire (format-http-wire-resp-raft core 200 (bytes-lit "application/json")
                                                (bytes-lit "{\"status\":\"ok\"}")
                                                keep-alive-in? #f is-head? #f #f #f 0)])
          (return (make-sync-result keep-alive-in? (not keep-alive-in?) wire))))

      (when (= rid ROUTE_READYZ)
        (let ([ready-leader (!= (field route ready-leader) 0)]
              [down         (daemon-core-shutting-down? core)])
          (when down
            (let ([wire (format-http-wire-resp-raft core 503 (bytes-lit "application/json")
                                                    (bytes-lit "{\"status\":\"shutting_down\"}")
                                                    #f #f is-head? #f #f #f 0)])
              (return (make-sync-result #f #t wire))))
          (when raft-on
            (unless (dsql-raft-is-healthy? rptr)
              (let ([wire (format-http-wire-resp-raft core 503 (bytes-lit "application/json")
                                                      (bytes-lit "{\"status\":\"unhealthy\"}")
                                                      keep-alive-in? #f is-head? #f #f #f 0)])
                (return (make-sync-result keep-alive-in? (not keep-alive-in?) wire))))
            (when ready-leader
              (unless (dsql-raft-is-leader? rptr)
                (let ([wire (format-http-wire-resp-raft core 503 (bytes-lit "application/json")
                                                        (bytes-lit "{\"status\":\"not_leader\"}")
                                                        keep-alive-in? #f is-head? #f #f #f 0)])
                  (return (make-sync-result keep-alive-in? (not keep-alive-in?) wire))))
              ;; Confirm live quorum leadership off the reactor thread via Raft §8 ReadIndex
              (return (DispatchResult DISPATCH_READY_LEADER keep-alive-in? #f is-head? #f #f 0 0
                                      (bytes-empty) 0 0 0 0 0
                                      (bytes-empty) (bytes-empty) (bytes-empty)
                                      (bytes-empty) (TaskNone)
                                      0 0 #f #f (bytes-empty) (bytes-empty) (bytes-empty)
                                      0 0)))
            (when (= (dsql-raft-leader-id rptr) 0)
              (let ([wire (format-http-wire-resp-raft core 503 (bytes-lit "application/json")
                                                      (bytes-lit "{\"status\":\"no_leader\"}")
                                                      keep-alive-in? #f is-head? #f #f #f 0)])
                (return (make-sync-result keep-alive-in? (not keep-alive-in?) wire)))))
          (let ([wire (format-http-wire-resp-raft core 200 (bytes-lit "application/json")
                                                  (bytes-lit "{\"status\":\"ready\"}")
                                                  keep-alive-in? #f is-head? #f #f #f 0)])
            (return (make-sync-result keep-alive-in? (not keep-alive-in?) wire)))))

      (when (= rid ROUTE_BAD_REQUEST)
        (return (sync-error-result! core 400 (bytes-lit "BAD_REQUEST")
                                    (bytes-lit "invalid route, db name, or ref parameter") keep-alive-in?)))
      (when (= rid ROUTE_NOT_FOUND)
        (return (sync-error-result! core 404 (bytes-lit "NOT_FOUND")
                                    (bytes-lit "route not found") keep-alive-in?)))
      (when (= rid ROUTE_METHOD_NOT_ALLOWED)
        (return (sync-error-result! core 405 (bytes-lit "METHOD_NOT_ALLOWED")
                                    (bytes-lit "HTTP method not allowed") keep-alive-in?)))

      ;; 2. Constant-Time Bearer Auth & RBAC Check
      (let ([role (daemon-authenticate core bearer)])
        (when (= role ROLE_NONE)
          (return (sync-error-result! core 401 (bytes-lit "UNAUTHORIZED")
                                      (bytes-lit "missing or invalid bearer token") keep-alive-in?)))
        (let ([need-rw    (or (= rid ROUTE_BRANCH_CREATE)
                              (= rid ROUTE_SNAP_CREATE)
                              (= rid ROUTE_DB_SYNC)
                              (= rid ROUTE_DB_IVM_STEP)
                              (= rid ROUTE_IVM_EVENTS)
                              (= rid ROUTE_DB_IVM_SUBS)
                              (= rid ROUTE_IVM_SUB_POLL)
                              (= rid ROUTE_IVM_SUB_DELETE))]
              [need-admin (or (= rid ROUTE_BRANCH_DELETE)
                              (= rid ROUTE_BRANCH_PROMOTE)
                              (= rid ROUTE_BRANCH_RESET)
                              (= rid ROUTE_SNAP_DELETE)
                              (= rid ROUTE_DB_CHECKPOINT)
                              (= rid ROUTE_DB_SWEEP)
                              (= rid ROUTE_CLUSTER_MEMBERS)
                              (= rid ROUTE_CLUSTER_MEMBER_DELETE)
                              (= rid ROUTE_MANIFESTS_LIST)
                              (= rid ROUTE_MANIFESTS_UPLOAD)
                              (= rid ROUTE_MANIFEST_DELETE))])
          (when (or (and need-admin (< role ROLE_ADMIN))
                    (and need-rw    (< role ROLE_READWRITE)))
            (return (sync-error-result! core 403 (bytes-lit "FORBIDDEN")
                                        (bytes-lit "insufficient token permissions") keep-alive-in?))))

        (let ([is-leader     (or (not raft-on) (dsql-raft-is-leader? rptr))]
              [allow-forward (cond
                               [(= req-routing ROUTING_REJECT) #f]
                               [(= req-routing ROUTING_FORWARD) #t]
                               [else (not (field (field core cfg) raft-no-forward?))])])

          ;; 3. SQL Data Plane (Async Pipeline / Execute with Piggybacked Batons)
          (when (or (= rid ROUTE_DB_PIPELINE) (= rid ROUTE_DB_EXECUTE))
            (let* ([is-exec (= rid ROUTE_DB_EXECUTE)]
                   [pp (if is-exec
                           (daemon-parse-execute-json body)
                           (daemon-parse-pipeline-json body))])
              (when (= (field pp ok) 0)
                (let ([emsg (let-view ([em (field pp err-msg)])
                              (if (> (bytes-len em) 0) (bytes-clone em) (bytes-lit "invalid JSON request")))])
                  (return (sync-error-result! core 400 (bytes-lit "BAD_REQUEST") emsg keep-alive-in?))))

              ;; Merge query ref and body ref (reject mismatch)
              (var [ref-kind : i32 (field route ref-kind)])
              (var [ref-name : Bytes (let-view ([rn (field route ref-name)]) (bytes-clone rn))])
              (when (!= (field pp has-ref) 0)
                (let ([brk (field pp ref-kind)])
                  (let-view ([bref (field pp ref-name)])
                    (when (and (> (bytes-len ref-name) 0)
                               (or (!= brk ref-kind) (not (bytes-eq ref-name bref))))
                      (return (sync-error-result! core 400 (bytes-lit "BAD_REQUEST")
                                                  (bytes-lit "conflicting branch/snapshot between URL query and JSON body")
                                                  keep-alive-in?)))
                    (set! ref-kind brk)
                    (set! ref-name (bytes-clone bref)))))

              ;; Effective consistency & RYW bookmark (JSON body overrides HTTP headers)
              (let* ([eff-c0       (let ([pc (field pp consistency)])
                                     (if (= pc CONSISTENCY_DEFAULT) req-consistency pc))]
                     [eff-min-raft (let ([pm (field pp min-raft-index)])
                                     (if (> pm 0) pm req-min-raft))]
                     [eff-cons     (if (and (> eff-min-raft 0) (= eff-c0 CONSISTENCY_DEFAULT))
                                       CONSISTENCY_SESSION
                                       eff-c0)])
                (var [has-baton : bool #f])
                (var [binfo : BatonInfo (BatonInfo 0 0 0 0 0 0 0 0)])
                (var [target-wid : u16 origin-worker-id])
                (when (!= (field pp has-baton) 0)
                  (var [bad-baton : bool #f])
                  (let ([bi (handle
                              (let-view ([sec (field (field core cfg) baton-secret)]
                                         [bt  (field pp baton)])
                                (daemon-baton-verify sec bt))
                              [(BadBaton)
                               (set! bad-baton #t)
                               (BatonInfo 0 0 0 0 0 0 0 0)])])
                    (when (and (not bad-baton) raft-on
                               (!= (field bi node-id) 0)
                               (!= (zext u64 (field bi node-id)) self-id))
                      ;; Verified baton belongs to a different Raft peer
                      (let ([purl (daemon-raft-peer-url core (zext u64 (field bi node-id)))])
                        (if (and allow-forward (= req-hop 0) (> (bytes-len purl) 0))
                            (return (make-forward-result purl keep-alive-in? method eff-cons
                                                         req-routing req-hop eff-min-raft
                                                         target bearer body))
                            (return (sync-not-leader-result! core
                                      (bytes-lit "session baton belongs to another cluster node")
                                      keep-alive-in?)))))
                    (when bad-baton
                      ;; If per-node baton secrets differ, peek unverified v2 node_id on hop 0
                      ;; and let the owning peer run full constant-time HMAC verification (max 1 hop).
                      (when (and raft-on allow-forward (= req-hop 0))
                        (let ([peek-nid (let-view ([bt (field pp baton)])
                                          (daemon-baton-peek-v2-node-id bt))])
                          (when (and (!= peek-nid 0) (!= (zext u64 peek-nid) self-id))
                            (let ([purl (daemon-raft-peer-url core (zext u64 peek-nid))])
                              (when (> (bytes-len purl) 0)
                                (return (make-forward-result purl keep-alive-in? method eff-cons
                                                             req-routing req-hop eff-min-raft
                                                             target bearer body)))))))
                      (return (sync-error-result! core 400 (bytes-lit "INVALID_BATON")
                                                  (bytes-lit "invalid or tampered session baton")
                                                  keep-alive-in?)))
                    (let ([nw (field (field core cfg) num-workers)])
                      (when (>= (zext u32 (field bi worker-id)) nw)
                        (return (sync-error-result! core 410 (bytes-lit "SESSION_EXPIRED")
                                                    (bytes-lit "session baton worker no longer exists")
                                                    keep-alive-in?))))
                    (set! has-baton #t)
                    (set! binfo bi)
                    (set! target-wid (field bi worker-id))))

                ;; Inspect explicit BEGIN ops in pipeline for up-front Raft routing
                (var [has-rw-begin : bool #f])
                (var [has-ro-begin : bool #f])
                (let ([op-cnt (let-view ([ops (field pp ops)]) (vec-len ops))])
                  (for-index ([i op-cnt])
                    (let-view ([ops (field pp ops)])
                      (vec-with-ref #:types (DaemonOp Unit) ops i
                        (lambda ([op : (Ref DaemonOp)])
                          (when (= (field op op-kind) OP_BEGIN)
                            (if (!= (field op tx-mode) DSQL_READ_ONLY)
                                (set! has-rw-begin #t)
                                (set! has-ro-begin #t))))
                        (void)))))

                ;; Follower up-front routing for STRONG reads or explicit read_write BEGIN
                (when (and raft-on (not is-leader) (not has-baton)
                           (or (= eff-cons CONSISTENCY_STRONG)
                               (and has-rw-begin (>= role ROLE_READWRITE))))
                  (let ([lurl (daemon-raft-leader-url core)])
                    (when (and allow-forward (= req-hop 0)
                               (> (bytes-len lurl) 0)
                               (!= (dsql-raft-leader-id rptr) self-id))
                      (return (make-forward-result lurl keep-alive-in? method eff-cons
                                                   req-routing req-hop eff-min-raft
                                                   target bearer body))))
                  (return (sync-not-leader-result! core
                            (if (= eff-cons CONSISTENCY_STRONG)
                                (bytes-lit "strong consistency reads require the Raft leader")
                                (bytes-lit "read_write transactions require the Raft leader"))
                            keep-alive-in?)))

                (let* ([follower-local      (and raft-on (not is-leader))]
                       [spec-ro             (and follower-local (not has-baton)
                                                 (>= role ROLE_READWRITE)
                                                 (!= ref-kind DSQL_REF_SNAPSHOT))]
                       [need-ryw-wait       (and raft-on (> eff-min-raft 0)
                                                 (< (dsql-raft-last-applied rptr) eff-min-raft))]
                       [need-strong-barrier (and raft-on is-leader
                                                 (= eff-cons CONSISTENCY_STRONG))]
                       [need-fwd-copy       (or spec-ro need-ryw-wait need-strong-barrier)]
                       [dbn                 (let-view ([dn (field route db-name)]) (bytes-clone dn))]
                       [rk                  ref-kind]
                       [tw                  target-wid]
                       [hb                  has-baton]
                       [bi                  binfo]
                       [dkind               (cond
                                              [need-strong-barrier DISPATCH_STRONG_TASK]
                                              [need-ryw-wait       DISPATCH_RYW_WAIT]
                                              [else                DISPATCH_ASYNC_TASK])])
                  (var [task : DaemonTask
                             (daemon-task-create core origin-worker-id tw conn-id req-id
                                                 pp dbn rk ref-name
                                                 ;; A session that began read-only says so itself. One that began on
                                                 ;; the leader goes on after a change of leader: its commit fails then,
                                                 ;; unless this node leads again.
                                                 is-exec (or (= role ROLE_READONLY)
                                                             (and follower-local (not has-baton)))
                                                 (= role ROLE_ADMIN) hb bi)])
                  (set-field! task consistency eff-cons)
                  (set-field! task min-raft-index eff-min-raft)
                  (set-field! task follower-speculative-ro? spec-ro)
                  (set-field! task explicit-ro-begin? has-ro-begin)
                  (return (DispatchResult
                            dkind keep-alive-in? #f is-head? allow-forward need-fwd-copy tw eff-min-raft
                            (bytes-empty)
                            (if need-fwd-copy method 0)
                            (if need-fwd-copy eff-cons 0)
                            (if need-fwd-copy req-routing 0)
                            (if need-fwd-copy req-hop 0)
                            (if need-fwd-copy eff-min-raft 0)
                            (if need-fwd-copy target (bytes-empty))
                            (if need-fwd-copy bearer (bytes-empty))
                            (if need-fwd-copy body (bytes-empty))
                            (bytes-empty)
                            (TaskSome task)
                            0 0 #f #f (bytes-empty) (bytes-empty) (bytes-empty)
                            0 0))))))

          ;; 4. Control Plane / Admin / Branching / Cluster / Snapshot / Diff / Metrics / Exec Routes
          (when (and (or (= rid ROUTE_DB_EXEC) (= rid ROUTE_DB_IVM_STEP) (= rid ROUTE_IVM_EVENTS)
                         (= rid ROUTE_DB_IVM_SUBS) (= rid ROUTE_IVM_SUB_POLL) (= rid ROUTE_IVM_SUB_DELETE))
                     (not (dsql-exec-lane-enabled?)))
            (return (sync-error-result! core 501 (bytes-lit "NOT_IMPLEMENTED")
                                        (bytes-lit "colocated exec lane is not linked in this build")
                                        keep-alive-in?)))

          (when (= rid ROUTE_IVM_SUB_POLL)
            (let* ([raw-wait (field route ivm-wait-ms)]
                   [wait-ms  (if (> raw-wait 30000) 30000 raw-wait)]
                   [ready    (let-view ([sid (field route ref-name)]) (dsql-exec-lane-ivm-sub-ready sid))])
              (if (or (= wait-ms 0) (!= ready 0))
                  (begin
                    (var [out : BoundedBuf (bbuf-new 256 (field (field core cfg) max-response-bytes))])
                    (let ([st (let-view ([sid (field route ref-name)]) (daemon-handle-ivm-sub-poll sid out))])
                      (let ([wire (let-view ([b (field out buf)])
                                    (format-http-wire-resp-raft core st (bytes-lit "application/json")
                                                                b keep-alive-in? #f is-head? #f #f #f 0))])
                        (return (make-sync-result keep-alive-in? (not keep-alive-in?) wire)))))
                  (let ([sid-copy (let-view ([sid (field route ref-name)]) (bytes-clone sid))])
                    (return (DispatchResult DISPATCH_IVM_SUB_POLL_WAIT keep-alive-in? #f is-head? #f #f 0 0
                                            (bytes-empty) 0 0 0 0 0
                                            (bytes-empty) (bytes-empty) (bytes-empty)
                                            (bytes-empty) (TaskNone)
                                            0 0 #f #f (bytes-empty) sid-copy (bytes-empty)
                                            0 wait-ms))))))

          (when (= rid ROUTE_IVM_EVENTS)
            (let* ([after-seq (field route ivm-after)]
                   [raw-wait  (field route ivm-wait-ms)]
                   [wait-ms   (if (> raw-wait 30000) 30000 raw-wait)]
                   [cur-seq   (dsql-exec-lane-ivm-events-seq)])
              (if (or (= wait-ms 0) (> cur-seq after-seq))
                  (let* ([json-b (dsql-exec-lane-ivm-events-json after-seq)]
                         [wire   (format-http-wire-resp-raft core 200 (bytes-lit "application/json")
                                                             json-b keep-alive-in? #f is-head? #f #f #f 0)])
                    (return (make-sync-result keep-alive-in? (not keep-alive-in?) wire)))
                  (return (DispatchResult DISPATCH_IVM_EVENTS_WAIT keep-alive-in? #f is-head? #f #f 0 0
                                          (bytes-empty) 0 0 0 0 0
                                          (bytes-empty) (bytes-empty) (bytes-empty)
                                          (bytes-empty) (TaskNone)
                                          0 0 #f #f (bytes-empty) (bytes-empty) (bytes-empty)
                                          after-seq wait-ms)))))

          (let ([exec-is-tx (or (= rid ROUTE_DB_IVM_STEP)
                                (and (= rid ROUTE_DB_EXEC) (= (dsql-exec-lane-req-is-tx body) 1)))])
            (cond
              [(and raft-on (not is-leader))
               (let ([is-mut-admin (or (= rid ROUTE_BRANCH_CREATE)
                                       (= rid ROUTE_BRANCH_DELETE)
                                       (= rid ROUTE_BRANCH_PROMOTE)
                                       (= rid ROUTE_BRANCH_RESET)
                                       (= rid ROUTE_SNAP_CREATE)
                                       (= rid ROUTE_SNAP_DELETE)
                                       (= rid ROUTE_DB_CHECKPOINT)
                                       (= rid ROUTE_DB_SYNC)
                                       (= rid ROUTE_DB_SWEEP)
                                       (= rid ROUTE_CLUSTER_MEMBERS)
                                       (= rid ROUTE_CLUSTER_MEMBER_DELETE)
                                       (and exec-is-tx (>= role ROLE_READWRITE)))]
                     [is-strong-ro (and (= req-consistency CONSISTENCY_STRONG)
                                        (or (= rid ROUTE_DB_STATS)
                                            (= rid ROUTE_BRANCH_LIST)
                                            (= rid ROUTE_SNAP_LIST)
                                            (= rid ROUTE_DB_DIFF)
                                            (= rid ROUTE_DB_EXEC)))])
                 (when (or is-mut-admin is-strong-ro)
                   (let ([lurl (daemon-raft-leader-url core)])
                     (when (and allow-forward (= req-hop 0)
                                (> (bytes-len lurl) 0)
                                (!= (dsql-raft-leader-id rptr) self-id))
                       (return (make-forward-result lurl keep-alive-in? method req-consistency
                                                    req-routing req-hop req-min-raft
                                                    target bearer body))))
                   (return (sync-not-leader-result! core
                             (cond
                               [exec-is-tx
                                (bytes-lit "colocated write transactions require the Raft leader")]
                               [(not is-mut-admin)
                                (bytes-lit "strong consistency reads require the Raft leader")]
                               [else
                                (bytes-lit "administrative mutation requires the Raft leader")])
                             keep-alive-in?))))]
              [(and raft-on is-leader (= req-consistency CONSISTENCY_STRONG)
                    (or (= rid ROUTE_DB_STATS) (= rid ROUTE_BRANCH_LIST)
                        (= rid ROUTE_SNAP_LIST) (= rid ROUTE_DB_DIFF)))
               (when (!= (dsql-raft-read-barrier! rptr 1500) 0)
                 (return (sync-not-leader-result! core
                           (bytes-lit "quorum leadership check (ReadIndex) failed")
                           keep-alive-in?)))]
              [else (void)])

            ;; Offload `POST /v1/dbs/{db}/exec` onto the background pool (`BGJOB_EXEC_LANE`)
            ;; so colocated VM/SQLite execution NEVER blocks `http_worker_main` or shares
            ;; a thread with `hw->dw` (`TL_WORKER`).
            (when (= rid ROUTE_DB_EXEC)
              (var [eff-rk : i32 (field route ref-kind)])
              (var [eff-rn : Bytes (let-view ([rn (field route ref-name)]) (bytes-clone rn))])
              (let ([br (dsql-exec-lane-req-branch body)])
                (when (= (field br status) -2)
                  (return (sync-error-result! core 400 (bytes-lit "BAD_REQUEST")
                                              (bytes-lit "invalid JSON or 'branch' field in exec request")
                                              keep-alive-in?)))
                (when (= (field br status) 0)
                  (let-view ([bref (field br name)])
                    (unless (valid-ref-name-bytes? bref)
                      (return (sync-error-result! core 400 (bytes-lit "BAD_REQUEST")
                                                  (bytes-lit "invalid 'branch' name in exec request")
                                                  keep-alive-in?)))
                    (when (and (> (bytes-len eff-rn) 0)
                               (or (!= eff-rk DSQL_REF_BRANCH) (not (bytes-eq eff-rn bref))))
                      (return (sync-error-result! core 400 (bytes-lit "BAD_REQUEST")
                                                  (bytes-lit "conflicting branch/snapshot between URL query and JSON body")
                                                  keep-alive-in?)))
                    (set! eff-rk DSQL_REF_BRANCH)
                    (set! eff-rn (bytes-clone bref)))))
              (let* ([need-fwd-copy (and raft-on (or (> req-min-raft 0)
                                                     (= req-consistency CONSISTENCY_STRONG)))]
                     [dbn (let-view ([dn (field route db-name)]) (bytes-clone dn))]
                     [exec-ro (or (= role ROLE_READONLY) (and raft-on (not is-leader)))])
                (return (DispatchResult
                          DISPATCH_EXEC_LANE keep-alive-in? #f is-head? allow-forward need-fwd-copy
                          0 req-min-raft
                          (bytes-empty)
                          (if need-fwd-copy method 0)
                          (if need-fwd-copy req-consistency 0)
                          (if need-fwd-copy req-routing 0)
                          (if need-fwd-copy req-hop 0)
                          (if need-fwd-copy req-min-raft 0)
                          (if need-fwd-copy target (bytes-empty))
                          (if need-fwd-copy bearer (bytes-empty))
                          (if need-fwd-copy (bytes-clone body) (bytes-empty))
                          (bytes-empty)
                          (TaskNone)
                          eff-rk req-consistency exec-ro exec-is-tx dbn eff-rn body
                          0 0)))))

          (var [out : BoundedBuf (bbuf-new 512 (field (field core cfg) max-response-bytes))])
          (var [st : i32 200])
          (var [ctype : Bytes (bytes-lit "application/json")])
          (let-view ([dbn   (field route db-name)]
                     [refn  (field route ref-name)]
                     [fromn (field route from-name)]
                     [ton   (field route to-name)])
            (cond
              [(= rid ROUTE_METRICS)
               (set! st (daemon-handle-metrics-prometheus core out))
               (set! ctype (bytes-lit "text/plain; version=0.0.4; charset=utf-8"))]
              [(= rid ROUTE_CLUSTER)
               (set! st (daemon-handle-cluster-info core out))]
              [(= rid ROUTE_CLUSTER_MEMBERS)
               (let ([mr (daemon-parse-member-json body)])
                 (if (= (field mr ok) 0)
                     (begin
                       (let-view ([em (field mr err-msg)])
                         (if (> (bytes-len em) 0)
                             (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0 em)
                             (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0
                                                        (bytes-lit "invalid cluster member JSON body"))))
                       (set! st 400))
                     (set! st (daemon-handle-cluster-member-upsert core mr out))))]
              [(= rid ROUTE_CLUSTER_MEMBER_DELETE)
               (set! st (daemon-handle-cluster-member-delete core (field route member-id) out))]
              [(= rid ROUTE_DBS_LIST)
               (set! st (daemon-handle-list-dbs core out))]
              [(= rid ROUTE_DB_STATS)
               (set! st (daemon-handle-db-stats core dbn (field route ref-kind) refn out))]
              [(= rid ROUTE_DB_CHECKPOINT)
               (set! st (daemon-handle-checkpoint core dbn (field route ref-kind) refn out))]
              [(= rid ROUTE_DB_SYNC)
               (set! st (daemon-handle-sync core dbn (field route ref-kind) refn out))]
              [(= rid ROUTE_BRANCH_LIST)
               (set! st (daemon-handle-branch-list core dbn out))]
              [(= rid ROUTE_BRANCH_DELETE)
               (set! st (daemon-handle-branch-delete core dbn refn out))]
              [(= rid ROUTE_SNAP_LIST)
               (set! st (daemon-handle-snapshot-list core dbn out))]
              [(= rid ROUTE_SNAP_DELETE)
               (set! st (daemon-handle-snapshot-delete core dbn refn out))]
              [(= rid ROUTE_DB_DIFF)
               (set! st (daemon-handle-diff core dbn (field route from-kind) fromn
                                            (field route to-kind) ton
                                            (!= (field route include-add-drop) 0) out))]
              [(= rid ROUTE_MANIFESTS_LIST)
               (set! st (daemon-handle-manifests-list out))]
              [(= rid ROUTE_MANIFESTS_UPLOAD)
               (set! st (daemon-handle-manifests-upload body out))]
              [(= rid ROUTE_MANIFEST_DELETE)
               (set! st (daemon-handle-manifest-delete refn out))]
              [(= rid ROUTE_DB_IVM_STEP)
               (set! st (daemon-handle-db-ivm-step core dbn (field route ref-kind) refn body
                                                   (or (= role ROLE_READONLY)
                                                       (and raft-on (not is-leader)))
                                                   out))]
              [(= rid ROUTE_DB_IVM_SUBS)
               (set! st (daemon-handle-db-ivm-sub-register core dbn (field route ref-kind) refn body
                                                           (or (= role ROLE_READONLY)
                                                               (and raft-on (not is-leader)))
                                                           out))]
              [(= rid ROUTE_IVM_SUB_DELETE)
               (set! st (daemon-handle-ivm-sub-remove refn out))]
              [else
               ;; Admin POST routes accepting optional/required JSON body
               (let ([ar (daemon-parse-admin-json body)])
                 (if (= (field ar ok) 0)
                     (begin
                       (let-view ([em (field ar err-msg)])
                         (if (> (bytes-len em) 0)
                             (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0 em)
                             (daemon-format-error-json! out (bytes-lit "BAD_REQUEST") 0
                                                        (bytes-lit "invalid admin JSON body"))))
                       (set! st 400))
                     (cond
                       [(= rid ROUTE_DB_SWEEP)
                        (let ([hg (or (!= (field ar has-grace-ms) 0) (!= (field route has-grace-ms) 0))]
                              [gm (if (!= (field ar has-grace-ms) 0) (field ar grace-ms) (field route grace-ms))])
                          (set! st (daemon-handle-sweep core dbn hg gm out)))]
                       [(= rid ROUTE_BRANCH_CREATE)
                        (set! st (daemon-handle-branch-create core dbn ar out))]
                       [(= rid ROUTE_BRANCH_PROMOTE)
                        (set! st (daemon-handle-branch-promote core dbn refn ar out))]
                       [(= rid ROUTE_BRANCH_RESET)
                        (set! st (daemon-handle-branch-reset core dbn refn ar out))]
                       [(= rid ROUTE_SNAP_CREATE)
                        (set! st (daemon-handle-snapshot-create core dbn ar out))]
                       [else
                        (daemon-format-error-json! out (bytes-lit "NOT_FOUND") 0 (bytes-lit "route not found"))
                        (set! st 404)])))]))

          (when (field out overflow?)
            (bbuf-reset! out 0)
            (daemon-format-error-json! out (bytes-lit "LIMIT_EXCEEDED") 0 (bytes-lit "response exceeded limit"))
            (set! st 422))
          (when (>= st 400)
            (let-view ([et (field (field core metrics) errors-total)])
              (atomic-fetch-add! et 1 #:order relaxed)))
          (let ([wire (let-view ([b (field out buf)])
                        (format-http-wire-resp-raft core st ctype b keep-alive-in? #f is-head?
                                                    (and raft-on (= st 503)) #f #f 0))])
            (make-sync-result keep-alive-in? (not keep-alive-in?) wire)))))))
