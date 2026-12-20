#lang bedrock/package

(package daemon
  (description "HTTP/1.1 remote MVCC SQLite daemon server, protocol, JSON codec, and session baton")
  (kind root)
  (deps bedrock/std sqlite/common sqlite/s3 sqlite/json)
  (cone-excludes sqlite/format sqlite/grammar sqlite/storage sqlite/search sqlite/ext sqlite/runtime sqlite/sql-core sqlite/sql-rows sqlite/sql-search sqlite/sql-plan sqlite/sql-exec sqlite/sql-write sqlite/sql-branch sqlite/sql-repl sqlite/rt sqlite/ext-abi sqlite)
  (unsafe (allow "sqlite-client.rkt"))
  (root "bridge.rkt")
  (root "server_bridge.rkt")
  (exports
    (from "baton.rkt"
      BATON_STR_LEN BATON_FLAG_READONLY BadBase64 BadBaton BatonInfo daemon-ct-eq-bytes
      daemon-target-hash daemon-b64-encode daemon-b64-decode daemon-baton-sign
      daemon-baton-verify)
    (from "http.rkt"
      HTTP_METHOD_GET HTTP_METHOD_POST HTTP_METHOD_PUT HTTP_METHOD_DELETE ROUTE_BAD_REQUEST
      ROUTE_DB_PIPELINE ROUTE_BRANCH_PROMOTE ROUTE_DB_DIFF HttpReqParser http-req-new
      http-req-new-with-extra-header http-req-reset! http-req-feed! http-req-extract-bearer
      DaemonRoute daemon-valid-db-name? daemon-parse-route)
    (from "json.rkt"
      VAL_INTEGER VAL_TEXT VAL_BLOB VAL_BOOL VAL_UUID VAL_JSON VAL_ARRAY DaemonArg DaemonOp
      ParsedPipeline daemon-parse-pipeline-json daemon-parse-execute-json
      daemon-json-format-tagged-val))
  (entry "baton.rkt"
    BATON_STR_LEN BATON_FLAG_READONLY BadBase64 BadBaton BatonInfo daemon-ct-eq-bytes
    daemon-target-hash daemon-b64-encode daemon-b64-decode daemon-baton-sign
    daemon-baton-verify)
  (entry "http.rkt"
    HTTP_METHOD_GET HTTP_METHOD_POST HTTP_METHOD_PUT HTTP_METHOD_DELETE ROUTE_BAD_REQUEST
    ROUTE_DB_PIPELINE ROUTE_BRANCH_PROMOTE ROUTE_DB_DIFF HttpReqParser http-req-new
    http-req-new-with-extra-header http-req-reset! http-req-feed! http-req-extract-bearer
    DaemonRoute daemon-valid-db-name? daemon-parse-route)
  (entry "json.rkt"
    VAL_INTEGER VAL_TEXT VAL_BLOB VAL_BOOL VAL_UUID VAL_JSON VAL_ARRAY DaemonArg DaemonOp
    ParsedPipeline daemon-parse-pipeline-json daemon-parse-execute-json
    daemon-json-format-tagged-val))
