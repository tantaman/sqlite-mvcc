#lang bedrock

;; Unified C-ABI Entrypoint for Lang-maker MVCC SQLite (`sqlite/core_bridge.rkt`).
;;
;; Exports the complete SQLite 3 C API (`sqlite3_*`), concurrency-first MVCC API
;; (`db_engine_*`, `db_conn_*`, `db_worker_*`, `db_prepare`/`db_bind_*`/`db_step*`/
;; `db_column_*`, `db_repl_*`), variadic adapters (`mvcc_v_sqlite3_*`), SQL/decimal
;; extensions (via `decimal-api.rkt` & `ext-exports.rkt`), and internal test/fuzz
;; helpers.
;;
;; Zero `import-c` callbacks back into C or `#lang bedrock/abi`: the entire SQL
;; engine runtime lives in 0-`unsafe` `#lang bedrock` (`sqlite/rt-*.rkt`) behind
;; the single audited FFI module `sqlite/rt-ffi.rkt`.

(require bedrock/unsafe
         bedrock/std/vec
         bedrock/std/bytes-sugar
         "common/bytes.rkt"
         "common/crc32.rkt"
         "format/format.rkt"
         "format/cow-format.rkt"
         "format/branch-format.rkt"
         "format/repl-format.rkt"
         "format/value.rkt"
         "storage/storage-io.rkt"
         "storage/mvcc.rkt"
         "common/sql-text.rkt"
         "rt/sql-library.rkt"
         "sql-repl/sql-repl-codec.rkt"
         "sql-repl/sql-repl-decode.rkt"
         "sql-repl/sql-repl-engine.rkt"
         "sql-branch/sql-branch-api.rkt"
         "runtime/rewrite.rkt"
         "grammar/grammar.rkt"
         "runtime/vm.rkt"
         "runtime/os-runtime.rkt"
         "common/decimal.rkt"
         "ext-abi/decimal-api.rkt"
         "common/sql-cell.rkt"
         "common/aggregate.rkt"
         "ext-abi/ext-abi.rkt"
         "ext/ext-api.rkt"
         "ext-abi/ext-exports.rkt"
         "rt/rt-ffi.rkt"
         "rt/rt-types.rkt"
         "rt/rt-conn.rkt"
         "rt/rt-udf.rkt"
         (except-in "rt/rt-admin.rkt" rt-sqlite-rc-to-db-rc)
         "rt/rt-stmt.rkt"
         "rt/sql-worker.rkt")

;; ============================================================================
;; 1. SQLite 3 Library Metadata, Config, Strings & Initialization
;; ============================================================================

(export-c (sqlite3_initialize) -> i32
  RT_SQLITE_OK)

(export-c (sqlite3_shutdown) -> i32
  (sql-runtime-shutdown!)
  RT_SQLITE_OK)

(export-c (mvcc_v_sqlite3_config [op : i32] [ap : (Ptr u8)]) -> i32
  (sql-lib-config op ap))

(export-c (sqlite3_libversion) -> (Ptr u8)
  (sql-lib-version))

(export-c (sqlite3_libversion_number) -> i32
  (sql-lib-version-number))

(export-c (sqlite3_sourceid) -> (Ptr u8)
  (sql-lib-sourceid))

(export-c (sqlite3_threadsafe) -> i32
  (sql-lib-threadsafe))

(export-c (sqlite3_compileoption_get [n : i32]) -> (Ptr u8)
  (sql-lib-compileoption-get n))

(export-c (sqlite3_compileoption_used [zOptName : (Ptr u8)]) -> i32
  (sql-lib-compileoption-used zOptName))

(export-c (sqlite3_sleep [ms : i32]) -> i32
  (sql-lib-sleep ms))

(export-c (sqlite3_enable_shared_cache [enable : i32]) -> i32
  (sql-lib-enable-shared-cache enable))

(export-c (sqlite3_stricmp [a : (Ptr u8)] [b : (Ptr u8)]) -> i32
  (sql-lib-stricmp a b))

(export-c (sqlite3_strnicmp [a : (Ptr u8)] [b : (Ptr u8)] [n : i32]) -> i32
  (sql-lib-strnicmp a b n))

(export-c (sqlite3_complete [sql : (Ptr u8)]) -> i32
  (sql-lib-complete sql))

(export-c (sqlite3_errstr [rc : i32]) -> (Ptr u8)
  (sql-lib-errstr rc))

(export-c (mvcc_v_sqlite3_vmprintf [zFmt : (Ptr u8)] [ap : (Ptr u8)]) -> (Ptr u8)
  (sql-lib-vmprintf zFmt ap))

(export-c (mvcc_v_sqlite3_vsnprintf [n : i32] [zBuf : (Ptr u8)] [zFmt : (Ptr u8)]
                                    [ap : (Ptr u8)] [backup : (Ptr u8)]) -> (Ptr u8)
  (sql-lib-vsnprintf n zBuf zFmt ap backup))

;; ============================================================================
;; 2. SQLite 3 Database Connections, Hooks, Config & MVCC Extensions
;; ============================================================================

(export-c (sqlite3_open [filename : (Ptr u8)] [ppDb : (Ptr u8)]) -> i32
  (rt-sqlite3-open-v2! filename ppDb
                       (bitor RT_SQLITE_OPEN_READWRITE RT_SQLITE_OPEN_CREATE)
                       (rt-null-ptr)))

(export-c (sqlite3_open_v2 [filename : (Ptr u8)] [ppDb : (Ptr u8)]
                           [flags : i32] [zVfs : (Ptr u8)]) -> i32
  (rt-sqlite3-open-v2! filename ppDb flags zVfs))

(export-c (sqlite3_close [db : (Ptr u8)]) -> i32
  (rt-sqlite3-close! (rt-handle-from-ptr db)))

(export-c (sqlite3_close_v2 [db : (Ptr u8)]) -> i32
  (rt-sqlite3-close-v2! (rt-handle-from-ptr db)))

(export-c (sqlite3_exec [db : (Ptr u8)] [sql : (Ptr u8)]
                        [cb : (CFn ((Ptr u8) i32 (Ptr (Ptr u8)) (Ptr (Ptr u8))) -> i32)]
                        [arg : (Ptr u8)] [errmsg : (Ptr u8)]) -> i32
  (rt-sqlite3-exec! (rt-handle-from-ptr db) sql cb arg errmsg))

(export-c (sqlite3_errcode [db : (Ptr u8)]) -> i32
  (rt-db-errcode (rt-handle-from-ptr db)))

(export-c (sqlite3_extended_errcode [db : (Ptr u8)]) -> i32
  (rt-db-extended-errcode (rt-handle-from-ptr db)))

(export-c (sqlite3_extended_result_codes [db : (Ptr u8)] [onoff : i32]) -> i32
  (rt-db-extended-result-codes! (rt-handle-from-ptr db) onoff))

(export-c (sqlite3_errmsg [db : (Ptr u8)]) -> (Ptr u8)
  (rt-db-errmsg-ptr (rt-handle-from-ptr db)))

(export-c (sqlite3_error_offset [db : (Ptr u8)]) -> i32
  (rt-db-error-offset (rt-handle-from-ptr db)))

(export-c (sqlite3_changes [db : (Ptr u8)]) -> i32
  (rt-db-changes (rt-handle-from-ptr db)))

(export-c (sqlite3_changes64 [db : (Ptr u8)]) -> i64
  (rt-db-changes64 (rt-handle-from-ptr db)))

(export-c (sqlite3_total_changes [db : (Ptr u8)]) -> i32
  (rt-db-total-changes (rt-handle-from-ptr db)))

(export-c (sqlite3_total_changes64 [db : (Ptr u8)]) -> i64
  (rt-db-total-changes64 (rt-handle-from-ptr db)))

(export-c (sqlite3_last_insert_rowid [db : (Ptr u8)]) -> i64
  (rt-db-last-insert-rowid (rt-handle-from-ptr db)))

(export-c (sqlite3_set_last_insert_rowid [db : (Ptr u8)] [id : i64]) -> Unit
  (rt-db-set-last-insert-rowid! (rt-handle-from-ptr db) id))

(export-c (sqlite3_get_autocommit [db : (Ptr u8)]) -> i32
  (rt-sqlite3-get-autocommit (rt-handle-from-ptr db)))

(export-c (sqlite3_txn_state [db : (Ptr u8)] [zSchema : (Ptr u8)]) -> i32
  (rt-sqlite3-txn-state (rt-handle-from-ptr db) zSchema))

(export-c (sqlite3_db_readonly [db : (Ptr u8)] [zDbName : (Ptr u8)]) -> i32
  (rt-sqlite3-db-readonly (rt-handle-from-ptr db) zDbName))

(export-c (sqlite3_db_filename [db : (Ptr u8)] [zDbName : (Ptr u8)]) -> (Ptr u8)
  (rt-sqlite3-db-filename (rt-handle-from-ptr db) zDbName))

(export-c (sqlite3_db_release_memory [db : (Ptr u8)]) -> i32
  (rt-sqlite3-db-release-memory (rt-handle-from-ptr db)))

(export-c (sqlite3_db_cacheflush [_db : (Ptr u8)]) -> i32
  RT_SQLITE_OK)

(export-c (sqlite3_file_control [db : (Ptr u8)] [zDbName : (Ptr u8)]
                                [op : i32] [pArg : (Ptr u8)]) -> i32
  (rt-sqlite3-file-control! (rt-handle-from-ptr db) zDbName op pArg))

(export-c (sqlite3_enable_load_extension [db : (Ptr u8)] [onoff : i32]) -> i32
  (rt-sqlite3-enable-load-extension! (rt-handle-from-ptr db) onoff))

(export-c (sqlite3_load_extension [db : (Ptr u8)] [_zFile : (Ptr u8)]
                                  [_zProc : (Ptr u8)] [pzErrMsg : (Ptr u8)]) -> i32
  (rt-sqlite3-load-extension! (rt-handle-from-ptr db) pzErrMsg))

(export-c (sqlite3_db_mutex [db : (Ptr u8)]) -> (Ptr u8)
  (rt-sqlite3-db-mutex (rt-handle-from-ptr db)))

(export-c (sqlite3_mutex_enter [m : (Ptr u8)]) -> Unit
  (rt-rmutex-enter-raw! m))

(export-c (sqlite3_mutex_leave [m : (Ptr u8)]) -> Unit
  (rt-rmutex-leave-raw! m))

(export-c (sqlite3_limit [db : (Ptr u8)] [id : i32] [newVal : i32]) -> i32
  (rt-sqlite3-limit! (rt-handle-from-ptr db) id newVal))

(export-c (mvcc_v_sqlite3_db_config [db : (Ptr u8)] [op : i32] [ap : (Ptr u8)]) -> i32
  (rt-sqlite3-db-config-va! (rt-handle-from-ptr db) op ap))

(export-c (sqlite3_interrupt [db : (Ptr u8)]) -> Unit
  (rt-sqlite3-interrupt! (rt-handle-from-ptr db)))

(export-c (sqlite3_is_interrupted [db : (Ptr u8)]) -> i32
  (rt-sqlite3-is-interrupted (rt-handle-from-ptr db)))

(export-c (sqlite3_busy_handler [db : (Ptr u8)]
                                [cb : (CFn ((Ptr u8) i32) -> i32)]
                                [arg : (Ptr u8)]) -> i32
  (rt-sqlite3-busy-handler! (rt-handle-from-ptr db) cb arg))

(export-c (sqlite3_busy_timeout [db : (Ptr u8)] [ms : i32]) -> i32
  (rt-sqlite3-busy-timeout! (rt-handle-from-ptr db) ms))

(export-c (sqlite3_wal_hook [db : (Ptr u8)]
                            [xHook : (CFn ((Ptr u8) (Ptr u8) (Ptr u8) i32) -> i32)]
                            [pArg : (Ptr u8)]) -> (Ptr u8)
  (rt-sqlite3-wal-hook! (rt-handle-from-ptr db) xHook pArg))

(export-c (sqlite3_wal_autocheckpoint [db : (Ptr u8)] [N : i32]) -> i32
  (rt-sqlite3-wal-autocheckpoint! (rt-handle-from-ptr db) N))

(export-c (sqlite3_wal_checkpoint [db : (Ptr u8)] [zDb : (Ptr u8)]) -> i32
  (rt-sqlite3-wal-checkpoint-v2! (rt-handle-from-ptr db) zDb 0 (rt-null-ptr) (rt-null-ptr)))

(export-c (sqlite3_wal_checkpoint_v2 [db : (Ptr u8)] [zDb : (Ptr u8)] [eMode : i32]
                                     [pnLog : (Ptr u8)] [pnCkpt : (Ptr u8)]) -> i32
  (rt-sqlite3-wal-checkpoint-v2! (rt-handle-from-ptr db) zDb eMode pnLog pnCkpt))

(export-c (sqlite3_create_collation
            [db : (Ptr u8)] [zName : (Ptr u8)] [eTextRep : i32] [pArg : (Ptr u8)]
            [xCompare : (CFn ((Ptr u8) i32 (Ptr u8) i32 (Ptr u8)) -> i32)]) -> i32
  (rt-sqlite3-create-collation-v2! (rt-handle-from-ptr db) zName eTextRep pArg xCompare
                                   (cfn-null (CFn ((Ptr u8)) -> Unit))))

(export-c (sqlite3_create_collation_v2
            [db : (Ptr u8)] [zName : (Ptr u8)] [eTextRep : i32] [pArg : (Ptr u8)]
            [xCompare : (CFn ((Ptr u8) i32 (Ptr u8) i32 (Ptr u8)) -> i32)]
            [xDestroy : (CFn ((Ptr u8)) -> Unit)]) -> i32
  (rt-sqlite3-create-collation-v2! (rt-handle-from-ptr db) zName eTextRep pArg xCompare xDestroy))

(export-c (sqlite3_trace [db : (Ptr u8)]
                         [xTrace : (CFn ((Ptr u8) (Ptr u8)) -> Unit)]
                         [pArg : (Ptr u8)]) -> (Ptr u8)
  (rt-sqlite3-trace! (rt-handle-from-ptr db) xTrace pArg))

(export-c (sqlite3_trace_v2 [db : (Ptr u8)] [uMask : u32]
                            [xCallback : (CFn (u32 (Ptr u8) (Ptr u8) (Ptr u8)) -> i32)]
                            [pCtx : (Ptr u8)]) -> i32
  (rt-sqlite3-trace-v2! (rt-handle-from-ptr db) uMask xCallback pCtx))

(export-c (sqlite3_progress_handler [db : (Ptr u8)] [nOps : i32]
                                    [xProgress : (CFn ((Ptr u8)) -> i32)]
                                    [pArg : (Ptr u8)]) -> Unit
  (rt-sqlite3-progress-handler! (rt-handle-from-ptr db) nOps xProgress pArg))

(export-c (sqlite3_set_authorizer
            [db : (Ptr u8)]
            [xAuth : (CFn ((Ptr u8) i32 (Ptr u8) (Ptr u8) (Ptr u8) (Ptr u8)) -> i32)]
            [pUserData : (Ptr u8)]) -> i32
  (rt-sqlite3-set-authorizer! (rt-handle-from-ptr db) xAuth pUserData))

(export-c (sqlite3_update_hook
            [db : (Ptr u8)]
            [xHook : (CFn ((Ptr u8) i32 (Ptr u8) (Ptr u8) i64) -> Unit)]
            [pArg : (Ptr u8)]) -> (Ptr u8)
  (rt-sqlite3-update-hook! (rt-handle-from-ptr db) xHook pArg))

(export-c (sqlite3_commit_hook [db : (Ptr u8)]
                               [xHook : (CFn ((Ptr u8)) -> i32)]
                               [pArg : (Ptr u8)]) -> (Ptr u8)
  (rt-sqlite3-commit-hook! (rt-handle-from-ptr db) xHook pArg))

(export-c (sqlite3_rollback_hook [db : (Ptr u8)]
                                 [xHook : (CFn ((Ptr u8)) -> Unit)]
                                 [pArg : (Ptr u8)]) -> (Ptr u8)
  (rt-sqlite3-rollback-hook! (rt-handle-from-ptr db) xHook pArg))

(export-c (sqlite3_table_column_metadata
            [db : (Ptr u8)] [zDbName : (Ptr u8)] [zTableName : (Ptr u8)] [zColumnName : (Ptr u8)]
            [pzDataType : (Ptr u8)] [pzCollSeq : (Ptr u8)]
            [pNotNull : (Ptr u8)] [pPrimaryKey : (Ptr u8)] [pAutoinc : (Ptr u8)]) -> i32
  (rt-sqlite3-table-column-metadata! (rt-handle-from-ptr db) zDbName zTableName zColumnName
                                     pzDataType pzCollSeq pNotNull pPrimaryKey pAutoinc))

(export-c (sqlite3_mvcc_stats [db : (Ptr u8)] [commits : (Ptr u8)]
                              [conflicts : (Ptr u8)] [commit_seq : (Ptr u8)]) -> i32
  (rt-sqlite3-mvcc-stats! (rt-handle-from-ptr db) commits conflicts commit_seq))

(export-c (sqlite3_mvcc_sync_remote [db : (Ptr u8)] [zSchema : (Ptr u8)]
                                    [out_updated : (Ptr u8)]) -> i32
  (rt-sqlite3-mvcc-sync-remote! (rt-handle-from-ptr db) zSchema out_updated))

(export-c (sqlite3_mvcc_head_etag [db : (Ptr u8)] [zSchema : (Ptr u8)]
                                  [out_etag : (Ptr u8)] [ecap : i32]
                                  [out_len : (Ptr u8)]) -> i32
  (rt-sqlite3-mvcc-head-etag! (rt-handle-from-ptr db) zSchema out_etag ecap out_len))

(export-c (sqlite3_mvcc_set_head_etag [db : (Ptr u8)] [zSchema : (Ptr u8)]
                                      [etag : (Ptr u8)] [etag_len : i32]) -> i32
  (rt-sqlite3-mvcc-set-head-etag! (rt-handle-from-ptr db) zSchema etag etag_len))

(export-c (sqlite3_mvcc_head_snapshot
            [db : (Ptr u8)] [zSchema : (Ptr u8)] [out_txid : (Ptr u8)]
            [out_head : (Ptr u8)] [hcap : i32] [out_hlen : (Ptr u8)]
            [out_etag : (Ptr u8)] [ecap : i32] [out_elen : (Ptr u8)]) -> i32
  (rt-sqlite3-mvcc-head-snapshot! (rt-handle-from-ptr db) zSchema out_txid
                                  out_head hcap out_hlen out_etag ecap out_elen))

(export-c (sqlite3_mvcc_apply_remote_head
            [db : (Ptr u8)] [zSchema : (Ptr u8)]
            [head_bytes : (Ptr u8)] [head_len : i32]
            [etag : (Ptr u8)] [etag_len : i32]
            [out_updated : (Ptr u8)]) -> i32
  (rt-sqlite3-mvcc-apply-remote-head! (rt-handle-from-ptr db) zSchema
                                      head_bytes head_len etag etag_len out_updated))

(export-c (sqlite3_mvcc_notify_etag [db : (Ptr u8)] [zSchema : (Ptr u8)]
                                    [etag : (Ptr u8)] [etag_len : i32]
                                    [out_updated : (Ptr u8)]) -> i32
  (rt-sqlite3-mvcc-notify-etag! (rt-handle-from-ptr db) zSchema etag etag_len out_updated))

(export-c (sqlite3_mvcc_gc_objects [db : (Ptr u8)] [zSchema : (Ptr u8)]
                                   [compact : i32] [min_keep_txid : u64]) -> i64
  (rt-sqlite3-mvcc-gc-objects! (rt-handle-from-ptr db) zSchema compact min_keep_txid))

(export-c (sqlite3_mvcc_sweep_objects [db : (Ptr u8)] [zSchema : (Ptr u8)]
                                      [grace_ttl_ms : i64] [out_deleted : (Ptr u8)]) -> i32
  (rt-sqlite3-mvcc-sweep-objects! (rt-handle-from-ptr db) zSchema grace_ttl_ms out_deleted))

;; ============================================================================
;; 3. SQLite 3 Prepared Statements, Bindings & Column Accessors
;; ============================================================================

(export-c (sqlite3_prepare [db : (Ptr u8)] [zSql : (Ptr u8)] [nByte : i32]
                           [ppStmt : (Ptr u8)] [pzTail : (Ptr u8)]) -> i32
  (rt-sqlite3-prepare! (rt-handle-from-ptr db) zSql nByte ppStmt pzTail))

(export-c (sqlite3_prepare_v2 [db : (Ptr u8)] [zSql : (Ptr u8)] [nByte : i32]
                              [ppStmt : (Ptr u8)] [pzTail : (Ptr u8)]) -> i32
  (rt-sqlite3-prepare-v2! (rt-handle-from-ptr db) zSql nByte ppStmt pzTail))

(export-c (sqlite3_prepare_v3 [db : (Ptr u8)] [zSql : (Ptr u8)] [nByte : i32]
                              [prepFlags : u32] [ppStmt : (Ptr u8)] [pzTail : (Ptr u8)]) -> i32
  (rt-sqlite3-prepare-v3! (rt-handle-from-ptr db) zSql nByte prepFlags ppStmt pzTail))

(export-c (sqlite3_step [pStmt : (Ptr u8)]) -> i32 #:inline always
  (rt-sqlite3-step! (rt-handle-from-ptr pStmt)))

(export-c (sqlite3_reset [pStmt : (Ptr u8)]) -> i32 #:inline always
  (rt-sqlite3-reset! (rt-handle-from-ptr pStmt)))

(export-c (sqlite3_finalize [pStmt : (Ptr u8)]) -> i32
  (rt-sqlite3-finalize! (rt-handle-from-ptr pStmt)))

(export-c (sqlite3_sql [pStmt : (Ptr u8)]) -> (Ptr u8)
  (rt-sqlite3-sql (rt-handle-from-ptr pStmt)))

(export-c (sqlite3_expanded_sql [pStmt : (Ptr u8)]) -> (Ptr u8)
  (rt-sqlite3-expanded-sql (rt-handle-from-ptr pStmt)))

(export-c (sqlite3_stmt_readonly [pStmt : (Ptr u8)]) -> i32
  (rt-sqlite3-stmt-readonly (rt-handle-from-ptr pStmt)))

(export-c (sqlite3_stmt_isexplain [pStmt : (Ptr u8)]) -> i32
  (rt-sqlite3-stmt-isexplain (rt-handle-from-ptr pStmt)))

(export-c (sqlite3_stmt_busy [pStmt : (Ptr u8)]) -> i32
  (rt-sqlite3-stmt-busy (rt-handle-from-ptr pStmt)))

(export-c (sqlite3_stmt_status [pStmt : (Ptr u8)] [op : i32] [resetFlg : i32]) -> i32
  (rt-sqlite3-stmt-status! (rt-handle-from-ptr pStmt) op resetFlg))

(export-c (sqlite3_db_handle [pStmt : (Ptr u8)]) -> (Ptr u8)
  (rt-sqlite3-db-handle (rt-handle-from-ptr pStmt)))

(export-c (sqlite3_next_stmt [pDb : (Ptr u8)] [pStmt : (Ptr u8)]) -> (Ptr u8)
  (rt-sqlite3-next-stmt (rt-handle-from-ptr pDb) (rt-handle-from-ptr pStmt)))

(export-c (sqlite3_bind_parameter_count [pStmt : (Ptr u8)]) -> i32
  (rt-sqlite3-bind-parameter-count (rt-handle-from-ptr pStmt)))

(export-c (sqlite3_bind_parameter_index [pStmt : (Ptr u8)] [zName : (Ptr u8)]) -> i32
  (rt-sqlite3-bind-parameter-index (rt-handle-from-ptr pStmt) zName))

(export-c (sqlite3_bind_parameter_name [pStmt : (Ptr u8)] [idx : i32]) -> (Ptr u8)
  (rt-sqlite3-bind-parameter-name (rt-handle-from-ptr pStmt) idx))

(export-c (sqlite3_clear_bindings [pStmt : (Ptr u8)]) -> i32
  (rt-sqlite3-clear-bindings! (rt-handle-from-ptr pStmt)))

(export-c (sqlite3_bind_null [pStmt : (Ptr u8)] [idx : i32]) -> i32 #:inline always
  (rt-sqlite3-bind-null! (rt-handle-from-ptr pStmt) idx))

(export-c (sqlite3_bind_int [pStmt : (Ptr u8)] [idx : i32] [val : i32]) -> i32 #:inline always
  (rt-sqlite3-bind-int! (rt-handle-from-ptr pStmt) idx val))

(export-c (sqlite3_bind_int64 [pStmt : (Ptr u8)] [idx : i32] [val : i64]) -> i32 #:inline always
  (rt-sqlite3-bind-int64! (rt-handle-from-ptr pStmt) idx val))

(export-c (sqlite3_bind_double [pStmt : (Ptr u8)] [idx : i32] [val : f64]) -> i32 #:inline always
  (rt-sqlite3-bind-double! (rt-handle-from-ptr pStmt) idx val))

(export-c (sqlite3_bind_text [pStmt : (Ptr u8)] [idx : i32] [val : (Ptr u8)] [nBytes : i32]
                             [destructor : (CFn ((Ptr u8)) -> Unit)]) -> i32
  (rt-sqlite3-bind-text! (rt-handle-from-ptr pStmt) idx val nBytes destructor))

(export-c (sqlite3_bind_text64 [pStmt : (Ptr u8)] [idx : i32] [val : (Ptr u8)] [nBytes : u64]
                               [destructor : (CFn ((Ptr u8)) -> Unit)] [encoding : u8]) -> i32
  (rt-sqlite3-bind-text64! (rt-handle-from-ptr pStmt) idx val nBytes destructor encoding))

(export-c (sqlite3_bind_blob [pStmt : (Ptr u8)] [idx : i32] [val : (Ptr u8)] [nBytes : i32]
                             [destructor : (CFn ((Ptr u8)) -> Unit)]) -> i32
  (rt-sqlite3-bind-blob! (rt-handle-from-ptr pStmt) idx val nBytes destructor))

(export-c (sqlite3_bind_blob64 [pStmt : (Ptr u8)] [idx : i32] [val : (Ptr u8)] [nBytes : u64]
                               [destructor : (CFn ((Ptr u8)) -> Unit)]) -> i32
  (rt-sqlite3-bind-blob64! (rt-handle-from-ptr pStmt) idx val nBytes destructor))

(export-c (sqlite3_bind_bool [pStmt : (Ptr u8)] [idx : i32] [val : i32]) -> i32
  (rt-sqlite3-bind-bool! (rt-handle-from-ptr pStmt) idx val))

(export-c (sqlite3_bind_uuid [pStmt : (Ptr u8)] [idx : i32] [uuid16 : (Ptr u8)]) -> i32
  (rt-sqlite3-bind-uuid! (rt-handle-from-ptr pStmt) idx uuid16))

(export-c (sqlite3_bind_json [pStmt : (Ptr u8)] [idx : i32]
                             [json : (Ptr u8)] [nBytes : i32]) -> i32
  (rt-sqlite3-bind-json! (rt-handle-from-ptr pStmt) idx json nBytes))

(export-c (sqlite3_bind_array_json [pStmt : (Ptr u8)] [idx : i32]
                                   [json : (Ptr u8)] [nBytes : i32]) -> i32
  (rt-sqlite3-bind-array-json! (rt-handle-from-ptr pStmt) idx json nBytes))

(export-c (sqlite3_bind_zeroblob [pStmt : (Ptr u8)] [idx : i32] [n : i32]) -> i32
  (rt-sqlite3-bind-zeroblob! (rt-handle-from-ptr pStmt) idx n))

(export-c (sqlite3_bind_zeroblob64 [pStmt : (Ptr u8)] [idx : i32] [n : u64]) -> i32
  (rt-sqlite3-bind-zeroblob64! (rt-handle-from-ptr pStmt) idx n))

(export-c (sqlite3_bind_value [pStmt : (Ptr u8)] [idx : i32] [pVal : (Ptr u8)]) -> i32
  (rt-sqlite3-bind-value! (rt-handle-from-ptr pStmt) idx pVal))

(export-c (sqlite3_column_count [pStmt : (Ptr u8)]) -> i32
  (rt-sqlite3-column-count (rt-handle-from-ptr pStmt)))

(export-c (sqlite3_data_count [pStmt : (Ptr u8)]) -> i32
  (rt-sqlite3-data-count (rt-handle-from-ptr pStmt)))

(export-c (sqlite3_column_name [pStmt : (Ptr u8)] [iCol : i32]) -> (Ptr u8)
  (rt-sqlite3-column-name (rt-handle-from-ptr pStmt) iCol))

(export-c (sqlite3_column_decltype [pStmt : (Ptr u8)] [iCol : i32]) -> (Ptr u8)
  (rt-sqlite3-column-decltype (rt-handle-from-ptr pStmt) iCol))

(export-c (sqlite3_column_database_name [pStmt : (Ptr u8)] [iCol : i32]) -> (Ptr u8)
  (rt-sqlite3-column-database-name (rt-handle-from-ptr pStmt) iCol))

(export-c (sqlite3_column_table_name [pStmt : (Ptr u8)] [iCol : i32]) -> (Ptr u8)
  (rt-sqlite3-column-table-name (rt-handle-from-ptr pStmt) iCol))

(export-c (sqlite3_column_origin_name [pStmt : (Ptr u8)] [iCol : i32]) -> (Ptr u8)
  (rt-sqlite3-column-origin-name (rt-handle-from-ptr pStmt) iCol))

(export-c (sqlite3_column_type [pStmt : (Ptr u8)] [iCol : i32]) -> i32 #:inline always
  (rt-sqlite3-column-type (rt-handle-from-ptr pStmt) iCol))

(export-c (sqlite3_column_subtype [pStmt : (Ptr u8)] [iCol : i32]) -> u32 #:inline always
  (rt-sqlite3-column-subtype (rt-handle-from-ptr pStmt) iCol))

(export-c (sqlite3_column_int [pStmt : (Ptr u8)] [iCol : i32]) -> i32 #:inline always
  (rt-sqlite3-column-int (rt-handle-from-ptr pStmt) iCol))

(export-c (sqlite3_column_int64 [pStmt : (Ptr u8)] [iCol : i32]) -> i64 #:inline always
  (rt-sqlite3-column-int64 (rt-handle-from-ptr pStmt) iCol))

(export-c (sqlite3_column_double [pStmt : (Ptr u8)] [iCol : i32]) -> f64 #:inline always
  (rt-sqlite3-column-double (rt-handle-from-ptr pStmt) iCol))

(export-c (sqlite3_column_text [pStmt : (Ptr u8)] [iCol : i32]) -> (Ptr u8) #:inline always
  (rt-sqlite3-column-text! (rt-handle-from-ptr pStmt) iCol))

(export-c (sqlite3_column_text_span [pStmt : (Ptr u8)] [iCol : i32]
                                    [out_ptr : (Ptr u8)] [out_len : (Ptr u8)]) -> i32
  (rt-sqlite3-column-text-span! (rt-handle-from-ptr pStmt) iCol out_ptr out_len))

(export-c (sqlite3_column_blob [pStmt : (Ptr u8)] [iCol : i32]) -> (Ptr u8)
  (rt-sqlite3-column-blob! (rt-handle-from-ptr pStmt) iCol))

(export-c (sqlite3_column_bytes [pStmt : (Ptr u8)] [iCol : i32]) -> i32 #:inline always
  (rt-sqlite3-column-bytes! (rt-handle-from-ptr pStmt) iCol))

(export-c (sqlite3_column_value [pStmt : (Ptr u8)] [iCol : i32]) -> (Ptr u8)
  (rt-sqlite3-column-value! (rt-handle-from-ptr pStmt) iCol))

;; ============================================================================
;; 4. SQLite 3 User-Defined Functions, Values & Context APIs
;; ============================================================================

(export-c (sqlite3_create_function
            [db : (Ptr u8)] [zFunctionName : (Ptr u8)] [nArg : i32] [eTextRep : i32]
            [pApp : (Ptr u8)]
            [xFunc : (CFn ((Ptr u8) i32 (Ptr (Ptr u8))) -> Unit)]
            [xStep : (CFn ((Ptr u8) i32 (Ptr (Ptr u8))) -> Unit)]
            [xFinal : (CFn ((Ptr u8)) -> Unit)]) -> i32
  (rt-sqlite3-create-function! (rt-handle-from-ptr db) zFunctionName nArg eTextRep pApp
                               xFunc xStep xFinal))

(export-c (sqlite3_create_function_v2
            [db : (Ptr u8)] [zFunctionName : (Ptr u8)] [nArg : i32] [eTextRep : i32]
            [pApp : (Ptr u8)]
            [xFunc : (CFn ((Ptr u8) i32 (Ptr (Ptr u8))) -> Unit)]
            [xStep : (CFn ((Ptr u8) i32 (Ptr (Ptr u8))) -> Unit)]
            [xFinal : (CFn ((Ptr u8)) -> Unit)]
            [xDestroy : (CFn ((Ptr u8)) -> Unit)]) -> i32
  (rt-sqlite3-create-function-v2! (rt-handle-from-ptr db) zFunctionName nArg eTextRep pApp
                                  xFunc xStep xFinal xDestroy))

(export-c (sqlite3_value_type [pVal : (Ptr u8)]) -> i32
  (rt-sqlite3-value-type pVal))

(export-c (sqlite3_value_numeric_type [pVal : (Ptr u8)]) -> i32
  (rt-sqlite3-value-numeric-type pVal))

(export-c (sqlite3_value_int [pVal : (Ptr u8)]) -> i32
  (rt-sqlite3-value-int pVal))

(export-c (sqlite3_value_int64 [pVal : (Ptr u8)]) -> i64
  (rt-sqlite3-value-int64 pVal))

(export-c (sqlite3_value_double [pVal : (Ptr u8)]) -> f64
  (rt-sqlite3-value-double pVal))

(export-c (sqlite3_value_text [pVal : (Ptr u8)]) -> (Ptr u8)
  (rt-sqlite3-value-text! pVal))

(export-c (sqlite3_value_blob [pVal : (Ptr u8)]) -> (Ptr u8)
  (rt-sqlite3-value-blob! pVal))

(export-c (sqlite3_value_bytes [pVal : (Ptr u8)]) -> i32
  (rt-sqlite3-value-bytes! pVal))

(export-c (sqlite3_value_subtype [pVal : (Ptr u8)]) -> u32
  (rt-sqlite3-value-subtype pVal))

(export-c (sqlite3_value_dup [pVal : (Ptr u8)]) -> (Ptr u8)
  (rt-sqlite3-value-dup pVal))

(export-c (sqlite3_value_free [pVal : (Ptr u8)]) -> Unit
  (rt-sqlite3-value-free! pVal))

(export-c (sqlite3_result_null [pCtx : (Ptr u8)]) -> Unit
  (rt-sqlite3-result-null! pCtx))

(export-c (sqlite3_result_int [pCtx : (Ptr u8)] [val : i32]) -> Unit
  (rt-sqlite3-result-int! pCtx val))

(export-c (sqlite3_result_int64 [pCtx : (Ptr u8)] [val : i64]) -> Unit
  (rt-sqlite3-result-int64! pCtx val))

(export-c (sqlite3_result_double [pCtx : (Ptr u8)] [val : f64]) -> Unit
  (rt-sqlite3-result-double! pCtx val))

(export-c (sqlite3_result_text [pCtx : (Ptr u8)] [z : (Ptr u8)] [n : i32]
                               [xDel : (CFn ((Ptr u8)) -> Unit)]) -> Unit
  (rt-sqlite3-result-text! pCtx z n xDel))

(export-c (sqlite3_result_text64 [pCtx : (Ptr u8)] [z : (Ptr u8)] [n : u64]
                                 [xDel : (CFn ((Ptr u8)) -> Unit)] [encoding : u8]) -> Unit
  (rt-sqlite3-result-text64! pCtx z n xDel encoding))

(export-c (sqlite3_result_blob [pCtx : (Ptr u8)] [p : (Ptr u8)] [n : i32]
                               [xDel : (CFn ((Ptr u8)) -> Unit)]) -> Unit
  (rt-sqlite3-result-blob! pCtx p n xDel))

(export-c (sqlite3_result_blob64 [pCtx : (Ptr u8)] [p : (Ptr u8)] [n : u64]
                                 [xDel : (CFn ((Ptr u8)) -> Unit)]) -> Unit
  (rt-sqlite3-result-blob64! pCtx p n xDel))

(export-c (sqlite3_result_zeroblob [pCtx : (Ptr u8)] [n : i32]) -> Unit
  (rt-sqlite3-result-zeroblob! pCtx n))

(export-c (sqlite3_result_value [pCtx : (Ptr u8)] [pVal : (Ptr u8)]) -> Unit
  (rt-sqlite3-result-value! pCtx pVal))

(export-c (sqlite3_result_subtype [pCtx : (Ptr u8)] [subtype : u32]) -> Unit
  (rt-sqlite3-result-subtype! pCtx subtype))

(export-c (sqlite3_result_error [pCtx : (Ptr u8)] [z : (Ptr u8)] [n : i32]) -> Unit
  (rt-sqlite3-result-error! pCtx z n))

(export-c (sqlite3_result_error_code [pCtx : (Ptr u8)] [code : i32]) -> Unit
  (rt-sqlite3-result-error-code! pCtx code))

(export-c (sqlite3_result_error_nomem [pCtx : (Ptr u8)]) -> Unit
  (rt-sqlite3-result-error-nomem! pCtx))

(export-c (sqlite3_result_error_toobig [pCtx : (Ptr u8)]) -> Unit
  (rt-sqlite3-result-error-toobig! pCtx))

(export-c (sqlite3_user_data [pCtx : (Ptr u8)]) -> (Ptr u8)
  (rt-sqlite3-user-data pCtx))

(export-c (sqlite3_context_db_handle [pCtx : (Ptr u8)]) -> (Ptr u8)
  (rt-sqlite3-context-db-handle pCtx))

(export-c (sqlite3_aggregate_context [pCtx : (Ptr u8)] [nBytes : i32]) -> (Ptr u8)
  (rt-sqlite3-aggregate-context! pCtx nBytes))

(export-c (sqlite3_get_auxdata [pCtx : (Ptr u8)] [N : i32]) -> (Ptr u8)
  (rt-sqlite3-get-auxdata pCtx N))

(export-c (sqlite3_set_auxdata [pCtx : (Ptr u8)] [N : i32] [pAux : (Ptr u8)]
                               [xDelete : (CFn ((Ptr u8)) -> Unit)]) -> Unit
  (rt-sqlite3-set-auxdata! pCtx N pAux xDelete))

;; ============================================================================
;; 5. SQLite 3 Online Backup API (`sqlite3_backup_*`)
;; ============================================================================

(export-c (sqlite3_backup_init [pDest : (Ptr u8)] [zDestName : (Ptr u8)]
                               [pSource : (Ptr u8)] [zSourceName : (Ptr u8)]) -> (Ptr u8)
  (let-view ([(ds dn) (rt-cstr-view zDestName)]
             [(ss sn) (rt-cstr-view zSourceName)])
    (rt-handle-to-ptr
      (rt-sqlite3-backup-init-full! (rt-handle-from-ptr pDest) ds dn
                                    (rt-handle-from-ptr pSource) ss sn))))

(export-c (sqlite3_backup_step [p : (Ptr u8)] [nPage : i32]) -> i32
  (rt-sqlite3-backup-step-full! (rt-handle-from-ptr p) nPage))

(export-c (sqlite3_backup_remaining [p : (Ptr u8)]) -> i32
  (rt-sqlite3-backup-remaining (rt-handle-from-ptr p)))

(export-c (sqlite3_backup_pagecount [p : (Ptr u8)]) -> i32
  (rt-sqlite3-backup-pagecount (rt-handle-from-ptr p)))

(export-c (sqlite3_backup_finish [p : (Ptr u8)]) -> i32
  (rt-sqlite3-backup-finish-full! (rt-handle-from-ptr p)))

;; ============================================================================
;; 6. Concurrency-First MVCC Engine, Connection & Branching API (`db_*`)
;; ============================================================================

(export-c (db_engine_open [path : (Ptr u8)] [flags : i32] [out_engine : (Ptr u8)]) -> i32
  (rt-db-engine-open! path flags out_engine))

(export-c (db_engine_close [engine : (Ptr u8)]) -> i32
  (rt-db-engine-close! (rt-handle-from-ptr engine)))

(export-c (db_engine_open_object
            [prefix : (Ptr u8)] [ops : (Ptr u8)] [ops_ctx : (Ptr u8)] [take_ownership : i32]
            [cache_dir : (Ptr u8)] [cache_mb : u64] [chunk_pages : u64] [flags : i32]
            [out_engine : (Ptr u8)]) -> i32
  (rt-db-engine-open-object! prefix ops ops_ctx take_ownership cache_dir cache_mb chunk_pages
                             flags out_engine))

(export-c (db_engine_open_object_ex
            [prefix : (Ptr u8)] [ops : (Ptr u8)] [ops_ctx : (Ptr u8)] [take_ownership : i32]
            [cache_dir : (Ptr u8)] [cache_mb : u64] [chunk_pages : u64]
            [ref_kind : i32] [ref_name : (Ptr u8)] [flags : i32]
            [out_engine : (Ptr u8)]) -> i32
  (rt-db-engine-open-object-ex! prefix ops ops_ctx take_ownership cache_dir cache_mb chunk_pages
                                ref_kind ref_name flags out_engine))

(export-c (db_engine_sync_remote [engine : (Ptr u8)] [out_updated : (Ptr u8)]) -> i32
  (rt-db-engine-sync-remote! (rt-handle-from-ptr engine) out_updated))

(export-c (db_engine_set_sync_policy [engine : (Ptr u8)] [sync_ms : u32]
                                     [max_stale_ms : u32]) -> i32
  (rt-db-engine-set-sync-policy! (rt-handle-from-ptr engine) sync_ms max_stale_ms))

(export-c (db_engine_head_etag [engine : (Ptr u8)] [out_etag : (Ptr u8)]
                               [ecap : u64] [out_etag_len : (Ptr u8)]) -> i32
  (rt-db-engine-head-etag (rt-handle-from-ptr engine) out_etag ecap out_etag_len))

(export-c (db_engine_notify_etag [engine : (Ptr u8)] [remote_etag : (Ptr u8)]
                                 [etag_len : u64] [out_updated : (Ptr u8)]) -> i32
  (rt-db-engine-notify-etag! (rt-handle-from-ptr engine) remote_etag etag_len out_updated))

(export-c (db_engine_apply_remote_head
            [engine : (Ptr u8)] [head_bytes : (Ptr u8)] [head_len : u64]
            [etag : (Ptr u8)] [etag_len : u64] [out_updated : (Ptr u8)]) -> i32
  (rt-db-engine-apply-remote-head! (rt-handle-from-ptr engine) head_bytes head_len
                                   etag etag_len out_updated))

(export-c (db_engine_set_commit_notify
            [engine : (Ptr u8)]
            [cb : (CFn ((Ptr u8) u64 (Ptr u8) u64 (Ptr u8) u64) -> Unit)]
            [user_data : (Ptr u8)]) -> i32
  (rt-db-engine-set-commit-notify! (rt-handle-from-ptr engine) cb user_data))

(export-c (db_engine_set_remote_sync_notify
            [engine : (Ptr u8)]
            [cb : (CFn ((Ptr u8) u64 (Ptr u8) u64 (Ptr u8) u64) -> Unit)]
            [user_data : (Ptr u8)]) -> i32
  (rt-db-engine-set-remote-sync-notify! (rt-handle-from-ptr engine) cb user_data))

(export-c (db_engine_gc_objects [engine : (Ptr u8)] [compact : i32]
                                [min_keep_txid : u64]) -> i64
  (rt-db-engine-gc-objects! (rt-handle-from-ptr engine) compact min_keep_txid))

(export-c (db_engine_set_commit_policy [engine : (Ptr u8)] [linger_ms : u32]
                                       [flush_ms : u32] [flush_max_commits : u32]) -> i32
  (rt-db-engine-set-commit-policy! (rt-handle-from-ptr engine) linger_ms flush_ms flush_max_commits))

(export-c (db_engine_flush [engine : (Ptr u8)]) -> i32
  (rt-db-engine-flush! (rt-handle-from-ptr engine)))

(export-c (db_engine_obj_stats [engine : (Ptr u8)] [out_stats : (Ptr u8)]) -> i32
  (rt-db-engine-obj-stats (rt-handle-from-ptr engine) out_stats))

(export-c (db_engine_evict_cache [engine : (Ptr u8)]) -> u64
  (rt-db-engine-evict-cache! (rt-handle-from-ptr engine)))

(export-c (db_engine_checkpoint [engine : (Ptr u8)] [out_frames_written : (Ptr u8)]) -> i32
  (rt-db-engine-checkpoint! (rt-handle-from-ptr engine) out_frames_written))

(export-c (db_engine_set_max_snapshot_lag [engine : (Ptr u8)] [max_lag : u64]) -> i32
  (rt-db-engine-set-max-snapshot-lag! (rt-handle-from-ptr engine) max_lag))

(export-c (db_engine_stats [engine : (Ptr u8)] [out_stats : (Ptr u8)]) -> i32
  (rt-db-engine-stats (rt-handle-from-ptr engine) out_stats))

(export-c (db_engine_reclaim_epoch) -> Unit
  (rt-db-engine-reclaim-epoch!))

(export-c (db_engine_branch_create [engine : (Ptr u8)] [new_name : (Ptr u8)]
                                   [src_ref_kind : i32] [src_name : (Ptr u8)]) -> i32
  (rt-db-engine-branch-create! (rt-handle-from-ptr engine) new_name src_ref_kind src_name))

(export-c (db_engine_branch_delete [engine : (Ptr u8)] [name : (Ptr u8)]) -> i32
  (rt-db-engine-branch-delete! (rt-handle-from-ptr engine) name))

(export-c (db_engine_branch_list
            [engine : (Ptr u8)]
            [cb : (CFn ((Ptr u8) (Ptr BrAbiBranchInfo)) -> i32)]
            [user_data : (Ptr u8)]) -> i32
  (rt-db-engine-branch-list (rt-handle-from-ptr engine) cb user_data))

(export-c (db_engine_branch_reset [engine : (Ptr u8)] [target_branch : (Ptr u8)]
                                  [src_ref_kind : i32] [src_name : (Ptr u8)]) -> i32
  (rt-db-engine-branch-reset! (rt-handle-from-ptr engine) target_branch src_ref_kind src_name))

(export-c (db_engine_branch_promote [engine : (Ptr u8)] [src_branch : (Ptr u8)]
                                    [target_branch : (Ptr u8)] [flags : i32]) -> i32
  (rt-db-engine-branch-promote! (rt-handle-from-ptr engine) src_branch target_branch flags))

(export-c (db_engine_snapshot_create [engine : (Ptr u8)] [snap_name : (Ptr u8)]
                                     [src_branch : (Ptr u8)]) -> i32
  (rt-db-engine-snapshot-create! (rt-handle-from-ptr engine) snap_name src_branch))

(export-c (db_engine_snapshot_delete [engine : (Ptr u8)] [snap_name : (Ptr u8)]) -> i32
  (rt-db-engine-snapshot-delete! (rt-handle-from-ptr engine) snap_name))

(export-c (db_engine_snapshot_list
            [engine : (Ptr u8)]
            [cb : (CFn ((Ptr u8) (Ptr BrAbiSnapshotInfo)) -> i32)]
            [user_data : (Ptr u8)]) -> i32
  (rt-db-engine-snapshot-list (rt-handle-from-ptr engine) cb user_data))

(export-c (db_engine_diff
            [engine : (Ptr u8)]
            [a_ref_kind : i32] [a_name : (Ptr u8)]
            [b_ref_kind : i32] [b_name : (Ptr u8)]
            [flags : i32]
            [cb : (CFn ((Ptr u8) (Ptr BrAbiDiffEntry)) -> i32)]
            [user_data : (Ptr u8)]
            [out_stats : (Ptr u8)]) -> i32
  (rt-db-engine-diff (rt-handle-from-ptr engine) a_ref_kind a_name b_ref_kind b_name
                     flags cb user_data out_stats))

(export-c (db_engine_pin_current_root [engine : (Ptr u8)] [out_pin : (Ptr u8)]) -> i32
  (rt-db-engine-pin-current-root! (rt-handle-from-ptr engine) out_pin))

(export-c (db_root_pin_txid [pin : (Ptr u8)]) -> u64
  (rt-db-root-pin-txid (rt-handle-from-ptr pin)))

(export-c (db_root_pin_lineage [pin : (Ptr u8)]) -> u64
  (rt-db-root-pin-lineage (rt-handle-from-ptr pin)))

(export-c (db_root_pin_release [pin : (Ptr u8)]) -> Unit
  (rt-db-root-pin-release! (rt-handle-from-ptr pin)))

(export-c (db_engine_diff_pins
            [engine : (Ptr u8)]
            [pin_a : (Ptr u8)] [pin_b : (Ptr u8)]
            [flags : i32]
            [cb : (CFn ((Ptr u8) (Ptr BrAbiDiffEntry)) -> i32)]
            [user_data : (Ptr u8)]
            [out_stats : (Ptr u8)]) -> i32
  (rt-db-engine-diff-pins (rt-handle-from-ptr engine)
                          (rt-handle-from-ptr pin_a)
                          (rt-handle-from-ptr pin_b)
                          flags cb user_data out_stats))

(export-c (db_conn_open_pinned
            [engine : (Ptr u8)] [worker : (Ptr u8)]
            [pin : (Ptr u8)] [out_conn : (Ptr u8)]) -> i32
  (rt-db-conn-open-pinned! (rt-handle-from-ptr engine) worker (rt-handle-from-ptr pin) out_conn))

(export-c (db_tx_diff_watched
            [conn : (Ptr u8)]
            [table_names : (Ptr u8)] [table_count : u64]
            [cb : (CFn ((Ptr u8) (Ptr BrAbiDiffEntry)) -> i32)]
            [user_data : (Ptr u8)]
            [out_stats : (Ptr u8)]) -> i32
  (rt-db-tx-diff-watched (rt-handle-from-ptr conn) table_names table_count cb user_data out_stats))

(export-c (db_engine_sweep_objects [engine : (Ptr u8)] [grace_ttl_ms : i64]
                                   [out_stats : (Ptr u8)]) -> i32
  (rt-db-engine-sweep-objects! (rt-handle-from-ptr engine) grace_ttl_ms out_stats))

(export-c (db_conn_open [engine : (Ptr u8)] [worker : (Ptr u8)] [out_conn : (Ptr u8)]) -> i32
  (rt-db-conn-open! (rt-handle-from-ptr engine) worker out_conn))

(export-c (db_conn_close [conn : (Ptr u8)]) -> i32
  (rt-db-conn-close! (rt-handle-from-ptr conn)))

(export-c (db_begin [conn : (Ptr u8)] [mode : i32]) -> i32
  (rt-db-conn-begin! (rt-handle-from-ptr conn) mode))

(export-c (db_commit [conn : (Ptr u8)]) -> i32
  (rt-db-conn-commit! (rt-handle-from-ptr conn)))

(export-c (db_conn_is_async_commit [conn : (Ptr u8)]) -> i32
  (if (rt-db-conn-is-async-commit? (rt-handle-from-ptr conn)) 1 0))

(export-c (db_rollback [conn : (Ptr u8)]) -> i32
  (rt-db-conn-rollback-full! (rt-handle-from-ptr conn)))

(export-c (db_exec [conn : (Ptr u8)] [sql : (Ptr u8)] [errmsg : (Ptr u8)]) -> i32
  (rt-db-conn-exec! (rt-handle-from-ptr conn) sql errmsg))

(export-c (db_errmsg [conn : (Ptr u8)]) -> (Ptr u8)
  (rt-db-conn-errmsg (rt-handle-from-ptr conn)))

(export-c (db_errcode [conn : (Ptr u8)]) -> i32
  (rt-db-conn-errcode (rt-handle-from-ptr conn)))

(export-c (db_last_insert_rowid [conn : (Ptr u8)]) -> i64
  (rt-db-conn-last-insert-rowid (rt-handle-from-ptr conn)))

(export-c (db_changes [conn : (Ptr u8)]) -> i32
  (rt-db-conn-changes (rt-handle-from-ptr conn)))

(export-c (db_conn_sqlite3 [conn : (Ptr u8)]) -> (Ptr u8)
  (rt-db-conn-sqlite3 (rt-handle-from-ptr conn)))

(export-c (db_prepare [conn : (Ptr u8)] [sql : (Ptr u8)] [n_bytes : i32]
                      [out_stmt : (Ptr (Ptr u8))] [pz_tail : (Ptr (Ptr u8))]) -> i32
  (let ([ch (rt-handle-from-ptr conn)])
    (when (or (= ch 0) (unsafe (ptr-null? out_stmt)))
      (return RT_DB_MISUSE))
    (unsafe (ptr-write! out_stmt (null-ptr u8)))
    (var [dbh : u64 0])
    (var [wptr : (Ptr u8) (rt-null-ptr)])
    (let-view ([(xs xn) (rt-handle-view #:types (RtDbConn) ch)])
      (when (> xn 0)
        (let-view ([c (slice-at xs 0)])
          (set! dbh (field c db-handle))
          (set! wptr (field c worker-ptr)))))
    (when (= dbh 0) (return RT_DB_MISUSE))
    (var [ps : (Ptr u8) (rt-null-ptr)])
    (let ([rc (rt-sqlite3-prepare-v2! dbh sql n_bytes
                                      (unsafe (ptr-cast u8 (mut-as-ptr ps)))
                                      (unsafe (ptr-cast u8 pz_tail)))])
      (when (!= rc RT_SQLITE_OK) (return (rt-sqlite-rc-to-db-rc rc)))
      (when (rt-ptr-null? ps) (return RT_DB_OK))
      (let ([ws (sql-wstmt-new ps (unsafe (ptr-cast SqlWorker wptr))
                               (rt-db-conn-is-object? ch))])
        (unsafe (ptr-write! out_stmt (ptr-cast u8 ws)))
        RT_DB_OK))))

;; ============================================================================
;; 7. Cooperative Per-Thread Worker & Async Statement API (`db_worker_*`, `db_*`)
;; ============================================================================

(export-c (db_worker_create [yield_quantum : u32]) -> (Ptr u8)
  (unsafe (ptr-cast u8 (sql-worker-create yield_quantum))))

(export-c (db_worker_create_async [yield_quantum : u32] [fiber_stack_bytes : u64]) -> (Ptr u8)
  (unsafe (ptr-cast u8 (sql-worker-create-async yield_quantum fiber_stack_bytes))))

(export-c (db_worker_set_time_slice [worker : (Ptr u8)] [slice_us : u64]) -> Unit
  (sql-worker-set-time-slice! (unsafe (ptr-cast SqlWorker worker)) slice_us))

(export-c (db_worker_set_wake_cb [worker : (Ptr u8)]
                                 [cb : (CFn ((Ptr u8)) -> Unit)]
                                 [user_data : (Ptr u8)]) -> Unit
  (sql-worker-set-wake-cb! (unsafe (ptr-cast SqlWorker worker)) cb user_data))

(export-c (db_worker_destroy [worker : (Ptr u8)]) -> Unit
  (sql-worker-destroy! (unsafe (ptr-cast SqlWorker worker))))

(export-c (db_worker_tick [worker : (Ptr u8)]) -> i32
  (sql-worker-tick! (unsafe (ptr-cast SqlWorker worker))))

(export-c (db_worker_run [worker : (Ptr u8)] [max_ticks : u32]) -> i32
  (sql-worker-run! (unsafe (ptr-cast SqlWorker worker)) max_ticks))

(export-c (db_worker_yield_count [worker : (Ptr u8)]) -> u64
  (sql-worker-yield-count (unsafe (ptr-cast SqlWorker worker))))

(export-c (db_worker_poll [worker : (Ptr u8)] [timeout_ms : i32]) -> i32
  (sql-worker-poll! (unsafe (ptr-cast SqlWorker worker)) timeout_ms))

(export-c (db_worker_next_ready [worker : (Ptr u8)]) -> (Ptr u8)
  (unsafe (ptr-cast u8 (sql-worker-next-ready! (unsafe (ptr-cast SqlWorker worker))))))

(export-c (db_worker_wait_count [worker : (Ptr u8)]) -> u64
  (sql-worker-wait-count (unsafe (ptr-cast SqlWorker worker))))

(export-c (db_worker_ready_count [worker : (Ptr u8)]) -> u64
  (sql-worker-ready-count (unsafe (ptr-cast SqlWorker worker))))

(export-c (db_worker_io_wait_count [worker : (Ptr u8)]) -> u64
  (sql-worker-io-wait-count (unsafe (ptr-cast SqlWorker worker))))

(define-struct YieldOut #:layout c
  [val : i64])

(define-fn (vdbe-yield-sum-1-to-n [n : u64]) -> i64
  (if (= n 0)
      0
      (let ([prog (array-make
                    (yvdbe-inst-int 0 0)                  ; 0: r0 = acc = 0
                    (yvdbe-inst-int 1 1)                  ; 1: r1 = i = 1
                    (yvdbe-inst-int 2 1)                  ; 2: r2 = 1
                    (yvdbe-inst-int 3 (+ (zext i64 n) 1)) ; 3: r3 = n+1
                    (SqlYieldVdbe-Inst YOP_ADD 0 0 1)     ; 4: acc += i
                    (SqlYieldVdbe-Inst YOP_ADD 1 1 2)     ; 5: i += 1
                    (SqlYieldVdbe-Inst YOP_LT  4 1 3)     ; 6: r4 = (i < n+1)
                    (SqlYieldVdbe-Inst YOP_IF  4 4 0)     ; 7: if r4 goto 4
                    (SqlYieldVdbe-Inst YOP_HALT 0 0 0))]  ; 8: halt r0
            [out  (YieldOut -1)])
        (let-view ([ps (array-slice prog)])
          (handle
            (let ([_ok (verify-SqlYieldVdbe ps 9)])
              (let ([res (handle
                           (run-SqlYieldVdbe ps 9)
                           [(Track _k) (void)])])
                (set-field! out val (vdbe-to-i64 res))))
            [(VmErr) (set-field! out val -1)]))
        (field out val))))

(export-c (db_worker_run_yield_vdbe [worker : (Ptr u8)] [iterations : u64]
                                    [out_yields : (Ptr u64)]) -> i64
  (sql-worker-run-yield-vdbe! (unsafe (ptr-cast SqlWorker worker)) iterations out_yields vdbe-yield-sum-1-to-n))

(export-c (db_bind_null [stmt : (Ptr u8)] [idx : i32]) -> i32
  (sql-wstmt-bind-null (unsafe (ptr-cast SqlWorkerStmt stmt)) idx))

(export-c (db_bind_int64 [stmt : (Ptr u8)] [idx : i32] [val : i64]) -> i32
  (sql-wstmt-bind-int64 (unsafe (ptr-cast SqlWorkerStmt stmt)) idx val))

(export-c (db_bind_double [stmt : (Ptr u8)] [idx : i32] [val : f64]) -> i32
  (sql-wstmt-bind-double (unsafe (ptr-cast SqlWorkerStmt stmt)) idx val))

(export-c (db_bind_text [stmt : (Ptr u8)] [idx : i32]
                        [val : (Ptr u8)] [n_bytes : i32]) -> i32
  (sql-wstmt-bind-text (unsafe (ptr-cast SqlWorkerStmt stmt)) idx val n_bytes))

(export-c (db_bind_blob [stmt : (Ptr u8)] [idx : i32]
                        [val : (Ptr u8)] [n_bytes : i32]) -> i32
  (sql-wstmt-bind-blob (unsafe (ptr-cast SqlWorkerStmt stmt)) idx val n_bytes))

(export-c (db_bind_bool [stmt : (Ptr u8)] [idx : i32] [val : i32]) -> i32
  (sql-wstmt-bind-bool (unsafe (ptr-cast SqlWorkerStmt stmt)) idx val))

(export-c (db_bind_uuid [stmt : (Ptr u8)] [idx : i32] [uuid16 : (Ptr u8)]) -> i32
  (sql-wstmt-bind-uuid (unsafe (ptr-cast SqlWorkerStmt stmt)) idx uuid16))

(export-c (db_bind_json [stmt : (Ptr u8)] [idx : i32]
                        [json : (Ptr u8)] [n_bytes : i32]) -> i32
  (sql-wstmt-bind-json (unsafe (ptr-cast SqlWorkerStmt stmt)) idx json n_bytes))

(export-c (db_bind_array_json [stmt : (Ptr u8)] [idx : i32]
                              [json : (Ptr u8)] [n_bytes : i32]) -> i32
  (sql-wstmt-bind-array-json (unsafe (ptr-cast SqlWorkerStmt stmt)) idx json n_bytes))

(export-c (db_step [stmt : (Ptr u8)]) -> i32
  (sql-wstmt-step! (unsafe (ptr-cast SqlWorkerStmt stmt))))

(export-c (db_step_blocking [stmt : (Ptr u8)]) -> i32
  (sql-wstmt-step-blocking! (unsafe (ptr-cast SqlWorkerStmt stmt))))

(export-c (db_reset [stmt : (Ptr u8)]) -> i32
  (sql-wstmt-reset! (unsafe (ptr-cast SqlWorkerStmt stmt))))

(export-c (db_finalize [stmt : (Ptr u8)]) -> i32
  (sql-wstmt-finalize! (unsafe (ptr-cast SqlWorkerStmt stmt))))

(export-c (db_column_count [stmt : (Ptr u8)]) -> i32
  (sql-wstmt-column-count (unsafe (ptr-cast SqlWorkerStmt stmt))))

(export-c (db_column_name [stmt : (Ptr u8)] [col : i32]) -> (Ptr u8)
  (sql-wstmt-column-name (unsafe (ptr-cast SqlWorkerStmt stmt)) col))

(export-c (db_column_type [stmt : (Ptr u8)] [col : i32]) -> i32
  (sql-wstmt-column-type (unsafe (ptr-cast SqlWorkerStmt stmt)) col))

(export-c (db_column_subtype [stmt : (Ptr u8)] [col : i32]) -> u32
  (sql-wstmt-column-subtype (unsafe (ptr-cast SqlWorkerStmt stmt)) col))

(export-c (db_column_bool [stmt : (Ptr u8)] [col : i32]) -> i32
  (sql-wstmt-column-bool (unsafe (ptr-cast SqlWorkerStmt stmt)) col))

(export-c (db_column_uuid [stmt : (Ptr u8)] [col : i32] [out16 : (Ptr u8)]) -> i32
  (sql-wstmt-column-uuid (unsafe (ptr-cast SqlWorkerStmt stmt)) col out16))

(export-c (db_column_int64 [stmt : (Ptr u8)] [col : i32]) -> i64
  (sql-wstmt-column-int64 (unsafe (ptr-cast SqlWorkerStmt stmt)) col))

(export-c (db_column_double [stmt : (Ptr u8)] [col : i32]) -> f64
  (sql-wstmt-column-double (unsafe (ptr-cast SqlWorkerStmt stmt)) col))

(export-c (db_column_text [stmt : (Ptr u8)] [col : i32]) -> (Ptr u8)
  (sql-wstmt-column-text (unsafe (ptr-cast SqlWorkerStmt stmt)) col))

(export-c (db_column_blob [stmt : (Ptr u8)] [col : i32]) -> (Ptr u8)
  (sql-wstmt-column-blob (unsafe (ptr-cast SqlWorkerStmt stmt)) col))

(export-c (db_column_bytes [stmt : (Ptr u8)] [col : i32]) -> i32
  (sql-wstmt-column-bytes (unsafe (ptr-cast SqlWorkerStmt stmt)) col))

(export-c (db_column_text_span [stmt : (Ptr u8)] [col : i32]
                               [out_ptr : (Ptr (Ptr u8))] [out_len : (Ptr u64)]) -> i32
  (sql-wstmt-column-text-span (unsafe (ptr-cast SqlWorkerStmt stmt)) col out_ptr out_len))

;; ============================================================================
;; 8. Storage-Agnostic Logical Replication & Structured CDC (`db_repl_*`)
;; ============================================================================

(define-struct BridgeReplSlotOpts #:layout c
  [flags : u32])

(define-struct BridgeReplReadOpts #:layout c
  [flags     : u32]
  [max-bytes : u64])

(define-struct BridgeReplApplyOpts #:layout c
  [flags     : u32]
  [origin-id : u64])

(export-c (db_repl_durable_lsn [engine : (Ptr u8)] [flags : u32]) -> u64
  (rt-db-repl-durable-lsn (rt-handle-from-ptr engine) flags))

(export-c (db_repl_db_id [engine : (Ptr u8)] [out_db_id : (Ptr u8)]) -> i32
  (let ([eh (rt-handle-from-ptr engine)])
    (when (or (= eh 0) (rt-ptr-null? out_db_id)) (return RT_DB_MISUSE))
    (var [idbuf : (Array u8 16) (array-repeat (trunc u8 0) 16)])
    (let ([rc (let-view #:mut ([bs (array-slice idbuf)])
                (rt-db-repl-db-id eh bs))])
      (when (= rc RT_DB_OK)
        (let-view ([bs (array-slice idbuf)])
          (ignore (rt-copy-slice-to-ptr! out_db_id 16 bs 16 #f))))
      rc)))

(export-c (db_repl_slot_create [engine : (Ptr u8)] [name : (Ptr u8)]
                               [opts : (Ptr u8)] [out_info : (Ptr u8)]) -> i32
  (let ([eh (rt-handle-from-ptr engine)])
    (when (or (= eh 0) (rt-ptr-null? name)) (return RT_DB_MISUSE))
    (let* ([has-opts (not (rt-ptr-null? opts))]
           [oflags (if has-opts
                       (field (unsafe (ptr-read (ptr-cast BridgeReplSlotOpts opts))) flags)
                       0)])
      (var [info : ReplSlotInfo (ReplSlotInfo (array-repeat (trunc u8 0) 16) 0 0 0)])
      (let ([rc (let-view ([(ns nl) (rt-cstr-view name)])
                  (rt-db-repl-slot-create! eh ns nl has-opts oflags info))])
        (when (and (= rc RT_DB_OK) (not (rt-ptr-null? out_info)))
          (unsafe (ptr-write! (ptr-cast ReplSlotInfo out_info) info)))
        rc))))

(export-c (db_repl_slot_get [engine : (Ptr u8)] [name : (Ptr u8)]
                            [out_info : (Ptr u8)]) -> i32
  (let ([eh (rt-handle-from-ptr engine)])
    (when (or (= eh 0) (rt-ptr-null? name) (rt-ptr-null? out_info)) (return RT_DB_MISUSE))
    (var [info : ReplSlotInfo (ReplSlotInfo (array-repeat (trunc u8 0) 16) 0 0 0)])
    (let ([rc (let-view ([(ns nl) (rt-cstr-view name)])
                (rt-db-repl-slot-get eh ns nl info))])
      (when (= rc RT_DB_OK)
        (unsafe (ptr-write! (ptr-cast ReplSlotInfo out_info) info)))
      rc)))

(export-c (db_repl_slot_drop [engine : (Ptr u8)] [name : (Ptr u8)]) -> i32
  (let ([eh (rt-handle-from-ptr engine)])
    (when (or (= eh 0) (rt-ptr-null? name)) (return RT_DB_MISUSE))
    (let-view ([(ns nl) (rt-cstr-view name)])
      (rt-db-repl-slot-drop! eh ns nl))))

(export-c (db_repl_slot_advance [engine : (Ptr u8)] [name : (Ptr u8)]
                                [confirmed_lsn : u64]) -> i32
  (let ([eh (rt-handle-from-ptr engine)])
    (when (or (= eh 0) (rt-ptr-null? name)) (return RT_DB_MISUSE))
    (let-view ([(ns nl) (rt-cstr-view name)])
      (rt-db-repl-slot-advance! eh ns nl confirmed_lsn))))

(export-c (db_repl_prune [engine : (Ptr u8)] [out_deleted : (Ptr u8)]) -> i32
  (rt-write-u64-ptr! out_deleted 0)
  (let ([eh (rt-handle-from-ptr engine)])
    (when (= eh 0) (return RT_DB_MISUSE))
    (var [ndel : u64 0])
    (let ([rc (rt-db-repl-prune! eh ndel)])
      (when (= rc RT_DB_OK)
        (rt-write-u64-ptr! out_deleted ndel))
      rc)))

(export-c (db_repl_snapshot_open [engine : (Ptr u8)] [slot_name : (Ptr u8)]
                                 [out_snap : (Ptr u8)]) -> i32
  (let ([eh (rt-handle-from-ptr engine)])
    (when (or (= eh 0) (rt-ptr-null? out_snap)) (return RT_DB_MISUSE))
    (rt-write-ptr-ptr! out_snap (rt-null-ptr))
    (var [sh : u64 0])
    (let* ([has-slot (not (rt-ptr-null? slot_name))]
           [rc (let-view ([(ss sl) (rt-cstr-view slot_name)])
                 (rt-db-repl-snapshot-open! eh has-slot ss sl sh))])
      (when (= rc RT_DB_OK)
        (rt-write-ptr-ptr! out_snap (rt-handle-to-ptr sh)))
      rc)))

(export-c (db_repl_snapshot_lsn [snap : (Ptr u8)]) -> u64
  (rt-db-repl-snapshot-lsn (rt-handle-from-ptr snap)))

(export-c (db_repl_snapshot_next_batch [snap : (Ptr u8)] [max_bytes : u64]
                                       [out_batch : (Ptr u8)]) -> i32
  (let ([sh (rt-handle-from-ptr snap)])
    (when (or (= sh 0) (rt-ptr-null? out_batch)) (return RT_DB_MISUSE))
    (rt-write-ptr-ptr! out_batch (rt-null-ptr))
    (var [has : bool #f])
    (var [batch : SqlReplBatch (SqlReplBatch (bytes-empty) 0 0 0 0)])
    (let ([rc (rt-db-repl-snapshot-next-batch! sh max_bytes has batch)])
      (when has
        (rt-write-ptr-ptr! out_batch (rt-handle-to-ptr (rt-handle-alloc batch))))
      rc)))

(export-c (db_repl_snapshot_close [snap : (Ptr u8)]) -> Unit
  (rt-db-repl-snapshot-close! (rt-handle-from-ptr snap)))

(export-c (db_repl_read [engine : (Ptr u8)] [after_lsn : u64]
                        [opts : (Ptr u8)] [out_batch : (Ptr u8)]) -> i32
  (let ([eh (rt-handle-from-ptr engine)])
    (when (or (= eh 0) (rt-ptr-null? out_batch)) (return RT_DB_MISUSE))
    (rt-write-ptr-ptr! out_batch (rt-null-ptr))
    (let ([has-opts (not (rt-ptr-null? opts))])
      (var [oflags : u32 0])
      (var [omax : u64 0])
      (when has-opts
        (let ([ov (unsafe (ptr-read (ptr-cast BridgeReplReadOpts opts)))])
          (set! oflags (field ov flags))
          (set! omax (field ov max-bytes))))
      (var [has : bool #f])
      (var [batch : SqlReplBatch (SqlReplBatch (bytes-empty) 0 0 0 0)])
      (let ([rc (rt-db-repl-read! eh after_lsn has-opts oflags omax has batch)])
        (when has
          (rt-write-ptr-ptr! out_batch (rt-handle-to-ptr (rt-handle-alloc batch))))
        rc))))

(export-c (db_repl_applied_lsn [engine : (Ptr u8)] [source_db_id : (Ptr u8)]
                               [out_lsn : (Ptr u8)]) -> i32
  (rt-write-u64-ptr! out_lsn 0)
  (let ([eh (rt-handle-from-ptr engine)])
    (when (or (= eh 0) (rt-ptr-null? source_db_id) (rt-ptr-null? out_lsn))
      (return RT_DB_MISUSE))
    (var [idbuf : (Array u8 16) (array-repeat (trunc u8 0) 16)])
    (for-index ([i 16])
      (array-set! idbuf i (unsafe (ptr-read (ptr-add source_db_id i)))))
    (var [lsn : u64 0])
    (let ([rc (let-view ([bs (array-slice idbuf)])
                (rt-db-repl-applied-lsn eh bs lsn))])
      (when (= rc RT_DB_OK)
        (rt-write-u64-ptr! out_lsn lsn))
      rc)))

(export-c (db_repl_apply [engine : (Ptr u8)] [data : (Ptr u8)] [len : u64]
                         [opts : (Ptr u8)] [out_applied_lsn : (Ptr u8)]) -> i32
  (rt-write-u64-ptr! out_applied_lsn 0)
  (let ([eh (rt-handle-from-ptr engine)])
    (when (or (= eh 0) (rt-ptr-null? data)) (return RT_DB_MISUSE))
    (let ([has-opts (not (rt-ptr-null? opts))])
      (var [oflags : u32 0])
      (var [oorig : u64 0])
      (when has-opts
        (let ([ov (unsafe (ptr-read (ptr-cast BridgeReplApplyOpts opts)))])
          (set! oflags (field ov flags))
          (set! oorig (field ov origin-id))))
      (var [applied : u64 0])
      (let ([rc (let-view ([(ds dn) (rt-raw-bytes-view data len)])
                  (rt-db-repl-apply! eh ds dn has-opts oflags oorig applied))])
        (when (= rc RT_DB_OK)
          (rt-write-u64-ptr! out_applied_lsn applied))
        rc))))

(export-c (db_repl_decode [data : (Ptr u8)] [len : u64]
                          [cbs : (Ptr u8)] [user_data : (Ptr u8)]) -> i32
  (sql-repl-decode data len cbs user_data))

(export-c (db_repl_batch_free [batch : (Ptr u8)]) -> Unit
  (let ([bh (rt-handle-from-ptr batch)])
    (when (!= bh 0)
      (rt-handle-free! #:types (SqlReplBatch) bh))))

(export-c (db_repl_batch_data [batch : (Ptr u8)] [out_len : (Ptr u8)]) -> (Ptr u8)
  (rt-write-u64-ptr! out_len 0)
  (let ([bh (rt-handle-from-ptr batch)])
    (when (= bh 0) (return (rt-null-ptr)))
    (let-view ([(xs xn) (rt-handle-view #:types (SqlReplBatch) bh)])
      (if (= xn 0)
          (rt-null-ptr)
          (let-view ([b (slice-at xs 0)])
            (with-view ([d b -> data])
              (let-view ([(s n) (bytes-slice d)])
                (rt-write-u64-ptr! out_len n)
                (unsafe (slice-as-ptr s)))))))))

(export-c (db_repl_batch_first_lsn [batch : (Ptr u8)]) -> u64
  (let ([bh (rt-handle-from-ptr batch)])
    (when (= bh 0) (return 0))
    (let-view ([(xs xn) (rt-handle-view #:types (SqlReplBatch) bh)])
      (if (= xn 0) 0 (let-view ([b (slice-at xs 0)]) (field b first-lsn))))))

(export-c (db_repl_batch_last_lsn [batch : (Ptr u8)]) -> u64
  (let ([bh (rt-handle-from-ptr batch)])
    (when (= bh 0) (return 0))
    (let-view ([(xs xn) (rt-handle-view #:types (SqlReplBatch) bh)])
      (if (= xn 0) 0 (let-view ([b (slice-at xs 0)]) (field b last-lsn))))))

(export-c (db_repl_batch_flags [batch : (Ptr u8)]) -> u16
  (let ([bh (rt-handle-from-ptr batch)])
    (when (= bh 0) (return 0))
    (let-view ([(xs xn) (rt-handle-view #:types (SqlReplBatch) bh)])
      (if (= xn 0) 0 (let-view ([b (slice-at xs 0)]) (field b flags))))))

(export-c (db_repl_batch_has_more [batch : (Ptr u8)]) -> i32
  (let ([bh (rt-handle-from-ptr batch)])
    (when (= bh 0) (return 0))
    (let-view ([(xs xn) (rt-handle-view #:types (SqlReplBatch) bh)])
      (if (= xn 0) 0 (let-view ([b (slice-at xs 0)]) (field b has-more))))))

;; ============================================================================
;; 9. Low-Level Storage, Integrity Test, Racket Test & Fuzz Helpers
;; ============================================================================

(export-c (sqlite_crc32_fast [buf : (Ref (Slice u8 len))] [len : u64]) -> u32
  (if (unsafe (ptr-null? (slice-as-ptr buf))) 0 (crc32-slice buf len)))

(define-fn (copy-bytes-span-to-slice [src : (Ref Bytes)]
                                     [off : u64]
                                     [len : u64]
                                     [out : (Mut (Slice u8 cap))]
                                     [cap : u64]
                                     [out-len : (Mut u64)]) -> i32
  (mut-set! out-len len)
  (if (unlikely (> len cap))
      -2
      (begin
        (when (> len 0)
          (bytes-with-slice #:types (Unit)
            src
            (lambda ([bs : (Ref (Slice u8 slen))] [slen : u64])
              (when (and (<= off slen) (<= len (- slen off)))
                (slice-copy! out 0 bs off len)))))
        0)))

(define-struct SpanCopyRes #:layout c
  [rc : i32])

(export-c (mvcc_engine_open_cow [path : (Ref (Slice u8 plen))]
                                [plen : u64]
                                [cache_sets : u64]
                                [out_err : (Mut i32)]) -> (Box DbEngine)
  (let ([pb (bytes-from-slice path plen)])
    (handle
      (let ([eng (db-engine-open-cow pb cache_sets)])
        (mut-set! out_err 0)
        (box-new eng))
      [(DiskIO)
       (mut-set! out_err -1)
       (box-new (db-engine-new))]
      [(Corrupt)
       (mut-set! out_err -2)
       (box-new (db-engine-new))]
      [(SqliteFormat)
       (mut-set! out_err -3)
       (box-new (db-engine-new))])))

(export-c (mvcc_io_inject_fail_after [n : i64]) -> Unit
  (sqlite_io_inject_fail_after n))

(export-c (mvcc_engine_free [eng : (Box DbEngine)]) -> Unit
  (void))

(export-c (mvcc_engine_find_table [eng : (Ref DbEngine)]
                                  [name : (Ref (Slice u8 nlen))]
                                  [nlen : u64]) -> i32
  (let ([nb (bytes-from-slice name nlen)])
    (db-engine-find-table eng nb)))

(export-c (mvcc_tx_begin [eng : (Ref DbEngine)] [read_only : i32]) -> (Box TxState)
  (box-new (tx-begin eng (!= read_only 0))))

(export-c (mvcc_tx_free [tx : (Box TxState)]) -> Unit
  (void))

(define-fn (bridge-get-source [tx : (Mut TxState)]
                              [table_id : u32]
                              [key : i64]
                              [out_buf : (Mut (Slice u8 cap))]
                              [cap : u64]
                              [out_len : (Mut u64)]) -> i32
  (let ([copy-res (SpanCopyRes 0)])
    (handle
      (let ([source
             (handle
               (tx-get-span-source tx table_id key)
               [(EmitValSpan buf off len)
                (set-field! copy-res rc
                            (copy-bytes-span-to-slice buf off len out_buf cap out_len))])])
        (if (> source 0)
            (let ([rc (field copy-res rc)])
              (if (< rc 0) rc source))
            (begin
              (mut-set! out_len 0)
              0)))
      [(TableNotFound)
       (mut-set! out_len 0)
       -1])))

(export-c (mvcc_tx_get [tx : (Mut TxState)]
                       [table_id : u32]
                       [key : i64]
                       [out_buf : (Mut (Slice u8 cap))]
                       [cap : u64]
                       [out_len : (Mut u64)]) -> i32
  (let ([rc (bridge-get-source tx table_id key out_buf cap out_len)])
    (if (= rc 2) 1 rc)))

(export-c (mvcc_tx_put [tx : (Mut TxState)]
                       [table_id : u32]
                       [key : i64]
                       [val : (Ref (Slice u8 vlen))]
                       [vlen : u64]) -> i32
  (handle
    (begin
      (tx-put tx table_id key (bytes-from-slice val vlen))
      0)
    [(Conflict) -1]))

(export-c (mvcc_engine_find_index [eng : (Ref DbEngine)]
                                  [name : (Ref (Slice u8 nlen))]
                                  [nlen : u64]) -> i32
  (let ([nb (bytes-from-slice name nlen)])
    (db-engine-find-index eng nb)))

(export-c (mvcc_tx_idx_put [tx : (Mut TxState)]
                           [index_id : u32]
                           [key : (Ref (Slice u8 klen))]
                           [klen : u64]
                           [rowid : i64]) -> i32
  (handle
    (begin
      (tx-idx-put tx index_id (bytes-from-slice key klen) rowid)
      0)
    [(Conflict) -1]))

(export-c (mvcc_engine_commit_cow [eng : (Ref DbEngine)]
                                  [tx : (Ref TxState)]
                                  [out_new_ver : (Mut u64)]) -> i32
  (handle
    (let ([nv (db-engine-commit-cow eng tx)])
      (mut-set! out_new_ver nv)
      0)
    [(Conflict) 1]
    [(DiskIO)  -1]))

(export-c (mvcc_contains_nocase [s : (Ref (Slice u8 n))] [n : u64]
                                [pat : (Ref (Slice u8 m))] [m : u64]) -> i32
  (if (slice-contains-nocase s n pat m) 1 0))

(export-c (mvcc_sql_val_cmp [ta : i32] [ia : i64] [fa : f64]
                            [ba : (Ref (Slice u8 la))] [la : u64]
                            [tb : i32] [ib : i64] [fb : f64]
                            [bb : (Ref (Slice u8 lb))] [lb : u64]
                            [coll : u8]) -> i32
  (sql-cmp-fields ta ia fa ba la tb ib fb bb lb coll))

(export-c (mvcc_rewrite_check_pushdown [t1 : u32] [t2 : u32] [pred_tbl : u32]) -> i32
  (let* ([plan (RPFilter (CPJoin (SNScan t1) (SNScan t2) (APTrue))
                         (PPAtom (APColEqConst pred_tbl 0 1)))]
         [opt  (optimize-plan-fixpoint plan)])
    (match opt
      [(RPCore core)
       (match core
         [(CPJoin left right _)
          (let ([l-pushed (match left  [(SNFilter _ _) #t] [_ #f])]
                [r-pushed (match right [(SNFilter _ _) #t] [_ #f])])
            (cond
              [l-pushed 1]
              [r-pushed 2]
              [else     0]))]
         [_ 0])]
      [_ 0])))

(export-c (mvcc_grammar_lex_count [src : (Ref (Slice u8 n))] [n : u64]) -> u64
  (sql-lex-count src n))

(export-c (mvcc_grammar_eval_const [src : (Ref (Slice u8 n))]
                                   [n : u64]
                                   [out_val : (Mut i64)]) -> i32
  (handle
    (let ([v (sql-parse-and-eval-const src n)])
      (mut-set! out_val v)
      0)
    [(ParseErr) -1]))

(export-c (mvcc_vdbe_sum_1_to_n [n : u64]) -> i64
  (if (= n 0)
      0
      (let ([prog (array-make
                    (vdbe-inst-int 0 0)              ; r0 = acc = 0
                    (vdbe-inst-int 1 1)              ; r1 = i = 1
                    (vdbe-inst-int 2 1)              ; r2 = 1
                    (vdbe-inst-int 3 (+ (zext i64 n) 1)) ; r3 = n+1
                    (SqlVdbe-Inst OP_ADD 0 0 1)      ; 4: acc += i
                    (SqlVdbe-Inst OP_ADD 1 1 2)      ; 5: i += 1
                    (SqlVdbe-Inst OP_LT  4 1 3)      ; 6: r4 = (i < n+1)
                    (SqlVdbe-Inst OP_IF  4 4 0)      ; 7: if r4 goto 4
                    (SqlVdbe-Inst OP_HALT 0 0 0))])  ; 8: halt r0
        (let-view ([ps (array-slice prog)])
          (handle
            (let ([res (vdbe-exec-verified-os ps 9)])
              (vdbe-to-i64 res))
            [(VmErr) -1])))))

(export-c (bedrock_fuzz_decode_binary [kind : i32]
                                      [data : (Ref (Slice u8 len))]
                                      [len : u64]) -> i32
  (let ([b (bytes-from-slice data len)])
    (handle
      (cond
        [(= kind 0)
         (let ([hdr (cow-meta-decode b)])
           (handle
             (cow-delta-replay hdr)
             [(ReplayDelta _is-idx _is-del _id _key _data _val _ver) (void)]))
         0]
        [(= kind 1)
         (let ([_fh (cow-frame-parse-header-verified b)]) 0)]
        [(= kind 2)
         (let ([_bl (cow-bleaf-decode b)]) 0)]
        [(= kind 3)
         (let ([_bi (cow-binternal-decode b)]) 0)]
        [(= kind 4)
         (let ([_kl (cow-kbleaf-decode b)]) 0)]
        [(= kind 5)
         (let ([_ki (cow-kbinternal-decode b)]) 0)]
        [(= kind 6)
         (let ([_cat (cow-catalog-decode b)]) 0)]
        [(= kind 7)
         (let ([_fl (cow-freelist-decode b)]) 0)]
        [(= kind 8)
         (let* ([reg (branch-registry-decode b)]
                [_re (branch-registry-encode reg)])
           0)]
        [(= kind 9)
         (for-index ([ci 8])
           (let ([_v (record-decode-col b ci)]) (void)))
         0]
        [(= kind 10)
         (handle
           (let ([_h (repl-batch-verify data len)]) 0)
           [(ReplCorrupt) -1])]
        [(= kind 11)
         (handle
           (let ([_h (repl-parse-tx-chunk b)]) 0)
           [(ReplCorrupt) -1])]
        [(= kind 12)
         (handle
           (let* ([sl (repl-slot-decode b)]
                  [_re (let-view ([nm (field sl name)])
                         (repl-slot-encode (field sl confirmed-lsn) (field sl snapshot-lsn)
                                           (field sl flags) nm))])
             0)
           [(ReplCorrupt) -1])]
        [(= kind 13)
         (handle
           (let* ([pr (repl-progress-decode b)]
                  [_re (let-view ([sid (field pr source-db-id)])
                         (repl-progress-encode sid (field pr applied-lsn)
                                               (field pr last-origin)))])
             0)
           [(ReplCorrupt) -1])]
        [(= kind 14)
         (let* ([_v2 (cow-freelist-is-v2? b)]
                [rt  (cow-freelist-v2-decode-root b)]
                [re  (let-view ([es (field rt entries)])
                       (cow-freelist-v2-encode-root
                         (field rt front-pid) (field rt front-txid) (field rt front-chain-min)
                         (field rt back-pid) (field rt back-txid) (field rt back-chain-min)
                         es))])
           (if (and _v2 (bytes-eq? b re)) 0 -2))]
        [(= kind 15)
         (let* ([_v2 (cow-freelist-is-v2? b)]
                [bk  (cow-freelist-v2-decode-block b)]
                [re  (let-view ([es (field bk entries)])
                       (cow-freelist-v2-encode-block-range
                         (field bk next-pid) (field bk next-txid)
                         (field bk chain-min) (field bk next-chain-min)
                         es 0 (vec-len es)))])
           (if (and _v2 (bytes-eq? b re)) 0 -2))]
        [else -1])
      [(Corrupt) -1])))

(decimal-exports)
(ext-exports)

