/*
 * mvcc_sqlite.h — Standard-compatible SQLite 3 C API for Lang-maker MVCC SQLite.
 *
 * Backed directly by the Bedrock-verified native core (`build/sqlite_core.o`):
 *   - Copy-on-Write multi-level B+Trees with immutable snapshots
 *   - Per-key & per-range Serializable Snapshot Isolation (SSI)
 *   - Z3-proven SQLite 3 binary record codec
 *   - LMDB-style dual alternating header + CRC32 WAL commit-log pager
 *   - Bedrock `#lang db/func` scalar/aggregate functions & `#lang db/rewrite` optimizer
 */

#ifndef MVCC_SQLITE_H
#define MVCC_SQLITE_H

#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Result Codes (Primary & Extended — 100% SQLite 3 ABI-Compatible)
 * ========================================================================= */
#ifndef SQLITE_OK
#define SQLITE_OK            0
#endif
#ifndef SQLITE_ERROR
#define SQLITE_ERROR         1
#endif
#ifndef SQLITE_INTERNAL
#define SQLITE_INTERNAL      2
#endif
#ifndef SQLITE_PERM
#define SQLITE_PERM          3
#endif
#ifndef SQLITE_ABORT
#define SQLITE_ABORT         4
#endif
#ifndef SQLITE_BUSY
#define SQLITE_BUSY          5
#endif
#ifndef SQLITE_LOCKED
#define SQLITE_LOCKED        6
#endif
#ifndef SQLITE_NOMEM
#define SQLITE_NOMEM         7
#endif
#ifndef SQLITE_READONLY
#define SQLITE_READONLY      8
#endif
#ifndef SQLITE_INTERRUPT
#define SQLITE_INTERRUPT     9
#endif
#ifndef SQLITE_IOERR
#define SQLITE_IOERR        10
#endif
#ifndef SQLITE_CORRUPT
#define SQLITE_CORRUPT      11
#endif
#ifndef SQLITE_NOTFOUND
#define SQLITE_NOTFOUND     12
#endif
#ifndef SQLITE_FULL
#define SQLITE_FULL         13
#endif
#ifndef SQLITE_CANTOPEN
#define SQLITE_CANTOPEN     14
#endif
#ifndef SQLITE_PROTOCOL
#define SQLITE_PROTOCOL     15
#endif
#ifndef SQLITE_EMPTY
#define SQLITE_EMPTY        16
#endif
#ifndef SQLITE_SCHEMA
#define SQLITE_SCHEMA       17
#endif
#ifndef SQLITE_TOOBIG
#define SQLITE_TOOBIG       18
#endif
#ifndef SQLITE_CONSTRAINT
#define SQLITE_CONSTRAINT   19
#endif
#ifndef SQLITE_MISMATCH
#define SQLITE_MISMATCH     20
#endif
#ifndef SQLITE_MISUSE
#define SQLITE_MISUSE       21
#endif
#ifndef SQLITE_NOLFS
#define SQLITE_NOLFS        22
#endif
#ifndef SQLITE_AUTH
#define SQLITE_AUTH         23
#endif
#ifndef SQLITE_FORMAT
#define SQLITE_FORMAT       24
#endif
#ifndef SQLITE_RANGE
#define SQLITE_RANGE        25
#endif
#ifndef SQLITE_NOTADB
#define SQLITE_NOTADB       26
#endif
#ifndef SQLITE_NOTICE
#define SQLITE_NOTICE       27
#endif
#ifndef SQLITE_WARNING
#define SQLITE_WARNING      28
#endif
#ifndef SQLITE_ROW
#define SQLITE_ROW         100
#endif
#ifndef SQLITE_DONE
#define SQLITE_DONE        101
#endif

/* Extended Result Codes */
#ifndef SQLITE_IOERR_READ
#define SQLITE_IOERR_READ              (SQLITE_IOERR | (1 << 8))
#endif
#ifndef SQLITE_IOERR_SHORT_READ
#define SQLITE_IOERR_SHORT_READ        (SQLITE_IOERR | (2 << 8))
#endif
#ifndef SQLITE_IOERR_WRITE
#define SQLITE_IOERR_WRITE             (SQLITE_IOERR | (3 << 8))
#endif
#ifndef SQLITE_IOERR_FSYNC
#define SQLITE_IOERR_FSYNC             (SQLITE_IOERR | (4 << 8))
#endif
#ifndef SQLITE_BUSY_RECOVERY
#define SQLITE_BUSY_RECOVERY           (SQLITE_BUSY | (1 << 8))
#endif
#ifndef SQLITE_BUSY_SNAPSHOT
#define SQLITE_BUSY_SNAPSHOT           (SQLITE_BUSY | (2 << 8))
#endif
#ifndef SQLITE_READONLY_RECOVERY
#define SQLITE_READONLY_RECOVERY       (SQLITE_READONLY | (1 << 8))
#endif
#ifndef SQLITE_ABORT_ROLLBACK
#define SQLITE_ABORT_ROLLBACK          (SQLITE_ABORT | (2 << 8))
#endif
#ifndef SQLITE_CONSTRAINT_CHECK
#define SQLITE_CONSTRAINT_CHECK        (SQLITE_CONSTRAINT | (1 << 8))
#endif
#ifndef SQLITE_CONSTRAINT_COMMITHOOK
#define SQLITE_CONSTRAINT_COMMITHOOK   (SQLITE_CONSTRAINT | (2 << 8))
#endif
#ifndef SQLITE_CONSTRAINT_FOREIGNKEY
#define SQLITE_CONSTRAINT_FOREIGNKEY   (SQLITE_CONSTRAINT | (3 << 8))
#endif
#ifndef SQLITE_CONSTRAINT_FUNCTION
#define SQLITE_CONSTRAINT_FUNCTION     (SQLITE_CONSTRAINT | (4 << 8))
#endif
#ifndef SQLITE_CONSTRAINT_NOTNULL
#define SQLITE_CONSTRAINT_NOTNULL      (SQLITE_CONSTRAINT | (5 << 8))
#endif
#ifndef SQLITE_CONSTRAINT_PRIMARYKEY
#define SQLITE_CONSTRAINT_PRIMARYKEY   (SQLITE_CONSTRAINT | (6 << 8))
#endif
#ifndef SQLITE_CONSTRAINT_TRIGGER
#define SQLITE_CONSTRAINT_TRIGGER      (SQLITE_CONSTRAINT | (7 << 8))
#endif
#ifndef SQLITE_CONSTRAINT_UNIQUE
#define SQLITE_CONSTRAINT_UNIQUE       (SQLITE_CONSTRAINT | (8 << 8))
#endif
#ifndef SQLITE_CONSTRAINT_VTAB
#define SQLITE_CONSTRAINT_VTAB         (SQLITE_CONSTRAINT | (9 << 8))
#endif
#ifndef SQLITE_CONSTRAINT_ROWID
#define SQLITE_CONSTRAINT_ROWID        (SQLITE_CONSTRAINT | (10 << 8))
#endif
#ifndef SQLITE_CONSTRAINT_DATATYPE
#define SQLITE_CONSTRAINT_DATATYPE     (SQLITE_CONSTRAINT | (12 << 8))
#endif

/* =========================================================================
 * Column Storage Classes (Fundamental Datatypes)
 * ========================================================================= */
#ifndef SQLITE_INTEGER
#define SQLITE_INTEGER  1
#endif
#ifndef SQLITE_FLOAT
#define SQLITE_FLOAT    2
#endif
#ifndef SQLITE_TEXT
#define SQLITE_TEXT     3
#endif
#ifndef SQLITE_BLOB
#define SQLITE_BLOB     4
#endif
#ifndef SQLITE_NULL
#define SQLITE_NULL     5
#endif

/* =========================================================================
 * Open, Text Encoding, Function, Prepare, Checkpoint, Limit & Status Flags
 * ========================================================================= */
#ifndef SQLITE_OPEN_READONLY
#define SQLITE_OPEN_READONLY        0x00000001
#endif
#ifndef SQLITE_OPEN_READWRITE
#define SQLITE_OPEN_READWRITE       0x00000002
#endif
#ifndef SQLITE_OPEN_CREATE
#define SQLITE_OPEN_CREATE          0x00000004
#endif
#ifndef SQLITE_OPEN_URI
#define SQLITE_OPEN_URI             0x00000040
#endif
#ifndef SQLITE_OPEN_MEMORY
#define SQLITE_OPEN_MEMORY          0x00000080
#endif
#ifndef SQLITE_OPEN_NOMUTEX
#define SQLITE_OPEN_NOMUTEX         0x00008000
#endif
#ifndef SQLITE_OPEN_FULLMUTEX
#define SQLITE_OPEN_FULLMUTEX       0x00010000
#endif
#ifndef SQLITE_OPEN_SHAREDCACHE
#define SQLITE_OPEN_SHAREDCACHE     0x00020000
#endif
#ifndef SQLITE_OPEN_PRIVATECACHE
#define SQLITE_OPEN_PRIVATECACHE    0x00040000
#endif

#ifndef SQLITE_UTF8
#define SQLITE_UTF8                 1
#endif
#ifndef SQLITE_UTF16LE
#define SQLITE_UTF16LE              2
#endif
#ifndef SQLITE_UTF16BE
#define SQLITE_UTF16BE              3
#endif
#ifndef SQLITE_UTF16
#define SQLITE_UTF16                4
#endif
#ifndef SQLITE_ANY
#define SQLITE_ANY                  5
#endif

#ifndef SQLITE_DETERMINISTIC
#define SQLITE_DETERMINISTIC        0x000000800
#endif
#ifndef SQLITE_DIRECTONLY
#define SQLITE_DIRECTONLY           0x000080000
#endif
#ifndef SQLITE_SUBTYPE
#define SQLITE_SUBTYPE              0x000100000
#endif
#ifndef SQLITE_INNOCUOUS
#define SQLITE_INNOCUOUS            0x000200000
#endif

#ifndef SQLITE_PREPARE_PERSISTENT
#define SQLITE_PREPARE_PERSISTENT   0x01
#endif
#ifndef SQLITE_PREPARE_NORMALIZE
#define SQLITE_PREPARE_NORMALIZE    0x02
#endif
#ifndef SQLITE_PREPARE_NO_VTAB
#define SQLITE_PREPARE_NO_VTAB      0x04
#endif

#ifndef SQLITE_CHECKPOINT_PASSIVE
#define SQLITE_CHECKPOINT_PASSIVE   0
#endif
#ifndef SQLITE_CHECKPOINT_FULL
#define SQLITE_CHECKPOINT_FULL      1
#endif
#ifndef SQLITE_CHECKPOINT_RESTART
#define SQLITE_CHECKPOINT_RESTART   2
#endif
#ifndef SQLITE_CHECKPOINT_TRUNCATE
#define SQLITE_CHECKPOINT_TRUNCATE  3
#endif

#ifndef SQLITE_STMTSTATUS_FULLSCAN_STEP
#define SQLITE_STMTSTATUS_FULLSCAN_STEP  1
#endif
#ifndef SQLITE_STMTSTATUS_SORT
#define SQLITE_STMTSTATUS_SORT           2
#endif
#ifndef SQLITE_STMTSTATUS_AUTOINDEX
#define SQLITE_STMTSTATUS_AUTOINDEX      3
#endif
#ifndef SQLITE_STMTSTATUS_VM_STEP
#define SQLITE_STMTSTATUS_VM_STEP        4
#endif
#ifndef SQLITE_STMTSTATUS_REPREPARE
#define SQLITE_STMTSTATUS_REPREPARE      5
#endif
#ifndef SQLITE_STMTSTATUS_RUN
#define SQLITE_STMTSTATUS_RUN            6
#endif
#ifndef SQLITE_STMTSTATUS_FILTER_MISS
#define SQLITE_STMTSTATUS_FILTER_MISS    7
#endif
#ifndef SQLITE_STMTSTATUS_FILTER_HIT
#define SQLITE_STMTSTATUS_FILTER_HIT     8
#endif
#ifndef SQLITE_STMTSTATUS_MEMUSED
#define SQLITE_STMTSTATUS_MEMUSED       99
#endif
#ifndef SQLITE_STMTSTATUS_STREAM_ROWS
#define SQLITE_STMTSTATUS_STREAM_ROWS  100
#endif
#ifndef SQLITE_STMTSTATUS_STREAM_PEAK
#define SQLITE_STMTSTATUS_STREAM_PEAK  101
#endif
/* Which executor ran the last step: 0 = materialized, 2 = Bedrock Volcano. */
#ifndef SQLITE_STMTSTATUS_ENGINE
#define SQLITE_STMTSTATUS_ENGINE       102
#endif

#ifndef SQLITE_LIMIT_LENGTH
#define SQLITE_LIMIT_LENGTH               0
#endif
#ifndef SQLITE_LIMIT_SQL_LENGTH
#define SQLITE_LIMIT_SQL_LENGTH           1
#endif
#ifndef SQLITE_LIMIT_COLUMN
#define SQLITE_LIMIT_COLUMN               2
#endif
#ifndef SQLITE_LIMIT_EXPR_DEPTH
#define SQLITE_LIMIT_EXPR_DEPTH           3
#endif
#ifndef SQLITE_LIMIT_COMPOUND_SELECT
#define SQLITE_LIMIT_COMPOUND_SELECT      4
#endif
#ifndef SQLITE_LIMIT_VDBE_OP
#define SQLITE_LIMIT_VDBE_OP              5
#endif
#ifndef SQLITE_LIMIT_FUNCTION_ARG
#define SQLITE_LIMIT_FUNCTION_ARG         6
#endif
#ifndef SQLITE_LIMIT_ATTACHED
#define SQLITE_LIMIT_ATTACHED             7
#endif
#ifndef SQLITE_LIMIT_LIKE_PATTERN_LENGTH
#define SQLITE_LIMIT_LIKE_PATTERN_LENGTH  8
#endif
#ifndef SQLITE_LIMIT_VARIABLE_NUMBER
#define SQLITE_LIMIT_VARIABLE_NUMBER      9
#endif
#ifndef SQLITE_LIMIT_TRIGGER_DEPTH
#define SQLITE_LIMIT_TRIGGER_DEPTH       10
#endif
#ifndef SQLITE_LIMIT_WORKER_THREADS
#define SQLITE_LIMIT_WORKER_THREADS      11
#endif

#ifndef SQLITE_DBCONFIG_MAINDBNAME
#define SQLITE_DBCONFIG_MAINDBNAME            1000
#endif
#ifndef SQLITE_DBCONFIG_LOOKASIDE
#define SQLITE_DBCONFIG_LOOKASIDE             1001
#endif
#ifndef SQLITE_DBCONFIG_ENABLE_FKEY
#define SQLITE_DBCONFIG_ENABLE_FKEY           1002
#endif
#ifndef SQLITE_DBCONFIG_ENABLE_TRIGGER
#define SQLITE_DBCONFIG_ENABLE_TRIGGER        1003
#endif
#ifndef SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER
#define SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER 1004
#endif
#ifndef SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION
#define SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION 1005
#endif
#ifndef SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE
#define SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE      1006
#endif
#ifndef SQLITE_DBCONFIG_ENABLE_QPSG
#define SQLITE_DBCONFIG_ENABLE_QPSG           1007
#endif
#ifndef SQLITE_DBCONFIG_TRIGGER_EQP
#define SQLITE_DBCONFIG_TRIGGER_EQP           1008
#endif
#ifndef SQLITE_DBCONFIG_RESET_DATABASE
#define SQLITE_DBCONFIG_RESET_DATABASE        1009
#endif
#ifndef SQLITE_DBCONFIG_DEFENSIVE
#define SQLITE_DBCONFIG_DEFENSIVE             1010
#endif
#ifndef SQLITE_DBCONFIG_WRITABLE_SCHEMA
#define SQLITE_DBCONFIG_WRITABLE_SCHEMA       1011
#endif
#ifndef SQLITE_DBCONFIG_DQS_DDL
#define SQLITE_DBCONFIG_DQS_DDL               1014
#endif
#ifndef SQLITE_DBCONFIG_DQS_DML
#define SQLITE_DBCONFIG_DQS_DML               1015
#endif
#ifndef SQLITE_DBCONFIG_TRUSTED_SCHEMA
#define SQLITE_DBCONFIG_TRUSTED_SCHEMA        1017
#endif

/* Transaction States */
#ifndef SQLITE_TXN_NONE
#define SQLITE_TXN_NONE   0
#endif
#ifndef SQLITE_TXN_READ
#define SQLITE_TXN_READ   1
#endif
#ifndef SQLITE_TXN_WRITE
#define SQLITE_TXN_WRITE  2
#endif

/* Trace v2 Event Masks */
#ifndef SQLITE_TRACE_STMT
#define SQLITE_TRACE_STMT     0x01
#endif
#ifndef SQLITE_TRACE_PROFILE
#define SQLITE_TRACE_PROFILE  0x02
#endif
#ifndef SQLITE_TRACE_ROW
#define SQLITE_TRACE_ROW      0x04
#endif
#ifndef SQLITE_TRACE_CLOSE
#define SQLITE_TRACE_CLOSE    0x08
#endif

/* Authorizer Return & Action Codes (also used by sqlite3_update_hook) */
#ifndef SQLITE_DENY
#define SQLITE_DENY   1
#endif
#ifndef SQLITE_IGNORE
#define SQLITE_IGNORE 2
#endif
#ifndef SQLITE_CREATE_INDEX
#define SQLITE_CREATE_INDEX         1
#define SQLITE_CREATE_TABLE         2
#define SQLITE_CREATE_TEMP_INDEX    3
#define SQLITE_CREATE_TEMP_TABLE    4
#define SQLITE_CREATE_TEMP_TRIGGER  5
#define SQLITE_CREATE_TEMP_VIEW     6
#define SQLITE_CREATE_TRIGGER       7
#define SQLITE_CREATE_VIEW          8
#define SQLITE_DELETE               9
#define SQLITE_DROP_INDEX          10
#define SQLITE_DROP_TABLE          11
#define SQLITE_DROP_TEMP_INDEX     12
#define SQLITE_DROP_TEMP_TABLE     13
#define SQLITE_DROP_TEMP_TRIGGER   14
#define SQLITE_DROP_TEMP_VIEW      15
#define SQLITE_DROP_TRIGGER        16
#define SQLITE_DROP_VIEW           17
#define SQLITE_INSERT              18
#define SQLITE_PRAGMA              19
#define SQLITE_READ                20
#define SQLITE_SELECT              21
#define SQLITE_TRANSACTION         22
#define SQLITE_UPDATE              23
#define SQLITE_ATTACH              24
#define SQLITE_DETACH              25
#define SQLITE_ALTER_TABLE         26
#define SQLITE_REINDEX             27
#define SQLITE_ANALYZE             28
#define SQLITE_CREATE_VTABLE       29
#define SQLITE_DROP_VTABLE         30
#define SQLITE_FUNCTION            31
#define SQLITE_SAVEPOINT           32
#define SQLITE_RECURSIVE           33
#endif

/* Not one of SQLite's: a statement about a branch or a snapshot. The authorizer gets its keywords,
 * such as "USE BRANCH", and the name of the branch or snapshot. */
#define SQLITE_MVCC_BRANCH         1000

/* Global Config Options (sqlite3_config) */
#ifndef SQLITE_CONFIG_SINGLETHREAD
#define SQLITE_CONFIG_SINGLETHREAD  1
#define SQLITE_CONFIG_MULTITHREAD   2
#define SQLITE_CONFIG_SERIALIZED    3
#define SQLITE_CONFIG_MEMSTATUS     9
#define SQLITE_CONFIG_LOG          16
#define SQLITE_CONFIG_URI          17
#endif

/* File Control Opcodes (sqlite3_file_control) */
#ifndef SQLITE_FCNTL_LOCKSTATE
#define SQLITE_FCNTL_LOCKSTATE      1
#define SQLITE_FCNTL_SIZE_HINT      5
#define SQLITE_FCNTL_CHUNK_SIZE     6
#define SQLITE_FCNTL_PERSIST_WAL   10
#define SQLITE_FCNTL_BUSYHANDLER   15
#endif

/* =========================================================================
 * Destructor Special Values
 * ========================================================================= */
typedef void (*sqlite3_destructor_type)(void *);
#ifndef SQLITE_STATIC
#define SQLITE_STATIC    ((sqlite3_destructor_type)0)
#endif
#ifndef SQLITE_TRANSIENT
#define SQLITE_TRANSIENT ((sqlite3_destructor_type)-1)
#endif

typedef int64_t  sqlite3_int64;
typedef uint64_t sqlite3_uint64;

/* =========================================================================
 * Opaque Handles
 * ========================================================================= */
typedef struct sqlite3         sqlite3;
typedef struct sqlite3_stmt    sqlite3_stmt;
typedef struct sqlite3_value   sqlite3_value;
typedef struct sqlite3_context sqlite3_context;
typedef struct sqlite3_backup  sqlite3_backup;
typedef struct sqlite3_mutex   sqlite3_mutex;

/* =========================================================================
 * Library Lifecycle, Version & Memory Allocator / Formatting
 * ========================================================================= */
int sqlite3_initialize(void);
int sqlite3_shutdown(void);
int sqlite3_config(int op, ...);
const char *sqlite3_libversion(void);
int sqlite3_libversion_number(void);
const char *sqlite3_sourceid(void);
int sqlite3_threadsafe(void);
int sqlite3_compileoption_used(const char *zOptName);
const char *sqlite3_compileoption_get(int N);
int sqlite3_sleep(int ms);
int sqlite3_enable_shared_cache(int enable);
int sqlite3_stricmp(const char *a, const char *b);
int sqlite3_strnicmp(const char *a, const char *b, int n);

void *sqlite3_malloc(int n);
void *sqlite3_malloc64(sqlite3_uint64 n);
void *sqlite3_realloc(void *p, int n);
void *sqlite3_realloc64(void *p, sqlite3_uint64 n);
void sqlite3_free(void *ptr);

char *sqlite3_mprintf(const char *zFmt, ...);
char *sqlite3_vmprintf(const char *zFmt, va_list ap);
char *sqlite3_snprintf(int n, char *zBuf, const char *zFmt, ...);
char *sqlite3_vsnprintf(int n, char *zBuf, const char *zFmt, va_list ap);
int sqlite3_complete(const char *sql);

/* =========================================================================
 * Database Connection Lifecycle & Configuration
 * ========================================================================= */
int sqlite3_open(const char *filename, sqlite3 **ppDb);
int sqlite3_open_v2(const char *filename, sqlite3 **ppDb, int flags, const char *zVfs);
int sqlite3_close(sqlite3 *db);
int sqlite3_close_v2(sqlite3 *db);

int sqlite3_get_autocommit(sqlite3 *db);
int sqlite3_txn_state(sqlite3 *db, const char *zSchema);
int sqlite3_db_readonly(sqlite3 *db, const char *zDbName);
const char *sqlite3_db_filename(sqlite3 *db, const char *zDbName);
int sqlite3_limit(sqlite3 *db, int id, int newVal);
int sqlite3_db_config(sqlite3 *db, int op, ...);
int sqlite3_db_release_memory(sqlite3 *db);
int sqlite3_db_cacheflush(sqlite3 *db);
int sqlite3_file_control(sqlite3 *db, const char *zDbName, int op, void *pArg);
int sqlite3_enable_load_extension(sqlite3 *db, int onoff);
int sqlite3_load_extension(sqlite3 *db, const char *zFile, const char *zProc, char **pzErrMsg);

sqlite3_mutex *sqlite3_db_mutex(sqlite3 *db);
void sqlite3_mutex_enter(sqlite3_mutex *m);
void sqlite3_mutex_leave(sqlite3_mutex *m);

int sqlite3_wal_checkpoint(sqlite3 *db, const char *zDb);
int sqlite3_wal_checkpoint_v2(sqlite3 *db, const char *zDb, int eMode, int *pnLog, int *pnCkpt);
void *sqlite3_wal_hook(sqlite3 *db, int (*xHook)(void *, sqlite3 *, const char *, int), void *pArg);
int sqlite3_wal_autocheckpoint(sqlite3 *db, int N);

/* Hooks, Trace, Progress, Authorizer & Custom Collations */
int sqlite3_create_collation(
    sqlite3 *db,
    const char *zName,
    int eTextRep,
    void *pArg,
    int (*xCompare)(void *, int, const void *, int, const void *)
);
int sqlite3_create_collation_v2(
    sqlite3 *db,
    const char *zName,
    int eTextRep,
    void *pArg,
    int (*xCompare)(void *, int, const void *, int, const void *),
    void (*xDestroy)(void *)
);
void *sqlite3_trace(sqlite3 *db, void (*xTrace)(void *, const char *), void *pArg);
int sqlite3_trace_v2(sqlite3 *db, unsigned uMask, int (*xCallback)(unsigned, void *, void *, void *), void *pCtx);
void sqlite3_progress_handler(sqlite3 *db, int nOps, int (*xProgress)(void *), void *pArg);
int sqlite3_set_authorizer(
    sqlite3 *db,
    int (*xAuth)(void *, int, const char *, const char *, const char *, const char *),
    void *pUserData
);
void *sqlite3_update_hook(
    sqlite3 *db,
    void (*xHook)(void *, int, const char *, const char *, sqlite3_int64),
    void *pArg
);
void *sqlite3_commit_hook(sqlite3 *db, int (*xHook)(void *), void *pArg);
void *sqlite3_rollback_hook(sqlite3 *db, void (*xHook)(void *), void *pArg);
int sqlite3_table_column_metadata(
    sqlite3 *db,
    const char *zDbName,
    const char *zTableName,
    const char *zColumnName,
    char const **pzDataType,
    char const **pzCollSeq,
    int *pNotNull,
    int *pPrimaryKey,
    int *pAutoinc
);

/* =========================================================================
 * Busy Handling & Live Cancellation
 * ========================================================================= */
void sqlite3_interrupt(sqlite3 *db);
int sqlite3_is_interrupted(sqlite3 *db);
int sqlite3_busy_handler(sqlite3 *db, int (*cb)(void *, int), void *arg);
int sqlite3_busy_timeout(sqlite3 *db, int ms);

/* =========================================================================
 * Convenience Execution
 * ========================================================================= */
int sqlite3_exec(
    sqlite3 *db,
    const char *sql,
    int (*callback)(void *, int, char **, char **),
    void *arg,
    char **errmsg
);

/* =========================================================================
 * Prepared Statements, Parameter Binding & Introspection
 * ========================================================================= */
int sqlite3_prepare(
    sqlite3 *db,
    const char *zSql,
    int nByte,
    sqlite3_stmt **ppStmt,
    const char **pzTail
);
int sqlite3_prepare_v2(
    sqlite3 *db,
    const char *zSql,
    int nByte,
    sqlite3_stmt **ppStmt,
    const char **pzTail
);
int sqlite3_prepare_v3(
    sqlite3 *db,
    const char *zSql,
    int nByte,
    unsigned int prepFlags,
    sqlite3_stmt **ppStmt,
    const char **pzTail
);

int sqlite3_bind_null(sqlite3_stmt *pStmt, int idx);
int sqlite3_bind_int(sqlite3_stmt *pStmt, int idx, int val);
int sqlite3_bind_int64(sqlite3_stmt *pStmt, int idx, sqlite3_int64 val);
int sqlite3_bind_double(sqlite3_stmt *pStmt, int idx, double val);
int sqlite3_bind_text(sqlite3_stmt *pStmt, int idx, const char *val, int nBytes, void (*destructor)(void *));
int sqlite3_bind_text64(sqlite3_stmt *pStmt, int idx, const char *val, sqlite3_uint64 nBytes, void (*destructor)(void *), unsigned char encoding);
int sqlite3_bind_blob(sqlite3_stmt *pStmt, int idx, const void *val, int nBytes, void (*destructor)(void *));
int sqlite3_bind_blob64(sqlite3_stmt *pStmt, int idx, const void *val, sqlite3_uint64 nBytes, void (*destructor)(void *));
int sqlite3_bind_bool(sqlite3_stmt *pStmt, int idx, int val);
int sqlite3_bind_uuid(sqlite3_stmt *pStmt, int idx, const uint8_t uuid16[16]);
int sqlite3_bind_json(sqlite3_stmt *pStmt, int idx, const char *json, int nBytes);
int sqlite3_bind_array_json(sqlite3_stmt *pStmt, int idx, const char *json, int nBytes);
int sqlite3_bind_zeroblob(sqlite3_stmt *pStmt, int idx, int n);
int sqlite3_bind_zeroblob64(sqlite3_stmt *pStmt, int idx, sqlite3_uint64 n);
int sqlite3_bind_value(sqlite3_stmt *pStmt, int idx, const sqlite3_value *pVal);
int sqlite3_bind_parameter_count(sqlite3_stmt *pStmt);
int sqlite3_bind_parameter_index(sqlite3_stmt *pStmt, const char *zName);
const char *sqlite3_bind_parameter_name(sqlite3_stmt *pStmt, int idx);
int sqlite3_clear_bindings(sqlite3_stmt *pStmt);

int sqlite3_step(sqlite3_stmt *pStmt);
int sqlite3_reset(sqlite3_stmt *pStmt);
int sqlite3_finalize(sqlite3_stmt *pStmt);

const char *sqlite3_sql(sqlite3_stmt *pStmt);
char *sqlite3_expanded_sql(sqlite3_stmt *pStmt);
int sqlite3_stmt_readonly(sqlite3_stmt *pStmt);
int sqlite3_stmt_isexplain(sqlite3_stmt *pStmt);
int sqlite3_stmt_busy(sqlite3_stmt *pStmt);
int sqlite3_stmt_status(sqlite3_stmt *pStmt, int op, int resetFlg);
sqlite3 *sqlite3_db_handle(sqlite3_stmt *pStmt);
sqlite3_stmt *sqlite3_next_stmt(sqlite3 *pDb, sqlite3_stmt *pStmt);

/* =========================================================================
 * Result Row Column Accessors & Metadata
 * ========================================================================= */
int sqlite3_column_count(sqlite3_stmt *pStmt);
int sqlite3_data_count(sqlite3_stmt *pStmt);
const char *sqlite3_column_name(sqlite3_stmt *pStmt, int iCol);
const char *sqlite3_column_decltype(sqlite3_stmt *pStmt, int iCol);
const char *sqlite3_column_database_name(sqlite3_stmt *pStmt, int iCol);
const char *sqlite3_column_table_name(sqlite3_stmt *pStmt, int iCol);
const char *sqlite3_column_origin_name(sqlite3_stmt *pStmt, int iCol);
sqlite3_value *sqlite3_column_value(sqlite3_stmt *pStmt, int iCol);
int sqlite3_column_type(sqlite3_stmt *pStmt, int iCol);
unsigned int sqlite3_column_subtype(sqlite3_stmt *pStmt, int iCol);
int sqlite3_column_int(sqlite3_stmt *pStmt, int iCol);
sqlite3_int64 sqlite3_column_int64(sqlite3_stmt *pStmt, int iCol);
double sqlite3_column_double(sqlite3_stmt *pStmt, int iCol);
const unsigned char *sqlite3_column_text(sqlite3_stmt *pStmt, int iCol);
const void *sqlite3_column_blob(sqlite3_stmt *pStmt, int iCol);
int sqlite3_column_bytes(sqlite3_stmt *pStmt, int iCol);

/* =========================================================================
 * Custom Scalar & Aggregate User-Defined Functions (UDFs)
 * ========================================================================= */
int sqlite3_create_function(
    sqlite3 *db,
    const char *zFunctionName,
    int nArg,
    int eTextRep,
    void *pApp,
    void (*xFunc)(sqlite3_context *, int, sqlite3_value **),
    void (*xStep)(sqlite3_context *, int, sqlite3_value **),
    void (*xFinal)(sqlite3_context *)
);
int sqlite3_create_function_v2(
    sqlite3 *db,
    const char *zFunctionName,
    int nArg,
    int eTextRep,
    void *pApp,
    void (*xFunc)(sqlite3_context *, int, sqlite3_value **),
    void (*xStep)(sqlite3_context *, int, sqlite3_value **),
    void (*xFinal)(sqlite3_context *),
    void (*xDestroy)(void *)
);

int sqlite3_value_type(sqlite3_value *pVal);
int sqlite3_value_numeric_type(sqlite3_value *pVal);
int sqlite3_value_int(sqlite3_value *pVal);
sqlite3_int64 sqlite3_value_int64(sqlite3_value *pVal);
double sqlite3_value_double(sqlite3_value *pVal);
const unsigned char *sqlite3_value_text(sqlite3_value *pVal);
const void *sqlite3_value_blob(sqlite3_value *pVal);
int sqlite3_value_bytes(sqlite3_value *pVal);
unsigned int sqlite3_value_subtype(sqlite3_value *pVal);
sqlite3_value *sqlite3_value_dup(const sqlite3_value *pVal);
void sqlite3_value_free(sqlite3_value *pVal);

void sqlite3_result_null(sqlite3_context *pCtx);
void sqlite3_result_int(sqlite3_context *pCtx, int val);
void sqlite3_result_int64(sqlite3_context *pCtx, sqlite3_int64 val);
void sqlite3_result_double(sqlite3_context *pCtx, double val);
void sqlite3_result_text(sqlite3_context *pCtx, const char *z, int n, void (*xDel)(void *));
void sqlite3_result_text64(sqlite3_context *pCtx, const char *z, sqlite3_uint64 n, void (*xDel)(void *), unsigned char encoding);
void sqlite3_result_blob(sqlite3_context *pCtx, const void *p, int n, void (*xDel)(void *));
void sqlite3_result_blob64(sqlite3_context *pCtx, const void *p, sqlite3_uint64 n, void (*xDel)(void *));
void sqlite3_result_zeroblob(sqlite3_context *pCtx, int n);
void sqlite3_result_value(sqlite3_context *pCtx, sqlite3_value *pVal);
void sqlite3_result_subtype(sqlite3_context *pCtx, unsigned int subtype);
void sqlite3_result_error(sqlite3_context *pCtx, const char *z, int n);
void sqlite3_result_error_code(sqlite3_context *pCtx, int code);
void sqlite3_result_error_nomem(sqlite3_context *pCtx);
void sqlite3_result_error_toobig(sqlite3_context *pCtx);

void *sqlite3_user_data(sqlite3_context *pCtx);
sqlite3 *sqlite3_context_db_handle(sqlite3_context *pCtx);
void *sqlite3_aggregate_context(sqlite3_context *pCtx, int nBytes);
void *sqlite3_get_auxdata(sqlite3_context *pCtx, int N);
void sqlite3_set_auxdata(sqlite3_context *pCtx, int N, void *pAux, void (*xDelete)(void *));

/* =========================================================================
 * Online MVCC Snapshot Backup API
 * ========================================================================= */
sqlite3_backup *sqlite3_backup_init(
    sqlite3 *pDest,
    const char *zDestName,
    sqlite3 *pSource,
    const char *zSourceName
);
int sqlite3_backup_step(sqlite3_backup *p, int nPage);
int sqlite3_backup_finish(sqlite3_backup *p);
int sqlite3_backup_remaining(sqlite3_backup *p);
int sqlite3_backup_pagecount(sqlite3_backup *p);

/* =========================================================================
 * Diagnostics, Metadata & MVCC Introspection
 * ========================================================================= */
int sqlite3_changes(sqlite3 *db);
sqlite3_int64 sqlite3_changes64(sqlite3 *db);
int sqlite3_total_changes(sqlite3 *db);
sqlite3_int64 sqlite3_total_changes64(sqlite3 *db);
sqlite3_int64 sqlite3_last_insert_rowid(sqlite3 *db);
void sqlite3_set_last_insert_rowid(sqlite3 *db, sqlite3_int64 id);
const char *sqlite3_errmsg(sqlite3 *db);
int sqlite3_errcode(sqlite3 *db);
int sqlite3_extended_errcode(sqlite3 *db);
int sqlite3_extended_result_codes(sqlite3 *db, int onoff);
const char *sqlite3_errstr(int rc);
int sqlite3_error_offset(sqlite3 *db);

int sqlite3_mvcc_stats(
    sqlite3 *db,
    uint64_t *commits,
    uint64_t *conflicts,
    uint64_t *commit_seq
);

/* Schema-addressed object-storage sync, head snapshot/apply, ETag & GC helpers
 * (`zSchema == NULL` or `"main"` targets main; otherwise targets an ATTACHed alias). */
int sqlite3_mvcc_sync_remote(sqlite3 *db, const char *zSchema, int *out_updated);
int sqlite3_mvcc_head_etag(sqlite3 *db, const char *zSchema, char *out_etag, int ecap, int *out_len);
int sqlite3_mvcc_set_head_etag(sqlite3 *db, const char *zSchema, const char *etag, int etag_len);
int sqlite3_mvcc_head_snapshot(
    sqlite3 *db,
    const char *zSchema,
    uint64_t *out_txid,
    uint8_t *out_head,
    int hcap,
    int *out_hlen,
    char *out_etag,
    int ecap,
    int *out_elen
);
int sqlite3_mvcc_apply_remote_head(
    sqlite3 *db,
    const char *zSchema,
    const void *head_bytes,
    int head_len,
    const char *etag,
    int etag_len,
    int *out_updated
);
int sqlite3_mvcc_notify_etag(
    sqlite3 *db,
    const char *zSchema,
    const char *etag,
    int etag_len,
    int *out_updated
);
int64_t sqlite3_mvcc_gc_objects(
    sqlite3 *db,
    const char *zSchema,
    int compact,
    uint64_t min_keep_txid
);
int sqlite3_mvcc_sweep_objects(
    sqlite3 *db,
    const char *zSchema,
    int64_t grace_ttl_ms,
    uint64_t *out_deleted
);

/* =========================================================================
 * Concurrency-First MVCC C API (`db_engine` / `db_worker` / `db_conn`)
 *
 * Host-driven concurrency model:
 *   - `db_engine` is thread-safe and shared across host OS threads.
 *   - `db_worker` is owned by a single host OS thread; multiple `db_conn`
 *     handles attached to the same `db_worker` cooperatively multiplex via
 *     `DB_YIELD` + `db_worker_tick` / `db_worker_run`.
 *   - Read-only `db_begin(conn, DB_READ_ONLY)` and `SELECT` scans execute
 *     wait-free across OS threads via atomic `(Shared DbRoot)` + per-thread
 *     epoch reclamation with zero global locks.
 *   - Concurrent write `db_commit(conn)` calls coalesce through a lock-free
 *     MPSC group-commit coordinator into one CoW `DbRoot` + one `fsync`.
 * ========================================================================= */

#define DB_OK          0
#define DB_ERROR       1
#define DB_ABORT       4
#define DB_NOMEM       7
#define DB_READONLY    8
#define DB_CORRUPT    11
#define DB_NOTFOUND   12
#define DB_CANTOPEN   14
#define DB_CONSTRAINT 19
#define DB_MISUSE     21
#define DB_NOTADB     26
#define DB_ROW       100
#define DB_DONE      101
#define DB_YIELD     102
#define DB_CONFLICT  103
#define DB_WAIT_IO   104

#define DB_READ_ONLY   0
#define DB_READ_WRITE  1

typedef struct db_engine db_engine;
typedef struct db_worker db_worker;
typedef struct db_conn   db_conn;
typedef struct db_stmt   db_stmt;

typedef struct db_stats {
    uint64_t commits;
    uint64_t group_commits;
    uint64_t conflicts;
    uint64_t commit_seq;
    uint64_t active_snapshots;
    uint64_t fsyncs;
    uint64_t checkpoints;
    uint64_t wal_bytes;
    uint64_t epoch_retired;
    uint64_t epoch_reclaimed;
    uint64_t max_snapshot_lag;
} db_stats;

/* Shared Engine Lifecycle (thread-safe across OS threads) */
int db_engine_open(const char *path, int flags, db_engine **out_engine);
int db_engine_close(db_engine *engine);
int db_engine_checkpoint(db_engine *engine, uint64_t *out_frames_written);
int db_engine_set_max_snapshot_lag(db_engine *engine, uint64_t max_lag);
int db_engine_stats(db_engine *engine, db_stats *out_stats);
void db_engine_reclaim_epoch(void);

/* Host-Driven Cooperative Per-Thread Worker */
db_worker *db_worker_create(uint32_t yield_quantum);
/* Async fiber-multiplexed worker: page faults on object storage park the faulting
 * statement fiber and return `DB_WAIT_IO` so other queries proceed on the same thread.
 * `fiber_stack_bytes == 0` uses the default 256 KiB stack per concurrent fiber. */
db_worker *db_worker_create_async(uint32_t yield_quantum, uint64_t fiber_stack_bytes);
/* Time slice for statements on object databases, in microseconds. A statement that
 * runs for longer without a row pauses and `db_step` returns `DB_YIELD`, also in the
 * middle of a sort, an aggregate or a write. Step it again to go on. Until it goes on,
 * is reset or is finalized, use its connection for nothing else.
 * 0 (default): never. 1: pause at every chance, for tests. */
void db_worker_set_time_slice(db_worker *worker, uint64_t slice_us);
/* Optional event-loop wake hook invoked outside internal worker locks whenever an
 * async object-storage completion wakes a parked statement on `worker`. */
typedef void (*db_worker_wake_cb)(void *user_data);
void db_worker_set_wake_cb(db_worker *worker, db_worker_wake_cb cb, void *user_data);
void db_worker_destroy(db_worker *worker);
int db_worker_tick(db_worker *worker);
int db_worker_run(db_worker *worker, uint32_t max_ticks);
uint64_t db_worker_yield_count(const db_worker *worker);
/* Drain completed async I/O wakes onto the worker ready queue, sleeping up to
 * `timeout_ms` ms (< 0 waits indefinitely, 0 never blocks) if no ready statement exists
 * and `wait_count > 0`. Returns the number of ready statements currently queued. */
int db_worker_poll(db_worker *worker, int timeout_ms);
/* Pop the next ready statement (woken from `DB_WAIT_IO` or yielded from `DB_YIELD`),
 * or NULL if the ready queue is empty. */
db_stmt *db_worker_next_ready(db_worker *worker);
uint64_t db_worker_wait_count(const db_worker *worker);
uint64_t db_worker_ready_count(const db_worker *worker);
uint64_t db_worker_io_wait_count(const db_worker *worker);

/* Runs Bedrock's compiled cooperative `SqlYieldVdbe` (`#:effects (Suspend)`)
 * loop for `iterations` steps, invoking the worker's yield hook each time the
 * VM suspends, and returns the accumulated sum (`1 + 2 + ... + iterations`). */
int64_t db_worker_run_yield_vdbe(db_worker *worker, uint64_t iterations, uint64_t *out_yields);

/* Connection & Explicit Transaction Lifecycle */
int db_conn_open(db_engine *engine, db_worker *worker, db_conn **out_conn);
int db_conn_close(db_conn *conn);
sqlite3 *db_conn_sqlite3(db_conn *conn);
int db_begin(db_conn *conn, int mode);
/* On `DB_CONFLICT`, the aborted transaction is cleaned up automatically;
 * calling `db_rollback(conn)` afterwards is a safe no-op returning `DB_OK`. */
int db_commit(db_conn *conn);
int db_conn_is_async_commit(db_conn *conn);
int db_rollback(db_conn *conn);
int db_exec(db_conn *conn, const char *sql, char **errmsg);

const char *db_errmsg(db_conn *conn);
int db_errcode(db_conn *conn);
int64_t db_last_insert_rowid(db_conn *conn);
int db_changes(db_conn *conn);

/* Prepared Statements (Cooperative `DB_YIELD` & Blocking Convenience) */
int db_prepare(db_conn *conn, const char *sql, int n_bytes, db_stmt **out_stmt, const char **pz_tail);
int db_bind_null(db_stmt *stmt, int idx);
int db_bind_int64(db_stmt *stmt, int idx, int64_t val);
int db_bind_double(db_stmt *stmt, int idx, double val);
int db_bind_text(db_stmt *stmt, int idx, const char *val, int n_bytes);
int db_bind_blob(db_stmt *stmt, int idx, const void *val, int n_bytes);
int db_bind_bool(db_stmt *stmt, int idx, int val);
int db_bind_uuid(db_stmt *stmt, int idx, const uint8_t uuid16[16]);
int db_bind_json(db_stmt *stmt, int idx, const char *json, int n_bytes);
int db_bind_array_json(db_stmt *stmt, int idx, const char *json, int n_bytes);
int db_step(db_stmt *stmt);
int db_step_blocking(db_stmt *stmt);
int db_reset(db_stmt *stmt);
int db_finalize(db_stmt *stmt);

/* Column Accessors */
int db_column_count(db_stmt *stmt);
const char *db_column_name(db_stmt *stmt, int col);
/* Rich value subtypes (`db_column_subtype` / `sqlite3_column_subtype` / `db_repl_val.subtype`) */
#define DB_SUBTYPE_NONE   0
#define DB_SUBTYPE_BOOL   'B'
#define DB_SUBTYPE_UUID   'U'
#define DB_SUBTYPE_JSON   'J'
#define DB_SUBTYPE_JSONB  'b'
#define DB_SUBTYPE_ENUM   'E'
#define DB_SUBTYPE_ARRAY  'A'

int db_column_type(db_stmt *stmt, int col);
unsigned int db_column_subtype(db_stmt *stmt, int col);
int db_column_bool(db_stmt *stmt, int col);
int db_column_uuid(db_stmt *stmt, int col, uint8_t out16[16]);
int64_t db_column_int64(db_stmt *stmt, int col);
double db_column_double(db_stmt *stmt, int col);
const char *db_column_text(db_stmt *stmt, int col);
const void *db_column_blob(db_stmt *stmt, int col);
int db_column_bytes(db_stmt *stmt, int col);

/* Zero-copy TEXT/BLOB span accessors (pointer valid until next step/reset/finalize;
 * NOT guaranteed NUL-terminated when backed directly by a pinned B+Tree leaf page).
 * Returns 1 if non-NULL (setting *out_ptr and *out_len), 0 if NULL. */
int sqlite3_column_text_span(sqlite3_stmt *pStmt, int iCol, const char **out_ptr, size_t *out_len);
int db_column_text_span(db_stmt *stmt, int col, const char **out_ptr, size_t *out_len);

/* =========================================================================
 * Optional Async S3 / Object-Storage CoW Backend
 *
 * Databases may be opened directly via standard URIs:
 *   sqlite3_open_v2("s3://bucket/prefix?endpoint=http://127.0.0.1:9000&...", ...)
 *   sqlite3_open_v2("mem://bucket/prefix?latency_us=10000", ...)
 * or programmatically via a pluggable `db_object_store_ops` vtable with
 * `db_engine_open_object(...)`.
 * ========================================================================= */

#ifndef DB_OBJ_OK
#define DB_OBJ_OK            0
#define DB_OBJ_ERR          -1
#define DB_OBJ_CAS_CONFLICT -2  /* HTTP 412 Precondition Failed / 409 */
#define DB_OBJ_NOT_FOUND    -3  /* HTTP 404 Not Found */
#define DB_OBJ_NOT_MODIFIED -4  /* HTTP 304 Not Modified (If-None-Match matched) */
#define DB_OBJ_PENDING    -100  /* async request submitted; wait on req_id */
#endif

#ifndef DB_SYNC_STALE_DISABLED
#define DB_SYNC_STALE_DISABLED 0xFFFFFFFFU
#endif

#ifndef DB_OBJECT_STORE_OPS_DEFINED
#define DB_OBJECT_STORE_OPS_DEFINED

typedef void (*db_obj_complete_cb)(void *cb_ctx, int status,
                                   const uint8_t *data, uint64_t len,
                                   const char *etag, uint64_t etag_len);

/* `db_object_store_ops.flags`: engines on other nodes may hold read snapshots that this engine
 * cannot see (e.g. Raft followers). GC and VACUUM then never delete superseded segments inline;
 * they retire them to `meta/registry`, and a sweep deletes them after its grace period. */
#define DB_OBJ_STORE_HAS_REMOTE_READERS 1u

/* Keys, ETags and input data are borrowed until the method returns.
 * Backends that access these buffers asynchronously must first copy them.
 * The completion callback and its context remain valid until completion. */
typedef struct db_object_store_ops {
    int (*get_range_async)(void *ctx, const char *key, uint64_t offset, uint64_t length,
                           db_obj_complete_cb cb, void *cb_ctx);
    int (*get_head_async)(void *ctx, const char *key,
                          db_obj_complete_cb cb, void *cb_ctx);
    int (*put_async)(void *ctx, const char *key, const uint8_t *data, uint64_t len,
                     db_obj_complete_cb cb, void *cb_ctx);
    int (*put_cas_async)(void *ctx, const char *key,
                         const char *if_match_etag, uint64_t etag_len,
                         const uint8_t *data, uint64_t len,
                         db_obj_complete_cb cb, void *cb_ctx);
    int (*delete_async)(void *ctx, const char *key,
                        db_obj_complete_cb cb, void *cb_ctx);
    void (*destroy)(void *ctx);
    /* Optional: conditional GET with If-None-Match (returns DB_OBJ_NOT_MODIFIED on 304).
     * May be NULL; falls back to unconditional get_head_async. */
    int (*get_head_if_none_match_async)(void *ctx, const char *key,
                                        const char *if_none_match_etag, uint64_t etag_len,
                                        db_obj_complete_cb cb, void *cb_ctx);
    /* Optional: DB_OBJ_STORE_* bits describing the store (0 = none). */
    uint32_t flags;
} db_object_store_ops;

typedef struct db_obj_mem_stats {
    uint64_t gets;
    uint64_t puts;
    uint64_t cas_puts;
    uint64_t cas_conflicts;
    uint64_t deletes;
    uint64_t bytes_read;
    uint64_t bytes_written;
    uint64_t active_in_flight;
    uint64_t peak_in_flight;
} db_obj_mem_stats;

#endif /* DB_OBJECT_STORE_OPS_DEFINED */

typedef struct db_obj_stats {
    uint64_t gets;
    uint64_t puts;
    uint64_t cas_puts;
    uint64_t cas_conflicts;
    uint64_t deletes;
    uint64_t disk_cache_hits;
    uint64_t ring_cache_hits;
    uint64_t coalesced_hits;
    uint64_t prefetches;
    uint64_t bytes_read;
    uint64_t bytes_written;
    uint64_t peak_in_flight;
} db_obj_stats;

/* Built-in simulated-latency async in-memory object store */
void *db_object_store_mem_create(uint64_t latency_us, const db_object_store_ops **out_ops);
void  db_object_store_mem_retain(void *mem_ctx);
void  db_object_store_mem_destroy(void *mem_ctx);
void  db_object_store_mem_set_latency(void *mem_ctx, uint64_t latency_us);
void  db_object_store_mem_inject_fail_next(void *mem_ctx, int64_t fail_after);
void  db_object_store_mem_get_stats(void *mem_ctx, db_obj_mem_stats *out);

/* Open a standalone engine backed by a custom async `db_object_store_ops` implementation */
int db_engine_open_object(
    const char *prefix,
    const db_object_store_ops *ops,
    void *ops_ctx,
    int take_ownership,
    const char *cache_dir,
    uint64_t cache_mb,
    uint64_t chunk_pages,
    int flags,
    db_engine **out_engine
);

/* Pull the latest remote `meta/head` manifest (and rebuild SQL catalog if schema changed). */
int db_engine_sync_remote(db_engine *engine, int *out_updated);

/* Compact live trees (when `compact != 0`) and delete superseded segment objects with
 * `retired_at <= min_keep_txid` (0 = auto-use current txid if no active local snapshots).
 * When `meta/registry` exists or the store has DB_OBJ_STORE_HAS_REMOTE_READERS, segments are
 * retired for a later `db_engine_sweep_objects` instead, and this returns 0.
 * Returns count of deleted segment objects (>= 0), or -1 on error. */
int64_t db_engine_gc_objects(db_engine *engine, int compact, uint64_t min_keep_txid);

/* Query object-storage stats for an object-backed engine (DB_OK if object-backed, DB_ERROR else). */
int db_engine_obj_stats(db_engine *engine, db_obj_stats *out_stats);

/* Evict all resident RAM PageCache and decoded BNode/KBNode entries from the engine. */
uint64_t db_engine_evict_cache(db_engine *engine);

/* Configure S3 / object-storage commit policy (no-op on non-object engines).
 *   linger_ms:          durable group-commit linger window in ms (default 0; e.g. 5-20 ms).
 *   flush_ms:           opt-in single-writer deferred flush interval in ms (default 0 = durable on COMMIT).
 *                       Transitioning flush_ms from >0 to 0 synchronously flushes all dirty commits first.
 *   flush_max_commits:  dirty commit count threshold triggering an early flush when flush_ms > 0
 *                       (0 = default 256 when flush_ms > 0).
 * Can also be set via URI query params: ?linger_ms=N&flush_ms=M&flush_max_commits=K. */
int db_engine_set_commit_policy(db_engine *engine,
                                uint32_t linger_ms,
                                uint32_t flush_ms,
                                uint32_t flush_max_commits);

/* Synchronously flush all dirty in-RAM commits to S3 / object storage (no-op if clean or non-object). */
int db_engine_flush(db_engine *engine);

/* Configure S3 / object-storage read-sync policy (no-op on non-object engines).
 *   sync_ms:       background conditional-GET (If-None-Match / 304) polling interval in ms
 *                  (default 0 = disabled).
 *   max_stale_ms:  lazy staleness threshold in ms checked before top-level reads & BEGIN
 *                  (DB_SYNC_STALE_DISABLED = disabled [default]; 0 = sync on every read/BEGIN;
 *                  N > 0 = sync when elapsed ms since last sync >= N).
 * Can also be set via URI query params: ?sync_ms=N&max_stale_ms=M (or max_stale_ms=off). */
int db_engine_set_sync_policy(db_engine *engine,
                              uint32_t sync_ms,
                              uint32_t max_stale_ms);

/* Query the current local `meta/head` ETag of an object-backed engine.
 * Copies NUL-terminated ETag into `out_etag` (if non-NULL & ecap > 0), stores the full
 * ETag length in `*out_etag_len` (if non-NULL), and returns DB_OK (DB_ERROR if non-object). */
int db_engine_head_etag(db_engine *engine,
                        char *out_etag,
                        size_t ecap,
                        size_t *out_etag_len);

/* Notify an object-backed engine of a remote `meta/head` ETag (e.g., from S3/R2/GCS/MinIO
 * bucket events or pub/sub). Normalizes optional surrounding quotes (`"..."`) when comparing
 * against the local head ETag: if it matches, returns DB_OK with `*out_updated = 0` and issues
 * ZERO object-store GETs. Otherwise pulls `meta/head` and updates the local snapshot. */
int db_engine_notify_etag(db_engine *engine,
                          const char *remote_etag,
                          size_t etag_len,
                          int *out_updated);

/* Directly apply a pushed 4096-byte `meta/head` manifest + ETag (e.g. from a fan-out relay
 * or writer pub/sub) with ZERO `GET meta/head` calls. Verifies magic, version, and CRC32.
 * Sets `*out_updated = 1` if local state advanced, `0` if duplicate/older; returns DB_CORRUPT
 * on malformed manifest bytes. */
int db_engine_apply_remote_head(db_engine *engine,
                                const void *head_bytes,
                                size_t head_len,
                                const char *etag,
                                size_t etag_len,
                                int *out_updated);

/* Notification callback invoked after a durable `meta/head` publish (`on_commit`) or after
 * advancing from a remote `meta/head` (`on_remote_sync`). Invoked outside internal locks. */
typedef void (*db_obj_head_cb)(void *user_data,
                               uint64_t txid,
                               const char *etag,
                               size_t etag_len,
                               const uint8_t *head_bytes,
                               size_t head_len);

int db_engine_set_commit_notify(db_engine *engine, db_obj_head_cb cb, void *user_data);
int db_engine_set_remote_sync_notify(db_engine *engine, db_obj_head_cb cb, void *user_data);

/* =========================================================================
 * Persistent Object-Storage Branches, Immutable Snapshots, Structural Diff
 * & Branch-Safe Two-Phase GC Sweep
 * ========================================================================= */

#define DB_REF_BRANCH    0
#define DB_REF_SNAPSHOT  1

#define DB_PROMOTE_FAST_FORWARD 0
#define DB_PROMOTE_FORCE        1

#define DB_DIFF_DEFAULT               0
#define DB_DIFF_INCLUDE_ADD_DROP_ROWS 1

#define DB_DIFF_TABLE_ADD    1
#define DB_DIFF_TABLE_DROP   2
#define DB_DIFF_TABLE_SCHEMA 3
#define DB_DIFF_INDEX_ADD    4
#define DB_DIFF_INDEX_DROP   5
#define DB_DIFF_ROW_INSERT   6
#define DB_DIFF_ROW_DELETE   7
#define DB_DIFF_ROW_UPDATE   8

typedef struct db_branch_info {
    const char *name;
    const char *parent;
    int         parent_is_snapshot;
    uint64_t    fork_txid;
    uint64_t    created_at_ms;
} db_branch_info;

typedef struct db_snapshot_info {
    const char *name;
    const char *source_branch;
    uint64_t    txid;
    uint64_t    created_at_ms;
} db_snapshot_info;

typedef struct db_sweep_stats {
    uint64_t branches_scanned;
    uint64_t snapshots_scanned;
    uint64_t live_segs;
    uint64_t segs_deleted;
    uint64_t heads_deleted;
    uint64_t segs_kept_grace;
    uint64_t segs_dropped_live;
} db_sweep_stats;

typedef struct db_diff_entry {
    int            kind;        /* DB_DIFF_* */
    uint32_t       table_id;    /* table_id (or index_id for INDEX_ADD/DROP) */
    int64_t        rowid;       /* rowid for ROW_* entries, 0 for schema entries */
    const char    *name;        /* table or index name (NUL-terminated) */
    const uint8_t *old_bytes;   /* old SQLite record or schema/SQL bytes (NULL if none) */
    size_t         old_len;
    const uint8_t *new_bytes;   /* new SQLite record or schema/SQL bytes (NULL if none) */
    size_t         new_len;
} db_diff_entry;

typedef struct db_diff_stats {
    uint64_t entry_count;
    uint64_t subtrees_pruned;   /* unchanged (pid, txid) subtrees skipped with 0 GETs */
    uint64_t pages_loaded;      /* B+Tree nodes fetched from object storage / cache */
} db_diff_stats;

typedef int (*db_branch_list_cb)(void *user_data, const db_branch_info *info);
typedef int (*db_snapshot_list_cb)(void *user_data, const db_snapshot_info *info);
typedef int (*db_diff_cb)(void *user_data, const db_diff_entry *entry);

/* Open a standalone object-backed engine targeted at a specific branch or immutable snapshot.
 * `ref_name == NULL || ref_name[0] == '\0'` with `ref_kind == DB_REF_BRANCH` opens "main".
 * Opening `DB_REF_SNAPSHOT` automatically opens read-only. */
int db_engine_open_object_ex(
    const char *prefix,
    const db_object_store_ops *ops,
    void *ops_ctx,
    int take_ownership,
    const char *cache_dir,
    uint64_t cache_mb,
    uint64_t chunk_pages,
    int ref_kind,
    const char *ref_name,
    int flags,
    db_engine **out_engine
);

/* Create a new persistent branch `new_name` from `src_name` (or current ref if `src_name == NULL`). */
int db_engine_branch_create(db_engine *engine,
                            const char *new_name,
                            int src_ref_kind,
                            const char *src_name);

/* Delete a persistent branch (cannot delete "main"). Queues its segments & head for grace-TTL sweep. */
int db_engine_branch_delete(db_engine *engine, const char *name);

/* List all branches ("main" first, then registered branches). Return non-zero from `cb` to stop early. */
int db_engine_branch_list(db_engine *engine, db_branch_list_cb cb, void *user_data);

/* Reset `target_branch` (NULL or "main" for main) to the state of `(src_ref_kind, src_name)`.
 * Monotonically advances `txid` and schema epochs so remote readers & SSI writers sync safely. */
int db_engine_branch_reset(db_engine *engine,
                           const char *target_branch,
                           int src_ref_kind,
                           const char *src_name);

/* Promote `src_branch` onto `target_branch` (NULL or "main" for main).
 * `flags == DB_PROMOTE_FAST_FORWARD (0)` requires `target_branch` not to have diverged since
 * `src_branch` forked (returns DB_CONFLICT otherwise). `flags == DB_PROMOTE_FORCE (1)` overwrites via CAS. */
int db_engine_branch_promote(db_engine *engine,
                             const char *src_branch,
                             const char *target_branch,
                             int flags);

/* Create an immutable named snapshot from `src_branch` (NULL = current branch). */
int db_engine_snapshot_create(db_engine *engine,
                              const char *snap_name,
                              const char *src_branch);

/* Delete a named snapshot. Queues its segments & head for grace-TTL sweep. */
int db_engine_snapshot_delete(db_engine *engine, const char *snap_name);

/* List all registered immutable snapshots. Return non-zero from `cb` to stop early. */
int db_engine_snapshot_list(db_engine *engine, db_snapshot_list_cb cb, void *user_data);

/* Compute O(changed-pages) structural diff from `(a_ref_kind, a_name)` to `(b_ref_kind, b_name)`.
 * Streams every schema/row change to `cb` (may be NULL to collect stats only). */
int db_engine_diff(db_engine *engine,
                   int a_ref_kind, const char *a_name,
                   int b_ref_kind, const char *b_name,
                   int flags,
                   db_diff_cb cb, void *user_data,
                   db_diff_stats *out_stats);

/* =========================================================================
 * Pinned-Root MVCC Diff & Snapshot Read API (Delta-over-MVCC IVM)
 *
 * Works across :memory:, POSIX CoW, and S3/R2 object storage without needing
 * named branches or snapshots.
 * ========================================================================= */

typedef struct db_root_pin db_root_pin;

/* Wait-free pin of the engine's current committed `DbRoot` snapshot (GC/VACUUM safe). */
int db_engine_pin_current_root(db_engine *engine, db_root_pin **out_pin);
uint64_t db_root_pin_txid(const db_root_pin *pin);
uint64_t db_root_pin_lineage(const db_root_pin *pin);
void db_root_pin_release(db_root_pin *pin);

/* Compute O(changed-pages) CoW B+Tree structural diff between two pinned roots (`pin_a -> pin_b`). */
int db_engine_diff_pins(db_engine *engine,
                        const db_root_pin *pin_a,
                        const db_root_pin *pin_b,
                        int flags,
                        db_diff_cb cb, void *user_data,
                        db_diff_stats *out_stats);

/* Open a read-only `db_conn` whose active transaction is pinned directly to `pin`.
 * Call `db_conn_close(conn)` when done; remains valid even if `pin` is released earlier. */
int db_conn_open_pinned(db_engine *engine,
                        db_worker *worker,
                        const db_root_pin *pin,
                        db_conn **out_conn);

/* Diff an active read-write transaction's staged writes against its base snapshot
 * before `db_commit`. Filters to `table_names[0..table_count)` when `table_count > 0`
 * (or emits all dirty user tables when `table_count == 0`). */
int db_tx_diff_watched(db_conn *conn,
                       const char *const *table_names,
                       size_t table_count,
                       db_diff_cb cb, void *user_data,
                       db_diff_stats *out_stats);

/* Branch-safe two-phase GC sweep across "main" + all registered branches & snapshots.
 * `grace_ttl_ms < 0` uses the registry default (15 min); `>= 0` overrides the grace window
 * (`0` sweeps immediately when caller guarantees no concurrent `create_branch` / remote readers). */
int db_engine_sweep_objects(db_engine *engine,
                            int64_t grace_ttl_ms,
                            db_sweep_stats *out_stats);

/* =========================================================================
 * Storage-Agnostic Logical Replication & Structured CDC API
 *
 * Works identically regardless of underlying storage backend (NVMe POSIX CoW,
 * S3/R2/mem:// object storage, :memory:, and WASM). Replication metadata,
 * slots, schema history, and CRC32-verified transaction chunks live inside
 * hidden CoW B+Trees (`__mvcc_repl_*`) within `DbRoot`, committed atomically
 * with user transactions and gated by a zero-overhead `repl_active` flag
 * when no replication slots exist.
 *
 * Consumers never have to parse SQL: every DDL event is decoded into typed C
 * structs (`db_repl_ddl_event`, `db_repl_table_schema`, `db_repl_col_def`,
 * `db_repl_index_col`), and every batch is self-describing and offline-decodable.
 * ========================================================================= */

/* Row operation codes (`db_repl_row_event.op`) */
#define DB_REPL_OP_INSERT  1
#define DB_REPL_OP_UPDATE  2
#define DB_REPL_OP_DELETE  3

/* Structured DDL kinds (`db_repl_ddl_event.kind`) */
#define DB_REPL_DDL_CREATE_TABLE         1
#define DB_REPL_DDL_DROP_TABLE           2
#define DB_REPL_DDL_ALTER_ADD_COLUMN     3
#define DB_REPL_DDL_ALTER_RENAME_COLUMN  4
#define DB_REPL_DDL_ALTER_RENAME_TABLE   5
#define DB_REPL_DDL_CREATE_INDEX         6
#define DB_REPL_DDL_DROP_INDEX           7
#define DB_REPL_DDL_CREATE_VIEW          8
#define DB_REPL_DDL_DROP_VIEW            9
#define DB_REPL_DDL_CREATE_TRIGGER      10
#define DB_REPL_DDL_DROP_TRIGGER        11
#define DB_REPL_DDL_ALTER_TABLE         12
#define DB_REPL_DDL_CREATE_TYPE         13
#define DB_REPL_DDL_DROP_TYPE           14
#define DB_REPL_DDL_ALTER_TYPE          15

/* Column affinity values (`db_repl_col_def.affinity`) */
#define DB_REPL_AFF_BLOB     0
#define DB_REPL_AFF_TEXT     1
#define DB_REPL_AFF_NUMERIC  2
#define DB_REPL_AFF_INTEGER  3
#define DB_REPL_AFF_REAL     4
#define DB_REPL_AFF_NONE     5

/* Generated column kinds (`db_repl_col_def.gen_kind`) */
#define DB_REPL_GEN_NONE     0
#define DB_REPL_GEN_VIRTUAL  1
#define DB_REPL_GEN_STORED   2

/* Batch header flags (`db_repl_batch_flags`) */
#define DB_REPL_BATCH_SNAPSHOT      0x0001
#define DB_REPL_BATCH_SNAPSHOT_DONE 0x0002

/* Slot option flags (`db_repl_slot_opts.flags`) */
#define DB_REPL_SLOT_INCLUDE_INDEXES   0x0001
#define DB_REPL_SLOT_INCLUDE_VIEWS     0x0002
#define DB_REPL_SLOT_INCLUDE_TRIGGERS  0x0004
#define DB_REPL_SLOT_INCLUDE_ALL_DDL   0x0007

/* Read option flags (`db_repl_read_opts.flags` & `db_repl_durable_lsn`) */
#define DB_REPL_READ_STRICT_SYNCED     0x0001

/* Apply option flags (`db_repl_apply_opts.flags`) */
#define DB_REPL_APPLY_SKIP_DDL         0x0001
#define DB_REPL_APPLY_ALLOW_CASCADE    0x0002

typedef struct db_repl_batch    db_repl_batch;
typedef struct db_repl_snapshot db_repl_snapshot;

typedef struct db_repl_val {
    int            type;    /* SQLITE_INTEGER/FLOAT/TEXT/BLOB/NULL */
    uint8_t        subtype; /* DB_SUBTYPE_* (0=none, 'B'=BOOL, 'U'=UUID, 'J'=JSON, 'b'=JSONB, 'E'=ENUM, 'A'=ARRAY) */
    int64_t        i;
    double         f;
    const uint8_t *data;   /* NUL-terminated for SQLITE_TEXT; raw bytes for SQLITE_BLOB */
    uint64_t       len;
} db_repl_val;

typedef struct db_repl_col_def {
    const char  *name;
    const char  *declared_type;
    uint8_t      affinity;         /* DB_REPL_AFF_* */
    uint8_t      collation;        /* 0=BINARY, 1=NOCASE, 2=RTRIM */
    uint8_t      not_null;
    uint8_t      is_pk;
    uint8_t      is_int_pk;
    uint8_t      autoincrement;
    uint8_t      is_unique;
    uint8_t      pk_ordinal;       /* 1-based ordinal in PRIMARY KEY, 0 if not PK */
    uint8_t      gen_kind;         /* DB_REPL_GEN_* */
    uint8_t      has_default;
    uint8_t      has_default_val;  /* 1 if constant default decoded in `default_val` */
    const char  *default_sql;
    db_repl_val  default_val;
} db_repl_col_def;

typedef struct db_repl_table_schema {
    uint32_t               table_id;
    uint64_t               table_epoch;
    const char            *table_name;
    const char            *sql;
    uint8_t                without_rowid;
    uint8_t                is_strict;
    int32_t                int_pk_col;   /* >= 0 if INTEGER PRIMARY KEY alias col, else -1 */
    uint32_t               ncols;
    const db_repl_col_def *cols;
} db_repl_table_schema;

typedef struct db_repl_index_col {
    const char *col_name;
    int32_t     col_idx;
    uint8_t     desc;
    uint8_t     collation;
} db_repl_index_col;

typedef struct db_repl_ddl_event {
    uint8_t                     kind;            /* DB_REPL_DDL_* */
    uint32_t                    table_id;
    uint64_t                    old_table_epoch;
    uint64_t                    new_table_epoch;
    uint32_t                    old_table_id;    /* populated on ALTER_RENAME_TABLE */
    const char                 *object_name;     /* table / index / view / trigger / column name */
    const char                 *old_name;        /* populated on RENAME_COLUMN / RENAME_TABLE */
    const char                 *new_name;        /* populated on RENAME_COLUMN / RENAME_TABLE */
    const char                 *table_name;      /* target table name */
    const char                 *sql;             /* original SQL (reference / replay) */
    const char                 *select_sql;      /* populated on CREATE_VIEW */
    uint32_t                    col_index;       /* populated on ALTER_ADD/RENAME_COLUMN */
    uint8_t                     is_unique;       /* populated on CREATE_INDEX */
    uint8_t                     timing;          /* 0=BEFORE, 1=AFTER (CREATE_TRIGGER) */
    uint8_t                     event;           /* 0=INSERT, 1=UPDATE, 2=DELETE (CREATE_TRIGGER) */
    uint32_t                    n_index_cols;    /* populated on CREATE_INDEX */
    const db_repl_index_col    *index_cols;
    const db_repl_table_schema *schema;          /* new schema on CREATE/ALTER TABLE */
} db_repl_ddl_event;

typedef struct db_repl_row_event {
    uint8_t                     op;        /* DB_REPL_OP_INSERT / UPDATE / DELETE */
    int64_t                     rowid;
    const db_repl_table_schema *schema;
    uint32_t                    ncols;     /* after-image column count (0 on DELETE) */
    const db_repl_val          *cols;      /* after-image values (NULL on DELETE) */
    uint32_t                    n_old_pk;  /* >0 ONLY on DELETE or PK-changing UPDATE of non-IPK/WITHOUT ROWID tables */
    const db_repl_val          *old_pk;
} db_repl_row_event;

typedef struct db_repl_callbacks {
    int (*on_begin)(void *user_data, const uint8_t db_id[16], uint64_t lsn,
                    uint64_t origin_id, uint32_t flags);
    int (*on_ddl)(void *user_data, const db_repl_ddl_event *ev);
    int (*on_row)(void *user_data, const db_repl_row_event *ev);
    int (*on_truncate)(void *user_data, const db_repl_table_schema *schema);
    int (*on_commit)(void *user_data, uint64_t lsn);
} db_repl_callbacks;

typedef struct db_repl_slot_opts {
    uint32_t flags;   /* DB_REPL_SLOT_INCLUDE_* (0 defaults to DB_REPL_SLOT_INCLUDE_ALL_DDL) */
} db_repl_slot_opts;

typedef struct db_repl_slot_info {
    uint8_t  db_id[16];
    uint64_t snapshot_lsn;
    uint64_t confirmed_lsn;
    uint32_t flags;
} db_repl_slot_info;

typedef struct db_repl_read_opts {
    uint32_t flags;      /* 0 or DB_REPL_READ_STRICT_SYNCED */
    uint64_t max_bytes;  /* soft batch budget in bytes (0 = 1 MiB default) */
} db_repl_read_opts;

typedef struct db_repl_apply_opts {
    uint32_t flags;      /* DB_REPL_APPLY_* */
    uint64_t origin_id;  /* non-zero overrides transaction origin_id when cascading */
} db_repl_apply_opts;

/* Publisher durability & identity */
uint64_t db_repl_durable_lsn(db_engine *engine, uint32_t flags);
int      db_repl_db_id(db_engine *engine, uint8_t out_db_id[16]);

/* Replication slot lifecycle & log retention */
int db_repl_slot_create(db_engine *engine, const char *name,
                        const db_repl_slot_opts *opts, db_repl_slot_info *out_info);
int db_repl_slot_get(db_engine *engine, const char *name, db_repl_slot_info *out_info);
int db_repl_slot_drop(db_engine *engine, const char *name);
int db_repl_slot_advance(db_engine *engine, const char *name, uint64_t confirmed_lsn);
int db_repl_prune(db_engine *engine, uint64_t *out_deleted_entries);

/* Consistent wait-free MVCC snapshot backfill */
int      db_repl_snapshot_open(db_engine *engine, const char *slot_name,
                               db_repl_snapshot **out_snap);
uint64_t db_repl_snapshot_lsn(const db_repl_snapshot *snap);
int      db_repl_snapshot_next_batch(db_repl_snapshot *snap, uint64_t max_bytes,
                                     db_repl_batch **out_batch);
void     db_repl_snapshot_close(db_repl_snapshot *snap);

/* Incremental self-describing batch reader */
int            db_repl_read(db_engine *engine, uint64_t after_lsn,
                            const db_repl_read_opts *opts, db_repl_batch **out_batch);
void           db_repl_batch_free(db_repl_batch *batch);
const uint8_t *db_repl_batch_data(const db_repl_batch *batch, uint64_t *out_len);
uint64_t       db_repl_batch_first_lsn(const db_repl_batch *batch);
uint64_t       db_repl_batch_last_lsn(const db_repl_batch *batch);
uint16_t       db_repl_batch_flags(const db_repl_batch *batch);
int            db_repl_batch_has_more(const db_repl_batch *batch);

/* 100% offline structured CDC decoder (requires no open db_engine) */
int db_repl_decode(const uint8_t *data, uint64_t len,
                   const db_repl_callbacks *cbs, void *user_data);

/* Atomic idempotent applier (cross-storage NVMe <-> S3/object <-> :memory:) */
int db_repl_apply(db_engine *engine, const uint8_t *data, uint64_t len,
                  const db_repl_apply_opts *opts, uint64_t *out_applied_lsn);
int db_repl_applied_lsn(db_engine *engine, const uint8_t source_db_id[16], uint64_t *out_lsn);

#ifdef __cplusplus
}
#endif

#endif /* MVCC_SQLITE_H */
