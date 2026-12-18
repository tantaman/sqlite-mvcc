# Makefile for Lang-maker MVCC SQLite (Bedrock SQL engine and storage, C ABI, CLI and sanitizers)

UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)

CC      := clang
AR      := ar
BUILD_DIR    := build
OPT_CFLAGS := -O2
LTO_FLAG   :=
CPU_CFLAGS :=
BEDROCK_CPU_FLAG :=
PGO_CFLAGS :=
PGO_LDFLAGS :=
BEDROCK_PGO_FLAG :=
PGO_RAW_DIR  := $(CURDIR)/$(BUILD_DIR)/pgo/raw
PGO_PROFDATA := $(CURDIR)/$(BUILD_DIR)/pgo/merged.profdata

ifeq ($(UNAME_S),Darwin)
  LLVM_PROFDATA := xcrun llvm-profdata
else
  LLVM_PROFDATA := llvm-profdata
endif

ifeq ($(PGO),gen)
  PGO_CFLAGS       := -fprofile-generate=$(PGO_RAW_DIR)
  PGO_LDFLAGS      := -fprofile-generate=$(PGO_RAW_DIR)
  BEDROCK_PGO_FLAG := --pgo-generate=$(PGO_RAW_DIR)
else ifeq ($(PGO),use)
  PGO_CFLAGS       := -fprofile-use=$(PGO_PROFDATA) -Wno-profile-instr-unprofiled -Wno-profile-instr-out-of-date -Wno-backend-plugin
  PGO_LDFLAGS      := -fprofile-use=$(PGO_PROFDATA) -Wno-backend-plugin
  BEDROCK_PGO_FLAG := --pgo-use=$(PGO_PROFDATA)
endif

ifdef NATIVE
  OPT_CFLAGS := -O3
  BEDROCK_CPU_FLAG := --march native
  ifeq ($(UNAME_M),arm64)
    CPU_CFLAGS := -mcpu=native
  else ifeq ($(UNAME_M),aarch64)
    CPU_CFLAGS := -mcpu=native
  else
    CPU_CFLAGS := -march=native
  endif
endif

ifdef LTO
  ifeq ($(LTO),full)
    LTO_FLAG := -flto
    BEDROCK_LTO_FLAG := --lto=full
  else
    LTO_FLAG := -flto=thin
    BEDROCK_LTO_FLAG := --lto=thin
  endif
endif

CFLAGS  := $(OPT_CFLAGS) $(CPU_CFLAGS) $(LTO_FLAG) $(PGO_CFLAGS) -std=c11 -Wall -Wextra -Wno-unused-parameter -Iinclude

ifdef LTO
  CORE_OBJ   := $(BUILD_DIR)/sqlite_core.a
  ENGINE_OBJ := $(BUILD_DIR)/sqlite_engine.a
else
  CORE_OBJ   := $(BUILD_DIR)/sqlite_core.o
  ENGINE_OBJ := $(BUILD_DIR)/sqlite_engine.o
endif
CORE_HDR     := $(BUILD_DIR)/sqlite_core.h
CORE_AUDIT   := $(BUILD_DIR)/sqlite_core.audit
C_API_OBJ    := $(BUILD_DIR)/c_api.o
ENGINE_AUDIT := $(BUILD_DIR)/sqlite_engine.audit
EXT_TEST_OBJ := $(BUILD_DIR)/ext_test.o
BEDROCK_CORE_FLAGS ?= $(BEDROCK_BUILD_FLAGS)
BEDROCK_ENGINE_FLAGS ?= $(BEDROCK_BUILD_FLAGS)
STATIC_LIB   := $(BUILD_DIR)/libsqlite_mvcc.a
CLI_BIN      := $(BUILD_DIR)/sqlite-mvcc
DAEMON_BIN   := $(BUILD_DIR)/sqlite-mvccd
DAEMON_PROTO_SRCS := daemon/baton.rkt daemon/http.rkt daemon/json.rkt daemon/bridge.rkt
DAEMON_PROTO_OBJ  := $(BUILD_DIR)/daemon_proto.o
DAEMON_PROTO_HDR  := $(BUILD_DIR)/daemon_proto.h
DAEMON_PROTO_AUDIT := $(BUILD_DIR)/daemon_proto.audit
DAEMON_CORE_OBJ   := $(BUILD_DIR)/daemon_core.o
DAEMON_HTTP_OBJ   := $(BUILD_DIR)/daemon_http_server.o
DAEMON_LIB        := $(BUILD_DIR)/libsqlite_mvccd.a

# Raft Write-Back `db_object_store_ops` Tier (`raft/`)
RAFT_BEDROCK_SRCS := raft/types.rkt raft/codec.rkt raft/consensus.rkt raft/tier.rkt raft/bridge.rkt
RAFT_CORE_OBJ     := $(BUILD_DIR)/raft_core.o
RAFT_CORE_HDR     := $(BUILD_DIR)/raft_core.h
RAFT_CORE_AUDIT   := $(BUILD_DIR)/raft_core.audit
RAFT_RUNTIME_OBJ  := $(BUILD_DIR)/raft_runtime.o
RAFT_TLS_OBJ      := $(BUILD_DIR)/raft_tls.o
RAFT_S3_HTTP_OBJ  := $(BUILD_DIR)/raft_s3_http.o
RAFT_LIB          := $(BUILD_DIR)/libmvcc_raft.a

ifeq ($(UNAME_S),Darwin)
  SHARED_LIB     := $(BUILD_DIR)/libsqlite_mvcc.dylib
  SHARED_LDFLAGS := -dynamiclib -install_name @rpath/libsqlite_mvcc.dylib
  EXTRA_LDFLAGS  := -lpthread -lm
else
  SHARED_LIB     := $(BUILD_DIR)/libsqlite_mvcc.so
  SHARED_LDFLAGS := -shared -Wl,-soname,libsqlite_mvcc.so
  EXTRA_LDFLAGS  := -lpthread -lm -ldl
endif

LDFLAGS := $(LTO_FLAG) $(PGO_LDFLAGS) $(EXTRA_LDFLAGS)
LINK_CFLAGS := $(OPT_CFLAGS) $(CPU_CFLAGS) $(LTO_FLAG) $(PGO_CFLAGS)

TSAN_DIR         := $(BUILD_DIR)/tsan
TSAN_CORE_OBJ    := $(TSAN_DIR)/sqlite_core.o
TSAN_CORE_HDR    := $(TSAN_DIR)/sqlite_core.h
TSAN_C_API_OBJ   := $(TSAN_DIR)/c_api.o
TSAN_ENGINE_OBJ  := $(TSAN_DIR)/sqlite_engine.o
TSAN_STATIC_LIB  := $(TSAN_DIR)/libsqlite_mvcc.a
TSAN_CFLAGS      := -O2 -g -fno-omit-frame-pointer -fsanitize=thread -std=c11 -Wall -Wextra -Wno-unused-parameter -Iinclude -I$(TSAN_DIR)

ASAN_DIR         := $(BUILD_DIR)/asan
ASAN_CORE_OBJ    := $(ASAN_DIR)/sqlite_core.o
ASAN_CORE_HDR    := $(ASAN_DIR)/sqlite_core.h
ASAN_C_API_OBJ   := $(ASAN_DIR)/c_api.o
ASAN_ENGINE_OBJ  := $(ASAN_DIR)/sqlite_engine.o
ASAN_STATIC_LIB  := $(ASAN_DIR)/libsqlite_mvcc.a
ASAN_CFLAGS      := -O2 -g -fno-omit-frame-pointer -fsanitize=address -std=c11 -Wall -Wextra -Wno-unused-parameter -Iinclude -I$(ASAN_DIR)

UBSAN_DIR        := $(BUILD_DIR)/ubsan
UBSAN_CORE_OBJ   := $(UBSAN_DIR)/sqlite_core.o
UBSAN_CORE_HDR   := $(UBSAN_DIR)/sqlite_core.h
UBSAN_C_API_OBJ  := $(UBSAN_DIR)/c_api.o
UBSAN_ENGINE_OBJ := $(UBSAN_DIR)/sqlite_engine.o
UBSAN_STATIC_LIB := $(UBSAN_DIR)/libsqlite_mvcc.a
UBSAN_CFLAGS     := -O2 -g -fno-omit-frame-pointer -fsanitize=undefined -fno-sanitize-recover=undefined -std=c11 -Wall -Wextra -Wno-unused-parameter -Iinclude -I$(UBSAN_DIR)

FUZZER_DIR       := $(BUILD_DIR)/fuzzer
FUZZER_CORE_OBJ  := $(FUZZER_DIR)/sqlite_core.o
FUZZER_CORE_HDR  := $(FUZZER_DIR)/sqlite_core.h
FUZZER_C_API_OBJ := $(FUZZER_DIR)/c_api.o
FUZZER_ENGINE_OBJ:= $(FUZZER_DIR)/sqlite_engine.o
FUZZER_STATIC_LIB:= $(FUZZER_DIR)/libsqlite_mvcc.a
FUZZER_CFLAGS    := -O2 -g -fno-omit-frame-pointer -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=undefined -std=c11 -Wall -Wextra -Wno-unused-parameter -Iinclude -I$(FUZZER_DIR)

ENGINE_SRCS := sqlite/engine/engine.rkt $(wildcard sqlite/engine/*.brk)
EXT_SRCS := bedrock/std/vec.rkt sqlite/sql-cell.rkt sqlite/bytes.rkt sqlite/sql-text.rkt sqlite/decimal.rkt sqlite/decimal-exact.rkt sqlite/decimal-tables.rkt \
            sqlite/decimal-api.rkt $(wildcard sqlite/ext-*.rkt) sqlite/c_mem.c sqlite/s3_store.c sqlite/s3_store.h
BEDROCK_SRCS := sqlite/core_bridge.rkt bedrock/std/cstring.rkt bedrock/std/optional-box.rkt $(EXT_SRCS) \
                sqlite/value.rkt \
                sqlite/format.rkt \
                sqlite/cow-format.rkt \
                sqlite/branch-format.rkt \
                sqlite/page-cache.rkt \
                sqlite/btree.rkt \
                sqlite/key-codec.rkt \
                sqlite/kbtree.rkt \
                sqlite/storage-io.rkt \
                sqlite/cow-pager.rkt \
                sqlite/log-index.rkt \
                sqlite/repl-format.rkt \
                sqlite/mvcc.rkt \
                sqlite/fts.rkt \
                sqlite/vec.rkt \
                sqlite/vec-ivf.rkt \
                sqlite/branch.rkt \
                sqlite/aggregate.rkt \
                sqlite/aggregate-scan.rkt \
                sqlite/volcano-expr.rkt \
                sqlite/volcano.rkt \
                bedrock/std/hashmap.rkt \
                bedrock/std/sync.rkt \
                bedrock/std/fiber.rkt \
                bedrock/std/bytes-sugar.rkt \
                bedrock/std/sys.rkt \
                sqlite/funcs.rkt \
                sqlite/rewrite.rkt \
                sqlite/grammar.rkt \
                sqlite/sql-lexer-safe.rkt \
                sqlite/sql-rename.rkt \
                sqlite/sql-point.rkt \
                sqlite/sql-parameters.rkt \
                sqlite/sql-builtin.rkt \
                sqlite/sql-prepare.rkt \
                sqlite/sql-eval.rkt \
                sqlite/sql-expr-eval.rkt \
                sqlite/sql-tree.rkt \
                sqlite/sql-collation.rkt \
                sqlite/sql-alter.rkt \
                sqlite/sql-reopen.rkt \
                sqlite/sql-ddl.rkt \
                sqlite/sql-ddl-engine.rkt \
                sqlite/sql-schema.rkt \
                sqlite/sql-index.rkt \
                sqlite/sql-bind.rkt \
                sqlite/sql-table.rkt \
                sqlite/sql-catalog.rkt \
                sqlite/sql-resolve.rkt \
                sqlite/sql-syntax.rkt \
                sqlite/sql-backup.rkt \
                sqlite/sql-stats.rkt \
                sqlite/sql-write-scan.rkt \
                sqlite/sql-write-ddl.rkt \
                sqlite/sql-write-update.rkt \
                sqlite/sql-write-insert.rkt \
                sqlite/sql-write-select.rkt \
                sqlite/sql-write-values.rkt \
                sqlite/sql-write-candidate.rkt \
                sqlite/sql-write-unique.rkt \
                sqlite/sql-write-fk.rkt \
                sqlite/sql-integrity.rkt \
                sqlite/sql-integrity-packed.rkt \
                sqlite/sql-write-trigger.rkt \
                sqlite/sql-write-plan.rkt \
                sqlite/sql-write-returning.rkt \
                sqlite/sql-write-index.rkt \
                sqlite/sql-write-target.rkt \
                sqlite/sql-write-cascade.rkt \
                sqlite/sql-write-rows.rkt \
                sqlite/sql-write-check.rkt \
                sqlite/sql-write-batch.rkt \
                sqlite/sql-write-rowid.rkt \
                sqlite/sql-write-bulk.rkt \
                sqlite/sql-write-int.rkt \
                sqlite/sql-write-record.rkt \
                sqlite/sql-key-buffer.rkt \
                sqlite/sql-range.rkt \
                sqlite/sql-in.rkt \
                sqlite/sql-queue.rkt \
                sqlite/sql-cte.rkt \
                sqlite/sql-cte-plan.rkt \
                sqlite/sql-exec-cache.rkt \
                sqlite/sql-exists.rkt \
                sqlite/sql-scope.rkt \
                sqlite/sql-repl-codec.rkt \
                sqlite/sql-join-scratch.rkt \
                sqlite/sql-value-cache.rkt \
                sqlite/sql-results.rkt \
                sqlite/sql-result-columns.rkt \
                sqlite/sql-rows.rkt \
                sqlite/sql-order.rkt \
                sqlite/sql-window.rkt \
                sqlite/sql-aggregate.rkt \
                sqlite/sql-aggregate-scan.rkt \
                sqlite/sql-aggregate-groups.rkt \
                sqlite/sql-aggregate-plan.rkt \
                sqlite/sql-aggregate-product.rkt \
                sqlite/sql-aggregate-window.rkt \
                sqlite/sql-aggregate-callbacks.rkt \
                sqlite/sql-aggregate-expressions.rkt \
                sqlite/sql-agg-exec.rkt \
                sqlite/sql-functions.rkt \
                sqlite/sql-compile.rkt \
                sqlite/sql-plan-pipeline.rkt \
                sqlite/sql-plan-graph.rkt \
                sqlite/sql-plan-join.rkt \
                sqlite/sql-plan-steps.rkt \
                sqlite/sql-plan-select.rkt \
                sqlite/sql-plan-order.rkt \
                sqlite/sql-plan-expr.rkt \
                sqlite/sql-plan-source.rkt \
                sqlite/sql-plan-predicate.rkt \
                sqlite/sql-plan-terms.rkt \
                sqlite/sql-plan-index.rkt \
                sqlite/sql-plan-probe.rkt \
                sqlite/sql-plan-or.rkt \
                sqlite/sql-plan-base.rkt \
                sqlite/sql-plan-scan.rkt \
                sqlite/sql-plan-ordered.rkt \
                sqlite/sql-read-scan.rkt \
                sqlite/sql-plan-columns.rkt \
                sqlite/sql-stream.rkt \
                sqlite/sql-plan.rkt \
                sqlite/sql-plan-bind.rkt \
                sqlite/sql-volcano-plan.rkt \
                sqlite/sql-volcano-compile.rkt \
                sqlite/sql-scan-exec.rkt \
                sqlite/sql-exec-scans.rkt \
                sqlite/sql-control-plane.rkt \
                sqlite/sql-plan-meta.rkt \
                sqlite/sql-buffer.rkt \
                sqlite/sql-join.rkt \
                sqlite/sql-hash-join.rkt \
                sqlite/sql-uri.rkt \
                sqlite/sql-sets.rkt \
                sqlite/sql-scalar.rkt \
                sqlite/sql-parser-ast.rkt \
                sqlite/sql-parser.rkt \
                sqlite/sql-parser-ddl.rkt \
                sqlite/sql-library.rkt \
                sqlite/sql-pragma.rkt \
                sqlite/sql-explain.rkt \
                sqlite/sql-alter-rewrite.rkt \
                sqlite/sql-repl-decode.rkt \
                sqlite/sql-repl-engine.rkt \
                sqlite/sql-enums.rkt \
                sqlite/sql-rich-types.rkt \
                sqlite/sql-vec-funcs.rkt \
                sqlite/sql-fts-funcs.rkt \
                sqlite/sql-branch-helpers.rkt \
                sqlite/sql-branch-api.rkt \
                sqlite/sql-branch-merge.rkt \
                sqlite/sql-search-engine.rkt \
                sqlite/sql-search-sql.rkt \
                sqlite/sql-dml-engine.rkt \
                sqlite/sql-cte-exec.rkt \
                sqlite/sql-select-exec.rkt \
                sqlite/sql-stmt-exec.rkt \
                sqlite/sql-savepoints.rkt \
                sqlite/sql-worker.rkt \
                sqlite/s3-crypto.rkt \
                sqlite/s3-http.rkt \
                sqlite/s3-cache.rkt \
                sqlite/vm.rkt \
                sqlite/os-runtime.rkt

.PHONY: all dev pgo sqlite-core lib cli daemon test-daemon-server fuzz-daemon-libfuzzer wasm wasm-lib wasm-fast wasm-bench pages-site test-wasm-sqlite web cf-deploy volcano-bench bakeoff speedtest1 planner-bakeoff slt test-multiprocess test-production test-volcano test-s3 test-branching test-replication test-crash-torture test-power-loss test-drivers fuzz-diff fuzz-concurrent fuzz-libfuzzer test-sql-ext bench tsan asan ubsan clean

all: sqlite-core lib cli daemon

# Fast development build (-O1 for Bedrock LLVM IR and C API)
dev:
	$(MAKE) BEDROCK_BUILD_FLAGS="--dev" CFLAGS="-O1 -std=c11 -Wall -Wextra -Wno-unused-parameter -Iinclude" all

# Profile-Guided Optimization + LTO + native CPU tuning build (override with PGO_LTO=full)
PGO_LTO ?= thin
pgo:
	@rm -rf $(BUILD_DIR)/pgo $(BUILD_DIR)/sqlite_core.o $(BUILD_DIR)/sqlite_core.a $(BUILD_DIR)/c_api.o $(BUILD_DIR)/sqlite_engine.o $(BUILD_DIR)/sqlite_engine.a $(BUILD_DIR)/libsqlite_mvcc.a $(BUILD_DIR)/libsqlite_mvcc.dylib $(BUILD_DIR)/libsqlite_mvcc.so
	@mkdir -p $(PGO_RAW_DIR)
	$(MAKE) LTO=$(PGO_LTO) NATIVE=1 PGO=gen all bakeoff speedtest1 volcano-bench
	./$(BUILD_DIR)/speedtest1_mvcc --size 25 --testset main :memory: >/dev/null
	./$(BUILD_DIR)/speedtest1_mvcc --size 25 --testset cte :memory: >/dev/null
	./$(BUILD_DIR)/speedtest1_mvcc --size 25 --testset fp :memory: >/dev/null
	./$(BUILD_DIR)/speedtest1_mvcc --size 25 --testset parsenumber :memory: >/dev/null
	./$(BUILD_DIR)/bakeoff_mvcc --mem --scale 50 --speedtest --counted >/dev/null
	./$(BUILD_DIR)/volcano_bench --runs 1 --scale 25 >/dev/null
	$(LLVM_PROFDATA) merge -output=$(PGO_PROFDATA) $(PGO_RAW_DIR)/*.profraw
	@rm -f $(BUILD_DIR)/sqlite_core.o $(BUILD_DIR)/sqlite_core.a $(BUILD_DIR)/c_api.o $(BUILD_DIR)/sqlite_engine.o $(BUILD_DIR)/sqlite_engine.a $(BUILD_DIR)/libsqlite_mvcc.a $(BUILD_DIR)/libsqlite_mvcc.dylib $(BUILD_DIR)/libsqlite_mvcc.so
	$(MAKE) LTO=$(PGO_LTO) NATIVE=1 PGO=use all bakeoff speedtest1 volcano-bench

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

$(TSAN_DIR):
	@mkdir -p $(TSAN_DIR)

$(ASAN_DIR):
	@mkdir -p $(ASAN_DIR)

$(UBSAN_DIR):
	@mkdir -p $(UBSAN_DIR)

$(FUZZER_DIR):
	@mkdir -p $(FUZZER_DIR)

sqlite-core: $(CORE_OBJ)

$(CORE_OBJ): $(BEDROCK_SRCS) | $(BUILD_DIR)
	./bin/lang-maker build sqlite/core_bridge.rkt \
		-o $(CORE_OBJ) \
		--emit-h $(CORE_HDR) \
		--audit $(CORE_AUDIT) \
		--extra-c sqlite/c_mem.c \
		--extra-c sqlite/s3_store.c \
		$(BEDROCK_LTO_FLAG) \
		$(BEDROCK_CPU_FLAG) \
		$(BEDROCK_PGO_FLAG) \
		$(BEDROCK_CORE_FLAGS)

# Both roots link against the one epoch/worker runtime in sqlite_core.
$(ENGINE_OBJ): $(ENGINE_SRCS) | $(BUILD_DIR)
	./bin/lang-maker build sqlite/engine/engine.rkt \
		-o $@ --external-runtime --whole-program --audit $(ENGINE_AUDIT) \
		$(BEDROCK_LTO_FLAG) $(BEDROCK_CPU_FLAG) $(BEDROCK_PGO_FLAG) \
		$(BEDROCK_ENGINE_FLAGS)

$(CORE_HDR) $(CORE_AUDIT): $(CORE_OBJ)
	@test -f $@ || rm -f $(CORE_OBJ)

$(C_API_OBJ): sqlite/c_api.c include/mvcc_sqlite.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -fPIC -c sqlite/c_api.c -o $@

$(SHARED_LIB): $(C_API_OBJ) $(ENGINE_OBJ) $(CORE_OBJ)
ifdef LTO
ifeq ($(UNAME_S),Darwin)
	$(CC) $(SHARED_LDFLAGS) $(LINK_CFLAGS) \
		$(C_API_OBJ) -Wl,-force_load,$(ENGINE_OBJ) -Wl,-force_load,$(CORE_OBJ) $(LDFLAGS) -o $(SHARED_LIB)
else
	$(CC) $(SHARED_LDFLAGS) $(LINK_CFLAGS) \
		$(C_API_OBJ) -Wl,--whole-archive $(ENGINE_OBJ) $(CORE_OBJ) -Wl,--no-whole-archive $(LDFLAGS) -o $(SHARED_LIB)
endif
else
	$(CC) $(SHARED_LDFLAGS) \
		$(C_API_OBJ) $(ENGINE_OBJ) $(CORE_OBJ) $(LDFLAGS) -o $(SHARED_LIB)
endif

$(STATIC_LIB): $(C_API_OBJ) $(ENGINE_OBJ) $(CORE_OBJ)
	@rm -f $@
ifdef LTO
	@set -e; tmpdir=$$(mktemp -d "$(BUILD_DIR)/ar_merge.XXXXXX"); \
	  trap 'rm -rf "$$tmpdir"' EXIT; \
	  mkdir "$$tmpdir/engine"; \
	  (cd "$$tmpdir/engine" && $(AR) x "$(abspath $(ENGINE_OBJ))"); \
	  mv "$$tmpdir"/engine/*.o "$$tmpdir/sqlite_engine.o"; \
	  (cd "$$tmpdir" && $(AR) x "$(abspath $(CORE_OBJ))"); \
	  $(AR) rcs $@ $(C_API_OBJ) "$$tmpdir"/*.o
else
	$(AR) rcs $@ $^
endif

lib: $(SHARED_LIB) $(STATIC_LIB)

$(CLI_BIN): sqlite/cli.c include/mvcc_sqlite.h $(STATIC_LIB)
	$(CC) $(CFLAGS) sqlite/cli.c $(STATIC_LIB) $(LDFLAGS) -o $(CLI_BIN)

cli: $(CLI_BIN)

# Remote MVCC SQLite Daemon (`sqlite-mvccd`)
$(DAEMON_PROTO_OBJ): $(DAEMON_PROTO_SRCS) sqlite/bytes.rkt sqlite/s3-crypto.rkt sqlite/s3-http.rkt sqlite/ext-json-tree.rkt sqlite/ext-json-string.rkt | $(BUILD_DIR)
	./bin/lang-maker build daemon/bridge.rkt \
		-o $@ --external-runtime --whole-program \
		--emit-h $(DAEMON_PROTO_HDR) --audit $(DAEMON_PROTO_AUDIT) \
		$(BEDROCK_LTO_FLAG) $(BEDROCK_CPU_FLAG) $(BEDROCK_PGO_FLAG) \
		$(BEDROCK_CORE_FLAGS)

$(DAEMON_PROTO_HDR) $(DAEMON_PROTO_AUDIT): $(DAEMON_PROTO_OBJ)
	@test -f $@ || rm -f $(DAEMON_PROTO_OBJ)

$(DAEMON_CORE_OBJ): daemon/core.c daemon/core.h raft/raft_store.h include/mvcc_sqlite.h $(DAEMON_PROTO_HDR) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -Iraft -I$(BUILD_DIR) -c daemon/core.c -o $@

$(DAEMON_HTTP_OBJ): daemon/http_server.c daemon/http_server.h daemon/poller.h daemon/core.h raft/raft_store.h include/mvcc_sqlite.h $(DAEMON_PROTO_HDR) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -Iraft -I$(BUILD_DIR) -c daemon/http_server.c -o $@

$(DAEMON_LIB): $(DAEMON_CORE_OBJ) $(DAEMON_HTTP_OBJ) $(DAEMON_PROTO_OBJ)
	@rm -f $@
	$(AR) rcs $@ $^

$(DAEMON_BIN): daemon/main.c daemon/core.h daemon/http_server.h raft/raft_store.h $(DAEMON_LIB) $(RAFT_LIB) $(STATIC_LIB)
	$(CC) $(CFLAGS) -Iraft -I$(BUILD_DIR) daemon/main.c $(DAEMON_LIB) $(RAFT_LIB) $(STATIC_LIB) $(LDFLAGS) -o $@

daemon: $(DAEMON_BIN)

test-daemon-server: $(DAEMON_LIB) $(RAFT_LIB) $(STATIC_LIB) tests/test_daemon_server.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -Iraft -I$(BUILD_DIR) tests/test_daemon_server.c $(DAEMON_LIB) $(RAFT_LIB) $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_daemon_server

test-daemon-raft: $(DAEMON_LIB) $(RAFT_LIB) $(STATIC_LIB) tests/test_daemon_raft.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -Iraft -I$(BUILD_DIR) tests/test_daemon_raft.c $(DAEMON_LIB) $(RAFT_LIB) $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_daemon_raft

# Bedrock-Verified Raft Write-Back `db_object_store_ops` Tier
$(RAFT_CORE_OBJ): $(RAFT_BEDROCK_SRCS) sqlite/bytes.rkt sqlite/crc32.rkt | $(BUILD_DIR)
	./bin/lang-maker build raft/bridge.rkt \
		-o $@ --external-runtime --whole-program \
		--emit-h $(RAFT_CORE_HDR) --audit $(RAFT_CORE_AUDIT) \
		$(BEDROCK_LTO_FLAG) $(BEDROCK_CPU_FLAG) $(BEDROCK_PGO_FLAG) \
		$(BEDROCK_CORE_FLAGS)

$(RAFT_CORE_HDR) $(RAFT_CORE_AUDIT): $(RAFT_CORE_OBJ)
	@test -f $@ || rm -f $(RAFT_CORE_OBJ)

$(RAFT_RUNTIME_OBJ): raft/runtime.c raft/raft_store.h raft/tls.h daemon/poller.h include/mvcc_sqlite.h $(RAFT_CORE_HDR) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -I$(BUILD_DIR) -c raft/runtime.c -o $@

$(RAFT_TLS_OBJ): raft/tls.c raft/tls.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -Iraft -c raft/tls.c -o $@

$(RAFT_S3_HTTP_OBJ): raft/s3_http_client.c raft/raft_store.h include/mvcc_sqlite.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c raft/s3_http_client.c -o $@

$(RAFT_LIB): $(RAFT_CORE_OBJ) $(RAFT_RUNTIME_OBJ) $(RAFT_TLS_OBJ) $(RAFT_S3_HTTP_OBJ)
	@rm -f $@
	$(AR) rcs $@ $^

raft: $(RAFT_LIB)

test-raft: $(RAFT_LIB) $(STATIC_LIB) tests/test_raft_store.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -Iraft -I$(BUILD_DIR) tests/test_raft_store.c $(RAFT_LIB) $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_raft_store

$(TSAN_DIR)/raft_core.o: $(RAFT_BEDROCK_SRCS) | $(TSAN_DIR)
	./bin/lang-maker build raft/bridge.rkt \
		-o $@ --external-runtime --whole-program --sanitize=thread $(BEDROCK_CORE_FLAGS)

$(BUILD_DIR)/test_raft_store_tsan: $(TSAN_DIR)/raft_core.o $(RAFT_CORE_HDR) $(TSAN_STATIC_LIB) raft/runtime.c raft/tls.c raft/tls.h raft/s3_http_client.c raft/raft_store.h tests/test_raft_store.c | $(BUILD_DIR)
	$(CC) $(TSAN_CFLAGS) -Iraft -I$(BUILD_DIR) tests/test_raft_store.c raft/runtime.c raft/tls.c raft/s3_http_client.c $(TSAN_DIR)/raft_core.o $(TSAN_STATIC_LIB) $(LDFLAGS) -o $@

$(ASAN_DIR)/raft_core.o: $(RAFT_BEDROCK_SRCS) | $(ASAN_DIR)
	./bin/lang-maker build raft/bridge.rkt \
		-o $@ --external-runtime --whole-program --sanitize=address $(BEDROCK_CORE_FLAGS)

$(BUILD_DIR)/test_raft_store_asan: $(ASAN_DIR)/raft_core.o $(RAFT_CORE_HDR) $(ASAN_STATIC_LIB) raft/runtime.c raft/tls.c raft/tls.h raft/s3_http_client.c raft/raft_store.h tests/test_raft_store.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) -Iraft -I$(BUILD_DIR) tests/test_raft_store.c raft/runtime.c raft/tls.c raft/s3_http_client.c $(ASAN_DIR)/raft_core.o $(ASAN_STATIC_LIB) $(LDFLAGS) -o $@

.PHONY: raft raft-jepsen test-raft test-raft-asan test-raft-tsan test-daemon-raft test-daemon-raft-asan test-daemon-raft-tsan
test-raft-asan: $(BUILD_DIR)/test_raft_store_asan
test-raft-tsan: $(BUILD_DIR)/test_raft_store_tsan
test-daemon-raft-asan: $(BUILD_DIR)/test_daemon_raft_asan
test-daemon-raft-tsan: $(BUILD_DIR)/test_daemon_raft_tsan

$(BUILD_DIR)/raft-jepsen-s3: raft/jepsen_s3.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) raft/jepsen_s3.c $(LDFLAGS) -o $@

$(BUILD_DIR)/raft-jepsen-node: raft/jepsen_node.c raft/raft_store.h $(RAFT_LIB) $(STATIC_LIB) | $(BUILD_DIR)
	$(CC) $(CFLAGS) -Iraft -I$(BUILD_DIR) raft/jepsen_node.c $(RAFT_LIB) $(STATIC_LIB) $(LDFLAGS) -o $@

raft-jepsen: $(BUILD_DIR)/raft-jepsen-s3 $(BUILD_DIR)/raft-jepsen-node $(CLI_BIN)

# Head-to-head SQLite bake-off & official sqllogictest runners
# Baseline SQLite for the head-to-head benchmarks. Defaults to the system
# libsqlite3; point SQLITE_PREFIX at another install to pin the baseline, e.g.
#   make bakeoff speedtest1 SQLITE_PREFIX=$(brew --prefix sqlite)
ifdef SQLITE_PREFIX
  SQLITE_CFLAGS := -I$(SQLITE_PREFIX)/include
  SQLITE_LIBS   := -L$(SQLITE_PREFIX)/lib -Wl,-rpath,$(SQLITE_PREFIX)/lib -lsqlite3
else
  SQLITE_CFLAGS :=
  SQLITE_LIBS   := -lsqlite3
endif

bakeoff: $(STATIC_LIB) benchmarks/bakeoff.c | $(BUILD_DIR)
	$(CC) $(LINK_CFLAGS) -std=c11 -Wall -Wextra -Iinclude benchmarks/bakeoff.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/bakeoff_mvcc
	$(CC) -O2 -std=c11 -Wall -Wextra -DBAKEOFF_USE_SYSTEM_SQLITE $(SQLITE_CFLAGS) benchmarks/bakeoff.c $(SQLITE_LIBS) $(EXTRA_LDFLAGS) -o $(BUILD_DIR)/bakeoff_sqlite3

# SQLite's own, unmodified speedtest1.c (fetch it first, see benchmarks/README.md)
# built against both engines. benchmarks/speedtest1_shim.c supplies the few
# non-core entry points speedtest1 calls (clock VFS, status counters).
speedtest1: $(STATIC_LIB) benchmarks/upstream/speedtest1.c benchmarks/speedtest1_shim.c | $(BUILD_DIR)
	$(CC) $(LINK_CFLAGS) $(SQLITE_CFLAGS) benchmarks/upstream/speedtest1.c benchmarks/speedtest1_shim.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/speedtest1_mvcc
	$(CC) -O2 $(SQLITE_CFLAGS) benchmarks/upstream/speedtest1.c $(SQLITE_LIBS) $(EXTRA_LDFLAGS) -o $(BUILD_DIR)/speedtest1_sqlite3

planner-bakeoff: $(STATIC_LIB) benchmarks/planner_bakeoff.c | $(BUILD_DIR)
	$(CC) $(LINK_CFLAGS) -std=c11 -Wall -Wextra -Iinclude benchmarks/planner_bakeoff.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/planner_mvcc
	$(CC) -O2 -std=c11 -Wall -Wextra -DPLANNER_USE_SYSTEM_SQLITE $(SQLITE_CFLAGS) benchmarks/planner_bakeoff.c $(SQLITE_LIBS) $(EXTRA_LDFLAGS) -o $(BUILD_DIR)/planner_sqlite3

slt: $(STATIC_LIB) benchmarks/slt_runner.c | $(BUILD_DIR)
	$(CC) $(LINK_CFLAGS) -std=c11 -Wall -Wextra -Iinclude benchmarks/slt_runner.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/slt_mvcc
	$(CC) -O2 -std=c11 -Wall -Wextra -DSLT_USE_SYSTEM_SQLITE $(SQLITE_CFLAGS) benchmarks/slt_runner.c $(SQLITE_LIBS) $(EXTRA_LDFLAGS) -o $(BUILD_DIR)/slt_sqlite3

test-multiprocess: $(STATIC_LIB) tests/test_multiprocess.c | $(BUILD_DIR)
	$(CC) -O2 -std=c11 -Wall -Wextra -Iinclude tests/test_multiprocess.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_multiprocess

test-production: $(STATIC_LIB) tests/test_production.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) tests/test_production.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_production

.PHONY: test-correctness
test-correctness: $(STATIC_LIB) tests/test_correctness_fixes.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) tests/test_correctness_fixes.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_correctness_fixes

test-volcano: $(STATIC_LIB) tests/test_volcano.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) tests/test_volcano.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_volcano

test-s3: $(STATIC_LIB) tests/test_s3_backend.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) tests/test_s3_backend.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_s3_backend

test-branching: $(STATIC_LIB) tests/test_branching.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) tests/test_branching.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_branching

test-replication: $(STATIC_LIB) tests/test_replication.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) tests/test_replication.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_replication

test-fts: $(STATIC_LIB) tests/test_fts.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) tests/test_fts.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_fts

$(BUILD_DIR)/test_fts_asan: $(ASAN_STATIC_LIB) tests/test_fts.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_fts.c $(ASAN_STATIC_LIB) $(EXTRA_LDFLAGS) -o $@

$(BUILD_DIR)/test_fts_tsan: $(TSAN_STATIC_LIB) tests/test_fts.c | $(BUILD_DIR)
	$(CC) $(TSAN_CFLAGS) tests/test_fts.c $(TSAN_STATIC_LIB) $(EXTRA_LDFLAGS) -o $@

test-vec: $(STATIC_LIB) tests/test_vec.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) tests/test_vec.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_vec

$(BUILD_DIR)/test_vec_asan: $(ASAN_STATIC_LIB) tests/test_vec.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_vec.c $(ASAN_STATIC_LIB) $(EXTRA_LDFLAGS) -o $@

$(BUILD_DIR)/test_vec_tsan: $(TSAN_STATIC_LIB) tests/test_vec.c | $(BUILD_DIR)
	$(CC) $(TSAN_CFLAGS) tests/test_vec.c $(TSAN_STATIC_LIB) $(EXTRA_LDFLAGS) -o $@

test-vec-ivf: $(STATIC_LIB) tests/test_vec_ivf.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) tests/test_vec_ivf.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_vec_ivf

$(BUILD_DIR)/test_vec_ivf_asan: $(ASAN_STATIC_LIB) tests/test_vec_ivf.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_vec_ivf.c $(ASAN_STATIC_LIB) $(EXTRA_LDFLAGS) -o $@

$(BUILD_DIR)/test_vec_ivf_tsan: $(TSAN_STATIC_LIB) tests/test_vec_ivf.c | $(BUILD_DIR)
	$(CC) $(TSAN_CFLAGS) tests/test_vec_ivf.c $(TSAN_STATIC_LIB) $(EXTRA_LDFLAGS) -o $@

test-hybrid-phase4: $(STATIC_LIB) tests/test_hybrid_phase4.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) tests/test_hybrid_phase4.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_hybrid_phase4

$(BUILD_DIR)/test_hybrid_phase4_asan: $(ASAN_STATIC_LIB) tests/test_hybrid_phase4.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_hybrid_phase4.c $(ASAN_STATIC_LIB) $(EXTRA_LDFLAGS) -o $@

$(BUILD_DIR)/test_hybrid_phase4_tsan: $(TSAN_STATIC_LIB) tests/test_hybrid_phase4.c | $(BUILD_DIR)
	$(CC) $(TSAN_CFLAGS) tests/test_hybrid_phase4.c $(TSAN_STATIC_LIB) $(EXTRA_LDFLAGS) -o $@

test-hybrid-torture: $(STATIC_LIB) tests/test_hybrid_torture.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) tests/test_hybrid_torture.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_hybrid_torture

$(BUILD_DIR)/test_hybrid_torture_asan: $(ASAN_STATIC_LIB) tests/test_hybrid_torture.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_hybrid_torture.c $(ASAN_STATIC_LIB) $(EXTRA_LDFLAGS) -o $@

$(BUILD_DIR)/test_hybrid_torture_tsan: $(TSAN_STATIC_LIB) tests/test_hybrid_torture.c | $(BUILD_DIR)
	$(CC) $(TSAN_CFLAGS) tests/test_hybrid_torture.c $(TSAN_STATIC_LIB) $(EXTRA_LDFLAGS) -o $@

test-code-branch-sql: $(STATIC_LIB) tests/test_code_and_branch_sql.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) tests/test_code_and_branch_sql.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_code_and_branch_sql

$(BUILD_DIR)/test_code_and_branch_sql_asan: $(ASAN_STATIC_LIB) tests/test_code_and_branch_sql.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_code_and_branch_sql.c $(ASAN_STATIC_LIB) $(EXTRA_LDFLAGS) -o $@

$(BUILD_DIR)/test_code_and_branch_sql_tsan: $(TSAN_STATIC_LIB) tests/test_code_and_branch_sql.c | $(BUILD_DIR)
	$(CC) $(TSAN_CFLAGS) tests/test_code_and_branch_sql.c $(TSAN_STATIC_LIB) $(EXTRA_LDFLAGS) -o $@

test-code-branch-torture: $(STATIC_LIB) tests/test_code_and_branch_torture.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) tests/test_code_and_branch_torture.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_code_and_branch_torture

$(BUILD_DIR)/test_code_and_branch_torture_asan: $(ASAN_STATIC_LIB) tests/test_code_and_branch_torture.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_code_and_branch_torture.c $(ASAN_STATIC_LIB) $(EXTRA_LDFLAGS) -o $@

$(BUILD_DIR)/test_code_and_branch_torture_tsan: $(TSAN_STATIC_LIB) tests/test_code_and_branch_torture.c | $(BUILD_DIR)
	$(CC) $(TSAN_CFLAGS) tests/test_code_and_branch_torture.c $(TSAN_STATIC_LIB) $(EXTRA_LDFLAGS) -o $@

.PHONY: test-alter-types
test-alter-types: $(STATIC_LIB) tests/test_alter_and_types.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) tests/test_alter_and_types.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_alter_and_types

bench-s3: $(STATIC_LIB) benchmarks/bench_s3.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) benchmarks/bench_s3.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/bench_s3

bench-hybrid: $(STATIC_LIB) benchmarks/bench_hybrid.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) benchmarks/bench_hybrid.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/bench_hybrid
	$(CC) -O2 -std=c11 -Wall -Wextra -Wno-unused-parameter -DBENCH_SQLITE_FTS5 $(SQLITE_CFLAGS) benchmarks/bench_hybrid.c $(SQLITE_LIBS) $(EXTRA_LDFLAGS) -o $(BUILD_DIR)/bench_hybrid_fts5

.PHONY: test-read-paths
test-read-paths: $(STATIC_LIB) tests/test_read_paths.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) tests/test_read_paths.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_read_paths

.PHONY: test-write-paths
test-write-paths: $(STATIC_LIB) tests/test_write_paths.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) tests/test_write_paths.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_write_paths

.PHONY: test-safe-writes
# Fail either bulk insert scratch allocation in isolation on GNU linkers.
ifeq ($(UNAME_S),Linux)
  WRITE_TEST_FLAGS := -DTEST_BULK_OOM -Wl,--wrap=calloc
endif

test-safe-writes: $(STATIC_LIB) tests/test_safe_writes.c sqlite/core_api.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -I$(BUILD_DIR) tests/test_safe_writes.c $(STATIC_LIB) $(LDFLAGS) $(WRITE_TEST_FLAGS) -o $(BUILD_DIR)/test_safe_writes

.PHONY: test-safe-sql
test-safe-sql: $(STATIC_LIB) tests/test_safe_sql.c sqlite/core_api.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -I$(BUILD_DIR) tests/test_safe_sql.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_safe_sql

.PHONY: test-safe-aggregate
test-safe-aggregate: $(STATIC_LIB) tests/test_safe_aggregate.c sqlite/core_api.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -I$(BUILD_DIR) tests/test_safe_aggregate.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_safe_aggregate

.PHONY: test-integrity
test-integrity: $(STATIC_LIB) tests/test_integrity.c sqlite/core_api.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -I$(BUILD_DIR) tests/test_integrity.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_integrity

test-crash-torture: $(STATIC_LIB) tests/test_crash_torture.c | $(BUILD_DIR)
	$(CC) -O2 -std=c11 -Wall -Wextra -Iinclude tests/test_crash_torture.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_crash_torture

test-power-loss: $(STATIC_LIB) tests/test_power_loss.c | $(BUILD_DIR)
	$(CC) -O2 -std=c11 -Wall -Wextra -Iinclude tests/test_power_loss.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_power_loss

.PHONY: test-native-sim
test-native-sim: $(STATIC_LIB) tests/test_native_sim.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) tests/test_native_sim.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_native_sim

test-drivers: $(SHARED_LIB)
	bash tests/drivers/run_drivers.sh --audit

fuzz-diff: $(STATIC_LIB) tests/fuzz_diff.c | $(BUILD_DIR)
	$(CC) -O2 -std=c11 -Wall -Wextra -Iinclude tests/fuzz_diff.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/fuzz_diff

fuzz-concurrent: $(STATIC_LIB) tests/fuzz_concurrent.c | $(BUILD_DIR)
	$(CC) -O2 -std=c11 -Wall -Wextra -Iinclude tests/fuzz_concurrent.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/fuzz_concurrent

.PHONY: fuzz-object
fuzz-object: $(STATIC_LIB) tests/fuzz_object_store.c | $(BUILD_DIR)
	$(CC) -O2 -std=c11 -Wall -Wextra -Iinclude tests/fuzz_object_store.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/fuzz_object

# Link only the extension exports. The test needs the system sqlite3_*
# symbols as its independent reference implementation.
$(EXT_TEST_OBJ): sqlite/ext.rkt $(EXT_SRCS) | $(BUILD_DIR)
	./bin/lang-maker build sqlite/ext.rkt -o $@ --extra-c sqlite/c_mem.c $(BEDROCK_CORE_FLAGS)

test-sql-ext: $(EXT_TEST_OBJ) tests/test_sql_ext.c sqlite/sql_ext.h | $(BUILD_DIR)
	$(CC) -O2 -std=c11 -Wall -Wextra -Iinclude tests/test_sql_ext.c \
		$(EXT_TEST_OBJ) -lsqlite3 $(LDFLAGS) -o $(BUILD_DIR)/test_sql_ext

bench: $(STATIC_LIB) tests/bench_mvcc.c | $(BUILD_DIR)
	$(CC) -O2 -std=c11 -Wall -Wextra -Iinclude tests/bench_mvcc.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/bench_mvcc

volcano-bench: $(STATIC_LIB) benchmarks/volcano_bench.c | $(BUILD_DIR)
	$(CC) $(LINK_CFLAGS) -std=c11 -Wall -Wextra -Iinclude benchmarks/volcano_bench.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/volcano_bench
	$(CC) -O2 -std=c11 -Wall -Wextra -DVBENCH_USE_SYSTEM_SQLITE benchmarks/volcano_bench.c -lsqlite3 $(EXTRA_LDFLAGS) -o $(BUILD_DIR)/volcano_bench_sqlite3

# ThreadSanitizer static library (`build/tsan/libsqlite_mvcc.a`)
$(TSAN_CORE_OBJ): $(BEDROCK_SRCS) | $(TSAN_DIR)
	./bin/lang-maker build sqlite/core_bridge.rkt \
		-o $(TSAN_CORE_OBJ) \
		--emit-h $(TSAN_CORE_HDR) \
		--sanitize=thread \
		--extra-c sqlite/c_mem.c \
		--extra-c sqlite/s3_store.c \
		$(BEDROCK_CORE_FLAGS)

$(TSAN_CORE_HDR): $(TSAN_CORE_OBJ)
	@test -f $@ || rm -f $(TSAN_CORE_OBJ)

$(TSAN_C_API_OBJ): sqlite/c_api.c include/mvcc_sqlite.h | $(TSAN_DIR)
	$(CC) $(TSAN_CFLAGS) -fPIC -c sqlite/c_api.c -o $@

$(TSAN_ENGINE_OBJ): $(ENGINE_SRCS) | $(TSAN_DIR)
	./bin/lang-maker build sqlite/engine/engine.rkt \
		-o $@ --external-runtime --whole-program --sanitize=thread $(BEDROCK_ENGINE_FLAGS)

$(TSAN_STATIC_LIB): $(TSAN_C_API_OBJ) $(TSAN_ENGINE_OBJ) $(TSAN_CORE_OBJ)
	@rm -f $@
	$(AR) rcs $@ $^

$(BUILD_DIR)/bench_mvcc_tsan: $(TSAN_STATIC_LIB) tests/bench_mvcc.c | $(BUILD_DIR)
	$(CC) $(TSAN_CFLAGS) tests/bench_mvcc.c $(TSAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/bench_mvcc_tsan

$(BUILD_DIR)/test_s3_backend_tsan: $(TSAN_STATIC_LIB) tests/test_s3_backend.c | $(BUILD_DIR)
	$(CC) $(TSAN_CFLAGS) tests/test_s3_backend.c $(TSAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_s3_backend_tsan

$(BUILD_DIR)/test_branching_tsan: $(TSAN_STATIC_LIB) tests/test_branching.c | $(BUILD_DIR)
	$(CC) $(TSAN_CFLAGS) tests/test_branching.c $(TSAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_branching_tsan

$(BUILD_DIR)/fuzz_concurrent_tsan: $(TSAN_STATIC_LIB) tests/fuzz_concurrent.c | $(BUILD_DIR)
	$(CC) $(TSAN_CFLAGS) tests/fuzz_concurrent.c $(TSAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/fuzz_concurrent_tsan

$(BUILD_DIR)/fuzz_object_tsan: $(TSAN_STATIC_LIB) tests/fuzz_object_store.c | $(BUILD_DIR)
	$(CC) $(TSAN_CFLAGS) tests/fuzz_object_store.c $(TSAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/fuzz_object_tsan

$(BUILD_DIR)/test_correctness_fixes_tsan: $(TSAN_STATIC_LIB) tests/test_correctness_fixes.c | $(BUILD_DIR)
	$(CC) $(TSAN_CFLAGS) tests/test_correctness_fixes.c $(TSAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_correctness_fixes_tsan

$(BUILD_DIR)/test_alter_and_types_tsan: $(TSAN_STATIC_LIB) tests/test_alter_and_types.c | $(BUILD_DIR)
	$(CC) $(TSAN_CFLAGS) tests/test_alter_and_types.c $(TSAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_alter_and_types_tsan

$(TSAN_DIR)/daemon_proto.o: $(DAEMON_PROTO_SRCS) | $(TSAN_DIR)
	./bin/lang-maker build daemon/bridge.rkt \
		-o $@ --external-runtime --whole-program --sanitize=thread $(BEDROCK_CORE_FLAGS)

$(BUILD_DIR)/test_daemon_server_tsan: $(TSAN_DIR)/daemon_proto.o $(DAEMON_PROTO_HDR) $(TSAN_DIR)/raft_core.o $(RAFT_CORE_HDR) $(TSAN_STATIC_LIB) daemon/core.c daemon/http_server.c raft/runtime.c raft/tls.c raft/s3_http_client.c tests/test_daemon_server.c | $(BUILD_DIR)
	$(CC) $(TSAN_CFLAGS) -Iraft -I$(BUILD_DIR) tests/test_daemon_server.c daemon/core.c daemon/http_server.c raft/runtime.c raft/tls.c raft/s3_http_client.c $(TSAN_DIR)/daemon_proto.o $(TSAN_DIR)/raft_core.o $(TSAN_STATIC_LIB) $(LDFLAGS) -o $@

$(BUILD_DIR)/test_daemon_raft_tsan: $(TSAN_DIR)/daemon_proto.o $(DAEMON_PROTO_HDR) $(TSAN_DIR)/raft_core.o $(RAFT_CORE_HDR) $(TSAN_STATIC_LIB) daemon/core.c daemon/http_server.c raft/runtime.c raft/tls.c raft/s3_http_client.c tests/test_daemon_raft.c | $(BUILD_DIR)
	$(CC) $(TSAN_CFLAGS) -Iraft -I$(BUILD_DIR) tests/test_daemon_raft.c daemon/core.c daemon/http_server.c raft/runtime.c raft/tls.c raft/s3_http_client.c $(TSAN_DIR)/daemon_proto.o $(TSAN_DIR)/raft_core.o $(TSAN_STATIC_LIB) $(LDFLAGS) -o $@

$(BUILD_DIR)/test_replication_tsan: $(TSAN_STATIC_LIB) tests/test_replication.c | $(BUILD_DIR)
	$(CC) $(TSAN_CFLAGS) tests/test_replication.c $(TSAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_replication_tsan

tsan: $(TSAN_STATIC_LIB) $(BUILD_DIR)/bench_mvcc_tsan $(BUILD_DIR)/test_s3_backend_tsan $(BUILD_DIR)/test_branching_tsan $(BUILD_DIR)/fuzz_concurrent_tsan $(BUILD_DIR)/fuzz_object_tsan $(BUILD_DIR)/test_correctness_fixes_tsan $(BUILD_DIR)/test_alter_and_types_tsan $(BUILD_DIR)/test_daemon_server_tsan $(BUILD_DIR)/test_replication_tsan

# AddressSanitizer static library (`build/asan/libsqlite_mvcc.a`)
$(ASAN_CORE_OBJ): $(BEDROCK_SRCS) | $(ASAN_DIR)
	./bin/lang-maker build sqlite/core_bridge.rkt \
		-o $(ASAN_CORE_OBJ) \
		--emit-h $(ASAN_CORE_HDR) \
		--sanitize=address \
		--extra-c sqlite/c_mem.c \
		--extra-c sqlite/s3_store.c \
		$(BEDROCK_CORE_FLAGS)

$(ASAN_CORE_HDR): $(ASAN_CORE_OBJ)
	@test -f $@ || rm -f $(ASAN_CORE_OBJ)

$(ASAN_C_API_OBJ): sqlite/c_api.c include/mvcc_sqlite.h | $(ASAN_DIR)
	$(CC) $(ASAN_CFLAGS) -fPIC -c sqlite/c_api.c -o $@

$(ASAN_ENGINE_OBJ): $(ENGINE_SRCS) | $(ASAN_DIR)
	./bin/lang-maker build sqlite/engine/engine.rkt \
		-o $@ --external-runtime --whole-program --sanitize=address $(BEDROCK_ENGINE_FLAGS)

$(ASAN_STATIC_LIB): $(ASAN_C_API_OBJ) $(ASAN_ENGINE_OBJ) $(ASAN_CORE_OBJ)
	@rm -f $@
	$(AR) rcs $@ $^

$(BUILD_DIR)/fuzz_diff_asan: $(ASAN_STATIC_LIB) tests/fuzz_diff.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/fuzz_diff.c $(ASAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/fuzz_diff_asan

$(BUILD_DIR)/fuzz_concurrent_asan: $(ASAN_STATIC_LIB) tests/fuzz_concurrent.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/fuzz_concurrent.c $(ASAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/fuzz_concurrent_asan

$(BUILD_DIR)/fuzz_object_asan: $(ASAN_STATIC_LIB) tests/fuzz_object_store.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/fuzz_object_store.c $(ASAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/fuzz_object_asan

$(BUILD_DIR)/bench_mvcc_asan: $(ASAN_STATIC_LIB) tests/bench_mvcc.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/bench_mvcc.c $(ASAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/bench_mvcc_asan

$(BUILD_DIR)/test_safe_writes_asan: $(ASAN_STATIC_LIB) tests/test_safe_writes.c sqlite/core_api.h | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_safe_writes.c $(ASAN_STATIC_LIB) $(LDFLAGS) $(WRITE_TEST_FLAGS) -o $@

$(BUILD_DIR)/test_safe_sql_asan: $(ASAN_STATIC_LIB) tests/test_safe_sql.c sqlite/core_api.h | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_safe_sql.c $(ASAN_STATIC_LIB) $(LDFLAGS) -o $@

$(BUILD_DIR)/test_safe_aggregate_asan: $(ASAN_STATIC_LIB) tests/test_safe_aggregate.c sqlite/core_api.h | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_safe_aggregate.c $(ASAN_STATIC_LIB) $(LDFLAGS) -o $@

$(BUILD_DIR)/test_production_asan: $(ASAN_STATIC_LIB) tests/test_production.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_production.c $(ASAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_production_asan

$(BUILD_DIR)/test_read_paths_asan: $(ASAN_STATIC_LIB) tests/test_read_paths.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_read_paths.c $(ASAN_STATIC_LIB) $(LDFLAGS) -o $@

$(BUILD_DIR)/test_integrity_asan: $(ASAN_STATIC_LIB) tests/test_integrity.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_integrity.c $(ASAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_integrity_asan

$(BUILD_DIR)/test_write_paths_asan: $(ASAN_STATIC_LIB) tests/test_write_paths.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_write_paths.c $(ASAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_write_paths_asan

$(BUILD_DIR)/test_volcano_asan: $(ASAN_STATIC_LIB) tests/test_volcano.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_volcano.c $(ASAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_volcano_asan

$(BUILD_DIR)/test_crash_torture_asan: $(ASAN_STATIC_LIB) tests/test_crash_torture.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_crash_torture.c $(ASAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_crash_torture_asan

$(BUILD_DIR)/test_s3_backend_asan: $(ASAN_STATIC_LIB) tests/test_s3_backend.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_s3_backend.c $(ASAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_s3_backend_asan

$(BUILD_DIR)/test_branching_asan: $(ASAN_STATIC_LIB) tests/test_branching.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_branching.c $(ASAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_branching_asan

$(BUILD_DIR)/test_correctness_fixes_asan: $(ASAN_STATIC_LIB) tests/test_correctness_fixes.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_correctness_fixes.c $(ASAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_correctness_fixes_asan

$(BUILD_DIR)/test_alter_and_types_asan: $(ASAN_STATIC_LIB) tests/test_alter_and_types.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_alter_and_types.c $(ASAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_alter_and_types_asan

$(BUILD_DIR)/test_replication_asan: $(ASAN_STATIC_LIB) tests/test_replication.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) tests/test_replication.c $(ASAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_replication_asan

$(BUILD_DIR)/fuzz_libfuzzer_asan: $(ASAN_STATIC_LIB) tests/fuzz_libfuzzer.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) -DFUZZ_STANDALONE tests/fuzz_libfuzzer.c $(ASAN_STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/fuzz_libfuzzer_asan

$(ASAN_DIR)/daemon_proto.o: $(DAEMON_PROTO_SRCS) | $(ASAN_DIR)
	./bin/lang-maker build daemon/bridge.rkt \
		-o $@ --external-runtime --whole-program --sanitize=address $(BEDROCK_CORE_FLAGS)

$(BUILD_DIR)/test_daemon_server_asan: $(ASAN_DIR)/daemon_proto.o $(DAEMON_PROTO_HDR) $(ASAN_DIR)/raft_core.o $(RAFT_CORE_HDR) $(ASAN_STATIC_LIB) daemon/core.c daemon/http_server.c raft/runtime.c raft/tls.c raft/s3_http_client.c tests/test_daemon_server.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) -Iraft -I$(BUILD_DIR) tests/test_daemon_server.c daemon/core.c daemon/http_server.c raft/runtime.c raft/tls.c raft/s3_http_client.c $(ASAN_DIR)/daemon_proto.o $(ASAN_DIR)/raft_core.o $(ASAN_STATIC_LIB) $(LDFLAGS) -o $@

$(BUILD_DIR)/test_daemon_raft_asan: $(ASAN_DIR)/daemon_proto.o $(DAEMON_PROTO_HDR) $(ASAN_DIR)/raft_core.o $(RAFT_CORE_HDR) $(ASAN_STATIC_LIB) daemon/core.c daemon/http_server.c raft/runtime.c raft/tls.c raft/s3_http_client.c tests/test_daemon_raft.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) -Iraft -I$(BUILD_DIR) tests/test_daemon_raft.c daemon/core.c daemon/http_server.c raft/runtime.c raft/tls.c raft/s3_http_client.c $(ASAN_DIR)/daemon_proto.o $(ASAN_DIR)/raft_core.o $(ASAN_STATIC_LIB) $(LDFLAGS) -o $@

$(BUILD_DIR)/fuzz_daemon_proto_asan: $(ASAN_DIR)/daemon_proto.o $(DAEMON_PROTO_HDR) $(ASAN_STATIC_LIB) tests/fuzz_daemon_proto.c | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) -DFUZZ_STANDALONE tests/fuzz_daemon_proto.c $(ASAN_DIR)/daemon_proto.o $(ASAN_STATIC_LIB) $(LDFLAGS) -o $@

asan: $(ASAN_STATIC_LIB) $(BUILD_DIR)/fuzz_diff_asan $(BUILD_DIR)/fuzz_concurrent_asan $(BUILD_DIR)/fuzz_object_asan $(BUILD_DIR)/fuzz_libfuzzer_asan $(BUILD_DIR)/bench_mvcc_asan \
      $(BUILD_DIR)/test_safe_sql_asan $(BUILD_DIR)/test_safe_aggregate_asan $(BUILD_DIR)/test_safe_writes_asan \
      $(BUILD_DIR)/test_production_asan $(BUILD_DIR)/test_volcano_asan $(BUILD_DIR)/test_crash_torture_asan \
      $(BUILD_DIR)/test_read_paths_asan $(BUILD_DIR)/test_write_paths_asan $(BUILD_DIR)/test_integrity_asan \
      $(BUILD_DIR)/test_s3_backend_asan $(BUILD_DIR)/test_branching_asan $(BUILD_DIR)/test_correctness_fixes_asan $(BUILD_DIR)/test_alter_and_types_asan $(BUILD_DIR)/test_daemon_server_asan $(BUILD_DIR)/fuzz_daemon_proto_asan $(BUILD_DIR)/test_replication_asan

# UndefinedBehaviorSanitizer static library (`build/ubsan/libsqlite_mvcc.a`)
$(UBSAN_CORE_OBJ): $(BEDROCK_SRCS) | $(UBSAN_DIR)
	./bin/lang-maker build sqlite/core_bridge.rkt \
		-o $(UBSAN_CORE_OBJ) \
		--emit-h $(UBSAN_CORE_HDR) \
		--sanitize=undefined \
		--extra-c sqlite/c_mem.c \
		--extra-c sqlite/s3_store.c \
		$(BEDROCK_CORE_FLAGS)

$(UBSAN_CORE_HDR): $(UBSAN_CORE_OBJ)
	@test -f $@ || rm -f $(UBSAN_CORE_OBJ)

$(UBSAN_C_API_OBJ): sqlite/c_api.c include/mvcc_sqlite.h | $(UBSAN_DIR)
	$(CC) $(UBSAN_CFLAGS) -fPIC -c sqlite/c_api.c -o $@

$(UBSAN_ENGINE_OBJ): $(ENGINE_SRCS) | $(UBSAN_DIR)
	./bin/lang-maker build sqlite/engine/engine.rkt \
		-o $@ --external-runtime --whole-program --sanitize=undefined $(BEDROCK_ENGINE_FLAGS)

$(UBSAN_STATIC_LIB): $(UBSAN_C_API_OBJ) $(UBSAN_ENGINE_OBJ) $(UBSAN_CORE_OBJ)
	@rm -f $@
	$(AR) rcs $@ $^

$(BUILD_DIR)/test_s3_backend_ubsan: $(UBSAN_STATIC_LIB) tests/test_s3_backend.c | $(BUILD_DIR)
	$(CC) $(UBSAN_CFLAGS) tests/test_s3_backend.c $(UBSAN_STATIC_LIB) $(LDFLAGS) -o $@

$(BUILD_DIR)/test_branching_ubsan: $(UBSAN_STATIC_LIB) tests/test_branching.c | $(BUILD_DIR)
	$(CC) $(UBSAN_CFLAGS) tests/test_branching.c $(UBSAN_STATIC_LIB) $(LDFLAGS) -o $@

$(BUILD_DIR)/test_replication_ubsan: $(UBSAN_STATIC_LIB) tests/test_replication.c | $(BUILD_DIR)
	$(CC) $(UBSAN_CFLAGS) tests/test_replication.c $(UBSAN_STATIC_LIB) $(LDFLAGS) -o $@

$(BUILD_DIR)/test_correctness_fixes_ubsan: $(UBSAN_STATIC_LIB) tests/test_correctness_fixes.c | $(BUILD_DIR)
	$(CC) $(UBSAN_CFLAGS) tests/test_correctness_fixes.c $(UBSAN_STATIC_LIB) $(LDFLAGS) -o $@

$(BUILD_DIR)/test_alter_and_types_ubsan: $(UBSAN_STATIC_LIB) tests/test_alter_and_types.c | $(BUILD_DIR)
	$(CC) $(UBSAN_CFLAGS) tests/test_alter_and_types.c $(UBSAN_STATIC_LIB) $(LDFLAGS) -o $@

$(BUILD_DIR)/fuzz_object_ubsan: $(UBSAN_STATIC_LIB) tests/fuzz_object_store.c | $(BUILD_DIR)
	$(CC) $(UBSAN_CFLAGS) tests/fuzz_object_store.c $(UBSAN_STATIC_LIB) $(LDFLAGS) -o $@

$(BUILD_DIR)/fuzz_libfuzzer_ubsan: $(UBSAN_STATIC_LIB) tests/fuzz_libfuzzer.c | $(BUILD_DIR)
	$(CC) $(UBSAN_CFLAGS) -DFUZZ_STANDALONE tests/fuzz_libfuzzer.c $(UBSAN_STATIC_LIB) $(LDFLAGS) -o $@

$(UBSAN_DIR)/daemon_proto.o: $(DAEMON_PROTO_SRCS) | $(UBSAN_DIR)
	./bin/lang-maker build daemon/bridge.rkt \
		-o $@ --external-runtime --whole-program --sanitize=undefined $(BEDROCK_CORE_FLAGS)

$(UBSAN_DIR)/raft_core.o: $(RAFT_BEDROCK_SRCS) | $(UBSAN_DIR)
	./bin/lang-maker build raft/bridge.rkt \
		-o $@ --external-runtime --whole-program --sanitize=undefined $(BEDROCK_CORE_FLAGS)

$(BUILD_DIR)/test_daemon_server_ubsan: $(UBSAN_DIR)/daemon_proto.o $(DAEMON_PROTO_HDR) $(UBSAN_DIR)/raft_core.o $(RAFT_CORE_HDR) $(UBSAN_STATIC_LIB) daemon/core.c daemon/http_server.c raft/runtime.c raft/tls.c raft/s3_http_client.c tests/test_daemon_server.c | $(BUILD_DIR)
	$(CC) $(UBSAN_CFLAGS) -Iraft -I$(BUILD_DIR) tests/test_daemon_server.c daemon/core.c daemon/http_server.c raft/runtime.c raft/tls.c raft/s3_http_client.c $(UBSAN_DIR)/daemon_proto.o $(UBSAN_DIR)/raft_core.o $(UBSAN_STATIC_LIB) $(LDFLAGS) -o $@

$(BUILD_DIR)/fuzz_daemon_proto_ubsan: $(UBSAN_DIR)/daemon_proto.o $(DAEMON_PROTO_HDR) $(UBSAN_STATIC_LIB) tests/fuzz_daemon_proto.c | $(BUILD_DIR)
	$(CC) $(UBSAN_CFLAGS) -DFUZZ_STANDALONE tests/fuzz_daemon_proto.c $(UBSAN_DIR)/daemon_proto.o $(UBSAN_STATIC_LIB) $(LDFLAGS) -o $@

ubsan: $(UBSAN_STATIC_LIB) $(BUILD_DIR)/test_s3_backend_ubsan $(BUILD_DIR)/test_branching_ubsan $(BUILD_DIR)/test_replication_ubsan \
       $(BUILD_DIR)/test_correctness_fixes_ubsan $(BUILD_DIR)/test_alter_and_types_ubsan $(BUILD_DIR)/fuzz_object_ubsan $(BUILD_DIR)/fuzz_libfuzzer_ubsan \
       $(BUILD_DIR)/test_daemon_server_ubsan $(BUILD_DIR)/fuzz_daemon_proto_ubsan

# Coverage-guided libFuzzer + ASan + UBSan build (`build/fuzz_libfuzzer`, requires clang libFuzzer runtime)
$(FUZZER_CORE_OBJ): $(BEDROCK_SRCS) | $(FUZZER_DIR)
	./bin/lang-maker build sqlite/core_bridge.rkt \
		-o $(FUZZER_CORE_OBJ) \
		--emit-h $(FUZZER_CORE_HDR) \
		--sanitize=fuzzer \
		--extra-c sqlite/c_mem.c \
		--extra-c sqlite/s3_store.c \
		$(BEDROCK_CORE_FLAGS)

$(FUZZER_CORE_HDR): $(FUZZER_CORE_OBJ)
	@test -f $@ || rm -f $(FUZZER_CORE_OBJ)

$(FUZZER_C_API_OBJ): sqlite/c_api.c include/mvcc_sqlite.h | $(FUZZER_DIR)
	$(CC) $(FUZZER_CFLAGS) -fPIC -c sqlite/c_api.c -o $@

$(FUZZER_ENGINE_OBJ): $(ENGINE_SRCS) | $(FUZZER_DIR)
	./bin/lang-maker build sqlite/engine/engine.rkt \
		-o $@ --external-runtime --whole-program --sanitize=fuzzer $(BEDROCK_ENGINE_FLAGS)

$(FUZZER_STATIC_LIB): $(FUZZER_C_API_OBJ) $(FUZZER_ENGINE_OBJ) $(FUZZER_CORE_OBJ)
	@rm -f $@
	$(AR) rcs $@ $^

$(BUILD_DIR)/fuzz_libfuzzer: $(FUZZER_STATIC_LIB) tests/fuzz_libfuzzer.c | $(BUILD_DIR)
	$(CC) -O2 -g -fno-omit-frame-pointer -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -std=c11 -Wall -Wextra -Wno-unused-parameter -Iinclude -I$(FUZZER_DIR) tests/fuzz_libfuzzer.c $(FUZZER_STATIC_LIB) $(LDFLAGS) -o $@

$(FUZZER_DIR)/daemon_proto.o: $(DAEMON_PROTO_SRCS) | $(FUZZER_DIR)
	./bin/lang-maker build daemon/bridge.rkt \
		-o $@ --external-runtime --whole-program --sanitize=fuzzer $(BEDROCK_CORE_FLAGS)

$(BUILD_DIR)/fuzz_daemon_proto: $(FUZZER_DIR)/daemon_proto.o $(DAEMON_PROTO_HDR) $(FUZZER_STATIC_LIB) tests/fuzz_daemon_proto.c | $(BUILD_DIR)
	$(CC) -O2 -g -fno-omit-frame-pointer -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -std=c11 -Wall -Wextra -Wno-unused-parameter -Iinclude -I$(FUZZER_DIR) tests/fuzz_daemon_proto.c $(FUZZER_DIR)/daemon_proto.o $(FUZZER_STATIC_LIB) $(LDFLAGS) -o $@

fuzz-libfuzzer: $(BUILD_DIR)/fuzz_libfuzzer
fuzz-daemon-libfuzzer: $(BUILD_DIR)/fuzz_daemon_proto

# Freestanding WebAssembly (`wasm32`) MVCC SQLite module (CLI + sqlite3_* C API) & browser demo
WASM_DIR        ?= $(BUILD_DIR)/wasm
WASM_CORE_OBJ   := $(WASM_DIR)/sqlite_core.o
WASM_ENGINE_OBJ := $(WASM_DIR)/sqlite_engine.o
WASM_RT_SRC     := $(WASM_DIR)/bedrock_runtime.c
WASM_RT_OBJ     := $(WASM_DIR)/bedrock_runtime.o
WASM_PLAT_OBJ   := $(WASM_DIR)/wasm_platform.o
WASM_CLI_OBJ    := $(WASM_DIR)/wasm_cli.o
WASM_BIN        := $(WASM_DIR)/sqlite_mvcc.wasm
WASM_LIB_BIN    := $(WASM_DIR)/sqlite_mvcc_lib.wasm
WASM_FAST_DIR   := $(BUILD_DIR)/wasm-o3
WASM_FAST_BIN   := $(WASM_FAST_DIR)/sqlite_mvcc.wasm
WASM_OPT_LEVEL  ?= -Oz
WASM_OPT_EXE    := $(shell command -v wasm-opt 2>/dev/null)
WASM_CFLAGS     := --target=wasm32-unknown-unknown $(WASM_OPT_LEVEL) -flto -mbulk-memory -msimd128 -nostdlib -fno-builtin -Wall -Wextra
ifeq ($(WASM_OPT_LEVEL),-O3)
  WASM_LINK_OPT := -O3
  WASM_SIZE_OPT :=
else ifeq ($(WASM_OPT_LEVEL),-O2)
  WASM_LINK_OPT := -O2
  WASM_SIZE_OPT :=
else
  WASM_LINK_OPT := -O2
  WASM_SIZE_OPT := 1
endif
WASM_CAPI_EXPORTS := \
	-Wl,--export=sqlite3_libversion \
	-Wl,--export=sqlite3_open -Wl,--export=sqlite3_open_v2 \
	-Wl,--export=sqlite3_close -Wl,--export=sqlite3_close_v2 \
	-Wl,--export=sqlite3_exec -Wl,--export=sqlite3_complete \
	-Wl,--export=sqlite3_errmsg -Wl,--export=sqlite3_errcode \
	-Wl,--export=sqlite3_extended_errcode -Wl,--export=sqlite3_errstr \
	-Wl,--export=sqlite3_changes -Wl,--export=sqlite3_changes64 \
	-Wl,--export=sqlite3_total_changes -Wl,--export=sqlite3_last_insert_rowid \
	-Wl,--export=sqlite3_get_autocommit -Wl,--export=sqlite3_interrupt \
	-Wl,--export=sqlite3_prepare_v2 -Wl,--export=sqlite3_prepare_v3 \
	-Wl,--export=sqlite3_bind_null -Wl,--export=sqlite3_bind_int \
	-Wl,--export=sqlite3_bind_int64 -Wl,--export=sqlite3_bind_double \
	-Wl,--export=sqlite3_bind_text -Wl,--export=sqlite3_bind_blob \
	-Wl,--export=sqlite3_bind_zeroblob \
	-Wl,--export=sqlite3_bind_parameter_count \
	-Wl,--export=sqlite3_bind_parameter_index \
	-Wl,--export=sqlite3_bind_parameter_name -Wl,--export=sqlite3_clear_bindings \
	-Wl,--export=sqlite3_step -Wl,--export=sqlite3_reset -Wl,--export=sqlite3_finalize \
	-Wl,--export=sqlite3_column_count -Wl,--export=sqlite3_data_count \
	-Wl,--export=sqlite3_column_name -Wl,--export=sqlite3_column_type \
	-Wl,--export=sqlite3_column_decltype \
	-Wl,--export=sqlite3_column_int -Wl,--export=sqlite3_column_int64 \
	-Wl,--export=sqlite3_column_double -Wl,--export=sqlite3_column_text \
	-Wl,--export=sqlite3_column_blob -Wl,--export=sqlite3_column_bytes \
	-Wl,--export=sqlite3_malloc -Wl,--export=sqlite3_realloc -Wl,--export=sqlite3_free \
	-Wl,--export=sqlite3_txn_state -Wl,--export=sqlite3_db_readonly -Wl,--export=sqlite3_db_release_memory \
	-Wl,--export=sqlite3_mvcc_stats -Wl,--export=db_engine_reclaim_epoch \
	-Wl,--export=sqlite3_mvcc_sync_remote -Wl,--export=sqlite3_mvcc_head_etag \
	-Wl,--export=sqlite3_mvcc_set_head_etag -Wl,--export=sqlite3_mvcc_head_snapshot \
	-Wl,--export=sqlite3_mvcc_apply_remote_head -Wl,--export=sqlite3_mvcc_notify_etag \
	-Wl,--export=sqlite3_mvcc_gc_objects -Wl,--export=sqlite3_mvcc_sweep_objects
WASM_LD_DIR     := $(shell \
	if command -v wasm-ld >/dev/null 2>&1; then dirname "$$(command -v wasm-ld)"; \
	elif [ -x /opt/homebrew/opt/lld/bin/wasm-ld ]; then echo /opt/homebrew/opt/lld/bin; \
	elif [ -x /opt/homebrew/opt/llvm/bin/wasm-ld ]; then echo /opt/homebrew/opt/llvm/bin; \
	elif [ -x /usr/local/opt/lld/bin/wasm-ld ]; then echo /usr/local/opt/lld/bin; \
	else ls -d "$(HOME)"/.rustup/toolchains/*/lib/rustlib/*/bin/gcc-ld 2>/dev/null | head -n 1; fi)
WASM_PATH_ENV   := $(if $(WASM_LD_DIR),PATH="$(WASM_LD_DIR):$$PATH",)

$(WASM_DIR):
	@mkdir -p $(WASM_DIR)

$(WASM_CORE_OBJ): $(BEDROCK_SRCS) | $(WASM_DIR)
	$(WASM_PATH_ENV) ./bin/lang-maker build sqlite/core_bridge.rkt \
		-o $@ --target wasm32 $(WASM_OPT_LEVEL) --lto=full --external-runtime --whole-program $(BEDROCK_CORE_FLAGS)

$(WASM_ENGINE_OBJ): $(ENGINE_SRCS) | $(WASM_DIR)
	$(WASM_PATH_ENV) ./bin/lang-maker build sqlite/engine/engine.rkt \
		-o $@ --target wasm32 $(WASM_OPT_LEVEL) --lto=full --external-runtime --whole-program $(BEDROCK_ENGINE_FLAGS)

$(WASM_RT_SRC): compiler/src/kernel/runtime.rs | $(WASM_DIR)
	./bin/lang-maker emit-runtime -o $@

$(WASM_RT_OBJ): $(WASM_RT_SRC) | $(WASM_DIR)
	$(CC) --target=wasm32-unknown-unknown $(WASM_OPT_LEVEL) -flto -mbulk-memory -msimd128 -nostdlib -c $< -o $@

$(WASM_PLAT_OBJ): sqlite/wasm/wasm_platform.c sqlite/wasm/wasm_platform.h | $(WASM_DIR)
	$(CC) $(WASM_CFLAGS) -c sqlite/wasm/wasm_platform.c -o $@

$(WASM_CLI_OBJ): sqlite/wasm/wasm_cli.c sqlite/wasm/wasm_platform.h | $(WASM_DIR)
	$(CC) $(WASM_CFLAGS) -c sqlite/wasm/wasm_cli.c -o $@

$(WASM_BIN): $(WASM_CLI_OBJ) $(WASM_PLAT_OBJ) $(WASM_RT_OBJ) $(WASM_ENGINE_OBJ) $(WASM_CORE_OBJ)
	$(WASM_PATH_ENV) $(CC) --target=wasm32-unknown-unknown -nostdlib -flto \
		-Wl,$(WASM_LINK_OPT) -Wl,--lto$(WASM_LINK_OPT) -Wl,--no-entry -Wl,--gc-sections -Wl,--strip-all -Wl,--merge-data-segments \
		-Wl,--stack-first -Wl,-z,stack-size=2097152 \
		-Wl,--export=__heap_base \
		$(WASM_CAPI_EXPORTS) \
		$^ -o $@
ifdef WASM_OPT_EXE
	@EXTRA_WASM_OPT=""; \
	if [ -n "$(WASM_SIZE_OPT)" ]; then \
		EXTRA_WASM_OPT="--duplicate-function-elimination"; \
		if $(WASM_OPT_EXE) --help 2>&1 | grep -q -- '--merge-similar-functions'; then \
			EXTRA_WASM_OPT="$$EXTRA_WASM_OPT --merge-similar-functions"; \
		fi; \
	fi; \
	$(WASM_OPT_EXE) $(WASM_OPT_LEVEL) --converge \
		--enable-bulk-memory --enable-simd --enable-nontrapping-float-to-int --enable-sign-ext --enable-mutable-globals \
		--strip-debug --strip-producers --strip-target-features \
		$$EXTRA_WASM_OPT --vacuum \
		$@ -o $@.opt && mv $@.opt $@
endif

$(WASM_LIB_BIN): $(WASM_PLAT_OBJ) $(WASM_RT_OBJ) $(WASM_ENGINE_OBJ) $(WASM_CORE_OBJ)
	$(WASM_PATH_ENV) $(CC) --target=wasm32-unknown-unknown -nostdlib -flto \
		-Wl,$(WASM_LINK_OPT) -Wl,--lto$(WASM_LINK_OPT) -Wl,--no-entry -Wl,--gc-sections -Wl,--strip-all -Wl,--merge-data-segments \
		-Wl,--stack-first -Wl,-z,stack-size=2097152 \
		-Wl,--export=__heap_base \
		$(WASM_CAPI_EXPORTS) \
		$^ -o $@
ifdef WASM_OPT_EXE
	@EXTRA_WASM_OPT=""; \
	if [ -n "$(WASM_SIZE_OPT)" ]; then \
		EXTRA_WASM_OPT="--duplicate-function-elimination"; \
		if $(WASM_OPT_EXE) --help 2>&1 | grep -q -- '--merge-similar-functions'; then \
			EXTRA_WASM_OPT="$$EXTRA_WASM_OPT --merge-similar-functions"; \
		fi; \
	fi; \
	$(WASM_OPT_EXE) $(WASM_OPT_LEVEL) --converge \
		--enable-bulk-memory --enable-simd --enable-nontrapping-float-to-int --enable-sign-ext --enable-mutable-globals \
		--strip-debug --strip-producers --strip-target-features \
		$$EXTRA_WASM_OPT --vacuum \
		$@ -o $@.opt && mv $@.opt $@
endif

wasm: $(WASM_BIN)

wasm-lib: $(WASM_LIB_BIN)

wasm-fast:
	$(MAKE) WASM_DIR=$(WASM_FAST_DIR) WASM_OPT_LEVEL=-O3 wasm

wasm-bench: wasm wasm-fast
	node benchmarks/wasm_bench.mjs --mvcc-oz $(WASM_BIN) --mvcc-o3 $(WASM_FAST_BIN)

PAGES_SITE_EXTRA_STAGE ?=

pages-site: $(WASM_BIN) web/index.html web/playground.html web/agents.html web/agents.js web/agents-worker.js web/codedb.html web/codedb.js web/codedb-seed.json web/styles.css web/site.js web/worker.js web/og.png web/og-cli.png web/og-agents.png
	@rm -rf $(BUILD_DIR)/site
	@mkdir -p $(BUILD_DIR)/site
	cp web/index.html web/playground.html web/agents.html web/agents.js web/agents-worker.js web/codedb.html web/codedb.js web/codedb-seed.json web/styles.css web/site.js web/worker.js web/og.png web/og-cli.png web/og-agents.png $(WASM_BIN) $(BUILD_DIR)/site/
	$(if $(PAGES_SITE_EXTRA_STAGE),$(PAGES_SITE_EXTRA_STAGE))
	touch $(BUILD_DIR)/site/.nojekyll

cf-deploy: pages-site
	cf deploy build/site

test-wasm-sqlite: $(WASM_BIN)
	node tests/wasm/sqlite-cli-test.mjs $(WASM_BIN)
	node tests/wasm/agents-demo-test.mjs $(WASM_BIN)

web: $(WASM_BIN)
	node web/serve.mjs

clean:
	rm -rf $(BUILD_DIR)

-include Makefile.local
