# External SQL, SQLite Compatibility, Metamorphic & SSI Isolation Suites
# Kept in a separate makefile fragment to avoid merge conflicts in root Makefile.

.PHONY: sql-suites-fetch sql-eval-bridge \
        test-isolation-ssi test-isolation-ssi-run \
        test-metamorphic test-metamorphic-run \
        test-slt-sample test-slt-all \
        test-turso-conformance test-sqlite-tcl \
        test-json-suite test-tpch \
        test-sql-suites-green test-sql-suites-compat

sql-suites-fetch:
	bash tests/sql_suites/fetch_upstream.sh all

sql-eval-bridge: $(STATIC_LIB) tests/sql_suites/sql_eval_bridge.c | $(BUILD_DIR)
	$(CC) $(LINK_CFLAGS) -std=c11 -Wall -Wextra -Iinclude tests/sql_suites/sql_eval_bridge.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/sql_eval_mvcc
	$(CC) -O2 -std=c11 -Wall -Wextra -DBRIDGE_USE_SYSTEM_SQLITE $(SQLITE_CFLAGS) tests/sql_suites/sql_eval_bridge.c $(SQLITE_LIBS) $(EXTRA_LDFLAGS) -o $(BUILD_DIR)/sql_eval_sqlite3

test-isolation-ssi: $(STATIC_LIB) tests/sql_suites/test_isolation_ssi.c | $(BUILD_DIR)
	$(CC) $(LINK_CFLAGS) -std=c11 -Wall -Wextra -Iinclude tests/sql_suites/test_isolation_ssi.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_isolation_ssi

test-isolation-ssi-run: test-isolation-ssi
	$(BUILD_DIR)/test_isolation_ssi

$(BUILD_DIR)/test_isolation_ssi_asan: $(ASAN_STATIC_LIB) tests/sql_suites/test_isolation_ssi.c | $(BUILD_DIR)
	$(CC) -O2 -g -fsanitize=address,undefined -std=c11 -Wall -Wextra -Iinclude tests/sql_suites/test_isolation_ssi.c $(ASAN_STATIC_LIB) $(LDFLAGS) -o $@

test-metamorphic: $(STATIC_LIB) tests/sql_suites/test_metamorphic.c | $(BUILD_DIR)
	$(CC) $(LINK_CFLAGS) -std=c11 -Wall -Wextra -Iinclude tests/sql_suites/test_metamorphic.c $(STATIC_LIB) $(LDFLAGS) -o $(BUILD_DIR)/test_metamorphic

test-metamorphic-run: test-metamorphic
	$(BUILD_DIR)/test_metamorphic

$(BUILD_DIR)/test_metamorphic_asan: $(ASAN_STATIC_LIB) tests/sql_suites/test_metamorphic.c | $(BUILD_DIR)
	$(CC) -O2 -g -fsanitize=address,undefined -std=c11 -Wall -Wextra -Iinclude tests/sql_suites/test_metamorphic.c $(ASAN_STATIC_LIB) $(LDFLAGS) -o $@

test-slt-sample: slt
	python3 tests/sql_suites/run_slt.py --tier sample --compare-sqlite

test-slt-all: slt
	python3 tests/sql_suites/run_slt.py --tier all

test-turso-conformance: sql-eval-bridge
	python3 tests/sql_suites/run_turso_sqltests.py

test-sqlite-tcl: sql-eval-bridge
	python3 tests/sql_suites/run_sqlite_tcl.py --suite core

test-json-suite: sql-eval-bridge
	python3 tests/sql_suites/run_json_suite.py

test-tpch: sql-eval-bridge
	python3 tests/sql_suites/run_tpch.py

# Passing regression gate suites (0 failures expected)
test-sql-suites-green: test-isolation-ssi-run test-metamorphic-run test-json-suite test-tpch

# Full compatibility audit suites (reports remaining SQLite parity gaps)
test-sql-suites-compat: test-slt-all test-turso-conformance test-sqlite-tcl
