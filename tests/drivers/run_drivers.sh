#!/usr/bin/env bash
# Multi-Language Driver Compatibility Test Runner for libsqlite_mvcc (.dylib on macOS, .so on Linux)
# Compiles Rust, Go (database/sql cgo), and Node.js (N-API) drivers into build/drivers/
# with zero warnings and runs all 4 drivers (Python, Rust, Go, Node).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
BUILD_DIR="${REPO_ROOT}/build"
OUT_DIR="${BUILD_DIR}/drivers"
case "$(uname -s)" in
    Darwin)
        DYLIB="${BUILD_DIR}/libsqlite_mvcc.dylib"
        RPATH_UP='@executable_path/..'
        ADDON_RPATH='@loader_path/..'
        ADDON_LINK=(-dynamiclib -undefined dynamic_lookup)
        ;;
    *)
        DYLIB="${BUILD_DIR}/libsqlite_mvcc.so"
        RPATH_UP='$ORIGIN/..'
        ADDON_RPATH='$ORIGIN/..'
        ADDON_LINK=(-shared -fPIC)
        ;;
esac

cleanup() {
    rm -f /tmp/mvcc_drv_* 2>/dev/null || true
}
trap cleanup EXIT

if [[ ! -f "${DYLIB}" ]]; then
    echo "[ERROR] Missing ${DYLIB}. Run make all first." >&2
    exit 1
fi

mkdir -p "${OUT_DIR}"

echo "========================================================================"
echo " Multi-Language Driver Integration Suite ($(basename "${DYLIB}"))"
echo "========================================================================"

# 1. Python ctypes DB-API 2.0 driver
echo ""
echo "--- [1/4] Python (ctypes DB-API 2.0) ---"
MVCC_SQLITE_DYLIB="${DYLIB}" python3 "${SCRIPT_DIR}/test_python_driver.py"

# 2. Rust FFI RAII driver (rusqlite-style)
echo ""
echo "--- [2/4] Rust (FFI RAII Connection/Statement/Rows) ---"
rustc --edition=2021 -O -D warnings \
    "${SCRIPT_DIR}/test_rust_driver.rs" \
    -L "${BUILD_DIR}" -l sqlite_mvcc \
    -C "link-arg=-Wl,-rpath,${RPATH_UP}" \
    -o "${OUT_DIR}/test_rust_driver"
"${OUT_DIR}/test_rust_driver"

# 3. Go cgo real database/sql/driver
echo ""
echo "--- [3/4] Go (cgo database/sql/driver) ---"
(
    cd "${REPO_ROOT}"
    CGO_CFLAGS="-Wall -Wextra -Werror -Wno-unused-parameter" \
        go build -ldflags "-extldflags \"-Wl,-rpath,${RPATH_UP}\"" \
        -o "${OUT_DIR}/test_go_driver" \
        "${SCRIPT_DIR}/test_go_driver.go"
)
"${OUT_DIR}/test_go_driver"

# 4. Node.js N-API synchronous addon (better-sqlite3-style)
echo ""
echo "--- [4/4] Node.js (N-API better-sqlite3-style) ---"
NODE_INC=""
NODE_PREFIX="$(cd "$(dirname "$(command -v node)")/.." && pwd)"
for cand in "${NODE_PREFIX}/include/node" "/usr/local/include/node" "/opt/homebrew/include/node"; do
    if [[ -f "${cand}/node_api.h" ]]; then
        NODE_INC="${cand}"
        break
    fi
done
if [[ -z "${NODE_INC}" ]]; then
    echo "[ERROR] Could not locate node_api.h" >&2
    exit 1
fi

clang -O2 -std=c11 -Wall -Wextra -Werror \
    "${ADDON_LINK[@]}" \
    -I"${NODE_INC}" -I"${REPO_ROOT}/include" \
    "${SCRIPT_DIR}/node_addon.c" \
    -L"${BUILD_DIR}" -lsqlite_mvcc \
    "-Wl,-rpath,${ADDON_RPATH}" \
    -o "${OUT_DIR}/mvcc_sqlite.node"

MVCC_NODE_ADDON="${OUT_DIR}/mvcc_sqlite.node" node "${SCRIPT_DIR}/test_node_driver.mjs"

if [[ "${1:-}" == "--audit" ]]; then
    echo ""
    echo "--- [Audit] Symbol & Runtime Behavioral Audit ---"
    MVCC_SQLITE_DYLIB="${DYLIB}" python3 "${SCRIPT_DIR}/audit_compat.py"
fi

echo ""
echo "========================================================================"
echo " ALL 4 MULTI-LANGUAGE DRIVERS PASSED (0 warnings, 0 failures)"
echo "========================================================================"
