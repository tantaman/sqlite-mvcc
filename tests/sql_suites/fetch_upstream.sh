#!/usr/bin/env bash
# Fetch upstream SQLite / SQL / SSI / JSON test suites into benchmarks/upstream/
# (benchmarks/upstream/ is .gitignore'd; safe to re-run idempotently).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
UPSTREAM_DIR="${REPO_ROOT}/benchmarks/upstream"

mkdir -p "${UPSTREAM_DIR}"

fetch_full() {
    local name="$1"
    local url="$2"
    local dest="${UPSTREAM_DIR}/${name}"
    if [[ -d "${dest}/.git" ]]; then
        echo "[fetch] ${name}: already present at ${dest}"
        return 0
    fi
    echo "[fetch] cloning ${name} from ${url}..."
    git clone --depth 1 --single-branch "${url}" "${dest}"
}

fetch_sparse() {
    local name="$1"
    local url="$2"
    shift 2
    local dest="${UPSTREAM_DIR}/${name}"
    if [[ -d "${dest}/.git" ]]; then
        echo "[fetch] ${name}: already present at ${dest}"
        return 0
    fi
    echo "[fetch] sparse-cloning ${name} from ${url} ($*)..."
    git clone --depth 1 --filter=blob:none --sparse --single-branch "${url}" "${dest}"
    git -C "${dest}" sparse-checkout set --no-cone "$@"
}

SUITE="${1:-all}"

case "${SUITE}" in
    slt)
        fetch_full "sqllogictest" "https://github.com/cwida/sqllogictest.git"
        ;;
    turso)
        fetch_sparse "turso" "https://github.com/tursodatabase/turso.git" \
            "/testing/" "/sqlite/conformance/"
        ;;
    sqlite-tcl)
        fetch_sparse "sqlite-tcl" "https://github.com/sqlite/sqlite.git" \
            "/test/" "/src/tclsqlite.c"
        ;;
    json)
        fetch_full "JSONTestSuite" "https://github.com/nst/JSONTestSuite.git"
        ;;
    pg-isolation)
        fetch_sparse "pg-isolation" "https://github.com/postgres/postgres.git" \
            "/src/test/isolation/"
        ;;
    all)
        fetch_full "sqllogictest" "https://github.com/cwida/sqllogictest.git"
        fetch_sparse "turso" "https://github.com/tursodatabase/turso.git" \
            "/testing/" "/sqlite/conformance/"
        fetch_sparse "sqlite-tcl" "https://github.com/sqlite/sqlite.git" \
            "/test/" "/src/tclsqlite.c"
        fetch_full "JSONTestSuite" "https://github.com/nst/JSONTestSuite.git"
        fetch_sparse "pg-isolation" "https://github.com/postgres/postgres.git" \
            "/src/test/isolation/"
        ;;
    *)
        echo "Usage: $0 [all|slt|turso|sqlite-tcl|json|pg-isolation]" >&2
        exit 2
        ;;
esac

echo "[fetch] done."
