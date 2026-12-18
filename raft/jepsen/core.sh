#!/usr/bin/env bash
set -euo pipefail
export RAFT_ROOT=$(cd "$(dirname "$0")/../.." && pwd)
: "${CP_FILE:?Maven classpath file (absolute path)}"
JAVA_BIN="${JAVA_BIN:-java}"
mkdir -p "${1:?new results directory}"
cd "$1"
"$JAVA_BIN" -Djava.awt.headless=true -Xmx2g -cp "$(<"$CP_FILE")" \
  clojure.main "$RAFT_ROOT/raft/jepsen/core.clj" "${2:-cas}" "${3:-5113}"
