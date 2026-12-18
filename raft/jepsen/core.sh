#!/usr/bin/env bash
set -euo pipefail
export RAFT_ROOT=$(cd "$(dirname "$0")/../.." && pwd)
: "${CP_FILE:?Maven classpath file (absolute path)}"
mkdir "${1:?new results directory}"
cd "$1"
umask 077
keyroot=$(mktemp -d)
trap 'rm -rf -- "$keyroot"' EXIT
export RAFT_KEYS="$keyroot/keys"
"$RAFT_ROOT/build/raft-node" provision "$RAFT_KEYS" 4
java -Djava.awt.headless=true -Xmx2g -cp "$(<"$CP_FILE")" clojure.main "$RAFT_ROOT/raft/jepsen/core.clj" "${2:-cas}" "${3:-71}" >core.log 2>&1
