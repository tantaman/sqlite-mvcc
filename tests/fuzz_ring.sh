#!/bin/sh
# usage: fuzz_ring.sh <build dir> <ring> <seed> <rounds>
# Runs the SQL comparison driver on one seed in one ring, first all families and
# then several clients on one database, whose rounds are short: four times as many.
# Prints one line for each that passes, and the start of the log if one does not.
case "$2" in
    library)     set -- "$1" "$2" "$3" "$4" ;;
    daemon)      set -- "$1" "$2" "$3" "$4" --ring daemon ;;
    disk-kill)   set -- "$1" "$2" "$3" "$4" --ring daemon --ring-kill 40 ;;
    s3-kill)     set -- "$1" "$2" "$3" "$4" --ring daemon --ring-store s3 --ring-kill 40 ;;
    raft-kill)   set -- "$1" "$2" "$3" "$4" --ring daemon --ring-raft --ring-kill 20 ;;
    client)      set -- "$1" "$2" "$3" "$4" --ring client ;;
    client-kill) set -- "$1" "$2" "$3" "$4" --ring client --ring-kill 40 ;;
    client-raft-kill) set -- "$1" "$2" "$3" "$4" --ring client --ring-raft --ring-kill 20 ;;
    *) echo "unknown ring: $2" >&2; exit 2 ;;
esac
build=$1 ring=$2 seed=$3 rounds=$4
shift 4

# run <what> <log> <pattern of the line to show> <options of the driver>
run() {
    what=$1 log=$2 pattern=$3
    shift 3
    if "$build/fuzz_diff" --seed "$seed" "$@" > "$log" 2>&1; then
        echo "$what, seed $seed: ok, $(grep -E "$pattern" "$log" | tail -1 | sed 's/^ *//')"
    else
        echo "$what, seed $seed: FAILED, full log in $log"
        grep -v '^\[excused' "$log" | head -60
        return 1
    fi
}

status=0
run "$ring" "$build/fuzz_ring_${ring}_$seed.log" '^  (DML|[0-9]+ requests)' \
    --only-diff --diff-rounds "$rounds" "$@" || status=1
run "$ring, several clients" "$build/fuzz_ring_${ring}_clients_$seed.log" '^    transactions ' \
    --only-clients --diff-rounds $((rounds * 4)) "$@" || status=1
exit $status
