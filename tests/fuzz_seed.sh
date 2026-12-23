#!/bin/sh
# usage: fuzz_seed.sh <build dir> <seed>
# Runs the SQL comparison driver on one seed. Prints one line if it passes,
# and the mismatches if it does not.
log="$1/fuzz_seed_$2.log"
if "$1/fuzz_diff" --only-diff --diff-rounds 150 --seed "$2" > "$log" 2>&1; then
    echo "seed $2: ok, $(grep '^  Excused' "$log" | tr -s ' ')"
else
    echo "seed $2: FAILED, full log in $log"
    grep -v '^\[excused' "$log" | head -80
    exit 1
fi
