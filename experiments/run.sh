#!/usr/bin/env bash
# Reruns the nine checks recorded in the design doc's appendix ("Appendix: tests
# and the original gist"). See README.md in this directory for what each one shows.
#
#   experiments/run.sh                  # about two minutes; test 6 waits for a solver timeout
#   SYM_TIMEOUT=10 experiments/run.sh   # shorter wait in test 6
#
# Outcomes per line:
#   pass / FAIL   a claim the design relies on; any FAIL makes the script exit 1
#   same / DIFF   a measurement compared with the recorded run (LLVM 18.1.3, Z3 4.8.12);
#                 a DIFF is reported but does not fail the script
set -u
cd "$(dirname "$0")"
B=build
rm -rf "$B"
mkdir -p "$B"

pick() { for t in "$@"; do if command -v "$t" >/dev/null 2>&1; then echo "$t"; return; fi; done; echo "$1"; }
MLIR_OPT=${MLIR_OPT:-$(pick mlir-opt-18 mlir-opt)}
MLIR_TRANSLATE=${MLIR_TRANSLATE:-$(pick mlir-translate-18 mlir-translate)}
OPT=${OPT:-$(pick opt-18 opt)}
CLANG=${CLANG:-$(pick clang-18 clang)}
Z3=${Z3:-z3}
SYM_TIMEOUT=${SYM_TIMEOUT:-120}

for t in "$MLIR_OPT" "$MLIR_TRANSLATE" "$OPT" "$CLANG" "$Z3" nm; do
  command -v "$t" >/dev/null 2>&1 || { echo "missing tool: $t" >&2; exit 2; }
done
[ "$(uname -m)" = x86_64 ] || echo "warning: the assembly checks assume x86-64 Linux" >&2

fails=0
diffs=0
check() { # check "description" command...
  local d=$1; shift
  if "$@" >/dev/null 2>&1; then echo "  pass  $d"; else echo "  FAIL  $d"; fails=$((fails + 1)); fi
}
measure() { # measure "description" actual recorded
  if [ "$2" = "$3" ]; then echo "  same  $1: $2"; else echo "  DIFF  $1: $2 (recorded: $3)"; diffs=$((diffs + 1)); fi
}

# Instructions only: no directives, labels or comments.
insns() { grep -E '^[[:space:]]+[a-z]' "$1" | sed -e 's/[[:space:]]*#.*$//'; }
count() { insns "$1" | wc -l | tr -d ' '; }
same_insns() { diff <(insns "$1") <(insns "$2"); }
vs_record() { # vs_record built.s recorded.s
  if same_insns "$1" "$2" >/dev/null; then measure "$(basename "$1") against the recorded assembly" identical identical
  else measure "$(basename "$1") against the recorded assembly" different identical; fi
}
is() { [ "$1" = "$2" ]; }
asm() { "$CLANG" -O3 -S -masm=intel "$1" -o "$2" 2>/dev/null; }
seconds() { awk "BEGIN { printf \"%.2f\", $2 - $1 }"; }

echo "1. The gist's MLIR lowers with the flags the gist lists"
check "packet.mlir is the module from the gist, unchanged" \
  diff <(awk '/^module \{/{f=1} f{print} /^\}$/{if(f){exit}}' ../docs/original-gist/Lang-maker.md) packet/packet.mlir
check "mlir-opt lowers it to the llvm dialect" \
  "$MLIR_OPT" packet/packet.mlir --convert-scf-to-cf --convert-arith-to-llvm --convert-cf-to-llvm \
  --convert-func-to-llvm --reconcile-unrealized-casts -o "$B/packet.llvm.mlir"
check "mlir-translate emits LLVM IR" "$MLIR_TRANSLATE" --mlir-to-llvmir "$B/packet.llvm.mlir" -o "$B/packet.ll"
"$CLANG" -O3 -c "$B/packet.ll" -o "$B/packet.o" 2>"$B/packet.clang.err"
check "clang -O3 compiles it" test -s "$B/packet.o"
asm "$B/packet.ll" "$B/packet.s"
if grep -q 'overriding the module target triple' "$B/packet.clang.err"; then w=yes; else w=no; fi
measure "clang warns that the module carries no target triple" "$w" yes
vs_record "$B/packet.s" packet/expected/packet.s

echo "2. The two byte loads fuse into one 16-bit load"
check "movzx eax, word ptr [rdi + rdx] is present" grep -q 'movzx[[:space:]]*eax, word ptr \[rdi + rdx\]' "$B/packet.s"
measure "instructions in process_packet" "$(count "$B/packet.s")" 12

echo "3. The object links to C with no runtime"
check "the object's only symbol is process_packet" is "$(nm "$B/packet.o" | awk '{print $NF}')" process_packet
"$CLANG" -O2 packet/harness.c "$B/packet.o" -o "$B/harness" 2>/dev/null && "$B/harness" >"$B/harness.out"
check "the C harness prints the six expected results" diff "$B/harness.out" packet/expected/harness.out

echo "4. The bounds obligations are proven under n >= 8 and off <= n - 2"
check "z3 answers unsat" is "$("$Z3" proofs/vc_good.smt2 2>&1)" unsat

echo "5. The lazy precondition off + 2 <= n is refuted"
check "z3 answers sat" is "$("$Z3" proofs/vc_lazy.smt2 2>&1 | head -1)" sat
check "off = 2^64 - 1, n = 8 is a counterexample" is "$("$Z3" proofs/vc_lazy_claimed.smt2 2>&1)" sat

echo "6. Proof cost with a constant and with a symbolic element size"
t0=$(date +%s.%N); r=$("$Z3" -T:"$SYM_TIMEOUT" proofs/row_const.smt2 2>&1 | head -1); t1=$(date +%s.%N)
check "constant size 16: z3 answers unsat ($(seconds "$t0" "$t1") s; recorded: 0.05 s)" is "$r" unsat
t0=$(date +%s.%N); r=$("$Z3" -T:"$SYM_TIMEOUT" proofs/row_sym.smt2 2>&1 | head -1); t1=$(date +%s.%N)
check "symbolic size: z3 does not answer sat" test "$r" != sat
measure "symbolic size: z3's answer within $SYM_TIMEOUT s ($(seconds "$t0" "$t1") s)" "$r" timeout

echo "7. MLIR is not needed for the result in test 2"
for f in direct_inbounds direct_plain; do
  check "$f.ll passes the LLVM verifier" "$OPT" -passes=verify -disable-output "packet/$f.ll"
  asm "packet/$f.ll" "$B/$f.s"
  check "$f.ll gives the same instructions as the MLIR route" same_insns "$B/$f.s" "$B/packet.s"
done

echo "8. A tagged abort result, built two ways"
for f in tagged_scalar tagged; do
  check "$f.ll passes the LLVM verifier" "$OPT" -passes=verify -disable-output "packet/$f.ll"
  asm "packet/$f.ll" "$B/$f.s"
  "$CLANG" -O3 -c "packet/$f.ll" -o "$B/$f.o" 2>/dev/null
  "$CLANG" -O2 packet/harness.c "$B/$f.o" -o "$B/harness_$f" 2>/dev/null && "$B/harness_$f" >"$B/harness_$f.out"
  check "$f.ll: the C harness prints the six expected results" diff "$B/harness_$f.out" packet/expected/harness.out
done
check "scalars joined at one exit: the same instructions as the MLIR route" same_insns "$B/tagged_scalar.s" "$B/packet.s"
measure "struct constant on the abort path: instructions" "$(count "$B/tagged.s")" 22
if grep -q 'test[[:space:]]*dl, 1' "$B/tagged.s"; then w=yes; else w=no; fi
measure "struct constant on the abort path: a dead test of the tag remains" "$w" yes

echo "9. Three languages fuse into one loop (C transliteration of example 2)"
asm query/query.c "$B/query.s"
"$CLANG" -O3 -c query/query.c -o "$B/query.o" 2>/dev/null
check "the object defines handle_query and imports only pool_pin and pool_unpin" \
  is "$(nm "$B/query.o" | awk '{print $(NF-1), $NF}' | sort | tr '\n' ';')" "T handle_query;U pool_pin;U pool_unpin;"
check "the only calls are the pin and the unpin, so none is in the scan loop" \
  is "$(insns "$B/query.s" | awk '$1 == "call" { sub(/@PLT/, "", $2); print $2 }' | sort | tr '\n' ';')" "pool_pin;pool_unpin;"
"$CLANG" -O2 query/pool_test.c "$B/query.o" -o "$B/pool_test" 2>/dev/null && "$B/pool_test" >"$B/pool_test.out"
check "the five cases against a toy buffer pool print the expected results" diff "$B/pool_test.out" query/expected/pool_test.out
vs_record "$B/query.s" query/expected/query.s

echo
echo "tools: $("$CLANG" --version | head -1); $("$Z3" --version)"
echo "$fails failed, $diffs measurements differ from the recorded run"
[ "$fails" -eq 0 ]
