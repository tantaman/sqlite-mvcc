To replace C and raw LLVM IR as a language-building substrate, the compiler splits into two strict worlds: a compile-time Racket host (macros, dependent/linear types, SMT proofs) and a zero-runtime native pipeline (unboxed Core IR, MLIR, LLVM).
| Layer | Phase | Input → Output | Responsibility |
|---|---|---|---|
| 1. Surface #langs | Compile-time (Racket) | S-expressions / custom syntax → Syntax objects | User-facing DSLs, hygienic macros, custom syntax |
| 2. Turnstile+ | Compile-time (Racket) | Syntax objects → Typed Core IR + Proof obligations | Bidirectional types, affine/linear ownership, effect rows, monomorphization |
| 3. Rosette (Z3) | Compile-time (Racket) | Bitvector predicates → UNSAT (proven) or counterexample | Discharges bounds, alignment, overflow, and contract checks statically |
| 4. Core IR | Compile-time (Racket) | Verified AST → ANF / explicit-layout IR | Erases proofs/types, lowers one-shot effects, inserts deterministic drops |
| 5. MLIR | Native tool (mlir-opt) | Textual .mlir → llvm dialect | High-level CFG/loop opts, dialect lowering, C-ABI conversion |
| 6. LLVM / Clang | Native tool (clang) | LLVM IR → .o / .a / .so / binary | Register allocation, SIMD/ISA codegen, linking (zero Racket runtime) |
Stage 1: The Surface DSL (#lang bedrock)
Consider a small systems DSL built on this stack for zero-copy packet processing. It combines affine unique mutability (Mut), bitvector refinement contracts (#:requires), and a one-shot algebraic effect (BadMagic), then exports a plain C-ABI function.
#lang bedrock

(define-effect BadMagic)

;; Unique mutable slice of length n; no aliasing permitted.
;; Performs BadMagic if header byte 0 != 0xAA.
(define-fn (read-and-mark [pkt : (Mut (Slice u8 n))]
                          [off : u64]) -> u16
  #:effects (BadMagic)
  #:requires (and (>= n 8)
                  (<= off (- n 2)))
  (unless (= (slice-ref pkt 0) 0xAA)
    (raise BadMagic))
  (slice-set! pkt 1 0x01)
  (let* ([lo (u8->u16 (slice-ref pkt off))]
         [hi (u8->u16 (slice-ref pkt (+ off 1)))])
    (bitor lo (shl hi 8))))

;; Handles the effect locally and exports a flat C symbol:
;; int32_t process_packet(uint8_t *ptr, uint64_t len, uint64_t off)
(export-c process_packet ([ptr : (Ptr u8)] [len : u64] [off : u64]) -> i32
  (if (and (>= len 8) (<= off (- len 2)))
      (handle
        (let ([pkt (unsafe-slice-from-raw ptr len)])
          (u16->i32 (read-and-mark pkt off)))
        [(BadMagic) -1])
      -2))

Notice the boundary: process_packet validates the untrusted C caller's arguments once at the edge, establishes the refinement proof, handles the algebraic effect locally, and enters read-and-mark with full static guarantees.
Stage 2: Turnstile+ Type, Linearity & Effect Elaboration
When Racket expands #lang bedrock, Turnstile+ runs syntax-directed typing and elaboration rules in a single pass. Every expression elaborates into a Core IR node annotated with its type, remaining ownership context, effect row, and emitted verification conditions (VCs).
A simplified Turnstile+ rule for slice-ref:
(define-typed-syntax (slice-ref s idx) ≫
  [⊢ s ≫ s-ir ⇒ (Mut (Slice τ n))]
  [⊢ idx ≫ idx-ir ⇒ u64]
  ;; Emit an SMT proof obligation against the current path assumptions:
  #:do [(assert-vc! (current-assumptions) `(bvult ,idx-ir ,n))]
  --------
  ;; Proof succeeded: elaborate to an UNCHECKED memory load
  [⊢ (core:load-unchecked s-ir idx-ir τ) ⇒ τ])

Four things happen during this pass:
 * Ownership tracking: pkt has type (Mut (Slice u8 n)). Turnstile+ tracks its binding state in the type environment so pkt cannot be duplicated into two aliasing references or used after a move or drop.
 * Effect checking & lowering: read-and-mark declares #:effects (BadMagic). Because BadMagic is a one-shot, non-resuming effect (equivalent to typed exceptions/early exit), Turnstile+ forbids exporting it across export-c unhandled, then lowers the handle block by inlining or returning an unboxed (struct { tag: i1, val: u16 })—no heap allocation, no stack unwinding.
 * Proof obligation collection: Every slice-ref and slice-set! collects the current branch assumptions (from #:requires and enclosing if guards) and hands the bounds check to Rosette.
 * Type & proof erasure: n (the symbolic slice length inside the type) disappears from read-and-mark's runtime signature once bounds checks are discharged.
Stage 3: Rosette Compile-Time Verification
Turnstile+ invokes an isolated #lang rosette oracle module over 64-bit bitvectors (not mathematical integers) so integer wrap-around bugs are caught automatically.
#lang rosette/safe

(define (verify-vc assumptions goal)
  (clear-vc!)
  (define-symbolic n off (bitvector 64))
  (define pre (and (bvuge n (bv 8 64))
                   (bvule off (bvsub n (bv 2 64)))))
  ;; Verify that ALL accesses inside read-and-mark stay strictly in bounds
  ;; AND (+ off 1) cannot wrap around u64:
  (define sol
    (verify
      (begin
        (assume pre)
        (assert (bvult (bv 0 64) n))                   ; pkt[0]
        (assert (bvult (bv 1 64) n))                   ; pkt[1]
        (assert (bvult off n))                         ; pkt[off]
        (assert (bvugt (bvadd off (bv 1 64)) off))     ; no u64 overflow
        (assert (bvult (bvadd off (bv 1 64)) n)))))    ; pkt[off + 1]
  (unsat? sol)) ; #t => proven for all 2^128 inputs; otherwise print counterexample

If the programmer had lazily written (<= (+ off 2) n) instead of (<= off (- n 2)), Rosette would immediately fail compilation and return a concrete counterexample: off = 0xFFFFFFFFFFFFFFFF, n = 8 (where off + 2 wraps to 1 <= 8). Once verify returns UNSAT, all four runtime bounds checks are legally erased.
Stage 4: Bare-Metal Core IR (Explicit Layout, ANF)
After Turnstile+ finishes elaboration and Rosette returns UNSAT, the Racket compiler holds a tiny, monomorphized, A-Normal Form (ANF) Core IR. Types are strictly machine-level (ptr, u8, u16, i32, u64), closures are flat structs, and the BadMagic handler has been lowered into a tagged return or direct branch after inlining:
(core-module
  (fn process_packet ([ptr ptr] [len u64] [off u64]) -> i32
    (let* ([c1   (uge len 8)]
           [lim  (sub len 2)]
           [c2   (ule off lim)]
           [ok   (and c1 c2)])
      (if ok
          (let* ([b0 (load-u8 ptr 0)])
            (if (eq b0 170) ; 0xAA
                (begin
                  (store-u8 ptr 1 1)
                  (let* ([lo8  (load-u8 ptr off)]
                         [off1 (add off 1)]
                         [hi8  (load-u8 ptr off1)]
                         [lo16 (zext u8 u16 lo8)]
                         [hi16 (zext u8 u16 hi8)]
                         [sh   (shl hi16 8)]
                         [val  (or lo16 sh)])
                    (zext u16 i32 val)))
                -1)) ; BadMagic handler
          -2))))

Because this Core IR has a tiny semantics (~20 instructions), you can also run a Rosette translation-validation check comparing the Core IR interpreter against the high-level DSL semantics to verify that your compiler pass itself has no bugs.
Stage 5: Textual MLIR Emission
A ~150-line Racket pretty-printer serializes the Core IR directly into textual .mlir. Using MLIR's func, arith, scf (structured control flow), and llvm opaque pointers (!llvm.ptr) keeps C-ABI pointers exact without wrestling with C++ API bindings:
module {
  func.func @process_packet(%ptr: !llvm.ptr, %len: i64, %off: i64) -> i32 {
    %c0 = arith.constant 0 : i64
    %c1 = arith.constant 1 : i64
    %c2 = arith.constant 2 : i64
    %c8 = arith.constant 8 : i64
    %c8_16 = arith.constant 8 : i16
    %magic = arith.constant 170 : i8
    %mark = arith.constant 1 : i8
    %err_magic = arith.constant -1 : i32
    %err_bounds = arith.constant -2 : i32

    %c1_ok = arith.cmpi uge, %len, %c8 : i64
    %lim = arith.subi %len, %c2 : i64
    %c2_ok = arith.cmpi ule, %off, %lim : i64
    %in_bounds = arith.andi %c1_ok, %c2_ok : i1

    %res = scf.if %in_bounds -> (i32) {
      %b0 = llvm.load %ptr : !llvm.ptr -> i8
      %is_magic = arith.cmpi eq, %b0, %magic : i8

      %inner = scf.if %is_magic -> (i32) {
        %p1 = llvm.getelementptr inbounds %ptr[%c1] : (!llvm.ptr, i64) -> !llvm.ptr, i8
        llvm.store %mark, %p1 : i8, !llvm.ptr

        %p_lo = llvm.getelementptr inbounds %ptr[%off] : (!llvm.ptr, i64) -> !llvm.ptr, i8
        %lo8 = llvm.load %p_lo : !llvm.ptr -> i8

        %off1 = arith.addi %off, %c1 : i64
        %p_hi = llvm.getelementptr inbounds %ptr[%off1] : (!llvm.ptr, i64) -> !llvm.ptr, i8
        %hi8 = llvm.load %p_hi : !llvm.ptr -> i8

        %lo16 = arith.extui %lo8 : i8 to i16
        %hi16 = arith.extui %hi8 : i8 to i16
        %hi_sh = arith.shli %hi16, %c8_16 : i16
        %val16 = arith.ori %lo16, %hi_sh : i16
        %val32 = arith.extui %val16 : i16 to i32
        scf.yield %val32 : i32
      } else {
        scf.yield %err_magic : i32
      }
      scf.yield %inner : i32
    } else {
      scf.yield %err_bounds : i32
    }
    return %res : i32
  }
}

Stage 6: MLIR → LLVM IR → Native C-ABI Binary
Your Racket build driver shells out to standard LLVM/MLIR binaries to produce a drop-in native object file, shared library, or WebAssembly module:
# 1. Expand #lang bedrock, verify with Rosette, emit textual MLIR
racket bedrock-compile.rkt packet.rkt -o packet.mlir

# 2. Lower high-level MLIR dialects down to the LLVM dialect
mlir-opt packet.mlir \
  --convert-scf-to-cf \
  --convert-arith-to-llvm \
  --convert-cf-to-llvm \
  --convert-func-to-llvm \
  --reconcile-unrealized-casts \
  -o packet.llvm.mlir

# 3. Translate to standard LLVM IR
mlir-translate --mlir-to-llvmir packet.llvm.mlir -o packet.ll

# 4. Optimize and compile to a standalone native object file (zero runtime)
clang -O3 -c packet.ll -o packet.o

LLVM's optimizer sees the two consecutive little-endian byte loads (lo8 and hi8), fuses them into a single unaligned 16-bit load (movzx eax, word ptr [rdi + rdx] on x86-64), and links directly with C, Rust, or Zig via:
#include <stdint.h>
int32_t process_packet(uint8_t *ptr, uint64_t len, uint64_t off);

No Racket VM, no garbage collector, no runtime bounds checks, and no dynamic effect frames exist anywhere in packet.o.
Why This Functions as a "Language for Building Languages"
Once this 6-stage spine exists, you rarely touch MLIR or LLVM again. Building a new domain language or paradigm means composing #lang modules at the top three layers:
 * Add an Arena / Region memory model: Add a Region lifetime token in Turnstile+ and a Core IR pass that emits arena-alloc / arena-reset calls; Rosette verifies no pointer escapes its region.
 * Add Perceus RC for high-level functional DSLs: Add a single Core IR transformation pass (liveness + dup/drop + reuse analysis) that emits reference-count ops on heap pointers before MLIR serialization.
 * Add a GPU / SIMD DSL: Emit MLIR's vector or gpu dialects from your Core IR printer instead of scalar arith, while keeping the exact same Turnstile+ dependent shape types and Rosette bounds proofs.
