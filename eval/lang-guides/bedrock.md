# Bedrock in one sitting

Bedrock (`#lang bedrock`) is a small, explicitly typed systems language with Lisp syntax.
The compiler type-checks your code, **proves every array index, slice bound, shift amount and
division with the Z3 solver**, and compiles it through LLVM (`-O3` by default) to a native
object file with C-ABI exports. Proven checks cost nothing at run time: there are no hidden
bounds checks, no garbage collector and no runtime beyond `malloc`/`free`.

If the compiler cannot prove something, the build fails and prints a counterexample. Most of
the work of writing bedrock is shaping code so that facts the solver needs are visible. The
rules for that are short and are listed under [Proofs](#proofs-what-the-solver-can-see).

```
lang-maker check src/solution.rkt [--importers] [--json]
lang-maker build src/solution.rkt -o out/solution.o [--emit-h out/solution.h] [--audit report.txt] [-O0..3] [-g]
lang-maker test  src/solution.rkt [--mode native|interp|both|model] [--seeds N] [--fuzz Ns|N] [--corpus-dir dir] [-j N] [--replay tape:<hex>] [--trace]
lang-maker fmt | lint | show | map | lsp
```

## A complete module

```racket
#lang bedrock

;; Sum of the bytes of buf[0..n).
(define-fn (sum [buf : (Ref (Slice u8 n))] [n : u64]) -> u64
  (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i n)
    (if (< i n)
        (recur (+ i 1) (+ acc (zext u64 (slice-ref buf i))))
        acc)))

;; C: uint64_t lib_sum(const uint8_t *buf, uint64_t len);
(export-c (lib_sum [buf : (Ref (Slice u8 len))] [len : u64]) -> u64
  (sum buf len))
```

`(slice-ref buf i)` needs `i < n`. The solver gets that from the `if` condition, and the loop
invariant `(<= i n)` must hold on entry (`0 <= n`) and after every `recur` (`i + 1 <= n`,
which follows from `i < n`).

### C ABI mapping

| C parameter | bedrock parameter |
|---|---|
| `uint64_t x` (also `u8 u16 u32 i8 ... i64`) | `[x : u64]` |
| `const T *p` with length `n` | `[p : (Ref (Slice T n))]` and `[n : u64]` |
| `T *p` with length `n` (written) | `[p : (Mut (Slice T n))]` and `[n : u64]` |
| `void` result | `-> Unit` (body ends with `(void)`) |
| `Obj *` returned by a constructor | `-> (Box Obj)` (see [Handles](#handles-ownership-and-threads)) |
| `Obj *h` shared, possibly by several threads at once | `[h : (Ref Obj)]` |
| `Obj *h` used by one caller at a time, written | `[h : (Mut Obj)]` |
| `Obj *h` passed to the function that frees it | `[h : (Box Obj)]` |

The slice's length variable must be another parameter of the same export (any name). An
`export-c` body may be several expressions; the last is the result. Exports cannot perform
effects, so every abort must be handled inside. An export cannot be called from bedrock code:
put shared logic in a `define-fn` and call that from each export.

## Types

| Type | Notes |
|---|---|
| `u8 u16 u32 u64 i8 i16 i32 i64` | Machine integers. No implicit conversions. |
| `bool` | `#t`, `#f` |
| `Unit` | What `when`, `slice-set!`, `for-index` return. `(void)` makes one. |
| `(Array T k)` | `k` elements inline, `k` a literal. A plain value (copied). |
| `(Slice T n)` | `n` elements elsewhere; only behind `Ref`/`Mut`. `n` is a variable in scope. |
| `(Ref T)` / `(Mut T)` | Shared / exclusive borrow. Allowed in parameters, scoped bindings, and `#:from` borrow returns (including 8-byte null-niche `(Option (Ref T))` / `(Option (Mut T))`). |
| struct, union | `define-struct` (optional `#:linear`), `define-union` (below) |
| `(Fn ([x : T] ...) -> R)` | A closure parameter (optional `#:no-suspend`, `#:send`, `#:static`, `#:scoped-to <param>`). Can be passed down, never stored or returned. |
| `(OptionalBox T)` | Nullable, owned pointer from `bedrock/std/optional-box`. Drops its child automatically. |
| `(Vec T)` | Growable owned array from `bedrock/std/vec`, freed automatically. |
| `StrBuf` | Owned UTF-8 string buffer from `bedrock/std/str`, freed automatically. |
| `(Box T)` | An owned heap object, `(box-new v)`. Used for handles given to C (below). |
| `AtomicU64` | An atomic 64-bit cell, for state shared between threads (below). |

**Integer literals use bidirectional contextual typing and default to `i64` when unconstrained.**
A literal in a position whose integer type is known (`let`/`var`/`loop` with a typed expression or
annotation, binary/comparison ops against a typed value, function arguments, `return`, `array-make`,
slice/array index positions) adopts that type automatically and is range-checked at compile time.
Annotate bindings when no outer context fixes the width (e.g. `(loop ([i : u64 0]) ...)`).

## Expressions

```racket
(let ([x e] [y : u32 e]) body ...)      ; parallel immutable; optional type annotation
(let* ([a e] [b (f a)]) body ...)       ; sequential immutable
(let-else ([(Some x) opt]) (return 0))  ; bind refutable pattern or diverge (statement or block form; optional #:ref/#:mut)
(if-let ([(Some x) opt]) then else)     ; conditional pattern binding (also `when-let`)
(try? expr)                             ; propagate None / Err via early return
(try-or expr AbortEff)                  ; unwrap Option / Result or perform AbortEff
(var [x : u64 0] [y : u64 1])           ; statement-style mutable locals (or `(var ([x : u64 0]) body ...)`)
(set! x (+ x 1))                        ; mutate a `var` binding (drops old owned value; rejected while borrowed)
(defer expr ...)                        ; run cleanup on scope exit (including early return and abort)
(return expr)                           ; early return from current function (runs drops & checks #:ensures)
(if c then else)
(cond [c1 e ...] [c2 e ...] [else e ...])
(when c e ...)  (unless c e ...)        ; return Unit (non-Unit body values are discarded & dropped cleanly)
(ignore expr)                           ; discard a value (drops owned resources immediately), returns Unit
(begin e ... last)
(f arg ...)                             ; call
(while cond #:invariant p body ...)     ; desugars to loop; supports optional `#:label name`
(loop [lbl] ([x : T init] ...) #:invariant p body) ; `(recur [lbl] e ...)` / `(continue [lbl] e ...)` / `(break [lbl] [val])`
(for-index ([i n]) body ...)            ; i from 0 below n (u64); body knows (< i n); returns Unit
(switch expr [(k1 k2) body ...] [else body ...]) ; integer jump-table dispatch
(lambda (x y) body)                     ; param types inferred from expected `(Fn ...)`, or annotated `[x : T]`
(define-syntax-rule (pat ...) tmpl)     ; native hygienic macro (also `define-syntax` with `syntax-rules` & `let-syntax`)
```

`loop` accepts an optional label (`(loop outer ([i : u64 0]) ...)`) so `(break outer val)` and
`(continue outer ...)` can target enclosing loops directly without splitting into helper functions.
Mutable `var` locals cannot appear in contracts or slice length indices; snapshot into `let` first.

Write a state machine as a loop that starts with a `switch` on one of its variables, with the arms
in the order the states usually follow each other: `(recur 2 ...)` jumps straight to the arm for 2
if it comes later in the `switch`, like falling through a `case` in C.

### Integers

| Operation | Meaning |
|---|---|
| `+ - *` | Wrapping (two's complement), like C unsigned arithmetic. |
| `+! -! *!` | Checked: the solver must prove no wrap. |
| `min max clamp` | Built-in `(min a b)` / `(max a b)` / `(clamp x lo hi)` on integers and `f64`; the solver sees their exact bounds. |
| `/ rem` | The solver must prove the divisor is non-zero (and no `INT_MIN / -1`). Signedness follows the type. |
| `shl shr` | The amount must be provably below the width (`(shr x 3)` is free; `(shr x k)` needs a fact `k < 64`). `shr` is arithmetic on signed types. |
| `bitand bitor bitxor bitnot neg` | As in C |
| `= != < <= > >=` | Signedness follows the operand type. |
| `and or not` | Short-circuit `and`/`or`. |
| `(zext u64 x)` `(sext i64 x)` `(trunc u8 x)` | Explicit widening/narrowing. `sext` also reinterprets same-width unsigned as signed: `(sext i64 (the-u64))`. |
| `(load-le u32 s off)` `(load-be ...)` | Read a scalar from a byte slice at any offset; needs `off <= n` and `n - off >= 4`. |
| `(store-le! u32 s off v)` `(store-be! ...)` | Write one, same obligation. |
| `(ctz x)` `(clz x)` `(popcnt x)` | Trailing / leading zeros (the width for 0), set bits. Same type as `x`; the solver knows the result is at most the width. |
| `(bswap x)` | Reverse the bytes of a 16-, 32- or 64-bit integer. |
| `(rotl x k)` `(rotr x k)` | Rotate; `k` is taken modulo the width, so it needs no proof. |
| `(mul-hi x y)` | High half of the double-width product (`u64 * u64 -> u128 >> 64`); signedness follows the type. |
| `(crc32-ieee state word)` | Update a `u32` IEEE CRC register with a `u8`, `u16`, `u32` or `u64` word, least significant byte first. Initialize with `#xffffffff` and complement the final result for IEEE 802.3. |
| `(clmul32 x y)` | Carryless product of two `u32` polynomials over GF(2), returned as a `u64`. |
| `(clmul64 x y)` | Carryless product of two `u64` polynomials. The low and high halves occupy lanes 0 and 1 of a `(Simd u64 2)`. |

### Slices, arrays and views

```racket
(slice-ref s i)                 ; needs (< i n)
(slice-set! s i v)              ; s must be Mut; needs (< i n)
(let-view ([sub (sub-slice s start len)]) body)        ; needs start <= n and len <= n - start
(let-view #:mut ([sub (sub-slice s start len)]) body)  ; writable view of a Mut slice
(let-view ([x (slice-at s i)]) body)                   ; borrow one element (Ref T)
(let-view #:mut ([(lo hi) (split-at s k)]) body)       ; two disjoint Mut halves; needs k <= n

(define-fn (hex-digit [v : u8]) -> u8
  #:requires (< v 16)
  (let ([tbl : (Array u8 16) (array-make 48 49 50 51 52 53 54 55 56 57 97 98 99 100 101 102)])
    (array-ref tbl (zext u64 v))))   ; array-ref needs index < 16
```

Bulk operations compile to `memcpy` / `memmove` / `memset` / `memcmp`. Each range needs the
same proof as a view: `off <= n` and `k <= n - off`.

```racket
(slice-copy! dst doff src soff k)   ; dst Mut, src a different slice (Ref or Mut), same element type
(slice-move! s doff soff k)         ; within one Mut slice; the ranges may overlap
(slice-fill! s off k v)             ; integer, bool or f64 elements
(slice-equal? a aoff b boff k)      ; -> bool; integer or bool elements
(slice-compare a aoff b boff k)     ; -> i64 -1 / 0 / 1 in unsigned byte order; u8 slices
```

`(array-repeat v k)` makes `k` copies of `v`; `(array-set! a i v)` writes. For module-level
read-only static constants and lookup tables, use `define-const`:

```racket
(define-const POW10 : (Array u64 4) (array-make 1 10 100 1000))
(define-const MAX_ITEMS : u64 256)

(define-fn (power10 [i : u64]) -> u64 #:requires (< i 4)
  (array-ref POW10 i))
```

`define-const` emits a `.rodata` LLVM constant (`private unnamed_addr constant`) with zero stack
allocation, works cross-module, and scalar `define-const` values fold directly into contracts and
slice bounds. Indexing a 256-entry table with `(zext u64 byte)` is proved automatically.

### User-defined scoped views (`define-view`)

Custom containers can define zero-overhead scoped borrow projections using `define-view` and
`yield`, usable inside `let-view` and `with-view`:

```racket
(define-view (pair-first [p : (Ref Pair)]) -> [a : (Ref u64)]
  (let-view ([f (field p a)])
    (yield f)))

;; Works directly in let-view and chained with-view:
(let-view ([(s n) (vec-slice v)]) ...)
(with-view ([a w -> (wrapper-pair) (pair-first)]) (deref a))
```

### Structs, unions, derive, match, alignment

```racket
(define-struct Point #:layout c #:derive (clone eq hash) [x : i64] [y : i64])
(define-struct CachePadded #:layout c #:align 64   ; explicit power-of-2 alignment (<= 4096)
  [a : AtomicU64]
  [b : AtomicU64 #:align 64])                      ; field-level alignment separates cache lines
(let ([p (Point 1 2)]) (field p x))      ; construct, read
(set-field! p x 5)                       ; p must be an owned local or Mut
(replace-field! p x 6)                   ; returns the previous x by value

(define-union Shape #:derive (clone eq hash)
  (Circle [r : u32])
  (Rect [w : u32] [h : u32]))
(define-fn (area [s : (Ref Shape)]) -> u64
  (match s
    [(Circle r) (* (zext u64 r) (zext u64 r))]
    [(Rect w h) (* (zext u64 w) (zext u64 h))]))
```

`#:derive (clone eq hash)` (or single `#:derive eq`) on `define-struct` and `define-union`
generates checked `<kebab-name>-clone`, `<kebab-name>-eq?`, and `<kebab-name>-hash` functions
(matching `HashMap`'s callback signatures directly, and accepting per-type-arg callbacks on
`#:forall` types; works across nested `Vec`/`Option`/`Result`/`StrBuf`/`ByteBuf`/`CString`/`Box`/`Shared`/arrays and recursive types).

`match` (as well as `if-let`, `when-let`, and `let-else`) supports rich patterns: nested union
and struct destructuring `(Point 0 y)`, `(box pat)` dereferencing, integer/char/bool/`define-const`
literals, `(or p1 p2 ...)` alternations, and `#:when guard` arm guards (where non-scalar pattern
bindings are read-only `Ref` borrows inside the guard):

```racket
(match #:ref expr
  [(Add (box (Lit 0)) (box r)) (eval-expr r)]
  [(or (Add (box l) (box r)) (Sub (box l) (box r))) #:when (same? l r) ...]
  [_ ...])
```

A struct is a convenient way to return two or three values from a helper.

Structs marked `#:linear` cannot be silently dropped on any exit path (including branches,
overwrites, `return`, and `#:abort` unwinds); they must be explicitly consumed by a function
in their defining module via `(destruct-struct (Tx id acc) tx body ...)`. Generic functions
and containers can accept linear types via `[T #:linear]` bounds:

```racket
(define-struct Tx #:linear [id : u64] [acc : u64])

(define-fn (tx-commit [tx : Tx]) -> u64
  (destruct-struct (Tx id acc) tx (+ id acc)))
```

### Signature-local borrow returns (`#:from`)

Functions can return `(Ref U)`, `(Mut U)`, `(Option (Ref U))`, `(Option (Mut U))`,
`(Result (Ref U) E)`, or `(Ref (Slice U k))` tied to one or more borrowed parameters with
`#:from (param ...)` (omittable when there is only one borrowed parameter). `(Option (Ref T))`
and `(Option (Mut T))` use an 8-byte null-pointer niche layout with zero tag overhead:

```racket
(define-fn (first-elem [v : (Ref (Vec u64))]) -> (Option (Ref u64))
  #:from (v)
  (vec-get v 0))

;; At the call site, `v` stays borrowed until `r` is no longer live:
(let-else ([(Some r) (first-elem v)]) (return 0))
(deref r)
```

### Functions, contracts, generics, closures

```racket
(define-fn (u16-at [buf : (Ref (Slice u8 n))] [n : u64] [off : u64]) -> u64
  #:requires (and (<= off n) (>= (- n off) 2))     ; callers must prove this
  #:ensures (< result 65536)                        ; this function must prove it; callers learn it
  (let* ([lo (slice-ref buf off)] [hi (slice-ref buf (+ off 1))])
    (bitor (zext u64 lo) (shl (zext u64 hi) 8))))

(define-fn (apply-all #:forall (T) [xs : (Ref (Slice T n))] [n : u64]
                      [f : (Fn ([x : (Ref T)]) -> u64)]) -> u64
  (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i n)
    (if (< i n)
        (let-view ([x (slice-at xs i)]) (recur (+ i 1) (+ acc (f x))))
        acc)))
;; call: (apply-all xs n (lambda (x) (* (deref x) 2)))
```

`(deref r)` reads through a `Ref`/`Mut` of a scalar. Generic functions and closures are fully
specialized and inlined: they cost nothing at run time. Named top-level functions auto-eta-expand
when passed directly where a `(Fn ...)` is expected (e.g., `hash-u64`, `eq-u64`), lambda parameter
types are inferred from the expected `(Fn ...)`, and generic return type variables (`R`) are
inferred bidirectionally without needing `#:types`.

### Abort effects (early exit / errors)

```racket
(define-effect Overflow #:abort)
(define-effect (ParseErr [code : i64] [pos : u64]) #:abort)   ; payload-bearing abort!

(define-fn (checked-total [buf : (Ref (Slice u32 n))] [n : u64]) -> u32
  #:effects (Overflow)                       ; must list what it may perform
  (loop ([i : u64 0] [acc : u32 0]) #:invariant (<= i n)
    (if (< i n)
        (let* ([v (slice-ref buf i)] [s (+ acc v)])
          (when (< s acc) (perform Overflow))
          (recur (+ i 1) s))
        acc)))

(export-c (lib_total [buf : (Ref (Slice u32 len))] [len : u64]) -> i64
  (handle (zext i64 (checked-total buf len))
    [(Overflow) -1]))                         ; the clause's value is the handle's value
```

After `(unless c (perform E))` or `(when c (return ...))` the solver knows the remaining condition.
Abort payloads support scalars and owned aggregates (not `Ref`/`Mut`/`Slice`/`Fn`) and drop
unwound locals deterministically. Aborts compile to plain branches.

### Colourless async suspension and `#:taint` capabilities

- **Colourless suspension:** `Suspend`, `SuspendWait`, and `actor-ask!` do not need to be
  declared in `#:effects` of every intermediate helper. The compiler infers transitive
  suspension across modules and enforces opt-in `#:no-suspend` barriers on `define-fn`,
  `export-c`, `define-actor` handlers, `with-epoch`, `#:drop`, and dispatch tables.
- **`#:taint` capability effects:** `(define-effect OsFs #:taint)` declares an un-swallowable
  capability effect (used by `bedrock/std/os` for `OsClock`, `OsRandom`, `OsEnv`, `OsFs`,
  `OsStdio`, `OsThread`, `OsNet`). Unlike regular effects, a `#:taint` effect cannot be caught
  or silenced by `handle`; it propagates to the entry point and is checked against `#lang bedrock/package`
  effect and `import-c` ceilings.

## Proofs: what the solver can see

The solver combines fast Tier-1 rules (including a difference-bound matrix solver, mutable `var`
SSA tracking, and automatic loop-invariant inference) with Z3 `QF_BV` for remaining obligations,
and caches check/proof/test results incrementally across runs. It reasons about **index terms**:
literals, integer variables (including SSA-tracked `var` updates), `+`, `-`, multiplication,
bitwise operations, shifts, `min`/`max`/`clamp`, and nested expressions (including nested loads,
`if` expressions, and `#:ensures` of nested calls). It knows:

- the function's `#:requires`;
- the conditions of enclosing `if`/`cond`/`when` (negated in the else branch), and of `and`
  operands to the left;
- `let` bindings, SSA-tracked `var` assignments, and nested subexpressions (including `min`/`max`/`clamp` and pure `if` results);
- the `#:ensures` of calls (both `let`-bound and nested);
- written or inferred loop invariants and `for-index` bounds;
- the negation of a condition after a branch that always aborts or returns early.

Practical rules:

1. **Write bounds so they cannot wrap.** Arithmetic is on 64-bit bitvectors, so
   `(<= (+ off 4) n)` is refuted by `off = 2^64 - 2`. Write `(and (<= off n) (>= (- n off) 4))`.
   Products wrap too: `(< (+ (* k 3) 2) cap)` needs an upper bound on `k` such as `(< k 65536)`.
2. **Invariants must carry every bound used after `recur`.** Simple monotonicity/bounds invariants
   are often inferred automatically; when a loop tracks multiple related positions (e.g. a read
   position and a write position), write both explicitly, e.g. `#:invariant (and (<= i n) (<= o cap))`,
   and check room before writing: `(if (>= (- cap o) 4) ... -1)`.
3. **Masks give bounds.** `(bitand x 255)` is below 256, and `(bitand h (- m 1))` is below
   `m` when `m > 0` is known.
4. **Snapshot `var` locals for contracts and slice lengths.** While `var` assignments are tracked
   by SSA inside expressions and loops, slice length indices and `#:requires`/`#:invariant`
   clauses still refer to immutable bindings (`let`).
5. **Read the counterexample and hint.** A refuted obligation prints the goal, active relevant
   facts, concrete counterexample values, and targeted fix hints (wrap, shift, ctz/clz, loop
   invariant).

`assert` adds a goal you want proved: `(assert (< i n))`. `#:ghost ([n : u64])` declares a
length that exists only for checking (no runtime parameter).

## The standard library

All `bedrock/std/*` modules load with zero Racket (native `syntax-rules` expansion):

- `bedrock/std/vec`: `(Vec T)` — owned growable array with automatic drop, `(let-view ([(s n) (vec-slice v)]) ...)`, `(let-view ([(s n) (vec-mut-slice v)]) ...)`, `vec-get` / `vec-get-mut` (`#:from` returning 8-byte niche `(Option (Ref/Mut T))`), `vec-push!`, `vec-pop!`, `vec-set!`, `vec-reserve!`, `vec-clone`, `vec-eq?`, `vec-hash`, `vec-with-ref`, `vec-with-mut`, `vec-with-slice`, `vec-with-mut-slice`.
- `bedrock/std/hashmap`: `(HashMap K V)` — open-addressed generic hash map (`hashmap-new`, `hashmap-insert!`, `hashmap-contains?`, `hashmap-get-ref`, `hashmap-get-mut`, `hashmap-with-ref`, `hashmap-with-mut`, `hashmap-remove!`, `hashmap-for-each`, `hash-u64`, `eq-u64`, ...). Pass `hash-u64` / `eq-u64` (or `#:derive`-generated `*-hash` / `*-eq?`) directly (auto eta-expansion!).
- `bedrock/std/optional-box`: pointer-sized ownership for recursive structures (`box-empty`, `box-present`, `box-empty?`, `box-as-ref`, `box-as-mut`, `box-with-ref`, `box-with-mut`, `optional-box-view`, `optional-box-mut-view`). Dropping a chain visits its children recursively, so bound its depth or use a vector for unbounded input.
- `bedrock/std/option`: `(Option T)` (`None`, `Some`, `option-is-some?`, `option-is-none?`, `option-as-ref`, `option-as-mut`, `option-unwrap-or`, `option-unwrap-or-else`, `option-map`, `option-and-then`, `option-with-ref`, `option-with-mut`, `option-clone`, `option-eq?`, `option-hash`). Zero `unsafe`.
- `bedrock/std/result`: `(Result T E)` (`Ok`, `Err`, `result-is-ok?`, `result-is-err?`, `result-unwrap-or`, `result-unwrap-or-else`, `result-map`, `result-map-err`, `result-and-then`, `result-clone`, `result-eq?`, `result-hash`). Zero `unsafe`.
- `bedrock/std/bytes`: `ByteBuf` (`bytebuf-new`, `bytebuf-push!`, `bytebuf-push-u16-le!`, `bytebuf-push-u32-le!`, `bytebuf-push-u64-le!`, `bytebuf-append-slice!`, `bytebuf-clear!`, `bytebuf-slice`, `bytebuf-mut-slice`, `bytebuf-clone`, `bytebuf-eq?`, `bytebuf-hash`) + `bytes-eq?`, `bytes-hash`, `bytes-cmp`, `bytes-starts-with?`, `bytes-find-byte`. Zero `unsafe`.
- `bedrock/std/str`: safe freestanding UTF-8 string buffer `StrBuf` (`strbuf-new`, `strbuf-from-utf8`, `strbuf-push-char!`, `strbuf-push-str!`, `strbuf-push-buf!`, `strbuf-push-lit!`, `strbuf-slice`, `strbuf-clone`, `strbuf-eq?`, `strbuf-hash`) and UTF-8 / ASCII slice utilities (`str-utf8-validate`, `str-decode-char`, `str-find`, `str-trim-view`, `str-parse-i64`, `str-parse-u64`). Zero `unsafe`.
- `bedrock/std/fmt`: safe freestanding multi-part text/IR formatter built on `StrBuf` — native `syntax-rules` `(fmt! out "lit" (u64 x) (i64 y) (hex h) (hex0x h) (bool b) (char c) (str s n) (buf b) (esc s n) (pad-u64 v w cp) (custom fn x))` and `(fmt-new ...)`. Zero `unsafe`, zero Racket.
- `bedrock/std/intern`: safe freestanding data-oriented string interner (`SymId` with derived `clone`/`eq?`/`hash`, `Interner`, `intern!`, `intern-lit!`, `intern-lookup`, `intern-slice`, `intern-fmt!`), dense `u32`-indexed arena `(IdPool T)`, and packed variable-length list store `(SpanPool T)` / `IdSpan`. Zero `unsafe`, zero Racket.
- `bedrock/std/once`: `(OnceBox T)` — thread-safe once-initialized heap cell (`once-box-new`, `once-box-is-init?`, `once-box-set!`, `once-box-as-ref`, `once-box-as-mut`, `once-box-get-or-init` scoped view, `once-box-with-ref`, `once-box-with-mut`), TSan-clean and ASan-clean with zero `unsafe` for callers.
- `bedrock/std/sync`: safe OS synchronization primitives (`Mutex`, `ReentrantMutex`, `RwLock`, `Condvar`, plus 0-`unsafe` `Semaphore`, `Barrier`, `Latch`, `WaitFlag`) with `#:send` bounds and non-`#:send` RAII lock tokens.
- `bedrock/std/channel`: 0-`unsafe` bounded and unbounded MPMC channels (`ChanPair`, `Sender`, `Receiver`, `channel-bounded`, `channel-unbounded`, `sender-send!`, `sender-try-send!`, `sender-send-timeout-ns!`, `receiver-recv!`, `receiver-try-recv!`, `receiver-recv-timeout-ns!`).
- `bedrock/std/pool`: opt-in `ThreadPool`, `PoolFuture<R>`, `PoolScope` (`#:scoped-to`), and Z3-checked data parallelism (`par-for`, `par-for-chunks`, `par-for-chunks-mut`, `par-map`).
- `bedrock/std/task`: cooperative stackful fiber scheduler (`SimSched`, virtual clock, `SimChan`, `SimMutex`, `TaskYield`/`TaskNowNs`/`TaskSleepNs`, `with-os-tasks`/`with-sim-tasks`) wired to `bedrock/std/prop` choice-tape shrinking (`sim-run-with-tape!`).
- `bedrock/std/sys`: standard `Clock`, `ClockNanos`, `Random`, `EnvGet`, `Fs*` (`FsWriteAtomic` / `fs-write-atomic!`, `IoError`), and `Obj*` system effects plus deterministic in-memory handlers and hygienic `with-*` / `with-sys` handler macros.
- `bedrock/std/os`: opt-in `#:taint` capability-gated OS files (`OsFile`), TCP/Unix sockets (`TcpListener`, `TcpStream`, `UnixListener`, `UnixStream`), pipes (`OsPipe`), `OsPoller`, threads (`OsThread` with `#:static`), scoped threads (`os-thread-scope` / `os-scope-spawn!` with `#:scoped-to`, plus linear `ScopedTask` via `os-scope-fork!` / `os-task-join` / `os-task-detach!`), subprocesses (`OsProc` taint, `OsCmd`, `os-cmd-lit`, `os-cmd-arg-lit!`, `os-spawn`, RAII `OsChild`, `os-cmd-status`, `os-cmd-output`), and `with-os` / `with-os-*` bridges. Pulls in zero OS runtime symbols unless required.
- `bedrock/std/prop`: pure-Bedrock choice-sequence property testing (`Tape`, `prop-u64`, `prop-range-u64`, `prop-bytes`, `prop-vec-u64`, `prop-assume!`, `with-prop-tape`) with deterministic 3-stage shrinking and `--replay tape:<hex> --trace`.
- `bedrock/std/dst`: first-class Deterministic Simulation Testing toolkit — Antithesis-style assertion/guidance/event hooks (`dst-always!`, `dst-never!`, `dst-sometimes!`, `dst-expect-sometimes!`, `dst-reachable!`, `dst-expect-reachable!`, `dst-unreachable!`, `dst-state!`, `dst-maximize!`, `dst-minimize!`, `dst-event!`, `dst-swarm-mask`), `SwarmProfile`, 0-`unsafe` `SimNet`, crash-consistent 512-byte sector-tearing `SimDisk` (with `with-sim-disk-fs`), and `SimCluster`.
- `bedrock/std/oracle`: 0-`unsafe`, freestanding, WebAssembly-compatible Wing-Gong linearizability (`LinHistory`, `lin-check-kv`) and MVCC strict-serializability (`SerHistory`, `ser-check-strict`, `ser-check-strict-final`) history checkers.
- `bedrock/std/bytes-sugar`: byte-string literal helpers.

### Testing, allocation budgets, property tests and DST

`lang-maker test` runs `define-test` and `define-dst` blocks natively (`--mode native`), in the Core IR interpreter
(`--mode interp`), in both (`--mode both`), or against the Racket semantics model (`--mode model`),
caching passing pure test verdicts across runs. Tests can assert exact heap allocation budgets
with `#:max-allocs` and `#:max-bytes`, or take `[t : (Mut Tape)]` for shrinking property and DST tests.

`define-dst` (shorthand for `define-test #:deterministic`) enforces a static determinism gate:
any transitive `#:taint` OS effect (`OsClock`, `OsRandom`, `OsFs`, `OsNet`, `OsThread`, `OsEnv`)
or unannotated `import-c` is rejected at compile time. `--fuzz <Ns|N>` runs a coverage-guided
fuzz loop using 8-bit LLVM/Core IR edge coverage, CmpLog comparison-distance progress, swarm masks,
persistent `.tape` corpora (`--corpus-dir <dir>`), parallel workers (`-j <N>`), Antithesis vacuity
checks (`dst-sometimes!`/`dst-reachable!`), shrinking, and structured `--replay tape:<hex> --trace`
event timelines:

```racket
(define-test zero-alloc-fast-path #:max-allocs 0 #:max-bytes 0
  (= (sum-stack 5) 105))

(define-test (prop-roundtrip [t : (Mut Tape)])
  (let ([x (prop-range-u64 t 0 1000)])
    (= (decode (encode x)) x)))

(define-dst (dst-kv-linearizable [t : (Mut Tape)])
  (let ([v (sext i64 (prop-range-u64 t 1 100))])
    (var ([hist : LinHistory (lin-history-new)])
      (lin-record-write! hist 0 1 v 1 2)
      (lin-record-read!  hist 1 1 #t v 3 4)
      (let ([res (lin-check-kv hist 1000)])
        (let-view ([(nm nlen) (slice-lit "kv-linearizable")])
          (dst-always! (= (field res status) LIN_OK) nm nlen))))))
```

```racket
(vec-new #:types (u64))   (vec-with-cap #:types (u64) n)
(vec-push! v x)   (vec-len v)   (vec-pop! v)  ; -> (VecSome x) | (VecNone)
(vec-set! v i x)          ; -> bool, #f if i is out of range
(let-view ([(s n) (vec-slice v)]) ...)         ; scoped immutable slice borrow
(let-view ([(s n) (vec-mut-slice v)]) ...)     ; scoped mutable slice borrow
```

For optional allocations, `(vec-try-with-cap #:types (u64) n)` returns `(VecSome v)` with
length zero and capacity `n`, or `(VecNone)` on size overflow or allocation failure.
`(vec-try-zeroed-u8 n)` and `(vec-try-zeroed-i64 n)` return the same option with
`n` initialized elements on success. All three succeed for zero elements.
Subsequent growth through `vec-push!` or `vec-reserve!` still traps on allocation failure.

Do bulk work inside `vec-slice`/`vec-mut-slice`, using `slice-ref` and `slice-set!` on the slice
(proved, so unchecked at run time). To keep a vector in a struct and replace it, use
`(let-view #:mut ([v (field t items)]) ...)`. `(set-field! t items new-vec)` frees the old vector;
`(replace-field! t items new-vec)` returns it without cloning. Use `(ignore (hashmap-insert! ...))`
when discarding a return value.

## Making it fast

Proofs pay twice. A proved index becomes `getelementptr inbounds`, a proved `+! -! *!` becomes
`add nuw`/`nsw`, and a `Mut` parameter (or a `Ref` to plain data) of a `define-fn` is
`noalias`, so LLVM can vectorize and hoist where C would need `restrict`. Write loop counters
and offsets that cannot wrap as `(+! i 1)`, not `(+ i 1)`. `--no-ub-attrs` drops these facts,
which is only useful for bisecting a suspected miscompile.

Hints, all free when not taken:

- `(likely c)` / `(unlikely c)` around an `if` condition; the solver sees through them.
- `(prefetch s i)` / `(prefetch-write s i)`: any index, no proof (a prefetch never faults).
- After a `define-fn` header, next to `#:requires`: `#:inline always`, `#:inline never`,
  `#:cold` (an error path, kept out of the hot code).
- An `export-c` can also use `#:inline always` or `#:inline never` after the return type.
  With link-time optimization LLVM can inline a small exported routine into its C callers.
  This doesn't change the ABI or add aliasing assumptions to the export.

`#lang bedrock/abi` supports the same branch hints and export inlining controls.
For example, `(when (unlikely (not p)) (return 0))` evaluates the pointer test
once. Both branches remain valid. The compiler passes the expected boolean to
LLVM and keeps the condition on the branch. An explicit inline policy applies
to both the public wrapper and the implementation.

### SIMD

`(Simd T N)` is a 128- or 256-bit vector (`(Simd u8 16)`, `(Simd u64 4)`, `(Simd f64 2)`, ...).
Lane-wise `simd-add simd-sub simd-mul simd-add-sat simd-sub-sat simd-min simd-max simd-and
simd-or simd-xor simd-not simd-neg simd-shl simd-shr simd-div` (f64); compares `simd-eq simd-ne
simd-lt simd-le simd-gt simd-ge` give a mask for `simd-select`, `simd-movemask` (bits in a u64),
`simd-any`, `simd-all`, `simd-mask-count`. Also `simd-splat simd-make simd-extract simd-insert
simd-shuffle simd-bitcast simd-reduce-add`. `(simd-load (Simd u8 16) s off)` reads 16 elements
of a byte or same-type slice at any alignment (needs `off <= n - 16`); `(simd-store! s off v)`.
`(ctz mask)` of a movemask is the first matching lane, and the solver knows it is below the lane
count:

```racket
(export-c (find_byte [buf : (Ref (Slice u8 n))] [n : u64] [needle : u8]) -> i64
  (let ([vn (simd-splat (Simd u8 16) needle)])
    (loop ([pos : u64 0]) #:invariant (<= pos n)
      (if (and (>= n 16) (<= pos (- n 16)))
          (let ([m (simd-movemask (simd-eq (simd-load (Simd u8 16) buf pos) vn))])
            (if (!= m 0) (zext i64 (+ pos (ctz m))) (recur (+ pos 16))))
          (loop ([i : u64 pos]) #:invariant (<= i n)        ; scalar tail
            (if (< i n)
                (if (= (slice-ref buf i) needle) (zext i64 i) (recur (+ i 1)))
                -1))))))
```

### CPU features

On baseline x86-64 (SSE2), LLVM splits 256-bit vectors in two. A function can request
`#:target avx2`, `#:target (avx2 bmi2)` or `#:target x86-64-v3`. The checker requires a
matching `(cpu-has? ...)` guard unless the caller already provides those features.

```racket
(define-fn (sum-wide [s : (Ref (Slice u64 n))] [n : u64]) -> u64 #:target avx2
  ...)
(export-c (sum [s : (Ref (Slice u64 n))] [n : u64]) -> u64
  (if (cpu-has? avx2) (sum-wide s n) (sum-portable s n)))
```

The x86 feature names are `sse3 ssse3 sse4.1 sse4.2 popcnt avx avx2 fma bmi bmi2 aes pclmul vpclmulqdq gfni
avx512f avx512bw avx512vl avx512dq avx512cd avx512vbmi avx512vbmi2 avx512bitalg
avx512vpopcntdq avx512vnni x86-64-v2 x86-64-v3 x86-64-v4`. Use `#:target pclmul` for
hardware carryless products. The SSE4.2 CRC instruction uses the incompatible CRC32C polynomial.

On little-endian AArch64, `arm-crc32` and `arm-pmull` enable hardware IEEE CRC and
carryless products respectively. The compiler folds feature tests using Clang's
selected target and CPU flags. Queries for other architectures return false.
Both the model and the Core IR interpreter take the portable path.

Keep 256-bit `Simd` arguments and results within functions with matching `#:target`s.
Different features can change which registers pass a vector. Use `--march native` to
tune the whole program for one machine.

### Scratch memory

`with-arena` allocates from a region that is freed in one step when it exits; nothing
allocated in it may escape:

```racket
(export-c (squares_sum [n : u64]) -> u64
  (with-arena (a)
    (let* ([zero : u64 0] [buf (arena-alloc-slice a n zero)])   ; (Slice u64 n), all zero
      (let-view #:mut ([s (in-deref buf)])
        (for-index ([i n]) (slice-set! s i (* i i)))
        (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i n)
          (if (< i n) (recur (+! i 1) (+ acc (slice-ref s i))) acc))))))
```

### Build options

| Option | Effect |
|---|---|
| `--march native` / `x86-64-v3` / `<cpu>` | Tune the whole program for that CPU. |
| `--no-ub-attrs` | No `inbounds` / `nuw` / `nsw` / `noalias` (also implied by `--unknown=trap`). |
| `--max-specializations N\|unlimited` | Set an optional per-function specialization cap, or `unlimited` to disable the runaway-DAG guard (default: no per-function cap; or `BEDROCK_MAX_SPECIALIZATIONS`). |
| `--profile` | Where compile time goes (solver, specialization, LLVM). |

## Handles, ownership and threads

An API can hand the caller an opaque object: C sees `typedef struct Obj Obj;` and pointers,
bedrock defines the struct. Ownership crosses the ABI with the pointer:

- a constructor returns `(Box Obj)`: `(box-new (Obj ...))` allocates it and gives it to C;
- `(Ref Obj)` and `(Mut Obj)` parameters borrow it for one call;
- a `(Box Obj)` parameter takes it back. When the function returns, the box and everything it
  owns (vectors, maps, their elements) are freed. A free function's body is just `(void)`.

The freestanding core pulls in no threads and no locks: a C caller can create threads directly,
or Bedrock programs can opt into `bedrock/std/sync` (`Mutex`, `ReentrantMutex`, `RwLock`,
`Condvar`, `Semaphore`, `Barrier`, `Latch`, `WaitFlag`), 0-`unsafe` `bedrock/std/channel`
(bounded/unbounded MPMC channels), `bedrock/std/os` (`OsThread` with `#:send #:static`, scoped
`os-thread-scope` / `os-scope-spawn!` with `#:scoped-to` loan pinning, and linear `ScopedTask`
via `os-scope-fork!`), `bedrock/std/pool` (`ThreadPool`, `PoolFuture`, `PoolScope`, `par-for`,
`par-for-chunks`, `par-for-chunks-mut`, `par-map`), and `bedrock/std/task` (cooperative fiber
scheduler `SimSched`). What
makes sharing safe across threads is the borrow type. Through a `(Ref Obj)` nothing can be written
(the checker rejects `set-field!`, `vec-set!` and the like), so state that changes while being
shared must be atomic. `AtomicU64` can be a struct field or a vector element:

| Operation | Meaning |
|---|---|
| `(atomic-u64-new v)` | A new atomic (when building the struct or vector) |
| `(atomic-load a [#:order ord])` `(atomic-store! a v [#:order ord])` | Read (default `acquire`) / write (default `release`) |
| `(atomic-fetch-add! a d [#:order ord])` `(atomic-fetch-sub! a d [#:order ord])` | Wrapping add / subtract; returns the old value (default `acq-rel`) |
| `(atomic-cas! a expected new [#:order ord])` | Compare-and-swap; `#t` if it stored `new` (default `acq-rel`) |

`a` is a field reached through a `Ref`, `(field s total)`, or a borrowed element,
`(let-view ([cell (slice-at cells i)]) ...)`. Every atomic operation accepts an optional
`#:order relaxed|acquire|release|acq-rel|seq-cst` (validated for LLVM legality: loads allow
`relaxed`/`acquire`/`seq-cst`, stores allow `relaxed`/`release`/`seq-cst`, RMW/CAS/swap allow all
five). `(AtomicPtr T)` does the same for a pointer, a `(Shared T)` or a raw `(Ptr T)`:
`atomic-ptr-new`, `atomic-ptr-load`, `atomic-ptr-store!`, `atomic-ptr-swap!`, `atomic-ptr-cas!`.
For safe lazy thread-safe initialization without raw pointers, use `(OnceBox T)` from `bedrock/std/once`.

For an integer flag owned by a C caller, `bedrock/unsafe` provides
`(unsafe (ptr-atomic-load p))`. It performs an acquire load through a pointer
to `i32`, `u32`, `i64` or `u64`. The caller must keep the pointer live,
non-null and naturally aligned, and use compatible atomic operations for
concurrent accesses. The single-threaded model reads the pointed-to value.

```racket
(require bedrock/std/vec)

(define-struct Stats #:layout c
  [hits : (Vec AtomicU64)]
  [total : AtomicU64]
  [limit : u64])

;; C: Stats *stats_new(uint64_t n);
(export-c (stats_new [n : u64]) -> (Box Stats)
  (let ([v (vec-with-cap #:types (AtomicU64) n)])
    (for-index ([_i n]) (vec-push! v (atomic-u64-new 0)))
    (box-new (Stats v (atomic-u64-new 0) n))))

;; C: void stats_hit(Stats *s, uint64_t i);   safe to call from many threads at once
(export-c (stats_hit [s : (Ref Stats)] [i : u64]) -> Unit
  (let-view ([v (field s hits)])
    (vec-with-slice #:types (AtomicU64 Unit) v
      (lambda ([cells : (Ref (Slice AtomicU64 m))] [m : u64])
        (when (< i m)
          (let-view ([cell (slice-at cells i)])
            (atomic-fetch-add! cell 1)
            (void))))))
  (atomic-fetch-add! (field s total) 1)
  (void))

;; Raises total to at least x with a CAS loop; #t if this call changed it.
(export-c (stats_raise [s : (Ref Stats)] [x : u64]) -> bool
  (loop ([cur : u64 (atomic-load (field s total))])
    (cond
      [(>= cur x) #f]
      [(atomic-cas! (field s total) cur x) #t]
      [else (recur (atomic-load (field s total)))])))

;; C: void stats_set_limit(Stats *s, uint64_t x);   one caller at a time
(export-c (stats_set_limit [s : (Mut Stats)] [x : u64]) -> Unit
  (set-field! s limit x))

;; C: void stats_free(Stats *s);
(export-c (stats_free [s : (Box Stats)]) -> Unit
  (void))
```

The hidden tests also run under ThreadSanitizer (`--sanitize thread`) for tasks with threads,
and under AddressSanitizer with leak checking for all tasks.

## Known compiler limitations

- Calling an `export-c` function from bedrock fails (`unresolved call target`). Share a
  `define-fn` instead.

## Checklist when a build fails

- ``expected `u64`, got `i64` `` on a literal: annotate the binding (`[i : u64 0]`).
- ``obligation refuted ... slice-ref index in bounds``: which fact is missing? Add it to the
  `if` condition, the loop invariant, or the callee's `#:requires`; let-bind the pieces.
- ``loop invariant holds on entry`` refuted: the initial values break the invariant, or an
  initial value is an expression the solver cannot see (bind it with `let` first).
- ``shift amount must be below 32``: the shift amount needs a bound (`#:requires (< k 32)`).
