# Lang-maker: end-to-end design

Dec 10, 2026 · @Matt Wonlaw

## Summary

Lang-maker is a Racket-hosted toolkit for defining languages that compile to native code with no mandatory runtime. Every language elaborates into one typed kernel, one checker verifies it, and the output is an object file with C-ABI exports.

The design has two fixed points. The **kernel** is the semantic waist: ownership, effects and refinements live there and cross language boundaries intact. **Core IR** is the codegen waist: erased, monomorphic and small.

Nothing is implemented yet. The packet function in Worked example 1 has been compiled by hand through LLVM 18 to the expected assembly, and the appendix lists every test that was run. This design supersedes the six-layer sketch in the [original gist](https://gist.github.com/tantaman/94f55b8fcaea98203a8d131c12231190); the appendix maps one onto the other.

### Choices this design makes

| Area | Choice | Section |
| --- | --- | --- |
| Where safety is checked | One kernel checker. Language macros are untrusted. | Architecture |
| Borrowing | `Ref` and `Mut` are passing modes, not types that can be stored or returned. | Ownership |
| Effects | Two kinds, abort and call. Both cost nothing after specialization. | Effects |
| Refinements | Bitvector index refinements. Ghost or runtime is declared at the binder. | Indices and refinements |
| Proof | An SMT solver with three outcomes: proven, refuted, unknown. | Checking and proof |
| Crossing modules | Checked kernel bodies travel inside the compiled Racket module. | Modules, linking and specialization |
| Backend | LLVM IR text straight to clang. MLIR is a later, second backend. | Backend |
| Concurrency | Actors that are never re-entered, over a shared heap of immutable data. Not in v1. | Concurrency |

### How to work through it

Every choice above has a row in Open decisions with the alternatives and what would change the recommendation. Milestones orders the build so the riskiest choices are tested first.

## Goals and non-goals

The goal is a substrate where a new language is a set of Racket macros, and where a language author cannot break memory safety without writing `unsafe`.

### Goals

1. **Languages are macros, not compilers.** A language author writes Racket macros that expand into kernel terms. They never write a type checker, a lowering pass or a backend.
2. **Typed interop.** Languages call each other through kernel signatures. Ownership, refinements and effects survive the boundary, so nothing is copied or re-validated at a seam.
3. **One trusted checker.** Every term from every language passes the same kernel checker before anything is erased. A bug in one language's macros can produce a wrong program but not an unsafe one.
4. **No hidden checks.** A check that can be proven leaves no trace at run time. A check that cannot be proven is written in the source, never inserted silently.
5. **No runtime.** The output is a relocatable object with C-ABI exports. It links against nothing unless the program asks for it, such as an allocator or the actor runtime described under Concurrency.
6. **A runnable model.** Every program also runs inside Racket as a reference model, for a REPL, for unit tests and for checking the native code against.

### Non-goals for version 1

| Not in v1 | Instead |
| --- | --- |
| Full dependent types or interactive proof | Index refinements over bitvectors, discharged automatically |
| Borrows that can be stored or returned | Scoped passing modes and callbacks |
| Resumable effects: generators, async, multi-shot | Abort and call effects only; actor suspension comes later, under Concurrency |
| Concurrency and data-race freedom | Single-threaded semantics; shared mutable state only inside `unsafe`. Actors come later, under Concurrency. |
| Separate native compilation per module | Whole-program specialization per set of exports |
| A verified compiler | Differential testing, a checked build mode, later translation validation |
| GPU, SIMD and array backends | Listed under Extensions |
| Non-S-expression surface syntax | Racket readers allow it; not designed here |

## Architecture

Compilation has two phases joined by one stored artifact. Each module is expanded, checked and proven inside Racket; a build driver then specializes the whole program and emits native code.

&#91;embedded content: compile pipeline · 8 stages, 1 gate\]

The kernel checker is the only gate. Surface languages sit upstream of it and cannot reach Core IR any other way.

### Stages

| Stage | Runs | Takes | Produces | Trust |
| --- | --- | --- | --- | --- |
| Surface language | Per module | Source in any `#lang` | Kernel terms | Untrusted |
| Kernel checker | Per module | Kernel terms | Checked terms and proof obligations | Trusted |
| SMT solver | Per obligation | Bitvector obligations | Proven, refuted or unknown | Trusted |
| Module artifact | Per module | Checked terms | Signatures, kernel bodies and a Racket model, inside the `.zo` | Data format |
| Link and specialize | Per program | Artifacts reachable from the C exports | One monomorphic kernel program | Trusted |
| Lower | Per program | Monomorphic kernel | Core IR | Trusted |
| Emit | Per program | Core IR | LLVM IR text | Trusted |
| clang | Per program | LLVM IR | Object file | External |

### Two waists

The kernel is where languages meet. It keeps types, passing modes, effects and refinements, because those are what one language needs to know about another.

Core IR is where code generation starts. It has none of those, because by then they have been checked and are no longer needed.

Keeping the two apart is what lets the checker be small. It sees one language with one set of rules, however many surface languages exist.

## The kernel language

The kernel is a small, explicitly typed language that every surface language expands into. It is the only thing the checker reads, so its rules are the whole safety argument.

Its working name is `bedrock`, and it can be written directly as `#lang bedrock`. The forms are:

```racket
;; declarations
(define-struct S #:layout c|packed [field : t] ...)
(define-effect E #:abort)                      ; performing never returns
(define-effect (E [x : t] ...) -> t #:call)    ; performing returns the handler's value
(define-fn (f #:forall (a ...) #:ghost ([n : u64] ...) [x : param-type] ...) -> t
  #:requires p  #:ensures p  #:effects (E ...)
  body)
(export-c (name [x : param-type] ...) -> t body)
(import-c name signature)                      ; trusted

;; parameter types: owned, shared borrow, exclusive borrow
param-type ::= t | (Ref t) | (Mut t)

;; expressions
e ::= x | literal | (let ([x e] ...) e) | (if e e e) | (begin e ...)
    | (f e ...) | (prim e ...) | (lambda ([x : param-type] ...) e)
    | (slice-ref e e) | (slice-set! e e e) | (field e name) | (set-field! e name e)
    | (replace-field! e name e)
    | (let-view ([x view]) e)                ; x is a Ref to part of a value while e runs
    | (let-view #:mut ([x view]) e)          ; x is a Mut instead; the source must be owned or Mut
    | (for-index ([i e]) e)                  ; i runs from 0 below e; the body knows (< i e)
    | (loop ([x e] ...) #:invariant p e)     ; (recur e ...) continues, falling out ends it
    | (perform E e ...) | (handle e [(E x ...) e] ...)
    | (defer e e) | (assert p) | (unsafe e)

;; views: one field, one element, a run of elements (start, length), or both sides of a cut
view ::= (field e name) | (slice-at e e) | (sub-slice e e e)
       | (split-at e e)                      ; binds two names: (let-view #:mut ([(lo hi) (split-at s k)]) e)
```

The next four subsections define the parts that carry the design: types and integers, indices, ownership, and effects.

### Types, layout and integer semantics

Types are machine-level from the start, so layout is never inferred.

| Type | Meaning | Representation |
| --- | --- | --- |
| `u8` `u16` `u32` `u64`, `i8` to `i64`, `bool` | Machine integers | LLVM integer of the same width |
| `Unit` | No value | Nothing |
| `(Array t k)` | `k` elements inline, `k` a literal | `k` times the element size |
| `(Slice t n)` | `n` contiguous elements stored elsewhere. Unsized, so it appears only under `Ref` or `Mut`. | A pointer. The length is the index `n`. |
| A struct `S` | Named fields | As its `#:layout` says |
| `(Ptr t)` | A raw address. Usable only inside `unsafe`. | A pointer |
| `(Fn (param-type ...) -> t)` | A closure. Second-class: it can be passed down, never stored or returned. | Nothing, after specialization |

**Layout.** A struct declares `#:layout c` for the target's C layout or `#:layout packed` for no padding and alignment 1. Sizes and alignments are constants once the program is specialized.

**Bytes.** `load-le`, `load-be`, `store-le!` and `store-be!` read or write a scalar at any offset in a byte slice with alignment 1. Viewing bytes as a slice of structs needs a size obligation, an alignment obligation, and a struct with no invalid bit patterns.

**Integers.** Every safe operation is either total or guarded by a proven obligation, so safe kernel code has no undefined behaviour.

| Operation | Rule |
| --- | --- |
| `+` `-` `*` | Wrap. This is defined on every target and is exactly what the solver's bitvector theory means, so the solver's model is the machine's. |
| `+!` `-!` `*!` | Checked. Each creates an obligation that the result does not wrap. |
| Division, remainder | Obligation: the divisor is not zero, and not the signed overflow case. |
| Shifts | Obligation: the amount is below the width. |
| `zext` `sext` `trunc` | Explicit. There are no implicit conversions. |

### Indices and refinements

Refinements are limited to a small index language over bitvectors, and whether an index exists at run time is declared where it is bound.

**The index language.** An index term is a literal, an immutable integer variable, `+`, `-`, multiplication by a literal, a bitwise operation, or a shift by a literal. A predicate is a comparison of index terms, combined with `and`, `or` and `not`. There are no quantifiers, no function calls and no memory contents. This is the quantifier-free bitvector fragment that solvers decide.

**Ghost or runtime.** An index variable is one of two kinds.

- A **ghost** index is declared with `#:ghost`. It exists only for checking and is erased. It may appear in types, contracts and assertions, never in a computation. Callers do not pass it; the checker infers it by matching argument types.
- A **runtime** index is an ordinary immutable integer parameter or `let` binding that a type happens to mention. It is passed and stored like any other value.

```racket
;; n is ghost: this function never needs the length at run time.
(define-fn (first-byte #:ghost ([n : u64]) [buf : (Ref (Slice u8 n))]) -> u8
  #:requires (> n 0)
  (slice-ref buf 0))

;; n is a runtime value: the loop needs it.
(define-fn (sum [buf : (Ref (Slice u8 n))] [n : u64]) -> u64
  (loop ([i 0] [acc 0]) #:invariant (<= i n)
    (if (< i n)
        (recur (+ i 1) (+ acc (zext u64 (slice-ref buf i))))
        acc)))
```

A slice is one pointer in both cases. A "fat" slice is a pointer and a runtime length passed side by side, and a surface language can bind the pair with one form.

**Facts.** The checker walks each function carrying a set of facts. Facts come from:

- the function's `#:requires`;
- the condition of each enclosing `if`, negated in the false branch;
- a `let` of an immutable integer whose right-hand side is an index term, such as `x = off + 1`;
- the `#:ensures` of functions already called;
- loop invariants and `for-index` bounds;
- the negated condition after a branch that always aborts.

Mutable state never appears in a fact. A mutable integer such as a write cursor is first read into an immutable local, and facts are about that snapshot. This keeps facts stable without any reasoning about memory.

**Obligations.** An obligation is the facts in scope, one goal, a source location and a reason. These constructs create them:

| Construct | Goal |
| --- | --- |
| `(slice-ref s i)`, `(slice-set! s i v)`, `(slice-at s i)` | `i < n` |
| `(sub-slice s start len)` | `start <= n` and `len <= n - start` |
| `(split-at s k)` | `k <= n` |
| `load-le` or `store-le!` of a `k`-byte scalar at `off` | `n >= k` and `off <= n - k` |
| A call to `f` | `f`'s `#:requires`, with the arguments substituted |
| A return | The function's `#:ensures` |
| Passing `(Slice t a)` where `(Slice t b)` is expected | `a = b` |
| A loop | The invariant on entry and after each `recur` |
| `+!`, division, shifts | As in the integer table |
| `(assert p)` | `p` |

**Why bitvectors.** They match machine arithmetic, so a wrap-around bug shows up as a counterexample. The precondition `(<= (+ off 2) n)` looks right and is refuted by `off = 2^64 - 1`. The cost is that multiplication by a variable is slow to decide, which is why the index language allows only literal multipliers. The appendix has the measurement.

### Ownership

Every value has one owner, and a borrow is a way of passing an argument, not a type. `Ref` and `Mut` appear only on parameters and scoped bindings, so a borrow cannot outlive the call or block it was made for.

**Three passing modes.**

| Written | Meaning | The callee may | The caller afterwards |
| --- | --- | --- | --- |
| `[x : t]` | Owned: moved in | Read, write, move it on, or drop it | Cannot use `x`, unless `t` is plain data and was copied |
| `[x : (Ref t)]` | Shared borrow | Read | Uses `x` as before |
| `[x : (Mut t)]` | Exclusive borrow | Read and write | Uses `x` as before and sees the writes |

**Plain data and resources.** A type built only from integers, arrays and plain structs is plain data and copies freely. A struct declared with `#:drop f` is a resource: it can be moved but not copied, and if it is still owned when its scope ends the compiler calls `f`. That happens on every exit path, aborts included. `f` must be a `define-fn` that takes only a `(Mut S)`, where `S` is the struct, returns Unit and has no `#:requires`. `(defer cleanup body)` covers cleanups that need more than the value itself.

**Second-class values.** Borrows, slices and closures can be bound and passed down as arguments. They cannot be returned, stored in a struct field, or captured by anything that outlives their scope. Because they only travel downward, their lifetime is the enclosing lexical scope and the kernel needs no lifetime variables.

**Exclusivity.** There is one aliasing rule: while a place is lent exclusively nothing else may touch it, and while it is lent shared nothing may write it. The checker enforces it in three spots.

1. **A call.** The arguments of one call must not overlap if any of them is `Mut`.
2. **A scoped view.** While a view bound by `let-view` is in scope, its source is read-only. With `#:mut` the view is exclusive and its source is unavailable.
3. **A closure.** Places a closure captures are lent for the duration of the call it is passed to. Neither the other arguments nor the code around the call may conflict with them.

Overlap is decided on place paths. Distinct fields of one struct do not overlap. Two positions in one slice are assumed to overlap, unless the slice was divided with `split-at`, which turns one `Mut` slice into two disjoint ones under the obligation `k <= n`.

**Handing out a view.** A function cannot return a borrow, so a function that lends part of something takes a closure instead. Surface languages hide the callback behind a binding form.

```racket
;; Lends the rows of a pinned page to k. The borrow ends when k returns.
(define-fn (page-rows [latch : (Ref Latch)]
                      [k : (Fn ([rows : (Ref (Slice Row n))] [n : u64]) -> Unit)]) -> Unit
  ...)

;; Sugar a surface language can provide:
(let-lent ([(rows n) (page-rows latch)])
  body)

;; which expands to:
(page-rows latch (lambda ([rows : (Ref (Slice Row n))] [n : u64]) body))
```

Closures are always specialized away, so the callback form costs nothing at run time. Modules, linking and specialization explains how.

**What this gives up.** A borrow cannot be stored in a data structure, so there are no iterator structs holding a slice and no cursors holding a page. The kernel's answer is internal iteration: the producer calls the consumer. Whether that is enough for real languages is open decision D3, and the fallback is named lexical regions.

**Trust at the edges.** Three things need `unsafe`: dereferencing a raw pointer, making a slice from a pointer and a length, and writing through a `Ref`. The last is how shared structures with their own locking, such as a buffer pool, are built. A slice parameter on `export-c` is an assumption about the C caller: the memory is valid for `n` elements and `Mut` arguments do not overlap anything else. Every `unsafe` block and every such assumption is listed in the build's audit report.

### Effects

An effect is an implicit parameter: a function that performs `E` is handed `E`'s handler by its caller. There are two kinds, and both disappear when the program is specialized.

| Kind | Declared as | Performing it | Used for | Lowers to |
| --- | --- | --- | --- | --- |
| Abort | `(define-effect WireErr #:abort)` | Never returns. Control leaves to the handler, and the clause's value becomes the value of the whole `handle`. | Errors, early exit | A branch when the handler is in the same function after inlining. Otherwise a tagged return value, tested at each call. |
| Call | `(define-effect (Emit [r : (Ref Row)]) -> Unit #:call)` | Runs the handler clause and returns its value to the performer. | Emitting rows, allocating, logging | A direct call to the clause, normally inlined |

```racket
(define-fn (run-filter [rows : (Ref (Slice Row n))] [n : u64] [min : i64]) -> Unit
  #:effects (Emit)
  (for-index ([i n])
    (let-view ([row (slice-at rows i)])
      (when (> (field row val) min)
        (perform Emit row)))))

(handle
  (run-filter rows n 10)
  [(Emit row) (encode-row tx cap cursor row)])   ; runs once per emitted row
```

**Rules.**

1. A function's `#:effects` lists what its body may perform. The effects of a call are the callee's list.
2. `handle` removes from its body the effects it has clauses for.
3. Handlers are lexical. A `perform` reaches the handler its function was given, which is the nearest enclosing `handle` at the call site.
4. A clause is ordinary code at the `handle` site. Effects it performs go to handlers outside that `handle`, never to one inside the function that performed.
5. A closure may perform any effect available where it is written. A function that takes a closure does not declare the closure's effects, because the closure brought its handlers with it. Signatures therefore need no effect variables.
6. An `export-c` function has an empty effect list, so no effect crosses into C.

Rule 4 is what makes layered error handling work. An `Emit` clause that finds the buffer full can perform `WireErr`. That abort passes straight through `run-filter` to the outer handler, whatever `run-filter` handles internally.

**Aborts and cleanup.** An abort leaves every scope between the `perform` and the handler. Each scope runs its drops and deferred cleanups exactly as on a normal exit. There is no stack unwinding: an abort is an ordinary return carrying a tag, so the cleanup code is the same code.

One consequence reaches `unsafe` code. Any call that takes a closure or can abort may not return normally, so unsafe code must leave its data consistent before making one.

**Why both kinds vanish.** Handlers and closures are second-class, so the specializer always knows which clause a `perform` reaches. It makes a copy of the function with that clause substituted in. In the example above, `encode-row` ends up inside the scan loop.

**Not included.** Handlers that resume later or more than once, as generators, async code and backtracking need. They require a suspended stack frame, and Concurrency describes the one planned case: an actor suspending to its scheduler.

## Surface languages

A surface language is a Racket module language whose forms are macros that expand into kernel terms. It can add syntax, defaults, domain checks and rewrites. It cannot add trust.

### What a language author writes

The author writes macros. Here is one form of a packet language and what it expands to.

```racket
;; in #lang db/packet
(define-frame QueryReq
  [magic : u16 #:expect #xDB01]
  [page  : u64]
  [min-v : i64])

;; expands to kernel declarations, roughly:
(define-struct QueryReq #:layout c [page : u64] [min-v : i64])

(define-fn (parse-QueryReq [buf : (Ref (Slice u8 n))] [n : u64]) -> QueryReq
  #:effects (WireErr)
  (if (>= n 18)
      (if (= (load-le u16 buf 0) #xDB01)
          (QueryReq (load-le u64 buf 2) (load-le i64 buf 10))
          (perform WireErr))
      (perform WireErr)))
```

The macro computed the offsets 0, 2 and 10 and the total of 18. It proved nothing. The kernel checker proves the three loads are in bounds from `n >= 18`. Had the macro computed an offset wrongly, an obligation would be refuted and the module would fail to compile.

### What a language can and cannot do

| A language can | By |
| --- | --- |
| Add syntax and binding forms | Racket macros, such as `define-frame`, `let-lent` or a pipeline operator |
| Reject programs with domain-specific messages | Compile-time code in the macro, before it expands |
| Rewrite at the domain level, such as fusing `scan`, `filter` and `emit` into one loop | Emitting the fused kernel loop |
| Hide proof bookkeeping from its users | Combinators such as `for-index` that carry their own invariants |

| A language cannot | Because |
| --- | --- |
| Emit Core IR or LLVM IR | Only the lowering passes produce them, from checked kernel terms |
| Use `unsafe` forms silently | They are exported only by `bedrock/unsafe`, and requiring it marks the module in the audit report |
| Change how another module is checked | The checker has no extension points |

### What crosses a module boundary

Only kernel signatures cross: parameter types and modes, ghost indices, `#:requires`, `#:ensures`, `#:effects`, struct layouts and effect declarations. `provide` and `require` work as in Racket, and an imported name carries its signature at compile time. Shared types such as `Row` live in a plain kernel module that each language requires.

Because every language exports kernel signatures, connecting any number of languages needs no bridges. The limit is the kernel: what cannot be said in a kernel signature cannot cross.

### Macros and types

In v1 macros do not see types. They run before the checker and are purely syntactic. The kernel does local inference for literal types, ghost indices and overloaded arithmetic, which covers the common needs. Type-directed macros can be added later as a layer whose output is still kernel terms and is checked the same way. This is open decision D2.

### Errors

A kernel error has to make sense to someone who wrote surface syntax. Three mechanisms serve that.

1. **Locations.** Every kernel term keeps the source location of the surface syntax it came from. Racket syntax objects carry this through expansion.
2. **Context notes.** A macro can attach a note to the terms it generates, such as "field `page` of frame `QueryReq`". The note is printed with any error beneath it.
3. **Counterexamples.** A refuted obligation is printed with the source names and concrete values of the variables involved.

Programs also expand to Racket binding forms in the reference model. Racket's editor support for binding arrows and renaming is therefore expected to work in every surface language, and milestone M0 checks that.

### Expander plumbing

Something has to expand surface macros down to kernel forms, respecting hygiene, and hand the result to the checker. There are three candidates, and this is open decision D1.

| Option | How it works | For | Against |
| --- | --- | --- | --- |
| [syntax-spec](https://docs.racket-lang.org/syntax-spec-v3/index.html) | Declare the kernel's grammar and binding structure. The library expands surface macros to kernel forms and passes the result to a compile-time function. | Built for this job: it expands a DSL's macros, checks name binding, and hands core-language syntax to a compiler. Its persistent symbol tables keep data for each name across modules | Not run here. Its tutorial on compilers with several passes is a stub, so a whole-function checker over its output is untried |
| [Turnstile](https://docs.racket-lang.org/turnstile/index.html) | Typing rules are macros, and checking happens during expansion. | Closest to the original sketch; type-directed macros come free | Checking is interleaved with expansion and terms can be expanded twice, so the kernel would need a second, separate check anyway |
| Hand-rolled | The kernel's `#%module-begin` partially expands the body with a stop list, then calls the checker. | No dependency, full control | Re-implements scope handling for definitions, which is easy to get wrong |

The recommendation is syntax-spec, to be confirmed or rejected by milestone M0. Its reference documents the two things the kernel needs from it: host-interface forms that place kernel definitions at module level, where provide and require apply to them, and persistent symbol tables, which keep data for each name and can be read from an importing module. Nothing here has run it, and its tutorial on compilers with several passes is still a stub.

## Checking and proof

The checker runs five passes over each kernel function and stops at the first failure.

1. **Elaborate.** Bidirectional type checking. It infers literal types and ghost indices, resolves overloaded arithmetic, and produces a fully annotated term in A-normal form.
2. **Ownership.** It tracks moves, enforces exclusivity, rejects second-class values that escape, and records where drops go.
3. **Effects.** It confirms that everything performed is declared or handled, and that exports have no effects.
4. **Obligations.** It walks the term with the fact set and emits obligations.
5. **Discharge.** It proves each obligation or reports it.

The first four are structural recursion with no search. That is what keeps them small enough to audit.

### Discharging an obligation

Each obligation is tried three ways, cheapest first: constant folding and exact match against the facts, then the proof cache, then the solver. The solver has three possible answers.

| Outcome | Meaning | What the compiler does |
| --- | --- | --- |
| Proven | No values satisfy the facts and violate the goal. | Caches the result. The check leaves no trace in the output. |
| Refuted | The solver found values that satisfy the facts and violate the goal. | Reports an error with the counterexample in source terms. |
| Unknown | The solver hit its resource limit or gave up. | Reports an error naming the obligation, and suggests an intermediate `assert` or an explicit runtime test. |

An unknown never turns into a silent runtime check. A development flag, `--unknown=trap`, compiles unknown obligations as traps with a warning so work is not blocked. Release builds refuse them. This is open decision D6.

### Solver policy

- **Interface.** Obligations are printed as SMT-LIB text and sent to a solver process. No solver library is linked into the checker.
- **Reproducibility.** The limit is the solver's own resource counter, not wall-clock time, so an obligation gets the same answer on a slow machine. The solver version is pinned in the toolchain manifest.
- **Cache.** The key is a hash of the normalized obligation, the solver version and the limit. The cache is stored beside the compiled module, and a proven obligation is never sent again.
- **Cross-check.** Continuous integration re-proves every cached result with a second solver, [Bitwuzla](https://bitwuzla.github.io/). SMT-LIB makes this nearly free, and a disagreement exposes a bug in a solver or in the encoding.

### Generic functions

An obligation is proven once, at the function's definition, under that function's facts. Callers prove only the `#:requires`.

The exception is an obligation that mentions the size of a type parameter. In a test, a row-indexing proof took 0.05 s with a constant element size and timed out at 120 s with a symbolic one. Such obligations are deferred: they are stored in the module artifact and proven per instance at specialization time, when every size is a literal.

### Loops

An obligation that depends on loop state needs an invariant. `loop` requires `#:invariant`; `for-index` has `i < n` built in. Surface languages are expected to offer combinators so that their users rarely write `loop`.

### Limits

The proof system does not reason about memory contents, quantifiers, termination, or induction beyond the loop rule. A program that needs such a fact writes a runtime test, and the test's result becomes a fact.

## Modules, linking and specialization

Racket compiles each module alone, and this design needs whole-program specialization. The bridge is the module artifact: each compiled module carries its checked kernel code as data, and a build driver assembles programs from those.

### What a compiled module contains

Compiling `packet.rkt` with `raco make` produces an ordinary `.zo` with five parts.

| Part | Contents | Read by |
| --- | --- | --- |
| Signatures | For each export: types, modes, ghost indices, contracts, effects | The checker, when another module requires this one |
| Kernel bodies | The checked, annotated term of every function. References to other modules are a module path and a name. | The build driver |
| Deferred obligations | Obligations waiting for concrete sizes | The build driver |
| Audit entries | Each `unsafe` block, `import-c` signature and `export-c` assumption | The audit report |
| Racket model | Each function as a Racket function with checked semantics | Tests, the REPL, differential testing |

The first four are plain serializable data in a submodule, so the build driver loads them without running any program code.

Racket does not keep compile-time state from one module's compilation to the next. Everything an importer needs therefore has to be in this artifact, and nothing can live in an in-memory table.

Racket supplies the rest: dependency tracking, module paths, hygiene, and incremental recompilation. A module is expanded, checked and proven again only when it or one of its dependencies changes.

### The build driver

`lang-maker build server.rkt -o server.o` runs six steps.

1. Compile the root modules with `raco make`. This expands, checks and proves each one.
2. Load the kernel bodies of everything reachable from the `export-c` declarations.
3. Specialize, as described below.
4. Prove the deferred obligations of each instance.
5. Lower to Core IR, emit LLVM IR, run clang.
6. Write the object file, a C header for the exports, and the audit report.

### Specialization

Specialization starts from the exports and works through a list of functions paired with a key. The key records what each parameter was specialized on.

| A parameter that is | Is handled by |
| --- | --- |
| A type parameter, declared with `#:forall` | One copy per distinct type |
| A ghost index | Erasure. No copies. |
| A closure | One copy per distinct closure body. The places it captured become extra parameters. |
| A call-effect handler | The same as a closure |
| An abort effect | No copy. It fixes the tag layout of the return value. |
| An ordinary value | Passed at run time |

A function with the same key is generated once and shared. Every symbol except the `export-c` ones gets internal linkage, so LLVM may inline or delete it.

Three rules keep specialization finite.

- A recursive call must pass its closure and handler parameters through unchanged. A function that builds a new closure at each level of recursion is rejected. Open decision D15 covers a fallback.
- A function may not call itself at a different type from the one it was instantiated at.
- A per-function instance limit turns a runaway into an error.

### Cost

Native code is compiled per program, not per module. Three things contain the cost: per-module work is incremental, specialized Core IR is cached by key, and clang runs once per program. Whether that is fast enough is measured at milestone M2.

## Core IR and lowering

Core IR is what remains once everything checkable has been checked: a first-order, monomorphic program in A-normal form with machine types and explicit memory operations.

It has no ghost indices, contracts, passing modes, effects, closures or type parameters. Every function has a fixed signature. Every load and store names its type and alignment. Control flow is structured.

### Operations

The types are `i1`, `i8`, `i16`, `i32`, `i64` and `ptr`. There are about forty operations.

| Group | Operations |
| --- | --- |
| Arithmetic | `add` `sub` `mul`, all wrapping; `udiv` `sdiv` `urem` `srem`; `and` `or` `xor` `shl` `lshr` `ashr` |
| Comparison | `eq` `ne`, and signed and unsigned `lt` `le` `gt` `ge` |
| Conversion | `zext` `sext` `trunc` |
| Memory | `load` and `store` with a type and alignment; `ptradd` in bytes; `stack-slot` with a size and alignment |
| Control | `let` `if` `loop` `break` `continue` `return` `trap` |
| Calls | `call` to a Core function, `call-c` to an imported symbol; a function may return several values |

### Lowering passes

Each pass is a function from one form to the next, small enough to test alone against the reference model.

1. **Specialize.** Described in the previous section. The output has no type parameters, closures or handlers.
2. **Lower effects.** Call effects are already direct calls. A function that can abort returns a tag alongside its value. Each call tests the tag, then continues, cleans up and passes it on, or jumps to the clause. A `perform` and its handler in the same function become a jump.
3. **Insert drops.** At each scope exit, on each path, still-owned resources are dropped in reverse order of declaration, then deferred cleanups run.
4. **Erase.** Ghost indices, contracts, assertions and modes are removed. In a checked build, obligations become traps instead.
5. **Lay out.** Struct offsets are computed. Field access and slice indexing become `ptradd` with `load` or `store`. `Ref` and `Mut` parameters become pointers.
6. **Flatten.** The result is put in A-normal form with structured control flow.

Drops are inserted after effects are lowered so that an abort path is an ordinary path by the time cleanup is placed on it.

### Keeping it small

Core IR is the target of lowering and never the place where a language feature is designed. A new feature is added to the kernel and lowered into existing operations. Core IR grows only when the machine model does, for example with vector operations or atomics.

Core IR also has an interpreter in Racket over a byte-addressed memory. Tests and translation validation use it.

## Backend

Version 1 prints Core IR as textual LLVM IR and hands it to clang. There is no MLIR stage and there are no C++ bindings.

The packet function written directly as LLVM IR compiles to the same assembly as the MLIR route in the original gist. The appendix has both.

### Emission

- One LLVM module per program.
- The `target triple` and `target datalayout` lines are copied from what clang reports for the chosen target, so the module always matches the toolchain.
- Every `load` and `store` prints an explicit `align`.
- All functions except exports have internal linkage.
- No phi and no constant has an aggregate type. A tagged result is assembled from scalar values at a single exit block, the shape measured in worked example 1.
- The LLVM verifier runs on every emitted module in continuous integration.
- One LLVM major version is pinned in the toolchain manifest, because textual IR is not stable across major versions. Which version is open decision D16.

### Attributes that carry undefined behaviour

LLVM lets a frontend make promises: `inbounds`, `nuw`, `nsw`, `noalias`, `nonnull`, `dereferenceable`. Breaking one is undefined behaviour, so each turns a checker bug into a miscompile.

Version 1 emits none of them. Each is switched on separately, only after the differential test suite passes with it, and each names the kernel rule that justifies it.

| Attribute | Justified by | Order |
| --- | --- | --- |
| `inbounds` on slice element addresses | A proven bounds obligation | First |
| `nuw` and `nsw` | A proven checked-arithmetic obligation | Second |
| `noalias` on `Mut` parameters | The exclusivity rule | Last. Rust turned this off more than once because of LLVM miscompilations. |

Starting without them cost nothing in the one case tested: removing `inbounds` from the packet function left the assembly unchanged. This is open decision D10.

### C ABI

Neither LLVM nor MLIR implements the C ABI for a frontend. Deciding how a struct is passed is the frontend's job, per target. Version 1 avoids the problem by restricting what crosses.

- `export-c` and `import-c` signatures may use 32-bit and 64-bit integers and pointers. On x86-64 and AArch64 these need no ABI attributes.
- A slice parameter becomes a pointer. Its runtime length is a separate integer parameter.
- Structs cross by pointer.
- Narrow integers and structs by value wait for open decision D11. The likely answer is a generated C shim, compiled by clang, which knows every target's rules.

The build driver also writes a C header declaring the exports.

### Debug information

Version 1 emits line tables. Each instruction carries the source location of the surface syntax it came from, which is enough for stack traces, profilers and stepping. Variable and type information come later.

### Targets

The first targets are x86-64 and AArch64 on Linux and macOS. Anything clang supports, WebAssembly included, is reachable by changing the triple, subject to the ABI rule above.

### Where MLIR fits

MLIR earns its place when a language has array-level structure worth optimizing before it becomes loops: tensors, stencils, GPU kernels. Such a language would lower from the kernel, where that structure still exists, into MLIR dialects as a second backend. It would not go through Core IR, which is already scalar.

The original gist's MLIR pipeline was run unchanged on LLVM 18.1.3 and works, so that route is known to be open.

## Trust and validation

No part of the pipeline is formally verified. Safety rests on a short list of trusted components and on mechanisms that make their bugs visible.

### What is trusted

| Component | A bug here means | What reduces the risk |
| --- | --- | --- |
| Kernel checker | An unsafe program is accepted | One small implementation, the negative corpus, checked builds, fuzzing |
| Obligation encoding and solver | A false obligation is recorded as proven | A pinned solver, the second-solver cross-check, checked builds |
| Specializer and lowering passes | A correct kernel program becomes wrong Core IR | Differential testing against the reference model; later, translation validation |
| LLVM IR emitter | Wrong IR | The LLVM verifier, differential testing |
| LLVM and clang | Wrong machine code | Widely used; version 1 emits no attributes that carry undefined behaviour |
| `unsafe` blocks, `import-c` signatures, `export-c` assumptions | Whatever the author got wrong | Every one is listed in the audit report |

Surface-language macros are not on this list. They are trusted for meaning only: a macro can generate a safe program that does the wrong thing.

### Mechanisms

1. **Reference model.** Every kernel function also exists as a Racket function with fully checked semantics: bounds-checked memory, wrapping integers, effects as escapes and callbacks. It runs in the REPL and in unit tests.
2. **Differential testing.** The test harness loads the native object through Racket's foreign interface. It runs the same generated inputs through the model and the native code, and any difference is a compiler bug.
3. **Checked builds.** `--checked` keeps every obligation as a trap in the native code. Tests and fuzzers run against a checked build turn a wrong proof into a crash at the exact obligation. This is the cheapest detector of checker and solver bugs.
4. **Negative corpus.** A growing set of programs that must be rejected: use after move, overlapping `Mut` arguments, an escaping slice, an out-of-bounds index, an unhandled effect. Every checker bug found adds a case.
5. **Checker fuzzing.** Random kernel programs that the checker accepts are built checked and run. A trap, or a difference between model and native code, is a bug.
6. **Translation validation.** A later milestone. The kernel model and the Core IR interpreter are both written in [Rosette](https://docs.racket-lang.org/rosette-guide/index.html), which executes them symbolically. A solver is then asked whether one function's two versions can differ.

Translation validation is complete for loop-free functions and bounded for loops. It validates each compiled function and does not prove the passes correct in general. [Serval](https://github.com/uw-unsat/serval) applies the same technique to systems code.

### The audit report

Every build writes one. It lists each `unsafe` block with its location, each `import-c` signature, each `export-c` slice assumption, each obligation compiled as a trap, and the solver version. Reviewing a program's safety means reviewing this list and trusting the components in the table above.

## Worked example 1: one packet function

A function that validates a packet, marks it and reads a 16-bit field compiles to twelve x86-64 instructions, with one explicit validation and nothing else at run time.

The source, obligations and Core IR below show how this design handles the function; no implementation produced them. The LLVM IR and assembly are real. The IR was written by hand in the shape the emitter would print and compiled with clang 18.1.3.

The source is in the repo at `experiments/packet/packet.rkt`, beside the hand-written LLVM IR.

### Source

```racket
#lang bedrock

(define-effect BadMagic #:abort)

;; n is ghost: the length is needed for checking, never at run time.
(define-fn (read-and-mark #:ghost ([n : u64])
                          [pkt : (Mut (Slice u8 n))]
                          [off : u64]) -> u16
  #:effects (BadMagic)
  #:requires (and (>= n 8) (<= off (- n 2)))
  (unless (= (slice-ref pkt 0) #xAA)
    (perform BadMagic))
  (slice-set! pkt 1 #x01)
  (let* ([lo (zext u16 (slice-ref pkt off))]
         [hi (zext u16 (slice-ref pkt (+ off 1)))])
    (bitor lo (shl hi 8))))

;; C: int32_t process_packet(uint8_t *pkt, uint64_t len, uint64_t off);
(export-c (process_packet [pkt : (Mut (Slice u8 len))] [len : u64] [off : u64]) -> i32
  (if (and (>= len 8) (<= off (- len 2)))
      (handle
        (zext i32 (read-and-mark pkt off))
        [(BadMagic) -1])
      -2))
```

### What the checker establishes

- **Ownership.** `pkt` is an exclusive borrow. `read-and-mark` uses it four times, one at a time, so nothing overlaps.
- **Effects.** `read-and-mark` performs `BadMagic` and declares it. The export handles it, so the export's effect list is empty.
- **Ghost inference.** At the call, `n` is matched to `len`.
- **Trust.** The export's slice parameter assumes the C caller passes `len` valid bytes. That one assumption goes in the audit report.

| # | Site | Goal | Facts used | Result |
| --- | --- | --- | --- | --- |
| 1 | `(slice-ref pkt 0)` | `0 < n` | `n >= 8` | Proven |
| 2 | `(slice-set! pkt 1 ...)` | `1 < n` | `n >= 8` | Proven |
| 3 | `(slice-ref pkt off)` | `off < n` | `n >= 8`, `off <= n - 2` | Proven |
| 4 | `(slice-ref pkt (+ off 1))` | `off + 1 < n` | `n >= 8`, `off <= n - 2` | Proven |
| 5 | `(shl hi 8)` | `8 < 16` | None | Constant |
| 6 | The call to `read-and-mark` | `len >= 8` and `off <= len - 2` | The `if` condition | Exact match |

Z3 4.8.12 proves obligations 1 to 4. With the precondition written as `(<= (+ off 2) n)`, it refutes obligation 3; `off = 2^64 - 1` with `n = 8` is one counterexample.

### Core IR

The ghost index is gone from `read-and-mark`'s signature, and its abort has become a tag returned beside the value.

```racket
(fn read-and-mark ([pkt ptr] [off i64]) -> (i1 i16)          ; tag, value
  (let ([b0 (load i8 pkt 1)])                                 ; type, address, alignment
    (if (ne b0 170)
        (return 1 0)                                          ; BadMagic
        (begin
          (store i8 (ptradd pkt 1) 1 1)
          (let* ([lo (load i8 (ptradd pkt off) 1)]
                 [hi (load i8 (ptradd pkt (add off 1)) 1)])
            (return 0 (or (zext i16 lo) (shl (zext i16 hi) 8))))))))

(fn process_packet ([pkt ptr] [len i64] [off i64]) -> i32
  (if (and (uge len 8) (ule off (sub len 2)))
      (let-values ([(tag v) (call read-and-mark pkt off)])
        (if tag -1 (zext i32 v)))                             ; the handle clause
      -2))
```

### Machine code

clang at `-O3` inlines `read-and-mark`, removes the tag and fuses the two byte loads into one 16-bit load.

```
process_packet:
    mov   eax, -2
    cmp   rsi, 8
    jb    .done
    add   rsi, -2
    cmp   rsi, rdx
    jb    .done
    mov   eax, -1
    cmp   byte ptr [rdi], -86
    jne   .done
    mov   byte ptr [rdi + 1], 1
    movzx eax, word ptr [rdi + rdx]
.done:
    ret
```

The object file exports one symbol. A C harness got the right answer for in-bounds offsets, an out-of-bounds offset, an offset of `UINT64_MAX`, a short buffer and a bad magic byte.

### What the test taught the emitter

How the tag is printed matters. The first attempt returned struct constants on the abort path, which leaves a phi of struct type after inlining. LLVM 18 did not simplify it and produced 22 instructions with a dead tag test.

Building the result from scalar values at a single exit gives the twelve instructions above. The emitter rule is therefore: never emit a phi or a constant of aggregate type.

## Worked example 2: three languages, one loop

A packet language, a storage language and a query language, each in its own module, combine into one C-callable function whose scan loop contains no calls.

The sources show the design; no implementation exists. The machine code is real but indirect. It comes from a C transliteration of the specialized Core IR, one static C function per Core function, compiled with clang 18.1.3 at `-O3`.

### Sources

The five modules are in the repo under `experiments/query/`, beside `query.c`, their hand transliteration into C.

`schema.rkt` holds the type all three languages share.

```racket
#lang bedrock
(provide Row)
(define-struct Row #:layout c [id : i64] [val : i64])
```

`packet.rkt` declares the wire format. `define-frame` generates `parse-QueryReq`, shown earlier under Surface languages.

```racket
#lang db/packet
(require "schema.rkt")
(provide QueryReq parse-QueryReq encode-row WireErr)

(define-effect WireErr #:abort)

(define-frame QueryReq                    ; 18 bytes, little-endian
  [magic : u16 #:expect #xDB01]
  [page  : u64]
  [min-v : i64])

;; Appends one row at the cursor, or aborts if 16 bytes do not fit.
(define-encoder (encode-row [tx : (Mut (Slice u8 cap))] [cap : u64]
                            [cursor : (Mut u64)] [r : (Ref Row)])
  #:effects (WireErr)
  (put-i64-le (field r id))
  (put-i64-le (field r val)))
```

`storage.rkt` lends the rows of a pinned page. `Latch` is a resource whose drop unpins, and the pool's internals are `unsafe` code inside this module.

```racket
#lang db/storage
(require "schema.rkt")
(provide with-pinned-page BufferPool DiskIO)

(define-effect DiskIO #:abort)

(define-scoped (with-pinned-page [pool : (Ref BufferPool)] [pid : u64]
                                 [body : (Fn ([rows : (Ref (Slice Row n))] [n : u64]) -> Unit)])
  #:effects (DiskIO)
  (let ([latch (pin-page pool pid)])
    (let-lent ([(rows n) (page-rows latch)])
      (body rows n))))
```

`query.rkt` is a pipeline. It expands to the `for-index` loop shown earlier under Effects.

```racket
#lang db/query
(require "schema.rkt")
(provide run-filter-gt Emit)

(define-effect (Emit [r : (Ref Row)]) -> Unit #:call)

(define-pipeline (run-filter-gt [rows : (Ref (Slice Row n))] [n : u64] [min-v : i64])
  #:effects (Emit)
  (scan rows n
    |> (filter (row) (> (field row val) min-v))
    |> (emit)))
```

`server.rkt` wires them together in the kernel language itself.

```racket
#lang bedrock
(require "packet.rkt" "storage.rkt" "query.rkt")

;; C: int32_t handle_query(BufferPool *pool, const uint8_t *rx, uint64_t rx_len,
;;                         uint8_t *tx, uint64_t tx_cap, uint64_t *out);
(export-c (handle_query [pool : (Ref BufferPool)]
                        [rx  : (Ref (Slice u8 rx-len))] [rx-len : u64]
                        [tx  : (Mut (Slice u8 tx-cap))] [tx-cap : u64]
                        [out : (Mut u64)]) -> i32
  (handle
    (let ([req (parse-QueryReq rx rx-len)])
      (with-pinned-page pool (field req page)
        (lambda ([rows : (Ref (Slice Row n))] [n : u64])
          (handle
            (run-filter-gt rows n (field req min-v))
            [(Emit row) (encode-row tx tx-cap out row)])))
      0)
    [(WireErr) -1]
    [(DiskIO)  -2]))
```

### What the checker establishes

| Property | The rule that gives it |
| --- | --- |
| `rows` cannot outlive the pin | It is a `Ref` parameter of the closure, and borrows are second-class |
| The page is unpinned on every path, a full transmit buffer included | `Latch` is a resource, and drops run on abort paths |
| Nothing touches `tx` or `out` while the `Emit` clause holds them | Closure exclusivity: the body of the inner `handle` does not mention them |
| The clause's `WireErr` reaches the outer handler | Effect rule 4 |
| No effect reaches C | Both handles together leave the export's effect list empty |
| Header reads are in bounds | `load-le` obligations, proven from `n >= 18` |
| Row reads are in bounds | `for-index` supplies `i < n` |
| Row writes are in bounds | `store-le!` obligations, proven from the cursor test |

### Checks that remain at run time

Three checks remain. Each is written in the code a macro expands to, and none is inserted by the compiler.

| Check | Written by | How often |
| --- | --- | --- |
| The request has 18 bytes and the right magic | `define-frame` | Once per call |
| The pin succeeded | `pin-page` | Once per call |
| 16 bytes fit at the cursor | `define-encoder` | Once per emitted row |

The third cannot be proven away, because how many rows match depends on the data.

### What it compiles to

Specialization produces seven Core functions: the parser, the encoder, the lifted `Emit` clause, `run-filter-gt` specialized on that clause, the lifted lambda, `with-pinned-page` specialized on that lambda, and the export.

The compiled object defines one function, `handle_query`, containing two calls: the pin and the unpin. The other six were inlined. This is the path taken for each matching row, with labels renamed:

```
.scan:
    cmp   qword ptr [rcx], rbx            ; row.val > min-v ?
    jle   .next
    mov   r14, qword ptr [r10]            ; read the cursor
    cmp   r14, rdx                        ; do 16 bytes fit ?
    ja    .wire_err
    mov   rsi, qword ptr [rcx - 8]        ; row.id
    mov   qword ptr [r11 + r14], rsi
    mov   rsi, qword ptr [rcx]            ; row.val
    mov   qword ptr [r11 + r14 + 8], rsi
    add   r14, 16
    mov   qword ptr [r10], r14            ; write the cursor
```

A test with an eight-row page behaved correctly in five cases. Four matching rows were written as 64 bytes. A transmit buffer too small for the third row returned -1 and still unpinned the page. A short request and a bad magic value returned -1 without pinning. A failed pin returned -2.

One cost is visible. The cursor is read from and written to memory for every row, because without `noalias` LLVM must assume `out` could point into `tx`. Open decision D10 is about recovering that.

This test covers the lowering scheme: lifted closures, tagged returns, and LLVM's inliner. It does not cover the checker, the specializer or the emitter, which do not exist yet.

## Extensions

Each extension adds to the kernel and lowers into Core IR. None changes the structure of the checker, and none is in version 1.

| Extension | Adds to the kernel | Needs | Main design question |
| --- | --- | --- | --- |
| Heap ownership | `(Box t)`, an owned heap value whose drop frees it | An allocator, supplied by the program as two symbols | None significant |
| Arenas | `(with-arena (a) body)` and `(In a t)` pointers valid inside that scope | Region names on types and functions | How arena pointers interact with `Mut` exclusivity |
| Reference counting | `(Rc t)` with inserted increments and decrements, in the style of [Koka](https://koka-lang.github.io/koka/doc/book.html)'s Perceus | A pass over the typed kernel, where ownership is still known; an allocator | Reuse analysis, and cycles |
| Named regions for borrows | Borrows that can be stored and returned within a lexical region | A real borrow check | Whether second-class borrows prove too restrictive (D3) |
| Resumable effects | Handlers that resume later: generators, async | A suspended frame, through LLVM coroutines or a state-machine transform | Settled for actors under Concurrency; generators remain open |
| Concurrency | Actors, immutable shared data and epoch scopes | A small actor runtime | Chosen; see Concurrency (D13) |
| SIMD | `(Vec t k)` and explicit vector operations | Vector operations in Core IR | None significant |
| Array and GPU languages | Shaped arrays and whole-array operations | A second backend, from the kernel to MLIR | How much array structure the kernel should carry |

Two points follow from the rest of the design.

**Arena escape is a typing question.** A value cannot leave `with-arena` because the scope's result type may not mention `a`. The solver is not involved.

**Shapes are index refinements.** A tensor language would reuse the index language directly: an array's shape is a list of indices, and shape agreement is an obligation like any other.

## Concurrency

Concurrency is built from actors that are never re-entered, sharing one heap of immutable data. Shared data is reclaimed by reference counts or by epochs, and the kernel checks both. A program that uses actors links a small runtime; a program that does not links nothing new. None of this is in v1, and D13 records the choice.

### Actors

An actor owns its state and handles one message at a time. It suspends only at explicit points: waiting for a message, waiting on I/O, or yielding. While it is suspended, no other code runs on its state, and its next message waits until the current one finishes.

This is a requirement of the kernel, not a preference. A `Mut` borrow held across a suspension stays exclusive only if nothing else can reach the same state. Re-entrant actors, as in Swift, would let a second message take `Mut` on state the first still borrows.

So owned values, and borrows of the actor's own state, need no new rule across a suspension. That answers the question the Resumable effects extension left open. Fine-grained concurrency comes from using many actors: one per query lets a query wait on I/O while the others run.

### What crosses between actors

A message carries values of three kinds. Borrows never cross.

| Kind | Types | How it crosses | Cost |
| --- | --- | --- | --- |
| Plain data | Integers, and structs with no `#:drop` | Copied into the message | A copy of its bytes |
| Owned value | `(Box t)` and other owned heap values | Moved: the sender's binding is consumed | One pointer |
| Shared value | `(Shared t)` | The pointer is shared, and no actor can write through it | One atomic increment, or none inside an epoch scope |

`(share e)` consumes an owned value and returns a `(Shared t)`. `Shared` is the reference-counting extension restricted to immutable data, with atomic counts. Shared data cannot be written, so it can only point at data that existed before it. It therefore has no cycles, and counting reclaims all of it.

Passing a `(Shared t)` as `Ref` changes no count. Counts change only when a shared value is stored or sent.

### Reclaiming shared data

Shared data is freed by reference counts when an actor keeps it, and by epochs when it is only read briefly. Pinned code cannot suspend, which keeps the two apart.

| Scheme | Used for | What the kernel checks | Held across a suspension |
| --- | --- | --- | --- |
| Reference counts | Values an actor stores or sends | Drops are inserted where ownership ends | Yes |
| Epoch scope | Short reads: an index lookup, one scan batch | Data read inside is lent as a borrow, so it cannot be stored or returned | No |
| Cursor watermark | One scan feeding many queries | Advancing needs `Mut` on the cursor, and a chunk is a `Ref` view of it | No |

An epoch scope, `(with-epoch body)`, is a scoped resource like `with-pinned-page`. It pins the current epoch, and the coordinator frees retired data only once every pin is past it. The kernel rejects any path from inside the scope to a suspension. Handlers are second-class, so the specializer knows where every `perform` goes, and this is a static check.

A scan therefore pins for one batch, unpins, waits on I/O, and pins again. To keep a value past the scope, `(retain x)` turns it into a counted `(Shared t)` for one atomic increment.

Because pinned code never suspends, pins belong to threads, not actors. The coordinator scans one slot per thread. A slow query can delay reclamation by at most one scope, so scopes are kept to one batch of work.

### Suspension

`Suspend` is the kernel's one resumable effect. Only the scheduler handles it, at the root of each actor, and it resumes exactly once. Generators and handlers that resume more than once stay out, as Effects says.

1. **Visible in signatures.** A function that can suspend lists `Suspend` in its `#:effects`, like any other effect. Surface languages can hide it.
2. **Fixed-size frames.** Each actor compiles to a state machine whose frame holds the values live across each suspension, through LLVM coroutines or a state-machine transform. Recursion through a call that can suspend is rejected, so every frame has a size known at compile time and no stack has to grow.
3. **Cooperative switching.** An actor gives up its thread only at a suspension. A long loop that never suspends keeps the thread, so `loop` and `for-index` may need to insert yield checks.

### The runtime

A program that uses actors links a runtime small enough not to matter. It has four parts, and the host supplies the rest.

| Part | What it does | Supplied by |
| --- | --- | --- |
| Scheduler | Keeps a run queue per thread and resumes actors that are ready | A kernel-language library, with `unsafe` |
| Mailboxes | Hold one queue of messages per actor | A kernel-language library, with `unsafe` |
| Epoch coordinator | Records each thread's pin and frees retired data below the oldest one | A kernel-language library, with `unsafe` |
| Frames | Allocate one fixed-size frame per actor | The program's allocator, as for `Box` |
| Threads and I/O | Run the scheduler and complete I/O requests | The host, through `import-c` |

Four rules keep it small.

1. **Linked only on use.** A program that does not use actors links none of it.
2. **Written in the kernel language.** The checker covers all of it except its `unsafe` blocks, which appear in the audit report like any others.
3. **None of what makes runtimes large.** There is no tracing collector, no growable stack and no preemption signal.
4. **Driven by the host.** The host owns the threads and the I/O, so the output is still an object file that a C program can embed.

The coordinator must never free data below the oldest pin. Stating that needs a quantifier over all threads, which the index language does not have, so the coordinator is audited rather than proven.

### What changes for the database

Shared mutable structures such as the buffer pool, the catalog and indexes must each be owned by one actor or kept as versions of immutable data. A loaded page stays immutable until it is retired, so worked example 2's `with-pinned-page` becomes an epoch scope over an immutable page. This pushes storage toward multi-version designs.

### Open questions

- Which milestone actors land in. D13 says the design must exist before a real buffer pool, after M3 at the latest.
- Whether `loop` and `for-index` insert yield checks, and how often.
- Whether the epoch-scope check can run on each function before specialization, so errors arrive earlier.
- Names: `Shared`, `share`, `retain`, `with-epoch` and `Suspend` are working names.

## Milestones

The build runs in five milestones ordered by risk, and each ends at a gate that can be demonstrated.

&#91;embedded content: roadmap · 5 milestones, 5 gates\]

Each diamond is the gate that closes the milestone above it. The table gives the full exit criteria. No dates are set.

| Milestone | Builds | Gate | Retires |
| --- | --- | --- | --- |
| M0 Plumbing | A kernel with integers, `let`, `if` and calls. The expander plumbing. The module artifact. The build driver. The LLVM IR emitter. The Racket model. | A C program calls an exported function that calls a function in a second module. The same function runs in the Racket REPL. Editor binding arrows work. | D1, and storing kernel code across modules |
| M1 Memory | Structs, arrays, slices, passing modes, exclusivity, resources and drops. Obligations, the solver, the cache, three outcomes. Checked builds. | Example 1 compiles from source to the twelve instructions shown. The lazy precondition is refuted with a readable counterexample. A negative corpus covering every ownership rule is rejected. | The checker and proof pipeline; error reporting |
| M2 Effects | Abort and call effects, `handle`, closures, specialization, effect lowering, `defer`. | A function that takes a closure is defined in one module and used in another, and its loop compiles with no call in it. Compile time is recorded. | Specialization across modules, D4, compile-time cost |
| M3 Languages | `db/packet`, `db/storage` and `db/query` as macro libraries. A toy buffer pool. | Example 2 compiles from source and passes differential tests against the Racket model. Its speed is compared with hand-written C and the gap recorded. | D3: whether second-class borrows are enough. Error quality through macros. |
| M4 Hardening | Checker fuzzing, the second-solver cross-check, translation validation for loop-free functions, debug line tables, C header output. | Checker fuzzing and the differential suite run clean in continuous integration. | Confidence in soundness |

Extensions come after M4 and each needs its own design note.

## Open decisions

Sixteen decisions are open. Each row gives the options, the recommendation the rest of this doc is written to, and the evidence that would change it.

| ID | Decision | Options | Recommendation | What would change it | Status |
| --- | --- | --- | --- | --- | --- |
| D1 | Expander plumbing | syntax-spec; Turnstile; hand-rolled partial expansion | syntax-spec | The M0 spike shows it cannot store per-module data, or cannot hand the checker a whole function | Needs a spike |
| D2 | Whether macros see types | Syntactic macros only; typed macros whose output the kernel re-checks | Syntactic only in v1 | A surface language that cannot be written without asking for a subterm's type | Open |
| D3 | Borrowing model | Second-class passing modes; named lexical regions; inferred lifetimes | Second-class passing modes | The M3 languages need to store or return borrows, and callbacks become unworkable | Open |
| D4 | Effect model | Abort and call effects as implicit parameters; effect rows with variables; general handlers | Abort and call effects, plus one-shot suspension for actors | A language feature that needs resumption beyond actors, such as generators | Open |
| D5 | Solver interface | SMT-LIB text to a solver process; Rosette as the front end | SMT-LIB text for obligations, Rosette only for translation validation | Obligation generation proves easier to write as symbolic execution of the model | Open |
| D6 | Unknown solver verdicts | Always an error; a trap with a warning; a per-site opt-in | An error in release builds, a trap behind a flag in development | Unknowns are frequent enough to block ordinary work | Open |
| D7 | Integer overflow | Wrapping by default with checked variants; checked by default | Wrapping by default | Users keep shipping wrap-around bugs that checked arithmetic would catch | Open |
| D8 | Index theory | Bitvectors with literal multipliers; mathematical integers plus overflow obligations; both | Bitvectors with literal multipliers | Timeouts on ordinary code, or a need for variable strides | Open |
| D9 | Backend for v1 | LLVM IR text; MLIR; C | LLVM IR text | The first real language is array-shaped | Open |
| D10 | Proof-derived LLVM attributes | None; `inbounds` only; all, including `noalias` | None in v1, then one at a time | A measured cost, such as the cursor reload in example 2 | Open |
| D11 | C ABI coverage | 32-bit and 64-bit integers and pointers; generated C shims for the rest; a per-target ABI library | Integers and pointers in v1, shims next | An early user needs structs by value | Open |
| D12 | Resource cleanup | Automatic drop plus `defer`; linear values that must be consumed explicitly | Automatic drop plus `defer` | A resource whose release can fail and must be handled | Open |
| D13 | Shared mutable state and threads | Outside v1, behind `unsafe`; a thread-safety model in the kernel; actors over a shared heap of immutable data | Actors over a shared heap of immutable data, after v1 (see Concurrency) | Has to be designed before a real buffer pool, so after M3 at the latest | Decided |
| D14 | What the reference model runs on | Plain Racket; Rosette from the start | Plain Racket, with primitives behind one module so a Rosette version can be swapped in | Translation validation is pulled forward | Open |
| D15 | Closures that cannot be specialized | Reject; a stack-allocated closure with an indirect call | Reject in v1 | A recursive algorithm that needs a new closure at each level | Open |
| D16 | LLVM version to pin | 18, which the tests here used; the newest release | Pin the newest release at M0 and re-run the appendix tests on it | A distribution constraint on the toolchain | Open |

D1 and D3 carry the most risk. D1 decides how much of M0 is plumbing work, and D3 decides whether real languages fit the kernel at all.

**D4 and coeffects.** The recommended effect model already makes call effects implicit parameters, the first example of a flat [coeffect](https://tomasp.net/coeffects/): a requirement on the context, not an action on the world. Read that way, abort is the only true effect, joined later by actor suspension. Passing modes and ghost indices are coeffects too, with one annotation per variable. One annotation algebra could check all three, and later needs such as an allocator, an arena scope or a CPU feature would become new annotations, not new kernel features. It would not cover `Mut` exclusivity, which concerns aliasing between variables, or the SMT contracts. Polymorphism over annotations would also bring variables back into signatures.

## Risks

The largest risk is an unsound checker, because every check the compiler erases depends on it.

| Risk | Why it could happen | Early signal | Response |
| --- | --- | --- | --- |
| The checker accepts an unsafe program | Ownership, effect and refinement rules interact, and none has a machine-checked proof | A trap in a checked build, or a fuzzer finding | Keep the rule set small. Run the negative corpus and checked builds in continuous integration from M1. |
| Proofs time out, or change with the solver version | Bitvector arithmetic gets hard quickly; the symbolic-size test timed out | Unknown verdicts on ordinary code; cache misses after a solver upgrade | A small index language, resource limits, a pinned solver, combinators that carry invariants |
| Second-class borrows are too restrictive | Real languages want cursors and iterators that hold a borrow | The M3 languages need awkward callback nesting | Named lexical regions (D3) |
| The Racket plumbing fights the design | Whole-function checking and cross-module data are unusual for macro-based languages | The M0 spike stalls | Hand-rolled expansion (D1) |
| Whole-program specialization compiles slowly | Every closure and handler makes a copy, and clang sees the whole program | Build time measured at M2 | Cache by specialization key; share identical instances |
| Errors are unreadable through macro layers | An obligation fails in generated code the user never wrote | At M3, users cannot find the surface cause of an error | Locations, context notes and source-level counterexamples, tested like any other feature |
| LLVM changes under the emitter | Textual IR and optimizer behaviour shift between major versions; the aggregate-phi result shows how sensitive output is | An appendix test changes its result on upgrade | Pin one version. Keep the appendix tests as a regression suite. |
| The type system grows without limit | Each extension looks reasonable alone | A kernel change arrives without a design note | The non-goals list, and one design note per extension |

## Prior art

Every major choice in this design has a working precedent. The combination is new; the parts are not.

| Project | What it is | What this design takes from it |
| --- | --- | --- |
| [Terra](https://terralang.org/) | A low-level language embedded in and metaprogrammed from Lua, compiled through LLVM | The two-world split: a scripting host at compile time and a runtime-free target. This design puts a checked kernel in the middle. |
| [Flux](https://github.com/flux-rs/flux) | A refinement type checker for Rust | Ownership makes refinements tractable: exclusive access allows updates, shared access keeps facts stable. |
| ATS | Dependent and linear types for systems code, with proofs erased before code generation | Proof that the feature set compiles without a runtime, and a warning about usability when proofs are written by hand |
| [Hylo](https://www.hylo-lang.org/) | A systems language built on value semantics | The ownership model: borrows as passing modes, not reference types |
| [Effekt](https://effekt-lang.org/) | A language with lexical effect handlers and lightweight effect polymorphism | The effect model: handlers as second-class capabilities, with no effect variables in signatures |
| [Koka](https://koka-lang.github.io/koka/doc/book.html) | A functional language with effect types and handlers | The reference-counting extension |
| [Coeffects](https://tomasp.net/coeffects/) | Type systems that track what a program requires from its context, the dual of effects. Flat coeffects annotate the whole context; structural ones annotate each variable. | A possible single frame for call effects (flat) and for passing modes and ghost indices (structural). Not adopted; see the note under Open decisions. |
| [Pony](https://www.ponylang.io/) | An actor language with [reference capabilities](https://tutorial.ponylang.io/reference-capabilities/reference-capabilities.html). Each actor has a private heap, and [ORCA](https://tutorial.ponylang.io/runtime-basics/garbage-collection), a garbage-collection protocol, reclaims objects shared between actors. | The message rules: an isolated value moves and an immutable one is shared. This design frees shared data with counts and epochs instead of a collector. |
| [EverParse](https://project-everest.github.io/everparse/) | A framework that generates verified parsers and formatters from format specifications | The packet language: what a declarative format description should express |
| [Serval](https://github.com/uw-unsat/serval) | A Racket-based framework for verifying systems code | The architecture for translation validation: write an interpreter in Rosette and get a verifier |
| [Rosette](https://docs.racket-lang.org/rosette-guide/index.html) | A solver-aided language built on Racket | Symbolic execution of the kernel model and the Core IR interpreter |
| [Turnstile](https://docs.racket-lang.org/turnstile/index.html) | A Racket language for creating typed languages that check during macro expansion | The route to typed macros (D2), and the limits of single-pass checking |
| [syntax-spec](https://docs.racket-lang.org/syntax-spec-v3/index.html) | A Racket library for declaring the grammar and binding structure of hosted languages | The expander plumbing (D1) |
| [Alive2](https://github.com/AliveToolkit/alive2) | Tools for verifying LLVM optimizations | A check on the LLVM stage, if one is ever needed |
| [Bitwuzla](https://bitwuzla.github.io/) | An SMT solver for bitvectors, floating point, arrays and uninterpreted functions | The second solver for the cross-check |

The project descriptions are from each project's own page, opened on 10 December 2026. The ATS entry is from memory, because its page could not be opened.

## Appendix: tests and the original gist

Nine tests were run on 10 December 2026, and every concrete claim in the original gist's worked example held. The environment was Ubuntu 24.04 with LLVM, MLIR and clang 18.1.3 and Z3 4.8.12.

The inputs and the recorded outputs are in the repository under `experiments/`, and `experiments/run.sh` reruns all nine tests. A copy of the gist and its comment is under `docs/original-gist/`.

### Tests

| # | Question | Method | Result |
| --- | --- | --- | --- |
| 1 | Does the gist's MLIR lower with the flags it lists? | The gist's module, unchanged, through `mlir-opt`, `mlir-translate` and `clang -O3` | Yes. One warning: the module carries no target triple. |
| 2 | Do the two byte loads fuse into one 16-bit load? | The assembly from test 1 | Yes: `movzx eax, word ptr [rdi + rdx]` |
| 3 | Does the object link to C with no runtime? | The symbol table, and a C harness with six inputs | Yes. One symbol, and all six results correct. |
| 4 | Are the bounds obligations proven under the stated precondition? | Z3 on their conjunction | `unsat`, so proven |
| 5 | Is the lazy precondition refuted by `off = 2^64 - 1`, `n = 8`? | Z3 with those values fixed | Yes. Left free, Z3 returned a different counterexample. |
| 6 | How do proofs scale with a symbolic element size? | A row-indexing obligation with a constant size of 16, then a symbolic size | 0.05 s, then a timeout at 120 s |
| 7 | Is MLIR needed for the result in test 2? | The same function as hand-written LLVM IR, with and without `inbounds` | No. The assembly is identical in all three versions. |
| 8 | Does a tagged abort result optimize away? | Two functions, the tag returned beside the value, built two ways | Scalars joined at one exit: the same twelve instructions. A phi of struct type: 22 instructions and a dead test. |
| 9 | Do three languages fuse into one loop? | A C transliteration of the specialized Core IR for example 2, a toy buffer pool, five cases | One function with two calls, the pin and the unpin, and none in the loop. All five cases correct. |

The obligation in test 6, with a symbolic size `s`. Replacing the declaration of `s` with a constant gives the fast case.

```
(set-logic QF_BV)
(declare-const n (_ BitVec 64)) (declare-const i (_ BitVec 64))
(declare-const s (_ BitVec 64))
(define-fun noovf ((a (_ BitVec 64)) (b (_ BitVec 64))) Bool
  (= ((_ extract 127 64) (bvmul ((_ zero_extend 64) a) ((_ zero_extend 64) b)))
     #x0000000000000000))
(assert (noovf n s))
(assert (bvult i n))
(assert (not (and (noovf i s)
                  (bvuge (bvadd (bvmul i s) s) (bvmul i s))
                  (bvule (bvadd (bvmul i s) s) (bvmul n s)))))
(check-sat)
```

The two shapes in test 8. The first optimizes fully and the second does not.

```llvm
; scalars joined at a single exit
exit:
  %tag = phi i1  [ true, %entry ], [ false, %ok ]
  %v   = phi i16 [ 0, %entry ],    [ %val, %ok ]
  %r0  = insertvalue { i1, i16 } poison, i1 %tag, 0
  %r1  = insertvalue { i1, i16 } %r0, i16 %v, 1
  ret { i1, i16 } %r1

; a struct constant on the abort path
abort:
  ret { i1, i16 } { i1 true, i16 0 }
```

### Not tested

- The gist's Rosette module and Turnstile rule were not run. Rosette could not be installed in the test environment.
- Test 6 used an old Z3 release. A current one may do better.
- Nothing in this design has an implementation. Tests 7 to 9 exercise LLVM on hand-written input in the shape the design would emit.

### How the original gist maps onto this design

| Original layer | In this design |
| --- | --- |
| 1. Surface `#lang`s | The same role, now explicitly untrusted |
| 2. Turnstile+ typing and elaboration | Two parts: macros elaborate, and the kernel checker checks. Turnstile remains an option for typed macros (D2). |
| 3. Rosette and Z3 | Obligations go to a solver as SMT-LIB, with three outcomes. Rosette serves translation validation. |
| 4. Core IR | Two parts: the typed kernel as the semantic waist, and erased Core IR as the codegen waist |
| 5. MLIR | Not in v1. A second backend for array languages. |
| 6. LLVM and clang | The same, reached directly through LLVM IR text |
| Not present | The module artifact, the link and specialize step, the reference model and the audit report |

### Where the language rules differ

| Topic | Original gist and comment | This design | Reason |
| --- | --- | --- | --- |
| `Mut` | Described as affine, used like a reference that can be reused | An exclusive passing mode | The examples use `pkt`, `tx` and `out` repeatedly |
| Regions such as `'rx` and `'pg` | Named lifetimes on `Ref` | None. Borrows are second-class. | Scoped callbacks express the same examples without lifetime variables |
| Effects | Stated as non-resuming, while `Emit` resumes | Two declared kinds, abort and call | `Emit` returns to the scan loop |
| The slice length `n` | Erased in one example, needed at run time in another | Ghost or runtime, declared at the binder | `scan` needs the length and `read-and-mark` does not |
| `QueryReqView 'rx` | A view into the buffer, returned from the parser | A plain struct with the two fields copied out | Borrows cannot be returned, and the header is 18 bytes |
| The buffer pool | `(Mut BufferPool)` | `(Ref BufferPool)` with `unsafe` internals | An exclusive pool cannot pin two pages at once |
| Hex literals | `0xAA` | `#xAA` | Racket's reader syntax |
| Runtime checks | "No runtime bounds checks" | No hidden checks | The cursor check depends on the data |
