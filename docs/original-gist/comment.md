In traditional systems programming, languages interoperate at the C ABI—which erases lifetimes, dependent refinements, ownership, and effects, forcing you to copy buffers or re-validate invariants at every layer boundary.

In a Racket + Turnstile+ + MLIR workbench, your three database DSLs do not talk across an FFI boundary at all. Every #lang module elaborates into the same shared semantic waist—one common universe of memory layouts, region lifetimes, linear ownership modes, Rosette refinement predicates, and algebraic effect rows—and lowers into the same Core IR and MLIR compilation unit.

The Narrow Semantic Waist

If every DSL invented an incompatible type system, connecting N languages would require N^2 custom bridges. You avoid that by splitting every DSL into private domain syntax and shared waist types at module boundaries:

| Database DSL | Private Syntax & Abstractions | What Crosses the Module Boundary (Shared Waist) |
|---|---|---|
| #lang db/packet | Declarative bitfield frames, endianness, wire framing | Zero-copy slices (Ref 'rx (Slice u8 n)), Rosette length refinements, (WireErr) effect |
| #lang db/storage | Slotted 8KB pages, B-tree nodes, WAL records, latch protocols | Scoped region tokens 'pg, linear page handles, (Ref 'pg (Slice Row n)), (DiskIO) effect |
| #lang db/query | Relational operators, filter predicates, vectorized pipelines | Region-polymorphic functions ∀'r, streaming (Emit Row) effects, unboxed tuple layouts |

Each DSL can look radically different on the surface—binary schemas for packets, resource-scoped blocks for storage, SQL-like pipes for queries—yet Racket's module system (provide / require) exports full Turnstile+ compile-time typed bindings, not untyped runtime symbols.

How the Three DSLs Interoperate Without Friction

1. Memory Models Interoperate via Region Polymorphism

A database naturally mixes memory disciplines: packet buffers come from a network ring buffer, storage tuples live on pinned buffer-pool pages, and query scratch space lives in a per-request arena.

Rather than forcing all three DSLs onto one allocator, the shared Core IR tracks regions ('rx, 'pg, 'arena) and linear capabilities:

- #lang db/storage holds a linear page latch and hands out a borrowed slice (Ref 'pg (Slice Row n)) that cannot outlive the latch scope 'pg.
- #lang db/query is written polymorphically over any read-only region 'r. It does not care whether its input rows came from a pinned disk page, an in-memory arena, or a network packet—and Turnstile+ statically forbids it from smuggling a pointer past 'pg before the page is unpinned.

2. Refinements Flow Across Languages Without Re-Checking

When #lang db/packet validates a wire frame once at the socket edge, its return type carries the Rosette-verified refinement predicate (for example, that limit is at most 1024 and the key slice is non-empty). When #lang db/query imports that function, Turnstile+ pulls those predicates directly into the caller's Rosette context. Downstream bounds checks vanish automatically.

3. Effects Decouple Control Flow Between Layers

Instead of hardcoding how #lang db/query allocates output rows or how #lang db/storage reports disk corruption, each DSL declares its effect row:

- #lang db/storage raises (DiskIO) and (CorruptPage).
- #lang db/query performs (Emit Row) whenever a tuple passes the filter.
- #lang db/packet raises (WireErr) on malformed input or full transmit buffers.

The coordinator module connects them by handling one DSL's effect with another DSL's function—for instance, handling #lang db/query's (Emit row) directly with #lang db/packet's encode-row.

4. Zero-Cost Cross-DSL Fusion in Core IR and MLIR

Because all three DSLs elaborate into the same Core IR module, there is no dynamic dispatch or heap allocation at the seams. When the compiler lowers the one-shot (Emit row) handler, it inlines the packet encoder directly inside the query filter loop, which is inlined directly inside the storage page scan.

For deeper optimizations—like pushing a query filter down into a compressed storage page or auto-vectorizing a scan—all three DSLs can emit into shared MLIR dialects (scf, vector, memref) before lowering to LLVM, letting one optimization pass fuse across all three languages at once.

Concrete Example: Three DSLs Wired Into One Zero-Copy Pipeline

Each module below is written in its own specialized #lang, yet compiles down to a single tight native loop with no intermediate Vec<Row> allocation.

1. Packet DSL (packet.rkt) — declarative wire format, zero-copy view

```racket
#lang db/packet
(provide decode-req encode-row WireErr)

(define-effect WireErr)

;; Declarative wire layout: Turnstile+ generates bounds-verified accessors
(define-frame QueryReq
  [magic : u16 #:expect 0xDB01]
  [page  : u64]
  [min-v : i64])

;; Borrows directly from receive buffer 'rx; raises WireErr if short/bad magic
(define-parser (decode-req [buf : (Ref 'rx (Slice u8 n))]) -> (QueryReqView 'rx)
  #:effects (WireErr)
  (parse-frame QueryReq buf))

;; Writes a matched row straight into the transmit buffer
(define-encoder (encode-row [tx : (Mut (Slice u8 cap))] [cursor : (Mut u64)] [r : Row]) -> Unit
  #:effects (WireErr)
  (write-i64-le! tx cursor (row-id r))
  (write-i64-le! tx cursor (row-val r)))
```

2. Storage DSL (storage.rkt) — linear page latching & scoped region 'pg

```racket
#lang db/storage
(provide with-pinned-page DiskIO)

(define-effect DiskIO)

;; Acquires a buffer-pool latch, exposes rows tied to region 'pg,
;; and statically guarantees unpin! runs on exit (even if body raises an effect).
(define-scoped (with-pinned-page [pool : (Mut BufferPool)]
                                 [pid  : u64]
                                 [body : (∀ ('pg) (Fn [(Ref 'pg (Slice Row n))] -> Unit #:effects ε))])
  -> Unit
  #:effects (DiskIO . ε)
  (let ([latch (pin-page! pool pid)])          ; linear handle
    (defer (unpin-page! pool latch)            ; guaranteed cleanup
      (body (page-rows-view latch)))))         ; slice cannot escape 'pg
```

3. Query DSL (query.rkt) — region-polymorphic relational pipeline

```racket
#lang db/query
(provide run-filter-gt Emit)

(define-effect (Emit [r : Row]))

;; Works on ANY region 'r (pinned storage page, arena, or stack array)
(define-pipeline (run-filter-gt [rows : (Ref 'r (Slice Row n))] [min-v : i64]) -> Unit
  #:effects (Emit)
  (scan rows
    |> (filter (row) (> (row-val row) min-v))
    |> (emit)))
```

4. Coordinator (server.rkt) — composes all three DSLs into one C-ABI entry point

```racket
#lang plumb
(require "packet.rkt" "storage.rkt" "query.rkt")

;; Compiles to a single C symbol with zero GC and zero intermediate copies:
;; int32_t handle_query(BufferPool *pool, const uint8_t *rx, uint64_t rx_len,
;;                      uint8_t *tx, uint64_t tx_cap, uint64_t *tx_written)
(export-c handle_query ([pool : (Mut BufferPool)]
                        [rx   : (Ref 'rx (Slice u8 rx-len))]
                        [tx   : (Mut (Slice u8 tx-cap))]
                        [out  : (Mut u64)]) -> i32
  (handle
    (let ([req (decode-req rx)])                          ; #lang db/packet
      (with-pinned-page pool (req-page req)               ; #lang db/storage
        (λ (rows)                                         ; rows : (Ref 'pg (Slice Row n))
          (handle
            (run-filter-gt rows (req-min-v req))          ; #lang db/query
            [(Emit row) (encode-row tx out row)])))       ; fused directly into scan loop!
      0)
    [(WireErr) -1]
    [(DiskIO)  -2]))
```

Look at what the compiler verifies and emits for handle_query:

- Turnstile+ proves that rows never escapes with-pinned-page, latch is always unpinned even if encode-row hits WireErr (full transmit buffer), and no unhandled effects leak across export-c.
- Rosette verifies that decode-req header reads and encode-row cursor writes never overflow rx_len or tx_cap.
- Core IR + MLIR inlines encode-row directly into the Emit site inside run-filter-gt, turning the entire cross-DSL request into a single tight native loop scanning bytes off the pinned buffer-pool page and writing matching tuples directly into the network tx buffer.

Because Racket also allows embedding syntax across #langs via macros (like putting a #lang db/query expression directly inside a #lang plumb handler), you do not even have to split tiny DSL blocks into separate files unless you want clean module boundaries. You get the modularity of three purpose-built languages with the runtime performance and verification strength of a single hand-tuned C program.
