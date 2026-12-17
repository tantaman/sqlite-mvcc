#lang bedrock
(require bedrock/unsafe)

;; Trusted storage runtime primitives for #lang db/storage.
;;
;; Encapsulates all `unsafe` raw-pointer FFI glue with the host C buffer pool
;; (`pool_pin` / `pool_unpin`) so user `#lang db/storage` modules never need
;; `(require bedrock/unsafe)`. Every `unsafe` block and `import-c` signature
;; here is recorded in the build's safety audit report.

(provide BufferPool
         RawLatch
         PinnedPage
         PinResult
         PinOk
         PinErr
         drop-pinned-page
         try-pin-page
         page-rows-typed
         pool_pin
         pool_unpin)

;; Opaque host buffer pool handle (crosses the C ABI only by Ref/Ptr).
(define-struct BufferPool #:layout opaque)

;; C-ABI latch descriptor matching:
;;   typedef struct { const Row *rows; uint64_t n; uint64_t frame; } Latch;
(define-struct RawLatch #:layout c
  [rows  : (Ptr u8)]
  [n     : u64]
  [frame : u64])

(import-c (pool_pin [pool : (Ptr BufferPool)] [pid : u64] [out : (Mut RawLatch)]) -> i32)
(import-c (pool_unpin [pool : (Ptr BufferPool)] [l : (Mut RawLatch)]) -> Unit)

;; Owned page-pin resource: automatically calls `pool_unpin` on every scope
;; exit path (both normal return and aborting effects such as WireErr).
(define-struct PinnedPage #:layout c #:drop drop-pinned-page
  [pool  : (Ptr BufferPool)]
  [latch : RawLatch])

(define-fn (drop-pinned-page [p : (Mut PinnedPage)]) -> Unit
  (unsafe
    (let ([pool-ptr (field p pool)])
      (let-view #:mut ([rl (field p latch)])
        (pool_unpin pool-ptr rl)))))

(define-union PinResult
  (PinOk [page : PinnedPage])
  (PinErr))

(define-fn (try-pin-page [pool : (Ref BufferPool)] [pid : u64]) -> PinResult
  (unsafe
    (let ([raw (RawLatch (null-ptr u8) 0 0)]
          [pool-ptr (ref-as-ptr pool)])
      (if (= (pool_pin pool-ptr pid raw) 0)
          (PinOk (PinnedPage pool-ptr raw))
          (PinErr)))))

(define-fn (page-rows-typed #:forall (T)
                            [p : (Ref PinnedPage)]
                            [k : (Fn ([rows : (Ref (Slice T n))] [n : u64]) -> Unit)]) -> Unit
  (unsafe
    (let-view ([rl (field p latch)])
      (let ([raw-ptr (ptr-cast (Ptr T) (field rl rows))]
            [cnt (field rl n)])
        (k (slice-from-raw-parts raw-ptr cnt) cnt)))))
