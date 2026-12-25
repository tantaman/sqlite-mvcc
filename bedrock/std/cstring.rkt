#lang bedrock

;; An immutable, nullable, owned C string. The single pointer is either
;; null or the start of a live allocation containing a NUL. Only this
;; module constructs owners, and a read-only view cannot erase the NUL.
;; C callers passing an owner across the ABI must uphold that invariant
;; and use the Bedrock allocator. There is no adoption of borrowed pointers.
(require bedrock/unsafe
         bedrock/std/bytes)

(provide CString cstring-null cstring-null? cstring-copy cstring-clone
         cstring-eq? cstring-hash cstring-len cstring-view)

(define-struct CString #:layout c #:drop cstring-drop #:send [ptr : (Ptr u8)])

(define-fn (cstring-null) -> CString
  (unsafe (CString (null-ptr u8))))

(define-fn (cstring-null? [s : (Ref CString)]) -> bool
  (unsafe (ptr-null? (field s ptr))))

(define-fn (cstring-drop [s : (Mut CString)]) -> Unit
  (unsafe
    (unless (ptr-null? (field s ptr))
      (ptr-free! (field s ptr))
      (set-field! s ptr (null-ptr u8)))))

;; Copy the input and append a terminator, even for the empty string.
;; An embedded NUL ends the observable C string. The one impossible
;; allocation size (UINT64_MAX + 1) yields null without wrapping.
(define-fn (cstring-copy [src : (Ref (Slice u8 n))] [n : u64]) -> CString
  (if (= n #xffffffffffffffff)
      (cstring-null)
      (unsafe
        (let* ([size (+! n 1)] [p (ptr-alloc-uninit u8 size)]
               [dst (slice-from-raw-parts p size)])
          (slice-copy! dst 0 src 0 n)
          (slice-set! dst n 0)
          (CString p)))))

;; Both null and empty have length zero, distinguishable via cstring-null?.
(define-fn (cstring-len [s : (Ref CString)]) -> u64
  (unsafe
    (let ([p (field s ptr)])
      (if (ptr-null? p)
          0
          (loop ([i : u64 0])
            (if (= (ptr-read (ptr-add p i)) 0) i (recur (+ i 1))))))))

(define-view (cstring-view [v : (Ref CString)])
  -> ([s : (Ref (Slice u8 n))] [n : u64])
  (unsafe
    (let* ([n (cstring-len v)] [s (slice-from-raw-parts (field v ptr) n)])
      (yield s n))))

(define-fn (cstring-clone [s : (Ref CString)]) -> CString
  (if (cstring-null? s)
      (cstring-null)
      (let-view ([(src n) (cstring-view s)]) (cstring-copy src n))))

(define-fn (cstring-eq? [a : (Ref CString)] [b : (Ref CString)]) -> bool
  (let ([na? (cstring-null? a)]
        [nb? (cstring-null? b)])
    (if (!= na? nb?)
        #f
        (if na?
            #t
            (let-view ([(sa na) (cstring-view a)]
                       [(sb nb) (cstring-view b)])
              (bytes-eq? sa na sb nb))))))

(define-fn (cstring-hash [s : (Ref CString)]) -> u64
  (if (cstring-null? s)
      0
      (let-view ([(src n) (cstring-view s)])
        (bytes-hash src n))))
