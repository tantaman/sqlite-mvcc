#lang bedrock

;; Write straight into the caller's initially NULL result. A formatted
;; buffer is moved once, retaining its trailing zero for the native ABI.
(require bedrock/std/vec "../common/bytes.rkt" "../common/sql-cell.rkt")
(provide ext-int! ext-real! ext-text! ext-blob! ext-error!)

(define-fn (ext-int! [out : (Mut SqlResultCell)] [value : i64]) -> Unit #:inline always
  (set-field! out tag 1)
  (set-field! out i value))

(define-fn (ext-real! [out : (Mut SqlResultCell)] [value : f64]) -> Unit #:inline always
  (unless (f-nan? value)
    (set-field! out tag 2)
    (set-field! out f value)))

(define-fn (ext-text! [out : (Mut SqlResultCell)] [b : (Mut Bytes)] [json : bool]) -> Unit
  (mut-set! out (sql-result-buffer 3 (if json 74 0) (replace-field! b data (vec-new #:types (u8))))))

(define-fn (ext-blob! [out : (Mut SqlResultCell)] [b : (Mut Bytes)] [sub : u8]) -> Unit
  (mut-set! out (sql-result-buffer 4 sub (replace-field! b data (vec-new #:types (u8))))))

(define-fn (ext-error! [dst : (Mut (Slice u8 cap))] [cap : u64] [msg : (Ref Bytes)]) -> i32
  (when (> cap 0)
    (bytes-with-slice #:types (Unit) msg
      (lambda ([s : (Ref (Slice u8 n))] [n : u64])
        (let ([k (min n (- cap 1))])
          (slice-copy! dst 0 s 0 k)
          (slice-set! dst k 0)))))
  -1)
