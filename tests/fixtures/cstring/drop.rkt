#lang bedrock
(require bedrock/std/cstring bedrock/std/vec)

(export-c (copy_string [out : (Mut CString)] [bytes : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (mut-set! out (cstring-copy bytes n)))

(export-c (clone_string [out : (Mut CString)] [s : (Ref CString)]) -> Unit
  (mut-set! out (cstring-clone s)))

(export-c (clear_string [out : (Mut CString)]) -> Unit
  (mut-set! out (cstring-null)))

(export-c (string_size [s : (Ref CString)]) -> u64
  (if (cstring-null? s) #xffffffffffffffff
      (let-view ([(bytes n) (cstring-view s)]) n)))

(export-c (string_copies [s : (Ref CString)] [count : u64]) -> u64
  (let ([copies (vec-new #:types (CString))])
    (for-index ([_ count]) (vec-push! copies (cstring-clone s)))
    (let-view ([(xs n) (vec-slice copies)])
      (var [total : u64 0])
      (for-index ([i n])
        (let-view ([v (slice-at xs i)])
          (set! total (+ total (cstring-len v)))))
      total)))
