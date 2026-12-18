#lang bedrock

;; Extension dispatch is independent of the native entry points. Clock
;; and time zone requests are handled only by the embedding runtime.
(require "bytes.rkt" "ext-syntax.rkt" "ext-values.rkt" "ext-format.rkt" "ext-date.rkt"
         "ext-json-tree.rkt" "ext-jsonb.rkt" "ext-json.rkt")
(provide SqlResultCell ext-run! ext-numeric! ext-code ext-printf-sum! ext-printf! ext-printf-id?
         ExtClockMillis ExtLocalOffset
         ext-json-valid? ext-jsonb-valid? ext-json-to-jsonb! ext-jsonb-to-text!)

(define-fn (ext-printf-id? [id : i32]) -> bool #:inline always
  (or (= id (ext-id printf)) (= id (ext-id format))))

(define-fn (ext-numeric! [id : i32] [fmt : (Ref (Slice u8 n))] [n : u64]
                        [input : f64] [out : (Mut SqlResultCell)]) -> i32
  #:inline always
  (if (or (= id (ext-id printf)) (= id (ext-id format)))
      (ext-printf-numeric! fmt n input out)
      0))

(define-fn (ext-run! [id : i32] [args : (Ref (Slice SqlResultCell n))] [n : u64]
                    [out : (Mut SqlResultCell)] [err : (Mut (Slice u8 cap))] [cap : u64]) -> i32
  #:effects (ExtClockMillis ExtLocalOffset)
  (cond
    [(or (= id (ext-id printf)) (= id (ext-id format)))
     (ext-printf! args n out) 0]
    [(and (>= id (ext-id date)) (<= id (ext-id strftime)))
     (ext-date! id args n out)
     0]
    [(and (>= id (ext-id json)) (<= id (ext-id jsonb_has_key)))
     (ext-json! id args n out err cap)]
    [else -1]))

(define-fn (ext-code [id : i32] [fmt : (Ref (Slice u8 n))] [n : u64]) -> u32
  (if (or (= id (ext-id printf)) (= id (ext-id format))) (ext-printf-code fmt n) 0))

(define-fn (ext-json-valid? [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (if (json-valid? s n) 1 0))

(define-fn (ext-jsonb-valid? [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (let ([b (bytes-from-slice s n)])
    (if (jsonb-valid? b) 1 0)))

(define-fn (ext-json-to-jsonb! [s : (Ref (Slice u8 n))] [n : u64] [out : (Mut SqlResultCell)]) -> i32
  (let ([b (bytes-from-slice s n)])
    (handle
      (let ([jb (jsonb-from-text b)])
        (ext-blob! out jb JSONB_SUBTYPE)
        0)
      [(BadJSON) -1])))

(define-fn (ext-jsonb-to-text! [s : (Ref (Slice u8 n))] [n : u64] [out : (Mut SqlResultCell)]) -> i32
  (let ([b (bytes-from-slice s n)])
    (handle
      (let ([txt (jsonb-to-text b)])
        (ext-text! out txt #t)
        0)
      [(BadJSON) -1])))
