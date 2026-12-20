#lang bedrock

;; Extension dispatch is independent of the native entry points. Clock
;; and time zone requests are handled only by the embedding runtime.
(require "../common/bytes.rkt" "../common/ext-syntax.rkt" "../json/ext-values.rkt" "ext-format.rkt" "ext-date.rkt"
         "../json/ext-json.rkt")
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
