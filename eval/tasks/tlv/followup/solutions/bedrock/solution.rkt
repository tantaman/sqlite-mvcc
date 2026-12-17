#lang bedrock

;; Parser for the LM record container.

(define-fn (byte-sum [b : (Ref (Slice u8 len))] [len : u64] [end : u64]) -> u32
  #:requires (<= end len)
  (loop ([i : u64 0] [s : u32 0]) #:invariant (<= i end)
    (if (< i end)
        (recur (+ i 1) (+ s (zext u32 (slice-ref b i))))
        s)))

;; One record at pos (pos < end). Returns the new position, or 0 if it does not fit
;; (0 is never a valid position: records start at 6).
(define-fn (record [b : (Ref (Slice u8 len))] [len : u64] [end : u64] [pos : u64] [wide-ok : bool]
                   [recs : (Mut (Slice u32 cap))] [cap : u64] [k : u64]) -> u64
  #:requires (and (<= end len) (< pos end) (< k 65536) (< (+ (* k 3) 2) cap))
  #:ensures (<= result end)
  (let* ([left (- end pos)] [typ (slice-ref b pos)])
    (if (and wide-ok (>= typ 128))
        (if (>= left 5)
            (let* ([l0 (slice-ref b (+ pos 1))] [l1 (slice-ref b (+ pos 2))]
                   [l2 (slice-ref b (+ pos 3))] [l3 (slice-ref b (+ pos 4))]
                   [vlen (bitor (bitor (zext u64 l0) (shl (zext u64 l1) 8))
                                (bitor (shl (zext u64 l2) 16) (shl (zext u64 l3) 24)))]
                   [vpos (+ pos 5)])
              (if (<= vlen (- end vpos))
                  (begin
                    (slice-set! recs (* k 3) (zext u32 typ))
                    (slice-set! recs (+ (* k 3) 1) (trunc u32 vpos))
                    (slice-set! recs (+ (* k 3) 2) (trunc u32 vlen))
                    (+ vpos vlen))
                  0))
            0)
        (if (>= left 3)
            (let* ([l0 (slice-ref b (+ pos 1))] [l1 (slice-ref b (+ pos 2))]
                   [vlen (bitor (zext u64 l0) (shl (zext u64 l1) 8))]
                   [vpos (+ pos 3)])
              (if (<= vlen (- end vpos))
                  (begin
                    (slice-set! recs (* k 3) (zext u32 typ))
                    (slice-set! recs (+ (* k 3) 1) (trunc u32 vpos))
                    (slice-set! recs (+ (* k 3) 2) (trunc u32 vlen))
                    (+ vpos vlen))
                  0))
            0))))

;; Parses count records from offset 6 up to end; the record area must be used exactly.
(define-fn (records [b : (Ref (Slice u8 len))] [len : u64] [end : u64] [count : u64] [wide-ok : bool]
                    [recs : (Mut (Slice u32 cap))] [cap : u64]) -> i64
  #:requires (and (<= end len) (<= 6 end) (< count 65536) (<= (* count 3) cap))
  (loop ([k : u64 0] [pos : u64 6]) #:invariant (and (<= k count) (<= pos end))
    (if (< k count)
        (if (< pos end)
            (let ([next (record b len end pos wide-ok recs cap k)])
              (if (= next 0) -3 (recur (+ k 1) next)))
            -3)
        (if (= pos end) (sext i64 count) -5))))

(define-fn (body [b : (Ref (Slice u8 len))] [len : u64] [end : u64] [wide-ok : bool]
                 [recs : (Mut (Slice u32 cap))] [cap : u64]) -> i64
  #:requires (and (<= end len) (<= 6 end))
  (let* ([c0 (slice-ref b 4)] [c1 (slice-ref b 5)]
         [count (bitor (zext u64 c0) (shl (zext u64 c1) 8))])
    (if (> (* count 3) cap)
        -6
        (records b len end count wide-ok recs cap))))

(export-c (tlv_parse [buf : (Ref (Slice u8 len))] [len : u64] [recs : (Mut (Slice u32 cap))] [cap : u64]) -> i64
  (if (< len 6)
      -1
      (let* ([m0 (slice-ref buf 0)] [m1 (slice-ref buf 1)] [ver (slice-ref buf 2)] [flags (slice-ref buf 3)])
        (cond
          [(or (!= m0 76) (!= m1 77)) -1]
          [(or (and (!= ver 1) (!= ver 2)) (!= (bitand flags 254) 0)) -2]
          [(= (bitand flags 1) 0) (body buf len len (= ver 2) recs cap)]
          [(< len 10) -3]
          [else
           (let ([end (- len 4)])
             (if (= (byte-sum buf len end) (load-le u32 buf end))
                 (body buf len end (= ver 2) recs cap)
                 -4))]))))
