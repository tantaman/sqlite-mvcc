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
