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
