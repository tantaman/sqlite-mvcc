#lang bedrock

;; Platform contracts shared by the native, Wasm and model backends.
;; Each byte range and scalar output is lent only for the call. Asynchronous
;; requests copy their inputs and return a request ID for subsequent calls.
(require bedrock/unsafe "../common/bytes.rkt")

(provide sqlite-no-interrupt
         sqlite-file-format? sqlite-open-file sqlite-open-shm
         sqlite-sync-dir sqlite-publish-meta sqlite-read-meta
         sqlite-interrupted?
         sqlite_io_open
         sqlite_io_close
         sqlite_io_pread
         sqlite_io_pwrite
         sqlite_io_fsync
         sqlite_io_sync
         sqlite_io_sim_crashed
         sqlite_os_backoff
         sqlite_io_inject_fail_after
         sqlite_io_set_page_err
         sqlite_io_take_page_err
         sqlite_io_peek_page_err
         sqlite_io_size
         sqlite_io_file_size
         sqlite_io_truncate
         sqlite-thread-stripe
         sqlite_shm_close
         sqlite_shm_lock_writer
         sqlite_shm_unlock_writer
         sqlite_shm_commit_seq
         sqlite_shm_meta_slot
         sqlite_shm_next_rowid
         sqlite_shm_next_table_epoch
         sqlite_shm_next_index_epoch
         sqlite_shm_publish
         sqlite_shm_sync_from_meta
         sqlite_shm_pin_reader
         sqlite_shm_update_reader
         sqlite_shm_unpin_reader
         sqlite_shm_fast_pin
         sqlite_shm_fast_pin_current
         sqlite_shm_fast_unpin
         sqlite_shm_begin_vacuum
         sqlite_shm_end_vacuum
         sqlite_shm_is_vacuum_active
         sqlite_shm_min_reader_snap
         sqlite_shm_durable_txid
         sqlite_shm_forget_meta
         sqlite_shm_note_durable
         sqlite_shm_check_alive
         ;; Object-storage async store wrappers (audited C shims in sqlite/s3_store.c)
         sqlite_obj_close
         sqlite_obj_prefetch_page
         sqlite-obj-open-uri
         sqlite_obj_begin_read_page
         sqlite_obj_finish_read_page
         sqlite-obj-begin-put-seg
         sqlite_obj_finish_op
         sqlite-obj-begin-get-head-cond
         sqlite_obj_finish_get_head
         sqlite-obj-begin-cas-head
         sqlite_obj_finish_cas_head
         sqlite_obj_begin_delete_seg
         sqlite_obj_defer_gc_seg
         sqlite_obj_deferred_gc_count
         sqlite_obj_has_remote_readers
         sqlite_obj_take_deferred_gc_seg
         sqlite_obj_peek_deferred_gc_seg
         sqlite_obj_seg_salt
         sqlite_obj_evict_page_cache
         sqlite_obj_get_stats_raw
         sqlite_obj_mono_ms
         sqlite_obj_wall_ms
         sqlite_obj_rand_u64
         sqlite-obj-set-ref-info
         sqlite_obj_get_ref_info
         sqlite-obj-set-head-rel-key
         sqlite-obj-begin-get-meta
         sqlite_obj_peek_req_len
         sqlite_obj_finish_get_meta
         sqlite-obj-begin-cas-meta
         sqlite-obj-begin-delete-meta)

(define-fn (sqlite-no-interrupt) -> (Ptr u8) #:inline always
  (unsafe (null-ptr u8)))

;; The runtime lends the aligned AtomicU64 interruption flag for the duration
;; of a scan. The acquire pairs with the release in sqlite3_interrupt.
(define-fn (sqlite-interrupted? [ptr : (Ptr u8)]) -> bool #:inline always
  (unsafe (and (not (ptr-null? ptr)) (!= (ptr-atomic-load (ptr-cast u64 ptr)) 0))))

(import-c (sqlite_io_is_sqlite_file [path : (Ref (Slice u8 path-len))] [path-len : u64]) -> i32)
(import-c (sqlite_io_open [path : (Ref (Slice u8 path-len))] [path-len : u64]) -> i32)
(import-c (sqlite_io_open_ro [path : (Ref (Slice u8 path-len))] [path-len : u64]) -> i32)
(import-c (sqlite_io_close [fd : i32]) -> i32)
(import-c (sqlite_io_pread [fd : i32] [buf : (Mut (Slice u8 len))] [len : u64] [off : u64]) -> i64)
(import-c (sqlite_io_pwrite [fd : i32] [buf : (Ref (Slice u8 len))] [len : u64] [off : u64]) -> i64)
(import-c (sqlite_io_fsync [fd : i32]) -> i32)
(import-c (sqlite_io_sync [fd : i32] [mode : i32]) -> i32)
(import-c (sqlite_io_dir_sync [path : (Ref (Slice u8 plen))] [plen : u64]) -> i32)
(import-c (sqlite_io_inject_fail_after [n : i64]) -> Unit)
(import-c (sqlite_io_sim_crashed) -> i32)
(import-c (sqlite_os_backoff [spins : u64]) -> Unit)
(import-c (sqlite_thread_stripe) -> u64 #:readonly)

(define-fn (sqlite-thread-stripe) -> u64
  #:inline always
  #:ensures (<= result 15)
  (bitand (sqlite_thread_stripe) 15))
(import-c (sqlite_io_set_page_err [code : i32]) -> Unit)
(import-c (sqlite_io_take_page_err) -> i32)
(import-c (sqlite_io_peek_page_err) -> i32)
(import-c (sqlite_io_size [fd : i32]) -> i64)
(import-c (sqlite_io_file_size [fd : i32]) -> i64)
(import-c (sqlite_io_truncate [fd : i32] [size : u64]) -> i32)

(import-c (sqlite_shm_open [db-path : (Ref (Slice u8 path-len))] [path-len : u64]) -> i64)
(import-c (sqlite_shm_open_ro [db-path : (Ref (Slice u8 path-len))] [path-len : u64]) -> i64)
(import-c (sqlite_shm_close [handle : i64]) -> Unit)
(import-c (sqlite_shm_lock_writer [handle : i64]) -> i32)
(import-c (sqlite_shm_unlock_writer [handle : i64]) -> i32)
(import-c (sqlite_shm_commit_seq [handle : i64]) -> u64)
(import-c (sqlite_shm_meta_slot [handle : i64]) -> u64)
(import-c (sqlite_shm_next_rowid [handle : i64]) -> u64)
(import-c (sqlite_shm_next_table_epoch [handle : i64]) -> u64)
(import-c (sqlite_shm_next_index_epoch [handle : i64]) -> u64)
(import-c (sqlite_shm_publish [handle : i64]
                              [new-commit-seq : u64]
                              [new-meta-slot : u64]
                              [next-rowid : u64]
                              [next-tbl-ep : u64]
                              [next-idx-ep : u64]) -> Unit)
(import-c (sqlite_shm_sync_from_meta [handle : i64]
                                     [disk-commit-seq : u64]
                                     [disk-meta-slot : u64]
                                     [next-rowid : u64]
                                     [next-tbl-ep : u64]
                                     [next-idx-ep : u64]) -> Unit)
(import-c (sqlite_shm_pin_reader [handle : i64] [snap-ver : u64]) -> i32)
(import-c (sqlite_shm_update_reader [handle : i64] [slot : i32] [snap-ver : u64]) -> Unit)
(import-c (sqlite_shm_unpin_reader [handle : i64] [slot : i32]) -> Unit)
(import-c (sqlite_shm_fast_pin [handle : i64] [snap-ver : u64]) -> i32)
(import-c (sqlite_shm_fast_pin_current [handle : i64] [expected-ver : u64]) -> i32)
(import-c (sqlite_shm_fast_unpin [handle : i64] [token : i32]) -> Unit)
(import-c (sqlite_shm_begin_vacuum [handle : i64]) -> Unit)
(import-c (sqlite_shm_end_vacuum [handle : i64]) -> Unit)
(import-c (sqlite_shm_is_vacuum_active [handle : i64]) -> i32)
(import-c (sqlite_shm_min_reader_snap [handle : i64] [fallback-ver : u64]) -> u64)
(import-c (sqlite_shm_durable_txid [handle : i64]) -> u64)
(import-c (sqlite_shm_publish_meta [handle : i64] [meta : (Ref (Slice u8 len))] [len : u64]) -> Unit)
(import-c (sqlite_shm_read_meta [handle : i64] [out : (Mut (Slice u8 len))] [len : u64]) -> i32)
(import-c (sqlite_shm_forget_meta [handle : i64]) -> Unit)
(import-c (sqlite_shm_note_durable [handle : i64] [txid : u64]) -> Unit)
(import-c (sqlite_shm_check_alive [handle : i64]) -> i32)

;; Async S3 / Object-Storage C runtime shims (sqlite/s3_store.c & sqlite/model-shims.rkt)
(import-c (sqlite_obj_open_uri [uri : (Ref (Slice u8 uri-len))] [uri-len : u64]) -> i64)
(import-c (sqlite_obj_close [handle : i64]) -> Unit)
(import-c (sqlite_obj_begin_read_page [handle : i64] [seg-id : u64] [page-idx : u64]
                                      [out-buf : (Mut (Slice u8 out-cap))] [out-cap : u64]
                                      [out-req-id : (Mut u64)]) -> i64)
(import-c (sqlite_obj_finish_read_page [handle : i64] [req-id : u64] [page-idx : u64]
                                       [out-buf : (Mut (Slice u8 out-cap))] [out-cap : u64]) -> i64)
(import-c (sqlite_obj_prefetch_page [handle : i64] [seg-id : u64] [page-idx : u64]) -> Unit)
(import-c (sqlite_obj_begin_put_seg [handle : i64] [seg-id : u64]
                                    [data : (Ref (Slice u8 len))] [len : u64]
                                    [out-req-id : (Mut u64)]) -> i64)
(import-c (sqlite_obj_finish_op [handle : i64] [req-id : u64]) -> i32)
(import-c (sqlite_obj_begin_get_head_cond [handle : i64]
                                          [if-none-match-etag : (Ref (Slice u8 etag-len))]
                                          [etag-len : u64]
                                          [out-req-id : (Mut u64)]) -> i64)
(import-c (sqlite_obj_finish_get_head [handle : i64] [req-id : u64]
                                      [out-data : (Mut (Slice u8 dcap))] [dcap : u64]
                                      [out-etag : (Mut (Slice u8 ecap))] [ecap : u64]
                                      [out-etag-len : (Mut u64)]) -> i64)
(import-c (sqlite_obj_begin_cas_head [handle : i64]
                                     [exp-etag : (Ref (Slice u8 exp-len))] [exp-len : u64]
                                     [data : (Ref (Slice u8 len))] [len : u64]
                                     [out-req-id : (Mut u64)]) -> i64)
(import-c (sqlite_obj_finish_cas_head [handle : i64] [req-id : u64]
                                      [out-etag : (Mut (Slice u8 ecap))] [ecap : u64]) -> i64)
(import-c (sqlite_obj_begin_delete_seg [handle : i64] [seg-id : u64]
                                       [out-req-id : (Mut u64)]) -> i64)
(import-c (sqlite_obj_defer_gc_seg [handle : i64] [seg-id : u64] [retired-at : u64]) -> Unit)
(import-c (sqlite_obj_deferred_gc_count [handle : i64]) -> u64)
(import-c (sqlite_obj_has_remote_readers [handle : i64]) -> i32)
(import-c (sqlite_obj_take_deferred_gc_seg [handle : i64] [max-retired-at : u64]) -> u64)
(import-c (sqlite_obj_peek_deferred_gc_seg [handle : i64] [idx : u64] [out-ret : (Mut u64)]) -> u64)
(import-c (sqlite_obj_seg_salt [handle : i64]) -> u64)
(import-c (sqlite_obj_evict_page_cache [handle : i64] [seg-id : u64] [page-idx : u64]) -> Unit)
(import-c (sqlite_obj_get_stats_raw [handle : i64]
                                    [gets : (Mut u64)] [puts : (Mut u64)]
                                    [cas-puts : (Mut u64)] [cas-conflicts : (Mut u64)]
                                    [deletes : (Mut u64)] [disk-hits : (Mut u64)]
                                    [ring-hits : (Mut u64)] [coalesced : (Mut u64)]
                                    [prefetches : (Mut u64)] [bytes-read : (Mut u64)]
                                    [bytes-written : (Mut u64)] [peak-in-flight : (Mut u64)]) -> Unit)
(import-c (sqlite_obj_set_ref_info [handle : i64] [ref-kind : i32]
                                   [ref-name : (Ref (Slice u8 ref-len))] [ref-len : u64]) -> i32)
(import-c (sqlite_obj_get_ref_info [handle : i64] [out-ref-kind : (Mut i32)]
                                   [out-name : (Mut (Slice u8 cap))] [cap : u64]
                                   [out-len : (Mut u64)]) -> i32)
(import-c (sqlite_obj_set_head_rel_key [handle : i64]
                                       [rel-key : (Ref (Slice u8 rel-len))] [rel-len : u64]) -> i32)
(import-c (sqlite_obj_begin_get_meta [handle : i64]
                                     [rel-key : (Ref (Slice u8 rel-len))] [rel-len : u64]
                                     [out-req-id : (Mut u64)]) -> i64)
(import-c (sqlite_obj_peek_req_len [handle : i64] [req-id : u64]) -> i64)
(import-c (sqlite_obj_finish_get_meta [handle : i64] [req-id : u64]
                                      [out-data : (Mut (Slice u8 dcap))] [dcap : u64]
                                      [out-etag : (Mut (Slice u8 ecap))] [ecap : u64]
                                      [out-etag-len : (Mut u64)]) -> i64)
(import-c (sqlite_obj_begin_cas_meta [handle : i64]
                                     [rel-key : (Ref (Slice u8 rel-len))] [rel-len : u64]
                                     [exp-etag : (Ref (Slice u8 exp-len))] [exp-len : u64]
                                     [data : (Ref (Slice u8 len))] [len : u64]
                                     [out-req-id : (Mut u64)]) -> i64)
(import-c (sqlite_obj_begin_delete_meta [handle : i64]
                                        [rel-key : (Ref (Slice u8 rel-len))] [rel-len : u64]
                                        [out-req-id : (Mut u64)]) -> i64)
(import-c (sqlite_obj_mono_ms) -> u64)
(import-c (sqlite_obj_wall_ms) -> u64)
(import-c (sqlite_obj_rand_u64) -> u64)

;; The file and mapping operations consume the path synchronously. Page
;; metadata uses the actual borrowed length. The platform validates that
;; it is exactly one meta page before copying in either direction.
(define-fn (sqlite-file-format? [path : (Ref Bytes)]) -> bool
  (bytes-with-slice #:types (bool) path
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (!= (sqlite_io_is_sqlite_file s n) 0))))

(define-fn (sqlite-open-file [path : (Ref Bytes)] [ro? : bool]) -> i32
  (bytes-with-slice #:types (i32) path
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (if ro? (sqlite_io_open_ro s n) (sqlite_io_open s n)))))

(define-fn (sqlite-open-shm [path : (Ref Bytes)] [ro? : bool]) -> i64
  (bytes-with-slice #:types (i64) path
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (if ro? (sqlite_shm_open_ro s n) (sqlite_shm_open s n)))))

(define-fn (sqlite-sync-dir [path : (Ref Bytes)]) -> i32
  (bytes-with-slice #:types (i32) path
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (sqlite_io_dir_sync s n))))

(define-fn (sqlite-publish-meta [shm : i64] [buf : (Ref Bytes)]) -> Unit
  (bytes-with-slice #:types (Unit) buf
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (sqlite_shm_publish_meta shm s n))))

(define-fn (sqlite-read-meta [shm : i64] [buf : (Mut Bytes)]) -> i32
  (bytes-with-mut-slice #:types (i32) buf
    (lambda ([s : (Mut (Slice u8 n))] [n : u64])
      (sqlite_shm_read_meta shm s n))))

(define-fn (sqlite-obj-open-uri [uri : (Ref Bytes)]) -> i64
  (bytes-with-slice #:types (i64) uri
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (sqlite_obj_open_uri s n))))

(define-fn (sqlite-obj-begin-put-seg [handle : i64] [seg-id : u64]
                                     [data : (Ref Bytes)] [out-req-id : (Mut u64)]) -> i64
  (bytes-with-slice #:types (i64) data
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (sqlite_obj_begin_put_seg handle seg-id s n out-req-id))))

(define-fn (sqlite-obj-begin-get-head-cond [handle : i64]
                                           [inm-etag : (Ref Bytes)]
                                           [out-req-id : (Mut u64)]) -> i64
  (bytes-with-slice #:types (i64) inm-etag
    (lambda ([es : (Ref (Slice u8 en))] [en : u64])
      (sqlite_obj_begin_get_head_cond handle es en out-req-id))))

(define-fn (sqlite-obj-begin-cas-head [handle : i64]
                                      [exp-etag : (Ref Bytes)]
                                      [data : (Ref Bytes)]
                                      [out-req-id : (Mut u64)]) -> i64
  (bytes-with-slice #:types (i64) exp-etag
    (lambda ([es : (Ref (Slice u8 en))] [en : u64])
      (bytes-with-slice #:types (i64) data
        (lambda ([ds : (Ref (Slice u8 dn))] [dn : u64])
          (sqlite_obj_begin_cas_head handle es en ds dn out-req-id))))))

(define-fn (sqlite-obj-set-ref-info [handle : i64] [ref-kind : i32] [ref-name : (Ref Bytes)]) -> i32
  (bytes-with-slice #:types (i32) ref-name
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (sqlite_obj_set_ref_info handle ref-kind s n))))

(define-fn (sqlite-obj-set-head-rel-key [handle : i64] [rel-key : (Ref Bytes)]) -> i32
  (bytes-with-slice #:types (i32) rel-key
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (sqlite_obj_set_head_rel_key handle s n))))

(define-fn (sqlite-obj-begin-get-meta [handle : i64] [rel-key : (Ref Bytes)]
                                      [out-req-id : (Mut u64)]) -> i64
  (bytes-with-slice #:types (i64) rel-key
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (sqlite_obj_begin_get_meta handle s n out-req-id))))

(define-fn (sqlite-obj-begin-cas-meta [handle : i64]
                                      [rel-key : (Ref Bytes)]
                                      [exp-etag : (Ref Bytes)]
                                      [data : (Ref Bytes)]
                                      [out-req-id : (Mut u64)]) -> i64
  (bytes-with-slice #:types (i64) rel-key
    (lambda ([ks : (Ref (Slice u8 kn))] [kn : u64])
      (bytes-with-slice #:types (i64) exp-etag
        (lambda ([es : (Ref (Slice u8 en))] [en : u64])
          (bytes-with-slice #:types (i64) data
            (lambda ([ds : (Ref (Slice u8 dn))] [dn : u64])
              (sqlite_obj_begin_cas_meta handle ks kn es en ds dn out-req-id))))))))

(define-fn (sqlite-obj-begin-delete-meta [handle : i64] [rel-key : (Ref Bytes)]
                                         [out-req-id : (Mut u64)]) -> i64
  (bytes-with-slice #:types (i64) rel-key
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (sqlite_obj_begin_delete_meta handle s n out-req-id))))
