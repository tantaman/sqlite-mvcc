#lang bedrock

;; Shared MVCC SQLite vertical-slice types & effects.
;;
;; Plain kernel module imported by both `mvcc.rkt` (#lang bedrock) and
;; `actors.rkt` (#lang actor). Every signature, union layout, struct layout,
;; and effect crosses module boundaries intact via Bedrock module artifacts.

(provide SqlVal SqlNull SqlInt SqlReal
         KvPage
         ReadSet
         SlotCursor
         Corrupt Conflict Track)

;; SQLite dynamic value tagged union (demonstrating IEEE 754 f64 + tagged unions + match)
(define-union SqlVal
  (SqlNull)
  (SqlInt  [v : i64])
  (SqlReal [v : f64]))

;; Fixed-capacity Copy-on-Write immutable leaf page (8 key-value slots).
;; Plain data wrapped in `(Shared KvPage)` so snapshots are immutable CoW pages
;; freed automatically by atomic reference counts with zero vacuum!
;; `key-vers[i]` records the exact page version at which `keys[i]` was last written,
;; enabling per-key (not per-page!) serializable conflict detection.
(define-struct KvPage #:layout c
  [version  : u64]
  [count    : u64]
  [keys     : (Array u64 8)]
  [vals     : (Array i64 8)]
  [present  : (Array u8 8)]
  [key-vers : (Array u64 8)])

;; Fixed-capacity per-transaction read set populated by the `Track` call effect.
(define-struct ReadSet #:layout c
  [count : u64]
  [keys  : (Array u64 8)])

;; Stack-local scan cursor struct used inside `for-index` page scans.
(define-struct SlotCursor #:layout c
  [val       : i64]
  [found     : bool]
  [slot      : u64]
  [free-slot : u64]
  [key-ver   : u64])

;; Core MVCC & Storage Effects (from experiments/sqlite/draft.md):
;;   - Corrupt:  abort effect for invalid/corrupt page layouts
;;   - Conflict: abort effect for write/capacity/SSI conflicts
;;   - Track:    call effect performed on every cursor read; specialized away
;;               completely for read-only transactions!
(define-effect Corrupt #:abort)
(define-effect Conflict #:abort)
(define-effect (Track [key : u64]) -> Unit #:call)
