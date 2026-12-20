#lang bedrock

;; Resolve assignments once the catalog has translated names to numbers.
;; Keep both directions. The general executor evaluates duplicate targets
;; in order, while direct plans require a single source per destination.
(require (only-in "../grammar/sql-parser-ast.rkt" AFF_INTEGER AFF_NUMERIC AFF_BLOB AFF_REAL
                  STRICT_INT STRICT_INTEGER STRICT_ANY))

(provide SqlTargetMeta SqlWriteTargets sql-write-targets! sql-write-project!)

(define-struct SqlTargetMeta #:layout c
  [affinity : u8] [strict-type : u8] [generated : bool] [required : bool] [int-default : bool])

(define-struct SqlWriteTargets #:layout c
  [width : u64] [count : u64] [mask : u64] [generated : u64]
  [pk : i32] [distinct : bool] [changes-pk : bool] [changes-unique : bool]
  [real-only : bool] [int-edit : bool] [last-int : bool]
  [strict : bool] [required : u64] [strict-types : (Array u8 64)]
  [cols : (Array i32 64)] [input : (Array i32 64)])

(define-fn (add-target! [t : (Mut SqlWriteTargets)] [c : u64]) -> i32
  (let ([i (field t count)])
    (when (or (>= i 64) (>= c 64) (>= c (field t width))) (return 1))
    (let ([bit (shl (zext u64 1) c)] [mask (field t mask)])
      (when (!= (bitand (field t generated) bit) 0) (return 2))
      (when (!= (bitand mask bit) 0) (set-field! t distinct #f))
      (array-set! (field t cols) i (trunc i32 c))
      (array-set! (field t input) c (trunc i32 i))
      (set-field! t mask (bitor mask bit))
      (set-field! t count (+! i 1))
      0)))

;; On invalid input the count is the first offending position. Status 1
;; means unknown column, 2 means generated, and 3 means malformed metadata.
(define-fn (sql-write-targets! [t : (Mut SqlWriteTargets)]
                               [meta : (Ref (Slice SqlTargetMeta width))] [width : u64]
                               [pk : i32] [strict : bool]
                               [ids : (Ref (Slice i32 n))] [n : u64] [implicit : bool]) -> i32
  (when (or (> n 64) (> width 64) (< pk -1)
            (and (>= pk 0) (>= (zext u64 pk) width)) (and implicit (!= n 0)))
    (return 3))
  (set-field! t width width)
  (set-field! t count 0)
  (set-field! t mask 0)
  (set-field! t generated 0)
  (set-field! t pk pk)
  (set-field! t distinct #t)
  (set-field! t changes-unique #f)
  (set-field! t last-int #f)
  (var [required : u64 0] [integer : u64 0] [real-only : bool #t])
  (for-index ([i width])
    (let* ([c (slice-ref meta i)] [aff (field c affinity)] [st (field c strict-type)]
           [bit (shl (zext u64 1) i)])
      (array-set! (field t strict-types) i st)
      (array-set! (field t input) i -1)
      (when (field c generated) (set-field! t generated (bitor (field t generated) bit)))
      (when (field c required) (set! required (bitor required bit)))
      (when (if strict
                (or (= st STRICT_INT) (= st STRICT_INTEGER) (= st STRICT_ANY))
                (or (= aff AFF_INTEGER) (= aff AFF_NUMERIC) (= aff AFF_BLOB)))
        (set! integer (bitor integer bit)))
      (when (!= aff AFF_REAL) (set! real-only #f))
      (set-field! t last-int (field c int-default))))
  (set-field! t strict strict)
  (set-field! t required required)
  (if implicit
      (for-index ([i width])
        (when (not (field (slice-ref meta i) generated))
          (when (!= (add-target! t i) 0) (return 3))))
      (for-index ([i n])
        (let ([rc (add-target! t (zext u64 (slice-ref ids i)))])
          (when (!= rc 0) (return rc)))))
  (let ([mask (field t mask)] [count (field t count)])
    (set-field! t changes-pk
      (and (>= pk 0) (!= (bitand mask (shl 1 (zext u64 pk))) 0)))
    (set-field! t real-only (and real-only (field t distinct) (< pk 0) (= count width)))
    ;; An integer edit produces a non-NULL value. Other NOT NULL columns
    ;; still require the ordinary row validator.
    (set-field! t int-edit
      (and (= count 1) (!= (bitand mask integer) 0) (= (bitand required (bitnot mask)) 0))))
  0)

;; Configure a direct INSERT SELECT. Each source item is a resolved
;; column or -1 for a star. Return 0 to fall back, 1 to convert, and
;; 2 if the complete source record can be reused subject to row checks.
(define-fn (sql-write-project! [t : (Ref SqlWriteTargets)]
                               [items : (Ref (Slice i32 n))] [n : u64]
                               [src : u64] [pk : i32]
                               [out : (Mut (Slice i32 dst))] [dst : u64]) -> i32
  (let ([count (field t count)])
    (when (or (not (field t distinct)) (> n 64) (> dst 64) (> src 64)
              (> count dst) (!= dst (field t width)))
      (return 0))
    (for-index ([i dst]) (slice-set! out i -1))
    (var [pos : u64 0])
    (for-index ([i n])
      (let* ([item (slice-ref items i)] [star (= item -1)]
             [first (if star 0 (zext u64 item))] [size (if star src 1)])
        (when (or (> pos count) (> size (- count pos)) (and (not star) (>= first src)))
          (return 0))
        (for-index ([j size])
          (let ([index pos])
            (when (>= index 64) (return 0))
            (let ([c (zext u64 (array-ref (field t cols) index))])
              (when (>= c dst) (return 0))
              (slice-set! out c (trunc i32 (+ first j)))
              (set! pos (+! index 1)))))))
    (when (!= pos count) (return 0))
    (when (or (>= pk 0) (>= (field t pk) 0)
              (not (or (= src dst)
                       (and (= dst (+ src 1)) (< src dst) (< (slice-ref out src) 0)
                            (field t last-int)))))
      (return 1))
    (for-index ([i src])
      (when (or (>= i dst) (!= (slice-ref out i) (trunc i32 i))) (return 1)))
    2))
