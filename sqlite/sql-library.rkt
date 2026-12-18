#lang bedrock

;; Runtime configuration, library metadata, SQLite string helpers & printf formatting
;; (`sqlite/sql-library.rkt`).
;;
;; Migrated from `sqlite/engine/library.brk` into `#lang bedrock` using
;; `define-static`, `define-enum`, `switch`, and safe `Bytes` / `Slice` operations.

(require (for-syntax racket/base)
         bedrock/unsafe
         bedrock/std/vec
         "bytes.rkt"
         "decimal.rkt"
         "sql-buffer.rkt"
         "sql-text.rkt"
         "sql-scalar.rkt"
         (only-in "sql-lexer-safe.rkt" sql-complete?))

(provide sql-lib-uri-enabled
         sql-lib-shared-cache-enabled
         sql-lib-shutdown
         sql-lib-config
         sql-lib-version
         sql-lib-version-number
         sql-lib-sourceid
         sql-lib-threadsafe
         sql-lib-compileoption-get
         sql-lib-compileoption-used
         sql-lib-sleep
         sql-lib-enable-shared-cache
         sql-lib-stricmp
         sql-lib-strnicmp
         sql-lib-complete
         sql-lib-vmprintf
         sql-lib-vsnprintf
         sql-lib-errstr
         sql-lib-open-err-msg
         sql-lib-dbcfg-bit
         sql-lib-fk-action-str
         sql-lib-exec)

(define-syntax (define-cstr stx)
  (syntax-case stx ()
    [(_ name str)
     (let* ([bs (bytes->list (string->bytes/utf-8 (syntax-e #'str)))]
            [all (append bs '(0))]
            [n (length all)])
       (datum->syntax stx `(define-const ,(syntax-e #'name) : (Array u8 ,n) (array-make ,@all)) stx))]))

(define-enum LibRc : i32
  [LIB_OK    0]
  [LIB_ERROR 1])

(define-enum LibConfigOp : i32
  [CFG_SINGLETHREAD 1]
  [CFG_MULTITHREAD  2]
  [CFG_SERIALIZED   3]
  [CFG_MEMSTATUS    9]
  [CFG_LOG         16]
  [CFG_URI         17])

(define-static G_URI_ENABLED          : AtomicU64 0)
(define-static G_SHARED_CACHE_ENABLED : AtomicU64 0)

(define-cstr CSTR_LIBVERSION "3.51.0")
(define-cstr CSTR_SOURCEID   "3.51.0-mvcc-bedrock (2026-12-11)")
(define-cstr CSTR_OPT_0      "ENABLE_COLUMN_METADATA")
(define-cstr CSTR_OPT_1      "ENABLE_JSON1")
(define-cstr CSTR_OPT_2      "ENABLE_MATH_FUNCTIONS")
(define-cstr CSTR_OPT_3      "MAX_ATTACHED=10")
(define-cstr CSTR_OPT_4      "OMIT_LOAD_EXTENSION")
(define-cstr CSTR_OPT_5      "THREADSAFE=2")
(define-cstr CSTR_SQLITE_PFX "SQLITE_")
(define-cstr CSTR_NULL_PAR   "(null)")
(define-cstr CSTR_NULL_SQL   "NULL")
(define-cstr CSTR_NULL_BARE  "(NULL)")
(define-cstr CSTR_PCT_D      "%d")

(define-struct LibTimespec #:layout c
  [tv-sec  : i64]
  [tv-nsec : i64])

(import-c (malloc [n : u64]) -> (Ptr u8))
(import-c (free [p : (Ptr u8)]) -> Unit)
(import-c (memmove [dst : (Ptr u8)] [src : (Ptr u8)] [n : u64]) -> (Ptr u8))
(import-c (os_nanosleep [req : (Ptr LibTimespec)] [rem : (Ptr LibTimespec)]) -> i32)
(import-c (os_arg_i32   [ap : (Ptr u8)]) -> i32)
(import-c (os_arg_u32   [ap : (Ptr u8)]) -> u32)
(import-c (os_arg_i64   [ap : (Ptr u8)]) -> i64)
(import-c (os_arg_u64   [ap : (Ptr u8)]) -> u64)
(import-c (os_arg_long  [ap : (Ptr u8)]) -> i64)
(import-c (os_arg_ulong [ap : (Ptr u8)]) -> u64)
(import-c (os_arg_f64   [ap : (Ptr u8)]) -> f64)
(import-c (os_arg_ptr   [ap : (Ptr u8)]) -> (Ptr u8))
(import-c (os_fmt_i32   [dst : (Ptr u8)] [cap : u64] [fmt : (Ptr u8)] [v : i32]) -> i32)
(import-c (os_fmt_u32   [dst : (Ptr u8)] [cap : u64] [fmt : (Ptr u8)] [v : u32]) -> i32)
(import-c (os_fmt_i64   [dst : (Ptr u8)] [cap : u64] [fmt : (Ptr u8)] [v : i64]) -> i32)
(import-c (os_fmt_u64   [dst : (Ptr u8)] [cap : u64] [fmt : (Ptr u8)] [v : u64]) -> i32)
(import-c (os_fmt_f64   [dst : (Ptr u8)] [cap : u64] [fmt : (Ptr u8)] [v : f64]) -> i32)
(import-c (os_fmt_ptr   [dst : (Ptr u8)] [cap : u64] [fmt : (Ptr u8)] [v : (Ptr u8)]) -> i32)
(import-c (os_fmt_str   [dst : (Ptr u8)] [cap : u64] [fmt : (Ptr u8)] [v : (Ptr u8)]) -> i32)

(define-fn (cstr-len [p : (Ptr u8)]) -> u64
  (unsafe
    (if (ptr-null? p)
        0
        (loop ([i : u64 0])
          (if (= (ptr-read (ptr-add p i)) 0)
              i
              (recur (+ i 1)))))))

(define-fn (cstr-nlen [p : (Ptr u8)] [limit : u64]) -> u64
  #:ensures (<= result limit)
  (unsafe
    (if (ptr-null? p)
        0
        (loop ([i : u64 0]) #:invariant (<= i limit)
          (if (or (>= i limit) (= (ptr-read (ptr-add p i)) 0))
              i
              (recur (+! i 1)))))))

(define-fn (ascii-digit? [c : u8]) -> bool #:inline always
  (and (>= c 48) (<= c 57)))

(define-fn (sql-lib-uri-enabled) -> i32
  (trunc i32 (atomic-load (static-ref G_URI_ENABLED) #:order acquire)))

(define-fn (sql-lib-shared-cache-enabled) -> i32
  (trunc i32 (atomic-load (static-ref G_SHARED_CACHE_ENABLED) #:order acquire)))

(define-fn (sql-lib-shutdown) -> i32
  LIB_OK)

(define-fn (sql-lib-config [op : i32] [ap : (Ptr u8)]) -> i32
  (switch op
    [(CFG_SINGLETHREAD CFG_MULTITHREAD) LIB_OK]
    [CFG_SERIALIZED LIB_ERROR]
    [CFG_URI
     (let ([v (os_arg_i32 ap)])
       (atomic-store! (static-ref G_URI_ENABLED) (if (!= v 0) 1 0) #:order release)
       LIB_OK)]
    [CFG_MEMSTATUS
     (ignore (os_arg_i32 ap))
     LIB_OK]
    [CFG_LOG
     (ignore (os_arg_ptr ap))
     (ignore (os_arg_ptr ap))
     LIB_OK]
    [else LIB_ERROR]))

(define-fn (sql-lib-version) -> (Ptr u8)
  (let-view ([s (array-slice CSTR_LIBVERSION)])
    (unsafe (slice-as-ptr s))))

(define-fn (sql-lib-version-number) -> i32
  3051000)

(define-fn (sql-lib-sourceid) -> (Ptr u8)
  (let-view ([s (array-slice CSTR_SOURCEID)])
    (unsafe (slice-as-ptr s))))

(define-fn (sql-lib-threadsafe) -> i32
  2)

(define-fn (sql-lib-compileoption-get [n : i32]) -> (Ptr u8)
  (switch n
    [0 (let-view ([s (array-slice CSTR_OPT_0)]) (unsafe (slice-as-ptr s)))]
    [1 (let-view ([s (array-slice CSTR_OPT_1)]) (unsafe (slice-as-ptr s)))]
    [2 (let-view ([s (array-slice CSTR_OPT_2)]) (unsafe (slice-as-ptr s)))]
    [3 (let-view ([s (array-slice CSTR_OPT_3)]) (unsafe (slice-as-ptr s)))]
    [4 (let-view ([s (array-slice CSTR_OPT_4)]) (unsafe (slice-as-ptr s)))]
    [5 (let-view ([s (array-slice CSTR_OPT_5)]) (unsafe (slice-as-ptr s)))]
    [else (unsafe (null-ptr u8))]))

(define-fn (opt-matches? [opt : (Ref (Slice u8 olen))] [olen : u64]
                         [q : (Ref (Slice u8 qlen))] [qlen : u64]) -> bool
  (cond
    [(and (= olen qlen) (= (slice-cmp-nocase opt q qlen) 0)) #t]
    [(and (< qlen olen) (= (slice-ref opt qlen) 61)) ;; '='
     (let-view ([pfx (sub-slice opt 0 qlen)])
       (= (slice-cmp-nocase pfx q qlen) 0))]
    [else #f]))

(define-fn (sql-lib-compileoption-used [zOptName : (Ptr u8)]) -> i32
  (unsafe
    (when (or (ptr-null? zOptName) (= (ptr-read zOptName) 0))
      (return 0))
    (let* ([raw-len (cstr-len zOptName)]
           [raw-s (slice-from-raw-parts zOptName raw-len)]
           [has-pfx (and (>= raw-len 7)
                         (let-view ([pfx (sub-slice raw-s 0 7)]
                                    [lit (array-slice CSTR_SQLITE_PFX)])
                           (let-view ([lit7 (sub-slice lit 0 7)])
                             (= (slice-cmp-nocase pfx lit7 7) 0))))]
           [skip : u64 (if has-pfx 7 0)]
           [qlen (- raw-len skip)])
      (when (or (> skip raw-len) (= qlen 0)) (return 0))
      (let-view ([q (sub-slice raw-s skip qlen)])
        (if (or (let-view ([o (array-slice CSTR_OPT_0)])
                  (let-view ([o0 (sub-slice o 0 22)]) (opt-matches? o0 22 q qlen)))
                (let-view ([o (array-slice CSTR_OPT_1)])
                  (let-view ([o1 (sub-slice o 0 12)]) (opt-matches? o1 12 q qlen)))
                (let-view ([o (array-slice CSTR_OPT_2)])
                  (let-view ([o2 (sub-slice o 0 21)]) (opt-matches? o2 21 q qlen)))
                (let-view ([o (array-slice CSTR_OPT_3)])
                  (let-view ([o3 (sub-slice o 0 15)]) (opt-matches? o3 15 q qlen)))
                (let-view ([o (array-slice CSTR_OPT_4)])
                  (let-view ([o4 (sub-slice o 0 19)]) (opt-matches? o4 19 q qlen)))
                (let-view ([o (array-slice CSTR_OPT_5)])
                  (let-view ([o5 (sub-slice o 0 12)]) (opt-matches? o5 12 q qlen))))
            1
            0)))))

(define-fn (sql-lib-sleep [ms : i32]) -> i32
  (when (<= ms 0) (return 0))
  (var ([ts : LibTimespec (LibTimespec #:tv-sec (sext i64 (/ ms 1000))
                                       #:tv-nsec (* (sext i64 (rem ms 1000)) 1000000))])
    (unsafe
      (ignore (os_nanosleep (mut-as-ptr ts) (null-ptr LibTimespec)))))
  ms)

(define-fn (sql-lib-enable-shared-cache [enable : i32]) -> i32
  (atomic-store! (static-ref G_SHARED_CACHE_ENABLED) (if (!= enable 0) 1 0) #:order release)
  LIB_OK)

(define-fn (sql-lib-stricmp [a : (Ptr u8)] [b : (Ptr u8)]) -> i32
  (unsafe
    (when (= (ptr-to-int a) (ptr-to-int b)) (return 0))
    (when (ptr-null? a) (return -1))
    (when (ptr-null? b) (return 1))
    (let* ([an (cstr-len a)]
           [bn (cstr-len b)]
           [sa (slice-from-raw-parts a an)]
           [sb (slice-from-raw-parts b bn)])
      (sql-stricmp sa an sb bn))))

(define-fn (sql-lib-strnicmp [a : (Ptr u8)] [b : (Ptr u8)] [n : i32]) -> i32
  (unsafe
    (when (or (<= n 0) (= (ptr-to-int a) (ptr-to-int b))) (return 0))
    (when (ptr-null? a) (return -1))
    (when (ptr-null? b) (return 1))
    (let* ([limit (zext u64 n)]
           [an (cstr-nlen a limit)]
           [bn (cstr-nlen b limit)]
           [sa (slice-from-raw-parts a an)]
           [sb (slice-from-raw-parts b bn)])
      (sql-stricmp sa an sb bn))))

(define-fn (sql-lib-complete [sql : (Ptr u8)]) -> i32
  (unsafe
    (when (ptr-null? sql) (return 0))
    (let* ([n (cstr-len sql)]
           [s (slice-from-raw-parts sql n)])
      (if (sql-complete? s n) 1 0))))

(define-fn (append-cstr! [out : (Mut Bytes)] [p : (Ptr u8)]) -> Unit
  (unsafe
    (unless (ptr-null? p)
      (let* ([n (cstr-len p)]
             [s (slice-from-raw-parts p n)])
        (bytes-append-slice! out s n)))))

(define-fn (append-sql-escaped! [out : (Mut Bytes)] [s : (Ptr u8)] [q : u8] [wrap : bool]) -> Unit
  (unsafe
    (if (ptr-null? s)
        (if wrap
            (let-view ([lit (array-slice CSTR_NULL_SQL)])
              (let-view ([sub (sub-slice lit 0 4)])
                (bytes-append-slice! out sub 4)))
            (let-view ([lit (array-slice CSTR_NULL_BARE)])
              (let-view ([sub (sub-slice lit 0 6)])
                (bytes-append-slice! out sub 6))))
        (let* ([n (cstr-len s)]
               [sl (slice-from-raw-parts s n)])
          (sql-append-escaped! out sl n q wrap)))))

(define-fn (sqlite-vformat-append! [out : (Mut Bytes)] [fmt : (Ptr u8)] [ap : (Ptr u8)]) -> Unit
  (unsafe
    (when (ptr-null? fmt) (return (void)))
    (let* ([flen (cstr-len fmt)]
           [fs (slice-from-raw-parts fmt flen)])
      (var ([pos : u64 0])
        (while (< pos flen)
          (let ([p0 pos])
            (when (>= p0 flen) (break (void)))
            (let ([ch (slice-ref fs p0)])
              (when (!= ch 37) ;; '%'
                (bytes-push! out ch)
                (set! pos (+! p0 1))
                (continue))
              (let ([spec-start p0])
                (set! pos (+! p0 1))
                (let ([p1 pos])
                  (when (>= p1 flen) (break (void)))
                  (when (= (slice-ref fs p1) 37) ;; '%%'
                    (bytes-push! out 37)
                    (set! pos (+! p1 1))
                    (continue)))
                ;; Flags: '-', '+', ' ', '#', '0'
                (set! pos
                  (loop ([i : u64 (min pos flen)]) #:invariant (<= i flen)
                    (if (and (< i flen)
                             (let ([fc (slice-ref fs i)])
                               (or (= fc 45) (= fc 43) (= fc 32) (= fc 35) (= fc 48))))
                        (recur (+! i 1))
                        i)))
                ;; Width
                (var ([has-dyn-w : bool #f]
                      [dyn-w     : i32  0])
                  (let ([pw (min pos flen)])
                    (if (and (< pw flen) (= (slice-ref fs pw) 42)) ;; '*'
                        (begin
                          (set! has-dyn-w #t)
                          (set! dyn-w (os_arg_i32 ap))
                          (set! pos (+! pw 1)))
                        (set! pos
                          (loop ([i : u64 pw]) #:invariant (<= i flen)
                            (if (and (< i flen) (ascii-digit? (slice-ref fs i)))
                                (recur (+! i 1))
                                i)))))
                  ;; Precision
                  (var ([has-dyn-p : bool #f]
                        [dyn-p     : i32  0])
                    (let ([pp (min pos flen)])
                      (when (and (< pp flen) (= (slice-ref fs pp) 46)) ;; '.'
                        (let ([pp1 (+! pp 1)])
                          (if (and (< pp1 flen) (= (slice-ref fs pp1) 42))
                              (begin
                                (set! has-dyn-p #t)
                                (set! dyn-p (os_arg_i32 ap))
                                (set! pos (+! pp1 1)))
                              (set! pos
                                (loop ([i : u64 pp1]) #:invariant (<= i flen)
                                  (if (and (< i flen) (ascii-digit? (slice-ref fs i)))
                                      (recur (+! i 1))
                                      i)))))))
                    ;; Length modifier (note: '%z' alone is SQLite take-and-free-string!)
                    (var ([len-mod : i32 0])
                      (let ([pl (min pos flen)])
                        (when (< pl flen)
                          (let ([lc (slice-ref fs pl)]
                                [pl1 (+! pl 1)])
                            (cond
                              [(= lc 108) ;; 'l'
                               (if (and (< pl1 flen) (= (slice-ref fs pl1) 108))
                                   (begin (set! len-mod 2) (set! pos (+! pl1 1)))
                                   (begin (set! len-mod 1) (set! pos pl1)))]
                              [(and (= lc 122) ;; 'z' followed by d/i/u/o/x/X
                                    (< pl1 flen)
                                    (let ([nx (slice-ref fs pl1)])
                                      (or (= nx 100) (= nx 105) (= nx 117)
                                          (= nx 111) (= nx 120) (= nx 88))))
                               (set! len-mod 3)
                               (set! pos pl1)]
                              [(= lc 104) ;; 'h'
                               (set! len-mod 4)
                               (if (and (< pl1 flen) (= (slice-ref fs pl1) 104))
                                   (set! pos (+! pl1 1))
                                   (set! pos pl1))]
                              [else (void)]))))
                      (let ([pc pos])
                        (when (>= pc flen) (break (void)))
                        (let ([conv (slice-ref fs pc)]
                              [pend (+! pc 1)])
                          (set! pos pend)
                          ;; SQLite-specific extensions: %q, %Q, %w, %z
                          (when (= conv 113) ;; 'q'
                            (append-sql-escaped! out (os_arg_ptr ap) 39 #f)
                            (continue))
                          (when (= conv 81) ;; 'Q'
                            (append-sql-escaped! out (os_arg_ptr ap) 39 #t)
                            (continue))
                          (when (= conv 119) ;; 'w'
                            (append-sql-escaped! out (os_arg_ptr ap) 34 #f)
                            (continue))
                          (when (= conv 122) ;; 'z'
                            (let ([sp (os_arg_ptr ap)])
                              (unless (ptr-null? sp)
                                (append-cstr! out sp)
                                (free sp)))
                            (continue))
                          ;; Build single-specifier format string with literal width/prec
                          (var ([sfmt : (Array u8 64) (array-repeat (trunc u8 0) 64)])
                            (array-set! sfmt 0 37) ;; '%'
                            (let ([sl
                                   (loop ([qi : u64 (+! spec-start 1)] [cur : u64 1])
                                     #:invariant (and (<= qi flen) (<= cur 63))
                                     (if (and (< qi pend) (< qi flen) (< cur 48))
                                         (let ([qc (slice-ref fs qi)])
                                           (if (= qc 42) ;; '*'
                                               (let* ([is-prec (and (> qi (+! spec-start 1))
                                                                    (= (slice-ref fs (- qi 1)) 46))]
                                                      [v (if is-prec
                                                             (if has-dyn-p dyn-p 0)
                                                             (if has-dyn-w dyn-w 0))]
                                                      [w (let-view #:mut ([sf-sl (array-slice sfmt)])
                                                           (let-view ([pd (array-slice CSTR_PCT_D)])
                                                             (os_fmt_i32 (ptr-add (slice-as-ptr sf-sl) cur)
                                                                         (- 64 cur)
                                                                         (slice-as-ptr pd)
                                                                         v)))]
                                                      [next-cur (if (> w 0)
                                                                    (let ([wu (zext u64 w)])
                                                                      (if (< wu (- 63 cur)) (+! cur wu) 63))
                                                                    cur)])
                                                 (recur (+! qi 1) next-cur))
                                               (begin
                                                 (array-set! sfmt cur qc)
                                                 (recur (+! qi 1) (+! cur 1)))))
                                         cur))])
                              (array-set! sfmt (min sl 63) 0)
                        (var ([numbuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
                          (let-view ([sf-sl (array-slice sfmt)])
                            (let ([sf-ptr (slice-as-ptr sf-sl)])
                              (switch conv
                                [(100 105) ;; 'd', 'i'
                                 (let ([n (let-view #:mut ([nb-sl (array-slice numbuf)])
                                            (let ([nb-ptr (slice-as-ptr nb-sl)])
                                              (cond
                                                [(= len-mod 2) (os_fmt_i64 nb-ptr 256 sf-ptr (os_arg_i64 ap))]
                                                [(= len-mod 1) (os_fmt_i64 nb-ptr 256 sf-ptr (os_arg_long ap))]
                                                [(= len-mod 3) (os_fmt_u64 nb-ptr 256 sf-ptr (os_arg_ulong ap))]
                                                [else          (os_fmt_i32 nb-ptr 256 sf-ptr (os_arg_i32 ap))])))])
                                   (when (> n 0)
                                     (let ([cn (min (zext u64 n) 255)])
                                       (let-view ([nb-sl (array-slice numbuf)])
                                         (let-view ([sub (sub-slice nb-sl 0 cn)])
                                           (bytes-append-slice! out sub cn))))))]
                                [(117 111 120 88) ;; 'u', 'o', 'x', 'X'
                                 (let ([n (let-view #:mut ([nb-sl (array-slice numbuf)])
                                            (let ([nb-ptr (slice-as-ptr nb-sl)])
                                              (cond
                                                [(= len-mod 2) (os_fmt_u64 nb-ptr 256 sf-ptr (os_arg_u64 ap))]
                                                [(or (= len-mod 1) (= len-mod 3))
                                                 (os_fmt_u64 nb-ptr 256 sf-ptr (os_arg_ulong ap))]
                                                [else          (os_fmt_u32 nb-ptr 256 sf-ptr (os_arg_u32 ap))])))])
                                   (when (> n 0)
                                     (let ([cn (min (zext u64 n) 255)])
                                       (let-view ([nb-sl (array-slice numbuf)])
                                         (let-view ([sub (sub-slice nb-sl 0 cn)])
                                           (bytes-append-slice! out sub cn))))))]
                                [(102 70 101 69 103 71) ;; 'f','F','e','E','g','G'
                                 (let ([n (let-view #:mut ([nb-sl (array-slice numbuf)])
                                            (os_fmt_f64 (slice-as-ptr nb-sl) 256 sf-ptr (os_arg_f64 ap)))])
                                   (when (> n 0)
                                     (let ([cn (min (zext u64 n) 255)])
                                       (let-view ([nb-sl (array-slice numbuf)])
                                         (let-view ([sub (sub-slice nb-sl 0 cn)])
                                           (bytes-append-slice! out sub cn))))))]
                                [99 ;; 'c'
                                 (let ([n (let-view #:mut ([nb-sl (array-slice numbuf)])
                                            (os_fmt_i32 (slice-as-ptr nb-sl) 256 sf-ptr (os_arg_i32 ap)))])
                                   (when (> n 0)
                                     (let ([cn (min (zext u64 n) 255)])
                                       (let-view ([nb-sl (array-slice numbuf)])
                                         (let-view ([sub (sub-slice nb-sl 0 cn)])
                                           (bytes-append-slice! out sub cn))))))]
                                [112 ;; 'p'
                                 (let ([n (let-view #:mut ([nb-sl (array-slice numbuf)])
                                            (os_fmt_ptr (slice-as-ptr nb-sl) 256 sf-ptr (os_arg_ptr ap)))])
                                   (when (> n 0)
                                     (let ([cn (min (zext u64 n) 255)])
                                       (let-view ([nb-sl (array-slice numbuf)])
                                         (let-view ([sub (sub-slice nb-sl 0 cn)])
                                           (bytes-append-slice! out sub cn))))))]
                                [115 ;; 's'
                                 (let* ([raw-sv (os_arg_ptr ap)]
                                        [sv (if (ptr-null? raw-sv)
                                                (let-view ([nl (array-slice CSTR_NULL_PAR)])
                                                  (slice-as-ptr nl))
                                                raw-sv)]
                                        [need (os_fmt_str (null-ptr u8) 0 sf-ptr sv)])
                                   (when (> need 0)
                                     (let ([nu (zext u64 need)])
                                       (if (< nu 256)
                                           (begin
                                             (let-view #:mut ([nb-sl (array-slice numbuf)])
                                               (ignore (os_fmt_str (slice-as-ptr nb-sl) (+! nu 1) sf-ptr sv)))
                                             (let-view ([nb-sl (array-slice numbuf)])
                                               (let-view ([sub (sub-slice nb-sl 0 nu)])
                                                 (bytes-append-slice! out sub nu))))
                                           (let ([tmp (ptr-alloc-uninit u8 (+! nu 1))])
                                             (ignore (os_fmt_str tmp (+! nu 1) sf-ptr sv))
                                             (let ([ts (slice-from-raw-parts tmp nu)])
                                               (bytes-append-slice! out ts nu))
                                             (ptr-free! tmp))))))]
                                [else
                                 (bytes-push! out conv)])))))))))))))))))))

(define-fn (sql-lib-vmprintf [zFmt : (Ptr u8)] [ap : (Ptr u8)]) -> (Ptr u8)
  (unsafe
    (when (ptr-null? zFmt) (return (null-ptr u8)))
    (var ([out : Bytes (bytes-with-cap 64)])
      (sqlite-vformat-append! out zFmt ap)
      (let* ([n (bytes-len out)]
             [res (if (< n #xffffffffffffffff) (malloc (+! n 1)) (null-ptr u8))])
        (when (ptr-null? res) (return (null-ptr u8)))
        (if (< n #xffffffffffffffff)
            (let ([dst (slice-from-raw-parts res (+! n 1))])
              (when (> n 0)
                (let-view ([(s slen) (bytes-slice out)])
                  (let ([cn (min n slen)])
                    (slice-copy! dst 0 s 0 cn))))
              (slice-set! dst n 0))
            (void))
        res))))

(define-fn (try-small-format! [dst : (Ptr u8)] [n : u64] [fmt : (Ptr u8)] [ap : (Ptr u8)]) -> bool
  (unsafe
    (when (= n 0) (return #t))
    (let* ([flen (cstr-len fmt)]
           [fs (slice-from-raw-parts fmt flen)]
           [max-out (- n 1)])
      ;; Fast path 1: literal format string with no '%'
      (let ([has-pct (loop ([i : u64 0])
                       (cond
                         [(>= i flen) #f]
                         [(= (slice-ref fs i) 37) #t]
                         [else (recur (+! i 1))]))])
        (when (not has-pct)
          (let ([cn (min flen max-out)]
                [ds (slice-from-raw-parts dst n)])
            (when (> cn 0) (ignore (memmove dst fmt cn)))
            (slice-set! ds cn 0))
          (return #t)))
      ;; Fast path 2: exact "%s"
      (when (and (= flen 2) (= (slice-ref fs 0) 37) (= (slice-ref fs 1) 115))
        (let* ([raw-s (os_arg_ptr ap)]
               [sp (if (ptr-null? raw-s)
                       (let-view ([nl (array-slice CSTR_NULL_PAR)]) (slice-as-ptr nl))
                       raw-s)]
               [slen (cstr-nlen sp max-out)]
               [ds (slice-from-raw-parts dst n)])
          (when (> slen 0) (ignore (memmove dst sp slen)))
          (slice-set! ds slen 0)
          (return #t)))
      ;; Fast path 3: scratch-buffered simple %%, %s, %d, %i, %u
      (var ([scratch : (Array u8 256) (array-repeat (trunc u8 0) 256)])
        (let ([used
               (loop ([pos : u64 0] [u : u64 0]) #:invariant (and (<= pos flen) (<= u 256))
                 (if (>= pos flen)
                     u
                     (if (>= u 256)
                         257
                         (let ([c (slice-ref fs pos)]
                               [p1 (+! pos 1)])
                           (if (!= c 37)
                               (begin
                                 (array-set! scratch u c)
                                 (recur p1 (+! u 1)))
                               (if (>= p1 flen)
                                   257
                                   (let ([conv (slice-ref fs p1)]
                                         [p2 (+! p1 1)])
                                     (cond
                                       [(= conv 37) ;; '%%'
                                        (array-set! scratch u 37)
                                        (recur p2 (+! u 1))]
                                       [(= conv 115) ;; '%s'
                                        (let* ([raw-s (os_arg_ptr ap)]
                                               [sp (if (ptr-null? raw-s)
                                                       (let-view ([nl (array-slice CSTR_NULL_PAR)]) (slice-as-ptr nl))
                                                       raw-s)]
                                               [slen (cstr-len sp)])
                                          (if (> slen (- 256 u))
                                              257
                                              (begin
                                                (when (> slen 0)
                                                  (let ([ss (slice-from-raw-parts sp slen)])
                                                    (let-view #:mut ([sc-sl (array-slice scratch)])
                                                      (slice-copy! sc-sl u ss 0 slen))))
                                                (recur p2 (+! u slen)))))]
                                       [(or (= conv 100) (= conv 105) (= conv 117)) ;; '%d', '%i', '%u'
                                        (let* ([iv : i32 (if (= conv 117) 0 (os_arg_i32 ap))]
                                               [is-neg (and (!= conv 117) (< iv 0))]
                                               [uval : u32
                                                 (if (= conv 117)
                                                     (os_arg_u32 ap)
                                                     (if (< iv 0)
                                                         (- (trunc u32 0) (trunc u32 iv))
                                                         (trunc u32 iv)))]
                                               [u1 : u64 (if is-neg
                                                             (begin (array-set! scratch u 45) (+! u 1))
                                                             u)])
                                          (if (< (- 256 u1) 20)
                                              257
                                              (let ([rem (- 256 u1)])
                                                (let-view #:mut ([sc-sl (array-slice scratch)])
                                                  (let-view #:mut ([dst-sub (sub-slice sc-sl u1 rem)])
                                                    (let ([written (decimal-uint! dst-sub rem (zext u64 uval))])
                                                      (if (<= written rem)
                                                          (recur p2 (+! u1 written))
                                                          257)))))))]
                                       [else 257]))))))))])
          (when (> used 256) (return #f))
          (let ([cn (min used max-out)]
                [ds (slice-from-raw-parts dst n)])
            (when (> cn 0)
              (let-view ([sc-sl (array-slice scratch)])
                (slice-copy! ds 0 sc-sl 0 cn)))
            (slice-set! ds cn 0))
          #t)))))

(define-fn (sql-lib-vsnprintf [n : i32] [zBuf : (Ptr u8)] [zFmt : (Ptr u8)]
                              [ap : (Ptr u8)] [backup : (Ptr u8)]) -> (Ptr u8)
  (unsafe
    (when (or (<= n 0) (ptr-null? zBuf)) (return zBuf))
    (when (ptr-null? zFmt)
      (ptr-write! zBuf (trunc u8 0))
      (return zBuf))
    (let ([nu (zext u64 n)])
      (when (try-small-format! zBuf nu zFmt ap) (return zBuf))
      (var ([out : Bytes (bytes-with-cap nu)])
        (sqlite-vformat-append! out zFmt backup)
        (let* ([olen (bytes-len out)]
               [cn (min olen (- nu 1))]
               [ds (slice-from-raw-parts zBuf nu)])
          (when (> cn 0)
            (let-view ([(s slen) (bytes-slice out)])
              (let ([actual (min cn slen)])
                (slice-copy! ds 0 s 0 actual))))
          (slice-set! ds cn 0))
        zBuf))))

;; ============================================================================
;; Error Strings, Open Error Messages, DbConfig Flag Bits & FK Action Strings
;; ============================================================================

(define-cstr CSTR_ERR_OK             "not an error")
(define-cstr CSTR_ERR_ERROR          "SQL logic error")
(define-cstr CSTR_ERR_INTERNAL       "internal logic error")
(define-cstr CSTR_ERR_PERM           "access permission denied")
(define-cstr CSTR_ERR_ABORT          "query aborted")
(define-cstr CSTR_ERR_ABORT_RB       "abort due to ROLLBACK")
(define-cstr CSTR_ERR_BUSY           "database is locked")
(define-cstr CSTR_ERR_BUSY_REC       "database is locked (recovery)")
(define-cstr CSTR_ERR_BUSY_SNAP      "database snapshot conflict")
(define-cstr CSTR_ERR_LOCKED         "database table is locked")
(define-cstr CSTR_ERR_NOMEM          "out of memory")
(define-cstr CSTR_ERR_READONLY       "attempt to write a readonly database")
(define-cstr CSTR_ERR_READONLY_REC   "attempt to write a readonly database (recovery)")
(define-cstr CSTR_ERR_INTERRUPT      "interrupted")
(define-cstr CSTR_ERR_IOERR          "disk I/O error")
(define-cstr CSTR_ERR_IOERR_READ     "disk I/O error (read)")
(define-cstr CSTR_ERR_IOERR_SHORT    "disk I/O error (short read)")
(define-cstr CSTR_ERR_IOERR_WRITE    "disk I/O error (write)")
(define-cstr CSTR_ERR_IOERR_FSYNC    "disk I/O error (fsync)")
(define-cstr CSTR_ERR_CORRUPT        "database disk image is malformed")
(define-cstr CSTR_ERR_NOTFOUND       "unknown operation")
(define-cstr CSTR_ERR_FULL           "database or disk is full")
(define-cstr CSTR_ERR_CANTOPEN       "unable to open database file")
(define-cstr CSTR_ERR_PROTOCOL       "locking protocol")
(define-cstr CSTR_ERR_EMPTY          "empty database")
(define-cstr CSTR_ERR_SCHEMA         "database schema has changed")
(define-cstr CSTR_ERR_TOOBIG         "string or blob too big")
(define-cstr CSTR_ERR_CONSTRAINT     "constraint failed")
(define-cstr CSTR_ERR_CON_CHECK      "CHECK constraint failed")
(define-cstr CSTR_ERR_CON_FK         "FOREIGN KEY constraint failed")
(define-cstr CSTR_ERR_CON_NOTNULL    "NOT NULL constraint failed")
(define-cstr CSTR_ERR_CON_PK         "PRIMARY KEY constraint failed")
(define-cstr CSTR_ERR_CON_TRIG       "trigger constraint failed")
(define-cstr CSTR_ERR_CON_UNIQUE     "UNIQUE constraint failed")
(define-cstr CSTR_ERR_CON_ROWID      "ROWID constraint failed")
(define-cstr CSTR_ERR_MISMATCH       "datatype mismatch")
(define-cstr CSTR_ERR_MISUSE         "bad parameter or other API misuse")
(define-cstr CSTR_ERR_NOLFS          "large file support is disabled")
(define-cstr CSTR_ERR_AUTH           "authorization denied")
(define-cstr CSTR_ERR_FORMAT         "format error")
(define-cstr CSTR_ERR_RANGE          "column index out of range")
(define-cstr CSTR_ERR_NOTADB         "file is not a database: SQLite file format is not supported (API-compatible only)")
(define-cstr CSTR_ERR_NOTICE         "notification message")
(define-cstr CSTR_ERR_WARNING        "warning message")
(define-cstr CSTR_ERR_ROW            "another row available")
(define-cstr CSTR_ERR_DONE           "no more rows available")
(define-cstr CSTR_ERR_UNKNOWN        "unknown error")
(define-cstr CSTR_OPEN_NOTADB        "SQLite file format is not supported (API-compatible only; dump SQL with sqlite3 and import into a new database)")
(define-cstr CSTR_FK_CASCADE         "CASCADE")
(define-cstr CSTR_FK_SET_NULL        "SET NULL")
(define-cstr CSTR_FK_SET_DEFAULT     "SET DEFAULT")
(define-cstr CSTR_FK_RESTRICT        "RESTRICT")
(define-cstr CSTR_FK_NO_ACTION       "NO ACTION")

(define-syntax (cstr-ptr stx)
  (syntax-case stx ()
    [(_ arr)
     #'(let-view ([s (array-slice arr)]) (unsafe (slice-as-ptr s)))]))

(define-fn (sql-lib-errstr [rc : i32]) -> (Ptr u8)
  (switch rc
    [0    (cstr-ptr CSTR_ERR_OK)]
    [1    (cstr-ptr CSTR_ERR_ERROR)]
    [2    (cstr-ptr CSTR_ERR_INTERNAL)]
    [3    (cstr-ptr CSTR_ERR_PERM)]
    [4    (cstr-ptr CSTR_ERR_ABORT)]
    [516  (cstr-ptr CSTR_ERR_ABORT_RB)]     ;; SQLITE_ABORT | (2 << 8)
    [5    (cstr-ptr CSTR_ERR_BUSY)]
    [261  (cstr-ptr CSTR_ERR_BUSY_REC)]     ;; SQLITE_BUSY | (1 << 8)
    [517  (cstr-ptr CSTR_ERR_BUSY_SNAP)]    ;; SQLITE_BUSY | (2 << 8)
    [6    (cstr-ptr CSTR_ERR_LOCKED)]
    [7    (cstr-ptr CSTR_ERR_NOMEM)]
    [8    (cstr-ptr CSTR_ERR_READONLY)]
    [264  (cstr-ptr CSTR_ERR_READONLY_REC)] ;; SQLITE_READONLY | (1 << 8)
    [9    (cstr-ptr CSTR_ERR_INTERRUPT)]
    [10   (cstr-ptr CSTR_ERR_IOERR)]
    [266  (cstr-ptr CSTR_ERR_IOERR_READ)]   ;; SQLITE_IOERR | (1 << 8)
    [522  (cstr-ptr CSTR_ERR_IOERR_SHORT)]  ;; SQLITE_IOERR | (2 << 8)
    [778  (cstr-ptr CSTR_ERR_IOERR_WRITE)]  ;; SQLITE_IOERR | (3 << 8)
    [1034 (cstr-ptr CSTR_ERR_IOERR_FSYNC)]  ;; SQLITE_IOERR | (4 << 8)
    [11   (cstr-ptr CSTR_ERR_CORRUPT)]
    [12   (cstr-ptr CSTR_ERR_NOTFOUND)]
    [13   (cstr-ptr CSTR_ERR_FULL)]
    [14   (cstr-ptr CSTR_ERR_CANTOPEN)]
    [15   (cstr-ptr CSTR_ERR_PROTOCOL)]
    [16   (cstr-ptr CSTR_ERR_EMPTY)]
    [17   (cstr-ptr CSTR_ERR_SCHEMA)]
    [18   (cstr-ptr CSTR_ERR_TOOBIG)]
    [19   (cstr-ptr CSTR_ERR_CONSTRAINT)]
    [275  (cstr-ptr CSTR_ERR_CON_CHECK)]    ;; SQLITE_CONSTRAINT | (1 << 8)
    [787  (cstr-ptr CSTR_ERR_CON_FK)]       ;; SQLITE_CONSTRAINT | (3 << 8)
    [1299 (cstr-ptr CSTR_ERR_CON_NOTNULL)]  ;; SQLITE_CONSTRAINT | (5 << 8)
    [1555 (cstr-ptr CSTR_ERR_CON_PK)]       ;; SQLITE_CONSTRAINT | (6 << 8)
    [1811 (cstr-ptr CSTR_ERR_CON_TRIG)]     ;; SQLITE_CONSTRAINT | (7 << 8)
    [2067 (cstr-ptr CSTR_ERR_CON_UNIQUE)]   ;; SQLITE_CONSTRAINT | (8 << 8)
    [2579 (cstr-ptr CSTR_ERR_CON_ROWID)]    ;; SQLITE_CONSTRAINT | (10 << 8)
    [(3091 20) (cstr-ptr CSTR_ERR_MISMATCH)] ;; SQLITE_CONSTRAINT_DATATYPE | SQLITE_MISMATCH
    [21   (cstr-ptr CSTR_ERR_MISUSE)]
    [22   (cstr-ptr CSTR_ERR_NOLFS)]
    [23   (cstr-ptr CSTR_ERR_AUTH)]
    [24   (cstr-ptr CSTR_ERR_FORMAT)]
    [25   (cstr-ptr CSTR_ERR_RANGE)]
    [26   (cstr-ptr CSTR_ERR_NOTADB)]
    [27   (cstr-ptr CSTR_ERR_NOTICE)]
    [28   (cstr-ptr CSTR_ERR_WARNING)]
    [100  (cstr-ptr CSTR_ERR_ROW)]
    [101  (cstr-ptr CSTR_ERR_DONE)]
    [else (cstr-ptr CSTR_ERR_UNKNOWN)]))

(define-fn (sql-lib-open-err-msg [rc : i32]) -> (Ptr u8)
  (switch rc
    [26   (cstr-ptr CSTR_OPEN_NOTADB)]
    [11   (cstr-ptr CSTR_ERR_CORRUPT)]
    [else (cstr-ptr CSTR_ERR_CANTOPEN)]))

(define-fn (sql-lib-dbcfg-bit [op : i32]) -> u32
  (switch op
    [1010 1]    ;; SQLITE_DBCONFIG_DEFENSIVE
    [1011 2]    ;; SQLITE_DBCONFIG_WRITABLE_SCHEMA
    [1014 4]    ;; SQLITE_DBCONFIG_DQS_DDL
    [1015 8]    ;; SQLITE_DBCONFIG_DQS_DML
    [1017 16]   ;; SQLITE_DBCONFIG_TRUSTED_SCHEMA
    [1007 32]   ;; SQLITE_DBCONFIG_ENABLE_QPSG
    [1006 64]   ;; SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE
    [1008 128]  ;; SQLITE_DBCONFIG_TRIGGER_EQP
    [1005 256]  ;; SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION
    [1004 512]  ;; SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER
    [1009 1024] ;; SQLITE_DBCONFIG_RESET_DATABASE
    [else 0]))

(define-fn (sql-lib-fk-action-str [a : i32]) -> (Ptr u8)
  (switch a
    [2    (cstr-ptr CSTR_FK_CASCADE)]
    [3    (cstr-ptr CSTR_FK_SET_NULL)]
    [4    (cstr-ptr CSTR_FK_SET_DEFAULT)]
    [1    (cstr-ptr CSTR_FK_RESTRICT)]
    [else (cstr-ptr CSTR_FK_NO_ACTION)]))

;; ============================================================================
;; `sqlite3_exec` Implementation using Nullable `(CFn ...)`
;; ============================================================================

(import-c (sqlite3_prepare_v2 [db : (Ptr u8)] [sql : (Ptr u8)] [n : i32]
                              [out_stmt : (Ptr (Ptr u8))] [out_tail : (Ptr (Ptr u8))]) -> i32)
(import-c (sqlite3_step [stmt : (Ptr u8)]) -> i32)
(import-c (sqlite3_column_count [stmt : (Ptr u8)]) -> i32)
(import-c (sqlite3_column_name [stmt : (Ptr u8)] [i : i32]) -> (Ptr u8))
(import-c (sqlite3_column_type [stmt : (Ptr u8)] [i : i32]) -> i32)
(import-c (sqlite3_column_text [stmt : (Ptr u8)] [i : i32]) -> (Ptr u8))
(import-c (sqlite3_finalize [stmt : (Ptr u8)]) -> i32)
(import-c (sqlite3_errmsg [db : (Ptr u8)]) -> (Ptr u8))
(import-c (sqlite3_malloc [n : i32]) -> (Ptr u8))
(import-c (mvcc_exec_set_abort [db : (Ptr u8)]) -> Unit)

(define-cstr CSTR_QUERY_ABORTED "query aborted")

(define-fn (exec-strdup-sqlite [src : (Ptr u8)]) -> (Ptr u8)
  (when (unsafe (ptr-null? src))
    (return (unsafe (null-ptr u8))))
  (let* ([len (loop ([i : u64 0])
                (if (= (unsafe (ptr-read (ptr-add src i))) 0)
                    i
                    (recur (+ i 1))))]
         [alloc-len (+ len 1)]
         [dst (if (> alloc-len 2147483647)
                  (unsafe (null-ptr u8))
                  (sqlite3_malloc (trunc i32 alloc-len)))])
    (when (unsafe (ptr-null? dst))
      (return (unsafe (null-ptr u8))))
    (loop ([i : u64 0]) #:invariant (<= i len)
      (when (< i len)
        (unsafe (ptr-write! (ptr-add dst i) (ptr-read (ptr-add src i))))
        (recur (+ i 1))))
    (unsafe (ptr-write! (ptr-add dst len) 0))
    dst))

(define-fn (exec-set-errmsg! [errmsg : (Ptr (Ptr u8))] [src : (Ptr u8)]) -> Unit
  (when (not (unsafe (ptr-null? errmsg)))
    (unsafe (ptr-write! errmsg (exec-strdup-sqlite src)))))

(define-fn (sql-lib-exec [db : (Ptr u8)] [sql : (Ptr u8)]
                         [cb : (CFn ((Ptr u8) i32 (Ptr (Ptr u8)) (Ptr (Ptr u8))) -> i32)]
                         [arg : (Ptr u8)] [errmsg : (Ptr (Ptr u8))]) -> i32
  (when (not (unsafe (ptr-null? errmsg)))
    (unsafe (ptr-write! errmsg (null-ptr u8))))
  (when (or (unsafe (ptr-null? db)) (unsafe (ptr-null? sql)))
    (return 21)) ;; SQLITE_MISUSE
  (let ([vals (vec-new #:types ((Ptr u8)))]
        [cols (vec-new #:types ((Ptr u8)))]
        [has-cb (not (cfn-null? cb))])
    (loop ([p : (Ptr u8) sql])
      (when (= (unsafe (ptr-read p)) 0)
        (return 0))
      (var [stmt : (Ptr u8) (unsafe (null-ptr u8))])
      (var [tail : (Ptr u8) (unsafe (null-ptr u8))])
      (let ([prc (sqlite3_prepare_v2 db p -1 (unsafe (mut-as-ptr stmt)) (unsafe (mut-as-ptr tail)))])
        (when (!= prc 0)
          (exec-set-errmsg! errmsg (sqlite3_errmsg db))
          (return prc))
        (when (unsafe (ptr-null? stmt))
          (return 0))
        (var [cb-aborted : bool #f])
        (let ([step-rc
               (loop ()
                 (let ([rc (sqlite3_step stmt)])
                   (if (!= rc 100) ;; SQLITE_ROW
                       rc
                       (if (not has-cb)
                           (recur)
                           (let ([nc (sqlite3_column_count stmt)])
                             (vec-clear! vals)
                             (vec-clear! cols)
                             (loop ([i : i32 0])
                               (when (< i nc)
                                 (vec-push! cols (sqlite3_column_name stmt i))
                                 (let ([vptr (if (= (sqlite3_column_type stmt i) 5) ;; SQLITE_NULL
                                                 (unsafe (null-ptr u8))
                                                 (sqlite3_column_text stmt i))])
                                   (vec-push! vals vptr))
                                 (recur (+ i 1))))
                             (let ([cb-rc
                                    (let-view ([(vs _vn) (vec-slice vals)]
                                               [(cs _cn) (vec-slice cols)])
                                      (unsafe (cfn-call cb arg nc (slice-as-ptr vs) (slice-as-ptr cs))))])
                               (if (!= cb-rc 0)
                                   (begin (set! cb-aborted #t) 4) ;; SQLITE_ABORT
                                   (recur))))))))])
          (ignore (sqlite3_finalize stmt))
          (when cb-aborted
            (mvcc_exec_set_abort db)
            (exec-set-errmsg! errmsg (cstr-ptr CSTR_QUERY_ABORTED))
            (return 4))
          (when (!= step-rc 101) ;; SQLITE_DONE
            (exec-set-errmsg! errmsg (sqlite3_errmsg db))
            (return step-rc))
          (when (or (unsafe (ptr-null? tail)) (unsafe (= (ptr-to-int tail) (ptr-to-int p))))
            (return 0))
          (recur tail))))))
