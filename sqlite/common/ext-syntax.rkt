#lang bedrock

;; Hygienic zero-Racket byte-literal helpers and SQL extension function registry.
;; Byte literals in extension parsers are ASCII; all slice literals live in `.rodata`
;; and inline cleanly without constructing temporary heap strings.

(require bedrock/std/bytes-sugar
         "bytes.rkt")

(provide byte-in? put-lit! ext-id ext-lookup-code ci-at? lit-at? ext-name
         ext-byte-in-slice? ext-lit-at-slice? ext-ci-at-slice?)

(define-fn (ext-byte-in-slice? [ch : u8] [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  #:inline always
  (loop ([i : u64 0]) #:invariant (<= i n)
    (cond
      [(>= i n) #f]
      [(= (slice-ref s i) ch) #t]
      [else (recur (+! i 1))])))

(define-fn (ext-lit-at-slice? [buf : (Ref (Slice u8 n))] [n : u64] [pos : u64]
                              [p : (Ref (Slice u8 m))] [m : u64]) -> bool
  #:inline always
  (if (and (<= pos n) (<= m (-! n pos)))
      (let-view ([sub (sub-slice buf pos m)])
        (loop ([i : u64 0]) #:invariant (<= i m)
          (cond
            [(>= i m) #t]
            [(= (slice-ref sub i) (slice-ref p i)) (recur (+! i 1))]
            [else #f])))
      #f))

(define-fn (ext-ci-at-slice? [buf : (Ref (Slice u8 n))] [n : u64] [pos : u64]
                             [p : (Ref (Slice u8 m))] [m : u64]) -> bool
  #:inline always
  (if (and (<= pos n) (<= m (-! n pos)))
      (let-view ([sub (sub-slice buf pos m)])
        (loop ([i : u64 0]) #:invariant (<= i m)
          (cond
            [(>= i m) #t]
            [else
             (let ([a (slice-ref sub i)]
                   [b (slice-ref p i)])
               (if (= (if (and (>= a 65) (<= a 90)) (+ a 32) a) b)
                   (recur (+! i 1))
                   #f))])))
      #f))

(define-syntax-rule (byte-in? x lit)
  (let-view ([(s n) (slice-lit lit)])
    (ext-byte-in-slice? x s n)))

(define-syntax-rule (put-lit! dst lit)
  (let-view ([(s n) (slice-lit lit)])
    (bytes-append-slice! dst s n)))

(define-syntax ext-id
  (syntax-rules (date time datetime julianday unixepoch strftime
                 json json_valid json_type json_extract json_arrow json_arrow2
                 json_object json_array json_array_length json_set json_insert json_replace
                 json_remove json_quote json_patch
                 jsonb jsonb_array jsonb_object jsonb_extract jsonb_set jsonb_insert jsonb_replace
                 jsonb_remove jsonb_patch jsonb_contains jsonb_has_key
                 printf format)
    [(_ date)              1]
    [(_ time)              2]
    [(_ datetime)          3]
    [(_ julianday)         4]
    [(_ unixepoch)         5]
    [(_ strftime)          6]
    [(_ json)              7]
    [(_ json_valid)        8]
    [(_ json_type)         9]
    [(_ json_extract)     10]
    [(_ json_arrow)       11]
    [(_ json_arrow2)      12]
    [(_ json_object)      13]
    [(_ json_array)       14]
    [(_ json_array_length) 15]
    [(_ json_set)         16]
    [(_ json_insert)      17]
    [(_ json_replace)     18]
    [(_ json_remove)      19]
    [(_ json_quote)       20]
    [(_ json_patch)       21]
    [(_ jsonb)            22]
    [(_ jsonb_array)      23]
    [(_ jsonb_object)     24]
    [(_ jsonb_extract)    25]
    [(_ jsonb_set)        26]
    [(_ jsonb_insert)     27]
    [(_ jsonb_replace)    28]
    [(_ jsonb_remove)     29]
    [(_ jsonb_patch)      30]
    [(_ jsonb_contains)   31]
    [(_ jsonb_has_key)    32]
    [(_ printf)           33]
    [(_ format)           34]))

;; Length-bucketed ASCII case-insensitive extension name lookup.
(define-syntax-rule (ext-lookup-code s n)
  (slice-match-ci s n
    ["date"              1]
    ["time"              2]
    ["datetime"          3]
    ["julianday"         4]
    ["unixepoch"         5]
    ["strftime"          6]
    ["json"              7]
    ["json_valid"        8]
    ["json_type"         9]
    ["json_extract"     10]
    ["json_arrow"       11]
    ["json_arrow2"      12]
    ["json_object"      13]
    ["json_array"       14]
    ["json_array_length" 15]
    ["json_set"         16]
    ["json_insert"      17]
    ["json_replace"     18]
    ["json_remove"      19]
    ["json_quote"       20]
    ["json_patch"       21]
    ["jsonb"            22]
    ["jsonb_array"      23]
    ["jsonb_object"     24]
    ["jsonb_extract"    25]
    ["jsonb_set"        26]
    ["jsonb_insert"     27]
    ["jsonb_replace"    28]
    ["jsonb_remove"     29]
    ["jsonb_patch"      30]
    ["jsonb_contains"   31]
    ["jsonb_has_key"    32]
    ["printf"           33]
    ["format"           34]
    [else                0]))

;; Match a fixed lowercase ASCII prefix at a byte offset (out-of-range -> #f).
(define-syntax-rule (ci-at? buf n off lit)
  (let-view ([(p m) (slice-lit lit)])
    (ext-ci-at-slice? buf n off p m)))

;; Match an exact ASCII prefix at a byte offset (out-of-range -> #f).
(define-syntax-rule (lit-at? buf n off lit)
  (let-view ([(p m) (slice-lit lit)])
    (ext-lit-at-slice? buf n off p m)))

;; Derive diagnostic names from the same registry as `ext-id` and `ext-lookup-code`.
(define-syntax-rule (ext-name id)
  (let ([code id])
    (cond
      [(= code 1)  (bytes-lit "date")]
      [(= code 2)  (bytes-lit "time")]
      [(= code 3)  (bytes-lit "datetime")]
      [(= code 4)  (bytes-lit "julianday")]
      [(= code 5)  (bytes-lit "unixepoch")]
      [(= code 6)  (bytes-lit "strftime")]
      [(= code 7)  (bytes-lit "json")]
      [(= code 8)  (bytes-lit "json_valid")]
      [(= code 9)  (bytes-lit "json_type")]
      [(= code 10) (bytes-lit "json_extract")]
      [(= code 11) (bytes-lit "json_arrow")]
      [(= code 12) (bytes-lit "json_arrow2")]
      [(= code 13) (bytes-lit "json_object")]
      [(= code 14) (bytes-lit "json_array")]
      [(= code 15) (bytes-lit "json_array_length")]
      [(= code 16) (bytes-lit "json_set")]
      [(= code 17) (bytes-lit "json_insert")]
      [(= code 18) (bytes-lit "json_replace")]
      [(= code 19) (bytes-lit "json_remove")]
      [(= code 20) (bytes-lit "json_quote")]
      [(= code 21) (bytes-lit "json_patch")]
      [(= code 22) (bytes-lit "jsonb")]
      [(= code 23) (bytes-lit "jsonb_array")]
      [(= code 24) (bytes-lit "jsonb_object")]
      [(= code 25) (bytes-lit "jsonb_extract")]
      [(= code 26) (bytes-lit "jsonb_set")]
      [(= code 27) (bytes-lit "jsonb_insert")]
      [(= code 28) (bytes-lit "jsonb_replace")]
      [(= code 29) (bytes-lit "jsonb_remove")]
      [(= code 30) (bytes-lit "jsonb_patch")]
      [(= code 31) (bytes-lit "jsonb_contains")]
      [(= code 32) (bytes-lit "jsonb_has_key")]
      [(= code 33) (bytes-lit "printf")]
      [(= code 34) (bytes-lit "format")]
      [else        (bytes-lit "(null)")])))
