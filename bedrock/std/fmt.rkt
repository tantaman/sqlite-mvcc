#lang bedrock

;; Safe Freestanding Text & IR Formatting (`bedrock/std/fmt`).
;;
;; 100% safe `#lang bedrock`:
;;   - ZERO `bedrock/unsafe`
;;   - ZERO `import-c`
;;   - ZERO Racket expansion (`was_expanded == #f`) — pure native `syntax-rules`
;;   - 100% freestanding & WebAssembly-compatible
;;
;; Builds on `StrBuf` (`bedrock/std/str`) with ergonomic multi-part formatting:
;;   (fmt! out "  %t" (u64 dst) " = add i64 %t" (u64 lhs) ", %t" (u64 rhs) "\n")
;;   (let ([msg (fmt-new "expected " (u64 want) ", got " (u64 got))]) ...)

(require bedrock/std/str
         bedrock/std/option)

(provide fmt-u64!
         fmt-i64!
         fmt-hex-u64!
         fmt-hex-u64-prefixed!
         fmt-bool!
         fmt-char!
         fmt-str!
         fmt-strbuf!
         fmt-repeat-char!
         fmt-u64-padded!
         fmt-escaped-str!
         fmt!
         fmt-new)

(define-const HEX_DIGITS : (Array u8 16)
  (array-make 48 49 50 51 52 53 54 55 56 57 97 98 99 100 101 102))

(define-fn (fmt-u64! [out : (Mut StrBuf)] [val : u64]) -> Unit
  (strbuf-push-u64! out val))

(define-fn (fmt-i64! [out : (Mut StrBuf)] [val : i64]) -> Unit
  (strbuf-push-i64! out val))

(define-fn (fmt-hex-u64! [out : (Mut StrBuf)] [val : u64]) -> Unit
  (if (= val 0)
      (ignore (strbuf-push-char! out 48))
      (var ([digits : (Array u8 16) (array-repeat (trunc u8 0) 16)])
        (let ([cnt
               (loop ([cur : u64 val] [k : u64 0]) #:invariant (<= k 16)
                 (if (and (> cur 0) (< k 16))
                     (let ([nib (bitand cur 15)])
                       (array-set! digits k (array-ref HEX_DIGITS nib))
                       (recur (shr cur 4) (+! k 1)))
                     k))])
          (when (<= cnt 16)
            (loop ([j : u64 cnt]) #:invariant (and (<= j cnt) (<= cnt 16))
              (when (> j 0)
                (let ([idx (- j 1)])
                  (ignore (strbuf-push-char! out (zext u32 (array-ref digits idx))))
                  (recur idx)))))))))

(define-fn (fmt-hex-u64-prefixed! [out : (Mut StrBuf)] [val : u64]) -> Unit
  (strbuf-push-lit! out "0x")
  (fmt-hex-u64! out val))

(define-fn (fmt-bool! [out : (Mut StrBuf)] [v : bool]) -> Unit
  (if v
      (strbuf-push-lit! out "true")
      (strbuf-push-lit! out "false")))

(define-fn (fmt-char! [out : (Mut StrBuf)] [cp : u32]) -> Unit
  (ignore (strbuf-push-char! out cp)))

(define-fn (fmt-str! [out : (Mut StrBuf)] [s : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (ignore (strbuf-push-str! out s n)))

(define-fn (fmt-strbuf! [out : (Mut StrBuf)] [src : (Ref StrBuf)]) -> Unit
  (strbuf-push-buf! out src))

(define-fn (fmt-repeat-char! [out : (Mut StrBuf)] [cp : u32] [count : u64]) -> Unit
  (for-index ([_i count])
    (ignore (strbuf-push-char! out cp))))

(define-fn (fmt-u64-padded! [out : (Mut StrBuf)] [val : u64] [width : u64] [pad-cp : u32]) -> Unit
  (let ([digits
         (if (= val 0)
             1
             (loop ([cur : u64 val] [k : u64 0]) #:invariant (<= k 20)
               (if (and (> cur 0) (< k 20))
                   (recur (/ cur 10) (+! k 1))
                   k)))])
    (when (> width digits)
      (fmt-repeat-char! out pad-cp (- width digits)))
    (strbuf-push-u64! out val)))

;; Append `s[0..n)` with C/JSON-style escapes for `"`, `\`, `\n`, `\r`, `\t`, and control bytes.
(define-fn (fmt-escaped-str! [out : (Mut StrBuf)] [s : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (loop ([i : u64 0]) #:invariant (<= i n)
    (when (< i n)
      (let ([b (slice-ref s i)])
        (cond
          [(= b 34) (strbuf-push-lit! out "\\\"")]
          [(= b 92) (strbuf-push-lit! out "\\\\")]
          [(= b 10) (strbuf-push-lit! out "\\n")]
          [(= b 13) (strbuf-push-lit! out "\\r")]
          [(= b 9)  (strbuf-push-lit! out "\\t")]
          [(< b 32)
           (strbuf-push-lit! out "\\x")
           (let ([hi (zext u64 (shr b 4))]
                 [lo (zext u64 (bitand b 15))])
             (ignore (strbuf-push-char! out (zext u32 (array-ref HEX_DIGITS hi))))
             (ignore (strbuf-push-char! out (zext u32 (array-ref HEX_DIGITS lo)))))]
          [(< b #x80)
           (ignore (strbuf-push-char! out (zext u32 b)))]
          [else
           (match (str-decode-char s n i)
             [(Some step)
              (ignore (strbuf-push-char! out (field step cp)))
              (let ([nxt (field step next)])
                (if (and (> nxt i) (<= nxt n))
                    (recur nxt)
                    (recur (+! i 1))))]
             [(None)
              (ignore (strbuf-push-char! out #xFFFD))])]))
      (recur (+! i 1)))))

;; Multi-part hygienic formatter macro into an existing `(Mut StrBuf)`.
;; Supported specifiers:
;;   "literal"                — string literal via `strbuf-push-lit!`
;;   (u64 expr)               — unsigned 64-bit decimal
;;   (i64 expr)               — signed 64-bit decimal
;;   (hex expr)               — lowercase hex (no prefix)
;;   (hex0x expr)             — lowercase hex with `0x` prefix
;;   (bool expr)              — `true` / `false`
;;   (char expr)              — Unicode scalar code point (`u32`)
;;   (str slice len)          — UTF-8 byte slice
;;   (buf strbuf)             — borrowed `StrBuf`
;;   (esc slice len)          — escaped string bytes
;;   (pad-u64 val width cp)   — left-padded unsigned decimal
;;   (custom fn val)          — invoke `(fn out val)`
(define-syntax fmt!
  (syntax-rules (u64 i64 hex hex0x bool char str buf esc pad-u64 custom)
    [(_ out) (void)]
    [(_ out (u64 x) rest ...)
     (begin (fmt-u64! out x) (fmt! out rest ...))]
    [(_ out (i64 x) rest ...)
     (begin (fmt-i64! out x) (fmt! out rest ...))]
    [(_ out (hex x) rest ...)
     (begin (fmt-hex-u64! out x) (fmt! out rest ...))]
    [(_ out (hex0x x) rest ...)
     (begin (fmt-hex-u64-prefixed! out x) (fmt! out rest ...))]
    [(_ out (bool x) rest ...)
     (begin (fmt-bool! out x) (fmt! out rest ...))]
    [(_ out (char x) rest ...)
     (begin (fmt-char! out x) (fmt! out rest ...))]
    [(_ out (str s n) rest ...)
     (begin (fmt-str! out s n) (fmt! out rest ...))]
    [(_ out (buf b) rest ...)
     (begin (fmt-strbuf! out b) (fmt! out rest ...))]
    [(_ out (esc s n) rest ...)
     (begin (fmt-escaped-str! out s n) (fmt! out rest ...))]
    [(_ out (pad-u64 v w cp) rest ...)
     (begin (fmt-u64-padded! out v w cp) (fmt! out rest ...))]
    [(_ out (custom f x) rest ...)
     (begin (f out x) (fmt! out rest ...))]
    [(_ out lit rest ...)
     (begin (strbuf-push-lit! out lit) (fmt! out rest ...))]))

;; Allocate a fresh `StrBuf`, format `parts ...` into it, and return it.
(define-syntax-rule (fmt-new parts ...)
  (let ([__fmt_buf (strbuf-new)])
    (fmt! __fmt_buf parts ...)
    __fmt_buf))
