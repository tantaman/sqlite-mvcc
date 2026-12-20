#lang bedrock

;; Integer Julian milliseconds keep all calendar arithmetic independent of
;; libc and of floating point time-zone conversions. Clock and locale effects
;; are supplied at the outer ABI, so deterministic tests can replay them.
(require bedrock/std/bytes-sugar
         "../common/bytes.rkt" "../common/decimal.rkt" "../json/ext-values.rkt" "../common/ext-syntax.rkt" "ext-format.rkt")
(provide ext-date! ExtClockMillis ExtLocalOffset)

(define-effect (ExtClockMillis) -> i64 #:call)
(define-effect (ExtLocalOffset [unix-seconds : i64]) -> i64 #:call)
(define-effect InvalidDate #:abort)

(define-fn (day-ms) -> i64 #:inline always 86400000)
(define-fn (epoch-ms) -> i64 #:inline always 210866760000000)

;; A numeric first argument is provisionally a Julian day. Until the first
;; converting modifier, raw also permits the unixepoch and auto interpretations.
(define-struct DateState #:layout c
  [jd : i64] [raw : f64] [numeric : bool] [subsec : bool] [rollover : i64]
  ;; SQLite can retain calendar inputs across non-arithmetic modifiers.
  ;; day = 0 derives the calendar from jd. A failed conversion with
  ;; neither a calendar nor a Julian day leaves day = -1.
  [year : i64] [month : i64] [day : i64]
  ;; Clock is 0 for a derived time, 1 for a time without a date and
  ;; 2 for an explicit calendar time. Zone is unspecified, UTC or local.
  [clock : u8] [offset : i64] [parsed-second : f64] [invalid : bool] [zone : u8])
(define-struct DateParts #:layout c
  [year : i64] [month : i64] [day : i64] [hour : i64] [minute : i64]
  [second : i64] [ms : i64])
(define-struct DateInterval #:layout c [next : u64] [ms : i64] [seconds : f64])

(define-fn (date-checked [jd : i64]) -> i64 #:effects (InvalidDate)
  (when (or (< jd 0) (>= jd 464269060800000)) (perform InvalidDate))
  jd)

(define-fn (date-unconverted? [dt : (Ref DateState)]) -> bool #:inline always
  (and (< (field dt jd) 0)
       (or (field dt numeric) (and (> (field dt day) 0) (< (field dt year) -4713)))))

(define-fn (date-update! [dt : (Mut DateState)] [jd : i64]) -> Unit
  ;; A modifier may temporarily leave the representable range. For
  ;; example, "start of year" at day zero followed by "+1 year" is valid.
  ;; Check the range after all modifiers, before producing a result.
  (set-field! dt jd jd)
  (when (!= (field dt offset) 0) (set-field! dt zone 1))
  (set-field! dt numeric #f)
  (set-field! dt day 0)
  (set-field! dt parsed-second -1.0)
  (set-field! dt clock 0)
  (set-field! dt offset 0))

(define-fn (date-failed! [dt : (Mut DateState)]) -> Unit
  ;; A subsequent zone conversion can rebuild the calendar. Until then
  ;; keep the error separate from the provisional date used by modifiers.
  (date-update! dt (date-midnight 2000 1 1))
  (set-field! dt invalid #t)
  (set-field! dt day -1)
  (set-field! dt rollover 0)
  (set-field! dt subsec #f)
  (set-field! dt zone 0))

(define-fn (date-calendar! [dt : (Mut DateState)]) -> bool
  ;; Day/second arithmetic can temporarily leave the Julian range. Only
  ;; modifiers that read Gregorian fields require decomposition here.
  (if (and (= (field dt day) 0)
           (or (< (field dt jd) 0) (>= (field dt jd) 464269060800000)))
      (begin (date-failed! dt) #f)
      #t))

(define-fn (date-midnight [year : i64] [month : i64] [day : i64]) -> i64
  (let* ([y (if (<= month 2) (- year 1) year)]
         [m (if (<= month 2) (+ month 12) month)]
         [a (/ (+ y 4800) 100)]
         [b (+ (- 38 a) (/ a 4))]
         [x1 (/ (* (+ y 4716) 36525) 100)]
         [x2 (/ (* (+ m 1) 306001) 10000)]
         [j (- (+ (+ x1 x2) (+ day b)) 1524)])
    (- (* j (day-ms)) 43200000)))

;; Invert Gregorian year/month/day by splitting into 400, 4 and 1 year
;; cycles, with March as the first month so leap days always end a cycle.
(define-fn (date-parts [jd : i64]) -> DateParts
  (let* ([z (- (/ (+ jd 43200000) 86400000) 1721120)]
         [era (/ (if (< z 0) (- z 146096) z) 146097)]
         [doe (- z (* era 146097))]
         [yoe (/ (- (+ (- doe (/ doe 1460)) (/ doe 36524)) (/ doe 146096)) 365)]
         [day-of-year (- doe (- (+ (* yoe 365) (/ yoe 4)) (/ yoe 100)))]
         [mp (/ (+ (* day-of-year 5) 2) 153)]
         [d (+ (- day-of-year (/ (+ (* mp 153) 2) 5)) 1)]
         [m (if (< mp 10) (+ mp 3) (- mp 9))]
         [y (+ (+ (* era 400) yoe) (if (<= m 2) 1 0))]
         [ms (rem (+ jd 43200000) 86400000)])
    (DateParts y m d (/ ms 3600000) (rem (/ ms 60000) 60) (rem (/ ms 1000) 60) (rem ms 1000))))

(define-fn (date-components [dt : (Ref DateState)]) -> DateParts
  (let ([d (date-parts (field dt jd))])
    (when (> (field dt day) 0)
      (set-field! d year (field dt year))
      (set-field! d month (field dt month))
      (set-field! d day (field dt day)))
    d))

(define-fn (date-overflow [y : i64] [m : i64] [d : i64]) -> i64
  (if (<= d 28) 0
      (let ([last : i64
                  (cond [(= m 2)
                         (if (and (= (rem y 4) 0) (or (!= (rem y 100) 0) (= (rem y 400) 0))) 29 28)]
                        [(or (= m 4) (= m 6) (= m 9) (= m 11)) 30] [else 31])])
        (if (> d last) (- d last) 0))))

(define-fn (date-weekday [jd : i64]) -> i64 #:inline always
  (rem (/ (+ jd 129600000) 86400000) 7))

(define-fn (date-doy [jd : i64] [y : i64]) -> i64
  (+ (/ (- jd (date-midnight y 1 1)) 86400000) 1))

(define-fn (date-unix [jd : i64]) -> i64 #:inline always
  (let ([delta (- jd (epoch-ms))])
    (/ (if (< delta 0) (- delta 999) delta) 1000)))

(define-fn (date-local-offset [jd : i64]) -> i64 #:effects (ExtLocalOffset)
  (let ([sec (date-unix jd)])
    (if (and (>= sec 0) (<= sec 2147483647))
        (* (perform ExtLocalOffset sec) 1000)
        ;; Match SQLite's mapping outside its portable Unix timestamp range.
        (let* ([d (date-parts jd)] [year (field d year)]
               [alt (+ (rem year 4) 2000)]
               [mapped (+ (date-midnight alt (field d month) (field d day))
                          (rem (+ jd 43200000) 86400000))])
          (* (perform ExtLocalOffset (date-unix mapped)) 1000)))))

(define-fn (date-skip-space [s : (Ref (Slice u8 s-len))] [s-len : u64] [start : u64]) -> u64
  (loop ([i : u64 start])
    (if (ext-space? (ext-at s s-len i)) (recur (+ i 1)) i)))

(define-fn (date-digits [s : (Ref (Slice u8 s-len))] [s-len : u64] [start : u64] [count : u64] [lo : i64] [hi : i64]) -> i64
  #:effects (InvalidDate)
  (loop ([i : u64 0] [x : i64 0])
    (if (< i count)
        (let ([c (ext-at s s-len (+ start i))])
          (unless (ext-digit? c) (perform InvalidDate))
          (recur (+ i 1) (+ (* x 10) (zext i64 (- c 48)))))
        (begin
          (when (or (< x lo) (> x hi)) (perform InvalidDate))
          x))))

;; HH:MM[:SS[.fraction]], shared between an absolute time and a time shift.
;; Round to milliseconds, clamping a final 59.9999 to 59.999.
(define-fn (date-time [s : (Ref (Slice u8 s-len))] [s-len : u64] [p : u64]) -> DateInterval
  #:effects (InvalidDate)
  (let* ([h (date-digits s s-len p 2 0 24)]
         [m (date-digits s s-len (+ p 3) 2 0 59)]
         [secs (= (ext-at s s-len (+ p 5)) 58)]
         [sec : i64 (if secs (date-digits s s-len (+ p 6) 2 0 59) 0)]
         [ms (+ (+ (* h 3600000) (* m 60000)) (* sec 1000))]
         [end (+ p (if secs 8 5))])
    (unless (= (ext-at s s-len (+ p 2)) 58) (perform InvalidDate))
    ;; 24:00 is midnight of the following day. Reject nonzero minutes,
    ;; seconds and fractional digits before millisecond rounding.
    (when (and (= h 24) (or (!= m 0) (!= sec 0))) (perform InvalidDate))
    (if (and secs (= (ext-at s s-len end) 46))
        (loop ([i : u64 (+ end 1)] [frac : f64 0.0] [scale : f64 1.0])
          (let ([ch (ext-at s s-len i)])
            (cond
              [(ext-digit? ch)
               (when (and (= h 24) (!= ch 48)) (perform InvalidDate))
               (recur (+ i 1) (if (f< scale 1e16)
                          (f+ (f* frac 10.0) (u64->f64 (zext u64 (- ch 48)))) frac)
                      (if (f< scale 1e16) (f* scale 10.0) scale))]
              [(= i (+ end 1)) (perform InvalidDate)]
              [else
               (let* ([seconds (f+ (i64->f64 sec) (f/ frac scale))]
                      [r (- (f64->i64 (f+ (f* seconds 1000.0) 0.5)) (* sec 1000))])
                 (DateInterval i (+ ms (if (> r 999) 999 r))
                               (if (> r 999) (f+ (i64->f64 sec) 0.999) seconds)))])))
        (DateInterval end ms -1.0))))

(define-fn (date-zone [s : (Ref (Slice u8 s-len))] [s-len : u64] [start : u64]) -> i64 #:effects (InvalidDate)
  (let* ([p (date-skip-space s s-len start)] [ch (ext-at s s-len p)])
    (cond
      [(= p s-len) 0]
      [(and (byte-in? ch "Zz") (= (date-skip-space s s-len (+ p 1)) s-len)) 0]
      [(and (byte-in? ch "+-") (= (ext-at s s-len (+ p 3)) 58)
            (= (date-skip-space s s-len (+ p 6)) s-len))
       (let ([h (date-digits s s-len (+ p 1) 2 0 14)] [m (date-digits s s-len (+ p 4) 2 0 59)])
         (* (+ (* h 60) m) (if (= ch 45) -60000 60000)))]
      [else (perform InvalidDate)])))

(define-fn (date-julian-ms [r : f64]) -> i64 #:inline always
  (if (and (f>= r 0.0) (f< r 5373484.5))
      (f64->i64 (f+ (f* r 86400000.0) 0.5)) -1))

(define-fn (date-epoch-ms [r : f64]) -> i64 #:inline always
  ;; Shift whole seconds exactly. Multiplying a distant timestamp by
  ;; 1000 first can round the fraction onto a half-millisecond boundary.
  (if (and (f>= r -210866760000.0) (f< r 253402300800.0))
      (let* ([sec (f64->i64 r)] [fraction (f- r (i64->f64 sec))]
             [whole (i64->f64 (+ (epoch-ms) (* sec 1000)))]
             [ms (f+ whole (f* fraction 1000.0))])
        (f64->i64 (f+ ms 0.5)))
      -1))

;; SQLite's automatic epoch selection stops at the last whole second.
(define-fn (date-auto-ms [r : f64]) -> i64 #:inline always
  (if (f<= r 253402300799.0) (date-epoch-ms r) -1))

(define-fn (date-raw [r : f64]) -> DateState #:effects (InvalidDate)
  (when (>= (f64->bits (ext-abs r)) #x7ff0000000000000) (perform InvalidDate))
  (DateState (date-julian-ms r) r #t #f 0 0 0 0 0 0 -1.0 #f 0))

(define-fn (date-now) -> DateState #:effects (ExtClockMillis)
  (DateState (+ (epoch-ms) (perform ExtClockMillis)) 0.0 #f #f 0 0 0 0 0 0 -1.0 #f 1))

(define-fn (subsecond? [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (slice-match-ci s n [("subsec" "subsecond") #t] [else #f]))

(define-fn (date-parse [a : (Ref SqlResultCell)]) -> DateState #:effects (ExtClockMillis InvalidDate)
  (cond
    [(= (field a tag) 5) (perform InvalidDate)]
    [(= (field a tag) 1) (date-raw (i64->f64 (field a i)))]
    [(= (field a tag) 2) (date-raw (field a f))]
    [else
     (let-view ([(s s-len) (ext-slice a)])
       (let* ([negative (= (ext-at s s-len 0) 45)] [p : u64 (if negative 1 0)]
              [ymd (and (= (ext-at s s-len (+ p 4)) 45) (= (ext-at s s-len (+ p 7)) 45))])
         (cond
           [(slice-match-ci s s-len ["now" #t] [else #f]) (date-now)]
           [(subsecond? s s-len)
            (let ([dt (date-now)]) (set-field! dt subsec #t) dt)]
           [(or ymd (= (ext-at s s-len 2) 58))
            (let* ([year : i64 (if ymd (* (if negative -1 1) (date-digits s s-len p 4 0 9999)) 2000)]
                   [month : i64 (if ymd (date-digits s s-len (+ p 5) 2 1 12) 1)]
                   [day : i64 (if ymd (date-digits s s-len (+ p 8) 2 1 31) 1)]
                   [start : u64 (if ymd
                                    (loop ([i : u64 (+ p 10)])
                                      (let ([c (ext-at s s-len i)])
                                        (if (or (ext-space? c) (= c 84)) (recur (+ i 1)) i)))
                                    0)]
                   [time (if (= start s-len) (DateInterval start 0 -1.0) (date-time s s-len start))]
                   [offset (date-zone s s-len (field time next))]
                   [utc (or (and ymd (!= offset 0))
                            (byte-in? (ext-at s s-len (date-skip-space s s-len (field time next))) "Zz"))]
                   [ms (field time ms)]
                   ;; A numeric offset forces calendar conversion immediately.
                   ;; With no offset the first modifier decides when to do it.
                   [failed-offset (and (< year -4713) (!= offset 0))]
                   [jd (if failed-offset (date-midnight 2000 1 1)
                           (+ (date-midnight year month day) (- ms offset)))])
              (DateState jd 0.0 #f #f (if (= ms (day-ms)) 0 (date-overflow year month day))
                         year month (cond [failed-offset -1]
                                          [(and ymd (= offset 0) (< ms (day-ms))) day] [else 0])
                         (cond [(not ymd) 1] [(< start s-len) 2] [else 0])
                         (if ymd 0 offset)
                         (if (= offset 0) (field time seconds) -1.0)
                         failed-offset (if (and utc (not failed-offset)) 1 0)))]
           [else
            (let ([num (parse-decimal s s-len)])
              (unless (field num complete) (perform InvalidDate))
              (date-raw (field num value)))])))]))

;; Month rollover is computed once, then remembered for the next floor
;; modifier. The default ceiling keeps the overflow days in the next month.
(define-fn (date-shift! [dt : (Mut DateState)] [dy : i64] [dm : i64] [dd : i64]) -> Unit
  #:effects (InvalidDate)
  (if (date-calendar! dt)
      (let* ([jd (field dt jd)] [d (date-components dt)]
             [m0 (+ (- (field d month) 1) dm)]
             [carry (/ (if (< m0 0) (- m0 11) m0) 12)]
             [year (+ (+ (field d year) dy) carry)]
             [month (+ (- m0 (* carry 12)) 1)]
             [time (rem (+ jd 43200000) 86400000)]
             [midnight (date-midnight year month (field d day))])
        (when (or (< year -4713) (> year 9999)) (perform InvalidDate))
        (date-update! dt (+ (+ midnight time) (* dd (day-ms))))
        (set-field! dt rollover (date-overflow year month (field d day))))
      (date-update! dt (+ (field dt jd) (* dd (day-ms))))))

(define-fn (date-delta! [dt : (Mut DateState)] [ms : f64]) -> Unit #:effects (InvalidDate)
  (unless (f<= (ext-abs ms) 464269060800000.0) (perform InvalidDate))
  (let* ([whole (f64->i64 ms)] [r (f- ms (i64->f64 whole))]
         [round (+ whole (cond [(f>= r 0.5) 1] [(f<= r -0.5) -1] [else 0]))])
    (set-field! dt rollover 0)
    (date-update! dt (+ (field dt jd) round))))

(define-fn (date-add-unit! [dt : (Mut DateState)] [v : f64] [unit : (Ref (Slice u8 unit-len))] [unit-len : u64]) -> Unit
  #:effects (InvalidDate)
  (slice-match-ci unit unit-len
    [("second" "seconds") (date-delta! dt (f* v 1000.0))]
    [("minute" "minutes") (date-delta! dt (f* v 60000.0))]
    [("hour" "hours") (date-delta! dt (f* v 3600000.0))]
    [("day" "days") (date-delta! dt (f* v 86400000.0))]
    [("month" "months" "year" "years")
     (let ([years (= (ext-lower (ext-at unit unit-len 0)) 121)])
       (unless (f<= (ext-abs v) (if years 20000.0 200000.0)) (perform InvalidDate))
       (let* ([whole (f64->i64 v)] [frac (f- v (i64->f64 whole))])
         (date-shift! dt (if years whole 0) (if years 0 whole) 0)
         (unless (f= frac 0.0)
           ;; A following floor applies to the whole calendar shift,
           ;; including its fractional day component.
           (let ([rollover (field dt rollover)])
             (date-delta! dt (f* (f* frac (if years 365.0 30.0)) 86400000.0))
             (set-field! dt rollover rollover)))))]
    [else (perform InvalidDate)]))

(define-fn (date-add! [dt : (Mut DateState)] [s : (Ref (Slice u8 s-len))] [s-len : u64] [raw : bool]) -> Unit #:effects (InvalidDate)
  (let* ([n s-len] [first (ext-at s s-len 0)] [sign : i64 (if (= first 45) -1 1)]
         [signed (byte-in? first "+-")]
         [ymd (and signed (= (ext-at s s-len 5) 45) (= (ext-at s s-len 8) 45))])
    (if (or ymd (and signed (= (ext-at s s-len 3) 58)))
        (begin
          (when ymd
            (let ([dy (date-digits s s-len 1 4 0 9999)] [dm (date-digits s s-len 6 2 0 11)]
                  [dd (date-digits s s-len 9 2 0 30)])
              (if raw
                  (date-update! dt (+ (date-midnight 2000 1 1) (+ 43200000 (* (* sign dd) (day-ms)))))
                  (date-shift! dt (* sign dy) (* sign dm) (* sign dd))))
            (when (and (> n 11) (!= (ext-at s s-len 11) 32)) (perform InvalidDate)))
          (let ([start : u64 (if ymd 12 1)])
            (when (< start n)
              (let ([t (date-time s s-len start)])
                (unless (= (field t next) n) (perform InvalidDate))
                (date-update! dt (+ (field dt jd) (* sign (rem (field t ms) 86400000))))))))
        (let* ([end (loop ([i : u64 (if signed 1 0)])
                      (if (and (< i n) (not (ext-space? (ext-at s s-len i)))) (recur (+ i 1)) i))]
               [start (date-skip-space s s-len end)])
          (unless (and (> end 0) (< start n))
            (perform InvalidDate))
          (unless (and (<= end n) (<= start n)) (perform InvalidDate))
          (let-view ([num (sub-slice s 0 end)] [unit (sub-slice s start (- n start))])
            (let ([value (parse-decimal num end)])
              (unless (field value complete) (perform InvalidDate))
              (date-add-unit! dt (field value value) unit (- n start))))))))

(define-fn (date-modifier! [dt : (Mut DateState)] [s : (Ref (Slice u8 s-len))] [s-len : u64] [first : bool]) -> Unit
  #:effects (InvalidDate ExtLocalOffset)
  (slice-match-ci s s-len
    [("unixepoch" "julianday" "auto")
     (unless (and first (or (field dt numeric) (= (ext-lower (ext-at s s-len 0)) 97)))
       (perform InvalidDate))
     (let ([r (field dt raw)] [jd (field dt jd)] [ch (ext-lower (ext-at s s-len 0))])
       (when (and (= ch 106) (< jd 0)) (perform InvalidDate))
       (cond
         [(or (= ch 106) (and (= ch 97) (or (not (field dt numeric)) (>= jd 0))))
          (set-field! dt numeric #f)]
         [(= ch 97)
          (let ([ms (date-auto-ms r)]) (when (>= ms 0) (date-update! dt ms)))]
         [else
          (let ([ms (date-epoch-ms r)])
            (when (< ms 0) (perform InvalidDate))
            (date-update! dt ms))]))]
    [("subsec" "subsecond") (set-field! dt subsec #t)]
    [("utc" "localtime")
     (let* ([utc (= (ext-lower (ext-at s s-len 0)) 117)] [mode : u8 (if utc 1 2)])
       (unless (= mode (field dt zone))
         ;; Before a numeric argument receives an epoch interpretation,
         ;; SQLite starts UTC conversion at Julian day zero and localtime
         ;; conversion at the default calendar date.
         (let* ([unconverted (date-unconverted? dt)]
                [base (field dt jd)]
                [jd (cond
                      [unconverted (if utc 0 (date-midnight 2000 1 1))]
                      ;; A failed decomposition clears the year. SQLite
                      ;; maps this zero-year calendar into the local zone.
                      [(and (not utc) (= (field dt day) 0)
                            (or (< base 0) (>= base 464269060800000)))
                       (date-midnight 0 1 1)]
                      [else base])]
                [offset (date-local-offset jd)])
           (date-update! dt (if utc (- jd (date-local-offset (- jd offset))) (+ jd offset)))
           (set-field! dt invalid #f)
           (set-field! dt zone mode)
           (when utc (set-field! dt rollover 0))
           (when (or utc unconverted) (set-field! dt subsec #f)))))]
    [("start of year" "start of month" "start of day")
     (when (or (< (field dt day) 0) (and (field dt numeric) (< (field dt jd) 0)))
       (perform InvalidDate))
     (let* ([valid (date-calendar! dt)] [d (date-components dt)] [ch (ext-lower (ext-at s s-len 9))]
            [time-only (or (not valid) (= (field dt clock) 1))]
            [year (if time-only 2000 (field d year))]
            [month (if (or time-only (= ch 121)) 1 (field d month))]
            [day (if (or time-only (!= ch 100)) 1 (field d day))])
       (set-field! dt offset 0)
       (date-update! dt (date-midnight year month day))
       (set-field! dt year year)
       (set-field! dt month month)
       (set-field! dt clock 2)
       (set-field! dt day day))]
    [("ceiling" "floor")
     (if (date-unconverted? dt)
         (date-failed! dt)
         (begin
           (when (= (ext-lower (ext-at s s-len 0)) 99) (set-field! dt rollover 0))
           (date-update! dt (- (field dt jd) (* (field dt rollover) (day-ms))))))]
    [else
     ;; Out-of-range numeric inputs retain an error until a timezone
     ;; conversion resets the calendar. Arithmetic still advances the
     ;; provisional calendar used by that conversion.
     (let* ([raw (date-unconverted? dt)] [weekday (ci-at? s s-len 0 "weekday ")]
            [clock-error (and raw (= (field dt clock) 2))])
       (when raw
         (date-failed! dt)
         (when (and weekday (not clock-error)) (set-field! dt jd (+ (field dt jd) 43200000))))
       (if weekday
         (let* ([start (min s-len 8)] [len (- s-len start)]
                [value (let-view ([tail (sub-slice s start len)]) (parse-decimal tail len))]
                [f (field value value)])
           (unless (and (field value complete) (f>= f 0.0) (f<= f 6.0)) (perform InvalidDate))
           (unless (date-calendar! dt) (set-field! dt day 0))
           (let* ([target (f64->i64 f)]
                  [jd (+ (field dt jd) (field dt offset))]
                  [diff (rem (+ (- target (date-weekday jd)) 7) 7)])
             (unless (f= f (i64->f64 target)) (perform InvalidDate))
             (set-field! dt offset 0)
             (unless clock-error (date-update! dt (+ jd (* diff (day-ms)))))))
         (begin
           (date-add! dt s s-len raw)
           (when (and raw (byte-in? (ext-at s s-len 0) "+-") (= (ext-at s s-len 3) 58))
             (date-failed! dt)))))]))

(define-fn (date-year! [b : (Mut Bytes)] [y : i64] [strftime : bool]) -> Unit
  (when (< y 0) (bytes-push! b 45))
  (ext-uint! b (ext-mag y) (if (and strftime (< y 0)) 3 4)))

(define-fn (date-two! [b : (Mut Bytes)] [v : i64] [spaces : bool]) -> Unit #:inline always
  (bytes-push! b (if (and spaces (< v 10)) 32 (+ (trunc u8 (/ v 10)) 48)))
  (bytes-push! b (+ (trunc u8 (rem v 10)) 48)))

(define-fn (date-ymd! [b : (Mut Bytes)] [d : (Ref DateParts)] [strftime : bool]) -> Unit
  (date-year! b (field d year) strftime)
  (bytes-push! b 45) (date-two! b (field d month) #f)
  (bytes-push! b 45) (date-two! b (field d day) #f))

(define-fn (date-hm! [b : (Mut Bytes)] [d : (Ref DateParts)] [seconds : bool]) -> Unit
  (date-two! b (field d hour) #f) (bytes-push! b 58) (date-two! b (field d minute) #f)
  (when seconds (bytes-push! b 58) (date-two! b (field d second) #f)))

(define-fn (date-ms! [b : (Mut Bytes)] [d : (Ref DateParts)]) -> Unit
  (bytes-push! b 46)
  (ext-uint! b (zext u64 (field d ms)) 3))

(define-fn (date-field! [b : (Mut Bytes)] [c : u8] [d : (Ref DateParts)] [dt : (Ref DateState)]) -> Unit
  #:effects (InvalidDate)
  (let* ([jd (field dt jd)] [y (field d year)] [h (field d hour)]
         [wd (date-weekday jd)] [iso (if (= wd 0) 7 wd)])
    (cond
      [(byte-in? c "Y") (date-year! b y #t)]
      [(byte-in? c "m") (date-two! b (field d month) #f)]
      [(byte-in? c "de") (date-two! b (field d day) (= c 101))]
      [(byte-in? c "Hk") (date-two! b h (= c 107))]
      [(byte-in? c "Il") (date-two! b (+ (rem (+ h 11) 12) 1) (= c 108))]
      [(byte-in? c "M") (date-two! b (field d minute) #f)]
      [(byte-in? c "S") (date-two! b (field d second) #f)]
      [(byte-in? c "f")
       (if (f>= (field dt parsed-second) 0.0)
           (ext-printf-date! b (field dt parsed-second) #f)
           (begin (date-two! b (field d second) #f) (date-ms! b d)))]
      [(byte-in? c "j") (ext-uint! b (zext u64 (date-doy jd y)) 3)]
      [(byte-in? c "w") (bytes-push! b (+ (trunc u8 wd) 48))]
      [(byte-in? c "u") (bytes-push! b (+ (trunc u8 iso) 48))]
      [(byte-in? c "WU")
       (let ([start (if (= c 87) (rem (+ wd 6) 7) wd)])
         (date-two! b (/ (- (+ (date-doy jd y) 6) start) 7) #f))]
      [(byte-in? c "VGg")
       ;; ISO weeks belong to the year containing their Thursday.
       (let* ([thu (+ jd (* (- 4 iso) (day-ms)))] [ty (field (date-parts thu) year)])
         (cond [(= c 71) (date-year! b ty #t)]
               [(= c 103)
                (let ([short (rem ty 100)])
                  (when (< short 0) (bytes-push! b 45))
                  (ext-uint! b (ext-mag short) (if (< short 0) 1 2)))]
               [else (date-two! b (+ (/ (- (date-doy thu ty) 1) 7) 1) #f)]))]
      [(byte-in? c "s")
       (if (field dt subsec)
           (let* ([ms (- jd (epoch-ms))] [mag (ext-mag ms)])
             (when (< ms 0) (bytes-push! b 45))
             (ext-uint! b (/ mag 1000) 1)
             (bytes-push! b 46)
             (ext-uint! b (rem mag 1000) 3))
           (let ([sec (date-unix jd)])
             (when (< sec 0) (bytes-push! b 45))
             (ext-uint! b (ext-mag sec) 1)))]
      [(byte-in? c "J") (ext-printf-date! b (f/ (i64->f64 jd) 86400000.0) #t)]
      [(byte-in? c "F") (date-ymd! b d #t)]
      [(byte-in? c "TR") (date-hm! b d (= c 84))]
      [(byte-in? c "p") (if (< h 12) (put-lit! b "AM") (put-lit! b "PM"))]
      [(byte-in? c "P") (if (< h 12) (put-lit! b "am") (put-lit! b "pm"))]
      [(byte-in? c "%") (bytes-push! b 37)]
      [else (perform InvalidDate)])))

(define-fn (date-strftime! [b : (Mut Bytes)] [fmt : (Ref SqlResultCell)]
                           [d : (Ref DateParts)] [dt : (Ref DateState)]) -> Unit
  #:effects (InvalidDate)
  (when (= (field fmt tag) 5) (perform InvalidDate))
  (let-view ([(s s-len) (ext-slice fmt)])
    (loop ([i : u64 0])
      (when (< i s-len)
        (let ([c (ext-at s s-len i)])
          (if (= c 37)
              (begin (date-field! b (ext-at s s-len (+ i 1)) d dt) (recur (+ i 2)))
              (begin (bytes-push! b c) (recur (+ i 1)))))))))

;; Numeric date projections frequently see canonical ISO text. Prove all
;; digit offsets from one length check, then compute directly in integer
;; milliseconds. Return a sentinel to use the full parser for other forms.
(define-fn (date-pair [s : (Ref (Slice u8 n))] [n : u64] [i : u64]) -> i64
  #:inline always #:requires (and (< i n) (< (+ i 1) n))
  (let ([a (- (slice-ref s i) 48)] [b (- (slice-ref s (+ i 1)) 48)])
    (if (and (<= a 9) (<= b 9)) (zext i64 (+ (* a 10) b)) 100)))

(define-fn (date-iso-ms [s : (Ref (Slice u8 n))] [n : u64]) -> i64
  (if (and (or (= n 10) (= n 19) (= n 23)) (= (slice-ref s 4) 45) (= (slice-ref s 7) 45))
      (let* ([yy (date-pair s n 0)] [yr (date-pair s n 2)]
             [m (date-pair s n 5)] [d (date-pair s n 8)]
             [day (date-midnight (+ (* yy 100) yr) m d)])
        (cond
          [(or (> yy 99) (> yr 99) (< m 1) (> m 12) (< d 1) (> d 31)) -1]
          [(= n 10) day]
          [(and (>= n 19) (byte-in? (slice-ref s 10) " T")
                (= (slice-ref s 13) 58) (= (slice-ref s 16) 58))
           (let ([h (date-pair s n 11)] [min (date-pair s n 14)] [sec (date-pair s n 17)]
                 [frac : i64 (if (= n 23)
                                 (let ([p (date-pair s n 20)] [q (- (slice-ref s 22) 48)])
                                   (if (and (= (slice-ref s 19) 46) (<= q 9))
                                       (+ (* p 10) (zext i64 q)) 1000)) 0)])
             (if (or (> h 23) (> min 59) (> sec 59) (> frac 999)) -1
                 (+ (+ day (* h 3600000)) (+ (* min 60000) (+ (* sec 1000) frac)))))]
          [else -1]))
      -1))

;; A numeric projection with a single epoch selector needs no calendar.
;; Use the general parser's conversion and rounding for REAL and INTEGER.
(define-fn (date-direct-ms [args : (Ref (Slice SqlResultCell n))] [n : u64]) -> i64
  #:inline always #:requires (or (= n 1) (= n 2))
  (let-view ([a (slice-at args 0)])
    (cond
      [(and (= n 1) (= (field a tag) 3))
       (ext-with-text #:types (i64) a
         (lambda ([s : (Ref (Slice u8 k))] [k : u64]) (date-iso-ms s k)))]
      [(or (= (field a tag) 1) (= (field a tag) 2))
       (let ([r (if (= (field a tag) 1) (i64->f64 (field a i)) (field a f))])
         (if (= n 1) (date-julian-ms r)
             (let-view ([m (slice-at args 1)])
               (if (= (field m tag) 3)
                   (let-view ([(s s-len) (ext-slice m)])
                     (slice-match-ci s s-len
                       [("unixepoch") (date-epoch-ms r)]
                       [("julianday") (date-julian-ms r)]
                       [("auto") (let ([jd (date-julian-ms r)]) (if (< jd 0) (date-auto-ms r) jd))]
                       [else -1]))
                   -1))))]
      [else -1])))

(define-fn (date-project! [id : i32] [jd : i64] [subsec : bool] [out : (Mut SqlResultCell)]) -> Unit
  #:inline always
  (cond
    [(= id (ext-id julianday)) (ext-real! out (f/ (i64->f64 jd) 86400000.0))]
    [subsec (ext-real! out (f/ (i64->f64 (- jd (epoch-ms))) 1000.0))]
    [else (ext-int! out (date-unix jd))]))

(define-fn (date-direct? [id : i32] [args : (Ref (Slice SqlResultCell n))] [n : u64]
                         [out : (Mut SqlResultCell)]) -> bool #:inline always
  (and (or (= id (ext-id unixepoch)) (= id (ext-id julianday))) (>= n 1) (<= n 3)
       (let* ([subsec (and (> n 1)
                           (let-view ([m (slice-at args (- n 1))])
                             (and (= (field m tag) 3)
                                  (let-view ([(s s-len) (ext-slice m)])
                                    (subsecond? s s-len)))))]
              [k (if subsec (- n 1) n)])
         (and (<= k n) (or (= k 1) (= k 2))
              (let-view ([input (sub-slice args 0 k)])
                (let ([jd (date-direct-ms input k)])
                  (and (>= jd 0) (< jd 464269060800000)
                       (begin (date-project! id jd subsec out) #t))))))))

(define-fn (date-eval! [id : i32] [args : (Ref (Slice SqlResultCell n))] [n : u64]
                       [out : (Mut SqlResultCell)]) -> Unit
  #:effects (InvalidDate ExtClockMillis ExtLocalOffset)
  (let* ([is-fmt (= id (ext-id strftime))] [first : u64 (if is-fmt 1 0)]
         [dt (if (< first n)
                 (let-view ([a (slice-at args first)]) (date-parse a))
                 (date-now))])
    (when (and (= n (+ first 1)) (> (field dt day) 28))
      (set-field! dt day 0))
    (loop ([i : u64 (+ first 1)])
      (when (< i n)
        (let-view ([a (slice-at args i)])
          (let-view ([(s s-len) (ext-slice a)])
            (date-modifier! dt s s-len (= i (+ first 1)))))
        (recur (+ i 1))))
    (when (field dt invalid) (perform InvalidDate))
    (let ([jd (date-checked (field dt jd))])
      (cond
        [(or (= id (ext-id julianday)) (= id (ext-id unixepoch)))
         (date-project! id jd (field dt subsec) out)]
        [else
         (let ([d (date-components dt)] [b (bytes-with-cap 32)])
           (cond
             [is-fmt
              (let-view ([fmt (ext-arg args n 0)]) (date-strftime! b fmt d dt))]
             [else
              (unless (= id (ext-id time)) (date-ymd! b d #f))
              (when (= id (ext-id datetime)) (bytes-push! b 32))
              (unless (= id (ext-id date))
                (date-hm! b d #t)
                (when (field dt subsec) (date-ms! b d)))])
           (ext-text! out b #f))]))))

(define-fn (ext-date! [id : i32] [args : (Ref (Slice SqlResultCell n))] [n : u64]
                      [out : (Mut SqlResultCell)]) -> Unit
  #:effects (ExtClockMillis ExtLocalOffset)
  ;; Invalid or out-of-range dates return SQL NULL, not an execution error.
  (unless (date-direct? id args n out)
    (handle (date-eval! id args n out) [(InvalidDate) (void)])))
