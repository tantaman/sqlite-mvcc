#lang bedrock

;; State machines written as a loop around a `switch`, for ../../test-state-machines.rkt.

;; Stays in state 0 for x = 0. LLVM's DFA jump threading, in clang 18.1.3, sends it to `else`.
(define-fn (stays [x : u64] [log : (Mut (Slice u64 n))] [n : u64]) -> u64
  (if (< n 8)
      0
      (loop ([s : u8 0] [i : u64 0] [a : u64 100])
        (if (>= i 40)
            a
            (let ([p : u8 (if (= (bitand i 4) 0) s (begin (slice-set! log 7 0) 0))])
              (switch p
                [(0) (let ([t : u8 (if (= (bitand i 2) 0) 3 (begin (slice-set! log 7 2) s))])
                       (recur (if (= (bitand (shr x i) 2) 0) s (begin (slice-set! log 7 6) t))
                              (+ i 1)
                              5))]
                [(2) 0]
                [else (+ a 7)]))))))

(define-fn (stays-from [x : u64]) -> u64
  (let ([log : (Array u64 8) (array-repeat 0 8)])
    (let-view #:mut ([s (array-slice log)]) (stays x s 8))))

(define-test keeps-its-state
  (and (= (stays-from 0) 5) (= (stays-from 8) 5) (= (stays-from 2) 12)))

(define-const LAST : i32 -2)

;; Every way for one arm to reach another: a later arm, an earlier one, itself, the default, an
;; arm with two constants, a named constant, and from inside an inner loop. `path` gets a digit
;; for each arm that runs.
(define-fn (walk [start : i32] [left : u64]) -> u64
  (loop outer ([s : i32 start] [i : u64 0] [path : u64 0])
    (switch s
      [(0) (if (>= i left) path (recur outer 1 (+ i 1) (+ (* path 10) 1)))]
      [(1 7)
       (cond
         [(>= i left) path]
         [(= s 7) (recur outer 99 (+ i 1) (+ (* path 10) 2))]
         [else (recur outer LAST (+ i 1) (+ (* path 10) 3))])]
      [(-2)
       (if (>= i left)
           path
           (loop inner ([j : u64 0])
             (if (= j 3)
                 (recur outer 7 (+ i 1) (+ (* path 10) (+ j 1)))
                 (recur inner (+ j 1)))))]
      [else (if (>= i left) path (recur outer 0 (+ i 1) (+ (* path 10) 5)))])))

(define-test arms-run-in-order
  (and (= (walk 0 1) 1) (= (walk 0 6) 134251) (= (walk 7 5) 25134) (= (walk 50 3) 513)))

;; Reads the loop's variables after its `switch`, where they are the ones of the last arm to run
;; and not the ones the iteration started with.
(define-fn (after [start : u8] [skip : bool]) -> u64
  (loop ([s : u8 start] [i : u64 1] [a : u64 2])
    (let ([r : u64 (switch s
                     [(0) (if skip 1000 (recur 1 (+ i 1) (* a 3)))]
                     [(1) (recur 2 (+ i 1) (* a 5))]
                     [(2) (if skip 3000 2000)]
                     [else 4000])])
      (+ r (+ (* i 100) (+ a (zext u64 s)))))))

(define-test variables-after-the-switch
  (and (= (after 0 #t) 1102) (= (after 0 #f) 2332) (= (after 1 #t) 3212) (= (after 2 #f) 2104)
       (= (after 9 #f) 4111)))

;; Only one arm reaches the code after the `switch`.
(define-fn (one-way-out [start : u8]) -> u64
  (loop ([s : u8 start] [i : u64 1])
    (let ([r : u64 (switch s
                     [(0) (recur 1 (+ i 1))]
                     [(1) 500]
                     [else (recur 0 (+ i 5))])])
      (+ r (+ (* i 10) (zext u64 s))))))

(define-test variables-after-the-only-way-out
  (and (= (one-way-out 0) 521) (= (one-way-out 1) 511) (= (one-way-out 9) 571)))
