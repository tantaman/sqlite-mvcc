#lang bedrock
(require bedrock/std/vec bedrock/unsafe)

(define-struct Token #:layout c #:drop release [counter : (Ptr u64)])
(define-fn (release [t : (Mut Token)]) -> Unit
  (unsafe (let ([p (field t counter)]) (ptr-write! p (+ (ptr-read p) 1)))))

(define-fn (measure [s : (BoxedSlice (BoxedSlice Token))]) -> u64
  (let ([n (boxed-slice-len s)])
    (when (or (boxed-slice-swap! s n n) (boxed-slice-swap! s 0 #xffffffffffffffff))
      (return #xffffffffffffffff))
    (when (> n 0)
      (unless (and (boxed-slice-swap! s 0 0) (boxed-slice-swap! s 0 (- n 1)))
        (return #xffffffffffffffff))))
  (let-view ([(parts count) (boxed-slice-view s)])
    (var [total : u64 0])
    (for-index ([i count])
      (let-view ([part (slice-at parts i)])
        (let ([length (boxed-slice-len part)]
              [expected (cond [(= i 0) (- count 1)] [(= i (- count 1)) 0] [else i])])
          (set! total (+ total (if (= length expected) length 8192))))))
    total))

(export-c (check_boxed_slices [counter : (Ptr u64)] [rows : u64]) -> u64
  (let ([all (vec-new #:types ((BoxedSlice Token)))]
        [numbers (vec-with-cap #:types (u64) 8)])
    (for-index ([i rows])
      (let ([part (vec-with-cap #:types (Token) 3)])
        (for-index ([_k i]) (vec-push! part (Token counter)))
        (vec-push! all (vec-into-boxed-slice part))))
    (vec-push! numbers 0)
    (let ([owned (vec-into-boxed-slice numbers)]
          [total (measure (vec-into-boxed-slice all))])
      (let-view ([(xs n) (boxed-slice-mut-view owned)])
        (when (= n 1) (slice-set! xs 0 total)))
      (let-view ([(xs n) (boxed-slice-view owned)])
        (if (= n 1) (slice-ref xs 0) #xffffffffffffffff)))))
