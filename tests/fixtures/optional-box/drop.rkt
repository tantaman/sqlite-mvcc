#lang bedrock
(require bedrock/std/optional-box bedrock/unsafe)

(define-struct Token #:layout c #:drop release [counter : (Ptr u64)])
(define-fn (release [t : (Mut Token)]) -> Unit
  (unsafe (let ([p (field t counter)]) (ptr-write! p (+ (ptr-read p) 1)))))

(define-struct Link #:layout c
  [value : u64] [token : Token] [next : (OptionalBox Link)])

(define-fn (chain [counter : (Ptr u64)] [n : u64]) -> (OptionalBox Link)
  (loop ([i : u64 0] [tail : (OptionalBox Link) (box-empty #:types (Link))])
    (if (< i n)
        (recur (+ i 1) (box-present (Link i (Token counter) tail)))
        tail)))

(define-effect (Increment [before : u64]) -> u64 #:call)
(define-fn (adjust! [head : (Mut (OptionalBox Link))]) -> bool
  #:effects (Increment)
  (let-view ([(links n) (optional-box-mut-view head)])
    (and (= n 1)
         (let-view #:mut ([first (slice-at links 0)])
           (set-field! first value (perform Increment (field first value)))
           #t))))

(define-fn (total [link : (Ref Link)]) -> u64
  (with-view ([next link -> next])
    (+ (field link value) (box-with-ref next (lambda (child) (total child)) 0))))

(export-c (check_optional [counter : (Ptr u64)] [length : u64]) -> u64
  (let ([head (chain counter length)])
    (unless (= (box-empty? head) (= length 0)) (return #xffffffffffffffff))
    (let ([found (handle (adjust! head) [(Increment before) (+ before 5)])])
      (unless (= found (> length 0)) (return #xffffffffffffffff)))
    (let ([size (let-view ([(xs n) (optional-box-view head)]) n)])
      (unless (= size (min length 1)) (return #xffffffffffffffff)))
    (let ([changed (box-with-mut head
                     (lambda (node)
                       (set-field! node value (+ (field node value) 2))
                       #t) #f)])
      (if (= changed (> length 0))
          (box-with-ref head (lambda (node) (total node)) 0)
          #xffffffffffffffff))))
