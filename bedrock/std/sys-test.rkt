#lang racket/base

;; Racket-side Reference Model Handler Helpers for `bedrock/std/sys`.
;;
;; Makes single-function effect handler swapping ergonomic from `#lang racket`
;; unit tests (e.g., `(call-with-fixed-clock 1700000000 (lambda () (sql-unixepoch)))`).

(require bedrock/model/runtime
         bedrock/std/sys)

(provide call-with-fixed-clock
         call-with-fixed-clock-nanos
         call-with-step-clock
         call-with-fixed-random
         call-with-seeded-random
         call-with-empty-env
         call-with-mem-env
         call-with-mem-file)

(define (call-with-fixed-clock t thunk)
  (br:handle thunk
             (list (cons Clock (lambda () t)))))

(define (call-with-fixed-clock-nanos ns thunk)
  (br:handle thunk
             (list (cons ClockNanos (lambda () ns)))))

(define (call-with-step-clock start step thunk)
  (define clk (br:make-mut (step-clock-new start step)))
  (br:handle thunk
             (list (cons Clock (lambda () (step-clock-next! clk))))))

(define (call-with-fixed-random val thunk)
  (br:handle thunk
             (list (cons Random (lambda () val)))))

(define (call-with-seeded-random seed thunk)
  (define rng (br:make-mut (seeded-rng-new seed)))
  (br:handle thunk
             (list (cons Random (lambda () (seeded-rng-next! rng))))))

(define (call-with-empty-env thunk)
  (br:handle thunk
             (list (cons EnvGet (lambda (_k _klen _out _cap) -1)))))

(define (call-with-mem-env env thunk)
  (br:handle thunk
             (list (cons EnvGet (lambda (k klen out cap) (mem-env-get env k klen out cap))))))

(define (call-with-mem-file mf thunk)
  (define mf-mut (if (br:mut? mf) mf (br:make-mut mf)))
  (br:handle thunk
             (list (cons FsOpen     (lambda (_path _plen) (mem-file-open! mf-mut)))
                   (cons FsClose    (lambda (fd) (mem-file-close! mf-mut fd)))
                   (cons FsPread    (lambda (_fd buf n off) (mem-file-pread mf-mut buf n off)))
                   (cons FsPwrite   (lambda (_fd buf n off) (mem-file-pwrite! mf-mut buf n off)))
                   (cons FsFsync    (lambda (_fd) (mem-file-fsync! mf-mut)))
                   (cons FsSize     (lambda (_fd) (mem-file-size mf-mut)))
                   (cons FsTruncate (lambda (_fd sz) (mem-file-truncate! mf-mut sz)))
                   (cons FsWriteAtomic (lambda (_path _plen buf n) (mem-file-write-atomic! mf-mut buf n))))))
