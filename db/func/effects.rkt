#lang bedrock

;; Standard SQL non-determinism effects for #lang db/func.
;;
;; Re-exports the canonical `Clock` and `Random` effects from `bedrock/std/sys`
;; so `#lang db/func`, `#lang bedrock`, and handler macros (`with-fixed-clock`,
;; `with-seeded-random`, etc.) all share the exact same effect identities.
;;
;; Functions marked `#:deterministic` in #lang db/func are statically prevented
;; from declaring or performing `Clock` or `Random` (directly or transitively
;; through any helper function), enforced by Bedrock's trusted effect checker.

(require bedrock/std/sys)

(provide Clock Random)
