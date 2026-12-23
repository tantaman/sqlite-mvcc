#lang bedrock/package

(package sqlite/search
  (description "0-unsafe CoW Full-Text Search (BM25/WAND/code tokenizer) and CoW Vector Search (flat, IVF-SQ8, RaBitQ)")
  (deps bedrock/std sqlite/common sqlite/storage)
  (cone-excludes sqlite/s3 sqlite/json sqlite/grammar sqlite/ext sqlite/runtime sqlite/sql-core sqlite/sql-rows sqlite/sql-search sqlite/sql-plan sqlite/sql-exec sqlite/sql-write sqlite/sql-branch sqlite/sql-repl sqlite/rt sqlite/ext-abi sqlite daemon)
  (unsafe none)
  (effects (allow Conflict KEmitKeySpan KEmitKv KTrackRange TableNotFound))
  (import-c none)
  (exports
    (from "fts.rkt"
      FTS_STEM_NONE FTS_STEM_PORTER FTS_STEM_CODE FtsDocTerm (opaque FtsDocPostings)
      (opaque FtsDocBuilder) FtsQNode FtsPhraseCheck FtsQuery FtsSearchOpts FtsHit
      FtsSearchResult FtsBmwStats fts-tokens-string fts-doc-builder-new
      fts-doc-builder-add-col! fts-doc-builder-finish fts-tx-insert-doc! fts-tx-delete-doc!
      fts-build-add-doc! fts-optimize-wand-tx! fts-stats-tx fts-stats-engine fts-parse-query
      fts-search-opts-default fts-search-tx fts-search-engine fts-text-matches-phrase?
      fts-highlight fts-snippet)
    (from "vec.rkt"
      VEC_METRIC_COSINE VEC_METRIC_L2 VEC_METRIC_DOT VEC_METRIC_HAMMING VecParseRes VecHit
      VecResult vec-parse-json vec-format-json vec-f32-dims vec-f32-norm vec-f32-normalize
      vec-f32-dot vec-f32-dist vec-f16-encode vec-f16-decode vec-sq8-encode vec-sq8-decode
      vec-sq8-dist vec-bit-encode vec-bit-dist vec-tx-insert-flat! vec-tx-delete-flat!
      vec-search-flat-tx vec-search-flat-engine)
    (from "vec-ivf.rkt"
      (opaque IvfBuilder) IvfStats ivf-builder-new ivf-builder-add! ivf-builder-finish-tx!
      vec-ivf-tx-insert! vec-ivf-tx-delete! vec-search-ivf-tx vec-search-ivf-engine
      vec-ivf-stats-tx vec-ivf-stats-engine))
  (entry "fts.rkt"
    FTS_STEM_NONE FTS_STEM_PORTER FTS_STEM_CODE FtsDocTerm (opaque FtsDocPostings)
    (opaque FtsDocBuilder) FtsQNode FtsPhraseCheck FtsQuery FtsSearchOpts FtsHit
    FtsSearchResult FtsBmwStats fts-tokens-string fts-doc-builder-new fts-doc-builder-add-col!
    fts-doc-builder-finish fts-tx-insert-doc! fts-tx-delete-doc! fts-build-add-doc!
    fts-optimize-wand-tx! fts-stats-tx fts-stats-engine fts-parse-query fts-search-opts-default
    fts-search-tx fts-search-engine fts-text-matches-phrase? fts-highlight fts-snippet)
  (entry "vec.rkt"
    VEC_METRIC_COSINE VEC_METRIC_L2 VEC_METRIC_DOT VEC_METRIC_HAMMING VecParseRes VecHit
    VecResult vec-parse-json vec-format-json vec-f32-dims vec-f32-norm vec-f32-normalize
    vec-f32-dot vec-f32-dist vec-f16-encode vec-f16-decode vec-sq8-encode vec-sq8-decode
    vec-sq8-dist vec-bit-encode vec-bit-dist vec-tx-insert-flat! vec-tx-delete-flat!
    vec-search-flat-tx vec-search-flat-engine)
  (entry "vec-ivf.rkt"
    (opaque IvfBuilder) IvfStats ivf-builder-new ivf-builder-add! ivf-builder-finish-tx!
    vec-ivf-tx-insert! vec-ivf-tx-delete! vec-search-ivf-tx vec-search-ivf-engine
    vec-ivf-stats-tx vec-ivf-stats-engine))
