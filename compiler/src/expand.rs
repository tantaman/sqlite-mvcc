//! Optional cached Racket macro pre-pass for DSL/macro files (`#lang db/*`,
//! `#lang actor`, or `#lang bedrock` modules containing `define-syntax` / macro requires).
//!
//! Pure `#lang bedrock` and `#lang bedrock/abi` files NEVER touch Racket!
//! When multiple uncached macro/DSL files are needed, they are expanded in a
//! SINGLE batched Racket invocation (`expand-to-core.rkt --batch ...`).

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::parallel::in_parallel;
use crate::sexpr::{parse_file_outline, ParsedFile, SExpr, SExprKind};
use crate::sha256::{sha256_bytes, Sha256};

static EXPAND_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// A source file as first read, so that everything decided from it is decided from one text.
pub struct SourceFile {
    path: String,
    /// The file's text, with any invalid UTF-8 replaced.
    pub text: String,
    pub is_utf8: bool,
    pub lang: Option<String>,
    hash: OnceCell<[u8; 32]>,
    outline: OnceCell<Option<ParsedFile>>,
}

impl SourceFile {
    fn read(path: &Path) -> Option<Self> {
        let bytes = std::fs::read(path).ok()?;
        Some(match String::from_utf8(bytes) {
            Ok(text) => Self::from_text(path, text),
            Err(e) => {
                let text = String::from_utf8_lossy(e.as_bytes()).into_owned();
                Self {
                    is_utf8: false,
                    hash: OnceCell::from(sha256_bytes(e.as_bytes())),
                    ..Self::from_text(path, text)
                }
            }
        })
    }

    fn read_preparsed(path: &Path) -> Option<Self> {
        let f = Self::read(path)?;
        if f.is_utf8 {
            let _ = f.hash();
            if matches!(
                f.lang.as_deref(),
                Some("bedrock" | "bedrock/abi" | "bedrock/package" | "actor") | None
            ) {
                let _ = f.outline();
            }
        }
        Some(f)
    }

    pub fn from_text(path: &Path, text: String) -> Self {
        Self {
            path: path.to_string_lossy().into_owned(),
            lang: extract_lang_from_source(&text),
            text,
            is_utf8: true,
            hash: OnceCell::new(),
            outline: OnceCell::new(),
        }
    }

    pub fn hash(&self) -> &[u8; 32] {
        self.hash.get_or_init(|| sha256_bytes(self.text.as_bytes()))
    }

    /// `parse_file_outline` of the text, or None if it does not parse.
    pub fn outline(&self) -> Option<&ParsedFile> {
        self.outline
            .get_or_init(|| parse_file_outline(&self.path, &self.text).ok())
            .as_ref()
    }
}

/// The source files one load has read, and what it has worked out about macros from them.
#[derive(Default)]
pub struct SourceIndex {
    files: HashMap<PathBuf, Option<Rc<SourceFile>>>,
    canonical: HashMap<PathBuf, Option<PathBuf>>,
    exports_macros: HashMap<PathBuf, bool>,
    direct_macro_deps: HashMap<PathBuf, Rc<Vec<PathBuf>>>,
    expander_hash: Option<[u8; 32]>,
}

impl SourceIndex {
    pub fn has(&self, canon: &Path) -> bool {
        self.files.contains_key(canon)
    }

    /// Read, hash, and outline uncached canonical files in parallel across worker threads.
    pub fn preload_parallel(&mut self, paths: &[PathBuf]) {
        let missing: Vec<&PathBuf> = paths
            .iter()
            .filter(|p| !self.files.contains_key(p.as_path()))
            .collect();
        if missing.len() < 2 {
            return;
        }
        let loaded = in_parallel(&missing, |p| SourceFile::read_preparsed(p));
        for (p, file) in missing.into_iter().zip(loaded) {
            self.files.insert(p.clone(), file.map(Rc::new));
        }
    }

    /// The file at a canonical path, or None if it cannot be read.
    pub fn get(&mut self, canon: &Path) -> Option<Rc<SourceFile>> {
        if let Some(known) = self.files.get(canon) {
            return known.clone();
        }
        let file = SourceFile::read(canon).map(Rc::new);
        self.files.insert(canon.to_path_buf(), file.clone());
        file
    }

    fn try_canonical(&mut self, path: &Path) -> Option<PathBuf> {
        if let Some(known) = self.canonical.get(path) {
            return known.clone();
        }
        let canon = std::fs::canonicalize(path).ok();
        self.canonical.insert(path.to_path_buf(), canon.clone());
        canon
    }

    pub fn canonical(&mut self, path: &Path) -> PathBuf {
        self.try_canonical(path).unwrap_or_else(|| path.to_path_buf())
    }
}

/// Extract the `#lang <name>` from source text, properly skipping line comments (`;`)
/// and nested block comments (`#| ... |#`).
pub fn extract_lang_from_source(src: &str) -> Option<String> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut block_depth = 0usize;
    while i < n {
        let b = bytes[i];
        if block_depth > 0 {
            if b == b'#' && i + 1 < n && bytes[i + 1] == b'|' {
                block_depth += 1;
                i += 2;
            } else if b == b'|' && i + 1 < n && bytes[i + 1] == b'#' {
                block_depth -= 1;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b';' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'#' && i + 1 < n && bytes[i + 1] == b'|' {
            block_depth = 1;
            i += 2;
            continue;
        }
        if src[i..].starts_with("#lang") {
            let after = &src[i + 5..];
            if after.starts_with(|c: char| c.is_ascii_whitespace()) {
                let line = after.lines().next().unwrap_or("");
                let lang = line.split_whitespace().next().unwrap_or("");
                if !lang.is_empty() {
                    return Some(lang.to_string());
                }
            }
        }
        break;
    }
    None
}

/// Fast header-only check: returns true if the raw source clearly requires Racket
/// expansion (non-bedrock `#lang` or inline Racket syntax definitions) before
/// even parsing the full file as pure Bedrock S-expressions.
pub fn raw_source_needs_racket(raw_src: &str) -> bool {
    if let Some(lang) = extract_lang_from_source(raw_src) {
        if lang != "bedrock" && lang != "bedrock/abi" && lang != "bedrock/package" && lang != "actor" {
            return true;
        }
    }
    false
}

/// Returns true if a parsed file requires Racket macro expansion before native compilation.
/// The file may be parsed in full or in outline.
pub fn needs_racket_expansion(
    parsed: &ParsedFile,
    file_path: &Path,
    repo_root: &Path,
    sources: &mut SourceIndex,
) -> bool {
    match parsed.lang.as_deref() {
        Some("bedrock") | Some("bedrock/abi") | Some("actor") => {}
        Some("bedrock/package") => return false,
        Some(_) => return true, // `#lang db/*`, etc.
        None => return false,
    }
    let mut visiting = HashSet::new();
    for form in &parsed.forms {
        if form_needs_racket(form, file_path, repo_root, sources, &mut visiting) {
            return true;
        }
    }
    false
}

fn form_needs_racket(
    form: &SExpr,
    file_path: &Path,
    repo_root: &Path,
    sources: &mut SourceIndex,
    visiting: &mut HashSet<PathBuf>,
) -> bool {
    let Some(xs) = form.as_list() else {
        return false;
    };
    let Some(head) = xs.first().and_then(|x| x.as_sym()) else {
        return false;
    };
    if matches!(head, "define-syntax" | "define-syntax-rule") {
        return !crate::macros::is_native_syntax_def(form);
    }
    if matches!(
        head,
        "define-syntaxes" | "begin-for-syntax" | "define-for-syntax"
    ) {
        return true;
    }
    if head == "begin" {
        return xs[1..]
            .iter()
            .any(|sub| form_needs_racket(sub, file_path, repo_root, sources, visiting));
    }
    if head == "require" {
        for spec in &xs[1..] {
            if require_spec_needs_racket(spec, file_path, repo_root, sources, visiting) {
                return true;
            }
        }
    }
    false
}

fn require_spec_needs_racket(
    spec: &SExpr,
    file_path: &Path,
    repo_root: &Path,
    sources: &mut SourceIndex,
    visiting: &mut HashSet<PathBuf>,
) -> bool {
    match &spec.kind {
        SExprKind::List(xs) => {
            if let Some(h) = xs.first().and_then(|x| x.as_sym()) {
                if h == "for-syntax" {
                    // `(require (for-syntax racket/base))` alone is standard boilerplate for
                    // `syntax-rules` and does NOT trigger Racket when the module only defines
                    // native `syntax-rules` / `define-syntax-rule` macros (any procedural macro
                    // or `begin-for-syntax` in the module will still trigger Racket on its own).
                    if xs.len() == 2 && xs[1].as_sym() == Some("racket/base") {
                        return false;
                    }
                    return true;
                }
                if matches!(h, "for-template" | "for-meta") {
                    return true;
                }
                if h == "prefix-in" {
                    if let Some(inner) = xs.get(2) {
                        return require_spec_needs_racket(inner, file_path, repo_root, sources, visiting);
                    }
                } else if matches!(h, "only-in" | "except-in" | "rename-in") {
                    if let Some(inner) = xs.get(1) {
                        return require_spec_needs_racket(inner, file_path, repo_root, sources, visiting);
                    }
                } else if h == "combine-in" {
                    return xs[1..]
                        .iter()
                        .any(|sub| require_spec_needs_racket(sub, file_path, repo_root, sources, visiting));
                } else if h == "file" {
                    if let Some(p) = xs.get(1).and_then(|x| x.as_str()) {
                        return is_racket_macro_module(Path::new(p), repo_root, sources, visiting);
                    }
                } else if h == "submod" {
                    if let Some(inner) = xs.get(1) {
                        if !matches!(inner.as_str(), Some(".") | Some("..")) {
                            return require_spec_needs_racket(inner, file_path, repo_root, sources, visiting);
                        }
                    }
                }
            }
            false
        }
        SExprKind::Str(rel) => {
            let dir = file_path.parent().unwrap_or_else(|| Path::new("."));
            let target = dir.join(rel);
            is_racket_macro_module(&target, repo_root, sources, visiting)
        }
        SExprKind::Symbol(sym) => {
            if sym == "bedrock/unsafe"
                || sym == "bedrock/testing"
                || sym == "bedrock/std/bytes-sugar"
            {
                return false;
            }
            if let Some(target) = resolve_collection_path(sym, repo_root) {
                is_racket_macro_module(&target, repo_root, sources, visiting)
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Returns true if `path` is a module that can export Racket syntax/macros
/// (either any non-bedrock `#lang` such as `racket/*`, `db/*`, `actor`, OR a
/// `#lang bedrock` module defining or re-exporting syntax).
fn is_racket_macro_module(
    path: &Path,
    repo_root: &Path,
    sources: &mut SourceIndex,
    visiting: &mut HashSet<PathBuf>,
) -> bool {
    let canon = sources.canonical(path);
    if canon.ends_with("bedrock/std/bytes-sugar.rkt") {
        return false;
    }
    if let Some(&cached) = sources.exports_macros.get(&canon) {
        return cached;
    }
    if !visiting.insert(canon.clone()) {
        return false;
    }
    let res = sources.get(&canon).is_some_and(|file| match file.lang.as_deref() {
        None | Some("bedrock/abi") => false,
        Some("bedrock/package") => {
            package_exports_racket_syntax(&canon, &file, repo_root, sources, visiting)
        }
        Some("bedrock" | "db/format" | "db/func" | "db/rewrite" | "actor") => {
            exports_bedrock_syntax(&canon, &file, repo_root, sources, visiting)
        }
        // Other `#lang`s (`racket`, `racket/*`, `db/vm`, `db/grammar`, `db/storage`, ...)
        // can provide syntax transformers (`OP_*`, `with-parsed-*`, etc.)!
        Some(_) => true,
    });
    visiting.remove(&canon);
    sources.exports_macros.insert(canon, res);
    res
}

fn package_exports_racket_syntax(
    path: &Path,
    file: &SourceFile,
    repo_root: &Path,
    sources: &mut SourceIndex,
    visiting: &mut HashSet<PathBuf>,
) -> bool {
    let Some(parsed) = file.outline() else {
        return false;
    };
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    for form in &parsed.forms {
        let Some(xs) = form.as_list() else { continue };
        if xs.first().and_then(SExpr::as_sym) != Some("package") {
            continue;
        }
        for clause in &xs[2..] {
            let Some(cl) = clause.as_list() else { continue };
            if cl.first().and_then(SExpr::as_sym) == Some("exports") {
                for sub in &cl[1..] {
                    let Some(sl) = sub.as_list() else { continue };
                    if sl.first().and_then(SExpr::as_sym) == Some("from") {
                        if let Some(rel) = sl.get(1).and_then(SExpr::as_str) {
                            let target = dir.join(rel);
                            if is_racket_macro_module(&target, repo_root, sources, visiting) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

fn exports_bedrock_syntax(
    path: &Path,
    file: &SourceFile,
    repo_root: &Path,
    sources: &mut SourceIndex,
    visiting: &mut HashSet<PathBuf>,
) -> bool {
    let src = file.text.as_str();
    let has_local_syntax = src.contains("define-syntax")
        || src.contains("define-syntaxes")
        || src.contains("define-syntax-rule");
    let has_reexport_hint = src.contains("all-from-out")
        || src.contains("all-defined-out")
        || src.contains("rename-out")
        || src.contains("prefix-out")
        || src.contains("except-out");
    if !has_local_syntax && !has_reexport_hint {
        return false;
    }
    let Some(parsed) = file.outline() else {
        // Reader forms in a macro body may need the full Racket reader.
        return has_local_syntax;
    };
    let mut macros = Vec::new();
    let mut exports: Vec<&SExpr> = Vec::new();
    let mut req_specs: Vec<&SExpr> = Vec::new();
    fn scan_forms<'a>(
        forms: &'a [SExpr],
        macros: &mut Vec<&'a str>,
        exports: &mut Vec<&'a SExpr>,
        req_specs: &mut Vec<&'a SExpr>,
    ) {
        for form in forms {
            let Some(xs) = form.as_list() else { continue };
            match xs.first().and_then(SExpr::as_sym) {
                Some("begin") => scan_forms(&xs[1..], macros, exports, req_specs),
                Some("define-syntax") | Some("define-syntax-rule") => {
                    if !crate::macros::is_native_syntax_def(form) {
                        if let Some(name) = xs.get(1) {
                            let id = name.as_list().and_then(|l| l.first()).unwrap_or(name);
                            macros.extend(id.as_sym());
                        }
                    }
                }
                Some("define-syntaxes") => {
                    if let Some(ids) = xs.get(1).and_then(SExpr::as_list) {
                        macros.extend(ids.iter().filter_map(SExpr::as_sym));
                    }
                }
                Some("provide") => exports.extend(&xs[1..]),
                Some("require") => req_specs.extend(&xs[1..]),
                _ => {}
            }
        }
    }
    scan_forms(&parsed.forms, &mut macros, &mut exports, &mut req_specs);

    if !macros.is_empty()
        && exports
            .iter()
            .any(|e| e.as_sym().map_or(true, |id| macros.contains(&id)))
    {
        return true;
    }
    // Check for transitive macro re-exports (`(provide (all-from-out ...))` or re-providing imported syntax)
    if !exports.is_empty() {
        let imports_macro_mod = req_specs
            .iter()
            .any(|spec| require_spec_needs_racket(spec, path, repo_root, sources, visiting));
        if imports_macro_mod
            && exports.iter().any(|e| {
                e.as_list()
                    .and_then(|l| l.first())
                    .and_then(SExpr::as_sym)
                    .map_or(false, |h| {
                        matches!(h, "all-from-out" | "all-defined-out" | "rename-out" | "prefix-out" | "except-out")
                    })
            })
        {
            return true;
        }
    }
    false
}

pub fn resolve_collection_path(sym: &str, repo_root: &Path) -> Option<PathBuf> {
    let rel = if sym.ends_with(".rkt") {
        sym.to_string()
    } else {
        format!("{}.rkt", sym)
    };
    let direct = repo_root.join(&rel);
    if direct.is_file() {
        return Some(direct);
    }
    let main_p = repo_root.join(sym).join("main.rkt");
    if main_p.is_file() {
        return Some(main_p);
    }
    None
}

pub fn find_repo_root(start: &Path) -> PathBuf {
    let mut cur = if start.is_file() {
        // The parent of a bare file name is empty.
        let dir = start.parent().filter(|p| !p.as_os_str().is_empty());
        dir.unwrap_or_else(|| Path::new(".")).to_path_buf()
    } else {
        start.to_path_buf()
    };
    let cur_canon = std::fs::canonicalize(&cur).unwrap_or(cur);
    cur = cur_canon;
    loop {
        if cur.join("bedrock").join("main.rkt").is_file() {
            return cur;
        }
        match cur.parent() {
            Some(p) if p != cur => cur = p.to_path_buf(),
            _ => break,
        }
    }
    // Fallback: binary location `.../compiler/target/release/bedrockc`
    if let Ok(exe) = std::env::current_exe() {
        let mut p = exe.as_path();
        for _ in 0..5 {
            if let Some(par) = p.parent() {
                if par.join("bedrock").join("main.rkt").is_file() {
                    return par.to_path_buf();
                }
                p = par;
            }
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn expand_cache_file(canon: &Path, key: &str) -> PathBuf {
    canon
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(".bedrock-expand-cache")
        .join(format!("{}.brk", key))
}

/// Compute content-addressed expand cache key for `canon`, including:
/// - the file itself
/// - all core Bedrock expander scripts (`expand-to-core.rkt`, `expand-stub-cache.rkt`,
///   `expand-core-emit.rkt`, `expander.rkt`, `main.rkt`, `unsafe.rkt`)
/// - the file's `#lang` DSL implementation (transitively, including sibling reader/runtime files)
/// - all transitively required macro/DSL modules (including `#lang db/vm`, `#lang db/grammar`,
///   `#lang racket/*`, and syntax-exporting `#lang bedrock` modules).
fn compute_expand_cache_key(
    canon: &Path,
    repo_root: &Path,
    sources: &mut SourceIndex,
) -> Result<String, String> {
    let file = sources
        .get(canon)
        .ok_or_else(|| format!("failed to read {}", canon.display()))?;
    let mut h = Sha256::new();
    h.update(b"bedrockc-expand/v4\0");
    h.update(canon.to_string_lossy().as_bytes());
    h.update(b"\0");
    h.update(file.hash());
    h.update(&expander_hash(repo_root, sources));
    for dep in transitive_macro_deps(canon, repo_root, sources) {
        hash_file(&mut h, &dep, sources);
    }
    Ok(crate::sha256::to_hex(&h.finalize()))
}

/// Hash of all expander/pre-pass scripts, so compiler updates always invalidate the cache.
fn expander_hash(repo_root: &Path, sources: &mut SourceIndex) -> [u8; 32] {
    if let Some(known) = sources.expander_hash {
        return known;
    }
    let mut h = Sha256::new();
    for rel in &[
        "bedrock/expand-to-core.rkt",
        "bedrock/expand-stub-cache.rkt",
        "bedrock/expand-core-emit.rkt",
        "bedrock/expander.rkt",
        "bedrock/main.rkt",
        "bedrock/unsafe.rkt",
        "bedrock/package/main.rkt",
    ] {
        hash_file(&mut h, &repo_root.join(rel), sources);
    }
    *sources.expander_hash.insert(h.finalize())
}

fn hash_file(h: &mut Sha256, path: &Path, sources: &mut SourceIndex) {
    if let Some(file) = sources.get(path) {
        h.update(path.to_string_lossy().as_bytes());
        h.update(b"\0");
        h.update(file.hash());
    }
}

/// Every macro/DSL module that expanding `canon` can run, in path order.
fn transitive_macro_deps(canon: &Path, repo_root: &Path, sources: &mut SourceIndex) -> Vec<PathBuf> {
    let mut seen: HashSet<PathBuf> = HashSet::from([canon.to_path_buf()]);
    let mut work = vec![canon.to_path_buf()];
    let mut out = Vec::new();
    while let Some(file) = work.pop() {
        for dep in direct_macro_deps(&file, repo_root, sources).iter() {
            if seen.insert(dep.clone()) {
                out.push(dep.clone());
                work.push(dep.clone());
            }
        }
    }
    out.sort();
    out
}

fn find_racket_exe() -> String {
    std::env::var("RACKET").unwrap_or_else(|_| {
        if Path::new("/opt/homebrew/bin/racket").is_file() {
            "/opt/homebrew/bin/racket".to_string()
        } else {
            "racket".to_string()
        }
    })
}

fn write_expand_cache_atomic(cache_file: &Path, expanded: &str) {
    if let Some(cache_dir) = cache_file.parent() {
        if std::fs::create_dir_all(cache_dir).is_ok() {
            let seq = EXPAND_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp = cache_dir.join(format!(".tmp-{}-{}.brk", std::process::id(), seq));
            if std::fs::write(&tmp, expanded.as_bytes()).is_ok() {
                if std::fs::rename(&tmp, cache_file).is_err() {
                    let _ = std::fs::remove_file(&tmp);
                }
            }
        }
    }
}

/// The `expand-to-core.rkt` command line, up to the files to expand. Without `stub_cache`,
/// Racket recompiles every import of those files (see `bedrock/expand-stub-cache.rkt`).
fn expander_command(racket: &str, repo_root: &Path, shim: &Path, stub_cache: bool) -> Command {
    let mut cmd = Command::new(racket);
    cmd.arg("-y")
        .arg("-S")
        .arg(repo_root)
        .arg("-t")
        .arg(shim)
        .arg("--");
    if !stub_cache {
        cmd.env("BEDROCK_EXPAND_STUB_CACHE", "0");
    }
    cmd
}

/// Expand a single macro/DSL file via cached Racket pre-pass into pure `#lang bedrock` text.
pub fn expand_via_racket_cached(
    canon: &Path,
    repo_root: &Path,
    use_cache: bool,
    sources: &mut SourceIndex,
) -> Result<String, String> {
    if !use_cache {
        return expand_via_racket(canon, repo_root, false);
    }
    let cache_file = expand_cache_file(canon, &compute_expand_cache_key(canon, repo_root, sources)?);
    if let Ok(cached) = std::fs::read_to_string(&cache_file) {
        return Ok(cached);
    }
    let expanded = expand_via_racket(canon, repo_root, true)?;
    write_expand_cache_atomic(&cache_file, &expanded);
    Ok(expanded)
}

fn expand_via_racket(canon: &Path, repo_root: &Path, stub_cache: bool) -> Result<String, String> {
    let shim = repo_root.join("bedrock").join("expand-to-core.rkt");
    if !shim.is_file() {
        return Err(format!(
            "macro/DSL expansion needed for {}, but {} was not found",
            canon.display(),
            shim.display()
        ));
    }
    let racket = find_racket_exe();
    let out = expander_command(&racket, repo_root, &shim, stub_cache)
        .arg(canon)
        .output()
        .map_err(|e| format!("failed to run Racket macro pre-pass ({}): {}", racket, e))?;
    if !out.status.success() {
        return Err(format!(
            "Racket macro pre-pass failed for {}:\n{}{}",
            canon.display(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Expand a batch of macro/DSL files in a SINGLE Racket invocation, reusing cache
/// entries for already-cached files and atomically caching newly expanded outputs.
pub fn expand_batch_via_racket_cached(
    paths: &[PathBuf],
    repo_root: &Path,
    use_cache: bool,
    sources: &mut SourceIndex,
) -> Result<HashMap<PathBuf, String>, String> {
    let mut results: HashMap<PathBuf, String> = HashMap::new();
    let mut misses: Vec<(PathBuf, Option<String>)> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    for p in paths {
        let canon = sources.canonical(p);
        if !seen.insert(canon.clone()) {
            continue;
        }
        if use_cache {
            let key = compute_expand_cache_key(&canon, repo_root, sources)?;
            let cf = expand_cache_file(&canon, &key);
            if let Ok(cached) = std::fs::read_to_string(&cf) {
                results.insert(canon, cached);
                continue;
            }
            misses.push((canon, Some(key)));
        } else {
            misses.push((canon, None));
        }
    }

    if misses.is_empty() {
        return Ok(results);
    }
    if misses.len() == 1 {
        let (canon, key) = misses.pop().unwrap();
        let expanded = expand_via_racket(&canon, repo_root, use_cache)?;
        if let Some(k) = key {
            write_expand_cache_atomic(&expand_cache_file(&canon, &k), &expanded);
        }
        results.insert(canon, expanded);
        return Ok(results);
    }

    let shim = repo_root.join("bedrock").join("expand-to-core.rkt");
    if !shim.is_file() {
        return Err(format!(
            "macro/DSL batch expansion needed, but {} was not found",
            shim.display()
        ));
    }
    let racket = find_racket_exe();
    let mut cmd = expander_command(&racket, repo_root, &shim, use_cache);
    cmd.arg("--batch");
    for (canon, _) in &misses {
        cmd.arg(canon);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("failed to run batched Racket macro pre-pass ({}): {}", racket, e))?;
    if !out.status.success() {
        return Err(format!(
            "Racket batched macro pre-pass failed:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut parsed_map: HashMap<String, String> = HashMap::new();
    let mut cur_path: Option<String> = None;
    let mut cur_buf = String::new();
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix(";;;===BEDROCK_EXPAND_BEGIN ") {
            if let Some(p) = rest.strip_suffix("===") {
                cur_path = Some(p.to_string());
                cur_buf.clear();
                continue;
            }
        }
        if let Some(rest) = line.strip_prefix(";;;===BEDROCK_EXPAND_END ") {
            if let Some(p) = rest.strip_suffix("===") {
                if cur_path.as_deref() == Some(p) {
                    parsed_map.insert(p.to_string(), std::mem::take(&mut cur_buf));
                    cur_path = None;
                    continue;
                }
            }
        }
        if cur_path.is_some() {
            cur_buf.push_str(line);
            cur_buf.push('\n');
        }
    }

    for (canon, key) in misses {
        let cs = canon.to_string_lossy().to_string();
        let expanded = match parsed_map.remove(&cs) {
            Some(s) => s,
            None => expand_via_racket(&canon, repo_root, use_cache)?,
        };
        if let Some(k) = key {
            write_expand_cache_atomic(&expand_cache_file(&canon, &k), &expanded);
        }
        results.insert(canon, expanded);
    }

    Ok(results)
}

fn direct_macro_deps(canon: &Path, repo_root: &Path, sources: &mut SourceIndex) -> Rc<Vec<PathBuf>> {
    if let Some(known) = sources.direct_macro_deps.get(canon) {
        return Rc::clone(known);
    }
    let mut paths: Vec<PathBuf> = Vec::new();
    if let Some(file) = sources.get(canon) {
        // 1. The `#lang` module itself, and its lang/reader.rkt
        if let Some(lang) = file.lang.as_deref() {
            if lang != "bedrock" && lang != "bedrock/abi" && lang != "actor" {
                if let Some(lang_path) = resolve_collection_path(lang, repo_root) {
                    // Also include sibling `lang/reader.rkt` if present (e.g. `db/query/lang/reader.rkt`)
                    let reader = lang_path.parent().map(|d| d.join("lang").join("reader.rkt"));
                    paths.push(lang_path);
                    paths.extend(reader.filter(|r| r.is_file()));
                }
            }
        }
        // 2. Direct `require` targets, via a lightweight scanner if the file uses Racket
        //    reader syntax.
        if let Some(parsed) = file.outline() {
            for form in &parsed.forms {
                let Some(xs) = form.as_list() else { continue };
                if xs.first().and_then(|x| x.as_sym()) == Some("require") {
                    for spec in &xs[1..] {
                        collect_racket_macro_deps_sexpr(spec, canon, repo_root, sources, &mut paths);
                    }
                }
            }
        } else {
            collect_require_paths_fallback(&file.text, canon, repo_root, sources, &mut paths);
        }
    }
    let deps: Vec<PathBuf> = paths.iter().filter_map(|p| sources.try_canonical(p)).collect();
    let deps = Rc::new(deps);
    sources.direct_macro_deps.insert(canon.to_path_buf(), Rc::clone(&deps));
    deps
}

fn collect_racket_macro_deps_sexpr(
    spec: &SExpr,
    file_path: &Path,
    repo_root: &Path,
    sources: &mut SourceIndex,
    out: &mut Vec<PathBuf>,
) {
    match &spec.kind {
        SExprKind::List(xs) => {
            if let Some(h) = xs.first().and_then(|x| x.as_sym()) {
                if h == "prefix-in" {
                    if let Some(inner) = xs.get(2) {
                        collect_racket_macro_deps_sexpr(inner, file_path, repo_root, sources, out);
                    }
                } else if matches!(h, "only-in" | "except-in" | "rename-in") {
                    if let Some(inner) = xs.get(1) {
                        collect_racket_macro_deps_sexpr(inner, file_path, repo_root, sources, out);
                    }
                } else if matches!(h, "for-syntax" | "for-template" | "for-meta" | "combine-in") {
                    for sub in &xs[1..] {
                        collect_racket_macro_deps_sexpr(sub, file_path, repo_root, sources, out);
                    }
                } else if h == "file" {
                    if let Some(p) = xs.get(1).and_then(|x| x.as_str()) {
                        let pb = PathBuf::from(p);
                        if pb.is_file() {
                            out.push(pb);
                        }
                    }
                } else if h == "submod" {
                    if let Some(inner) = xs.get(1) {
                        if !matches!(inner.as_str(), Some(".") | Some("..")) {
                            collect_racket_macro_deps_sexpr(inner, file_path, repo_root, sources, out);
                        }
                    }
                }
            }
        }
        SExprKind::Str(rel) => {
            let dir = file_path.parent().unwrap_or_else(|| Path::new("."));
            let target = dir.join(rel);
            let mut v = HashSet::new();
            if is_racket_macro_module(&target, repo_root, sources, &mut v) {
                out.push(target);
            }
        }
        SExprKind::Symbol(sym) => {
            if sym == "bedrock/unsafe"
                || sym == "bedrock/testing"
                || sym == "bedrock/std/bytes-sugar"
            {
                return;
            }
            if let Some(target) = resolve_collection_path(sym, repo_root) {
                let mut v = HashSet::new();
                if is_racket_macro_module(&target, repo_root, sources, &mut v) {
                    out.push(target);
                }
            }
        }
        _ => {}
    }
}

/// Lightweight fallback scanner for `(require ...)` string & collection paths in
/// Racket files containing syntax unsupported by `sexpr.rs` (e.g. `#rx`, `#(...)`).
fn collect_require_paths_fallback(
    src: &str,
    file_path: &Path,
    repo_root: &Path,
    sources: &mut SourceIndex,
    out: &mut Vec<PathBuf>,
) {
    let dir = file_path.parent().unwrap_or_else(|| Path::new("."));
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        if bytes[i] == b';' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'(' && src[i + 1..].starts_with("require") {
            let after = i + 8;
            if after < n && bytes[after].is_ascii_whitespace() {
                // Scan balanced parens of this `(require ...)` form
                let mut depth = 1usize;
                let mut j = after;
                while j < n && depth > 0 {
                    match bytes[j] {
                        b';' => {
                            while j < n && bytes[j] != b'\n' {
                                j += 1;
                            }
                        }
                        b'"' => {
                            let start = j + 1;
                            j += 1;
                            while j < n && bytes[j] != b'"' {
                                if bytes[j] == b'\\' && j + 1 < n {
                                    j += 2;
                                } else {
                                    j += 1;
                                }
                            }
                            if j < n {
                                let rel = &src[start..j];
                                if rel.ends_with(".rkt") {
                                    let cand = dir.join(rel);
                                    if cand.is_file() {
                                        let mut v = HashSet::new();
                                        if is_racket_macro_module(&cand, repo_root, sources, &mut v) {
                                            out.push(cand);
                                        }
                                    }
                                }
                                j += 1;
                            }
                        }
                        b'(' | b'[' => {
                            depth += 1;
                            j += 1;
                        }
                        b')' | b']' => {
                            depth -= 1;
                            j += 1;
                        }
                        b if !b.is_ascii_whitespace() => {
                            let start = j;
                            while j < n
                                && !bytes[j].is_ascii_whitespace()
                                && !matches!(bytes[j], b'(' | b')' | b'[' | b']' | b'"' | b';')
                            {
                                j += 1;
                            }
                            let tok = &src[start..j];
                            if tok.contains('/')
                                && tok != "bedrock/unsafe"
                                && tok != "bedrock/testing"
                                && tok != "bedrock/std/bytes-sugar"
                            {
                                if let Some(cand) = resolve_collection_path(tok, repo_root) {
                                    let mut v = HashSet::new();
                                    if is_racket_macro_module(&cand, repo_root, sources, &mut v) {
                                        out.push(cand);
                                    }
                                }
                            }
                        }
                        _ => j += 1,
                    }
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }
}
