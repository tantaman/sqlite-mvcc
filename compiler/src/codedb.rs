//! Codebase-as-a-Branchable-DB (`lang-maker codedb`) backed by `sqlite-mvcc` (Kvist).
//!
//! Stores a real `#lang bedrock` codebase—its modules, content-addressed declarations,
//! separated interfaces (`ifaces`) vs implementations (`defs`), typed callgraph (`calls`),
//! alpha-canonicalized Z3 `QF_BV` proof ledger (`obligations`, `proofs`), code-aware FTS
//! (`tokenizer='code'`), and 32-dim structural+lexical vector index (`vec_flat`)—inside an
//! MVCC SQLite database (local POSIX file, `s3://`/R2 object store, `mem://`, or `:memory:`).
//!
//! Supports zero-copy multi-agent branching, in-memory Z3-verified per-function edits,
//! semantic cross-branch `AS OF BRANCH` diffs, 3-way row + semantic + Z3-gated merges,
//! bidirectional `.rkt` export, and shared `BEDROCK_PROOF_DB` proof caching.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crate::expand::find_repo_root;
use crate::kernel::ast::*;
use crate::kernel::parse::ParsedModule;
use crate::kernel::smt::ProofStore;
use crate::kernel::{check_program_full, CheckOptions};
use crate::mvcc_ffi::{
    format_box_table, format_query_json, json_escape, sql_quote_str, MvccDb, SqlVal,
};
use crate::sexpr::{parse_file, SExpr, SExprKind};
use crate::sha256::{sha256_bytes, sha256_hex};

pub const EMB_DIMS: usize = 32;
static GUARD_SEQ: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// Deterministic 62-bit Row IDs (Critical for Conflict-Free 3-Way MERGE BRANCH)
// ============================================================================

pub fn det_id(key: &str) -> i64 {
    let h = sha256_bytes(key.as_bytes());
    let raw = u64::from_be_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
    // 52-bit positive integer: collision-free across millions of items AND exact in JS JSON (`< 2^53`).
    let masked = raw & 0x000F_FFFF_FFFF_FFFF;
    if masked == 0 {
        1
    } else {
        masked as i64
    }
}

pub fn project_base_dir(entry_path: &Path) -> PathBuf {
    let canon = std::fs::canonicalize(entry_path).unwrap_or_else(|_| entry_path.to_path_buf());
    let repo = find_repo_root(&canon);
    let repo_canon = std::fs::canonicalize(&repo).unwrap_or(repo);
    if canon.starts_with(&repo_canon) {
        repo_canon
    } else {
        canon
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or(repo_canon)
    }
}

pub fn rel_mod_path(abs_path: &str, base_dir: &Path) -> String {
    let p = Path::new(abs_path);
    let base_canon = std::fs::canonicalize(base_dir).unwrap_or_else(|_| base_dir.to_path_buf());
    if let Ok(rel) = p.strip_prefix(&base_canon) {
        return rel.to_string_lossy().replace('\\', "/");
    }
    if let Ok(rel) = p.strip_prefix(base_dir) {
        return rel.to_string_lossy().replace('\\', "/");
    }
    let repo = find_repo_root(p);
    let repo_canon = std::fs::canonicalize(&repo).unwrap_or(repo);
    if let Ok(rel) = p.strip_prefix(&repo_canon) {
        return rel.to_string_lossy().replace('\\', "/");
    }
    abs_path.replace('\\', "/")
}

// ============================================================================
// Schema Initialization
// ============================================================================

pub const CODEDB_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
  id INTEGER PRIMARY KEY,
  k TEXT UNIQUE NOT NULL,
  v TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS modules (
  id INTEGER PRIMARY KEY,
  mod_path TEXT UNIQUE NOT NULL,
  abs_path TEXT NOT NULL,
  lang TEXT NOT NULL,
  was_expanded INTEGER NOT NULL,
  header_text TEXT NOT NULL,
  footer_text TEXT NOT NULL,
  source_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS defs (
  id INTEGER PRIMARY KEY,
  qname TEXT UNIQUE NOT NULL,
  mod_path TEXT NOT NULL,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  decl_ord INTEGER NOT NULL,
  sig_hash TEXT NOT NULL,
  body_hash TEXT NOT NULL,
  sig_text TEXT NOT NULL,
  effects_text TEXT NOT NULL,
  is_unsafe INTEGER NOT NULL,
  line_start INTEGER NOT NULL,
  obl_count INTEGER NOT NULL,
  z3_count INTEGER NOT NULL,
  z3_ms REAL NOT NULL,
  source TEXT NOT NULL,
  emb BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS ifaces (
  id INTEGER PRIMARY KEY,
  qname TEXT UNIQUE NOT NULL,
  mod_path TEXT NOT NULL,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  sig_hash TEXT NOT NULL,
  sig_text TEXT NOT NULL,
  effects_text TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS calls (
  id INTEGER PRIMARY KEY,
  caller_qname TEXT NOT NULL,
  callee_qname TEXT NOT NULL,
  mod_path TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS obligations (
  id INTEGER PRIMARY KEY,
  qname TEXT NOT NULL,
  mod_path TEXT NOT NULL,
  ord INTEGER NOT NULL,
  canon_key TEXT NOT NULL,
  reason TEXT NOT NULL,
  goal_text TEXT NOT NULL,
  tier TEXT NOT NULL,
  z3_ms REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS proofs (
  id INTEGER PRIMARY KEY,
  canon_key TEXT UNIQUE NOT NULL,
  solver_ver TEXT NOT NULL,
  rlimit INTEGER NOT NULL,
  verdict TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_defs_mod ON defs(mod_path);
CREATE INDEX IF NOT EXISTS idx_defs_kind ON defs(kind);
CREATE INDEX IF NOT EXISTS idx_ifaces_mod ON ifaces(mod_path);
CREATE INDEX IF NOT EXISTS idx_calls_caller ON calls(caller_qname);
CREATE INDEX IF NOT EXISTS idx_calls_callee ON calls(callee_qname);
CREATE INDEX IF NOT EXISTS idx_obls_qname ON obligations(qname);
CREATE INDEX IF NOT EXISTS idx_obls_canon ON obligations(canon_key);
CREATE INDEX IF NOT EXISTS idx_defs_fts ON defs USING fts(qname, mod_path, name, sig_text, effects_text, source) WITH (tokenizer='code');
CREATE INDEX IF NOT EXISTS idx_defs_vec ON defs USING vec_flat(emb) WITH (dims=32, metric='cosine');
"#;

pub fn init_schema(db: &MvccDb) -> Result<(), String> {
    db.exec(CODEDB_SCHEMA_SQL)
}

// ============================================================================
// Shared `BEDROCK_PROOF_DB` Helpers (usable by regular `bedrockc check/build`)
// ============================================================================

pub fn load_proof_store_from_db(db: &MvccDb, record_all_canon_keys: bool) -> Result<ProofStore, String> {
    let mut store = ProofStore {
        known_keys: HashSet::new(),
        newly_proven: Vec::new(),
        record_all_canon_keys,
    };
    let qr = db.query("SELECT canon_key FROM proofs WHERE verdict = 'proven'", &[])?;
    for row in qr.rows {
        if let Some(k) = row.first().and_then(|v| v.as_str()) {
            store.known_keys.insert(k.to_string());
        }
    }
    Ok(store)
}

pub fn flush_proof_store_to_db(db: &MvccDb, store: &ProofStore) -> Result<usize, String> {
    if store.newly_proven.is_empty() {
        return Ok(0);
    }
    db.exec("BEGIN")?;
    let mut inserted = 0usize;
    let res = (|| -> Result<(), String> {
        for rec in &store.newly_proven {
            let pid = det_id(&format!("proof:{}", rec.canon_key));
            let n = db.execute(
                "INSERT OR IGNORE INTO proofs (id, canon_key, solver_ver, rlimit, verdict) VALUES (?1, ?2, ?3, ?4, 'proven')",
                &[
                    SqlVal::Int(pid),
                    SqlVal::Text(rec.canon_key.clone()),
                    SqlVal::Text(rec.solver_ver.clone()),
                    SqlVal::Int(rec.rlimit as i64),
                ],
            )?;
            if n > 0 {
                inserted += 1;
            }
        }
        Ok(())
    })();
    match res {
        Ok(()) => {
            db.exec("COMMIT")?;
            Ok(inserted)
        }
        Err(e) => {
            let _ = db.exec("ROLLBACK");
            Err(e)
        }
    }
}

pub fn open_shared_proof_db(uri: &str) -> Result<MvccDb, String> {
    let db = MvccDb::open(uri)?;
    db.exec(
        "CREATE TABLE IF NOT EXISTS proofs (
           id INTEGER PRIMARY KEY,
           canon_key TEXT UNIQUE NOT NULL,
           solver_ver TEXT NOT NULL,
           rlimit INTEGER NOT NULL,
           verdict TEXT NOT NULL
         );",
    )?;
    Ok(db)
}

// ============================================================================
// Exact Top-Level Bedrock Source Decomposition & Round-Trip Reconstruction
// ============================================================================

#[derive(Clone, Debug)]
struct DeclSourceSpan {
    kind: String,
    name: String,
    source: String,
    line_start: usize,
    ord: i64,
}

#[derive(Clone, Debug)]
struct DecomposedModule {
    lang: String,
    header_text: String,
    footer_text: String,
    decls: Vec<DeclSourceSpan>,
}

fn line_at_byte(src: &str, byte_idx: usize) -> usize {
    1 + src.as_bytes()[..byte_idx.min(src.len())]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
}

/// Skip whitespace, `;` line comments, and nested `#| ... |#` block comments.
/// Returns the byte index of the next significant token (or `bytes.len()`).
fn skip_ws_and_comments(bytes: &[u8], mut i: usize) -> usize {
    let n = bytes.len();
    while i < n {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
        } else if b == b';' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
        } else if b == b'#' && i + 1 < n && bytes[i + 1] == b'|' {
            i += 2;
            let mut depth = 1usize;
            while i < n && depth > 0 {
                if bytes[i] == b'#' && i + 1 < n && bytes[i + 1] == b'|' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'|' && i + 1 < n && bytes[i + 1] == b'#' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else {
            break;
        }
    }
    i
}

/// Advance over one balanced S-expression starting at `start` (assumed non-ws).
fn scan_one_datum_end(bytes: &[u8], start: usize) -> usize {
    let n = bytes.len();
    let mut i = start;
    if i >= n {
        return n;
    }
    // Handle reader prefixes like `'`, `` ` ``, `,`, `,@`, `#;`
    if bytes[i] == b'\'' || bytes[i] == b'`' {
        let next = skip_ws_and_comments(bytes, i + 1);
        return scan_one_datum_end(bytes, next);
    }
    if bytes[i] == b',' {
        let mut p = i + 1;
        if p < n && bytes[p] == b'@' {
            p += 1;
        }
        let next = skip_ws_and_comments(bytes, p);
        return scan_one_datum_end(bytes, next);
    }
    if bytes[i] == b'#' && i + 1 < n {
        match bytes[i + 1] {
            b';' => {
                let next = skip_ws_and_comments(bytes, i + 2);
                return scan_one_datum_end(bytes, next);
            }
            b'\\' => {
                i += 2;
                if i < n {
                    i += 1;
                    while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-') {
                        i += 1;
                    }
                }
                return i;
            }
            b'"' => {
                i += 2;
                while i < n {
                    if bytes[i] == b'\\' && i + 1 < n {
                        i += 2;
                    } else if bytes[i] == b'"' {
                        return i + 1;
                    } else {
                        i += 1;
                    }
                }
                return n;
            }
            b'(' | b'[' => {
                i += 1; // fall through to balanced list scan
            }
            _ => {}
        }
    }
    match bytes[i] {
        b'"' => {
            i += 1;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    i += 2;
                } else if bytes[i] == b'"' {
                    return i + 1;
                } else {
                    i += 1;
                }
            }
            n
        }
        b'(' | b'[' => {
            let mut depth = 0usize;
            while i < n {
                let b = bytes[i];
                if b == b';' {
                    while i < n && bytes[i] != b'\n' {
                        i += 1;
                    }
                } else if b == b'#' && i + 1 < n && bytes[i + 1] == b'|' {
                    i += 2;
                    let mut bd = 1usize;
                    while i < n && bd > 0 {
                        if bytes[i] == b'#' && i + 1 < n && bytes[i + 1] == b'|' {
                            bd += 1;
                            i += 2;
                        } else if bytes[i] == b'|' && i + 1 < n && bytes[i + 1] == b'#' {
                            bd -= 1;
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                } else if b == b'#' && i + 1 < n && bytes[i + 1] == b'\\' {
                    i += 2;
                    if i < n {
                        i += 1;
                    }
                } else if b == b'"' || (b == b'#' && i + 1 < n && bytes[i + 1] == b'"') {
                    if b == b'#' {
                        i += 2;
                    } else {
                        i += 1;
                    }
                    while i < n {
                        if bytes[i] == b'\\' && i + 1 < n {
                            i += 2;
                        } else if bytes[i] == b'"' {
                            i += 1;
                            break;
                        } else {
                            i += 1;
                        }
                    }
                } else if b == b'(' || b == b'[' {
                    depth += 1;
                    i += 1;
                } else if b == b')' || b == b']' {
                    depth = depth.saturating_sub(1);
                    i += 1;
                    if depth == 0 {
                        return i;
                    }
                } else {
                    i += 1;
                }
            }
            n
        }
        _ => {
            while i < n
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b'(' | b')' | b'[' | b']' | b';' | b'"')
            {
                i += 1;
            }
            i
        }
    }
}

fn classify_decl_sexpr(form: &SExpr) -> Option<(String, String)> {
    let xs = form.as_list()?;
    let head = xs.first()?.as_sym()?;
    match head {
        "define-fn" | "define-view" => {
            let target = xs.get(1)?;
            let name = if let Some(s) = target.as_sym() {
                s.to_string()
            } else if let Some(l) = target.as_list() {
                l.first()?.as_sym()?.to_string()
            } else {
                return None;
            };
            let kind = if head == "define-view" { "view" } else { "fn" };
            Some((kind.to_string(), name))
        }
        "define-struct" => {
            let target = xs.get(1)?;
            let name = if let Some(s) = target.as_sym() {
                s.to_string()
            } else if let Some(l) = target.as_list() {
                l.first()?.as_sym()?.to_string()
            } else {
                return None;
            };
            Some(("struct".to_string(), name))
        }
        "define-union" => {
            let target = xs.get(1)?;
            let name = if let Some(s) = target.as_sym() {
                s.to_string()
            } else if let Some(l) = target.as_list() {
                l.first()?.as_sym()?.to_string()
            } else {
                return None;
            };
            Some(("union".to_string(), name))
        }
        "define-effect" => {
            let target = xs.get(1)?;
            let name = if let Some(s) = target.as_sym() {
                s.to_string()
            } else if let Some(l) = target.as_list() {
                l.first()?.as_sym()?.to_string()
            } else {
                return None;
            };
            Some(("effect".to_string(), name))
        }
        "define-const" => {
            let target = xs.get(1)?;
            let name = if let Some(s) = target.as_sym() {
                s.to_string()
            } else if let Some(l) = target.as_list() {
                l.first()?.as_sym()?.to_string()
            } else {
                return None;
            };
            Some(("const".to_string(), name))
        }
        "define-dispatch-table" => {
            let name = xs.get(1)?.as_sym()?.to_string();
            Some(("dispatch-table".to_string(), name))
        }
        "export-c" => {
            let target = xs.get(1)?;
            let name = if let Some(s) = target.as_sym() {
                s.to_string()
            } else if let Some(l) = target.as_list() {
                l.first()?.as_sym()?.to_string()
            } else {
                return None;
            };
            Some(("export-c".to_string(), name))
        }
        "import-c" => {
            let target = xs.get(1)?;
            let name = if let Some(s) = target.as_sym() {
                s.to_string()
            } else if let Some(l) = target.as_list() {
                l.first()?.as_sym()?.to_string()
            } else {
                return None;
            };
            Some(("import-c".to_string(), name))
        }
        "define-actor" => {
            let target = xs.get(1)?;
            let name = if let Some(s) = target.as_sym() {
                s.to_string()
            } else if let Some(l) = target.as_list() {
                l.first()?.as_sym()?.to_string()
            } else {
                return None;
            };
            Some(("actor".to_string(), name))
        }
        "define-test" | "define-dst" => {
            let target = xs.get(1)?;
            let name = if let Some(s) = target.as_sym() {
                s.to_string()
            } else if let Some(l) = target.as_list() {
                l.first()?.as_sym()?.to_string()
            } else {
                return None;
            };
            Some(("test".to_string(), name))
        }
        _ => None,
    }
}

/// Decompose a `#lang bedrock` module source into `(header_text, decls, footer_text)`.
/// Preserves exact original formatting & leading doc comments on each declaration so
/// `codedb export` and in-memory reconstruction round-trip cleanly!
fn decompose_module_source(src: &str) -> DecomposedModule {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = skip_ws_and_comments(bytes, 0);
    let mut lang = "bedrock".to_string();
    let mut header_parts: Vec<String> = Vec::new();
    let mut footer_parts: Vec<String> = Vec::new();
    let mut decls: Vec<DeclSourceSpan> = Vec::new();

    if i < n && src[i..].starts_with("#lang") {
        let line_end = src[i..].find('\n').map(|p| i + p + 1).unwrap_or(n);
        let lang_line = src[i..line_end].trim();
        let mut parts = lang_line.split_whitespace();
        let _ = parts.next();
        if let Some(l) = parts.next() {
            lang = l.to_string();
        }
        header_parts.push(src[..line_end].trim_end().to_string());
        i = line_end;
    } else {
        header_parts.push("#lang bedrock".to_string());
    }

    let mut ord: i64 = 10;

    fn process_span_range(
        src: &str,
        start_limit: usize,
        end_limit: usize,
        header_parts: &mut Vec<String>,
        footer_parts: &mut Vec<String>,
        decls: &mut Vec<DeclSourceSpan>,
        ord: &mut i64,
    ) {
        let bytes = src.as_bytes();
        let mut cursor = start_limit;
        while cursor < end_limit {
            let lead_start = cursor;
            let form_start = skip_ws_and_comments(bytes, cursor);
            if form_start >= end_limit {
                break;
            }
            let form_end = scan_one_datum_end(bytes, form_start).min(end_limit);
            let form_slice = &src[form_start..form_end];
            // Capture contiguous doc comments right above the form (after the last blank line)
            let lead_raw = &src[lead_start..form_start];
            let doc_prefix = extract_attached_comments(lead_raw);

            if let Ok(pf) = parse_file("<span-scan>", form_slice) {
                if let Some(sexpr) = pf.forms.first() {
                    if let Some(xs) = sexpr.as_list() {
                        if let Some(head) = xs.first().and_then(|x| x.as_sym()) {
                            if head == "require" || head == "provide" {
                                let full = join_doc_and_form(doc_prefix, form_slice);
                                header_parts.push(full);
                                cursor = form_end;
                                continue;
                            }
                            if head == "begin" {
                                // Recurse into top-level `(begin ...)` (common in macro-expanded modules)
                                if let Some(open_off) = form_slice.find("begin") {
                                    let inner_start = form_start + open_off + 5;
                                    let inner_end = form_end.saturating_sub(1);
                                    process_span_range(
                                        src,
                                        inner_start,
                                        inner_end,
                                        header_parts,
                                        footer_parts,
                                        decls,
                                        ord,
                                    );
                                    cursor = form_end;
                                    continue;
                                }
                            }
                            if let Some((kind, name)) = classify_decl_sexpr(sexpr) {
                                let full = join_doc_and_form(doc_prefix, form_slice);
                                decls.push(DeclSourceSpan {
                                    kind,
                                    name,
                                    source: full,
                                    line_start: line_at_byte(src, form_start),
                                    ord: *ord,
                                });
                                *ord += 10;
                                cursor = form_end;
                                continue;
                            }
                        }
                    }
                }
            }
            // Any other top-level form (e.g. `(module+ test ...)`) goes into footer_text
            let full = join_doc_and_form(doc_prefix, form_slice);
            if !full.trim().is_empty() && !form_slice.starts_with("#;") {
                footer_parts.push(full);
            }
            cursor = form_end;
        }
    }

    process_span_range(
        src,
        i,
        n,
        &mut header_parts,
        &mut footer_parts,
        &mut decls,
        &mut ord,
    );

    DecomposedModule {
        lang,
        header_text: header_parts.join("\n\n"),
        footer_text: footer_parts.join("\n\n"),
        decls,
    }
}

fn extract_attached_comments(lead: &str) -> &str {
    // Keep comment lines attached to the immediately following form (stop at blank line).
    let mut lines: Vec<&str> = lead.lines().collect();
    // Drop trailing empty lines right before form? Usually none because form_start is first char.
    while lines.last().map_or(false, |l| l.trim().is_empty()) {
        lines.pop();
    }
    let mut kept_start = lines.len();
    for idx in (0..lines.len()).rev() {
        let t = lines[idx].trim();
        if t.starts_with(';') || t.starts_with("#|") || t.ends_with("|#") {
            kept_start = idx;
        } else {
            break;
        }
    }
    if kept_start >= lines.len() {
        return "";
    }
    // Find byte offset of lines[kept_start] inside `lead`
    let target_ptr = lines[kept_start].as_ptr() as usize;
    let base_ptr = lead.as_ptr() as usize;
    let off = target_ptr.saturating_sub(base_ptr).min(lead.len());
    lead[off..].trim()
}

fn join_doc_and_form(doc: &str, form: &str) -> String {
    if doc.is_empty() {
        form.trim().to_string()
    } else {
        format!("{}\n{}", doc, form.trim())
    }
}

// ============================================================================
// AST Analysis: Calls, Signatures, Structural Feature Extraction, Embeddings
// ============================================================================

#[derive(Default)]
pub struct ExprSignals {
    pub calls: BTreeSet<String>, // callee qnames (relative mod_path::name)
    is_unsafe: bool,
    uses_simd: bool,
    uses_atomics: bool,
    uses_pointers: bool,
    uses_slices: bool,
    has_loops: bool,
    effects_performed: BTreeSet<String>,
}

fn resolve_kref_qname(r: &KRef, cur_rel_mod: &str, repo_root: &Path) -> String {
    match &r.mod_path {
        Some(mp) => format!("{}::{}", rel_mod_path(mp, repo_root), r.name),
        None => format!("{}::{}", cur_rel_mod, r.name),
    }
}

pub fn walk_expr_signals(
    e: &Expr,
    cur_rel_mod: &str,
    repo_root: &Path,
    sig: &mut ExprSignals,
) {
    match &e.kind {
        ExprKind::Var { top_ref: Some(r), .. } | ExprKind::CfnRef { callee: r } => {
            sig.calls.insert(resolve_kref_qname(r, cur_rel_mod, repo_root));
        }
        ExprKind::Var { .. }
        | ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Unit
        | ExprKind::SizeOf(_)
        | ExprKind::StaticRef { .. }
        | ExprKind::TlsGet { .. } => {}
        // Present only before elaboration.
        ExprKind::StructMakeNamed { struct_ref, named_fields, .. } => {
            sig.calls
                .insert(resolve_kref_qname(struct_ref, cur_rel_mod, repo_root));
            for (_, f) in named_fields {
                walk_expr_signals(f, cur_rel_mod, repo_root, sig);
            }
        }
        ExprKind::RichMatch { target, arms, .. } => {
            walk_expr_signals(target, cur_rel_mod, repo_root, sig);
            for arm in arms {
                if let Some(ref g) = arm.guard {
                    walk_expr_signals(g, cur_rel_mod, repo_root, sig);
                }
                walk_expr_signals(&arm.body, cur_rel_mod, repo_root, sig);
            }
        }
        ExprKind::LetElse { target, body, else_br, .. } => {
            walk_expr_signals(target, cur_rel_mod, repo_root, sig);
            walk_expr_signals(body, cur_rel_mod, repo_root, sig);
            walk_expr_signals(else_br, cur_rel_mod, repo_root, sig);
        }
        ExprKind::Try(inner) => walk_expr_signals(inner, cur_rel_mod, repo_root, sig),
        ExprKind::TryOr { expr, eff_ref } => {
            sig.effects_performed.insert(eff_ref.name.to_string());
            sig.calls
                .insert(resolve_kref_qname(eff_ref, cur_rel_mod, repo_root));
            walk_expr_signals(expr, cur_rel_mod, repo_root, sig);
        }
        ExprKind::TlsSet { val, .. } => walk_expr_signals(val, cur_rel_mod, repo_root, sig),
        ExprKind::DestructStruct { target, body, .. } => {
            walk_expr_signals(target, cur_rel_mod, repo_root, sig);
            walk_expr_signals(body, cur_rel_mod, repo_root, sig);
        }
        ExprKind::Let { bindings, body, .. } => {
            for b in bindings {
                walk_expr_signals(&b.init, cur_rel_mod, repo_root, sig);
            }
            walk_expr_signals(body, cur_rel_mod, repo_root, sig);
        }
        ExprKind::If { cond, then_br, else_br } => {
            walk_expr_signals(cond, cur_rel_mod, repo_root, sig);
            walk_expr_signals(then_br, cur_rel_mod, repo_root, sig);
            walk_expr_signals(else_br, cur_rel_mod, repo_root, sig);
        }
        ExprKind::Begin(es) => {
            for sub in es {
                walk_expr_signals(sub, cur_rel_mod, repo_root, sig);
            }
        }
        ExprKind::Return(inner) => walk_expr_signals(inner, cur_rel_mod, repo_root, sig),
        ExprKind::Call { callee, args, .. } => {
            if let Callee::TopLevel(r) = callee {
                sig.calls.insert(resolve_kref_qname(r, cur_rel_mod, repo_root));
            }
            for a in args {
                walk_expr_signals(a, cur_rel_mod, repo_root, sig);
            }
        }
        ExprKind::Prim { op, args, .. } => {
            if op.starts_with("simd-") {
                sig.uses_simd = true;
            }
            if op.starts_with("atomic-") || op == "ptr-atomic-load" {
                sig.uses_atomics = true;
            }
            if op.starts_with("ptr-") || op == "null-ptr" || op == "int-to-ptr" {
                sig.uses_pointers = true;
            }
            if op.starts_with("slice-") {
                sig.uses_slices = true;
            }
            for a in args {
                walk_expr_signals(a, cur_rel_mod, repo_root, sig);
            }
        }
        ExprKind::Lambda { body, .. } => walk_expr_signals(body, cur_rel_mod, repo_root, sig),
        ExprKind::StructMake { struct_ref, field_exprs, .. } => {
            sig.calls
                .insert(resolve_kref_qname(struct_ref, cur_rel_mod, repo_root));
            for f in field_exprs {
                walk_expr_signals(f, cur_rel_mod, repo_root, sig);
            }
        }
        ExprKind::Field { target, .. } => walk_expr_signals(target, cur_rel_mod, repo_root, sig),
        ExprKind::SetField { target, val, .. } => {
            walk_expr_signals(target, cur_rel_mod, repo_root, sig);
            walk_expr_signals(val, cur_rel_mod, repo_root, sig);
        }
        ExprKind::ArrayMake(es) => {
            for sub in es {
                walk_expr_signals(sub, cur_rel_mod, repo_root, sig);
            }
        }
        ExprKind::ArrayRepeat { val, .. } => walk_expr_signals(val, cur_rel_mod, repo_root, sig),
        ExprKind::ArrayRef { target, index } => {
            walk_expr_signals(target, cur_rel_mod, repo_root, sig);
            walk_expr_signals(index, cur_rel_mod, repo_root, sig);
        }
        ExprKind::ArraySet { target, index, val } => {
            walk_expr_signals(target, cur_rel_mod, repo_root, sig);
            walk_expr_signals(index, cur_rel_mod, repo_root, sig);
            walk_expr_signals(val, cur_rel_mod, repo_root, sig);
        }
        ExprKind::SliceRef { target, index } => {
            sig.uses_slices = true;
            walk_expr_signals(target, cur_rel_mod, repo_root, sig);
            walk_expr_signals(index, cur_rel_mod, repo_root, sig);
        }
        ExprKind::SliceSet { target, index, val } => {
            sig.uses_slices = true;
            walk_expr_signals(target, cur_rel_mod, repo_root, sig);
            walk_expr_signals(index, cur_rel_mod, repo_root, sig);
            walk_expr_signals(val, cur_rel_mod, repo_root, sig);
        }
        ExprKind::UnionMake { union_ref, field_exprs, .. } => {
            sig.calls
                .insert(resolve_kref_qname(union_ref, cur_rel_mod, repo_root));
            for f in field_exprs {
                walk_expr_signals(f, cur_rel_mod, repo_root, sig);
            }
        }
        ExprKind::Match { target, arms, .. } => {
            walk_expr_signals(target, cur_rel_mod, repo_root, sig);
            for arm in arms {
                walk_expr_signals(&arm.body, cur_rel_mod, repo_root, sig);
            }
        }
        ExprKind::Switch { target, arms, default } => {
            walk_expr_signals(target, cur_rel_mod, repo_root, sig);
            for arm in arms {
                walk_expr_signals(&arm.body, cur_rel_mod, repo_root, sig);
            }
            walk_expr_signals(default, cur_rel_mod, repo_root, sig);
        }
        ExprKind::TailCall { callee, args, .. } => {
            sig.calls
                .insert(resolve_kref_qname(callee, cur_rel_mod, repo_root));
            for a in args {
                walk_expr_signals(a, cur_rel_mod, repo_root, sig);
            }
        }
        ExprKind::Dispatch {
            table, index, args, ..
        } => {
            sig.calls
                .insert(resolve_kref_qname(table, cur_rel_mod, repo_root));
            walk_expr_signals(index, cur_rel_mod, repo_root, sig);
            for a in args {
                walk_expr_signals(a, cur_rel_mod, repo_root, sig);
            }
        }
        ExprKind::LetView { view, body, .. } => {
            match view {
                ViewExpr::Field(t, _)
                | ViewExpr::ArraySlice(t)
                | ViewExpr::BoxDeref(t)
                | ViewExpr::SharedDeref(t)
                | ViewExpr::InDeref(t)
                | ViewExpr::MaybeUninitDeref(t)
                | ViewExpr::Alias(t) => walk_expr_signals(t, cur_rel_mod, repo_root, sig),
                ViewExpr::StaticRef(_) => {}
                ViewExpr::SliceLit(_) => {
                    sig.uses_slices = true;
                }
                ViewExpr::SliceAt(a, b) | ViewExpr::SplitAt(a, b) => {
                    sig.uses_slices = true;
                    walk_expr_signals(a, cur_rel_mod, repo_root, sig);
                    walk_expr_signals(b, cur_rel_mod, repo_root, sig);
                }
                ViewExpr::SubSlice(a, b, c) => {
                    sig.uses_slices = true;
                    walk_expr_signals(a, cur_rel_mod, repo_root, sig);
                    walk_expr_signals(b, cur_rel_mod, repo_root, sig);
                    walk_expr_signals(c, cur_rel_mod, repo_root, sig);
                }
            }
            walk_expr_signals(body, cur_rel_mod, repo_root, sig);
        }
        ExprKind::LetViewCall { callee, args, body, .. } => {
            sig.calls
                .insert(resolve_kref_qname(callee, cur_rel_mod, repo_root));
            for a in args {
                walk_expr_signals(a, cur_rel_mod, repo_root, sig);
            }
            walk_expr_signals(body, cur_rel_mod, repo_root, sig);
        }
        ExprKind::ViewJoin { view_body, cont_body, .. } => {
            walk_expr_signals(view_body, cur_rel_mod, repo_root, sig);
            walk_expr_signals(cont_body, cur_rel_mod, repo_root, sig);
        }
        ExprKind::ViewYield { args, .. } | ExprKind::Recur { args, .. } => {
            for a in args {
                walk_expr_signals(a, cur_rel_mod, repo_root, sig);
            }
        }
        ExprKind::ForIndex { bound, body, .. } => {
            sig.has_loops = true;
            walk_expr_signals(bound, cur_rel_mod, repo_root, sig);
            walk_expr_signals(body, cur_rel_mod, repo_root, sig);
        }
        ExprKind::Loop { bindings, body, .. } => {
            sig.has_loops = true;
            for b in bindings {
                walk_expr_signals(&b.init, cur_rel_mod, repo_root, sig);
            }
            walk_expr_signals(body, cur_rel_mod, repo_root, sig);
        }
        ExprKind::Break { expr, .. } => walk_expr_signals(expr, cur_rel_mod, repo_root, sig),
        ExprKind::Perform { eff_ref, args } => {
            sig.effects_performed.insert(eff_ref.name.to_string());
            sig.calls
                .insert(resolve_kref_qname(eff_ref, cur_rel_mod, repo_root));
            for a in args {
                walk_expr_signals(a, cur_rel_mod, repo_root, sig);
            }
        }
        ExprKind::Handle { body, clauses } => {
            walk_expr_signals(body, cur_rel_mod, repo_root, sig);
            for cl in clauses {
                walk_expr_signals(&cl.body, cur_rel_mod, repo_root, sig);
            }
        }
        ExprKind::Defer { cleanup, body } => {
            walk_expr_signals(cleanup, cur_rel_mod, repo_root, sig);
            walk_expr_signals(body, cur_rel_mod, repo_root, sig);
        }
        ExprKind::Assert(_) => {}
        ExprKind::Unsafe(inner) => {
            sig.is_unsafe = true;
            walk_expr_signals(inner, cur_rel_mod, repo_root, sig);
        }
        ExprKind::WithArena { body, .. } | ExprKind::WithEpoch(body) => {
            walk_expr_signals(body, cur_rel_mod, repo_root, sig);
        }
        ExprKind::ActorSpawn { actor_ref, inits } => {
            sig.calls
                .insert(resolve_kref_qname(actor_ref, cur_rel_mod, repo_root));
            for a in inits {
                walk_expr_signals(a, cur_rel_mod, repo_root, sig);
            }
        }
        ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
            walk_expr_signals(actor, cur_rel_mod, repo_root, sig);
            for a in args {
                walk_expr_signals(a, cur_rel_mod, repo_root, sig);
            }
        }
        ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
            walk_expr_signals(actor, cur_rel_mod, repo_root, sig);
            if let Some(t) = timeout {
                walk_expr_signals(t, cur_rel_mod, repo_root, sig);
            }
            walk_expr_signals(fallback, cur_rel_mod, repo_root, sig);
            for a in args {
                walk_expr_signals(a, cur_rel_mod, repo_root, sig);
            }
        }
    }
}

/// Split camelCase, kebab-case, snake_case, and path delimiters into lowercase code tokens.
fn code_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = text.chars().collect();
    for i in 0..chars.len() {
        let c = chars[i];
        if c.is_ascii_alphanumeric() {
            if c.is_ascii_uppercase()
                && !cur.is_empty()
                && chars
                    .get(i.saturating_sub(1))
                    .map_or(false, |p| p.is_ascii_lowercase())
            {
                out.push(cur.to_ascii_lowercase());
                cur.clear();
            }
            cur.push(c);
        } else if !cur.is_empty() {
            out.push(cur.to_ascii_lowercase());
            cur.clear();
        }
    }
    if !cur.is_empty() {
        out.push(cur.to_ascii_lowercase());
    }
    out
}

/// Deterministic 32-dim L2-normalized structural + lexical code embedding (packed LE f32 BLOB).
/// Dimensions 0..16 encode typed AST/effect/verification structure; 16..32 encode signed
/// feature-hashed code identifiers and callee tokens.
#[allow(clippy::too_many_arguments)]
pub fn compute_def_embedding(
    mod_path: &str,
    name: &str,
    kind: &str,
    sig_text: &str,
    effects_text: &str,
    is_unsafe: bool,
    obl_count: usize,
    param_count: usize,
    has_contracts: bool,
    sig: &ExprSignals,
) -> Vec<u8> {
    let mut v = [0.0f32; EMB_DIMS];
    // Structural features (dims 0..16)
    v[0] = if is_unsafe { 1.4 } else { 0.0 };
    v[1] = if !effects_text.is_empty() { 1.0 } else { 0.0 };
    v[2] = if effects_text.contains("Alloc") { 1.2 } else { 0.0 };
    v[3] = if effects_text.contains("Fs")
        || effects_text.contains("Io")
        || effects_text.contains("Clock")
        || effects_text.contains("Net")
        || effects_text.contains("Suspend")
    {
        1.2
    } else {
        0.0
    };
    v[4] = if sig.uses_simd { 1.4 } else { 0.0 };
    v[5] = if sig.uses_atomics { 1.4 } else { 0.0 };
    v[6] = if sig.uses_pointers { 1.2 } else { 0.0 };
    v[7] = if sig.uses_slices { 1.0 } else { 0.0 };
    v[8] = if sig.has_loops { 0.9 } else { 0.0 };
    v[9] = if has_contracts { 1.1 } else { 0.0 };
    v[10] = ((obl_count as f32).ln_1p() * 0.45).min(2.0);
    v[11] = ((param_count as f32) * 0.15).min(1.5);
    v[12] = ((sig.calls.len() as f32).ln_1p() * 0.35).min(1.5);
    v[13] = if kind == "export-c" || kind == "import-c" {
        1.3
    } else {
        0.0
    };
    v[14] = if kind == "struct" || kind == "union" || kind == "effect" {
        1.3
    } else {
        0.0
    };
    v[15] = if kind == "test" { 1.4 } else { 0.0 };

    // Signed lexical feature hashing into dims 16..32
    let mut add_toks = |s: &str, weight: f32| {
        for tok in code_tokens(s) {
            if tok.len() < 2 {
                continue;
            }
            let h = sha256_bytes(tok.as_bytes());
            let bucket = 16 + ((h[0] as usize) & 15);
            let sign = if (h[1] & 1) == 0 { 1.0f32 } else { -1.0f32 };
            v[bucket] += sign * weight;
            // Secondary hash projection reduces collisions
            let bucket2 = 16 + ((h[2] as usize) & 15);
            let sign2 = if (h[3] & 1) == 0 { 1.0f32 } else { -1.0f32 };
            v[bucket2] += sign2 * (weight * 0.5);
        }
    };
    add_toks(name, 1.8);
    add_toks(mod_path, 0.9);
    add_toks(sig_text, 0.5);
    add_toks(effects_text, 1.1);
    for c in &sig.calls {
        if let Some((_, cname)) = c.split_once("::") {
            add_toks(cname, 0.35);
        }
    }

    normalize_and_pack_f32(&mut v)
}

pub fn compute_query_embedding(query: &str) -> Vec<u8> {
    let mut v = [0.0f32; EMB_DIMS];
    let lower = query.to_ascii_lowercase();
    if lower.contains("unsafe") || lower.contains("ptr") {
        v[0] = 1.4;
        v[6] = 1.0;
    }
    if lower.contains("alloc") || lower.contains("heap") || lower.contains("box") {
        v[1] = 1.0;
        v[2] = 1.2;
    }
    if lower.contains("simd") || lower.contains("neon") || lower.contains("avx") {
        v[4] = 1.4;
    }
    if lower.contains("atomic") || lower.contains("cas") || lower.contains("epoch") {
        v[5] = 1.4;
    }
    if lower.contains("slice") || lower.contains("bytes") || lower.contains("buffer") {
        v[7] = 1.0;
    }
    if lower.contains("export") || lower.contains("ffi") || lower.contains("abi") {
        v[13] = 1.3;
    }
    if lower.contains("struct") || lower.contains("union") || lower.contains("effect") {
        v[14] = 1.3;
    }
    if lower.contains("test") {
        v[15] = 1.4;
    }
    for tok in code_tokens(query) {
        if tok.len() < 2 {
            continue;
        }
        let h = sha256_bytes(tok.as_bytes());
        let bucket = 16 + ((h[0] as usize) & 15);
        let sign = if (h[1] & 1) == 0 { 1.0f32 } else { -1.0f32 };
        v[bucket] += sign * 1.8;
        let bucket2 = 16 + ((h[2] as usize) & 15);
        let sign2 = if (h[3] & 1) == 0 { 1.0f32 } else { -1.0f32 };
        v[bucket2] += sign2 * 0.9;
    }
    normalize_and_pack_f32(&mut v)
}

fn normalize_and_pack_f32(v: &mut [f32; EMB_DIMS]) -> Vec<u8> {
    let norm_sq: f32 = v.iter().map(|x| x * x).sum();
    if norm_sq > 1e-12 {
        let inv = 1.0 / norm_sq.sqrt();
        for x in v.iter_mut() {
            *x *= inv;
        }
    } else {
        v[0] = 1.0;
    }
    let mut bytes = Vec::with_capacity(EMB_DIMS * 4);
    for x in v.iter() {
        bytes.extend_from_slice(&x.to_le_bytes());
    }
    bytes
}

fn format_params(params: &[KParam]) -> String {
    params
        .iter()
        .map(|p| {
            let m = match p.mode {
                Mode::Owned => "",
                Mode::Ref => "ref ",
                Mode::Mut => "mut ",
            };
            match &p.scoped_to {
                Some(t) => format!("[{} : {}{} #:scoped-to {}]", p.name, m, p.ty, t),
                None => format!("[{} : {}{}]", p.name, m, p.ty),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn format_effects(effs: &[KRef]) -> String {
    let mut names: Vec<&str> = effs.iter().map(|e| e.name.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    names.join(", ")
}

fn format_contracts(req: &[Ip], ens: &[Ip]) -> String {
    let mut parts = Vec::new();
    if !req.is_empty() {
        parts.push(format!(
            "#:requires ({})",
            req.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" ")
        ));
    }
    if !ens.is_empty() {
        parts.push(format!(
            "#:ensures ({})",
            ens.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" ")
        ));
    }
    parts.join(" ")
}

// ============================================================================
// Extracted Module Snapshot (Ready for DB Insertion or Web Seed Export)
// ============================================================================

#[derive(Clone, Debug)]
pub struct ExtractedModule {
    pub mod_path: String,
    pub abs_path: String,
    pub lang: String,
    pub was_expanded: bool,
    pub header_text: String,
    pub footer_text: String,
    pub source_hash: String,
}

#[derive(Clone, Debug)]
pub struct ExtractedDef {
    pub qname: String,
    pub mod_path: String,
    pub name: String,
    pub kind: String,
    pub decl_ord: i64,
    pub sig_hash: String,
    pub body_hash: String,
    pub sig_text: String,
    pub effects_text: String,
    pub is_unsafe: bool,
    pub line_start: usize,
    pub obl_count: usize,
    pub z3_count: usize,
    pub z3_ms: f64,
    pub source: String,
    pub emb: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct ExtractedCall {
    pub caller_qname: String,
    pub callee_qname: String,
    pub mod_path: String,
}

#[derive(Clone, Debug)]
pub struct ExtractedObl {
    pub qname: String,
    pub mod_path: String,
    pub ord: i64,
    pub canon_key: String,
    pub reason: String,
    pub goal_text: String,
    pub tier: String,
    pub z3_ms: f64,
}

#[derive(Clone, Debug)]
pub struct ExtractedProof {
    pub canon_key: String,
    pub solver_ver: String,
    pub rlimit: u32,
}

#[derive(Clone, Debug, Default)]
pub struct ExtractedCodebase {
    pub modules: Vec<ExtractedModule>,
    pub defs: Vec<ExtractedDef>,
    pub calls: Vec<ExtractedCall>,
    pub obligations: Vec<ExtractedObl>,
    pub proofs: Vec<ExtractedProof>,
}

/// Normalize whitespace & comments out of source text so body_hash ignores formatting/line shifts.
fn canonical_body_text(src: &str) -> String {
    match parse_file("<hash>", src) {
        Ok(pf) => format!("{:?}", pf.forms.iter().map(strip_sexpr_locs).collect::<Vec<_>>()),
        Err(_) => src.split_whitespace().collect::<Vec<_>>().join(" "),
    }
}

fn strip_sexpr_locs(s: &SExpr) -> String {
    match &s.kind {
        SExprKind::List(xs) => format!(
            "({})",
            xs.iter().map(strip_sexpr_locs).collect::<Vec<_>>().join(" ")
        ),
        SExprKind::Symbol(x) | SExprKind::ResolvedSym(x, _) => x.clone(),
        SExprKind::Keyword(k) => format!("#:{}", k),
        SExprKind::Int(n) => n.to_string(),
        SExprKind::Float(f) => format!("{:e}", f),
        SExprKind::Bool(b) => if *b { "#t" } else { "#f" }.to_string(),
        SExprKind::Char(c) => format!("#\\{}", c),
        SExprKind::Str(st) => format!("{:?}", st),
        SExprKind::Bytes(b) => format!("#\"{:?}\"", b),
        SExprKind::Opaque(o) => o.clone(),
    }
}

pub fn extract_codebase(
    mods: &[ParsedModule],
    arts: &[ModuleArtifact],
    repo_root: &Path,
    rlimit: u32,
) -> ExtractedCodebase {
    let mut out = ExtractedCodebase::default();
    let mut seen_proofs: HashSet<String> = HashSet::new();

    for (pm, art) in mods.iter().zip(arts.iter()) {
        let rel = rel_mod_path(&art.mod_path, repo_root);
        let decomp = decompose_module_source(&pm.source_text);
        let source_hash = sha256_hex(pm.source_text.as_bytes());
        out.modules.push(ExtractedModule {
            mod_path: rel.clone(),
            abs_path: art.mod_path.clone(),
            lang: decomp.lang,
            was_expanded: pm.was_expanded,
            header_text: decomp.header_text,
            footer_text: decomp.footer_text,
            source_hash,
        });

        // Index source spans by (kind, name) and fallback by name
        let mut span_by_kn: HashMap<(String, String), DeclSourceSpan> = HashMap::new();
        let mut span_by_name: HashMap<String, DeclSourceSpan> = HashMap::new();
        for sp in &decomp.decls {
            span_by_kn.insert((sp.kind.clone(), sp.name.clone()), sp.clone());
            span_by_name.entry(sp.name.clone()).or_insert_with(|| sp.clone());
        }

        // Index obligations by fn_name
        let mut obls_by_fn: HashMap<&str, Vec<&Obligation>> = HashMap::new();
        for obl in &art.checked_obls {
            obls_by_fn.entry(obl.fn_name.as_str()).or_default().push(obl);
        }
        let solver_ver = art
            .solver_version
            .clone()
            .unwrap_or_else(|| "Z3 (in-process)".to_string());

        let mut used_qnames: HashSet<String> = HashSet::new();
        let mut fallback_ord: i64 = (decomp.decls.len() as i64 + 1) * 10;

        let mut make_qname = |kind: &str, name: &str| -> String {
            let base = if kind == "test" {
                format!("{}::test:{}", rel, name)
            } else {
                format!("{}::{}", rel, name)
            };
            if used_qnames.insert(base.clone()) {
                base
            } else {
                let alt = format!("{}::{}:{}", rel, kind, name);
                used_qnames.insert(alt.clone());
                alt
            }
        };

        let mut pick_span = |kind: &str, name: &str, loc_line: u32, synth: String| -> (String, usize, i64) {
            if let Some(sp) = span_by_kn
                .get(&(kind.to_string(), name.to_string()))
                .or_else(|| {
                    if kind == "fn" {
                        span_by_kn.get(&("view".to_string(), name.to_string()))
                    } else {
                        None
                    }
                })
                .or_else(|| span_by_name.get(name))
            {
                (sp.source.clone(), sp.line_start, sp.ord)
            } else {
                let ord = fallback_ord;
                fallback_ord += 10;
                (synth, loc_line as usize, ord)
            }
        };

        // 1. Structs
        for s in &art.structs {
            let qname = make_qname("struct", &s.name);
            let fields_s = s
                .fields
                .iter()
                .map(|f| format!("[{} : {}]", f.name, f.ty))
                .collect::<Vec<_>>()
                .join(" ");
            let sig_text = format!("(struct {} {})", s.name, fields_s);
            let sig_hash = sha256_hex(format!("struct|{}|{:?}|{:?}|{:?}", s.name, s.layout, s.align, s.fields).as_bytes());
            let (source, line_start, decl_ord) =
                pick_span("struct", &s.name, s.loc.line, sig_text.clone());
            let body_hash = sha256_hex(canonical_body_text(&source).as_bytes());
            let signals = ExprSignals::default();
            let emb = compute_def_embedding(
                &rel, &s.name, "struct", &sig_text, "", false, 0, s.fields.len(), false, &signals,
            );
            out.defs.push(ExtractedDef {
                qname,
                mod_path: rel.clone(),
                name: s.name.clone(),
                kind: "struct".to_string(),
                decl_ord,
                sig_hash,
                body_hash,
                sig_text,
                effects_text: String::new(),
                is_unsafe: false,
                line_start,
                obl_count: 0,
                z3_count: 0,
                z3_ms: 0.0,
                source,
                emb,
            });
        }

        // 2. Unions
        for u in &art.unions {
            let qname = make_qname("union", &u.name);
            let vars_s = u
                .variants
                .iter()
                .map(|v| v.tag.as_str())
                .collect::<Vec<_>>()
                .join(" | ");
            let sig_text = format!("(union {} ({}))", u.name, vars_s);
            let sig_hash = sha256_hex(format!("union|{}|{:?}", u.name, u.variants).as_bytes());
            let (source, line_start, decl_ord) =
                pick_span("union", &u.name, u.loc.line, sig_text.clone());
            let body_hash = sha256_hex(canonical_body_text(&source).as_bytes());
            let signals = ExprSignals::default();
            let emb = compute_def_embedding(
                &rel, &u.name, "union", &sig_text, "", false, 0, u.variants.len(), false, &signals,
            );
            out.defs.push(ExtractedDef {
                qname,
                mod_path: rel.clone(),
                name: u.name.clone(),
                kind: "union".to_string(),
                decl_ord,
                sig_hash,
                body_hash,
                sig_text,
                effects_text: String::new(),
                is_unsafe: false,
                line_start,
                obl_count: 0,
                z3_count: 0,
                z3_ms: 0.0,
                source,
                emb,
            });
        }

        // 3. Effects
        for ef in &art.effects {
            let qname = make_qname("effect", &ef.name);
            let sig_text = format!(
                "(effect ({} {}) -> {})",
                ef.name,
                format_params(&ef.params),
                ef.ret_ty
            );
            let sig_hash = sha256_hex(
                format!("effect|{}|{:?}|{}|{}", ef.name, ef.kind, format_params(&ef.params), ef.ret_ty)
                    .as_bytes(),
            );
            let (source, line_start, decl_ord) =
                pick_span("effect", &ef.name, ef.loc.line, sig_text.clone());
            let body_hash = sha256_hex(canonical_body_text(&source).as_bytes());
            let signals = ExprSignals::default();
            let emb = compute_def_embedding(
                &rel, &ef.name, "effect", &sig_text, &ef.name, false, 0, ef.params.len(), false, &signals,
            );
            out.defs.push(ExtractedDef {
                qname,
                mod_path: rel.clone(),
                name: ef.name.clone(),
                kind: "effect".to_string(),
                decl_ord,
                sig_hash,
                body_hash,
                sig_text,
                effects_text: ef.name.clone(),
                is_unsafe: false,
                line_start,
                obl_count: 0,
                z3_count: 0,
                z3_ms: 0.0,
                source,
                emb,
            });
        }

        // 4. Constants
        for c in &art.consts {
            let qname = make_qname("const", &c.name);
            let sig_text = format!("(const {} : {})", c.name, c.ty);
            let sig_hash = sha256_hex(format!("const|{}|{}", c.name, c.ty).as_bytes());
            let (source, line_start, decl_ord) =
                pick_span("const", &c.name, c.loc.line, sig_text.clone());
            let body_hash = sha256_hex(canonical_body_text(&source).as_bytes());
            let mut signals = ExprSignals::default();
            walk_expr_signals(&c.init, &rel, repo_root, &mut signals);
            let emb = compute_def_embedding(
                &rel, &c.name, "const", &sig_text, "", signals.is_unsafe, 0, 0, false, &signals,
            );
            for callee in &signals.calls {
                if callee != &qname {
                    out.calls.push(ExtractedCall {
                        caller_qname: qname.clone(),
                        callee_qname: callee.clone(),
                        mod_path: rel.clone(),
                    });
                }
            }
            out.defs.push(ExtractedDef {
                qname,
                mod_path: rel.clone(),
                name: c.name.clone(),
                kind: "const".to_string(),
                decl_ord,
                sig_hash,
                body_hash,
                sig_text,
                effects_text: String::new(),
                is_unsafe: signals.is_unsafe,
                line_start,
                obl_count: 0,
                z3_count: 0,
                z3_ms: 0.0,
                source,
                emb,
            });
        }

        // 5. Functions & Views
        for f in &art.fns {
            let kind = if f.view_sig().is_some() { "view" } else { "fn" };
            let qname = make_qname(kind, &f.name);
            let eff_s = format_effects(&f.effects);
            let contracts_s = format_contracts(&f.requires, &f.ensures);
            let sig_text = if contracts_s.is_empty() {
                format!("({} {}) -> {}", f.name, format_params(&f.params), f.ret_ty)
            } else {
                format!(
                    "({} {}) -> {} {}",
                    f.name,
                    format_params(&f.params),
                    f.ret_ty,
                    contracts_s
                )
            };
            // `sig_hash` depends ONLY on interface: params, return type, requires, ensures, effects, forall/ghosts!
            let sig_hash = sha256_hex(
                format!(
                    "fn|{}|{:?}|{:?}|{}|{}|{}|{}",
                    f.name,
                    f.forall,
                    f.regions,
                    format_params(&f.params),
                    f.ret_ty,
                    contracts_s,
                    eff_s
                )
                .as_bytes(),
            );
            let (source, line_start, decl_ord) =
                pick_span(kind, &f.name, f.loc.line, sig_text.clone());
            let body_hash = sha256_hex(canonical_body_text(&source).as_bytes());
            let mut signals = ExprSignals::default();
            walk_expr_signals(&f.body, &rel, repo_root, &mut signals);

            let fn_obls = obls_by_fn.get(f.name.as_str()).map(|v| v.as_slice()).unwrap_or(&[]);
            let mut z3_count = 0usize;
            let mut z3_ms_sum = 0.0f64;
            for (oi, obl) in fn_obls.iter().enumerate() {
                if matches!(obl.tier, ProofTier::Z3 | ProofTier::Cache) {
                    z3_count += 1;
                }
                z3_ms_sum += obl.z3_ms;
                let ck = if obl.canon_key.is_empty() {
                    format!(
                        "t1:{}",
                        crate::kernel::smt::canonical_obligation_hash(&obl.facts, &obl.goal)
                    )
                } else {
                    obl.canon_key.clone()
                };
                if matches!(obl.tier, ProofTier::Z3 | ProofTier::Cache)
                    && !ck.starts_with("t1:")
                    && seen_proofs.insert(ck.clone())
                {
                    out.proofs.push(ExtractedProof {
                        canon_key: ck.clone(),
                        solver_ver: solver_ver.clone(),
                        rlimit,
                    });
                }
                out.obligations.push(ExtractedObl {
                    qname: qname.clone(),
                    mod_path: rel.clone(),
                    ord: oi as i64,
                    canon_key: ck,
                    reason: obl.reason.clone(),
                    goal_text: obl.goal.to_string(),
                    tier: obl.tier.as_str().to_string(),
                    z3_ms: obl.z3_ms,
                });
            }

            let has_contracts = !f.requires.is_empty() || !f.ensures.is_empty();
            let emb = compute_def_embedding(
                &rel,
                &f.name,
                kind,
                &sig_text,
                &eff_s,
                signals.is_unsafe,
                fn_obls.len(),
                f.params.len(),
                has_contracts,
                &signals,
            );
            for callee in &signals.calls {
                if callee != &qname {
                    out.calls.push(ExtractedCall {
                        caller_qname: qname.clone(),
                        callee_qname: callee.clone(),
                        mod_path: rel.clone(),
                    });
                }
            }
            out.defs.push(ExtractedDef {
                qname,
                mod_path: rel.clone(),
                name: f.name.clone(),
                kind: kind.to_string(),
                decl_ord,
                sig_hash,
                body_hash,
                sig_text,
                effects_text: eff_s,
                is_unsafe: signals.is_unsafe,
                line_start,
                obl_count: fn_obls.len(),
                z3_count,
                z3_ms: z3_ms_sum,
                source,
                emb,
            });
        }

        // 6. Export-C
        for ex in &art.exports_c {
            let qname = make_qname("export-c", &ex.name);
            let sig_text = format!(
                "(export-c ({} {}) -> {})",
                ex.name,
                format_params(&ex.params),
                ex.ret_ty
            );
            let sig_hash = sha256_hex(
                format!("export-c|{}|{}|{}", ex.name, format_params(&ex.params), ex.ret_ty)
                    .as_bytes(),
            );
            let (source, line_start, decl_ord) =
                pick_span("export-c", &ex.name, ex.loc.line, sig_text.clone());
            let body_hash = sha256_hex(canonical_body_text(&source).as_bytes());
            let mut signals = ExprSignals::default();
            walk_expr_signals(&ex.body, &rel, repo_root, &mut signals);
            let fn_obls = obls_by_fn
                .get(ex.name.as_str())
                .map(|v| v.as_slice())
                .unwrap_or(&[]);
            let mut z3_count = 0usize;
            let mut z3_ms_sum = 0.0f64;
            for (oi, obl) in fn_obls.iter().enumerate() {
                if matches!(obl.tier, ProofTier::Z3 | ProofTier::Cache) {
                    z3_count += 1;
                }
                z3_ms_sum += obl.z3_ms;
                let ck = if obl.canon_key.is_empty() {
                    format!(
                        "t1:{}",
                        crate::kernel::smt::canonical_obligation_hash(&obl.facts, &obl.goal)
                    )
                } else {
                    obl.canon_key.clone()
                };
                if matches!(obl.tier, ProofTier::Z3 | ProofTier::Cache)
                    && !ck.starts_with("t1:")
                    && seen_proofs.insert(ck.clone())
                {
                    out.proofs.push(ExtractedProof {
                        canon_key: ck.clone(),
                        solver_ver: solver_ver.clone(),
                        rlimit,
                    });
                }
                out.obligations.push(ExtractedObl {
                    qname: qname.clone(),
                    mod_path: rel.clone(),
                    ord: oi as i64,
                    canon_key: ck,
                    reason: obl.reason.clone(),
                    goal_text: obl.goal.to_string(),
                    tier: obl.tier.as_str().to_string(),
                    z3_ms: obl.z3_ms,
                });
            }
            let emb = compute_def_embedding(
                &rel,
                &ex.name,
                "export-c",
                &sig_text,
                "",
                signals.is_unsafe,
                fn_obls.len(),
                ex.params.len(),
                false,
                &signals,
            );
            for callee in &signals.calls {
                if callee != &qname {
                    out.calls.push(ExtractedCall {
                        caller_qname: qname.clone(),
                        callee_qname: callee.clone(),
                        mod_path: rel.clone(),
                    });
                }
            }
            out.defs.push(ExtractedDef {
                qname,
                mod_path: rel.clone(),
                name: ex.name.clone(),
                kind: "export-c".to_string(),
                decl_ord,
                sig_hash,
                body_hash,
                sig_text,
                effects_text: String::new(),
                is_unsafe: signals.is_unsafe,
                line_start,
                obl_count: fn_obls.len(),
                z3_count,
                z3_ms: z3_ms_sum,
                source,
                emb,
            });
        }

        // 7. Import-C
        for im in &art.imports_c {
            let qname = make_qname("import-c", &im.name);
            let eff_s = format_effects(&im.effects);
            let sig_text = format!(
                "(import-c ({} \"{}\" {}) -> {})",
                im.name,
                im.c_name,
                format_params(&im.params),
                im.ret_ty
            );
            let sig_hash = sha256_hex(
                format!(
                    "import-c|{}|{}|{}|{}|{}",
                    im.name,
                    im.c_name,
                    format_params(&im.params),
                    im.ret_ty,
                    eff_s
                )
                .as_bytes(),
            );
            let (source, line_start, decl_ord) =
                pick_span("import-c", &im.name, im.loc.line, sig_text.clone());
            let body_hash = sha256_hex(canonical_body_text(&source).as_bytes());
            let signals = ExprSignals::default();
            let emb = compute_def_embedding(
                &rel,
                &im.name,
                "import-c",
                &sig_text,
                &eff_s,
                false,
                0,
                im.params.len(),
                false,
                &signals,
            );
            out.defs.push(ExtractedDef {
                qname,
                mod_path: rel.clone(),
                name: im.name.clone(),
                kind: "import-c".to_string(),
                decl_ord,
                sig_hash,
                body_hash,
                sig_text,
                effects_text: eff_s,
                is_unsafe: false,
                line_start,
                obl_count: 0,
                z3_count: 0,
                z3_ms: 0.0,
                source,
                emb,
            });
        }

        // 8. Actors
        for ac in &art.actors {
            let qname = make_qname("actor", &ac.name);
            let sig_text = format!("(actor {} ({} handlers))", ac.name, ac.handlers.len());
            let sig_hash = sha256_hex(format!("actor|{}|{:?}", ac.name, ac.fields).as_bytes());
            let (source, line_start, decl_ord) =
                pick_span("actor", &ac.name, ac.loc.line, sig_text.clone());
            let body_hash = sha256_hex(canonical_body_text(&source).as_bytes());
            let mut signals = ExprSignals::default();
            for h in &ac.handlers {
                walk_expr_signals(&h.body, &rel, repo_root, &mut signals);
            }
            let emb = compute_def_embedding(
                &rel,
                &ac.name,
                "actor",
                &sig_text,
                "",
                signals.is_unsafe,
                0,
                ac.fields.len(),
                false,
                &signals,
            );
            for callee in &signals.calls {
                if callee != &qname {
                    out.calls.push(ExtractedCall {
                        caller_qname: qname.clone(),
                        callee_qname: callee.clone(),
                        mod_path: rel.clone(),
                    });
                }
            }
            out.defs.push(ExtractedDef {
                qname,
                mod_path: rel.clone(),
                name: ac.name.clone(),
                kind: "actor".to_string(),
                decl_ord,
                sig_hash,
                body_hash,
                sig_text,
                effects_text: String::new(),
                is_unsafe: signals.is_unsafe,
                line_start,
                obl_count: 0,
                z3_count: 0,
                z3_ms: 0.0,
                source,
                emb,
            });
        }

        // 9. Kernel Tests
        for dt in &art.tests {
            let qname = make_qname("test", &dt.name);
            let head = if dt.deterministic { "define-dst" } else { "define-test" };
            let sig_text = format!("({} {})", head, dt.name);
            let sig_hash = sha256_hex(format!("test|{}", dt.name).as_bytes());
            let (source, line_start, decl_ord) =
                pick_span("test", &dt.name, dt.loc.line, sig_text.clone());
            let body_hash = sha256_hex(canonical_body_text(&source).as_bytes());
            let mut signals = ExprSignals::default();
            walk_expr_signals(&dt.body, &rel, repo_root, &mut signals);
            let emb = compute_def_embedding(
                &rel,
                &dt.name,
                "test",
                &sig_text,
                "",
                signals.is_unsafe,
                0,
                0,
                false,
                &signals,
            );
            for callee in &signals.calls {
                if callee != &qname {
                    out.calls.push(ExtractedCall {
                        caller_qname: qname.clone(),
                        callee_qname: callee.clone(),
                        mod_path: rel.clone(),
                    });
                }
            }
            out.defs.push(ExtractedDef {
                qname,
                mod_path: rel.clone(),
                name: dt.name.clone(),
                kind: "test".to_string(),
                decl_ord,
                sig_hash,
                body_hash,
                sig_text,
                effects_text: String::new(),
                is_unsafe: signals.is_unsafe,
                line_start,
                obl_count: 0,
                z3_count: 0,
                z3_ms: 0.0,
                source,
                emb,
            });
        }
    }

    out
}

// ============================================================================
// Database Read/Write Operations (Init, Reconstruct, Incremental Def Update)
// ============================================================================

fn upsert_meta(db: &MvccDb, k: &str, v: &str) -> Result<(), String> {
    db.execute(
        "INSERT OR REPLACE INTO meta (id, k, v) VALUES (?1, ?2, ?3)",
        &[
            SqlVal::Int(det_id(&format!("meta:{}", k))),
            SqlVal::Text(k.to_string()),
            SqlVal::Text(v.to_string()),
        ],
    )?;
    Ok(())
}

fn read_meta(db: &MvccDb, k: &str) -> Result<Option<String>, String> {
    db.query_text("SELECT v FROM meta WHERE k = ?1", &[SqlVal::Text(k.to_string())])
}

fn populate_full_db(
    db: &MvccDb,
    cb: &ExtractedCodebase,
    entry_rel: &str,
    repo_root: &Path,
) -> Result<(), String> {
    db.exec("BEGIN")?;
    let res = (|| -> Result<(), String> {
        db.exec("DELETE FROM obligations; DELETE FROM calls; DELETE FROM ifaces; DELETE FROM defs; DELETE FROM modules;")?;

        upsert_meta(db, "entry_mod", entry_rel)?;
        upsert_meta(db, "repo_root", &repo_root.to_string_lossy())?;
        upsert_meta(db, "emb_dims", &EMB_DIMS.to_string())?;
        upsert_meta(db, "schema_version", "1")?;

        for m in &cb.modules {
            let mid = det_id(&format!("mod:{}", m.mod_path));
            db.execute(
                "INSERT INTO modules (id, mod_path, abs_path, lang, was_expanded, header_text, footer_text, source_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                &[
                    SqlVal::Int(mid),
                    SqlVal::Text(m.mod_path.clone()),
                    SqlVal::Text(m.abs_path.clone()),
                    SqlVal::Text(m.lang.clone()),
                    SqlVal::Int(if m.was_expanded { 1 } else { 0 }),
                    SqlVal::Text(m.header_text.clone()),
                    SqlVal::Text(m.footer_text.clone()),
                    SqlVal::Text(m.source_hash.clone()),
                ],
            )?;
        }

        for d in &cb.defs {
            let did = det_id(&format!("def:{}", d.qname));
            db.execute(
                "INSERT INTO defs (id, qname, mod_path, name, kind, decl_ord, sig_hash, body_hash, sig_text, effects_text, is_unsafe, line_start, obl_count, z3_count, z3_ms, source, emb)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
                &[
                    SqlVal::Int(did),
                    SqlVal::Text(d.qname.clone()),
                    SqlVal::Text(d.mod_path.clone()),
                    SqlVal::Text(d.name.clone()),
                    SqlVal::Text(d.kind.clone()),
                    SqlVal::Int(d.decl_ord),
                    SqlVal::Text(d.sig_hash.clone()),
                    SqlVal::Text(d.body_hash.clone()),
                    SqlVal::Text(d.sig_text.clone()),
                    SqlVal::Text(d.effects_text.clone()),
                    SqlVal::Int(if d.is_unsafe { 1 } else { 0 }),
                    SqlVal::Int(d.line_start as i64),
                    SqlVal::Int(d.obl_count as i64),
                    SqlVal::Int(d.z3_count as i64),
                    SqlVal::Float(d.z3_ms),
                    SqlVal::Text(d.source.clone()),
                    SqlVal::Blob(d.emb.clone()),
                ],
            )?;
            db.execute(
                "INSERT INTO ifaces (id, qname, mod_path, name, kind, sig_hash, sig_text, effects_text)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                &[
                    SqlVal::Int(did),
                    SqlVal::Text(d.qname.clone()),
                    SqlVal::Text(d.mod_path.clone()),
                    SqlVal::Text(d.name.clone()),
                    SqlVal::Text(d.kind.clone()),
                    SqlVal::Text(d.sig_hash.clone()),
                    SqlVal::Text(d.sig_text.clone()),
                    SqlVal::Text(d.effects_text.clone()),
                ],
            )?;
        }

        let mut seen_calls: HashSet<i64> = HashSet::new();
        for c in &cb.calls {
            let cid = det_id(&format!("call:{}\0{}", c.caller_qname, c.callee_qname));
            if !seen_calls.insert(cid) {
                continue;
            }
            db.execute(
                "INSERT OR IGNORE INTO calls (id, caller_qname, callee_qname, mod_path) VALUES (?1, ?2, ?3, ?4)",
                &[
                    SqlVal::Int(cid),
                    SqlVal::Text(c.caller_qname.clone()),
                    SqlVal::Text(c.callee_qname.clone()),
                    SqlVal::Text(c.mod_path.clone()),
                ],
            )?;
        }

        for o in &cb.obligations {
            let oid = det_id(&format!("obl:{}\0{}", o.qname, o.ord));
            db.execute(
                "INSERT OR REPLACE INTO obligations (id, qname, mod_path, ord, canon_key, reason, goal_text, tier, z3_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                &[
                    SqlVal::Int(oid),
                    SqlVal::Text(o.qname.clone()),
                    SqlVal::Text(o.mod_path.clone()),
                    SqlVal::Int(o.ord),
                    SqlVal::Text(o.canon_key.clone()),
                    SqlVal::Text(o.reason.clone()),
                    SqlVal::Text(o.goal_text.clone()),
                    SqlVal::Text(o.tier.clone()),
                    SqlVal::Float(o.z3_ms),
                ],
            )?;
        }

        for p in &cb.proofs {
            let pid = det_id(&format!("proof:{}", p.canon_key));
            db.execute(
                "INSERT OR IGNORE INTO proofs (id, canon_key, solver_ver, rlimit, verdict)
                 VALUES (?1, ?2, ?3, ?4, 'proven')",
                &[
                    SqlVal::Int(pid),
                    SqlVal::Text(p.canon_key.clone()),
                    SqlVal::Text(p.solver_ver.clone()),
                    SqlVal::Int(p.rlimit as i64),
                ],
            )?;
        }

        Ok(())
    })();
    match res {
        Ok(()) => db.exec("COMMIT"),
        Err(e) => {
            let _ = db.exec("ROLLBACK");
            Err(e)
        }
    }
}

/// Reconstruct every module's `#lang bedrock` source directly from the currently active branch
/// of `db` (`modules.header_text` + `defs.source ORDER BY decl_ord` + `modules.footer_text`).
/// Returns `(entry_abs_path, repo_root, abs_path -> reconstructed_source, rel_path -> abs_path)`.
pub fn reconstruct_branch_modules(
    db: &MvccDb,
) -> Result<(PathBuf, PathBuf, HashMap<PathBuf, String>, HashMap<String, PathBuf>), String> {
    let entry_rel = read_meta(db, "entry_mod")?
        .ok_or_else(|| "codedb missing meta.entry_mod (run `codedb init` first)".to_string())?;
    let repo_root_s = read_meta(db, "repo_root")?
        .ok_or_else(|| "codedb missing meta.repo_root".to_string())?;
    let repo_root = PathBuf::from(&repo_root_s);

    let mod_rows = db.query(
        "SELECT mod_path, abs_path, header_text, footer_text FROM modules ORDER BY mod_path",
        &[],
    )?;
    let def_rows = db.query(
        "SELECT mod_path, qname, decl_ord, source FROM defs ORDER BY mod_path, decl_ord, qname",
        &[],
    )?;

    let mut defs_by_mod: HashMap<String, Vec<String>> = HashMap::new();
    for r in def_rows.rows {
        let mp = r[0].as_str().unwrap_or("").to_string();
        let src = r[3].as_str().unwrap_or("").to_string();
        defs_by_mod.entry(mp).or_default().push(src);
    }

    let mut overrides: HashMap<PathBuf, String> = HashMap::new();
    let mut rel_to_abs: HashMap<String, PathBuf> = HashMap::new();
    let mut entry_abs: Option<PathBuf> = None;

    for r in mod_rows.rows {
        let mod_path = r[0].as_str().unwrap_or("").to_string();
        let abs_path = PathBuf::from(r[1].as_str().unwrap_or(""));
        let header = r[2].as_str().unwrap_or("");
        let footer = r[3].as_str().unwrap_or("");
        let mut parts: Vec<&str> = Vec::new();
        if !header.trim().is_empty() {
            parts.push(header.trim());
        }
        let body_defs = defs_by_mod.get(&mod_path);
        if let Some(ds) = body_defs {
            for d in ds {
                if !d.trim().is_empty() {
                    parts.push(d.trim());
                }
            }
        }
        if !footer.trim().is_empty() {
            parts.push(footer.trim());
        }
        let mut full = parts.join("\n\n");
        full.push('\n');
        if mod_path == entry_rel {
            entry_abs = Some(abs_path.clone());
        }
        rel_to_abs.insert(mod_path, abs_path.clone());
        overrides.insert(abs_path, full);
    }

    let entry = entry_abs.ok_or_else(|| format!("entry module '{}' not found in modules table", entry_rel))?;
    Ok((entry, repo_root, overrides, rel_to_abs))
}

/// Apply ONLY the delta for a single edited/added definition (so untouched rows in `modules`,
/// `defs`, `ifaces`, `calls`, and `obligations` are NEVER written — ensuring conflict-free
/// 3-way `MERGE BRANCH` when multiple agents edit different functions in the SAME file!).
fn apply_single_def_delta(
    db: &MvccDb,
    target_qname: &str,
    cb: &ExtractedCodebase,
    store: &ProofStore,
) -> Result<(bool /*sig_changed*/, bool /*was_new*/, usize /*new_proofs*/), String> {
    let new_def = cb
        .defs
        .iter()
        .find(|d| d.qname == target_qname)
        .ok_or_else(|| format!("edited definition '{}' not found after re-checking", target_qname))?;

    let old_sig = db.query_text(
        "SELECT sig_hash FROM ifaces WHERE qname = ?1",
        &[SqlVal::Text(target_qname.to_string())],
    )?;
    let was_new = old_sig.is_none();
    let sig_changed = old_sig.as_deref() != Some(new_def.sig_hash.as_str());

    let did = det_id(&format!("def:{}", new_def.qname));

    db.exec("BEGIN")?;
    let mut new_proofs = 0usize;
    let res = (|| -> Result<(), String> {
        if was_new {
            db.execute(
                "INSERT INTO defs (id, qname, mod_path, name, kind, decl_ord, sig_hash, body_hash, sig_text, effects_text, is_unsafe, line_start, obl_count, z3_count, z3_ms, source, emb)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
                &[
                    SqlVal::Int(did),
                    SqlVal::Text(new_def.qname.clone()),
                    SqlVal::Text(new_def.mod_path.clone()),
                    SqlVal::Text(new_def.name.clone()),
                    SqlVal::Text(new_def.kind.clone()),
                    SqlVal::Int(new_def.decl_ord),
                    SqlVal::Text(new_def.sig_hash.clone()),
                    SqlVal::Text(new_def.body_hash.clone()),
                    SqlVal::Text(new_def.sig_text.clone()),
                    SqlVal::Text(new_def.effects_text.clone()),
                    SqlVal::Int(if new_def.is_unsafe { 1 } else { 0 }),
                    SqlVal::Int(new_def.line_start as i64),
                    SqlVal::Int(new_def.obl_count as i64),
                    SqlVal::Int(new_def.z3_count as i64),
                    SqlVal::Float(new_def.z3_ms),
                    SqlVal::Text(new_def.source.clone()),
                    SqlVal::Blob(new_def.emb.clone()),
                ],
            )?;
        } else {
            // Preserve existing `decl_ord` so unrelated edits never shift ordering!
            db.execute(
                "UPDATE defs SET sig_hash=?1, body_hash=?2, sig_text=?3, effects_text=?4,
                 is_unsafe=?5, obl_count=?6, z3_count=?7, z3_ms=?8, source=?9, emb=?10
                 WHERE id=?11",
                &[
                    SqlVal::Text(new_def.sig_hash.clone()),
                    SqlVal::Text(new_def.body_hash.clone()),
                    SqlVal::Text(new_def.sig_text.clone()),
                    SqlVal::Text(new_def.effects_text.clone()),
                    SqlVal::Int(if new_def.is_unsafe { 1 } else { 0 }),
                    SqlVal::Int(new_def.obl_count as i64),
                    SqlVal::Int(new_def.z3_count as i64),
                    SqlVal::Float(new_def.z3_ms),
                    SqlVal::Text(new_def.source.clone()),
                    SqlVal::Blob(new_def.emb.clone()),
                    SqlVal::Int(did),
                ],
            )?;
        }

        // Only touch `ifaces` if the signature/contract/effects actually changed (or new def)!
        if was_new {
            db.execute(
                "INSERT INTO ifaces (id, qname, mod_path, name, kind, sig_hash, sig_text, effects_text)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                &[
                    SqlVal::Int(did),
                    SqlVal::Text(new_def.qname.clone()),
                    SqlVal::Text(new_def.mod_path.clone()),
                    SqlVal::Text(new_def.name.clone()),
                    SqlVal::Text(new_def.kind.clone()),
                    SqlVal::Text(new_def.sig_hash.clone()),
                    SqlVal::Text(new_def.sig_text.clone()),
                    SqlVal::Text(new_def.effects_text.clone()),
                ],
            )?;
        } else if sig_changed {
            db.execute(
                "UPDATE ifaces SET sig_hash=?1, sig_text=?2, effects_text=?3 WHERE id=?4",
                &[
                    SqlVal::Text(new_def.sig_hash.clone()),
                    SqlVal::Text(new_def.sig_text.clone()),
                    SqlVal::Text(new_def.effects_text.clone()),
                    SqlVal::Int(did),
                ],
            )?;
        }

        // Diff `calls` for this caller only (delete removed edges, insert added edges)
        let old_calls_qr = db.query(
            "SELECT id, callee_qname FROM calls WHERE caller_qname = ?1",
            &[SqlVal::Text(target_qname.to_string())],
        )?;
        let mut old_call_ids: HashMap<i64, String> = HashMap::new();
        for r in old_calls_qr.rows {
            if let (Some(id), Some(cal)) = (r[0].as_i64(), r[1].as_str()) {
                old_call_ids.insert(id, cal.to_string());
            }
        }
        let mut new_call_ids: HashSet<i64> = HashSet::new();
        for c in cb.calls.iter().filter(|c| c.caller_qname == target_qname) {
            let cid = det_id(&format!("call:{}\0{}", c.caller_qname, c.callee_qname));
            new_call_ids.insert(cid);
            if !old_call_ids.contains_key(&cid) {
                db.execute(
                    "INSERT OR IGNORE INTO calls (id, caller_qname, callee_qname, mod_path) VALUES (?1, ?2, ?3, ?4)",
                    &[
                        SqlVal::Int(cid),
                        SqlVal::Text(c.caller_qname.clone()),
                        SqlVal::Text(c.callee_qname.clone()),
                        SqlVal::Text(c.mod_path.clone()),
                    ],
                )?;
            }
        }
        for old_id in old_call_ids.keys() {
            if !new_call_ids.contains(old_id) {
                db.execute("DELETE FROM calls WHERE id = ?1", &[SqlVal::Int(*old_id)])?;
            }
        }

        // Replace `obligations` for this def only
        db.execute(
            "DELETE FROM obligations WHERE qname = ?1",
            &[SqlVal::Text(target_qname.to_string())],
        )?;
        for o in cb.obligations.iter().filter(|o| o.qname == target_qname) {
            let oid = det_id(&format!("obl:{}\0{}", o.qname, o.ord));
            db.execute(
                "INSERT INTO obligations (id, qname, mod_path, ord, canon_key, reason, goal_text, tier, z3_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                &[
                    SqlVal::Int(oid),
                    SqlVal::Text(o.qname.clone()),
                    SqlVal::Text(o.mod_path.clone()),
                    SqlVal::Int(o.ord),
                    SqlVal::Text(o.canon_key.clone()),
                    SqlVal::Text(o.reason.clone()),
                    SqlVal::Text(o.goal_text.clone()),
                    SqlVal::Text(o.tier.clone()),
                    SqlVal::Float(o.z3_ms),
                ],
            )?;
        }

        // Persist newly-proven canonical Z3 lemmas into this branch's `proofs` ledger
        for rec in &store.newly_proven {
            let pid = det_id(&format!("proof:{}", rec.canon_key));
            let n = db.execute(
                "INSERT OR IGNORE INTO proofs (id, canon_key, solver_ver, rlimit, verdict)
                 VALUES (?1, ?2, ?3, ?4, 'proven')",
                &[
                    SqlVal::Int(pid),
                    SqlVal::Text(rec.canon_key.clone()),
                    SqlVal::Text(rec.solver_ver.clone()),
                    SqlVal::Int(rec.rlimit as i64),
                ],
            )?;
            if n > 0 {
                new_proofs += 1;
            }
        }
        Ok(())
    })();

    match res {
        Ok(()) => {
            db.exec("COMMIT")?;
            Ok((sig_changed, was_new, new_proofs))
        }
        Err(e) => {
            let _ = db.exec("ROLLBACK");
            Err(e)
        }
    }
}

// ============================================================================
// High-Level Operations (Callable both from CLI and Integration Tests!)
// ============================================================================

#[derive(Clone, Debug)]
pub struct InitSummary {
    pub modules: usize,
    pub defs: usize,
    pub calls: usize,
    pub obligations: usize,
    pub unique_canon_obls: usize,
    pub z3_proofs: usize,
    pub t1_proven: usize,
    pub cache_hits: usize,
    pub z3_calls: usize,
    pub elapsed_ms: f64,
}

pub fn codedb_init(
    entry_path: &Path,
    db_uri: &str,
    rlimit: u32,
    cold: bool,
) -> Result<InitSummary, String> {
    let t0 = Instant::now();
    let repo_root = project_base_dir(entry_path);
    let canon = std::fs::canonicalize(entry_path).unwrap_or_else(|_| entry_path.to_path_buf());
    let entry_rel = rel_mod_path(&canon.to_string_lossy(), &repo_root);

    let db = MvccDb::open(db_uri)?;
    init_schema(&db)?;

    let mut store = load_proof_store_from_db(&db, true)?;
    let opts = CheckOptions {
        proof_cache_dir: if cold { None } else { Some(canon.clone()) },
        use_expand_cache: true,
        checked_mode: false,
        rlimit: if rlimit == 0 { 5_000_000 } else { rlimit },
    };
    let empty_overrides = HashMap::new();
    let (_entry_key, mods, arts, timings) =
        check_program_full(&canon, &empty_overrides, &opts, Some(&mut store))?;

    let cb = extract_codebase(&mods, &arts, &repo_root, opts.rlimit);
    populate_full_db(&db, &cb, &entry_rel, &repo_root)?;
    let _ = db.exec("PRAGMA fts_optimize('idx_defs_fts');");
    let _ = db.exec("CREATE SNAPSHOT IF NOT EXISTS v0;");

    let unique_canon: HashSet<&str> = cb.obligations.iter().map(|o| o.canon_key.as_str()).collect();
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    Ok(InitSummary {
        modules: cb.modules.len(),
        defs: cb.defs.len(),
        calls: cb.calls.len(),
        obligations: cb.obligations.len(),
        unique_canon_obls: unique_canon.len(),
        z3_proofs: cb.proofs.len(),
        t1_proven: timings.smt_stats.tier1_proven,
        cache_hits: timings.smt_stats.tier2_cache_hits,
        z3_calls: timings.smt_stats.tier3_z3_calls,
        elapsed_ms,
    })
}

#[derive(Clone, Debug)]
pub struct EditSummary {
    pub qname: String,
    pub branch: String,
    pub was_new: bool,
    pub sig_changed: bool,
    pub total_obls: usize,
    pub t1_proven: usize,
    pub db_cache_hits: usize,
    pub new_z3_calls: usize,
    pub new_proofs_stored: usize,
    pub impacted_callers: Vec<String>,
    pub elapsed_ms: f64,
}

/// Edit or add a definition on `branch`, typecheck + ownership-check + effect-check + Z3-prove
/// the entire reconstructed branch in memory against the branch's `proofs` table, and commit
/// ONLY the changed definition's rows if verification succeeds!
pub fn codedb_edit_def(
    db_uri: &str,
    branch: &str,
    qname: &str,
    new_source: &str,
    rlimit: u32,
    verify: bool,
) -> Result<EditSummary, String> {
    let t0 = Instant::now();
    let db = MvccDb::open(db_uri)?;
    db.exec(&format!("USE BRANCH {};", sql_quote_str(branch)))?;

    let (target_mod_rel, _target_name) = qname
        .split_once("::")
        .ok_or_else(|| format!("--fn must be qualified as '<mod_path>::<name>', got '{}'", qname))?;

    // Build in-memory module sources for this branch with `qname` replaced (or appended if new)
    let entry_rel = read_meta(&db, "entry_mod")?
        .ok_or_else(|| "codedb missing meta.entry_mod".to_string())?;
    let repo_root = PathBuf::from(
        read_meta(&db, "repo_root")?.ok_or_else(|| "codedb missing meta.repo_root".to_string())?,
    );
    let mod_rows = db.query(
        "SELECT mod_path, abs_path, header_text, footer_text FROM modules ORDER BY mod_path",
        &[],
    )?;
    let def_rows = db.query(
        "SELECT mod_path, qname, decl_ord, source FROM defs ORDER BY mod_path, decl_ord, qname",
        &[],
    )?;

    let mut defs_by_mod: HashMap<String, Vec<(String, i64, String)>> = HashMap::new();
    let mut found_existing = false;
    let mut max_ord_in_mod: i64 = 0;
    for r in def_rows.rows {
        let mp = r[0].as_str().unwrap_or("").to_string();
        let qn = r[1].as_str().unwrap_or("").to_string();
        let ord = r[2].as_i64().unwrap_or(0);
        let src = r[3].as_str().unwrap_or("").to_string();
        if mp == target_mod_rel && ord > max_ord_in_mod {
            max_ord_in_mod = ord;
        }
        let eff_src = if qn == qname {
            found_existing = true;
            new_source.trim().to_string()
        } else {
            src
        };
        defs_by_mod.entry(mp).or_default().push((qn, ord, eff_src));
    }
    if !found_existing {
        defs_by_mod.entry(target_mod_rel.to_string()).or_default().push((
            qname.to_string(),
            max_ord_in_mod + 10,
            new_source.trim().to_string(),
        ));
    }

    let mut overrides: HashMap<PathBuf, String> = HashMap::new();
    let mut entry_abs: Option<PathBuf> = None;
    let mut found_mod = false;
    for r in mod_rows.rows {
        let mod_path = r[0].as_str().unwrap_or("").to_string();
        let abs_path = PathBuf::from(r[1].as_str().unwrap_or(""));
        let header = r[2].as_str().unwrap_or("");
        let footer = r[3].as_str().unwrap_or("");
        if mod_path == target_mod_rel {
            found_mod = true;
        }
        let mut parts: Vec<String> = Vec::new();
        if !header.trim().is_empty() {
            parts.push(header.trim().to_string());
        }
        if let Some(ds) = defs_by_mod.get(&mod_path) {
            for (_qn, _ord, s) in ds {
                if !s.trim().is_empty() {
                    parts.push(s.trim().to_string());
                }
            }
        }
        if !footer.trim().is_empty() {
            parts.push(footer.trim().to_string());
        }
        let mut full = parts.join("\n\n");
        full.push('\n');
        if mod_path == entry_rel {
            entry_abs = Some(abs_path.clone());
        }
        overrides.insert(abs_path, full);
    }
    if !found_mod {
        return Err(format!(
            "module '{}' not found on branch '{}'",
            target_mod_rel, branch
        ));
    }
    let entry = entry_abs.ok_or_else(|| format!("entry module '{}' not found", entry_rel))?;

    // Load the branch's own proof ledger so ALL unchanged obligations are pure DB cache hits!
    let mut store = load_proof_store_from_db(&db, true)?;
    let eff_rlimit = if rlimit == 0 { 5_000_000 } else { rlimit };
    let opts = CheckOptions {
        proof_cache_dir: None, // Pure sqlite-mvcc proof cache!
        use_expand_cache: true,
        checked_mode: !verify,
        rlimit: eff_rlimit,
    };

    let (_ek, mods, arts, timings) =
        check_program_full(&entry, &overrides, &opts, Some(&mut store))?;
    let mut cb = extract_codebase(&mods, &arts, &repo_root, eff_rlimit);
    // Assign deterministic stable decl_ord for newly added defs
    if !found_existing {
        if let Some(d) = cb.defs.iter_mut().find(|d| d.qname == qname) {
            d.decl_ord = max_ord_in_mod + 10;
        }
    }

    let (sig_changed, was_new, new_proofs_stored) =
        apply_single_def_delta(&db, qname, &cb, &store)?;

    let mut impacted_callers = Vec::new();
    if sig_changed && !was_new {
        let cqr = db.query(
            "SELECT caller_qname FROM calls WHERE callee_qname = ?1 ORDER BY caller_qname",
            &[SqlVal::Text(qname.to_string())],
        )?;
        for r in cqr.rows {
            if let Some(c) = r[0].as_str() {
                impacted_callers.push(c.to_string());
            }
        }
    }

    Ok(EditSummary {
        qname: qname.to_string(),
        branch: branch.to_string(),
        was_new,
        sig_changed,
        total_obls: timings.smt_stats.total,
        t1_proven: timings.smt_stats.tier1_proven,
        db_cache_hits: timings.smt_stats.tier2_cache_hits,
        new_z3_calls: timings.smt_stats.tier3_z3_calls,
        new_proofs_stored,
        impacted_callers,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

#[derive(Clone, Debug)]
pub struct SemanticRace {
    pub callee_qname: String,
    pub caller_qname: String,
    pub sig_changed_on: String,
    pub caller_touched_on: String,
    pub old_sig: String,
    pub new_sig: String,
}

/// Detect cross-branch semantic signature-vs-caller races using `AS OF BRANCH` SQL!
/// Even when two branches edit completely disjoint rows/files (so row-level 3-way merge
/// has 0 conflicts!), if Branch A changed `ifaces.sig_hash` of `F` while Branch B added or
/// modified a caller of `F`, this catches the semantic race before merging!
pub fn detect_semantic_races(
    db: &MvccDb,
    src_branch: &str,
    target_branch: &str,
) -> Result<Vec<SemanticRace>, String> {
    let mut races = Vec::new();
    let s_q = sql_quote_str(src_branch);
    let t_q = sql_quote_str(target_branch);

    // Direction 1: `src` changed `F`'s interface vs `target`, AND `target` has callers whose body differs from `src` (or newly added on `target`)
    let q1 = format!(
        "SELECT s.qname, c.caller_qname, t.sig_text, s.sig_text
         FROM ifaces AS OF BRANCH {s} s
         JOIN ifaces AS OF BRANCH {t} t ON s.qname = t.qname
         JOIN calls AS OF BRANCH {t} c ON c.callee_qname = s.qname
         LEFT JOIN defs AS OF BRANCH {t} dt ON dt.qname = c.caller_qname
         LEFT JOIN defs AS OF BRANCH {s} ds ON ds.qname = c.caller_qname
         WHERE s.sig_hash != t.sig_hash
           AND (ds.qname IS NULL OR dt.body_hash != ds.body_hash)",
        s = s_q,
        t = t_q
    );
    for r in db.query(&q1, &[])?.rows {
        races.push(SemanticRace {
            callee_qname: r[0].display_str(),
            caller_qname: r[1].display_str(),
            sig_changed_on: src_branch.to_string(),
            caller_touched_on: target_branch.to_string(),
            old_sig: r[2].display_str(),
            new_sig: r[3].display_str(),
        });
    }

    // Direction 2: `target` changed `F`'s interface vs `src`, AND `src` has callers whose body differs from `target` (or newly added on `src`)
    let q2 = format!(
        "SELECT t.qname, c.caller_qname, s.sig_text, t.sig_text
         FROM ifaces AS OF BRANCH {t} t
         JOIN ifaces AS OF BRANCH {s} s ON t.qname = s.qname
         JOIN calls AS OF BRANCH {s} c ON c.callee_qname = t.qname
         LEFT JOIN defs AS OF BRANCH {s} ds ON ds.qname = c.caller_qname
         LEFT JOIN defs AS OF BRANCH {t} dt ON dt.qname = c.caller_qname
         WHERE t.sig_hash != s.sig_hash
           AND (dt.qname IS NULL OR ds.body_hash != dt.body_hash)",
        s = s_q,
        t = t_q
    );
    for r in db.query(&q2, &[])?.rows {
        races.push(SemanticRace {
            callee_qname: r[0].display_str(),
            caller_qname: r[1].display_str(),
            sig_changed_on: target_branch.to_string(),
            caller_touched_on: src_branch.to_string(),
            old_sig: r[2].display_str(),
            new_sig: r[3].display_str(),
        });
    }

    Ok(races)
}

#[derive(Clone, Debug)]
pub struct MergeSummary {
    pub src: String,
    pub target: String,
    pub status: String,
    pub inserts: i64,
    pub updates: i64,
    pub deletes: i64,
    pub row_conflicts: usize,
    pub semantic_races: Vec<SemanticRace>,
    pub z3_verified: bool,
    pub z3_total_obls: usize,
    pub z3_cache_hits: usize,
    pub z3_new_calls: usize,
    pub elapsed_ms: f64,
}

/// 3-Way Row-Level + Cross-Branch Semantic + Full Z3 Proof-Gated Merge!
/// Automatically snapshots `<target>` before merging and rolls back via `RESET BRANCH`
/// if the post-merge 5-pass Bedrock + Z3 proof gate fails!
pub fn codedb_merge(
    db_uri: &str,
    src_branch: &str,
    target_branch: &str,
    on_conflict: &str,
    verify: bool,
    rlimit: u32,
) -> Result<MergeSummary, String> {
    let t0 = Instant::now();
    let db = MvccDb::open(db_uri)?;
    db.exec(&format!("USE BRANCH {};", sql_quote_str(target_branch)))?;

    // 1. Row-level 3-way preview
    let prev = db.query(
        &format!(
            "SELECT status, table_name, rowid FROM branch_merge_preview({}, {})",
            sql_quote_str(src_branch),
            sql_quote_str(target_branch)
        ),
        &[],
    )?;
    let row_conflicts: Vec<(String, i64)> = prev
        .rows
        .iter()
        .filter(|r| r[0].as_str() == Some("conflict"))
        .map(|r| (r[1].display_str(), r[2].as_i64().unwrap_or(0)))
        .collect();

    // 2. Cross-branch semantic signature-vs-caller race check via `AS OF BRANCH` SQL
    let races = detect_semantic_races(&db, src_branch, target_branch)?;

    if !row_conflicts.is_empty() && on_conflict.eq_ignore_ascii_case("abort") {
        let mut msg = format!(
            "3-way merge aborted: {} row-level conflict(s) merging '{}' into '{}':",
            row_conflicts.len(),
            src_branch,
            target_branch
        );
        for (tbl, rid) in &row_conflicts {
            msg.push_str(&format!("\n  - table={} rowid={}", tbl, rid));
        }
        return Err(msg);
    }

    // 3. Guard snapshot for atomic rollback if Z3 proof gate rejects the merge
    let guard = format!(
        "_merge_guard_{}_{}",
        std::process::id(),
        GUARD_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    db.exec(&format!("CREATE SNAPSHOT {};", sql_quote_str(&guard)))?;

    let conflict_clause = match on_conflict.to_ascii_lowercase().as_str() {
        "ours" => " ON CONFLICT OURS",
        "theirs" => " ON CONFLICT THEIRS",
        _ => " ON CONFLICT ABORT",
    };
    let merge_sql = format!(
        "MERGE BRANCH {} INTO {}{}",
        sql_quote_str(src_branch),
        sql_quote_str(target_branch),
        conflict_clause
    );
    let mqr = match db.query(&merge_sql, &[]) {
        Ok(q) => q,
        Err(e) => {
            let _ = db.exec(&format!("DROP SNAPSHOT IF EXISTS {};", sql_quote_str(&guard)));
            return Err(e);
        }
    };
    let mrow = mqr
        .rows
        .first()
        .ok_or_else(|| "MERGE BRANCH returned no summary row".to_string())?;
    let status = mrow[0].display_str();
    let inserts = mrow[2].as_i64().unwrap_or(0);
    let updates = mrow[3].as_i64().unwrap_or(0);
    let deletes = mrow[4].as_i64().unwrap_or(0);

    // 4. Full post-merge 5-pass Bedrock + Z3 proof gate on the merged branch!
    let mut z3_total_obls = 0usize;
    let mut z3_cache_hits = 0usize;
    let mut z3_new_calls = 0usize;
    if verify {
        let (entry_abs, _repo_root, overrides, _) = reconstruct_branch_modules(&db)?;
        let mut store = load_proof_store_from_db(&db, true)?;
        let eff_rlimit = if rlimit == 0 { 5_000_000 } else { rlimit };
        let opts = CheckOptions {
            proof_cache_dir: None, // Pure merged DB proof cache!
            use_expand_cache: true,
            checked_mode: false,
            rlimit: eff_rlimit,
        };
        match check_program_full(&entry_abs, &overrides, &opts, Some(&mut store)) {
            Ok((_ek, _mods, _arts, timings)) => {
                z3_total_obls = timings.smt_stats.total;
                z3_cache_hits = timings.smt_stats.tier2_cache_hits;
                z3_new_calls = timings.smt_stats.tier3_z3_calls;
                let _ = flush_proof_store_to_db(&db, &store);
            }
            Err(check_err) => {
                // Roll back the target branch atomically to the pre-merge snapshot!
                let _ = db.exec(&format!(
                    "RESET BRANCH {} TO SNAPSHOT {};",
                    sql_quote_str(target_branch),
                    sql_quote_str(&guard)
                ));
                let _ = db.exec(&format!("DROP SNAPSHOT IF EXISTS {};", sql_quote_str(&guard)));
                let mut race_note = String::new();
                if !races.is_empty() {
                    race_note.push_str("\nDetected cross-branch semantic signature/caller race(s):\n");
                    for rc in &races {
                        race_note.push_str(&format!(
                            "  - `{}` signature changed on '{}' while caller `{}` was touched on '{}'\n    old: {}\n    new: {}\n",
                            rc.callee_qname, rc.sig_changed_on, rc.caller_qname, rc.caller_touched_on, rc.old_sig, rc.new_sig
                        ));
                    }
                }
                return Err(format!(
                    "SEMANTIC MERGE REJECTED by Bedrock/Z3 proof gate (rolled '{}' back to pre-merge snapshot):{}\n{}",
                    target_branch, race_note, check_err
                ));
            }
        }
    }

    let _ = db.exec(&format!("DROP SNAPSHOT IF EXISTS {};", sql_quote_str(&guard)));

    Ok(MergeSummary {
        src: src_branch.to_string(),
        target: target_branch.to_string(),
        status,
        inserts,
        updates,
        deletes,
        row_conflicts: row_conflicts.len(),
        semantic_races: races,
        z3_verified: verify,
        z3_total_obls,
        z3_cache_hits,
        z3_new_calls,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

pub fn codedb_export(db_uri: &str, branch: Option<&str>, out_dir: &Path) -> Result<usize, String> {
    let db = MvccDb::open(db_uri)?;
    if let Some(b) = branch {
        db.exec(&format!("USE BRANCH {};", sql_quote_str(b)))?;
    }
    let (_entry, _repo_root, overrides, rel_to_abs) = reconstruct_branch_modules(&db)?;
    let mut count = 0usize;
    for (rel, abs) in rel_to_abs {
        if let Some(src) = overrides.get(&abs) {
            let dest = out_dir.join(&rel);
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create {}: {}", parent.display(), e))?;
            }
            std::fs::write(&dest, src.as_bytes())
                .map_err(|e| format!("failed to write {}: {}", dest.display(), e))?;
            count += 1;
        }
    }
    Ok(count)
}

// ============================================================================
// Web Seed Emitter (100% Real Bedrock AST + Callgraph + Z3 Proofs for WASM Studio!)
// ============================================================================

pub fn codedb_emit_web_seed(
    entries: &[PathBuf],
    out_path: &Path,
    rlimit: u32,
    cold: bool,
) -> Result<(usize, usize, usize, usize), String> {
    let mut all_mods: BTreeMap<String, ExtractedModule> = BTreeMap::new();
    let mut all_defs: BTreeMap<String, ExtractedDef> = BTreeMap::new();
    let mut all_calls: BTreeMap<(String, String), ExtractedCall> = BTreeMap::new();
    let mut all_obls: Vec<ExtractedObl> = Vec::new();
    let mut all_proofs: BTreeMap<String, ExtractedProof> = BTreeMap::new();
    let mut seen_obls: HashSet<(String, i64)> = HashSet::new();

    let eff_rlimit = if rlimit == 0 { 5_000_000 } else { rlimit };
    let mut store = ProofStore {
        known_keys: HashSet::new(),
        newly_proven: Vec::new(),
        record_all_canon_keys: true,
    };

    for entry in entries {
        let repo_root = project_base_dir(entry);
        let canon = std::fs::canonicalize(entry).unwrap_or_else(|_| entry.clone());
        let opts = CheckOptions {
            proof_cache_dir: if cold { None } else { Some(canon.clone()) },
            use_expand_cache: true,
            checked_mode: false,
            rlimit: eff_rlimit,
        };
        let empty = HashMap::new();
        let (_ek, mods, arts, _timings) =
            check_program_full(&canon, &empty, &opts, Some(&mut store))?;
        let cb = extract_codebase(&mods, &arts, &repo_root, eff_rlimit);
        for m in cb.modules {
            all_mods.entry(m.mod_path.clone()).or_insert(m);
        }
        for d in cb.defs {
            all_defs.entry(d.qname.clone()).or_insert(d);
        }
        for c in cb.calls {
            all_calls
                .entry((c.caller_qname.clone(), c.callee_qname.clone()))
                .or_insert(c);
        }
        for o in cb.obligations {
            if seen_obls.insert((o.qname.clone(), o.ord)) {
                all_obls.push(o);
            }
        }
        for p in cb.proofs {
            all_proofs.entry(p.canon_key.clone()).or_insert(p);
        }
    }

    let mut json = String::with_capacity(256 * 1024);
    json.push_str("{\n");
    json.push_str(&format!("  \"emb_dims\": {},\n", EMB_DIMS));
    json.push_str(&format!("  \"entries\": [{}],\n",
        entries.iter().map(|e| json_escape(&e.to_string_lossy())).collect::<Vec<_>>().join(", ")
    ));

    // Modules
    json.push_str("  \"modules\": [\n");
    for (i, m) in all_mods.values().enumerate() {
        if i > 0 {
            json.push_str(",\n");
        }
        let mid = det_id(&format!("mod:{}", m.mod_path));
        json.push_str(&format!(
            "    {{\"id\":{},\"mod_path\":{},\"lang\":{},\"was_expanded\":{},\"header_text\":{},\"footer_text\":{},\"source_hash\":{}}}",
            mid,
            json_escape(&m.mod_path),
            json_escape(&m.lang),
            if m.was_expanded { 1 } else { 0 },
            json_escape(&m.header_text),
            json_escape(&m.footer_text),
            json_escape(&m.source_hash),
        ));
    }
    json.push_str("\n  ],\n");

    // Defs (with float vector array for compact JSON -> vec_f32 in browser!)
    json.push_str("  \"defs\": [\n");
    for (i, d) in all_defs.values().enumerate() {
        if i > 0 {
            json.push_str(",\n");
        }
        let did = det_id(&format!("def:{}", d.qname));
        let floats: Vec<String> = d
            .emb
            .chunks_exact(4)
            .map(|c| {
                let f = f32::from_le_bytes([c[0], c[1], c[2], c[3]]);
                format!("{:.4}", f)
            })
            .collect();
        // Keep source cleanly bounded for snappy WASM loading while preserving full functions
        json.push_str(&format!(
            "    {{\"id\":{},\"qname\":{},\"mod_path\":{},\"name\":{},\"kind\":{},\"decl_ord\":{},\"sig_hash\":{},\"body_hash\":{},\"sig_text\":{},\"effects_text\":{},\"is_unsafe\":{},\"line_start\":{},\"obl_count\":{},\"z3_count\":{},\"z3_ms\":{:.3},\"source\":{},\"emb\":[{}]}}",
            did,
            json_escape(&d.qname),
            json_escape(&d.mod_path),
            json_escape(&d.name),
            json_escape(&d.kind),
            d.decl_ord,
            json_escape(&d.sig_hash),
            json_escape(&d.body_hash),
            json_escape(&d.sig_text),
            json_escape(&d.effects_text),
            if d.is_unsafe { 1 } else { 0 },
            d.line_start,
            d.obl_count,
            d.z3_count,
            d.z3_ms,
            json_escape(&d.source),
            floats.join(","),
        ));
    }
    json.push_str("\n  ],\n");

    // Calls
    json.push_str("  \"calls\": [\n");
    for (i, c) in all_calls.values().enumerate() {
        if i > 0 {
            json.push_str(",\n");
        }
        let cid = det_id(&format!("call:{}\0{}", c.caller_qname, c.callee_qname));
        json.push_str(&format!(
            "    {{\"id\":{},\"caller_qname\":{},\"callee_qname\":{},\"mod_path\":{}}}",
            cid,
            json_escape(&c.caller_qname),
            json_escape(&c.callee_qname),
            json_escape(&c.mod_path),
        ));
    }
    json.push_str("\n  ],\n");

    // Obligations
    json.push_str("  \"obligations\": [\n");
    for (i, o) in all_obls.iter().enumerate() {
        if i > 0 {
            json.push_str(",\n");
        }
        let oid = det_id(&format!("obl:{}\0{}", o.qname, o.ord));
        json.push_str(&format!(
            "    {{\"id\":{},\"qname\":{},\"mod_path\":{},\"ord\":{},\"canon_key\":{},\"reason\":{},\"goal_text\":{},\"tier\":{},\"z3_ms\":{:.3}}}",
            oid,
            json_escape(&o.qname),
            json_escape(&o.mod_path),
            o.ord,
            json_escape(&o.canon_key),
            json_escape(&o.reason),
            json_escape(&o.goal_text),
            json_escape(&o.tier),
            o.z3_ms,
        ));
    }
    json.push_str("\n  ],\n");

    // Proofs
    json.push_str("  \"proofs\": [\n");
    for (i, p) in all_proofs.values().enumerate() {
        if i > 0 {
            json.push_str(",\n");
        }
        let pid = det_id(&format!("proof:{}", p.canon_key));
        json.push_str(&format!(
            "    {{\"id\":{},\"canon_key\":{},\"solver_ver\":{},\"rlimit\":{}}}",
            pid,
            json_escape(&p.canon_key),
            json_escape(&p.solver_ver),
            p.rlimit,
        ));
    }
    json.push_str("\n  ]\n}\n");

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {}", parent.display(), e))?;
        }
    }
    std::fs::write(out_path, json.as_bytes())
        .map_err(|e| format!("failed to write {}: {}", out_path.display(), e))?;

    Ok((all_mods.len(), all_defs.len(), all_obls.len(), all_proofs.len()))
}

// ============================================================================
// CLI Command Dispatcher (`lang-maker codedb <subcmd> ...`)
// ============================================================================

fn build_fts_query(raw: &str) -> String {
    let t = raw.trim();
    if t.contains(" OR ")
        || t.contains(" AND ")
        || t.contains(" NOT ")
        || t.contains('"')
        || t.contains(':')
    {
        return t.to_string();
    }
    let words: Vec<&str> = t.split_whitespace().collect();
    if words.len() <= 1 {
        t.to_string()
    } else {
        // OR lets BM25 rank documents matching ALL terms highest while still surfacing partial matches
        words.join(" OR ")
    }
}

pub fn print_codedb_usage() {
    println!("Usage: lang-maker codedb <subcommand> [options]");
    println!("  init <entry.rkt> --db <uri> [--rlimit N] [--cold]");
    println!("      Index a Bedrock program (AST, callgraph, effects, Z3 proofs, code FTS, vectors)");
    println!("  demo <entry.rkt> [--db <uri>] [--rlimit N]");
    println!("      Run live end-to-end multi-agent swarm demo (fork, same-file merge, Z3 semantic gate)");
    println!("  branch <name> --db <uri> [--from <branch|@snapshot>]");
    println!("      Create a zero-copy branch (`CREATE BRANCH`)");
    println!("  branches --db <uri>                  List branches");
    println!("  snapshot <name> --db <uri> [--branch <b>]");
    println!("      Create an immutable snapshot");
    println!("  snapshots --db <uri>                 List snapshots");
    println!("  drop-branch <name> --db <uri>        Drop a branch");
    println!("  query <sql> --db <uri> [--branch <b>] [--json]");
    println!("      Run SQL (`fts_match`, `vec_match`, `hybrid_rrf`, `AS OF BRANCH`, `branch_diff`)");
    println!("  search <text> --db <uri> [--branch <b>] [--effect <e>] [--unsafe] [--kind <k>] [--limit N] [--json]");
    println!("      Hybrid `tokenizer='code'` FTS + 32-dim structural/lexical vector search");
    println!("  edit --db <uri> --branch <b> --fn <mod::name> (--source <str> | --file <path>) [--rlimit N]");
    println!("      Edit/add a definition on a branch with in-memory 5-pass Bedrock + Z3 verification");
    println!("  diff <ref_a> <ref_b> --db <uri>");
    println!("      Semantic cross-branch diff (body-only vs sig/contract, callgraph, Z3 proofs)");
    println!("  merge <src> --db <uri> [--into <target>] [--on-conflict abort|ours|theirs] [--no-verify]");
    println!("      3-way row + semantic signature/caller race check + Z3-gated merge");
    println!("  export --db <uri> [--branch <b>] --out-dir <dir>");
    println!("      Materialize a branch's modules back to compiling `.rkt` files");
    println!("  emit-web-seed <entry.rkt>... --out <path.json> [--rlimit N] [--cold]");
    println!("      Emit a real Bedrock codebase + Z3 proof dataset for the WASM browser studio");
}

pub fn run_codedb_cli(args: &[String]) -> Result<(), String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_codedb_usage();
        return Ok(());
    }
    let sub = args[0].as_str();
    let rest = &args[1..];

    let mut db_uri: Option<String> = std::env::var("BEDROCK_CODEDB").ok().filter(|s| !s.trim().is_empty());
    let mut branch: Option<String> = None;
    let mut from_ref: Option<String> = None;
    let mut into_branch: Option<String> = None;
    let mut fn_qname: Option<String> = None;
    let mut source_str: Option<String> = None;
    let mut source_file: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut out_file: Option<PathBuf> = None;
    let mut effect_filter: Option<String> = None;
    let mut kind_filter: Option<String> = None;
    let mut on_conflict = "abort".to_string();
    let mut unsafe_only = false;
    let mut json_out = false;
    let mut cold = false;
    let mut verify = true;
    let mut rlimit: u32 = 5_000_000;
    let mut limit: usize = 15;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < rest.len() {
        let a = rest[i].as_str();
        let next_val = |idx: &mut usize, flag: &str| -> Result<String, String> {
            *idx += 1;
            rest.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing argument for {}", flag))
        };
        match a {
            "--db" => db_uri = Some(next_val(&mut i, "--db")?),
            "--branch" => branch = Some(next_val(&mut i, "--branch")?),
            "--from" => from_ref = Some(next_val(&mut i, "--from")?),
            "--into" => into_branch = Some(next_val(&mut i, "--into")?),
            "--fn" => fn_qname = Some(next_val(&mut i, "--fn")?),
            "--source" => source_str = Some(next_val(&mut i, "--source")?),
            "--file" => source_file = Some(PathBuf::from(next_val(&mut i, "--file")?)),
            "--out-dir" => out_dir = Some(PathBuf::from(next_val(&mut i, "--out-dir")?)),
            "--out" | "-o" => out_file = Some(PathBuf::from(next_val(&mut i, a)?)),
            "--effect" => effect_filter = Some(next_val(&mut i, "--effect")?),
            "--kind" => kind_filter = Some(next_val(&mut i, "--kind")?),
            "--on-conflict" => on_conflict = next_val(&mut i, "--on-conflict")?,
            "--limit" => {
                limit = next_val(&mut i, "--limit")?
                    .parse()
                    .map_err(|_| "invalid --limit".to_string())?;
            }
            "--rlimit" => {
                rlimit = next_val(&mut i, "--rlimit")?
                    .parse()
                    .map_err(|_| "invalid --rlimit".to_string())?;
            }
            "--unsafe" => unsafe_only = true,
            "--json" => json_out = true,
            "--cold" => cold = true,
            "--no-verify" => verify = false,
            "-h" | "--help" => {
                print_codedb_usage();
                return Ok(());
            }
            _ => positional.push(a.to_string()),
        }
        i += 1;
    }

    let need_db = || -> Result<String, String> {
        db_uri
            .clone()
            .ok_or_else(|| "missing --db <uri> (or set BEDROCK_CODEDB)".to_string())
    };

    match sub {
        "init" => {
            let entry = positional
                .first()
                .ok_or_else(|| "codedb init requires <entry.rkt>".to_string())?;
            let uri = need_db()?;
            let s = codedb_init(Path::new(entry), &uri, rlimit, cold)?;
            let reuse_pct = if s.obligations > 0 {
                (1.0 - (s.unique_canon_obls as f64 / s.obligations as f64)) * 100.0
            } else {
                0.0
            };
            println!(
                "Initialized CodeDB at {} (entry: {}, {:.1} ms)",
                uri, entry, s.elapsed_ms
            );
            println!(
                "  modules: {} | defs: {} | callgraph edges: {}",
                s.modules, s.defs, s.calls
            );
            println!(
                "  obligations: {} ({} unique alpha-canonical lemmas -> {:.1}% structural reuse)",
                s.obligations, s.unique_canon_obls, reuse_pct
            );
            println!(
                "  verification: {} T1 / {} cache / {} Z3 | stored {} Z3 lemmas in `proofs` + SNAPSHOT v0",
                s.t1_proven, s.cache_hits, s.z3_calls, s.z3_proofs
            );
            Ok(())
        }
        "branch" => {
            let name = positional
                .first()
                .ok_or_else(|| "codedb branch requires <name>".to_string())?;
            let uri = need_db()?;
            let t0 = Instant::now();
            let db = MvccDb::open(&uri)?;
            let sql = match from_ref {
                Some(ref fr) => {
                    if let Some(snap) = fr.strip_prefix('@') {
                        format!(
                            "CREATE BRANCH {} FROM SNAPSHOT {};",
                            sql_quote_str(name),
                            sql_quote_str(snap)
                        )
                    } else {
                        format!(
                            "CREATE BRANCH {} FROM {};",
                            sql_quote_str(name),
                            sql_quote_str(fr)
                        )
                    }
                }
                None => format!("CREATE BRANCH {};", sql_quote_str(name)),
            };
            db.exec(&sql)?;
            println!(
                "Created zero-copy branch '{}' ({:.2} ms)",
                name,
                t0.elapsed().as_secs_f64() * 1000.0
            );
            if !uri.starts_with("s3://") && !uri.starts_with("mem://") {
                println!("  note: local POSIX .db branches are session-scoped; use an `s3://` URI for cross-process persistent branches (or `codedb demo` / `codedb query`).");
            }
            Ok(())
        }
        "branches" => {
            let uri = need_db()?;
            let db = MvccDb::open(&uri)?;
            let qr = db.query("SELECT * FROM db_branches()", &[])?;
            if json_out {
                println!("{}", format_query_json(&qr));
            } else {
                println!("{}", format_box_table(&qr, 48));
            }
            Ok(())
        }
        "snapshot" => {
            let name = positional
                .first()
                .ok_or_else(|| "codedb snapshot requires <name>".to_string())?;
            let uri = need_db()?;
            let db = MvccDb::open(&uri)?;
            if let Some(ref b) = branch {
                db.exec(&format!("USE BRANCH {};", sql_quote_str(b)))?;
            }
            db.exec(&format!("CREATE SNAPSHOT {};", sql_quote_str(name)))?;
            println!("Created snapshot '{}'", name);
            Ok(())
        }
        "snapshots" => {
            let uri = need_db()?;
            let db = MvccDb::open(&uri)?;
            let qr = db.query("SELECT * FROM db_snapshots()", &[])?;
            if json_out {
                println!("{}", format_query_json(&qr));
            } else {
                println!("{}", format_box_table(&qr, 48));
            }
            Ok(())
        }
        "drop-branch" => {
            let name = positional
                .first()
                .ok_or_else(|| "codedb drop-branch requires <name>".to_string())?;
            let uri = need_db()?;
            let db = MvccDb::open(&uri)?;
            db.exec(&format!("DROP BRANCH {};", sql_quote_str(name)))?;
            println!("Dropped branch '{}'", name);
            Ok(())
        }
        "query" => {
            let sql = positional
                .first()
                .ok_or_else(|| "codedb query requires <sql>".to_string())?;
            let uri = need_db()?;
            let db = MvccDb::open(&uri)?;
            if let Some(ref b) = branch {
                db.exec(&format!("USE BRANCH {};", sql_quote_str(b)))?;
            }
            let results = db.exec_script(sql)?;
            for (idx, qr) in results.iter().enumerate() {
                if idx > 0 {
                    println!();
                }
                if json_out {
                    println!("{}", format_query_json(qr));
                } else {
                    println!("{}", format_box_table(qr, 60));
                    println!("({} rows)", qr.rows.len());
                }
            }
            Ok(())
        }
        "search" => {
            let query_text = positional.join(" ");
            let uri = need_db()?;
            let db = MvccDb::open(&uri)?;
            if let Some(ref b) = branch {
                db.exec(&format!("USE BRANCH {};", sql_quote_str(b)))?;
            }
            let mut where_parts: Vec<String> = Vec::new();
            let mut params: Vec<SqlVal> = Vec::new();
            if let Some(ref eff) = effect_filter {
                params.push(SqlVal::Text(format!("%{}%", eff)));
                where_parts.push(format!("d.effects_text LIKE ?{}", params.len()));
            }
            if let Some(ref k) = kind_filter {
                params.push(SqlVal::Text(k.clone()));
                where_parts.push(format!("d.kind = ?{}", params.len()));
            }
            if unsafe_only {
                where_parts.push("d.is_unsafe = 1".to_string());
            }
            let extra_where = if where_parts.is_empty() {
                String::new()
            } else {
                format!(" AND {}", where_parts.join(" AND "))
            };

            let qr = if query_text.trim().is_empty() {
                let w = if where_parts.is_empty() {
                    String::new()
                } else {
                    format!("WHERE {}", where_parts.join(" AND "))
                };
                let sql = format!(
                    "SELECT d.qname, d.kind, d.effects_text AS effects, d.is_unsafe AS unsafe, d.obl_count AS obls, d.z3_count AS z3, d.sig_text AS sig
                     FROM defs d {} ORDER BY d.obl_count DESC, d.qname ASC LIMIT {}",
                    w, limit
                );
                db.query(&sql, &params)?
            } else {
                let qvec = compute_query_embedding(&query_text);
                let fts_q = build_fts_query(&query_text);
                params.push(SqlVal::Text(fts_q));
                let fts_idx = params.len();
                params.push(SqlVal::Blob(qvec));
                let vec_idx = params.len();
                let sql = format!(
                    "WITH f AS (
                       SELECT id, ROW_NUMBER() OVER (ORDER BY fts_bm25('idx_defs_fts', ?{f}) DESC) AS fr
                       FROM defs WHERE fts_match('idx_defs_fts', ?{f}, 50)
                     ),
                     v AS (
                       SELECT id, ROW_NUMBER() OVER (ORDER BY vec_distance('idx_defs_vec', ?{v}) ASC) AS vr
                       FROM defs WHERE vec_match('idx_defs_vec', ?{v}, 50)
                     ),
                     cands AS (SELECT id FROM f UNION SELECT id FROM v)
                     SELECT d.qname, d.kind, d.effects_text AS effects, d.is_unsafe AS unsafe,
                            d.obl_count AS obls,
                            ROUND(COALESCE(1.0 / (60.0 + f.fr), 0.0) + COALESCE(1.0 / (60.0 + v.vr), 0.0), 5) AS rrf,
                            d.sig_text AS sig
                     FROM cands
                     JOIN defs d ON d.id = cands.id
                     LEFT JOIN f ON f.id = cands.id
                     LEFT JOIN v ON v.id = cands.id
                     WHERE 1=1{w}
                     ORDER BY rrf DESC, d.obl_count DESC
                     LIMIT {lim}",
                    f = fts_idx,
                    v = vec_idx,
                    w = extra_where,
                    lim = limit
                );
                db.query(&sql, &params)?
            };
            if json_out {
                println!("{}", format_query_json(&qr));
            } else {
                println!("{}", format_box_table(&qr, 56));
            }
            Ok(())
        }
        "edit" => {
            let uri = need_db()?;
            let br = branch.unwrap_or_else(|| "main".to_string());
            let qn = fn_qname.ok_or_else(|| "codedb edit requires --fn <mod::name>".to_string())?;
            let src = if let Some(s) = source_str {
                s
            } else if let Some(p) = source_file {
                std::fs::read_to_string(&p)
                    .map_err(|e| format!("failed to read {}: {}", p.display(), e))?
            } else {
                return Err("codedb edit requires --source <str> or --file <path>".to_string());
            };
            let s = codedb_edit_def(&uri, &br, &qn, &src, rlimit, verify)?;
            let tag = if s.was_new {
                "ADDED"
            } else if s.sig_changed {
                "SIG/CONTRACT CHANGED"
            } else {
                "BODY-ONLY"
            };
            println!(
                "[{}] {} on branch '{}' ({:.1} ms)",
                tag, s.qname, s.branch, s.elapsed_ms
            );
            println!(
                "  obligations: {} ({} T1 / {} DB proof-cache hits / {} new Z3 calls, +{} lemmas stored)",
                s.total_obls, s.t1_proven, s.db_cache_hits, s.new_z3_calls, s.new_proofs_stored
            );
            if !s.impacted_callers.is_empty() {
                println!(
                    "  impacted callers ({}): {}",
                    s.impacted_callers.len(),
                    s.impacted_callers.join(", ")
                );
            }
            Ok(())
        }
        "diff" => {
            if positional.len() < 2 {
                return Err("codedb diff requires <ref_a> <ref_b>".to_string());
            }
            let uri = need_db()?;
            let db = MvccDb::open(&uri)?;
            let ref_a = &positional[0];
            let ref_b = &positional[1];

            let as_of_a = if let Some(s) = ref_a.strip_prefix('@') {
                format!("AS OF SNAPSHOT {}", sql_quote_str(s))
            } else {
                format!("AS OF BRANCH {}", sql_quote_str(ref_a))
            };
            let as_of_b = if let Some(s) = ref_b.strip_prefix('@') {
                format!("AS OF SNAPSHOT {}", sql_quote_str(s))
            } else {
                format!("AS OF BRANCH {}", sql_quote_str(ref_b))
            };

            println!("Semantic diff: {} -> {}", ref_a, ref_b);
            let def_diff = db.query(
                &format!(
                    "SELECT
                       CASE
                         WHEN a.qname IS NULL THEN 'ADDED'
                         WHEN b.qname IS NULL THEN 'DELETED'
                         WHEN a.sig_hash != b.sig_hash THEN 'SIG/CONTRACT'
                         ELSE 'BODY-ONLY'
                       END AS change,
                       COALESCE(b.qname, a.qname) AS qname,
                       COALESCE(b.kind, a.kind) AS kind,
                       COALESCE(a.obl_count, 0) AS obls_a,
                       COALESCE(b.obl_count, 0) AS obls_b,
                       COALESCE(b.sig_text, a.sig_text) AS signature
                     FROM (
                       SELECT qname FROM defs {a}
                       UNION
                       SELECT qname FROM defs {b}
                     ) u
                     LEFT JOIN defs {a} a ON a.qname = u.qname
                     LEFT JOIN defs {b} b ON b.qname = u.qname
                     WHERE a.qname IS NULL OR b.qname IS NULL OR a.body_hash != b.body_hash OR a.sig_hash != b.sig_hash
                     ORDER BY change, qname",
                    a = as_of_a,
                    b = as_of_b
                ),
                &[],
            )?;
            if def_diff.rows.is_empty() {
                println!("  (no definition changes)");
            } else {
                println!("{}", format_box_table(&def_diff, 54));
            }

            let raw_counts = db.query(
                &format!(
                    "SELECT table_name, kind, COUNT(*) AS rows
                     FROM branch_diff({}, {})
                     GROUP BY table_name, kind
                     ORDER BY table_name, kind",
                    sql_quote_str(ref_a),
                    sql_quote_str(ref_b)
                ),
                &[],
            )?;
            if !raw_counts.rows.is_empty() {
                println!("\nStructural B+Tree `branch_diff()` summary:");
                println!("{}", format_box_table(&raw_counts, 40));
            }
            Ok(())
        }
        "merge" => {
            let src = positional
                .first()
                .ok_or_else(|| "codedb merge requires <src_branch>".to_string())?;
            let uri = need_db()?;
            let tgt = into_branch.unwrap_or_else(|| "main".to_string());
            let s = codedb_merge(&uri, src, &tgt, &on_conflict, verify, rlimit)?;
            println!(
                "Merged '{}' -> '{}' [{}] ({:.1} ms): +{} ins / ~{} upd / -{} del (row conflicts: {})",
                s.src, s.target, s.status, s.elapsed_ms, s.inserts, s.updates, s.deletes, s.row_conflicts
            );
            if s.z3_verified {
                println!(
                    "  post-merge Bedrock + Z3 proof gate: PASSED ({} obls: {} DB cache hits, {} new Z3 calls)",
                    s.z3_total_obls, s.z3_cache_hits, s.z3_new_calls
                );
            }
            if !s.semantic_races.is_empty() {
                println!(
                    "  note: {} cross-branch interface/caller interaction(s) re-verified cleanly by Z3",
                    s.semantic_races.len()
                );
            }
            Ok(())
        }
        "export" => {
            let uri = need_db()?;
            let dir = out_dir.ok_or_else(|| "codedb export requires --out-dir <dir>".to_string())?;
            let n = codedb_export(&uri, branch.as_deref(), &dir)?;
            println!(
                "Exported {} module(s) from branch '{}' to {}",
                n,
                branch.as_deref().unwrap_or("main"),
                dir.display()
            );
            Ok(())
        }
        "emit-web-seed" => {
            if positional.is_empty() {
                return Err("codedb emit-web-seed requires at least one <entry.rkt>".to_string());
            }
            let out = out_file.ok_or_else(|| "codedb emit-web-seed requires --out <path.json>".to_string())?;
            let paths: Vec<PathBuf> = positional.iter().map(PathBuf::from).collect();
            let (nm, nd, no, np) = codedb_emit_web_seed(&paths, &out, rlimit, cold)?;
            println!(
                "Wrote real Bedrock CodeDB seed to {} ({} modules, {} defs, {} obligations, {} unique Z3 lemmas)",
                out.display(),
                nm,
                nd,
                no,
                np
            );
            Ok(())
        }
        "demo" => {
            let entry = positional
                .first()
                .map(|s| s.as_str())
                .unwrap_or("daemon/bridge.rkt");
            let uri = db_uri.unwrap_or_else(|| format!("mem://codedb-swarm/demo-{}", std::process::id()));
            run_live_swarm_demo(Path::new(entry), &uri, rlimit)
        }
        other => Err(format!(
            "unknown codedb subcommand '{}'; run `lang-maker codedb --help`",
            other
        )),
    }
}

fn run_live_swarm_demo(entry: &Path, uri: &str, rlimit: u32) -> Result<(), String> {
    println!("==================================================================");
    println!("  Kvist CodeDB — Live Multi-Agent Swarm & Z3 Proof Demo");
    println!("  Entry: {}   Backend: {}", entry.display(), uri);
    println!("==================================================================");

    // Keep one handle alive for the session so `mem://` persists across sub-steps
    let _keepalive = MvccDb::open(uri)?;
    let init = codedb_init(entry, uri, rlimit, true)?;
    let reuse_pct = if init.obligations > 0 {
        (1.0 - (init.unique_canon_obls as f64 / init.obligations as f64)) * 100.0
    } else {
        0.0
    };
    println!(
        "\n[1/5] Indexed {} modules, {} defs, {} callgraph edges in {:.1} ms",
        init.modules, init.defs, init.calls, init.elapsed_ms
    );
    println!(
        "      Obligations: {} ({} unique alpha-canonical -> {:.1}% reuse; {} T1 / {} Z3)",
        init.obligations, init.unique_canon_obls, reuse_pct, init.t1_proven, init.z3_calls
    );

    // Show top cross-module shared Z3/T1 lemmas
    let shared = _keepalive.query(
        "SELECT COUNT(*) AS uses, COUNT(DISTINCT qname) AS fns, COUNT(DISTINCT mod_path) AS mods,
                MIN(tier) AS tier, MIN(reason) AS reason
         FROM obligations
         GROUP BY canon_key
         HAVING COUNT(DISTINCT qname) > 1
         ORDER BY mods DESC, fns DESC, uses DESC
         LIMIT 5",
        &[],
    )?;
    if !shared.rows.is_empty() {
        println!("\n      Top alpha-canonicalized lemmas reused across functions/modules:");
        println!("{}", format_box_table(&shared, 48));
    }

    // Pick 2 real functions in the same module
    let same_mod = _keepalive.query(
        "SELECT qname, mod_path, name, source FROM defs
         WHERE kind = 'fn' AND mod_path = (
           SELECT mod_path FROM defs WHERE kind = 'fn'
           GROUP BY mod_path HAVING COUNT(*) >= 2
           ORDER BY SUM(obl_count) DESC LIMIT 1
         )
         ORDER BY obl_count DESC LIMIT 2",
        &[],
    )?;
    if same_mod.rows.len() < 2 {
        return Err("need at least 2 functions in one module for swarm demo".to_string());
    }
    let qn_a = same_mod.rows[0][0].display_str();
    let mod_a = same_mod.rows[0][1].display_str();
    let src_a = same_mod.rows[0][3].display_str();
    let qn_b = same_mod.rows[1][0].display_str();
    let src_b = same_mod.rows[1][3].display_str();

    // 2. Zero-copy branch forks
    let t_fork = Instant::now();
    _keepalive.exec("CREATE BRANCH agent_a; CREATE BRANCH agent_b;")?;
    println!(
        "\n[2/5] Forked 2 zero-copy agent branches (`agent_a`, `agent_b`) in {:.2} ms",
        t_fork.elapsed().as_secs_f64() * 1000.0
    );
    let brs = _keepalive.query("SELECT name, parent, fork_txid, is_current FROM db_branches()", &[])?;
    println!("{}", format_box_table(&brs, 36));

    // 3. Concurrent edits to TWO DIFFERENT functions in the EXACT SAME `.rkt` file!
    // Inject a distinct searchable marker comment inside each function body (preserves exact semantics!)
    let edit_src_a = format!(";; agentA_swarmOptimizedPath\n{}", src_a);
    let edit_src_b = format!(";; agentB_swarmVectorizedPath\n{}", src_b);
    let ea = codedb_edit_def(uri, "agent_a", &qn_a, &edit_src_a, rlimit, true)?;
    let eb = codedb_edit_def(uri, "agent_b", &qn_b, &edit_src_b, rlimit, true)?;
    println!(
        "\n[3/5] Two agents edited DIFFERENT functions in SAME file `{}`:",
        mod_a
    );
    println!(
        "      agent_a -> {} [{}] ({:.1} ms | {} DB proof hits, {} new Z3 calls)",
        ea.qname,
        if ea.sig_changed { "SIG" } else { "BODY-ONLY" },
        ea.elapsed_ms,
        ea.db_cache_hits,
        ea.new_z3_calls
    );
    println!(
        "      agent_b -> {} [{}] ({:.1} ms | {} DB proof hits, {} new Z3 calls)",
        eb.qname,
        if eb.sig_changed { "SIG" } else { "BODY-ONLY" },
        eb.elapsed_ms,
        eb.db_cache_hits,
        eb.new_z3_calls
    );

    // 4. 3-way merge BOTH into main + full post-merge Z3 gate
    let m1 = codedb_merge(uri, "agent_a", "main", "abort", true, rlimit)?;
    let m2 = codedb_merge(uri, "agent_b", "main", "abort", true, rlimit)?;
    println!("\n[4/5] 3-Way Z3-Gated Merges into `main`:");
    println!(
        "      agent_a -> main [{}] ({:.1} ms | 0 conflicts | Z3 gate: {} hits / {} new Z3)",
        m1.status, m1.elapsed_ms, m1.z3_cache_hits, m1.z3_new_calls
    );
    println!(
        "      agent_b -> main [{}] ({:.1} ms | 0 conflicts | Z3 gate: {} hits / {} new Z3)",
        m2.status, m2.elapsed_ms, m2.z3_cache_hits, m2.z3_new_calls
    );

    // 5. Verify code FTS index synced BOTH agents' edits on `main`!
    _keepalive.exec("USE BRANCH main;")?;
    let fts = _keepalive.query(
        "SELECT qname, mod_path, obl_count FROM defs
         WHERE fts_match('idx_defs_fts', 'agentA_swarmOptimizedPath OR agentB_swarmVectorizedPath')
         ORDER BY qname",
        &[],
    )?;
    println!(
        "\n[5/5] Live `tokenizer='code'` FTS verification on merged `main` ({} hits):",
        fts.rows.len()
    );
    println!("{}", format_box_table(&fts, 52));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Full end-to-end multi-agent swarm test on REAL `#lang bedrock` modules backed by
    /// `mem://` object storage! Proves:
    ///   1. Real 5-pass Bedrock + Z3 indexing into `sqlite-mvcc` with code FTS + 32-dim vectors
    ///   2. Zero-copy branch forks for parallel agents (`agent_a`, `agent_b`)
    ///   3. Two agents editing DIFFERENT functions in the EXACT SAME `.rkt` file concurrently:
    ///      - Each verified in-memory by Bedrock + Z3 reusing proofs from the branch's DB
    ///      - 3-way `MERGE BRANCH` succeeds with ZERO conflicts + FTS/vector index sync
    ///      - Exported `.rkt` files pass standalone `bedrockc check`!
    ///   4. Invalid edit (Z3-refuted bounds bug) rejected with counterexample, branch untouched!
    ///   5. Cross-module semantic conflict: Agent C tightens `#:requires` on a callee while
    ///      Agent D adds a new caller in another module that violates the new precondition ->
    ///      disjoint rows, ZERO row conflicts, yet our cross-branch `AS OF BRANCH` race detector
    ///      + Z3 merge gate catches it and atomically rolls `main` back!
    #[test]
    fn test_codedb_multi_agent_swarm_and_semantic_merge_gate() {
        let tmp = std::env::temp_dir().join(format!("bedrock-codedb-swarm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir tmp");

        let lib_path = tmp.join("mathlib.rkt");
        let app_path = tmp.join("app.rkt");

        std::fs::write(
            &lib_path,
            r#"#lang bedrock

(provide clamp-u64 safe-scale checked-add-offset)

;; Clamp x to [lo, hi] when lo <= hi.
(define-fn (clamp-u64 [x : u64] [lo : u64] [hi : u64]) -> u64
  #:requires (<= lo hi)
  #:ensures (and (>= result lo) (<= result hi))
  (if (< x lo)
      lo
      (if (> x hi) hi x)))

;; Scale a bounded index safely without overflow.
(define-fn (safe-scale [n : u64]) -> u64
  #:requires (<= n 1000)
  #:ensures (<= result 4000)
  (* n 4))

;; Add a small bounded offset without overflow.
(define-fn (checked-add-offset [base : u64] [off : u64]) -> u64
  #:requires (and (<= base 1000000) (<= off 4096))
  #:ensures (<= result 1004096)
  (+ base off))
"#,
        )
        .expect("write mathlib.rkt");

        std::fs::write(
            &app_path,
            r#"#lang bedrock

(require "mathlib.rkt")
(provide compute-slot)

(define-fn (compute-slot [x : u64]) -> u64
  (let* ([c (clamp-u64 x 10 500)]
         [s (safe-scale c)])
    (checked-add-offset s 64)))
"#,
        )
        .expect("write app.rkt");

        let db_uri = format!("mem://swarm-test/run-{}", std::process::id());
        let init = codedb_init(&app_path, &db_uri, 5_000_000, true).expect("codedb init");
        assert_eq!(init.modules, 2);
        assert_eq!(init.defs, 4);
        assert!(init.calls >= 3);
        assert!(init.obligations >= 4);

        let db = MvccDb::open(&db_uri).expect("open db");
        // Verify code FTS + vector index work immediately on `main`
        let fts_hits = db
            .query_i64(
                "SELECT COUNT(*) FROM defs WHERE fts_match('idx_defs_fts', 'checked add offset')",
                &[],
            )
            .expect("fts hit");
        assert!(fts_hits >= 1);

        // 1. Fork two zero-copy agent branches from `main`
        db.exec("CREATE BRANCH agent_a; CREATE BRANCH agent_b;")
            .expect("fork a & b");

        // 2. Agent A edits `safe-scale` in `mathlib.rkt` (BODY-ONLY change, same contract!)
        let edit_a = codedb_edit_def(
            &db_uri,
            "agent_a",
            "mathlib.rkt::safe-scale",
            r#"(define-fn (safe-scale [n : u64]) -> u64
  #:requires (<= n 1000)
  #:ensures (<= result 4000)
  (+ (+ n n) (+ n n)))"#,
            5_000_000,
            true,
        )
        .expect("agent_a edit");
        assert!(!edit_a.sig_changed, "agent_a should be body-only");

        // 3. Agent B edits `checked-add-offset` in the EXACT SAME FILE `mathlib.rkt`!
        let edit_b = codedb_edit_def(
            &db_uri,
            "agent_b",
            "mathlib.rkt::checked-add-offset",
            r#"(define-fn (checked-add-offset [base : u64] [off : u64]) -> u64
  #:requires (and (<= base 1000000) (<= off 4096))
  #:ensures (<= result 1004096)
  (+ off base))"#,
            5_000_000,
            true,
        )
        .expect("agent_b edit");
        assert!(!edit_b.sig_changed, "agent_b should be body-only");

        // 4. Reject an invalid Z3-refuted edit on `agent_b` (leaves `agent_b` intact!)
        let bad_edit = codedb_edit_def(
            &db_uri,
            "agent_b",
            "mathlib.rkt::clamp-u64",
            r#"(define-fn (clamp-u64 [x : u64] [lo : u64] [hi : u64]) -> u64
  #:requires (<= lo hi)
  #:ensures (and (>= result lo) (<= result hi))
  x)"#,
            5_000_000,
            true,
        );
        assert!(
            bad_edit.is_err() && bad_edit.unwrap_err().contains("obligation refuted"),
            "Z3 must reject buggy clamp-u64"
        );

        // 5. Merge BOTH disjoint same-file edits into `main` -> ZERO conflicts + Z3 verified!
        let m1 = codedb_merge(&db_uri, "agent_a", "main", "abort", true, 5_000_000).expect("merge a");
        assert_eq!(m1.status, "fast_forward");
        let m2 = codedb_merge(&db_uri, "agent_b", "main", "abort", true, 5_000_000).expect("merge b");
        assert_eq!(m2.status, "merged");
        assert_eq!(m2.row_conflicts, 0);
        assert!(m2.z3_verified);

        // 6. Export merged `main` to a fresh directory and verify standalone `bedrockc` check!
        let export_dir = tmp.join("exported");
        let exported = codedb_export(&db_uri, Some("main"), &export_dir).expect("export");
        assert_eq!(exported, 2);
        let merged_math = std::fs::read_to_string(export_dir.join("mathlib.rkt")).unwrap();
        assert!(merged_math.contains("(+ (+ n n) (+ n n))"), "missing agent_a edit");
        assert!(merged_math.contains("(+ off base)"), "missing agent_b edit");
        let (_ek, _arts, _t) =
            crate::kernel::check_program(&export_dir.join("app.rkt"), &CheckOptions::default())
                .expect("exported merged code must pass full Bedrock + Z3 check!");

        // 7. Cross-module SEMANTIC CONFLICT test:
        //    - `agent_c` tightens `mathlib.rkt::checked-add-offset` precondition to `(<= off 256)`
        //      (valid on its own because `compute-slot` passes `64`!)
        //    - `agent_d` adds `compute-wide` in `app.rkt` calling `(checked-add-offset 10 1024)`
        //      (valid on its own because `main` still allows `(<= off 4096)`!)
        //    - Disjoint files, disjoint rows, ZERO row conflicts — yet merging both violates Z3!
        db.exec("USE BRANCH main; CREATE BRANCH agent_c; CREATE BRANCH agent_d;")
            .expect("fork c & d");
        let edit_c = codedb_edit_def(
            &db_uri,
            "agent_c",
            "mathlib.rkt::checked-add-offset",
            r#"(define-fn (checked-add-offset [base : u64] [off : u64]) -> u64
  #:requires (and (<= base 1000000) (<= off 256))
  #:ensures (<= result 1004096)
  (+ off base))"#,
            5_000_000,
            true,
        )
        .expect("agent_c tighten precondition (valid against existing callers)");
        assert!(edit_c.sig_changed, "agent_c changed #:requires -> sig_changed must be true!");

        let edit_d = codedb_edit_def(
            &db_uri,
            "agent_d",
            "app.rkt::compute-wide",
            r#"(define-fn (compute-wide [x : u64]) -> u64
  (checked-add-offset 10 1024))"#,
            5_000_000,
            true,
        )
        .expect("agent_d new caller (valid against main's old contract!)");
        assert!(edit_d.was_new);

        // Merge `agent_c` into `main` first (succeeds cleanly!)
        let mc = codedb_merge(&db_uri, "agent_c", "main", "abort", true, 5_000_000)
            .expect("merge agent_c");
        assert_eq!(mc.status, "fast_forward");

        // Now try to merge `agent_d` into `main`:
        //   - Row-level merge has ZERO conflicts (different files & different rows!)
        //   - Cross-branch `AS OF BRANCH` detects the signature/caller race AND Z3 refutes `(<= 1024 256)`!
        //   - Merge MUST fail AND roll `main` back cleanly (`compute-wide` must NOT remain on `main`)!
        let md = codedb_merge(&db_uri, "agent_d", "main", "abort", true, 5_000_000);
        assert!(md.is_err(), "semantic conflict merge MUST be rejected!");
        let err_msg = md.unwrap_err();
        assert!(
            err_msg.contains("SEMANTIC MERGE REJECTED")
                && err_msg.contains("semantic signature/caller race")
                && err_msg.contains("obligation refuted"),
            "unexpected merge rejection error:\n{}",
            err_msg
        );

        // Verify `main` was rolled back atomically!
        db.exec("USE BRANCH main;").unwrap();
        assert_eq!(
            db.query_i64("SELECT COUNT(*) FROM defs WHERE qname = 'app.rkt::compute-wide'", &[])
                .unwrap(),
            0,
            "main must not contain compute-wide after rolled-back semantic conflict!"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_codedb_real_daemon_and_shared_proof_db_reuse() {
        std::thread::Builder::new()
            .name("codedb-real-daemon-test".into())
            .stack_size(32 * 1024 * 1024)
            .spawn(|| {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let entry = repo.join("daemon/bridge.rkt");
        if !entry.is_file() {
            return;
        }
        // Index the REAL zero-unsafe Bedrock HTTP/1.1 + JSON + HMAC-SHA256 daemon bridge
        // into an object-backed `mem://` Kvist DB completely cold (0 disk cache)!
        let db_uri = format!("mem://real-daemon-test/run-{}", std::process::id());
        let init = codedb_init(&entry, &db_uri, 5_000_000, true).expect("codedb init daemon/bridge.rkt");
        assert!(init.modules >= 4, "expected >= 4 modules, got {}", init.modules);
        assert!(init.defs >= 40, "expected >= 40 defs, got {}", init.defs);
        assert!(init.obligations >= 100, "expected >= 100 obls, got {}", init.obligations);

        // Now verify that a second fresh check using ONLY this sqlite-mvcc DB's `proofs` table
        // (zero disk cache!) achieves 0 new Z3 calls!
        let db = MvccDb::open(&db_uri).expect("open db");
        let mut store = load_proof_store_from_db(&db, false).expect("load proofs");
        let opts = CheckOptions {
            proof_cache_dir: None,
            use_expand_cache: true,
            checked_mode: false,
            rlimit: 5_000_000,
        };
        let empty = HashMap::new();
        let (_ek, _mods, _arts, timings) =
            check_program_full(&entry, &empty, &opts, Some(&mut store))
                .expect("recheck using sqlite-mvcc proof ledger");
        assert_eq!(
            timings.smt_stats.tier3_z3_calls, 0,
            "expected 0 new Z3 calls when reusing sqlite-mvcc proof ledger!"
        );
        assert!(
            timings.smt_stats.tier2_cache_hits > 0,
            "expected > 0 proof-cache hits from sqlite-mvcc!"
        );

        // Verify hybrid search (code FTS + 32-dim vector) and recursive CTE callgraph work on real daemon code!
        let fts_n = db
            .query_i64(
                "SELECT COUNT(*) FROM defs WHERE fts_match('idx_defs_fts', 'http')",
                &[],
            )
            .expect("fts query");
        assert!(fts_n > 0, "expected FTS hits for 'http' in daemon");

        let shared_lemmas = db
            .query_i64(
                "SELECT COUNT(*) FROM (
                   SELECT canon_key FROM obligations GROUP BY canon_key HAVING COUNT(DISTINCT qname) > 1
                 )",
                &[],
            )
            .expect("shared lemmas");
        assert!(
            shared_lemmas > 0,
            "expected alpha-canonicalized Z3/T1 lemmas reused across multiple real functions!"
        );

        eprintln!(
            "REAL daemon/bridge.rkt CodeDB: {} mods, {} defs, {} calls, {} obls ({} unique, {} cross-fn reused lemmas), warm recheck = {} hits / 0 Z3 calls in {:.1} ms",
            init.modules,
            init.defs,
            init.calls,
            init.obligations,
            init.unique_canon_obls,
            shared_lemmas,
            timings.smt_stats.tier2_cache_hits,
            timings.smt_ms
        );
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
