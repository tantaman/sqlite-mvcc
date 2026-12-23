//! Real stdio JSON-RPC 2.0 Language Server Protocol (LSP) implementation (`bedrockc lsp`).
//!
//! Supports:
//! - `initialize`, `initialized`, `shutdown`, `exit`
//! - `textDocument/didOpen`, `textDocument/didChange` (Full), `textDocument/didSave`, `textDocument/didClose`
//! - `textDocument/publishDiagnostics` (compiler errors with SMT goals/counterexamples + lint warnings)
//! - `textDocument/hover` (signatures, effects, contracts, struct/union layout, proofs, local types)
//! - `textDocument/definition` (same-file & cross-file declarations, variants, fields, locals)
//! - `textDocument/documentSymbol` (hierarchical outline with fields, variants, and actor handlers)

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use crate::diag::{from_compiler_errors, Diagnostic};
use crate::expand::find_repo_root;
use crate::inspect::{
    collect_layout_tables, format_actor_sig, format_const_sig, format_dispatch_table_sig,
    format_effect_sig, format_export_c_sig, format_fn_attrs, format_fn_sig, format_global_sig,
    format_import_c_sig, format_param, format_struct_layout_text, format_struct_sig,
    format_union_layout_text, format_union_sig, ProofSummary,
};
use crate::json::Json;
use crate::kernel::ast::*;
use crate::kernel::layout::{LayoutCache, LayoutEnv};
use crate::kernel::parse::ParsedModule;
use crate::kernel::{check_program_full, CheckOptions};
use crate::lint::lint_module;
use crate::sexpr::{parse_file, Loc};

// ============================================================================
// JSON-RPC 2.0 Framing (`Content-Length: N\r\n\r\n<body>`)
// ============================================================================

pub fn read_lsp_message<R: BufRead>(reader: &mut R) -> Result<Option<Json>, String> {
    let mut content_length: Option<usize> = None;
    let mut saw_any = false;
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("lsp read error: {}", e))?;
        if n == 0 {
            if !saw_any {
                return Ok(None);
            }
            return Err("lsp: unexpected EOF in headers".to_string());
        }
        saw_any = true;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                let len = v
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| format!("lsp: invalid Content-Length `{}`", v.trim()))?;
                content_length = Some(len);
            }
        }
    }
    let len = content_length.ok_or_else(|| "lsp: missing Content-Length header".to_string())?;
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| format!("lsp body read error: {}", e))?;
    let body =
        String::from_utf8(buf).map_err(|e| format!("lsp: invalid UTF-8 message body: {}", e))?;
    let val = Json::parse(&body)?;
    Ok(Some(val))
}

pub fn write_lsp_message<W: Write>(writer: &mut W, msg: &Json) -> Result<(), String> {
    let body = msg.to_string();
    write!(writer, "Content-Length: {}\r\n\r\n{}", body.len(), body)
        .map_err(|e| format!("lsp write error: {}", e))?;
    writer.flush().map_err(|e| format!("lsp flush error: {}", e))
}

// ============================================================================
// URI <-> Path & Coordinate Conversion
// ============================================================================

pub fn uri_to_path(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let decoded = percent_decode(rest);
    // Strip leading '/' on Windows drive paths like `/C:/foo`
    let cleaned = if decoded.len() >= 3
        && decoded.as_bytes()[0] == b'/'
        && decoded.as_bytes()[1].is_ascii_alphabetic()
        && decoded.as_bytes()[2] == b':'
    {
        &decoded[1..]
    } else {
        decoded.as_str()
    };
    let p = PathBuf::from(cleaned);
    Some(canonical_best_effort(&p))
}

fn canonical_best_effort(p: &Path) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(p) {
        return c;
    }
    if let (Some(par), Some(name)) = (p.parent(), p.file_name()) {
        if let Ok(cpar) = std::fs::canonicalize(par) {
            return cpar.join(name);
        }
    }
    p.to_path_buf()
}

pub fn path_to_uri(path: &Path) -> String {
    let canon = canonical_best_effort(path);
    let raw = canon.to_string_lossy().replace('\\', "/");
    let mut encoded = String::with_capacity(raw.len() + 8);
    encoded.push_str("file://");
    if !raw.starts_with('/') {
        encoded.push('/');
    }
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'~'
            | b'/'
            | b':' => encoded.push(b as char),
            _ => encoded.push_str(&format!("%{:02X}", b)),
        }
    }
    encoded
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Convert Bedrock 1-based `(line, col)` to LSP 0-based `(line, character)`.
pub fn bedrock_to_lsp_pos(line: u32, col: u32) -> (u32, u32) {
    (line.saturating_sub(1), col.saturating_sub(1))
}

fn lsp_pos_json(line: u32, ch: u32) -> Json {
    Json::obj(vec![
        ("line", Json::Int(line as i64)),
        ("character", Json::Int(ch as i64)),
    ])
}

fn lsp_range_json(s_line: u32, s_ch: u32, e_line: u32, e_ch: u32) -> Json {
    Json::obj(vec![
        ("start", lsp_pos_json(s_line, s_ch)),
        ("end", lsp_pos_json(e_line, e_ch)),
    ])
}

fn loc_to_lsp_range(loc: &Loc, span_len: u32) -> Json {
    let (l, c) = bedrock_to_lsp_pos(loc.line, loc.col);
    lsp_range_json(l, c, l, c + span_len.max(1))
}

fn diag_to_lsp_json(d: &Diagnostic, doc_text: Option<&str>) -> Json {
    let (s_line, s_ch) = match (d.line, d.col) {
        (Some(l), Some(c)) => bedrock_to_lsp_pos(l, c),
        (Some(l), None) => (l.saturating_sub(1), 0),
        _ => (0, 0),
    };
    let e_ch = doc_text
        .and_then(|t| t.lines().nth(s_line as usize))
        .map(|ln| {
            let line_len = ln.chars().count() as u32;
            if s_ch < line_len {
                // Span to end of token or line
                let rest: String = ln.chars().skip(s_ch as usize).collect();
                let tok_len = rest
                    .chars()
                    .take_while(|c| !is_ident_delim(*c))
                    .count() as u32;
                s_ch + tok_len.max(1)
            } else {
                s_ch + 1
            }
        })
        .unwrap_or(s_ch + 1);

    let mut fields = vec![
        ("range", lsp_range_json(s_line, s_ch, s_line, e_ch)),
        ("severity", Json::Int(d.severity.lsp_code())),
        (
            "source",
            Json::str(
                d.pass
                    .as_deref()
                    .map(|p| format!("bedrockc/{}", p))
                    .unwrap_or_else(|| "bedrockc".to_string()),
            ),
        ),
        ("message", Json::str(d.to_lsp_message())),
    ];
    if let Some(ref code) = d.code {
        fields.push(("code", Json::str(code.as_str())));
    }
    Json::obj(fields)
}

fn is_ident_delim(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '(' | ')' | '[' | ']' | '{' | '}' | '"' | ';' | '\'' | '`' | ','
        )
}

/// Extract the Bedrock identifier at 0-based `(line, character)` plus its `[start_ch, end_ch)` range.
fn ident_at_position(text: &str, line: u32, character: u32) -> Option<(String, u32, u32)> {
    let line_str = text.lines().nth(line as usize)?;
    let chars: Vec<char> = line_str.chars().collect();
    if chars.is_empty() {
        return None;
    }
    let mut idx = (character as usize).min(chars.len());
    if idx == chars.len() || is_ident_delim(chars[idx]) {
        if idx > 0 && !is_ident_delim(chars[idx - 1]) {
            idx -= 1;
        } else {
            return None;
        }
    }
    let mut start = idx;
    while start > 0 && !is_ident_delim(chars[start - 1]) {
        start -= 1;
    }
    let mut end = idx + 1;
    while end < chars.len() && !is_ident_delim(chars[end]) {
        end += 1;
    }
    let sym: String = chars[start..end].iter().collect();
    if sym.is_empty() {
        None
    } else {
        Some((sym, start as u32, end as u32))
    }
}

// ============================================================================
// Server State & Check Caching
// ============================================================================

struct CachedDoc {
    entry_mod_path: String,
    #[allow(dead_code)]
    root_mod: ParsedModule,
    #[allow(dead_code)]
    all_mods: Vec<ParsedModule>,
    all_arts: Vec<ModuleArtifact>,
}

impl CachedDoc {
    fn root_art(&self) -> Option<&ModuleArtifact> {
        self.all_arts
            .iter()
            .find(|a| a.mod_path == self.entry_mod_path)
    }
}

pub struct LspServer {
    open_docs: HashMap<String, String>,
    overrides: HashMap<PathBuf, String>,
    cache: HashMap<String, CachedDoc>,
    shutdown_requested: bool,
}

impl LspServer {
    pub fn new() -> Self {
        Self {
            open_docs: HashMap::new(),
            overrides: HashMap::new(),
            cache: HashMap::new(),
            shutdown_requested: false,
        }
    }

    pub fn serve<R: BufRead, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<bool, String> {
        while let Some(msg) = read_lsp_message(reader)? {
            let method = msg.get("method").and_then(Json::as_str).unwrap_or("");
            let id = msg.get("id").cloned();
            let params = msg.get("params");

            match method {
                "initialize" => {
                    let result = Json::obj(vec![
                        (
                            "capabilities",
                            Json::obj(vec![
                                (
                                    "textDocumentSync",
                                    Json::obj(vec![
                                        ("openClose", Json::Bool(true)),
                                        ("change", Json::Int(1)), // Full
                                        (
                                            "save",
                                            Json::obj(vec![("includeText", Json::Bool(true))]),
                                        ),
                                    ]),
                                ),
                                ("hoverProvider", Json::Bool(true)),
                                ("definitionProvider", Json::Bool(true)),
                                ("documentSymbolProvider", Json::Bool(true)),
                            ]),
                        ),
                        (
                            "serverInfo",
                            Json::obj(vec![
                                ("name", Json::str("bedrockc-lsp")),
                                ("version", Json::str("0.1.0")),
                            ]),
                        ),
                    ]);
                    if let Some(req_id) = id {
                        send_response(writer, req_id, result)?;
                    }
                }
                "initialized" => {}
                "shutdown" => {
                    self.shutdown_requested = true;
                    if let Some(req_id) = id {
                        send_response(writer, req_id, Json::Null)?;
                    }
                }
                "exit" => {
                    return Ok(self.shutdown_requested);
                }
                "textDocument/didOpen" => {
                    if let Some(td) = params.and_then(|p| p.get("textDocument")) {
                        if let (Some(uri), Some(text)) = (
                            td.get("uri").and_then(Json::as_str),
                            td.get("text").and_then(Json::as_str),
                        ) {
                            self.set_doc(uri, text.to_string());
                            self.check_and_publish(uri, writer)?;
                        }
                    }
                }
                "textDocument/didChange" => {
                    if let Some(p) = params {
                        let uri = p
                            .get("textDocument")
                            .and_then(|t| t.get("uri"))
                            .and_then(Json::as_str);
                        let new_text = p
                            .get("contentChanges")
                            .and_then(Json::as_array)
                            .and_then(|arr| arr.last())
                            .and_then(|c| c.get("text"))
                            .and_then(Json::as_str);
                        if let (Some(uri), Some(text)) = (uri, new_text) {
                            self.set_doc(uri, text.to_string());
                            self.check_and_publish(uri, writer)?;
                        }
                    }
                }
                "textDocument/didSave" => {
                    if let Some(p) = params {
                        let uri = p
                            .get("textDocument")
                            .and_then(|t| t.get("uri"))
                            .and_then(Json::as_str);
                        if let Some(uri) = uri {
                            if let Some(text) = p.get("text").and_then(Json::as_str) {
                                self.set_doc(uri, text.to_string());
                            }
                            self.check_and_publish(uri, writer)?;
                        }
                    }
                }
                "textDocument/didClose" => {
                    if let Some(uri) = params
                        .and_then(|p| p.get("textDocument"))
                        .and_then(|t| t.get("uri"))
                        .and_then(Json::as_str)
                    {
                        self.open_docs.remove(uri);
                        if let Some(path) = uri_to_path(uri) {
                            self.overrides.remove(&path);
                        }
                        self.publish_diagnostics(writer, uri, &[])?;
                    }
                }
                "textDocument/hover" => {
                    if let Some(req_id) = id {
                        let res = self.handle_hover(params);
                        send_response(writer, req_id, res)?;
                    }
                }
                "textDocument/definition" => {
                    if let Some(req_id) = id {
                        let res = self.handle_definition(params);
                        send_response(writer, req_id, res)?;
                    }
                }
                "textDocument/documentSymbol" => {
                    if let Some(req_id) = id {
                        let res = self.handle_document_symbol(params);
                        send_response(writer, req_id, res)?;
                    }
                }
                _ => {
                    // Only respond with MethodNotFound for requests (messages that carry an `id`).
                    if let Some(req_id) = id {
                        send_error(
                            writer,
                            req_id,
                            -32601,
                            &format!("Method not found: {}", method),
                        )?;
                    }
                }
            }
        }
        Ok(self.shutdown_requested)
    }

    fn set_doc(&mut self, uri: &str, text: String) {
        self.open_docs.insert(uri.to_string(), text.clone());
        if let Some(path) = uri_to_path(uri) {
            self.overrides.insert(path, text);
        }
    }

    fn check_and_publish<W: Write>(&mut self, uri: &str, writer: &mut W) -> Result<(), String> {
        let Some(path) = uri_to_path(uri) else {
            return self.publish_diagnostics(writer, uri, &[]);
        };
        let root = find_repo_root(&path);
        let proof_cache = if root.join("bedrock").is_dir() {
            Some(root.join(".bedrock-proof-cache"))
        } else {
            None
        };
        let opts = CheckOptions {
            proof_cache_dir: proof_cache,
            use_expand_cache: true,
            checked_mode: false,
            rlimit: 5_000_000,
        };

        let doc_text = self.open_docs.get(uri).map(|s| s.as_str());
        match check_program_full(&path, &self.overrides, &opts, None) {
            Ok((entry_mod_path, mods, arts, _timings)) => {
                let root_mod = mods
                    .iter()
                    .find(|m| m.mod_path == entry_mod_path)
                    .cloned();
                let root_art = arts
                    .iter()
                    .find(|a| a.mod_path == entry_mod_path);
                let mut lsp_diags = Vec::new();
                if let (Some(rm), Some(ra)) = (&root_mod, root_art) {
                    let warnings = lint_module(rm, ra, &mods, &arts);
                    for w in &warnings {
                        if diag_belongs_to_path(w, &path, &entry_mod_path) {
                            lsp_diags.push(diag_to_lsp_json(w, doc_text));
                        }
                    }
                    self.cache.insert(
                        uri.to_string(),
                        CachedDoc {
                            entry_mod_path,
                            root_mod: rm.clone(),
                            all_mods: mods,
                            all_arts: arts,
                        },
                    );
                }
                self.publish_diagnostics(writer, uri, &lsp_diags)
            }
            Err(err_str) => {
                // Keep last successful `CachedDoc` intact so hover/definition/symbols stay alive!
                let diags = from_compiler_errors(&err_str);
                let mut lsp_diags = Vec::new();
                for d in &diags {
                    lsp_diags.push(diag_to_lsp_json(d, doc_text));
                }
                self.publish_diagnostics(writer, uri, &lsp_diags)
            }
        }
    }

    fn publish_diagnostics<W: Write>(
        &self,
        writer: &mut W,
        uri: &str,
        diags: &[Json],
    ) -> Result<(), String> {
        let notif = Json::obj(vec![
            ("jsonrpc", Json::str("2.0")),
            ("method", Json::str("textDocument/publishDiagnostics")),
            (
                "params",
                Json::obj(vec![
                    ("uri", Json::str(uri)),
                    ("diagnostics", Json::arr(diags.to_vec())),
                ]),
            ),
        ]);
        write_lsp_message(writer, &notif)
    }

    fn get_doc_text(&self, uri: &str) -> Option<String> {
        if let Some(t) = self.open_docs.get(uri) {
            return Some(t.clone());
        }
        let path = uri_to_path(uri)?;
        std::fs::read_to_string(path).ok()
    }

    // ========================================================================
    // Hover
    // ========================================================================

    fn handle_hover(&self, params: Option<&Json>) -> Json {
        let Some(p) = params else { return Json::Null };
        let Some(uri) = p
            .get("textDocument")
            .and_then(|t| t.get("uri"))
            .and_then(Json::as_str)
        else {
            return Json::Null;
        };
        let Some(pos) = p.get("position") else {
            return Json::Null;
        };
        let (Some(line), Some(ch)) = (
            pos.get("line").and_then(Json::as_u64),
            pos.get("character").and_then(Json::as_u64),
        ) else {
            return Json::Null;
        };
        let Some(text) = self.get_doc_text(uri) else {
            return Json::Null;
        };
        let Some((sym, s_ch, e_ch)) = ident_at_position(&text, line as u32, ch as u32) else {
            return Json::Null;
        };
        let Some(cached) = self.cache.get(uri) else {
            return Json::Null;
        };
        let Some(root_art) = cached.root_art() else {
            return Json::Null;
        };

        let bedrock_line = (line as u32) + 1;
        let markdown =
            hover_markdown_for_symbol(&sym, bedrock_line, root_art, &cached.all_arts);
        match markdown {
            Some(md) => Json::obj(vec![
                (
                    "contents",
                    Json::obj(vec![("kind", Json::str("markdown")), ("value", Json::str(md))]),
                ),
                ("range", lsp_range_json(line as u32, s_ch, line as u32, e_ch)),
            ]),
            None => Json::Null,
        }
    }

    // ========================================================================
    // Go-to-Definition
    // ========================================================================

    fn handle_definition(&self, params: Option<&Json>) -> Json {
        let Some(p) = params else { return Json::Null };
        let Some(uri) = p
            .get("textDocument")
            .and_then(|t| t.get("uri"))
            .and_then(Json::as_str)
        else {
            return Json::Null;
        };
        let Some(pos) = p.get("position") else {
            return Json::Null;
        };
        let (Some(line), Some(ch)) = (
            pos.get("line").and_then(Json::as_u64),
            pos.get("character").and_then(Json::as_u64),
        ) else {
            return Json::Null;
        };
        let Some(text) = self.get_doc_text(uri) else {
            return Json::Null;
        };
        let Some((sym, _, _)) = ident_at_position(&text, line as u32, ch as u32) else {
            return Json::Null;
        };
        let Some(cached) = self.cache.get(uri) else {
            return Json::Null;
        };
        let Some(root_art) = cached.root_art() else {
            return Json::Null;
        };

        let bedrock_line = (line as u32) + 1;
        let Some((target_path, loc, sym_len)) =
            find_definition(&sym, bedrock_line, root_art, &cached.all_arts)
        else {
            return Json::Null;
        };
        let target_uri = path_to_uri(Path::new(&target_path));
        Json::obj(vec![
            ("uri", Json::str(target_uri)),
            ("range", loc_to_lsp_range(&loc, sym_len)),
        ])
    }

    // ========================================================================
    // Document Symbols
    // ========================================================================

    fn handle_document_symbol(&self, params: Option<&Json>) -> Json {
        let Some(uri) = params
            .and_then(|p| p.get("textDocument"))
            .and_then(|t| t.get("uri"))
            .and_then(Json::as_str)
        else {
            return Json::arr(Vec::new());
        };
        if let Some(cached) = self.cache.get(uri) {
            if let Some(art) = cached.root_art() {
                return Json::arr(build_document_symbols(art));
            }
        }
        // Fallback outline from raw S-expressions if file has never successfully checked yet
        if let Some(text) = self.get_doc_text(uri) {
            return Json::arr(build_fallback_sexpr_symbols(uri, &text));
        }
        Json::arr(Vec::new())
    }
}

fn diag_belongs_to_path(d: &Diagnostic, path: &Path, entry_mod_path: &str) -> bool {
    let Some(ref f) = d.file else {
        return true;
    };
    if f == entry_mod_path {
        return true;
    }
    canonical_best_effort(Path::new(f)) == canonical_best_effort(path)
}

fn send_response<W: Write>(writer: &mut W, id: Json, result: Json) -> Result<(), String> {
    let msg = Json::obj(vec![
        ("jsonrpc", Json::str("2.0")),
        ("id", id),
        ("result", result),
    ]);
    write_lsp_message(writer, &msg)
}

fn send_error<W: Write>(
    writer: &mut W,
    id: Json,
    code: i64,
    message: &str,
) -> Result<(), String> {
    let msg = Json::obj(vec![
        ("jsonrpc", Json::str("2.0")),
        ("id", id),
        (
            "error",
            Json::obj(vec![
                ("code", Json::Int(code)),
                ("message", Json::str(message)),
            ]),
        ),
    ]);
    write_lsp_message(writer, &msg)
}

// ============================================================================
// Hover & Definition Resolution Helpers
// ============================================================================

fn strip_alpha_suffix(name: &str) -> &str {
    if let Some(pos) = name.rfind('$') {
        if pos > 0 && name[pos + 1..].bytes().all(|b| b.is_ascii_digit()) {
            return &name[..pos];
        }
    }
    name
}

fn find_local_binding_in_expr(
    e: &Expr,
    sym: &str,
    out: &mut Option<(String, Option<Mode>, Option<Type>, Loc)>,
) {
    match &e.kind {
        ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
            for b in bindings {
                if strip_alpha_suffix(&b.name) == sym {
                    *out = Some((
                        sym.to_string(),
                        Some(b.mode),
                        b.init.ty.clone().or_else(|| b.ty_ann.clone()),
                        b.init.loc.clone(),
                    ));
                }
                find_local_binding_in_expr(&b.init, sym, out);
            }
            find_local_binding_in_expr(body, sym, out);
        }
        ExprKind::ForIndex { var, bound, body } => {
            if strip_alpha_suffix(var) == sym {
                *out = Some((sym.to_string(), Some(Mode::Owned), Some(Type::U64), e.loc.clone()));
            }
            find_local_binding_in_expr(bound, sym, out);
            find_local_binding_in_expr(body, sym, out);
        }
        ExprKind::Match { target, arms, .. } => {
            find_local_binding_in_expr(target, sym, out);
            for arm in arms {
                for (i, v) in arm.vars.iter().enumerate() {
                    if strip_alpha_suffix(v) == sym {
                        *out = Some((
                            sym.to_string(),
                            arm.var_modes.get(i).copied(),
                            arm.var_types.get(i).cloned(),
                            arm.loc.clone(),
                        ));
                    }
                }
                find_local_binding_in_expr(&arm.body, sym, out);
            }
        }
        ExprKind::LetViewCall {
            args,
            names,
            var_modes,
            var_types,
            body,
            ..
        } => {
            for a in args {
                find_local_binding_in_expr(a, sym, out);
            }
            for (i, n) in names.iter().enumerate() {
                if strip_alpha_suffix(n) == sym {
                    *out = Some((
                        sym.to_string(),
                        var_modes.get(i).copied(),
                        var_types.get(i).cloned(),
                        e.loc.clone(),
                    ));
                }
            }
            find_local_binding_in_expr(body, sym, out);
        }
        ExprKind::LetView {
            is_mut,
            names,
            body,
            ..
        } => {
            for n in names {
                if strip_alpha_suffix(n) == sym {
                    *out = Some((
                        sym.to_string(),
                        Some(if *is_mut { Mode::Mut } else { Mode::Ref }),
                        None,
                        e.loc.clone(),
                    ));
                }
            }
            find_local_binding_in_expr(body, sym, out);
        }
        ExprKind::Lambda { params, body, .. } => {
            for p in params {
                if strip_alpha_suffix(&p.name) == sym {
                    *out = Some((sym.to_string(), Some(p.mode), Some(p.ty.clone()), e.loc.clone()));
                }
            }
            find_local_binding_in_expr(body, sym, out);
        }
        ExprKind::If {
            cond,
            then_br,
            else_br,
        } => {
            find_local_binding_in_expr(cond, sym, out);
            find_local_binding_in_expr(then_br, sym, out);
            find_local_binding_in_expr(else_br, sym, out);
        }
        ExprKind::Begin(es) | ExprKind::ArrayMake(es) => {
            for x in es {
                find_local_binding_in_expr(x, sym, out);
            }
        }
        ExprKind::Handle { body, clauses } => {
            find_local_binding_in_expr(body, sym, out);
            for cl in clauses {
                for v in &cl.vars {
                    if strip_alpha_suffix(v) == sym {
                        *out = Some((sym.to_string(), Some(Mode::Owned), None, cl.loc.clone()));
                    }
                }
                find_local_binding_in_expr(&cl.body, sym, out);
            }
        }
        ExprKind::Switch {
            target,
            arms,
            default,
        } => {
            find_local_binding_in_expr(target, sym, out);
            for arm in arms {
                find_local_binding_in_expr(&arm.body, sym, out);
            }
            find_local_binding_in_expr(default, sym, out);
        }
        ExprKind::Return(x)
        | ExprKind::Unsafe(x)
        | ExprKind::WithEpoch(x)
        | ExprKind::WithArena { body: x, .. }
        | ExprKind::Break { expr: x, .. }
        | ExprKind::Field { target: x, .. }
        | ExprKind::ArrayRepeat { val: x, .. }
        | ExprKind::TlsSet { val: x, .. } => find_local_binding_in_expr(x, sym, out),
        ExprKind::Defer { cleanup, body } => {
            find_local_binding_in_expr(cleanup, sym, out);
            find_local_binding_in_expr(body, sym, out);
        }
        ExprKind::Call { args, .. }
        | ExprKind::TailCall { args, .. }
        | ExprKind::Prim { args, .. }
        | ExprKind::Recur { args, .. }
        | ExprKind::Perform { args, .. }
        | ExprKind::StructMake {
            field_exprs: args, ..
        }
        | ExprKind::UnionMake {
            field_exprs: args, ..
        }
        | ExprKind::ActorSpawn { inits: args, .. } => {
            for a in args {
                find_local_binding_in_expr(a, sym, out);
            }
        }
        ExprKind::SetField { target, val, .. } => {
            find_local_binding_in_expr(target, sym, out);
            find_local_binding_in_expr(val, sym, out);
        }
        ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
            find_local_binding_in_expr(target, sym, out);
            find_local_binding_in_expr(index, sym, out);
        }
        ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
            find_local_binding_in_expr(target, sym, out);
            find_local_binding_in_expr(index, sym, out);
            find_local_binding_in_expr(val, sym, out);
        }
        _ => {}
    }
}

fn find_local_in_enclosing_fn(
    art: &ModuleArtifact,
    bedrock_line: u32,
    sym: &str,
) -> Option<(String, Option<Mode>, Option<Type>, Loc)> {
    // Pick the fn/export-c/test whose loc.line <= bedrock_line and is closest to bedrock_line.
    enum Owner<'a> {
        Fn(&'a DFn),
        ExportC(&'a DExportC),
        Test(&'a DTest),
    }
    let mut best: Option<(u32, Owner<'_>)> = None;
    for f in &art.fns {
        if f.loc.line > 0 && f.loc.line <= bedrock_line {
            if best.as_ref().map_or(true, |(bl, _)| f.loc.line >= *bl) {
                best = Some((f.loc.line, Owner::Fn(f)));
            }
        }
    }
    for ex in &art.exports_c {
        if ex.loc.line > 0 && ex.loc.line <= bedrock_line {
            if best.as_ref().map_or(true, |(bl, _)| ex.loc.line >= *bl) {
                best = Some((ex.loc.line, Owner::ExportC(ex)));
            }
        }
    }
    for t in &art.tests {
        if t.loc.line > 0 && t.loc.line <= bedrock_line {
            if best.as_ref().map_or(true, |(bl, _)| t.loc.line >= *bl) {
                best = Some((t.loc.line, Owner::Test(t)));
            }
        }
    }

    let (_, owner) = best?;
    match owner {
        Owner::Fn(f) => {
            for g in &f.ghosts {
                if g.name == sym {
                    return Some((
                        g.name.clone(),
                        Some(Mode::Owned),
                        Some(g.ty.clone()),
                        f.loc.clone(),
                    ));
                }
            }
            for p in &f.params {
                if p.name == sym {
                    return Some((p.name.clone(), Some(p.mode), Some(p.ty.clone()), f.loc.clone()));
                }
            }
            let mut found = None;
            find_local_binding_in_expr(&f.body, sym, &mut found);
            found
        }
        Owner::ExportC(ex) => {
            for p in &ex.params {
                if p.name == sym {
                    return Some((p.name.clone(), Some(p.mode), Some(p.ty.clone()), ex.loc.clone()));
                }
            }
            let mut found = None;
            find_local_binding_in_expr(&ex.body, sym, &mut found);
            found
        }
        Owner::Test(t) => {
            let mut found = None;
            find_local_binding_in_expr(&t.body, sym, &mut found);
            found
        }
    }
}

fn hover_markdown_for_symbol(
    sym: &str,
    bedrock_line: u32,
    root_art: &ModuleArtifact,
    all_arts: &[ModuleArtifact],
) -> Option<String> {
    let (all_structs, all_unions) = collect_layout_tables(all_arts);
    let lcache = LayoutCache::default();
    let lenv = LayoutEnv {
        structs: (&all_structs).into(),
        unions: (&all_unions).into(),
        ptr_size: std::mem::size_of::<usize>(),
        cache: Some(&lcache),
    };

    // 1. Top-level declarations (prefer root_art, then imports)
    let ordered: Vec<&ModuleArtifact> = std::iter::once(root_art)
        .chain(all_arts.iter().filter(|a| a.mod_path != root_art.mod_path))
        .collect();

    for art in &ordered {
        if let Some(f) = art.fns.iter().find(|f| f.name == sym) {
            let mut md = format!("```racket\n{}\n```", format_fn_sig(f));
            if !f.effects.is_empty() {
                let es: Vec<&str> = f.effects.iter().map(|e| e.name.as_str()).collect();
                md.push_str(&format!("\n\n**Effects:** `{}`", es.join(" ")));
            }
            if !f.requires.is_empty() {
                let rs: Vec<String> = f.requires.iter().map(|r| format!("`{}`", r)).collect();
                md.push_str(&format!("\n\n**Requires:** {}", rs.join(", ")));
            }
            if !f.ensures.is_empty() {
                let es: Vec<String> = f.ensures.iter().map(|e| format!("`{}`", e)).collect();
                md.push_str(&format!("\n\n**Ensures:** {}", es.join(", ")));
            }
            let attrs = format_fn_attrs(&f.attrs);
            if !attrs.is_empty() {
                md.push_str(&format!("\n\n**Attrs:** `{}`", attrs.join(" ")));
            }
            let ps = ProofSummary::from_art_fn(art, &f.name);
            if ps.total > 0 {
                md.push_str(&format!("\n\n**Proofs:** {}", ps.summary_line()));
            }
            return Some(md);
        }

        if let Some(ex) = art.exports_c.iter().find(|f| f.name == sym) {
            let mut md = format!("```racket\n{}\n```", format_export_c_sig(ex));
            let ps = ProofSummary::from_art_fn(art, &ex.name);
            if ps.total > 0 {
                md.push_str(&format!("\n\n**Proofs:** {}", ps.summary_line()));
            }
            return Some(md);
        }

        if let Some(ic) = art.imports_c.iter().find(|f| f.name == sym) {
            return Some(format!("```racket\n{}\n```", format_import_c_sig(ic)));
        }

        if let Some(st) = art.structs.iter().find(|s| s.name == sym) {
            let mut md = format!("```racket\n{}\n```", format_struct_sig(st));
            let layout_txt = format_struct_layout_text(&art.mod_path, st, &lenv);
            if !layout_txt.is_empty() {
                md.push_str(&format!("\n\n```text\n{}\n```", layout_txt.trim_end()));
            }
            return Some(md);
        }

        if let Some(u) = art.unions.iter().find(|u| u.name == sym) {
            let mut md = format!("```racket\n{}\n```", format_union_sig(u));
            let layout_txt = format_union_layout_text(&art.mod_path, u, &lenv);
            if !layout_txt.is_empty() {
                md.push_str(&format!("\n\n```text\n{}\n```", layout_txt.trim_end()));
            }
            return Some(md);
        }

        // Union variant constructor
        for u in &art.unions {
            if let Some(v) = u.variants.iter().find(|v| v.tag == sym) {
                let fs: Vec<String> = v
                    .fields
                    .iter()
                    .map(|f| format!("[{} : {}]", f.name, f.ty))
                    .collect();
                let sig = if fs.is_empty() {
                    format!("({}) ;; variant of {}", v.tag, u.name)
                } else {
                    format!("({} {}) ;; variant of {}", v.tag, fs.join(" "), u.name)
                };
                return Some(format!("```racket\n{}\n```", sig));
            }
        }

        if let Some(e) = art.effects.iter().find(|e| e.name == sym) {
            return Some(format!("```racket\n{}\n```", format_effect_sig(e)));
        }

        if let Some(c) = art.consts.iter().find(|c| c.name == sym) {
            return Some(format!("```racket\n{}\n```", format_const_sig(c)));
        }

        if let Some(g) = art.globals.iter().find(|g| g.name == sym) {
            return Some(format!("```racket\n{}\n```", format_global_sig(g)));
        }

        if let Some(dt) = art.dispatch_tables.iter().find(|d| d.name == sym) {
            return Some(format!("```racket\n{}\n```", format_dispatch_table_sig(dt)));
        }

        if let Some(a) = art.actors.iter().find(|a| a.name == sym) {
            return Some(format!("```racket\n{}\n```", format_actor_sig(a)));
        }
    }

    // 2. Local parameter / binding in enclosing function
    if let Some((name, mode, ty, _loc)) = find_local_in_enclosing_fn(root_art, bedrock_line, sym) {
        let desc = match (mode, ty) {
            (Some(m), Some(t)) => format_param(&KParam {
                name,
                mode: m,
                ty: t,
                scoped_to: None,
            }),
            (None, Some(t)) => format!("[{} : {}]", name, t),
            (Some(m), None) => format!("[{} : {:?}]", name, m),
            (None, None) => name,
        };
        return Some(format!("```racket\n{}\n```\n\n*(local binding)*", desc));
    }

    // 3. Struct field fallback
    for art in &ordered {
        for st in &art.structs {
            if let Some(f) = st.fields.iter().find(|f| f.name == sym) {
                let mut md = format!(
                    "```racket\n[{} : {}]\n```\n\nField of struct `{}`",
                    f.name, f.ty, st.name
                );
                if st.forall.is_empty() {
                    let kref = KRef::qualified(&art.mod_path, &st.name);
                    if let Ok(info) = lenv.struct_layout(&kref, &[]) {
                        if let Some(&off) = info.field_offsets.get(&f.name) {
                            md.push_str(&format!(" (byte offset `+{}`)", off));
                        }
                    }
                }
                return Some(md);
            }
        }
    }

    None
}

fn resolve_decl_path(art: &ModuleArtifact, loc: &Loc) -> String {
    let f = loc.file.as_ref();
    if !f.is_empty() && f != "<unknown>" {
        f.to_string()
    } else {
        art.mod_path.clone()
    }
}

fn find_definition(
    sym: &str,
    bedrock_line: u32,
    root_art: &ModuleArtifact,
    all_arts: &[ModuleArtifact],
) -> Option<(String, Loc, u32)> {
    let ordered: Vec<&ModuleArtifact> = std::iter::once(root_art)
        .chain(all_arts.iter().filter(|a| a.mod_path != root_art.mod_path))
        .collect();

    // 1. Top-level declarations (prefer root_art, then imports)
    for art in &ordered {
        if let Some(f) = art.fns.iter().find(|f| f.name == sym) {
            return Some((resolve_decl_path(art, &f.loc), f.loc.clone(), f.name.len() as u32));
        }
        if let Some(ex) = art.exports_c.iter().find(|f| f.name == sym) {
            return Some((
                resolve_decl_path(art, &ex.loc),
                ex.loc.clone(),
                ex.name.len() as u32,
            ));
        }
        if let Some(ic) = art.imports_c.iter().find(|f| f.name == sym) {
            return Some((
                resolve_decl_path(art, &ic.loc),
                ic.loc.clone(),
                ic.name.len() as u32,
            ));
        }
        if let Some(st) = art.structs.iter().find(|s| s.name == sym) {
            return Some((
                resolve_decl_path(art, &st.loc),
                st.loc.clone(),
                st.name.len() as u32,
            ));
        }
        if let Some(u) = art.unions.iter().find(|u| u.name == sym) {
            return Some((
                resolve_decl_path(art, &u.loc),
                u.loc.clone(),
                u.name.len() as u32,
            ));
        }
        for u in &art.unions {
            if u.variants.iter().any(|v| v.tag == sym) {
                return Some((
                    resolve_decl_path(art, &u.loc),
                    u.loc.clone(),
                    sym.len() as u32,
                ));
            }
        }
        if let Some(e) = art.effects.iter().find(|e| e.name == sym) {
            return Some((
                resolve_decl_path(art, &e.loc),
                e.loc.clone(),
                e.name.len() as u32,
            ));
        }
        if let Some(c) = art.consts.iter().find(|c| c.name == sym) {
            return Some((
                resolve_decl_path(art, &c.loc),
                c.loc.clone(),
                c.name.len() as u32,
            ));
        }
        if let Some(g) = art.globals.iter().find(|g| g.name == sym) {
            return Some((
                resolve_decl_path(art, &g.loc),
                g.loc.clone(),
                g.name.len() as u32,
            ));
        }
        if let Some(dt) = art.dispatch_tables.iter().find(|d| d.name == sym) {
            return Some((
                resolve_decl_path(art, &dt.loc),
                dt.loc.clone(),
                dt.name.len() as u32,
            ));
        }
        if let Some(a) = art.actors.iter().find(|a| a.name == sym) {
            return Some((
                resolve_decl_path(art, &a.loc),
                a.loc.clone(),
                a.name.len() as u32,
            ));
        }
        if let Some(t) = art.tests.iter().find(|t| t.name == sym) {
            return Some((
                resolve_decl_path(art, &t.loc),
                t.loc.clone(),
                t.name.len() as u32,
            ));
        }
    }

    // 2. Local binding in enclosing fn
    if let Some((name, _, _, loc)) = find_local_in_enclosing_fn(root_art, bedrock_line, sym) {
        return Some((
            resolve_decl_path(root_art, &loc),
            loc,
            name.len() as u32,
        ));
    }

    // 3. Struct field -> owning struct
    for art in &ordered {
        for st in &art.structs {
            if st.fields.iter().any(|f| f.name == sym) {
                return Some((
                    resolve_decl_path(art, &st.loc),
                    st.loc.clone(),
                    st.name.len() as u32,
                ));
            }
        }
    }

    None
}

// ============================================================================
// DocumentSymbol Builder
// ============================================================================

fn mk_doc_symbol(name: &str, detail: &str, kind: i64, loc: &Loc, children: Vec<Json>) -> Json {
    let range = loc_to_lsp_range(loc, name.len() as u32);
    let mut fields = vec![
        ("name", Json::str(name)),
        ("detail", Json::str(detail)),
        ("kind", Json::Int(kind)),
        ("range", range.clone()),
        ("selectionRange", range),
    ];
    if !children.is_empty() {
        fields.push(("children", Json::arr(children)));
    }
    Json::obj(fields)
}

fn build_document_symbols(art: &ModuleArtifact) -> Vec<Json> {
    // LSP SymbolKind constants:
    // Class=5, Method=6, Field=8, Enum=10, Function=12, Variable=13, Constant=14,
    // Array=18, EnumMember=22, Struct=23, Event=24
    let mut items: Vec<(u32, Json)> = Vec::new();

    for st in &art.structs {
        let children: Vec<Json> = st
            .fields
            .iter()
            .map(|f| mk_doc_symbol(&f.name, &f.ty.to_string(), 8, &st.loc, Vec::new()))
            .collect();
        items.push((
            st.loc.line,
            mk_doc_symbol(&st.name, &format_struct_sig(st), 23, &st.loc, children),
        ));
    }
    for u in &art.unions {
        let children: Vec<Json> = u
            .variants
            .iter()
            .map(|v| mk_doc_symbol(&v.tag, &u.name, 22, &u.loc, Vec::new()))
            .collect();
        items.push((
            u.loc.line,
            mk_doc_symbol(&u.name, &format_union_sig(u), 10, &u.loc, children),
        ));
    }
    for e in &art.effects {
        items.push((
            e.loc.line,
            mk_doc_symbol(&e.name, &format_effect_sig(e), 24, &e.loc, Vec::new()),
        ));
    }
    for c in &art.consts {
        items.push((
            c.loc.line,
            mk_doc_symbol(&c.name, &c.ty.to_string(), 14, &c.loc, Vec::new()),
        ));
    }
    for g in &art.globals {
        items.push((
            g.loc.line,
            mk_doc_symbol(&g.name, &g.ty.to_string(), 13, &g.loc, Vec::new()),
        ));
    }
    for dt in &art.dispatch_tables {
        items.push((
            dt.loc.line,
            mk_doc_symbol(&dt.name, &format_dispatch_table_sig(dt), 18, &dt.loc, Vec::new()),
        ));
    }
    for a in &art.actors {
        let children: Vec<Json> = a
            .handlers
            .iter()
            .map(|h| {
                mk_doc_symbol(
                    &h.msg_name,
                    &format!("-> {}", h.ret_ty),
                    6,
                    &h.loc,
                    Vec::new(),
                )
            })
            .collect();
        items.push((
            a.loc.line,
            mk_doc_symbol(&a.name, &format_actor_sig(a), 5, &a.loc, children),
        ));
    }
    for ic in &art.imports_c {
        items.push((
            ic.loc.line,
            mk_doc_symbol(&ic.name, &format_import_c_sig(ic), 12, &ic.loc, Vec::new()),
        ));
    }
    for f in &art.fns {
        items.push((
            f.loc.line,
            mk_doc_symbol(&f.name, &format_fn_sig(f), 12, &f.loc, Vec::new()),
        ));
    }
    for ex in &art.exports_c {
        items.push((
            ex.loc.line,
            mk_doc_symbol(&ex.name, &format_export_c_sig(ex), 12, &ex.loc, Vec::new()),
        ));
    }
    for t in &art.tests {
        let detail = if t.deterministic { "define-dst" } else { "define-test" };
        items.push((
            t.loc.line,
            mk_doc_symbol(&t.name, detail, 12, &t.loc, Vec::new()),
        ));
    }

    items.sort_by_key(|(line, _)| *line);
    items.into_iter().map(|(_, j)| j).collect()
}

fn build_fallback_sexpr_symbols(uri: &str, src: &str) -> Vec<Json> {
    let Ok(pf) = parse_file(uri, src) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for form in &pf.forms {
        let Some(xs) = form.as_list() else { continue };
        let Some(head) = xs.first().and_then(|x| x.as_sym()) else {
            continue;
        };
        let kind = match head {
            "define-fn" | "define-view" | "export-c" | "import-c" | "define-test" | "define-dst" => 12,
            "define-struct" => 23,
            "define-union" => 10,
            "define-effect" => 24,
            "define-const" => 14,
            "define-static" | "define-thread-local" => 13,
            "define-dispatch-table" => 18,
            "define-actor" => 5,
            _ => continue,
        };
        let name = xs
            .get(1)
            .and_then(|x| x.as_list().and_then(|l| l.first()).unwrap_or(x).as_sym());
        if let Some(n) = name {
            out.push(mk_doc_symbol(n, head, kind, &form.loc, Vec::new()));
        }
    }
    out
}

pub fn run_lsp_stdio() -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = BufWriter::new(stdout.lock());
    let mut server = LspServer::new();
    let _clean = server.serve(&mut reader, &mut writer)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn frame(msg: &Json) -> Vec<u8> {
        let body = msg.to_string();
        format!("Content-Length: {}\r\n\r\n{}", body.len(), body).into_bytes()
    }

    fn read_all_messages(bytes: &[u8]) -> Vec<Json> {
        let mut cursor = Cursor::new(bytes);
        let mut msgs = Vec::new();
        while let Ok(Some(m)) = read_lsp_message(&mut cursor) {
            msgs.push(m);
        }
        msgs
    }

    #[test]
    fn lsp_end_to_end_session_in_process() {
        let tmp = std::env::temp_dir().join(format!("bedrock-lsp-unit-{}.rkt", std::process::id()));
        let good_src = r#"#lang bedrock
(provide Point add-point)

(define-struct Point #:layout c
  [x : u64]
  [y : u64])

(define-fn (add-point [p : (Ref Point)]) -> u64
  #:requires (< (field p x) 1000)
  #:requires (< (field p y) 1000)
  (+ (field p x) (field p y)))

(export-c (run [a : u64]) -> u64
  (if (< a 1000)
      (let ([pt (Point a 1)])
        (add-point pt))
      0))
"#;
        std::fs::write(&tmp, good_src).unwrap();
        let uri = path_to_uri(&tmp);

        let broken_src = r#"#lang bedrock
(define-fn (broken [x : u64]) -> u64
  (let ([y (+ x 1)])
    (+ y #t)))
"#;

        let mut input = Vec::new();
        // 1. initialize
        input.extend(frame(&Json::obj(vec![
            ("jsonrpc", Json::str("2.0")),
            ("id", Json::Int(1)),
            ("method", Json::str("initialize")),
            ("params", Json::obj(Vec::<(&str, Json)>::new())),
        ])));
        // 2. initialized
        input.extend(frame(&Json::obj(vec![
            ("jsonrpc", Json::str("2.0")),
            ("method", Json::str("initialized")),
            ("params", Json::obj(Vec::<(&str, Json)>::new())),
        ])));
        // 3. didOpen
        input.extend(frame(&Json::obj(vec![
            ("jsonrpc", Json::str("2.0")),
            ("method", Json::str("textDocument/didOpen")),
            (
                "params",
                Json::obj(vec![(
                    "textDocument",
                    Json::obj(vec![
                        ("uri", Json::str(uri.as_str())),
                        ("languageId", Json::str("bedrock")),
                        ("version", Json::Int(1)),
                        ("text", Json::str(good_src)),
                    ]),
                )]),
            ),
        ])));
        // 4. hover on `add-point` call at line 15 (0-based), col 10
        input.extend(frame(&Json::obj(vec![
            ("jsonrpc", Json::str("2.0")),
            ("id", Json::Int(2)),
            ("method", Json::str("textDocument/hover")),
            (
                "params",
                Json::obj(vec![
                    ("textDocument", Json::obj(vec![("uri", Json::str(uri.as_str()))])),
                    (
                        "position",
                        Json::obj(vec![("line", Json::Int(15)), ("character", Json::Int(11))]),
                    ),
                ]),
            ),
        ])));
        // 5. definition on `add-point` call at line 15, col 11 -> line 7 (0-based)
        input.extend(frame(&Json::obj(vec![
            ("jsonrpc", Json::str("2.0")),
            ("id", Json::Int(3)),
            ("method", Json::str("textDocument/definition")),
            (
                "params",
                Json::obj(vec![
                    ("textDocument", Json::obj(vec![("uri", Json::str(uri.as_str()))])),
                    (
                        "position",
                        Json::obj(vec![("line", Json::Int(15)), ("character", Json::Int(11))]),
                    ),
                ]),
            ),
        ])));
        // 6. documentSymbol
        input.extend(frame(&Json::obj(vec![
            ("jsonrpc", Json::str("2.0")),
            ("id", Json::Int(4)),
            ("method", Json::str("textDocument/documentSymbol")),
            (
                "params",
                Json::obj(vec![(
                    "textDocument",
                    Json::obj(vec![("uri", Json::str(uri.as_str()))]),
                )]),
            ),
        ])));
        // 7. didChange with a type error
        input.extend(frame(&Json::obj(vec![
            ("jsonrpc", Json::str("2.0")),
            ("method", Json::str("textDocument/didChange")),
            (
                "params",
                Json::obj(vec![
                    (
                        "textDocument",
                        Json::obj(vec![
                            ("uri", Json::str(uri.as_str())),
                            ("version", Json::Int(2)),
                        ]),
                    ),
                    (
                        "contentChanges",
                        Json::arr(vec![Json::obj(vec![("text", Json::str(broken_src))])]),
                    ),
                ]),
            ),
        ])));
        // 8. shutdown + exit
        input.extend(frame(&Json::obj(vec![
            ("jsonrpc", Json::str("2.0")),
            ("id", Json::Int(5)),
            ("method", Json::str("shutdown")),
        ])));
        input.extend(frame(&Json::obj(vec![
            ("jsonrpc", Json::str("2.0")),
            ("method", Json::str("exit")),
        ])));

        let mut reader = Cursor::new(input);
        let mut out_bytes = Vec::new();
        let mut srv = LspServer::new();
        let clean = srv.serve(&mut reader, &mut out_bytes).expect("serve ok");
        let _ = std::fs::remove_file(&tmp);
        assert!(clean);

        let msgs = read_all_messages(&out_bytes);
        // Expected messages:
        // [0] initialize response (id=1)
        // [1] publishDiagnostics for good_src (empty!)
        // [2] hover response (id=2)
        // [3] definition response (id=3)
        // [4] documentSymbol response (id=4)
        // [5] publishDiagnostics for broken_src (1 error!)
        // [6] shutdown response (id=5)
        assert_eq!(msgs.len(), 7, "got msgs: {:?}", msgs);

        assert_eq!(msgs[0].get("id").and_then(Json::as_i64), Some(1));
        assert!(msgs[0]
            .get("result")
            .and_then(|r| r.get("capabilities"))
            .and_then(|c| c.get("hoverProvider"))
            .and_then(Json::as_bool)
            == Some(true));

        assert_eq!(
            msgs[1].get("method").and_then(Json::as_str),
            Some("textDocument/publishDiagnostics")
        );
        assert_eq!(
            msgs[1]
                .get("params")
                .and_then(|p| p.get("diagnostics"))
                .and_then(Json::as_array)
                .map(|a| a.len()),
            Some(0)
        );

        let hover_val = msgs[2]
            .get("result")
            .and_then(|r| r.get("contents"))
            .and_then(|c| c.get("value"))
            .and_then(Json::as_str)
            .expect("hover markdown");
        assert!(
            hover_val.contains("define-fn (add-point"),
            "unexpected hover: {}",
            hover_val
        );

        let def_line = msgs[3]
            .get("result")
            .and_then(|r| r.get("range"))
            .and_then(|r| r.get("start"))
            .and_then(|s| s.get("line"))
            .and_then(Json::as_u64);
        assert_eq!(def_line, Some(7), "definition line mismatch: {:?}", msgs[3]);

        let syms = msgs[4]
            .get("result")
            .and_then(Json::as_array)
            .expect("document symbols");
        let sym_names: Vec<&str> = syms
            .iter()
            .filter_map(|s| s.get("name").and_then(Json::as_str))
            .collect();
        assert_eq!(sym_names, vec!["Point", "add-point", "run"]);

        let err_diags = msgs[5]
            .get("params")
            .and_then(|p| p.get("diagnostics"))
            .and_then(Json::as_array)
            .expect("error diagnostics");
        assert!(!err_diags.is_empty(), "expected error diagnostic on broken_src");
        assert_eq!(
            err_diags[0].get("severity").and_then(Json::as_i64),
            Some(1)
        );

        assert_eq!(msgs[6].get("id").and_then(Json::as_i64), Some(5));
        assert!(msgs[6].get("result").unwrap().is_null());
    }
}
