//! Lossless CST S-expression formatter for Bedrock (`.rkt` / `.brk`).
//!
//! Preserves `;` line comments, `#| ... |#` nested block comments, `#;` datum
//! comments, blank lines (clamped to `<= 1`), `#lang ...` headers, bracket
//! shapes (`()`/`[]`/`{}`), prefix syntax (`'`, `` ` ``, `,`, `,@`, `#'`, etc.),
//! and exact atom spelling (`#xFF`, `#\newline`, escapes, strings).

use std::path::{Path, PathBuf};

use crate::json::Json;

pub const DEFAULT_WIDTH: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delim {
    Paren,
    Bracket,
    Brace,
}

impl Delim {
    fn open(self) -> char {
        match self {
            Delim::Paren => '(',
            Delim::Bracket => '[',
            Delim::Brace => '{',
        }
    }

    fn close(self) -> char {
        match self {
            Delim::Paren => ')',
            Delim::Bracket => ']',
            Delim::Brace => '}',
        }
    }
}

#[derive(Clone, Debug)]
pub enum Trivia {
    BlankLine,
    LineComment(String),
    BlockComment(String),
    DatumComment(Box<CstNode>),
}

#[derive(Clone, Debug)]
pub enum CstKind {
    Atom(String),
    Prefix {
        prefix: String,
        inner_trivia: Vec<Trivia>,
        target: Box<CstNode>,
    },
    List {
        delim: Delim,
        elems: Vec<CstNode>,
        trailing_trivia: Vec<Trivia>,
    },
}

#[derive(Clone, Debug)]
pub struct CstNode {
    pub leading: Vec<Trivia>,
    pub kind: CstKind,
    pub trailing_comment: Option<String>,
}

#[derive(Clone, Debug)]
pub struct CstFile {
    pub pre_lang_trivia: Vec<Trivia>,
    pub lang_line: Option<String>,
    pub forms: Vec<CstNode>,
    pub eof_trivia: Vec<Trivia>,
}

// ============================================================================
// Lossless CST Parser
// ============================================================================

struct CstParser<'a> {
    file: &'a str,
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: u32,
    col: u32,
}

impl<'a> CstParser<'a> {
    fn new(file: &'a str, src: &'a str) -> Self {
        Self {
            file,
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, delta: usize) -> Option<u8> {
        self.bytes.get(self.pos + delta).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = *self.bytes.get(self.pos)?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(b)
    }

    fn err(&self, msg: impl std::fmt::Display) -> String {
        format!("{}:{}:{}: {}", self.file, self.line, self.col, msg)
    }

    fn next_is_delim(&self, delta: usize) -> bool {
        self.peek_at(delta).map_or(true, is_delim)
    }

    /// Scan whitespace, blank lines, `;` comments, `#|...|#` block comments, and `#;` datum comments.
    fn scan_trivia(&mut self, allow_leading_blank: bool) -> Result<Vec<Trivia>, String> {
        let mut out: Vec<Trivia> = Vec::new();
        let mut can_emit_blank = allow_leading_blank;

        loop {
            let mut newlines = 0usize;
            while let Some(b) = self.peek() {
                if b == b'\n' {
                    newlines += 1;
                    self.bump();
                } else if b.is_ascii_whitespace() {
                    self.bump();
                } else {
                    break;
                }
            }
            if newlines >= 2 && can_emit_blank && !matches!(out.last(), Some(Trivia::BlankLine)) {
                out.push(Trivia::BlankLine);
            }

            match self.peek() {
                Some(b';') => {
                    let start = self.pos;
                    while let Some(b) = self.peek() {
                        if b == b'\n' {
                            break;
                        }
                        self.bump();
                    }
                    let raw = self.src[start..self.pos].trim_end();
                    out.push(Trivia::LineComment(raw.to_string()));
                    can_emit_blank = true;
                    // Consume the newline ending the line comment so the next loop counts blank lines accurately
                    if self.peek() == Some(b'\n') {
                        self.bump();
                        // Now if another newline immediately follows (with optional spaces), that's a blank line!
                        // Wait: count blank lines relative to end of line comment:
                        // If we consumed the 1 newline terminating `;`, then 1 MORE newline means a blank line!
                        let mut extra_nl = 0usize;
                        let saved = (self.pos, self.line, self.col);
                        while let Some(b) = self.peek() {
                            if b == b'\n' {
                                extra_nl += 1;
                                self.bump();
                            } else if b == b' ' || b == b'\t' || b == b'\r' {
                                self.bump();
                            } else {
                                break;
                            }
                        }
                        if extra_nl >= 1 {
                            if !matches!(out.last(), Some(Trivia::BlankLine)) {
                                out.push(Trivia::BlankLine);
                            }
                        } else {
                            // Restore horizontal spaces (harmless, next loop will skip them)
                            (self.pos, self.line, self.col) = saved;
                        }
                    }
                }
                Some(b'#') if self.peek_at(1) == Some(b'|') => {
                    let text = self.scan_block_comment()?;
                    out.push(Trivia::BlockComment(text));
                    can_emit_blank = true;
                }
                Some(b'#') if self.peek_at(1) == Some(b';') => {
                    self.bump();
                    self.bump();
                    let target = self.parse_node(false, false)?;
                    out.push(Trivia::DatumComment(Box::new(target)));
                    can_emit_blank = true;
                }
                _ => break,
            }
        }
        Ok(out)
    }

    fn scan_block_comment(&mut self) -> Result<String, String> {
        let start = self.pos;
        let start_line = self.line;
        let start_col = self.col;
        self.bump(); // '#'
        self.bump(); // '|'
        let mut depth = 1usize;
        while depth > 0 {
            match (self.peek(), self.peek_at(1)) {
                (Some(b'#'), Some(b'|')) => {
                    self.bump();
                    self.bump();
                    depth += 1;
                }
                (Some(b'|'), Some(b'#')) => {
                    self.bump();
                    self.bump();
                    depth -= 1;
                }
                (Some(_), _) => {
                    self.bump();
                }
                (None, _) => {
                    return Err(format!(
                        "{}:{}:{}: unterminated #| block comment",
                        self.file, start_line, start_col
                    ));
                }
            }
        }
        Ok(self.src[start..self.pos].to_string())
    }

    /// Scan an optional end-of-line `; ...` comment on the SAME line immediately after a node.
    fn scan_trailing_comment(&mut self) -> Option<String> {
        let saved = (self.pos, self.line, self.col);
        while let Some(b) = self.peek() {
            if b == b' ' || b == b'\t' || b == b'\r' {
                self.bump();
            } else {
                break;
            }
        }
        if self.peek() == Some(b';') {
            let start = self.pos;
            while let Some(b) = self.peek() {
                if b == b'\n' {
                    break;
                }
                self.bump();
            }
            let text = self.src[start..self.pos].trim_end().to_string();
            Some(text)
        } else {
            (self.pos, self.line, self.col) = saved;
            None
        }
    }

    fn parse_file(&mut self) -> Result<CstFile, String> {
        let mut pre_lang_trivia = self.scan_trivia(false)?;
        let mut lang_line = None;

        if self.src[self.pos..].starts_with("#lang")
            && self.peek_at(5).map_or(true, |b| b.is_ascii_whitespace())
        {
            let start = self.pos;
            while let Some(b) = self.peek() {
                if b == b'\n' {
                    self.bump();
                    break;
                }
                self.bump();
            }
            lang_line = Some(self.src[start..self.pos].trim_end().to_string());
        }

        let mut forms = Vec::new();
        let mut first_after_lang = lang_line.is_some();

        loop {
            let allow_blank = !forms.is_empty() && !first_after_lang;
            let mut trivia = if first_after_lang {
                // Consume leading trivia after #lang without emitting a leading blank line
                self.scan_trivia(false)?
            } else if forms.is_empty() && lang_line.is_none() {
                // Move pre_lang_trivia onto the first form if there was no #lang
                let mut t = std::mem::take(&mut pre_lang_trivia);
                t.extend(self.scan_trivia(false)?);
                t
            } else {
                self.scan_trivia(allow_blank)?
            };
            first_after_lang = false;

            if self.peek().is_none() {
                while matches!(trivia.last(), Some(Trivia::BlankLine)) {
                    trivia.pop();
                }
                return Ok(CstFile {
                    pre_lang_trivia,
                    lang_line,
                    forms,
                    eof_trivia: trivia,
                });
            }

            let mut node = self.parse_node_body(true)?;
            node.leading = trivia;
            forms.push(node);
        }
    }

    fn parse_node(
        &mut self,
        allow_leading_blank: bool,
        attach_trailing: bool,
    ) -> Result<CstNode, String> {
        let leading = self.scan_trivia(allow_leading_blank)?;
        let mut node = self.parse_node_body(attach_trailing)?;
        node.leading = leading;
        Ok(node)
    }

    fn parse_node_body(&mut self, attach_trailing: bool) -> Result<CstNode, String> {
        let Some(b) = self.peek() else {
            return Err(self.err("unexpected end of file"));
        };

        let kind = match b {
            b'(' | b'[' | b'{' => self.parse_list()?,
            b')' | b']' | b'}' => {
                return Err(self.err(format!("unexpected closing delimiter '{}'", b as char)));
            }
            b'"' => CstKind::Atom(self.scan_string()?),
            b'\'' => {
                self.bump();
                let inner_trivia = self.scan_trivia(false)?;
                let target = self.parse_node_body(false)?;
                CstKind::Prefix {
                    prefix: "'".to_string(),
                    inner_trivia,
                    target: Box::new(target),
                }
            }
            b'`' => {
                self.bump();
                let inner_trivia = self.scan_trivia(false)?;
                let target = self.parse_node_body(false)?;
                CstKind::Prefix {
                    prefix: "`".to_string(),
                    inner_trivia,
                    target: Box::new(target),
                }
            }
            b',' => {
                self.bump();
                let prefix = if self.peek() == Some(b'@') {
                    self.bump();
                    ",@"
                } else {
                    ","
                };
                let inner_trivia = self.scan_trivia(false)?;
                let target = self.parse_node_body(false)?;
                CstKind::Prefix {
                    prefix: prefix.to_string(),
                    inner_trivia,
                    target: Box::new(target),
                }
            }
            b'#' => self.parse_hash()?,
            _ => CstKind::Atom(self.scan_atom()?),
        };

        let trailing_comment = if attach_trailing {
            self.scan_trailing_comment()
        } else {
            None
        };

        Ok(CstNode {
            leading: Vec::new(),
            kind,
            trailing_comment,
        })
    }

    fn parse_list(&mut self) -> Result<CstKind, String> {
        let start_line = self.line;
        let start_col = self.col;
        let open = self.bump().unwrap();
        let (delim, close) = match open {
            b'(' => (Delim::Paren, b')'),
            b'[' => (Delim::Bracket, b']'),
            b'{' => (Delim::Brace, b'}'),
            _ => unreachable!(),
        };

        let mut elems = Vec::new();
        loop {
            let allow_blank = !elems.is_empty();
            let mut trivia = self.scan_trivia(allow_blank)?;
            match self.peek() {
                Some(c) if c == close => {
                    self.bump();
                    while matches!(trivia.last(), Some(Trivia::BlankLine)) {
                        trivia.pop();
                    }
                    return Ok(CstKind::List {
                        delim,
                        elems,
                        trailing_trivia: trivia,
                    });
                }
                Some(b')' | b']' | b'}') => {
                    let c = self.peek().unwrap() as char;
                    return Err(self.err(format!(
                        "mismatched closing delimiter '{}', expected '{}'",
                        c, close as char
                    )));
                }
                None => {
                    return Err(format!(
                        "{}:{}:{}: unterminated list, expected '{}'",
                        self.file, start_line, start_col, close as char
                    ));
                }
                Some(_) => {
                    let mut node = self.parse_node_body(true)?;
                    node.leading = trivia;
                    elems.push(node);
                }
            }
        }
    }

    fn parse_hash(&mut self) -> Result<CstKind, String> {
        let start = self.pos;
        self.bump(); // '#'
        match self.peek() {
            Some(b'\\') => {
                self.bump(); // '\'
                let Some(first) = self.peek() else {
                    return Err(self.err("unexpected EOF in character literal"));
                };
                if !first.is_ascii_alphanumeric() || self.next_is_delim(1) {
                    let ch = self.src[self.pos..]
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("invalid char literal"))?;
                    for _ in 0..ch.len_utf8() {
                        self.bump();
                    }
                } else {
                    while let Some(b) = self.peek() {
                        if is_delim(b) {
                            break;
                        }
                        self.bump();
                    }
                }
                Ok(CstKind::Atom(self.src[start..self.pos].to_string()))
            }
            Some(b'"') => {
                let _ = self.scan_string()?;
                Ok(CstKind::Atom(self.src[start..self.pos].to_string()))
            }
            Some(b'\'') => {
                self.bump();
                let inner_trivia = self.scan_trivia(false)?;
                let target = self.parse_node_body(false)?;
                Ok(CstKind::Prefix {
                    prefix: "#'".to_string(),
                    inner_trivia,
                    target: Box::new(target),
                })
            }
            Some(b'`') => {
                self.bump();
                let inner_trivia = self.scan_trivia(false)?;
                let target = self.parse_node_body(false)?;
                Ok(CstKind::Prefix {
                    prefix: "#`".to_string(),
                    inner_trivia,
                    target: Box::new(target),
                })
            }
            Some(b',') => {
                self.bump();
                let prefix = if self.peek() == Some(b'@') {
                    self.bump();
                    "#,@"
                } else {
                    "#,"
                };
                let inner_trivia = self.scan_trivia(false)?;
                let target = self.parse_node_body(false)?;
                Ok(CstKind::Prefix {
                    prefix: prefix.to_string(),
                    inner_trivia,
                    target: Box::new(target),
                })
            }
            Some(b'&') => {
                self.bump();
                let inner_trivia = self.scan_trivia(false)?;
                let target = self.parse_node_body(false)?;
                Ok(CstKind::Prefix {
                    prefix: "#&".to_string(),
                    inner_trivia,
                    target: Box::new(target),
                })
            }
            Some(b'(' | b'[' | b'{') => {
                let target = self.parse_node_body(false)?;
                Ok(CstKind::Prefix {
                    prefix: "#".to_string(),
                    inner_trivia: Vec::new(),
                    target: Box::new(target),
                })
            }
            Some(b':') => {
                self.bump();
                let tok_start = self.pos;
                while let Some(b) = self.peek() {
                    if is_delim(b) {
                        break;
                    }
                    self.bump();
                }
                if self.pos == tok_start {
                    return Err(self.err("empty keyword #:"));
                }
                Ok(CstKind::Atom(self.src[start..self.pos].to_string()))
            }
            Some(_) => {
                let tok_start = self.pos;
                while let Some(b) = self.peek() {
                    if is_delim(b) {
                        break;
                    }
                    self.bump();
                }
                let tok = &self.src[tok_start..self.pos];
                // Handle #rx"...", #px"...", #rx#"...", #px#"..."
                if matches!(tok, "rx" | "px" | "rx#" | "px#") && self.peek() == Some(b'"') {
                    let _ = self.scan_string()?;
                    return Ok(CstKind::Atom(self.src[start..self.pos].to_string()));
                }
                // Handle #hash(...), #hasheq(...), #s(...), #fx(...), #fl(...), #N(...)
                if (matches!(
                    tok,
                    "s" | "hash" | "hasheq" | "hasheqv" | "hashalw" | "fx" | "fl"
                ) || (!tok.is_empty() && tok.bytes().all(|b| b.is_ascii_digit())))
                    && matches!(self.peek(), Some(b'(' | b'[' | b'{'))
                {
                    let prefix = self.src[start..self.pos].to_string();
                    let target = self.parse_node_body(false)?;
                    return Ok(CstKind::Prefix {
                        prefix,
                        inner_trivia: Vec::new(),
                        target: Box::new(target),
                    });
                }
                Ok(CstKind::Atom(self.src[start..self.pos].to_string()))
            }
            None => Err(self.err("unexpected EOF after #")),
        }
    }

    fn scan_string(&mut self) -> Result<String, String> {
        let start = self.pos;
        let start_line = self.line;
        let start_col = self.col;
        self.bump(); // opening '"'
        loop {
            match self.bump() {
                Some(b'"') => return Ok(self.src[start..self.pos].to_string()),
                Some(b'\\') => {
                    if self.bump().is_none() {
                        return Err(format!(
                            "{}:{}:{}: unterminated string escape",
                            self.file, start_line, start_col
                        ));
                    }
                }
                Some(_) => {}
                None => {
                    return Err(format!(
                        "{}:{}:{}: unterminated string literal",
                        self.file, start_line, start_col
                    ));
                }
            }
        }
    }

    fn scan_atom(&mut self) -> Result<String, String> {
        let start = self.pos;
        let start_line = self.line;
        let start_col = self.col;
        while let Some(b) = self.peek() {
            if is_delim(b) {
                break;
            }
            if b == b'|' {
                self.bump(); // opening '|'
                let mut closed = false;
                while let Some(c) = self.bump() {
                    if c == b'|' {
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return Err(format!(
                        "{}:{}:{}: unterminated |...| escaped symbol",
                        self.file, start_line, start_col
                    ));
                }
            } else {
                self.bump();
            }
        }
        if self.pos == start {
            return Err(self.err("unexpected character"));
        }
        Ok(self.src[start..self.pos].to_string())
    }
}

fn is_delim(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'"' | b';' | b'\'' | b'`' | b','
        )
}

// ============================================================================
// Pretty Printer
// ============================================================================

fn atom_str(node: &CstNode) -> Option<&str> {
    match &node.kind {
        CstKind::Atom(s) => Some(s.as_str()),
        _ => None,
    }
}

fn is_keyword_atom(node: &CstNode) -> bool {
    atom_str(node).map_or(false, |s| s.starts_with("#:"))
}

fn is_standalone_keyword(kw: &str) -> bool {
    matches!(
        kw,
        "#:cold"
            | "#:send"
            | "#:static"
            | "#:static-zero"
            | "#:mut"
            | "#:abort"
            | "#:call"
            | "#:resumable"
            | "#:no-suspend"
            | "#:nounwind"
            | "#:readonly"
            | "#:pure"
            | "#:alloc"
            | "#:.."
    )
}

fn is_fn_decl_annotation_kw(kw: &str) -> bool {
    matches!(
        kw,
        "#:effects"
            | "#:requires"
            | "#:ensures"
            | "#:inline"
            | "#:cold"
            | "#:target"
            | "#:cc"
            | "#:invariant"
            | "#:decreases"
            | "#:nounwind"
            | "#:readonly"
            | "#:pure"
            | "#:alloc"
            | "#:c-name"
    )
}

fn trivia_has_multiline_or_comment(trivia: &[Trivia]) -> bool {
    !trivia.is_empty()
}

/// Returns `Some(flat_char_len)` if `node` (ignoring its outer `leading` trivia)
/// can be printed cleanly on a single line without any embedded comments/newlines.
fn measure_flat_inner(node: &CstNode) -> Option<usize> {
    if node.trailing_comment.is_some() {
        return None;
    }
    match &node.kind {
        CstKind::Atom(s) => {
            if s.contains('\n') {
                None
            } else {
                Some(s.chars().count())
            }
        }
        CstKind::Prefix {
            prefix,
            inner_trivia,
            target,
        } => {
            if trivia_has_multiline_or_comment(inner_trivia) || !target.leading.is_empty() {
                return None;
            }
            Some(prefix.chars().count() + measure_flat_inner(target)?)
        }
        CstKind::List {
            elems,
            trailing_trivia,
            ..
        } => {
            if trivia_has_multiline_or_comment(trailing_trivia) {
                return None;
            }
            let mut total = 2usize; // open + close
            for (i, e) in elems.iter().enumerate() {
                if !e.leading.is_empty() {
                    return None;
                }
                if i > 0 {
                    total += 1;
                }
                total += measure_flat_inner(e)?;
            }
            Some(total)
        }
    }
}

/// Forms that should break across lines when non-trivial (e.g. multiple clauses or annotations).
fn should_force_break(elems: &[CstNode]) -> bool {
    let Some(head) = elems.first().and_then(atom_str) else {
        return false;
    };
    match head {
        "define-fn" | "export-c" | "define-view" => {
            // Break if any annotation keyword exists or >1 body expr or body is a compound form
            // Find end of header (`-> ret_ty`)
            let mut idx = 2usize;
            if elems.get(idx).and_then(atom_str) == Some("->") {
                idx += 2;
            }
            if idx >= elems.len() {
                return false;
            }
            // Any keyword annotation or >1 trailing expr or compound body
            if elems.len() - idx > 1 {
                return true;
            }
            matches!(elems[idx].kind, CstKind::List { .. })
        }
        "define-struct" | "define-union" => {
            // Break if #:invariant present or >= 2 fields/variants
            let mut has_inv = false;
            let mut member_count = 0usize;
            let mut i = 2usize;
            while i < elems.len() {
                if let Some(kw) = atom_str(&elems[i]).filter(|s| s.starts_with("#:")) {
                    if kw == "#:invariant" {
                        has_inv = true;
                    }
                    i += if is_standalone_keyword(kw) { 1 } else { 2 };
                } else {
                    member_count += 1;
                    i += 1;
                }
            }
            has_inv || member_count >= 2
        }
        "define-actor" | "package" | "match" | "switch" | "cond" | "handle" | "loop" => true,
        "define-test" | "define-dst" => {
            elems.len() > 3 || elems.get(2).map_or(false, |e| matches!(e.kind, CstKind::List { .. }))
        }
        "let" | "let*" | "let-view" | "with-view" => {
            let bind_idx = if elems.get(1).and_then(atom_str) == Some("#:mut") {
                2
            } else {
                1
            };
            let multi_binds = match elems.get(bind_idx).map(|n| &n.kind) {
                Some(CstKind::List { elems: bs, .. }) => bs.len() >= 2,
                _ => false,
            };
            let body_count = elems.len().saturating_sub(bind_idx + 1);
            multi_binds
                || body_count > 1
                || elems
                    .get(bind_idx + 1)
                    .map_or(false, |e| matches!(e.kind, CstKind::List { .. }))
        }
        "for-index" | "while" | "when" | "unless" | "with-arena" | "defer" => {
            elems.len() > 3
                || elems
                    .get(2)
                    .map_or(false, |e| matches!(e.kind, CstKind::List { .. }))
        }
        "unsafe" | "with-epoch" | "begin" => elems.len() > 2,
        "define-dispatch-table" | "exports" => elems.len() > 2,
        _ => false,
    }
}

struct Printer {
    out: String,
    col: usize,
    width: usize,
}

impl Printer {
    fn new(width: usize) -> Self {
        Self {
            out: String::new(),
            col: 0,
            width,
        }
    }

    fn push_str(&mut self, s: &str) {
        self.out.push_str(s);
        if let Some(last_nl) = s.rfind('\n') {
            self.col = s[last_nl + 1..].chars().count();
        } else {
            self.col += s.chars().count();
        }
    }

    fn push_char(&mut self, c: char) {
        self.out.push(c);
        if c == '\n' {
            self.col = 0;
        } else {
            self.col += 1;
        }
    }

    fn newline_indent(&mut self, indent: usize) {
        // Trim trailing spaces on the line we're finishing
        while self.out.ends_with(' ') {
            self.out.pop();
        }
        self.out.push('\n');
        for _ in 0..indent {
            self.out.push(' ');
        }
        self.col = indent;
    }

    fn ensure_trailing_newline(&mut self) {
        while self.out.ends_with(' ') {
            self.out.pop();
        }
        if !self.out.is_empty() && !self.out.ends_with('\n') {
            self.out.push('\n');
            self.col = 0;
        }
    }

    fn emit_trivia_lines(&mut self, trivia: &[Trivia], indent: usize, at_start_of_container: bool) {
        let mut first = at_start_of_container;
        for t in trivia {
            match t {
                Trivia::BlankLine => {
                    if !first && !self.out.ends_with("\n\n") && !self.out.is_empty() {
                        // Trim spaces on current blank line and emit blank line
                        while self.out.ends_with(' ') {
                            self.out.pop();
                        }
                        if !self.out.ends_with('\n') {
                            self.out.push('\n');
                        }
                        self.out.push('\n');
                        self.col = 0;
                    }
                }
                Trivia::LineComment(c) => {
                    if !first {
                        self.newline_indent(indent);
                    } else if self.col == 0 && indent > 0 {
                        for _ in 0..indent {
                            self.push_char(' ');
                        }
                    }
                    self.push_str(c);
                    first = false;
                }
                Trivia::BlockComment(c) => {
                    if !first {
                        self.newline_indent(indent);
                    } else if self.col == 0 && indent > 0 {
                        for _ in 0..indent {
                            self.push_char(' ');
                        }
                    }
                    self.push_str(c);
                    first = false;
                }
                Trivia::DatumComment(node) => {
                    if !first {
                        self.newline_indent(indent);
                    } else if self.col == 0 && indent > 0 {
                        for _ in 0..indent {
                            self.push_char(' ');
                        }
                    }
                    self.push_str("#;");
                    if !node.leading.is_empty() {
                        self.newline_indent(indent);
                        self.emit_trivia_lines(&node.leading, indent, true);
                        self.newline_indent(indent);
                    }
                    self.format_node_body(node, indent);
                    first = false;
                }
            }
        }
    }

    fn format_file(&mut self, file: &CstFile) {
        let mut has_emitted = false;
        if !file.pre_lang_trivia.is_empty() {
            self.emit_trivia_lines(&file.pre_lang_trivia, 0, true);
            has_emitted = true;
        }
        if let Some(ref lang) = file.lang_line {
            if has_emitted {
                self.newline_indent(0);
            }
            self.push_str(lang);
            has_emitted = true;
        }
        for (idx, form) in file.forms.iter().enumerate() {
            let leading = &form.leading;
            let starts_with_blank = matches!(leading.first(), Some(Trivia::BlankLine));
            if has_emitted {
                if idx == 0 && file.lang_line.is_some() {
                    // Always 1 blank line after #lang header
                    self.out.push_str("\n\n");
                    self.col = 0;
                    let rest = if starts_with_blank { &leading[1..] } else { leading };
                    if !rest.is_empty() {
                        self.emit_trivia_lines(rest, 0, true);
                        self.newline_indent(0);
                    }
                } else if starts_with_blank {
                    self.out.push_str("\n\n");
                    self.col = 0;
                    let rest = &leading[1..];
                    if !rest.is_empty() {
                        self.emit_trivia_lines(rest, 0, true);
                        self.newline_indent(0);
                    }
                } else {
                    self.newline_indent(0);
                    if !leading.is_empty() {
                        self.emit_trivia_lines(leading, 0, true);
                        self.newline_indent(0);
                    }
                }
            } else if !leading.is_empty() {
                let rest = if starts_with_blank { &leading[1..] } else { leading };
                if !rest.is_empty() {
                    self.emit_trivia_lines(rest, 0, true);
                    self.newline_indent(0);
                }
            }
            self.format_node_body(form, 0);
            if let Some(ref tc) = form.trailing_comment {
                self.push_char(' ');
                self.push_str(tc);
            }
            has_emitted = true;
        }
        if !file.eof_trivia.is_empty() {
            if has_emitted {
                let starts_with_blank = matches!(file.eof_trivia.first(), Some(Trivia::BlankLine));
                if starts_with_blank {
                    self.out.push_str("\n\n");
                    self.col = 0;
                    self.emit_trivia_lines(&file.eof_trivia[1..], 0, true);
                } else {
                    self.newline_indent(0);
                    self.emit_trivia_lines(&file.eof_trivia, 0, true);
                }
            } else {
                self.emit_trivia_lines(&file.eof_trivia, 0, true);
            }
        }
        self.ensure_trailing_newline();
    }

    fn format_flat_inner(&mut self, node: &CstNode) {
        match &node.kind {
            CstKind::Atom(s) => self.push_str(s),
            CstKind::Prefix { prefix, target, .. } => {
                self.push_str(prefix);
                self.format_flat_inner(target);
            }
            CstKind::List { delim, elems, .. } => {
                self.push_char(delim.open());
                for (i, e) in elems.iter().enumerate() {
                    if i > 0 {
                        self.push_char(' ');
                    }
                    self.format_flat_inner(e);
                }
                self.push_char(delim.close());
            }
        }
    }

    fn format_node_body(&mut self, node: &CstNode, _indent: usize) {
        match &node.kind {
            CstKind::Atom(s) => self.push_str(s),
            CstKind::Prefix {
                prefix,
                inner_trivia,
                target,
            } => {
                self.push_str(prefix);
                let target_indent = self.col;
                if !inner_trivia.is_empty() {
                    self.push_char(' ');
                    self.emit_trivia_lines(inner_trivia, target_indent, true);
                    self.newline_indent(target_indent);
                }
                if !target.leading.is_empty() {
                    self.emit_trivia_lines(&target.leading, target_indent, true);
                    self.newline_indent(target_indent);
                }
                self.format_node_body(target, target_indent);
            }
            CstKind::List {
                delim,
                elems,
                trailing_trivia,
            } => {
                self.format_list(*delim, elems, trailing_trivia);
            }
        }
    }

    fn emit_child_with_trivia(&mut self, node: &CstNode, indent: usize) {
        let leading = &node.leading;
        let starts_blank = matches!(leading.first(), Some(Trivia::BlankLine));
        if starts_blank {
            while self.out.ends_with(' ') {
                self.out.pop();
            }
            if !self.out.ends_with('\n') {
                self.out.push('\n');
            }
            self.out.push('\n');
            for _ in 0..indent {
                self.out.push(' ');
            }
            self.col = indent;
            let rest = &leading[1..];
            if !rest.is_empty() {
                self.emit_trivia_lines(rest, indent, true);
                self.newline_indent(indent);
            }
        } else {
            self.newline_indent(indent);
            if !leading.is_empty() {
                self.emit_trivia_lines(leading, indent, true);
                self.newline_indent(indent);
            }
        }
        self.format_node_body(node, indent);
        if let Some(ref tc) = node.trailing_comment {
            self.push_char(' ');
            self.push_str(tc);
        }
    }

    /// Emit `node` inline (same line as preceding token) assuming it has no leading trivia.
    fn emit_inline(&mut self, node: &CstNode) -> bool {
        let c = self.col;
        self.format_node_body(node, c);
        if let Some(ref tc) = node.trailing_comment {
            self.push_char(' ');
            self.push_str(tc);
            true // ended with a line comment!
        } else {
            false
        }
    }

    fn finish_list(&mut self, delim: Delim, trailing_trivia: &[Trivia], body_indent: usize, ended_with_comment: bool) {
        if !trailing_trivia.is_empty() {
            let starts_blank = matches!(trailing_trivia.first(), Some(Trivia::BlankLine));
            let rest = if starts_blank {
                &trailing_trivia[1..]
            } else {
                trailing_trivia
            };
            if !rest.is_empty() {
                self.newline_indent(body_indent);
                self.emit_trivia_lines(rest, body_indent, true);
            }
            // Closing delim on next line if last trailing trivia was a line comment
            if matches!(trailing_trivia.last(), Some(Trivia::LineComment(_))) {
                self.newline_indent(body_indent.saturating_sub(2));
            }
        } else if ended_with_comment {
            self.newline_indent(body_indent.saturating_sub(2));
        }
        self.push_char(delim.close());
    }

    /// Format a binding list like `([x 1] [y 2])` aligning each binding directly under the first `[`.
    fn format_bindings_list(&mut self, node: &CstNode) -> bool {
        if !node.leading.is_empty() {
            return self.emit_inline(node);
        }
        let multi_non_trivial = match &node.kind {
            CstKind::List { elems, .. } => {
                elems.len() >= 2 && measure_flat_inner(node).map_or(true, |n| n > 44)
            }
            _ => false,
        };
        if !multi_non_trivial {
            if let Some(flat_len) = measure_flat_inner(node) {
                if self.col + flat_len <= self.width {
                    self.format_flat_inner(node);
                    return false;
                }
            }
        }
        let CstKind::List {
            delim,
            elems,
            trailing_trivia,
        } = &node.kind
        else {
            return self.emit_inline(node);
        };
        if elems.is_empty() {
            self.push_char(delim.open());
            self.finish_list(*delim, trailing_trivia, self.col + 1, false);
            return false;
        }
        let open_col = self.col;
        let align_col = open_col + 1;
        self.push_char(delim.open());
        let mut ended_comment = false;
        for (i, e) in elems.iter().enumerate() {
            if i == 0 && e.leading.is_empty() {
                ended_comment = self.emit_inline(e);
            } else {
                self.emit_child_with_trivia(e, align_col);
                ended_comment = e.trailing_comment.is_some();
            }
        }
        self.finish_list(*delim, trailing_trivia, align_col, ended_comment);
        if let Some(ref tc) = node.trailing_comment {
            self.push_char(' ');
            self.push_str(tc);
            true
        } else {
            false
        }
    }

    /// Format a function signature header `(name #:forall (T) [a : u64] [b : u64])`.
    fn format_fn_header(&mut self, node: &CstNode) -> bool {
        if let Some(flat_len) = measure_flat_inner(node) {
            if self.col + flat_len <= self.width {
                self.format_flat_inner(node);
                return false;
            }
        }
        let CstKind::List {
            delim,
            elems,
            trailing_trivia,
        } = &node.kind
        else {
            return self.emit_inline(node);
        };
        if elems.len() <= 1 {
            return self.emit_inline(node);
        }
        let open_col = self.col;
        let name_len = atom_str(&elems[0]).map_or(2, |s| s.chars().count());
        let align_col = if open_col + 1 + name_len + 1 <= self.width / 2 {
            open_col + 1 + name_len + 1
        } else {
            open_col + 2
        };
        self.push_char(delim.open());
        let mut ended_comment = self.emit_inline(&elems[0]);
        let mut i = 1usize;
        let mut first_arg_slot = true;
        while i < elems.len() {
            let e = &elems[i];
            let is_kw_pair = is_keyword_atom(e)
                && !is_standalone_keyword(atom_str(e).unwrap_or(""))
                && i + 1 < elems.len()
                && elems[i + 1].leading.is_empty();

            if first_arg_slot && !ended_comment && e.leading.is_empty() {
                self.push_char(' ');
                ended_comment = self.emit_inline(e);
                if is_kw_pair && !ended_comment {
                    self.push_char(' ');
                    ended_comment = self.emit_inline(&elems[i + 1]);
                    i += 2;
                } else {
                    i += 1;
                }
                first_arg_slot = false;
            } else {
                self.emit_child_with_trivia(e, align_col);
                ended_comment = e.trailing_comment.is_some();
                if is_kw_pair && !ended_comment {
                    self.push_char(' ');
                    ended_comment = self.emit_inline(&elems[i + 1]);
                    i += 2;
                } else {
                    i += 1;
                }
                first_arg_slot = false;
            }
        }
        self.finish_list(*delim, trailing_trivia, align_col, ended_comment);
        if let Some(ref tc) = node.trailing_comment {
            self.push_char(' ');
            self.push_str(tc);
            true
        } else {
            false
        }
    }

    fn format_list(&mut self, delim: Delim, elems: &[CstNode], trailing_trivia: &[Trivia]) {
        if elems.is_empty() && trailing_trivia.is_empty() {
            self.push_char(delim.open());
            self.push_char(delim.close());
            return;
        }

        // Check if flat single-line formatting is allowed and fits within `self.width`.
        if !should_force_break(elems) && trailing_trivia.is_empty() {
            let mut can_flat = true;
            let mut total = 2usize;
            for (i, e) in elems.iter().enumerate() {
                if !e.leading.is_empty() {
                    can_flat = false;
                    break;
                }
                if i > 0 {
                    total += 1;
                }
                match measure_flat_inner(e) {
                    Some(n) => total += n,
                    None => {
                        can_flat = false;
                        break;
                    }
                }
            }
            if can_flat && self.col + total <= self.width {
                self.push_char(delim.open());
                for (i, e) in elems.iter().enumerate() {
                    if i > 0 {
                        self.push_char(' ');
                    }
                    self.format_flat_inner(e);
                }
                self.push_char(delim.close());
                return;
            }
        }

        let base_col = self.col;
        let body_indent = base_col + 2;
        self.push_char(delim.open());

        if elems.is_empty() {
            self.finish_list(delim, trailing_trivia, body_indent, false);
            return;
        }

        let head = if elems[0].leading.is_empty() {
            atom_str(&elems[0])
        } else {
            None
        };

        match head {
            Some("define-fn" | "export-c" | "define-view") => {
                self.format_fn_like_list(delim, elems, trailing_trivia, base_col, body_indent);
            }
            Some("define-struct" | "define-union") => {
                self.format_type_decl_list(delim, elems, trailing_trivia, body_indent);
            }
            Some("define-actor" | "package" | "define-test" | "define-dst" | "define-dispatch-table") => {
                self.format_header1_body_list(delim, elems, trailing_trivia, body_indent);
            }
            Some("let" | "let*" | "for-index") => {
                self.format_let_list(delim, elems, trailing_trivia, body_indent, false);
            }
            Some("let-view" | "with-view") => {
                self.format_let_list(delim, elems, trailing_trivia, body_indent, true);
            }
            Some("loop") => {
                self.format_loop_list(delim, elems, trailing_trivia, body_indent);
            }
            Some("while" | "when" | "unless" | "lambda" | "match" | "switch" | "with-arena" | "defer" | "from" | "entry") => {
                self.format_header1_body_list(delim, elems, trailing_trivia, body_indent);
            }
            Some("cond" | "handle" | "unsafe" | "with-epoch" | "begin" | "exports" | "var") => {
                self.format_header0_body_list(delim, elems, trailing_trivia, body_indent);
            }
            Some("if") => {
                self.format_if_list(delim, elems, trailing_trivia, base_col, body_indent);
            }
            Some("and" | "or" | "provide" | "require") => {
                self.format_aligned_args_list(delim, elems, trailing_trivia, base_col, body_indent);
            }
            _ => {
                self.format_general_list(delim, elems, trailing_trivia, base_col, body_indent);
            }
        }
    }

    fn format_fn_like_list(
        &mut self,
        delim: Delim,
        elems: &[CstNode],
        trailing_trivia: &[Trivia],
        _base_col: usize,
        body_indent: usize,
    ) {
        let mut ended_comment = self.emit_inline(&elems[0]);
        let mut i = 1usize;

        // Signature `(name ...)`
        if i < elems.len() {
            if !ended_comment && elems[i].leading.is_empty() {
                self.push_char(' ');
                ended_comment = self.format_fn_header(&elems[i]);
            } else {
                self.emit_child_with_trivia(&elems[i], body_indent);
                ended_comment = elems[i].trailing_comment.is_some();
            }
            i += 1;
        }

        // Optional `-> RetTy`
        if i + 1 < elems.len() && atom_str(&elems[i]) == Some("->") {
            let ret_flat = measure_flat_inner(&elems[i + 1]);
            let fits_same_line = !ended_comment
                && elems[i].leading.is_empty()
                && elems[i].trailing_comment.is_none()
                && elems[i + 1].leading.is_empty()
                && ret_flat.map_or(false, |n| self.col + 4 + n <= self.width);
            if fits_same_line {
                self.push_str(" -> ");
                ended_comment = self.emit_inline(&elems[i + 1]);
            } else {
                self.emit_child_with_trivia(&elems[i], body_indent);
                if elems[i].trailing_comment.is_none() && elems[i + 1].leading.is_empty() {
                    self.push_char(' ');
                    ended_comment = self.emit_inline(&elems[i + 1]);
                } else {
                    self.emit_child_with_trivia(&elems[i + 1], body_indent);
                    ended_comment = elems[i + 1].trailing_comment.is_some();
                }
            }
            i += 2;
        }

        // Keyword annotations (`#:effects`, `#:requires`, `#:ensures`, `#:inline`, `#:cold`, `#:target`, `#:cc`)
        while i < elems.len() {
            if let Some(kw) = atom_str(&elems[i]).filter(|s| is_fn_decl_annotation_kw(s)) {
                self.emit_child_with_trivia(&elems[i], body_indent);
                ended_comment = elems[i].trailing_comment.is_some();
                if !is_standalone_keyword(kw) && i + 1 < elems.len() {
                    if !ended_comment && elems[i + 1].leading.is_empty() {
                        self.push_char(' ');
                        ended_comment = self.emit_inline(&elems[i + 1]);
                    } else {
                        self.emit_child_with_trivia(&elems[i + 1], body_indent);
                        ended_comment = elems[i + 1].trailing_comment.is_some();
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            } else {
                break;
            }
        }

        // Body expressions
        while i < elems.len() {
            self.emit_child_with_trivia(&elems[i], body_indent);
            ended_comment = elems[i].trailing_comment.is_some();
            i += 1;
        }

        self.finish_list(delim, trailing_trivia, body_indent, ended_comment);
    }

    fn format_type_decl_list(
        &mut self,
        delim: Delim,
        elems: &[CstNode],
        trailing_trivia: &[Trivia],
        body_indent: usize,
    ) {
        let mut ended_comment = self.emit_inline(&elems[0]);
        let mut i = 1usize;

        // Type name
        if i < elems.len() {
            if !ended_comment && elems[i].leading.is_empty() {
                self.push_char(' ');
                ended_comment = self.emit_inline(&elems[i]);
            } else {
                self.emit_child_with_trivia(&elems[i], body_indent);
                ended_comment = elems[i].trailing_comment.is_some();
            }
            i += 1;
        }

        // Header keywords (`#:forall`, `#:layout`, `#:drop`, `#:send`, `#:static-zero`, `#:align`)
        // stay on line 1 unless `#:invariant` (which gets its own aligned line at `body_indent`)
        while i < elems.len() {
            let Some(kw) = atom_str(&elems[i]).filter(|s| s.starts_with("#:")) else {
                break;
            };
            if kw == "#:invariant" {
                self.emit_child_with_trivia(&elems[i], body_indent);
                ended_comment = elems[i].trailing_comment.is_some();
                if i + 1 < elems.len() {
                    if !ended_comment && elems[i + 1].leading.is_empty() {
                        self.push_char(' ');
                        ended_comment = self.emit_inline(&elems[i + 1]);
                    } else {
                        self.emit_child_with_trivia(&elems[i + 1], body_indent);
                        ended_comment = elems[i + 1].trailing_comment.is_some();
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            } else if is_standalone_keyword(kw) {
                if !ended_comment && elems[i].leading.is_empty() && self.col + 1 + kw.len() <= self.width {
                    self.push_char(' ');
                    ended_comment = self.emit_inline(&elems[i]);
                } else {
                    self.emit_child_with_trivia(&elems[i], body_indent);
                    ended_comment = elems[i].trailing_comment.is_some();
                }
                i += 1;
            } else if i + 1 < elems.len() {
                let pair_len = measure_flat_inner(&elems[i])
                    .and_then(|a| measure_flat_inner(&elems[i + 1]).map(|b| a + 1 + b));
                let fits = !ended_comment
                    && elems[i].leading.is_empty()
                    && elems[i + 1].leading.is_empty()
                    && pair_len.map_or(false, |n| self.col + 1 + n <= self.width);
                if fits {
                    self.push_char(' ');
                    let _ = self.emit_inline(&elems[i]);
                    self.push_char(' ');
                    ended_comment = self.emit_inline(&elems[i + 1]);
                } else {
                    self.emit_child_with_trivia(&elems[i], body_indent);
                    ended_comment = elems[i].trailing_comment.is_some();
                    if !ended_comment && elems[i + 1].leading.is_empty() {
                        self.push_char(' ');
                        ended_comment = self.emit_inline(&elems[i + 1]);
                    } else {
                        self.emit_child_with_trivia(&elems[i + 1], body_indent);
                        ended_comment = elems[i + 1].trailing_comment.is_some();
                    }
                }
                i += 2;
            } else {
                self.emit_child_with_trivia(&elems[i], body_indent);
                ended_comment = elems[i].trailing_comment.is_some();
                i += 1;
            }
        }

        // Fields / variants
        while i < elems.len() {
            self.emit_child_with_trivia(&elems[i], body_indent);
            ended_comment = elems[i].trailing_comment.is_some();
            i += 1;
        }

        self.finish_list(delim, trailing_trivia, body_indent, ended_comment);
    }

    fn format_let_list(
        &mut self,
        delim: Delim,
        elems: &[CstNode],
        trailing_trivia: &[Trivia],
        body_indent: usize,
        allow_mut_kw: bool,
    ) {
        let mut ended_comment = self.emit_inline(&elems[0]);
        let mut i = 1usize;

        if allow_mut_kw && i < elems.len() && atom_str(&elems[i]) == Some("#:mut") {
            if !ended_comment && elems[i].leading.is_empty() {
                self.push_char(' ');
                ended_comment = self.emit_inline(&elems[i]);
            } else {
                self.emit_child_with_trivia(&elems[i], body_indent);
                ended_comment = elems[i].trailing_comment.is_some();
            }
            i += 1;
        }

        // Bindings list
        if i < elems.len() {
            if !ended_comment && elems[i].leading.is_empty() {
                self.push_char(' ');
                ended_comment = self.format_bindings_list(&elems[i]);
            } else {
                self.emit_child_with_trivia(&elems[i], body_indent);
                ended_comment = elems[i].trailing_comment.is_some();
            }
            i += 1;
        }

        // Body
        while i < elems.len() {
            self.emit_child_with_trivia(&elems[i], body_indent);
            ended_comment = elems[i].trailing_comment.is_some();
            i += 1;
        }

        self.finish_list(delim, trailing_trivia, body_indent, ended_comment);
    }

    fn format_loop_list(
        &mut self,
        delim: Delim,
        elems: &[CstNode],
        trailing_trivia: &[Trivia],
        body_indent: usize,
    ) {
        let mut ended_comment = self.emit_inline(&elems[0]);
        let mut i = 1usize;

        // Optional loop label symbol (or `#:label name`)
        if i < elems.len() && matches!(elems[i].kind, CstKind::Atom(_)) {
            if atom_str(&elems[i]) == Some("#:label") && i + 1 < elems.len() {
                if !ended_comment && elems[i].leading.is_empty() && elems[i + 1].leading.is_empty() {
                    self.push_char(' ');
                    let _ = self.emit_inline(&elems[i]);
                    self.push_char(' ');
                    ended_comment = self.emit_inline(&elems[i + 1]);
                    i += 2;
                }
            } else if !is_keyword_atom(&elems[i]) {
                if !ended_comment && elems[i].leading.is_empty() {
                    self.push_char(' ');
                    ended_comment = self.emit_inline(&elems[i]);
                } else {
                    self.emit_child_with_trivia(&elems[i], body_indent);
                    ended_comment = elems[i].trailing_comment.is_some();
                }
                i += 1;
            }
        }

        // Bindings list
        if i < elems.len() {
            if !ended_comment && elems[i].leading.is_empty() {
                self.push_char(' ');
                ended_comment = self.format_bindings_list(&elems[i]);
            } else {
                self.emit_child_with_trivia(&elems[i], body_indent);
                ended_comment = elems[i].trailing_comment.is_some();
            }
            i += 1;
        }

        // Optional `#:invariant` / `#:decreases` clauses
        while i < elems.len() {
            if let Some(kw) = atom_str(&elems[i]).filter(|s| matches!(*s, "#:invariant" | "#:decreases")) {
                self.emit_child_with_trivia(&elems[i], body_indent);
                ended_comment = elems[i].trailing_comment.is_some();
                if i + 1 < elems.len() {
                    let _ = kw;
                    if !ended_comment && elems[i + 1].leading.is_empty() {
                        self.push_char(' ');
                        ended_comment = self.emit_inline(&elems[i + 1]);
                    } else {
                        self.emit_child_with_trivia(&elems[i + 1], body_indent);
                        ended_comment = elems[i + 1].trailing_comment.is_some();
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            } else {
                break;
            }
        }

        // Body
        while i < elems.len() {
            self.emit_child_with_trivia(&elems[i], body_indent);
            ended_comment = elems[i].trailing_comment.is_some();
            i += 1;
        }

        self.finish_list(delim, trailing_trivia, body_indent, ended_comment);
    }

    fn format_header1_body_list(
        &mut self,
        delim: Delim,
        elems: &[CstNode],
        trailing_trivia: &[Trivia],
        body_indent: usize,
    ) {
        let mut ended_comment = self.emit_inline(&elems[0]);
        let mut i = 1usize;
        if i < elems.len() {
            if !ended_comment && elems[i].leading.is_empty() {
                self.push_char(' ');
                ended_comment = self.emit_inline(&elems[i]);
            } else {
                self.emit_child_with_trivia(&elems[i], body_indent);
                ended_comment = elems[i].trailing_comment.is_some();
            }
            i += 1;
        }
        while i < elems.len() {
            self.emit_child_with_trivia(&elems[i], body_indent);
            ended_comment = elems[i].trailing_comment.is_some();
            i += 1;
        }
        self.finish_list(delim, trailing_trivia, body_indent, ended_comment);
    }

    fn format_header0_body_list(
        &mut self,
        delim: Delim,
        elems: &[CstNode],
        trailing_trivia: &[Trivia],
        body_indent: usize,
    ) {
        let mut ended_comment = self.emit_inline(&elems[0]);
        for e in &elems[1..] {
            self.emit_child_with_trivia(e, body_indent);
            ended_comment = e.trailing_comment.is_some();
        }
        self.finish_list(delim, trailing_trivia, body_indent, ended_comment);
    }

    fn format_if_list(
        &mut self,
        delim: Delim,
        elems: &[CstNode],
        trailing_trivia: &[Trivia],
        base_col: usize,
        body_indent: usize,
    ) {
        let mut ended_comment = self.emit_inline(&elems[0]);
        let branch_indent = if elems.len() >= 2 && !ended_comment && elems[1].leading.is_empty() {
            base_col + 4
        } else {
            body_indent
        };

        let mut i = 1usize;
        if i < elems.len() && !ended_comment && elems[i].leading.is_empty() {
            self.push_char(' ');
            ended_comment = self.emit_inline(&elems[i]);
            i += 1;
        }
        while i < elems.len() {
            self.emit_child_with_trivia(&elems[i], branch_indent);
            ended_comment = elems[i].trailing_comment.is_some();
            i += 1;
        }
        self.finish_list(delim, trailing_trivia, body_indent, ended_comment);
    }

    fn format_aligned_args_list(
        &mut self,
        delim: Delim,
        elems: &[CstNode],
        trailing_trivia: &[Trivia],
        base_col: usize,
        body_indent: usize,
    ) {
        let head_len = atom_str(&elems[0]).map_or(0, |s| s.chars().count());
        let mut ended_comment = self.emit_inline(&elems[0]);
        if elems.len() == 1 {
            self.finish_list(delim, trailing_trivia, body_indent, ended_comment);
            return;
        }
        let align_col = if !ended_comment
            && elems[1].leading.is_empty()
            && base_col + 1 + head_len + 1 <= self.width / 2
        {
            base_col + 1 + head_len + 1
        } else {
            body_indent
        };

        let mut i = 1usize;
        if align_col != body_indent && !ended_comment && elems[1].leading.is_empty() {
            self.push_char(' ');
            ended_comment = self.emit_inline(&elems[1]);
            i = 2;
        }
        while i < elems.len() {
            self.emit_child_with_trivia(&elems[i], align_col);
            ended_comment = elems[i].trailing_comment.is_some();
            i += 1;
        }
        self.finish_list(delim, trailing_trivia, body_indent, ended_comment);
    }

    fn format_general_list(
        &mut self,
        delim: Delim,
        elems: &[CstNode],
        trailing_trivia: &[Trivia],
        base_col: usize,
        body_indent: usize,
    ) {
        let mut ended_comment;
        let first_inline = elems[0].leading.is_empty();
        if first_inline {
            ended_comment = self.emit_inline(&elems[0]);
        } else {
            self.emit_child_with_trivia(&elems[0], body_indent);
            ended_comment = elems[0].trailing_comment.is_some();
        }

        if elems.len() == 1 {
            self.finish_list(delim, trailing_trivia, body_indent, ended_comment);
            return;
        }

        // Bracketed lists `[pattern body...]` or `[name : Type]` use 2-space body indent.
        if delim == Delim::Bracket {
            let mut i = 1usize;
            while i < elems.len() {
                self.emit_child_with_trivia(&elems[i], body_indent);
                ended_comment = elems[i].trailing_comment.is_some();
                i += 1;
            }
            self.finish_list(delim, trailing_trivia, body_indent, ended_comment);
            return;
        }

        // Check if head is a short atom and first arg fits flat on line 1 -> align subsequent args under it.
        let head_atom_len = if first_inline {
            atom_str(&elems[0]).map(|s| s.chars().count())
        } else {
            None
        };
        let align_first_arg = match head_atom_len {
            Some(hl)
                if hl <= 16
                    && !ended_comment
                    && elems[1].leading.is_empty()
                    && base_col + 1 + hl + 1 <= self.width / 2 =>
            {
                let first_col = base_col + 1 + hl + 1;
                measure_flat_inner(&elems[1]).map_or(false, |n| first_col + n <= self.width)
            }
            _ => false,
        };

        let arg_indent = if align_first_arg {
            base_col + 1 + head_atom_len.unwrap() + 1
        } else {
            body_indent
        };

        let mut i = 1usize;
        if align_first_arg {
            self.push_char(' ');
            ended_comment = self.emit_inline(&elems[1]);
            // If elems[1] is a value-taking keyword like `#:types` and elems[2] fits, keep paired
            if is_keyword_atom(&elems[1])
                && !is_standalone_keyword(atom_str(&elems[1]).unwrap_or(""))
                && !ended_comment
                && i + 1 < elems.len()
                && elems[i + 1].leading.is_empty()
            {
                self.push_char(' ');
                ended_comment = self.emit_inline(&elems[i + 1]);
                i = 3;
            } else {
                i = 2;
            }
        }

        while i < elems.len() {
            let e = &elems[i];
            let pair_kw = is_keyword_atom(e)
                && !is_standalone_keyword(atom_str(e).unwrap_or(""))
                && i + 1 < elems.len()
                && elems[i + 1].leading.is_empty();
            self.emit_child_with_trivia(e, arg_indent);
            ended_comment = e.trailing_comment.is_some();
            if pair_kw && !ended_comment {
                self.push_char(' ');
                ended_comment = self.emit_inline(&elems[i + 1]);
                i += 2;
            } else {
                i += 1;
            }
        }

        self.finish_list(delim, trailing_trivia, body_indent, ended_comment);
    }
}

pub fn format_source(file: &str, src: &str, width: usize) -> Result<String, String> {
    let mut parser = CstParser::new(file, src);
    let cst = parser.parse_file()?;
    let mut printer = Printer::new(width.max(20));
    printer.format_file(&cst);
    Ok(printer.out)
}

// ============================================================================
// CLI: `bedrockc fmt [--check] [--stdout] [--width N] <file|dir>...`
// ============================================================================

fn collect_fmt_targets(path: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if path.is_file() {
        out.push(path.to_path_buf());
        return Ok(());
    }
    if !path.is_dir() {
        return Err(format!("fmt: path does not exist: {}", path.display()));
    }
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name.starts_with('.')
                || matches!(name, "target" | "compiled" | "node_modules" | "build")
            {
                continue;
            }
            if p.is_dir() {
                walk(&p, out);
            } else if name.ends_with(".rkt") || name.ends_with(".brk") {
                out.push(p);
            }
        }
    }
    walk(path, out);
    Ok(())
}

pub fn run_fmt_cli(args: &[String]) -> Result<(), String> {
    let mut check = false;
    let mut to_stdout = false;
    let mut json_mode = false;
    let mut width = DEFAULT_WIDTH;
    let mut inputs: Vec<PathBuf> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--check" => check = true,
            "--stdout" => to_stdout = true,
            "--json" => json_mode = true,
            "--width" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "fmt: --width requires an integer argument".to_string())?;
                width = v
                    .parse::<usize>()
                    .map_err(|_| format!("fmt: invalid --width value `{}`", v))?;
                if width < 20 {
                    return Err("fmt: --width must be at least 20".to_string());
                }
                i += 1;
            }
            s if s.starts_with("--width=") => {
                let v = &s["--width=".len()..];
                width = v
                    .parse::<usize>()
                    .map_err(|_| format!("fmt: invalid --width value `{}`", v))?;
                if width < 20 {
                    return Err("fmt: --width must be at least 20".to_string());
                }
            }
            "-h" | "--help" => {
                println!("Usage: bedrockc fmt [--check] [--stdout] [--width N] [--json] <file|dir>...");
                return Ok(());
            }
            other if other.starts_with('-') => {
                return Err(format!("fmt: unknown option `{}`", other));
            }
            path => inputs.push(PathBuf::from(path)),
        }
        i += 1;
    }

    if inputs.is_empty() {
        return Err("fmt: expected at least one <file|dir> path".to_string());
    }

    let mut files = Vec::new();
    for inp in &inputs {
        collect_fmt_targets(inp, &mut files)?;
    }

    let mut changed: Vec<String> = Vec::new();
    for file in &files {
        let src = std::fs::read_to_string(file)
            .map_err(|e| format!("fmt: failed to read {}: {}", file.display(), e))?;
        let key = file.to_string_lossy();
        let formatted = format_source(&key, &src, width)?;
        if to_stdout {
            print!("{}", formatted);
        } else if formatted != src {
            changed.push(key.to_string());
            if !check {
                std::fs::write(file, formatted.as_bytes())
                    .map_err(|e| format!("fmt: failed to write {}: {}", file.display(), e))?;
            }
        }
    }

    if to_stdout {
        return Ok(());
    }

    if check {
        if json_mode {
            let out = Json::obj(vec![
                ("ok", Json::Bool(changed.is_empty())),
                ("checked", Json::Int(files.len() as i64)),
                (
                    "changed",
                    Json::arr(changed.iter().map(|p| Json::str(p.as_str())).collect()),
                ),
                ("diagnostics", Json::arr(Vec::new())),
            ]);
            println!("{}", out);
            if !changed.is_empty() {
                std::process::exit(1);
            }
            return Ok(());
        }
        if !changed.is_empty() {
            for p in &changed {
                eprintln!("would reformat: {}", p);
            }
            return Err(format!(
                "{} file(s) need formatting (run `bedrockc fmt` to fix)",
                changed.len()
            ));
        }
        return Ok(());
    }

    if json_mode {
        let out = Json::obj(vec![
            ("ok", Json::Bool(true)),
            ("formatted", Json::Int(changed.len() as i64)),
            ("total", Json::Int(files.len() as i64)),
            (
                "changed",
                Json::arr(changed.iter().map(|p| Json::str(p.as_str())).collect()),
            ),
            ("diagnostics", Json::arr(Vec::new())),
        ]);
        println!("{}", out);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sexpr::{parse_file, SExpr, SExprKind};

    fn sexpr_eq_ignore_loc(a: &SExpr, b: &SExpr) -> bool {
        match (&a.kind, &b.kind) {
            (SExprKind::List(xs), SExprKind::List(ys)) => {
                xs.len() == ys.len() && xs.iter().zip(ys).all(|(x, y)| sexpr_eq_ignore_loc(x, y))
            }
            (SExprKind::Symbol(x), SExprKind::Symbol(y)) => x == y,
            (SExprKind::Keyword(x), SExprKind::Keyword(y)) => x == y,
            (SExprKind::Int(x), SExprKind::Int(y)) => x == y,
            (SExprKind::Float(x), SExprKind::Float(y)) => x.to_bits() == y.to_bits() || (x.is_nan() && y.is_nan()),
            (SExprKind::Bool(x), SExprKind::Bool(y)) => x == y,
            (SExprKind::Char(x), SExprKind::Char(y)) => x == y,
            (SExprKind::Str(x), SExprKind::Str(y)) => x == y,
            (SExprKind::Bytes(x), SExprKind::Bytes(y)) => x == y,
            (SExprKind::Opaque(x), SExprKind::Opaque(y)) => x == y,
            _ => false,
        }
    }

    fn verify_idempotent_and_semantically_identical(name: &str, src: &str, width: usize) {
        let pass1 = format_source(name, src, width)
            .unwrap_or_else(|e| panic!("fmt pass 1 failed on {}: {}", name, e));
        let pass2 = format_source(name, &pass1, width)
            .unwrap_or_else(|e| panic!("fmt pass 2 failed on {}: {}", name, e));
        assert_eq!(
            pass1, pass2,
            "formatter is not idempotent on {}!\n--- pass1 ---\n{}\n--- pass2 ---\n{}",
            name, pass1, pass2
        );

        let orig = parse_file(name, src)
            .unwrap_or_else(|e| panic!("sexpr parse orig failed on {}: {}", name, e));
        let re = parse_file(name, &pass1)
            .unwrap_or_else(|e| panic!("sexpr parse formatted failed on {}: {}\n--- formatted ---\n{}", name, e, pass1));
        assert_eq!(orig.lang, re.lang, "lang mismatch on {}", name);
        assert_eq!(
            orig.forms.len(),
            re.forms.len(),
            "form count mismatch on {}",
            name
        );
        for (i, (a, b)) in orig.forms.iter().zip(&re.forms).enumerate() {
            assert!(
                sexpr_eq_ignore_loc(a, b),
                "form #{} semantic mismatch on {}:\norig: {:?}\nfmt:  {:?}",
                i,
                name,
                a,
                b
            );
        }
    }

    #[test]
    fn preserves_comments_quotes_spelling_and_blank_lines() {
        let src = r#"#lang bedrock


;; Header comment
(define-const HEX : u64 #xFF) ; trailing hex comment

#| outer #| nested |# block comment |#
(define-fn (demo [x : u64]) -> u64
  #:requires (< x 100)
  #:ensures (= result (+ x 1))
  #;(old-dead-expr 1 2 3)
  (let ([ch #\newline]
        [s "hello\nworld"])
    (+ x 1)))
"#;
        let out = format_source("demo.rkt", src, 100).expect("fmt");
        assert!(out.contains("#xFF"));
        assert!(out.contains("#\\newline"));
        assert!(out.contains("\"hello\\nworld\""));
        assert!(out.contains(";; Header comment"));
        assert!(out.contains("; trailing hex comment"));
        assert!(out.contains("#| outer #| nested |# block comment |#"));
        assert!(out.contains("#;(old-dead-expr 1 2 3)"));
        assert!(!out.contains("\n\n\n"), "blank lines should be clamped to <= 1:\n{}", out);
        verify_idempotent_and_semantically_identical("demo.rkt", src, 100);
    }

    #[test]
    fn preserves_prefixes_brackets_and_reader_forms() {
        let src = r#"#lang bedrock
(define-fn (f) -> Unit
  (let ([a '(1 2)]
        [b `(x ,y ,@z)]
        [c #'(syntax-form)]
        [d {brace-group 1 2}])
    (void)))
"#;
        let out = format_source("prefixes.rkt", src, 100).expect("fmt");
        assert!(out.contains("'(1 2)"));
        assert!(out.contains("`(x ,y ,@z)"));
        assert!(out.contains("#'(syntax-form)"));
        assert!(out.contains("{brace-group 1 2}"));
        verify_idempotent_and_semantically_identical("prefixes.rkt", src, 100);
    }

    #[test]
    fn real_bedrock_std_and_experiments_idempotent_and_exact() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let mut files = Vec::new();
        for dir in ["bedrock/std", "experiments"] {
            collect_fmt_targets(&repo.join(dir), &mut files).expect("collect files");
        }
        assert!(files.len() >= 15, "expected at least 15 real files, got {}", files.len());
        for p in files {
            let rel = p
                .strip_prefix(repo)
                .unwrap_or(&p)
                .to_string_lossy()
                .to_string();
            let src = std::fs::read_to_string(&p)
                .unwrap_or_else(|e| panic!("read {}: {}", p.display(), e));
            verify_idempotent_and_semantically_identical(&rel, &src, 100);
        }
    }
}
