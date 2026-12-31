//! Fast Racket-compatible S-expression lexer and parser with source locations.
//!
//! Handles `#lang ...`, `;` line comments, `#| ... |#` nested block comments,
//! `#;` datum comments, `(...)` and `[...]` lists, `#:keywords`, `#t`/`#f`,
//! `#\char` literals, `#x`/`#b`/`#o` integers, floats (`+inf.0`, `-inf.0`,
//! `+nan.0`, scientific notation), byte strings `#"..."`, strings `"..."` with
//! escapes, and quote `'x`.

use std::fmt;
use std::sync::{Arc, LazyLock};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Loc {
    pub file: Arc<str>,
    pub line: u32,
    pub col: u32,
}

impl Loc {
    pub fn unknown() -> Self {
        static UNKNOWN: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from("<unknown>"));
        Self {
            file: Arc::clone(&UNKNOWN),
            line: 0,
            col: 0,
        }
    }
}

impl fmt::Display for Loc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line > 0 {
            write!(f, "{}:{}:{}", self.file, self.line, self.col)
        } else {
            write!(f, "{}", self.file)
        }
    }
}

#[derive(Clone, Debug)]
pub enum SExprKind {
    List(Vec<SExpr>),
    Symbol(String),
    /// Hygienically pre-resolved symbol emitted by native macro expansion from a defining module.
    ResolvedSym(String, crate::macros::DefRef),
    Keyword(String), // without leading "#:"
    Int(i128),
    Float(f64),
    Bool(bool),
    Char(char),
    Str(String),
    Bytes(Vec<u8>),
    /// Opaque Racket reader datum (e.g. `#rx"..."`, `#px"..."`, `#(...)`,
    /// `#hash(...)`, `#hasheq(...)`, `#&...`, `#s(...)`, dotted pairs `(a . b)`).
    /// Preserved cleanly so ignored blocks like `(module+ test ...)` parse without error.
    Opaque(String),
}

#[derive(Clone, Debug)]
pub struct SExpr {
    pub kind: SExprKind,
    pub loc: Loc,
}

impl SExpr {
    pub fn as_sym(&self) -> Option<&str> {
        match &self.kind {
            SExprKind::Symbol(s) | SExprKind::ResolvedSym(s, _) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_kw(&self) -> Option<&str> {
        match &self.kind {
            SExprKind::Keyword(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_list(&self) -> Option<&[SExpr]> {
        match &self.kind {
            SExprKind::List(xs) => Some(xs.as_slice()),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match &self.kind {
            SExprKind::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i128> {
        match &self.kind {
            SExprKind::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn short_desc(&self) -> String {
        match &self.kind {
            SExprKind::List(xs) => {
                if let Some(first) = xs.first() {
                    format!("({} ...)", first.short_desc())
                } else {
                    "()".to_string()
                }
            }
            SExprKind::Symbol(s) | SExprKind::ResolvedSym(s, _) => s.clone(),
            SExprKind::Keyword(k) => format!("#:{}", k),
            SExprKind::Int(n) => n.to_string(),
            SExprKind::Float(v) => v.to_string(),
            SExprKind::Bool(b) => if *b { "#t" } else { "#f" }.to_string(),
            SExprKind::Char(c) => format!("#\\{}", c),
            SExprKind::Str(s) => format!("{:?}", s),
            SExprKind::Bytes(b) => format!("#\"<{} bytes>\"", b.len()),
            SExprKind::Opaque(s) => s.clone(),
        }
    }
}

pub struct ParsedFile {
    pub lang: Option<String>,
    pub forms: Vec<SExpr>,
}

pub fn parse_file(file: &str, src: &str) -> Result<ParsedFile, String> {
    Parser::new(file, src).parse_all(Parser::parse_expr)
}

/// Like `parse_file`, but keeps only what says how modules depend on each other: `require`,
/// `provide`, `begin` and `package` forms in full, the first two elements of a syntax
/// definition, and the head of any other form. Accepts and rejects the same files.
pub fn parse_file_outline(file: &str, src: &str) -> Result<ParsedFile, String> {
    Parser::new(file, src).parse_all(Parser::parse_form_outline)
}

struct Parser<'a> {
    file: Arc<str>,
    bytes: &'a [u8],
    src: &'a str,
    pos: usize,
    line: u32,
    col: u32,
}

impl<'a> Parser<'a> {
    fn new(file: &str, src: &'a str) -> Self {
        Self {
            file: Arc::from(file),
            bytes: src.as_bytes(),
            src,
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    fn loc(&self) -> Loc {
        Loc {
            file: Arc::clone(&self.file),
            line: self.line,
            col: self.col,
        }
    }

    fn err(&self, msg: impl fmt::Display) -> String {
        format!("{}: {}", self.loc(), msg)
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

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() {
                    self.bump();
                } else {
                    break;
                }
            }
            match self.peek() {
                Some(b';') => {
                    while let Some(b) = self.bump() {
                        if b == b'\n' {
                            break;
                        }
                    }
                }
                Some(b'#') if self.peek_at(1) == Some(b'|') => {
                    let start_loc = self.loc();
                    self.bump();
                    self.bump();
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
                                return Err(format!("{}: unterminated #| block comment", start_loc));
                            }
                        }
                    }
                }
                Some(b'#') if self.peek_at(1) == Some(b';') => {
                    self.bump();
                    self.bump();
                    let _ = self.parse_expr()?;
                }
                _ => return Ok(()),
            }
        }
    }

    fn parse_all(
        &mut self,
        parse_form: fn(&mut Self) -> Result<SExpr, String>,
    ) -> Result<ParsedFile, String> {
        // Optional `#lang <name>` at start of file (after leading whitespace/comments)
        self.skip_ws_and_comments()?;
        let mut lang = None;
        if self.src[self.pos..].starts_with("#lang") {
            let after = self.peek_at(5);
            if after.map_or(true, |b| b.is_ascii_whitespace()) {
                for _ in 0..5 {
                    self.bump();
                }
                while let Some(b) = self.peek() {
                    if b == b' ' || b == b'\t' {
                        self.bump();
                    } else {
                        break;
                    }
                }
                let start = self.pos;
                while let Some(b) = self.peek() {
                    if b.is_ascii_whitespace() {
                        break;
                    }
                    self.bump();
                }
                let lang_name = self.src[start..self.pos].trim().to_string();
                // Skip remainder of #lang line
                while let Some(b) = self.peek() {
                    if b == b'\n' {
                        self.bump();
                        break;
                    }
                    self.bump();
                }
                if !lang_name.is_empty() {
                    lang = Some(lang_name);
                }
            }
        }

        let mut forms = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek().is_none() {
                break;
            }
            forms.push(parse_form(self)?);
        }
        Ok(ParsedFile { lang, forms })
    }

    fn parse_form_outline(&mut self) -> Result<SExpr, String> {
        let start = (self.pos, self.line, self.col);
        let rewind = |p: &mut Self| (p.pos, p.line, p.col) = start;
        let loc = self.loc();
        let head = self.peek_list_head();
        let is_syntax = matches!(
            head,
            "define-syntaxes" | "define-for-syntax" | "begin-for-syntax"
        );
        if matches!(
            head,
            "" | "require"
                | "provide"
                | "begin"
                | "package"
                | "define-syntax"
                | "define-syntax-rule"
        ) {
            return self.parse_expr();
        }
        let mut items = vec![SExpr {
            kind: SExprKind::Symbol(head.to_string()),
            loc: loc.clone(),
        }];
        if is_syntax {
            self.bump();
            if self.parse_expr().is_ok() {
                items.extend(self.parse_expr());
            }
            rewind(self);
        }
        if self.skip_list() {
            let kind = SExprKind::List(items);
            Ok(SExpr { kind, loc })
        } else {
            self.parse_expr()
        }
    }

    /// The symbol that starts the list here, or "" for anything less plain.
    fn peek_list_head(&self) -> &'a str {
        if !matches!(self.peek(), Some(b'(' | b'[' | b'{')) {
            return "";
        }
        let rest = self.src[self.pos + 1..].trim_ascii_start();
        let len = rest.bytes().position(is_delim).unwrap_or(rest.len());
        let head = &rest[..len];
        if head.starts_with(|c: char| c.is_ascii_alphabetic()) && !head.contains('|') {
            head
        } else {
            ""
        }
    }

    /// Step over the list here without building it. Where that takes more than counting
    /// brackets and plain tokens, returns false without moving, and `parse_expr` must decide.
    fn skip_list(&mut self) -> bool {
        let b = self.bytes;
        let at = |i: usize| b.get(i).copied().unwrap_or(b' ');
        let token_end = |i: usize| b[i..].iter().position(|&c| is_delim(c)).map_or(b.len(), |n| i + n);
        let mut open: Vec<u8> = Vec::new();
        // After a quote or another prefix, which needs a datum.
        let mut prefixed = false;
        let mut i = self.pos;
        while i < b.len() {
            let c = b[i];
            if c.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            let mut datum = true;
            match c {
                b';' => {
                    i = b[i..].iter().position(|&c| c == b'\n').map_or(b.len(), |n| i + n);
                    continue;
                }
                b'(' => open.push(b')'),
                b'[' => open.push(b']'),
                b'{' => open.push(b'}'),
                b')' | b']' | b'}' => {
                    if prefixed || open.pop() != Some(c) {
                        return false;
                    }
                    if open.is_empty() {
                        self.advance_to(i + 1);
                        return true;
                    }
                }
                b'"' => match skip_plain_string(b, i) {
                    Some(end) => i = end - 1,
                    None => return false,
                },
                b'\'' | b'`' => datum = false,
                b',' => {
                    datum = false;
                    i += usize::from(at(i + 1) == b'@');
                }
                b'#' => match at(i + 1) {
                    b':' if !is_delim(at(i + 2)) => i = token_end(i) - 1,
                    b't' | b'f' if is_delim(at(i + 2)) => i += 1,
                    b'x' => {
                        let end = token_end(i);
                        let digits = &b[i + 2..end];
                        if !(1..=31).contains(&digits.len())
                            || !digits.iter().all(u8::is_ascii_hexdigit)
                        {
                            return false;
                        }
                        i = end - 1;
                    }
                    b'\\' if at(i + 2).is_ascii() && is_delim(at(i + 3)) && i + 2 < b.len() => i += 2,
                    b'"' => match skip_plain_string(b, i + 1) {
                        Some(end) => i = end - 1,
                        None => return false,
                    },
                    b'\'' | b'`' => {
                        datum = false;
                        i += 1;
                    }
                    b',' => {
                        datum = false;
                        i += 1 + usize::from(at(i + 2) == b'@');
                    }
                    _ => return false,
                },
                _ => {
                    let end = token_end(i);
                    if b[i..end] == *b"." || b[i..end].contains(&b'|') {
                        return false;
                    }
                    i = end - 1;
                }
            }
            prefixed = !datum;
            i += 1;
        }
        false
    }

    fn advance_to(&mut self, end: usize) {
        let passed = &self.bytes[self.pos..end];
        self.line += passed.iter().filter(|&&c| c == b'\n').count() as u32;
        match passed.iter().rposition(|&c| c == b'\n') {
            Some(newline) => self.col = (passed.len() - newline) as u32,
            None => self.col += passed.len() as u32,
        }
        self.pos = end;
    }

    fn parse_expr(&mut self) -> Result<SExpr, String> {
        self.skip_ws_and_comments()?;
        let loc = self.loc();
        let Some(b) = self.peek() else {
            return Err(format!("{}: unexpected end of file", loc));
        };
        match b {
            b'(' | b'[' | b'{' => {
                let close = match b {
                    b'(' => b')',
                    b'[' => b']',
                    b'{' => b'}',
                    _ => unreachable!(),
                };
                self.bump();
                let mut items = Vec::new();
                let mut is_dotted = false;
                loop {
                    self.skip_ws_and_comments()?;
                    match self.peek() {
                        Some(c) if c == close => {
                            self.bump();
                            break;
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
                                "{}: unterminated list, expected '{}'",
                                loc, close as char
                            ));
                        }
                        Some(b'.') if !items.is_empty() && self.next_is_delim(1) => {
                            self.bump(); // consume '.'
                            let _tail = self.parse_expr()?;
                            self.skip_ws_and_comments()?;
                            match self.peek() {
                                Some(c) if c == close => {
                                    self.bump();
                                    is_dotted = true;
                                    break;
                                }
                                Some(c) => {
                                    return Err(self.err(format!(
                                        "expected '{}' after dotted pair tail, got '{}'",
                                        close as char, c as char
                                    )));
                                }
                                None => {
                                    return Err(format!(
                                        "{}: unterminated dotted pair, expected '{}'",
                                        loc, close as char
                                    ));
                                }
                            }
                        }
                        Some(_) => items.push(self.parse_expr()?),
                    }
                }
                if is_dotted {
                    Ok(SExpr {
                        kind: SExprKind::Opaque("dotted-pair".to_string()),
                        loc,
                    })
                } else {
                    Ok(SExpr {
                        kind: SExprKind::List(items),
                        loc,
                    })
                }
            }
            b')' | b']' | b'}' => {
                Err(self.err(format!("unexpected closing delimiter '{}'", b as char)))
            }
            b'"' => {
                let s = self.parse_string()?;
                Ok(SExpr {
                    kind: SExprKind::Str(s),
                    loc,
                })
            }
            b'\'' => {
                self.bump();
                let inner = self.parse_expr()?;
                Ok(SExpr {
                    kind: SExprKind::List(vec![
                        SExpr {
                            kind: SExprKind::Symbol("quote".to_string()),
                            loc: loc.clone(),
                        },
                        inner,
                    ]),
                    loc,
                })
            }
            b'`' => {
                self.bump();
                let inner = self.parse_expr()?;
                Ok(SExpr {
                    kind: SExprKind::List(vec![
                        SExpr {
                            kind: SExprKind::Symbol("quasiquote".to_string()),
                            loc: loc.clone(),
                        },
                        inner,
                    ]),
                    loc,
                })
            }
            b',' => {
                self.bump();
                let sym = if self.peek() == Some(b'@') {
                    self.bump();
                    "unquote-splicing"
                } else {
                    "unquote"
                };
                let inner = self.parse_expr()?;
                Ok(SExpr {
                    kind: SExprKind::List(vec![
                        SExpr {
                            kind: SExprKind::Symbol(sym.to_string()),
                            loc: loc.clone(),
                        },
                        inner,
                    ]),
                    loc,
                })
            }
            b'#' => self.parse_hash(loc),
            _ => self.parse_atom(loc),
        }
    }

    fn parse_hash(&mut self, loc: Loc) -> Result<SExpr, String> {
        self.bump(); // consume '#'
        match self.peek() {
            Some(b't') if self.next_is_delim(1) => {
                self.bump();
                Ok(SExpr {
                    kind: SExprKind::Bool(true),
                    loc,
                })
            }
            Some(b'f') if self.next_is_delim(1) => {
                self.bump();
                Ok(SExpr {
                    kind: SExprKind::Bool(false),
                    loc,
                })
            }
            Some(b':') => {
                self.bump();
                let tok = self.read_token();
                if tok.is_empty() {
                    return Err(format!("{}: empty keyword #:", loc));
                }
                Ok(SExpr {
                    kind: SExprKind::Keyword(tok.to_string()),
                    loc,
                })
            }
            Some(b'\\') => {
                self.bump();
                let ch = self.parse_char_literal(&loc)?;
                Ok(SExpr {
                    kind: SExprKind::Char(ch),
                    loc,
                })
            }
            Some(b'"') => {
                let bytes = self.parse_byte_string()?;
                Ok(SExpr {
                    kind: SExprKind::Bytes(bytes),
                    loc,
                })
            }
            Some(b'x' | b'X') => {
                self.bump();
                let tok = self.read_token();
                let n = parse_radix_int(tok, 16)
                    .ok_or_else(|| format!("{}: invalid hex literal #x{}", loc, tok))?;
                Ok(SExpr {
                    kind: SExprKind::Int(n),
                    loc,
                })
            }
            Some(b'b' | b'B') => {
                self.bump();
                let tok = self.read_token();
                let n = parse_radix_int(tok, 2)
                    .ok_or_else(|| format!("{}: invalid binary literal #b{}", loc, tok))?;
                Ok(SExpr {
                    kind: SExprKind::Int(n),
                    loc,
                })
            }
            Some(b'o' | b'O') => {
                self.bump();
                let tok = self.read_token();
                let n = parse_radix_int(tok, 8)
                    .ok_or_else(|| format!("{}: invalid octal literal #o{}", loc, tok))?;
                Ok(SExpr {
                    kind: SExprKind::Int(n),
                    loc,
                })
            }
            Some(b'd' | b'D') => {
                self.bump();
                let tok = self.read_token();
                let n = parse_radix_int(tok, 10)
                    .ok_or_else(|| format!("{}: invalid decimal literal #d{}", loc, tok))?;
                Ok(SExpr {
                    kind: SExprKind::Int(n),
                    loc,
                })
            }
            Some(b'\'') => {
                self.bump();
                let inner = self.parse_expr()?;
                Ok(SExpr {
                    kind: SExprKind::List(vec![
                        SExpr {
                            kind: SExprKind::Symbol("syntax".to_string()),
                            loc: loc.clone(),
                        },
                        inner,
                    ]),
                    loc,
                })
            }
            Some(b'`') => {
                self.bump();
                let inner = self.parse_expr()?;
                Ok(SExpr {
                    kind: SExprKind::List(vec![
                        SExpr {
                            kind: SExprKind::Symbol("quasisyntax".to_string()),
                            loc: loc.clone(),
                        },
                        inner,
                    ]),
                    loc,
                })
            }
            Some(b',') => {
                self.bump();
                let sym = if self.peek() == Some(b'@') {
                    self.bump();
                    "unsyntax-splicing"
                } else {
                    "unsyntax"
                };
                let inner = self.parse_expr()?;
                Ok(SExpr {
                    kind: SExprKind::List(vec![
                        SExpr {
                            kind: SExprKind::Symbol(sym.to_string()),
                            loc: loc.clone(),
                        },
                        inner,
                    ]),
                    loc,
                })
            }
            Some(b'%') => {
                // `#%...` symbol (e.g. #%module-begin)
                let tok = self.read_token();
                Ok(SExpr {
                    kind: SExprKind::Symbol(format!("#{}", tok)),
                    loc,
                })
            }
            Some(b'(' | b'[' | b'{') => {
                // Vector literal `#(...)` / `#[...]` / `#{...}`
                let _ = self.parse_expr()?;
                Ok(SExpr {
                    kind: SExprKind::Opaque("#(...)".to_string()),
                    loc,
                })
            }
            Some(b'&') => {
                // Box literal `#&datum`
                self.bump();
                let _ = self.parse_expr()?;
                Ok(SExpr {
                    kind: SExprKind::Opaque("#&".to_string()),
                    loc,
                })
            }
            Some(c) => {
                // Handle #true / #false and Racket reader forms (#rx"...", #px"...",
                // #hash(...), #hasheq(...), #s(...), #N(...), #fx(...), #fl(...))
                let tok = self.read_token();
                match tok {
                    "true" | "T" => Ok(SExpr {
                        kind: SExprKind::Bool(true),
                        loc,
                    }),
                    "false" | "F" => Ok(SExpr {
                        kind: SExprKind::Bool(false),
                        loc,
                    }),
                    "rx" | "px" if self.peek() == Some(b'"') => {
                        let _ = self.parse_string()?;
                        Ok(SExpr {
                            kind: SExprKind::Opaque(format!("#{}\"\"", tok)),
                            loc,
                        })
                    }
                    "rx#" | "px#" if self.peek() == Some(b'"') => {
                        let _ = self.parse_byte_string()?;
                        Ok(SExpr {
                            kind: SExprKind::Opaque(format!("#{}\"\"", tok)),
                            loc,
                        })
                    }
                    "s" | "hash" | "hasheq" | "hasheqv" | "hashalw" | "fx" | "fl"
                        if matches!(self.peek(), Some(b'(' | b'[' | b'{')) =>
                    {
                        let _ = self.parse_expr()?;
                        Ok(SExpr {
                            kind: SExprKind::Opaque(format!("#{}(...)", tok)),
                            loc,
                        })
                    }
                    _ if !tok.is_empty()
                        && tok.bytes().all(|b| b.is_ascii_digit())
                        && matches!(self.peek(), Some(b'(' | b'[' | b'{')) =>
                    {
                        let _ = self.parse_expr()?;
                        Ok(SExpr {
                            kind: SExprKind::Opaque(format!("#{}(...)", tok)),
                            loc,
                        })
                    }
                    _ => Err(format!(
                        "{}: unsupported # syntax: #{} (starts with '{}')",
                        loc, tok, c as char
                    )),
                }
            }
            None => Err(format!("{}: unexpected EOF after #", loc)),
        }
    }

    fn parse_char_literal(&mut self, loc: &Loc) -> Result<char, String> {
        let start = self.pos;
        let Some(first) = self.peek() else {
            return Err(format!("{}: unexpected EOF in character literal", loc));
        };
        // If followed by delimiter or not ASCII alphanumeric, it's a single char (possibly UTF-8)
        if !first.is_ascii_alphanumeric() || self.next_is_delim(1) {
            let ch = self.src[start..]
                .chars()
                .next()
                .ok_or_else(|| format!("{}: invalid char literal", loc))?;
            for _ in 0..ch.len_utf8() {
                self.bump();
            }
            return Ok(ch);
        }
        let name = self.read_token();
        match name {
            "space" => Ok(' '),
            "newline" | "linefeed" => Ok('\n'),
            "tab" => Ok('\t'),
            "return" => Ok('\r'),
            "nul" | "null" => Ok('\0'),
            "backspace" => Ok('\x08'),
            "page" => Ok('\x0c'),
            "vtab" => Ok('\x0b'),
            "rubout" => Ok('\x7f'),
            _ if name.len() == 1 => Ok(name.chars().next().unwrap()),
            _ if name.starts_with('u') || name.starts_with('U') => {
                let code = u32::from_str_radix(&name[1..], 16)
                    .map_err(|_| format!("{}: invalid unicode char #\\{}", loc, name))?;
                char::from_u32(code)
                    .ok_or_else(|| format!("{}: invalid unicode scalar #\\{}", loc, name))
            }
            _ => Err(format!("{}: unknown character literal #\\{}", loc, name)),
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        let loc = self.loc();
        self.bump(); // opening '"'
        let mut out = String::new();
        loop {
            match self.bump() {
                Some(b'"') => return Ok(out),
                Some(b'\\') => match self.bump() {
                    Some(b'n') => out.push('\n'),
                    Some(b'r') => out.push('\r'),
                    Some(b't') => out.push('\t'),
                    Some(b'\\') => out.push('\\'),
                    Some(b'"') => out.push('"'),
                    Some(b'\'') => out.push('\''),
                    Some(d @ b'0'..=b'7') => {
                        // Octal escape \0..\377 (1 to 3 octal digits)
                        let mut val = (d - b'0') as u32;
                        for _ in 0..2 {
                            if let Some(next @ b'0'..=b'7') = self.peek() {
                                self.bump();
                                val = val * 8 + (next - b'0') as u32;
                            } else {
                                break;
                            }
                        }
                        if val > 0o377 {
                            return Err(format!(
                                "{}: octal escape \\{:o} is out of range in string",
                                loc, val
                            ));
                        }
                        out.push(char::from_u32(val).unwrap_or('\0'));
                    }
                    Some(b'a') => out.push('\x07'),
                    Some(b'b') => out.push('\x08'),
                    Some(b'v') => out.push('\x0b'),
                    Some(b'f') => out.push('\x0c'),
                    Some(b'e') => out.push('\x1b'),
                    Some(b'x') => {
                        let v = self.read_hex_digits(2)?;
                        out.push(char::from_u32(v).unwrap_or('\0'));
                    }
                    Some(b'u') => {
                        let v = self.read_hex_digits(4)?;
                        out.push(char::from_u32(v).ok_or_else(|| {
                            format!("{}: invalid unicode escape \\u{:x}", loc, v)
                        })?);
                    }
                    Some(b'U') => {
                        let v = self.read_hex_digits(8)?;
                        out.push(char::from_u32(v).ok_or_else(|| {
                            format!("{}: invalid unicode escape \\U{:x}", loc, v)
                        })?);
                    }
                    Some(b'\n') => {
                        // line continuation in Racket strings
                    }
                    Some(b'\r') => {
                        // \r or \r\n line continuation in Racket strings
                        if self.peek() == Some(b'\n') {
                            self.bump();
                        }
                    }
                    Some(c) => {
                        return Err(format!("{}: unknown string escape \\{}", loc, c as char));
                    }
                    None => return Err(format!("{}: unterminated string escape", loc)),
                },
                Some(b) => {
                    if b < 0x80 {
                        out.push(b as char);
                    } else {
                        // Read full UTF-8 sequence starting at pos - 1
                        let ch_start = self.pos - 1;
                        let ch = self.src[ch_start..].chars().next().ok_or_else(|| {
                            format!("{}: invalid UTF-8 in string", loc)
                        })?;
                        for _ in 1..ch.len_utf8() {
                            self.bump();
                        }
                        out.push(ch);
                    }
                }
                None => return Err(format!("{}: unterminated string literal", loc)),
            }
        }
    }

    fn parse_byte_string(&mut self) -> Result<Vec<u8>, String> {
        let loc = self.loc();
        self.bump(); // opening '"'
        let mut out = Vec::new();
        loop {
            match self.bump() {
                Some(b'"') => return Ok(out),
                Some(b'\\') => match self.bump() {
                    Some(b'n') => out.push(b'\n'),
                    Some(b'r') => out.push(b'\r'),
                    Some(b't') => out.push(b'\t'),
                    Some(b'\\') => out.push(b'\\'),
                    Some(b'"') => out.push(b'"'),
                    Some(b'\'') => out.push(b'\''),
                    Some(b'a') => out.push(0x07),
                    Some(b'b') => out.push(0x08),
                    Some(b'v') => out.push(0x0b),
                    Some(b'f') => out.push(0x0c),
                    Some(b'e') => out.push(0x1b),
                    Some(d @ b'0'..=b'7') => {
                        // Octal escape \0..\377 (1 to 3 octal digits)
                        let mut val = (d - b'0') as u32;
                        for _ in 0..2 {
                            if let Some(next @ b'0'..=b'7') = self.peek() {
                                self.bump();
                                val = val * 8 + (next - b'0') as u32;
                            } else {
                                break;
                            }
                        }
                        if val > 0o377 {
                            return Err(format!(
                                "{}: octal escape \\{:o} is out of range in byte string",
                                loc, val
                            ));
                        }
                        out.push(val as u8);
                    }
                    Some(b'x') => {
                        let v = self.read_hex_digits(2)?;
                        out.push(v as u8);
                    }
                    Some(b'\n') => {
                        // line continuation in Racket byte strings
                    }
                    Some(b'\r') => {
                        if self.peek() == Some(b'\n') {
                            self.bump();
                        }
                    }
                    Some(c) => {
                        return Err(format!(
                            "{}: unknown byte-string escape \\{}",
                            loc, c as char
                        ));
                    }
                    None => return Err(format!("{}: unterminated byte-string escape", loc)),
                },
                Some(b) => out.push(b),
                None => return Err(format!("{}: unterminated byte-string literal", loc)),
            }
        }
    }

    fn read_hex_digits(&mut self, max: usize) -> Result<u32, String> {
        let mut val = 0u32;
        let mut count = 0;
        while count < max {
            let Some(b) = self.peek() else { break };
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u32,
                b'a'..=b'f' => (b - b'a' + 10) as u32,
                b'A'..=b'F' => (b - b'A' + 10) as u32,
                _ => break,
            };
            self.bump();
            val = val * 16 + digit;
            count += 1;
        }
        if count == 0 {
            return Err(self.err("expected hex digit in escape"));
        }
        Ok(val)
    }

    fn next_is_delim(&self, delta: usize) -> bool {
        match self.peek_at(delta) {
            None => true,
            Some(b) => is_delim(b),
        }
    }

    fn read_token(&mut self) -> &'a str {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if is_delim(b) {
                break;
            }
            self.bump();
        }
        &self.src[start..self.pos]
    }

    fn parse_atom(&mut self, loc: Loc) -> Result<SExpr, String> {
        let start = self.pos;
        let mut has_pipe = false;
        while let Some(b) = self.peek() {
            if is_delim(b) {
                break;
            }
            if b == b'|' {
                has_pipe = true;
                break;
            }
            self.bump();
        }
        if has_pipe {
            let mut sym = self.src[start..self.pos].to_string();
            loop {
                match self.peek() {
                    None => break,
                    Some(b) if is_delim(b) => break,
                    Some(b'|') => {
                        self.bump(); // opening '|'
                        let seg_start = self.pos;
                        let mut closed = false;
                        while let Some(c) = self.peek() {
                            if c == b'|' {
                                sym.push_str(&self.src[seg_start..self.pos]);
                                self.bump(); // closing '|'
                                closed = true;
                                break;
                            }
                            self.bump();
                        }
                        if !closed {
                            return Err(format!("{}: unterminated |...| escaped symbol", loc));
                        }
                    }
                    Some(_) => {
                        let seg_start = self.pos;
                        while let Some(c) = self.peek() {
                            if is_delim(c) || c == b'|' {
                                break;
                            }
                            self.bump();
                        }
                        sym.push_str(&self.src[seg_start..self.pos]);
                    }
                }
            }
            return Ok(SExpr {
                kind: SExprKind::Symbol(sym),
                loc,
            });
        }
        let tok = &self.src[start..self.pos];
        if tok.is_empty() {
            return Err(format!("{}: unexpected character", loc));
        }
        match tok {
            "+inf.0" | "+inf.f" => {
                return Ok(SExpr {
                    kind: SExprKind::Float(f64::INFINITY),
                    loc,
                });
            }
            "-inf.0" | "-inf.f" => {
                return Ok(SExpr {
                    kind: SExprKind::Float(f64::NEG_INFINITY),
                    loc,
                });
            }
            "+nan.0" | "-nan.0" | "+nan.f" | "-nan.f" => {
                return Ok(SExpr {
                    kind: SExprKind::Float(f64::NAN),
                    loc,
                });
            }
            _ => {}
        }
        if let Some(n) = parse_decimal_int(tok) {
            return Ok(SExpr {
                kind: SExprKind::Int(n),
                loc,
            });
        }
        if looks_like_float(tok) {
            if let Ok(v) = tok.parse::<f64>() {
                return Ok(SExpr {
                    kind: SExprKind::Float(v),
                    loc,
                });
            }
        }
        Ok(SExpr {
            kind: SExprKind::Symbol(tok.to_string()),
            loc,
        })
    }
}

/// The end of the string or byte string whose opening quote is at `start`, or None if it is
/// unterminated or has more than the common escapes.
fn skip_plain_string(b: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    loop {
        match b.get(i)? {
            b'"' => return Some(i + 1),
            b'\\' => match b.get(i + 1)? {
                b'n' | b'r' | b't' | b'\\' | b'"' | b'\'' | b'\n' => i += 2,
                _ => return None,
            },
            _ => i += 1,
        }
    }
}

fn is_delim(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'"' | b';' | b'\'' | b'`' | b','
        )
}

fn parse_radix_int(tok: &str, radix: u32) -> Option<i128> {
    if tok.is_empty() {
        return None;
    }
    let (neg, rest) = if let Some(r) = tok.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = tok.strip_prefix('+') {
        (false, r)
    } else {
        (false, tok)
    };
    if rest.is_empty() {
        return None;
    }
    let u = u128::from_str_radix(rest, radix).ok()?;
    if neg {
        Some(-(u as i128))
    } else {
        Some(u as i128)
    }
}

fn parse_decimal_int(tok: &str) -> Option<i128> {
    let bytes = tok.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let start = if matches!(bytes[0], b'+' | b'-') { 1 } else { 0 };
    if start >= bytes.len() {
        return None;
    }
    if !bytes[start..].iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    tok.parse::<i128>().ok()
}

fn looks_like_float(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let start = if matches!(bytes[0], b'+' | b'-') { 1 } else { 0 };
    if start >= bytes.len() {
        return false;
    }
    let rest = &bytes[start..];
    // Must start with digit or '.' followed by digit
    if !rest[0].is_ascii_digit() && !(rest[0] == b'.' && rest.len() > 1 && rest[1].is_ascii_digit())
    {
        return false;
    }
    rest.iter().any(|&b| b == b'.' || b == b'e' || b == b'E')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn describe(e: &SExpr) -> String {
        format!("{:?}", e)
    }

    /// Checks an outline against the full parse of the same text.
    fn check_outline(name: &str, src: &str) {
        let (full, outline) = match (parse_file(name, src), parse_file_outline(name, src)) {
            (Ok(full), Ok(outline)) => (full, outline),
            (Err(full), Err(outline)) => return assert_eq!(full, outline, "{name}"),
            (full, outline) => panic!("{name}: full {:?}, outline {:?}", full.err(), outline.err()),
        };
        assert_eq!(full.lang, outline.lang, "{name}");
        assert_eq!(full.forms.len(), outline.forms.len(), "{name}");
        for (f, o) in full.forms.iter().zip(&outline.forms) {
            assert_eq!(f.loc, o.loc, "{name}");
            let (Some(fs), Some(os)) = (f.as_list(), o.as_list()) else {
                assert_eq!(describe(f), describe(o), "{name}");
                continue;
            };
            let head = fs.first().and_then(SExpr::as_sym);
            assert_eq!(head, os.first().and_then(SExpr::as_sym), "{name}: {}", f.loc);
            match head {
                Some("require" | "provide" | "begin" | "package") | None => {
                    assert_eq!(describe(f), describe(o), "{name}")
                }
                Some(h) if h.contains("syntax") && h != "define-syntax-parameter" => {
                    assert_eq!(fs.get(1).map(describe), os.get(1).map(describe), "{name}: {}", f.loc)
                }
                _ => {}
            }
        }
    }

    fn rkt_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if path.is_dir() && !name.starts_with('.') && name != "target" && name != "compiled" {
                rkt_files(&path, out);
            } else if name.ends_with(".rkt") {
                out.push(path);
            }
        }
    }

    #[test]
    fn outline_agrees_with_full_parse_on_every_source_file() {
        let mut files = Vec::new();
        rkt_files(Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap(), &mut files);
        assert!(files.len() > 100);
        for f in files {
            if let Ok(src) = std::fs::read_to_string(&f) {
                check_outline(&f.to_string_lossy(), &src);
            }
        }
    }

    #[test]
    fn outline_agrees_with_full_parse_on_edge_cases() {
        let forms = [
            "(f 'a `(b ,c ,@d) #'e #`(g #,h #,@i))",
            "(f ')", "(f #')", "(f ,)", "(f ,@)", "(f '; c\n a)", "(f ' )",
            "(f . a)", "(f a . b)", "(f a.b ... .5 -1.5e3)",
            "(f #\\( #\\) #\\; #\\a #\\space #\\\" #\\bogus)", "(f #\\", "(f #\\ )", "(f #\\\u{e9})",
            "(f \"a(b\\\"]\\n\" #\"x\\0y\" \"\\u41\" \"\\q\")", "(f \"open)", "(f \"\\", "(f \"\\\n\")",
            "(f #| ( #| nested |# |# a)", "(f #;(skipped]) a)", "(f #;(skipped) a)", "(f ; )\n)",
            "(f #x1F #xZZ)", "(f #x)", "(f #xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF)", "(f #b101 #o17 #d9 #x-1)",
            "(f #t #f #true #false #tx)", "(f #:k #:)", "(f #:)", "(f #(1 2) #hash((a . b)) #rx\"(\" #px\"[\")",
            "(f #<void>)", "(f a|b c|d |(|)", "(f |open)", "(f [a {b}])", "(f [a)]", "(f (a)", "(f))", "[f a]",
            "(define-syntax (m stx) #'(a))", "(define-syntax-rule (m) .)", "(define-syntax)", "(define-syntaxes (a b) (values))",
            "(  begin (require \"a.rkt\"))", "(#| c |# require \"a.rkt\")", "(; c\n require \"a.rkt\")",
            "(|require| \"a.rkt\")", "(require \"a.rkt\" (only-in b/c d))", "()", "(\"s\" a)", "((a) b)", "(#:k a)", "a", "'a", "#;a",
            "(f \r\n a\n  b) (g)", "(f \u{3bb} \"\u{3bb}\n\") (g)",
        ];
        for a in forms {
            for b in ["", "\n(define-fn (g) -> Unit 1)\n", " (provide z)"] {
                check_outline("t.rkt", &format!("#lang bedrock\n{a}{b}"));
                check_outline("t.rkt", &format!("{b}{a}"));
            }
        }
    }
}
