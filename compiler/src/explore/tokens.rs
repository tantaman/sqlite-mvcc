//! Tokens and bracket structure of a source file, kept with their positions.
//!
//! The kernel parser stops at the first malformed form and sees macro modules only after
//! expansion. Exploring code has to work while a file is half edited and has to report the lines
//! the author wrote, so this reader never fails and never expands anything.

pub struct Tok {
    pub start: u32,
    pub end: u32,
}

/// An atom (an index into `Tokens::code`) or a bracketed list.
pub enum Node {
    Atom(u32),
    List(List),
}

pub struct List {
    pub open: u32,
    /// The closing bracket, or the last token of the file when it is missing.
    pub close: u32,
    pub kids: Vec<Node>,
}

pub struct Tokens {
    pub code: Vec<Tok>,
    pub comments: Vec<Tok>,
}

impl Node {
    pub fn list(&self) -> Option<&List> {
        match self {
            Node::List(l) => Some(l),
            Node::Atom(_) => None,
        }
    }

    pub fn atom(&self) -> Option<u32> {
        match self {
            Node::Atom(t) => Some(*t),
            Node::List(_) => None,
        }
    }

    pub fn first_tok(&self) -> u32 {
        match self {
            Node::Atom(t) => *t,
            Node::List(l) => l.open,
        }
    }

    pub fn last_tok(&self) -> u32 {
        match self {
            Node::Atom(t) => *t,
            Node::List(l) => l.close,
        }
    }
}

fn is_space(c: char) -> bool {
    c.is_whitespace() || c == '\u{feff}'
}

fn char_at(src: &str, i: usize) -> Option<char> {
    src[i..].chars().next()
}

/// Split source text into code tokens and comments. Agrees token for token with the Bedrock lexer
/// in `scripts/duplicates/lex.mjs`, which the keys in `descriptions.json` depend on.
pub fn lex(src: &str) -> Tokens {
    let bytes = src.as_bytes();
    let mut code = Vec::with_capacity(src.len() / 4);
    let mut comments = Vec::new();
    let mut i = 0usize;
    while let Some(c) = char_at(src, i) {
        if is_space(c) {
            i += c.len_utf8();
            continue;
        }
        let start = i;
        let mut comment = false;
        if c == ';' {
            comment = true;
            i = src[i..].find('\n').map_or(src.len(), |n| i + n);
        } else if let Some(n) = block_comment_len(&src[i..]) {
            comment = true;
            i += n;
        } else if let Some(n) = string_len(&bytes[i..]) {
            i += n;
        } else if src[i..].starts_with("#\\") && i + 2 < src.len() {
            let name = bytes[i + 2..].iter().take_while(|b| b.is_ascii_alphabetic()).count();
            i += 2 + if name > 0 { name } else { char_at(src, i + 2).map_or(0, char::len_utf8) };
        } else if matches!(c, '(' | ')' | '[' | ']') {
            i += 1;
        } else {
            let n = src[i..]
                .find(|c: char| is_space(c) || matches!(c, '(' | ')' | '[' | ']' | '"' | ';'))
                .unwrap_or(src.len() - i);
            // An unterminated string leaves a lone quote that belongs to no token.
            if n == 0 {
                i += 1;
                continue;
            }
            i += n;
        }
        let tok = Tok { start: start as u32, end: i as u32 };
        if comment {
            comments.push(tok);
        } else {
            code.push(tok);
        }
    }
    Tokens { code, comments }
}

fn block_comment_len(s: &str) -> Option<usize> {
    let body = s.strip_prefix("#|")?;
    body.find("|#").map(|n| n + 4)
}

fn string_len(b: &[u8]) -> Option<usize> {
    if b.first() != Some(&b'"') {
        return None;
    }
    let mut i = 1;
    while i < b.len() {
        match b[i] {
            b'"' => return Some(i + 1),
            b'\\' => i += 2,
            _ => i += 1,
        }
    }
    None
}

/// Top-level lists of the file. A file with an unclosed bracket is read again with every bracket
/// in the first column starting a new form, so one broken form does not swallow the rest.
pub fn tree(src: &str, code: &[Tok]) -> Vec<List> {
    let (forms, balanced) = nest(src, code, false);
    if balanced {
        forms
    } else {
        nest(src, code, true).0
    }
}

fn nest(src: &str, code: &[Tok], recover: bool) -> (Vec<List>, bool) {
    let bytes = src.as_bytes();
    let mut top: Vec<List> = Vec::new();
    let mut stack: Vec<List> = Vec::new();
    let mut balanced = true;
    fn finish(list: List, stack: &mut [List], top: &mut Vec<List>) {
        match stack.last_mut() {
            Some(parent) => parent.kids.push(Node::List(list)),
            None => top.push(list),
        }
    }
    for (i, tok) in code.iter().enumerate() {
        let i = i as u32;
        match bytes[tok.start as usize] {
            b'(' | b'[' if tok.end - tok.start == 1 => {
                let first_column = tok.start == 0 || bytes[tok.start as usize - 1] == b'\n';
                if recover && first_column {
                    while let Some(mut l) = stack.pop() {
                        l.close = i - 1;
                        finish(l, &mut stack, &mut top);
                    }
                }
                stack.push(List { open: i, close: i, kids: Vec::new() });
            }
            b')' | b']' if tok.end - tok.start == 1 => match stack.pop() {
                Some(mut l) => {
                    l.close = i;
                    finish(l, &mut stack, &mut top);
                }
                None => balanced = false,
            },
            _ => {
                if let Some(l) = stack.last_mut() {
                    l.kids.push(Node::Atom(i));
                }
            }
        }
    }
    while let Some(mut l) = stack.pop() {
        balanced = false;
        l.close = code.len() as u32 - 1;
        finish(l, &mut stack, &mut top);
    }
    (top, balanced)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(src: &str) -> Vec<&str> {
        lex(src).code.iter().map(|t| &src[t.start as usize..t.end as usize]).collect()
    }

    #[test]
    fn lexes_literals_comments_and_brackets() {
        assert_eq!(
            texts("(f #:k \"a;\\\"b\" #\\( #\\space #xFF) ; tail\n#| (x) |# [y]"),
            ["(", "f", "#:k", "\"a;\\\"b\"", "#\\(", "#\\space", "#xFF", ")", "[", "y", "]"]
        );
    }

    #[test]
    fn a_broken_form_does_not_swallow_the_next_one() {
        let src = "(define-fn (a) (b)\n(define-fn (c) (d))\n";
        let toks = lex(src);
        let forms = tree(src, &toks.code);
        assert_eq!(forms.len(), 2);
        assert_eq!(forms[1].kids.len(), 3);
    }

    #[test]
    fn reads_unterminated_strings_and_stray_closers() {
        let toks = lex("(a \"b) )");
        assert!(!toks.code.is_empty());
        assert_eq!(tree("(a \"b) )", &toks.code).len(), 1);
    }
}
