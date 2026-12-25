//! Says what a definition is and does, read off its code on every run so it cannot go stale.

use std::collections::BTreeSet;

use crate::explore::fingerprint::is_literal;
use crate::explore::index::{DefId, Index, Kind, SourceFile};
use crate::explore::tokens::{List, Node};
use crate::explore::walk::{clause_len, Use};
use crate::explore::workspace::Workspace;

/// Cut text to a number of characters, marking the cut.
pub fn clip(text: &str, chars: usize) -> String {
    match text.char_indices().nth(chars) {
        Some((at, _)) => format!("{}…", text[..at].trim_end()),
        None => text.to_string(),
    }
}

/// `1 use`, `2 uses`
pub fn count(n: usize, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

/// The first few names of a list, and how many more there are.
pub fn some(names: &[String], limit: usize) -> String {
    let shown = names[..names.len().min(limit)].join(", ");
    match names.len().saturating_sub(limit) {
        0 => shown,
        more => format!("{shown} +{more} more"),
    }
}

/// The brackets a definition is written in, or nothing for a bare name such as an enum item.
fn list_of(index: &Index, id: DefId) -> Option<&'static List> {
    let form = index.def_form(id);
    let from = index.defs[id].from;
    if form.open == from {
        return Some(form);
    }
    form.kids.iter().filter_map(Node::list).find(|l| l.open == from)
}

/// The last token of a function's header, result, effects and contracts.
fn header_end(f: &SourceFile, kids: &[Node]) -> u32 {
    let mut i = 2;
    while i < kids.len() {
        match clause_len(f.sym(&kids[i])) {
            0 => break,
            n => i += n,
        }
    }
    kids[i.min(kids.len()) - 1].last_tok()
}

/// What a definition looks like from outside, on one line: the header, effects and contracts of a
/// function, the fields of a struct, the variants of a union, the value of a constant.
pub fn signature(index: &Index, id: DefId) -> String {
    let def = &index.defs[id];
    let f = index.def_file(id);
    let whole = f.flat(def.from, def.to);
    let Some(list) = list_of(index, id).filter(|l| l.kids.len() > 1) else { return whole };
    let from = |i: usize| list.kids.get(i).map_or(def.to, Node::first_tok);
    match def.kind {
        Kind::Field | Kind::Variant | Kind::Generated => whole,
        Kind::Fn if matches!(f.head(list), Some("define-struct" | "define-union")) => {
            let ty_name = list.kids.get(1).and_then(|k| f.sym(k)).unwrap_or("");
            format!("(#:derive {} for {})", f.text(def.name_tok), ty_name)
        }
        Kind::Fn | Kind::View | Kind::ExportC | Kind::ImportC | Kind::Message | Kind::Test => {
            f.flat(from(1), header_end(f, &list.kids))
        }
        Kind::Effect => f.flat(from(1), def.to - 1),
        Kind::Actor => {
            let handlers = list.kids.iter().position(|k| k.list().is_some_and(|l| f.head(l) == Some("on")));
            let end = handlers.map_or(def.to - 1, |i| list.kids[i - 1].last_tok());
            if from(2) <= end { f.flat(from(2), end) } else { String::new() }
        }
        Kind::Struct | Kind::Union | Kind::Const | Kind::Static | Kind::DispatchTable if from(2) < def.to => {
            f.flat(from(2), def.to - 1)
        }
        _ => String::new(),
    }
}

/// The comment after a definition on its last line.
fn trailing_comment(index: &Index, id: DefId) -> Option<&'static str> {
    let f = index.def_file(id);
    let end = f.code[index.defs[id].to as usize].end;
    let next = f.comments.partition_point(|c| c.start < end);
    let c = f.comments.get(next).filter(|c| f.line_of_byte(c.start) == f.line_of_byte(end - 1))?;
    Some(f.src[c.start as usize..c.end as usize].trim_start_matches(';').trim())
}

/// The comment directly above a definition, on one line.
fn comment_above(index: &Index, id: DefId) -> String {
    let f = index.def_file(id);
    let first = f.line(index.defs[id].from);
    let mut out = Vec::new();
    for line in (1..first).rev() {
        let Some(text) = f.line_text(line).trim_start().strip_prefix(';') else { break };
        let text = text.trim_start_matches(';').trim();
        if text.contains(|c: char| c.is_ascii_alphabetic()) {
            out.push(text);
        }
    }
    out.reverse();
    out.join(" ")
}

/// What the author wrote about a definition. The comment above a run of constants is about all of
/// them, so a constant only has the one on its own line.
pub fn comment(index: &Index, id: DefId) -> String {
    let trailing = || trailing_comment(index, id).unwrap_or("").to_string();
    match constant_result(index, id) {
        Some(_) => trailing(),
        None => Some(comment_above(index, id)).filter(|c| !c.is_empty()).unwrap_or_else(trailing),
    }
}

/// The first paragraph of the comment that opens a file, on one line.
pub fn file_comment(f: &SourceFile) -> String {
    let first_code = f.forms.first().map_or(u32::MAX, |form| f.code[form.open as usize].start);
    let mut out = Vec::new();
    let mut last = 0;
    for c in f.comments.iter().take_while(|c| c.start < first_code) {
        let line = f.line_of_byte(c.start);
        let text = f.src[c.start as usize..c.end as usize].trim_matches([';', '#', '|', ' ', '=', '-', '\n']);
        if !out.is_empty() && (line > last + 1 || text.is_empty()) {
            break;
        }
        last = line;
        if text.contains(|c: char| c.is_ascii_alphabetic()) {
            out.push(text.split_whitespace().collect::<Vec<_>>().join(" "));
        }
    }
    out.join(" ")
}

/// Effects in a definition's `#:effects` list.
pub fn declared_effects(ws: &Workspace, id: DefId) -> Vec<DefId> {
    let mut out: Vec<DefId> = ws.uses_in(id).filter(|r| r.how == Use::Effects).map(|r| r.def).collect();
    out.dedup();
    out
}

/// Parameters a function may change what they point to.
fn mutated(index: &Index, id: DefId) -> Vec<String> {
    let f = index.def_file(id);
    let header = list_of(index, id).and_then(|l| l.kids.get(1)).and_then(Node::list);
    let is_mut = |l: &&List| l.kids.get(2).and_then(Node::list).is_some_and(|t| f.head(t) == Some("Mut"));
    header
        .map_or(&[][..], |h| &h.kids)
        .iter()
        .filter_map(Node::list)
        .filter(is_mut)
        .filter_map(|l| f.head(l).map(str::to_string))
        .collect()
}

/// What a function does, from its body: the types it takes apart and builds, what it changes,
/// where each of its effects comes from, and what it calls when `calls` is not 0.
pub fn derived(ws: &Workspace, id: DefId, calls: usize) -> String {
    let index = &ws.index;
    let names = |how: &[Use]| {
        let mut seen = BTreeSet::new();
        let owner = |d: DefId| if index.defs[d].kind == Kind::Variant { index.defs[d].parent.unwrap_or(d) } else { d };
        ws.uses_in(id)
            .filter(|r| how.contains(&r.how) && r.certain)
            .map(|r| owner(r.def))
            .filter(|d| seen.insert(*d))
            .map(|d| index.display_name(d))
            .collect::<Vec<_>>()
    };
    let mut parts: Vec<String> = Vec::new();
    let mut say = |verb: &str, names: Vec<String>, limit: usize| {
        if !names.is_empty() {
            parts.push(format!("{verb} {}", some(&names, limit)));
        }
    };
    say("matches", names(&[Use::Match]), 4);
    say("builds", names(&[Use::Construct]), 4);
    say("may change", mutated(index, id), 6);
    say("writes", names(&[Use::Write]), 6);
    say("sends", names(&[Use::Send]), 6);
    say("performs", names(&[Use::Perform]), 6);
    say("handles", names(&[Use::Handle]), 6);
    let callees = ws.callees(id);
    let facts = ws.facts(id).cloned().unwrap_or_default();
    let mut passed: Vec<String> = Vec::new();
    for effect in declared_effects(ws, id).into_iter().filter(|e| !facts.performs.contains(e)) {
        let source = callees.iter().find(|c| declared_effects(ws, **c).contains(&effect));
        let from = source.map_or(String::new(), |c| format!(" from {}", index.defs[*c].name));
        passed.push(format!("{}{}", index.defs[effect].name, from));
    }
    say("passes on", passed, 6);
    if calls > 0 {
        say("calls", callees.iter().filter(|c| **c != id).map(|c| index.defs[*c].name.to_string()).collect(), calls);
    }
    if facts.loops > 0 {
        parts.push("loops".to_string());
    }
    if callees.contains(&id) {
        parts.push("calls itself".to_string());
    }
    if facts.suspends {
        parts.push("suspends".to_string());
    }
    if facts.is_unsafe {
        parts.push("has unsafe code".to_string());
    }
    parts.join("; ")
}

/// The value of a function that takes nothing and returns a literal. Its name is all there is to
/// say about it, while the authored sentence may have been written for another function that
/// returns the same number.
fn constant_result(index: &Index, id: DefId) -> Option<&'static str> {
    if !index.defs[id].kind.is_callable() {
        return None;
    }
    let f = index.def_file(id);
    let kids = &list_of(index, id)?.kids;
    let header = kids.get(1)?.list()?;
    let value = f.sym(kids.last()?)?;
    let after = kids.iter().position(|k| k.last_tok() == header_end(f, kids))? + 1;
    (header.kids.len() == 1 && after + 1 == kids.len() && is_literal(value)).then_some(value)
}

/// The sentence written for exactly this code.
pub fn authored(ws: &Workspace, id: DefId) -> Option<&str> {
    ws.authored(id).filter(|_| constant_result(&ws.index, id).is_none())
}

/// One line on what a definition is for: the sentence written for this exact code, else its
/// comment, else what the compiler can tell.
pub fn summary(ws: &Workspace, id: DefId) -> String {
    if let Some(text) = authored(ws, id) {
        return text.to_string();
    }
    match (comment(&ws.index, id), constant_result(&ws.index, id)) {
        (text, _) if !text.is_empty() => text,
        (_, Some(value)) => format!("always {value}"),
        _ if ws.index.defs[id].kind.is_callable() => derived(ws, id, 4),
        _ => String::new(),
    }
}
