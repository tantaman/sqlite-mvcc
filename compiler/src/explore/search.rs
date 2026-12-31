//! Ranks definitions against a plain-language request.
//!
//! Words are reduced to a stem and to one word per group of synonyms, then scored with BM25 over
//! what is known about each definition. There is no model or service behind it: the text comes
//! from the code on each run.

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::explore::describe::{authored, comment, derived, signature};
use crate::explore::fingerprint::{content_key, Function, EXACT_TOKENS};
use crate::explore::index::{DefId, Kind};
use crate::explore::workspace::{Visibility, Workspace};
use crate::parallel::in_parallel;

const STOP: &str = "a an and any are as at does some something thing be by do does each else for from given has have if \
    in into is it its of on one or out that the their then there this to up when where whether which with";

/// Words people use for the same thing. Every word in a group is indexed as the first one.
const SYNONYMS: &[&str] = &[
    "length len size",
    "equal eq equality compare comparison match same",
    "parse read decode scan",
    "format encode write render print serialize",
    "append push add",
    "bytes buffer byte buf",
    "string text str",
    "integer int i64 u64 i32 u32 decimal number",
    "remove delete drop strip trim",
    "find search locate lookup look first",
    "check test validate is",
    "lowercase lower downcase",
    "uppercase upper upcase",
    "nul null zero",
    "whitespace space ws blank",
    "position offset",
    "copy clone duplicate",
    "prefix start begin leading",
    "suffix end trailing",
    "hex hexadecimal",
    "smaller smallest min minimum",
    "larger largest max maximum",
];

fn stem(word: &str) -> String {
    if word.len() <= 4 || word.ends_with("ss") {
        return word.to_string();
    }
    let root = ["ations", "ation", "ing", "ed", "es", "s"].iter().find_map(|s| word.strip_suffix(s)).unwrap_or(word);
    let mut root = if root.len() > 2 { root } else { word }.as_bytes().to_vec();
    // trimmed -> trim, but not pass -> pas
    if let [.., a, b] = root[..] {
        if a == b && b"bdgmnprt".contains(&a) {
            root.pop();
        }
    }
    if root.last() == Some(&b'e') {
        root.pop();
    }
    String::from_utf8(root).unwrap_or_else(|_| word.to_string())
}

pub struct Words {
    stop: HashSet<&'static str>,
    canon: HashMap<String, String>,
}

impl Words {
    pub fn new() -> Words {
        let groups = SYNONYMS.iter().map(|g| g.split(' ').collect::<Vec<_>>());
        Words {
            stop: STOP.split_whitespace().collect(),
            canon: groups.flat_map(|g| g.iter().map(|w| (stem(w), stem(g[0]))).collect::<Vec<_>>()).collect(),
        }
    }

    pub fn of(&self, text: &str) -> Vec<String> {
        let mut spaced = String::with_capacity(text.len() + 8);
        let mut after_lower = false;
        for c in text.chars() {
            if after_lower && c.is_ascii_uppercase() {
                spaced.push(' ');
            }
            after_lower = c.is_ascii_lowercase();
            spaced.push(c.to_ascii_lowercase());
        }
        spaced
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| !w.is_empty() && !self.stop.contains(w))
            .map(|w| {
                let word = stem(w);
                self.canon.get(&word).cloned().unwrap_or(word)
            })
            .collect()
    }

    /// Words of a query. "to a number" and "into text" say which way a conversion goes without
    /// naming it, so they add `parse` or `format`.
    fn query(&self, text: &str) -> BTreeSet<String> {
        let mut out: BTreeSet<String> = self.of(text).into_iter().collect();
        let lower = text.to_lowercase();
        let raw: Vec<&str> = lower.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).collect();
        for (i, _) in raw.iter().enumerate().filter(|(_, w)| matches!(**w, "to" | "into")) {
            let next = i + 1 + raw.get(i + 1).is_some_and(|w| matches!(*w, "a" | "an")) as usize;
            for target in raw.iter().skip(next).take(2) {
                match *target {
                    "number" | "integer" | "int" | "value" => out.insert(stem("parse")),
                    "text" | "string" => out.insert(stem("format")),
                    _ => false,
                };
            }
        }
        out
    }
}

pub struct Entry {
    pub def: DefId,
    /// Functions with the same code, this one included.
    pub copies: usize,
    users: usize,
    /// How often each word is used about it, by the weight of where it is used.
    counts: HashMap<String, f64>,
    length: f64,
}

/// Whether a definition can be searched for on its own.
fn is_searchable(kind: Kind) -> bool {
    kind.is_callable()
        || kind.is_type()
        || matches!(kind, Kind::Effect | Kind::Const | Kind::Static | Kind::Macro | Kind::Actor | Kind::DispatchTable)
}

/// What to search: every definition outside tests that `usable` accepts. Functions with the same
/// code are one entry, shown as the copy most code can use.
pub fn entries(ws: &Workspace, functions: &[Function], usable: impl Fn(DefId) -> bool) -> Vec<Entry> {
    let index = &ws.index;
    let by_def: HashMap<DefId, &Function> = functions.iter().map(|f| (f.def, f)).collect();
    let searched = |id: &DefId| {
        let f = index.def_file(*id);
        !f.is_test && f.package.is_some() && is_searchable(index.defs[*id].kind) && usable(*id)
    };
    let ids: Vec<DefId> = (0..index.defs.len()).filter(searched).collect();
    let words = Words::new();
    let read = in_parallel(&ids, |id| {
        let key = by_def.get(id).filter(|f| f.len() >= EXACT_TOKENS).map(|f| content_key(index, f));
        (key, entry(ws, *id, &words))
    });
    let mut out: Vec<Entry> = Vec::new();
    let mut by_key: HashMap<String, usize> = HashMap::new();
    for (key, entry) in read {
        match key.as_ref().and_then(|k| by_key.get(k)) {
            Some(at) => {
                let first = &mut out[*at];
                let (copies, users) = (first.copies + 1, first.users + entry.users);
                if ws.visibility(entry.def) as u8 > ws.visibility(first.def) as u8 {
                    *first = entry;
                }
                (first.copies, first.users) = (copies, users);
            }
            None => {
                by_key.extend(key.map(|k| (k, out.len())));
                out.push(entry);
            }
        }
    }
    out
}

fn entry(ws: &Workspace, id: DefId, words: &Words) -> Entry {
    let (index, def) = (&ws.index, &ws.index.defs[id]);
    let users: BTreeSet<usize> =
        ws.uses_of(id).filter(|r| r.within.is_some() && r.file != def.file).map(|r| r.file).collect();
    let callable = def.kind.is_callable();
    let members = || index.children(id).map(|c| index.defs[c].name).collect::<Vec<_>>().join(" ");
    // Text, and how much each word of it counts. With the authored sentences used as queries and
    // left out here, the rest finds the right function among the first 8 nine times in ten.
    let fields = [
        (2.0, authored(ws, id).unwrap_or("").to_string()),
        (1.5, def.name.to_string()),
        (0.3, comment(index, id)),
        (0.4, if callable { signature(index, id) } else { members() }),
        (0.3, if callable { derived(ws, id, 12) } else { String::new() }),
    ];
    let mut counts: HashMap<String, f64> = HashMap::new();
    let mut length = 0.0;
    for (weight, text) in &fields {
        for word in words.of(text) {
            *counts.entry(word).or_default() += weight;
            length += weight;
        }
    }
    Entry { def: id, copies: 1, users: users.len(), counts, length }
}

/// Entries that match, best first, with their scores.
pub fn rank<'e>(ws: &Workspace, entries: &'e [Entry], query: &str) -> Vec<(&'e Entry, f64)> {
    let words = Words::new();
    let wanted: Vec<String> = words.query(query).into_iter().collect();
    let (parse, format) = (stem("parse"), stem("format"));
    let opposite = match (wanted.contains(&parse), wanted.contains(&format)) {
        (true, false) => Some((&parse, &format)),
        (false, true) => Some((&format, &parse)),
        _ => None,
    };
    let n = entries.len() as f64;
    let average = entries.iter().map(|e| e.length).sum::<f64>() / n.max(1.0);
    let idf: Vec<f64> = wanted
        .iter()
        .map(|w| {
            let having = entries.iter().filter(|e| e.counts.contains_key(w)).count() as f64;
            (1.0 + (n - having + 0.5) / (having + 0.5)).ln()
        })
        .collect();
    let total: f64 = idf.iter().sum();
    let mut hits: Vec<(&Entry, f64)> = entries
        .iter()
        .filter_map(|entry| {
            let Entry { counts, length, .. } = entry;
            let (mut score, mut matched) = (0.0, 0.0);
            for (word, idf) in wanted.iter().zip(&idf) {
                if let Some(tf) = counts.get(word) {
                    matched += idf;
                    score += idf * tf * 2.2 / (tf + 1.2 * (0.25 + 0.75 * length / average));
                }
            }
            if score == 0.0 {
                return None;
            }
            // Between similar answers, prefer one that can be used without moving it.
            if ws.visibility(entry.def) != Visibility::File {
                score *= 1.15;
            }
            // Constants and C declarations are rarely what a question is about.
            if matches!(ws.index.defs[entry.def].kind, Kind::Const | Kind::ExportC | Kind::ImportC) {
                score *= 0.8;
            }
            // A definition many files already use is more likely to be a general helper.
            score *= 1.0 + 0.05 * (1.0 + entry.users as f64).log2().min(5.0);
            if opposite.is_some_and(|(want, other)| !counts.contains_key(want) && counts.contains_key(other)) {
                score *= 0.5;
            }
            Some((entry, score * matched / total))
        })
        .collect();
    hits.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.def.cmp(&b.0.def)));
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_meet_their_synonyms() {
        let w = Words::new();
        assert_eq!(w.of("trimmed bufLen"), w.of("strip buffer size"));
        assert_eq!(w.of("does it pass"), ["pass"]);
    }

    #[test]
    fn a_conversion_has_a_direction() {
        let w = Words::new();
        assert!(w.query("text to a number").contains("pars"));
        assert!(w.query("number into a decimal string").contains("format"));
    }
}
