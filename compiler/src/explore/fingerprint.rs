//! Compares functions by their code. Local names do not count, and a call to a copied helper
//! counts as a call to the original, so copies are found even after they were renamed.
//!
//! `content_key` must match `contentKey` in `scripts/duplicates/describe.mjs`: it finds the
//! authored sentence for a function in `descriptions.json`.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::explore::index::{DefId, Index, Kind, SourceFile};
use crate::json::Json;
use crate::explore::tokens::{List, Node};
use crate::parallel::in_parallel;
use crate::sha256::sha256_hex;

/// Below this many tokens, identical functions are mostly one-line accessors.
pub const EXACT_TOKENS: usize = 40;
/// Tokens compared at a time when looking for functions that are nearly the same.
const WINDOW: usize = 6;
/// A window found in more functions than this is an idiom and says nothing about copying.
const COMMON_WINDOW: usize = 60;

const BINDING_FORMS: &[&str] = &[
    "let", "let*", "letrec", "let-view", "with-view", "loop", "for-index", "for", "with-ptr-ref", "with-ptr-mut", "var",
];

#[derive(Clone, Copy, PartialEq)]
enum Role {
    Plain,
    Local,
    Field,
}

pub struct Function {
    pub def: DefId,
    /// `file#name`, with `~2` and so on for later functions of the same name in the file.
    pub id: String,
    roles: Vec<Role>,
    /// What each global name refers to.
    refers: Vec<Option<DefId>>,
}

impl Function {
    fn tokens<'a>(&'a self, index: &'a Index) -> impl Iterator<Item = (usize, &'static str)> + 'a {
        let f = index.def_file(self.def);
        let from = index.defs[self.def].from;
        (0..self.roles.len()).map(move |i| (i, f.text(from + i as u32)))
    }

    pub fn len(&self) -> usize {
        self.roles.len()
    }
}

/// Whether a definition is a function that is compared and described.
pub fn is_function(index: &Index, id: DefId) -> bool {
    let def = &index.defs[id];
    matches!(def.kind, Kind::Fn | Kind::ExportC) && matches!(index.def_form(id).kids.get(1), Some(Node::List(_)))
}

/// Every function in a package, tests left out.
pub fn functions(index: &Index) -> Vec<Function> {
    let mut out = Vec::new();
    for (file, f) in index.files.iter().enumerate() {
        if f.is_test || f.package.is_none() {
            continue;
        }
        let mut seen: HashMap<&str, usize> = HashMap::new();
        for id in index.in_file[file].iter().copied().filter(|id| is_function(index, *id)) {
            let n = seen.entry(index.defs[id].name).or_default();
            *n += 1;
            let ordinal = if *n > 1 { format!("~{n}") } else { String::new() };
            out.push(function(index, id, format!("{}#{}{}", f.rel, index.defs[id].name, ordinal)));
        }
    }
    out
}

pub fn function(index: &Index, def: DefId, id: String) -> Function {
    let d = &index.defs[def];
    let f = index.def_file(def);
    let mut names = Names { f, locals: HashSet::new(), fields: HashSet::new() };
    names.walk(index.def_form(def));
    let mut roles = Vec::new();
    let mut refers = Vec::new();
    for tok in d.from..=d.to {
        let role = match f.text(tok) {
            _ if names.fields.contains(&tok) => Role::Field,
            t if names.locals.contains(t) => Role::Local,
            _ => Role::Plain,
        };
        roles.push(role);
        refers.push(match role {
            Role::Plain if f.text(tok) == d.name => Some(def),
            // A macro from a surface language may only rename a core form, so its name is compared.
            Role::Plain => (index.scopes[d.file].get(f.text(tok)).iter().copied())
                .filter(|id| index.def_file(*id).is_bedrock())
                .min_by_key(|id| index.defs[*id].kind),
            _ => None,
        });
    }
    Function { def, id, roles, refers }
}

/// Names a function binds anywhere in it, and the tokens that are field names. A local that is
/// missed only makes two copies look slightly different, while a global taken for a local could
/// make two different functions look the same.
struct Names {
    f: &'static SourceFile,
    locals: HashSet<&'static str>,
    fields: HashSet<u32>,
}

impl Names {
    fn bind(&mut self, node: &Node) {
        if let Some(name) = self.f.sym(node) {
            if !matches!(name, "_" | ":" | ".") && !name.starts_with('#') && !is_literal(name) {
                self.locals.insert(name);
            }
        }
    }

    fn bind_all(&mut self, node: &Node) {
        match node {
            Node::Atom(_) => self.bind(node),
            Node::List(l) => l.kids.iter().for_each(|k| self.bind_all(k)),
        }
    }

    fn bind_pattern(&mut self, node: &Node) {
        match node {
            Node::Atom(_) => self.bind(node),
            Node::List(l) => l.kids.iter().skip(1).for_each(|k| self.bind_pattern(k)),
        }
    }

    fn walk(&mut self, l: &List) {
        let kids = &l.kids;
        let text = |i: usize| kids.get(i).and_then(|k| self.f.sym(k));
        let head = text(0).unwrap_or("");
        let typed = kids.len() > 2 && text(1) == Some(":");
        let forall = kids.iter().position(|k| self.f.sym(k) == Some("#:forall"));
        if typed {
            self.bind(&kids[0]);
        }
        match head {
            _ if BINDING_FORMS.contains(&head) => {
                let list = kids[1..].iter().find(|k| k.list().is_some());
                let clauses = match (head, list) {
                    ("var", Some(clause)) => std::slice::from_ref(clause),
                    (_, Some(Node::List(l))) => &l.kids[..],
                    _ => &[],
                };
                for name in clauses.iter().filter_map(Node::list).filter_map(|c| c.kids.first()) {
                    self.bind_all(name);
                }
            }
            "lambda" | "with-arena" => {
                kids.get(1).and_then(Node::list).into_iter().flat_map(|l| &l.kids).for_each(|k| self.bind(k));
            }
            "match" | "handle" => {
                let arms = kids.iter().skip(2).filter_map(Node::list);
                for pattern in arms.filter_map(|a| a.kids.first()).filter(|p| p.list().is_some()) {
                    self.bind_pattern(pattern);
                }
            }
            "field" => {
                let names = kids.iter().skip(if kids.len() == 2 { 1 } else { 2 });
                self.fields.extend(names.filter_map(Node::atom));
            }
            "set-field!" => self.fields.extend(kids.get(2).and_then(Node::atom)),
            _ => {}
        }
        if let Some(Node::List(names)) = forall.and_then(|i| kids.get(i + 1)) {
            names.kids.iter().for_each(|k| self.bind(k));
        }
        kids.iter().filter_map(Node::list).for_each(|k| self.walk(k));
    }
}

pub fn is_literal(t: &str) -> bool {
    let number = t.strip_prefix(['-', '+']).unwrap_or(t);
    let number = number.strip_prefix('.').unwrap_or(number);
    number.starts_with(|c: char| c.is_ascii_digit())
        || ["#x", "#b0", "#b1", "\"", "#\\"].iter().any(|p| t.starts_with(p))
}

/// Numbers local names in the order they first appear.
#[derive(Default)]
struct Locals(HashMap<&'static str, usize>);

impl Locals {
    fn name(&mut self, t: &'static str) -> String {
        let next = self.0.len();
        format!("${}", self.0.entry(t).or_insert(next))
    }
}

/// Identifies a function's code apart from its own name, local names, comments and layout.
pub fn content_key(index: &Index, func: &Function) -> String {
    let own = index.def_file(func.def).text(index.defs[func.def].name_tok);
    let mut locals = Locals::default();
    let text: Vec<String> = func
        .tokens(index)
        .map(|(i, t)| match func.roles[i] {
            Role::Local => locals.name(t),
            Role::Plain if t == own => "$self".to_string(),
            _ => t.to_string(),
        })
        .collect();
    let mut key = sha256_hex(text.join("\u{1}").as_bytes());
    key.truncate(16);
    key
}

/// Groups of functions with the same code, and which group each function is in.
pub struct Copies {
    pub groups: Vec<Vec<usize>>,
    class: Vec<Option<usize>>,
}

/// Copied helpers make their callers identical too, so grouping repeats until it settles.
pub fn copies(index: &Index, funcs: &[Function]) -> Copies {
    let at: HashMap<DefId, usize> = funcs.iter().enumerate().map(|(i, f)| (f.def, i)).collect();
    let mut class: Vec<Option<usize>> = vec![None; funcs.len()];
    loop {
        let mut by_code: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let forms = in_parallel(funcs, |f| normal_form(index, f, &at, &class));
        forms.into_iter().enumerate().for_each(|(i, form)| by_code.entry(form).or_default().push(i));
        let mut groups: Vec<Vec<usize>> = by_code.into_values().filter(|g| g.len() > 1).collect();
        for g in &mut groups {
            g.sort_by(|a, b| funcs[*a].id.cmp(&funcs[*b].id));
        }
        groups.sort_by(|a, b| funcs[a[0]].id.cmp(&funcs[b[0]].id));
        let mut next = vec![None; funcs.len()];
        for g in &groups {
            g.iter().for_each(|i| next[*i] = Some(g[0]));
        }
        if next == class {
            return Copies { groups, class };
        }
        class = next;
    }
}

fn normal_form(index: &Index, func: &Function, at: &HashMap<DefId, usize>, class: &[Option<usize>]) -> String {
    let mut locals = Locals::default();
    let mut out = String::new();
    for (i, t) in func.tokens(index) {
        match (func.roles[i], func.refers[i]) {
            (Role::Local, _) => out.push_str(&locals.name(t)),
            (_, Some(def)) if def == func.def => out.push_str("$self"),
            (_, Some(def)) => match at.get(&def) {
                Some(k) => out.push_str(&format!("fn:{}", class[*k].unwrap_or(*k))),
                // The same constant or type written twice is the same to its users.
                None => out.push_str(index.def_file(def).span(index.defs[def].from, index.defs[def].to)),
            },
            _ if t == "[" => out.push('('),
            _ if t == "]" => out.push(')'),
            _ => out.push_str(t),
        }
        out.push('\u{1}');
    }
    out
}

/// Runs of `WINDOW` tokens in each function, hashed, with local names and literals left blank.
fn windows(index: &Index, func: &Function, at: &HashMap<DefId, usize>, copies: &Copies) -> HashSet<u64> {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let words: Vec<(u8, &str, usize)> = func
        .tokens(index)
        .map(|(i, t)| match (func.roles[i], func.refers[i]) {
            (Role::Local, _) => (0, "", 0),
            _ if is_literal(t) => (1, "", 0),
            (_, Some(def)) if def == func.def => (2, "", 0),
            (_, Some(def)) => match at.get(&def).and_then(|k| copies.class[*k]) {
                Some(class) => (3, "", class),
                None => (4, t, 0),
            },
            _ => (4, t, 0),
        })
        .collect();
    words
        .windows(WINDOW)
        .map(|w| {
            let mut h = DefaultHasher::new();
            w.hash(&mut h);
            h.finish()
        })
        .collect()
}

pub struct Similar {
    pub func: usize,
    pub same_code: bool,
    /// Share of token runs the two functions have in common, from 0 to 1.
    pub score: f64,
}

/// Functions whose code resembles `of`, closest first.
pub fn similar(index: &Index, funcs: &[Function], copies: &Copies, of: usize, at_least: f64) -> Vec<Similar> {
    let at: HashMap<DefId, usize> = funcs.iter().enumerate().map(|(i, f)| (f.def, i)).collect();
    let all = in_parallel(funcs, |f| windows(index, f, &at, copies));
    let mut seen_in: HashMap<u64, usize> = HashMap::new();
    all.iter().flatten().for_each(|w| *seen_in.entry(*w).or_default() += 1);
    let telling = all[of].iter().filter(|w| seen_in[w] <= COMMON_WINDOW).collect::<Vec<_>>();
    let mut out: Vec<Similar> = (0..funcs.len())
        .filter(|i| *i != of)
        .filter_map(|i| {
            let same_code = copies.class[of].is_some() && copies.class[of] == copies.class[i];
            let shares_rare = telling.iter().filter(|w| all[i].contains(w)).count() >= 3;
            let both = all[of].intersection(&all[i]).count();
            let score = both as f64 / (all[of].len() + all[i].len() - both).max(1) as f64;
            (same_code || (shares_rare && score >= at_least)).then_some(Similar { func: i, same_code, score })
        })
        .collect();
    out.sort_by(|a, b| b.same_code.cmp(&a.same_code).then(b.score.total_cmp(&a.score)).then(a.func.cmp(&b.func)));
    out
}

/// Copies long enough to matter, as sorted ids.
pub fn exact_groups(funcs: &[Function], copies: &Copies) -> Vec<Vec<String>> {
    let long = copies.groups.iter().filter(|g| funcs[g[0]].len() >= EXACT_TOKENS);
    long.map(|g| g.iter().map(|i| funcs[*i].id.clone()).collect()).collect()
}

fn name_of(id: &str) -> &str {
    let name = id.split_once('#').map_or(id, |(_, n)| n);
    name.rsplit_once('~').filter(|(_, n)| n.parse::<u32>().is_ok()).map_or(name, |(n, _)| n)
}

/// The members of `group` that no allowed group accounts for, or nothing when it is allowed. A
/// function that moved to another file is the same copy, not a new one.
fn new_members(group: &[String], allowed: &[Vec<String>], existing: &HashSet<&str>) -> Option<Vec<String>> {
    let mut best = group.to_vec();
    for members in allowed {
        let mut moved: Vec<&str> = members.iter().filter(|id| !existing.contains(id.as_str())).map(|id| name_of(id)).collect();
        let fresh: Vec<String> = group
            .iter()
            .filter(|id| {
                if members.contains(id) {
                    return false;
                }
                let from = moved.iter().position(|n| *n == name_of(id));
                from.map(|i| moved.swap_remove(i)).is_none()
            })
            .cloned()
            .collect();
        if fresh.len() < best.len() {
            best = fresh;
        }
    }
    (!best.is_empty()).then_some(best)
}

/// Groups in `baseline.json`, both known debt and copies that are meant to stay.
fn allowed_groups(baseline: &Json) -> Vec<Vec<String>> {
    let ids = |v: &Json| v.as_array().unwrap_or(&[]).iter().filter_map(Json::as_str).map(str::to_string).collect();
    let known = baseline.get("known").and_then(Json::as_array).unwrap_or(&[]).iter().map(ids);
    let intentional = baseline
        .get("intentional")
        .and_then(Json::as_array)
        .unwrap_or(&[])
        .iter()
        .filter_map(|e| e.get("members"))
        .map(ids);
    known.chain(intentional).collect()
}

/// Each group of copies the baseline does not allow, with the members that are new.
pub fn new_copies(funcs: &[Function], copies: &Copies, baseline: &Json) -> Vec<(Vec<String>, Vec<String>)> {
    let existing: HashSet<&str> = funcs.iter().map(|f| f.id.as_str()).collect();
    let allowed = allowed_groups(baseline);
    exact_groups(funcs, copies)
        .into_iter()
        .filter_map(|g| new_members(&g, &allowed, &existing).map(|fresh| (g, fresh)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn a_moved_copy_is_not_new_but_an_added_one_is() {
        let allowed = [ids(&["a.rkt#f", "b.rkt#f"])];
        let existing = HashSet::from(["a.rkt#f", "c.rkt#f", "d.rkt#g"]);
        assert_eq!(new_members(&ids(&["a.rkt#f", "c.rkt#f"]), &allowed, &existing), None);
        let grown = new_members(&ids(&["a.rkt#f", "c.rkt#f", "d.rkt#g"]), &allowed, &existing);
        assert_eq!(grown, Some(ids(&["d.rkt#g"])));
        assert_eq!(new_members(&ids(&["x.rkt#h", "y.rkt#h"]), &allowed, &existing), Some(ids(&["x.rkt#h", "y.rkt#h"])));
    }

    #[test]
    fn literals_are_told_from_names() {
        for t in ["12", "-1", "+.5", "#xff", "#b01", "\"s\"", "#\\a"] {
            assert!(is_literal(t), "{t}");
        }
        for t in ["-", "+", "x1", "#:types", "#t", "->"] {
            assert!(!is_literal(t), "{t}");
        }
    }
}
