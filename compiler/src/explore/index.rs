//! Every definition in the workspace and the names each module can see.
//!
//! Built from source text on each run, in well under a second, so it is never out of date. Name
//! resolution follows the kernel loader (`kernel/parse.rs`): local definitions win over imports,
//! packages export what their manifest lists, and types reachable through an import can be named.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use crate::expand::{extract_lang_from_source, resolve_collection_path};
use crate::explore::tokens::{lex, tree, List, Node, Tok};
use crate::package::{parse_package_manifest_str, repo_rel, PackageDef};

pub type DefId = usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    Fn,
    View,
    ExportC,
    ImportC,
    Struct,
    Union,
    Variant,
    Field,
    Effect,
    Const,
    Static,
    DispatchTable,
    Actor,
    Message,
    Test,
    Macro,
    /// Defined by a macro such as `define-cstr`, or by plain Racket code.
    Other,
    /// Exported by a module that has no definition of it: a macro writes the definition.
    Generated,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Fn => "fn",
            Kind::View => "view",
            Kind::ExportC => "export-c",
            Kind::ImportC => "import-c",
            Kind::Struct => "struct",
            Kind::Union => "union",
            Kind::Variant => "variant",
            Kind::Field => "field",
            Kind::Effect => "effect",
            Kind::Const => "const",
            Kind::Static => "static",
            Kind::DispatchTable => "dispatch-table",
            Kind::Actor => "actor",
            Kind::Message => "message",
            Kind::Test => "test",
            Kind::Macro => "macro",
            Kind::Other => "definition",
            Kind::Generated => "generated",
        }
    }

    pub fn is_callable(self) -> bool {
        matches!(self, Kind::Fn | Kind::View | Kind::ExportC | Kind::ImportC)
    }

    pub fn is_type(self) -> bool {
        matches!(self, Kind::Struct | Kind::Union)
    }

    /// Definitions of different kinds may share a name; within one of these groups they may not.
    fn namespace(self) -> u8 {
        match self {
            Kind::Fn | Kind::View | Kind::ExportC | Kind::ImportC => 0,
            Kind::Struct | Kind::Union => 1,
            Kind::Variant => 2,
            Kind::Effect => 3,
            Kind::Const => 4,
            Kind::Static => 5,
            Kind::DispatchTable => 6,
            Kind::Actor => 7,
            Kind::Macro | Kind::Other | Kind::Generated => 8,
            Kind::Field | Kind::Message | Kind::Test => 9,
        }
    }
}

pub struct Def {
    pub file: usize,
    pub kind: Kind,
    pub name: &'static str,
    /// The struct of a field, the union of a variant, or the actor of a message.
    pub parent: Option<DefId>,
    pub name_tok: u32,
    pub from: u32,
    pub to: u32,
    /// The top-level form this definition is, or is part of.
    pub form: usize,
}

pub struct SourceFile {
    pub rel: String,
    pub abs: PathBuf,
    pub lang: String,
    pub package: Option<String>,
    pub is_test: bool,
    pub src: &'static str,
    pub code: Vec<Tok>,
    pub comments: Vec<Tok>,
    pub forms: Vec<List>,
    line_starts: Vec<u32>,
}

impl SourceFile {
    fn new(root: &Path, abs: PathBuf, src: String) -> Self {
        let src: &'static str = Box::leak(src.into_boxed_str());
        let toks = lex(src);
        let mut forms = Vec::new();
        for form in tree(src, &toks.code) {
            flatten(src, &toks.code, form, &mut forms);
        }
        let line_starts = std::iter::once(0)
            .chain(src.bytes().enumerate().filter(|(_, b)| *b == b'\n').map(|(i, _)| i as u32 + 1))
            .collect();
        let rel = repo_rel(root, &abs);
        SourceFile {
            is_test: is_test_path(&rel),
            lang: extract_lang_from_source(src).unwrap_or_default(),
            package: None,
            rel,
            abs,
            src,
            code: toks.code,
            comments: toks.comments,
            forms,
            line_starts,
        }
    }

    pub fn text(&self, tok: u32) -> &'static str {
        let t = &self.code[tok as usize];
        &self.src[t.start as usize..t.end as usize]
    }

    /// Source text from one token to another, both included.
    pub fn span(&self, from: u32, to: u32) -> &'static str {
        &self.src[self.code[from as usize].start as usize..self.code[to as usize].end as usize]
    }

    /// The code from one token to another on one line, without its comments.
    pub fn flat(&self, from: u32, to: u32) -> String {
        let mut out = String::new();
        for tok in from..=to {
            let t = self.text(tok);
            if !out.is_empty() && !out.ends_with(['(', '[']) && !matches!(t, ")" | "]") {
                out.push(' ');
            }
            out.push_str(t);
        }
        out
    }

    pub fn line_of_byte(&self, at: u32) -> usize {
        self.line_starts.partition_point(|s| *s <= at)
    }

    pub fn line(&self, tok: u32) -> usize {
        self.line_of_byte(self.code[tok as usize].start)
    }

    pub fn line_text(&self, line: usize) -> &'static str {
        let Some(&start) = line.checked_sub(1).and_then(|i| self.line_starts.get(i)) else {
            return "";
        };
        let end = self.line_starts.get(line).copied().unwrap_or(self.src.len() as u32) as usize;
        self.src[start as usize..end].trim_end_matches(['\r', '\n'])
    }

    pub fn sym(&self, node: &Node) -> Option<&'static str> {
        node.atom().map(|t| self.text(t))
    }

    pub fn head(&self, list: &List) -> Option<&'static str> {
        list.kids.first().and_then(|k| self.sym(k))
    }

    pub fn is_bedrock(&self) -> bool {
        !self.lang.starts_with("racket") && !self.lang.starts_with("s-exp") && self.lang != "info"
    }
}

/// Inline `(begin ...)` and submodules, whose definitions sit one level down.
fn flatten(src: &str, code: &[Tok], form: List, out: &mut Vec<List>) {
    let head = form.kids.first().and_then(Node::atom).map(|t| {
        let t = &code[t as usize];
        &src[t.start as usize..t.end as usize]
    });
    let skip = match head {
        Some("begin") => 1,
        Some("module+") => 2,
        Some("module" | "module*") => 3,
        _ => return out.push(form),
    };
    for kid in form.kids.into_iter().skip(skip) {
        if let Node::List(l) = kid {
            flatten(src, code, l, out);
        }
    }
}

/// Test, benchmark, example and fixture files, by path.
pub fn is_test_path(rel: &str) -> bool {
    let (dirs, file) = rel.rsplit_once('/').unwrap_or(("", rel));
    if dirs.split('/').any(|d| matches!(d, "test" | "tests" | "benches" | "examples" | "fixtures")) {
        return true;
    }
    let stem = file.strip_suffix(".rkt").unwrap_or(file);
    let parts: Vec<&str> = stem.split(['-', '_']).skip(1).collect();
    parts.contains(&"test") || matches!(parts.last(), Some(&("tests" | "testing")))
}

/// Names visible in a module or exported by it.
#[derive(Clone, Default)]
pub struct Names(HashMap<&'static str, Vec<DefId>>);

impl Names {
    pub fn get(&self, name: &str) -> &[DefId] {
        self.0.get(name).map_or(&[], Vec::as_slice)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&'static str, &[DefId])> {
        self.0.iter().map(|(n, ids)| (*n, ids.as_slice()))
    }

    /// A later definition replaces an earlier one of the same kind, as in the kernel loader.
    fn add(&mut self, defs: &[Def], name: &'static str, id: DefId) {
        let ids = self.0.entry(name).or_default();
        let space = defs[id].kind.namespace();
        match ids.iter_mut().find(|other| defs[**other].kind.namespace() == space) {
            Some(slot) => *slot = id,
            None => ids.push(id),
        }
    }

    fn merge(&mut self, defs: &[Def], other: &Names) {
        for (name, ids) in &other.0 {
            for id in ids {
                self.add(defs, name, *id);
            }
        }
    }

    fn renamed(&self, to: impl Fn(&'static str) -> Option<&'static str>) -> Names {
        Names(self.0.iter().filter_map(|(n, ids)| Some((to(n)?, ids.clone()))).collect())
    }
}

pub struct Index {
    pub root: PathBuf,
    /// Never freed: one run indexes the workspace once and exits, and everything else here
    /// borrows from it.
    pub files: &'static [SourceFile],
    pub defs: Vec<Def>,
    pub packages: HashMap<String, PackageDef>,
    pub scopes: Vec<Names>,
    pub exports: Vec<Names>,
    /// Modules each module requires directly.
    pub imports: Vec<Vec<usize>>,
    by_name: HashMap<&'static str, Vec<DefId>>,
    by_path: HashMap<PathBuf, usize>,
    /// Definitions in each file, in source order.
    pub in_file: Vec<Vec<DefId>>,
    reachable: Vec<OnceLock<HashMap<&'static str, DefId>>>,
}

impl Index {
    pub fn load(root: &Path) -> Result<Index, String> {
        let root = std::fs::canonicalize(root)
            .map_err(|e| format!("cannot open {}: {}", root.display(), e))?;
        let mut files = read_all(&root, source_paths(&root));
        let packages = assign_packages(&mut files);
        let files: &'static [SourceFile] = Box::leak(files.into_boxed_slice());
        let by_path = files.iter().enumerate().map(|(i, f)| (f.abs.clone(), i)).collect();
        let n = files.len();
        let mut index = Index {
            root,
            files,
            defs: Vec::new(),
            packages,
            scopes: vec![Names::default(); n],
            exports: vec![Names::default(); n],
            imports: vec![Vec::new(); n],
            by_name: HashMap::new(),
            by_path,
            in_file: vec![Vec::new(); n],
            reachable: (0..n).map(|_| Default::default()).collect(),
        };
        for file in 0..n {
            let from = index.defs.len();
            collect_defs(&index.files[file], file, &mut index.defs);
            index.in_file[file] = (from..index.defs.len()).collect();
        }
        let mut state = vec![Load::New; n];
        for file in 0..n {
            index.link(file, &mut state);
        }
        for (id, def) in index.defs.iter().enumerate() {
            index.by_name.entry(def.name).or_default().push(id);
        }
        Ok(index)
    }

    pub fn file_at(&self, path: &Path) -> Option<usize> {
        self.by_path.get(path).copied()
    }

    pub fn named(&self, name: &str) -> &[DefId] {
        self.by_name.get(name).map_or(&[], Vec::as_slice)
    }

    pub fn def_line(&self, id: DefId) -> usize {
        self.files[self.defs[id].file].line(self.defs[id].name_tok)
    }

    pub fn def_file(&self, id: DefId) -> &'static SourceFile {
        &self.files[self.defs[id].file]
    }

    pub fn def_form(&self, id: DefId) -> &'static List {
        &self.def_file(id).forms[self.defs[id].form]
    }

    pub fn children(&self, id: DefId) -> impl Iterator<Item = DefId> + '_ {
        self.in_file[self.defs[id].file].iter().copied().filter(move |c| self.defs[*c].parent == Some(id))
    }

    /// `name`, or `Struct.field` and the like for a member.
    pub fn display_name(&self, id: DefId) -> String {
        let def = &self.defs[id];
        match def.parent {
            Some(p) if def.kind != Kind::Variant => format!("{}.{}", self.defs[p].name, def.name),
            _ => def.name.to_string(),
        }
    }

    /// Definitions a name refers to in a module. A type or effect that is not imported can still
    /// be named when some module reachable from here exports it.
    pub fn lookup(&self, file: usize, name: &str) -> &[DefId] {
        let ids = self.scopes[file].get(name);
        if !ids.is_empty() {
            return ids;
        }
        let reachable = self.reachable[file].get_or_init(|| {
            let mut seen = HashSet::new();
            let mut work = self.imports[file].clone();
            let mut out = HashMap::new();
            while let Some(m) = work.pop() {
                if !seen.insert(m) {
                    continue;
                }
                for (name, ids) in self.exports[m].iter() {
                    if let Some(id) = ids.iter().find(|id| self.defs[**id].kind.is_type() || self.defs[**id].kind == Kind::Effect) {
                        out.entry(name).or_insert(*id);
                    }
                }
                work.extend(&self.imports[m]);
            }
            out
        });
        reachable.get(name).map_or(&[], std::slice::from_ref)
    }

    /// Fill in the scope and exports of a module after those it requires.
    fn link(&mut self, file: usize, state: &mut [Load]) {
        if state[file] != Load::New {
            return;
        }
        state[file] = Load::Busy;
        let mut own = Names::default();
        for id in self.in_file[file].clone() {
            if self.defs[id].kind.namespace() != 9 {
                own.add(&self.defs, self.defs[id].name, id);
            }
        }
        if self.files[file].lang == "bedrock/package" {
            self.link_package(file, state);
        } else {
            let mut imported = Names::default();
            let mut by_module: HashMap<usize, Names> = HashMap::new();
            // A surface language brings its own macros and effects into scope.
            let lang = &self.files[file].lang;
            if self.files[file].is_bedrock() && lang != "bedrock" {
                let main = resolve_collection_path(lang, &self.root).and_then(|p| std::fs::canonicalize(p).ok());
                if let Some(module) = main.and_then(|p| self.file_at(&p)) {
                    self.link(module, state);
                    imported.merge(&self.defs, &self.exports[module]);
                }
            }
            for (spec, _) in self.specs(file, "require") {
                for (module, names) in self.import(file, spec, state) {
                    imported.merge(&self.defs, &names);
                    by_module.entry(module).or_default().merge(&self.defs, &names);
                    if !self.imports[file].contains(&module) {
                        self.imports[file].push(module);
                    }
                }
            }
            let mut scope = imported;
            scope.merge(&self.defs, &own);
            for id in self.generated(file, &scope) {
                scope.add(&self.defs, self.defs[id].name, id);
            }
            let mut exports = Names::default();
            for (spec, _) in self.specs(file, "provide") {
                let names = self.export(file, spec, &own, &scope, &by_module);
                exports.merge(&self.defs, &names);
            }
            self.scopes[file] = scope;
            self.exports[file] = exports;
        }
        state[file] = Load::Done;
    }

    /// Add a definition for each name a module exports but neither defines nor imports. It points
    /// at the macro use that writes it, when the names tell which one that is.
    fn generated(&mut self, file: usize, scope: &Names) -> Vec<DefId> {
        let f = &self.files[file];
        if !f.is_bedrock() {
            return Vec::new();
        }
        let makers: Vec<DefId> =
            self.in_file[file].iter().copied().filter(|id| self.defs[*id].kind == Kind::Other).collect();
        let bare: Vec<&List> = (f.forms.iter())
            .filter(|l| f.head(l).is_some_and(|h| h.starts_with("define-") && l.kids.get(1).is_some_and(|k| f.sym(k).is_some_and(|s| s.starts_with("#:")))))
            .collect();
        let mut added = Vec::new();
        for (spec, form) in self.specs(file, "provide") {
            let (Some(name), Some(tok)) = (f.sym(spec), spec.atom()) else { continue };
            if !scope.get(name).is_empty() {
                continue;
            }
            let from = makers.iter().map(|id| &self.defs[*id]).filter(|d| name.contains(d.name)).max_by_key(|d| d.name.len());
            let (form, at) = match (from, &bare[..]) {
                (Some(d), _) => (d.form, &f.forms[d.form]),
                (None, [only]) => (f.forms.iter().position(|l| l.open == only.open).unwrap_or(form), *only),
                _ => (form, &f.forms[form]),
            };
            let written_by_macro = f.head(at) != Some("provide");
            added.push(self.defs.len());
            self.defs.push(Def {
                file,
                kind: Kind::Generated,
                name,
                parent: None,
                name_tok: if written_by_macro { at.kids[0].first_tok() } else { tok },
                from: at.open,
                to: at.close,
                form,
            });
        }
        self.in_file[file].extend(&added);
        added
    }

    fn link_package(&mut self, file: usize, state: &mut [Load]) {
        let Some(pkg) = self.packages.values().find(|p| p.manifest_path == self.files[file].abs).cloned() else {
            return;
        };
        let mut exports = Names::default();
        for from in &pkg.exports {
            let Some(module) = std::fs::canonicalize(pkg.dir.join(&from.rel_path))
                .ok()
                .and_then(|p| self.file_at(&p))
            else {
                continue;
            };
            self.link(module, state);
            self.imports[file].push(module);
            for item in &from.items {
                for id in self.exports[module].get(&item.orig_name).to_vec() {
                    exports.add(&self.defs, leak(&item.public_name), id);
                    if self.defs[id].kind == Kind::Union && !item.opaque && item.orig_name == item.public_name {
                        for v in self.children(id).collect::<Vec<_>>() {
                            exports.add(&self.defs, self.defs[v].name, v);
                        }
                    }
                }
            }
        }
        self.exports[file] = exports;
    }

    /// The clauses of every `(require ...)` or `(provide ...)` in a file, with their form.
    pub fn specs(&self, file: usize, head: &'static str) -> impl Iterator<Item = (&'static Node, usize)> {
        let f = &self.files[file];
        let forms = f.forms.iter().enumerate().filter(move |(_, form)| f.head(form) == Some(head));
        forms.flat_map(|(i, form)| form.kids[1..].iter().map(move |k| (k, i)))
    }

    fn module_path(&self, file: usize, spec: &Node) -> Option<PathBuf> {
        let f = &self.files[file];
        let text = f.sym(spec)?;
        let path = match text.strip_prefix('"').and_then(|t| t.strip_suffix('"')) {
            Some(rel) => f.abs.parent()?.join(rel),
            None => resolve_collection_path(text, &self.root)?,
        };
        std::fs::canonicalize(path).ok()
    }

    fn import(&mut self, file: usize, spec: &'static Node, state: &mut [Load]) -> Vec<(usize, Names)> {
        let Node::List(l) = spec else {
            let Some(module) = self.module_path(file, spec).and_then(|p| self.file_at(&p)) else {
                return Vec::new();
            };
            self.link(module, state);
            return vec![(module, self.exports[module].clone())];
        };
        let Some(head) = self.files[file].head(l) else { return Vec::new() };
        let inner = |index: &mut Index, state: &mut [Load], k: usize| {
            l.kids.get(k).map_or(Vec::new(), |s| index.import(file, s, state))
        };
        match head {
            "combine-in" | "for-syntax" | "for-meta" | "for-template" | "for-label" => {
                (1..l.kids.len()).flat_map(|k| inner(self, state, k)).collect()
            }
            "file" | "submod" => inner(self, state, 1),
            "prefix-in" => {
                let Some(prefix) = l.kids.get(1).and_then(|k| self.files[file].sym(k)) else { return Vec::new() };
                let found = inner(self, state, 2);
                found.into_iter().map(|(m, n)| (m, n.renamed(|n| Some(leak(&format!("{prefix}{n}")))))).collect()
            }
            "only-in" | "except-in" | "rename-in" => {
                let found = inner(self, state, 1);
                let listed = renames(&self.files[file], &l.kids[2.min(l.kids.len())..]);
                let pick = |names: &Names| match head {
                    "only-in" => {
                        let mut out = Names::default();
                        for (orig, local) in &listed {
                            for id in names.get(orig) {
                                out.add(&self.defs, local, *id);
                            }
                        }
                        out
                    }
                    "except-in" => names.renamed(|n| (!listed.iter().any(|(o, _)| *o == n)).then_some(n)),
                    _ => names.renamed(|n| Some(listed.iter().find(|(o, _)| *o == n).map_or(n, |(_, l)| *l))),
                };
                found.iter().map(|(m, names)| (*m, pick(names))).collect()
            }
            _ => Vec::new(),
        }
    }

    fn export(&self, file: usize, spec: &Node, own: &Names, scope: &Names, by_module: &HashMap<usize, Names>) -> Names {
        let f = &self.files[file];
        let mut out = Names::default();
        let mut add = |orig: &str, public: &'static str, variants: bool| {
            for id in scope.get(orig) {
                out.add(&self.defs, public, *id);
                if variants && self.defs[*id].kind == Kind::Union {
                    for v in self.children(*id) {
                        out.add(&self.defs, self.defs[v].name, v);
                    }
                }
            }
        };
        let Node::List(l) = spec else {
            if let Some(name) = f.sym(spec) {
                add(name, name, true);
            }
            return out;
        };
        let nested = |k: &Node| self.export(file, k, own, scope, by_module);
        match f.head(l) {
            Some("all-defined-out") => out.merge(&self.defs, own),
            Some("all-from-out") => {
                for k in &l.kids[1..] {
                    if let Some(names) = self.module_path(file, k).and_then(|p| self.file_at(&p)).and_then(|m| by_module.get(&m)) {
                        out.merge(&self.defs, names);
                    }
                }
            }
            Some("struct-out") => {
                if let Some(name) = l.kids.get(1).and_then(|k| f.sym(k)) {
                    add(name, name, true);
                }
            }
            Some("rename-out") => {
                for (orig, public) in renames(f, &l.kids[1..]) {
                    add(orig, public, false);
                }
            }
            Some("combine-out" | "for-syntax") => {
                for k in &l.kids[1..] {
                    out.merge(&self.defs, &nested(k));
                }
            }
            Some("except-out") if l.kids.len() > 1 => {
                let dropped: HashSet<_> = l.kids[2..].iter().filter_map(|k| f.sym(k)).collect();
                out = nested(&l.kids[1]).renamed(|n| (!dropped.contains(n)).then_some(n));
            }
            Some("prefix-out") if l.kids.len() > 2 => {
                let prefix = f.sym(&l.kids[1]).unwrap_or("");
                out = nested(&l.kids[2]).renamed(|n| Some(leak(&format!("{prefix}{n}"))));
            }
            _ => {}
        }
        out
    }
}

/// A file belongs to the package whose manifest is in the nearest directory above it. A manifest
/// that does not parse is left out; `lang-maker metadata --check` reports it.
fn assign_packages(files: &mut [SourceFile]) -> HashMap<String, PackageDef> {
    let mut dirs: HashMap<PathBuf, String> = HashMap::new();
    let mut packages = HashMap::new();
    for f in files.iter().filter(|f| f.lang == "bedrock/package") {
        if let (Ok(pkg), Some(dir)) = (parse_package_manifest_str(&f.abs, f.src), f.abs.parent()) {
            dirs.insert(dir.to_path_buf(), pkg.name.clone());
            packages.insert(pkg.name.clone(), pkg);
        }
    }
    for f in files {
        f.package = f.abs.ancestors().skip(1).find_map(|d| dirs.get(d).cloned());
    }
    packages
}

#[derive(Clone, Copy, PartialEq)]
enum Load {
    New,
    Busy,
    Done,
}

fn leak(s: &str) -> &'static str {
    Box::leak(s.to_string().into_boxed_str())
}

/// `name` and `[name other]` items as (original, new) pairs.
pub fn renames(f: &SourceFile, items: &[Node]) -> Vec<(&'static str, &'static str)> {
    items
        .iter()
        .filter_map(|item| match item {
            Node::Atom(_) => f.sym(item).map(|s| (s, s)),
            Node::List(l) if l.kids.len() == 2 => Some((f.sym(&l.kids[0])?, f.sym(&l.kids[1])?)),
            Node::List(_) => None,
        })
        .collect()
}

/// Racket sources git knows about or would add, or every one below the root without git.
fn source_paths(root: &Path) -> Vec<PathBuf> {
    let git = Command::new("git")
        .args(["ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "*.rkt"])
        .current_dir(root)
        .output();
    let mut paths: Vec<PathBuf> = match git {
        Ok(out) if out.status.success() && !out.stdout.is_empty() => String::from_utf8_lossy(&out.stdout)
            .split('\0')
            .filter(|p| !p.is_empty())
            .map(|p| root.join(p))
            .collect(),
        _ => {
            let mut found = Vec::new();
            walk(root, &mut found);
            found
        }
    };
    paths.sort();
    paths.dedup();
    paths
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let path = entry.path();
        if name.starts_with('.') || matches!(&*name, "target" | "node_modules" | "compiled" | "build") {
            continue;
        }
        if path.is_dir() {
            walk(&path, out);
        } else if name.ends_with(".rkt") {
            out.push(path);
        }
    }
}

fn read_all(root: &Path, paths: Vec<PathBuf>) -> Vec<SourceFile> {
    let read = |p: &PathBuf| Some(SourceFile::new(root, std::fs::canonicalize(p).ok()?, read_lossy(p)?));
    in_parallel(&paths, read).into_iter().flatten().collect()
}

/// `f` of each item, in order, worked out on several threads with room for deep recursion.
pub fn in_parallel<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let workers = if cfg!(target_family = "wasm") {
        1
    } else {
        std::thread::available_parallelism().map_or(1, |n| n.get()).min(8).min(items.len())
    };
    if workers <= 1 {
        return items.iter().map(f).collect();
    }
    let next = AtomicUsize::new(0);
    let work = || {
        let mut done = Vec::new();
        while let Some((i, item)) = Some(next.fetch_add(1, Ordering::Relaxed)).and_then(|i| Some((i, items.get(i)?))) {
            done.push((i, f(item)));
        }
        done
    };
    let mut out: Vec<(usize, R)> = std::thread::scope(|scope| {
        let spawn = || std::thread::Builder::new().stack_size(64 << 20).spawn_scoped(scope, work).expect("cannot start a thread");
        let handles: Vec<_> = (0..workers).map(|_| spawn()).collect();
        handles.into_iter().flat_map(|h| h.join().expect("a worker thread panicked")).collect()
    });
    out.sort_by_key(|(i, _)| *i);
    out.into_iter().map(|(_, r)| r).collect()
}

fn read_lossy(path: &Path) -> Option<String> {
    std::fs::read(path).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

fn collect_defs(f: &SourceFile, file: usize, defs: &mut Vec<Def>) {
    for (form, list) in f.forms.iter().enumerate() {
        let Some(head) = f.head(list) else { continue };
        let kind = match head {
            "define-fn" => Kind::Fn,
            "define-view" => Kind::View,
            "export-c" => Kind::ExportC,
            "import-c" => Kind::ImportC,
            "define-struct" => Kind::Struct,
            "define-union" => Kind::Union,
            "define-effect" => Kind::Effect,
            "define-const" => Kind::Const,
            "define-static" | "define-thread-local" => Kind::Static,
            "define-dispatch-table" => Kind::DispatchTable,
            "define-actor" => Kind::Actor,
            "define-test" | "define-dst" => Kind::Test,
            "define-syntax" | "define-syntax-rule" | "define-syntax-parser" => Kind::Macro,
            "define-enum" => {
                collect_enum(f, file, form, list, defs);
                continue;
            }
            "define-sql-fn" => Kind::Fn,
            "struct" => Kind::Other,
            h if h.starts_with("define") => Kind::Other,
            _ => continue,
        };
        // `(define-x name ...)`, `(define-x (name ...) ...)`, or curried `(define ((name a) b) ...)`.
        let mut target = list.kids.get(1);
        while let Some(Node::List(l)) = target {
            target = l.kids.first();
        }
        let Some(name_tok) = target.and_then(Node::atom) else { continue };
        let id = defs.len();
        defs.push(Def {
            file,
            kind,
            name: f.text(name_tok).trim_matches('"'),
            parent: None,
            name_tok,
            from: list.open,
            to: list.close,
            form,
        });
        for kid in &list.kids[2..] {
            let (kind, name) = match (kind, kid) {
                (Kind::Struct | Kind::Actor, Node::List(l)) if l.kids.len() > 2 && f.sym(&l.kids[1]) == Some(":") => {
                    (Kind::Field, l.kids[0].atom())
                }
                (Kind::Actor, Node::List(l)) if f.head(l) == Some("on") => {
                    (Kind::Message, l.kids.get(1).and_then(Node::list).and_then(|h| h.kids.first()).and_then(Node::atom))
                }
                (Kind::Union, Node::List(l)) => (Kind::Variant, l.kids.first().and_then(Node::atom)),
                (Kind::Union, Node::Atom(t)) if !f.text(*t).starts_with("#:") => (Kind::Variant, Some(*t)),
                _ => continue,
            };
            // Clauses after `#:forall`, `#:derive`, `#:layout`, `#:align`, `#:drop`, `#:invariant`
            // are not struct fields or union variants.
            let before = kid.first_tok().saturating_sub(1);
            if matches!(
                f.text(before),
                "#:forall" | "#:derive" | "#:layout" | "#:align" | "#:drop" | "#:invariant"
            ) {
                continue;
            }
            let Some(name_tok) = name else { continue };
            defs.push(Def {
                file,
                kind,
                name: f.text(name_tok),
                parent: Some(id),
                name_tok,
                from: kid.first_tok(),
                to: kid.last_tok(),
                form,
            });
        }
        if matches!(kind, Kind::Struct | Kind::Union) {
            let type_name = defs[id].name;
            for (ci, kid) in list.kids[2..].iter().enumerate() {
                if f.sym(kid) != Some("#:derive") {
                    continue;
                }
                let Some(arg) = list.kids.get(2 + ci + 1) else { continue };
                let toks: Vec<u32> = match arg {
                    Node::Atom(t) => vec![*t],
                    Node::List(l) => l.kids.iter().filter_map(Node::atom).collect(),
                };
                for tok in toks {
                    let dk = match f.text(tok) {
                        "clone" => crate::kernel::ast::DeriveKind::Clone,
                        "eq" => crate::kernel::ast::DeriveKind::Eq,
                        "hash" => crate::kernel::ast::DeriveKind::Hash,
                        _ => continue,
                    };
                    let fn_name: &'static str =
                        Box::leak(crate::kernel::ast::derived_fn_name(type_name, dk).into_boxed_str());
                    defs.push(Def {
                        file,
                        kind: Kind::Fn,
                        name: fn_name,
                        parent: None,
                        name_tok: tok,
                        from: list.open,
                        to: list.close,
                        form,
                    });
                }
            }
        }
    }
}

/// `(define-enum [Name] : Type item ...)` defines a constant for each item.
fn collect_enum(f: &SourceFile, file: usize, form: usize, list: &List, defs: &mut Vec<Def>) {
    let Some(colon) = list.kids.iter().position(|k| f.sym(k) == Some(":")) else { return };
    for item in list.kids.iter().skip(colon + 2) {
        let name = match item {
            Node::Atom(t) => Some(*t),
            Node::List(l) => l.kids.first().and_then(Node::atom),
        };
        if let Some(name_tok) = name {
            defs.push(Def {
                file,
                kind: Kind::Const,
                name: f.text(name_tok),
                parent: None,
                name_tok,
                from: item.first_tok(),
                to: item.last_tok(),
                form,
            });
        }
    }
}
