//! Finds every use of every definition, with the local scopes and enough type inference to know
//! which struct a `(field x name)` reads.
//!
//! Binding forms follow `kernel/parse.rs`. Unknown heads are macros or calls: their arguments are
//! walked as expressions, so uses inside macro calls are found at the line they were written.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use crate::explore::index::{DefId, Index, Kind, SourceFile};
use crate::explore::tokens::{List, Node};
use crate::parallel::in_parallel;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Use {
    Call,
    Construct,
    Match,
    Perform,
    Handle,
    Send,
    Read,
    Write,
    Init,
    Type,
    Effects,
    /// Named in a contract, invariant or assertion.
    Spec,
    /// Any other mention: a constant, or a function passed as a value.
    Value,
    Import,
    Export,
}

impl Use {
    pub const ALL: [Use; 15] = [
        Use::Call,
        Use::Construct,
        Use::Match,
        Use::Perform,
        Use::Handle,
        Use::Send,
        Use::Read,
        Use::Write,
        Use::Init,
        Use::Type,
        Use::Effects,
        Use::Spec,
        Use::Value,
        Use::Import,
        Use::Export,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Use::Call => "call",
            Use::Construct => "construct",
            Use::Match => "match",
            Use::Perform => "perform",
            Use::Handle => "handle",
            Use::Send => "send",
            Use::Read => "read",
            Use::Write => "write",
            Use::Init => "init",
            Use::Type => "type",
            Use::Effects => "effects",
            Use::Spec => "spec",
            Use::Value => "value",
            Use::Import => "import",
            Use::Export => "export",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Ref {
    pub def: DefId,
    pub file: usize,
    pub tok: u32,
    /// The definition the use is in; `None` for imports and exports.
    pub within: Option<DefId>,
    pub how: Use,
    /// False when the use was matched by name only: a field of a value whose type is not known,
    /// or a name in a macro template that the macro's own module does not import.
    pub certain: bool,
}

/// What a function's own body does, read off its code.
#[derive(Clone, Default)]
pub struct Facts {
    pub loops: usize,
    pub is_unsafe: bool,
    /// Performs `Suspend` or `SuspendWait`, which are built in and have no definition.
    pub suspends: bool,
    pub performs: BTreeSet<DefId>,
    pub handles: BTreeSet<DefId>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Ty {
    Unknown,
    Def(DefId, Vec<Ty>),
    /// A primitive, a type variable, `Slice` with its element, or `Fn` with result then parameters.
    /// References, boxes and pointers are dropped: they do not change which fields there are.
    Name(&'static str, Vec<Ty>),
}

impl Ty {
    fn elem(&self) -> Ty {
        match self {
            Ty::Name("Slice", args) => args.first().cloned().unwrap_or(Ty::Unknown),
            _ => Ty::Unknown,
        }
    }

    fn or(self, other: Ty) -> Ty {
        if self == Ty::Unknown {
            other
        } else {
            self
        }
    }
}

pub struct Sig {
    pub vars: Vec<&'static str>,
    pub params: Vec<(&'static str, Ty)>,
    pub ret: Ty,
    /// What a view yields.
    outs: Vec<Ty>,
}

pub struct FileUses {
    pub refs: Vec<Ref>,
    pub facts: HashMap<DefId, Facts>,
}

pub fn walk_workspace(index: &Index) -> Vec<FileUses> {
    let files: Vec<usize> = (0..index.files.len()).collect();
    in_parallel(&files, |file| walk_file(index, *file))
}

pub fn walk_file(index: &Index, file: usize) -> FileUses {
    let mut w = Walker::new(index, file);
    let f = w.f;
    for (i, form) in f.forms.iter().enumerate() {
        match f.head(form) {
            Some("require") => form.kids[1..].iter().for_each(|k| w.listed(k, Use::Import)),
            Some("provide") => form.kids[1..].iter().for_each(|k| w.listed(k, Use::Export)),
            Some("package") => w.manifest(form),
            Some(_) => {
                let own: Vec<DefId> = index.in_file[file].iter().copied().filter(|d| index.defs[*d].form == i).collect();
                w.within = own.first().copied();
                w.definition(form, &own);
                w.scope.clear();
            }
            None => {}
        }
        w.within = None;
    }
    FileUses { refs: w.refs, facts: w.facts }
}

struct Local {
    name: &'static str,
    ty: Ty,
}

struct Walker<'i> {
    index: &'i Index,
    file: usize,
    f: &'static SourceFile,
    scope: Vec<Local>,
    refs: Vec<Ref>,
    facts: HashMap<DefId, Facts>,
    within: Option<DefId>,
    in_spec: bool,
    sigs: HashMap<DefId, Rc<Sig>>,
}

const TYPE_FIRST: &[&str] = &[
    "zext", "sext", "trunc", "load-le", "load-be", "store-le!", "store-be!", "null-ptr", "ptr-cast", "int-to-ptr",
    "ptr-alloc", "ptr-try-alloc", "ptr-alloc-uninit", "simd-splat", "simd-make", "simd-load", "simd-bitcast",
    "maybe-uninit-uninit", "sizeof",
];

/// Primitives whose result has the type of their first argument, once references are ignored.
const SAME_TYPE: &[&str] = &[
    "deref", "box-new", "box-deref", "box-unbox", "share", "shared-clone", "shared-deref", "retain", "in-deref",
    "maybe-uninit-new", "maybe-uninit-deref", "maybe-uninit-take!", "array-slice", "sub-slice", "ptr-read", "ptr-add",
    "ref-as-ptr", "mut-as-ptr", "mut-from-ref", "slice-as-ptr", "epoch-load", "atomic-ptr-load", "atomic-ptr-new",
    "ptr-atomic-load", "atomic-ptr-swap!", "swap!", "unsafe", "likely", "unlikely", "cfn-ref",
];

const TRANSPARENT_TYPES: &[&str] =
    &["Ref", "Mut", "Box", "Shared", "Ptr", "MaybeUninit", "AtomicPtr", "In", "Out"];

impl<'i> Walker<'i> {
    fn new(index: &'i Index, file: usize) -> Self {
        Walker {
            index,
            file,
            f: &index.files[file],
            scope: Vec::new(),
            refs: Vec::new(),
            facts: HashMap::new(),
            within: None,
            in_spec: false,
            sigs: HashMap::new(),
        }
    }

    // ---- Recording -------------------------------------------------------------------------

    fn add(&mut self, def: DefId, tok: u32, how: Use, certain: bool) {
        let how = if self.in_spec && !matches!(how, Use::Type) { Use::Spec } else { how };
        self.refs.push(Ref { def, file: self.file, tok, within: self.within, how, certain });
    }

    fn facts(&mut self) -> &mut Facts {
        let within = self.within.unwrap_or(usize::MAX);
        self.facts.entry(within).or_default()
    }

    fn local(&self, name: &str) -> Option<&Local> {
        self.scope.iter().rev().find(|l| l.name == name)
    }

    fn bind(&mut self, name: &Node, ty: Ty) {
        if let Some(name) = self.f.sym(name) {
            self.scope.push(Local { name, ty });
        }
    }

    /// The definition a name stands for, preferring the kinds `rank` puts first.
    fn pick(&self, name: &str, rank: impl Fn(Kind) -> u8) -> Option<DefId> {
        self.index.lookup(self.file, name).iter().copied().min_by_key(|id| rank(self.index.defs[*id].kind))
    }

    fn pick_type(&self, name: &str) -> Option<DefId> {
        self.pick(name, |k| match k {
            Kind::Struct | Kind::Union => 0,
            Kind::Actor => 1,
            Kind::Const => 2,
            _ => 3,
        })
    }

    // ---- Module-level forms ----------------------------------------------------------------

    /// Names listed in a `require` or `provide` clause.
    fn listed(&mut self, node: &'static Node, how: Use) {
        let Node::List(l) = node else {
            if how == Use::Export {
                self.mention_all(node, how);
            }
            return;
        };
        let items: &'static [Node] = match self.f.head(l) {
            Some("only-in" | "except-in" | "rename-in") => &l.kids[2.min(l.kids.len())..],
            Some("struct-out" | "rename-out" | "except-out") => &l.kids[1..],
            Some("combine-in" | "combine-out" | "for-syntax") => {
                return l.kids[1..].iter().for_each(|k| self.listed(k, how));
            }
            Some("prefix-in" | "prefix-out") => {
                return l.kids[2.min(l.kids.len())..].iter().for_each(|k| self.listed(k, how));
            }
            _ => return,
        };
        for item in items {
            match item {
                Node::Atom(_) => self.mention_all(item, how),
                // `[original local]`: the original may be out of scope, the local name is not.
                Node::List(pair) if pair.kids.len() == 2 => {
                    let name = if how == Use::Import { &pair.kids[1] } else { &pair.kids[0] };
                    for id in self.f.sym(name).map_or(Vec::new(), |n| self.index.scopes[self.file].get(n).to_vec()) {
                        self.add(id, pair.kids[0].first_tok(), how, true);
                    }
                }
                Node::List(_) => self.listed(item, how),
            }
        }
    }

    fn mention_all(&mut self, node: &Node, how: Use) {
        if let (Some(tok), Some(name)) = (node.atom(), self.f.sym(node)) {
            for id in self.index.scopes[self.file].get(name).to_vec() {
                self.add(id, tok, how, true);
            }
        }
    }

    fn manifest(&mut self, form: &'static List) {
        let f = self.f;
        for clause in form.kids.iter().filter_map(Node::list) {
            if !matches!(f.head(clause), Some("exports" | "entry")) {
                continue;
            }
            // `(exports (from "file.rkt" name ...))` or `(entry "file.rkt" name ...)`
            let groups: Vec<&'static [Node]> = if f.head(clause) == Some("entry") {
                vec![&clause.kids[1..]]
            } else {
                clause.kids[1..].iter().filter_map(Node::list).map(|l| &l.kids[1..]).collect()
            };
            for group in groups {
                let Some((path, items)) = group.split_first() else { continue };
                let Some(rel) = f.sym(path).map(|p| p.trim_matches('"')) else { continue };
                let Some(module) = f
                    .abs
                    .parent()
                    .and_then(|d| std::fs::canonicalize(d.join(rel)).ok())
                    .and_then(|p| self.index.file_at(&p))
                else {
                    continue;
                };
                self.export_items(module, items);
            }
        }
    }

    fn export_items(&mut self, module: usize, items: &'static [Node]) {
        for item in items {
            let name = match item {
                Node::Atom(_) => item,
                Node::List(l) if self.f.head(l) == Some("rename") && l.kids.len() > 1 => &l.kids[1],
                Node::List(l) => {
                    self.export_items(module, &l.kids[1.min(l.kids.len())..]);
                    continue;
                }
            };
            let Some(text) = self.f.sym(name) else { continue };
            for id in self.index.exports[module].get(text).to_vec() {
                self.add(id, name.first_tok(), Use::Export, true);
            }
        }
    }

    fn definition(&mut self, form: &'static List, own: &[DefId]) {
        let f = self.f;
        let kids = &form.kids;
        match f.head(form).unwrap_or("") {
            "define-fn" | "define-view" | "export-c" | "import-c" | "define-effect" | "define-sql-fn" => {
                self.function(&kids[1..], &[]);
            }
            "define-struct" | "define-union" => {
                let result = own.first().map_or(Ty::Unknown, |id| Ty::Def(*id, Vec::new()));
                let mut i = 2;
                while i < kids.len() {
                    i += match f.sym(&kids[i]) {
                        Some("#:forall") => self.bind_types(kids.get(i + 1)),
                        Some("#:drop") => self.expr_opt(kids.get(i + 1)),
                        Some("#:invariant") => {
                            // Fields are in scope by name in an invariant.
                            let mark = self.scope.len();
                            for l in kids.iter().filter_map(Node::list) {
                                if l.kids.len() > 2 && f.sym(&l.kids[1]) == Some(":") {
                                    let ty = self.ty(&l.kids[2]);
                                    self.bind(&l.kids[0], ty);
                                }
                            }
                            self.scope.push(Local { name: "self", ty: result.clone() });
                            self.spec(kids.get(i + 1));
                            self.scope.truncate(mark);
                            2
                        }
                        Some("#:layout" | "#:align" | "#:derive") => 2,
                        Some(_) => 1,
                        None => {
                            let l = kids[i].list().unwrap();
                            if f.sym_at(l, 1) == Some(":") {
                                if let Some(t) = l.kids.get(2) {
                                    self.types(t);
                                }
                            } else {
                                for payload in l.kids.iter().filter_map(Node::list) {
                                    payload.kids.get(2).into_iter().for_each(|t| self.types(t));
                                }
                            }
                            1
                        }
                    };
                }
            }
            "define-const" | "define-static" | "define-thread-local" => {
                let mut rest = &kids[2.min(kids.len())..];
                if rest.first().and_then(|k| f.sym(k)) == Some(":") && rest.len() > 1 {
                    self.types(&rest[1]);
                    rest = &rest[2..];
                }
                self.body(rest);
            }
            "define-enum" => {
                for item in kids.iter().filter_map(Node::list) {
                    self.body(&item.kids[1..]);
                }
            }
            "define-dispatch-table" => {
                for entry in kids.iter().filter_map(Node::list).flat_map(|l| &l.kids) {
                    self.expr(entry);
                }
            }
            "define-actor" => {
                let fields: Vec<(&'static str, Ty)> = kids[2.min(kids.len())..]
                    .iter()
                    .filter_map(Node::list)
                    .filter(|l| f.sym_at(l, 1) == Some(":") && l.kids.len() > 2)
                    .filter_map(|l| {
                        self.types(&l.kids[2]);
                        Some((f.sym(&l.kids[0])?, self.ty(&l.kids[2])))
                    })
                    .collect();
                let actor = self.within;
                for on in kids.iter().filter_map(Node::list).filter(|l| f.head(l) == Some("on")) {
                    self.within = own.iter().copied().find(|id| self.index.defs[*id].from == on.open).or(actor);
                    self.function(&on.kids[1..], &fields);
                    self.scope.clear();
                }
                self.within = actor;
            }
            "define-test" | "define-dst" => {
                if let Some(Node::List(h)) = kids.get(1) {
                    self.params(&h.kids[1..]);
                }
                self.function_rest(&kids[2.min(kids.len())..]);
            }
            "struct" => {}
            "define-syntax" | "define-syntax-rule" | "define-syntax-parser" => {
                kids[2.min(kids.len())..].iter().for_each(|k| self.template(k));
            }
            // Racket definitions, and forms that a macro turns into definitions.
            _ => {
                let mark = self.scope.len();
                let mut target = kids.get(1);
                while let Some(Node::List(l)) = target {
                    self.params(&l.kids[1.min(l.kids.len())..]);
                    target = l.kids.first();
                }
                self.function_rest(&kids[2.min(kids.len())..]);
                self.scope.truncate(mark);
            }
        }
    }

    /// Names in a macro template. Its variables are not tracked, so only calls are reported. A
    /// template may name something only its users import; that is matched by name if it is unique.
    fn template(&mut self, node: &'static Node) {
        let Node::List(l) = node else { return };
        if let (Some(tok), Some(name)) = (l.kids.first().and_then(Node::atom), self.f.head(l)) {
            let known = self.pick(name, expression_rank);
            let id = known.or(match self.index.named(name) {
                [only] if self.index.defs[*only].parent.is_none() => Some(*only),
                _ => None,
            });
            if let Some(id) = id {
                self.add(id, tok, use_in_head(self.index.defs[id].kind), known.is_some());
            }
        }
        l.kids.iter().for_each(|k| self.template(k));
    }

    /// `(name [p : T] ...) -> R clauses ... body ...`
    fn function(&mut self, parts: &'static [Node], fields: &[(&'static str, Ty)]) {
        let Some((header, rest)) = parts.split_first() else { return };
        for (name, ty) in fields {
            self.scope.push(Local { name, ty: ty.clone() });
        }
        if let Node::List(h) = header {
            self.params(&h.kids[1.min(h.kids.len())..]);
        }
        self.function_rest(rest);
    }

    fn params(&mut self, items: &'static [Node]) {
        let mut i = 0;
        while i < items.len() {
            i += match (self.f.sym(&items[i]), items.get(i + 1)) {
                (Some("#:forall" | "#:region"), names) => self.bind_types(names),
                (Some("#:ghost"), Some(Node::List(l))) => {
                    self.params(&l.kids);
                    2
                }
                _ => {
                    self.param(&items[i], Ty::Unknown);
                    1
                }
            };
        }
    }

    /// `[p : T]`, or a bare `p` whose type is `expected`.
    fn param(&mut self, node: &'static Node, expected: Ty) {
        match node {
            Node::Atom(_) => self.bind(node, expected),
            Node::List(l) => {
                let ty = match self.f.sym_at(l, 1) {
                    Some(":") if l.kids.len() > 2 => {
                        self.types(&l.kids[2]);
                        self.ty(&l.kids[2])
                    }
                    _ => expected,
                };
                if let Some(name) = l.kids.first() {
                    self.bind(name, ty);
                }
            }
        }
    }

    fn bind_types(&mut self, names: Option<&'static Node>) -> usize {
        for name in names.and_then(Node::list).map_or(&[][..], |l| &l.kids) {
            let name = name.list().and_then(|l| l.kids.first()).unwrap_or(name);
            self.bind(name, Ty::Unknown);
        }
        2
    }

    /// Everything after a function's header: result type, clauses, body.
    fn function_rest(&mut self, items: &'static [Node]) {
        let mut result = Ty::Unknown;
        let mut i = 0;
        while i < items.len() {
            i += match self.f.sym(&items[i]) {
                Some("->") if i + 1 < items.len() => {
                    // A view yields `[x : T]` or `([x : T] ...)`, named for its contract.
                    match &items[i + 1] {
                        Node::List(l) if self.f.sym_at(l, 1) == Some(":") => self.param(&items[i + 1], Ty::Unknown),
                        Node::List(l) if !l.kids.is_empty() && l.kids.iter().all(|k| k.list().is_some_and(|p| self.f.sym_at(p, 1) == Some(":"))) => {
                            l.kids.iter().for_each(|k| self.param(k, Ty::Unknown));
                        }
                        ty => {
                            self.types(ty);
                            result = self.ty(ty);
                        }
                    }
                    2
                }
                Some("#:effects") => {
                    for e in items.get(i + 1).and_then(Node::list).map_or(&[][..], |l| &l.kids) {
                        self.effect(e, Use::Effects);
                    }
                    2
                }
                Some("#:requires" | "#:ensures" | "#:decreases") => {
                    self.scope.push(Local { name: "result", ty: result.clone() });
                    self.spec(items.get(i + 1));
                    self.scope.pop();
                    2
                }
                clause => match clause_len(clause) {
                    0 => {
                        self.body(&items[i..]);
                        return;
                    }
                    n => n,
                },
            };
        }
    }

    fn effect(&mut self, node: &Node, how: Use) -> Option<DefId> {
        let name = self.f.sym(node)?;
        let Some(id) = self.pick(name, |k| (k != Kind::Effect) as u8) else {
            if how == Use::Perform && matches!(name, "Suspend" | "SuspendWait") {
                self.facts().suspends = true;
            }
            return None;
        };
        self.add(id, node.first_tok(), how, true);
        match how {
            Use::Perform => drop(self.facts().performs.insert(id)),
            Use::Handle => drop(self.facts().handles.insert(id)),
            _ => {}
        }
        Some(id)
    }

    fn spec(&mut self, node: Option<&'static Node>) {
        let outer = std::mem::replace(&mut self.in_spec, true);
        self.expr_opt(node);
        self.in_spec = outer;
    }

    // ---- Types -----------------------------------------------------------------------------

    /// Record the uses in a type.
    fn types(&mut self, node: &'static Node) {
        match node {
            Node::Atom(tok) => {
                let name = self.f.text(*tok);
                if self.local(name).is_none() {
                    if let Some(id) = self.pick_type(name) {
                        let how = if matches!(self.index.defs[id].kind, Kind::Const) { Use::Value } else { Use::Type };
                        self.add(id, *tok, how, true);
                    }
                }
            }
            // `[name : T]` inside a function type.
            Node::List(l) if self.f.sym_at(l, 1) == Some(":") => l.kids[2..].iter().for_each(|k| self.types(k)),
            Node::List(l) => l.kids.iter().for_each(|k| self.types(k)),
        }
    }

    fn ty(&self, node: &Node) -> Ty {
        parse_ty(self.index, self.file, node)
    }

    fn sig(&mut self, id: DefId) -> Rc<Sig> {
        if let Some(sig) = self.sigs.get(&id) {
            return sig.clone();
        }
        let sig = Rc::new(signature(self.index, id));
        self.sigs.insert(id, sig.clone());
        sig
    }

    // ---- Expressions -----------------------------------------------------------------------

    /// A sequence of statements. `(var [x e])`, `(let [x e])`, `(use-view [x v])` and
    /// statement-form `(let-else ([pat e]) else)` bind for the statements after them.
    fn body(&mut self, items: &'static [Node]) -> Ty {
        let mark = self.scope.len();
        let mut last = Ty::Unknown;
        for item in items {
            last = match item {
                Node::List(l) if self.binds_statement(l) => {
                    match self.f.head(l) {
                        Some("let-else") => self.let_else_bind(&l.kids[1..]),
                        Some("use-view") => {
                            let binds = if self.f.sym_at(l, 1) == Some("#:mut") { &l.kids[2..] } else { &l.kids[1..] };
                            binds.iter().for_each(|b| self.view_binding(b));
                        }
                        _ => {
                            let binds = if self.f.sym_at(l, 1) == Some("#:mut") { &l.kids[2..] } else { &l.kids[1..] };
                            binds.iter().for_each(|b| self.binding(b));
                        }
                    }
                    Ty::Unknown
                }
                _ => self.expr(item),
            };
        }
        self.scope.truncate(mark);
        last
    }

    fn binds_statement(&self, l: &List) -> bool {
        match self.f.head(l) {
            Some("use-view") => true,
            Some("let-else") if self.local("let-else").is_none() => {
                let skip = matches!(self.f.sym_at(l, 1), Some("#:ref" | "#:mut")) as usize;
                l.kids.len() == 1 + skip + 2
            }
            Some("var" | "let" | "let*") => {
                l.kids.get(1).and_then(Node::list).is_some_and(|b| b.kids.first().is_some_and(|k| k.atom().is_some()))
            }
            _ => false,
        }
    }

    /// `([pat expr])` or `(pat expr)` as accepted by `if-let`, `when-let` and `let-else`.
    fn pat_binding<'a>(&self, node: &'a Node) -> Option<(&'a Node, &'a Node)> {
        let kids = &node.list()?.kids;
        match kids.as_slice() {
            [pat, val] => Some((pat, val)),
            [Node::List(inner)] => match inner.kids.as_slice() {
                [pat, val] => Some((pat, val)),
                _ => None,
            },
            _ => None,
        }
    }

    fn let_else_bind(&mut self, args: &'static [Node]) {
        let skip = matches!(args.first().and_then(|a| self.f.sym(a)), Some("#:ref" | "#:mut")) as usize;
        let bound = args.get(skip).and_then(|b| self.pat_binding(b)).map(|(pat, val)| (pat, self.expr(val)));
        if let Some(else_br) = args.get(skip + 1) {
            self.expr(else_br);
        }
        if let Some((pat, of)) = bound {
            self.pattern(pat, &of);
        }
    }

    /// The success payload type of an Option-like or Result-like union, for `try?` and `try-or`.
    fn unwrap_try(&self, of: &Ty) -> Ty {
        let Ty::Def(union, args) = of else { return Ty::Unknown };
        let vars: Vec<DefId> =
            self.index.children(*union).filter(|c| self.index.defs[*c].kind == Kind::Variant).collect();
        if vars.len() != 2 {
            return Ty::Unknown;
        }
        let f0 = member_types(self.index, vars[0]);
        let f1 = member_types(self.index, vars[1]);
        let ok_ty = match (f0.len(), f1.len()) {
            (1, 0) => f0.into_iter().next(),
            (0, 1) => f1.into_iter().next(),
            (1, 1) => {
                let n0 = self.index.defs[vars[0]].name;
                let n1 = self.index.defs[vars[1]].name;
                let is_ok = |t: &str| t == "Ok" || t.ends_with("Ok");
                let is_err = |t: &str| t == "Err" || t == "Error" || t.ends_with("Err") || t.ends_with("Error");
                if is_ok(n0) || (!is_ok(n1) && is_err(n1)) {
                    f0.into_iter().next()
                } else {
                    f1.into_iter().next()
                }
            }
            _ => None,
        };
        let bound = type_args(self.index, *union, args);
        ok_ty.map_or(Ty::Unknown, |t| subst(&t, &bound))
    }

    /// `[x e]` or `[x : T e]`.
    fn binding(&mut self, node: &'static Node) {
        let Some((name, ty)) = self.bound_value(node) else { return };
        match name {
            Node::Atom(_) => self.bind(name, ty),
            Node::List(l) => l.kids.iter().for_each(|k| self.param(k, Ty::Unknown)),
        }
    }

    fn bound_value(&mut self, node: &'static Node) -> Option<(&'static Node, Ty)> {
        let kids = &node.list()?.kids;
        let name = kids.first()?;
        if self.f.sym(kids.get(1)?) == Some(":") && kids.len() > 2 {
            self.types(&kids[2]);
            self.body(&kids[3..]);
            return Some((name, self.ty(&kids[2])));
        }
        Some((name, self.body(&kids[1..])))
    }

    /// `[x view]`, `[(a b) view]` or `[x target -> step ...]`.
    fn view_binding(&mut self, node: &'static Node) {
        let Some(l) = node.list() else { return };
        let Some((name, rest)) = l.kids.split_first() else { return };
        let mut outs = match rest.first() {
            Some(view) => self.view(view),
            None => return,
        };
        if rest.get(1).and_then(|k| self.f.sym(k)) == Some("->") {
            for step in &rest[2..] {
                outs = self.view_step(outs.into_iter().next().unwrap_or(Ty::Unknown), step);
            }
        }
        match name {
            Node::Atom(_) => self.bind(name, outs.into_iter().next().unwrap_or(Ty::Unknown)),
            Node::List(names) => {
                for (i, n) in names.kids.iter().enumerate() {
                    self.bind(n, outs.get(i).cloned().unwrap_or(Ty::Unknown));
                }
            }
        }
    }

    /// The types a view expression yields.
    fn view(&mut self, node: &'static Node) -> Vec<Ty> {
        if let Node::List(l) = node {
            if self.f.head(l) == Some("split-at") {
                let ty = self.expr(node);
                return vec![ty.clone(), ty];
            }
            let head = self.f.head(l).filter(|h| self.local(h).is_none());
            if let Some(id) = head.and_then(|h| self.pick(h, expression_rank)).filter(|id| self.index.defs[*id].kind == Kind::View) {
                let sig = self.sig(id);
                self.add(id, l.kids[0].first_tok(), Use::Call, true);
                let vars = self.args(&sig, &l.kids[1..]);
                return sig.outs.iter().map(|t| subst(t, &vars)).collect();
            }
        }
        vec![self.expr(node)]
    }

    fn view_step(&mut self, from: Ty, step: &'static Node) -> Vec<Ty> {
        match step {
            Node::Atom(tok) => match self.f.text(*tok) {
                "shared-deref" | "box-deref" | "in-deref" | "array-slice" | "maybe-uninit-deref" => vec![from],
                _ => vec![self.field(from, step, Use::Read)],
            },
            Node::List(l) => match self.f.head(l) {
                Some("field") => {
                    vec![l.kids[1..].iter().fold(from, |ty, name| self.field(ty, name, Use::Read))]
                }
                Some("slice-at") => {
                    self.body(&l.kids[1..]);
                    vec![from.elem()]
                }
                Some("split-at") => {
                    self.body(&l.kids[1..]);
                    vec![from.clone(), from]
                }
                Some("sub-slice") => {
                    self.body(&l.kids[1..]);
                    vec![from]
                }
                Some(name) => {
                    let id = self.pick(name, expression_rank);
                    if let Some(id) = id {
                        self.add(id, l.kids[0].first_tok(), Use::Call, true);
                    }
                    self.body(&l.kids[1..]);
                    match id.filter(|id| self.index.defs[*id].kind.is_callable()) {
                        Some(id) => {
                            let sig = self.sig(id);
                            let mut vars = HashMap::new();
                            if let Some((_, first)) = sig.params.first() {
                                unify(first, &from, &sig.vars, &mut vars);
                            }
                            sig.outs.iter().map(|t| subst(t, &vars)).collect()
                        }
                        None => vec![Ty::Unknown],
                    }
                }
                None => vec![Ty::Unknown],
            },
        }
    }

    /// One field access on a value of type `of`; returns the field's type.
    fn field(&mut self, of: Ty, name: &Node, how: Use) -> Ty {
        let (Some(text), Some(tok)) = (self.f.sym(name), name.atom()) else { return Ty::Unknown };
        if let Ty::Def(owner, args) = &of {
            if let Some((id, ty)) = member(self.index, *owner, args, text) {
                self.add(id, tok, how, true);
                return ty;
            }
        }
        let candidates: Vec<DefId> =
            self.index.named(text).iter().copied().filter(|id| self.index.defs[*id].kind == Kind::Field).collect();
        for id in &candidates {
            self.add(*id, tok, how, candidates.len() == 1);
        }
        match candidates[..] {
            [only] => member_types(self.index, only).into_iter().next().unwrap_or(Ty::Unknown),
            _ => Ty::Unknown,
        }
    }

    fn expr_opt(&mut self, node: Option<&'static Node>) -> usize {
        if let Some(n) = node {
            self.expr(n);
        }
        2
    }

    fn expr(&mut self, node: &'static Node) -> Ty {
        self.expr_as(node, &Ty::Unknown)
    }

    /// Walk an expression. `expected` only gives types to the parameters of a lambda.
    fn expr_as(&mut self, node: &'static Node, expected: &Ty) -> Ty {
        match node {
            Node::Atom(tok) => self.atom(*tok),
            // `[name : T]` where a macro takes a parameter or a field.
            Node::List(l) if l.kids.len() == 3 && self.f.sym_at(l, 1) == Some(":") => {
                self.types(&l.kids[2]);
                Ty::Unknown
            }
            Node::List(l) => match l.kids.first() {
                Some(Node::Atom(tok)) => self.form(l, *tok, expected),
                _ => {
                    l.kids.iter().for_each(|k| drop(self.expr(k)));
                    Ty::Unknown
                }
            },
        }
    }

    fn atom(&mut self, tok: u32) -> Ty {
        let name = self.f.text(tok);
        if let Some(local) = self.local(name) {
            return local.ty.clone();
        }
        let Some(id) = self.pick(name, |k| match k {
            Kind::Const => 0,
            Kind::Static => 1,
            Kind::Variant => 2,
            Kind::Fn | Kind::View | Kind::ExportC | Kind::ImportC => 3,
            _ => 4,
        }) else {
            return Ty::Unknown;
        };
        self.add(id, tok, Use::Value, true);
        match self.index.defs[id].kind {
            Kind::Const | Kind::Static => annotated_type(self.index, id),
            _ => Ty::Unknown,
        }
    }

    fn form(&mut self, l: &'static List, tok: u32, expected: &Ty) -> Ty {
        let head = self.f.text(tok);
        let args = &l.kids[1..];
        if let Some(local) = self.local(head) {
            let ty = local.ty.clone();
            args.iter().for_each(|a| drop(self.expr(a)));
            return match ty {
                Ty::Name("Fn", parts) => parts.first().cloned().unwrap_or(Ty::Unknown),
                _ => Ty::Unknown,
            };
        }
        let mark = self.scope.len();
        let ty = self.special(head, l, args, expected).unwrap_or_else(|| self.call(head, tok, args));
        self.scope.truncate(mark);
        ty
    }

    /// Core forms. `None` when `head` is not one.
    fn special(&mut self, head: &'static str, l: &'static List, args: &'static [Node], expected: &Ty) -> Option<Ty> {
        let f = self.f;
        let flag = |i: usize| args.get(i).and_then(|a| f.sym(a)).filter(|s| s.starts_with("#:"));
        Some(match head {
            "let" | "let*" | "letrec" | "var" => {
                let named = matches!(args.first(), Some(Node::Atom(_))) as usize;
                if self.binds_statement(l) {
                    args.iter().for_each(|b| self.binding(b));
                    return Some(Ty::Unknown);
                }
                let binds = args.get(named).and_then(Node::list).map_or(&[][..], |b| &b.kids);
                if head == "let" {
                    let values: Vec<_> = binds.iter().filter_map(|b| self.bound_value(b)).collect();
                    values.into_iter().for_each(|(name, ty)| self.bind(name, ty));
                } else {
                    binds.iter().for_each(|b| self.binding(b));
                }
                if named == 1 {
                    self.bind(&args[0], Ty::Unknown);
                }
                self.body(args.get(named + 1..).unwrap_or(&[]))
            }
            "let-view" | "with-view" => {
                let skip = flag(0).is_some() as usize;
                for b in args.get(skip).and_then(Node::list).map_or(&[][..], |b| &b.kids) {
                    self.view_binding(b);
                }
                self.body(args.get(skip + 1..).unwrap_or(&[]))
            }
            "lambda" | "λ" => {
                let from: &[Ty] = match expected {
                    Ty::Name("Fn", parts) => &parts[1..],
                    _ => &[],
                };
                for (i, p) in args.first().and_then(Node::list).map_or(&[][..], |p| &p.kids).iter().enumerate() {
                    self.param(p, from.get(i).cloned().unwrap_or(Ty::Unknown));
                }
                let ret = self.body(args.get(1..).unwrap_or(&[]));
                Ty::Name("Fn", vec![ret])
            }
            "loop" | "while" | "for-index" | "for-slice" | "for-vec" => self.looping(head, args),
            "match" | "switch" => {
                let skip = flag(0).is_some() as usize;
                let of = args.get(skip).map_or(Ty::Unknown, |t| self.expr(t));
                let mut ty = Ty::Unknown;
                for arm in args.get(skip + 1..).unwrap_or(&[]).iter().filter_map(Node::list) {
                    let Some((pattern, rest)) = arm.kids.split_first() else { continue };
                    let mark = self.scope.len();
                    if head == "match" {
                        self.pattern(pattern, &of);
                        let arm_body = if rest.len() >= 3
                            && self.f.sym(&rest[0]) == Some("#:when")
                        {
                            self.expr(&rest[1]);
                            &rest[2..]
                        } else {
                            rest
                        };
                        let arm_ty = self.body(arm_body);
                        ty = ty.or(arm_ty);
                    } else {
                        if let Node::List(keys) = pattern {
                            keys.kids.iter().for_each(|k| drop(self.expr(k)));
                        } else {
                            self.expr(pattern);
                        }
                        let arm_ty = self.body(rest);
                        ty = ty.or(arm_ty);
                    }
                    self.scope.truncate(mark);
                }
                ty
            }
            "if-let" | "when-let" => {
                let skip = flag(0).is_some() as usize;
                let mark = self.scope.len();
                if let Some((pattern, value)) = args.get(skip).and_then(|b| self.pat_binding(b)) {
                    let of = self.expr(value);
                    self.pattern(pattern, &of);
                }
                let rest = args.get(skip + 1..).unwrap_or(&[]);
                if head == "when-let" {
                    return Some(self.body(rest));
                }
                let then = rest.first().map_or(Ty::Unknown, |t| self.expr(t));
                self.scope.truncate(mark);
                then.or(rest.get(1).map_or(Ty::Unknown, |e| self.expr(e)))
            }
            "let-else" => {
                let skip = matches!(flag(0), Some("#:ref" | "#:mut")) as usize;
                self.let_else_bind(args);
                self.body(args.get(skip + 2..).unwrap_or(&[]))
            }
            "try?" => {
                let of = args.first().map_or(Ty::Unknown, |a| self.expr(a));
                self.unwrap_try(&of)
            }
            "try-or" => {
                let of = args.first().map_or(Ty::Unknown, |a| self.expr(a));
                if let Some(eff) = args.get(1) {
                    self.effect(eff, Use::Perform);
                }
                self.unwrap_try(&of)
            }
            "destruct-struct" if args.len() >= 2 => {
                let of = self.expr(&args[1]);
                if let Some(Node::List(pat)) = args.first() {
                    if let Some((first, vars)) = pat.kids.split_first() {
                        let sid = self.f.sym(first).and_then(|s| self.pick(s, |k| (k != Kind::Struct) as u8));
                        if let Some(id) = sid.filter(|id| self.index.defs[*id].kind == Kind::Struct) {
                            self.add(id, first.first_tok(), Use::Match, true);
                            let bound = match &of {
                                Ty::Def(s, targs) if *s == id => type_args(self.index, id, targs),
                                _ => HashMap::new(),
                            };
                            let fields: Vec<DefId> = self.index.children(id).collect();
                            for (i, v) in vars.iter().enumerate() {
                                let fty = fields
                                    .get(i)
                                    .and_then(|fid| member_types(self.index, *fid).into_iter().next())
                                    .map_or(Ty::Unknown, |t| subst(&t, &bound));
                                self.bind(v, fty);
                            }
                        } else {
                            vars.iter().for_each(|v| self.bind(v, Ty::Unknown));
                        }
                    }
                }
                self.body(args.get(2..).unwrap_or(&[]))
            }
            "handle" => {
                let ty = args.first().map_or(Ty::Unknown, |b| self.expr(b));
                for clause in args.iter().skip(1).filter_map(Node::list) {
                    let mark = self.scope.len();
                    if let Some(Node::List(p)) = clause.kids.first() {
                        if let Some(name) = p.kids.first() {
                            self.effect(name, Use::Handle);
                        }
                        p.kids.iter().skip(1).for_each(|v| self.bind(v, Ty::Unknown));
                    }
                    self.body(clause.kids.get(1..).unwrap_or(&[]));
                    self.scope.truncate(mark);
                }
                ty
            }
            "perform" => {
                let id = args.first().and_then(|e| self.effect(e, Use::Perform));
                args.iter().skip(1).for_each(|a| drop(self.expr(a)));
                id.map_or(Ty::Unknown, |id| self.sig(id).ret.clone())
            }
            "with-arena" => {
                match args.first() {
                    Some(Node::List(names)) => names.kids.iter().for_each(|n| self.bind(n, Ty::Unknown)),
                    Some(name) => self.bind(name, Ty::Unknown),
                    None => {}
                }
                self.body(args.get(1..).unwrap_or(&[]))
            }
            "field" if !args.is_empty() => {
                let of = self.expr(&args[0]);
                args[1..].iter().fold(of, |ty, name| self.field(ty, name, Use::Read))
            }
            "set-field!" | "replace-field!" if args.len() > 1 => {
                let of = self.expr(&args[0]);
                let ty = self.field(of, &args[1], Use::Write);
                args[2..].iter().for_each(|a| drop(self.expr(a)));
                ty
            }
            "if" => {
                let mut ty = Ty::Unknown;
                for (i, a) in args.iter().enumerate() {
                    let t = self.expr(a);
                    if i > 0 {
                        ty = ty.or(t);
                    }
                }
                ty
            }
            "cond" => {
                let mut ty = Ty::Unknown;
                for clause in args.iter().filter_map(Node::list) {
                    let Some((test, rest)) = clause.kids.split_first() else { continue };
                    if f.sym(test) != Some("else") {
                        self.expr(test);
                    }
                    ty = ty.or(self.body(rest));
                }
                ty
            }
            "assert" => {
                self.spec(args.first());
                Ty::Unknown
            }
            "begin" | "with-epoch" => self.body(args),
            "when" | "unless" => {
                args.first().into_iter().for_each(|a| drop(self.expr(a)));
                self.body(args.get(1..).unwrap_or(&[]))
            }
            "unsafe" => {
                self.facts().is_unsafe = true;
                self.body(args)
            }
            "slice-at" | "slice-ref" | "array-ref" => {
                let of = args.first().map_or(Ty::Unknown, |a| self.expr(a));
                args.iter().skip(1).for_each(|a| drop(self.expr(a)));
                of.elem()
            }
            "slice-from-raw-parts" => {
                let of = args.first().map_or(Ty::Unknown, |a| self.expr(a));
                args.iter().skip(1).for_each(|a| drop(self.expr(a)));
                Ty::Name("Slice", vec![of])
            }
            "arena-alloc" => {
                let mut last = Ty::Unknown;
                args.iter().for_each(|a| last = self.expr(a));
                last
            }
            "tail-call" | "cfn-ref" if !args.is_empty() => {
                let (Some(name), Some(tok)) = (f.sym(&args[0]), args[0].atom()) else { return None };
                if self.local(name).is_some() {
                    return None;
                }
                let how = if head == "cfn-ref" { Use::Value } else { Use::Call };
                if let Some(id) = self.pick(name, expression_rank) {
                    self.add(id, tok, how, true);
                }
                args[1..].iter().for_each(|a| drop(self.expr(a)));
                Ty::Unknown
            }
            // `send!`, `ask!`, `ask-or!`, `ask-timeout-or!` are how `#lang actor` spells them.
            "actor-send!" | "actor-ask!" | "send!" | "ask!" if args.len() > 1 => {
                let actor = self.expr(&args[0]);
                if let (Ty::Def(owner, _), Some(name)) = (&actor, f.sym(&args[1])) {
                    let sent = self.index.children(*owner).find(|c| self.index.defs[*c].name == name);
                    if let Some(id) = sent {
                        self.add(id, args[1].first_tok(), Use::Send, true);
                    }
                }
                args[2..].iter().for_each(|a| drop(self.expr(a)));
                Ty::Unknown
            }
            "actor-ask-or!" | "ask-or!" if args.len() > 2 => {
                let actor = self.expr(&args[0]);
                let _fb = self.expr(&args[1]);
                if let (Ty::Def(owner, _), Some(name)) = (&actor, f.sym(&args[2])) {
                    let sent = self.index.children(*owner).find(|c| self.index.defs[*c].name == name);
                    if let Some(id) = sent {
                        self.add(id, args[2].first_tok(), Use::Send, true);
                    }
                }
                args[3..].iter().for_each(|a| drop(self.expr(a)));
                Ty::Unknown
            }
            "actor-ask-timeout-or!" | "ask-timeout-or!" if args.len() > 3 => {
                let actor = self.expr(&args[0]);
                let _to = self.expr(&args[1]);
                let _fb = self.expr(&args[2]);
                if let (Ty::Def(owner, _), Some(name)) = (&actor, f.sym(&args[3])) {
                    let sent = self.index.children(*owner).find(|c| self.index.defs[*c].name == name);
                    if let Some(id) = sent {
                        self.add(id, args[3].first_tok(), Use::Send, true);
                    }
                }
                args[4..].iter().for_each(|a| drop(self.expr(a)));
                Ty::Unknown
            }
            _ if TYPE_FIRST.contains(&head) && !args.is_empty() => {
                self.types(&args[0]);
                args[1..].iter().for_each(|a| drop(self.expr(a)));
                self.ty(&args[0])
            }
            _ if SAME_TYPE.contains(&head) && !args.is_empty() => {
                let ty = self.expr(&args[0]);
                args[1..].iter().for_each(|a| drop(self.expr(a)));
                ty
            }
            "quote" => Ty::Unknown,
            _ => return None,
        })
    }

    fn looping(&mut self, head: &str, args: &'static [Node]) -> Ty {
        self.facts().loops += 1;
        let mut rest = args;
        // `(loop name (...) ...)`, or `#:label name` and `#:mut` before the bindings.
        while let Some(first) = rest.first().and_then(|a| self.f.sym(a)) {
            let label = first == "#:label";
            if !label && first != "#:mut" && head != "loop" {
                break;
            }
            rest = &rest[1..];
            if label && !rest.is_empty() {
                self.bind(&rest[0], Ty::Unknown);
                rest = &rest[1..];
            } else if !first.starts_with("#:") {
                self.scope.push(Local { name: first, ty: Ty::Unknown });
            }
        }
        let Some((first, body)) = rest.split_first() else { return Ty::Unknown };
        match (head, first) {
            ("while", cond) => drop(self.expr(cond)),
            ("for-slice" | "for-vec", Node::List(binds)) => {
                for b in binds.kids.iter().filter_map(Node::list) {
                    let sources = if head == "for-slice" { 2 } else { 1 };
                    let names = b.kids.len().saturating_sub(sources);
                    let of = b.kids.get(names).map_or(Ty::Unknown, |s| self.expr(s));
                    b.kids.iter().skip(names + 1).for_each(|k| drop(self.expr(k)));
                    let elem = match of {
                        Ty::Def(_, args) => args.into_iter().next().unwrap_or(Ty::Unknown),
                        slice => slice.elem(),
                    };
                    for (i, n) in b.kids[..names].iter().enumerate() {
                        self.bind(n, if i + 1 == names { elem.clone() } else { Ty::Unknown });
                    }
                }
            }
            (_, Node::List(binds)) => {
                let values: Vec<_> = binds.kids.iter().filter_map(|b| self.bound_value(b)).collect();
                values.into_iter().for_each(|(name, ty)| self.bind(name, ty));
            }
            _ => {}
        }
        let mut i = 0;
        while matches!(body.get(i).and_then(|k| self.f.sym(k)), Some("#:invariant" | "#:decreases")) {
            self.spec(body.get(i + 1));
            i += 2;
        }
        self.body(body.get(i..).unwrap_or(&[]))
    }

    /// Bind the names in a match pattern.
    fn pattern(&mut self, node: &'static Node, of: &Ty) {
        match node {
            Node::Atom(_) => {
                if let Some(sym) = self.f.sym(node) {
                    if sym == "_" || sym == "else" {
                        return;
                    }
                    if let Some(id) = self.pick(sym, |k| match k {
                        Kind::Variant => 0,
                        Kind::Const => 1,
                        _ => 2,
                    }) {
                        let k = self.index.defs[id].kind;
                        if k == Kind::Variant {
                            self.add(id, node.first_tok(), Use::Match, true);
                            return;
                        }
                        if k == Kind::Const
                            && sym.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                        {
                            self.add(id, node.first_tok(), Use::Read, true);
                            return;
                        }
                    }
                    self.bind(node, of.clone());
                }
            }
            Node::List(l) if !l.kids.is_empty() => {
                let head = &l.kids[0];
                let args = &l.kids[1..];
                if let Some(hs) = self.f.sym(head) {
                    if hs == "or" {
                        for alt in args {
                            self.pattern(alt, of);
                        }
                        return;
                    }
                    if hs == "box" && args.len() == 1 {
                        let inner_ty = match of {
                            Ty::Name("Box", ts) => ts.first().cloned().unwrap_or(Ty::Unknown),
                            _ => Ty::Unknown,
                        };
                        self.pattern(&args[0], &inner_ty);
                        return;
                    }
                    if let Some(id) = self.pick(hs, |k| match k {
                        Kind::Variant => 0,
                        Kind::Struct => 1,
                        _ => 2,
                    }) {
                        let kind = self.index.defs[id].kind;
                        if kind == Kind::Variant {
                            self.add(id, head.first_tok(), Use::Match, true);
                            let bound = match (of, self.index.defs[id].parent) {
                                (Ty::Def(union, targs), Some(parent)) if *union == parent => {
                                    type_args(self.index, parent, targs)
                                }
                                _ => HashMap::new(),
                            };
                            let payload = member_types(self.index, id);
                            for (i, a) in args.iter().enumerate() {
                                let aty = payload
                                    .get(i)
                                    .map_or(Ty::Unknown, |t| subst(t, &bound));
                                self.pattern(a, &aty);
                            }
                            return;
                        }
                        if kind == Kind::Struct {
                            self.add(id, head.first_tok(), Use::Match, true);
                            let bound = match of {
                                Ty::Def(sr, targs) if *sr == id => {
                                    type_args(self.index, id, targs)
                                }
                                _ => HashMap::new(),
                            };
                            let payload = member_types(self.index, id);
                            for (i, a) in args.iter().enumerate() {
                                let aty = payload
                                    .get(i)
                                    .map_or(Ty::Unknown, |t| subst(t, &bound));
                                self.pattern(a, &aty);
                            }
                            return;
                        }
                    }
                }
                for a in args {
                    self.pattern(a, &Ty::Unknown);
                }
            }
            Node::List(_) => {}
        }
    }

    /// A call, a construction, or a macro use.
    fn call(&mut self, head: &'static str, tok: u32, args: &'static [Node]) -> Ty {
        let Some(id) = self.pick(head, expression_rank) else {
            args.iter().for_each(|a| drop(self.expr(a)));
            return Ty::Unknown;
        };
        let def = &self.index.defs[id];
        self.add(id, tok, use_in_head(def.kind), true);
        match def.kind {
            Kind::Fn | Kind::View | Kind::ExportC | Kind::ImportC => {
                let sig = self.sig(id);
                let vars = self.args(&sig, args);
                subst(&sig.ret, &vars)
            }
            Kind::Struct | Kind::Variant => {
                let members: Vec<(&'static str, Ty)> = if def.kind == Kind::Variant {
                    member_types(self.index, id).into_iter().map(|t| ("", t)).collect()
                } else {
                    self.index
                        .children(id)
                        .map(|c| (self.index.defs[c].name, member_types(self.index, c).pop().unwrap_or(Ty::Unknown)))
                        .collect()
                };
                let owner = if def.kind == Kind::Variant { def.parent.unwrap_or(id) } else { id };
                let vars = type_vars(self.index, owner);
                let sig = Sig { vars: vars.clone(), params: members, ret: Ty::Unknown, outs: Vec::new() };
                let named = args.iter().any(|a| self.f.sym(a).is_some_and(|s| s.starts_with("#:") && s != "#:types"));
                let bound = if named { self.named_fields(id, args, &vars) } else { self.args(&sig, args) };
                Ty::Def(owner, vars.iter().map(|v| bound.get(v).cloned().unwrap_or(Ty::Unknown)).collect())
            }
            _ => {
                args.iter().for_each(|a| drop(self.expr(a)));
                Ty::Unknown
            }
        }
    }

    /// `(Struct [#:types (T ...)] #:field value ... [#:.. base])`
    fn named_fields(&mut self, id: DefId, args: &'static [Node], type_vars: &[&'static str]) -> HashMap<&'static str, Ty> {
        let mut vars = HashMap::new();
        let mut args = args;
        if let [flag, Node::List(types), rest @ ..] = args {
            if self.f.sym(flag) == Some("#:types") {
                for (var, node) in type_vars.iter().zip(&types.kids) {
                    self.types(node);
                    vars.insert(*var, self.ty(node));
                }
                args = rest;
            }
        }
        for a in args {
            match (a, self.f.sym(a).and_then(|s| s.strip_prefix("#:"))) {
                (Node::Atom(tok), Some(name)) => {
                    let field = self.index.children(id).find(|c| self.index.defs[*c].name == name);
                    if let Some(field) = field {
                        self.add(field, *tok, Use::Init, true);
                    }
                }
                _ => drop(self.expr(a)),
            }
        }
        vars
    }

    /// Walk call arguments, matching them to parameters to learn the type variables.
    fn args(&mut self, sig: &Sig, args: &'static [Node]) -> HashMap<&'static str, Ty> {
        let mut vars = HashMap::new();
        let mut args = args;
        if let [flag, Node::List(types), rest @ ..] = args {
            if self.f.sym(flag) == Some("#:types") {
                for (var, node) in sig.vars.iter().zip(&types.kids) {
                    self.types(node);
                    vars.insert(*var, self.ty(node));
                }
                args = rest;
            }
        }
        for (i, a) in args.iter().enumerate() {
            let param = sig.params.get(i).map(|(_, t)| t);
            let expected = param.map_or(Ty::Unknown, |t| subst(t, &vars));
            let actual = self.expr_as(a, &expected);
            if let Some(param) = param {
                unify(param, &actual, &sig.vars, &mut vars);
            }
        }
        vars
    }
}

impl SourceFile {
    pub fn sym_at(&self, l: &List, i: usize) -> Option<&'static str> {
        l.kids.get(i).and_then(|k| self.sym(k))
    }
}

/// How many items a clause between a function's header and its body takes, or 0 at the body.
pub fn clause_len(keyword: Option<&str>) -> usize {
    match keyword {
        Some(
            "->" | "#:effects" | "#:requires" | "#:ensures" | "#:decreases" | "#:inline" | "#:cc" | "#:target" | "#:c-name"
            | "#:sqlite-name" | "#:region" | "#:nargs" | "#:from" | "#:max-allocs" | "#:max-bytes",
        ) => 2,
        Some(s) if s.starts_with("#:") => 1,
        _ => 0,
    }
}

/// Which definition the first word of a form means: constructors before functions, as in the
/// kernel parser.
fn expression_rank(kind: Kind) -> u8 {
    match kind {
        Kind::Struct => 0,
        Kind::Variant => 1,
        Kind::Fn | Kind::View | Kind::ExportC | Kind::ImportC => 2,
        Kind::Macro | Kind::Other | Kind::Generated => 3,
        _ => 4,
    }
}

fn use_in_head(kind: Kind) -> Use {
    match kind {
        Kind::Struct | Kind::Variant => Use::Construct,
        Kind::Fn | Kind::View | Kind::ExportC | Kind::ImportC | Kind::Macro | Kind::Other | Kind::Generated => Use::Call,
        Kind::Actor | Kind::Union => Use::Type,
        _ => Use::Value,
    }
}

fn parse_ty(index: &Index, file: usize, node: &Node) -> Ty {
    let f = &index.files[file];
    let named = |name: &'static str, args: Vec<Ty>| {
        let found = index.lookup(file, name).iter().find(|id| index.defs[**id].kind.is_type() || index.defs[**id].kind == Kind::Actor);
        match found {
            Some(id) => Ty::Def(*id, args),
            None => Ty::Name(name, args),
        }
    };
    match node {
        Node::Atom(tok) => named(f.text(*tok), Vec::new()),
        Node::List(l) => {
            let Some(head) = f.head(l) else { return Ty::Unknown };
            let arg = |i: usize| l.kids.get(i).map_or(Ty::Unknown, |k| parse_ty(index, file, k));
            match head {
                "Slice" | "Array" | "Simd" => Ty::Name("Slice", vec![arg(1)]),
                "Actor" => arg(1),
                "Fn" => {
                    let params = l.kids.iter().find_map(Node::list);
                    let mut parts = vec![parse_ty(index, file, l.kids.last().unwrap())];
                    for p in params.map_or(&[][..], |p| &p.kids) {
                        parts.push(match p {
                            Node::List(q) if f.sym_at(q, 1) == Some(":") && q.kids.len() > 2 => parse_ty(index, file, &q.kids[2]),
                            _ => parse_ty(index, file, p),
                        });
                    }
                    Ty::Name("Fn", parts)
                }
                _ if TRANSPARENT_TYPES.contains(&head) => parse_ty(index, file, l.kids.last().unwrap()),
                _ => named(head, l.kids[1..].iter().map(|k| parse_ty(index, file, k)).collect()),
            }
        }
    }
}

/// Learn type variables by matching a parameter type to an argument type.
fn unify(param: &Ty, actual: &Ty, vars: &[&'static str], out: &mut HashMap<&'static str, Ty>) {
    match (param, actual) {
        (_, Ty::Unknown) => {}
        (Ty::Name(name, args), _) if args.is_empty() && vars.contains(name) => {
            out.entry(name).or_insert_with(|| actual.clone());
        }
        (Ty::Name(a, xs), Ty::Name(b, ys)) if a == b => xs.iter().zip(ys).for_each(|(x, y)| unify(x, y, vars, out)),
        (Ty::Def(a, xs), Ty::Def(b, ys)) if a == b => xs.iter().zip(ys).for_each(|(x, y)| unify(x, y, vars, out)),
        _ => {}
    }
}

fn subst(ty: &Ty, vars: &HashMap<&'static str, Ty>) -> Ty {
    match ty {
        Ty::Unknown => Ty::Unknown,
        Ty::Name(name, args) if args.is_empty() => vars.get(name).cloned().unwrap_or_else(|| ty.clone()),
        Ty::Name(name, args) => Ty::Name(name, args.iter().map(|a| subst(a, vars)).collect()),
        Ty::Def(id, args) => Ty::Def(*id, args.iter().map(|a| subst(a, vars)).collect()),
    }
}

/// The `#:forall` variables of a definition.
fn type_vars(index: &Index, id: DefId) -> Vec<&'static str> {
    let f = index.def_file(id);
    let form = index.def_form(id);
    let header = form.kids.get(1).and_then(Node::list);
    [Some(form), header]
        .into_iter()
        .flatten()
        .find_map(|l| {
            let at = l.kids.iter().position(|k| f.sym(k) == Some("#:forall"))?;
            Some(
                l.kids
                    .get(at + 1)?
                    .list()?
                    .kids
                    .iter()
                    .filter_map(|k| f.sym(k.list().and_then(|kl| kl.kids.first()).unwrap_or(k)))
                    .collect(),
            )
        })
        .unwrap_or_default()
}

fn type_args(index: &Index, owner: DefId, args: &[Ty]) -> HashMap<&'static str, Ty> {
    type_vars(index, owner).into_iter().zip(args.iter().cloned()).collect()
}

/// The type of a field, or the types a variant carries.
fn member_types(index: &Index, id: DefId) -> Vec<Ty> {
    let def = &index.defs[id];
    let f = index.def_file(id);
    let Some(list) = index.def_form(id).kids.iter().filter_map(Node::list).find(|l| l.open == def.from) else {
        return Vec::new();
    };
    if def.kind == Kind::Field {
        return list.kids.get(2).map(|t| parse_ty(index, def.file, t)).into_iter().collect();
    }
    list.kids
        .iter()
        .filter_map(Node::list)
        .map(|p| match f.sym_at(p, 1) {
            Some(":") if p.kids.len() > 2 => parse_ty(index, def.file, &p.kids[2]),
            _ => Ty::Unknown,
        })
        .collect()
}

/// A field of a struct, or of a struct it holds `#:inline`, with its type.
pub fn member(index: &Index, owner: DefId, args: &[Ty], name: &str) -> Option<(DefId, Ty)> {
    let mut seen = HashSet::new();
    member_inner(index, owner, args, name, &mut seen)
}

fn member_inner(
    index: &Index,
    owner: DefId,
    args: &[Ty],
    name: &str,
    seen: &mut HashSet<DefId>,
) -> Option<(DefId, Ty)> {
    if !seen.insert(owner) {
        return None;
    }
    let vars = type_args(index, owner, args);
    let ty = |id| subst(&member_types(index, id).into_iter().next().unwrap_or(Ty::Unknown), &vars);
    if let Some(id) = index.children(owner).find(|c| index.defs[*c].name == name) {
        return Some((id, ty(id)));
    }
    let f = index.def_file(owner);
    let inline = |id: &DefId| {
        let to = index.defs[*id].to;
        to > 0 && f.text(to - 1) == "#:inline"
    };
    index.children(owner).filter(inline).find_map(|id| match ty(id) {
        Ty::Def(inner, args) => member_inner(index, inner, &args, name, seen),
        _ => None,
    })
}

/// The type after `:` in a constant or static.
fn annotated_type(index: &Index, id: DefId) -> Ty {
    let f = index.def_file(id);
    let form = index.def_form(id);
    match f.sym_at(form, 2) {
        Some(":") if form.kids.len() > 3 => parse_ty(index, index.defs[id].file, &form.kids[3]),
        _ => Ty::Unknown,
    }
}

pub fn signature(index: &Index, id: DefId) -> Sig {
    let file = index.defs[id].file;
    let f = index.def_file(id);
    let form = index.def_form(id);
    if index.defs[id].kind == Kind::Fn && matches!(f.head(form), Some("define-struct" | "define-union")) {
        let vars = type_vars(index, id);
        let type_def = index.in_file[file]
            .iter()
            .copied()
            .find(|d| index.defs[*d].form == index.defs[id].form && index.defs[*d].kind.is_type());
        let self_ty = type_def.map_or(Ty::Unknown, |td| {
            Ty::Def(td, vars.iter().map(|v| Ty::Name(v, Vec::new())).collect())
        });
        let ret = match f.text(index.defs[id].name_tok) {
            "clone" => self_ty.clone(),
            "eq" => Ty::Name("bool", Vec::new()),
            "hash" => Ty::Name("u64", Vec::new()),
            _ => Ty::Unknown,
        };
        return Sig { vars, params: Vec::new(), ret, outs: Vec::new() };
    }
    let named = |l: &'static List| match f.sym_at(l, 1) {
        Some(":") if l.kids.len() > 2 => Some((f.sym(&l.kids[0])?, parse_ty(index, file, &l.kids[2]))),
        _ => None,
    };
    let header = form.kids.get(1).and_then(Node::list);
    let params = header.map_or(Vec::new(), |h| h.kids.iter().filter_map(Node::list).filter_map(named).collect());
    let at = form.kids.iter().position(|k| f.sym(k) == Some("->"));
    let result = at.and_then(|i| form.kids.get(i + 1));
    let mut outs = Vec::new();
    if let (Some(Node::List(l)), Kind::View) = (result, index.defs[id].kind) {
        outs = match named(l) {
            Some((_, ty)) => vec![ty],
            None => l.kids.iter().filter_map(Node::list).filter_map(named).map(|(_, ty)| ty).collect(),
        };
    }
    Sig {
        vars: type_vars(index, id),
        params,
        ret: result.map_or(Ty::Unknown, |r| parse_ty(index, file, r)),
        outs,
    }
}
