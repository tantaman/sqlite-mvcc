//! Static linter for `#lang bedrock` (`bedrockc lint <file.rkt|dir> [--json] [--deny-warnings]`).
//!
//! Checks:
//! - `unused-binding`: unused local `let`/`let*`/`var`/param/loop/match/view/handle bindings (ignoring `_`-prefixed)
//! - `dead-fn` / `dead-const`: private non-exported, non-`#:drop`, non-dispatch-table functions/constants with 0 callers
//! - `unnecessary-unsafe`: `(unsafe ...)` block with no unsafe ops, or unused `(require bedrock/unsafe)`
//! - `unused-require`: directly imported module with 0 referenced declarations
//! - `redundant-effect`: declared `#:effects` entry never performed or transitively called
//! - `trapped-obligation`: any obligation with `ProofTier::Trapped`
//! - `slow-proof`: obligation with `z3_ms > 500.0`
//! - `high-complexity`: function with `branches >= 25` or `lines >= 150`

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::diag::Diagnostic;
use crate::expand::{extract_lang_from_source, find_repo_root};
use crate::json::Json;
use crate::kernel::ast::*;
use crate::kernel::parse::{ImportedSymbols, ParsedModule};
use crate::kernel::{check_program_full, CheckOptions};
use crate::sexpr::{parse_file, Loc, SExpr};

const UNSAFE_PRIMS: &[&str] = &[
    "null-ptr",
    "ptr-null?",
    "ptr-add",
    "ptr-read",
    "ptr-atomic-load",
    "ptr-write!",
    "ptr-cast",
    "ptr-to-int",
    "int-to-ptr",
    "slice-from-raw-parts",
    "slice-as-ptr",
    "ref-as-ptr",
    "mut-as-ptr",
    "mut-from-ref",
    "ptr-alloc",
    "ptr-try-alloc",
    "ptr-alloc-uninit",
    "ptr-copy!",
    "ptr-realloc!",
    "ptr-free!",
    "ptr-drop!",
    "maybe-uninit-take!",
    "maybe-uninit-drop-in-place!",
    "cfn-call",
];

const BRANCH_HEADS: &[&str] = &[
    "if", "when", "unless", "cond", "match", "switch", "loop", "while", "for-index", "handle",
    "if-let", "when-let", "let-else", "and", "or",
];

fn display_var_name(name: &str) -> &str {
    if let Some(pos) = name.rfind('$') {
        if pos > 0 && name[pos + 1..].bytes().all(|b| b.is_ascii_digit()) {
            return &name[..pos];
        }
    }
    name
}

fn loc_opt_file(loc: &Loc, fallback: &str) -> Option<String> {
    let f = loc.file.as_ref();
    if f.is_empty() || f == "<unknown>" {
        Some(fallback.to_string())
    } else {
        Some(f.to_string())
    }
}

fn mk_warn(code: &str, loc: &Loc, fallback_file: &str, msg: String) -> Diagnostic {
    Diagnostic::warning(
        "lint",
        code,
        loc_opt_file(loc, fallback_file),
        if loc.line > 0 { Some(loc.line) } else { None },
        if loc.line > 0 && loc.col > 0 {
            Some(loc.col)
        } else {
            None
        },
        msg,
    )
}

// ============================================================================
// 1. unused-binding
// ============================================================================

struct ScopeTracker {
    /// Stack of frames: each frame maps binding name -> (loc, used_flag, kind_label)
    frames: Vec<Vec<(String, Loc, bool, &'static str)>>,
    diags: Vec<Diagnostic>,
    file: String,
}

impl ScopeTracker {
    fn new(file: String) -> Self {
        Self {
            frames: Vec::new(),
            diags: Vec::new(),
            file,
        }
    }

    fn push_frame(&mut self) {
        self.frames.push(Vec::new());
    }

    fn bind(&mut self, name: &str, loc: &Loc, kind: &'static str) {
        if let Some(frame) = self.frames.last_mut() {
            frame.push((name.to_string(), loc.clone(), false, kind));
        }
    }

    fn mark_used(&mut self, name: &str) {
        for frame in self.frames.iter_mut().rev() {
            for entry in frame.iter_mut().rev() {
                if entry.0 == name {
                    entry.2 = true;
                    return;
                }
            }
        }
    }

    fn mark_ix_used(&mut self, ix: &Ix) {
        let mut vars = HashSet::new();
        ix.collect_vars(&mut vars);
        for v in vars {
            self.mark_used(&v);
        }
    }

    fn mark_ip_used(&mut self, ip: &Ip) {
        let mut vars = HashSet::new();
        ip.collect_vars(&mut vars);
        for v in vars {
            self.mark_used(&v);
        }
    }

    fn mark_type_ix_used(&mut self, ty: &Type) {
        match ty {
            Type::Slice(elem, len) => {
                self.mark_ix_used(len);
                self.mark_type_ix_used(elem);
            }
            Type::Array(e, _)
            | Type::Ptr(e)
            | Type::Box(e)
            | Type::Shared(e)
            | Type::In(_, e)
            | Type::AtomicPtr(e)
            | Type::MaybeUninit(e) => self.mark_type_ix_used(e),
            Type::Struct(_, args) | Type::Union(_, args) => {
                for a in args {
                    self.mark_type_ix_used(a);
                }
            }
            Type::Fn(ps, ret, _) => {
                for p in ps {
                    self.mark_type_ix_used(&p.ty);
                }
                self.mark_type_ix_used(ret);
            }
            Type::CFn(ps, ret) => {
                for p in ps {
                    self.mark_type_ix_used(p);
                }
                self.mark_type_ix_used(ret);
            }
            _ => {}
        }
    }

    fn pop_frame_and_report(&mut self) {
        if let Some(frame) = self.frames.pop() {
            for (name, loc, used, kind) in frame {
                if !used && !name.starts_with('_') {
                    let disp = display_var_name(&name);
                    self.diags.push(mk_warn(
                        "unused-binding",
                        &loc,
                        &self.file,
                        format!(
                            "unused {} `{}` (prefix with `_` if intentionally unused)",
                            kind, disp
                        ),
                    ));
                }
            }
        }
    }

    fn visit_view(&mut self, v: &ViewExpr) {
        match v {
            ViewExpr::Field(t, _)
            | ViewExpr::ArraySlice(t)
            | ViewExpr::BoxDeref(t)
            | ViewExpr::SharedDeref(t)
            | ViewExpr::InDeref(t)
            | ViewExpr::MaybeUninitDeref(t)
            | ViewExpr::Alias(t) => self.visit_expr(t),
            ViewExpr::SliceAt(a, b) | ViewExpr::SplitAt(a, b) => {
                self.visit_expr(a);
                self.visit_expr(b);
            }
            ViewExpr::SubSlice(a, b, c) => {
                self.visit_expr(a);
                self.visit_expr(b);
                self.visit_expr(c);
            }
            ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => {}
        }
    }

    fn visit_expr(&mut self, e: &Expr) {
        if let Some(ref ty) = e.ty {
            self.mark_type_ix_used(ty);
        }
        match &e.kind {
            ExprKind::Var { name, top_ref } => {
                if top_ref.is_none() {
                    self.mark_used(name);
                }
            }
            ExprKind::Let {
                bindings,
                kind,
                body,
                ..
            } => {
                match kind {
                    LetKind::Parallel => {
                        for b in bindings {
                            self.visit_expr(&b.init);
                            if let Some(ref ty) = b.ty_ann {
                                self.mark_type_ix_used(ty);
                            }
                        }
                        self.push_frame();
                        for b in bindings {
                            self.bind(&b.name, &b.init.loc, "binding");
                        }
                        self.visit_expr(body);
                        self.pop_frame_and_report();
                    }
                    LetKind::Sequential | LetKind::Var => {
                        let label = if *kind == LetKind::Var {
                            "var binding"
                        } else {
                            "binding"
                        };
                        self.push_frame();
                        for b in bindings {
                            self.visit_expr(&b.init);
                            if let Some(ref ty) = b.ty_ann {
                                self.mark_type_ix_used(ty);
                            }
                            self.bind(&b.name, &b.init.loc, label);
                        }
                        self.visit_expr(body);
                        self.pop_frame_and_report();
                    }
                }
            }
            ExprKind::Loop {
                bindings,
                invariant,
                decreases,
                body,
                ..
            } => {
                for b in bindings {
                    self.visit_expr(&b.init);
                    if let Some(ref ty) = b.ty_ann {
                        self.mark_type_ix_used(ty);
                    }
                }
                self.push_frame();
                for b in bindings {
                    self.bind(&b.name, &b.init.loc, "loop binding");
                }
                if let Some(ref inv) = invariant {
                    self.mark_ip_used(inv);
                }
                if let Some(ref dec) = decreases {
                    self.mark_ix_used(dec);
                }
                self.visit_expr(body);
                self.pop_frame_and_report();
            }
            ExprKind::ForIndex { var, bound, body } => {
                self.visit_expr(bound);
                self.push_frame();
                self.bind(var, &e.loc, "loop index");
                self.visit_expr(body);
                self.pop_frame_and_report();
            }
            ExprKind::Lambda { params, body, .. } => {
                self.push_frame();
                for p in params {
                    self.mark_type_ix_used(&p.ty);
                    self.bind(&p.name, &e.loc, "parameter");
                }
                self.visit_expr(body);
                self.pop_frame_and_report();
            }
            ExprKind::Match { target, arms, .. } => {
                self.visit_expr(target);
                for arm in arms {
                    self.push_frame();
                    for v in &arm.vars {
                        self.bind(v, &arm.loc, "match binding");
                    }
                    self.visit_expr(&arm.body);
                    self.pop_frame_and_report();
                }
            }
            ExprKind::Switch {
                target,
                arms,
                default,
            } => {
                self.visit_expr(target);
                for arm in arms {
                    self.visit_expr(&arm.body);
                }
                self.visit_expr(default);
            }
            ExprKind::LetView {
                names, view, body, ..
            } => {
                self.visit_view(view);
                self.push_frame();
                for n in names {
                    self.bind(n, &e.loc, "view binding");
                }
                self.visit_expr(body);
                self.pop_frame_and_report();
            }
            ExprKind::LetViewCall {
                args,
                names,
                var_types,
                body,
                ..
            } => {
                for a in args {
                    self.visit_expr(a);
                }
                self.push_frame();
                for n in names {
                    self.bind(n, &e.loc, "view binding");
                }
                for vt in var_types {
                    self.mark_type_ix_used(vt);
                }
                self.visit_expr(body);
                self.pop_frame_and_report();
            }
            ExprKind::Handle { body, clauses } => {
                self.visit_expr(body);
                for cl in clauses {
                    self.push_frame();
                    for v in &cl.vars {
                        self.bind(v, &cl.loc, "handler binding");
                    }
                    self.visit_expr(&cl.body);
                    self.pop_frame_and_report();
                }
            }
            ExprKind::Call {
                callee,
                ghost_args,
                args,
                ..
            } => {
                if let Callee::Local(name) = callee {
                    self.mark_used(name);
                }
                for g in ghost_args {
                    self.mark_ix_used(g);
                }
                for a in args {
                    self.visit_expr(a);
                }
            }
            ExprKind::Assert(ip) => self.mark_ip_used(ip),
            ExprKind::If {
                cond,
                then_br,
                else_br,
            } => {
                self.visit_expr(cond);
                self.visit_expr(then_br);
                self.visit_expr(else_br);
            }
            ExprKind::Begin(es) | ExprKind::ArrayMake(es) => {
                for x in es {
                    self.visit_expr(x);
                }
            }
            ExprKind::Return(x)
            | ExprKind::Unsafe(x)
            | ExprKind::WithEpoch(x)
            | ExprKind::WithArena { body: x, .. }
            | ExprKind::Break { expr: x, .. }
            | ExprKind::Field { target: x, .. }
            | ExprKind::ArrayRepeat { val: x, .. }
            | ExprKind::TlsSet { val: x, .. } => self.visit_expr(x),
            ExprKind::TailCall { args, .. }
            | ExprKind::Prim { args, .. }
            | ExprKind::Recur { args, .. }
            | ExprKind::Perform { args, .. }
            | ExprKind::StructMake {
                field_exprs: args, ..
            }
            | ExprKind::UnionMake {
                field_exprs: args, ..
            }
            | ExprKind::ActorSpawn { inits: args, .. }
            | ExprKind::ViewYield { args, .. } => {
                for a in args {
                    self.visit_expr(a);
                }
            }
            ExprKind::StructMakeNamed { named_fields, .. } => {
                for (_, v) in named_fields {
                    self.visit_expr(v);
                }
            }
            ExprKind::RichMatch { target, arms, .. } => {
                self.visit_expr(target);
                for arm in arms {
                    if let Some(ref g) = arm.guard {
                        self.visit_expr(g);
                    }
                    self.visit_expr(&arm.body);
                }
            }
            ExprKind::LetElse { target, body, else_br, .. } => {
                self.visit_expr(target);
                self.visit_expr(body);
                self.visit_expr(else_br);
            }
            ExprKind::Try(inner) | ExprKind::TryOr { expr: inner, .. } => self.visit_expr(inner),
            ExprKind::Dispatch { index, args, .. } => {
                self.visit_expr(index);
                for a in args {
                    self.visit_expr(a);
                }
            }
            ExprKind::SetField { target, val, .. } => {
                self.visit_expr(target);
                self.visit_expr(val);
            }
            ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
                self.visit_expr(target);
                self.visit_expr(index);
            }
            ExprKind::ArraySet { target, index, val }
            | ExprKind::SliceSet { target, index, val } => {
                self.visit_expr(target);
                self.visit_expr(index);
                self.visit_expr(val);
            }
            ExprKind::Defer { cleanup, body } => {
                self.visit_expr(cleanup);
                self.visit_expr(body);
            }
            ExprKind::DestructStruct {
                fields,
                target,
                body,
                ..
            } => {
                self.visit_expr(target);
                self.push_frame();
                for f in fields {
                    self.bind(f, &e.loc, "destruct-struct binding");
                }
                self.visit_expr(body);
                self.pop_frame_and_report();
            }
            ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
                self.visit_expr(actor);
                for a in args {
                    self.visit_expr(a);
                }
            }
            ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
                self.visit_expr(actor);
                if let Some(t) = timeout {
                    self.visit_expr(t);
                }
                self.visit_expr(fallback);
                for a in args {
                    self.visit_expr(a);
                }
            }
            ExprKind::ViewJoin {
                view_body,
                cont_body,
                ..
            } => {
                self.visit_expr(view_body);
                self.visit_expr(cont_body);
            }
            ExprKind::Int(_)
            | ExprKind::Float(_)
            | ExprKind::Bool(_)
            | ExprKind::Unit
            | ExprKind::CfnRef { .. }
            | ExprKind::SizeOf(_)
            | ExprKind::StaticRef { .. }
            | ExprKind::TlsGet { .. } => {}
        }
    }
}

fn check_unused_bindings(art: &ModuleArtifact, out: &mut Vec<Diagnostic>) {
    let mut tracker = ScopeTracker::new(art.mod_path.clone());

    for f in &art.fns {
        let is_view = f.view_sig().is_some();
        tracker.push_frame();
        for g in &f.ghosts {
            tracker.bind(&g.name, &f.loc, "ghost parameter");
        }
        for p in &f.params {
            if is_view && p.name == "yield" {
                continue;
            }
            tracker.bind(&p.name, &f.loc, "parameter");
        }
        for p in &f.params {
            tracker.mark_type_ix_used(&p.ty);
        }
        tracker.mark_type_ix_used(&f.ret_ty);
        for req in &f.requires {
            tracker.mark_ip_used(req);
        }
        for ens in &f.ensures {
            tracker.mark_ip_used(ens);
        }
        tracker.visit_expr(&f.body);
        tracker.pop_frame_and_report();
    }

    for ex in &art.exports_c {
        tracker.push_frame();
        for p in &ex.params {
            tracker.bind(&p.name, &ex.loc, "parameter");
        }
        for p in &ex.params {
            tracker.mark_type_ix_used(&p.ty);
        }
        tracker.mark_type_ix_used(&ex.ret_ty);
        tracker.visit_expr(&ex.body);
        tracker.pop_frame_and_report();
    }

    for a in &art.actors {
        for h in &a.handlers {
            tracker.push_frame();
            for p in &h.params {
                if p.name != "self" {
                    tracker.bind(&p.name, &h.loc, "handler parameter");
                }
            }
            for p in &h.params {
                tracker.mark_type_ix_used(&p.ty);
            }
            tracker.mark_type_ix_used(&h.ret_ty);
            tracker.visit_expr(&h.body);
            tracker.pop_frame_and_report();
        }
    }

    for t in &art.tests {
        tracker.visit_expr(&t.body);
    }

    out.extend(tracker.diags);
}

// ============================================================================
// 2. dead-fn / dead-const & 4. unused-require (KRef reference collection)
// ============================================================================

fn kref_pair(r: &KRef, cur_mod: &str) -> (String, String) {
    let mp = r
        .mod_path
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| cur_mod.to_string());
    (mp, r.name.as_str().to_string())
}

fn collect_type_krefs(ty: &Type, cur_mod: &str, refs: &mut HashSet<(String, String)>) {
    match ty {
        Type::Struct(r, args) | Type::Union(r, args) => {
            refs.insert(kref_pair(r, cur_mod));
            for a in args {
                collect_type_krefs(a, cur_mod, refs);
            }
        }
        Type::Actor(r) => {
            refs.insert(kref_pair(r, cur_mod));
        }
        Type::Array(e, _)
        | Type::Simd(e, _)
        | Type::Ptr(e)
        | Type::Box(e)
        | Type::Shared(e)
        | Type::In(_, e)
        | Type::AtomicPtr(e)
        | Type::MaybeUninit(e) => collect_type_krefs(e, cur_mod, refs),
        Type::Slice(e, len) => {
            collect_type_krefs(e, cur_mod, refs);
            collect_ix_type_krefs(len, cur_mod, refs);
        }
        Type::Fn(ps, ret, _) => {
            for p in ps {
                collect_type_krefs(&p.ty, cur_mod, refs);
            }
            collect_type_krefs(ret, cur_mod, refs);
        }
        Type::CFn(ps, ret) => {
            for p in ps {
                collect_type_krefs(p, cur_mod, refs);
            }
            collect_type_krefs(ret, cur_mod, refs);
        }
        _ => {}
    }
}

fn collect_ix_type_krefs(ix: &Ix, cur_mod: &str, refs: &mut HashSet<(String, String)>) {
    match ix {
        Ix::SizeOf(ty) => collect_type_krefs(ty, cur_mod, refs),
        Ix::BinOp(_, l, r, _) => {
            collect_ix_type_krefs(l, cur_mod, refs);
            collect_ix_type_krefs(r, cur_mod, refs);
        }
        Ix::UnOp(_, a, _) | Ix::Cast(_, a, _, _) => collect_ix_type_krefs(a, cur_mod, refs),
        _ => {}
    }
}

fn collect_ip_type_krefs(ip: &Ip, cur_mod: &str, refs: &mut HashSet<(String, String)>) {
    match ip {
        Ip::Cmp(_, l, r, _) | Ip::NoOvf(_, l, r, _, _) => {
            collect_ix_type_krefs(l, cur_mod, refs);
            collect_ix_type_krefs(r, cur_mod, refs);
        }
        Ip::And(ps) | Ip::Or(ps) => {
            for p in ps {
                collect_ip_type_krefs(p, cur_mod, refs);
            }
        }
        Ip::Not(p) => collect_ip_type_krefs(p, cur_mod, refs),
        Ip::Bool(_) => {}
    }
}

fn collect_view_krefs(v: &ViewExpr, cur_mod: &str, refs: &mut HashSet<(String, String)>) {
    match v {
        ViewExpr::Field(t, _)
        | ViewExpr::ArraySlice(t)
        | ViewExpr::BoxDeref(t)
        | ViewExpr::SharedDeref(t)
        | ViewExpr::InDeref(t)
        | ViewExpr::MaybeUninitDeref(t)
        | ViewExpr::Alias(t) => collect_expr_krefs(t, cur_mod, refs),
        ViewExpr::SliceAt(a, b) | ViewExpr::SplitAt(a, b) => {
            collect_expr_krefs(a, cur_mod, refs);
            collect_expr_krefs(b, cur_mod, refs);
        }
        ViewExpr::SubSlice(a, b, c) => {
            collect_expr_krefs(a, cur_mod, refs);
            collect_expr_krefs(b, cur_mod, refs);
            collect_expr_krefs(c, cur_mod, refs);
        }
        ViewExpr::StaticRef(r) => {
            refs.insert(kref_pair(r, cur_mod));
        }
        ViewExpr::SliceLit(_) => {}
    }
}

fn collect_expr_krefs(e: &Expr, cur_mod: &str, refs: &mut HashSet<(String, String)>) {
    if let Some(ref ty) = e.ty {
        collect_type_krefs(ty, cur_mod, refs);
    }
    match &e.kind {
        ExprKind::Var {
            top_ref: Some(r), ..
        }
        | ExprKind::CfnRef { callee: r }
        | ExprKind::StaticRef { global_ref: r }
        | ExprKind::TlsGet { global_ref: r } => {
            refs.insert(kref_pair(r, cur_mod));
        }
        ExprKind::TlsSet { global_ref, val } => {
            refs.insert(kref_pair(global_ref, cur_mod));
            collect_expr_krefs(val, cur_mod, refs);
        }
        ExprKind::Call {
            callee,
            type_args,
            ghost_args,
            args,
        } => {
            if let Callee::TopLevel(r) = callee {
                refs.insert(kref_pair(r, cur_mod));
            }
            for t in type_args {
                collect_type_krefs(t, cur_mod, refs);
            }
            for g in ghost_args {
                collect_ix_type_krefs(g, cur_mod, refs);
            }
            for a in args {
                collect_expr_krefs(a, cur_mod, refs);
            }
        }
        ExprKind::TailCall {
            callee,
            type_args,
            args,
        } => {
            refs.insert(kref_pair(callee, cur_mod));
            for t in type_args {
                collect_type_krefs(t, cur_mod, refs);
            }
            for a in args {
                collect_expr_krefs(a, cur_mod, refs);
            }
        }
        ExprKind::Dispatch {
            table, index, args, ..
        } => {
            refs.insert(kref_pair(table, cur_mod));
            collect_expr_krefs(index, cur_mod, refs);
            for a in args {
                collect_expr_krefs(a, cur_mod, refs);
            }
        }
        ExprKind::Prim { type_arg, args, .. } => {
            if let Some(t) = type_arg {
                collect_type_krefs(t, cur_mod, refs);
            }
            for a in args {
                collect_expr_krefs(a, cur_mod, refs);
            }
        }
        ExprKind::StructMake {
            struct_ref,
            type_args,
            field_exprs,
            ..
        } => {
            refs.insert(kref_pair(struct_ref, cur_mod));
            for t in type_args {
                collect_type_krefs(t, cur_mod, refs);
            }
            for f in field_exprs {
                collect_expr_krefs(f, cur_mod, refs);
            }
        }
        ExprKind::StructMakeNamed {
            struct_ref,
            type_args,
            named_fields,
            ..
        } => {
            refs.insert(kref_pair(struct_ref, cur_mod));
            for t in type_args {
                collect_type_krefs(t, cur_mod, refs);
            }
            for (_, v) in named_fields {
                collect_expr_krefs(v, cur_mod, refs);
            }
        }
        ExprKind::RichMatch { target, arms, .. } => {
            collect_expr_krefs(target, cur_mod, refs);
            for arm in arms {
                let mut krs = Vec::new();
                arm.pat.collect_krefs(&mut krs);
                for kr in krs {
                    refs.insert(kref_pair(&kr, cur_mod));
                }
                if let Some(ref g) = arm.guard {
                    collect_expr_krefs(g, cur_mod, refs);
                }
                collect_expr_krefs(&arm.body, cur_mod, refs);
            }
        }
        ExprKind::LetElse { target, pat, body, else_br, .. } => {
            let mut krs = Vec::new();
            pat.collect_krefs(&mut krs);
            for kr in krs {
                refs.insert(kref_pair(&kr, cur_mod));
            }
            collect_expr_krefs(target, cur_mod, refs);
            collect_expr_krefs(body, cur_mod, refs);
            collect_expr_krefs(else_br, cur_mod, refs);
        }
        ExprKind::Try(inner) => collect_expr_krefs(inner, cur_mod, refs),
        ExprKind::TryOr { expr, eff_ref } => {
            refs.insert(kref_pair(eff_ref, cur_mod));
            collect_expr_krefs(expr, cur_mod, refs);
        }
        ExprKind::UnionMake {
            union_ref,
            type_args,
            field_exprs,
            ..
        } => {
            refs.insert(kref_pair(union_ref, cur_mod));
            for t in type_args {
                collect_type_krefs(t, cur_mod, refs);
            }
            for f in field_exprs {
                collect_expr_krefs(f, cur_mod, refs);
            }
        }
        ExprKind::LetViewCall {
            callee,
            type_args,
            args,
            body,
            ..
        } => {
            refs.insert(kref_pair(callee, cur_mod));
            for t in type_args {
                collect_type_krefs(t, cur_mod, refs);
            }
            for a in args {
                collect_expr_krefs(a, cur_mod, refs);
            }
            collect_expr_krefs(body, cur_mod, refs);
        }
        ExprKind::Perform { eff_ref, args } => {
            refs.insert(kref_pair(eff_ref, cur_mod));
            for a in args {
                collect_expr_krefs(a, cur_mod, refs);
            }
        }
        ExprKind::Handle { body, clauses } => {
            collect_expr_krefs(body, cur_mod, refs);
            for cl in clauses {
                refs.insert(kref_pair(&cl.eff_ref, cur_mod));
                collect_expr_krefs(&cl.body, cur_mod, refs);
            }
        }
        ExprKind::Switch {
            target,
            arms,
            default,
        } => {
            collect_expr_krefs(target, cur_mod, refs);
            for arm in arms {
                for k in &arm.keys {
                    if let SwitchKey::Const(r) = k {
                        refs.insert(kref_pair(r, cur_mod));
                    }
                }
                collect_expr_krefs(&arm.body, cur_mod, refs);
            }
            collect_expr_krefs(default, cur_mod, refs);
        }
        ExprKind::ActorSpawn { actor_ref, inits } => {
            refs.insert(kref_pair(actor_ref, cur_mod));
            for a in inits {
                collect_expr_krefs(a, cur_mod, refs);
            }
        }
        ExprKind::SizeOf(ty) => collect_type_krefs(ty, cur_mod, refs),
        ExprKind::Assert(ip) => collect_ip_type_krefs(ip, cur_mod, refs),
        ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
            for b in bindings {
                if let Some(ref ty) = b.ty_ann {
                    collect_type_krefs(ty, cur_mod, refs);
                }
                collect_expr_krefs(&b.init, cur_mod, refs);
            }
            collect_expr_krefs(body, cur_mod, refs);
        }
        ExprKind::If {
            cond,
            then_br,
            else_br,
        } => {
            collect_expr_krefs(cond, cur_mod, refs);
            collect_expr_krefs(then_br, cur_mod, refs);
            collect_expr_krefs(else_br, cur_mod, refs);
        }
        ExprKind::Begin(es) | ExprKind::ArrayMake(es) => {
            for x in es {
                collect_expr_krefs(x, cur_mod, refs);
            }
        }
        ExprKind::Return(x)
        | ExprKind::Unsafe(x)
        | ExprKind::WithEpoch(x)
        | ExprKind::WithArena { body: x, .. }
        | ExprKind::Break { expr: x, .. }
        | ExprKind::Field { target: x, .. }
        | ExprKind::ArrayRepeat { val: x, .. } => collect_expr_krefs(x, cur_mod, refs),
        ExprKind::Lambda { params, body, .. } => {
            for p in params {
                collect_type_krefs(&p.ty, cur_mod, refs);
            }
            collect_expr_krefs(body, cur_mod, refs);
        }
        ExprKind::SetField { target, val, .. } => {
            collect_expr_krefs(target, cur_mod, refs);
            collect_expr_krefs(val, cur_mod, refs);
        }
        ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
            collect_expr_krefs(target, cur_mod, refs);
            collect_expr_krefs(index, cur_mod, refs);
        }
        ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
            collect_expr_krefs(target, cur_mod, refs);
            collect_expr_krefs(index, cur_mod, refs);
            collect_expr_krefs(val, cur_mod, refs);
        }
        ExprKind::Match { target, arms, .. } => {
            collect_expr_krefs(target, cur_mod, refs);
            for arm in arms {
                collect_expr_krefs(&arm.body, cur_mod, refs);
            }
        }
        ExprKind::LetView { view, body, .. } => {
            collect_view_krefs(view, cur_mod, refs);
            collect_expr_krefs(body, cur_mod, refs);
        }
        ExprKind::ViewJoin {
            view_body,
            cont_body,
            ..
        } => {
            collect_expr_krefs(view_body, cur_mod, refs);
            collect_expr_krefs(cont_body, cur_mod, refs);
        }
        ExprKind::ForIndex { bound, body, .. } => {
            collect_expr_krefs(bound, cur_mod, refs);
            collect_expr_krefs(body, cur_mod, refs);
        }
        ExprKind::Defer { cleanup, body } => {
            collect_expr_krefs(cleanup, cur_mod, refs);
            collect_expr_krefs(body, cur_mod, refs);
        }
        ExprKind::DestructStruct {
            struct_ref,
            type_args,
            target,
            body,
            ..
        } => {
            refs.insert(kref_pair(struct_ref, cur_mod));
            for t in type_args {
                collect_type_krefs(t, cur_mod, refs);
            }
            collect_expr_krefs(target, cur_mod, refs);
            collect_expr_krefs(body, cur_mod, refs);
        }
        ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
            collect_expr_krefs(actor, cur_mod, refs);
            for a in args {
                collect_expr_krefs(a, cur_mod, refs);
            }
        }
        ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
            collect_expr_krefs(actor, cur_mod, refs);
            if let Some(t) = timeout {
                collect_expr_krefs(t, cur_mod, refs);
            }
            collect_expr_krefs(fallback, cur_mod, refs);
            for a in args {
                collect_expr_krefs(a, cur_mod, refs);
            }
        }
        ExprKind::Recur { args, .. } | ExprKind::ViewYield { args, .. } => {
            for a in args {
                collect_expr_krefs(a, cur_mod, refs);
            }
        }
        ExprKind::Var { top_ref: None, .. }
        | ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Unit => {}
    }
}

fn collect_imported_symbols_mods(imp: &ImportedSymbols, out: &mut HashSet<String>) {
    for r in imp
        .structs
        .values()
        .chain(imp.unions.values())
        .chain(imp.effects.values())
        .chain(imp.consts.values())
        .chain(imp.globals.values())
        .chain(imp.dispatch_tables.values())
        .chain(imp.fns.values())
        .chain(imp.actors.values())
    {
        if let Some(mp) = r.mod_path {
            out.insert(mp.as_str().to_string());
        }
    }
    for (r, _) in imp.variants.values() {
        if let Some(mp) = r.mod_path {
            out.insert(mp.as_str().to_string());
        }
    }
}

fn collect_all_sexpr_symbols(e: &SExpr, out: &mut HashSet<String>) {
    match &e.kind {
        crate::sexpr::SExprKind::Symbol(s) => {
            out.insert(s.clone());
        }
        crate::sexpr::SExprKind::List(xs) => {
            for x in xs {
                collect_all_sexpr_symbols(x, out);
            }
        }
        _ => {}
    }
}

fn check_dead_decls(
    root_mod: &ParsedModule,
    root_art: &ModuleArtifact,
    all_mods: &[ParsedModule],
    all_arts: &[ModuleArtifact],
    out: &mut Vec<Diagnostic>,
) {
    let provided: HashSet<&str> = root_art.provides.iter().map(|s| s.as_str()).collect();
    let is_exported = |name: &str| root_art.provide_all || provided.contains(name);

    // Collect references from every item across all modules (ParsedModule + ModuleArtifact)
    // excluding self-references from a fn to itself!
    let mut external_refs: HashSet<(String, String)> = HashSet::new();
    let mut drop_and_table_refs: HashSet<(String, String)> = HashSet::new();
    let mut predicate_vars: HashSet<String> = HashSet::new();

    for art in all_arts {
        let mp = art.mod_path.as_str();
        for s in &art.structs {
            if let Some(ref d) = s.drop_fn {
                drop_and_table_refs.insert(kref_pair(d, mp));
            }
            if let Some(ref inv) = s.invariant {
                inv.collect_vars(&mut predicate_vars);
            }
        }
        for dt in &art.dispatch_tables {
            for e in &dt.entries {
                drop_and_table_refs.insert(kref_pair(e, mp));
            }
        }
        for f in &art.fns {
            let mut local_refs = HashSet::new();
            collect_expr_krefs(&f.body, mp, &mut local_refs);
            local_refs.remove(&(art.mod_path.clone(), f.name.clone()));
            external_refs.extend(local_refs);
            for r in &f.requires {
                r.collect_vars(&mut predicate_vars);
            }
            for e in &f.ensures {
                e.collect_vars(&mut predicate_vars);
            }
        }
        for ex in &art.exports_c {
            collect_expr_krefs(&ex.body, mp, &mut external_refs);
        }
        for t in &art.tests {
            collect_expr_krefs(&t.body, mp, &mut external_refs);
        }
        for c in &art.consts {
            let mut local_refs = HashSet::new();
            collect_expr_krefs(&c.init, mp, &mut local_refs);
            local_refs.remove(&(art.mod_path.clone(), c.name.clone()));
            external_refs.extend(local_refs);
        }
        for g in &art.globals {
            if let Some(ref init) = g.init {
                collect_expr_krefs(init, mp, &mut external_refs);
            }
        }
        for a in &art.actors {
            for h in &a.handlers {
                collect_expr_krefs(&h.body, mp, &mut external_refs);
            }
        }
    }

    // Also collect pre-elaboration ParsedModule refs so folded `define-const` uses are counted!
    for m in all_mods {
        let mp = m.mod_path.as_str();
        for s in &m.structs {
            if let Some(ref inv) = s.invariant {
                inv.collect_vars(&mut predicate_vars);
            }
        }
        for f in &m.fns {
            let mut local_refs = HashSet::new();
            collect_expr_krefs(&f.body, mp, &mut local_refs);
            local_refs.remove(&(m.mod_path.clone(), f.name.clone()));
            external_refs.extend(local_refs);
            for r in &f.requires {
                r.collect_vars(&mut predicate_vars);
            }
            for e in &f.ensures {
                e.collect_vars(&mut predicate_vars);
            }
        }
        for ex in &m.exports_c {
            collect_expr_krefs(&ex.body, mp, &mut external_refs);
        }
        for t in &m.tests {
            collect_expr_krefs(&t.body, mp, &mut external_refs);
        }
        for c in &m.consts {
            let mut local_refs = HashSet::new();
            collect_expr_krefs(&c.init, mp, &mut local_refs);
            local_refs.remove(&(m.mod_path.clone(), c.name.clone()));
            external_refs.extend(local_refs);
        }
        for g in &m.globals {
            if let Some(ref init) = g.init {
                collect_expr_krefs(init, mp, &mut external_refs);
            }
        }
        for a in &m.actors {
            for h in &a.handlers {
                collect_expr_krefs(&h.body, mp, &mut external_refs);
            }
        }
    }

    // Also scan raw S-expressions of root_mod for constants used as Array sizes (e.g. `(Array u64 MAX_KEYS)`)
    let mut non_const_def_syms: HashSet<String> = HashSet::new();
    if let Ok(pf) = parse_file(&root_mod.mod_path, &root_mod.source_text) {
        for form in &pf.forms {
            let head = form
                .as_list()
                .and_then(|xs| xs.first())
                .and_then(|x| x.as_sym());
            if head == Some("define-const") {
                if let Some(xs) = form.as_list() {
                    for sub in xs.iter().skip(2) {
                        collect_all_sexpr_symbols(sub, &mut non_const_def_syms);
                    }
                }
            } else {
                collect_all_sexpr_symbols(form, &mut non_const_def_syms);
            }
        }
    }

    for f in &root_art.fns {
        if is_exported(&f.name) {
            continue;
        }
        let key = (root_art.mod_path.clone(), f.name.clone());
        if !external_refs.contains(&key) && !drop_and_table_refs.contains(&key) {
            out.push(mk_warn(
                "dead-fn",
                &f.loc,
                &root_art.mod_path,
                format!("private function `{}` has 0 callers", f.name),
            ));
        }
    }

    for c in &root_art.consts {
        if is_exported(&c.name) {
            continue;
        }
        let key = (root_art.mod_path.clone(), c.name.clone());
        if !external_refs.contains(&key)
            && !predicate_vars.contains(&c.name)
            && !non_const_def_syms.contains(&c.name)
        {
            out.push(mk_warn(
                "dead-const",
                &c.loc,
                &root_art.mod_path,
                format!("private constant `{}` is never referenced", c.name),
            ));
        }
    }
}

// ============================================================================
// 3. unnecessary-unsafe
// ============================================================================

struct UnsafeCtx<'a> {
    cur_mod: &'a str,
    structs: HashMap<KRef, &'a DStruct>,
}

impl<'a> UnsafeCtx<'a> {
    fn is_foreign_drop_struct(&self, r: &KRef) -> bool {
        let Some(st) = self.structs.get(r).copied() else {
            return false;
        };
        if st.drop_fn.is_none() {
            return false;
        }
        r.mod_path.map(|m| m.as_str()) != Some(self.cur_mod)
    }

    fn struct_has_inv_field(&self, ty: &Type, field: &str) -> bool {
        let Type::Struct(ref r, _) = ty else {
            return false;
        };
        self.structs
            .get(r)
            .map_or(false, |st| st.field_in_invariant(field))
    }

    fn struct_is_foreign_drop_ty(&self, ty: &Type) -> bool {
        let Type::Struct(ref r, _) = ty else {
            return false;
        };
        self.is_foreign_drop_struct(r)
    }

    fn view_needs_unsafe(&self, is_mut: bool, v: &ViewExpr) -> bool {
        match v {
            ViewExpr::MaybeUninitDeref(_) => true,
            ViewExpr::Field(t, fname) => {
                let target_unsafe = self.expr_needs_unsafe(t);
                let field_unsafe = is_mut
                    && t.ty.as_ref().map_or(false, |ty| {
                        self.struct_is_foreign_drop_ty(ty) || self.struct_has_inv_field(ty, fname)
                    });
                target_unsafe || field_unsafe
            }
            ViewExpr::ArraySlice(t)
            | ViewExpr::BoxDeref(t)
            | ViewExpr::SharedDeref(t)
            | ViewExpr::InDeref(t)
            | ViewExpr::Alias(t) => self.expr_needs_unsafe(t),
            ViewExpr::SliceAt(a, b) | ViewExpr::SplitAt(a, b) => {
                self.expr_needs_unsafe(a) || self.expr_needs_unsafe(b)
            }
            ViewExpr::SubSlice(a, b, c) => {
                self.expr_needs_unsafe(a)
                    || self.expr_needs_unsafe(b)
                    || self.expr_needs_unsafe(c)
            }
            ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => false,
        }
    }

    fn expr_needs_unsafe(&self, e: &Expr) -> bool {
        match &e.kind {
            ExprKind::Prim { op, args, .. } => {
                if UNSAFE_PRIMS.contains(&op.as_str()) {
                    return true;
                }
                match op.as_str() {
                    "atomic-ptr-load" | "atomic-ptr-store!" | "atomic-ptr-cas!" => return true,
                    "epoch-retire" | "atomic-ptr-new" => {
                        if args
                            .first()
                            .and_then(|a| a.ty.as_ref())
                            .map_or(false, |ty| matches!(ty, Type::Ptr(_)))
                        {
                            return true;
                        }
                    }
                    "atomic-ptr-swap!" => {
                        if let Some(Type::AtomicPtr(elem)) = args.first().and_then(|a| a.ty.as_ref())
                        {
                            if !matches!(**elem, Type::Shared(_)) {
                                return true;
                            }
                        }
                    }
                    "mut-set!" => {
                        if let Some(Expr {
                            kind: ExprKind::Field { target, field_name },
                            ..
                        }) = args.first()
                        {
                            if target.ty.as_ref().map_or(false, |ty| {
                                self.struct_is_foreign_drop_ty(ty)
                                    || self.struct_has_inv_field(ty, field_name)
                            }) {
                                return true;
                            }
                        }
                    }
                    _ => {}
                }
                args.iter().any(|a| self.expr_needs_unsafe(a))
            }
            ExprKind::StructMake {
                struct_ref,
                field_exprs,
                ..
            } => {
                self.is_foreign_drop_struct(struct_ref)
                    || field_exprs.iter().any(|f| self.expr_needs_unsafe(f))
            }
            ExprKind::StructMakeNamed {
                struct_ref,
                named_fields,
                ..
            } => {
                self.is_foreign_drop_struct(struct_ref)
                    || named_fields.iter().any(|(_, v)| self.expr_needs_unsafe(v))
            }
            ExprKind::RichMatch { target, arms, .. } => {
                self.expr_needs_unsafe(target)
                    || arms.iter().any(|a| {
                        a.guard.as_ref().is_some_and(|g| self.expr_needs_unsafe(g))
                            || self.expr_needs_unsafe(&a.body)
                    })
            }
            ExprKind::LetElse { target, body, else_br, .. } => {
                self.expr_needs_unsafe(target)
                    || self.expr_needs_unsafe(body)
                    || self.expr_needs_unsafe(else_br)
            }
            ExprKind::Try(inner) | ExprKind::TryOr { expr: inner, .. } => {
                self.expr_needs_unsafe(inner)
            }
            ExprKind::SetField { target, val, .. } => {
                target
                    .ty
                    .as_ref()
                    .map_or(false, |ty| self.struct_is_foreign_drop_ty(ty))
                    || self.expr_needs_unsafe(target)
                    || self.expr_needs_unsafe(val)
            }
            ExprKind::LetView {
                is_mut, view, body, ..
            } => self.view_needs_unsafe(*is_mut, view) || self.expr_needs_unsafe(body),
            ExprKind::Unsafe(inner) => self.expr_needs_unsafe(inner),
            ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
                bindings.iter().any(|b| self.expr_needs_unsafe(&b.init))
                    || self.expr_needs_unsafe(body)
            }
            ExprKind::If {
                cond,
                then_br,
                else_br,
            } => {
                self.expr_needs_unsafe(cond)
                    || self.expr_needs_unsafe(then_br)
                    || self.expr_needs_unsafe(else_br)
            }
            ExprKind::Begin(es) | ExprKind::ArrayMake(es) => {
                es.iter().any(|x| self.expr_needs_unsafe(x))
            }
            ExprKind::Return(x)
            | ExprKind::WithEpoch(x)
            | ExprKind::WithArena { body: x, .. }
            | ExprKind::Break { expr: x, .. }
            | ExprKind::Field { target: x, .. }
            | ExprKind::ArrayRepeat { val: x, .. }
            | ExprKind::Lambda { body: x, .. }
            | ExprKind::TlsSet { val: x, .. } => self.expr_needs_unsafe(x),
            ExprKind::Call { args, .. }
            | ExprKind::TailCall { args, .. }
            | ExprKind::Recur { args, .. }
            | ExprKind::Perform { args, .. }
            | ExprKind::UnionMake {
                field_exprs: args, ..
            }
            | ExprKind::ActorSpawn { inits: args, .. }
            | ExprKind::ViewYield { args, .. } => args.iter().any(|a| self.expr_needs_unsafe(a)),
            ExprKind::Dispatch { index, args, .. } => {
                self.expr_needs_unsafe(index) || args.iter().any(|a| self.expr_needs_unsafe(a))
            }
            ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
                self.expr_needs_unsafe(target) || self.expr_needs_unsafe(index)
            }
            ExprKind::ArraySet { target, index, val }
            | ExprKind::SliceSet { target, index, val } => {
                self.expr_needs_unsafe(target)
                    || self.expr_needs_unsafe(index)
                    || self.expr_needs_unsafe(val)
            }
            ExprKind::Match { target, arms, .. } => {
                self.expr_needs_unsafe(target) || arms.iter().any(|a| self.expr_needs_unsafe(&a.body))
            }
            ExprKind::Switch {
                target,
                arms,
                default,
            } => {
                self.expr_needs_unsafe(target)
                    || arms.iter().any(|a| self.expr_needs_unsafe(&a.body))
                    || self.expr_needs_unsafe(default)
            }
            ExprKind::LetViewCall { args, body, .. } => {
                args.iter().any(|a| self.expr_needs_unsafe(a)) || self.expr_needs_unsafe(body)
            }
            ExprKind::ViewJoin {
                view_body,
                cont_body,
                ..
            } => self.expr_needs_unsafe(view_body) || self.expr_needs_unsafe(cont_body),
            ExprKind::ForIndex { bound, body, .. } => {
                self.expr_needs_unsafe(bound) || self.expr_needs_unsafe(body)
            }
            ExprKind::Handle { body, clauses } => {
                self.expr_needs_unsafe(body)
                    || clauses.iter().any(|c| self.expr_needs_unsafe(&c.body))
            }
            ExprKind::Defer { cleanup, body } => {
                self.expr_needs_unsafe(cleanup) || self.expr_needs_unsafe(body)
            }
            ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
                self.expr_needs_unsafe(actor) || args.iter().any(|a| self.expr_needs_unsafe(a))
            }
            ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
                self.expr_needs_unsafe(actor)
                    || timeout.as_deref().is_some_and(|t| self.expr_needs_unsafe(t))
                    || self.expr_needs_unsafe(fallback)
                    || args.iter().any(|a| self.expr_needs_unsafe(a))
            }
            _ => false,
        }
    }

    fn walk_for_unnecessary_unsafe(
        &self,
        e: &Expr,
        found_any_needed: &mut bool,
        out: &mut Vec<Diagnostic>,
    ) {
        match &e.kind {
            ExprKind::Unsafe(inner) => {
                if self.expr_needs_unsafe(inner) {
                    *found_any_needed = true;
                } else {
                    out.push(mk_warn(
                        "unnecessary-unsafe",
                        &e.loc,
                        self.cur_mod,
                        "unnecessary `(unsafe ...)` block contains no unsafe operations"
                            .to_string(),
                    ));
                }
                // Still recurse to catch nested redundant unsafe blocks
                self.walk_for_unnecessary_unsafe(inner, found_any_needed, out);
            }
            ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
                for b in bindings {
                    self.walk_for_unnecessary_unsafe(&b.init, found_any_needed, out);
                }
                self.walk_for_unnecessary_unsafe(body, found_any_needed, out);
            }
            ExprKind::If {
                cond,
                then_br,
                else_br,
            } => {
                self.walk_for_unnecessary_unsafe(cond, found_any_needed, out);
                self.walk_for_unnecessary_unsafe(then_br, found_any_needed, out);
                self.walk_for_unnecessary_unsafe(else_br, found_any_needed, out);
            }
            ExprKind::Begin(es) | ExprKind::ArrayMake(es) => {
                for x in es {
                    self.walk_for_unnecessary_unsafe(x, found_any_needed, out);
                }
            }
            ExprKind::Return(x)
            | ExprKind::WithEpoch(x)
            | ExprKind::WithArena { body: x, .. }
            | ExprKind::Break { expr: x, .. }
            | ExprKind::Field { target: x, .. }
            | ExprKind::ArrayRepeat { val: x, .. }
            | ExprKind::Lambda { body: x, .. }
            | ExprKind::TlsSet { val: x, .. } => {
                self.walk_for_unnecessary_unsafe(x, found_any_needed, out);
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
            | ExprKind::ActorSpawn { inits: args, .. }
            | ExprKind::ViewYield { args, .. } => {
                for a in args {
                    self.walk_for_unnecessary_unsafe(a, found_any_needed, out);
                }
            }
            ExprKind::StructMakeNamed { named_fields, .. } => {
                for (_, v) in named_fields {
                    self.walk_for_unnecessary_unsafe(v, found_any_needed, out);
                }
            }
            ExprKind::RichMatch { target, arms, .. } => {
                self.walk_for_unnecessary_unsafe(target, found_any_needed, out);
                for arm in arms {
                    if let Some(ref g) = arm.guard {
                        self.walk_for_unnecessary_unsafe(g, found_any_needed, out);
                    }
                    self.walk_for_unnecessary_unsafe(&arm.body, found_any_needed, out);
                }
            }
            ExprKind::LetElse { target, body, else_br, .. } => {
                self.walk_for_unnecessary_unsafe(target, found_any_needed, out);
                self.walk_for_unnecessary_unsafe(body, found_any_needed, out);
                self.walk_for_unnecessary_unsafe(else_br, found_any_needed, out);
            }
            ExprKind::Try(inner) | ExprKind::TryOr { expr: inner, .. } => {
                self.walk_for_unnecessary_unsafe(inner, found_any_needed, out);
            }
            ExprKind::Dispatch { index, args, .. } => {
                self.walk_for_unnecessary_unsafe(index, found_any_needed, out);
                for a in args {
                    self.walk_for_unnecessary_unsafe(a, found_any_needed, out);
                }
            }
            ExprKind::SetField { target, val, .. } => {
                self.walk_for_unnecessary_unsafe(target, found_any_needed, out);
                self.walk_for_unnecessary_unsafe(val, found_any_needed, out);
            }
            ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
                self.walk_for_unnecessary_unsafe(target, found_any_needed, out);
                self.walk_for_unnecessary_unsafe(index, found_any_needed, out);
            }
            ExprKind::ArraySet { target, index, val }
            | ExprKind::SliceSet { target, index, val } => {
                self.walk_for_unnecessary_unsafe(target, found_any_needed, out);
                self.walk_for_unnecessary_unsafe(index, found_any_needed, out);
                self.walk_for_unnecessary_unsafe(val, found_any_needed, out);
            }
            ExprKind::Match { target, arms, .. } => {
                self.walk_for_unnecessary_unsafe(target, found_any_needed, out);
                for arm in arms {
                    self.walk_for_unnecessary_unsafe(&arm.body, found_any_needed, out);
                }
            }
            ExprKind::Switch {
                target,
                arms,
                default,
            } => {
                self.walk_for_unnecessary_unsafe(target, found_any_needed, out);
                for arm in arms {
                    self.walk_for_unnecessary_unsafe(&arm.body, found_any_needed, out);
                }
                self.walk_for_unnecessary_unsafe(default, found_any_needed, out);
            }
            ExprKind::LetView { body, .. } => {
                self.walk_for_unnecessary_unsafe(body, found_any_needed, out);
            }
            ExprKind::LetViewCall { args, body, .. } => {
                for a in args {
                    self.walk_for_unnecessary_unsafe(a, found_any_needed, out);
                }
                self.walk_for_unnecessary_unsafe(body, found_any_needed, out);
            }
            ExprKind::ViewJoin {
                view_body,
                cont_body,
                ..
            } => {
                self.walk_for_unnecessary_unsafe(view_body, found_any_needed, out);
                self.walk_for_unnecessary_unsafe(cont_body, found_any_needed, out);
            }
            ExprKind::ForIndex { bound, body, .. } => {
                self.walk_for_unnecessary_unsafe(bound, found_any_needed, out);
                self.walk_for_unnecessary_unsafe(body, found_any_needed, out);
            }
            ExprKind::Handle { body, clauses } => {
                self.walk_for_unnecessary_unsafe(body, found_any_needed, out);
                for cl in clauses {
                    self.walk_for_unnecessary_unsafe(&cl.body, found_any_needed, out);
                }
            }
            ExprKind::Defer { cleanup, body } => {
                self.walk_for_unnecessary_unsafe(cleanup, found_any_needed, out);
                self.walk_for_unnecessary_unsafe(body, found_any_needed, out);
            }
            ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
                self.walk_for_unnecessary_unsafe(actor, found_any_needed, out);
                for a in args {
                    self.walk_for_unnecessary_unsafe(a, found_any_needed, out);
                }
            }
            ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
                self.walk_for_unnecessary_unsafe(actor, found_any_needed, out);
                if let Some(t) = timeout {
                    self.walk_for_unnecessary_unsafe(t, found_any_needed, out);
                }
                self.walk_for_unnecessary_unsafe(fallback, found_any_needed, out);
                for a in args {
                    self.walk_for_unnecessary_unsafe(a, found_any_needed, out);
                }
            }
            _ => {}
        }
    }
}

fn check_unnecessary_unsafe(
    root_mod: &ParsedModule,
    root_art: &ModuleArtifact,
    all_arts: &[ModuleArtifact],
    out: &mut Vec<Diagnostic>,
) {
    let mut structs = HashMap::new();
    for a in all_arts {
        for s in &a.structs {
            structs.insert(KRef::qualified(&a.mod_path, &s.name), s);
        }
    }
    let ctx = UnsafeCtx {
        cur_mod: &root_art.mod_path,
        structs,
    };

    let mut any_needed = root_art
        .structs
        .iter()
        .any(|s| s.send || (s.static_zero && s.drop_fn.is_some()));

    for f in &root_art.fns {
        ctx.walk_for_unnecessary_unsafe(&f.body, &mut any_needed, out);
    }
    for ex in &root_art.exports_c {
        ctx.walk_for_unnecessary_unsafe(&ex.body, &mut any_needed, out);
    }
    for c in &root_art.consts {
        ctx.walk_for_unnecessary_unsafe(&c.init, &mut any_needed, out);
    }
    for g in &root_art.globals {
        if let Some(ref init) = g.init {
            ctx.walk_for_unnecessary_unsafe(init, &mut any_needed, out);
        }
    }
    for a in &root_art.actors {
        for h in &a.handlers {
            ctx.walk_for_unnecessary_unsafe(&h.body, &mut any_needed, out);
        }
    }
    for t in &root_art.tests {
        ctx.walk_for_unnecessary_unsafe(&t.body, &mut any_needed, out);
    }

    if root_mod.has_unsafe_import && !any_needed {
        // Locate `(require ... bedrock/unsafe ...)` line if possible
        let line = find_require_line(&root_mod.source_text, "bedrock/unsafe");
        out.push(Diagnostic::warning(
            "lint",
            "unnecessary-unsafe",
            Some(root_art.mod_path.clone()),
            line,
            line.map(|_| 1),
            "unused `(require bedrock/unsafe)`: module has no unsafe operations or `#:send` structs"
                .to_string(),
        ));
    }
}

fn find_require_line(src: &str, needle: &str) -> Option<u32> {
    for (idx, line) in src.lines().enumerate() {
        if line.contains(needle) {
            return Some((idx + 1) as u32);
        }
    }
    None
}

// ============================================================================
// 4. unused-require
// ============================================================================

fn check_unused_requires(
    root_mod: &ParsedModule,
    root_art: &ModuleArtifact,
    all_mods: &[ParsedModule],
    out: &mut Vec<Diagnostic>,
) {
    if root_mod.direct_imports.is_empty() {
        return;
    }

    let mut used_refs: HashSet<(String, String)> = HashSet::new();
    let mp = root_art.mod_path.as_str();

    // Collect from both root_art and root_mod (including types, decls, reexports, predicates)
    for s in &root_art.structs {
        if let Some(ref d) = s.drop_fn {
            used_refs.insert(kref_pair(d, mp));
        }
        for f in &s.fields {
            collect_type_krefs(&f.ty, mp, &mut used_refs);
        }
        if let Some(ref inv) = s.invariant {
            collect_ip_type_krefs(inv, mp, &mut used_refs);
        }
    }
    for u in &root_art.unions {
        for v in &u.variants {
            for f in &v.fields {
                collect_type_krefs(&f.ty, mp, &mut used_refs);
            }
        }
    }
    for e in &root_art.effects {
        for p in &e.params {
            collect_type_krefs(&p.ty, mp, &mut used_refs);
        }
        collect_type_krefs(&e.ret_ty, mp, &mut used_refs);
    }
    for c in &root_art.consts {
        collect_type_krefs(&c.ty, mp, &mut used_refs);
        collect_expr_krefs(&c.init, mp, &mut used_refs);
    }
    for g in &root_art.globals {
        collect_type_krefs(&g.ty, mp, &mut used_refs);
        if let Some(ref init) = g.init {
            collect_expr_krefs(init, mp, &mut used_refs);
        }
    }
    for dt in &root_art.dispatch_tables {
        for e in &dt.entries {
            used_refs.insert(kref_pair(e, mp));
        }
        for ef in &dt.effects {
            used_refs.insert(kref_pair(ef, mp));
        }
    }
    for f in &root_art.fns {
        for p in &f.params {
            collect_type_krefs(&p.ty, mp, &mut used_refs);
        }
        collect_type_krefs(&f.ret_ty, mp, &mut used_refs);
        for ef in &f.effects {
            used_refs.insert(kref_pair(ef, mp));
        }
        for r in &f.requires {
            collect_ip_type_krefs(r, mp, &mut used_refs);
        }
        for e in &f.ensures {
            collect_ip_type_krefs(e, mp, &mut used_refs);
        }
        collect_expr_krefs(&f.body, mp, &mut used_refs);
    }
    for ex in &root_art.exports_c {
        for p in &ex.params {
            collect_type_krefs(&p.ty, mp, &mut used_refs);
        }
        collect_type_krefs(&ex.ret_ty, mp, &mut used_refs);
        collect_expr_krefs(&ex.body, mp, &mut used_refs);
    }
    for ic in &root_art.imports_c {
        for p in &ic.params {
            collect_type_krefs(&p.ty, mp, &mut used_refs);
        }
        collect_type_krefs(&ic.ret_ty, mp, &mut used_refs);
        for ef in &ic.effects {
            used_refs.insert(kref_pair(ef, mp));
        }
    }
    for a in &root_art.actors {
        for f in &a.fields {
            collect_type_krefs(&f.ty, mp, &mut used_refs);
        }
        for h in &a.handlers {
            for p in &h.params {
                collect_type_krefs(&p.ty, mp, &mut used_refs);
            }
            collect_type_krefs(&h.ret_ty, mp, &mut used_refs);
            for ef in &h.effects {
                used_refs.insert(kref_pair(ef, mp));
            }
            collect_expr_krefs(&h.body, mp, &mut used_refs);
        }
    }
    for t in &root_art.tests {
        if let Some(ref p) = t.prop_param {
            collect_type_krefs(&p.ty, mp, &mut used_refs);
        }
        collect_expr_krefs(&t.body, mp, &mut used_refs);
    }

    // Also include pre-elaboration root_mod expr refs (for folded constants!)
    for f in &root_mod.fns {
        collect_expr_krefs(&f.body, mp, &mut used_refs);
    }
    for ex in &root_mod.exports_c {
        collect_expr_krefs(&ex.body, mp, &mut used_refs);
    }
    for t in &root_mod.tests {
        if let Some(ref p) = t.prop_param {
            collect_type_krefs(&p.ty, mp, &mut used_refs);
        }
        collect_expr_krefs(&t.body, mp, &mut used_refs);
    }
    for c in &root_mod.consts {
        collect_expr_krefs(&c.init, mp, &mut used_refs);
    }

    let mut used_mods: HashSet<String> = used_refs.into_iter().map(|(m, _)| m).collect();
    collect_imported_symbols_mods(&root_mod.reexports, &mut used_mods);

    let mod_map: HashMap<&str, &ParsedModule> =
        all_mods.iter().map(|m| (m.mod_path.as_str(), m)).collect();

    let repo_root = find_repo_root(Path::new(&root_art.mod_path));
    for imp in &root_mod.direct_imports {
        // An import `imp` is satisfied if `imp` itself or any module it re-exports (e.g. package facade) is used.
        let mut provided_mods = HashSet::new();
        let mut stack = vec![imp.as_str()];
        while let Some(cur) = stack.pop() {
            if !provided_mods.insert(cur.to_string()) {
                continue;
            }
            if let Some(m) = mod_map.get(cur) {
                let mut re_mods = HashSet::new();
                collect_imported_symbols_mods(&m.reexports, &mut re_mods);
                for rm in re_mods {
                    if !provided_mods.contains(&rm) {
                        if let Some(sub) = mod_map.get(rm.as_str()) {
                            stack.push(sub.mod_path.as_str());
                        } else {
                            provided_mods.insert(rm);
                        }
                    }
                }
            }
        }

        if !provided_mods.iter().any(|m| used_mods.contains(m)) {
            let short = Path::new(imp)
                .strip_prefix(&repo_root)
                .unwrap_or_else(|_| Path::new(imp))
                .to_string_lossy()
                .replace('\\', "/");
            let base = Path::new(imp)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&short);
            let line = find_require_line(&root_mod.source_text, base)
                .or_else(|| find_require_line(&root_mod.source_text, "require"));
            out.push(Diagnostic::warning(
                "lint",
                "unused-require",
                Some(root_art.mod_path.clone()),
                line,
                line.map(|_| 1),
                format!("imported module `{}` has 0 referenced declarations", short),
            ));
        }
    }
}

// ============================================================================
// 5. redundant-effect
// ============================================================================

struct EffectLookup {
    fn_effects: HashMap<(String, String), Vec<KRef>>,
    table_effects: HashMap<(String, String), Vec<KRef>>,
}

impl EffectLookup {
    fn build(arts: &[ModuleArtifact]) -> Self {
        let mut fn_effects = HashMap::new();
        let mut table_effects = HashMap::new();
        for art in arts {
            for f in &art.fns {
                fn_effects.insert((art.mod_path.clone(), f.name.clone()), f.effects.clone());
            }
            for ic in &art.imports_c {
                fn_effects.insert((art.mod_path.clone(), ic.name.clone()), ic.effects.clone());
            }
            for dt in &art.dispatch_tables {
                table_effects.insert((art.mod_path.clone(), dt.name.clone()), dt.effects.clone());
            }
        }
        Self {
            fn_effects,
            table_effects,
        }
    }

    fn collect_expr_effects(
        &self,
        e: &Expr,
        cur_mod: &str,
        self_fn: Option<&(String, String)>,
        declared: &[KRef],
        out: &mut HashSet<KRef>,
    ) {
        match &e.kind {
            ExprKind::Perform { eff_ref, args } => {
                out.insert(*eff_ref);
                for a in args {
                    self.collect_expr_effects(a, cur_mod, self_fn, declared, out);
                }
            }
            ExprKind::ActorAsk { actor, args, .. } => {
                out.insert(KRef::local("Suspend"));
                self.collect_expr_effects(actor, cur_mod, self_fn, declared, out);
                for a in args {
                    self.collect_expr_effects(a, cur_mod, self_fn, declared, out);
                }
            }
            ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
                out.insert(KRef::local("Suspend"));
                self.collect_expr_effects(actor, cur_mod, self_fn, declared, out);
                if let Some(t) = timeout {
                    self.collect_expr_effects(t, cur_mod, self_fn, declared, out);
                }
                self.collect_expr_effects(fallback, cur_mod, self_fn, declared, out);
                for a in args {
                    self.collect_expr_effects(a, cur_mod, self_fn, declared, out);
                }
            }
            ExprKind::Call { callee, args, .. } => {
                match callee {
                    Callee::TopLevel(r) => {
                        let key = kref_pair(r, cur_mod);
                        if self_fn != Some(&key) {
                            if let Some(effs) = self.fn_effects.get(&key) {
                                out.extend(effs.iter().copied());
                            }
                        }
                    }
                    Callee::Local(_) => {
                        // Higher-order closure parameter may perform enclosing declared effects
                        for d in declared {
                            out.insert(*d);
                        }
                    }
                }
                for a in args {
                    self.collect_expr_effects(a, cur_mod, self_fn, declared, out);
                }
            }
            ExprKind::TailCall { callee, args, .. } => {
                let key = kref_pair(callee, cur_mod);
                if self_fn != Some(&key) {
                    if let Some(effs) = self.fn_effects.get(&key) {
                        out.extend(effs.iter().copied());
                    }
                }
                for a in args {
                    self.collect_expr_effects(a, cur_mod, self_fn, declared, out);
                }
            }
            ExprKind::LetViewCall {
                callee, args, body, ..
            } => {
                let key = kref_pair(callee, cur_mod);
                if self_fn != Some(&key) {
                    if let Some(effs) = self.fn_effects.get(&key) {
                        out.extend(effs.iter().copied());
                    }
                }
                for a in args {
                    self.collect_expr_effects(a, cur_mod, self_fn, declared, out);
                }
                self.collect_expr_effects(body, cur_mod, self_fn, declared, out);
            }
            ExprKind::Dispatch {
                table, index, args, ..
            } => {
                let key = kref_pair(table, cur_mod);
                if let Some(effs) = self.table_effects.get(&key) {
                    out.extend(effs.iter().copied());
                }
                self.collect_expr_effects(index, cur_mod, self_fn, declared, out);
                for a in args {
                    self.collect_expr_effects(a, cur_mod, self_fn, declared, out);
                }
            }
            ExprKind::Handle { body, clauses } => {
                let mut inner = HashSet::new();
                self.collect_expr_effects(body, cur_mod, self_fn, declared, &mut inner);
                let handled: HashSet<KRef> = clauses.iter().map(|c| c.eff_ref).collect();
                for eff in inner {
                    if !effect_matches_any(&eff, &handled) {
                        out.insert(eff);
                    }
                }
                for cl in clauses {
                    self.collect_expr_effects(&cl.body, cur_mod, self_fn, declared, out);
                }
            }
            ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
                for b in bindings {
                    self.collect_expr_effects(&b.init, cur_mod, self_fn, declared, out);
                }
                self.collect_expr_effects(body, cur_mod, self_fn, declared, out);
            }
            ExprKind::If {
                cond,
                then_br,
                else_br,
            } => {
                self.collect_expr_effects(cond, cur_mod, self_fn, declared, out);
                self.collect_expr_effects(then_br, cur_mod, self_fn, declared, out);
                self.collect_expr_effects(else_br, cur_mod, self_fn, declared, out);
            }
            ExprKind::Begin(es) | ExprKind::ArrayMake(es) => {
                for x in es {
                    self.collect_expr_effects(x, cur_mod, self_fn, declared, out);
                }
            }
            ExprKind::Return(x)
            | ExprKind::Unsafe(x)
            | ExprKind::WithEpoch(x)
            | ExprKind::WithArena { body: x, .. }
            | ExprKind::Break { expr: x, .. }
            | ExprKind::Field { target: x, .. }
            | ExprKind::ArrayRepeat { val: x, .. }
            | ExprKind::Lambda { body: x, .. }
            | ExprKind::TlsSet { val: x, .. } => {
                self.collect_expr_effects(x, cur_mod, self_fn, declared, out);
            }
            ExprKind::Prim { args, .. }
            | ExprKind::Recur { args, .. }
            | ExprKind::StructMake {
                field_exprs: args, ..
            }
            | ExprKind::UnionMake {
                field_exprs: args, ..
            }
            | ExprKind::ActorSpawn { inits: args, .. }
            | ExprKind::ViewYield { args, .. } => {
                for a in args {
                    self.collect_expr_effects(a, cur_mod, self_fn, declared, out);
                }
            }
            ExprKind::StructMakeNamed { named_fields, .. } => {
                for (_, v) in named_fields {
                    self.collect_expr_effects(v, cur_mod, self_fn, declared, out);
                }
            }
            ExprKind::RichMatch { target, arms, .. } => {
                self.collect_expr_effects(target, cur_mod, self_fn, declared, out);
                for arm in arms {
                    if let Some(ref g) = arm.guard {
                        self.collect_expr_effects(g, cur_mod, self_fn, declared, out);
                    }
                    self.collect_expr_effects(&arm.body, cur_mod, self_fn, declared, out);
                }
            }
            ExprKind::LetElse { target, body, else_br, .. } => {
                self.collect_expr_effects(target, cur_mod, self_fn, declared, out);
                self.collect_expr_effects(body, cur_mod, self_fn, declared, out);
                self.collect_expr_effects(else_br, cur_mod, self_fn, declared, out);
            }
            ExprKind::Try(inner) => {
                self.collect_expr_effects(inner, cur_mod, self_fn, declared, out);
            }
            ExprKind::TryOr { expr, eff_ref } => {
                out.insert(*eff_ref);
                self.collect_expr_effects(expr, cur_mod, self_fn, declared, out);
            }
            ExprKind::SetField { target, val, .. } => {
                self.collect_expr_effects(target, cur_mod, self_fn, declared, out);
                self.collect_expr_effects(val, cur_mod, self_fn, declared, out);
            }
            ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
                self.collect_expr_effects(target, cur_mod, self_fn, declared, out);
                self.collect_expr_effects(index, cur_mod, self_fn, declared, out);
            }
            ExprKind::ArraySet { target, index, val }
            | ExprKind::SliceSet { target, index, val } => {
                self.collect_expr_effects(target, cur_mod, self_fn, declared, out);
                self.collect_expr_effects(index, cur_mod, self_fn, declared, out);
                self.collect_expr_effects(val, cur_mod, self_fn, declared, out);
            }
            ExprKind::Match { target, arms, .. } => {
                self.collect_expr_effects(target, cur_mod, self_fn, declared, out);
                for arm in arms {
                    self.collect_expr_effects(&arm.body, cur_mod, self_fn, declared, out);
                }
            }
            ExprKind::Switch {
                target,
                arms,
                default,
            } => {
                self.collect_expr_effects(target, cur_mod, self_fn, declared, out);
                for arm in arms {
                    self.collect_expr_effects(&arm.body, cur_mod, self_fn, declared, out);
                }
                self.collect_expr_effects(default, cur_mod, self_fn, declared, out);
            }
            ExprKind::LetView { body, .. } => {
                self.collect_expr_effects(body, cur_mod, self_fn, declared, out);
            }
            ExprKind::ViewJoin {
                view_body,
                cont_body,
                ..
            } => {
                self.collect_expr_effects(view_body, cur_mod, self_fn, declared, out);
                self.collect_expr_effects(cont_body, cur_mod, self_fn, declared, out);
            }
            ExprKind::ForIndex { bound, body, .. } => {
                self.collect_expr_effects(bound, cur_mod, self_fn, declared, out);
                self.collect_expr_effects(body, cur_mod, self_fn, declared, out);
            }
            ExprKind::Defer { cleanup, body } => {
                self.collect_expr_effects(cleanup, cur_mod, self_fn, declared, out);
                self.collect_expr_effects(body, cur_mod, self_fn, declared, out);
            }
            ExprKind::ActorSend { actor, args, .. } => {
                self.collect_expr_effects(actor, cur_mod, self_fn, declared, out);
                for a in args {
                    self.collect_expr_effects(a, cur_mod, self_fn, declared, out);
                }
            }
            _ => {}
        }
    }
}

fn effect_matches_any(target: &KRef, set: &HashSet<KRef>) -> bool {
    if set.contains(target) {
        return true;
    }
    set.iter().any(|e| {
        e.name == target.name
            && (e.mod_path.is_none()
                || target.mod_path.is_none()
                || e.mod_path == target.mod_path)
    })
}

fn check_redundant_effects(
    root_art: &ModuleArtifact,
    all_arts: &[ModuleArtifact],
    out: &mut Vec<Diagnostic>,
) {
    let lookup = EffectLookup::build(all_arts);
    let mut dispatch_members: HashSet<(String, String)> = HashSet::new();
    for art in all_arts {
        for dt in &art.dispatch_tables {
            for e in &dt.entries {
                dispatch_members.insert(kref_pair(e, &art.mod_path));
            }
        }
    }

    for f in &root_art.fns {
        if f.effects.is_empty() {
            continue;
        }
        let self_key = (root_art.mod_path.clone(), f.name.clone());
        // Dispatch table entries may declare effects to conform to the table signature
        if dispatch_members.contains(&self_key) {
            continue;
        }
        let mut actual = HashSet::new();
        lookup.collect_expr_effects(
            &f.body,
            &root_art.mod_path,
            Some(&self_key),
            &f.effects,
            &mut actual,
        );
        for decl_eff in &f.effects {
            if !effect_matches_any(decl_eff, &actual) {
                out.push(mk_warn(
                    "redundant-effect",
                    &f.loc,
                    &root_art.mod_path,
                    format!(
                        "declared effect `{}` on `{}` is never performed or transitively called",
                        decl_eff.name, f.name
                    ),
                ));
            }
        }
    }

    for a in &root_art.actors {
        for h in &a.handlers {
            if h.effects.is_empty() {
                continue;
            }
            let mut actual = HashSet::new();
            lookup.collect_expr_effects(&h.body, &root_art.mod_path, None, &h.effects, &mut actual);
            for decl_eff in &h.effects {
                if !effect_matches_any(decl_eff, &actual) {
                    out.push(mk_warn(
                        "redundant-effect",
                        &h.loc,
                        &root_art.mod_path,
                        format!(
                            "declared effect `{}` on actor handler `{}.{}` is never performed or transitively called",
                            decl_eff.name, a.name, h.msg_name
                        ),
                    ));
                }
            }
        }
    }
}

// ============================================================================
// 6. trapped-obligation & 7. slow-proof
// ============================================================================

fn check_obligations_lint(root_art: &ModuleArtifact, out: &mut Vec<Diagnostic>) {
    for obl in root_art
        .checked_obls
        .iter()
        .chain(root_art.deferred_obls.iter())
    {
        if obl.tier == ProofTier::Trapped || obl.outcome == ObligationOutcome::Trapped {
            let mut d = mk_warn(
                "trapped-obligation",
                &obl.loc,
                &root_art.mod_path,
                format!(
                    "obligation in `{}` fell back to runtime trap: {}",
                    obl.fn_name, obl.reason
                ),
            );
            d.goal = Some(obl.goal.to_string());
            out.push(d);
        }
        if obl.z3_ms > 500.0 {
            let mut d = mk_warn(
                "slow-proof",
                &obl.loc,
                &root_art.mod_path,
                format!(
                    "slow Z3 proof in `{}` ({:.1} ms > 500 ms): {}",
                    obl.fn_name, obl.z3_ms, obl.reason
                ),
            );
            d.goal = Some(obl.goal.to_string());
            out.push(d);
        }
    }
}

// ============================================================================
// 8. high-complexity
// ============================================================================

fn count_branches(expr: &SExpr) -> usize {
    let Some(xs) = expr.as_list() else {
        return 0;
    };
    let mut n = 0usize;
    if let Some(h) = xs.first().and_then(|x| x.as_sym()) {
        if BRANCH_HEADS.contains(&h) {
            n += 1;
            if matches!(h, "cond" | "match" | "switch") {
                n += xs.len().saturating_sub(2);
            }
        }
    }
    for sub in xs {
        n += count_branches(sub);
    }
    n
}

fn check_high_complexity(root_mod: &ParsedModule, out: &mut Vec<Diagnostic>) {
    let Ok(parsed) = parse_file(&root_mod.mod_path, &root_mod.source_text) else {
        return;
    };
    let total_lines = root_mod.source_text.lines().count();
    let form_count = parsed.forms.len();
    for (idx, form) in parsed.forms.iter().enumerate() {
        let Some(xs) = form.as_list() else { continue };
        let Some(head) = xs.first().and_then(|x| x.as_sym()) else {
            continue;
        };
        if !matches!(head, "define-fn" | "export-c" | "define-view" | "define-callback") {
            continue;
        }
        let sym = xs
            .get(1)
            .and_then(|x| x.as_list().and_then(|l| l.first()).unwrap_or(x).as_sym())
            .unwrap_or("<anon>");
        let start_line = form.loc.line as usize;
        let end_line = if idx + 1 < form_count {
            (parsed.forms[idx + 1].loc.line as usize).saturating_sub(1)
        } else {
            total_lines
        };
        let fn_lines = end_line.saturating_sub(start_line) + 1;
        let branches = count_branches(form);
        if branches >= 25 || fn_lines >= 150 {
            out.push(mk_warn(
                "high-complexity",
                &form.loc,
                &root_mod.mod_path,
                format!(
                    "function `{}` has high complexity ({} branches, {} lines; threshold: 25 branches / 150 lines)",
                    sym, branches, fn_lines
                ),
            ));
        }
    }
}

// ============================================================================
// Public Entry Point (reused by `lsp.rs` and CLI)
// ============================================================================

pub fn lint_module(
    root_mod: &ParsedModule,
    root_art: &ModuleArtifact,
    all_mods: &[ParsedModule],
    all_arts: &[ModuleArtifact],
) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    check_unused_bindings(root_art, &mut diags);
    check_dead_decls(root_mod, root_art, all_mods, all_arts, &mut diags);
    check_unnecessary_unsafe(root_mod, root_art, all_arts, &mut diags);
    check_unused_requires(root_mod, root_art, all_mods, &mut diags);
    check_redundant_effects(root_art, all_arts, &mut diags);
    check_obligations_lint(root_art, &mut diags);
    check_high_complexity(root_mod, &mut diags);

    diags.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then(a.line.cmp(&b.line))
            .then(a.col.cmp(&b.col))
            .then(a.code.cmp(&b.code))
    });
    diags
}

fn collect_lint_files(path: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if path.is_file() {
        out.push(path.to_path_buf());
        return Ok(());
    }
    if !path.is_dir() {
        return Err(format!("lint: path does not exist: {}", path.display()));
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
            } else if name.ends_with(".rkt") {
                if let Ok(src) = std::fs::read_to_string(&p) {
                    let lang = extract_lang_from_source(&src);
                    if matches!(lang.as_deref(), Some("bedrock") | Some("actor"))
                        || lang.as_deref().map_or(false, |l| l.starts_with("db/"))
                    {
                        out.push(p);
                    }
                }
            }
        }
    }
    walk(path, out);
    Ok(())
}

pub fn run_lint_cli(args: &[String]) -> Result<(), String> {
    let mut json_mode = false;
    let mut deny_warnings = false;
    let mut use_cache = true;
    let mut unknown_trap = false;
    let mut rlimit: u32 = 5_000_000;
    let mut targets: Vec<PathBuf> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--deny-warnings" => deny_warnings = true,
            "--no-cache" => use_cache = false,
            "--unknown=trap" => unknown_trap = true,
            "--unknown=error" => unknown_trap = false,
            "--unknown" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "lint: --unknown requires `error` or `trap`".to_string())?;
                match v.as_str() {
                    "trap" => unknown_trap = true,
                    "error" => unknown_trap = false,
                    other => {
                        return Err(format!("lint: unsupported --unknown value `{}`", other));
                    }
                }
                i += 1;
            }
            "--rlimit" => {
                let v = args
                    .get(i + 1)
                    .ok_or_else(|| "lint: --rlimit requires an integer".to_string())?;
                rlimit = v
                    .parse::<u32>()
                    .map_err(|_| format!("lint: invalid --rlimit `{}`", v))?;
                i += 1;
            }
            "-h" | "--help" => {
                println!(
                    "Usage: bedrockc lint <file.rkt|dir> [--json] [--deny-warnings] [--unknown=error|trap] [--rlimit N] [--no-cache]"
                );
                return Ok(());
            }
            other if other.starts_with('-') => {
                return Err(format!("lint: unknown option `{}`", other));
            }
            pos => targets.push(PathBuf::from(pos)),
        }
        i += 1;
    }

    if targets.is_empty() {
        return Err("lint: expected <file.rkt|dir>".to_string());
    }

    let mut files = Vec::new();
    for t in &targets {
        collect_lint_files(t, &mut files)?;
    }

    let mut all_diags: Vec<Diagnostic> = Vec::new();
    let empty_overrides = HashMap::new();
    for file in &files {
        let proof_cache = if use_cache {
            Some(find_repo_root(file).join(".bedrock-proof-cache"))
        } else {
            None
        };
        let opts = CheckOptions {
            proof_cache_dir: proof_cache,
            use_expand_cache: use_cache,
            checked_mode: unknown_trap,
            rlimit,
        };
        let (entry_mod_path, mods, arts, _timings) =
            check_program_full(file, &empty_overrides, &opts, None)?;
        let root_mod = mods
            .iter()
            .find(|m| m.mod_path == entry_mod_path)
            .ok_or_else(|| format!("lint: root module `{}` not found", entry_mod_path))?;
        let root_art = arts
            .iter()
            .find(|a| a.mod_path == entry_mod_path)
            .ok_or_else(|| format!("lint: root artifact `{}` not found", entry_mod_path))?;
        all_diags.extend(lint_module(root_mod, root_art, &mods, &arts));
    }

    let failed = deny_warnings && !all_diags.is_empty();
    if json_mode {
        let out = Json::obj(vec![
            ("ok", Json::Bool(!failed)),
            ("files", Json::Int(files.len() as i64)),
            ("warnings", Json::Int(all_diags.len() as i64)),
            (
                "diagnostics",
                Json::arr(all_diags.iter().map(Diagnostic::to_json).collect()),
            ),
        ]);
        println!("{}", out.to_string_pretty());
        if failed {
            std::process::exit(1);
        }
        return Ok(());
    }

    for d in &all_diags {
        println!("{}", d.to_human());
    }
    if all_diags.is_empty() {
        println!("Lint OK ({} file(s), 0 warnings)", files.len());
    } else {
        println!(
            "Lint finished ({} file(s), {} warning(s))",
            files.len(),
            all_diags.len()
        );
    }
    if failed {
        return Err(format!(
            "lint failed with {} warning(s) under --deny-warnings",
            all_diags.len()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::check_program_full;

    fn lint_src(src: &str) -> Vec<Diagnostic> {
        let tmp = std::env::temp_dir().join(format!(
            "bedrock-lint-unit-{}-{}.rkt",
            std::process::id(),
            src.len()
        ));
        std::fs::write(&tmp, src).expect("write tmp");
        let opts = CheckOptions {
            proof_cache_dir: None,
            use_expand_cache: false,
            checked_mode: false,
            rlimit: 5_000_000,
        };
        let empty = HashMap::new();
        let res = check_program_full(&tmp, &empty, &opts, None);
        let _ = std::fs::remove_file(&tmp);
        let (entry, mods, arts, _) = res.expect("must check");
        let rm = mods.iter().find(|m| m.mod_path == entry).unwrap();
        let ra = arts.iter().find(|a| a.mod_path == entry).unwrap();
        lint_module(rm, ra, &mods, &arts)
    }

    #[test]
    fn detects_unused_dead_unsafe_redundant_effect_and_obligation_lints() {
        let src = r#"#lang bedrock
(require bedrock/unsafe)
(provide exported-fn)

(define-effect UnusedEff #:abort)
(define-const DEAD_CONST : u64 99)

(define-fn (dead-helper [x : u64]) -> u64
  (+ x 1))

(define-fn (exported-fn [used : u64] [unused_param : u64] [_ignored : u64]) -> u64
  #:effects (UnusedEff)
  (let ([unused_local 123]
        [_also_ignored 456])
    (unsafe
      (+ used 1))))
"#;
        let diags = lint_src(src);
        let codes: Vec<&str> = diags
            .iter()
            .filter_map(|d| d.code.as_deref())
            .collect();
        assert!(codes.contains(&"unused-binding"), "missing unused-binding: {:?}", diags);
        assert!(codes.contains(&"dead-fn"), "missing dead-fn: {:?}", diags);
        assert!(codes.contains(&"dead-const"), "missing dead-const: {:?}", diags);
        assert!(codes.contains(&"unnecessary-unsafe"), "missing unnecessary-unsafe: {:?}", diags);
        assert!(codes.contains(&"redundant-effect"), "missing redundant-effect: {:?}", diags);
        // Ensure _ignored / _also_ignored were NOT flagged
        for d in &diags {
            assert!(!d.message.contains("_ignored"), "should ignore _-prefixed: {:?}", d);
            assert!(!d.message.contains("_also_ignored"), "should ignore _-prefixed: {:?}", d);
        }
    }

    #[test]
    fn detects_trapped_and_slow_obligations() {
        let src = r#"#lang bedrock
(provide f)
(define-fn (f [x : u64]) -> u64 (+ x 1))
"#;
        let tmp = std::env::temp_dir().join(format!("bedrock-lint-obl-{}.rkt", std::process::id()));
        std::fs::write(&tmp, src).unwrap();
        let opts = CheckOptions {
            proof_cache_dir: None,
            use_expand_cache: false,
            checked_mode: false,
            rlimit: 5_000_000,
        };
        let (entry, mods, mut arts, _) =
            check_program_full(&tmp, &HashMap::new(), &opts, None).expect("check");
        let _ = std::fs::remove_file(&tmp);
        let rm = mods.iter().find(|m| m.mod_path == entry).unwrap();
        let ra = arts.iter_mut().find(|a| a.mod_path == entry).unwrap();
        ra.checked_obls.push(Obligation {
            goal: Ip::Bool(true),
            facts: vec![],
            reason: "synthetic trapped".into(),
            fn_name: "f".into(),
            loc: Loc::unknown(),
            deferred: false,
            outcome: ObligationOutcome::Trapped,
            canon_key: String::new(),
            tier: ProofTier::Trapped,
            z3_ms: 0.0,
        });
        ra.checked_obls.push(Obligation {
            goal: Ip::Bool(true),
            facts: vec![],
            reason: "synthetic slow".into(),
            fn_name: "f".into(),
            loc: Loc::unknown(),
            deferred: false,
            outcome: ObligationOutcome::Proven,
            canon_key: String::new(),
            tier: ProofTier::Z3,
            z3_ms: 750.0,
        });
        let ra_ref = arts.iter().find(|a| a.mod_path == entry).unwrap();
        let diags = lint_module(rm, ra_ref, &mods, &arts);
        let codes: Vec<&str> = diags.iter().filter_map(|d| d.code.as_deref()).collect();
        assert!(codes.contains(&"trapped-obligation"), "diags: {:?}", diags);
        assert!(codes.contains(&"slow-proof"), "diags: {:?}", diags);
    }
}
