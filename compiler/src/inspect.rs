//! Code inspection & workspace mapping CLI (`bedrockc show` and `bedrockc map`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::expand::find_repo_root;
use crate::json::Json;
use crate::kernel::ast::*;
use crate::kernel::layout::{LayoutCache, LayoutEnv};
use crate::kernel::parse::{load_program_modules_with_opts, ParsedModule};
use crate::kernel::{check_program_full, CheckOptions};
use crate::package::{collect_workspace_metadata, UnsafePolicy};

// ============================================================================
// Shared Signature & Layout Formatting Helpers (reused by `lsp.rs`)
// ============================================================================

pub fn format_param(p: &KParam) -> String {
    let sc = match &p.scoped_to {
        Some(t) => format!(" #:scoped-to {}", t),
        None => String::new(),
    };
    match p.mode {
        Mode::Owned => format!("[{} : {}{}]", p.name, p.ty, sc),
        Mode::Ref => format!("[{} : (Ref {}){}]", p.name, p.ty, sc),
        Mode::Mut => format!("[{} : (Mut {}){}]", p.name, p.ty, sc),
    }
}

pub fn format_fn_sig(f: &DFn) -> String {
    if let Some((in_params, out_params, no_suspend)) = f.view_sig() {
        let mut s = format!("(define-view ({}", f.name);
        let user_forall: Vec<&String> = f
            .forall
            .iter()
            .filter(|v| !v.starts_with("__view_R"))
            .collect();
        if !user_forall.is_empty() {
            s.push_str(&format!(
                " #:forall ({})",
                user_forall
                    .iter()
                    .map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
        }
        if !f.regions.is_empty() {
            s.push_str(&format!(" #:regions ({})", f.regions.join(" ")));
        }
        if !f.ghosts.is_empty() {
            let gs: Vec<String> = f
                .ghosts
                .iter()
                .map(|g| format!("[{} : {}]", g.name, g.ty))
                .collect();
            s.push_str(&format!(" #:ghost ({})", gs.join(" ")));
        }
        for p in in_params {
            s.push(' ');
            s.push_str(&format_param(p));
        }
        s.push_str(") -> ");
        if no_suspend {
            s.push_str("#:no-suspend ");
        }
        if out_params.len() == 1 {
            s.push_str(&format_param(&out_params[0]));
        } else {
            let outs: Vec<String> = out_params.iter().map(format_param).collect();
            s.push_str(&format!("({})", outs.join(" ")));
        }
        s.push(')');
        return s;
    }

    let mut s = format!("(define-fn ({}", f.name);
    if !f.forall.is_empty() {
        s.push_str(&format!(" #:forall ({})", f.forall.join(" ")));
    }
    if !f.regions.is_empty() {
        s.push_str(&format!(" #:regions ({})", f.regions.join(" ")));
    }
    if !f.ghosts.is_empty() {
        let gs: Vec<String> = f
            .ghosts
            .iter()
            .map(|g| format!("[{} : {}]", g.name, g.ty))
            .collect();
        s.push_str(&format!(" #:ghost ({})", gs.join(" ")));
    }
    for p in &f.params {
        s.push(' ');
        s.push_str(&format_param(p));
    }
    s.push_str(&format!(") -> {})", f.ret_ty));
    s
}

pub fn format_export_c_sig(f: &DExportC) -> String {
    let mut s = format!("(export-c ({}", f.name);
    for p in &f.params {
        s.push(' ');
        s.push_str(&format_param(p));
    }
    s.push_str(&format!(") -> {})", f.ret_ty));
    s
}

pub fn format_import_c_sig(f: &DImportC) -> String {
    let mut s = format!("(import-c {}", f.name);
    if f.c_name != f.name {
        s.push_str(&format!(" #:c-name \"{}\"", f.c_name));
    }
    s.push_str(" (");
    for (i, p) in f.params.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&format_param(p));
    }
    s.push_str(&format!(") -> {})", f.ret_ty));
    s
}

pub fn format_struct_sig(st: &DStruct) -> String {
    let mut s = format!("(define-struct {}", st.name);
    if !st.forall.is_empty() {
        s.push_str(&format!(" #:forall ({})", st.forall.join(" ")));
    }
    let layout_s = match st.layout {
        StructLayoutKind::C => "c",
        StructLayoutKind::Packed => "packed",
        StructLayoutKind::Opaque => "opaque",
        StructLayoutKind::Union => "union",
    };
    s.push_str(&format!(" #:layout {}", layout_s));
    if let Some(ref d) = st.drop_fn {
        s.push_str(&format!(" #:drop {}", d.name));
    }
    if st.send {
        s.push_str(" #:send");
    }
    if st.static_zero {
        s.push_str(" #:static-zero");
    }
    if let Some(al) = st.align {
        s.push_str(&format!(" #:align {}", al));
    }
    s.push(')');
    s
}

pub fn format_union_sig(u: &DUnion) -> String {
    let mut s = format!("(define-union {}", u.name);
    if !u.forall.is_empty() {
        s.push_str(&format!(" #:forall ({})", u.forall.join(" ")));
    }
    let tags: Vec<&str> = u.variants.iter().map(|v| v.tag.as_str()).collect();
    if !tags.is_empty() {
        s.push_str(&format!(" [{}]", tags.join(" | ")));
    }
    s.push(')');
    s
}

pub fn format_effect_sig(e: &DEffect) -> String {
    let kind = match e.kind {
        EffectKind::Abort => "#:abort",
        EffectKind::Call => "#:call",
        EffectKind::Resumable => "#:resumable",
    };
    if e.params.is_empty() && e.kind == EffectKind::Abort {
        format!("(define-effect {} {})", e.name, kind)
    } else {
        let ps: Vec<String> = e.params.iter().map(format_param).collect();
        format!(
            "(define-effect ({} {}) -> {} {})",
            e.name,
            ps.join(" "),
            e.ret_ty,
            kind
        )
    }
}

pub fn format_const_sig(c: &DConst) -> String {
    format!("(define-const {} : {})", c.name, c.ty)
}

pub fn format_global_sig(g: &DGlobal) -> String {
    let kw = match g.scope {
        GlobalScope::Static => "define-static",
        GlobalScope::ThreadLocal => "define-thread-local",
    };
    format!("({} {} : {})", kw, g.name, g.ty)
}

pub fn format_dispatch_table_sig(dt: &DDispatchTable) -> String {
    let ps: Vec<String> = dt.params.iter().map(format_param).collect();
    format!(
        "(define-dispatch-table {} ({}) -> {} [{} entries])",
        dt.name,
        ps.join(" "),
        dt.ret_ty,
        dt.entries.len()
    )
}

pub fn format_actor_sig(a: &DActor) -> String {
    format!(
        "(define-actor {} [{} fields, {} handlers])",
        a.name,
        a.fields.len(),
        a.handlers.len()
    )
}

pub fn format_fn_attrs(attrs: &FnAttrs) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(inl) = attrs.inline {
        out.push(format!(
            "#:inline {}",
            match inl {
                InlineAttr::Always => "always",
                InlineAttr::Never => "never",
            }
        ));
    }
    if attrs.cold {
        out.push("#:cold".to_string());
    }
    if attrs.cc != CallConv::Default {
        out.push("#:cc preserve-none".to_string());
    }
    if !attrs.target.is_empty() {
        out.push(format!("#:target ({})", attrs.target.join(" ")));
    }
    out
}

pub fn format_fn_attrs_json(attrs: &FnAttrs) -> Json {
    Json::obj(vec![
        (
            "inline",
            match attrs.inline {
                Some(InlineAttr::Always) => Json::str("always"),
                Some(InlineAttr::Never) => Json::str("never"),
                None => Json::Null,
            },
        ),
        ("cold", Json::Bool(attrs.cold)),
        (
            "cc",
            Json::str(match attrs.cc {
                CallConv::Default => "default",
                CallConv::PreserveNone => "preserve-none",
            }),
        ),
        (
            "target",
            Json::arr(attrs.target.iter().map(|t| Json::str(t.as_str())).collect()),
        ),
    ])
}

// ============================================================================
// Proof Obligation Summary
// ============================================================================

#[derive(Clone, Debug, Default)]
pub struct ProofSummary {
    pub total: usize,
    pub tier1: usize,
    pub cache: usize,
    pub z3: usize,
    pub trapped: usize,
    pub deferred: usize,
    pub z3_ms: f64,
    pub items: Vec<Obligation>,
}

impl ProofSummary {
    pub fn from_art_fn(art: &ModuleArtifact, fn_name: &str) -> Self {
        let mut s = Self::default();
        for o in art
            .checked_obls
            .iter()
            .chain(art.deferred_obls.iter())
            .filter(|o| o.fn_name == fn_name)
        {
            s.record(o);
        }
        s
    }

    pub fn from_art_all(art: &ModuleArtifact) -> Self {
        let mut s = Self::default();
        for o in art.checked_obls.iter().chain(art.deferred_obls.iter()) {
            s.record(o);
        }
        s
    }

    fn record(&mut self, o: &Obligation) {
        self.total += 1;
        self.z3_ms += o.z3_ms;
        if o.deferred {
            self.deferred += 1;
        }
        match o.tier {
            ProofTier::Tier1 => self.tier1 += 1,
            ProofTier::Cache => self.cache += 1,
            ProofTier::Z3 => self.z3 += 1,
            ProofTier::Trapped => self.trapped += 1,
            ProofTier::Pending => {
                if o.outcome == ObligationOutcome::Trapped {
                    self.trapped += 1;
                }
            }
        }
        self.items.push(o.clone());
    }

    pub fn to_json(&self, include_items: bool) -> Json {
        let mut fields = vec![
            ("total", Json::Int(self.total as i64)),
            ("tier1", Json::Int(self.tier1 as i64)),
            ("cache", Json::Int(self.cache as i64)),
            ("z3", Json::Int(self.z3 as i64)),
            ("trapped", Json::Int(self.trapped as i64)),
            ("deferred", Json::Int(self.deferred as i64)),
            ("z3_ms", Json::Num((self.z3_ms * 1000.0).round() / 1000.0)),
        ];
        if include_items {
            let items_json = self
                .items
                .iter()
                .map(|o| {
                    Json::obj(vec![
                        ("fn", Json::str(o.fn_name.as_str())),
                        ("reason", Json::str(o.reason.as_str())),
                        ("goal", Json::str(o.goal.to_string())),
                        ("tier", Json::str(o.tier.as_str())),
                        ("deferred", Json::Bool(o.deferred)),
                        ("z3_ms", Json::Num((o.z3_ms * 1000.0).round() / 1000.0)),
                        ("line", Json::Int(o.loc.line as i64)),
                        ("col", Json::Int(o.loc.col as i64)),
                    ])
                })
                .collect();
            fields.push(("obligations", Json::arr(items_json)));
        }
        Json::obj(fields)
    }

    pub fn summary_line(&self) -> String {
        format!(
            "{} total ({} T1 / {} cache / {} Z3 / {} trapped / {} deferred, {:.2} ms Z3)",
            self.total, self.tier1, self.cache, self.z3, self.trapped, self.deferred, self.z3_ms
        )
    }
}

// ============================================================================
// Direct Call Graph Extraction
// ============================================================================

#[derive(Clone, Debug, Default)]
pub struct CallGraph {
    /// `(mod_path, symbol_name)` -> set of direct callees `(mod_path, symbol_name)`
    pub callees: HashMap<(String, String), BTreeSet<(String, String)>>,
    /// `(mod_path, symbol_name)` -> set of direct callers `(mod_path, symbol_name)`
    pub callers: HashMap<(String, String), BTreeSet<(String, String)>>,
}

fn resolve_kref_pair(r: &KRef, cur_mod: &str) -> (String, String) {
    let mp = r
        .mod_path
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| cur_mod.to_string());
    (mp, r.name.as_str().to_string())
}

fn collect_expr_callees(e: &Expr, cur_mod: &str, out: &mut BTreeSet<(String, String)>) {
    match &e.kind {
        ExprKind::Var {
            top_ref: Some(r), ..
        }
        | ExprKind::CfnRef { callee: r } => {
            out.insert(resolve_kref_pair(r, cur_mod));
        }
        ExprKind::Call { callee, args, .. } => {
            if let Callee::TopLevel(r) = callee {
                out.insert(resolve_kref_pair(r, cur_mod));
            }
            for a in args {
                collect_expr_callees(a, cur_mod, out);
            }
        }
        ExprKind::TailCall { callee, args, .. } => {
            out.insert(resolve_kref_pair(callee, cur_mod));
            for a in args {
                collect_expr_callees(a, cur_mod, out);
            }
        }
        ExprKind::Dispatch {
            table, index, args, ..
        } => {
            out.insert(resolve_kref_pair(table, cur_mod));
            collect_expr_callees(index, cur_mod, out);
            for a in args {
                collect_expr_callees(a, cur_mod, out);
            }
        }
        ExprKind::LetViewCall {
            callee, args, body, ..
        } => {
            out.insert(resolve_kref_pair(callee, cur_mod));
            for a in args {
                collect_expr_callees(a, cur_mod, out);
            }
            collect_expr_callees(body, cur_mod, out);
        }
        ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
            for b in bindings {
                collect_expr_callees(&b.init, cur_mod, out);
            }
            collect_expr_callees(body, cur_mod, out);
        }
        ExprKind::If {
            cond,
            then_br,
            else_br,
        } => {
            collect_expr_callees(cond, cur_mod, out);
            collect_expr_callees(then_br, cur_mod, out);
            collect_expr_callees(else_br, cur_mod, out);
        }
        ExprKind::Begin(es) | ExprKind::ArrayMake(es) => {
            for x in es {
                collect_expr_callees(x, cur_mod, out);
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
            collect_expr_callees(x, cur_mod, out);
        }
        ExprKind::Prim { args, .. }
        | ExprKind::Recur { args, .. }
        | ExprKind::Perform { args, .. }
        | ExprKind::StructMake {
            field_exprs: args, ..
        }
        | ExprKind::UnionMake {
            field_exprs: args, ..
        }
        | ExprKind::ViewYield { args, .. } => {
            for a in args {
                collect_expr_callees(a, cur_mod, out);
            }
        }
        ExprKind::StructMakeNamed { named_fields, .. } => {
            for (_, v) in named_fields {
                collect_expr_callees(v, cur_mod, out);
            }
        }
        ExprKind::LetElse { target, body, else_br, .. } => {
            collect_expr_callees(target, cur_mod, out);
            collect_expr_callees(body, cur_mod, out);
            collect_expr_callees(else_br, cur_mod, out);
        }
        ExprKind::Try(inner) | ExprKind::TryOr { expr: inner, .. } => {
            collect_expr_callees(inner, cur_mod, out);
        }
        ExprKind::SetField { target, val, .. } => {
            collect_expr_callees(target, cur_mod, out);
            collect_expr_callees(val, cur_mod, out);
        }
        ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
            collect_expr_callees(target, cur_mod, out);
            collect_expr_callees(index, cur_mod, out);
        }
        ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
            collect_expr_callees(target, cur_mod, out);
            collect_expr_callees(index, cur_mod, out);
            collect_expr_callees(val, cur_mod, out);
        }
        ExprKind::Match { target, arms, .. } => {
            collect_expr_callees(target, cur_mod, out);
            for arm in arms {
                collect_expr_callees(&arm.body, cur_mod, out);
            }
        }
        ExprKind::Switch {
            target,
            arms,
            default,
        } => {
            collect_expr_callees(target, cur_mod, out);
            for arm in arms {
                collect_expr_callees(&arm.body, cur_mod, out);
            }
            collect_expr_callees(default, cur_mod, out);
        }
        ExprKind::LetView { view, body, .. } => {
            collect_view_callees(view, cur_mod, out);
            collect_expr_callees(body, cur_mod, out);
        }
        ExprKind::ViewJoin {
            view_body,
            cont_body,
            ..
        } => {
            collect_expr_callees(view_body, cur_mod, out);
            collect_expr_callees(cont_body, cur_mod, out);
        }
        ExprKind::ForIndex { bound, body, .. } => {
            collect_expr_callees(bound, cur_mod, out);
            collect_expr_callees(body, cur_mod, out);
        }
        ExprKind::Handle { body, clauses } => {
            collect_expr_callees(body, cur_mod, out);
            for cl in clauses {
                collect_expr_callees(&cl.body, cur_mod, out);
            }
        }
        ExprKind::Defer { cleanup, body } => {
            collect_expr_callees(cleanup, cur_mod, out);
            collect_expr_callees(body, cur_mod, out);
        }
        ExprKind::DestructStruct { target, body, .. } => {
            collect_expr_callees(target, cur_mod, out);
            collect_expr_callees(body, cur_mod, out);
        }
        ExprKind::ActorSpawn { actor_ref, inits } => {
            out.insert(resolve_kref_pair(actor_ref, cur_mod));
            for a in inits {
                collect_expr_callees(a, cur_mod, out);
            }
        }
        ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
            collect_expr_callees(actor, cur_mod, out);
            for a in args {
                collect_expr_callees(a, cur_mod, out);
            }
        }
        ExprKind::Var { top_ref: None, .. }
        | ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Unit
        | ExprKind::Assert(_)
        | ExprKind::SizeOf(_)
        | ExprKind::StaticRef { .. }
        | ExprKind::TlsGet { .. } => {}
    }
}

fn collect_view_callees(v: &ViewExpr, cur_mod: &str, out: &mut BTreeSet<(String, String)>) {
    match v {
        ViewExpr::Field(t, _)
        | ViewExpr::ArraySlice(t)
        | ViewExpr::BoxDeref(t)
        | ViewExpr::SharedDeref(t)
        | ViewExpr::InDeref(t)
        | ViewExpr::MaybeUninitDeref(t)
        | ViewExpr::Alias(t) => collect_expr_callees(t, cur_mod, out),
        ViewExpr::SliceAt(a, b) | ViewExpr::SplitAt(a, b) => {
            collect_expr_callees(a, cur_mod, out);
            collect_expr_callees(b, cur_mod, out);
        }
        ViewExpr::SubSlice(a, b, c) => {
            collect_expr_callees(a, cur_mod, out);
            collect_expr_callees(b, cur_mod, out);
            collect_expr_callees(c, cur_mod, out);
        }
        ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => {}
    }
}

pub fn build_call_graph(arts: &[ModuleArtifact]) -> CallGraph {
    let mut cg = CallGraph::default();
    let mut add_edges = |caller: (String, String), targets: BTreeSet<(String, String)>| {
        for t in &targets {
            cg.callers.entry(t.clone()).or_default().insert(caller.clone());
        }
        cg.callees.entry(caller).or_default().extend(targets);
    };

    for art in arts {
        let mp = art.mod_path.as_str();
        for f in &art.fns {
            let mut ts = BTreeSet::new();
            collect_expr_callees(&f.body, mp, &mut ts);
            add_edges((art.mod_path.clone(), f.name.clone()), ts);
        }
        for ex in &art.exports_c {
            let mut ts = BTreeSet::new();
            collect_expr_callees(&ex.body, mp, &mut ts);
            add_edges((art.mod_path.clone(), ex.name.clone()), ts);
        }
        for t in &art.tests {
            let mut ts = BTreeSet::new();
            collect_expr_callees(&t.body, mp, &mut ts);
            add_edges((art.mod_path.clone(), t.name.clone()), ts);
        }
        for c in &art.consts {
            let mut ts = BTreeSet::new();
            collect_expr_callees(&c.init, mp, &mut ts);
            add_edges((art.mod_path.clone(), c.name.clone()), ts);
        }
        for g in &art.globals {
            if let Some(ref init) = g.init {
                let mut ts = BTreeSet::new();
                collect_expr_callees(init, mp, &mut ts);
                add_edges((art.mod_path.clone(), g.name.clone()), ts);
            }
        }
        for dt in &art.dispatch_tables {
            let mut ts = BTreeSet::new();
            for e in &dt.entries {
                ts.insert(resolve_kref_pair(e, mp));
            }
            add_edges((art.mod_path.clone(), dt.name.clone()), ts);
        }
        for s in &art.structs {
            if let Some(ref drop_fn) = s.drop_fn {
                let mut ts = BTreeSet::new();
                ts.insert(resolve_kref_pair(drop_fn, mp));
                add_edges((art.mod_path.clone(), s.name.clone()), ts);
            }
        }
        for a in &art.actors {
            let mut ts = BTreeSet::new();
            for h in &a.handlers {
                collect_expr_callees(&h.body, mp, &mut ts);
            }
            add_edges((art.mod_path.clone(), a.name.clone()), ts);
        }
    }
    cg
}

// ============================================================================
// Layout Helpers for Structs & Unions
// ============================================================================

pub fn collect_layout_tables(
    arts: &[ModuleArtifact],
) -> (HashMap<KRef, DStruct>, HashMap<KRef, DUnion>) {
    let mut structs = HashMap::new();
    let mut unions = HashMap::new();
    for art in arts {
        for s in &art.structs {
            structs.insert(KRef::qualified(&art.mod_path, &s.name), s.clone());
        }
        for u in &art.unions {
            unions.insert(KRef::qualified(&art.mod_path, &u.name), u.clone());
        }
    }
    (structs, unions)
}

pub fn struct_layout_json(
    mod_path: &str,
    st: &DStruct,
    lenv: &LayoutEnv<'_>,
) -> Json {
    let kref = KRef::qualified(mod_path, &st.name);
    let ty = Type::Struct(kref.clone(), Vec::new());
    let layout_kind = match st.layout {
        StructLayoutKind::C => "c",
        StructLayoutKind::Packed => "packed",
        StructLayoutKind::Opaque => "opaque",
        StructLayoutKind::Union => "union",
    };

    let mut fields = vec![
        ("layout", Json::str(layout_kind)),
        ("send", Json::Bool(st.send)),
        ("static_zero", Json::Bool(st.static_zero)),
        (
            "drop",
            st.drop_fn
                .as_ref()
                .map(|d| Json::str(d.name.as_str()))
                .unwrap_or(Json::Null),
        ),
        (
            "invariant",
            st.invariant
                .as_ref()
                .map(|p| Json::str(p.to_string()))
                .unwrap_or(Json::Null),
        ),
    ];

    if st.forall.is_empty() {
        if let Ok(info) = lenv.struct_layout(&kref, &[]) {
            fields.push(("size", Json::Int(info.size as i64)));
            fields.push(("align", Json::Int(info.align as i64)));
            fields.push(("sendable", Json::Bool(lenv.is_sendable(&ty))));
            fields.push(("needs_drop", Json::Bool(lenv.needs_drop(&ty))));
            let f_arr: Vec<Json> = st
                .fields
                .iter()
                .map(|f| {
                    let off = info.field_offsets.get(&f.name).copied().unwrap_or(0);
                    let fsz = lenv.type_size(&f.ty).ok();
                    let fal = lenv.type_align(&f.ty).ok();
                    Json::obj(vec![
                        ("name", Json::str(f.name.as_str())),
                        ("type", Json::str(f.ty.to_string())),
                        ("offset", Json::Int(off as i64)),
                        (
                            "size",
                            fsz.map(|n| Json::Int(n as i64)).unwrap_or(Json::Null),
                        ),
                        (
                            "align",
                            fal.map(|n| Json::Int(n as i64)).unwrap_or(Json::Null),
                        ),
                    ])
                })
                .collect();
            fields.push(("fields", Json::arr(f_arr)));
        }
    } else {
        fields.push(("generic", Json::Bool(true)));
        fields.push((
            "forall",
            Json::arr(st.forall.iter().map(|v| Json::str(v.as_str())).collect()),
        ));
        let f_arr: Vec<Json> = st
            .fields
            .iter()
            .map(|f| {
                Json::obj(vec![
                    ("name", Json::str(f.name.as_str())),
                    ("type", Json::str(f.ty.to_string())),
                ])
            })
            .collect();
        fields.push(("fields", Json::arr(f_arr)));
    }
    Json::obj(fields)
}

pub fn union_layout_json(
    mod_path: &str,
    u: &DUnion,
    lenv: &LayoutEnv<'_>,
) -> Json {
    let kref = KRef::qualified(mod_path, &u.name);
    let ty = Type::Union(kref.clone(), Vec::new());
    let mut fields = Vec::new();
    if u.forall.is_empty() {
        if let Ok(info) = lenv.union_layout(&kref, &[]) {
            fields.push(("size", Json::Int(info.size as i64)));
            fields.push(("align", Json::Int(info.align as i64)));
            fields.push(("tag_size", Json::Int(info.tag_size as i64)));
            fields.push(("payload_offset", Json::Int(info.payload_offset as i64)));
            fields.push(("niche_optimized", Json::Bool(info.niche.is_some())));
            fields.push(("sendable", Json::Bool(lenv.is_sendable(&ty))));
            fields.push(("needs_drop", Json::Bool(lenv.needs_drop(&ty))));
            let vars_json: Vec<Json> = info
                .variants
                .iter()
                .zip(u.variants.iter())
                .map(|(vl, dv)| {
                    let fs: Vec<Json> = dv
                        .fields
                        .iter()
                        .map(|f| {
                            let off = vl.field_offsets.get(&f.name).copied().unwrap_or(0);
                            Json::obj(vec![
                                ("name", Json::str(f.name.as_str())),
                                ("type", Json::str(f.ty.to_string())),
                                ("offset", Json::Int((info.payload_offset + off) as i64)),
                            ])
                        })
                        .collect();
                    Json::obj(vec![
                        ("tag", Json::str(vl.tag.as_str())),
                        ("index", Json::Int(vl.index as i64)),
                        ("size", Json::Int(vl.size as i64)),
                        ("align", Json::Int(vl.align as i64)),
                        ("fields", Json::arr(fs)),
                    ])
                })
                .collect();
            fields.push(("variants", Json::arr(vars_json)));
        }
    } else {
        fields.push(("generic", Json::Bool(true)));
        fields.push((
            "forall",
            Json::arr(u.forall.iter().map(|v| Json::str(v.as_str())).collect()),
        ));
        let vars_json: Vec<Json> = u
            .variants
            .iter()
            .map(|dv| {
                let fs: Vec<Json> = dv
                    .fields
                    .iter()
                    .map(|f| {
                        Json::obj(vec![
                            ("name", Json::str(f.name.as_str())),
                            ("type", Json::str(f.ty.to_string())),
                        ])
                    })
                    .collect();
                Json::obj(vec![
                    ("tag", Json::str(dv.tag.as_str())),
                    ("fields", Json::arr(fs)),
                ])
            })
            .collect();
        fields.push(("variants", Json::arr(vars_json)));
    }
    Json::obj(fields)
}

pub fn format_struct_layout_text(mod_path: &str, st: &DStruct, lenv: &LayoutEnv<'_>) -> String {
    let kref = KRef::qualified(mod_path, &st.name);
    let ty = Type::Struct(kref.clone(), Vec::new());
    let mut out = String::new();
    let layout_kind = match st.layout {
        StructLayoutKind::C => "c",
        StructLayoutKind::Packed => "packed",
        StructLayoutKind::Opaque => "opaque",
        StructLayoutKind::Union => "union",
    };
    if st.forall.is_empty() {
        if let Ok(info) = lenv.struct_layout(&kref, &[]) {
            out.push_str(&format!(
                "  layout: {} | size: {} bytes | align: {} | send: {} | needs-drop: {}",
                layout_kind,
                info.size,
                info.align,
                lenv.is_sendable(&ty),
                lenv.needs_drop(&ty)
            ));
            if let Some(ref d) = st.drop_fn {
                out.push_str(&format!(" | #:drop {}", d.name));
            }
            out.push('\n');
            if let Some(ref inv) = st.invariant {
                out.push_str(&format!("  #:invariant {}\n", inv));
            }
            for f in &st.fields {
                let off = info.field_offsets.get(&f.name).copied().unwrap_or(0);
                let sz_str = lenv
                    .type_size(&f.ty)
                    .map(|n| format!(" ({} B)", n))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "    +{:<4} {} : {}{}\n",
                    off, f.name, f.ty, sz_str
                ));
            }
        }
    } else {
        out.push_str(&format!(
            "  layout: {} | generic forall ({}) | send-attr: {}",
            layout_kind,
            st.forall.join(" "),
            st.send
        ));
        if let Some(ref d) = st.drop_fn {
            out.push_str(&format!(" | #:drop {}", d.name));
        }
        out.push('\n');
        if let Some(ref inv) = st.invariant {
            out.push_str(&format!("  #:invariant {}\n", inv));
        }
        for f in &st.fields {
            out.push_str(&format!("    {} : {}\n", f.name, f.ty));
        }
    }
    out
}

pub fn format_union_layout_text(mod_path: &str, u: &DUnion, lenv: &LayoutEnv<'_>) -> String {
    let kref = KRef::qualified(mod_path, &u.name);
    let ty = Type::Union(kref.clone(), Vec::new());
    let mut out = String::new();
    if u.forall.is_empty() {
        if let Ok(info) = lenv.union_layout(&kref, &[]) {
            out.push_str(&format!(
                "  size: {} bytes | align: {} | tag: {} B | payload-offset: {} | niche: {} | send: {} | needs-drop: {}\n",
                info.size,
                info.align,
                info.tag_size,
                info.payload_offset,
                info.niche.is_some(),
                lenv.is_sendable(&ty),
                lenv.needs_drop(&ty)
            ));
            for (vl, dv) in info.variants.iter().zip(u.variants.iter()) {
                let fs: Vec<String> = dv
                    .fields
                    .iter()
                    .map(|f| {
                        let off = vl.field_offsets.get(&f.name).copied().unwrap_or(0);
                        format!("+{} {}:{}", info.payload_offset + off, f.name, f.ty)
                    })
                    .collect();
                if fs.is_empty() {
                    out.push_str(&format!("    [{}] ({})\n", vl.index, vl.tag));
                } else {
                    out.push_str(&format!("    [{}] ({} {})\n", vl.index, vl.tag, fs.join(", ")));
                }
            }
        }
    } else {
        out.push_str(&format!("  generic forall ({})\n", u.forall.join(" ")));
        for (idx, dv) in u.variants.iter().enumerate() {
            let fs: Vec<String> = dv
                .fields
                .iter()
                .map(|f| format!("{}:{}", f.name, f.ty))
                .collect();
            if fs.is_empty() {
                out.push_str(&format!("    [{}] ({})\n", idx, dv.tag));
            } else {
                out.push_str(&format!("    [{}] ({} {})\n", idx, dv.tag, fs.join(", ")));
            }
        }
    }
    out
}

fn rel_display(path: &str, root: &Path) -> String {
    let p = Path::new(path);
    let root_canon = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    p.strip_prefix(&root_canon)
        .or_else(|_| p.strip_prefix(root))
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/")
}

fn format_call_target(target: &(String, String), root_mod: &str, repo_root: &Path) -> String {
    if target.0 == root_mod {
        target.1.clone()
    } else {
        format!("{}::{}", rel_display(&target.0, repo_root), target.1)
    }
}

fn resolve_proof_cache_for_inspect(entry: &Path, enabled: bool) -> Option<PathBuf> {
    if !enabled {
        return None;
    }
    if let Ok(env_dir) = std::env::var("BEDROCK_PROOF_CACHE_DIR") {
        let s = env_dir.trim();
        let lower = s.to_ascii_lowercase();
        if matches!(lower.as_str(), "none" | "off" | "0") {
            return None;
        }
        if !s.is_empty() {
            return Some(PathBuf::from(s));
        }
    }
    let root = find_repo_root(entry);
    Some(root.join(".bedrock-proof-cache"))
}

// ============================================================================
// `bedrockc show <file.rkt> [<symbol>] [--layout] [--proofs] [--calls] [--json]`
// ============================================================================

pub fn run_show_cli(args: &[String]) -> Result<(), String> {
    let mut show_layout = false;
    let mut show_proofs = false;
    let mut show_calls = false;
    let mut json_mode = false;
    let mut use_cache = true;
    let mut positional: Vec<String> = Vec::new();

    for arg in args {
        match arg.as_str() {
            "--layout" => show_layout = true,
            "--proofs" => show_proofs = true,
            "--calls" => show_calls = true,
            "--json" => json_mode = true,
            "--no-cache" => use_cache = false,
            "-h" | "--help" => {
                println!(
                    "Usage: bedrockc show <file.rkt> [<symbol>] [--layout] [--proofs] [--calls] [--json] [--no-cache]"
                );
                return Ok(());
            }
            other if other.starts_with('-') => {
                return Err(format!("show: unknown option `{}`", other));
            }
            pos => positional.push(pos.to_string()),
        }
    }

    if positional.is_empty() {
        return Err("show: expected <file.rkt> [<symbol>]".to_string());
    }
    if positional.len() > 2 {
        return Err(format!(
            "show: expected at most 2 positional arguments (<file.rkt> [<symbol>]), got {}",
            positional.len()
        ));
    }

    let entry = PathBuf::from(&positional[0]);
    let sym_filter = positional.get(1).map(|s| s.as_str());
    let repo_root = find_repo_root(&entry);

    let check_opts = CheckOptions {
        proof_cache_dir: resolve_proof_cache_for_inspect(&entry, use_cache),
        use_expand_cache: use_cache,
        checked_mode: false,
        rlimit: 5_000_000,
    };
    let empty = HashMap::new();
    let (entry_mod_path, _mods, arts, _timings) =
        check_program_full(&entry, &empty, &check_opts, None)?;
    let root_art = arts
        .iter()
        .find(|a| a.mod_path == entry_mod_path)
        .ok_or_else(|| format!("show: root module `{}` not found", entry_mod_path))?;

    let (all_structs, all_unions) = collect_layout_tables(&arts);
    let lcache = LayoutCache::default();
    let lenv = LayoutEnv {
        structs: (&all_structs).into(),
        unions: (&all_unions).into(),
        ptr_size: std::mem::size_of::<usize>(),
        cache: Some(&lcache),
    };
    let cg = build_call_graph(&arts);

    if let Some(sym) = sym_filter {
        show_single_symbol(
            root_art,
            &arts,
            sym,
            &lenv,
            &cg,
            &repo_root,
            show_layout,
            show_proofs,
            show_calls,
            json_mode,
        )
    } else {
        show_file_overview(
            root_art,
            &lenv,
            &cg,
            &repo_root,
            show_layout,
            show_proofs,
            show_calls,
            json_mode,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn show_file_overview(
    art: &ModuleArtifact,
    lenv: &LayoutEnv<'_>,
    cg: &CallGraph,
    repo_root: &Path,
    show_layout: bool,
    show_proofs: bool,
    show_calls: bool,
    json_mode: bool,
) -> Result<(), String> {
    let mut decls_json: Vec<Json> = Vec::new();
    let mut lines: Vec<String> = Vec::new();

    let rel = rel_display(&art.mod_path, repo_root);
    lines.push(format!("Module: {}", rel));
    if let Some(ref pkg) = art.pkg_name {
        lines.push(format!("Package: {}", pkg));
    }
    if !art.imports.is_empty() {
        let imps: Vec<String> = art
            .imports
            .iter()
            .map(|i| rel_display(i, repo_root))
            .collect();
        lines.push(format!("Imports ({}): {}", imps.len(), imps.join(", ")));
    }
    if art.provide_all {
        lines.push("Provides: (all-defined-out)".to_string());
    } else if !art.provides.is_empty() {
        lines.push(format!(
            "Provides ({}): {}",
            art.provides.len(),
            art.provides.join(", ")
        ));
    }
    let mod_proofs = ProofSummary::from_art_all(art);
    if show_proofs || mod_proofs.total > 0 {
        lines.push(format!("Proofs: {}", mod_proofs.summary_line()));
    }
    lines.push(String::new());

    for s in &art.structs {
        let sig = format_struct_sig(s);
        lines.push(format!("  [struct]  L{:<4} {}", s.loc.line, sig));
        if show_layout {
            lines.push(format_struct_layout_text(&art.mod_path, s, lenv).trim_end().to_string());
        }
        let mut fields = vec![
            ("kind", Json::str("struct")),
            ("name", Json::str(s.name.as_str())),
            ("line", Json::Int(s.loc.line as i64)),
            ("signature", Json::str(sig)),
        ];
        if show_layout {
            fields.push(("layout", struct_layout_json(&art.mod_path, s, lenv)));
        }
        decls_json.push(Json::obj(fields));
    }

    for u in &art.unions {
        let sig = format_union_sig(u);
        lines.push(format!("  [union]   L{:<4} {}", u.loc.line, sig));
        if show_layout {
            lines.push(format_union_layout_text(&art.mod_path, u, lenv).trim_end().to_string());
        }
        let mut fields = vec![
            ("kind", Json::str("union")),
            ("name", Json::str(u.name.as_str())),
            ("line", Json::Int(u.loc.line as i64)),
            ("signature", Json::str(sig)),
        ];
        if show_layout {
            fields.push(("layout", union_layout_json(&art.mod_path, u, lenv)));
        }
        decls_json.push(Json::obj(fields));
    }

    for e in &art.effects {
        let sig = format_effect_sig(e);
        lines.push(format!("  [effect]  L{:<4} {}", e.loc.line, sig));
        decls_json.push(Json::obj(vec![
            ("kind", Json::str("effect")),
            ("name", Json::str(e.name.as_str())),
            ("line", Json::Int(e.loc.line as i64)),
            ("signature", Json::str(sig)),
        ]));
    }

    for c in &art.consts {
        let sig = format_const_sig(c);
        lines.push(format!("  [const]   L{:<4} {}", c.loc.line, sig));
        decls_json.push(Json::obj(vec![
            ("kind", Json::str("const")),
            ("name", Json::str(c.name.as_str())),
            ("line", Json::Int(c.loc.line as i64)),
            ("signature", Json::str(sig)),
        ]));
    }

    for g in &art.globals {
        let sig = format_global_sig(g);
        lines.push(format!("  [global]  L{:<4} {}", g.loc.line, sig));
        decls_json.push(Json::obj(vec![
            ("kind", Json::str("global")),
            ("name", Json::str(g.name.as_str())),
            ("line", Json::Int(g.loc.line as i64)),
            ("signature", Json::str(sig)),
        ]));
    }

    for dt in &art.dispatch_tables {
        let sig = format_dispatch_table_sig(dt);
        lines.push(format!("  [table]   L{:<4} {}", dt.loc.line, sig));
        decls_json.push(Json::obj(vec![
            ("kind", Json::str("dispatch-table")),
            ("name", Json::str(dt.name.as_str())),
            ("line", Json::Int(dt.loc.line as i64)),
            ("signature", Json::str(sig)),
        ]));
    }

    for a in &art.actors {
        let sig = format_actor_sig(a);
        lines.push(format!("  [actor]   L{:<4} {}", a.loc.line, sig));
        decls_json.push(Json::obj(vec![
            ("kind", Json::str("actor")),
            ("name", Json::str(a.name.as_str())),
            ("line", Json::Int(a.loc.line as i64)),
            ("signature", Json::str(sig)),
        ]));
    }

    for ic in &art.imports_c {
        let sig = format_import_c_sig(ic);
        lines.push(format!("  [import-c] L{:<3} {}", ic.loc.line, sig));
        decls_json.push(Json::obj(vec![
            ("kind", Json::str("import-c")),
            ("name", Json::str(ic.name.as_str())),
            ("line", Json::Int(ic.loc.line as i64)),
            ("signature", Json::str(sig)),
        ]));
    }

    for f in &art.fns {
        let kind = if f.view_sig().is_some() { "view" } else { "fn" };
        let sig = format_fn_sig(f);
        lines.push(format!("  [{:<8}] L{:<3} {}", kind, f.loc.line, sig));
        let ps = ProofSummary::from_art_fn(art, &f.name);
        if show_proofs && ps.total > 0 {
            lines.push(format!("    proofs: {}", ps.summary_line()));
        }
        let key = (art.mod_path.clone(), f.name.clone());
        let callees_v: Vec<String> = cg
            .callees
            .get(&key)
            .map(|s| {
                s.iter()
                    .map(|t| format_call_target(t, &art.mod_path, repo_root))
                    .collect()
            })
            .unwrap_or_default();
        let callers_v: Vec<String> = cg
            .callers
            .get(&key)
            .map(|s| {
                s.iter()
                    .map(|t| format_call_target(t, &art.mod_path, repo_root))
                    .collect()
            })
            .unwrap_or_default();
        if show_calls {
            if !callees_v.is_empty() {
                lines.push(format!("    callees: {}", callees_v.join(", ")));
            }
            if !callers_v.is_empty() {
                lines.push(format!("    callers: {}", callers_v.join(", ")));
            }
        }
        let mut fields = vec![
            ("kind", Json::str(kind)),
            ("name", Json::str(f.name.as_str())),
            ("line", Json::Int(f.loc.line as i64)),
            ("signature", Json::str(sig)),
            (
                "effects",
                Json::arr(
                    f.effects
                        .iter()
                        .map(|e| Json::str(e.name.as_str()))
                        .collect(),
                ),
            ),
        ];
        if show_proofs {
            fields.push(("proofs", ps.to_json(false)));
        }
        if show_calls {
            fields.push((
                "callees",
                Json::arr(callees_v.iter().map(|c| Json::str(c.as_str())).collect()),
            ));
            fields.push((
                "callers",
                Json::arr(callers_v.iter().map(|c| Json::str(c.as_str())).collect()),
            ));
        }
        decls_json.push(Json::obj(fields));
    }

    for ex in &art.exports_c {
        let sig = format_export_c_sig(ex);
        lines.push(format!("  [export-c] L{:<3} {}", ex.loc.line, sig));
        let ps = ProofSummary::from_art_fn(art, &ex.name);
        if show_proofs && ps.total > 0 {
            lines.push(format!("    proofs: {}", ps.summary_line()));
        }
        let key = (art.mod_path.clone(), ex.name.clone());
        let callees_v: Vec<String> = cg
            .callees
            .get(&key)
            .map(|s| {
                s.iter()
                    .map(|t| format_call_target(t, &art.mod_path, repo_root))
                    .collect()
            })
            .unwrap_or_default();
        let callers_v: Vec<String> = cg
            .callers
            .get(&key)
            .map(|s| {
                s.iter()
                    .map(|t| format_call_target(t, &art.mod_path, repo_root))
                    .collect()
            })
            .unwrap_or_default();
        if show_calls && !callees_v.is_empty() {
            lines.push(format!("    callees: {}", callees_v.join(", ")));
        }
        let mut fields = vec![
            ("kind", Json::str("export-c")),
            ("name", Json::str(ex.name.as_str())),
            ("line", Json::Int(ex.loc.line as i64)),
            ("signature", Json::str(sig)),
        ];
        if show_proofs {
            fields.push(("proofs", ps.to_json(false)));
        }
        if show_calls {
            fields.push((
                "callees",
                Json::arr(callees_v.iter().map(|c| Json::str(c.as_str())).collect()),
            ));
            fields.push((
                "callers",
                Json::arr(callers_v.iter().map(|c| Json::str(c.as_str())).collect()),
            ));
        }
        decls_json.push(Json::obj(fields));
    }

    for t in &art.tests {
        let head = if t.deterministic { "define-dst" } else { "define-test" };
        let tag = if t.deterministic { "[dst] " } else { "[test]" };
        lines.push(format!("  {}    L{:<4} ({} {})", tag, t.loc.line, head, t.name));
        decls_json.push(Json::obj(vec![
            ("kind", Json::str("test")),
            ("name", Json::str(t.name.as_str())),
            ("deterministic", Json::Bool(t.deterministic)),
            ("line", Json::Int(t.loc.line as i64)),
            ("signature", Json::str(format!("({} {})", head, t.name))),
        ]));
    }

    if json_mode {
        let out = Json::obj(vec![
            ("ok", Json::Bool(true)),
            ("module", Json::str(rel)),
            (
                "package",
                art.pkg_name
                    .as_ref()
                    .map(|p| Json::str(p.as_str()))
                    .unwrap_or(Json::Null),
            ),
            (
                "imports",
                Json::arr(
                    art.imports
                        .iter()
                        .map(|i| Json::str(rel_display(i, repo_root)))
                        .collect(),
                ),
            ),
            ("provide_all", Json::Bool(art.provide_all)),
            (
                "provides",
                Json::arr(art.provides.iter().map(|p| Json::str(p.as_str())).collect()),
            ),
            ("proofs", mod_proofs.to_json(false)),
            ("declarations", Json::arr(decls_json)),
            ("diagnostics", Json::arr(Vec::new())),
        ]);
        println!("{}", out.to_string_pretty());
    } else {
        println!("{}", lines.join("\n"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn show_single_symbol(
    root_art: &ModuleArtifact,
    all_arts: &[ModuleArtifact],
    sym: &str,
    lenv: &LayoutEnv<'_>,
    cg: &CallGraph,
    repo_root: &Path,
    show_layout: bool,
    show_proofs: bool,
    show_calls: bool,
    json_mode: bool,
) -> Result<(), String> {
    let any_section_flag = show_layout || show_proofs || show_calls;
    let inc_layout = !any_section_flag || show_layout;
    let inc_proofs = !any_section_flag || show_proofs;
    let inc_calls = !any_section_flag || show_calls;

    // Prefer root_art, fallback to imported artifacts.
    let ordered: Vec<&ModuleArtifact> = std::iter::once(root_art)
        .chain(all_arts.iter().filter(|a| a.mod_path != root_art.mod_path))
        .collect();

    for art in ordered {
        let rel = rel_display(&art.mod_path, repo_root);
        let key = (art.mod_path.clone(), sym.to_string());
        let callees: Vec<String> = cg
            .callees
            .get(&key)
            .map(|s| {
                s.iter()
                    .map(|t| format_call_target(t, &art.mod_path, repo_root))
                    .collect()
            })
            .unwrap_or_default();
        let callers: Vec<String> = cg
            .callers
            .get(&key)
            .map(|s| {
                s.iter()
                    .map(|t| format_call_target(t, &art.mod_path, repo_root))
                    .collect()
            })
            .unwrap_or_default();

        if let Some(f) = art.fns.iter().find(|f| f.name == sym) {
            let kind = if f.view_sig().is_some() { "view" } else { "fn" };
            let sig = format_fn_sig(f);
            let ps = ProofSummary::from_art_fn(art, &f.name);
            let attrs_list = format_fn_attrs(&f.attrs);
            if json_mode {
                let out = Json::obj(vec![
                    ("ok", Json::Bool(true)),
                    ("kind", Json::str(kind)),
                    ("name", Json::str(f.name.as_str())),
                    ("module", Json::str(rel)),
                    ("line", Json::Int(f.loc.line as i64)),
                    ("col", Json::Int(f.loc.col as i64)),
                    ("signature", Json::str(sig)),
                    (
                        "forall",
                        Json::arr(f.forall.iter().map(|v| Json::str(v.as_str())).collect()),
                    ),
                    (
                        "regions",
                        Json::arr(f.regions.iter().map(|v| Json::str(v.as_str())).collect()),
                    ),
                    (
                        "ghosts",
                        Json::arr(
                            f.ghosts
                                .iter()
                                .map(|g| {
                                    Json::obj(vec![
                                        ("name", Json::str(g.name.as_str())),
                                        ("type", Json::str(g.ty.to_string())),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (
                        "params",
                        Json::arr(
                            f.params
                                .iter()
                                .map(|p| {
                                    Json::obj(vec![
                                        ("name", Json::str(p.name.as_str())),
                                        ("mode", Json::str(format!("{:?}", p.mode).to_ascii_lowercase())),
                                        ("type", Json::str(p.ty.to_string())),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    ("ret_ty", Json::str(f.ret_ty.to_string())),
                    (
                        "effects",
                        Json::arr(
                            f.effects
                                .iter()
                                .map(|e| Json::str(e.name.as_str()))
                                .collect(),
                        ),
                    ),
                    (
                        "requires",
                        Json::arr(f.requires.iter().map(|r| Json::str(r.to_string())).collect()),
                    ),
                    (
                        "ensures",
                        Json::arr(f.ensures.iter().map(|r| Json::str(r.to_string())).collect()),
                    ),
                    ("attrs", format_fn_attrs_json(&f.attrs)),
                    ("proofs", ps.to_json(true)),
                    (
                        "calls",
                        Json::obj(vec![
                            (
                                "callees",
                                Json::arr(callees.iter().map(|c| Json::str(c.as_str())).collect()),
                            ),
                            (
                                "callers",
                                Json::arr(callers.iter().map(|c| Json::str(c.as_str())).collect()),
                            ),
                        ]),
                    ),
                    ("diagnostics", Json::arr(Vec::new())),
                ]);
                println!("{}", out.to_string_pretty());
            } else {
                println!("{} `{}` ({}:{}:{})", kind, f.name, rel, f.loc.line, f.loc.col);
                println!("  signature: {}", sig);
                if !f.effects.is_empty() {
                    let es: Vec<&str> = f.effects.iter().map(|e| e.name.as_str()).collect();
                    println!("  #:effects ({})", es.join(" "));
                }
                for req in &f.requires {
                    println!("  #:requires {}", req);
                }
                for ens in &f.ensures {
                    println!("  #:ensures {}", ens);
                }
                if !attrs_list.is_empty() {
                    println!("  attrs: {}", attrs_list.join(" "));
                }
                if inc_proofs {
                    println!("  proofs: {}", ps.summary_line());
                    for o in &ps.items {
                        println!(
                            "    - [{}]{} L{}: {} :: {} ({:.2} ms)",
                            o.tier.as_str(),
                            if o.deferred { " [deferred]" } else { "" },
                            o.loc.line,
                            o.reason,
                            o.goal,
                            o.z3_ms
                        );
                    }
                }
                if inc_calls {
                    println!(
                        "  callees ({}): {}",
                        callees.len(),
                        if callees.is_empty() {
                            "<none>".to_string()
                        } else {
                            callees.join(", ")
                        }
                    );
                    println!(
                        "  callers ({}): {}",
                        callers.len(),
                        if callers.is_empty() {
                            "<none>".to_string()
                        } else {
                            callers.join(", ")
                        }
                    );
                }
            }
            return Ok(());
        }

        if let Some(ex) = art.exports_c.iter().find(|f| f.name == sym) {
            let sig = format_export_c_sig(ex);
            let ps = ProofSummary::from_art_fn(art, &ex.name);
            let attrs_list = format_fn_attrs(&ex.attrs);
            if json_mode {
                let out = Json::obj(vec![
                    ("ok", Json::Bool(true)),
                    ("kind", Json::str("export-c")),
                    ("name", Json::str(ex.name.as_str())),
                    ("module", Json::str(rel)),
                    ("line", Json::Int(ex.loc.line as i64)),
                    ("col", Json::Int(ex.loc.col as i64)),
                    ("signature", Json::str(sig)),
                    (
                        "params",
                        Json::arr(
                            ex.params
                                .iter()
                                .map(|p| {
                                    Json::obj(vec![
                                        ("name", Json::str(p.name.as_str())),
                                        ("mode", Json::str(format!("{:?}", p.mode).to_ascii_lowercase())),
                                        ("type", Json::str(p.ty.to_string())),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    ("ret_ty", Json::str(ex.ret_ty.to_string())),
                    ("attrs", format_fn_attrs_json(&ex.attrs)),
                    ("proofs", ps.to_json(true)),
                    (
                        "calls",
                        Json::obj(vec![
                            (
                                "callees",
                                Json::arr(callees.iter().map(|c| Json::str(c.as_str())).collect()),
                            ),
                            (
                                "callers",
                                Json::arr(callers.iter().map(|c| Json::str(c.as_str())).collect()),
                            ),
                        ]),
                    ),
                    ("diagnostics", Json::arr(Vec::new())),
                ]);
                println!("{}", out.to_string_pretty());
            } else {
                println!(
                    "export-c `{}` ({}:{}:{})",
                    ex.name, rel, ex.loc.line, ex.loc.col
                );
                println!("  signature: {}", sig);
                if !attrs_list.is_empty() {
                    println!("  attrs: {}", attrs_list.join(" "));
                }
                if inc_proofs {
                    println!("  proofs: {}", ps.summary_line());
                    for o in &ps.items {
                        println!(
                            "    - [{}]{} L{}: {} :: {} ({:.2} ms)",
                            o.tier.as_str(),
                            if o.deferred { " [deferred]" } else { "" },
                            o.loc.line,
                            o.reason,
                            o.goal,
                            o.z3_ms
                        );
                    }
                }
                if inc_calls {
                    println!(
                        "  callees ({}): {}",
                        callees.len(),
                        if callees.is_empty() {
                            "<none>".to_string()
                        } else {
                            callees.join(", ")
                        }
                    );
                    println!(
                        "  callers ({}): {}",
                        callers.len(),
                        if callers.is_empty() {
                            "<none>".to_string()
                        } else {
                            callers.join(", ")
                        }
                    );
                }
            }
            return Ok(());
        }

        if let Some(st) = art.structs.iter().find(|s| s.name == sym) {
            let sig = format_struct_sig(st);
            if json_mode {
                let out = Json::obj(vec![
                    ("ok", Json::Bool(true)),
                    ("kind", Json::str("struct")),
                    ("name", Json::str(st.name.as_str())),
                    ("module", Json::str(rel)),
                    ("line", Json::Int(st.loc.line as i64)),
                    ("col", Json::Int(st.loc.col as i64)),
                    ("signature", Json::str(sig)),
                    ("layout", struct_layout_json(&art.mod_path, st, lenv)),
                    ("diagnostics", Json::arr(Vec::new())),
                ]);
                println!("{}", out.to_string_pretty());
            } else {
                println!(
                    "struct `{}` ({}:{}:{})",
                    st.name, rel, st.loc.line, st.loc.col
                );
                println!("  signature: {}", sig);
                if inc_layout {
                    print!("{}", format_struct_layout_text(&art.mod_path, st, lenv));
                }
            }
            return Ok(());
        }

        if let Some(u) = art.unions.iter().find(|u| u.name == sym) {
            let sig = format_union_sig(u);
            if json_mode {
                let out = Json::obj(vec![
                    ("ok", Json::Bool(true)),
                    ("kind", Json::str("union")),
                    ("name", Json::str(u.name.as_str())),
                    ("module", Json::str(rel)),
                    ("line", Json::Int(u.loc.line as i64)),
                    ("col", Json::Int(u.loc.col as i64)),
                    ("signature", Json::str(sig)),
                    ("layout", union_layout_json(&art.mod_path, u, lenv)),
                    ("diagnostics", Json::arr(Vec::new())),
                ]);
                println!("{}", out.to_string_pretty());
            } else {
                println!(
                    "union `{}` ({}:{}:{})",
                    u.name, rel, u.loc.line, u.loc.col
                );
                println!("  signature: {}", sig);
                if inc_layout {
                    print!("{}", format_union_layout_text(&art.mod_path, u, lenv));
                }
            }
            return Ok(());
        }

        if let Some(e) = art.effects.iter().find(|e| e.name == sym) {
            let sig = format_effect_sig(e);
            if json_mode {
                let out = Json::obj(vec![
                    ("ok", Json::Bool(true)),
                    ("kind", Json::str("effect")),
                    ("name", Json::str(e.name.as_str())),
                    ("module", Json::str(rel)),
                    ("line", Json::Int(e.loc.line as i64)),
                    ("col", Json::Int(e.loc.col as i64)),
                    ("signature", Json::str(sig)),
                    ("diagnostics", Json::arr(Vec::new())),
                ]);
                println!("{}", out.to_string_pretty());
            } else {
                println!(
                    "effect `{}` ({}:{}:{})",
                    e.name, rel, e.loc.line, e.loc.col
                );
                println!("  signature: {}", sig);
            }
            return Ok(());
        }

        if let Some(c) = art.consts.iter().find(|c| c.name == sym) {
            let sig = format_const_sig(c);
            if json_mode {
                let out = Json::obj(vec![
                    ("ok", Json::Bool(true)),
                    ("kind", Json::str("const")),
                    ("name", Json::str(c.name.as_str())),
                    ("module", Json::str(rel)),
                    ("line", Json::Int(c.loc.line as i64)),
                    ("col", Json::Int(c.loc.col as i64)),
                    ("signature", Json::str(sig)),
                    ("type", Json::str(c.ty.to_string())),
                    (
                        "callers",
                        Json::arr(callers.iter().map(|x| Json::str(x.as_str())).collect()),
                    ),
                    ("diagnostics", Json::arr(Vec::new())),
                ]);
                println!("{}", out.to_string_pretty());
            } else {
                println!(
                    "const `{}` ({}:{}:{})",
                    c.name, rel, c.loc.line, c.loc.col
                );
                println!("  signature: {}", sig);
                if inc_calls && !callers.is_empty() {
                    println!("  callers ({}): {}", callers.len(), callers.join(", "));
                }
            }
            return Ok(());
        }

        if let Some(g) = art.globals.iter().find(|g| g.name == sym) {
            let sig = format_global_sig(g);
            if json_mode {
                let out = Json::obj(vec![
                    ("ok", Json::Bool(true)),
                    ("kind", Json::str("global")),
                    ("name", Json::str(g.name.as_str())),
                    ("module", Json::str(rel)),
                    ("line", Json::Int(g.loc.line as i64)),
                    ("col", Json::Int(g.loc.col as i64)),
                    ("signature", Json::str(sig)),
                    ("type", Json::str(g.ty.to_string())),
                    ("diagnostics", Json::arr(Vec::new())),
                ]);
                println!("{}", out.to_string_pretty());
            } else {
                println!(
                    "global `{}` ({}:{}:{})",
                    g.name, rel, g.loc.line, g.loc.col
                );
                println!("  signature: {}", sig);
            }
            return Ok(());
        }

        if let Some(dt) = art.dispatch_tables.iter().find(|d| d.name == sym) {
            let sig = format_dispatch_table_sig(dt);
            let entries: Vec<String> = dt.entries.iter().map(|e| e.name.as_str().to_string()).collect();
            if json_mode {
                let out = Json::obj(vec![
                    ("ok", Json::Bool(true)),
                    ("kind", Json::str("dispatch-table")),
                    ("name", Json::str(dt.name.as_str())),
                    ("module", Json::str(rel)),
                    ("line", Json::Int(dt.loc.line as i64)),
                    ("col", Json::Int(dt.loc.col as i64)),
                    ("signature", Json::str(sig)),
                    (
                        "entries",
                        Json::arr(entries.iter().map(|e| Json::str(e.as_str())).collect()),
                    ),
                    ("diagnostics", Json::arr(Vec::new())),
                ]);
                println!("{}", out.to_string_pretty());
            } else {
                println!(
                    "dispatch-table `{}` ({}:{}:{})",
                    dt.name, rel, dt.loc.line, dt.loc.col
                );
                println!("  signature: {}", sig);
                println!("  entries: {}", entries.join(", "));
            }
            return Ok(());
        }

        if let Some(ic) = art.imports_c.iter().find(|ic| ic.name == sym) {
            let sig = format_import_c_sig(ic);
            if json_mode {
                let out = Json::obj(vec![
                    ("ok", Json::Bool(true)),
                    ("kind", Json::str("import-c")),
                    ("name", Json::str(ic.name.as_str())),
                    ("c_name", Json::str(ic.c_name.as_str())),
                    ("module", Json::str(rel)),
                    ("line", Json::Int(ic.loc.line as i64)),
                    ("col", Json::Int(ic.loc.col as i64)),
                    ("signature", Json::str(sig)),
                    (
                        "callers",
                        Json::arr(callers.iter().map(|x| Json::str(x.as_str())).collect()),
                    ),
                    ("diagnostics", Json::arr(Vec::new())),
                ]);
                println!("{}", out.to_string_pretty());
            } else {
                println!(
                    "import-c `{}` ({}:{}:{})",
                    ic.name, rel, ic.loc.line, ic.loc.col
                );
                println!("  signature: {}", sig);
                if inc_calls && !callers.is_empty() {
                    println!("  callers ({}): {}", callers.len(), callers.join(", "));
                }
            }
            return Ok(());
        }

        if let Some(a) = art.actors.iter().find(|a| a.name == sym) {
            let sig = format_actor_sig(a);
            if json_mode {
                let out = Json::obj(vec![
                    ("ok", Json::Bool(true)),
                    ("kind", Json::str("actor")),
                    ("name", Json::str(a.name.as_str())),
                    ("module", Json::str(rel)),
                    ("line", Json::Int(a.loc.line as i64)),
                    ("col", Json::Int(a.loc.col as i64)),
                    ("signature", Json::str(sig)),
                    (
                        "handlers",
                        Json::arr(
                            a.handlers
                                .iter()
                                .map(|h| Json::str(h.msg_name.as_str()))
                                .collect(),
                        ),
                    ),
                    ("diagnostics", Json::arr(Vec::new())),
                ]);
                println!("{}", out.to_string_pretty());
            } else {
                println!(
                    "actor `{}` ({}:{}:{})",
                    a.name, rel, a.loc.line, a.loc.col
                );
                println!("  signature: {}", sig);
                for h in &a.handlers {
                    let ps: Vec<String> = h.params.iter().map(format_param).collect();
                    println!("  on ({} {}) -> {}", h.msg_name, ps.join(" "), h.ret_ty);
                }
            }
            return Ok(());
        }

        if let Some(t) = art.tests.iter().find(|t| t.name == sym) {
            let ps = ProofSummary::from_art_fn(art, &t.name);
            if json_mode {
                let out = Json::obj(vec![
                    ("ok", Json::Bool(true)),
                    ("kind", Json::str("test")),
                    ("name", Json::str(t.name.as_str())),
                    ("module", Json::str(rel)),
                    ("line", Json::Int(t.loc.line as i64)),
                    ("col", Json::Int(t.loc.col as i64)),
                    ("proofs", ps.to_json(true)),
                    ("diagnostics", Json::arr(Vec::new())),
                ]);
                println!("{}", out.to_string_pretty());
            } else {
                println!(
                    "test `{}` ({}:{}:{})",
                    t.name, rel, t.loc.line, t.loc.col
                );
                if inc_proofs {
                    println!("  proofs: {}", ps.summary_line());
                }
            }
            return Ok(());
        }
    }

    Err(format!(
        "show: symbol `{}` not found in {} (or its imports)",
        sym, root_art.mod_path
    ))
}

// ============================================================================
// `bedrockc map [<dir|entry.rkt>] [--deps] [--symbols] [--unsafe] [--json]`
// ============================================================================

fn count_unsafe_blocks_expr(e: &Expr) -> usize {
    match &e.kind {
        ExprKind::Unsafe(inner) => 1 + count_unsafe_blocks_expr(inner),
        ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
            bindings
                .iter()
                .map(|b| count_unsafe_blocks_expr(&b.init))
                .sum::<usize>()
                + count_unsafe_blocks_expr(body)
        }
        ExprKind::If {
            cond,
            then_br,
            else_br,
        } => {
            count_unsafe_blocks_expr(cond)
                + count_unsafe_blocks_expr(then_br)
                + count_unsafe_blocks_expr(else_br)
        }
        ExprKind::Begin(es) | ExprKind::ArrayMake(es) => {
            es.iter().map(count_unsafe_blocks_expr).sum()
        }
        ExprKind::Return(x)
        | ExprKind::WithEpoch(x)
        | ExprKind::WithArena { body: x, .. }
        | ExprKind::Break { expr: x, .. }
        | ExprKind::Field { target: x, .. }
        | ExprKind::ArrayRepeat { val: x, .. }
        | ExprKind::Lambda { body: x, .. }
        | ExprKind::TlsSet { val: x, .. } => count_unsafe_blocks_expr(x),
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
        | ExprKind::ViewYield { args, .. } => args.iter().map(count_unsafe_blocks_expr).sum(),
        ExprKind::StructMakeNamed { named_fields, .. } => named_fields
            .iter()
            .map(|(_, v)| count_unsafe_blocks_expr(v))
            .sum(),
        ExprKind::LetElse { target, body, else_br, .. } => {
            count_unsafe_blocks_expr(target)
                + count_unsafe_blocks_expr(body)
                + count_unsafe_blocks_expr(else_br)
        }
        ExprKind::Try(inner) | ExprKind::TryOr { expr: inner, .. } => {
            count_unsafe_blocks_expr(inner)
        }
        ExprKind::Dispatch { index, args, .. } => {
            count_unsafe_blocks_expr(index) + args.iter().map(count_unsafe_blocks_expr).sum::<usize>()
        }
        ExprKind::SetField { target, val, .. } => {
            count_unsafe_blocks_expr(target) + count_unsafe_blocks_expr(val)
        }
        ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
            count_unsafe_blocks_expr(target) + count_unsafe_blocks_expr(index)
        }
        ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
            count_unsafe_blocks_expr(target)
                + count_unsafe_blocks_expr(index)
                + count_unsafe_blocks_expr(val)
        }
        ExprKind::Match { target, arms, .. } => {
            count_unsafe_blocks_expr(target)
                + arms.iter().map(|a| count_unsafe_blocks_expr(&a.body)).sum::<usize>()
        }
        ExprKind::Switch {
            target,
            arms,
            default,
        } => {
            count_unsafe_blocks_expr(target)
                + arms.iter().map(|a| count_unsafe_blocks_expr(&a.body)).sum::<usize>()
                + count_unsafe_blocks_expr(default)
        }
        ExprKind::LetView { body, .. } => count_unsafe_blocks_expr(body),
        ExprKind::LetViewCall { args, body, .. } => {
            args.iter().map(count_unsafe_blocks_expr).sum::<usize>() + count_unsafe_blocks_expr(body)
        }
        ExprKind::ViewJoin {
            view_body,
            cont_body,
            ..
        } => count_unsafe_blocks_expr(view_body) + count_unsafe_blocks_expr(cont_body),
        ExprKind::ForIndex { bound, body, .. } => {
            count_unsafe_blocks_expr(bound) + count_unsafe_blocks_expr(body)
        }
        ExprKind::Handle { body, clauses } => {
            count_unsafe_blocks_expr(body)
                + clauses
                    .iter()
                    .map(|c| count_unsafe_blocks_expr(&c.body))
                    .sum::<usize>()
        }
        ExprKind::Defer { cleanup, body } => {
            count_unsafe_blocks_expr(cleanup) + count_unsafe_blocks_expr(body)
        }
        ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
            count_unsafe_blocks_expr(actor) + args.iter().map(count_unsafe_blocks_expr).sum::<usize>()
        }
        _ => 0,
    }
}

fn count_unsafe_blocks_mod(m: &ParsedModule) -> usize {
    let mut n = 0usize;
    for f in &m.fns {
        n += count_unsafe_blocks_expr(&f.body);
    }
    for ex in &m.exports_c {
        n += count_unsafe_blocks_expr(&ex.body);
    }
    for c in &m.consts {
        n += count_unsafe_blocks_expr(&c.init);
    }
    for g in &m.globals {
        if let Some(ref init) = g.init {
            n += count_unsafe_blocks_expr(init);
        }
    }
    for a in &m.actors {
        for h in &a.handlers {
            n += count_unsafe_blocks_expr(&h.body);
        }
    }
    for t in &m.tests {
        n += count_unsafe_blocks_expr(&t.body);
    }
    n
}

fn collect_module_effects(m: &ParsedModule) -> BTreeSet<String> {
    let mut effs = BTreeSet::new();
    for e in &m.effects {
        effs.insert(e.name.clone());
    }
    for f in &m.fns {
        for e in &f.effects {
            effs.insert(e.name.as_str().to_string());
        }
    }
    for ic in &m.imports_c {
        for e in &ic.effects {
            effs.insert(e.name.as_str().to_string());
        }
    }
    for a in &m.actors {
        for h in &a.handlers {
            for e in &h.effects {
                effs.insert(e.name.as_str().to_string());
            }
        }
    }
    effs
}

pub fn run_map_cli(args: &[String]) -> Result<(), String> {
    let mut show_deps = false;
    let mut show_symbols = false;
    let mut show_unsafe = false;
    let mut json_mode = false;
    let mut use_cache = true;
    let mut target: Option<PathBuf> = None;

    for arg in args {
        match arg.as_str() {
            "--deps" => show_deps = true,
            "--symbols" => show_symbols = true,
            "--unsafe" => show_unsafe = true,
            "--json" => json_mode = true,
            "--no-cache" => use_cache = false,
            "-h" | "--help" => {
                println!(
                    "Usage: bedrockc map [<dir|entry.rkt>] [--deps] [--symbols] [--unsafe] [--json] [--no-cache]"
                );
                return Ok(());
            }
            other if other.starts_with('-') => {
                return Err(format!("map: unknown option `{}`", other));
            }
            pos => {
                if target.is_some() {
                    return Err("map: expected at most 1 <dir|entry.rkt> argument".to_string());
                }
                target = Some(PathBuf::from(pos));
            }
        }
    }

    let path = match target {
        Some(p) => p,
        None => {
            let cwd = std::env::current_dir().map_err(|e| format!("current_dir: {}", e))?;
            find_repo_root(&cwd)
        }
    };

    if path.is_file() {
        run_map_file(&path, show_deps, show_symbols, show_unsafe, json_mode, use_cache)
    } else if path.is_dir() {
        run_map_workspace(&path, show_deps, show_symbols, show_unsafe, json_mode)
    } else {
        Err(format!("map: path does not exist: {}", path.display()))
    }
}

fn run_map_workspace(
    dir: &Path,
    show_deps: bool,
    show_symbols: bool,
    show_unsafe: bool,
    json_mode: bool,
) -> Result<(), String> {
    let meta = collect_workspace_metadata(dir)?;
    let filter_active = show_deps || show_symbols || show_unsafe;

    if json_mode {
        let mut pkgs_json = Vec::new();
        for (name, pkg) in &meta.packages {
            let m = &meta.metrics[name];
            if show_unsafe && !show_deps && !show_symbols && m.unsafe_modules.is_empty() {
                continue;
            }
            let policy_json = match &pkg.unsafe_policy {
                UnsafePolicy::None => Json::str("none"),
                UnsafePolicy::Any => Json::str("any"),
                UnsafePolicy::Allow(set) => {
                    Json::arr(set.iter().map(|s| Json::str(s.as_str())).collect())
                }
            };
            let mut exports_syms: Vec<Json> = Vec::new();
            for ef in &pkg.exports {
                for it in &ef.items {
                    exports_syms.push(Json::obj(vec![
                        ("name", Json::str(it.public_name.as_str())),
                        ("from", Json::str(ef.rel_path.as_str())),
                        ("opaque", Json::Bool(it.opaque)),
                    ]));
                }
            }
            for ep in &pkg.entries {
                for it in &ep.items {
                    exports_syms.push(Json::obj(vec![
                        ("name", Json::str(it.public_name.as_str())),
                        ("entry", Json::str(ep.rel_path.as_str())),
                        ("opaque", Json::Bool(it.opaque)),
                    ]));
                }
            }
            let offenders_json: Vec<Json> = m
                .offenders
                .iter()
                .map(|o| {
                    Json::obj(vec![
                        ("file", Json::str(o.file.as_str())),
                        ("symbol", Json::str(o.symbol.as_str())),
                        ("line", Json::Int(o.line as i64)),
                        ("lines", Json::Int(o.lines as i64)),
                        ("branches", Json::Int(o.branches as i64)),
                    ])
                })
                .collect();

            pkgs_json.push(Json::obj(vec![
                ("name", Json::str(pkg.name.as_str())),
                ("kind", Json::str(pkg.kind.as_str())),
                (
                    "description",
                    pkg.description
                        .as_ref()
                        .map(|d| Json::str(d.as_str()))
                        .unwrap_or(Json::Null),
                ),
                ("deps", Json::arr(pkg.deps.iter().map(|d| Json::str(d.as_str())).collect())),
                (
                    "cone_excludes",
                    Json::arr(
                        pkg.cone_excludes
                            .iter()
                            .map(|e| Json::str(e.as_str()))
                            .collect(),
                    ),
                ),
                ("unsafe_policy", policy_json),
                (
                    "unsafe_modules",
                    Json::arr(
                        m.unsafe_modules
                            .iter()
                            .map(|u| Json::str(u.as_str()))
                            .collect(),
                    ),
                ),
                (
                    "stats",
                    Json::obj(vec![
                        ("modules", Json::Int(m.module_count as i64)),
                        ("loc", Json::Int(m.loc as i64)),
                        ("functions", Json::Int(m.fn_count as i64)),
                        ("structs", Json::Int(m.struct_count as i64)),
                        ("exports", Json::Int(m.export_count as i64)),
                        ("opaque_types", Json::Int(m.opaque_count as i64)),
                        ("max_fn_branches", Json::Int(m.max_fn_branches as i64)),
                        ("max_fn_lines", Json::Int(m.max_fn_lines as i64)),
                    ]),
                ),
                ("offenders", Json::arr(offenders_json)),
                ("symbols", Json::arr(exports_syms)),
            ]));
        }
        let out = Json::obj(vec![
            ("ok", Json::Bool(true)),
            ("mode", Json::str("workspace")),
            ("root", Json::str(meta.repo_root.to_string_lossy())),
            ("packages", Json::arr(pkgs_json)),
            ("diagnostics", Json::arr(Vec::new())),
        ]);
        println!("{}", out.to_string_pretty());
        return Ok(());
    }

    let total_mods: usize = meta.metrics.values().map(|m| m.module_count).sum();
    let total_loc: usize = meta.metrics.values().map(|m| m.loc).sum();
    let total_unsafe: usize = meta.metrics.values().map(|m| m.unsafe_modules.len()).sum();
    println!(
        "Bedrock Workspace Map: {} ({} packages, {} modules, {} LOC, {} unsafe modules)",
        meta.repo_root.display(),
        meta.packages.len(),
        total_mods,
        total_loc,
        total_unsafe
    );
    println!();

    for (name, pkg) in &meta.packages {
        let m = &meta.metrics[name];
        if show_unsafe && !show_deps && !show_symbols && m.unsafe_modules.is_empty() {
            continue;
        }
        println!(
            "{} [{}] — {} mods, {} LOC, {} fns, {} structs, {} exports ({} opaque)",
            pkg.name,
            pkg.kind.as_str(),
            m.module_count,
            m.loc,
            m.fn_count,
            m.struct_count,
            m.export_count,
            m.opaque_count
        );
        if let Some(ref desc) = pkg.description {
            if !filter_active {
                println!("  {}", desc);
            }
        }
        if !filter_active || show_deps {
            if !pkg.deps.is_empty() {
                println!("  deps: {}", pkg.deps.join(", "));
            }
            if !pkg.cone_excludes.is_empty() {
                println!("  cone-excludes: {}", pkg.cone_excludes.join(", "));
            }
        }
        if !filter_active || show_unsafe {
            let pol = match &pkg.unsafe_policy {
                UnsafePolicy::None => "none".to_string(),
                UnsafePolicy::Any => "any".to_string(),
                UnsafePolicy::Allow(set) => {
                    let xs: Vec<&str> = set.iter().map(|s| s.as_str()).collect();
                    format!("allow({})", xs.join(", "))
                }
            };
            if !m.unsafe_modules.is_empty() || show_unsafe {
                println!(
                    "  unsafe: policy={} | modules: {}",
                    pol,
                    if m.unsafe_modules.is_empty() {
                        "<none>".to_string()
                    } else {
                        m.unsafe_modules.join(", ")
                    }
                );
            }
        }
        if show_symbols {
            let mut syms: Vec<String> = Vec::new();
            for ef in &pkg.exports {
                for it in &ef.items {
                    if it.opaque {
                        syms.push(format!("(opaque {})", it.public_name));
                    } else {
                        syms.push(it.public_name.clone());
                    }
                }
            }
            for ep in &pkg.entries {
                for it in &ep.items {
                    if it.opaque {
                        syms.push(format!("{}:(opaque {})", ep.rel_path, it.public_name));
                    } else {
                        syms.push(format!("{}:{}", ep.rel_path, it.public_name));
                    }
                }
            }
            if !syms.is_empty() {
                println!("  exports: {}", syms.join(", "));
            }
        }
        if !filter_active && !m.offenders.is_empty() {
            println!("  hotspots ({}):", m.offenders.len());
            for off in m.offenders.iter().take(5) {
                println!(
                    "    - {}:{} `{}` ({} lines, {} branches)",
                    off.file, off.line, off.symbol, off.lines, off.branches
                );
            }
        }
    }
    Ok(())
}

fn run_map_file(
    entry: &Path,
    show_deps: bool,
    show_symbols: bool,
    show_unsafe: bool,
    json_mode: bool,
    use_cache: bool,
) -> Result<(), String> {
    let repo_root = find_repo_root(entry);
    let (entry_mod_path, mods) = load_program_modules_with_opts(entry, use_cache)?;
    let filter_active = show_deps || show_symbols || show_unsafe;

    // Reverse importers map
    let mut importers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for m in &mods {
        for imp in &m.direct_imports {
            importers
                .entry(imp.clone())
                .or_default()
                .insert(m.mod_path.clone());
        }
    }

    if json_mode {
        let mut mods_json = Vec::new();
        for m in &mods {
            let unsafe_blocks = count_unsafe_blocks_mod(m);
            let is_unsafe = m.has_unsafe_import || unsafe_blocks > 0;
            if show_unsafe && !show_deps && !show_symbols && !is_unsafe {
                continue;
            }
            let rel = rel_display(&m.mod_path, &repo_root);
            let deps: Vec<Json> = m
                .direct_imports
                .iter()
                .map(|d| Json::str(rel_display(d, &repo_root)))
                .collect();
            let effs: Vec<Json> = collect_module_effects(m)
                .into_iter()
                .map(Json::str)
                .collect();
            let mut syms: Vec<Json> = Vec::new();
            for s in &m.structs {
                syms.push(Json::obj(vec![
                    ("kind", Json::str("struct")),
                    ("name", Json::str(s.name.as_str())),
                ]));
            }
            for u in &m.unions {
                syms.push(Json::obj(vec![
                    ("kind", Json::str("union")),
                    ("name", Json::str(u.name.as_str())),
                ]));
            }
            for e in &m.effects {
                syms.push(Json::obj(vec![
                    ("kind", Json::str("effect")),
                    ("name", Json::str(e.name.as_str())),
                ]));
            }
            for f in &m.fns {
                syms.push(Json::obj(vec![
                    ("kind", Json::str("fn")),
                    ("name", Json::str(f.name.as_str())),
                ]));
            }
            for ex in &m.exports_c {
                syms.push(Json::obj(vec![
                    ("kind", Json::str("export-c")),
                    ("name", Json::str(ex.name.as_str())),
                ]));
            }

            mods_json.push(Json::obj(vec![
                ("module", Json::str(rel)),
                (
                    "package",
                    m.pkg_name
                        .as_ref()
                        .map(|p| Json::str(p.as_str()))
                        .unwrap_or(Json::Null),
                ),
                ("imports", Json::arr(deps)),
                ("provide_all", Json::Bool(m.provide_all)),
                (
                    "provides",
                    Json::arr(m.provides.iter().map(|p| Json::str(p.as_str())).collect()),
                ),
                ("has_unsafe_import", Json::Bool(m.has_unsafe_import)),
                ("unsafe_blocks", Json::Int(unsafe_blocks as i64)),
                ("effects", Json::arr(effs)),
                ("symbols", Json::arr(syms)),
            ]));
        }
        let out = Json::obj(vec![
            ("ok", Json::Bool(true)),
            ("mode", Json::str("file")),
            ("entry", Json::str(rel_display(&entry_mod_path, &repo_root))),
            ("module_count", Json::Int(mods.len() as i64)),
            ("modules", Json::arr(mods_json)),
            ("diagnostics", Json::arr(Vec::new())),
        ]);
        println!("{}", out.to_string_pretty());
        return Ok(());
    }

    let unsafe_mod_count = mods
        .iter()
        .filter(|m| m.has_unsafe_import || count_unsafe_blocks_mod(m) > 0)
        .count();
    let mut all_effs: HashSet<String> = HashSet::new();
    for m in &mods {
        all_effs.extend(collect_module_effects(m));
    }
    println!(
        "Bedrock Module Graph: {} ({} transitive modules, {} unsafe, {} effects)",
        rel_display(&entry_mod_path, &repo_root),
        mods.len(),
        unsafe_mod_count,
        all_effs.len()
    );
    println!();

    for m in &mods {
        let unsafe_blocks = count_unsafe_blocks_mod(m);
        let is_unsafe = m.has_unsafe_import || unsafe_blocks > 0;
        if show_unsafe && !show_deps && !show_symbols && !is_unsafe {
            continue;
        }
        let rel = rel_display(&m.mod_path, &repo_root);
        let pkg_tag = m
            .pkg_name
            .as_ref()
            .map(|p| format!(" [pkg: {}]", p))
            .unwrap_or_default();
        let entry_tag = if m.mod_path == entry_mod_path {
            " (entry)"
        } else {
            ""
        };
        println!("{}{}{}", rel, pkg_tag, entry_tag);
        if !filter_active || show_deps {
            if !m.direct_imports.is_empty() {
                let imps: Vec<String> = m
                    .direct_imports
                    .iter()
                    .map(|d| rel_display(d, &repo_root))
                    .collect();
                println!("  imports: {}", imps.join(", "));
            }
            if let Some(used_by) = importers.get(&m.mod_path) {
                let rs: Vec<String> = used_by
                    .iter()
                    .map(|u| rel_display(u, &repo_root))
                    .collect();
                println!("  imported-by: {}", rs.join(", "));
            }
        }
        if !filter_active || show_unsafe {
            if is_unsafe || show_unsafe {
                println!(
                    "  unsafe: require-unsafe={}, blocks={}",
                    m.has_unsafe_import, unsafe_blocks
                );
            }
            let effs: Vec<String> = collect_module_effects(m).into_iter().collect();
            if !effs.is_empty() {
                println!("  effects: {}", effs.join(", "));
            }
        }
        if !filter_active || show_symbols {
            if m.provide_all {
                println!("  provides: (all-defined-out)");
            } else if !m.provides.is_empty() {
                println!("  provides: {}", m.provides.join(", "));
            }
            if show_symbols {
                let mut names: Vec<String> = Vec::new();
                for s in &m.structs {
                    names.push(format!("struct:{}", s.name));
                }
                for u in &m.unions {
                    names.push(format!("union:{}", u.name));
                }
                for e in &m.effects {
                    names.push(format!("effect:{}", e.name));
                }
                for f in &m.fns {
                    names.push(format!("fn:{}", f.name));
                }
                for ex in &m.exports_c {
                    names.push(format!("export-c:{}", ex.name));
                }
                if !names.is_empty() {
                    println!("  symbols: {}", names.join(", "));
                }
            }
        }
    }
    Ok(())
}
