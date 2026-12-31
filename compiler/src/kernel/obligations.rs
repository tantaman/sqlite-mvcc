//! Pass 4: Proof Obligation Generation & Audit Collection.
//! Walks elaborated ASTs carrying immutable facts and emits `Obligation` and `AuditEntry` records.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::kernel::ast::*;
use crate::kernel::elaborate::{CheckEnv, FnCalleeDecl};
use crate::kernel::persist::ScopeMap;
use crate::kernel::parse::ParsedModule;
use crate::kernel::smt::tier1_filter_proven;
use crate::sexpr::Loc;

fn drop_facts_mentioning(facts: &[Ip], names: &HashSet<String>) -> Vec<Ip> {
    if names.is_empty() {
        return facts.to_vec();
    }
    facts
        .iter()
        .filter(|f| !f.mentions_any(names))
        .cloned()
        .collect()
}

fn negate_ip(ip: &Ip) -> Ip {
    match ip {
        Ip::Bool(v) => Ip::Bool(!v),
        Ip::Not(p) => (**p).clone(),
        Ip::Cmp(op, l, r, s) => Ip::Cmp(op.negate(), l.clone(), r.clone(), *s),
        _ => Ip::Not(Box::new(ip.clone())),
    }
}

fn guard_fact(g: Ip, p: Ip) -> Ip {
    match p {
        Ip::Bool(true) => Ip::Bool(true),
        Ip::Or(mut ps) => {
            ps.insert(0, g);
            Ip::Or(ps)
        }
        other => Ip::Or(vec![g, other]),
    }
}

fn ip_and_star(mut ps: Vec<Ip>) -> Ip {
    if ps.is_empty() {
        Ip::Bool(true)
    } else if ps.len() == 1 {
        ps.pop().unwrap()
    } else {
        Ip::And(ps)
    }
}

fn flatten_conjuncts<'a>(ip: &'a Ip, out: &mut Vec<&'a Ip>) {
    match ip {
        Ip::And(ps) => {
            for p in ps {
                flatten_conjuncts(p, out);
            }
        }
        Ip::Bool(true) => {}
        _ => out.push(ip),
    }
}

fn bv_mask(w: u32) -> u128 {
    if w >= 128 {
        u128::MAX
    } else {
        (1u128 << w) - 1
    }
}

fn u128_bit_len(v: u128) -> u32 {
    if v == 0 {
        0
    } else {
        128 - v.leading_zeros()
    }
}

fn simd_elem_bytes(ty: &Type) -> usize {
    match ty {
        Type::Int(w, _) => (*w / 8) as usize,
        Type::F64 => 8,
        _ => 1,
    }
}

fn cpu_has_expr_to_ip(e: &Expr) -> Option<Ip> {
    if let ExprKind::Prim { op, args, .. } = &e.kind {
        if op == "cpu-has?" && args.iter().all(|a| matches!(a.kind, ExprKind::Int(_))) {
            let ids: Vec<u32> = args
                .iter()
                .filter_map(|a| match a.kind {
                    ExprKind::Int(v) => Some(v as u32),
                    _ => None,
                })
                .collect();
            return Some(cpu_has_ip(&ids));
        }
    }
    None
}

fn ix_is_signed(ix: &Ix) -> bool {
    match ix {
        Ix::Var(_, _, s) => *s,
        Ix::Field(f) => f.signed,
        Ix::Cast(op, _, _, _) => *op == IxCastOp::Sext,
        Ix::BinOp(IxBinOp::AShr, _, _, _) => true,
        Ix::BinOp(_, l, r, _) => ix_is_signed(l) || ix_is_signed(r),
        Ix::UnOp(_, a, _) => ix_is_signed(a),
        _ => false,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum StructPlaceKey {
    Var(String),
    Field(Box<StructPlaceKey>, String),
}

impl StructPlaceKey {
    fn root(&self) -> &str {
        match self {
            StructPlaceKey::Var(n) => n,
            StructPlaceKey::Field(inner, _) => inner.root(),
        }
    }

    fn append_fields(&self, fields: &[String]) -> StructPlaceKey {
        let mut cur = self.clone();
        for f in fields {
            cur = StructPlaceKey::Field(Box::new(cur), f.clone());
        }
        cur
    }

    /// Return `(root, [f1, f2, ...])` from outermost to innermost.
    fn to_parts(&self) -> (String, Vec<String>) {
        match self {
            StructPlaceKey::Var(n) => (n.clone(), Vec::new()),
            StructPlaceKey::Field(inner, f) => {
                let (r, mut fs) = inner.to_parts();
                fs.push(f.clone());
                (r, fs)
            }
        }
    }

    fn is_prefix_of(&self, other: &StructPlaceKey) -> bool {
        if self == other {
            return true;
        }
        match other {
            StructPlaceKey::Var(_) => false,
            StructPlaceKey::Field(inner, _) => self.is_prefix_of(inner),
        }
    }

    fn overlaps(&self, other: &StructPlaceKey) -> bool {
        self.is_prefix_of(other) || other.is_prefix_of(self)
    }

    fn sort_key(&self) -> String {
        match self {
            StructPlaceKey::Var(n) => n.clone(),
            StructPlaceKey::Field(inner, f) => format!("{}.{}", inner.sort_key(), f),
        }
    }
}

fn expr_to_place_key(e: &Expr) -> Option<StructPlaceKey> {
    match &e.kind {
        ExprKind::Var { name, top_ref: None } => Some(StructPlaceKey::Var(name.clone())),
        ExprKind::Field { target, field_name } => {
            expr_to_place_key(target).map(|p| StructPlaceKey::Field(Box::new(p), field_name.clone()))
        }
        _ => None,
    }
}

fn expr_to_place_key_aliased(
    e: &Expr,
    aliases: &HashMap<String, StructPlaceKey>,
) -> Option<StructPlaceKey> {
    match &e.kind {
        ExprKind::Var { name, top_ref: None } => {
            if let Some(pk) = aliases.get(name) {
                Some(pk.clone())
            } else {
                Some(StructPlaceKey::Var(name.clone()))
            }
        }
        ExprKind::Field { target, field_name } => {
            expr_to_place_key_aliased(target, aliases)
                .map(|p| StructPlaceKey::Field(Box::new(p), field_name.clone()))
        }
        _ => None,
    }
}

#[derive(Clone)]
enum PlaceBinding<'a> {
    Place(StructPlaceKey),
    Expr(&'a Expr),
    ZeroInit,
}

#[derive(Clone)]
struct StructPlaceState {
    struct_ref: KRef,
    type_args: Vec<Type>,
    field_ix: HashMap<String, Ix>,
    /// The invariant predicate injected when this place was opened cleanly.
    opened_fact: Ip,
    dirty: bool,
    dirty_loc: Loc,
}

fn collect_mutated_struct_roots(e: &Expr, env: &CheckEnv, out: &mut HashSet<String>) {
    match &e.kind {
        ExprKind::SetField { target, val, .. } => {
            if let Some(pk) = expr_to_place_key(target) {
                out.insert(pk.root().to_string());
            }
            collect_mutated_struct_roots(target, env, out);
            collect_mutated_struct_roots(val, env, out);
        }
        ExprKind::Prim { op, args, .. } => {
            if matches!(op.as_str(), "mut-set!" | "swap!" | "mut-as-ptr") {
                for (i, a) in args.iter().enumerate() {
                    if op == "swap!" || i == 0 {
                        if let Some(pk) = expr_to_place_key(a) {
                            out.insert(pk.root().to_string());
                        }
                    }
                }
            }
            for a in args {
                collect_mutated_struct_roots(a, env, out);
            }
        }
        ExprKind::Call { callee, args, .. } => {
            match callee {
                Callee::TopLevel(r) => {
                    if let Some((_, decl)) = env.lookup_fn(r) {
                        for (p, a) in decl.params().iter().zip(args.iter()) {
                            if p.mode == Mode::Mut {
                                if let Some(pk) = expr_to_place_key(a) {
                                    out.insert(pk.root().to_string());
                                }
                            }
                        }
                    } else {
                        for a in args {
                            if let Some(pk) = expr_to_place_key(a) {
                                out.insert(pk.root().to_string());
                            }
                        }
                    }
                }
                Callee::Local(_) => {
                    for a in args {
                        if let Some(pk) = expr_to_place_key(a) {
                            out.insert(pk.root().to_string());
                        }
                    }
                }
            }
            for a in args {
                collect_mutated_struct_roots(a, env, out);
            }
        }
        ExprKind::TailCall { callee, args, .. } => {
            if let Some((_, decl)) = env.lookup_fn(callee) {
                for (p, a) in decl.params().iter().zip(args.iter()) {
                    if p.mode == Mode::Mut {
                        if let Some(pk) = expr_to_place_key(a) {
                            out.insert(pk.root().to_string());
                        }
                    }
                }
            }
            for a in args {
                collect_mutated_struct_roots(a, env, out);
            }
        }
        ExprKind::Dispatch { table, index, args, .. } => {
            collect_mutated_struct_roots(index, env, out);
            if let Some((_, dt)) = env.lookup_dispatch_table(table) {
                for (p, a) in dt.params.iter().zip(args.iter()) {
                    if p.mode == Mode::Mut {
                        if let Some(pk) = expr_to_place_key(a) {
                            out.insert(pk.root().to_string());
                        }
                    }
                }
            }
            for a in args {
                collect_mutated_struct_roots(a, env, out);
            }
        }
        ExprKind::LetView { is_mut, view, body, .. } => {
            let vtarget = match view {
                ViewExpr::Field(t, _)
                | ViewExpr::ArraySlice(t)
                | ViewExpr::BoxDeref(t)
                | ViewExpr::SharedDeref(t)
                | ViewExpr::InDeref(t)
                | ViewExpr::MaybeUninitDeref(t)
                | ViewExpr::Alias(t) => Some(t.as_ref()),
                ViewExpr::SliceAt(t, idx) => {
                    collect_mutated_struct_roots(idx, env, out);
                    Some(t.as_ref())
                }
                ViewExpr::SubSlice(t, s, l) => {
                    collect_mutated_struct_roots(s, env, out);
                    collect_mutated_struct_roots(l, env, out);
                    Some(t.as_ref())
                }
                ViewExpr::SplitAt(t, k) => {
                    collect_mutated_struct_roots(k, env, out);
                    Some(t.as_ref())
                }
                ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => None,
            };
            if let Some(t) = vtarget {
                if *is_mut {
                    if let Some(pk) = expr_to_place_key(t) {
                        out.insert(pk.root().to_string());
                    }
                }
                collect_mutated_struct_roots(t, env, out);
            }
            collect_mutated_struct_roots(body, env, out);
        }
        ExprKind::LetViewCall { callee, args, body, .. } => {
            if let Some((_, FnCalleeDecl::Fn(vfn))) = env.lookup_fn(callee) {
                if let Some((in_params, _, _)) = vfn.view_sig() {
                    for (p, a) in in_params.iter().zip(args.iter()) {
                        if p.mode == Mode::Mut {
                            if let Some(pk) = expr_to_place_key(a) {
                                out.insert(pk.root().to_string());
                            }
                        }
                    }
                }
            }
            for a in args {
                collect_mutated_struct_roots(a, env, out);
            }
            collect_mutated_struct_roots(body, env, out);
        }
        ExprKind::Match { target, target_mode, arms } => {
            if *target_mode == Mode::Mut {
                if let Some(pk) = expr_to_place_key(target) {
                    out.insert(pk.root().to_string());
                }
            }
            collect_mutated_struct_roots(target, env, out);
            for arm in arms {
                collect_mutated_struct_roots(&arm.body, env, out);
            }
        }
        ExprKind::Switch { target, arms, default } => {
            collect_mutated_struct_roots(target, env, out);
            for arm in arms {
                collect_mutated_struct_roots(&arm.body, env, out);
            }
            collect_mutated_struct_roots(default, env, out);
        }
        ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
            for b in bindings {
                collect_mutated_struct_roots(&b.init, env, out);
            }
            collect_mutated_struct_roots(body, env, out);
        }
        ExprKind::DestructStruct { target, body, .. } => {
            collect_mutated_struct_roots(target, env, out);
            collect_mutated_struct_roots(body, env, out);
        }
        ExprKind::If { cond, then_br, else_br } => {
            collect_mutated_struct_roots(cond, env, out);
            collect_mutated_struct_roots(then_br, env, out);
            collect_mutated_struct_roots(else_br, env, out);
        }
        ExprKind::Begin(es) => {
            for x in es {
                collect_mutated_struct_roots(x, env, out);
            }
        }
        ExprKind::Return(x)
        | ExprKind::Break { expr: x, .. }
        | ExprKind::TlsSet { val: x, .. }
        | ExprKind::Field { target: x, .. }
        | ExprKind::ArrayRepeat { val: x, .. }
        | ExprKind::Unsafe(x)
        | ExprKind::WithArena { body: x, .. }
        | ExprKind::WithEpoch(x)
        | ExprKind::Lambda { body: x, .. } => {
            collect_mutated_struct_roots(x, env, out);
        }
        ExprKind::ForIndex { bound, body, .. } => {
            collect_mutated_struct_roots(bound, env, out);
            collect_mutated_struct_roots(body, env, out);
        }
        ExprKind::StructMake { field_exprs: xs, .. }
        | ExprKind::UnionMake { field_exprs: xs, .. }
        | ExprKind::ArrayMake(xs)
        | ExprKind::ActorSpawn { inits: xs, .. }
        | ExprKind::Recur { args: xs, .. }
        | ExprKind::Perform { args: xs, .. }
        | ExprKind::ViewYield { args: xs, .. } => {
            for x in xs {
                collect_mutated_struct_roots(x, env, out);
            }
        }
        ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
            collect_mutated_struct_roots(target, env, out);
            collect_mutated_struct_roots(index, env, out);
        }
        ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
            collect_mutated_struct_roots(target, env, out);
            collect_mutated_struct_roots(index, env, out);
            collect_mutated_struct_roots(val, env, out);
        }
        ExprKind::Handle { body, clauses } => {
            collect_mutated_struct_roots(body, env, out);
            for c in clauses {
                collect_mutated_struct_roots(&c.body, env, out);
            }
        }
        ExprKind::Defer { cleanup, body } => {
            collect_mutated_struct_roots(body, env, out);
            collect_mutated_struct_roots(cleanup, env, out);
        }
        ExprKind::ViewJoin { view_body, cont_body, .. } => {
            collect_mutated_struct_roots(view_body, env, out);
            collect_mutated_struct_roots(cont_body, env, out);
        }
        ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
            collect_mutated_struct_roots(actor, env, out);
            for a in args {
                collect_mutated_struct_roots(a, env, out);
            }
        }
        ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
            collect_mutated_struct_roots(actor, env, out);
            if let Some(t) = timeout {
                collect_mutated_struct_roots(t, env, out);
            }
            collect_mutated_struct_roots(fallback, env, out);
            for a in args {
                collect_mutated_struct_roots(a, env, out);
            }
        }
        ExprKind::Var { .. }
        | ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Unit
        | ExprKind::SizeOf(_)
        | ExprKind::StructMakeNamed { .. }
        | ExprKind::RichMatch { .. } | ExprKind::LetElse { .. } | ExprKind::Try(_) | ExprKind::TryOr { .. }
        | ExprKind::StaticRef { .. }
        | ExprKind::TlsGet { .. }
        | ExprKind::CfnRef { .. }
        | ExprKind::Assert(_) => {}
    }
}

fn expr_may_mutate_unknown_outer(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Call { callee: Callee::Local(_), .. }
        | ExprKind::Unsafe(_)
        | ExprKind::Perform { .. } => true,
        ExprKind::Call { args, .. }
        | ExprKind::TailCall { args, .. }
        | ExprKind::Prim { args, .. }
        | ExprKind::StructMake { field_exprs: args, .. }
        | ExprKind::UnionMake { field_exprs: args, .. }
        | ExprKind::ArrayMake(args)
        | ExprKind::Recur { args, .. }
        | ExprKind::ViewYield { args, .. }
        | ExprKind::ActorSpawn { inits: args, .. } => args.iter().any(expr_may_mutate_unknown_outer),
        ExprKind::Dispatch { index, args, .. } => {
            expr_may_mutate_unknown_outer(index) || args.iter().any(expr_may_mutate_unknown_outer)
        }
        ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
            expr_may_mutate_unknown_outer(actor) || args.iter().any(expr_may_mutate_unknown_outer)
        }
        ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
            expr_may_mutate_unknown_outer(actor)
                || timeout.as_deref().is_some_and(expr_may_mutate_unknown_outer)
                || expr_may_mutate_unknown_outer(fallback)
                || args.iter().any(expr_may_mutate_unknown_outer)
        }
        ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
            bindings.iter().any(|b| expr_may_mutate_unknown_outer(&b.init))
                || expr_may_mutate_unknown_outer(body)
        }
        ExprKind::If { cond, then_br, else_br } => {
            expr_may_mutate_unknown_outer(cond)
                || expr_may_mutate_unknown_outer(then_br)
                || expr_may_mutate_unknown_outer(else_br)
        }
        ExprKind::Begin(es) => es.iter().any(expr_may_mutate_unknown_outer),
        ExprKind::Field { target: x, .. }
        | ExprKind::ArrayRepeat { val: x, .. }
        | ExprKind::Return(x)
        | ExprKind::Break { expr: x, .. }
        | ExprKind::TlsSet { val: x, .. }
        | ExprKind::WithArena { body: x, .. }
        | ExprKind::WithEpoch(x)
        | ExprKind::Lambda { body: x, .. } => expr_may_mutate_unknown_outer(x),
        ExprKind::SetField { target: a, val: b, .. }
        | ExprKind::ArrayRef { target: a, index: b }
        | ExprKind::SliceRef { target: a, index: b }
        | ExprKind::ForIndex { bound: a, body: b, .. }
        | ExprKind::Defer { cleanup: a, body: b }
        | ExprKind::DestructStruct { target: a, body: b, .. }
        | ExprKind::ViewJoin { view_body: a, cont_body: b, .. } => {
            expr_may_mutate_unknown_outer(a) || expr_may_mutate_unknown_outer(b)
        }
        ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
            expr_may_mutate_unknown_outer(target)
                || expr_may_mutate_unknown_outer(index)
                || expr_may_mutate_unknown_outer(val)
        }
        ExprKind::Match { target, arms, .. } => {
            expr_may_mutate_unknown_outer(target)
                || arms.iter().any(|a| expr_may_mutate_unknown_outer(&a.body))
        }
        ExprKind::Switch { target, arms, default } => {
            expr_may_mutate_unknown_outer(target)
                || arms.iter().any(|a| expr_may_mutate_unknown_outer(&a.body))
                || expr_may_mutate_unknown_outer(default)
        }
        ExprKind::Handle { body, clauses } => {
            expr_may_mutate_unknown_outer(body)
                || clauses.iter().any(|c| expr_may_mutate_unknown_outer(&c.body))
        }
        ExprKind::LetView { view, body, .. } => {
            let v_bad = match view {
                ViewExpr::Field(t, _)
                | ViewExpr::ArraySlice(t)
                | ViewExpr::BoxDeref(t)
                | ViewExpr::SharedDeref(t)
                | ViewExpr::InDeref(t)
                | ViewExpr::MaybeUninitDeref(t)
                | ViewExpr::Alias(t) => expr_may_mutate_unknown_outer(t),
                ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
                    expr_may_mutate_unknown_outer(t) || expr_may_mutate_unknown_outer(i)
                }
                ViewExpr::SubSlice(t, s, l) => {
                    expr_may_mutate_unknown_outer(t)
                        || expr_may_mutate_unknown_outer(s)
                        || expr_may_mutate_unknown_outer(l)
                }
                ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => false,
            };
            v_bad || expr_may_mutate_unknown_outer(body)
        }
        ExprKind::LetViewCall { args, body, .. } => {
            args.iter().any(expr_may_mutate_unknown_outer) || expr_may_mutate_unknown_outer(body)
        }
        _ => false,
    }
}

/// Collect variable names that may be mutated (or have their address taken) inside `e`.
/// Returns `(mutated_var_names, may_mutate_all_outer)`.
fn collect_mutated_vars_expr(e: &Expr, env: &CheckEnv) -> (HashSet<String>, bool) {
    fn go(
        e: &Expr,
        env: &CheckEnv,
        shadowed: &HashSet<String>,
        out: &mut HashSet<String>,
        may_all: &mut bool,
    ) {
        fn mark_expr_root(target: &Expr, shadowed: &HashSet<String>, out: &mut HashSet<String>) {
            if let Some(pk) = expr_to_place_key(target) {
                let r = pk.root();
                if !shadowed.contains(r) {
                    out.insert(r.to_string());
                }
            }
        }
        match &e.kind {
            ExprKind::Prim { op, args, .. } => {
                match op.as_str() {
                    "mut-set!" => {
                        if let Some(a0) = args.first() {
                            mark_expr_root(a0, shadowed, out);
                        }
                    }
                    "swap!" => {
                        for a in args {
                            mark_expr_root(a, shadowed, out);
                        }
                    }
                    "mut-as-ptr" | "mut-from-ref" | "ref-as-ptr" => {
                        if let Some(a0) = args.first() {
                            mark_expr_root(a0, shadowed, out);
                        }
                    }
                    _ => {}
                }
                for a in args {
                    go(a, env, shadowed, out, may_all);
                }
            }
            ExprKind::SetField { target, val, .. } => {
                mark_expr_root(target, shadowed, out);
                go(target, env, shadowed, out, may_all);
                go(val, env, shadowed, out, may_all);
            }
            ExprKind::Call { callee, args, .. } => {
                match callee {
                    Callee::TopLevel(r) => {
                        if let Some((_, decl)) = env.lookup_fn(r) {
                            for (p, a) in decl.params().iter().zip(args.iter()) {
                                if p.mode == Mode::Mut {
                                    mark_expr_root(a, shadowed, out);
                                }
                                if matches!(p.ty, Type::Fn(_, _, _)) {
                                    if let ExprKind::Lambda { params, body, .. } = &a.kind {
                                        let mut sh2 = shadowed.clone();
                                        for lp in params {
                                            sh2.insert(lp.name.clone());
                                        }
                                        go(body, env, &sh2, out, may_all);
                                    } else {
                                        *may_all = true;
                                    }
                                }
                            }
                        } else {
                            *may_all = true;
                        }
                    }
                    Callee::Local(_) => {
                        *may_all = true;
                    }
                }
                for a in args {
                    go(a, env, shadowed, out, may_all);
                }
            }
            ExprKind::TailCall { callee, args, .. } => {
                if let Some((_, decl)) = env.lookup_fn(callee) {
                    for (p, a) in decl.params().iter().zip(args.iter()) {
                        if p.mode == Mode::Mut {
                            mark_expr_root(a, shadowed, out);
                        }
                        if matches!(p.ty, Type::Fn(_, _, _)) {
                            if let ExprKind::Lambda { params, body, .. } = &a.kind {
                                let mut sh2 = shadowed.clone();
                                for lp in params {
                                    sh2.insert(lp.name.clone());
                                }
                                go(body, env, &sh2, out, may_all);
                            } else {
                                *may_all = true;
                            }
                        }
                    }
                } else {
                    *may_all = true;
                }
                for a in args {
                    go(a, env, shadowed, out, may_all);
                }
            }
            ExprKind::Dispatch { table, index, args, .. } => {
                go(index, env, shadowed, out, may_all);
                if let Some((_, dt)) = env.lookup_dispatch_table(table) {
                    for (p, a) in dt.params.iter().zip(args.iter()) {
                        if p.mode == Mode::Mut {
                            mark_expr_root(a, shadowed, out);
                        }
                        if matches!(p.ty, Type::Fn(_, _, _)) {
                            *may_all = true;
                        }
                    }
                } else {
                    *may_all = true;
                }
                for a in args {
                    go(a, env, shadowed, out, may_all);
                }
            }
            ExprKind::Perform { args, .. } => {
                *may_all = true;
                for a in args {
                    go(a, env, shadowed, out, may_all);
                }
            }
            ExprKind::Unsafe(inner) => {
                *may_all = true;
                go(inner, env, shadowed, out, may_all);
            }
            ExprKind::Lambda { params, body, .. } => {
                let mut sh2 = shadowed.clone();
                for p in params {
                    sh2.insert(p.name.clone());
                }
                go(body, env, &sh2, out, may_all);
            }
            ExprKind::Let { bindings, kind, body, .. } => {
                if *kind == LetKind::Parallel {
                    for b in bindings {
                        go(&b.init, env, shadowed, out, may_all);
                    }
                    let mut sh2 = shadowed.clone();
                    for b in bindings {
                        sh2.insert(b.name.clone());
                    }
                    go(body, env, &sh2, out, may_all);
                } else {
                    let mut sh2 = shadowed.clone();
                    for b in bindings {
                        go(&b.init, env, &sh2, out, may_all);
                        sh2.insert(b.name.clone());
                    }
                    go(body, env, &sh2, out, may_all);
                }
            }
            ExprKind::Loop { bindings, body, .. } => {
                for b in bindings {
                    go(&b.init, env, shadowed, out, may_all);
                }
                let mut sh2 = shadowed.clone();
                for b in bindings {
                    sh2.insert(b.name.clone());
                }
                go(body, env, &sh2, out, may_all);
            }
            ExprKind::DestructStruct { fields, target, body, .. } => {
                go(target, env, shadowed, out, may_all);
                let mut sh2 = shadowed.clone();
                for f in fields {
                    sh2.insert(f.clone());
                }
                go(body, env, &sh2, out, may_all);
            }
            ExprKind::ForIndex { var, bound, body } => {
                go(bound, env, shadowed, out, may_all);
                let mut sh2 = shadowed.clone();
                sh2.insert(var.clone());
                go(body, env, &sh2, out, may_all);
            }
            ExprKind::If { cond, then_br, else_br } => {
                go(cond, env, shadowed, out, may_all);
                go(then_br, env, shadowed, out, may_all);
                go(else_br, env, shadowed, out, may_all);
            }
            ExprKind::Begin(es) => {
                for x in es {
                    go(x, env, shadowed, out, may_all);
                }
            }
            ExprKind::LetView { is_mut, names, view, body } => {
                let vtarget = match view {
                    ViewExpr::Field(t, _)
                    | ViewExpr::ArraySlice(t)
                    | ViewExpr::BoxDeref(t)
                    | ViewExpr::SharedDeref(t)
                    | ViewExpr::InDeref(t)
                    | ViewExpr::MaybeUninitDeref(t)
                    | ViewExpr::Alias(t) => Some(t.as_ref()),
                    ViewExpr::SliceAt(t, idx) => {
                        go(idx, env, shadowed, out, may_all);
                        Some(t.as_ref())
                    }
                    ViewExpr::SubSlice(t, s, l) => {
                        go(s, env, shadowed, out, may_all);
                        go(l, env, shadowed, out, may_all);
                        Some(t.as_ref())
                    }
                    ViewExpr::SplitAt(t, k) => {
                        go(k, env, shadowed, out, may_all);
                        Some(t.as_ref())
                    }
                    ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => None,
                };
                if let Some(t) = vtarget {
                    if *is_mut {
                        mark_expr_root(t, shadowed, out);
                    }
                    go(t, env, shadowed, out, may_all);
                }
                let mut sh2 = shadowed.clone();
                for n in names {
                    sh2.insert(n.clone());
                }
                go(body, env, &sh2, out, may_all);
            }
            ExprKind::LetViewCall { callee, args, names, body, .. } => {
                if let Some((_, FnCalleeDecl::Fn(vfn))) = env.lookup_fn(callee) {
                    if let Some((in_params, _, _)) = vfn.view_sig() {
                        for (p, a) in in_params.iter().zip(args.iter()) {
                            if p.mode == Mode::Mut {
                                mark_expr_root(a, shadowed, out);
                            }
                        }
                    }
                }
                for a in args {
                    go(a, env, shadowed, out, may_all);
                }
                let mut sh2 = shadowed.clone();
                for n in names {
                    sh2.insert(n.clone());
                }
                go(body, env, &sh2, out, may_all);
            }
            ExprKind::Match { target, target_mode, arms } => {
                if *target_mode == Mode::Mut {
                    mark_expr_root(target, shadowed, out);
                }
                go(target, env, shadowed, out, may_all);
                for arm in arms {
                    let mut sh2 = shadowed.clone();
                    for v in &arm.vars {
                        sh2.insert(v.clone());
                    }
                    go(&arm.body, env, &sh2, out, may_all);
                }
            }
            ExprKind::Switch { target, arms, default } => {
                go(target, env, shadowed, out, may_all);
                for arm in arms {
                    go(&arm.body, env, shadowed, out, may_all);
                }
                go(default, env, shadowed, out, may_all);
            }
            ExprKind::Handle { body, clauses } => {
                go(body, env, shadowed, out, may_all);
                for c in clauses {
                    let mut sh2 = shadowed.clone();
                    for v in &c.vars {
                        sh2.insert(v.clone());
                    }
                    go(&c.body, env, &sh2, out, may_all);
                }
            }
            ExprKind::Defer { cleanup, body } => {
                go(body, env, shadowed, out, may_all);
                go(cleanup, env, shadowed, out, may_all);
            }
            ExprKind::ViewJoin { view_body, cont_body, .. } => {
                go(view_body, env, shadowed, out, may_all);
                go(cont_body, env, shadowed, out, may_all);
            }
            ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
                go(actor, env, shadowed, out, may_all);
                for a in args {
                    go(a, env, shadowed, out, may_all);
                }
            }
            ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
                go(actor, env, shadowed, out, may_all);
                if let Some(t) = timeout {
                    go(t, env, shadowed, out, may_all);
                }
                go(fallback, env, shadowed, out, may_all);
                for a in args {
                    go(a, env, shadowed, out, may_all);
                }
            }
            ExprKind::Return(x)
            | ExprKind::Break { expr: x, .. }
            | ExprKind::TlsSet { val: x, .. }
            | ExprKind::Field { target: x, .. }
            | ExprKind::ArrayRepeat { val: x, .. }
            | ExprKind::WithArena { body: x, .. }
            | ExprKind::WithEpoch(x) => {
                go(x, env, shadowed, out, may_all);
            }
            ExprKind::StructMake { field_exprs: xs, .. }
            | ExprKind::UnionMake { field_exprs: xs, .. }
            | ExprKind::ArrayMake(xs)
            | ExprKind::ActorSpawn { inits: xs, .. }
            | ExprKind::Recur { args: xs, .. }
            | ExprKind::ViewYield { args: xs, .. } => {
                for x in xs {
                    go(x, env, shadowed, out, may_all);
                }
            }
            ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
                go(target, env, shadowed, out, may_all);
                go(index, env, shadowed, out, may_all);
            }
            ExprKind::ArraySet { target, index, val }
            | ExprKind::SliceSet { target, index, val } => {
                go(target, env, shadowed, out, may_all);
                go(index, env, shadowed, out, may_all);
                go(val, env, shadowed, out, may_all);
            }
            ExprKind::Var { .. }
            | ExprKind::Int(_)
            | ExprKind::Float(_)
            | ExprKind::Bool(_)
            | ExprKind::Unit
            | ExprKind::SizeOf(_)
            | ExprKind::StructMakeNamed { .. }
            | ExprKind::RichMatch { .. } | ExprKind::LetElse { .. } | ExprKind::Try(_) | ExprKind::TryOr { .. }
            | ExprKind::StaticRef { .. }
            | ExprKind::TlsGet { .. }
            | ExprKind::CfnRef { .. }
            | ExprKind::Assert(_) => {}
        }
    }
    let mut out = HashSet::new();
    let mut may_all = false;
    let shadowed = HashSet::new();
    go(e, env, &shadowed, &mut out, &mut may_all);
    (out, may_all)
}

#[derive(Clone)]
struct LoopInfo {
    label: Option<String>,
    bindings: Vec<LetBinding>,
    invariant: Option<Ip>,
    /// Optional termination measure: `(template_ix, entry_snapshot_var, signed)`.
    decreases: Option<(Ix, Ix, bool)>,
    check_ensures: Vec<Ip>,
    loop_ty: Type,
    /// Index into `OblGen::loop_exit_trackers` for sound loop-exit / `break` invariant propagation.
    exit_tracker_idx: usize,
    /// `(surface_name, header_ssa, width, signed)` for outer `mut_ssa` vars mutated in this loop.
    mut_var_headers: Vec<(String, String, u32, bool)>,
    /// Loop invariants (over outer vars + `mut_var_headers`, no loop bindings) checked at `break`s.
    exit_check_invs: Vec<Ip>,
}

struct LoopExitTracker {
    invs: Vec<Ip>,
    survived: Vec<bool>,
    break_count: usize,
    break_escaped: HashSet<String>,
}

#[derive(Clone)]
struct OblCtx {
    fn_name: Rc<str>,
    /// All known integer SMT variables: name -> (width, signed)
    vars: ScopeMap<(u32, bool)>,
    /// Immutable integer bindings safe to refer to by name in SMT formulas
    immut_vars: ScopeMap<(u32, bool)>,
    /// Sound SSA tracking for scalar integer `LetKind::Var` locals: surface name -> (ssa_name, width, signed)
    mut_ssa: ScopeMap<(String, u32, bool)>,
    /// `var` locals whose address escaped via `mut-as-ptr`/`mut-from-ref`/`ref-as-ptr`
    escaped_vars: HashSet<String>,
    /// Variable types (for closure param types, etc.)
    var_tys: ScopeMap<Type>,
    /// Opened struct places (for lazy `#:invariant` tracking and field fact reuse)
    struct_places: HashMap<StructPlaceKey, StructPlaceState>,
    /// Borrowed view variable -> canonical underlying struct place (e.g. `let-view ([v (field b data)])`)
    view_place_aliases: HashMap<String, StructPlaceKey>,
    facts: Vec<Ip>,
    loop_stack: Rc<Vec<LoopInfo>>,
    fn_ensures: Rc<Vec<Ip>>,
    /// Non-None when checking a `define-view` body: yielded output parameter specs
    view_out_params: Option<Vec<KParam>>,
    ret_ty: Option<Type>,
}

impl OblCtx {
    fn place_key(&self, e: &Expr) -> Option<StructPlaceKey> {
        expr_to_place_key_aliased(e, &self.view_place_aliases)
    }

    fn place_key_for_name(&self, name: &str) -> StructPlaceKey {
        self.view_place_aliases
            .get(name)
            .cloned()
            .unwrap_or_else(|| StructPlaceKey::Var(name.to_string()))
    }

    fn clear_aliases_for_rebind(&mut self, name: &str) {
        self.view_place_aliases.remove(name);
        self.view_place_aliases.retain(|_, pk| pk.root() != name);
    }

    fn without_mut_ssa(&self, drop_names: &HashSet<String>, drop_all: bool) -> Self {
        let mut c = self.clone();
        if drop_all {
            c.mut_ssa = ScopeMap::new();
        } else {
            for n in drop_names {
                c.mut_ssa.remove(n);
            }
        }
        c
    }

    fn add_facts(&self, new_facts: Vec<Ip>) -> Self {
        if new_facts.is_empty() {
            return self.clone();
        }
        let mut c = self.clone();
        c.facts.extend(new_facts);
        c
    }

    fn add_extra_vars(&self, ex: &[(String, u32, bool)]) -> Self {
        if ex.is_empty() {
            return self.clone();
        }
        let mut c = self.clone();
        for (n, w, s) in ex {
            c.vars.insert(n.clone(), (*w, *s));
        }
        c
    }

    fn rename_shadowed(&self, shadow_map: &HashMap<String, (String, u32, bool)>) -> Self {
        if shadow_map.is_empty() {
            return self.clone();
        }
        let subst: HashMap<String, Ix> = shadow_map
            .iter()
            .map(|(old, (new_n, w, s))| (old.clone(), Ix::Var(new_n.clone(), *w, *s)))
            .collect();
        let mut c = self.clone();
        for (old, (new_n, w, s)) in shadow_map {
            c.vars.remove(old);
            c.vars.insert(new_n.clone(), (*w, *s));
            c.immut_vars.remove(old);
        }
        c.facts = c.facts.iter().map(|f| f.subst_ix(&subst)).collect();
        for st in c.struct_places.values_mut() {
            for ix in st.field_ix.values_mut() {
                *ix = ix.subst_ix(&subst);
            }
            st.opened_fact = st.opened_fact.subst_ix(&subst);
        }
        // Keep outer-variable references inside loop templates immune to inner shadowing
        // while leaving each loop's own bound parameter names intact as template params.
        for li in Rc::make_mut(&mut c.loop_stack) {
            let own: HashSet<&str> = li.bindings.iter().map(|b| b.name.as_str()).collect();
            let outer_subst: HashMap<String, Ix> = subst
                .iter()
                .filter(|(k, _)| !own.contains(k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            if !outer_subst.is_empty() {
                if let Some(ref mut inv) = li.invariant {
                    *inv = inv.subst_ix(&outer_subst);
                }
                if let Some((ref mut tmpl, _, _)) = li.decreases {
                    *tmpl = tmpl.subst_ix(&outer_subst);
                }
                for e_inv in &mut li.exit_check_invs {
                    *e_inv = e_inv.subst_ix(&outer_subst);
                }
            }
        }
        c
    }

    fn invalidate_root(&mut self, root: &str) {
        self.struct_places.retain(|k, _| k.root() != root);
    }

    fn invalidate_overlapping(&mut self, target: &StructPlaceKey) {
        self.struct_places.retain(|k, _| !k.overlaps(target));
    }

    fn invalidate_subplaces(&mut self, target: &StructPlaceKey) {
        self.struct_places.retain(|k, _| !target.is_prefix_of(k));
        if let StructPlaceKey::Field(parent, fname) = target {
            if let Some(st) = self.struct_places.get_mut(parent.as_ref()) {
                st.field_ix.remove(fname);
            }
        }
    }

    fn invalidate_mutated_roots(&mut self, mroots: &HashSet<String>) {
        if mroots.is_empty() {
            return;
        }
        let mut aliased: Vec<StructPlaceKey> = Vec::new();
        for r in mroots {
            if let Some(pk) = self.view_place_aliases.get(r) {
                aliased.push(pk.clone());
            }
        }
        self.struct_places.retain(|k, _| !mroots.contains(k.root()));
        for pk in aliased {
            self.invalidate_overlapping(&pk);
        }
    }

    fn bind_immut_int(&self, name: &str, w: u32, s: bool, eq_ix: Option<Ix>) -> Self {
        let mut drop_set = HashSet::new();
        drop_set.insert(name.to_string());
        let mut facts = drop_facts_mentioning(&self.facts, &drop_set);
        if let Some(eq) = eq_ix {
            if !eq.mentions_any(&drop_set) {
                facts.push(Ip::Cmp(IxCmpOp::Eq, Ix::Var(name.to_string(), w, s), eq, s));
            }
        }
        let mut c = self.clone();
        c.vars.insert(name.to_string(), (w, s));
        c.immut_vars.insert(name.to_string(), (w, s));
        c.mut_ssa.remove(name);
        c.escaped_vars.remove(name);
        c.facts = facts;
        c.invalidate_root(name);
        c.clear_aliases_for_rebind(name);
        c
    }
}

struct OblGen<'a> {
    env: &'a CheckEnv<'a>,
    obls: Vec<Obligation>,
    audits: Vec<AuditEntry>,
    counter: usize,
    loop_exit_trackers: Vec<LoopExitTracker>,
}

impl<'a> OblGen<'a> {
    fn new(env: &'a CheckEnv<'a>) -> Self {
        Self {
            env,
            obls: Vec::new(),
            audits: Vec::new(),
            counter: 0,
            loop_exit_trackers: Vec::new(),
        }
    }

    fn escape_mut_var(&self, ctx: &mut OblCtx, name: &str) {
        ctx.escaped_vars.insert(name.to_string());
        ctx.mut_ssa.remove(name);
    }

    fn havoc_mut_var(&mut self, ctx: &mut OblCtx, name: &str) {
        if ctx.escaped_vars.contains(name) {
            return;
        }
        if let Some((_, w, s)) = ctx.mut_ssa.get(name).cloned() {
            let fresh = self.next_id(&format!("var_{}", name));
            ctx.vars.insert(fresh.clone(), (w, s));
            ctx.mut_ssa.insert(name.to_string(), (fresh, w, s));
        }
    }

    fn havoc_mut_vars(&mut self, ctx: &mut OblCtx, names: &HashSet<String>) {
        if names.is_empty() {
            return;
        }
        let mut sorted: Vec<&String> = names.iter().collect();
        sorted.sort();
        for n in sorted {
            self.havoc_mut_var(ctx, n);
        }
    }

    fn havoc_all_mut_vars(&mut self, ctx: &mut OblCtx) {
        let mut names: Vec<String> = ctx.mut_ssa.keys().map(|k| k.to_string()).collect();
        if names.is_empty() {
            return;
        }
        names.sort();
        for n in names {
            self.havoc_mut_var(ctx, &n);
        }
    }

    fn propagate_escaped_vars(&self, outer: &mut OblCtx, inner: &OblCtx, local_names: &HashSet<String>) {
        for ev in &inner.escaped_vars {
            if !local_names.contains(ev) {
                outer.escaped_vars.insert(ev.clone());
                outer.mut_ssa.remove(ev);
            }
        }
    }

    /// Propagate outer `mut_ssa` changes (and renamed local vars/facts + `outer_links`)
    /// from an exited linear scope `inner` back into `outer`.
    /// Returns `Some(escaped)` when `inner` was renamed & merged (for callers that also need
    /// `escaped.struct_places`).
    fn propagate_scoped_mut_ssa(
        &mut self,
        outer: &mut OblCtx,
        inner: &OblCtx,
        local_names: &HashSet<String>,
        outer_links: &[Ip],
        force_merge_facts: bool,
    ) -> Option<OblCtx> {
        self.propagate_escaped_vars(outer, inner, local_names);
        let mut changed_outer: Vec<(String, (String, u32, bool))> = Vec::new();
        for (k, cur_val) in outer.mut_ssa.iter() {
            if local_names.contains(k) || outer.escaped_vars.contains(k) {
                continue;
            }
            if let Some(new_val) = inner.mut_ssa.get(k) {
                if new_val != cur_val {
                    changed_outer.push((k.to_string(), new_val.clone()));
                }
            }
        }
        if !changed_outer.is_empty() || force_merge_facts {
            let mut esc_map: HashMap<String, (String, u32, bool)> = HashMap::new();
            let mut sorted_locals: Vec<&String> = local_names.iter().collect();
            sorted_locals.sort();
            for bn in sorted_locals {
                if let Some(&(w, s)) = inner.vars.get(bn) {
                    esc_map.insert(bn.clone(), (self.next_id("let"), w, s));
                }
            }
            let escaped = inner.rename_shadowed(&esc_map);
            for (vn, &(w, s)) in escaped.vars.iter() {
                if !outer.vars.contains_key(vn) {
                    outer.vars.insert(vn.to_string(), (w, s));
                }
            }
            let mut existing_facts: HashSet<Ip> = outer.facts.iter().cloned().collect();
            for link in outer_links {
                if existing_facts.insert(link.clone()) {
                    outer.facts.push(link.clone());
                }
            }
            for f in &escaped.facts {
                if existing_facts.insert(f.clone()) {
                    outer.facts.push(f.clone());
                }
            }
            for (k, nv) in changed_outer {
                outer.mut_ssa.insert(k, nv);
            }
            Some(escaped)
        } else {
            None
        }
    }

    /// Join two surviving branches (`tctx`, `fctx`) of an `If` into `ctx` for tracked `mut_ssa` vars.
    #[allow(clippy::too_many_arguments)]
    fn join_if_mut_ssa(
        &mut self,
        ctx: &mut OblCtx,
        tctx: &OblCtx,
        fctx: &OblCtx,
        t_fact_start: usize,
        f_fact_start: usize,
        t_facts: &[Ip],
        f_facts: &[Ip],
        c_exact: Option<&Ip>,
    ) {
        let empty_locals = HashSet::new();
        self.propagate_escaped_vars(ctx, tctx, &empty_locals);
        self.propagate_escaped_vars(ctx, fctx, &empty_locals);

        let mut changed_vars: Vec<(String, String, u32, bool)> = Vec::new();
        for (k, (old_ssa, w, s)) in ctx.mut_ssa.iter() {
            if ctx.escaped_vars.contains(k) {
                continue;
            }
            let t_cur = tctx.mut_ssa.get(k);
            let f_cur = fctx.mut_ssa.get(k);
            let t_diff = t_cur.map_or(true, |(ts, _, _)| ts != old_ssa);
            let f_diff = f_cur.map_or(true, |(fs, _, _)| fs != old_ssa);
            if t_diff || f_diff {
                changed_vars.push((k.to_string(), old_ssa.clone(), *w, *s));
            }
        }
        if changed_vars.is_empty() {
            return;
        }
        changed_vars.sort_by(|a, b| a.0.cmp(&b.0));

        let new_t_facts = if t_fact_start <= tctx.facts.len() {
            &tctx.facts[t_fact_start..]
        } else {
            &[]
        };
        let new_f_facts = if f_fact_start <= fctx.facts.len() {
            &fctx.facts[f_fact_start..]
        } else {
            &[]
        };

        // Check that every changed var is still tracked in both branches and branch facts stay concise.
        let all_tracked = changed_vars
            .iter()
            .all(|(k, _, _, _)| tctx.mut_ssa.contains_key(k) && fctx.mut_ssa.contains_key(k));
        if !all_tracked || new_t_facts.len() > 16 || new_f_facts.len() > 16 {
            for (k, _, _, _) in &changed_vars {
                self.havoc_mut_var(ctx, k);
            }
            return;
        }

        for (vn, &(w, s)) in tctx.vars.iter() {
            if !ctx.vars.contains_key(vn) {
                ctx.vars.insert(vn.to_string(), (w, s));
            }
        }
        for (vn, &(w, s)) in fctx.vars.iter() {
            if !ctx.vars.contains_key(vn) {
                ctx.vars.insert(vn.to_string(), (w, s));
            }
        }

        fn extract_single_def(ssa: &str, new_facts: &[Ip]) -> Option<Ix> {
            if new_facts.len() == 1 {
                if let Ip::Cmp(IxCmpOp::Eq, Ix::Var(lhs, _, _), rhs, _) = &new_facts[0] {
                    if lhs == ssa {
                        return Some(rhs.clone());
                    }
                }
            }
            None
        }

        if let Some(c_ip) = c_exact {
            let neg_c = negate_ip(c_ip);
            if changed_vars.len() == 1 {
                let (ref vname, ref old_ssa, w, s) = changed_vars[0];
                let t_ssa = &tctx.mut_ssa.get(vname).unwrap().0;
                let f_ssa = &fctx.mut_ssa.get(vname).unwrap().0;
                let phi = self.next_id(&format!("var_{}", vname));
                ctx.vars.insert(phi.clone(), (w, s));
                let phi_ix = Ix::Var(phi.clone(), w, s);
                ctx.mut_ssa.insert(vname.clone(), (phi, w, s));

                if t_ssa == old_ssa && new_t_facts.is_empty() {
                    ctx.facts.push(guard_fact(
                        neg_c.clone(),
                        Ip::Cmp(IxCmpOp::Eq, phi_ix.clone(), Ix::Var(t_ssa.clone(), w, s), s),
                    ));
                } else if let Some(rhs_t) = extract_single_def(t_ssa, new_t_facts) {
                    ctx.facts.push(guard_fact(
                        neg_c.clone(),
                        Ip::Cmp(IxCmpOp::Eq, phi_ix.clone(), rhs_t, s),
                    ));
                } else {
                    ctx.facts.push(guard_fact(
                        neg_c.clone(),
                        Ip::Cmp(IxCmpOp::Eq, phi_ix.clone(), Ix::Var(t_ssa.clone(), w, s), s),
                    ));
                    for ft in new_t_facts {
                        ctx.facts.push(guard_fact(neg_c.clone(), ft.clone()));
                    }
                }

                if f_ssa == old_ssa && new_f_facts.is_empty() {
                    ctx.facts.push(guard_fact(
                        c_ip.clone(),
                        Ip::Cmp(IxCmpOp::Eq, phi_ix, Ix::Var(f_ssa.clone(), w, s), s),
                    ));
                } else if let Some(rhs_f) = extract_single_def(f_ssa, new_f_facts) {
                    ctx.facts.push(guard_fact(
                        c_ip.clone(),
                        Ip::Cmp(IxCmpOp::Eq, phi_ix, rhs_f, s),
                    ));
                } else {
                    ctx.facts.push(guard_fact(
                        c_ip.clone(),
                        Ip::Cmp(IxCmpOp::Eq, phi_ix, Ix::Var(f_ssa.clone(), w, s), s),
                    ));
                    for ff in new_f_facts {
                        ctx.facts.push(guard_fact(c_ip.clone(), ff.clone()));
                    }
                }
            } else {
                for ft in new_t_facts {
                    ctx.facts.push(guard_fact(neg_c.clone(), ft.clone()));
                }
                for ff in new_f_facts {
                    ctx.facts.push(guard_fact(c_ip.clone(), ff.clone()));
                }
                for (vname, _, w, s) in &changed_vars {
                    let t_ssa = &tctx.mut_ssa.get(vname).unwrap().0;
                    let f_ssa = &fctx.mut_ssa.get(vname).unwrap().0;
                    let phi = self.next_id(&format!("var_{}", vname));
                    ctx.vars.insert(phi.clone(), (*w, *s));
                    let phi_ix = Ix::Var(phi.clone(), *w, *s);
                    ctx.mut_ssa.insert(vname.clone(), (phi, *w, *s));
                    ctx.facts.push(guard_fact(
                        neg_c.clone(),
                        Ip::Cmp(IxCmpOp::Eq, phi_ix.clone(), Ix::Var(t_ssa.clone(), *w, *s), *s),
                    ));
                    ctx.facts.push(guard_fact(
                        c_ip.clone(),
                        Ip::Cmp(IxCmpOp::Eq, phi_ix, Ix::Var(f_ssa.clone(), *w, *s), *s),
                    ));
                }
            }
        } else if changed_vars.len() == 1 {
            let (ref vname, ref old_ssa, w, s) = changed_vars[0];
            let t_ssa = &tctx.mut_ssa.get(vname).unwrap().0;
            let f_ssa = &fctx.mut_ssa.get(vname).unwrap().0;
            let phi = self.next_id(&format!("var_{}", vname));
            ctx.vars.insert(phi.clone(), (w, s));
            let phi_ix = Ix::Var(phi.clone(), w, s);
            ctx.mut_ssa.insert(vname.clone(), (phi, w, s));

            let t_pure = if t_ssa == old_ssa && new_t_facts.is_empty() {
                Some(Ix::Var(t_ssa.clone(), w, s))
            } else {
                extract_single_def(t_ssa, new_t_facts)
            };
            let f_pure = if f_ssa == old_ssa && new_f_facts.is_empty() {
                Some(Ix::Var(f_ssa.clone(), w, s))
            } else {
                extract_single_def(f_ssa, new_f_facts)
            };
            if let (Some(tv), Some(fv)) = (t_pure, f_pure) {
                ctx.facts.push(Ip::Or(vec![
                    Ip::Cmp(IxCmpOp::Eq, phi_ix.clone(), tv, s),
                    Ip::Cmp(IxCmpOp::Eq, phi_ix, fv, s),
                ]));
            } else if new_t_facts.len() + new_f_facts.len() <= 12 {
                let mut tc = vec![Ip::Cmp(IxCmpOp::Eq, phi_ix.clone(), Ix::Var(t_ssa.clone(), w, s), s)];
                tc.extend(t_facts.iter().cloned());
                tc.extend(new_t_facts.iter().cloned());
                let mut fc = vec![Ip::Cmp(IxCmpOp::Eq, phi_ix, Ix::Var(f_ssa.clone(), w, s), s)];
                fc.extend(f_facts.iter().cloned());
                fc.extend(new_f_facts.iter().cloned());
                ctx.facts.push(Ip::Or(vec![ip_and_star(tc), ip_and_star(fc)]));
            }
        } else if new_t_facts.len() + new_f_facts.len() + changed_vars.len() <= 12 {
            let mut tc: Vec<Ip> = Vec::new();
            let mut fc: Vec<Ip> = Vec::new();
            for (vname, _, w, s) in &changed_vars {
                let t_ssa = &tctx.mut_ssa.get(vname).unwrap().0;
                let f_ssa = &fctx.mut_ssa.get(vname).unwrap().0;
                let phi = self.next_id(&format!("var_{}", vname));
                ctx.vars.insert(phi.clone(), (*w, *s));
                let phi_ix = Ix::Var(phi.clone(), *w, *s);
                ctx.mut_ssa.insert(vname.clone(), (phi, *w, *s));
                tc.push(Ip::Cmp(IxCmpOp::Eq, phi_ix.clone(), Ix::Var(t_ssa.clone(), *w, *s), *s));
                fc.push(Ip::Cmp(IxCmpOp::Eq, phi_ix, Ix::Var(f_ssa.clone(), *w, *s), *s));
            }
            tc.extend(t_facts.iter().cloned());
            tc.extend(new_t_facts.iter().cloned());
            fc.extend(f_facts.iter().cloned());
            fc.extend(new_f_facts.iter().cloned());
            ctx.facts.push(Ip::Or(vec![ip_and_star(tc), ip_and_star(fc)]));
        } else {
            for (k, _, _, _) in &changed_vars {
                self.havoc_mut_var(ctx, k);
            }
        }
    }

    fn next_id(&mut self, prefix: &str) -> String {
        self.counter += 1;
        format!("{}_{}", prefix, self.counter)
    }

    fn emit_obl(&mut self, ctx: &OblCtx, goal: Ip, reason: String, loc: &Loc, extra_facts: Vec<Ip>) {
        let mut facts = ctx.facts.clone();
        facts.extend(extra_facts);
        let deferred = goal.has_symbolic_sizeof() || facts.iter().any(|f| f.has_symbolic_sizeof());
        self.obls.push(Obligation {
            goal,
            facts,
            reason,
            fn_name: ctx.fn_name.to_string(),
            loc: loc.clone(),
            deferred,
            outcome: ObligationOutcome::Pending,
            canon_key: String::new(),
            tier: ProofTier::Pending,
            z3_ms: 0.0,
        });
    }

    fn emit_audit(&mut self, kind: &str, detail: String, loc: &Loc) {
        self.audits.push(AuditEntry {
            kind: kind.to_string(),
            detail,
            loc: loc.clone(),
        });
    }

    /// Look up the concrete `(KRef, Vec<Type>)` struct type of `pk` starting from `ctx.var_tys`.
    fn resolve_place_struct_ty(&self, ctx: &OblCtx, pk: &StructPlaceKey) -> Option<(KRef, Vec<Type>)> {
        let (root, fields) = pk.to_parts();
        let mut cur_ty = ctx.var_tys.get(&root)?.clone();
        for fname in &fields {
            let Type::Struct(sref, targs) = cur_ty else {
                return None;
            };
            let (_, sdecl) = self.env.lookup_struct(&sref)?;
            let fdecl = sdecl.fields.iter().find(|f| f.name == *fname)?;
            let mut tenv = HashMap::new();
            for (tv, ta) in sdecl.forall.iter().zip(targs.iter()) {
                tenv.insert(tv.clone(), ta.clone());
            }
            cur_ty = if tenv.is_empty() {
                fdecl.ty.clone()
            } else {
                fdecl.ty.subst_types(&tenv)
            };
        }
        if let Type::Struct(sref, targs) = cur_ty {
            Some((sref, targs))
        } else {
            None
        }
    }

    /// Ensure `pk` and all its struct ancestors with `#:invariant` are opened top-down,
    /// then return (creating if absent) the canonical SMT variable for `pk.<field_name>`.
    fn ensure_field_path_ix(
        &mut self,
        ctx: &mut OblCtx,
        pk: &StructPlaceKey,
        field_name: &str,
        w: u32,
        signed: bool,
    ) -> Ix {
        // Walk ancestors top-down so parent invariants (e.g. PageCache constraining slots.len)
        // are always opened before any nested subfield is allocated!
        let (root, fields) = pk.to_parts();
        let mut cur_pk = StructPlaceKey::Var(root);
        if let Some((sref, targs)) = self.resolve_place_struct_ty(ctx, &cur_pk) {
            self.open_struct_place(ctx, &cur_pk, &sref, &targs);
        }
        for f in &fields {
            cur_pk = StructPlaceKey::Field(Box::new(cur_pk), f.clone());
            if let Some((sref, targs)) = self.resolve_place_struct_ty(ctx, &cur_pk) {
                self.open_struct_place(ctx, &cur_pk, &sref, &targs);
            }
        }
        if let Some(st) = ctx.struct_places.get(pk) {
            if let Some(ix) = st.field_ix.get(field_name) {
                return ix.clone();
            }
        }
        let vn = self.next_id(&format!("sf_{}", field_name));
        ctx.vars.insert(vn.clone(), (w, signed));
        let vix = Ix::Var(vn, w, signed);
        if let Some(st) = ctx.struct_places.get_mut(pk) {
            st.field_ix.insert(field_name.to_string(), vix.clone());
        } else {
            let (sref, targs) = self
                .resolve_place_struct_ty(ctx, pk)
                .unwrap_or_else(|| (KRef::local(""), Vec::new()));
            let mut field_ix = HashMap::new();
            field_ix.insert(field_name.to_string(), vix.clone());
            ctx.struct_places.insert(
                pk.clone(),
                StructPlaceState {
                    struct_ref: sref,
                    type_args: targs,
                    field_ix,
                    opened_fact: Ip::Bool(true),
                    dirty: false,
                    dirty_loc: Loc::unknown(),
                },
            );
        }
        vix
    }

    /// Resolve a field path `fields` starting from an arbitrary struct expression `e`
    /// (supporting place expressions, `StructMake` literals, and opaque rvalues).
    fn resolve_expr_field_path(
        &mut self,
        ctx: &mut OblCtx,
        e: &Expr,
        fields: &[String],
        w: u32,
        signed: bool,
        efacts: &mut Vec<Ip>,
    ) -> Ix {
        if fields.is_empty() {
            let (ix, ex, ef) = self.expr_to_ix_or_fresh(e, ctx, None, 0);
            for (vn, vw, vs) in ex {
                ctx.vars.insert(vn, (vw, vs));
            }
            efacts.extend(ef);
            return ix;
        }
        if let Some(base_pk) = ctx.place_key(e) {
            let parent_pk = base_pk.append_fields(&fields[..fields.len() - 1]);
            let leaf = &fields[fields.len() - 1];
            return self.ensure_field_path_ix(ctx, &parent_pk, leaf, w, signed);
        }
        match &e.kind {
            ExprKind::StructMake {
                struct_ref,
                field_exprs,
                ..
            } => {
                let fidx = self
                    .env
                    .lookup_struct(struct_ref)
                    .and_then(|(_, sd)| sd.fields.iter().position(|f| f.name == fields[0]));
                if let Some(idx) = fidx {
                    if let Some(fe) = field_exprs.get(idx) {
                        return self.resolve_expr_field_path(ctx, fe, &fields[1..], w, signed, efacts);
                    }
                }
            }
            ExprKind::Field { target, field_name } => {
                let mut combined = Vec::with_capacity(1 + fields.len());
                combined.push(field_name.clone());
                combined.extend(fields.iter().cloned());
                return self.resolve_expr_field_path(ctx, target, &combined, w, signed, efacts);
            }
            ExprKind::Call { callee: Callee::TopLevel(_), .. }
            | ExprKind::TailCall { .. }
            | ExprKind::Dispatch { .. } => {
                let syn_name = self.next_id("callres");
                let rty = e.ty_ref().clone();
                if matches!(rty, Type::Struct(_, _)) {
                    ctx.var_tys.insert(syn_name.clone(), rty);
                    let pre = ctx.clone();
                    let empty_s = HashMap::new();
                    self.apply_struct_call_ensures(e, &syn_name, ctx, &pre, &empty_s);
                    let base_pk = StructPlaceKey::Var(syn_name);
                    let parent_pk = base_pk.append_fields(&fields[..fields.len() - 1]);
                    let leaf = &fields[fields.len() - 1];
                    return self.ensure_field_path_ix(ctx, &parent_pk, leaf, w, signed);
                }
            }
            _ => {}
        }
        let vn = self.next_id(&format!("sf_{}", fields.last().unwrap()));
        ctx.vars.insert(vn.clone(), (w, signed));
        Ix::Var(vn, w, signed)
    }

    fn field_ty_of_struct(&self, sref: &KRef, targs: &[Type], fname: &str) -> Option<Type> {
        let (_, sdecl) = self.env.lookup_struct(sref)?;
        let fdecl = sdecl.fields.iter().find(|f| f.name == fname)?;
        let mut tenv = HashMap::new();
        for (tv, ta) in sdecl.forall.iter().zip(targs.iter()) {
            tenv.insert(tv.clone(), ta.clone());
        }
        Some(if tenv.is_empty() {
            fdecl.ty.clone()
        } else {
            fdecl.ty.subst_types(&tenv)
        })
    }

    /// Resolve `Ix::Field` nodes whose root is NOT in `defer_roots` (used at function/view
    /// entry to snapshot immutable/owned param field paths before body execution).
    fn resolve_ix_except(
        &mut self,
        ctx: &mut OblCtx,
        ix: &Ix,
        defer_roots: &HashSet<String>,
    ) -> Ix {
        match ix {
            Ix::Field(f) => {
                if defer_roots.contains(&f.root) {
                    ix.clone()
                } else {
                    let base_pk = ctx.place_key_for_name(&f.root);
                    let parent_pk = base_pk.append_fields(&f.fields[..f.fields.len() - 1]);
                    let leaf = &f.fields[f.fields.len() - 1];
                    self.ensure_field_path_ix(ctx, &parent_pk, leaf, f.width, f.signed)
                }
            }
            Ix::BinOp(op, l, r, w) => Ix::BinOp(
                *op,
                Box::new(self.resolve_ix_except(ctx, l, defer_roots)),
                Box::new(self.resolve_ix_except(ctx, r, defer_roots)),
                *w,
            ),
            Ix::UnOp(op, a, w) => Ix::UnOp(*op, Box::new(self.resolve_ix_except(ctx, a, defer_roots)), *w),
            Ix::Cast(op, a, fw, tw) => {
                Ix::Cast(*op, Box::new(self.resolve_ix_except(ctx, a, defer_roots)), *fw, *tw)
            }
            _ => ix.clone(),
        }
    }

    fn resolve_ip_except(
        &mut self,
        ctx: &mut OblCtx,
        ip: &Ip,
        defer_roots: &HashSet<String>,
    ) -> Ip {
        match ip {
            Ip::Bool(b) => Ip::Bool(*b),
            Ip::Cmp(op, l, r, s) => Ip::Cmp(
                *op,
                self.resolve_ix_except(ctx, l, defer_roots),
                self.resolve_ix_except(ctx, r, defer_roots),
                *s,
            ),
            Ip::And(ps) => Ip::And(ps.iter().map(|p| self.resolve_ip_except(ctx, p, defer_roots)).collect()),
            Ip::Or(ps) => Ip::Or(ps.iter().map(|p| self.resolve_ip_except(ctx, p, defer_roots)).collect()),
            Ip::Not(p) => Ip::Not(Box::new(self.resolve_ip_except(ctx, p, defer_roots))),
            Ip::NoOvf(op, l, r, w, s) => Ip::NoOvf(
                *op,
                self.resolve_ix_except(ctx, l, defer_roots),
                self.resolve_ix_except(ctx, r, defer_roots),
                *w,
                *s,
            ),
        }
    }

    /// Snapshot `Ix::Field(root, ...)` in `ips` for any `root` in `shadowed_roots`
    /// right before those variable names are shadowed.
    fn freeze_ips_for_shadow(
        &mut self,
        ctx: &mut OblCtx,
        ips: &[Ip],
        shadowed_roots: &HashSet<String>,
    ) -> Option<Vec<Ip>> {
        if shadowed_roots.is_empty() || ips.is_empty() {
            return None;
        }
        let needs = ips
            .iter()
            .any(|ip| Self::ip_has_field_ix(ip) && ip.mentions_any(shadowed_roots));
        if !needs {
            return None;
        }
        let mut keep_deferred: HashSet<String> = HashSet::new();
        for ip in ips {
            ip.collect_vars(&mut keep_deferred);
        }
        for r in shadowed_roots {
            keep_deferred.remove(r);
        }
        Some(
            ips.iter()
                .map(|ip| self.resolve_ip_except(ctx, ip, &keep_deferred))
                .collect(),
        )
    }

    fn resolve_ix_with_bindings(
        &mut self,
        ctx: &mut OblCtx,
        ix: &Ix,
        scalar_subst: &HashMap<String, Ix>,
        place_bindings: &HashMap<String, PlaceBinding<'_>>,
        efacts: &mut Vec<Ip>,
    ) -> Ix {
        match ix {
            Ix::Var(n, _, _) => scalar_subst.get(n).cloned().unwrap_or_else(|| ix.clone()),
            Ix::Field(f) => match place_bindings.get(&f.root) {
                Some(PlaceBinding::ZeroInit) => Ix::Lit(0, f.width),
                Some(PlaceBinding::Place(base_pk)) => {
                    let parent_pk = base_pk.append_fields(&f.fields[..f.fields.len() - 1]);
                    let leaf = &f.fields[f.fields.len() - 1];
                    self.ensure_field_path_ix(ctx, &parent_pk, leaf, f.width, f.signed)
                }
                Some(PlaceBinding::Expr(arg_e)) => {
                    self.resolve_expr_field_path(ctx, arg_e, &f.fields, f.width, f.signed, efacts)
                }
                None => {
                    let base_pk = ctx.place_key_for_name(&f.root);
                    let parent_pk = base_pk.append_fields(&f.fields[..f.fields.len() - 1]);
                    let leaf = &f.fields[f.fields.len() - 1];
                    self.ensure_field_path_ix(ctx, &parent_pk, leaf, f.width, f.signed)
                }
            },
            Ix::BinOp(op, l, r, w) => Ix::BinOp(
                *op,
                Box::new(self.resolve_ix_with_bindings(ctx, l, scalar_subst, place_bindings, efacts)),
                Box::new(self.resolve_ix_with_bindings(ctx, r, scalar_subst, place_bindings, efacts)),
                *w,
            ),
            Ix::UnOp(op, a, w) => Ix::UnOp(
                *op,
                Box::new(self.resolve_ix_with_bindings(ctx, a, scalar_subst, place_bindings, efacts)),
                *w,
            ),
            Ix::Cast(op, a, fw, tw) => Ix::Cast(
                *op,
                Box::new(self.resolve_ix_with_bindings(ctx, a, scalar_subst, place_bindings, efacts)),
                *fw,
                *tw,
            ),
            Ix::Lit(_, _) | Ix::SizeOf(_) => ix.clone(),
        }
    }

    fn resolve_ip_with_bindings(
        &mut self,
        ctx: &mut OblCtx,
        ip: &Ip,
        scalar_subst: &HashMap<String, Ix>,
        place_bindings: &HashMap<String, PlaceBinding<'_>>,
        efacts: &mut Vec<Ip>,
    ) -> Ip {
        match ip {
            Ip::Bool(b) => Ip::Bool(*b),
            Ip::Cmp(op, l, r, s) => Ip::Cmp(
                *op,
                self.resolve_ix_with_bindings(ctx, l, scalar_subst, place_bindings, efacts),
                self.resolve_ix_with_bindings(ctx, r, scalar_subst, place_bindings, efacts),
                *s,
            ),
            Ip::And(ps) => Ip::And(
                ps.iter()
                    .map(|p| self.resolve_ip_with_bindings(ctx, p, scalar_subst, place_bindings, efacts))
                    .collect(),
            ),
            Ip::Or(ps) => Ip::Or(
                ps.iter()
                    .map(|p| self.resolve_ip_with_bindings(ctx, p, scalar_subst, place_bindings, efacts))
                    .collect(),
            ),
            Ip::Not(p) => Ip::Not(Box::new(self.resolve_ip_with_bindings(
                ctx,
                p,
                scalar_subst,
                place_bindings,
                efacts,
            ))),
            Ip::NoOvf(op, l, r, w, s) => Ip::NoOvf(
                *op,
                self.resolve_ix_with_bindings(ctx, l, scalar_subst, place_bindings, efacts),
                self.resolve_ix_with_bindings(ctx, r, scalar_subst, place_bindings, efacts),
                *w,
                *s,
            ),
        }
    }

    fn ip_has_field_ix(ip: &Ip) -> bool {
        fn ix_has(ix: &Ix) -> bool {
            match ix {
                Ix::Field(_) => true,
                Ix::BinOp(_, l, r, _) => ix_has(l) || ix_has(r),
                Ix::UnOp(_, a, _) | Ix::Cast(_, a, _, _) => ix_has(a),
                _ => false,
            }
        }
        match ip {
            Ip::Bool(_) => false,
            Ip::Cmp(_, l, r, _) | Ip::NoOvf(_, l, r, _, _) => ix_has(l) || ix_has(r),
            Ip::Not(p) => Self::ip_has_field_ix(p),
            Ip::And(ps) | Ip::Or(ps) => ps.iter().any(Self::ip_has_field_ix),
        }
    }

    /// Open a clean struct place into `ctx.struct_places` so its `#:invariant` fields
    /// (both direct scalar fields and nested `(field sub f)` paths) share canonical SMT variables.
    fn open_struct_place(
        &mut self,
        ctx: &mut OblCtx,
        pk: &StructPlaceKey,
        sref: &KRef,
        targs: &[Type],
    ) {
        if ctx.struct_places.contains_key(pk) {
            return;
        }
        let Some((_, sdecl)) = self.env.lookup_struct(sref) else {
            return;
        };
        let Some(ref inv) = sdecl.invariant else {
            return;
        };
        let inv = inv.clone();
        let inv_fields = sdecl.invariant_fields();
        let mut tenv = HashMap::new();
        for (tv, ta) in sdecl.forall.iter().zip(targs.iter()) {
            tenv.insert(tv.clone(), ta.clone());
        }
        let fields_copy: Vec<(String, Type)> = sdecl
            .fields
            .iter()
            .filter(|f| inv_fields.contains(&f.name))
            .map(|f| (f.name.clone(), f.ty.subst_types(&tenv)))
            .collect();
        let mut field_ix = HashMap::new();
        let mut place_bindings: HashMap<String, PlaceBinding<'_>> = HashMap::new();
        for (fname, fty) in fields_copy {
            match fty {
                Type::Int(w, signed) => {
                    let vn = self.next_id(&format!("sf_{}", fname));
                    ctx.vars.insert(vn.clone(), (w, signed));
                    field_ix.insert(fname, Ix::Var(vn, w, signed));
                }
                Type::Struct(_, _) => {
                    place_bindings.insert(
                        fname.clone(),
                        PlaceBinding::Place(StructPlaceKey::Field(Box::new(pk.clone()), fname)),
                    );
                }
                _ => {}
            }
        }
        // Insert placeholder BEFORE resolving nested `Ix::Field`s to prevent re-entrancy.
        ctx.struct_places.insert(
            pk.clone(),
            StructPlaceState {
                struct_ref: sref.clone(),
                type_args: targs.to_vec(),
                field_ix: field_ix.clone(),
                opened_fact: Ip::Bool(true),
                dirty: false,
                dirty_loc: Loc::unknown(),
            },
        );
        let inv_t = if tenv.is_empty() {
            inv
        } else {
            inv.subst_types(&tenv)
        };
        let mut ef = Vec::new();
        let resolved = self.resolve_ip_with_bindings(ctx, &inv_t, &field_ix, &place_bindings, &mut ef);
        let opened_fact = self.fold_const_ip_sizeof(&resolved);
        ctx.facts.extend(ef);
        ctx.facts.push(opened_fact.clone());
        if let Some(st) = ctx.struct_places.get_mut(pk) {
            st.opened_fact = opened_fact;
        }
    }

    fn flush_struct_place(&mut self, ctx: &mut OblCtx, pk: &StructPlaceKey, use_loc: &Loc) {
        let Some(st) = ctx.struct_places.get_mut(pk) else {
            return;
        };
        if !st.dirty {
            return;
        }
        st.dirty = false;
        let sref = st.struct_ref.clone();
        let targs = st.type_args.clone();
        let field_ix = st.field_ix.clone();
        let obl_loc = if st.dirty_loc.line > 0 {
            st.dirty_loc.clone()
        } else {
            use_loc.clone()
        };
        let Some((_, sdecl)) = self.env.lookup_struct(&sref) else {
            return;
        };
        let Some(ref inv) = sdecl.invariant else {
            return;
        };
        let sname = sdecl.name.clone();
        let inv_fields = sdecl.invariant_fields();
        let mut tenv = HashMap::new();
        for (tv, ta) in sdecl.forall.iter().zip(targs.iter()) {
            tenv.insert(tv.clone(), ta.clone());
        }
        let mut place_bindings: HashMap<String, PlaceBinding<'_>> = HashMap::new();
        for f in &sdecl.fields {
            if inv_fields.contains(&f.name) && matches!(f.ty.subst_types(&tenv), Type::Struct(_, _)) {
                place_bindings.insert(
                    f.name.clone(),
                    PlaceBinding::Place(StructPlaceKey::Field(Box::new(pk.clone()), f.name.clone())),
                );
            }
        }
        let inv_t = if tenv.is_empty() {
            inv.clone()
        } else {
            inv.subst_types(&tenv)
        };
        let mut ef = Vec::new();
        let resolved = self.resolve_ip_with_bindings(ctx, &inv_t, &field_ix, &place_bindings, &mut ef);
        let goal = self.fold_const_ip_sizeof(&resolved);
        self.emit_obl(
            ctx,
            goal,
            format!("struct invariant (#:invariant) of `{}` preserved", sname),
            &obl_loc,
            ef,
        );
    }

    fn flush_matching_places<F>(&mut self, ctx: &mut OblCtx, use_loc: &Loc, pred: F)
    where
        F: Fn(&StructPlaceKey) -> bool,
    {
        let mut keys: Vec<StructPlaceKey> = ctx
            .struct_places
            .iter()
            .filter(|(k, st)| st.dirty && pred(k))
            .map(|(k, _)| k.clone())
            .collect();
        if keys.is_empty() {
            return;
        }
        keys.sort_by_key(|k| k.sort_key());
        for k in keys {
            self.flush_struct_place(ctx, &k, use_loc);
        }
    }

    fn flush_subplaces(&mut self, ctx: &mut OblCtx, target: &StructPlaceKey, use_loc: &Loc) {
        self.flush_matching_places(ctx, use_loc, |k| target.is_prefix_of(k));
    }

    fn flush_overlapping(&mut self, ctx: &mut OblCtx, target: &StructPlaceKey, use_loc: &Loc) {
        self.flush_matching_places(ctx, use_loc, |k| target.overlaps(k));
    }

    fn flush_root(&mut self, ctx: &mut OblCtx, root: &str, use_loc: &Loc) {
        self.flush_matching_places(ctx, use_loc, |k| k.root() == root);
    }

    fn flush_all_dirty(&mut self, ctx: &mut OblCtx, use_loc: &Loc) {
        self.flush_matching_places(ctx, use_loc, |_| true);
    }

    fn emit_struct_make_invariant(
        &mut self,
        ctx: &mut OblCtx,
        sref: &KRef,
        targs: &[Type],
        field_exprs: &[Expr],
        loc: &Loc,
    ) {
        let Some((_, sdecl)) = self.env.lookup_struct(sref) else {
            return;
        };
        let Some(ref inv) = sdecl.invariant else {
            return;
        };
        let inv = inv.clone();
        let sname = sdecl.name.clone();
        let inv_fields = sdecl.invariant_fields();
        let mut tenv = HashMap::new();
        for (tv, ta) in sdecl.forall.iter().zip(targs.iter()) {
            tenv.insert(tv.clone(), ta.clone());
        }
        let field_specs: Vec<(String, Type)> = sdecl
            .fields
            .iter()
            .map(|f| (f.name.clone(), f.ty.subst_types(&tenv)))
            .collect();
        let mut subst = HashMap::new();
        let mut place_bindings: HashMap<String, PlaceBinding<'_>> = HashMap::new();
        let mut efacts = Vec::new();
        for ((fname, fty), fe) in field_specs.iter().zip(field_exprs.iter()) {
            if inv_fields.contains(fname) {
                if fty.is_int() {
                    let (fix, ex, ef) = self.expr_to_ix_or_fresh(fe, ctx, None, 0);
                    for (vn, w, s) in ex {
                        ctx.vars.insert(vn, (w, s));
                    }
                    subst.insert(fname.clone(), fix);
                    efacts.extend(ef);
                } else if matches!(fty, Type::Struct(_, _)) {
                    place_bindings.insert(fname.clone(), PlaceBinding::Expr(fe));
                }
            }
        }
        let inv_t = if tenv.is_empty() {
            inv
        } else {
            inv.subst_types(&tenv)
        };
        let resolved = self.resolve_ip_with_bindings(ctx, &inv_t, &subst, &place_bindings, &mut efacts);
        let goal = self.fold_const_ip_sizeof(&resolved);
        self.emit_obl(
            ctx,
            goal,
            format!("struct invariant (#:invariant) of `{}` on construction", sname),
            loc,
            efacts,
        );
    }

    fn emit_zero_init_struct_invariants(
        &mut self,
        ctx: &mut OblCtx,
        ty: &Type,
        global_name: &str,
        loc: &Loc,
        vis: &mut HashSet<KRef>,
    ) {
        match ty {
            Type::Array(elem, n) if *n > 0 => {
                self.emit_zero_init_struct_invariants(ctx, elem, global_name, loc, vis);
            }
            Type::Struct(sref, targs) => {
                let Some((cref, sdecl)) = self.env.lookup_struct(sref) else {
                    return;
                };
                if !vis.insert(cref) {
                    return;
                }
                let sdecl = sdecl.clone();
                let mut tenv = HashMap::new();
                for (tv, ta) in sdecl.forall.iter().zip(targs.iter()) {
                    tenv.insert(tv.clone(), ta.clone());
                }
                if let Some(ref inv) = sdecl.invariant {
                    let inv_fields = sdecl.invariant_fields();
                    let mut subst = HashMap::new();
                    let mut place_bindings = HashMap::new();
                    for f in &sdecl.fields {
                        if inv_fields.contains(&f.name) {
                            match f.ty.subst_types(&tenv) {
                                Type::Int(w, _) => {
                                    subst.insert(f.name.clone(), Ix::Lit(0, w));
                                }
                                Type::Struct(_, _) => {
                                    place_bindings.insert(f.name.clone(), PlaceBinding::ZeroInit);
                                }
                                _ => {}
                            }
                        }
                    }
                    let inv_t = if tenv.is_empty() {
                        inv.clone()
                    } else {
                        inv.subst_types(&tenv)
                    };
                    let mut ef = Vec::new();
                    let resolved = self.resolve_ip_with_bindings(ctx, &inv_t, &subst, &place_bindings, &mut ef);
                    let goal = self.fold_const_ip_sizeof(&resolved);
                    self.emit_obl(
                        ctx,
                        goal,
                        format!(
                            "struct invariant (#:invariant) of `{}` on zero-initialized global `{}`",
                            sdecl.name, global_name
                        ),
                        loc,
                        ef,
                    );
                }
                for f in &sdecl.fields {
                    let fty = f.ty.subst_types(&tenv);
                    self.emit_zero_init_struct_invariants(ctx, &fty, global_name, loc, vis);
                }
            }
            _ => {}
        }
    }

    fn unwrap_borrow_ty(ty: &Type) -> &Type {
        match ty {
            Type::Ref(inner) | Type::Mut(inner) => inner,
            other => other,
        }
    }

    fn type_invariant_structs(&self, ty: &Type, vis: &mut HashSet<KRef>, out: &mut Vec<String>) {
        match ty {
            Type::Array(e, _)
            | Type::Slice(e, _)
            | Type::Ptr(e)
            | Type::Box(e)
            | Type::Shared(e)
            | Type::In(_, e)
            | Type::AtomicPtr(e)
            | Type::MaybeUninit(e)
            | Type::Ref(e)
            | Type::Mut(e) => self.type_invariant_structs(e, vis, out),
            Type::Struct(sref, targs) => {
                if let Some((cref, sdecl)) = self.env.lookup_struct(sref) {
                    if vis.insert(cref) {
                        if sdecl.invariant.is_some() {
                            out.push(sdecl.name.clone());
                        }
                        let mut tenv = HashMap::new();
                        for (tv, ta) in sdecl.forall.iter().zip(targs.iter()) {
                            tenv.insert(tv.clone(), ta.clone());
                        }
                        for f in &sdecl.fields {
                            self.type_invariant_structs(&f.ty.subst_types(&tenv), vis, out);
                        }
                    }
                }
            }
            Type::Union(uref, targs) => {
                if let Some((cref, udecl)) = self.env.lookup_union(uref) {
                    if vis.insert(cref) {
                        let mut tenv = HashMap::new();
                        for (tv, ta) in udecl.forall.iter().zip(targs.iter()) {
                            tenv.insert(tv.clone(), ta.clone());
                        }
                        for v in &udecl.variants {
                            for f in &v.fields {
                                self.type_invariant_structs(&f.ty.subst_types(&tenv), vis, out);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn fold_const_ix_sizeof(&self, ix: &Ix) -> Ix {
        match ix {
            Ix::SizeOf(ty) => {
                if !crate::kernel::elaborate::type_has_tvar(ty) {
                    let lay = self.env.layout(8);
                    if let Ok(false) = lay.type_size_target_dependent(ty) {
                        if let Ok(sz) = lay.type_size(ty) {
                            return Ix::Lit(sz as i128, 64);
                        }
                    }
                }
                ix.clone()
            }
            Ix::BinOp(op, l, r, w) => Ix::BinOp(
                *op,
                Box::new(self.fold_const_ix_sizeof(l)),
                Box::new(self.fold_const_ix_sizeof(r)),
                *w,
            ),
            Ix::UnOp(op, a, w) => Ix::UnOp(*op, Box::new(self.fold_const_ix_sizeof(a)), *w),
            Ix::Cast(op, a, fw, tw) => {
                Ix::Cast(*op, Box::new(self.fold_const_ix_sizeof(a)), *fw, *tw)
            }
            _ => ix.clone(),
        }
    }

    fn fold_const_ip_sizeof(&self, ip: &Ip) -> Ip {
        match ip {
            Ip::Cmp(op, l, r, s) => Ip::Cmp(
                *op,
                self.fold_const_ix_sizeof(l),
                self.fold_const_ix_sizeof(r),
                *s,
            ),
            Ip::And(ps) => Ip::And(ps.iter().map(|p| self.fold_const_ip_sizeof(p)).collect()),
            Ip::Or(ps) => Ip::Or(ps.iter().map(|p| self.fold_const_ip_sizeof(p)).collect()),
            Ip::Not(p) => Ip::Not(Box::new(self.fold_const_ip_sizeof(p))),
            Ip::NoOvf(op, l, r, w, s) => Ip::NoOvf(
                *op,
                self.fold_const_ix_sizeof(l),
                self.fold_const_ix_sizeof(r),
                *w,
                *s,
            ),
            Ip::Bool(b) => Ip::Bool(*b),
        }
    }

    fn build_fn_tenv(decl: &FnCalleeDecl<'_>, targs: &[Type]) -> HashMap<String, Type> {
        let mut tenv = HashMap::new();
        if let FnCalleeDecl::Fn(dfn) = decl {
            if !dfn.forall.is_empty() && dfn.forall.len() == targs.len() {
                for (tv, ta) in dfn.forall.iter().zip(targs.iter()) {
                    tenv.insert(tv.clone(), ta.clone());
                }
            }
        }
        tenv
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_type_slice_agreement(
        &mut self,
        ctx: &OblCtx,
        actual_ty: &Type,
        expected_ty: &Type,
        reason: &str,
        loc: &Loc,
        subst: &HashMap<String, Ix>,
        tenv: &HashMap<String, Type>,
        ef: &[Ip],
    ) {
        if *actual_ty == Type::Never {
            return;
        }
        let exp2 = if tenv.is_empty() {
            expected_ty.clone()
        } else {
            expected_ty.subst_types(tenv)
        };
        let empty_t: HashMap<String, Type> = HashMap::new();
        match (actual_ty, &exp2) {
            (Type::Slice(aelem, alen), Type::Slice(eelem, elen)) => {
                let elen2 = if subst.is_empty() {
                    (**elen).clone()
                } else {
                    elen.subst_ix(subst)
                };
                let elen3 = self.fold_const_ix_sizeof(&elen2);
                let alen3 = self.fold_const_ix_sizeof(alen);
                if alen3 != elen3 {
                    self.emit_obl(
                        ctx,
                        Ip::Cmp(IxCmpOp::Eq, alen3, elen3, false),
                        reason.to_string(),
                        loc,
                        ef.to_vec(),
                    );
                }
                self.emit_type_slice_agreement(ctx, aelem, eelem, reason, loc, subst, &empty_t, ef);
            }
            (Type::In(_, aelem), Type::In(_, eelem))
            | (Type::Array(aelem, _), Type::Array(eelem, _))
            | (Type::Box(aelem), Type::Box(eelem))
            | (Type::Shared(aelem), Type::Shared(eelem))
            | (Type::Ptr(aelem), Type::Ptr(eelem))
            | (Type::AtomicPtr(aelem), Type::AtomicPtr(eelem))
            | (Type::MaybeUninit(aelem), Type::MaybeUninit(eelem))
            | (Type::Ref(aelem), Type::Ref(eelem))
            | (Type::Mut(aelem), Type::Mut(eelem))
            | (Type::Mut(aelem), Type::Ref(eelem)) => {
                self.emit_type_slice_agreement(ctx, aelem, eelem, reason, loc, subst, &empty_t, ef);
            }
            (Type::Union(_, atargs), Type::Union(_, etargs)) if atargs.len() == etargs.len() => {
                for (aa, ea) in atargs.iter().zip(etargs.iter()) {
                    self.emit_type_slice_agreement(ctx, aa, ea, reason, loc, subst, &empty_t, ef);
                }
            }
            (Type::Fn(aps, aret, _), Type::Fn(eps, eret, _)) if aps.len() == eps.len() => {
                let mut fn_subst = subst.clone();
                for (ap, ep) in aps.iter().zip(eps.iter()) {
                    if let (Type::Int(aw, asgn), Type::Int(_, _)) = (ap.ty.clone(), ep.ty.clone()) {
                        fn_subst.insert(ep.name.clone(), Ix::Var(ap.name.clone(), aw, asgn));
                    }
                }
                for (ap, ep) in aps.iter().zip(eps.iter()) {
                    self.emit_type_slice_agreement(
                        ctx,
                        &ap.ty,
                        &ep.ty,
                        reason,
                        loc,
                        &fn_subst,
                        &empty_t,
                        ef,
                    );
                }
                self.emit_type_slice_agreement(
                    ctx, aret, eret, reason, loc, &fn_subst, &empty_t, ef,
                );
            }
            _ => {}
        }
    }

    fn build_params_subst(
        &mut self,
        ghosts: &[KGhost],
        params: &[KParam],
        gargs: &[Ix],
        args: &[Expr],
        ctx: &OblCtx,
    ) -> (HashMap<String, Ix>, Vec<(String, u32, bool)>, Vec<Ip>) {
        let mut subst = HashMap::new();
        let mut extras = Vec::new();
        let mut efacts = Vec::new();
        for (g, ga) in ghosts.iter().zip(gargs.iter()) {
            subst.insert(g.name.clone(), ga.clone());
        }
        for (p, a) in params.iter().zip(args.iter()) {
            if p.mode != Mode::Mut && p.ty.is_int() {
                let (aix, ex, ef) = self.expr_to_ix_or_fresh(a, ctx, None, 0);
                subst.insert(p.name.clone(), aix);
                extras.extend(ex);
                efacts.extend(ef);
            }
        }
        (subst, extras, efacts)
    }

    fn expr_to_ix(
        &self,
        e: &Expr,
        immut: &ScopeMap<(u32, bool)>,
        place_ctx: Option<&OblCtx>,
    ) -> Option<Ix> {
        match &e.kind {
            ExprKind::Int(v) => {
                if let Type::Int(w, _) = e.ty_ref() {
                    Some(Ix::Lit(*v, *w))
                } else {
                    None
                }
            }
            ExprKind::Var { name, top_ref: None } => {
                if let Type::Int(w, s) = e.ty_ref() {
                    if immut.contains_key(name) {
                        return Some(Ix::Var(name.clone(), *w, *s));
                    }
                    if let Some(pctx) = place_ctx {
                        if !pctx.escaped_vars.contains(name) {
                            if let Some((ssa, sw, ss)) = pctx.mut_ssa.get(name) {
                                if *sw == *w && *ss == *s {
                                    return Some(Ix::Var(ssa.clone(), *w, *s));
                                }
                            }
                        }
                    }
                }
                None
            }
            ExprKind::Var { top_ref: Some(r), .. } => {
                if let Type::Int(w, _) = e.ty_ref() {
                    if let Some((_, cdecl)) = self.env.lookup_const(r) {
                        if let ExprKind::Int(v) = cdecl.init.kind {
                            return Some(Ix::Lit(v, *w));
                        }
                    }
                }
                None
            }
            ExprKind::Field { target, field_name } => {
                if let Some(pctx) = place_ctx {
                    if let Some(pk) = pctx.place_key(target) {
                        if let Some(st) = pctx.struct_places.get(&pk) {
                            if let Some(ix) = st.field_ix.get(field_name) {
                                return Some(ix.clone());
                            }
                        }
                    }
                }
                None
            }
            ExprKind::SizeOf(ty) => Some(Ix::SizeOf(Box::new(ty.clone()))),
            ExprKind::Prim { op, type_arg, args, .. } => {
                let ty = e.ty_ref();
                if args.len() == 2 {
                    if let Type::Int(w, s) = *ty {
                        let iop = match op.as_str() {
                            "+" | "+!" => Some(IxBinOp::Add),
                            "-" | "-!" => Some(IxBinOp::Sub),
                            "*" | "*!" => Some(IxBinOp::Mul),
                            "bitand" => Some(IxBinOp::BitAnd),
                            "bitor" => Some(IxBinOp::BitOr),
                            "bitxor" => Some(IxBinOp::BitXor),
                            "shl" => Some(IxBinOp::Shl),
                            "shr" => Some(if s { IxBinOp::AShr } else { IxBinOp::LShr }),
                            _ => None,
                        };
                        if let Some(binop) = iop {
                            let ax = self.expr_to_ix(&args[0], immut, place_ctx)?;
                            let bx = self.expr_to_ix(&args[1], immut, place_ctx)?;
                            return Some(Ix::BinOp(binop, Box::new(ax), Box::new(bx), w));
                        }
                    }
                } else if args.len() == 1 {
                    match op.as_str() {
                        "bitnot" | "neg" => {
                            if let Type::Int(w, _) = *ty {
                                let ax = self.expr_to_ix(&args[0], immut, place_ctx)?;
                                let uop = if op == "bitnot" {
                                    IxUnOp::BitNot
                                } else {
                                    IxUnOp::Neg
                                };
                                return Some(Ix::UnOp(uop, Box::new(ax), w));
                            }
                        }
                        "zext" | "sext" | "trunc" => {
                            if let (Some(Type::Int(to_w, _)), Type::Int(from_w, _)) =
                                (type_arg, args[0].ty_ref())
                            {
                                let ax = self.expr_to_ix(&args[0], immut, place_ctx)?;
                                let cop = match op.as_str() {
                                    "zext" => IxCastOp::Zext,
                                    "sext" => IxCastOp::Sext,
                                    _ => IxCastOp::Trunc,
                                };
                                return Some(Ix::Cast(cop, Box::new(ax), *from_w, *to_w));
                            }
                        }
                        _ => {}
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn expr_to_ip_true(
        &self,
        e: &Expr,
        immut: &ScopeMap<(u32, bool)>,
        place_ctx: Option<&OblCtx>,
    ) -> Vec<Ip> {
        match &e.kind {
            ExprKind::Bool(true) => Vec::new(),
            ExprKind::Bool(false) => vec![Ip::Bool(false)],
            ExprKind::Prim { op, args, .. } => match op.as_str() {
                "likely" | "unlikely" if args.len() == 1 => {
                    self.expr_to_ip_true(&args[0], immut, place_ctx)
                }
                "cpu-has?" => cpu_has_expr_to_ip(e).into_iter().collect(),
                "=" | "!=" | "<" | "<=" | ">" | ">=" if args.len() == 2 => {
                    if let (Some(ax), Some(bx), Type::Int(_, s)) = (
                        self.expr_to_ix(&args[0], immut, place_ctx),
                        self.expr_to_ix(&args[1], immut, place_ctx),
                        args[0].ty_ref(),
                    ) {
                        let cop = match op.as_str() {
                            "=" => IxCmpOp::Eq,
                            "!=" => IxCmpOp::Ne,
                            "<" => IxCmpOp::Lt,
                            "<=" => IxCmpOp::Le,
                            ">" => IxCmpOp::Gt,
                            _ => IxCmpOp::Ge,
                        };
                        vec![Ip::Cmp(cop, ax, bx, *s)]
                    } else {
                        Vec::new()
                    }
                }
                "and" => args
                    .iter()
                    .flat_map(|a| self.expr_to_ip_true(a, immut, place_ctx))
                    .collect(),
                "or" => {
                    let parts: Option<Vec<Ip>> = args
                        .iter()
                        .map(|a| self.expr_to_ip_exact(a, immut, place_ctx))
                        .collect();
                    parts.map(|ps| vec![Ip::Or(ps)]).unwrap_or_default()
                }
                "not" if args.len() == 1 => self.expr_to_ip_false(&args[0], immut, place_ctx),
                _ => Vec::new(),
            },
            _ => Vec::new(),
        }
    }

    fn expr_to_ip_false(
        &self,
        e: &Expr,
        immut: &ScopeMap<(u32, bool)>,
        place_ctx: Option<&OblCtx>,
    ) -> Vec<Ip> {
        match &e.kind {
            ExprKind::Bool(true) => vec![Ip::Bool(false)],
            ExprKind::Bool(false) => Vec::new(),
            ExprKind::Prim { op, args, .. } => match op.as_str() {
                "likely" | "unlikely" if args.len() == 1 => {
                    self.expr_to_ip_false(&args[0], immut, place_ctx)
                }
                "cpu-has?" => cpu_has_expr_to_ip(e)
                    .map(|p| vec![Ip::Not(Box::new(p))])
                    .unwrap_or_default(),
                "=" | "!=" | "<" | "<=" | ">" | ">=" if args.len() == 2 => {
                    if let (Some(ax), Some(bx), Type::Int(_, s)) = (
                        self.expr_to_ix(&args[0], immut, place_ctx),
                        self.expr_to_ix(&args[1], immut, place_ctx),
                        args[0].ty_ref(),
                    ) {
                        let cop = match op.as_str() {
                            "=" => IxCmpOp::Ne,
                            "!=" => IxCmpOp::Eq,
                            "<" => IxCmpOp::Ge,
                            "<=" => IxCmpOp::Gt,
                            ">" => IxCmpOp::Le,
                            _ => IxCmpOp::Lt,
                        };
                        vec![Ip::Cmp(cop, ax, bx, *s)]
                    } else {
                        Vec::new()
                    }
                }
                "or" => args
                    .iter()
                    .flat_map(|a| self.expr_to_ip_false(a, immut, place_ctx))
                    .collect(),
                "and" => {
                    let parts: Option<Vec<Ip>> = args
                        .iter()
                        .map(|a| self.expr_to_ip_exact(a, immut, place_ctx))
                        .collect();
                    parts
                        .map(|ps| vec![Ip::Not(Box::new(Ip::And(ps)))])
                        .unwrap_or_default()
                }
                "not" if args.len() == 1 => self.expr_to_ip_true(&args[0], immut, place_ctx),
                _ => Vec::new(),
            },
            _ => Vec::new(),
        }
    }

    fn expr_to_ip_exact(
        &self,
        e: &Expr,
        immut: &ScopeMap<(u32, bool)>,
        place_ctx: Option<&OblCtx>,
    ) -> Option<Ip> {
        match &e.kind {
            ExprKind::Bool(v) => Some(Ip::Bool(*v)),
            ExprKind::Prim { op, args, .. } => match op.as_str() {
                "likely" | "unlikely" if args.len() == 1 => {
                    self.expr_to_ip_exact(&args[0], immut, place_ctx)
                }
                "cpu-has?" => cpu_has_expr_to_ip(e),
                "=" | "!=" | "<" | "<=" | ">" | ">=" if args.len() == 2 => {
                    let ax = self.expr_to_ix(&args[0], immut, place_ctx)?;
                    let bx = self.expr_to_ix(&args[1], immut, place_ctx)?;
                    let Type::Int(_, s) = *args[0].ty_ref() else {
                        return None;
                    };
                    let cop = match op.as_str() {
                        "=" => IxCmpOp::Eq,
                        "!=" => IxCmpOp::Ne,
                        "<" => IxCmpOp::Lt,
                        "<=" => IxCmpOp::Le,
                        ">" => IxCmpOp::Gt,
                        _ => IxCmpOp::Ge,
                    };
                    Some(Ip::Cmp(cop, ax, bx, s))
                }
                "and" => {
                    let ps: Option<Vec<Ip>> = args
                        .iter()
                        .map(|a| self.expr_to_ip_exact(a, immut, place_ctx))
                        .collect();
                    ps.map(Ip::And)
                }
                "or" => {
                    let ps: Option<Vec<Ip>> = args
                        .iter()
                        .map(|a| self.expr_to_ip_exact(a, immut, place_ctx))
                        .collect();
                    ps.map(Ip::Or)
                }
                "not" if args.len() == 1 => self
                    .expr_to_ip_exact(&args[0], immut, place_ctx)
                    .map(|p| Ip::Not(Box::new(p))),
                _ => None,
            },
            _ => None,
        }
    }

    fn expr_unsigned_bit_bound(&self, e: &Expr, ctx: &OblCtx, w: u32) -> u32 {
        let mask = bv_mask(w);
        match &e.kind {
            ExprKind::Int(v) => w.min(u128_bit_len((*v as u128) & mask)),
            ExprKind::Prim { op, args, .. } => match op.as_str() {
                "simd-movemask" if args.len() == 1 => {
                    if let Type::Simd(_, lanes) = args[0].ty_ref() {
                        w.min(*lanes as u32)
                    } else {
                        w
                    }
                }
                "simd-mask-count" if args.len() == 1 => {
                    if let Type::Simd(_, lanes) = args[0].ty_ref() {
                        w.min(u128_bit_len(*lanes as u128))
                    } else {
                        w
                    }
                }
                "bitand" if args.len() == 2 => self
                    .expr_unsigned_bit_bound(&args[0], ctx, w)
                    .min(self.expr_unsigned_bit_bound(&args[1], ctx, w)),
                "shr" if args.len() == 2 => {
                    if let (Type::Int(_, false), ExprKind::Int(s)) = (e.ty_ref(), &args[1].kind) {
                        self.expr_unsigned_bit_bound(&args[0], ctx, w)
                            .saturating_sub((*s).max(0) as u32)
                    } else {
                        w
                    }
                }
                _ => w,
            },
            ExprKind::Var { name, top_ref: None } => {
                let Type::Int(vw, false) = *e.ty_ref() else {
                    return w;
                };
                let lookup_name: &str = if ctx.immut_vars.contains_key(name) {
                    name.as_str()
                } else if !ctx.escaped_vars.contains(name) {
                    match ctx.mut_ssa.get(name) {
                        Some((ssa, sw, ss)) if *sw == vw && !*ss => ssa.as_str(),
                        _ => return w,
                    }
                } else {
                    return w;
                };
                let vmask = bv_mask(vw);
                let mut flat = Vec::new();
                for f in &ctx.facts {
                    flatten_conjuncts(f, &mut flat);
                }
                let mut best = w;
                for f in flat {
                    let cand: Option<u32> = match f {
                        Ip::Cmp(IxCmpOp::Lt, Ix::Var(n, var_w, false), Ix::Lit(b, _), false)
                        | Ip::Cmp(IxCmpOp::Gt, Ix::Lit(b, _), Ix::Var(n, var_w, false), false)
                            if n == lookup_name && *var_w == vw =>
                        {
                            if *b >= 0 && (*b as u128) <= vmask {
                                let bu = *b as u128;
                                Some(if bu > 0 { u128_bit_len(bu - 1) } else { 0 })
                            } else {
                                None
                            }
                        }
                        Ip::Cmp(IxCmpOp::Le, Ix::Var(n, var_w, false), Ix::Lit(b, _), false)
                        | Ip::Cmp(IxCmpOp::Ge, Ix::Lit(b, _), Ix::Var(n, var_w, false), false)
                        | Ip::Cmp(IxCmpOp::Eq, Ix::Var(n, var_w, false), Ix::Lit(b, _), _)
                        | Ip::Cmp(IxCmpOp::Eq, Ix::Lit(b, _), Ix::Var(n, var_w, false), _)
                            if n == lookup_name && *var_w == vw =>
                        {
                            if *b >= 0 && (*b as u128) <= vmask {
                                Some(u128_bit_len(*b as u128))
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    if let Some(c) = cand {
                        best = best.min(c);
                    }
                }
                best
            }
            _ => w,
        }
    }

    fn prim_result_facts(&self, e: &Expr, res_ix: &Ix, ctx: &OblCtx) -> Vec<Ip> {
        let ExprKind::Prim { op, args, .. } = &e.kind else {
            return Vec::new();
        };
        let ty = e.ty_ref();
        match op.as_str() {
            "simd-movemask" if args.len() == 1 => {
                if let Type::Simd(_, lanes) = args[0].ty_ref() {
                    if *lanes < 64 {
                        return vec![Ip::Cmp(
                            IxCmpOp::Lt,
                            res_ix.clone(),
                            Ix::Lit(1i128 << (*lanes as u32), 64),
                            false,
                        )];
                    }
                }
                Vec::new()
            }
            "simd-mask-count" if args.len() == 1 => {
                if let Type::Simd(_, lanes) = args[0].ty_ref() {
                    return vec![Ip::Cmp(
                        IxCmpOp::Le,
                        res_ix.clone(),
                        Ix::Lit(*lanes as i128, 64),
                        false,
                    )];
                }
                Vec::new()
            }
            "popcnt" if args.len() == 1 => {
                let Type::Int(w, s) = *ty else { return Vec::new() };
                let mut out = vec![Ip::Cmp(IxCmpOp::Le, res_ix.clone(), Ix::Lit(w as i128, w), s)];
                if s {
                    out.push(Ip::Cmp(IxCmpOp::Ge, res_ix.clone(), Ix::Lit(0, w), true));
                } else {
                    let k = self.expr_unsigned_bit_bound(&args[0], ctx, w);
                    if k < w {
                        out.push(Ip::Cmp(IxCmpOp::Le, res_ix.clone(), Ix::Lit(k as i128, w), false));
                    }
                }
                out
            }
            "ctz" if args.len() == 1 => {
                let Type::Int(w, s) = *ty else { return Vec::new() };
                let mut out = vec![Ip::Cmp(IxCmpOp::Le, res_ix.clone(), Ix::Lit(w as i128, w), s)];
                if s {
                    out.push(Ip::Cmp(IxCmpOp::Ge, res_ix.clone(), Ix::Lit(0, w), true));
                }
                if let Some(x_ix) = self.expr_to_ix(&args[0], &ctx.immut_vars, Some(ctx)) {
                    let k = if s {
                        w
                    } else {
                        self.expr_unsigned_bit_bound(&args[0], ctx, w)
                    };
                    out.push(Ip::Or(vec![
                        Ip::Cmp(IxCmpOp::Eq, x_ix, Ix::Lit(0, w), false),
                        Ip::Cmp(IxCmpOp::Lt, res_ix.clone(), Ix::Lit(k as i128, w), s),
                    ]));
                }
                out
            }
            "clz" if args.len() == 1 => {
                let Type::Int(w, s) = *ty else { return Vec::new() };
                let mut out = vec![Ip::Cmp(IxCmpOp::Le, res_ix.clone(), Ix::Lit(w as i128, w), s)];
                if s {
                    out.push(Ip::Cmp(IxCmpOp::Ge, res_ix.clone(), Ix::Lit(0, w), true));
                }
                if let Some(x_ix) = self.expr_to_ix(&args[0], &ctx.immut_vars, Some(ctx)) {
                    out.push(Ip::Or(vec![
                        Ip::Cmp(IxCmpOp::Eq, x_ix, Ix::Lit(0, w), false),
                        Ip::Cmp(IxCmpOp::Lt, res_ix.clone(), Ix::Lit(w as i128, w), s),
                    ]));
                }
                out
            }
            "rem" if args.len() == 2 => {
                if let Type::Int(w, false) = *ty {
                    if let Some(b_ix) = self.expr_to_ix(&args[1], &ctx.immut_vars, Some(ctx)) {
                        return vec![Ip::Or(vec![
                            Ip::Cmp(IxCmpOp::Eq, b_ix.clone(), Ix::Lit(0, w), false),
                            Ip::Cmp(IxCmpOp::Lt, res_ix.clone(), b_ix, false),
                        ])];
                    }
                }
                Vec::new()
            }
            "/" if args.len() == 2 => {
                if let Type::Int(w, false) = *ty {
                    if let (Some(a_ix), Some(b_ix)) = (
                        self.expr_to_ix(&args[0], &ctx.immut_vars, Some(ctx)),
                        self.expr_to_ix(&args[1], &ctx.immut_vars, Some(ctx)),
                    ) {
                        return vec![Ip::Or(vec![
                            Ip::Cmp(IxCmpOp::Eq, b_ix, Ix::Lit(0, w), false),
                            Ip::Cmp(IxCmpOp::Le, res_ix.clone(), a_ix, false),
                        ])];
                    }
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn build_call_subst(
        &mut self,
        decl: &FnCalleeDecl<'_>,
        gargs: &[Ix],
        args: &[Expr],
        ctx: &OblCtx,
    ) -> (HashMap<String, Ix>, Vec<(String, u32, bool)>, Vec<Ip>) {
        let mut subst = HashMap::new();
        let mut extras = Vec::new();
        let mut efacts = Vec::new();
        for (g, ga) in decl.ghosts().iter().zip(gargs.iter()) {
            subst.insert(g.name.clone(), ga.clone());
        }
        for (p, a) in decl.params().iter().zip(args.iter()) {
            if p.mode != Mode::Mut && p.ty.is_int() {
                let (aix, ex, ef) = self.expr_to_ix_or_fresh(a, ctx, None, 0);
                subst.insert(p.name.clone(), aix);
                extras.extend(ex);
                efacts.extend(ef);
            }
        }
        (subst, extras, efacts)
    }

    fn lookup_expr_field_ix(
        &mut self,
        e: &Expr,
        fields: &[String],
        w: u32,
        signed: bool,
        ctx: &OblCtx,
    ) -> (Ix, Vec<(String, u32, bool)>, Vec<Ip>) {
        if fields.is_empty() {
            return self.expr_to_ix_or_fresh(e, ctx, None, 0);
        }
        if let Some(base_pk) = ctx.place_key(e) {
            let parent_pk = base_pk.append_fields(&fields[..fields.len() - 1]);
            let leaf = &fields[fields.len() - 1];
            if let Some(st) = ctx.struct_places.get(&parent_pk) {
                if let Some(ix) = st.field_ix.get(leaf) {
                    return (ix.clone(), Vec::new(), Vec::new());
                }
            }
        }
        match &e.kind {
            ExprKind::StructMake {
                struct_ref,
                field_exprs,
                ..
            } => {
                let fidx = self
                    .env
                    .lookup_struct(struct_ref)
                    .and_then(|(_, sd)| sd.fields.iter().position(|f| f.name == fields[0]));
                if let Some(idx) = fidx {
                    if let Some(fe) = field_exprs.get(idx) {
                        return self.lookup_expr_field_ix(fe, &fields[1..], w, signed, ctx);
                    }
                }
            }
            ExprKind::Field { target, field_name } => {
                let mut combined = Vec::with_capacity(1 + fields.len());
                combined.push(field_name.clone());
                combined.extend(fields.iter().cloned());
                return self.lookup_expr_field_ix(target, &combined, w, signed, ctx);
            }
            _ => {}
        }
        let vn = self.next_id(&format!("sf_{}", fields.last().unwrap()));
        (Ix::Var(vn.clone(), w, signed), vec![(vn, w, signed)], Vec::new())
    }

    fn resolve_ix_readonly(
        &mut self,
        ix: &Ix,
        scalar_subst: &HashMap<String, Ix>,
        arg_exprs: &HashMap<String, &Expr>,
        ctx: &OblCtx,
        extras: &mut Vec<(String, u32, bool)>,
        efacts: &mut Vec<Ip>,
    ) -> Ix {
        match ix {
            Ix::Var(n, _, _) => scalar_subst.get(n).cloned().unwrap_or_else(|| ix.clone()),
            Ix::Field(f) => {
                if let Some(&arg_e) = arg_exprs.get(&f.root) {
                    let (rix, ex, ef) =
                        self.lookup_expr_field_ix(arg_e, &f.fields, f.width, f.signed, ctx);
                    extras.extend(ex);
                    efacts.extend(ef);
                    rix
                } else {
                    let base_pk = ctx.place_key_for_name(&f.root);
                    let parent_pk = base_pk.append_fields(&f.fields[..f.fields.len() - 1]);
                    let leaf = &f.fields[f.fields.len() - 1];
                    if let Some(st) = ctx.struct_places.get(&parent_pk) {
                        if let Some(found) = st.field_ix.get(leaf) {
                            return found.clone();
                        }
                    }
                    let vn = self.next_id(&format!("sf_{}", leaf));
                    extras.push((vn.clone(), f.width, f.signed));
                    Ix::Var(vn, f.width, f.signed)
                }
            }
            Ix::BinOp(op, l, r, w) => Ix::BinOp(
                *op,
                Box::new(self.resolve_ix_readonly(l, scalar_subst, arg_exprs, ctx, extras, efacts)),
                Box::new(self.resolve_ix_readonly(r, scalar_subst, arg_exprs, ctx, extras, efacts)),
                *w,
            ),
            Ix::UnOp(op, a, w) => Ix::UnOp(
                *op,
                Box::new(self.resolve_ix_readonly(a, scalar_subst, arg_exprs, ctx, extras, efacts)),
                *w,
            ),
            Ix::Cast(op, a, fw, tw) => Ix::Cast(
                *op,
                Box::new(self.resolve_ix_readonly(a, scalar_subst, arg_exprs, ctx, extras, efacts)),
                *fw,
                *tw,
            ),
            Ix::Lit(_, _) | Ix::SizeOf(_) => ix.clone(),
        }
    }

    fn resolve_ip_readonly(
        &mut self,
        ip: &Ip,
        scalar_subst: &HashMap<String, Ix>,
        arg_exprs: &HashMap<String, &Expr>,
        ctx: &OblCtx,
        extras: &mut Vec<(String, u32, bool)>,
        efacts: &mut Vec<Ip>,
    ) -> Ip {
        match ip {
            Ip::Bool(b) => Ip::Bool(*b),
            Ip::Cmp(op, l, r, s) => Ip::Cmp(
                *op,
                self.resolve_ix_readonly(l, scalar_subst, arg_exprs, ctx, extras, efacts),
                self.resolve_ix_readonly(r, scalar_subst, arg_exprs, ctx, extras, efacts),
                *s,
            ),
            Ip::And(ps) => Ip::And(
                ps.iter()
                    .map(|p| self.resolve_ip_readonly(p, scalar_subst, arg_exprs, ctx, extras, efacts))
                    .collect(),
            ),
            Ip::Or(ps) => Ip::Or(
                ps.iter()
                    .map(|p| self.resolve_ip_readonly(p, scalar_subst, arg_exprs, ctx, extras, efacts))
                    .collect(),
            ),
            Ip::Not(p) => Ip::Not(Box::new(
                self.resolve_ip_readonly(p, scalar_subst, arg_exprs, ctx, extras, efacts),
            )),
            Ip::NoOvf(op, l, r, w, s) => Ip::NoOvf(
                *op,
                self.resolve_ix_readonly(l, scalar_subst, arg_exprs, ctx, extras, efacts),
                self.resolve_ix_readonly(r, scalar_subst, arg_exprs, ctx, extras, efacts),
                *w,
                *s,
            ),
        }
    }

    fn preopen_ensures_arg_fields(
        &mut self,
        ctx: &mut OblCtx,
        ensures: &[Ip],
        params: &[KParam],
        args: &[Expr],
        skip_names: &HashSet<String>,
    ) {
        if ensures.is_empty() || !ensures.iter().any(Self::ip_has_field_ix) {
            return;
        }
        fn collect_fields_ix(ix: &Ix, out: &mut Vec<(String, Vec<String>, u32, bool)>) {
            match ix {
                Ix::Field(f) => out.push((f.root.clone(), f.fields.clone(), f.width, f.signed)),
                Ix::BinOp(_, l, r, _) => {
                    collect_fields_ix(l, out);
                    collect_fields_ix(r, out);
                }
                Ix::UnOp(_, a, _) | Ix::Cast(_, a, _, _) => collect_fields_ix(a, out),
                _ => {}
            }
        }
        fn collect_fields_ip(ip: &Ip, out: &mut Vec<(String, Vec<String>, u32, bool)>) {
            match ip {
                Ip::Bool(_) => {}
                Ip::Cmp(_, l, r, _) | Ip::NoOvf(_, l, r, _, _) => {
                    collect_fields_ix(l, out);
                    collect_fields_ix(r, out);
                }
                Ip::Not(p) => collect_fields_ip(p, out),
                Ip::And(ps) | Ip::Or(ps) => {
                    for p in ps {
                        collect_fields_ip(p, out);
                    }
                }
            }
        }
        let mut fpaths = Vec::new();
        for ens in ensures {
            collect_fields_ip(ens, &mut fpaths);
        }
        for (root, fields, w, signed) in fpaths {
            if skip_names.contains(&root) {
                continue;
            }
            if let Some((_, arg)) = params.iter().zip(args.iter()).find(|(p, _)| p.name == root) {
                if let Some(base_pk) = ctx.place_key(arg) {
                    let parent_pk = base_pk.append_fields(&fields[..fields.len() - 1]);
                    let leaf = &fields[fields.len() - 1];
                    self.ensure_field_path_ix(ctx, &parent_pk, leaf, w, signed);
                }
            }
        }
    }

    fn record_struct_make_fields(
        &mut self,
        e: &Expr,
        pk: &StructPlaceKey,
        ctx: &mut OblCtx,
        arg_ctx: &OblCtx,
        shadow_subst: &HashMap<String, Ix>,
    ) {
        let ExprKind::StructMake {
            struct_ref,
            type_args,
            field_exprs,
            ..
        } = &e.kind
        else {
            return;
        };
        let Some((_, sdecl)) = self.env.lookup_struct(struct_ref) else {
            return;
        };
        let mut tenv = HashMap::new();
        for (tv, ta) in sdecl.forall.iter().zip(type_args.iter()) {
            tenv.insert(tv.clone(), ta.clone());
        }
        let field_specs: Vec<(String, Type)> = sdecl
            .fields
            .iter()
            .map(|f| (f.name.clone(), f.ty.subst_types(&tenv)))
            .collect();
        let mut field_ix = HashMap::new();
        for ((fname, fty), fe) in field_specs.iter().zip(field_exprs.iter()) {
            if fty.is_int() {
                let (fix, ex, ef) = self.expr_to_ix_or_fresh(fe, arg_ctx, None, 0);
                let fix2 = if shadow_subst.is_empty() {
                    fix
                } else {
                    fix.subst_ix(shadow_subst)
                };
                for (vn, w, s) in ex {
                    ctx.vars.insert(vn, (w, s));
                }
                for f in ef {
                    ctx.facts.push(if shadow_subst.is_empty() {
                        f
                    } else {
                        f.subst_ix(shadow_subst)
                    });
                }
                field_ix.insert(fname.clone(), fix2);
            } else if matches!(fty, Type::Struct(_, _)) {
                let sub_pk = StructPlaceKey::Field(Box::new(pk.clone()), fname.clone());
                if matches!(fe.kind, ExprKind::StructMake { .. }) {
                    self.record_struct_make_fields(fe, &sub_pk, ctx, arg_ctx, shadow_subst);
                } else if let Some(src_pk) = arg_ctx.place_key(fe) {
                    // Copy already-known field bindings from the source sub-struct place
                    let prefix_entries: Vec<(StructPlaceKey, StructPlaceState)> = arg_ctx
                        .struct_places
                        .iter()
                        .filter(|(k, _)| src_pk.is_prefix_of(k))
                        .map(|(k, st)| (k.clone(), st.clone()))
                        .collect();
                    let (_, src_parts) = src_pk.to_parts();
                    for (k, mut st) in prefix_entries {
                        let (_, k_parts) = k.to_parts();
                        let tail = &k_parts[src_parts.len()..];
                        let dst_k = sub_pk.append_fields(tail);
                        if !shadow_subst.is_empty() {
                            for ix in st.field_ix.values_mut() {
                                *ix = ix.subst_ix(shadow_subst);
                            }
                            st.opened_fact = st.opened_fact.subst_ix(shadow_subst);
                        }
                        st.dirty = false;
                        ctx.struct_places.insert(dst_k, st);
                    }
                }
            }
        }
        if !field_ix.is_empty() {
            if let Some(st) = ctx.struct_places.get_mut(pk) {
                for (k, v) in field_ix {
                    st.field_ix.insert(k, v);
                }
            } else {
                ctx.struct_places.insert(
                    pk.clone(),
                    StructPlaceState {
                        struct_ref: struct_ref.clone(),
                        type_args: type_args.clone(),
                        field_ix,
                        opened_fact: Ip::Bool(true),
                        dirty: false,
                        dirty_loc: Loc::unknown(),
                    },
                );
            }
        }
    }

    /// Resolve `#:ensures` of a struct-returning (or Unit-returning) call into `ctx`,
    /// binding `"result"` to `StructPlaceKey::Var(bound_name)` when `bound_name` is provided.
    fn apply_struct_call_ensures(
        &mut self,
        call_expr: &Expr,
        bound_name: &str,
        ctx: &mut OblCtx,
        arg_ctx: &OblCtx,
        shadow_subst: &HashMap<String, Ix>,
    ) {
        let (ghosts, params, ensures, tenv, gargs, args): (
            Vec<KGhost>,
            Vec<KParam>,
            Vec<Ip>,
            HashMap<String, Type>,
            &[Ix],
            &[Expr],
        ) = match &call_expr.kind {
            ExprKind::Call {
                callee: Callee::TopLevel(cref),
                type_args,
                ghost_args,
                args,
            } => {
                let Some((_, decl)) = self.env.lookup_fn(cref) else {
                    return;
                };
                if decl.ensures().is_empty() {
                    return;
                }
                let tenv = Self::build_fn_tenv(&decl, type_args);
                (
                    decl.ghosts().to_vec(),
                    decl.params().to_vec(),
                    decl.ensures().to_vec(),
                    tenv,
                    ghost_args.as_slice(),
                    args.as_slice(),
                )
            }
            ExprKind::TailCall {
                callee: cref,
                type_args,
                args,
            } => {
                let Some((_, decl)) = self.env.lookup_fn(cref) else {
                    return;
                };
                if decl.ensures().is_empty() {
                    return;
                }
                let tenv = Self::build_fn_tenv(&decl, type_args);
                (
                    decl.ghosts().to_vec(),
                    decl.params().to_vec(),
                    decl.ensures().to_vec(),
                    tenv,
                    &[],
                    args.as_slice(),
                )
            }
            ExprKind::Dispatch { table, args, .. } => {
                let Some((_, dt)) = self.env.lookup_dispatch_table(table) else {
                    return;
                };
                if dt.ensures.is_empty() {
                    return;
                }
                (
                    Vec::new(),
                    dt.params.clone(),
                    dt.ensures.clone(),
                    HashMap::new(),
                    &[],
                    args.as_slice(),
                )
            }
            _ => return,
        };
        let (mut subst, ex, ef) = self.build_params_subst(&ghosts, &params, gargs, args, arg_ctx);
        for (vn, w, s) in ex {
            ctx.vars.insert(vn, (w, s));
        }
        if !shadow_subst.is_empty() {
            for ix in subst.values_mut() {
                *ix = ix.subst_ix(shadow_subst);
            }
        }
        for f in ef {
            ctx.facts.push(if shadow_subst.is_empty() {
                f
            } else {
                f.subst_ix(shadow_subst)
            });
        }
        let mut arg_exprs: HashMap<String, &Expr> = HashMap::new();
        for (p, a) in params.iter().zip(args.iter()) {
            let pty = if tenv.is_empty() {
                p.ty.clone()
            } else {
                p.ty.subst_types(&tenv)
            };
            if matches!(pty, Type::Struct(_, _)) {
                arg_exprs.insert(p.name.clone(), a);
            }
        }
        // First resolve non-result `Ix::Field`s against pre-shadow `arg_ctx`,
        // then resolve `result` `Ix::Field`s against post-binding `&mut ctx`.
        let mut res_pb: HashMap<String, PlaceBinding<'_>> = HashMap::new();
        res_pb.insert(
            "result".to_string(),
            PlaceBinding::Place(StructPlaceKey::Var(bound_name.to_string())),
        );
        let empty_s = HashMap::new();
        for ens in &ensures {
            let ens_t = if tenv.is_empty() {
                ens.clone()
            } else {
                ens.subst_types(&tenv)
            };
            // Resolve arg fields & scalars first (skipping `result` fields via custom pass)
            let ens_args = self.resolve_ip_args_leaving_result(&ens_t, &subst, &arg_exprs, arg_ctx, shadow_subst, ctx);
            let mut res_ef = Vec::new();
            let ens_final = self.resolve_ip_with_bindings(ctx, &ens_args, &empty_s, &res_pb, &mut res_ef);
            ctx.facts.extend(res_ef);
            ctx.facts.push(self.fold_const_ip_sizeof(&ens_final));
        }
    }

    fn resolve_ix_args_leaving_result(
        &mut self,
        ix: &Ix,
        scalar_subst: &HashMap<String, Ix>,
        arg_exprs: &HashMap<String, &Expr>,
        arg_ctx: &OblCtx,
        shadow_subst: &HashMap<String, Ix>,
        dst_ctx: &mut OblCtx,
    ) -> Ix {
        match ix {
            Ix::Var(n, _, _) => scalar_subst.get(n).cloned().unwrap_or_else(|| ix.clone()),
            Ix::Field(f) => {
                if f.root == "result" {
                    ix.clone()
                } else if let Some(&arg_e) = arg_exprs.get(&f.root) {
                    let (rix, ex, ef) =
                        self.lookup_expr_field_ix(arg_e, &f.fields, f.width, f.signed, arg_ctx);
                    for (vn, vw, vs) in ex {
                        dst_ctx.vars.insert(vn, (vw, vs));
                    }
                    for fl in ef {
                        dst_ctx.facts.push(if shadow_subst.is_empty() {
                            fl
                        } else {
                            fl.subst_ix(shadow_subst)
                        });
                    }
                    if shadow_subst.is_empty() {
                        rix
                    } else {
                        rix.subst_ix(shadow_subst)
                    }
                } else {
                    ix.clone()
                }
            }
            Ix::BinOp(op, l, r, w) => Ix::BinOp(
                *op,
                Box::new(self.resolve_ix_args_leaving_result(
                    l,
                    scalar_subst,
                    arg_exprs,
                    arg_ctx,
                    shadow_subst,
                    dst_ctx,
                )),
                Box::new(self.resolve_ix_args_leaving_result(
                    r,
                    scalar_subst,
                    arg_exprs,
                    arg_ctx,
                    shadow_subst,
                    dst_ctx,
                )),
                *w,
            ),
            Ix::UnOp(op, a, w) => Ix::UnOp(
                *op,
                Box::new(self.resolve_ix_args_leaving_result(
                    a,
                    scalar_subst,
                    arg_exprs,
                    arg_ctx,
                    shadow_subst,
                    dst_ctx,
                )),
                *w,
            ),
            Ix::Cast(op, a, fw, tw) => Ix::Cast(
                *op,
                Box::new(self.resolve_ix_args_leaving_result(
                    a,
                    scalar_subst,
                    arg_exprs,
                    arg_ctx,
                    shadow_subst,
                    dst_ctx,
                )),
                *fw,
                *tw,
            ),
            Ix::Lit(_, _) | Ix::SizeOf(_) => ix.clone(),
        }
    }

    fn resolve_ip_args_leaving_result(
        &mut self,
        ip: &Ip,
        scalar_subst: &HashMap<String, Ix>,
        arg_exprs: &HashMap<String, &Expr>,
        arg_ctx: &OblCtx,
        shadow_subst: &HashMap<String, Ix>,
        dst_ctx: &mut OblCtx,
    ) -> Ip {
        match ip {
            Ip::Bool(b) => Ip::Bool(*b),
            Ip::Cmp(op, l, r, s) => Ip::Cmp(
                *op,
                self.resolve_ix_args_leaving_result(l, scalar_subst, arg_exprs, arg_ctx, shadow_subst, dst_ctx),
                self.resolve_ix_args_leaving_result(r, scalar_subst, arg_exprs, arg_ctx, shadow_subst, dst_ctx),
                *s,
            ),
            Ip::And(ps) => Ip::And(
                ps.iter()
                    .map(|p| {
                        self.resolve_ip_args_leaving_result(
                            p,
                            scalar_subst,
                            arg_exprs,
                            arg_ctx,
                            shadow_subst,
                            dst_ctx,
                        )
                    })
                    .collect(),
            ),
            Ip::Or(ps) => Ip::Or(
                ps.iter()
                    .map(|p| {
                        self.resolve_ip_args_leaving_result(
                            p,
                            scalar_subst,
                            arg_exprs,
                            arg_ctx,
                            shadow_subst,
                            dst_ctx,
                        )
                    })
                    .collect(),
            ),
            Ip::Not(p) => Ip::Not(Box::new(self.resolve_ip_args_leaving_result(
                p,
                scalar_subst,
                arg_exprs,
                arg_ctx,
                shadow_subst,
                dst_ctx,
            ))),
            Ip::NoOvf(op, l, r, w, s) => Ip::NoOvf(
                *op,
                self.resolve_ix_args_leaving_result(l, scalar_subst, arg_exprs, arg_ctx, shadow_subst, dst_ctx),
                self.resolve_ix_args_leaving_result(r, scalar_subst, arg_exprs, arg_ctx, shadow_subst, dst_ctx),
                *w,
                *s,
            ),
        }
    }

    fn resolve_ix_view_ensures_inputs(
        &mut self,
        ix: &Ix,
        scalar_subst: &HashMap<String, Ix>,
        immut_arg_exprs: &HashMap<String, &Expr>,
        pre_ctx: &OblCtx,
        shadow_subst: &HashMap<String, Ix>,
        extras: &mut Vec<(String, u32, bool)>,
        efacts: &mut Vec<Ip>,
    ) -> Ix {
        match ix {
            Ix::Var(n, _, _) => scalar_subst.get(n).cloned().unwrap_or_else(|| ix.clone()),
            Ix::Field(f) => {
                if let Some(&arg_e) = immut_arg_exprs.get(&f.root) {
                    let (rix, ex, ef) =
                        self.lookup_expr_field_ix(arg_e, &f.fields, f.width, f.signed, pre_ctx);
                    extras.extend(ex);
                    for fl in ef {
                        efacts.push(if shadow_subst.is_empty() {
                            fl
                        } else {
                            fl.subst_ix(shadow_subst)
                        });
                    }
                    if shadow_subst.is_empty() {
                        rix
                    } else {
                        rix.subst_ix(shadow_subst)
                    }
                } else {
                    ix.clone()
                }
            }
            Ix::BinOp(op, l, r, w) => Ix::BinOp(
                *op,
                Box::new(self.resolve_ix_view_ensures_inputs(
                    l,
                    scalar_subst,
                    immut_arg_exprs,
                    pre_ctx,
                    shadow_subst,
                    extras,
                    efacts,
                )),
                Box::new(self.resolve_ix_view_ensures_inputs(
                    r,
                    scalar_subst,
                    immut_arg_exprs,
                    pre_ctx,
                    shadow_subst,
                    extras,
                    efacts,
                )),
                *w,
            ),
            Ix::UnOp(op, a, w) => Ix::UnOp(
                *op,
                Box::new(self.resolve_ix_view_ensures_inputs(
                    a,
                    scalar_subst,
                    immut_arg_exprs,
                    pre_ctx,
                    shadow_subst,
                    extras,
                    efacts,
                )),
                *w,
            ),
            Ix::Cast(op, a, fw, tw) => Ix::Cast(
                *op,
                Box::new(self.resolve_ix_view_ensures_inputs(
                    a,
                    scalar_subst,
                    immut_arg_exprs,
                    pre_ctx,
                    shadow_subst,
                    extras,
                    efacts,
                )),
                *fw,
                *tw,
            ),
            Ix::Lit(_, _) | Ix::SizeOf(_) => ix.clone(),
        }
    }

    fn resolve_ip_view_ensures_inputs(
        &mut self,
        ip: &Ip,
        scalar_subst: &HashMap<String, Ix>,
        immut_arg_exprs: &HashMap<String, &Expr>,
        pre_ctx: &OblCtx,
        shadow_subst: &HashMap<String, Ix>,
        extras: &mut Vec<(String, u32, bool)>,
        efacts: &mut Vec<Ip>,
    ) -> Ip {
        match ip {
            Ip::Bool(b) => Ip::Bool(*b),
            Ip::Cmp(op, l, r, s) => Ip::Cmp(
                *op,
                self.resolve_ix_view_ensures_inputs(
                    l,
                    scalar_subst,
                    immut_arg_exprs,
                    pre_ctx,
                    shadow_subst,
                    extras,
                    efacts,
                ),
                self.resolve_ix_view_ensures_inputs(
                    r,
                    scalar_subst,
                    immut_arg_exprs,
                    pre_ctx,
                    shadow_subst,
                    extras,
                    efacts,
                ),
                *s,
            ),
            Ip::And(ps) => Ip::And(
                ps.iter()
                    .map(|p| {
                        self.resolve_ip_view_ensures_inputs(
                            p,
                            scalar_subst,
                            immut_arg_exprs,
                            pre_ctx,
                            shadow_subst,
                            extras,
                            efacts,
                        )
                    })
                    .collect(),
            ),
            Ip::Or(ps) => Ip::Or(
                ps.iter()
                    .map(|p| {
                        self.resolve_ip_view_ensures_inputs(
                            p,
                            scalar_subst,
                            immut_arg_exprs,
                            pre_ctx,
                            shadow_subst,
                            extras,
                            efacts,
                        )
                    })
                    .collect(),
            ),
            Ip::Not(p) => Ip::Not(Box::new(self.resolve_ip_view_ensures_inputs(
                p,
                scalar_subst,
                immut_arg_exprs,
                pre_ctx,
                shadow_subst,
                extras,
                efacts,
            ))),
            Ip::NoOvf(op, l, r, w, s) => Ip::NoOvf(
                *op,
                self.resolve_ix_view_ensures_inputs(
                    l,
                    scalar_subst,
                    immut_arg_exprs,
                    pre_ctx,
                    shadow_subst,
                    extras,
                    efacts,
                ),
                self.resolve_ix_view_ensures_inputs(
                    r,
                    scalar_subst,
                    immut_arg_exprs,
                    pre_ctx,
                    shadow_subst,
                    extras,
                    efacts,
                ),
                *w,
                *s,
            ),
        }
    }

    fn call_ensures_facts(
        &mut self,
        call_expr: &Expr,
        res_ix: Option<&Ix>,
        ctx: &OblCtx,
    ) -> (Vec<(String, u32, bool)>, Vec<Ip>) {
        match &call_expr.kind {
            ExprKind::Call {
                callee: Callee::TopLevel(cref),
                type_args,
                ghost_args,
                args,
            } => {
                let Some((_, decl)) = self.env.lookup_fn(cref) else {
                    return (Vec::new(), Vec::new());
                };
                if decl.ensures().is_empty() {
                    return (Vec::new(), Vec::new());
                }
                let tenv = Self::build_fn_tenv(&decl, type_args);
                let (mut subst, mut ex, mut ef) = self.build_call_subst(&decl, ghost_args, args, ctx);
                if let Some(rix) = res_ix {
                    subst.insert("result".into(), rix.clone());
                }
                let mut arg_exprs: HashMap<String, &Expr> = HashMap::new();
                for (p, a) in decl.params().iter().zip(args.iter()) {
                    let pty = if tenv.is_empty() {
                        p.ty.clone()
                    } else {
                        p.ty.subst_types(&tenv)
                    };
                    if matches!(pty, Type::Struct(_, _)) {
                        arg_exprs.insert(p.name.clone(), a);
                    }
                }
                let mut res_set = HashSet::new();
                res_set.insert("result".to_string());
                for ens in decl.ensures() {
                    if res_ix.is_some() || !ens.mentions_any(&res_set) {
                        let ens_t = if tenv.is_empty() {
                            ens.clone()
                        } else {
                            ens.subst_types(&tenv)
                        };
                        let resolved = self.resolve_ip_readonly(
                            &ens_t,
                            &subst,
                            &arg_exprs,
                            ctx,
                            &mut ex,
                            &mut ef,
                        );
                        let ens_f = self.fold_const_ip_sizeof(&resolved);
                        ef.push(ens_f);
                    }
                }
                (ex, ef)
            }
            ExprKind::TailCall {
                callee: cref,
                type_args,
                args,
            } => {
                let Some((_, decl)) = self.env.lookup_fn(cref) else {
                    return (Vec::new(), Vec::new());
                };
                if decl.ensures().is_empty() {
                    return (Vec::new(), Vec::new());
                }
                let tenv = Self::build_fn_tenv(&decl, type_args);
                let (mut subst, mut ex, mut ef) = self.build_call_subst(&decl, &[], args, ctx);
                if let Some(rix) = res_ix {
                    subst.insert("result".into(), rix.clone());
                }
                let mut arg_exprs: HashMap<String, &Expr> = HashMap::new();
                for (p, a) in decl.params().iter().zip(args.iter()) {
                    let pty = if tenv.is_empty() {
                        p.ty.clone()
                    } else {
                        p.ty.subst_types(&tenv)
                    };
                    if matches!(pty, Type::Struct(_, _)) {
                        arg_exprs.insert(p.name.clone(), a);
                    }
                }
                let mut res_set = HashSet::new();
                res_set.insert("result".to_string());
                for ens in decl.ensures() {
                    if res_ix.is_some() || !ens.mentions_any(&res_set) {
                        let ens_t = if tenv.is_empty() {
                            ens.clone()
                        } else {
                            ens.subst_types(&tenv)
                        };
                        let resolved = self.resolve_ip_readonly(
                            &ens_t,
                            &subst,
                            &arg_exprs,
                            ctx,
                            &mut ex,
                            &mut ef,
                        );
                        let ens_f = self.fold_const_ip_sizeof(&resolved);
                        ef.push(ens_f);
                    }
                }
                (ex, ef)
            }
            ExprKind::Dispatch { table, args, .. } => {
                let Some((_, dt)) = self.env.lookup_dispatch_table(table) else {
                    return (Vec::new(), Vec::new());
                };
                if dt.ensures.is_empty() {
                    return (Vec::new(), Vec::new());
                }
                let dt_params = dt.params.clone();
                let dt_ensures = dt.ensures.clone();
                let (mut subst, mut ex, mut ef) =
                    self.build_params_subst(&[], &dt_params, &[], args, ctx);
                if let Some(rix) = res_ix {
                    subst.insert("result".into(), rix.clone());
                }
                let mut arg_exprs: HashMap<String, &Expr> = HashMap::new();
                for (p, a) in dt_params.iter().zip(args.iter()) {
                    if matches!(p.ty, Type::Struct(_, _)) {
                        arg_exprs.insert(p.name.clone(), a);
                    }
                }
                let mut res_set = HashSet::new();
                res_set.insert("result".to_string());
                for ens in &dt_ensures {
                    if res_ix.is_some() || !ens.mentions_any(&res_set) {
                        let resolved = self.resolve_ip_readonly(
                            ens,
                            &subst,
                            &arg_exprs,
                            ctx,
                            &mut ex,
                            &mut ef,
                        );
                        let ens_f = self.fold_const_ip_sizeof(&resolved);
                        ef.push(ens_f);
                    }
                }
                (ex, ef)
            }
            _ => (Vec::new(), Vec::new()),
        }
    }

    fn expr_to_ix_or_fresh(
        &mut self,
        e: &Expr,
        ctx: &OblCtx,
        target_ix: Option<Ix>,
        if_depth: usize,
    ) -> (Ix, Vec<(String, u32, bool)>, Vec<Ip>) {
        if let Some(exact) = self.expr_to_ix(e, &ctx.immut_vars, Some(ctx)) {
            return (exact, Vec::new(), Vec::new());
        }
        // Never mix pre-mutation and post-mutation SSA versions when `e` itself mutates tracked vars.
        let clean_ctx_owned;
        let ctx = if if_depth == 0
            && ctx.mut_ssa.iter().next().is_some()
            && !matches!(e.kind, ExprKind::Int(_) | ExprKind::Var { .. } | ExprKind::SizeOf(_))
        {
            let (mv, mall) = collect_mutated_vars_expr(e, self.env);
            if mall || mv.iter().any(|n| ctx.mut_ssa.contains_key(n)) {
                clean_ctx_owned = ctx.without_mut_ssa(&mv, mall);
                &clean_ctx_owned
            } else {
                ctx
            }
        } else {
            ctx
        };
        let ty = e.ty_ref().clone();
        let alloc_res = |this: &mut Self, ty: &Type, target_ix: Option<Ix>| -> (Ix, Vec<(String, u32, bool)>) {
            if let Some(tix) = target_ix {
                (tix, Vec::new())
            } else {
                let (w, s) = match *ty {
                    Type::Int(w, s) => (w, s),
                    _ => (64, false),
                };
                let vn = this.next_id("expr");
                (Ix::Var(vn.clone(), w, s), vec![(vn, w, s)])
            }
        };

        match &e.kind {
            ExprKind::Prim { op, type_arg, args, .. } => {
                if args.len() == 2 {
                    if let Type::Int(w, s) = ty {
                        let iop = match op.as_str() {
                            "+" | "+!" => Some(IxBinOp::Add),
                            "-" | "-!" => Some(IxBinOp::Sub),
                            "*" | "*!" => Some(IxBinOp::Mul),
                            "bitand" => Some(IxBinOp::BitAnd),
                            "bitor" => Some(IxBinOp::BitOr),
                            "bitxor" => Some(IxBinOp::BitXor),
                            "shl" => Some(IxBinOp::Shl),
                            "shr" => Some(if s { IxBinOp::AShr } else { IxBinOp::LShr }),
                            _ => None,
                        };
                        if let Some(binop) = iop {
                            let (ax, mut ex1, mut ef1) = self.expr_to_ix_or_fresh(&args[0], ctx, None, if_depth);
                            let (bx, ex2, ef2) = self.expr_to_ix_or_fresh(&args[1], ctx, None, if_depth);
                            ex1.extend(ex2);
                            ef1.extend(ef2);
                            return (Ix::BinOp(binop, Box::new(ax), Box::new(bx), w), ex1, ef1);
                        }
                    }
                } else if args.len() == 1 {
                    match op.as_str() {
                        "bitnot" | "neg" => {
                            if let Type::Int(w, _) = ty {
                                let (ax, ex1, ef1) = self.expr_to_ix_or_fresh(&args[0], ctx, None, if_depth);
                                let uop = if op == "bitnot" { IxUnOp::BitNot } else { IxUnOp::Neg };
                                return (Ix::UnOp(uop, Box::new(ax), w), ex1, ef1);
                            }
                        }
                        "zext" | "sext" | "trunc" => {
                            if let (Some(Type::Int(to_w, _)), Type::Int(from_w, _)) =
                                (type_arg, args[0].ty_ref())
                            {
                                let (ax, ex1, ef1) = self.expr_to_ix_or_fresh(&args[0], ctx, None, if_depth);
                                let cop = match op.as_str() {
                                    "zext" => IxCastOp::Zext,
                                    "sext" => IxCastOp::Sext,
                                    _ => IxCastOp::Trunc,
                                };
                                return (Ix::Cast(cop, Box::new(ax), *from_w, *to_w), ex1, ef1);
                            }
                        }
                        _ => {}
                    }
                }
                let (vix, self_ex) = alloc_res(self, &ty, target_ix);
                let pfacts = self.prim_result_facts(e, &vix, ctx);
                (vix, self_ex, pfacts)
            }

            ExprKind::Call { callee: Callee::TopLevel(_), .. }
            | ExprKind::TailCall { .. }
            | ExprKind::Dispatch { .. } => {
                let (vix, mut self_ex) = alloc_res(self, &ty, target_ix);
                let (cex, cef) = self.call_ensures_facts(e, if ty.is_int() { Some(&vix) } else { None }, ctx);
                self_ex.extend(cex);
                (vix, self_ex, cef)
            }

            ExprKind::If { cond, then_br, else_br } if ty.is_int() && if_depth < 12 => {
                let Type::Int(_, s) = ty else { unreachable!() };
                let t_aborts = *then_br.ty_ref() == Type::Never;
                let f_aborts = *else_br.ty_ref() == Type::Never;
                if t_aborts && f_aborts {
                    let (vix, self_ex) = alloc_res(self, &ty, target_ix);
                    return (vix, self_ex, vec![Ip::Bool(false)]);
                }
                if f_aborts {
                    let t_facts = self.expr_to_ip_true(cond, &ctx.immut_vars, Some(ctx));
                    let tctx = ctx.add_facts(t_facts.clone());
                    let (t_ix, ex_t, ef_t) = self.expr_to_ix_or_fresh(then_br, &tctx, target_ix, if_depth + 1);
                    let mut all_ef = t_facts;
                    all_ef.extend(ef_t);
                    return (t_ix, ex_t, all_ef);
                }
                if t_aborts {
                    let f_facts = self.expr_to_ip_false(cond, &ctx.immut_vars, Some(ctx));
                    let fctx = ctx.add_facts(f_facts.clone());
                    let (f_ix, ex_f, ef_f) = self.expr_to_ix_or_fresh(else_br, &fctx, target_ix, if_depth + 1);
                    let mut all_ef = f_facts;
                    all_ef.extend(ef_f);
                    return (f_ix, ex_f, all_ef);
                }
                let t_facts = self.expr_to_ip_true(cond, &ctx.immut_vars, Some(ctx));
                let f_facts = self.expr_to_ip_false(cond, &ctx.immut_vars, Some(ctx));
                let tctx = ctx.add_facts(t_facts.clone());
                let fctx = ctx.add_facts(f_facts.clone());
                let (t_ix, ex_t, ef_t) = self.expr_to_ix_or_fresh(then_br, &tctx, None, if_depth + 1);
                let (f_ix, ex_f, ef_f) = self.expr_to_ix_or_fresh(else_br, &fctx, None, if_depth + 1);
                let is_opaque = |ix: &Ix, ex: &[(String, u32, bool)], ef: &[Ip]| {
                    ef.is_empty()
                        && ex.len() == 1
                        && matches!(ix, Ix::Var(n, _, _) if n == &ex[0].0)
                };
                let t_opaque = is_opaque(&t_ix, &ex_t, &ef_t);
                let f_opaque = is_opaque(&f_ix, &ex_f, &ef_f);
                let (vix, mut self_ex) = alloc_res(self, &ty, target_ix);
                if let Some(c_ip) = self.expr_to_ip_exact(cond, &ctx.immut_vars, Some(ctx)) {
                    let neg_c = negate_ip(&c_ip);
                    let mut all_ef = Vec::new();
                    if !t_opaque {
                        self_ex.extend(ex_t);
                        all_ef.push(guard_fact(neg_c.clone(), Ip::Cmp(IxCmpOp::Eq, vix.clone(), t_ix, s)));
                        for ft in ef_t {
                            all_ef.push(guard_fact(neg_c.clone(), ft));
                        }
                    }
                    if !f_opaque {
                        self_ex.extend(ex_f);
                        all_ef.push(guard_fact(c_ip.clone(), Ip::Cmp(IxCmpOp::Eq, vix.clone(), f_ix, s)));
                        for ff in ef_f {
                            all_ef.push(guard_fact(c_ip.clone(), ff));
                        }
                    }
                    (vix, self_ex, all_ef)
                } else if (t_opaque && t_facts.is_empty()) || (f_opaque && f_facts.is_empty()) {
                    (vix, self_ex, Vec::new())
                } else {
                    self_ex.extend(ex_t);
                    self_ex.extend(ex_f);
                    let mut tc = vec![Ip::Cmp(IxCmpOp::Eq, vix.clone(), t_ix, s)];
                    tc.extend(t_facts);
                    tc.extend(ef_t);
                    let mut fc = vec![Ip::Cmp(IxCmpOp::Eq, vix.clone(), f_ix, s)];
                    fc.extend(f_facts);
                    fc.extend(ef_f);
                    (vix, self_ex, vec![Ip::Or(vec![ip_and_star(tc), ip_and_star(fc)])])
                }
            }

            ExprKind::Let { bindings, kind, body, .. }
                if ty.is_int() && *kind != LetKind::Var && if_depth < 12 =>
            {
                let outer_vars = ctx.vars.clone();
                let mut ex_binds: Vec<(String, u32, bool)> = Vec::new();
                let mut ef_binds: Vec<Ip> = Vec::new();
                let mut outer_links: Vec<Ip> = Vec::new();
                let bctx = if *kind == LetKind::Sequential {
                    let mut c = ctx.clone();
                    let mut seen_outer: HashSet<String> = HashSet::new();
                    for b in bindings {
                        let bty = b.ty_ann.clone().unwrap_or_else(|| b.init.ty_ref().clone());
                        if let Type::Int(w, s) = bty {
                            let bix = Ix::Var(b.name.clone(), w, s);
                            let old_info = c.vars.get(&b.name).copied();
                            let (rix, ex, ef) = self.expr_to_ix_or_fresh(
                                &b.init,
                                &c,
                                if old_info.is_some() { None } else { Some(bix.clone()) },
                                if_depth + 1,
                            );
                            let (c_base, rix2, ef2) = if let Some((ow, os)) = old_info {
                                let prev = self.next_id("shadow");
                                let mut smap = HashMap::new();
                                smap.insert(b.name.clone(), (prev.clone(), ow, os));
                                let mut subst = HashMap::new();
                                subst.insert(b.name.clone(), Ix::Var(prev.clone(), ow, os));
                                ex_binds.push((prev.clone(), ow, os));
                                if seen_outer.insert(b.name.clone()) && outer_vars.contains_key(&b.name) {
                                    outer_links.push(Ip::Cmp(
                                        IxCmpOp::Eq,
                                        Ix::Var(prev, ow, os),
                                        Ix::Var(b.name.clone(), ow, os),
                                        os,
                                    ));
                                }
                                (
                                    c.rename_shadowed(&smap),
                                    rix.subst_ix(&subst),
                                    ef.iter().map(|f| f.subst_ix(&subst)).collect(),
                                )
                            } else {
                                (c, rix, ef)
                            };
                            let eq_ix = if rix2 == bix { None } else { Some(rix2) };
                            let c0 = c_base.add_extra_vars(&ex).bind_immut_int(&b.name, w, s, eq_ix.clone());
                            c = c0.add_facts(ef2.clone());
                            ex_binds.push((b.name.clone(), w, s));
                            ex_binds.extend(ex);
                            if let Some(eq) = eq_ix {
                                ef_binds.push(Ip::Cmp(IxCmpOp::Eq, bix, eq, s));
                            }
                            ef_binds.extend(ef2);
                        } else {
                            c.immut_vars.remove(&b.name);
                            c.mut_ssa.remove(&b.name);
                            c.escaped_vars.remove(&b.name);
                        }
                    }
                    c
                } else {
                    let mut shadow_map: HashMap<String, (String, u32, bool)> = HashMap::new();
                    for b in bindings {
                        if let Some(&(ow, os)) = outer_vars.get(&b.name) {
                            if !shadow_map.contains_key(&b.name) {
                                shadow_map.insert(b.name.clone(), (self.next_id("shadow"), ow, os));
                            }
                        }
                    }
                    let shadow_subst: HashMap<String, Ix> = shadow_map
                        .iter()
                        .map(|(old, (new_n, ow, os))| (old.clone(), Ix::Var(new_n.clone(), *ow, *os)))
                        .collect();
                    for (old, (new_n, ow, os)) in &shadow_map {
                        ex_binds.push((new_n.clone(), *ow, *os));
                        outer_links.push(Ip::Cmp(
                            IxCmpOp::Eq,
                            Ix::Var(new_n.clone(), *ow, *os),
                            Ix::Var(old.clone(), *ow, *os),
                            *os,
                        ));
                    }
                    let mut c = ctx.rename_shadowed(&shadow_map);
                    for b in bindings {
                        let bty = b.ty_ann.clone().unwrap_or_else(|| b.init.ty_ref().clone());
                        c.mut_ssa.remove(&b.name);
                        c.escaped_vars.remove(&b.name);
                        if let Type::Int(w, s) = bty {
                            let bix = Ix::Var(b.name.clone(), w, s);
                            let shadowed = shadow_map.contains_key(&b.name);
                            let (rix, ex, ef) = self.expr_to_ix_or_fresh(
                                &b.init,
                                ctx,
                                if shadowed { None } else { Some(bix.clone()) },
                                if_depth + 1,
                            );
                            let rix2 = if shadow_subst.is_empty() { rix } else { rix.subst_ix(&shadow_subst) };
                            let ef2: Vec<Ip> = if shadow_subst.is_empty() {
                                ef
                            } else {
                                ef.iter().map(|f| f.subst_ix(&shadow_subst)).collect()
                            };
                            c = c.add_extra_vars(&ex);
                            c.vars.insert(b.name.clone(), (w, s));
                            c.immut_vars.insert(b.name.clone(), (w, s));
                            ex_binds.push((b.name.clone(), w, s));
                            ex_binds.extend(ex);
                            if rix2 != bix {
                                let eq = Ip::Cmp(IxCmpOp::Eq, bix, rix2, s);
                                c.facts.push(eq.clone());
                                ef_binds.push(eq);
                            }
                            c.facts.extend(ef2.clone());
                            ef_binds.extend(ef2);
                        } else {
                            c.immut_vars.remove(&b.name);
                        }
                    }
                    c
                };

                let (body_ix, ex_body, ef_body) = self.expr_to_ix_or_fresh(body, &bctx, target_ix, if_depth + 1);
                let mut local_ren: HashMap<String, (String, u32, bool)> = HashMap::new();
                for b in bindings {
                    let bty = b.ty_ann.clone().unwrap_or_else(|| b.init.ty_ref().clone());
                    if let Type::Int(w, s) = bty {
                        local_ren.insert(b.name.clone(), (self.next_id("letv"), w, s));
                    }
                }
                let local_subst: HashMap<String, Ix> = local_ren
                    .iter()
                    .map(|(old, (new_n, w, s))| (old.clone(), Ix::Var(new_n.clone(), *w, *s)))
                    .collect();
                let all_ex: Vec<(String, u32, bool)> = ex_binds
                    .into_iter()
                    .chain(ex_body)
                    .map(|ev| local_ren.get(&ev.0).cloned().unwrap_or(ev))
                    .collect();
                let mut all_ef = outer_links;
                for f in ef_binds.into_iter().chain(ef_body) {
                    all_ef.push(f.subst_ix(&local_subst));
                }
                (body_ix.subst_ix(&local_subst), all_ex, all_ef)
            }

            ExprKind::Begin(es) if ty.is_int() && !es.is_empty() => {
                let mut c = ctx.clone();
                let mut acc_facts = Vec::new();
                for (i, cur) in es.iter().enumerate() {
                    if i + 1 == es.len() {
                        let (lix, ex, ef) = self.expr_to_ix_or_fresh(cur, &c, target_ix, if_depth);
                        acc_facts.extend(ef);
                        return (lix, ex, acc_facts);
                    }
                    let added: Vec<Ip> = match &cur.kind {
                        ExprKind::If { cond, then_br, else_br } => {
                            if *then_br.ty_ref() == Type::Never && *else_br.ty_ref() != Type::Never {
                                self.expr_to_ip_false(cond, &c.immut_vars, Some(&c))
                            } else if *else_br.ty_ref() == Type::Never && *then_br.ty_ref() != Type::Never {
                                self.expr_to_ip_true(cond, &c.immut_vars, Some(&c))
                            } else {
                                Vec::new()
                            }
                        }
                        ExprKind::Assert(pred) => {
                            let mut ex_a = Vec::new();
                            let mut ef_a = Vec::new();
                            let empty_s = HashMap::new();
                            let empty_ae = HashMap::new();
                            let p2 = self.resolve_ip_readonly(pred, &empty_s, &empty_ae, &c, &mut ex_a, &mut ef_a);
                            c = c.add_extra_vars(&ex_a);
                            ef_a.push(p2);
                            ef_a
                        }
                        _ => Vec::new(),
                    };
                    c = c.add_facts(added.clone());
                    acc_facts.extend(added);
                }
                unreachable!()
            }

            ExprKind::Field { target, field_name } if ty.is_int() => {
                let (vix, mut self_ex) = alloc_res(self, &ty, target_ix);
                if let Type::Struct(sref, targs) = target.ty_ref() {
                    if let Some((_, sdecl)) = self.env.lookup_struct(sref) {
                        if let Some(ref inv) = sdecl.invariant {
                            let inv = inv.clone();
                            let inv_fields = sdecl.invariant_fields();
                            if inv_fields.contains(field_name) {
                                let mut tenv = HashMap::new();
                                for (tv, ta) in sdecl.forall.iter().zip(targs.iter()) {
                                    tenv.insert(tv.clone(), ta.clone());
                                }
                                let other_fields: Vec<(String, Type)> = sdecl
                                    .fields
                                    .iter()
                                    .filter(|f| inv_fields.contains(&f.name) && &f.name != field_name)
                                    .map(|f| (f.name.clone(), f.ty.subst_types(&tenv)))
                                    .collect();
                                let mut subst = HashMap::new();
                                subst.insert(field_name.clone(), vix.clone());
                                for (fnm, fty) in other_fields {
                                    if let Type::Int(w, s) = fty {
                                        let vn = self.next_id(&format!("sf_{}", fnm));
                                        self_ex.push((vn.clone(), w, s));
                                        subst.insert(fnm, Ix::Var(vn, w, s));
                                    }
                                }
                                let inv_t = if tenv.is_empty() {
                                    inv
                                } else {
                                    inv.subst_types(&tenv)
                                };
                                let empty_ae = HashMap::new();
                                let mut ef_inv = Vec::new();
                                let resolved = self.resolve_ip_readonly(
                                    &inv_t,
                                    &subst,
                                    &empty_ae,
                                    ctx,
                                    &mut self_ex,
                                    &mut ef_inv,
                                );
                                let fact = self.fold_const_ip_sizeof(&resolved);
                                ef_inv.push(fact);
                                return (vix, self_ex, ef_inv);
                            }
                        }
                    }
                }
                (vix, self_ex, Vec::new())
            }

            _ => {
                let (vix, self_ex) = alloc_res(self, &ty, target_ix);
                let pfacts = self.prim_result_facts(e, &vix, ctx);
                (vix, self_ex, pfacts)
            }
        }
    }

    fn widen_ix_for_bounds(ix: Ix, w: u32, signed: bool, target_w: u32) -> Ix {
        if w >= target_w {
            ix
        } else if let Ix::Lit(v, _) = ix {
            Ix::Lit(v, target_w)
        } else {
            Ix::Cast(
                if signed { IxCastOp::Sext } else { IxCastOp::Zext },
                Box::new(ix),
                w,
                target_w,
            )
        }
    }

    fn emit_index_bounds(&mut self, ctx: &OblCtx, idx_expr: &Expr, bound_ix: Ix, reason: &str, loc: &Loc) {
        let (idx_ix, _ex, ef) = self.expr_to_ix_or_fresh(idx_expr, ctx, None, 0);
        let (w, signed) = match *idx_expr.ty_ref() {
            Type::Int(w, s) => (w, s),
            _ => (64, false),
        };
        let bw = bound_ix.width();
        let target_w = w.max(bw);
        if signed {
            self.emit_obl(
                ctx,
                Ip::Cmp(IxCmpOp::Ge, idx_ix.clone(), Ix::Lit(0, w), true),
                format!("{} (non-negative index)", reason),
                loc,
                ef.clone(),
            );
        }
        let idx_w = Self::widen_ix_for_bounds(idx_ix, w, signed, target_w);
        let cmp_signed = signed
            && w == target_w
            && match &bound_ix {
                Ix::Var(_, _, bs) => *bs,
                Ix::Lit(v, _) => *v >= 0 && *v < (1i128 << (target_w - 1)),
                _ => false,
            };
        self.emit_obl(
            ctx,
            Ip::Cmp(IxCmpOp::Lt, idx_w, bound_ix, cmp_signed),
            reason.to_string(),
            loc,
            ef,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_slice_range_obls(
        &mut self,
        ctx: &OblCtx,
        op: &str,
        buf: &Expr,
        off: &Expr,
        count: &Expr,
        which: &str,
        loc: &Loc,
    ) {
        let Type::Slice(_, n_ix) = Self::unwrap_borrow_ty(buf.ty_ref()) else { return };
        let (off_ix, _ex1, mut ef) = self.expr_to_ix_or_fresh(off, ctx, None, 0);
        let (cnt_ix, _ex2, ef2) = self.expr_to_ix_or_fresh(count, ctx, None, 0);
        ef.extend(ef2);
        self.emit_obl(
            ctx,
            Ip::Cmp(IxCmpOp::Le, off_ix.clone(), (**n_ix).clone(), false),
            format!("`{}` {} offset must satisfy off <= n", op, which),
            loc,
            ef.clone(),
        );
        self.emit_obl(
            ctx,
            Ip::Cmp(
                IxCmpOp::Le,
                cnt_ix,
                Ix::BinOp(IxBinOp::Sub, n_ix.clone(), Box::new(off_ix), 64),
                false,
            ),
            format!("`{}` {} range must satisfy count <= n - off", op, which),
            loc,
            ef,
        );
    }

    fn add_call_ensures_fact(&mut self, call_expr: &Expr, bound_name: Option<&str>, bound_ty: &Type, ctx: &OblCtx) -> OblCtx {
        let res_ix = match (bound_name, bound_ty) {
            (Some(bn), Type::Int(w, s)) => Some(Ix::Var(bn.to_string(), *w, *s)),
            _ => None,
        };
        let (ex, ef) = self.call_ensures_facts(call_expr, res_ix.as_ref(), ctx);
        if ex.is_empty() && ef.is_empty() {
            ctx.clone()
        } else {
            ctx.add_extra_vars(&ex).add_facts(ef)
        }
    }

    fn check_view_yield_ensures(&mut self, args: &[Expr], loc: &Loc, ctx: &mut OblCtx) {
        let Some(out_ps) = ctx.view_out_params.clone() else {
            return;
        };
        if ctx.fn_ensures.is_empty() {
            return;
        }
        let mut scalar_subst = HashMap::new();
        let mut place_bindings: HashMap<String, PlaceBinding<'_>> = HashMap::new();
        let mut base_ef = Vec::new();
        for (op, arg) in out_ps.iter().zip(args.iter()) {
            if op.mode != Mode::Mut && op.ty.is_int() {
                let (aix, ex, ef) = self.expr_to_ix_or_fresh(arg, ctx, None, 0);
                for (vn, w, s) in ex {
                    ctx.vars.insert(vn, (w, s));
                }
                scalar_subst.insert(op.name.clone(), aix);
                base_ef.extend(ef);
            } else if matches!(arg.ty_ref(), Type::Struct(_, _)) {
                place_bindings.insert(op.name.clone(), PlaceBinding::Expr(arg));
            }
        }
        let enss = ctx.fn_ensures.clone();
        for ens in enss.iter() {
            let mut ef = base_ef.clone();
            let resolved =
                self.resolve_ip_with_bindings(ctx, ens, &scalar_subst, &place_bindings, &mut ef);
            let goal = self.fold_const_ip_sizeof(&resolved);
            self.emit_obl(
                ctx,
                goal,
                format!("postcondition (#:ensures) of view `{}`", ctx.fn_name),
                loc,
                ef,
            );
        }
    }

    fn check_tail_ensures(&mut self, tail_expr: &Expr, tail_ctx: &mut OblCtx, check_ensures: &[Ip]) {
        if check_ensures.is_empty() || *tail_expr.ty_ref() == Type::Never {
            return;
        }
        let mut scalar_subst = HashMap::new();
        let mut place_bindings: HashMap<String, PlaceBinding<'_>> = HashMap::new();
        let mut base_ef = Vec::new();
        if tail_expr.ty_ref().is_int() {
            let (rix, ex, r_ef) = self.expr_to_ix_or_fresh(tail_expr, tail_ctx, None, 0);
            for (vn, w, s) in ex {
                tail_ctx.vars.insert(vn, (w, s));
            }
            scalar_subst.insert("result".to_string(), rix);
            base_ef = r_ef;
        } else if matches!(tail_expr.ty_ref(), Type::Struct(_, _)) {
            place_bindings.insert("result".to_string(), PlaceBinding::Expr(tail_expr));
        }
        for ens in check_ensures {
            let mut ef = base_ef.clone();
            let resolved =
                self.resolve_ip_with_bindings(tail_ctx, ens, &scalar_subst, &place_bindings, &mut ef);
            let goal = self.fold_const_ip_sizeof(&resolved);
            self.emit_obl(
                tail_ctx,
                goal,
                format!("postcondition (#:ensures) of `{}`", tail_ctx.fn_name),
                &tail_expr.loc,
                ef,
            );
        }
    }

    /// Walk a place target expression (e.g. LHS of `set-field!` or base of `field`)
    /// without flushing dirty invariants on the target itself.
    fn walk_expr_place_target(&mut self, e: &Expr, ctx: &mut OblCtx) {
        match &e.kind {
            ExprKind::Var { .. } => {}
            ExprKind::Field { target, .. } => {
                self.walk_expr_place_target(target, ctx);
            }
            _ => {
                self.walk_expr(e, ctx, &[]);
            }
        }
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn walk_let(
        &mut self,
        bindings: &[LetBinding],
        kind: &LetKind,
        body: &Expr,
        ctx: &mut OblCtx,
        check_ensures: &[Ip],
    ) {
        let is_var = *kind == LetKind::Var;
        let empty_s = HashMap::new();
        let empty_t = HashMap::new();
        let mut bound_names: HashSet<String> = HashSet::new();
        let mut body_check_ensures_owned: Option<Vec<Ip>> = None;
        let mut outer_links: Vec<Ip> = Vec::new();
        let mut body_ctx = if matches!(kind, LetKind::Sequential | LetKind::Var) {
            let mut c = ctx.clone();
            let mut seen_outer: HashSet<String> = HashSet::new();
            for b in bindings {
                let (init_mvars, init_mall) = collect_mutated_vars_expr(&b.init, self.env);
                self.walk_expr(&b.init, &mut c, &[]);
                let bty = b.ty_ann.clone().unwrap_or_else(|| b.init.ty_ref().clone());
                self.emit_type_slice_agreement(
                    &c,
                    b.init.ty_ref(),
                    &bty,
                    &format!("slice length agreement for binding `{}`", b.name),
                    &b.init.loc,
                    &empty_s,
                    &empty_t,
                    &[],
                );
                let mut one_shadow = HashSet::new();
                one_shadow.insert(b.name.clone());
                let cur_ce = body_check_ensures_owned.as_deref().unwrap_or(check_ensures);
                if let Some(frozen) = self.freeze_ips_for_shadow(&mut c, cur_ce, &one_shadow) {
                    body_check_ensures_owned = Some(frozen);
                }
                let cur_fe = c.fn_ensures.clone();
                if let Some(frozen) = self.freeze_ips_for_shadow(&mut c, &cur_fe, &one_shadow) {
                    c.fn_ensures = Rc::new(frozen);
                }
                self.flush_root(&mut c, &b.name, &b.init.loc);
                // If an init expression mutated or escaped an outer `var` of the same name BEFORE
                // this sequential binding shadows it, reflect that mutation/escape in outer `ctx`!
                if !bound_names.contains(&b.name) && ctx.mut_ssa.contains_key(&b.name) {
                    if c.escaped_vars.contains(&b.name) {
                        self.escape_mut_var(ctx, &b.name);
                    } else if c.mut_ssa.get(&b.name) != ctx.mut_ssa.get(&b.name) {
                        self.havoc_mut_var(ctx, &b.name);
                    }
                }
                let pre_arg_ctx = c.clone();
                let init_rhs_ctx = if init_mall || !init_mvars.is_empty() {
                    pre_arg_ctx.without_mut_ssa(&init_mvars, init_mall)
                } else {
                    pre_arg_ctx.clone()
                };
                c.invalidate_root(&b.name);
                c.clear_aliases_for_rebind(&b.name);
                bound_names.insert(b.name.clone());
                c.var_tys.insert(b.name.clone(), Self::unwrap_borrow_ty(&bty).clone());
                if !is_var && bty.is_int() {
                    let Type::Int(w, s) = bty else { unreachable!() };
                    let bix = Ix::Var(b.name.clone(), w, s);
                    let old_info = c.vars.get(&b.name).copied();
                    let shadowed = old_info.is_some() || c.immut_vars.contains_key(&b.name);
                    let (rhs_ix, ex, ef) = self.expr_to_ix_or_fresh(
                        &b.init,
                        &init_rhs_ctx,
                        if shadowed { None } else { Some(bix.clone()) },
                        0,
                    );
                    let (c_base, rhs_ix2, ef2) = if let Some((ow, os)) = old_info {
                        let prev = self.next_id("shadow");
                        let mut smap = HashMap::new();
                        smap.insert(b.name.clone(), (prev.clone(), ow, os));
                        let mut subst = HashMap::new();
                        subst.insert(b.name.clone(), Ix::Var(prev.clone(), ow, os));
                        if seen_outer.insert(b.name.clone()) && ctx.vars.contains_key(&b.name) {
                            outer_links.push(Ip::Cmp(
                                IxCmpOp::Eq,
                                Ix::Var(prev, ow, os),
                                Ix::Var(b.name.clone(), ow, os),
                                os,
                            ));
                        }
                        (
                            c.rename_shadowed(&smap),
                            rhs_ix.subst_ix(&subst),
                            ef.iter().map(|f| f.subst_ix(&subst)).collect(),
                        )
                    } else {
                        (c, rhs_ix, ef)
                    };
                    let eq_ix = if rhs_ix2 == bix { None } else { Some(rhs_ix2) };
                    c = c_base
                        .add_extra_vars(&ex)
                        .bind_immut_int(&b.name, w, s, eq_ix)
                        .add_facts(ef2);
                } else if is_var && bty.is_int() {
                    let Type::Int(w, s) = bty else { unreachable!() };
                    let (rhs_ix, ex, ef) = self.expr_to_ix_or_fresh(&b.init, &init_rhs_ctx, None, 0);
                    let old_info = c.vars.get(&b.name).copied();
                    let (mut c_base, rhs_ix2, ef2) = if let Some((ow, os)) = old_info {
                        let prev = self.next_id("shadow");
                        let mut smap = HashMap::new();
                        smap.insert(b.name.clone(), (prev.clone(), ow, os));
                        let mut subst = HashMap::new();
                        subst.insert(b.name.clone(), Ix::Var(prev.clone(), ow, os));
                        if seen_outer.insert(b.name.clone()) && ctx.vars.contains_key(&b.name) {
                            outer_links.push(Ip::Cmp(
                                IxCmpOp::Eq,
                                Ix::Var(prev, ow, os),
                                Ix::Var(b.name.clone(), ow, os),
                                os,
                            ));
                        }
                        (
                            c.rename_shadowed(&smap),
                            rhs_ix.subst_ix(&subst),
                            ef.iter().map(|f| f.subst_ix(&subst)).collect(),
                        )
                    } else {
                        let mut cc = c;
                        cc.immut_vars.remove(&b.name);
                        (cc, rhs_ix, ef)
                    };
                    let ssa = self.next_id(&format!("var_{}", b.name));
                    c_base = c_base.add_extra_vars(&ex);
                    c_base.vars.insert(ssa.clone(), (w, s));
                    c_base.mut_ssa.insert(b.name.clone(), (ssa.clone(), w, s));
                    c_base.escaped_vars.remove(&b.name);
                    c_base.facts.push(Ip::Cmp(
                        IxCmpOp::Eq,
                        Ix::Var(ssa, w, s),
                        rhs_ix2,
                        s,
                    ));
                    c_base.facts.extend(ef2);
                    c = c_base;
                } else {
                    let old_info = c.vars.get(&b.name).copied();
                    let mut shadow_subst = HashMap::new();
                    c = if let Some((ow, os)) = old_info {
                        let prev = self.next_id("shadow");
                        let mut smap = HashMap::new();
                        smap.insert(b.name.clone(), (prev.clone(), ow, os));
                        shadow_subst.insert(b.name.clone(), Ix::Var(prev.clone(), ow, os));
                        if seen_outer.insert(b.name.clone()) && ctx.vars.contains_key(&b.name) {
                            outer_links.push(Ip::Cmp(
                                IxCmpOp::Eq,
                                Ix::Var(prev, ow, os),
                                Ix::Var(b.name.clone(), ow, os),
                                os,
                            ));
                        }
                        c.rename_shadowed(&smap)
                    } else {
                        let mut ds = HashSet::new();
                        ds.insert(b.name.clone());
                        let mut cc = c;
                        cc.facts = drop_facts_mentioning(&cc.facts, &ds);
                        cc.immut_vars.remove(&b.name);
                        cc
                    };
                    c.mut_ssa.remove(&b.name);
                    c.escaped_vars.remove(&b.name);
                    if !is_var {
                        self.apply_struct_call_ensures(
                            &b.init,
                            &b.name,
                            &mut c,
                            &pre_arg_ctx,
                            &shadow_subst,
                        );
                        self.record_struct_make_fields(
                            &b.init,
                            &StructPlaceKey::Var(b.name.clone()),
                            &mut c,
                            &pre_arg_ctx,
                            &shadow_subst,
                        );
                    }
                }
            }
            c
        } else {
            // Parallel `let`: evaluate each init in source order and snapshot its Ix immediately
            // so a later init mutating a `var` cannot corrupt an earlier init's SSA value.
            let mut init_evals: Vec<Option<(Ix, Vec<(String, u32, bool)>, Vec<Ip>)>> =
                Vec::with_capacity(bindings.len());
            let mut shadow_map: HashMap<String, (String, u32, bool)> = HashMap::new();
            for b in bindings {
                let (init_mvars, init_mall) = collect_mutated_vars_expr(&b.init, self.env);
                self.walk_expr(&b.init, ctx, &[]);
                let bty = b.ty_ann.clone().unwrap_or_else(|| b.init.ty_ref().clone());
                self.emit_type_slice_agreement(
                    ctx,
                    b.init.ty_ref(),
                    &bty,
                    &format!("slice length agreement for binding `{}`", b.name),
                    &b.init.loc,
                    &empty_s,
                    &empty_t,
                    &[],
                );
                if let Type::Int(w, s) = bty {
                    let bix = Ix::Var(b.name.clone(), w, s);
                    let shadowed = ctx.vars.contains_key(&b.name)
                        || ctx.immut_vars.contains_key(&b.name)
                        || bindings.iter().filter(|x| x.name == b.name).count() > 1;
                    let init_rhs_ctx = if init_mall || !init_mvars.is_empty() {
                        ctx.without_mut_ssa(&init_mvars, init_mall)
                    } else {
                        ctx.clone()
                    };
                    let eval = self.expr_to_ix_or_fresh(
                        &b.init,
                        &init_rhs_ctx,
                        if shadowed { None } else { Some(bix) },
                        0,
                    );
                    init_evals.push(Some(eval));
                } else {
                    init_evals.push(None);
                }
            }
            for b in bindings {
                self.flush_root(ctx, &b.name, &b.init.loc);
                bound_names.insert(b.name.clone());
                if let Some(&(ow, os)) = ctx.vars.get(&b.name) {
                    if !shadow_map.contains_key(&b.name) {
                        let prev = self.next_id("shadow");
                        outer_links.push(Ip::Cmp(
                            IxCmpOp::Eq,
                            Ix::Var(prev.clone(), ow, os),
                            Ix::Var(b.name.clone(), ow, os),
                            os,
                        ));
                        shadow_map.insert(b.name.clone(), (prev, ow, os));
                    }
                }
            }
            if let Some(frozen) = self.freeze_ips_for_shadow(ctx, check_ensures, &bound_names) {
                body_check_ensures_owned = Some(frozen);
            }
            let cur_fe = ctx.fn_ensures.clone();
            let frozen_fe = self.freeze_ips_for_shadow(ctx, &cur_fe, &bound_names);
            let shadow_subst: HashMap<String, Ix> = shadow_map
                .iter()
                .map(|(old, (new_n, ow, os))| (old.clone(), Ix::Var(new_n.clone(), *ow, *os)))
                .collect();
            let mut c = ctx.rename_shadowed(&shadow_map);
            if let Some(ffe) = frozen_fe {
                c.fn_ensures = Rc::new(ffe);
            }
            for (b, eval_opt) in bindings.iter().zip(init_evals.into_iter()) {
                c.invalidate_root(&b.name);
                c.clear_aliases_for_rebind(&b.name);
                c.mut_ssa.remove(&b.name);
                c.escaped_vars.remove(&b.name);
                let bty = b.ty_ann.clone().unwrap_or_else(|| b.init.ty_ref().clone());
                c.var_tys.insert(b.name.clone(), Self::unwrap_borrow_ty(&bty).clone());
                if let (Type::Int(w, s), Some((rhs_ix, ex, ef))) = (bty, eval_opt) {
                    let bix = Ix::Var(b.name.clone(), w, s);
                    let rhs_ix2 = if shadow_subst.is_empty() {
                        rhs_ix
                    } else {
                        rhs_ix.subst_ix(&shadow_subst)
                    };
                    let ef2: Vec<Ip> = if shadow_subst.is_empty() {
                        ef
                    } else {
                        ef.iter().map(|f| f.subst_ix(&shadow_subst)).collect()
                    };
                    c = c.add_extra_vars(&ex);
                    c.vars.insert(b.name.clone(), (w, s));
                    c.immut_vars.insert(b.name.clone(), (w, s));
                    if rhs_ix2 != bix {
                        c.facts.push(Ip::Cmp(IxCmpOp::Eq, bix, rhs_ix2, s));
                    }
                    c.facts.extend(ef2);
                } else {
                    c.immut_vars.remove(&b.name);
                    self.apply_struct_call_ensures(
                        &b.init,
                        &b.name,
                        &mut c,
                        ctx,
                        &shadow_subst,
                    );
                    self.record_struct_make_fields(
                        &b.init,
                        &StructPlaceKey::Var(b.name.clone()),
                        &mut c,
                        ctx,
                        &shadow_subst,
                    );
                }
            }
            c
        };
        let eff_ce = body_check_ensures_owned.as_deref().unwrap_or(check_ensures);
        self.walk_expr(body, &mut body_ctx, eff_ce);
        if *body.ty_ref() != Type::Never {
            let local_roots = bound_names.clone();
            self.flush_matching_places(&mut body_ctx, &body.loc, |k| {
                local_roots.contains(k.root())
            });
            let has_outer_dirty = body_ctx
                .struct_places
                .iter()
                .any(|(k, st)| st.dirty && !bound_names.contains(k.root()));
            let escaped_opt = self.propagate_scoped_mut_ssa(
                ctx,
                &body_ctx,
                &bound_names,
                &outer_links,
                has_outer_dirty,
            );
            if has_outer_dirty {
                if let Some(escaped) = escaped_opt {
                    for (k, st) in escaped.struct_places {
                        if !bound_names.contains(k.root()) {
                            ctx.struct_places.insert(k, st);
                        }
                    }
                }
            } else {
                let mut mroots = HashSet::new();
                for b in bindings {
                    collect_mutated_struct_roots(&b.init, self.env, &mut mroots);
                }
                collect_mutated_struct_roots(body, self.env, &mut mroots);
                let outer_mroots: HashSet<String> = mroots
                    .into_iter()
                    .filter(|r| !bound_names.contains(r))
                    .collect();
                ctx.invalidate_mutated_roots(&outer_mroots);
                for (k, st) in ctx.struct_places.iter_mut() {
                    if !bound_names.contains(k.root()) {
                        if let Some(bst) = body_ctx.struct_places.get(k) {
                            if !bst.dirty {
                                st.dirty = false;
                            }
                        }
                    }
                }
            }
        }
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn walk_let_view(
        &mut self,
        is_mut: bool,
        names: &[String],
        view: &ViewExpr,
        body: &Expr,
        loc: &Loc,
        ctx: &mut OblCtx,
        check_ensures: &[Ip],
    ) {
        let mut mut_target_pk: Option<StructPlaceKey> = None;
        let mut bound_view_ty: Option<Type> = None;
        let mut alias_target_pk: Option<StructPlaceKey> = None;
        match view {
            ViewExpr::Field(t, fname) => {
                self.walk_expr_place_target(t, ctx);
                if let Type::Struct(sref, targs) = t.ty_ref() {
                    bound_view_ty = self.field_ty_of_struct(sref, targs, fname);
                }
                if let Some(pk) = ctx.place_key(t) {
                    let fpk = StructPlaceKey::Field(Box::new(pk), fname.clone());
                    self.flush_subplaces(ctx, &fpk, loc);
                    alias_target_pk = Some(fpk.clone());
                    if is_mut {
                        mut_target_pk = Some(fpk);
                    }
                }
            }
            ViewExpr::Alias(t) => {
                self.walk_expr(t, ctx, &[]);
                bound_view_ty = Some(Self::unwrap_borrow_ty(t.ty_ref()).clone());
                if let Some(pk) = ctx.place_key(t) {
                    alias_target_pk = Some(pk.clone());
                    if is_mut {
                        mut_target_pk = Some(pk);
                    }
                }
            }
            ViewExpr::BoxDeref(t) => {
                self.walk_expr(t, ctx, &[]);
                if let Type::Box(inner) = Self::unwrap_borrow_ty(t.ty_ref()) {
                    bound_view_ty = Some((**inner).clone());
                }
                if is_mut {
                    mut_target_pk = ctx.place_key(t);
                }
            }
            ViewExpr::SharedDeref(t) => {
                self.walk_expr(t, ctx, &[]);
                if let Type::Shared(inner) = Self::unwrap_borrow_ty(t.ty_ref()) {
                    bound_view_ty = Some((**inner).clone());
                }
                if is_mut {
                    mut_target_pk = ctx.place_key(t);
                }
            }
            ViewExpr::InDeref(t) => {
                self.walk_expr(t, ctx, &[]);
                if let Type::In(_, inner) = Self::unwrap_borrow_ty(t.ty_ref()) {
                    bound_view_ty = Some((**inner).clone());
                }
                if is_mut {
                    mut_target_pk = ctx.place_key(t);
                }
            }
            ViewExpr::MaybeUninitDeref(t) => {
                self.walk_expr(t, ctx, &[]);
                if let Type::MaybeUninit(inner) = Self::unwrap_borrow_ty(t.ty_ref()) {
                    bound_view_ty = Some((**inner).clone());
                }
                if is_mut {
                    mut_target_pk = ctx.place_key(t);
                }
            }
            ViewExpr::ArraySlice(t) => {
                self.walk_expr(t, ctx, &[]);
                if is_mut {
                    mut_target_pk = ctx.place_key(t);
                }
            }
            ViewExpr::StaticRef(r) => {
                if let Some((_, gdecl)) = self.env.lookup_global(r) {
                    bound_view_ty = Some(gdecl.ty.clone());
                }
            }
            ViewExpr::SliceLit(_) => {}
            ViewExpr::SliceAt(t, idx) => {
                self.walk_expr(t, ctx, &[]);
                self.walk_expr(idx, ctx, &[]);
                if is_mut {
                    mut_target_pk = ctx.place_key(t);
                }
                let bound_ix = match Self::unwrap_borrow_ty(t.ty_ref()) {
                    Type::Slice(elem, n_ix) => {
                        bound_view_ty = Some((**elem).clone());
                        (**n_ix).clone()
                    }
                    Type::Array(elem, len) => {
                        bound_view_ty = Some((**elem).clone());
                        Ix::Lit(*len as i128, 64)
                    }
                    _ => Ix::Lit(0, 64),
                };
                self.emit_index_bounds(ctx, idx, bound_ix, "slice-at index in bounds", loc);
            }
            ViewExpr::SubSlice(t, start, len) => {
                self.walk_expr(t, ctx, &[]);
                self.walk_expr(start, ctx, &[]);
                self.walk_expr(len, ctx, &[]);
                if is_mut {
                    mut_target_pk = ctx.place_key(t);
                }
                if let Type::Slice(_, n_ix) = Self::unwrap_borrow_ty(t.ty_ref()) {
                    let (s_ix, _, ef1) = self.expr_to_ix_or_fresh(start, ctx, None, 0);
                    let (l_ix, _, ef2) = self.expr_to_ix_or_fresh(len, ctx, None, 0);
                    let (sw, ss) = match *start.ty_ref() {
                        Type::Int(w, s) => (w, s),
                        _ => (64, false),
                    };
                    let (lw, ls) = match *len.ty_ref() {
                        Type::Int(w, s) => (w, s),
                        _ => (64, false),
                    };
                    if ss {
                        self.emit_obl(
                            ctx,
                            Ip::Cmp(IxCmpOp::Ge, s_ix.clone(), Ix::Lit(0, sw), true),
                            "sub-slice start >= 0".into(),
                            loc,
                            ef1.clone(),
                        );
                    }
                    if ls {
                        self.emit_obl(
                            ctx,
                            Ip::Cmp(IxCmpOp::Ge, l_ix.clone(), Ix::Lit(0, lw), true),
                            "sub-slice len >= 0".into(),
                            loc,
                            ef2.clone(),
                        );
                    }
                    let s_w = Self::widen_ix_for_bounds(s_ix, sw, ss, 64);
                    let l_w = Self::widen_ix_for_bounds(l_ix, lw, ls, 64);
                    self.emit_obl(
                        ctx,
                        Ip::Cmp(IxCmpOp::Le, s_w.clone(), (**n_ix).clone(), false),
                        "sub-slice start <= n".into(),
                        loc,
                        ef1.clone(),
                    );
                    let mut ef = ef1;
                    ef.extend(ef2);
                    self.emit_obl(
                        ctx,
                        Ip::Cmp(
                            IxCmpOp::Le,
                            l_w,
                            Ix::BinOp(IxBinOp::Sub, n_ix.clone(), Box::new(s_w), 64),
                            false,
                        ),
                        "sub-slice len <= n - start".into(),
                        loc,
                        ef,
                    );
                }
            }
            ViewExpr::SplitAt(t, k) => {
                self.walk_expr(t, ctx, &[]);
                self.walk_expr(k, ctx, &[]);
                if is_mut {
                    mut_target_pk = ctx.place_key(t);
                }
                if let Type::Slice(_, n_ix) = Self::unwrap_borrow_ty(t.ty_ref()) {
                    let (k_ix, _, ef) = self.expr_to_ix_or_fresh(k, ctx, None, 0);
                    let (kw, ks) = match *k.ty_ref() {
                        Type::Int(w, s) => (w, s),
                        _ => (64, false),
                    };
                    if ks {
                        self.emit_obl(
                            ctx,
                            Ip::Cmp(IxCmpOp::Ge, k_ix.clone(), Ix::Lit(0, kw), true),
                            "split-at index k >= 0".into(),
                            loc,
                            ef.clone(),
                        );
                    }
                    let k_w = Self::widen_ix_for_bounds(k_ix, kw, ks, 64);
                    self.emit_obl(
                        ctx,
                        Ip::Cmp(IxCmpOp::Le, k_w, (**n_ix).clone(), false),
                        "split-at index k <= n".into(),
                        loc,
                        ef,
                    );
                }
            }
        }
        let mut shadow_map: HashMap<String, (String, u32, bool)> = HashMap::new();
        let mut outer_links: Vec<Ip> = Vec::new();
        let view_name_set: HashSet<String> = names.iter().cloned().collect();
        for vn in names {
            self.flush_root(ctx, vn, loc);
            if let Some(&(ow, os)) = ctx.vars.get(vn) {
                let prev = self.next_id("shadow");
                outer_links.push(Ip::Cmp(
                    IxCmpOp::Eq,
                    Ix::Var(prev.clone(), ow, os),
                    Ix::Var(vn.clone(), ow, os),
                    os,
                ));
                shadow_map.insert(vn.clone(), (prev, ow, os));
            }
        }
        let view_ce_owned = self.freeze_ips_for_shadow(ctx, check_ensures, &view_name_set);
        let cur_fe = ctx.fn_ensures.clone();
        let frozen_fe = self.freeze_ips_for_shadow(ctx, &cur_fe, &view_name_set);
        let mut view_ctx = ctx.rename_shadowed(&shadow_map);
        if let Some(ffe) = frozen_fe {
            view_ctx.fn_ensures = Rc::new(ffe);
        }
        for vn in names {
            view_ctx.immut_vars.remove(vn);
            view_ctx.mut_ssa.remove(vn);
            view_ctx.escaped_vars.remove(vn);
            view_ctx.var_tys.remove(vn);
            view_ctx.invalidate_root(vn);
            view_ctx.clear_aliases_for_rebind(vn);
        }
        if names.len() == 1 {
            if let Some(bty) = bound_view_ty {
                view_ctx.var_tys.insert(names[0].clone(), bty);
            }
            if let Some(apk) = alias_target_pk {
                if apk.root() != names[0] {
                    view_ctx.view_place_aliases.insert(names[0].clone(), apk);
                }
            }
        }
        let eff_ce = view_ce_owned.as_deref().unwrap_or(check_ensures);
        self.walk_expr(body, &mut view_ctx, eff_ce);
        if *body.ty_ref() != Type::Never {
            let view_roots: HashSet<&str> = names.iter().map(|s| s.as_str()).collect();
            self.flush_matching_places(&mut view_ctx, &body.loc, |k| {
                view_roots.contains(k.root())
            });
            self.propagate_scoped_mut_ssa(ctx, &view_ctx, &view_name_set, &outer_links, false);
            let mut mroots = HashSet::new();
            collect_mutated_struct_roots(body, self.env, &mut mroots);
            let mut expanded_roots = mroots.clone();
            for r in &mroots {
                if let Some(pk) = view_ctx.view_place_aliases.get(r) {
                    expanded_roots.insert(pk.root().to_string());
                }
            }
            let outer_dirty_keys: Vec<StructPlaceKey> = view_ctx
                .struct_places
                .iter()
                .filter(|(k, st)| {
                    st.dirty
                        && !view_roots.contains(k.root())
                        && expanded_roots.contains(k.root())
                })
                .map(|(k, _)| k.clone())
                .collect();
            for k in outer_dirty_keys {
                self.flush_struct_place(&mut view_ctx, &k, &body.loc);
            }
            let outer_mroots: HashSet<String> = expanded_roots
                .into_iter()
                .filter(|r| !view_roots.contains(r.as_str()))
                .collect();
            ctx.invalidate_mutated_roots(&outer_mroots);
        } else {
            self.propagate_escaped_vars(ctx, &view_ctx, &view_name_set);
        }
        if let Some(ref mpk) = mut_target_pk {
            ctx.invalidate_subplaces(mpk);
            self.havoc_mut_var(ctx, mpk.root());
        }
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn walk_let_view_call(
        &mut self,
        callee: &KRef,
        type_args: &[Type],
        args: &[Expr],
        names: &[String],
        var_modes: &[Mode],
        var_types: &[Type],
        body: &Expr,
        loc: &Loc,
        ctx: &mut OblCtx,
        check_ensures: &[Ip],
    ) {
        for a in args {
            self.walk_expr(a, ctx, &[]);
        }
        let mut mut_arg_places: Vec<StructPlaceKey> = Vec::new();
        let mut view_ens_info: Option<(Vec<Ip>, Vec<KParam>, Vec<KParam>, HashMap<String, Type>, Vec<KGhost>)> = None;
        if let Some((cref, decl)) = self.env.lookup_fn(callee) {
            if let FnCalleeDecl::Fn(vfn) = decl {
                if let Some((in_params_s, out_params_s, _)) = vfn.view_sig() {
                    let in_params = in_params_s.to_vec();
                    let out_params = out_params_s.to_vec();
                    let vghosts = vfn.ghosts.clone();
                    let vreqs = vfn.requires.clone();
                    let vens = vfn.ensures.clone();
                    let vtarget = vfn.attrs.target.clone();
                    let mut tenv = HashMap::new();
                    for (tv, ta) in vfn.forall.iter().zip(type_args.iter()) {
                        tenv.insert(tv.clone(), ta.clone());
                    }
                    let (subst, _ex, ef) =
                        self.build_params_subst(&vghosts, &in_params, &[], args, ctx);
                    let mut place_bindings: HashMap<String, PlaceBinding<'_>> = HashMap::new();
                    for (p, a) in in_params.iter().zip(args.iter()) {
                        let pty = if tenv.is_empty() {
                            p.ty.clone()
                        } else {
                            p.ty.subst_types(&tenv)
                        };
                        if matches!(pty, Type::Struct(_, _)) {
                            place_bindings.insert(p.name.clone(), PlaceBinding::Expr(a));
                        }
                    }
                    let mut cpu_set = HashSet::new();
                    cpu_set.insert(CPU_FEATURES_VAR.to_string());
                    for req in &vreqs {
                        let req_t = if tenv.is_empty() {
                            req.clone()
                        } else {
                            req.subst_types(&tenv)
                        };
                        let mut req_ef = ef.clone();
                        let resolved = self.resolve_ip_with_bindings(
                            ctx,
                            &req_t,
                            &subst,
                            &place_bindings,
                            &mut req_ef,
                        );
                        let req_f = self.fold_const_ip_sizeof(&resolved);
                        let reason = if !vtarget.is_empty() && req.mentions_any(&cpu_set) {
                            let fs = vtarget.join(" ");
                            format!(
                                "`{}` is compiled with #:target {}: call it under `(if (cpu-has? {}) ...)` or from a function with the same #:target",
                                cref.name, fs, fs
                            )
                        } else {
                            format!("precondition (#:requires) of `{}`", cref.name)
                        };
                        self.emit_obl(ctx, req_f, reason, loc, req_ef);
                    }
                    for (p, a) in in_params.iter().zip(args.iter()) {
                        if p.mode == Mode::Mut {
                            if let Some(pk) = ctx.place_key(a) {
                                mut_arg_places.push(pk);
                            }
                        }
                        self.emit_type_slice_agreement(
                            ctx,
                            a.ty_ref(),
                            &p.ty,
                            &format!("slice length agreement for parameter `{}` of `{}`", p.name, cref.name),
                            &a.loc,
                            &subst,
                            &tenv,
                            &ef,
                        );
                    }
                    if !vens.is_empty() {
                        let mut skip: HashSet<String> =
                            out_params.iter().map(|op| op.name.clone()).collect();
                        for p in &in_params {
                            if p.mode == Mode::Mut {
                                skip.insert(p.name.clone());
                            }
                        }
                        self.preopen_ensures_arg_fields(ctx, &vens, &in_params, args, &skip);
                        view_ens_info = Some((vens, in_params, out_params, tenv, vghosts));
                    }
                }
            }
        }
        let mut shadow_map: HashMap<String, (String, u32, bool)> = HashMap::new();
        let mut outer_links: Vec<Ip> = Vec::new();
        let view_name_set: HashSet<String> = names.iter().cloned().collect();
        for vn in names {
            self.flush_root(ctx, vn, loc);
            if let Some(&(ow, os)) = ctx.vars.get(vn) {
                let prev = self.next_id("shadow");
                outer_links.push(Ip::Cmp(
                    IxCmpOp::Eq,
                    Ix::Var(prev.clone(), ow, os),
                    Ix::Var(vn.clone(), ow, os),
                    os,
                ));
                shadow_map.insert(vn.clone(), (prev, ow, os));
            }
        }
        let view_ce_owned = self.freeze_ips_for_shadow(ctx, check_ensures, &view_name_set);
        let cur_fe = ctx.fn_ensures.clone();
        let frozen_fe = self.freeze_ips_for_shadow(ctx, &cur_fe, &view_name_set);
        let shadow_subst: HashMap<String, Ix> = shadow_map
            .iter()
            .map(|(old, (new_n, ow, os))| (old.clone(), Ix::Var(new_n.clone(), *ow, *os)))
            .collect();
        let mut vctx = ctx.rename_shadowed(&shadow_map);
        if let Some(ffe) = frozen_fe {
            vctx.fn_ensures = Rc::new(ffe);
        }
        for ((vn, &vm), vt) in names.iter().zip(var_modes.iter()).zip(var_types.iter()) {
            vctx.invalidate_root(vn);
            vctx.clear_aliases_for_rebind(vn);
            vctx.mut_ssa.remove(vn);
            vctx.escaped_vars.remove(vn);
            vctx.var_tys.insert(vn.clone(), vt.clone());
            if vm != Mode::Mut {
                if let Type::Int(w, s) = *vt {
                    vctx = vctx.bind_immut_int(vn, w, s, None);
                    continue;
                }
            }
            let mut ds = HashSet::new();
            ds.insert(vn.clone());
            vctx.facts = drop_facts_mentioning(&vctx.facts, &ds);
            vctx.immut_vars.remove(vn);
        }
        for pk in &mut_arg_places {
            vctx.invalidate_overlapping(pk);
            self.havoc_mut_var(&mut vctx, pk.root());
        }
        if let Some((vens, in_params, out_params, tenv, vghosts)) = view_ens_info {
            let (mut scalar_subst, ex, ef) =
                self.build_params_subst(&vghosts, &in_params, &[], args, ctx);
            for (vn, w, s) in ex {
                vctx.vars.insert(vn, (w, s));
            }
            if !shadow_subst.is_empty() {
                for ix in scalar_subst.values_mut() {
                    *ix = ix.subst_ix(&shadow_subst);
                }
            }
            for f in ef {
                vctx.facts.push(if shadow_subst.is_empty() {
                    f
                } else {
                    f.subst_ix(&shadow_subst)
                });
            }
            let mut immut_arg_exprs: HashMap<String, &Expr> = HashMap::new();
            let mut post_pb: HashMap<String, PlaceBinding<'_>> = HashMap::new();
            for (p, a) in in_params.iter().zip(args.iter()) {
                let pty = if tenv.is_empty() {
                    p.ty.clone()
                } else {
                    p.ty.subst_types(&tenv)
                };
                if matches!(pty, Type::Struct(_, _)) {
                    if p.mode == Mode::Mut {
                        if let Some(pk) = ctx.place_key(a) {
                            if !view_name_set.contains(pk.root()) {
                                post_pb.insert(p.name.clone(), PlaceBinding::Place(pk));
                            }
                        }
                    } else {
                        immut_arg_exprs.insert(p.name.clone(), a);
                    }
                }
            }
            for ((op, vn), (&vm, vt)) in out_params
                .iter()
                .zip(names.iter())
                .zip(var_modes.iter().zip(var_types.iter()))
            {
                if vm != Mode::Mut {
                    if let Type::Int(w, s) = *vt {
                        scalar_subst.insert(op.name.clone(), Ix::Var(vn.clone(), w, s));
                    }
                }
                if matches!(vt, Type::Struct(_, _)) {
                    post_pb.insert(
                        op.name.clone(),
                        PlaceBinding::Place(StructPlaceKey::Var(vn.clone())),
                    );
                }
            }
            let empty_s = HashMap::new();
            for ens in &vens {
                let ens_t = if tenv.is_empty() {
                    ens.clone()
                } else {
                    ens.subst_types(&tenv)
                };
                let mut partial_ex = Vec::new();
                let mut partial_ef = Vec::new();
                let ens_in = self.resolve_ip_view_ensures_inputs(
                    &ens_t,
                    &scalar_subst,
                    &immut_arg_exprs,
                    ctx,
                    &shadow_subst,
                    &mut partial_ex,
                    &mut partial_ef,
                );
                for (vn, w, s) in partial_ex {
                    vctx.vars.insert(vn, (w, s));
                }
                vctx.facts.extend(partial_ef);
                let mut ef_post = Vec::new();
                let ens_final = self.resolve_ip_with_bindings(
                    &mut vctx,
                    &ens_in,
                    &empty_s,
                    &post_pb,
                    &mut ef_post,
                );
                vctx.facts.extend(ef_post);
                vctx.facts.push(self.fold_const_ip_sizeof(&ens_final));
            }
        }
        let eff_ce = view_ce_owned.as_deref().unwrap_or(check_ensures);
        self.walk_expr(body, &mut vctx, eff_ce);
        if *body.ty_ref() != Type::Never {
            self.flush_all_dirty(&mut vctx, &body.loc);
            self.propagate_scoped_mut_ssa(ctx, &vctx, &view_name_set, &outer_links, false);
        } else {
            self.propagate_escaped_vars(ctx, &vctx, &view_name_set);
        }
        for pk in &mut_arg_places {
            ctx.invalidate_overlapping(pk);
            self.havoc_mut_var(ctx, pk.root());
        }
        let mut mroots = HashSet::new();
        collect_mutated_struct_roots(body, self.env, &mut mroots);
        let view_roots: HashSet<&str> = names.iter().map(|s| s.as_str()).collect();
        let mut outer_mroots = HashSet::new();
        for r in &mroots {
            if !view_roots.contains(r.as_str()) {
                outer_mroots.insert(r.clone());
            } else if let Some(pk) = vctx.view_place_aliases.get(r) {
                if !view_roots.contains(pk.root()) {
                    outer_mroots.insert(pk.root().to_string());
                }
            }
        }
        ctx.invalidate_mutated_roots(&outer_mroots);
    }

    fn walk_expr(&mut self, e: &Expr, ctx: &mut OblCtx, check_ensures: &[Ip]) {
        let loc = &e.loc;
        match &e.kind {
            ExprKind::Var { name, top_ref: None } => {
                let pk = ctx.place_key_for_name(name);
                self.flush_subplaces(ctx, &pk, loc);
                self.check_tail_ensures(e, ctx, check_ensures);
            }
            ExprKind::Var { top_ref: Some(_), .. }
            | ExprKind::Int(_)
            | ExprKind::Float(_)
            | ExprKind::Bool(_)
            | ExprKind::Unit
            | ExprKind::SizeOf(_)
            | ExprKind::StructMakeNamed { .. }
            | ExprKind::RichMatch { .. } | ExprKind::LetElse { .. } | ExprKind::Try(_) | ExprKind::TryOr { .. }
            | ExprKind::StaticRef { .. }
            | ExprKind::TlsGet { .. }
            | ExprKind::CfnRef { .. } => {
                self.check_tail_ensures(e, ctx, check_ensures);
            }
            ExprKind::TlsSet { val, .. } => {
                self.walk_expr(val, ctx, &[]);
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::Let { bindings, kind, body, .. } => {
                self.walk_let(bindings, kind, body, ctx, check_ensures);
            }

            ExprKind::DestructStruct { fields, field_types, target, body, .. } => {
                self.walk_expr(target, ctx, &[]);
                let mut bctx = ctx.clone();
                let bound_names: HashSet<String> = fields.iter().cloned().collect();
                let mut outer_links: Vec<Ip> = Vec::new();
                let mut shadow_map: HashMap<String, (String, u32, bool)> = HashMap::new();
                for vn in fields {
                    if let Some(&(ow, os)) = ctx.vars.get(vn) {
                        if !shadow_map.contains_key(vn) {
                            let prev = self.next_id("shadow");
                            outer_links.push(Ip::Cmp(
                                IxCmpOp::Eq,
                                Ix::Var(prev.clone(), ow, os),
                                Ix::Var(vn.clone(), ow, os),
                                os,
                            ));
                            shadow_map.insert(vn.clone(), (prev, ow, os));
                        }
                    }
                }
                let ce_owned = self.freeze_ips_for_shadow(&mut bctx, check_ensures, &bound_names);
                let cur_fe = bctx.fn_ensures.clone();
                if let Some(ffe) = self.freeze_ips_for_shadow(&mut bctx, &cur_fe, &bound_names) {
                    bctx.fn_ensures = Rc::new(ffe);
                }
                if !shadow_map.is_empty() {
                    bctx = bctx.rename_shadowed(&shadow_map);
                }
                for (vn, vt) in fields.iter().zip(field_types.iter()) {
                    self.flush_root(&mut bctx, vn, loc);
                    bctx.invalidate_root(vn);
                    bctx.clear_aliases_for_rebind(vn);
                    bctx.mut_ssa.remove(vn);
                    bctx.escaped_vars.remove(vn);
                    bctx.var_tys.insert(vn.clone(), Self::unwrap_borrow_ty(vt).clone());
                    if let Type::Int(w, s) = *vt {
                        bctx = bctx.bind_immut_int(vn, w, s, None);
                    } else {
                        let mut ds = HashSet::new();
                        ds.insert(vn.clone());
                        bctx.facts = drop_facts_mentioning(&bctx.facts, &ds);
                        bctx.immut_vars.remove(vn);
                    }
                }
                let eff_ce = ce_owned.as_deref().unwrap_or(check_ensures);
                self.walk_expr(body, &mut bctx, eff_ce);
                if *body.ty_ref() != Type::Never {
                    let local_roots = bound_names.clone();
                    self.flush_matching_places(&mut bctx, &body.loc, |k| {
                        local_roots.contains(k.root())
                    });
                    let has_outer_dirty = bctx
                        .struct_places
                        .iter()
                        .any(|(k, st)| st.dirty && !bound_names.contains(k.root()));
                    let escaped_opt = self.propagate_scoped_mut_ssa(
                        ctx,
                        &bctx,
                        &bound_names,
                        &outer_links,
                        has_outer_dirty,
                    );
                    if has_outer_dirty {
                        if let Some(escaped) = escaped_opt {
                            for (k, st) in escaped.struct_places {
                                if !bound_names.contains(k.root()) {
                                    ctx.struct_places.insert(k, st);
                                }
                            }
                        }
                    } else {
                        let mut mroots = HashSet::new();
                        collect_mutated_struct_roots(target, self.env, &mut mroots);
                        collect_mutated_struct_roots(body, self.env, &mut mroots);
                        let outer_mroots: HashSet<String> = mroots
                            .into_iter()
                            .filter(|r| !bound_names.contains(r))
                            .collect();
                        ctx.invalidate_mutated_roots(&outer_mroots);
                        for (k, st) in ctx.struct_places.iter_mut() {
                            if !bound_names.contains(k.root()) {
                                if let Some(bst) = bctx.struct_places.get(k) {
                                    if !bst.dirty {
                                        st.dirty = false;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            ExprKind::If { cond, then_br, else_br } => {
                let (cond_mvars, cond_mall) = collect_mutated_vars_expr(cond, self.env);
                self.walk_expr(cond, ctx, &[]);
                let cond_ctx_owned;
                let cond_ctx = if cond_mall || !cond_mvars.is_empty() {
                    cond_ctx_owned = ctx.without_mut_ssa(&cond_mvars, cond_mall);
                    &cond_ctx_owned
                } else {
                    &*ctx
                };
                let t_facts = self.expr_to_ip_true(cond, &cond_ctx.immut_vars, Some(cond_ctx));
                let f_facts = self.expr_to_ip_false(cond, &cond_ctx.immut_vars, Some(cond_ctx));
                let c_exact = self.expr_to_ip_exact(cond, &cond_ctx.immut_vars, Some(cond_ctx));
                let base_fact_len = ctx.facts.len();
                let t_fact_start = base_fact_len + t_facts.len();
                let f_fact_start = base_fact_len + f_facts.len();
                let mut tctx = ctx.add_facts(t_facts.clone());
                let mut fctx = ctx.add_facts(f_facts.clone());
                self.walk_expr(then_br, &mut tctx, check_ensures);
                if *then_br.ty_ref() != Type::Never {
                    self.flush_all_dirty(&mut tctx, &then_br.loc);
                }
                self.walk_expr(else_br, &mut fctx, check_ensures);
                if *else_br.ty_ref() != Type::Never {
                    self.flush_all_dirty(&mut fctx, &else_br.loc);
                }
                let empty_s = HashMap::new();
                let empty_t = HashMap::new();
                self.emit_type_slice_agreement(
                    &tctx,
                    then_br.ty_ref(),
                    e.ty_ref(),
                    "slice length agreement in `if` then-branch",
                    &then_br.loc,
                    &empty_s,
                    &empty_t,
                    &[],
                );
                self.emit_type_slice_agreement(
                    &fctx,
                    else_br.ty_ref(),
                    e.ty_ref(),
                    "slice length agreement in `if` else-branch",
                    &else_br.loc,
                    &empty_s,
                    &empty_t,
                    &[],
                );
                let mut mroots = HashSet::new();
                collect_mutated_struct_roots(then_br, self.env, &mut mroots);
                collect_mutated_struct_roots(else_br, self.env, &mut mroots);
                for (k, st) in &ctx.struct_places {
                    if st.dirty {
                        mroots.insert(k.root().to_string());
                    }
                }
                ctx.invalidate_mutated_roots(&mroots);
                ctx.struct_places.retain(|_, st| !st.dirty);

                let t_never = *then_br.ty_ref() == Type::Never;
                let f_never = *else_br.ty_ref() == Type::Never;
                match (t_never, f_never) {
                    (true, true) => {
                        let empty_locals = HashSet::new();
                        self.propagate_escaped_vars(ctx, &tctx, &empty_locals);
                        self.propagate_escaped_vars(ctx, &fctx, &empty_locals);
                        ctx.facts.push(Ip::Bool(false));
                    }
                    (true, false) => {
                        let empty_locals = HashSet::new();
                        self.propagate_escaped_vars(ctx, &tctx, &empty_locals);
                        ctx.vars = fctx.vars;
                        ctx.facts = fctx.facts;
                        ctx.mut_ssa = fctx.mut_ssa;
                        for ev in fctx.escaped_vars {
                            ctx.escaped_vars.insert(ev);
                        }
                        for ev in &ctx.escaped_vars {
                            ctx.mut_ssa.remove(ev);
                        }
                    }
                    (false, true) => {
                        let empty_locals = HashSet::new();
                        self.propagate_escaped_vars(ctx, &fctx, &empty_locals);
                        ctx.vars = tctx.vars;
                        ctx.facts = tctx.facts;
                        ctx.mut_ssa = tctx.mut_ssa;
                        for ev in tctx.escaped_vars {
                            ctx.escaped_vars.insert(ev);
                        }
                        for ev in &ctx.escaped_vars {
                            ctx.mut_ssa.remove(ev);
                        }
                    }
                    (false, false) => {
                        self.join_if_mut_ssa(
                            ctx,
                            &tctx,
                            &fctx,
                            t_fact_start,
                            f_fact_start,
                            &t_facts,
                            &f_facts,
                            c_exact.as_ref(),
                        );
                    }
                }
            }

            ExprKind::Begin(es) => {
                for (i, cur) in es.iter().enumerate() {
                    if i + 1 == es.len() {
                        self.walk_expr(cur, ctx, check_ensures);
                    } else {
                        self.walk_expr(cur, ctx, &[]);
                        match &cur.kind {
                            ExprKind::Assert(pred) => {
                                let empty_s = HashMap::new();
                                let empty_pb = HashMap::new();
                                let mut ef = Vec::new();
                                let resolved = self.resolve_ip_with_bindings(ctx, pred, &empty_s, &empty_pb, &mut ef);
                                ctx.facts.extend(ef);
                                ctx.facts.push(self.fold_const_ip_sizeof(&resolved));
                            }
                            ExprKind::Call { .. }
                            | ExprKind::TailCall { .. }
                            | ExprKind::Dispatch { .. } => {
                                *ctx = self.add_call_ensures_fact(cur, None, &Type::Unit, ctx);
                            }
                            _ => {}
                        }
                    }
                }
            }

            ExprKind::TailCall { callee, type_args, args } => {
                for a in args {
                    self.walk_expr(a, ctx, &[]);
                }
                self.flush_all_dirty(ctx, loc);
                if let Some((cref, decl)) = self.env.lookup_fn(callee) {
                    let tenv = Self::build_fn_tenv(&decl, type_args);
                    let dparams = decl.params().to_vec();
                    let dreqs = decl.requires().to_vec();
                    let dens = decl.ensures().to_vec();
                    let (subst, _ex, ef) = self.build_call_subst(&decl, &[], args, ctx);
                    let mut place_bindings: HashMap<String, PlaceBinding<'_>> = HashMap::new();
                    for (p, a) in dparams.iter().zip(args.iter()) {
                        let pty = if tenv.is_empty() {
                            p.ty.clone()
                        } else {
                            p.ty.subst_types(&tenv)
                        };
                        if matches!(pty, Type::Struct(_, _)) {
                            place_bindings.insert(p.name.clone(), PlaceBinding::Expr(a));
                        }
                    }
                    for req in &dreqs {
                        let req_t = if tenv.is_empty() {
                            req.clone()
                        } else {
                            req.subst_types(&tenv)
                        };
                        let mut req_ef = ef.clone();
                        let resolved = self.resolve_ip_with_bindings(
                            ctx,
                            &req_t,
                            &subst,
                            &place_bindings,
                            &mut req_ef,
                        );
                        let req_f = self.fold_const_ip_sizeof(&resolved);
                        self.emit_obl(
                            ctx,
                            req_f,
                            format!("precondition (#:requires) of `{}`", cref.name),
                            loc,
                            req_ef,
                        );
                    }
                    for (p, a) in dparams.iter().zip(args.iter()) {
                        self.emit_type_slice_agreement(
                            ctx,
                            a.ty_ref(),
                            &p.ty,
                            &format!("slice length agreement for parameter `{}` of `{}`", p.name, cref.name),
                            &a.loc,
                            &subst,
                            &tenv,
                            &ef,
                        );
                    }
                    let mut res_skip = HashSet::new();
                    res_skip.insert("result".to_string());
                    self.preopen_ensures_arg_fields(ctx, &dens, &dparams, args, &res_skip);
                    for (p, a) in dparams.iter().zip(args.iter()) {
                        if p.mode == Mode::Mut {
                            if let Some(pk) = ctx.place_key(a) {
                                self.havoc_mut_var(ctx, pk.root());
                            }
                        }
                        if matches!(p.ty, Type::Fn(_, _, _)) {
                            if let ExprKind::Lambda { body: lbody, .. } = &a.kind {
                                let (lm, la) = collect_mutated_vars_expr(lbody, self.env);
                                if la {
                                    self.havoc_all_mut_vars(ctx);
                                } else {
                                    self.havoc_mut_vars(ctx, &lm);
                                }
                            } else {
                                self.havoc_all_mut_vars(ctx);
                            }
                        }
                    }
                } else {
                    self.havoc_all_mut_vars(ctx);
                }
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::Dispatch {
                table,
                index,
                args,
                tail,
            } => {
                self.walk_expr(index, ctx, &[]);
                for a in args {
                    self.walk_expr(a, ctx, &[]);
                }
                if *tail {
                    self.flush_all_dirty(ctx, loc);
                }
                let mut mut_arg_places: Vec<StructPlaceKey> = Vec::new();
                let mut post_ens_info: Option<(Vec<Ip>, Vec<KParam>)> = None;
                if let Some((_, dt)) = self.env.lookup_dispatch_table(table) {
                    let dt_name = dt.name.clone();
                    let dt_len = dt.entries.len();
                    let dt_params = dt.params.clone();
                    let dt_requires = dt.requires.clone();
                    let dt_ensures = dt.ensures.clone();
                    let kw = if *tail { "tail-dispatch" } else { "dispatch" };
                    self.emit_index_bounds(
                        ctx,
                        index,
                        Ix::Lit(dt_len as i128, 64),
                        &format!("`{}` index in bounds for `{}` (len={})", kw, dt_name, dt_len),
                        loc,
                    );
                    let (subst, _ex, ef) = self.build_params_subst(&[], &dt_params, &[], args, ctx);
                    let mut place_bindings: HashMap<String, PlaceBinding<'_>> = HashMap::new();
                    for (p, a) in dt_params.iter().zip(args.iter()) {
                        if matches!(p.ty, Type::Struct(_, _)) {
                            place_bindings.insert(p.name.clone(), PlaceBinding::Expr(a));
                        }
                    }
                    let empty_t = HashMap::new();
                    for req in &dt_requires {
                        let mut req_ef = ef.clone();
                        let resolved = self.resolve_ip_with_bindings(
                            ctx,
                            req,
                            &subst,
                            &place_bindings,
                            &mut req_ef,
                        );
                        let req_f = self.fold_const_ip_sizeof(&resolved);
                        self.emit_obl(
                            ctx,
                            req_f,
                            format!("precondition (#:requires) of dispatch table `{}`", dt_name),
                            loc,
                            req_ef,
                        );
                    }
                    for (p, a) in dt_params.iter().zip(args.iter()) {
                        if p.mode == Mode::Mut {
                            if let Some(pk) = ctx.place_key(a) {
                                mut_arg_places.push(pk);
                            }
                        }
                        self.emit_type_slice_agreement(
                            ctx,
                            a.ty_ref(),
                            &p.ty,
                            &format!("slice length agreement for parameter `{}` of `{}`", p.name, dt_name),
                            &a.loc,
                            &subst,
                            &empty_t,
                            &ef,
                        );
                    }
                    if !dt_ensures.is_empty() {
                        post_ens_info = Some((dt_ensures, dt_params));
                    }
                }
                for pk in &mut_arg_places {
                    ctx.invalidate_overlapping(pk);
                    self.havoc_mut_var(ctx, pk.root());
                }
                if let Some((dens, dparams)) = post_ens_info {
                    let mut res_skip = HashSet::new();
                    res_skip.insert("result".to_string());
                    self.preopen_ensures_arg_fields(ctx, &dens, &dparams, args, &res_skip);
                }
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::Call { callee, type_args, ghost_args, args } => {
                for a in args {
                    self.walk_expr(a, ctx, &[]);
                }
                let mut mut_arg_places: Vec<StructPlaceKey> = Vec::new();
                let mut invalidate_all_places = false;
                let mut post_ens_info: Option<(Vec<Ip>, Vec<KParam>)> = None;
                match callee {
                    Callee::TopLevel(r) => {
                        if let Some((cref, decl)) = self.env.lookup_fn(r) {
                            let tenv = Self::build_fn_tenv(&decl, type_args);
                            let dparams = decl.params().to_vec();
                            let dreqs = decl.requires().to_vec();
                            let dens = decl.ensures().to_vec();
                            let target_feats: Vec<String> = match decl {
                                FnCalleeDecl::Fn(dfn) => dfn.attrs.target.clone(),
                                _ => Vec::new(),
                            };
                            let (subst, _ex, ef) = self.build_call_subst(&decl, ghost_args, args, ctx);
                            let mut place_bindings: HashMap<String, PlaceBinding<'_>> = HashMap::new();
                            for (p, a) in dparams.iter().zip(args.iter()) {
                                let pty = if tenv.is_empty() {
                                    p.ty.clone()
                                } else {
                                    p.ty.subst_types(&tenv)
                                };
                                if matches!(pty, Type::Struct(_, _)) {
                                    place_bindings.insert(p.name.clone(), PlaceBinding::Expr(a));
                                }
                            }
                            let mut cpu_set = HashSet::new();
                            cpu_set.insert(CPU_FEATURES_VAR.to_string());
                            for req in &dreqs {
                                let req_t = if tenv.is_empty() {
                                    req.clone()
                                } else {
                                    req.subst_types(&tenv)
                                };
                                let mut req_ef = ef.clone();
                                let resolved = self.resolve_ip_with_bindings(
                                    ctx,
                                    &req_t,
                                    &subst,
                                    &place_bindings,
                                    &mut req_ef,
                                );
                                let req_f = self.fold_const_ip_sizeof(&resolved);
                                let reason = if !target_feats.is_empty() && req.mentions_any(&cpu_set) {
                                    let fs = target_feats.join(" ");
                                    format!(
                                        "`{}` is compiled with #:target {}: call it under `(if (cpu-has? {}) ...)` or from a function with the same #:target",
                                        cref.name, fs, fs
                                    )
                                } else {
                                    format!("precondition (#:requires) of `{}`", cref.name)
                                };
                                self.emit_obl(ctx, req_f, reason, loc, req_ef);
                            }
                            for (p, a) in dparams.iter().zip(args.iter()) {
                                if p.mode == Mode::Mut {
                                    if let Some(pk) = ctx.place_key(a) {
                                        mut_arg_places.push(pk);
                                    }
                                }
                                self.emit_type_slice_agreement(
                                    ctx,
                                    a.ty_ref(),
                                    &p.ty,
                                    &format!("slice length agreement for parameter `{}` of `{}`", p.name, cref.name),
                                    &a.loc,
                                    &subst,
                                    &tenv,
                                    &ef,
                                );
                            }
                            let mut fn_mut_roots = HashSet::new();
                            let mut fn_mut_vars = HashSet::new();
                            let mut fn_mut_all = false;
                            for (p, a) in dparams.iter().zip(args.iter()) {
                                if matches!(p.ty, Type::Fn(_, _, _)) {
                                    if let ExprKind::Lambda { body: lbody, .. } = &a.kind {
                                        let (lmv, lma) = collect_mutated_vars_expr(lbody, self.env);
                                        if lma {
                                            fn_mut_all = true;
                                        } else {
                                            fn_mut_vars.extend(lmv);
                                        }
                                        if expr_may_mutate_unknown_outer(lbody) {
                                            self.flush_all_dirty(ctx, loc);
                                            invalidate_all_places = true;
                                        } else {
                                            collect_mutated_struct_roots(lbody, self.env, &mut fn_mut_roots);
                                        }
                                    } else {
                                        fn_mut_all = true;
                                        self.flush_all_dirty(ctx, loc);
                                        invalidate_all_places = true;
                                    }
                                }
                            }
                            if fn_mut_all {
                                self.havoc_all_mut_vars(ctx);
                            } else if !fn_mut_vars.is_empty() {
                                self.havoc_mut_vars(ctx, &fn_mut_vars);
                            }
                            if !invalidate_all_places && !fn_mut_roots.is_empty() {
                                for r in &fn_mut_roots {
                                    self.flush_root(ctx, r, loc);
                                }
                                ctx.invalidate_mutated_roots(&fn_mut_roots);
                            }
                            if !dens.is_empty() {
                                post_ens_info = Some((dens, dparams));
                            }
                        } else {
                            self.havoc_all_mut_vars(ctx);
                        }
                    }
                    Callee::Local(lname) => {
                        self.flush_all_dirty(ctx, loc);
                        if lname == "yield" && ctx.view_out_params.is_some() {
                            self.check_view_yield_ensures(args, loc, ctx);
                        }
                        invalidate_all_places = true;
                        if let Some(Type::Fn(fparams, _, _)) = ctx.var_tys.get(lname).cloned() {
                            let (subst, _ex, ef) = self.build_params_subst(&[], &fparams, &[], args, ctx);
                            let empty_t = HashMap::new();
                            for (p, a) in fparams.iter().zip(args.iter()) {
                                self.emit_type_slice_agreement(
                                    ctx,
                                    a.ty_ref(),
                                    &p.ty,
                                    &format!("slice length agreement for parameter `{}` of closure `{}`", p.name, lname),
                                    &a.loc,
                                    &subst,
                                    &empty_t,
                                    &ef,
                                );
                            }
                        }
                    }
                }
                if invalidate_all_places {
                    ctx.struct_places.clear();
                    self.havoc_all_mut_vars(ctx);
                } else {
                    for pk in &mut_arg_places {
                        ctx.invalidate_overlapping(pk);
                        self.havoc_mut_var(ctx, pk.root());
                    }
                }
                if let Some((dens, dparams)) = post_ens_info {
                    let mut res_skip = HashSet::new();
                    res_skip.insert("result".to_string());
                    self.preopen_ensures_arg_fields(ctx, &dens, &dparams, args, &res_skip);
                }
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::Prim { op, type_arg, args, .. } => {
                match op.as_str() {
                    "and" => {
                        let mut c = ctx.clone();
                        let mut any_mut = false;
                        let mut short_circuit_mvars: HashSet<String> = HashSet::new();
                        let mut short_circuit_mall = false;
                        for (idx, a) in args.iter().enumerate() {
                            let mut mr = HashSet::new();
                            collect_mutated_struct_roots(a, self.env, &mut mr);
                            let (amv, ama) = collect_mutated_vars_expr(a, self.env);
                            if idx > 0 && !mr.is_empty() {
                                any_mut = true;
                            }
                            self.walk_expr(a, &mut c, &[]);
                            if idx == 0 {
                                let empty_locals = HashSet::new();
                                self.propagate_scoped_mut_ssa(ctx, &c, &empty_locals, &[], false);
                            } else {
                                let empty_locals = HashSet::new();
                                self.propagate_escaped_vars(ctx, &c, &empty_locals);
                                if ama {
                                    short_circuit_mall = true;
                                } else {
                                    short_circuit_mvars.extend(amv.iter().cloned());
                                }
                            }
                            if idx > 0 && !mr.is_empty() {
                                self.flush_all_dirty(&mut c, &a.loc);
                                ctx.invalidate_mutated_roots(&mr);
                            } else {
                                for (pk, st) in &c.struct_places {
                                    if !st.dirty && !ctx.struct_places.contains_key(pk) {
                                        for ix in st.field_ix.values() {
                                            if let Ix::Var(vn, w, s) = ix {
                                                ctx.vars.insert(vn.clone(), (*w, *s));
                                            }
                                        }
                                        if st.opened_fact != Ip::Bool(true) {
                                            ctx.facts.push(st.opened_fact.clone());
                                        }
                                        ctx.struct_places.insert(pk.clone(), st.clone());
                                    }
                                }
                            }
                            let a_ctx = if ama || !amv.is_empty() {
                                c.without_mut_ssa(&amv, ama)
                            } else {
                                c.clone()
                            };
                            let tf = self.expr_to_ip_true(a, &a_ctx.immut_vars, Some(&a_ctx));
                            c = c.add_facts(tf);
                        }
                        if any_mut {
                            for st in ctx.struct_places.values_mut() {
                                st.dirty = false;
                            }
                        }
                        if short_circuit_mall {
                            self.havoc_all_mut_vars(ctx);
                        } else if !short_circuit_mvars.is_empty() {
                            self.havoc_mut_vars(ctx, &short_circuit_mvars);
                        }
                    }
                    "or" => {
                        let mut c = ctx.clone();
                        let mut any_mut = false;
                        let mut short_circuit_mvars: HashSet<String> = HashSet::new();
                        let mut short_circuit_mall = false;
                        for (idx, a) in args.iter().enumerate() {
                            let mut mr = HashSet::new();
                            collect_mutated_struct_roots(a, self.env, &mut mr);
                            let (amv, ama) = collect_mutated_vars_expr(a, self.env);
                            if idx > 0 && !mr.is_empty() {
                                any_mut = true;
                            }
                            self.walk_expr(a, &mut c, &[]);
                            if idx == 0 {
                                let empty_locals = HashSet::new();
                                self.propagate_scoped_mut_ssa(ctx, &c, &empty_locals, &[], false);
                            } else {
                                let empty_locals = HashSet::new();
                                self.propagate_escaped_vars(ctx, &c, &empty_locals);
                                if ama {
                                    short_circuit_mall = true;
                                } else {
                                    short_circuit_mvars.extend(amv.iter().cloned());
                                }
                            }
                            if idx > 0 && !mr.is_empty() {
                                self.flush_all_dirty(&mut c, &a.loc);
                                ctx.invalidate_mutated_roots(&mr);
                            } else {
                                for (pk, st) in &c.struct_places {
                                    if !st.dirty && !ctx.struct_places.contains_key(pk) {
                                        for ix in st.field_ix.values() {
                                            if let Ix::Var(vn, w, s) = ix {
                                                ctx.vars.insert(vn.clone(), (*w, *s));
                                            }
                                        }
                                        if st.opened_fact != Ip::Bool(true) {
                                            ctx.facts.push(st.opened_fact.clone());
                                        }
                                        ctx.struct_places.insert(pk.clone(), st.clone());
                                    }
                                }
                            }
                            let a_ctx = if ama || !amv.is_empty() {
                                c.without_mut_ssa(&amv, ama)
                            } else {
                                c.clone()
                            };
                            let ff = self.expr_to_ip_false(a, &a_ctx.immut_vars, Some(&a_ctx));
                            c = c.add_facts(ff);
                        }
                        if any_mut {
                            for st in ctx.struct_places.values_mut() {
                                st.dirty = false;
                            }
                        }
                        if short_circuit_mall {
                            self.havoc_all_mut_vars(ctx);
                        } else if !short_circuit_mvars.is_empty() {
                            self.havoc_mut_vars(ctx, &short_circuit_mvars);
                        }
                    }
                    "mut-set!" if args.len() == 2 => {
                        self.walk_expr_place_target(&args[0], ctx);
                        let (rhs_mvars, rhs_mall) = collect_mutated_vars_expr(&args[1], self.env);
                        self.walk_expr(&args[1], ctx, &[]);
                        if let ExprKind::Var { name, top_ref: None } = &args[0].kind {
                            if !ctx.escaped_vars.contains(name) {
                                if let Some((_, w, s)) = ctx.mut_ssa.get(name).cloned() {
                                    let rhs_ctx_owned;
                                    let rhs_ctx = if rhs_mall || !rhs_mvars.is_empty() {
                                        rhs_ctx_owned = ctx.without_mut_ssa(&rhs_mvars, rhs_mall);
                                        &rhs_ctx_owned
                                    } else {
                                        &*ctx
                                    };
                                    let (rhs_ix, ex, ef) = self.expr_to_ix_or_fresh(&args[1], rhs_ctx, None, 0);
                                    for (vn, vw, vs) in ex {
                                        ctx.vars.insert(vn, (vw, vs));
                                    }
                                    ctx.facts.extend(ef);
                                    let new_ssa = self.next_id(&format!("var_{}", name));
                                    ctx.vars.insert(new_ssa.clone(), (w, s));
                                    ctx.facts.push(Ip::Cmp(
                                        IxCmpOp::Eq,
                                        Ix::Var(new_ssa.clone(), w, s),
                                        rhs_ix,
                                        s,
                                    ));
                                    ctx.mut_ssa.insert(name.clone(), (new_ssa, w, s));
                                } else if let Some(pk) = ctx.place_key(&args[0]) {
                                    if pk.root() != name {
                                        self.havoc_mut_var(ctx, pk.root());
                                    }
                                }
                            }
                        } else if let Some(pk) = ctx.place_key(&args[0]) {
                            self.havoc_mut_var(ctx, pk.root());
                        }
                        if let Some(pk) = ctx.place_key(&args[0]) {
                            ctx.invalidate_overlapping(&pk);
                        }
                    }
                    "swap!" if args.len() == 2 => {
                        self.walk_expr(&args[0], ctx, &[]);
                        self.walk_expr(&args[1], ctx, &[]);
                        let tracked_var = |a: &Expr, c: &OblCtx| -> Option<(String, String, u32, bool)> {
                            if let ExprKind::Var { name, top_ref: None } = &a.kind {
                                if !c.escaped_vars.contains(name) {
                                    if let Some((ssa, w, s)) = c.mut_ssa.get(name) {
                                        return Some((name.clone(), ssa.clone(), *w, *s));
                                    }
                                }
                            }
                            None
                        };
                        match (tracked_var(&args[0], ctx), tracked_var(&args[1], ctx)) {
                            (Some((n0, ssa0, w0, s0)), Some((n1, ssa1, w1, s1)))
                                if w0 == w1 && s0 == s1 =>
                            {
                                if n0 != n1 {
                                    let new0 = self.next_id(&format!("var_{}", n0));
                                    let new1 = self.next_id(&format!("var_{}", n1));
                                    ctx.vars.insert(new0.clone(), (w0, s0));
                                    ctx.vars.insert(new1.clone(), (w1, s1));
                                    ctx.facts.push(Ip::Cmp(
                                        IxCmpOp::Eq,
                                        Ix::Var(new0.clone(), w0, s0),
                                        Ix::Var(ssa1, w1, s1),
                                        s0,
                                    ));
                                    ctx.facts.push(Ip::Cmp(
                                        IxCmpOp::Eq,
                                        Ix::Var(new1.clone(), w1, s1),
                                        Ix::Var(ssa0, w0, s0),
                                        s1,
                                    ));
                                    ctx.mut_ssa.insert(n0, (new0, w0, s0));
                                    ctx.mut_ssa.insert(n1, (new1, w1, s1));
                                }
                            }
                            _ => {
                                for a in args {
                                    if let Some(pk) = ctx.place_key(a) {
                                        self.havoc_mut_var(ctx, pk.root());
                                    }
                                }
                            }
                        }
                        for a in args {
                            if let Some(pk) = ctx.place_key(a) {
                                self.flush_overlapping(ctx, &pk, loc);
                                ctx.invalidate_overlapping(&pk);
                            }
                        }
                    }
                    "mut-as-ptr" | "mut-from-ref" | "ref-as-ptr" if !args.is_empty() => {
                        self.walk_expr(&args[0], ctx, &[]);
                        if let Some(pk) = ctx.place_key(&args[0]) {
                            self.escape_mut_var(ctx, pk.root());
                            if op != "ref-as-ptr" {
                                self.flush_overlapping(ctx, &pk, loc);
                                ctx.invalidate_overlapping(&pk);
                            }
                        }
                    }
                    _ => {
                        for a in args {
                            self.walk_expr(a, ctx, &[]);
                        }
                    }
                }

                let ty = e.ty_ref();
                match op.as_str() {
                    "+!" | "-!" | "*!" => {
                        let nop = match op.as_str() {
                            "+!" => NoOvfOp::Add,
                            "-!" => NoOvfOp::Sub,
                            _ => NoOvfOp::Mul,
                        };
                        let (ax, _, mut ef) = self.expr_to_ix_or_fresh(&args[0], ctx, None, 0);
                        let (bx, _, ef2) = self.expr_to_ix_or_fresh(&args[1], ctx, None, 0);
                        ef.extend(ef2);
                        if let Type::Int(w, s) = *ty {
                            self.emit_obl(
                                ctx,
                                Ip::NoOvf(nop, ax, bx, w, s),
                                format!("checked arithmetic `{}` must not overflow", op),
                                loc,
                                ef,
                            );
                        }
                    }
                    "/" | "rem" => {
                        let (ax, _, mut ef) = self.expr_to_ix_or_fresh(&args[0], ctx, None, 0);
                        let (bx, _, ef2) = self.expr_to_ix_or_fresh(&args[1], ctx, None, 0);
                        ef.extend(ef2);
                        if let Type::Int(w, s) = *ty {
                            self.emit_obl(
                                ctx,
                                Ip::Cmp(IxCmpOp::Ne, bx.clone(), Ix::Lit(0, w), s),
                                format!("`{}` divisor must not be zero", op),
                                loc,
                                ef.clone(),
                            );
                            if s {
                                let min_val: i128 = -(1i128 << (w - 1));
                                self.emit_obl(
                                    ctx,
                                    Ip::Not(Box::new(Ip::And(vec![
                                        Ip::Cmp(IxCmpOp::Eq, ax, Ix::Lit(min_val, w), true),
                                        Ip::Cmp(IxCmpOp::Eq, bx, Ix::Lit(-1, w), true),
                                    ]))),
                                    format!("signed `{}` must not overflow (MIN / -1)", op),
                                    loc,
                                    ef,
                                );
                            }
                        }
                    }
                    "shl" | "shr" => {
                        let (bx, _, ef) = self.expr_to_ix_or_fresh(&args[1], ctx, None, 0);
                        if let Type::Int(w, _) = *ty {
                            self.emit_obl(
                                ctx,
                                Ip::Cmp(IxCmpOp::Lt, bx, Ix::Lit(w as i128, w), false),
                                format!("`{}` shift amount must be below {}", op, w),
                                loc,
                                ef,
                            );
                        }
                    }
                    "load-le" | "load-be" | "store-le!" | "store-be!" => {
                        if let (Type::Slice(_, n_ix), Some(targ)) =
                            (Self::unwrap_borrow_ty(args[0].ty_ref()), type_arg)
                        {
                            let k_bytes = self.env.layout(8).type_size(targ).unwrap_or(1) as i128;
                            let (off_ix, _, ef) = self.expr_to_ix_or_fresh(&args[1], ctx, None, 0);
                            self.emit_obl(
                                ctx,
                                Ip::Cmp(IxCmpOp::Ge, (**n_ix).clone(), Ix::Lit(k_bytes, 64), false),
                                format!("`{} {}` requires buffer length >= {} bytes", op, targ, k_bytes),
                                loc,
                                ef.clone(),
                            );
                            self.emit_obl(
                                ctx,
                                Ip::Cmp(
                                    IxCmpOp::Le,
                                    off_ix,
                                    Ix::BinOp(IxBinOp::Sub, n_ix.clone(), Box::new(Ix::Lit(k_bytes, 64)), 64),
                                    false,
                                ),
                                format!("`{} {}` offset must satisfy off <= n - {}", op, targ, k_bytes),
                                loc,
                                ef,
                            );
                        }
                    }
                    "simd-load" | "simd-store!" => {
                        if let Type::Slice(selem, n_ix) = Self::unwrap_borrow_ty(args[0].ty_ref()) {
                            let vty = type_arg.as_ref().unwrap_or_else(|| args[2].ty_ref());
                            if let Type::Simd(elem, lanes) = vty {
                                let count_needed = if selem == elem {
                                    *lanes as i128
                                } else {
                                    (*lanes * simd_elem_bytes(elem)) as i128
                                };
                                let (off_ix, _, ef) = self.expr_to_ix_or_fresh(&args[1], ctx, None, 0);
                                self.emit_obl(
                                    ctx,
                                    Ip::Cmp(IxCmpOp::Ge, (**n_ix).clone(), Ix::Lit(count_needed, 64), false),
                                    format!("`{} {}` requires slice length >= {}", op, vty, count_needed),
                                    loc,
                                    ef.clone(),
                                );
                                self.emit_obl(
                                    ctx,
                                    Ip::Cmp(
                                        IxCmpOp::Le,
                                        off_ix,
                                        Ix::BinOp(IxBinOp::Sub, n_ix.clone(), Box::new(Ix::Lit(count_needed, 64)), 64),
                                        false,
                                    ),
                                    format!("`{} {}` offset must satisfy off <= n - {}", op, vty, count_needed),
                                    loc,
                                    ef,
                                );
                            }
                        }
                    }
                    "slice-copy!" | "slice-equal?" | "slice-compare" => {
                        self.emit_slice_range_obls(ctx, op, &args[0], &args[1], &args[4], "first", loc);
                        self.emit_slice_range_obls(ctx, op, &args[2], &args[3], &args[4], "second", loc);
                    }
                    "slice-move!" => {
                        self.emit_slice_range_obls(ctx, op, &args[0], &args[1], &args[3], "destination", loc);
                        self.emit_slice_range_obls(ctx, op, &args[0], &args[2], &args[3], "source", loc);
                    }
                    "slice-fill!" => {
                        self.emit_slice_range_obls(ctx, op, &args[0], &args[1], &args[2], "target", loc);
                    }
                    "simd-extract" | "simd-insert" => {
                        if let Type::Simd(_, lanes) = args[0].ty_ref() {
                            let w = match *args[1].ty_ref() {
                                Type::Int(w, _) => w,
                                _ => 64,
                            };
                            self.emit_index_bounds(
                                ctx,
                                &args[1],
                                Ix::Lit(*lanes as i128, w),
                                &format!("`{}` lane index in bounds", op),
                                loc,
                            );
                        }
                    }
                    "simd-shl" | "simd-shr" => {
                        if let Type::Simd(elem, _) = args[0].ty_ref() {
                            if let Type::Int(elem_w, _) = **elem {
                                let amt_w = match *args[1].ty_ref() {
                                    Type::Int(w, _) => w,
                                    _ => 64,
                                };
                                let (ax, _, ef) = self.expr_to_ix_or_fresh(&args[1], ctx, None, 0);
                                self.emit_obl(
                                    ctx,
                                    Ip::Cmp(IxCmpOp::Lt, ax, Ix::Lit(elem_w as i128, amt_w), false),
                                    format!("`{}` shift amount must be below {}", op, elem_w),
                                    loc,
                                    ef,
                                );
                            }
                        }
                    }
                    _ => {}
                }
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::Lambda { params, body, .. } => {
                self.flush_all_dirty(ctx, loc);
                let mut lctx = ctx.clone();
                lctx.loop_stack = Rc::default();
                lctx.fn_ensures = Rc::default();
                lctx.view_out_params = None;
                lctx.struct_places.clear();
                lctx.mut_ssa = ScopeMap::new();
                lctx.ret_ty = match e.ty_ref() {
                    Type::Fn(_, r, _) => Some((**r).clone()),
                    _ => None,
                };
                let mut param_names: HashSet<String> = HashSet::new();
                for p in params {
                    param_names.insert(p.name.clone());
                    lctx.clear_aliases_for_rebind(&p.name);
                    lctx.escaped_vars.remove(&p.name);
                    lctx.var_tys.insert(p.name.clone(), p.ty.clone());
                    if p.mode != Mode::Mut {
                        if let Type::Int(w, s) = p.ty {
                            lctx = lctx.bind_immut_int(&p.name, w, s, None);
                            continue;
                        }
                    }
                    let mut ds = HashSet::new();
                    ds.insert(p.name.clone());
                    lctx.facts = drop_facts_mentioning(&lctx.facts, &ds);
                    lctx.immut_vars.remove(&p.name);
                }
                self.walk_expr(body, &mut lctx, &[]);
                if *body.ty_ref() != Type::Never {
                    self.flush_all_dirty(&mut lctx, &body.loc);
                }
                self.propagate_escaped_vars(ctx, &lctx, &param_names);
                if let Type::Fn(_, eret, _) = e.ty_ref() {
                    let empty_s = HashMap::new();
                    let empty_t = HashMap::new();
                    self.emit_type_slice_agreement(
                        &lctx,
                        body.ty_ref(),
                        eret,
                        "slice length agreement for lambda return",
                        &body.loc,
                        &empty_s,
                        &empty_t,
                        &[],
                    );
                }
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::StructMake {
                struct_ref,
                type_args,
                field_exprs,
                ..
            } => {
                for fe in field_exprs {
                    self.walk_expr(fe, ctx, &[]);
                }
                self.emit_struct_make_invariant(ctx, struct_ref, type_args, field_exprs, loc);
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::UnionMake { field_exprs, .. }
            | ExprKind::ArrayMake(field_exprs)
            | ExprKind::ActorSpawn { inits: field_exprs, .. } => {
                for fe in field_exprs {
                    self.walk_expr(fe, ctx, &[]);
                }
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::Field { target, field_name } => {
                self.walk_expr_place_target(target, ctx);
                if let Some(this_pk) = ctx.place_key(e) {
                    self.flush_subplaces(ctx, &this_pk, loc);
                }
                if let Some(pk) = ctx.place_key(target) {
                    if let Type::Int(w, s) = *e.ty_ref() {
                        self.ensure_field_path_ix(ctx, &pk, field_name, w, s);
                    } else if let Type::Struct(sref, targs) = target.ty_ref() {
                        let needs_open = self
                            .env
                            .lookup_struct(sref)
                            .map_or(false, |(_, sd)| sd.field_in_invariant(field_name));
                        if needs_open {
                            self.open_struct_place(ctx, &pk, sref, targs);
                        }
                    }
                }
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::ArrayRepeat { val: target, .. } => {
                self.walk_expr(target, ctx, &[]);
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::SetField { target, field_name, val, .. } => {
                self.walk_expr_place_target(target, ctx);
                self.walk_expr(val, ctx, &[]);
                if let Type::Struct(sref, targs) = target.ty_ref() {
                    let sref = sref.clone();
                    let targs = targs.clone();
                    let inv_info = self.env.lookup_struct(&sref).and_then(|(_, sd)| {
                        if sd.field_in_invariant(field_name) {
                            Some((
                                sd.name.clone(),
                                sd.invariant.clone().unwrap(),
                                sd.invariant_fields(),
                                sd.forall.clone(),
                                sd.fields.clone(),
                            ))
                        } else {
                            None
                        }
                    });
                    if let Some((sname, inv, inv_fields, forall, sfields)) = inv_info {
                        if let Some(pk) = ctx.place_key(target) {
                            self.open_struct_place(ctx, &pk, &sref, &targs);
                            if val.ty_ref().is_int() {
                                let (val_ix, ex, ef) = self.expr_to_ix_or_fresh(val, ctx, None, 0);
                                for (vn, w, s) in ex {
                                    ctx.vars.insert(vn, (w, s));
                                }
                                ctx.facts.extend(ef);
                                if let Some(st) = ctx.struct_places.get_mut(&pk) {
                                    st.field_ix.insert(field_name.clone(), val_ix);
                                    st.dirty = true;
                                    st.dirty_loc = loc.clone();
                                }
                            } else if matches!(val.ty_ref(), Type::Struct(_, _)) {
                                let sub_pk =
                                    StructPlaceKey::Field(Box::new(pk.clone()), field_name.clone());
                                let pre_ctx = ctx.clone();
                                ctx.invalidate_subplaces(&sub_pk);
                                let empty_s = HashMap::new();
                                if matches!(val.kind, ExprKind::StructMake { .. }) {
                                    self.record_struct_make_fields(val, &sub_pk, ctx, &pre_ctx, &empty_s);
                                } else if let Some(src_pk) = pre_ctx.place_key(val) {
                                    let (_, src_parts) = src_pk.to_parts();
                                    for (k, mut st) in pre_ctx.struct_places {
                                        if src_pk.is_prefix_of(&k) {
                                            let (_, k_parts) = k.to_parts();
                                            let tail = &k_parts[src_parts.len()..];
                                            let dst_k = sub_pk.append_fields(tail);
                                            st.dirty = false;
                                            ctx.struct_places.insert(dst_k, st);
                                        }
                                    }
                                }
                                if let Some(st) = ctx.struct_places.get_mut(&pk) {
                                    st.dirty = true;
                                    st.dirty_loc = loc.clone();
                                }
                            }
                        } else {
                            let mut tenv = HashMap::new();
                            for (tv, ta) in forall.iter().zip(targs.iter()) {
                                tenv.insert(tv.clone(), ta.clone());
                            }
                            let mut tmp_ctx = ctx.clone();
                            let mut pre_subst = HashMap::new();
                            let mut post_subst = HashMap::new();
                            let mut pre_pb: HashMap<String, PlaceBinding<'_>> = HashMap::new();
                            let mut post_pb: HashMap<String, PlaceBinding<'_>> = HashMap::new();
                            let mut ef = Vec::new();
                            if val.ty_ref().is_int() {
                                let (val_ix, ex, val_ef) = self.expr_to_ix_or_fresh(val, &tmp_ctx, None, 0);
                                for (vn, w, s) in ex {
                                    tmp_ctx.vars.insert(vn, (w, s));
                                }
                                ef.extend(val_ef);
                                for f in &sfields {
                                    if inv_fields.contains(&f.name) {
                                        if let Type::Int(w, s) = f.ty.subst_types(&tenv) {
                                            let vn = self.next_id(&format!("sf_{}", f.name));
                                            tmp_ctx.vars.insert(vn.to_string(), (w, s));
                                            let vix = Ix::Var(vn, w, s);
                                            pre_subst.insert(f.name.clone(), vix.clone());
                                            if &f.name == field_name {
                                                post_subst.insert(f.name.clone(), val_ix.clone());
                                            } else {
                                                post_subst.insert(f.name.clone(), vix);
                                            }
                                        } else if matches!(f.ty.subst_types(&tenv), Type::Struct(_, _)) {
                                            let syn = self.next_id(&format!("sfs_{}", f.name));
                                            tmp_ctx.var_tys.insert(syn.clone(), f.ty.subst_types(&tenv));
                                            pre_pb.insert(f.name.clone(), PlaceBinding::Place(StructPlaceKey::Var(syn.clone())));
                                            post_pb.insert(f.name.clone(), PlaceBinding::Place(StructPlaceKey::Var(syn)));
                                        }
                                    }
                                }
                            } else {
                                for f in &sfields {
                                    if inv_fields.contains(&f.name) {
                                        let fty = f.ty.subst_types(&tenv);
                                        if let Type::Int(w, s) = fty {
                                            let vn = self.next_id(&format!("sf_{}", f.name));
                                            tmp_ctx.vars.insert(vn.to_string(), (w, s));
                                            let vix = Ix::Var(vn, w, s);
                                            pre_subst.insert(f.name.clone(), vix.clone());
                                            post_subst.insert(f.name.clone(), vix);
                                        } else if matches!(fty, Type::Struct(_, _)) {
                                            let syn = self.next_id(&format!("sfs_{}", f.name));
                                            tmp_ctx.var_tys.insert(syn.clone(), fty);
                                            pre_pb.insert(f.name.clone(), PlaceBinding::Place(StructPlaceKey::Var(syn.clone())));
                                            if &f.name == field_name {
                                                post_pb.insert(f.name.clone(), PlaceBinding::Expr(val));
                                            } else {
                                                post_pb.insert(f.name.clone(), PlaceBinding::Place(StructPlaceKey::Var(syn)));
                                            }
                                        }
                                    }
                                }
                            }
                            let inv_t = if tenv.is_empty() { inv } else { inv.subst_types(&tenv) };
                            let pre_inv = self.resolve_ip_with_bindings(&mut tmp_ctx, &inv_t, &pre_subst, &pre_pb, &mut ef);
                            ef.push(self.fold_const_ip_sizeof(&pre_inv));
                            let post_inv = self.resolve_ip_with_bindings(&mut tmp_ctx, &inv_t, &post_subst, &post_pb, &mut ef);
                            let goal = self.fold_const_ip_sizeof(&post_inv);
                            tmp_ctx.facts.extend(ef);
                            self.emit_obl(
                                &tmp_ctx,
                                goal,
                                format!("struct invariant (#:invariant) of `{}` preserved", sname),
                                loc,
                                Vec::new(),
                            );
                        }
                    } else if let Some(pk) = ctx.place_key(target) {
                        let sub = StructPlaceKey::Field(Box::new(pk.clone()), field_name.clone());
                        ctx.invalidate_subplaces(&sub);
                        if val.ty_ref().is_int() && ctx.struct_places.contains_key(&pk) {
                            let (val_ix, ex, ef) = self.expr_to_ix_or_fresh(val, ctx, None, 0);
                            for (vn, w, s) in ex {
                                ctx.vars.insert(vn, (w, s));
                            }
                            ctx.facts.extend(ef);
                            if let Some(st) = ctx.struct_places.get_mut(&pk) {
                                st.field_ix.insert(field_name.clone(), val_ix);
                            }
                        }
                    }
                }
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::ArrayRef { target, index } => {
                self.walk_expr(target, ctx, &[]);
                self.walk_expr(index, ctx, &[]);
                if let Type::Array(_, len) = target.ty_ref() {
                    self.emit_index_bounds(ctx, index, Ix::Lit(*len as i128, 64), "array-ref index in bounds", loc);
                }
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::ArraySet { target, index, val } => {
                self.walk_expr(target, ctx, &[]);
                self.walk_expr(index, ctx, &[]);
                self.walk_expr(val, ctx, &[]);
                if let Type::Array(_, len) = target.ty_ref() {
                    self.emit_index_bounds(ctx, index, Ix::Lit(*len as i128, 64), "array-set! index in bounds", loc);
                }
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::SliceRef { target, index } => {
                self.walk_expr(target, ctx, &[]);
                self.walk_expr(index, ctx, &[]);
                if let Type::Slice(_, n_ix) = Self::unwrap_borrow_ty(target.ty_ref()) {
                    self.emit_index_bounds(ctx, index, (**n_ix).clone(), "slice-ref index in bounds", loc);
                }
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::SliceSet { target, index, val } => {
                self.walk_expr(target, ctx, &[]);
                self.walk_expr(index, ctx, &[]);
                self.walk_expr(val, ctx, &[]);
                if let Type::Slice(_, n_ix) = Self::unwrap_borrow_ty(target.ty_ref()) {
                    self.emit_index_bounds(ctx, index, (**n_ix).clone(), "slice-set! index in bounds", loc);
                }
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::Match { target, target_mode, arms } => {
                self.walk_expr(target, ctx, &[]);
                let empty_s = HashMap::new();
                let empty_t = HashMap::new();
                let mut mroots = HashSet::new();
                if *target_mode == Mode::Mut {
                    if let Some(pk) = ctx.place_key(target) {
                        mroots.insert(pk.root().to_string());
                    }
                }
                let mut surviving_arms: Vec<(OblCtx, HashSet<String>)> = Vec::new();
                let mut all_escaped: HashSet<String> = HashSet::new();
                for arm in arms {
                    collect_mutated_struct_roots(&arm.body, self.env, &mut mroots);
                    let mut actx = ctx.clone();
                    let arm_vset: HashSet<String> = arm.vars.iter().cloned().collect();
                    let arm_ce_owned = self.freeze_ips_for_shadow(&mut actx, check_ensures, &arm_vset);
                    let cur_fe = actx.fn_ensures.clone();
                    if let Some(ffe) = self.freeze_ips_for_shadow(&mut actx, &cur_fe, &arm_vset) {
                        actx.fn_ensures = Rc::new(ffe);
                    }
                    for ((vn, &vm), vt) in arm.vars.iter().zip(arm.var_modes.iter()).zip(arm.var_types.iter()) {
                        self.flush_root(&mut actx, vn, loc);
                        actx.invalidate_root(vn);
                        actx.clear_aliases_for_rebind(vn);
                        actx.mut_ssa.remove(vn);
                        actx.escaped_vars.remove(vn);
                        actx.var_tys.insert(vn.clone(), Self::unwrap_borrow_ty(vt).clone());
                        if vm != Mode::Mut {
                            if let Type::Int(w, s) = *vt {
                                actx = actx.bind_immut_int(vn, w, s, None);
                                continue;
                            }
                        }
                        let mut ds = HashSet::new();
                        ds.insert(vn.clone());
                        actx.facts = drop_facts_mentioning(&actx.facts, &ds);
                        actx.immut_vars.remove(vn);
                    }
                    let arm_ce = arm_ce_owned.as_deref().unwrap_or(check_ensures);
                    self.walk_expr(&arm.body, &mut actx, arm_ce);
                    if *arm.body.ty_ref() != Type::Never {
                        self.flush_all_dirty(&mut actx, &arm.body.loc);
                    }
                    self.emit_type_slice_agreement(
                        &actx,
                        arm.body.ty_ref(),
                        e.ty_ref(),
                        "slice length agreement in `match` arm",
                        &arm.body.loc,
                        &empty_s,
                        &empty_t,
                        &[],
                    );
                    for ev in &actx.escaped_vars {
                        if !arm_vset.contains(ev) {
                            all_escaped.insert(ev.clone());
                        }
                    }
                    if *arm.body.ty_ref() != Type::Never {
                        surviving_arms.push((actx, arm_vset));
                    }
                }
                for (k, st) in &ctx.struct_places {
                    if st.dirty {
                        mroots.insert(k.root().to_string());
                    }
                }
                ctx.invalidate_mutated_roots(&mroots);
                ctx.struct_places.retain(|_, st| !st.dirty);
                for ev in all_escaped {
                    self.escape_mut_var(ctx, &ev);
                }
                if surviving_arms.is_empty() {
                    ctx.facts.push(Ip::Bool(false));
                } else if surviving_arms.len() == 1 {
                    let (actx, arm_vset) = &surviving_arms[0];
                    self.propagate_scoped_mut_ssa(ctx, actx, arm_vset, &[], false);
                } else {
                    let mut changed: HashSet<String> = HashSet::new();
                    for (k, cur_val) in ctx.mut_ssa.iter() {
                        if surviving_arms.iter().any(|(ac, av)| {
                            !av.contains(k) && ac.mut_ssa.get(k) != Some(cur_val)
                        }) {
                            changed.insert(k.to_string());
                        }
                    }
                    self.havoc_mut_vars(ctx, &changed);
                }
            }

            ExprKind::Switch { target, arms, default } => {
                let (tgt_mvars, tgt_mall) = collect_mutated_vars_expr(target, self.env);
                self.walk_expr(target, ctx, &[]);
                let empty_s = HashMap::new();
                let empty_t = HashMap::new();
                let tgt_ctx_owned;
                let tgt_ctx = if tgt_mall || !tgt_mvars.is_empty() {
                    tgt_ctx_owned = ctx.without_mut_ssa(&tgt_mvars, tgt_mall);
                    &tgt_ctx_owned
                } else {
                    &*ctx
                };
                let tgt_ix = self.expr_to_ix(target, &tgt_ctx.immut_vars, Some(tgt_ctx));
                let (tw, ts) = match *target.ty_ref() {
                    Type::Int(w, s) => (w, s),
                    _ => (64, true),
                };
                let mut mroots = HashSet::new();
                let mut all_keys: Vec<i128> = Vec::new();
                let mut surviving_arms: Vec<OblCtx> = Vec::new();
                let mut all_escaped: HashSet<String> = HashSet::new();
                for arm in arms {
                    collect_mutated_struct_roots(&arm.body, self.env, &mut mroots);
                    let mut arm_ks: Vec<i128> = Vec::with_capacity(arm.keys.len());
                    for k in &arm.keys {
                        if let SwitchKey::Lit(v) = k {
                            arm_ks.push(*v);
                            all_keys.push(*v);
                        }
                    }
                    let mut actx = if let Some(ref tix) = tgt_ix {
                        if arm_ks.len() == 1 {
                            ctx.add_facts(vec![Ip::Cmp(
                                IxCmpOp::Eq,
                                tix.clone(),
                                Ix::Lit(arm_ks[0], tw),
                                ts,
                            )])
                        } else if !arm_ks.is_empty() && arm_ks.len() <= 32 {
                            let disj: Vec<Ip> = arm_ks
                                .iter()
                                .map(|&v| Ip::Cmp(IxCmpOp::Eq, tix.clone(), Ix::Lit(v, tw), ts))
                                .collect();
                            ctx.add_facts(vec![Ip::Or(disj)])
                        } else {
                            ctx.clone()
                        }
                    } else {
                        ctx.clone()
                    };
                    self.walk_expr(&arm.body, &mut actx, check_ensures);
                    if *arm.body.ty_ref() != Type::Never {
                        self.flush_all_dirty(&mut actx, &arm.body.loc);
                    }
                    self.emit_type_slice_agreement(
                        &actx,
                        arm.body.ty_ref(),
                        e.ty_ref(),
                        "slice length agreement in `switch` arm",
                        &arm.body.loc,
                        &empty_s,
                        &empty_t,
                        &[],
                    );
                    all_escaped.extend(actx.escaped_vars.iter().cloned());
                    if *arm.body.ty_ref() != Type::Never {
                        surviving_arms.push(actx);
                    }
                }
                collect_mutated_struct_roots(default, self.env, &mut mroots);
                let mut dctx = if let Some(ref tix) = tgt_ix {
                    if !all_keys.is_empty() && all_keys.len() <= 64 {
                        let ne_facts: Vec<Ip> = all_keys
                            .iter()
                            .map(|&v| Ip::Cmp(IxCmpOp::Ne, tix.clone(), Ix::Lit(v, tw), ts))
                            .collect();
                        ctx.add_facts(ne_facts)
                    } else {
                        ctx.clone()
                    }
                } else {
                    ctx.clone()
                };
                self.walk_expr(default, &mut dctx, check_ensures);
                if *default.ty_ref() != Type::Never {
                    self.flush_all_dirty(&mut dctx, &default.loc);
                }
                self.emit_type_slice_agreement(
                    &dctx,
                    default.ty_ref(),
                    e.ty_ref(),
                    "slice length agreement in `switch` default arm",
                    &default.loc,
                    &empty_s,
                    &empty_t,
                    &[],
                );
                all_escaped.extend(dctx.escaped_vars.iter().cloned());
                if *default.ty_ref() != Type::Never {
                    surviving_arms.push(dctx);
                }
                for (k, st) in &ctx.struct_places {
                    if st.dirty {
                        mroots.insert(k.root().to_string());
                    }
                }
                ctx.invalidate_mutated_roots(&mroots);
                ctx.struct_places.retain(|_, st| !st.dirty);
                for ev in all_escaped {
                    self.escape_mut_var(ctx, &ev);
                }
                if surviving_arms.is_empty() {
                    ctx.facts.push(Ip::Bool(false));
                } else if surviving_arms.len() == 1 {
                    let sctx = surviving_arms.into_iter().next().unwrap();
                    ctx.vars = sctx.vars;
                    ctx.facts = sctx.facts;
                    ctx.mut_ssa = sctx.mut_ssa;
                    for ev in &ctx.escaped_vars {
                        ctx.mut_ssa.remove(ev);
                    }
                } else {
                    let mut changed: HashSet<String> = HashSet::new();
                    for (k, cur_val) in ctx.mut_ssa.iter() {
                        if surviving_arms.iter().any(|ac| ac.mut_ssa.get(k) != Some(cur_val)) {
                            changed.insert(k.to_string());
                        }
                    }
                    self.havoc_mut_vars(ctx, &changed);
                }
            }

            ExprKind::LetView { is_mut, names, view, body } => {
                self.walk_let_view(*is_mut, names, view, body, loc, ctx, check_ensures);
            }

            ExprKind::LetViewCall {
                callee,
                type_args,
                args,
                names,
                var_modes,
                var_types,
                body,
                ..
            } => {
                self.walk_let_view_call(
                    callee,
                    type_args,
                    args,
                    names,
                    var_modes,
                    var_types,
                    body,
                    loc,
                    ctx,
                    check_ensures,
                );
            }

            ExprKind::ViewJoin { view_body, cont_body, .. } => {
                self.walk_expr(view_body, ctx, &[]);
                self.walk_expr(cont_body, ctx, check_ensures);
            }

            ExprKind::ViewYield { args, .. } => {
                for a in args {
                    self.walk_expr(a, ctx, &[]);
                }
                self.flush_all_dirty(ctx, loc);
                self.check_view_yield_ensures(args, loc, ctx);
            }

            ExprKind::ForIndex { var, bound, body } => {
                self.walk_expr(bound, ctx, &[]);
                self.flush_all_dirty(ctx, loc);
                let mut mroots = HashSet::new();
                collect_mutated_struct_roots(body, self.env, &mut mroots);
                let (mut mvars, mall) = collect_mutated_vars_expr(body, self.env);
                mvars.remove(var);
                let mut local_for = HashSet::new();
                local_for.insert(var.clone());
                let Type::Int(w, s) = *bound.ty_ref() else {
                    let mut bctx = ctx.clone();
                    bctx.invalidate_mutated_roots(&mroots);
                    bctx.mut_ssa.remove(var);
                    bctx.escaped_vars.remove(var);
                    if mall {
                        self.havoc_all_mut_vars(&mut bctx);
                    } else {
                        self.havoc_mut_vars(&mut bctx, &mvars);
                    }
                    self.walk_expr(body, &mut bctx, &[]);
                    if *body.ty_ref() != Type::Never {
                        self.flush_all_dirty(&mut bctx, &body.loc);
                    }
                    self.propagate_escaped_vars(ctx, &bctx, &local_for);
                    ctx.invalidate_mutated_roots(&mroots);
                    if mall {
                        self.havoc_all_mut_vars(ctx);
                    } else {
                        self.havoc_mut_vars(ctx, &mvars);
                    }
                    self.check_tail_ensures(e, ctx, check_ensures);
                    return;
                };
                let (bound_ix, ex, ef) = self.expr_to_ix_or_fresh(bound, ctx, None, 0);
                let c1 = ctx.add_extra_vars(&ex).add_facts(ef);
                let c2 = c1.bind_immut_int(var, w, s, None);
                let bound_facts = if s {
                    vec![
                        Ip::Cmp(IxCmpOp::Ge, Ix::Var(var.clone(), w, true), Ix::Lit(0, w), true),
                        Ip::Cmp(IxCmpOp::Lt, Ix::Var(var.clone(), w, true), bound_ix, true),
                    ]
                } else {
                    vec![Ip::Cmp(IxCmpOp::Lt, Ix::Var(var.clone(), w, false), bound_ix, false)]
                };
                let mut bctx = c2.add_facts(bound_facts);
                bctx.invalidate_mutated_roots(&mroots);
                if mall {
                    self.havoc_all_mut_vars(&mut bctx);
                } else {
                    self.havoc_mut_vars(&mut bctx, &mvars);
                }
                self.walk_expr(body, &mut bctx, &[]);
                if *body.ty_ref() != Type::Never {
                    self.flush_all_dirty(&mut bctx, &body.loc);
                }
                self.propagate_escaped_vars(ctx, &bctx, &local_for);
                ctx.invalidate_mutated_roots(&mroots);
                if mall {
                    self.havoc_all_mut_vars(ctx);
                } else {
                    self.havoc_mut_vars(ctx, &mvars);
                }
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::Return(expr) => {
                self.walk_expr(expr, ctx, &[]);
                self.flush_all_dirty(ctx, loc);
                if let Some(ref rty) = ctx.ret_ty {
                    let empty_s = HashMap::new();
                    let empty_t = HashMap::new();
                    self.emit_type_slice_agreement(
                        ctx,
                        expr.ty_ref(),
                        rty,
                        &format!("slice length agreement for return of `{}`", ctx.fn_name),
                        &expr.loc,
                        &empty_s,
                        &empty_t,
                        &[],
                    );
                }
                if !ctx.fn_ensures.is_empty() && *expr.ty_ref() != Type::Never {
                    let enss = ctx.fn_ensures.clone();
                    self.check_tail_ensures(expr, ctx, &enss);
                }
            }

            ExprKind::Break { label, expr } => {
                self.walk_expr(expr, ctx, &[]);
                self.flush_all_dirty(ctx, loc);
                let linfo = if let Some(lbl) = label {
                    ctx.loop_stack
                        .iter()
                        .rev()
                        .find(|l| l.label.as_deref() == Some(lbl.as_str()))
                } else {
                    ctx.loop_stack.last()
                };
                if let Some(li) = linfo.cloned() {
                    let empty_s = HashMap::new();
                    let empty_t = HashMap::new();
                    self.emit_type_slice_agreement(
                        ctx,
                        expr.ty_ref(),
                        &li.loop_ty,
                        "slice length agreement for `break` value",
                        &expr.loc,
                        &empty_s,
                        &empty_t,
                        &[],
                    );
                    if !li.check_ensures.is_empty() && *expr.ty_ref() != Type::Never {
                        self.check_tail_ensures(expr, ctx, &li.check_ensures);
                    }
                    if let Some(tracker) = self.loop_exit_trackers.get_mut(li.exit_tracker_idx) {
                        tracker.break_count += 1;
                        for (vname, _, _, _) in &li.mut_var_headers {
                            if ctx.escaped_vars.contains(vname) {
                                tracker.break_escaped.insert(vname.clone());
                            }
                        }
                        if !li.exit_check_invs.is_empty() {
                            let mut break_subst: HashMap<String, Ix> = HashMap::new();
                            let mut missing: HashSet<String> = HashSet::new();
                            for (vname, h_ssa, w, s) in &li.mut_var_headers {
                                if !ctx.escaped_vars.contains(vname) {
                                    if let Some((cur_ssa, cw, cs)) = ctx.mut_ssa.get(vname) {
                                        if *cw == *w && *cs == *s {
                                            break_subst.insert(
                                                h_ssa.clone(),
                                                Ix::Var(cur_ssa.clone(), *w, *s),
                                            );
                                            continue;
                                        }
                                    }
                                }
                                missing.insert(h_ssa.clone());
                            }
                            let mut check_indices = Vec::new();
                            let mut check_goals = Vec::new();
                            for (k, inv_k) in li.exit_check_invs.iter().enumerate() {
                                if !tracker.survived[k] {
                                    continue;
                                }
                                if inv_k.mentions_any(&missing) {
                                    tracker.survived[k] = false;
                                } else {
                                    check_indices.push(k);
                                    check_goals.push(inv_k.subst_ix(&break_subst));
                                }
                            }
                            if !check_goals.is_empty() {
                                let ok_vec = tier1_filter_proven(&ctx.facts, &check_goals);
                                for (k, ok) in check_indices.into_iter().zip(ok_vec) {
                                    if !ok {
                                        tracker.survived[k] = false;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            ExprKind::Loop { label, bindings, invariant, decreases, body } => {
                let empty_s = HashMap::new();
                let empty_t = HashMap::new();
                for b in bindings {
                    self.walk_expr(&b.init, ctx, &[]);
                    let bty = b.ty_ann.clone().unwrap_or_else(|| b.init.ty_ref().clone());
                    self.emit_type_slice_agreement(
                        ctx,
                        b.init.ty_ref(),
                        &bty,
                        &format!("slice length agreement for loop binding `{}`", b.name),
                        &b.init.loc,
                        &empty_s,
                        &empty_t,
                        &[],
                    );
                }
                self.flush_all_dirty(ctx, loc);
                if let Some(inv) = invariant {
                    let mut subst = HashMap::new();
                    let mut place_bindings: HashMap<String, PlaceBinding<'_>> = HashMap::new();
                    let mut efacts = Vec::new();
                    for b in bindings {
                        let bty = b.ty_ann.clone().unwrap_or_else(|| b.init.ty_ref().clone());
                        if b.mode == Mode::Owned && bty.is_int() {
                            let (bix, _, ef) = self.expr_to_ix_or_fresh(&b.init, ctx, None, 0);
                            subst.insert(b.name.clone(), bix);
                            efacts.extend(ef);
                        } else if matches!(bty, Type::Struct(_, _)) {
                            place_bindings.insert(b.name.clone(), PlaceBinding::Expr(&b.init));
                        }
                    }
                    let resolved = self.resolve_ip_with_bindings(
                        ctx,
                        inv,
                        &subst,
                        &place_bindings,
                        &mut efacts,
                    );
                    self.emit_obl(
                        ctx,
                        self.fold_const_ip_sizeof(&resolved),
                        "loop invariant holds on entry".into(),
                        loc,
                        efacts,
                    );
                }
                let loop_var_set: HashSet<String> = bindings.iter().map(|b| b.name.clone()).collect();
                let mut mroots = HashSet::new();
                collect_mutated_struct_roots(body, self.env, &mut mroots);
                let (mut body_mvars, body_mall) = collect_mutated_vars_expr(body, self.env);
                for bn in &loop_var_set {
                    body_mvars.remove(bn);
                }

                // Collect outer `mut_ssa` vars mutated inside this loop and allocate fresh header SSA phi vars.
                let mut loop_mut_vars: Vec<(String, String, String, u32, bool)> = Vec::new();
                {
                    let mut cand_names: Vec<String> = ctx
                        .mut_ssa
                        .keys()
                        .filter(|k| {
                            !loop_var_set.contains(*k)
                                && !ctx.escaped_vars.contains(*k)
                                && (body_mall || body_mvars.contains(*k))
                        })
                        .map(|k| k.to_string())
                        .collect();
                    cand_names.sort();
                    for vname in cand_names {
                        if let Some((entry_ssa, w, s)) = ctx.mut_ssa.get(&vname).cloned() {
                            let header_ssa = self.next_id(&format!("var_{}", vname));
                            loop_mut_vars.push((vname, entry_ssa, header_ssa, w, s));
                        }
                    }
                }

                let mut c = ctx.clone();
                let loop_ce_owned = self.freeze_ips_for_shadow(&mut c, check_ensures, &loop_var_set);
                let cur_fe = c.fn_ensures.clone();
                if let Some(ffe) = self.freeze_ips_for_shadow(&mut c, &cur_fe, &loop_var_set) {
                    c.fn_ensures = Rc::new(ffe);
                }
                c.facts = drop_facts_mentioning(&c.facts, &loop_var_set);
                c.invalidate_mutated_roots(&mroots);
                for b in bindings {
                    c.invalidate_root(&b.name);
                    c.clear_aliases_for_rebind(&b.name);
                    c.mut_ssa.remove(&b.name);
                    c.escaped_vars.remove(&b.name);
                }
                for b in bindings {
                    let bty = b.ty_ann.clone().unwrap_or_else(|| b.init.ty_ref().clone());
                    c.var_tys.insert(b.name.clone(), bty.clone());
                    if b.mode == Mode::Owned {
                        if let Type::Int(w, s) = bty {
                            c = c.bind_immut_int(&b.name, w, s, None);
                        } else {
                            c.immut_vars.remove(&b.name);
                        }
                    } else {
                        c.immut_vars.remove(&b.name);
                    }
                }
                // Bind header SSA symbols for all loop-mutated `var` locals.
                for (vname, _, header_ssa, w, s) in &loop_mut_vars {
                    c.vars.insert(header_ssa.clone(), (*w, *s));
                    c.mut_ssa.insert(vname.clone(), (header_ssa.clone(), *w, *s));
                }

                let mut loop_mut_defer = loop_var_set.clone();
                for r in &mroots {
                    loop_mut_defer.insert(r.clone());
                }
                let loop_inv_template = if let Some(inv) = invariant {
                    let tmpl = self.resolve_ip_except(&mut c, inv, &loop_mut_defer);
                    let empty_s = HashMap::new();
                    let empty_pb = HashMap::new();
                    let mut inv_ef = Vec::new();
                    let inv_assumed =
                        self.resolve_ip_with_bindings(&mut c, &tmpl, &empty_s, &empty_pb, &mut inv_ef);
                    c.facts.extend(inv_ef);
                    c.facts.push(self.fold_const_ip_sizeof(&inv_assumed));
                    Some(tmpl)
                } else {
                    None
                };
                // Run Houdini invariant inference on BOTH missing AND partial `#:invariant` loops!
                let inferred = self.infer_loop_invariants(
                    label,
                    bindings,
                    &loop_mut_vars,
                    body,
                    ctx,
                    &c,
                );
                if !inferred.is_empty() {
                    c = c.add_facts(inferred.clone());
                }
                let exit_invs: Vec<Ip> = inferred
                    .into_iter()
                    .filter(|inv| !inv.mentions_any(&loop_var_set))
                    .collect();
                let mut_var_headers: Vec<(String, String, u32, bool)> = loop_mut_vars
                    .iter()
                    .map(|(vn, _, hssa, w, s)| (vn.clone(), hssa.clone(), *w, *s))
                    .collect();
                let tracker_idx = self.loop_exit_trackers.len();
                self.loop_exit_trackers.push(LoopExitTracker {
                    invs: exit_invs.clone(),
                    survived: vec![true; exit_invs.len()],
                    break_count: 0,
                    break_escaped: HashSet::new(),
                });

                let dec_info = if let Some(ref m) = decreases {
                    let m_tmpl = self.resolve_ix_except(&mut c, m, &loop_mut_defer);
                    let empty_s = HashMap::new();
                    let empty_pb = HashMap::new();
                    let mut dec_ef = Vec::new();
                    let m_entry =
                        self.resolve_ix_with_bindings(&mut c, &m_tmpl, &empty_s, &empty_pb, &mut dec_ef);
                    c.facts.extend(dec_ef);
                    let w = m_entry.width();
                    let signed = ix_is_signed(&m_entry);
                    let snap_name = self.next_id("dec");
                    let snap_var = Ix::Var(snap_name.clone(), w, signed);
                    c.vars.insert(snap_name, (w, signed));
                    c.facts.push(Ip::Cmp(IxCmpOp::Eq, snap_var.clone(), m_entry, signed));
                    Some((m_tmpl, snap_var, signed))
                } else {
                    None
                };
                let eff_ce = loop_ce_owned.as_deref().unwrap_or(check_ensures);
                Rc::make_mut(&mut c.loop_stack).push(LoopInfo {
                    label: label.clone(),
                    bindings: bindings.clone(),
                    invariant: loop_inv_template,
                    decreases: dec_info,
                    check_ensures: eff_ce.to_vec(),
                    loop_ty: e.ty_ref().clone(),
                    exit_tracker_idx: tracker_idx,
                    mut_var_headers: mut_var_headers.clone(),
                    exit_check_invs: exit_invs,
                });
                self.walk_expr(body, &mut c, eff_ce);
                if *body.ty_ref() != Type::Never {
                    self.flush_all_dirty(&mut c, &body.loc);
                }
                self.emit_type_slice_agreement(
                    &c,
                    body.ty_ref(),
                    e.ty_ref(),
                    "slice length agreement for `loop` body",
                    &body.loc,
                    &empty_s,
                    &empty_t,
                    &[],
                );
                ctx.invalidate_mutated_roots(&mroots);

                let mut tracker = self.loop_exit_trackers.pop().unwrap();
                self.propagate_escaped_vars(ctx, &c, &loop_var_set);
                for ev in &tracker.break_escaped {
                    if !loop_var_set.contains(ev) {
                        self.escape_mut_var(ctx, ev);
                    }
                }
                let body_never = *body.ty_ref() == Type::Never;
                if tracker.break_count == 0 && !body_never {
                    // Single normal fallthrough exit (e.g. `while` without `break`):
                    // propagate post-loop `mut_ssa`, proven invariants, and negated loop guard!
                    self.propagate_scoped_mut_ssa(
                        ctx,
                        &c,
                        &loop_var_set,
                        &[],
                        !loop_mut_vars.is_empty(),
                    );
                } else if tracker.break_count > 0 {
                    // At least one `break` targeted this loop: verify normal fallthrough too (if reachable)
                    // and propagate only invariants proven on EVERY exit!
                    if !body_never && !tracker.invs.is_empty() {
                        let mut fall_subst: HashMap<String, Ix> = HashMap::new();
                        let mut missing: HashSet<String> = HashSet::new();
                        for (vname, h_ssa, w, s) in &mut_var_headers {
                            if !c.escaped_vars.contains(vname) {
                                if let Some((cur_ssa, cw, cs)) = c.mut_ssa.get(vname) {
                                    if *cw == *w && *cs == *s {
                                        fall_subst.insert(
                                            h_ssa.clone(),
                                            Ix::Var(cur_ssa.clone(), *w, *s),
                                        );
                                        continue;
                                    }
                                }
                            }
                            missing.insert(h_ssa.clone());
                        }
                        let mut check_indices = Vec::new();
                        let mut check_goals = Vec::new();
                        for (k, inv_k) in tracker.invs.iter().enumerate() {
                            if !tracker.survived[k] {
                                continue;
                            }
                            if inv_k.mentions_any(&missing) {
                                tracker.survived[k] = false;
                            } else {
                                check_indices.push(k);
                                check_goals.push(inv_k.subst_ix(&fall_subst));
                            }
                        }
                        if !check_goals.is_empty() {
                            let ok_vec = tier1_filter_proven(&c.facts, &check_goals);
                            for (k, ok) in check_indices.into_iter().zip(ok_vec) {
                                if !ok {
                                    tracker.survived[k] = false;
                                }
                            }
                        }
                    }
                    let mut exit_subst: HashMap<String, Ix> = HashMap::new();
                    let mut escaped_headers: HashSet<String> = HashSet::new();
                    for (vname, _, h_ssa, w, s) in &loop_mut_vars {
                        if ctx.escaped_vars.contains(vname) {
                            escaped_headers.insert(h_ssa.clone());
                        } else {
                            let exit_ssa = self.next_id(&format!("var_{}", vname));
                            ctx.vars.insert(exit_ssa.clone(), (*w, *s));
                            ctx.mut_ssa.insert(vname.clone(), (exit_ssa.clone(), *w, *s));
                            exit_subst.insert(h_ssa.clone(), Ix::Var(exit_ssa, *w, *s));
                        }
                    }
                    for (k, inv_k) in tracker.invs.iter().enumerate() {
                        if tracker.survived[k] && !inv_k.mentions_any(&escaped_headers) {
                            ctx.facts.push(inv_k.subst_ix(&exit_subst));
                        }
                    }
                } else {
                    // Infinite loop (no break, body is Never): unreachable after loop.
                    for (vname, _, _, _, _) in &loop_mut_vars {
                        self.havoc_mut_var(ctx, vname);
                    }
                    ctx.facts.push(Ip::Bool(false));
                }
            }

            ExprKind::Recur { label, args } => {
                for a in args {
                    self.walk_expr(a, ctx, &[]);
                }
                self.flush_all_dirty(ctx, loc);
                let linfo = if let Some(lbl) = label {
                    ctx.loop_stack.iter().rev().find(|l| l.label.as_deref() == Some(lbl.as_str()))
                } else {
                    ctx.loop_stack.last()
                };
                if let Some(li) = linfo.cloned() {
                    let empty_s = HashMap::new();
                    let empty_t = HashMap::new();
                    for (b, a) in li.bindings.iter().zip(args.iter()) {
                        let bty = b.ty_ann.clone().unwrap_or_else(|| b.init.ty_ref().clone());
                        self.emit_type_slice_agreement(
                            ctx,
                            a.ty_ref(),
                            &bty,
                            &format!("slice length agreement for `recur` binding `{}`", b.name),
                            &a.loc,
                            &empty_s,
                            &empty_t,
                            &[],
                        );
                    }
                    let need_subst = li.invariant.is_some() || li.decreases.is_some();
                    if need_subst {
                        let mut subst = HashMap::new();
                        let mut place_bindings: HashMap<String, PlaceBinding<'_>> = HashMap::new();
                        let mut efacts = Vec::new();
                        for (b, a) in li.bindings.iter().zip(args.iter()) {
                            let bty = b.ty_ann.clone().unwrap_or_else(|| b.init.ty_ref().clone());
                            if b.mode == Mode::Owned && bty.is_int() {
                                let (aix, _, ef) = self.expr_to_ix_or_fresh(a, ctx, None, 0);
                                subst.insert(b.name.clone(), aix);
                                efacts.extend(ef);
                            } else if matches!(bty, Type::Struct(_, _)) {
                                place_bindings.insert(b.name.clone(), PlaceBinding::Expr(a));
                            }
                        }
                        if let Some(ref inv) = li.invariant {
                            let mut inv_ef = efacts.clone();
                            let resolved = self.resolve_ip_with_bindings(
                                ctx,
                                inv,
                                &subst,
                                &place_bindings,
                                &mut inv_ef,
                            );
                            self.emit_obl(
                                ctx,
                                self.fold_const_ip_sizeof(&resolved),
                                "loop invariant preserved by recur".into(),
                                loc,
                                inv_ef,
                            );
                        }
                        if let Some((ref tmpl, ref entry_snap, signed)) = li.decreases {
                            let mut dec_ef = efacts;
                            let m_next = self.resolve_ix_with_bindings(
                                ctx,
                                tmpl,
                                &subst,
                                &place_bindings,
                                &mut dec_ef,
                            );
                            let dec_goal = if signed {
                                let w = entry_snap.width();
                                Ip::And(vec![
                                    Ip::Cmp(IxCmpOp::Ge, entry_snap.clone(), Ix::Lit(0, w), true),
                                    Ip::Cmp(IxCmpOp::Lt, m_next, entry_snap.clone(), true),
                                ])
                            } else {
                                Ip::Cmp(IxCmpOp::Lt, m_next, entry_snap.clone(), false)
                            };
                            self.emit_obl(
                                ctx,
                                dec_goal,
                                "loop termination measure (#:decreases) strictly decreases on recur".into(),
                                loc,
                                dec_ef,
                            );
                        }
                    }
                }
            }

            ExprKind::Perform { eff_ref, args } => {
                for a in args {
                    self.walk_expr(a, ctx, &[]);
                }
                self.flush_all_dirty(ctx, loc);
                if let Some((cref, edecl)) = self.env.lookup_effect(eff_ref) {
                    let eparams = edecl.params.clone();
                    let ereqs = edecl.requires.clone();
                    let (subst, _ex, efacts) = self.build_params_subst(&[], &eparams, &[], args, ctx);
                    let mut place_bindings: HashMap<String, PlaceBinding<'_>> = HashMap::new();
                    for (p, a) in eparams.iter().zip(args.iter()) {
                        if matches!(p.ty, Type::Struct(_, _)) {
                            place_bindings.insert(p.name.clone(), PlaceBinding::Expr(a));
                        }
                    }
                    for req in &ereqs {
                        let mut req_ef = efacts.clone();
                        let resolved = self.resolve_ip_with_bindings(
                            ctx,
                            req,
                            &subst,
                            &place_bindings,
                            &mut req_ef,
                        );
                        self.emit_obl(
                            ctx,
                            self.fold_const_ip_sizeof(&resolved),
                            format!("precondition (#:requires) of effect `{}`", cref.name),
                            loc,
                            req_ef,
                        );
                    }
                    let empty_t = HashMap::new();
                    for (p, a) in eparams.iter().zip(args.iter()) {
                        if p.mode == Mode::Mut {
                            if let Some(pk) = ctx.place_key(a) {
                                ctx.invalidate_overlapping(&pk);
                            }
                        }
                        self.emit_type_slice_agreement(
                            ctx,
                            a.ty_ref(),
                            &p.ty,
                            &format!("slice length agreement for parameter `{}` of effect `{}`", p.name, cref.name),
                            &a.loc,
                            &subst,
                            &empty_t,
                            &efacts,
                        );
                    }
                }
                // Effect handlers may mutate any outer `var` in scope.
                self.havoc_all_mut_vars(ctx);
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::Handle { body, clauses } => {
                let empty_s = HashMap::new();
                let empty_t = HashMap::new();
                self.flush_all_dirty(ctx, loc);
                let mut body_muts = HashSet::new();
                collect_mutated_struct_roots(body, self.env, &mut body_muts);
                let (body_mvars, body_mall) = collect_mutated_vars_expr(body, self.env);
                let mut all_clause_mvars = body_mvars.clone();
                let mut all_clause_mall = body_mall;
                for c in clauses {
                    let (cmv, cma) = collect_mutated_vars_expr(&c.body, self.env);
                    if cma {
                        all_clause_mall = true;
                    } else {
                        for v in cmv {
                            if !c.vars.contains(&v) {
                                all_clause_mvars.insert(v);
                            }
                        }
                    }
                }
                let mut hctx = ctx.clone();
                self.walk_expr(body, &mut hctx, check_ensures);
                if *body.ty_ref() != Type::Never {
                    self.flush_all_dirty(&mut hctx, &body.loc);
                }
                self.emit_type_slice_agreement(
                    &hctx,
                    body.ty_ref(),
                    e.ty_ref(),
                    "slice length agreement in `handle` body",
                    &body.loc,
                    &empty_s,
                    &empty_t,
                    &[],
                );
                let empty_locals = HashSet::new();
                self.propagate_escaped_vars(ctx, &hctx, &empty_locals);
                let mut all_muts = body_muts.clone();
                for c in clauses {
                    collect_mutated_struct_roots(&c.body, self.env, &mut all_muts);
                    let Some((_, edecl)) = self.env.lookup_effect(&c.eff_ref) else {
                        continue;
                    };
                    let is_abort = edecl.kind == EffectKind::Abort;
                    let eparams = edecl.params.clone();
                    let ereqs = edecl.requires.clone();
                    let eret_ty = edecl.ret_ty.clone();
                    let mut cctx = ctx.clone();
                    cctx.invalidate_mutated_roots(&body_muts);
                    if !is_abort {
                        cctx.loop_stack = Rc::default();
                        cctx.fn_ensures = Rc::default();
                        cctx.view_out_params = None;
                        cctx.ret_ty = Some(eret_ty.clone());
                        if all_clause_mall {
                            self.havoc_all_mut_vars(&mut cctx);
                        } else {
                            self.havoc_mut_vars(&mut cctx, &all_clause_mvars);
                        }
                    } else if body_mall {
                        self.havoc_all_mut_vars(&mut cctx);
                    } else {
                        self.havoc_mut_vars(&mut cctx, &body_mvars);
                    }
                    let cvar_set: HashSet<String> = c.vars.iter().cloned().collect();
                    let c_ce_owned = if is_abort {
                        self.freeze_ips_for_shadow(&mut cctx, check_ensures, &cvar_set)
                    } else {
                        None
                    };
                    if is_abort {
                        let cur_fe = cctx.fn_ensures.clone();
                        if let Some(ffe) = self.freeze_ips_for_shadow(&mut cctx, &cur_fe, &cvar_set) {
                            cctx.fn_ensures = Rc::new(ffe);
                        }
                    }
                    for (vn, ep) in c.vars.iter().zip(eparams.iter()) {
                        cctx.invalidate_root(vn);
                        cctx.clear_aliases_for_rebind(vn);
                        cctx.mut_ssa.remove(vn);
                        cctx.escaped_vars.remove(vn);
                        cctx.var_tys.insert(vn.clone(), ep.ty.clone());
                        if ep.mode != Mode::Mut {
                            if let Type::Int(w, s) = ep.ty {
                                cctx = cctx.bind_immut_int(vn, w, s, None);
                                continue;
                            }
                        }
                        let mut ds = HashSet::new();
                        ds.insert(vn.clone());
                        cctx.facts = drop_facts_mentioning(&cctx.facts, &ds);
                        cctx.immut_vars.remove(vn);
                    }
                    if !ereqs.is_empty() {
                        let mut req_scalar_subst = HashMap::new();
                        let mut req_pb: HashMap<String, PlaceBinding<'_>> = HashMap::new();
                        for (vn, ep) in c.vars.iter().zip(eparams.iter()) {
                            if ep.mode != Mode::Mut {
                                if let Type::Int(w, s) = ep.ty {
                                    req_scalar_subst.insert(ep.name.clone(), Ix::Var(vn.clone(), w, s));
                                }
                            }
                            if matches!(ep.ty, Type::Struct(_, _)) {
                                req_pb.insert(
                                    ep.name.clone(),
                                    PlaceBinding::Place(StructPlaceKey::Var(vn.clone())),
                                );
                            }
                        }
                        for req in &ereqs {
                            let mut ef = Vec::new();
                            let resolved = self.resolve_ip_with_bindings(
                                &mut cctx,
                                req,
                                &req_scalar_subst,
                                &req_pb,
                                &mut ef,
                            );
                            cctx.facts.extend(ef);
                            cctx.facts.push(self.fold_const_ip_sizeof(&resolved));
                        }
                    }
                    let cens = if is_abort {
                        c_ce_owned.as_deref().unwrap_or(check_ensures)
                    } else {
                        &[]
                    };
                    self.walk_expr(&c.body, &mut cctx, cens);
                    if *c.body.ty_ref() != Type::Never {
                        self.flush_all_dirty(&mut cctx, &c.body.loc);
                    }
                    self.propagate_escaped_vars(ctx, &cctx, &cvar_set);
                    let expected_clause_ty = if is_abort { e.ty_ref() } else { &eret_ty };
                    self.emit_type_slice_agreement(
                        &cctx,
                        c.body.ty_ref(),
                        expected_clause_ty,
                        "slice length agreement in `handle` clause",
                        &c.body.loc,
                        &empty_s,
                        &empty_t,
                        &[],
                    );
                }
                ctx.invalidate_mutated_roots(&all_muts);
                if all_clause_mall {
                    self.havoc_all_mut_vars(ctx);
                } else {
                    self.havoc_mut_vars(ctx, &all_clause_mvars);
                }
            }

            ExprKind::Defer { cleanup, body } => {
                self.flush_all_dirty(ctx, loc);
                let mut body_muts = HashSet::new();
                collect_mutated_struct_roots(body, self.env, &mut body_muts);
                let (body_mvars, body_mall) = collect_mutated_vars_expr(body, self.env);
                let (cleanup_mvars, cleanup_mall) = collect_mutated_vars_expr(cleanup, self.env);
                let mut bctx = ctx.clone();
                self.walk_expr(body, &mut bctx, check_ensures);
                if *body.ty_ref() != Type::Never {
                    self.flush_all_dirty(&mut bctx, &body.loc);
                }
                let mut cctx = ctx.clone();
                cctx.invalidate_mutated_roots(&body_muts);
                if body_mall {
                    self.havoc_all_mut_vars(&mut cctx);
                } else {
                    self.havoc_mut_vars(&mut cctx, &body_mvars);
                }
                self.walk_expr(cleanup, &mut cctx, &[]);
                if *cleanup.ty_ref() != Type::Never {
                    self.flush_all_dirty(&mut cctx, &cleanup.loc);
                }
                let empty_locals = HashSet::new();
                if *body.ty_ref() != Type::Never {
                    self.propagate_scoped_mut_ssa(ctx, &bctx, &empty_locals, &[], false);
                } else {
                    self.propagate_escaped_vars(ctx, &bctx, &empty_locals);
                }
                self.propagate_escaped_vars(ctx, &cctx, &empty_locals);
                if cleanup_mall {
                    self.havoc_all_mut_vars(ctx);
                } else {
                    self.havoc_mut_vars(ctx, &cleanup_mvars);
                }
                collect_mutated_struct_roots(cleanup, self.env, &mut body_muts);
                ctx.invalidate_mutated_roots(&body_muts);
            }

            ExprKind::Assert(pred) => {
                let empty_s = HashMap::new();
                let empty_pb = HashMap::new();
                let mut ef = Vec::new();
                let resolved = self.resolve_ip_with_bindings(ctx, pred, &empty_s, &empty_pb, &mut ef);
                self.emit_obl(
                    ctx,
                    self.fold_const_ip_sizeof(&resolved),
                    "explicit assertion".into(),
                    loc,
                    ef,
                );
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::Unsafe(body) => {
                self.emit_audit("unsafe-block", format!("unsafe block in `{}`", ctx.fn_name), loc);
                self.flush_all_dirty(ctx, loc);
                self.walk_expr(body, ctx, check_ensures);
                if *body.ty_ref() != Type::Never {
                    self.flush_all_dirty(ctx, &body.loc);
                }
                ctx.struct_places.clear();
                self.havoc_all_mut_vars(ctx);
            }

            ExprKind::WithArena { body, .. } | ExprKind::WithEpoch(body) => {
                self.walk_expr(body, ctx, check_ensures);
            }

            ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
                self.walk_expr(actor, ctx, &[]);
                for a in args {
                    self.walk_expr(a, ctx, &[]);
                }
                self.flush_all_dirty(ctx, loc);
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
                self.walk_expr(actor, ctx, &[]);
                if let Some(t) = timeout {
                    self.walk_expr(t, ctx, &[]);
                }
                for a in args {
                    self.walk_expr(a, ctx, &[]);
                }
                self.flush_all_dirty(ctx, loc);
                let mut fb_ctx = ctx.clone();
                self.walk_expr(fallback, &mut fb_ctx, check_ensures);
                self.check_tail_ensures(e, ctx, check_ensures);
            }
        }
    }

    /// Sound, self-verifying Tier-1 loop invariant inference (Houdini fixed point).
    /// Runs on both missing and partial `#:invariant` loops (seeded with `body_ctx.facts`),
    /// tracks both explicit `loop` bindings and loop-mutated `mut_ssa` `var`s, never invokes Z3,
    /// and never emits user-facing obligations: only candidates proven in Tier-1 at entry
    /// AND preserved at every `recur` targeting this loop are returned.
    fn infer_loop_invariants(
        &self,
        loop_label: &Option<String>,
        bindings: &[LetBinding],
        loop_mut_vars: &[(String, String, String, u32, bool)],
        body: &Expr,
        entry_ctx: &OblCtx,
        body_ctx: &OblCtx,
    ) -> Vec<Ip> {
        struct TrackedLoopVar {
            bind_idx: Option<usize>,
            surface_name: String,
            header_sym: String,
            width: u32,
            signed: bool,
            init_ix: Option<Ix>,
        }

        const MAX_TRACKED: usize = 8;
        const MAX_CANDS: usize = 48;
        const MAX_RECURS: usize = 24;
        const MAX_NODES: usize = 1024;

        let mut tracked: Vec<TrackedLoopVar> = Vec::new();
        let mut loop_var_set: HashSet<String> = HashSet::new();
        let mut changing_syms: HashSet<String> = HashSet::new();
        for (idx, b) in bindings.iter().enumerate() {
            loop_var_set.insert(b.name.clone());
            changing_syms.insert(b.name.clone());
            let bty = b.ty_ann.clone().unwrap_or_else(|| b.init.ty_ref().clone());
            if b.mode == Mode::Owned {
                if let Type::Int(w, s) = bty {
                    let init_ix = self.expr_to_ix(&b.init, &entry_ctx.immut_vars, Some(entry_ctx));
                    tracked.push(TrackedLoopVar {
                        bind_idx: Some(idx),
                        surface_name: b.name.clone(),
                        header_sym: b.name.clone(),
                        width: w,
                        signed: s,
                        init_ix,
                    });
                }
            }
        }
        for (vname, entry_ssa, header_ssa, w, s) in loop_mut_vars {
            changing_syms.insert(header_ssa.clone());
            tracked.push(TrackedLoopVar {
                bind_idx: None,
                surface_name: vname.clone(),
                header_sym: header_ssa.clone(),
                width: *w,
                signed: *s,
                init_ix: Some(Ix::Var(entry_ssa.clone(), *w, *s)),
            });
        }
        if tracked.is_empty() || tracked.len() > MAX_TRACKED {
            return Vec::new();
        }

        let mut candidates: Vec<Ip> = Vec::new();
        let mut push_cand = |ip: Ip| {
            if candidates.len() < MAX_CANDS && !candidates.contains(&ip) {
                candidates.push(ip);
            }
        };

        // Init-derived bounds: signed `>= 0`, monotonic `<= init` & `<= init v`, unchanged `= v init`
        for tv in &tracked {
            let vix = Ix::Var(tv.header_sym.clone(), tv.width, tv.signed);
            if tv.signed {
                push_cand(Ip::Cmp(IxCmpOp::Ge, vix.clone(), Ix::Lit(0, tv.width), true));
            }
            if let Some(ref ix) = tv.init_ix {
                if !ix.mentions_any(&changing_syms) {
                    push_cand(Ip::Cmp(IxCmpOp::Le, vix.clone(), ix.clone(), tv.signed));
                    if !matches!(ix, Ix::Lit(0, _)) || tv.signed {
                        push_cand(Ip::Cmp(IxCmpOp::Le, ix.clone(), vix.clone(), tv.signed));
                    }
                    push_cand(Ip::Cmp(IxCmpOp::Eq, vix.clone(), ix.clone(), tv.signed));
                }
            }
        }
        // Pairwise bounds between same-typed tracked loop vars (e.g. filter/compact `(<= w i)`)
        for a in 0..tracked.len() {
            for b in 0..tracked.len() {
                if a == b {
                    continue;
                }
                let ta = &tracked[a];
                let tb = &tracked[b];
                if ta.width == tb.width && ta.signed == tb.signed {
                    push_cand(Ip::Cmp(
                        IxCmpOp::Le,
                        Ix::Var(ta.header_sym.clone(), ta.width, ta.signed),
                        Ix::Var(tb.header_sym.clone(), tb.width, tb.signed),
                        ta.signed,
                    ));
                }
            }
        }

        let tracked_header_syms: HashSet<String> =
            tracked.iter().map(|t| t.header_sym.clone()).collect();
        let tracked_var_tys: HashMap<String, (u32, bool)> = tracked
            .iter()
            .filter(|t| t.bind_idx.is_none())
            .map(|t| (t.surface_name.clone(), (t.width, t.signed)))
            .collect();

        // Pre-populate `used_names` with EVERY SMT/surface variable already in `body_ctx`
        // so inner `let` bindings NEVER emit `(= b.name rhs)` under a shadowed outer or earlier name!
        let mut init_used_names: HashSet<String> = HashSet::new();
        for k in body_ctx.vars.keys() {
            init_used_names.insert(k.to_string());
        }
        for k in body_ctx.immut_vars.keys() {
            init_used_names.insert(k.to_string());
        }
        for (k, (ssa, _, _)) in body_ctx.mut_ssa.iter() {
            init_used_names.insert(k.to_string());
            init_used_names.insert(ssa.clone());
        }
        for s in &changing_syms {
            init_used_names.insert(s.clone());
        }
        for f in &body_ctx.facts {
            f.collect_vars(&mut init_used_names);
        }

        // Initial symbolic values for all tracked `mut_ssa` vars at loop header.
        let mut init_cur_vars: HashMap<String, Option<Ix>> = HashMap::new();
        for (vname, (ssa, w, s)) in body_ctx.mut_ssa.iter() {
            if !body_ctx.escaped_vars.contains(vname) {
                init_cur_vars.insert(vname.to_string(), Some(Ix::Var(ssa.clone(), *w, *s)));
            }
        }

        fn collect_expr_to_ix(
            this: &OblGen<'_>,
            e: &Expr,
            immut: &ScopeMap<(u32, bool)>,
            cur_vars: &HashMap<String, Option<Ix>>,
        ) -> Option<Ix> {
            match &e.kind {
                ExprKind::Int(v) => {
                    if let Type::Int(w, _) = e.ty_ref() {
                        Some(Ix::Lit(*v, *w))
                    } else {
                        None
                    }
                }
                ExprKind::Var { name, top_ref: None } => {
                    if let Type::Int(w, s) = e.ty_ref() {
                        if immut.contains_key(name) {
                            return Some(Ix::Var(name.clone(), *w, *s));
                        }
                        if let Some(Some(ix)) = cur_vars.get(name) {
                            if ix.width() == *w && ix_is_signed(ix) == *s {
                                return Some(ix.clone());
                            }
                        }
                    }
                    None
                }
                ExprKind::Var { top_ref: Some(r), .. } => {
                    if let Type::Int(w, _) = e.ty_ref() {
                        if let Some((_, cdecl)) = this.env.lookup_const(r) {
                            if let ExprKind::Int(v) = cdecl.init.kind {
                                return Some(Ix::Lit(v, *w));
                            }
                        }
                    }
                    None
                }
                ExprKind::SizeOf(ty) => Some(Ix::SizeOf(Box::new(ty.clone()))),
                ExprKind::Prim { op, type_arg, args, .. } => {
                    let ty = e.ty_ref();
                    if args.len() == 2 {
                        if let Type::Int(w, s) = *ty {
                            let iop = match op.as_str() {
                                "+" | "+!" => Some(IxBinOp::Add),
                                "-" | "-!" => Some(IxBinOp::Sub),
                                "*" | "*!" => Some(IxBinOp::Mul),
                                "bitand" => Some(IxBinOp::BitAnd),
                                "bitor" => Some(IxBinOp::BitOr),
                                "bitxor" => Some(IxBinOp::BitXor),
                                "shl" => Some(IxBinOp::Shl),
                                "shr" => Some(if s { IxBinOp::AShr } else { IxBinOp::LShr }),
                                _ => None,
                            };
                            if let Some(binop) = iop {
                                let ax = collect_expr_to_ix(this, &args[0], immut, cur_vars)?;
                                let bx = collect_expr_to_ix(this, &args[1], immut, cur_vars)?;
                                return Some(Ix::BinOp(binop, Box::new(ax), Box::new(bx), w));
                            }
                        }
                    } else if args.len() == 1 {
                        match op.as_str() {
                            "bitnot" | "neg" => {
                                if let Type::Int(w, _) = *ty {
                                    let ax = collect_expr_to_ix(this, &args[0], immut, cur_vars)?;
                                    let uop = if op == "bitnot" {
                                        IxUnOp::BitNot
                                    } else {
                                        IxUnOp::Neg
                                    };
                                    return Some(Ix::UnOp(uop, Box::new(ax), w));
                                }
                            }
                            "zext" | "sext" | "trunc" => {
                                if let (Some(Type::Int(to_w, _)), Type::Int(from_w, _)) =
                                    (type_arg, args[0].ty_ref())
                                {
                                    let ax = collect_expr_to_ix(this, &args[0], immut, cur_vars)?;
                                    let cop = match op.as_str() {
                                        "zext" => IxCastOp::Zext,
                                        "sext" => IxCastOp::Sext,
                                        _ => IxCastOp::Trunc,
                                    };
                                    return Some(Ix::Cast(cop, Box::new(ax), *from_w, *to_w));
                                }
                            }
                            _ => {}
                        }
                    }
                    None
                }
                _ => None,
            }
        }

        fn collect_expr_to_ip_exact(
            this: &OblGen<'_>,
            e: &Expr,
            immut: &ScopeMap<(u32, bool)>,
            cur_vars: &HashMap<String, Option<Ix>>,
        ) -> Option<Ip> {
            match &e.kind {
                ExprKind::Bool(v) => Some(Ip::Bool(*v)),
                ExprKind::Prim { op, args, .. } => match op.as_str() {
                    "likely" | "unlikely" if args.len() == 1 => {
                        collect_expr_to_ip_exact(this, &args[0], immut, cur_vars)
                    }
                    "cpu-has?" => cpu_has_expr_to_ip(e),
                    "=" | "!=" | "<" | "<=" | ">" | ">=" if args.len() == 2 => {
                        let ax = collect_expr_to_ix(this, &args[0], immut, cur_vars)?;
                        let bx = collect_expr_to_ix(this, &args[1], immut, cur_vars)?;
                        let Type::Int(_, s) = *args[0].ty_ref() else {
                            return None;
                        };
                        let cop = match op.as_str() {
                            "=" => IxCmpOp::Eq,
                            "!=" => IxCmpOp::Ne,
                            "<" => IxCmpOp::Lt,
                            "<=" => IxCmpOp::Le,
                            ">" => IxCmpOp::Gt,
                            _ => IxCmpOp::Ge,
                        };
                        Some(Ip::Cmp(cop, ax, bx, s))
                    }
                    "and" => args
                        .iter()
                        .map(|a| collect_expr_to_ip_exact(this, a, immut, cur_vars))
                        .collect::<Option<Vec<Ip>>>()
                        .map(Ip::And),
                    "or" => args
                        .iter()
                        .map(|a| collect_expr_to_ip_exact(this, a, immut, cur_vars))
                        .collect::<Option<Vec<Ip>>>()
                        .map(Ip::Or),
                    "not" if args.len() == 1 => {
                        collect_expr_to_ip_exact(this, &args[0], immut, cur_vars)
                            .map(|p| Ip::Not(Box::new(p)))
                    }
                    _ => None,
                },
                _ => None,
            }
        }

        fn collect_expr_to_ip_true(
            this: &OblGen<'_>,
            e: &Expr,
            immut: &ScopeMap<(u32, bool)>,
            cur_vars: &HashMap<String, Option<Ix>>,
        ) -> Vec<Ip> {
            match &e.kind {
                ExprKind::Bool(true) => Vec::new(),
                ExprKind::Bool(false) => vec![Ip::Bool(false)],
                ExprKind::Prim { op, args, .. } => match op.as_str() {
                    "likely" | "unlikely" if args.len() == 1 => {
                        collect_expr_to_ip_true(this, &args[0], immut, cur_vars)
                    }
                    "cpu-has?" => cpu_has_expr_to_ip(e).into_iter().collect(),
                    "=" | "!=" | "<" | "<=" | ">" | ">=" if args.len() == 2 => {
                        if let (Some(ax), Some(bx), Type::Int(_, s)) = (
                            collect_expr_to_ix(this, &args[0], immut, cur_vars),
                            collect_expr_to_ix(this, &args[1], immut, cur_vars),
                            args[0].ty_ref(),
                        ) {
                            let cop = match op.as_str() {
                                "=" => IxCmpOp::Eq,
                                "!=" => IxCmpOp::Ne,
                                "<" => IxCmpOp::Lt,
                                "<=" => IxCmpOp::Le,
                                ">" => IxCmpOp::Gt,
                                _ => IxCmpOp::Ge,
                            };
                            vec![Ip::Cmp(cop, ax, bx, *s)]
                        } else {
                            Vec::new()
                        }
                    }
                    "and" => args
                        .iter()
                        .flat_map(|a| collect_expr_to_ip_true(this, a, immut, cur_vars))
                        .collect(),
                    "or" => collect_expr_to_ip_exact(this, e, immut, cur_vars)
                        .into_iter()
                        .collect(),
                    "not" if args.len() == 1 => {
                        collect_expr_to_ip_false(this, &args[0], immut, cur_vars)
                    }
                    _ => Vec::new(),
                },
                _ => Vec::new(),
            }
        }

        fn collect_expr_to_ip_false(
            this: &OblGen<'_>,
            e: &Expr,
            immut: &ScopeMap<(u32, bool)>,
            cur_vars: &HashMap<String, Option<Ix>>,
        ) -> Vec<Ip> {
            match &e.kind {
                ExprKind::Bool(true) => vec![Ip::Bool(false)],
                ExprKind::Bool(false) => Vec::new(),
                ExprKind::Prim { op, args, .. } => match op.as_str() {
                    "likely" | "unlikely" if args.len() == 1 => {
                        collect_expr_to_ip_false(this, &args[0], immut, cur_vars)
                    }
                    "cpu-has?" => cpu_has_expr_to_ip(e)
                        .map(|p| vec![Ip::Not(Box::new(p))])
                        .unwrap_or_default(),
                    "=" | "!=" | "<" | "<=" | ">" | ">=" if args.len() == 2 => {
                        if let (Some(ax), Some(bx), Type::Int(_, s)) = (
                            collect_expr_to_ix(this, &args[0], immut, cur_vars),
                            collect_expr_to_ix(this, &args[1], immut, cur_vars),
                            args[0].ty_ref(),
                        ) {
                            let cop = match op.as_str() {
                                "=" => IxCmpOp::Ne,
                                "!=" => IxCmpOp::Eq,
                                "<" => IxCmpOp::Ge,
                                "<=" => IxCmpOp::Gt,
                                ">" => IxCmpOp::Le,
                                _ => IxCmpOp::Lt,
                            };
                            vec![Ip::Cmp(cop, ax, bx, *s)]
                        } else {
                            Vec::new()
                        }
                    }
                    "or" => args
                        .iter()
                        .flat_map(|a| collect_expr_to_ip_false(this, a, immut, cur_vars))
                        .collect(),
                    "and" => collect_expr_to_ip_exact(this, e, immut, cur_vars)
                        .map(|p| vec![Ip::Not(Box::new(p))])
                        .unwrap_or_default(),
                    "not" if args.len() == 1 => {
                        collect_expr_to_ip_true(this, &args[0], immut, cur_vars)
                    }
                    _ => Vec::new(),
                },
                _ => Vec::new(),
            }
        }

        fn add_guard_cands(
            facts: &[Ip],
            tracked_header_syms: &HashSet<String>,
            changing_syms: &HashSet<String>,
            cands: &mut Vec<Ip>,
        ) {
            let mut add_one = |ip: Ip| {
                if cands.len() < MAX_CANDS && !cands.contains(&ip) {
                    cands.push(ip);
                }
            };
            let is_tracked = |ix: &Ix| -> Option<(u32, bool)> {
                if let Ix::Var(nm, w, s) = ix {
                    if tracked_header_syms.contains(nm) {
                        return Some((*w, *s));
                    }
                }
                None
            };
            let is_inv = |ix: &Ix| -> bool { !ix.mentions_any(changing_syms) };

            for f in facts {
                let Ip::Cmp(op, l, r, signed) = f else {
                    continue;
                };
                // Direct `v <op> rhs`
                if let Some((w, s)) = is_tracked(l) {
                    if is_inv(r) {
                        match op {
                            IxCmpOp::Lt | IxCmpOp::Le | IxCmpOp::Ne => {
                                add_one(Ip::Cmp(IxCmpOp::Le, l.clone(), r.clone(), *signed));
                                if s {
                                    add_one(Ip::Cmp(IxCmpOp::Ge, l.clone(), Ix::Lit(0, w), true));
                                }
                                // Relaxed bound: (<= v (- hi k)) / (< v (- hi k)) -> (<= v hi)
                                if let Ix::BinOp(IxBinOp::Sub, hi, _, _) = r {
                                    if is_inv(hi) {
                                        add_one(Ip::Cmp(IxCmpOp::Le, l.clone(), (**hi).clone(), *signed));
                                    }
                                }
                            }
                            IxCmpOp::Gt | IxCmpOp::Ge => {
                                add_one(Ip::Cmp(IxCmpOp::Ge, l.clone(), r.clone(), *signed));
                                if let Ix::BinOp(IxBinOp::Add, lo, _, _) = r {
                                    if is_inv(lo) {
                                        add_one(Ip::Cmp(IxCmpOp::Ge, l.clone(), (**lo).clone(), *signed));
                                    }
                                }
                            }
                            IxCmpOp::Eq => {}
                        }
                    }
                } else if let Some((w, s)) = is_tracked(r) {
                    if is_inv(l) {
                        match op {
                            IxCmpOp::Gt | IxCmpOp::Ge | IxCmpOp::Ne => {
                                add_one(Ip::Cmp(IxCmpOp::Le, r.clone(), l.clone(), *signed));
                                if s {
                                    add_one(Ip::Cmp(IxCmpOp::Ge, r.clone(), Ix::Lit(0, w), true));
                                }
                                if let Ix::BinOp(IxBinOp::Sub, hi, _, _) = l {
                                    if is_inv(hi) {
                                        add_one(Ip::Cmp(IxCmpOp::Le, r.clone(), (**hi).clone(), *signed));
                                    }
                                }
                            }
                            IxCmpOp::Lt | IxCmpOp::Le => {
                                add_one(Ip::Cmp(IxCmpOp::Ge, r.clone(), l.clone(), *signed));
                                if let Ix::BinOp(IxBinOp::Add, lo, _, _) = l {
                                    if is_inv(lo) {
                                        add_one(Ip::Cmp(IxCmpOp::Ge, r.clone(), (**lo).clone(), *signed));
                                    }
                                }
                            }
                            IxCmpOp::Eq => {}
                        }
                    }
                }

                // Relaxed slack guard: (>= (- hi v) k) / (> (- hi v) k) -> (<= v hi)
                if matches!(op, IxCmpOp::Ge | IxCmpOp::Gt) {
                    if let Ix::BinOp(IxBinOp::Sub, hi, v, _) = l {
                        if let Some((w, s)) = is_tracked(v) {
                            if is_inv(hi) {
                                add_one(Ip::Cmp(IxCmpOp::Le, (**v).clone(), (**hi).clone(), *signed));
                                if s {
                                    add_one(Ip::Cmp(IxCmpOp::Ge, (**v).clone(), Ix::Lit(0, w), true));
                                }
                            }
                        }
                    }
                    if let Ix::BinOp(IxBinOp::Sub, v, _, _) = l {
                        if is_tracked(v).is_some() && is_inv(r) {
                            add_one(Ip::Cmp(IxCmpOp::Ge, (**v).clone(), r.clone(), *signed));
                        }
                    }
                }
                if matches!(op, IxCmpOp::Le | IxCmpOp::Lt) {
                    if let Ix::BinOp(IxBinOp::Sub, hi, v, _) = r {
                        if let Some((w, s)) = is_tracked(v) {
                            if is_inv(hi) {
                                add_one(Ip::Cmp(IxCmpOp::Le, (**v).clone(), (**hi).clone(), *signed));
                                if s {
                                    add_one(Ip::Cmp(IxCmpOp::Ge, (**v).clone(), Ix::Lit(0, w), true));
                                }
                            }
                        }
                    }
                    if let Ix::BinOp(IxBinOp::Sub, v, _, _) = r {
                        if is_tracked(v).is_some() && is_inv(l) {
                            add_one(Ip::Cmp(IxCmpOp::Ge, (**v).clone(), l.clone(), *signed));
                        }
                    }
                }

                // Relaxed offset guard: (< (+ v k) hi) / (<= (+ v k) hi) -> (<= v hi)
                if matches!(op, IxCmpOp::Lt | IxCmpOp::Le) && is_inv(r) {
                    if let Ix::BinOp(IxBinOp::Add, a, b, _) = l {
                        for (v, other) in [(a.as_ref(), b.as_ref()), (b.as_ref(), a.as_ref())] {
                            if let Some((w, s)) = is_tracked(v) {
                                if is_inv(other) {
                                    add_one(Ip::Cmp(IxCmpOp::Le, v.clone(), r.clone(), *signed));
                                    if s {
                                        add_one(Ip::Cmp(IxCmpOp::Ge, v.clone(), Ix::Lit(0, w), true));
                                    }
                                }
                            }
                        }
                    }
                }
                if matches!(op, IxCmpOp::Gt | IxCmpOp::Ge) && is_inv(l) {
                    if let Ix::BinOp(IxBinOp::Add, a, b, _) = r {
                        for (v, other) in [(a.as_ref(), b.as_ref()), (b.as_ref(), a.as_ref())] {
                            if let Some((w, s)) = is_tracked(v) {
                                if is_inv(other) {
                                    add_one(Ip::Cmp(IxCmpOp::Le, v.clone(), l.clone(), *signed));
                                    if s {
                                        add_one(Ip::Cmp(IxCmpOp::Ge, v.clone(), Ix::Lit(0, w), true));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        struct CollectEnv<'b> {
            this: &'b OblGen<'b>,
            target_label: &'b Option<String>,
            tracked: &'b [TrackedLoopVar],
            loop_var_set: &'b HashSet<String>,
            changing_syms: &'b HashSet<String>,
            tracked_header_syms: &'b HashSet<String>,
            tracked_var_tys: &'b HashMap<String, (u32, bool)>,
            recurs: Vec<(Vec<Ip>, Vec<Option<Ix>>)>,
            candidates: Vec<Ip>,
            node_budget: usize,
            phi_counter: usize,
        }

        fn havoc_cur_vars(
            cur_vars: &mut HashMap<String, Option<Ix>>,
            names: &HashSet<String>,
            all: bool,
        ) {
            if all {
                for v in cur_vars.values_mut() {
                    *v = None;
                }
            } else {
                for n in names {
                    if let Some(v) = cur_vars.get_mut(n) {
                        *v = None;
                    }
                }
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn collect(
            cenv: &mut CollectEnv<'_>,
            e: &Expr,
            shadowed_unnamed: bool,
            immut: &ScopeMap<(u32, bool)>,
            used_names: &HashSet<String>,
            shadowed_names: &HashSet<String>,
            cur_vars: &mut HashMap<String, Option<Ix>>,
            path_facts: &mut Vec<Ip>,
        ) -> bool {
            if cenv.node_budget == 0 {
                return false;
            }
            cenv.node_budget -= 1;

            match &e.kind {
                ExprKind::Int(_)
                | ExprKind::Float(_)
                | ExprKind::Bool(_)
                | ExprKind::Unit
                | ExprKind::Var { .. }
                | ExprKind::SizeOf(_)
                | ExprKind::StructMakeNamed { .. }
                | ExprKind::RichMatch { .. } | ExprKind::LetElse { .. } | ExprKind::Try(_) | ExprKind::TryOr { .. }
                | ExprKind::StaticRef { .. }
                | ExprKind::TlsGet { .. }
                | ExprKind::CfnRef { .. } => true,

                ExprKind::Assert(pred) => {
                    if !OblGen::ip_has_field_ix(pred) {
                        let mut pvars = HashSet::new();
                        pred.collect_vars(&mut pvars);
                        if pvars
                            .iter()
                            .all(|v| immut.contains_key(v) && !shadowed_names.contains(v))
                        {
                            path_facts.push(pred.clone());
                        }
                    }
                    true
                }

                ExprKind::Recur { label, args } => {
                    for a in args {
                        if !collect(cenv, a, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts) {
                            return false;
                        }
                    }
                    let hits_this = match label {
                        None => !shadowed_unnamed,
                        Some(rl) => cenv.target_label.as_deref() == Some(rl.as_str()),
                    };
                    if hits_this {
                        if cenv.recurs.len() >= MAX_RECURS {
                            return false;
                        }
                        let r_args: Vec<Option<Ix>> = cenv
                            .tracked
                            .iter()
                            .map(|tv| match tv.bind_idx {
                                Some(idx) => args
                                    .get(idx)
                                    .and_then(|a| collect_expr_to_ix(cenv.this, a, immut, cur_vars)),
                                None => cur_vars.get(&tv.surface_name).cloned().flatten(),
                            })
                            .collect();
                        cenv.recurs.push((path_facts.clone(), r_args));
                    }
                    true
                }

                ExprKind::If { cond, then_br, else_br } => {
                    let (cond_mvars, cond_mall) = collect_mutated_vars_expr(cond, cenv.this.env);
                    if !collect(cenv, cond, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts) {
                        return false;
                    }
                    let mut cond_vars = cur_vars.clone();
                    havoc_cur_vars(&mut cond_vars, &cond_mvars, cond_mall);
                    let tf = collect_expr_to_ip_true(cenv.this, cond, immut, &cond_vars);
                    let ff = collect_expr_to_ip_false(cenv.this, cond, immut, &cond_vars);
                    let c_exact = collect_expr_to_ip_exact(cenv.this, cond, immut, &cond_vars);
                    add_guard_cands(&tf, cenv.tracked_header_syms, cenv.changing_syms, &mut cenv.candidates);
                    add_guard_cands(&ff, cenv.tracked_header_syms, cenv.changing_syms, &mut cenv.candidates);

                    let mut p_then = path_facts.clone();
                    p_then.extend(tf.iter().cloned());
                    let mut v_then = cur_vars.clone();
                    if !collect(cenv, then_br, shadowed_unnamed, immut, used_names, shadowed_names, &mut v_then, &mut p_then) {
                        return false;
                    }

                    let mut p_else = path_facts.clone();
                    p_else.extend(ff.iter().cloned());
                    let mut v_else = cur_vars.clone();
                    if !collect(cenv, else_br, shadowed_unnamed, immut, used_names, shadowed_names, &mut v_else, &mut p_else) {
                        return false;
                    }

                    let t_never = *then_br.ty_ref() == Type::Never;
                    let f_never = *else_br.ty_ref() == Type::Never;
                    match (t_never, f_never) {
                        (true, false) => {
                            *cur_vars = v_else;
                            *path_facts = p_else;
                        }
                        (false, true) => {
                            *cur_vars = v_then;
                            *path_facts = p_then;
                        }
                        (true, true) => {}
                        (false, false) => {
                            let mut keys: Vec<String> = cur_vars.keys().cloned().collect();
                            keys.sort();
                            for k in keys {
                                let vt = v_then.get(&k).cloned().flatten();
                                let vf = v_else.get(&k).cloned().flatten();
                                if vt == vf {
                                    cur_vars.insert(k, vt);
                                } else if let (Some(tix), Some(fix), Some(&(w, s))) =
                                    (vt, vf, cenv.tracked_var_tys.get(&k))
                                {
                                    cenv.phi_counter += 1;
                                    let pnm = format!("__hphi_{}", cenv.phi_counter);
                                    let pix = Ix::Var(pnm, w, s);
                                    if let Some(ref cip) = c_exact {
                                        let neg_c = negate_ip(cip);
                                        path_facts.push(guard_fact(
                                            neg_c,
                                            Ip::Cmp(IxCmpOp::Eq, pix.clone(), tix, s),
                                        ));
                                        path_facts.push(guard_fact(
                                            cip.clone(),
                                            Ip::Cmp(IxCmpOp::Eq, pix.clone(), fix, s),
                                        ));
                                    } else {
                                        path_facts.push(Ip::Or(vec![
                                            Ip::Cmp(IxCmpOp::Eq, pix.clone(), tix, s),
                                            Ip::Cmp(IxCmpOp::Eq, pix.clone(), fix, s),
                                        ]));
                                    }
                                    cur_vars.insert(k, Some(pix));
                                } else {
                                    cur_vars.insert(k, None);
                                }
                            }
                        }
                    }
                    true
                }

                ExprKind::Begin(es) => {
                    for cur in es {
                        if !collect(cenv, cur, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts) {
                            return false;
                        }
                        if *cur.ty_ref() == Type::Never {
                            break;
                        }
                    }
                    true
                }

                ExprKind::Prim { op, args, .. } => match op.as_str() {
                    "mut-set!" if args.len() == 2 => {
                        if !collect(cenv, &args[0], shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts) {
                            return false;
                        }
                        let (rhs_mv, rhs_ma) = collect_mutated_vars_expr(&args[1], cenv.this.env);
                        if !collect(cenv, &args[1], shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts) {
                            return false;
                        }
                        if let ExprKind::Var { name, top_ref: None } = &args[0].kind {
                            if cur_vars.contains_key(name) {
                                let rhs_val = if rhs_ma || !rhs_mv.is_empty() {
                                    None
                                } else {
                                    collect_expr_to_ix(cenv.this, &args[1], immut, cur_vars)
                                };
                                cur_vars.insert(name.clone(), rhs_val);
                            }
                        }
                        true
                    }
                    "swap!" if args.len() == 2 => {
                        for a in args {
                            if !collect(cenv, a, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts) {
                                return false;
                            }
                        }
                        match (&args[0].kind, &args[1].kind) {
                            (
                                ExprKind::Var { name: n0, top_ref: None },
                                ExprKind::Var { name: n1, top_ref: None },
                            ) if cur_vars.contains_key(n0) && cur_vars.contains_key(n1) => {
                                let v0 = cur_vars.get(n0).cloned().flatten();
                                let v1 = cur_vars.get(n1).cloned().flatten();
                                cur_vars.insert(n0.clone(), v1);
                                cur_vars.insert(n1.clone(), v0);
                            }
                            _ => {
                                for a in args {
                                    if let Some(pk) = expr_to_place_key(a) {
                                        if let Some(v) = cur_vars.get_mut(pk.root()) {
                                            *v = None;
                                        }
                                    }
                                }
                            }
                        }
                        true
                    }
                    "mut-as-ptr" | "mut-from-ref" | "ref-as-ptr" if !args.is_empty() => {
                        if !collect(cenv, &args[0], shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts) {
                            return false;
                        }
                        if let Some(pk) = expr_to_place_key(&args[0]) {
                            if let Some(v) = cur_vars.get_mut(pk.root()) {
                                *v = None;
                            }
                        }
                        true
                    }
                    "and" | "or" => {
                        for (idx, a) in args.iter().enumerate() {
                            if idx == 0 {
                                if !collect(cenv, a, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts) {
                                    return false;
                                }
                            } else {
                                let mut sub_v = cur_vars.clone();
                                let mut sub_p = path_facts.clone();
                                if !collect(cenv, a, shadowed_unnamed, immut, used_names, shadowed_names, &mut sub_v, &mut sub_p) {
                                    return false;
                                }
                                let (amv, ama) = collect_mutated_vars_expr(a, cenv.this.env);
                                havoc_cur_vars(cur_vars, &amv, ama);
                            }
                        }
                        true
                    }
                    _ => args.iter().all(|a| {
                        collect(cenv, a, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                    }),
                },

                ExprKind::Let { bindings: lbs, kind, body: lbody, .. } => {
                    let mut im2 = immut.clone();
                    let mut used2 = used_names.clone();
                    let mut shad2 = shadowed_names.clone();
                    let mut pf2 = path_facts.clone();
                    let pf_start = pf2.len();
                    let mut local_added: Vec<(String, u32, bool)> = Vec::new();
                    let mut saved_cur: Vec<(String, Option<Option<Ix>>)> = Vec::new();
                    if *kind == LetKind::Parallel {
                        let mut init_vals: Vec<Option<Ix>> = Vec::with_capacity(lbs.len());
                        for b in lbs {
                            if !collect(cenv, &b.init, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, &mut pf2) {
                                return false;
                            }
                            let (bmv, bma) = collect_mutated_vars_expr(&b.init, cenv.this.env);
                            let iv = if bma || !bmv.is_empty() {
                                None
                            } else {
                                collect_expr_to_ix(cenv.this, &b.init, immut, cur_vars)
                            };
                            init_vals.push(iv);
                        }
                        for (b, iv) in lbs.iter().zip(init_vals) {
                            saved_cur.push((b.name.clone(), cur_vars.remove(&b.name)));
                            if cenv.loop_var_set.contains(&b.name) || used2.contains(&b.name) {
                                // Shadowing soundness: NEVER record `(= b.name rhs)` under an outer/existing name!
                                im2.remove(&b.name);
                                shad2.insert(b.name.clone());
                                continue;
                            }
                            let bty = b.ty_ann.clone().unwrap_or_else(|| b.init.ty_ref().clone());
                            if b.mode == Mode::Owned {
                                if let Type::Int(w, s) = bty {
                                    if let Some(ix) = iv {
                                        pf2.push(Ip::Cmp(IxCmpOp::Eq, Ix::Var(b.name.clone(), w, s), ix, s));
                                    }
                                    im2.insert(b.name.clone(), (w, s));
                                    used2.insert(b.name.clone());
                                    local_added.push((b.name.clone(), w, s));
                                } else {
                                    im2.remove(&b.name);
                                    shad2.insert(b.name.clone());
                                }
                            } else {
                                im2.remove(&b.name);
                                shad2.insert(b.name.clone());
                            }
                        }
                    } else {
                        for b in lbs {
                            if !collect(cenv, &b.init, shadowed_unnamed, &im2, &used2, &shad2, cur_vars, &mut pf2) {
                                return false;
                            }
                            let (bmv, bma) = collect_mutated_vars_expr(&b.init, cenv.this.env);
                            let iv = if *kind == LetKind::Var || bma || !bmv.is_empty() {
                                None
                            } else {
                                collect_expr_to_ix(cenv.this, &b.init, &im2, cur_vars)
                            };
                            saved_cur.push((b.name.clone(), cur_vars.remove(&b.name)));
                            if *kind == LetKind::Var
                                || cenv.loop_var_set.contains(&b.name)
                                || used2.contains(&b.name)
                            {
                                // Shadowing soundness: never emit `=` under a `var` or already-used name!
                                im2.remove(&b.name);
                                shad2.insert(b.name.clone());
                                continue;
                            }
                            let bty = b.ty_ann.clone().unwrap_or_else(|| b.init.ty_ref().clone());
                            if b.mode == Mode::Owned {
                                if let Type::Int(w, s) = bty {
                                    if let Some(ix) = iv {
                                        pf2.push(Ip::Cmp(IxCmpOp::Eq, Ix::Var(b.name.clone(), w, s), ix, s));
                                    }
                                    im2.insert(b.name.clone(), (w, s));
                                    used2.insert(b.name.clone());
                                    local_added.push((b.name.clone(), w, s));
                                } else {
                                    im2.remove(&b.name);
                                    shad2.insert(b.name.clone());
                                }
                            } else {
                                im2.remove(&b.name);
                                shad2.insert(b.name.clone());
                            }
                        }
                    }
                    let ok = collect(cenv, lbody, shadowed_unnamed, &im2, &used2, &shad2, cur_vars, &mut pf2);
                    for (k, prev) in saved_cur.into_iter().rev() {
                        match prev {
                            Some(val) => {
                                cur_vars.insert(k, val);
                            }
                            None => {
                                cur_vars.remove(&k);
                            }
                        }
                    }
                    if ok && *lbody.ty_ref() != Type::Never && pf2.len() > pf_start {
                        // Rename local `let` bindings to unique fresh names so any `hphi` or
                        // `set!` facts produced inside `lbody` survive scope exit without collisions.
                        let mut lren: HashMap<String, Ix> = HashMap::new();
                        for (nm, w, s) in local_added {
                            cenv.phi_counter += 1;
                            lren.insert(nm, Ix::Var(format!("__hlet_{}", cenv.phi_counter), w, s));
                        }
                        if !lren.is_empty() {
                            for val in cur_vars.values_mut() {
                                if let Some(ref mut ix) = val {
                                    *ix = ix.subst_ix(&lren);
                                }
                            }
                            for f in &pf2[pf_start..] {
                                path_facts.push(f.subst_ix(&lren));
                            }
                        } else {
                            path_facts.extend(pf2.into_iter().skip(pf_start));
                        }
                    }
                    ok
                }

                ExprKind::Loop { label: inner_lbl, bindings: ibs, body: ibody, .. } => {
                    for b in ibs {
                        if !collect(cenv, &b.init, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts) {
                            return false;
                        }
                    }
                    let (mut imv, ima) = collect_mutated_vars_expr(ibody, cenv.this.env);
                    for b in ibs {
                        imv.remove(&b.name);
                    }
                    havoc_cur_vars(cur_vars, &imv, ima);
                    if cenv.target_label.is_some() && inner_lbl == cenv.target_label {
                        return true;
                    }
                    let mut im2 = immut.clone();
                    let mut shad2 = shadowed_names.clone();
                    let mut inner_vars = cur_vars.clone();
                    for b in ibs {
                        im2.remove(&b.name);
                        shad2.insert(b.name.clone());
                        inner_vars.remove(&b.name);
                    }
                    let mut pf2 = path_facts.clone();
                    if !collect(cenv, ibody, true, &im2, used_names, &shad2, &mut inner_vars, &mut pf2) {
                        return false;
                    }
                    havoc_cur_vars(cur_vars, &imv, ima);
                    true
                }

                ExprKind::ForIndex { var, bound, body: fbody } => {
                    if !collect(cenv, bound, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts) {
                        return false;
                    }
                    let (mut fmv, fma) = collect_mutated_vars_expr(fbody, cenv.this.env);
                    fmv.remove(var);
                    havoc_cur_vars(cur_vars, &fmv, fma);
                    let mut im2 = immut.clone();
                    let mut shad2 = shadowed_names.clone();
                    im2.remove(var);
                    shad2.insert(var.clone());
                    let mut inner_vars = cur_vars.clone();
                    inner_vars.remove(var);
                    let mut pf2 = path_facts.clone();
                    if !collect(cenv, fbody, shadowed_unnamed, &im2, used_names, &shad2, &mut inner_vars, &mut pf2) {
                        return false;
                    }
                    havoc_cur_vars(cur_vars, &fmv, fma);
                    true
                }

                ExprKind::Match { target, arms, .. } => {
                    if !collect(cenv, target, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts) {
                        return false;
                    }
                    let mut arm_outs: Vec<(HashMap<String, Option<Ix>>, Vec<Ip>)> = Vec::new();
                    for a in arms {
                        let mut im2 = immut.clone();
                        let mut shad2 = shadowed_names.clone();
                        let mut avars = cur_vars.clone();
                        let mut saved: Vec<(String, Option<Option<Ix>>)> = Vec::new();
                        for v in &a.vars {
                            im2.remove(v);
                            shad2.insert(v.clone());
                            saved.push((v.clone(), avars.remove(v)));
                        }
                        let mut apf = path_facts.clone();
                        if !collect(cenv, &a.body, shadowed_unnamed, &im2, used_names, &shad2, &mut avars, &mut apf) {
                            return false;
                        }
                        for (k, prev) in saved.into_iter().rev() {
                            match prev {
                                Some(val) => {
                                    avars.insert(k, val);
                                }
                                None => {
                                    avars.remove(&k);
                                }
                            }
                        }
                        if *a.body.ty_ref() != Type::Never {
                            arm_outs.push((avars, apf));
                        }
                    }
                    if arm_outs.len() == 1 {
                        let (av, ap) = arm_outs.into_iter().next().unwrap();
                        *cur_vars = av;
                        *path_facts = ap;
                    } else if arm_outs.len() > 1 {
                        let keys: Vec<String> = cur_vars.keys().cloned().collect();
                        for k in keys {
                            let first = arm_outs[0].0.get(&k).cloned().flatten();
                            if arm_outs.iter().all(|(av, _)| av.get(&k).cloned().flatten() == first) {
                                cur_vars.insert(k, first);
                            } else {
                                cur_vars.insert(k, None);
                            }
                        }
                    }
                    true
                }

                ExprKind::Switch { target, arms, default } => {
                    if !collect(cenv, target, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts) {
                        return false;
                    }
                    let mut arm_outs: Vec<(HashMap<String, Option<Ix>>, Vec<Ip>)> = Vec::new();
                    for a in arms {
                        let mut avars = cur_vars.clone();
                        let mut apf = path_facts.clone();
                        if !collect(cenv, &a.body, shadowed_unnamed, immut, used_names, shadowed_names, &mut avars, &mut apf) {
                            return false;
                        }
                        if *a.body.ty_ref() != Type::Never {
                            arm_outs.push((avars, apf));
                        }
                    }
                    let mut dvars = cur_vars.clone();
                    let mut dpf = path_facts.clone();
                    if !collect(cenv, default, shadowed_unnamed, immut, used_names, shadowed_names, &mut dvars, &mut dpf) {
                        return false;
                    }
                    if *default.ty_ref() != Type::Never {
                        arm_outs.push((dvars, dpf));
                    }
                    if arm_outs.len() == 1 {
                        let (av, ap) = arm_outs.into_iter().next().unwrap();
                        *cur_vars = av;
                        *path_facts = ap;
                    } else if arm_outs.len() > 1 {
                        let keys: Vec<String> = cur_vars.keys().cloned().collect();
                        for k in keys {
                            let first = arm_outs[0].0.get(&k).cloned().flatten();
                            if arm_outs.iter().all(|(av, _)| av.get(&k).cloned().flatten() == first) {
                                cur_vars.insert(k, first);
                            } else {
                                cur_vars.insert(k, None);
                            }
                        }
                    }
                    true
                }

                ExprKind::DestructStruct { fields, target, body: dbody, .. } => {
                    if !collect(cenv, target, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts) {
                        return false;
                    }
                    let mut im2 = immut.clone();
                    let mut shad2 = shadowed_names.clone();
                    let mut saved: Vec<(String, Option<Option<Ix>>)> = Vec::new();
                    for n in fields {
                        im2.remove(n);
                        shad2.insert(n.clone());
                        saved.push((n.clone(), cur_vars.remove(n)));
                    }
                    let mut pf2 = path_facts.clone();
                    let pf_start = pf2.len();
                    let ok2 = collect(cenv, dbody, shadowed_unnamed, &im2, used_names, &shad2, cur_vars, &mut pf2);
                    for (k, prev) in saved.into_iter().rev() {
                        match prev {
                            Some(val) => {
                                cur_vars.insert(k, val);
                            }
                            None => {
                                cur_vars.remove(&k);
                            }
                        }
                    }
                    if ok2 && *dbody.ty_ref() != Type::Never && pf2.len() > pf_start {
                        let name_set: HashSet<String> = fields.iter().cloned().collect();
                        for f in pf2.into_iter().skip(pf_start) {
                            if !f.mentions_any(&name_set) {
                                path_facts.push(f);
                            }
                        }
                    }
                    ok2
                }

                ExprKind::LetView { is_mut, names, view, body: vbody } => {
                    let mut mut_target: Option<String> = None;
                    let ok = match view {
                        ViewExpr::Field(t, _)
                        | ViewExpr::ArraySlice(t)
                        | ViewExpr::BoxDeref(t)
                        | ViewExpr::SharedDeref(t)
                        | ViewExpr::InDeref(t)
                        | ViewExpr::MaybeUninitDeref(t)
                        | ViewExpr::Alias(t) => {
                            if *is_mut {
                                mut_target = expr_to_place_key(t).map(|pk| pk.root().to_string());
                            }
                            collect(cenv, t, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                        }
                        ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => true,
                        ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
                            if *is_mut {
                                mut_target = expr_to_place_key(t).map(|pk| pk.root().to_string());
                            }
                            collect(cenv, t, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                                && collect(cenv, i, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                        }
                        ViewExpr::SubSlice(t, s, l) => {
                            if *is_mut {
                                mut_target = expr_to_place_key(t).map(|pk| pk.root().to_string());
                            }
                            collect(cenv, t, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                                && collect(cenv, s, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                                && collect(cenv, l, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                        }
                    };
                    if !ok {
                        return false;
                    }
                    let mut im2 = immut.clone();
                    let mut shad2 = shadowed_names.clone();
                    let mut saved: Vec<(String, Option<Option<Ix>>)> = Vec::new();
                    for n in names {
                        im2.remove(n);
                        shad2.insert(n.clone());
                        saved.push((n.clone(), cur_vars.remove(n)));
                    }
                    let mut pf2 = path_facts.clone();
                    let pf_start = pf2.len();
                    let ok2 = collect(cenv, vbody, shadowed_unnamed, &im2, used_names, &shad2, cur_vars, &mut pf2);
                    for (k, prev) in saved.into_iter().rev() {
                        match prev {
                            Some(val) => {
                                cur_vars.insert(k, val);
                            }
                            None => {
                                cur_vars.remove(&k);
                            }
                        }
                    }
                    if ok2 && *vbody.ty_ref() != Type::Never && pf2.len() > pf_start {
                        let name_set: HashSet<String> = names.iter().cloned().collect();
                        for f in pf2.into_iter().skip(pf_start) {
                            if !f.mentions_any(&name_set) {
                                path_facts.push(f);
                            }
                        }
                    }
                    if let Some(mt) = mut_target {
                        if let Some(v) = cur_vars.get_mut(&mt) {
                            *v = None;
                        }
                    }
                    ok2
                }

                ExprKind::LetViewCall { callee, args, names, body: vbody, .. } => {
                    for a in args {
                        if !collect(cenv, a, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts) {
                            return false;
                        }
                    }
                    let mut mut_targets: Vec<String> = Vec::new();
                    if let Some((_, FnCalleeDecl::Fn(vfn))) = cenv.this.env.lookup_fn(callee) {
                        if let Some((in_params, _, _)) = vfn.view_sig() {
                            for (p, a) in in_params.iter().zip(args.iter()) {
                                if p.mode == Mode::Mut {
                                    if let Some(pk) = expr_to_place_key(a) {
                                        mut_targets.push(pk.root().to_string());
                                    }
                                }
                            }
                        }
                    }
                    for mt in &mut_targets {
                        if let Some(v) = cur_vars.get_mut(mt) {
                            *v = None;
                        }
                    }
                    let mut im2 = immut.clone();
                    let mut shad2 = shadowed_names.clone();
                    let mut saved: Vec<(String, Option<Option<Ix>>)> = Vec::new();
                    for n in names {
                        im2.remove(n);
                        shad2.insert(n.clone());
                        saved.push((n.clone(), cur_vars.remove(n)));
                    }
                    let mut pf2 = path_facts.clone();
                    let pf_start = pf2.len();
                    let ok = collect(cenv, vbody, shadowed_unnamed, &im2, used_names, &shad2, cur_vars, &mut pf2);
                    for (k, prev) in saved.into_iter().rev() {
                        match prev {
                            Some(val) => {
                                cur_vars.insert(k, val);
                            }
                            None => {
                                cur_vars.remove(&k);
                            }
                        }
                    }
                    if ok && *vbody.ty_ref() != Type::Never && pf2.len() > pf_start {
                        let name_set: HashSet<String> = names.iter().cloned().collect();
                        for f in pf2.into_iter().skip(pf_start) {
                            if !f.mentions_any(&name_set) {
                                path_facts.push(f);
                            }
                        }
                    }
                    for mt in &mut_targets {
                        if let Some(v) = cur_vars.get_mut(mt) {
                            *v = None;
                        }
                    }
                    ok
                }

                ExprKind::ViewJoin { view_body, cont_body, .. } => {
                    collect(cenv, view_body, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                        && collect(cenv, cont_body, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                }

                ExprKind::Handle { body: hbody, clauses } => {
                    let (hmv, hma) = collect_mutated_vars_expr(hbody, cenv.this.env);
                    let mut hvars = cur_vars.clone();
                    let mut hpf = path_facts.clone();
                    if !collect(cenv, hbody, shadowed_unnamed, immut, used_names, shadowed_names, &mut hvars, &mut hpf) {
                        return false;
                    }
                    let mut all_mv = hmv.clone();
                    let mut all_ma = hma;
                    for c in clauses {
                        let (cmv, cma) = collect_mutated_vars_expr(&c.body, cenv.this.env);
                        if cma {
                            all_ma = true;
                        } else {
                            all_mv.extend(cmv);
                        }
                        let mut im2 = immut.clone();
                        let mut shad2 = shadowed_names.clone();
                        let mut cvars = cur_vars.clone();
                        havoc_cur_vars(&mut cvars, &hmv, hma);
                        for v in &c.vars {
                            im2.remove(v);
                            shad2.insert(v.clone());
                            cvars.remove(v);
                        }
                        let mut cpf = path_facts.clone();
                        if !collect(cenv, &c.body, shadowed_unnamed, &im2, used_names, &shad2, &mut cvars, &mut cpf) {
                            return false;
                        }
                    }
                    havoc_cur_vars(cur_vars, &all_mv, all_ma);
                    true
                }

                ExprKind::Defer { cleanup, body: dbody } => {
                    let (cmv, cma) = collect_mutated_vars_expr(cleanup, cenv.this.env);
                    let (bmv, bma) = collect_mutated_vars_expr(dbody, cenv.this.env);
                    if !collect(cenv, dbody, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts) {
                        return false;
                    }
                    let mut cvars = cur_vars.clone();
                    havoc_cur_vars(&mut cvars, &bmv, bma);
                    let mut cpf = path_facts.clone();
                    if !collect(cenv, cleanup, shadowed_unnamed, immut, used_names, shadowed_names, &mut cvars, &mut cpf) {
                        return false;
                    }
                    havoc_cur_vars(cur_vars, &cmv, cma);
                    true
                }

                ExprKind::Lambda { .. } => true,

                ExprKind::Call { callee, args, .. } => {
                    for a in args {
                        if !collect(cenv, a, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts) {
                            return false;
                        }
                    }
                    match callee {
                        Callee::TopLevel(_) => {
                            let (cmv, cma) = collect_mutated_vars_expr(e, cenv.this.env);
                            havoc_cur_vars(cur_vars, &cmv, cma);
                        }
                        Callee::Local(_) => {
                            havoc_cur_vars(cur_vars, &HashSet::new(), true);
                        }
                    }
                    true
                }

                ExprKind::TailCall { args, .. } => {
                    for a in args {
                        if !collect(cenv, a, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts) {
                            return false;
                        }
                    }
                    let (cmv, cma) = collect_mutated_vars_expr(e, cenv.this.env);
                    havoc_cur_vars(cur_vars, &cmv, cma);
                    true
                }

                ExprKind::Dispatch { index, args, .. } => {
                    if !collect(cenv, index, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts) {
                        return false;
                    }
                    for a in args {
                        if !collect(cenv, a, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts) {
                            return false;
                        }
                    }
                    let (cmv, cma) = collect_mutated_vars_expr(e, cenv.this.env);
                    havoc_cur_vars(cur_vars, &cmv, cma);
                    true
                }

                ExprKind::Perform { args, .. } => {
                    for a in args {
                        if !collect(cenv, a, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts) {
                            return false;
                        }
                    }
                    havoc_cur_vars(cur_vars, &HashSet::new(), true);
                    true
                }

                ExprKind::Unsafe(inner) => {
                    let ok = collect(cenv, inner, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts);
                    havoc_cur_vars(cur_vars, &HashSet::new(), true);
                    ok
                }

                ExprKind::StructMake { field_exprs: args, .. }
                | ExprKind::UnionMake { field_exprs: args, .. }
                | ExprKind::ArrayMake(args)
                | ExprKind::ViewYield { args, .. }
                | ExprKind::ActorSpawn { inits: args, .. } => args.iter().all(|a| {
                    collect(cenv, a, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                }),

                ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
                    collect(cenv, actor, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                        && args.iter().all(|a| {
                            collect(cenv, a, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                        })
                }
                ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
                    collect(cenv, actor, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                        && timeout.as_deref().map_or(true, |t| {
                            collect(cenv, t, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                        })
                        && collect(cenv, fallback, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                        && args.iter().all(|a| {
                            collect(cenv, a, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                        })
                }

                ExprKind::Field { target: inner, .. }
                | ExprKind::ArrayRepeat { val: inner, .. }
                | ExprKind::Break { expr: inner, .. }
                | ExprKind::Return(inner)
                | ExprKind::WithArena { body: inner, .. }
                | ExprKind::WithEpoch(inner)
                | ExprKind::TlsSet { val: inner, .. } => {
                    collect(cenv, inner, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                }

                ExprKind::SetField { target: a, val: b, .. }
                | ExprKind::ArrayRef { target: a, index: b }
                | ExprKind::SliceRef { target: a, index: b } => {
                    collect(cenv, a, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                        && collect(cenv, b, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                }

                ExprKind::ArraySet { target, index, val }
                | ExprKind::SliceSet { target, index, val } => {
                    collect(cenv, target, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                        && collect(cenv, index, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                        && collect(cenv, val, shadowed_unnamed, immut, used_names, shadowed_names, cur_vars, path_facts)
                }
            }
        }

        let mut cenv = CollectEnv {
            this: self,
            target_label: loop_label,
            tracked: &tracked,
            loop_var_set: &loop_var_set,
            changing_syms: &changing_syms,
            tracked_header_syms: &tracked_header_syms,
            tracked_var_tys: &tracked_var_tys,
            recurs: Vec::new(),
            candidates,
            node_budget: MAX_NODES,
            phi_counter: 0,
        };
        let init_shadowed = HashSet::new();
        let mut init_pf = Vec::new();
        if !collect(
            &mut cenv,
            body,
            false,
            &body_ctx.immut_vars,
            &init_used_names,
            &init_shadowed,
            &mut init_cur_vars,
            &mut init_pf,
        ) {
            return Vec::new();
        }
        let recurs = cenv.recurs;
        let candidates = cenv.candidates;
        if candidates.is_empty() || recurs.is_empty() {
            return Vec::new();
        }

        // Entry filter: single batched Tier-1 check on `entry_ctx.facts`.
        let mut entry_subst: HashMap<String, Ix> = HashMap::new();
        let mut entry_missing: HashSet<String> = HashSet::new();
        for tv in &tracked {
            match &tv.init_ix {
                Some(ix) => {
                    entry_subst.insert(tv.header_sym.clone(), ix.clone());
                }
                None => {
                    entry_missing.insert(tv.header_sym.clone());
                }
            }
        }
        let mut eligible: Vec<(Ip, Ip)> = Vec::new();
        for c in candidates {
            let mut vs = HashSet::new();
            c.collect_vars(&mut vs);
            if !vs.iter().any(|v| entry_missing.contains(v)) {
                let goal = c.subst_ix(&entry_subst);
                eligible.push((c, goal));
            }
        }
        let entry_goals: Vec<Ip> = eligible.iter().map(|(_, g)| g.clone()).collect();
        let entry_ok = tier1_filter_proven(&entry_ctx.facts, &entry_goals);
        let mut active: Vec<Ip> = eligible
            .into_iter()
            .zip(entry_ok)
            .filter_map(|((c, _), ok)| if ok { Some(c) } else { None })
            .collect();

        // Houdini fixed point: 1 batched Tier-1 Interval+DBM check per `recur` per round.
        loop {
            if active.is_empty() {
                break;
            }
            let prev_len = active.len();
            let mut keep = vec![true; active.len()];
            let active_vars: Vec<HashSet<String>> = active
                .iter()
                .map(|c| {
                    let mut vs = HashSet::new();
                    c.collect_vars(&mut vs);
                    vs
                })
                .collect();
            for (r_facts, r_args) in &recurs {
                let mut check_indices: Vec<usize> = Vec::new();
                let mut check_goals: Vec<Ip> = Vec::new();
                for (ci, c) in active.iter().enumerate() {
                    if !keep[ci] {
                        continue;
                    }
                    let vs = &active_vars[ci];
                    let mut r_subst: HashMap<String, Ix> = HashMap::new();
                    let mut ok_args = true;
                    for (slot_i, tv) in tracked.iter().enumerate() {
                        if vs.contains(&tv.header_sym) {
                            match &r_args[slot_i] {
                                Some(ix) => {
                                    r_subst.insert(tv.header_sym.clone(), ix.clone());
                                }
                                None => {
                                    ok_args = false;
                                    break;
                                }
                            }
                        }
                    }
                    if !ok_args {
                        keep[ci] = false;
                    } else {
                        check_indices.push(ci);
                        check_goals.push(c.subst_ix(&r_subst));
                    }
                }
                if !check_goals.is_empty() {
                    let mut facts =
                        Vec::with_capacity(body_ctx.facts.len() + active.len() + r_facts.len());
                    facts.extend(body_ctx.facts.iter().cloned());
                    facts.extend(active.iter().cloned());
                    facts.extend(r_facts.iter().cloned());
                    let res = tier1_filter_proven(&facts, &check_goals);
                    for (ci, ok) in check_indices.into_iter().zip(res) {
                        if !ok {
                            keep[ci] = false;
                        }
                    }
                }
            }
            let mut next_active = Vec::with_capacity(active.len());
            for (c, k) in active.into_iter().zip(keep) {
                if k {
                    next_active.push(c);
                }
            }
            active = next_active;
            if active.len() == prev_len {
                break;
            }
        }
        active
    }
}

fn init_param_maps(ghosts: &[KGhost], params: &[KParam]) -> (ScopeMap<(u32, bool)>, ScopeMap<(u32, bool)>) {
    let mut vars = ScopeMap::new();
    let mut immut = ScopeMap::new();
    for g in ghosts {
        if let Type::Int(w, s) = g.ty {
            vars.insert(g.name.clone(), (w, s));
            immut.insert(g.name.clone(), (w, s));
        }
    }
    for p in params {
        if p.mode != Mode::Mut {
            if let Type::Int(w, s) = p.ty {
                vars.insert(p.name.clone(), (w, s));
                immut.insert(p.name.clone(), (w, s));
            }
        }
    }
    (vars, immut)
}

/// Pass 4 entrypoint: collect proof obligations and audit records for the module.
pub fn collect_obligations_module(m: &ParsedModule, env: &CheckEnv<'_>) -> (Vec<Obligation>, Vec<AuditEntry>) {
    let mut gen = OblGen::new(env);

    if m.has_unsafe_import {
        gen.emit_audit(
            "unsafe-module",
            format!("module `{}` imports bedrock/unsafe", m.mod_path),
            &Loc::unknown(),
        );
    }

    for s in &m.structs {
        if s.send {
            gen.emit_audit(
                "unsafe-send",
                format!("struct `{}` marked #:send (trusted sendable across actors)", s.name),
                &s.loc,
            );
        }
    }

    let empty_s = HashMap::new();
    let empty_t = HashMap::new();

    // Check struct invariants inside `define-const` and `define-static`/`define-thread-local` initializers.
    for c in &m.consts {
        let mut ctx = OblCtx {
            fn_name: format!("const:{}", c.name).into(),
            vars: ScopeMap::new(),
            immut_vars: ScopeMap::new(),
            mut_ssa: ScopeMap::new(),
            escaped_vars: HashSet::new(),
            var_tys: ScopeMap::new(),
            struct_places: HashMap::new(),
            view_place_aliases: HashMap::new(),
            facts: Vec::new(),
            loop_stack: Rc::default(),
            fn_ensures: Rc::default(),
            view_out_params: None,
            ret_ty: Some(c.ty.clone()),
        };
        gen.walk_expr(&c.init, &mut ctx, &[]);
    }

    for g in &m.globals {
        let mut ctx = OblCtx {
            fn_name: format!("global:{}", g.name).into(),
            vars: ScopeMap::new(),
            immut_vars: ScopeMap::new(),
            mut_ssa: ScopeMap::new(),
            escaped_vars: HashSet::new(),
            var_tys: ScopeMap::new(),
            struct_places: HashMap::new(),
            view_place_aliases: HashMap::new(),
            facts: Vec::new(),
            loop_stack: Rc::default(),
            fn_ensures: Rc::default(),
            view_out_params: None,
            ret_ty: Some(g.ty.clone()),
        };
        if let Some(ref init) = g.init {
            gen.walk_expr(init, &mut ctx, &[]);
        } else {
            let mut vis = HashSet::new();
            gen.emit_zero_init_struct_invariants(&mut ctx, &g.ty, &g.name, &g.loc, &mut vis);
        }
    }

    for f in &m.fns {
        let (vars, immut_vars) = init_param_maps(&f.ghosts, &f.params);
        let var_tys: ScopeMap<Type> = f
            .params
            .iter()
            .map(|p| (p.name.clone(), p.ty.clone()))
            .collect();
        let view_out_params = f.view_sig().map(|(_, out_ps, _)| out_ps.to_vec());
        let mut ctx = OblCtx {
            fn_name: f.name.as_str().into(),
            vars,
            immut_vars,
            mut_ssa: ScopeMap::new(),
            escaped_vars: HashSet::new(),
            var_tys,
            struct_places: HashMap::new(),
            view_place_aliases: HashMap::new(),
            facts: Vec::new(),
            loop_stack: Rc::default(),
            fn_ensures: Rc::default(),
            view_out_params: view_out_params.clone(),
            ret_ty: Some(f.ret_ty.clone()),
        };
        let empty_pb = HashMap::new();
        for req in &f.requires {
            let mut ef = Vec::new();
            let resolved = gen.resolve_ip_with_bindings(&mut ctx, req, &empty_s, &empty_pb, &mut ef);
            ctx.facts.extend(ef);
            ctx.facts.push(gen.fold_const_ip_sizeof(&resolved));
        }
        // Snapshot `Ix::Field` on non-Mut input params in `f.ensures` at entry so they
        // refer to entry values and remain immune to body mutations or shadowing.
        let mut defer_roots: HashSet<String> = HashSet::new();
        if let Some(ref out_ps) = view_out_params {
            for op in out_ps {
                defer_roots.insert(op.name.clone());
            }
        } else {
            defer_roots.insert("result".to_string());
        }
        for p in &f.params {
            if p.mode == Mode::Mut {
                defer_roots.insert(p.name.clone());
            }
        }
        let resolved_ensures: Vec<Ip> = f
            .ensures
            .iter()
            .map(|ens| gen.resolve_ip_except(&mut ctx, ens, &defer_roots))
            .collect();
        ctx.fn_ensures = Rc::new(resolved_ensures.clone());
        let tail_check_ensures: &[Ip] = if view_out_params.is_some() {
            &[]
        } else {
            &resolved_ensures
        };
        gen.walk_expr(&f.body, &mut ctx, tail_check_ensures);
        if *f.body.ty_ref() != Type::Never {
            gen.flush_all_dirty(&mut ctx, &f.body.loc);
        }
        gen.emit_type_slice_agreement(
            &ctx,
            f.body.ty_ref(),
            &f.ret_ty,
            &format!("slice length agreement for return of `{}`", f.name),
            &f.body.loc,
            &empty_s,
            &empty_t,
            &[],
        );
    }

    for ex in &m.exports_c {
        for p in &ex.params {
            if let Type::Slice(_, len_ix) = &p.ty {
                gen.emit_audit(
                    "export-c-slice",
                    format!(
                        "export-c `{}` parameter `{}` ({:?} {}): assumes C caller passes valid non-overlapping memory for length `{}`",
                        ex.name, p.name, p.mode, p.ty, len_ix
                    ),
                    &ex.loc,
                );
            }
            let mut inv_structs = Vec::new();
            gen.type_invariant_structs(&p.ty, &mut HashSet::new(), &mut inv_structs);
            if !inv_structs.is_empty() {
                gen.emit_audit(
                    "export-c-invariant",
                    format!(
                        "export-c `{}` parameter `{}` ({:?} {}): assumes C caller upholds struct #:invariant on [{}]",
                        ex.name,
                        p.name,
                        p.mode,
                        p.ty,
                        inv_structs.join(", ")
                    ),
                    &ex.loc,
                );
            }
        }
        let (vars, immut_vars) = init_param_maps(&[], &ex.params);
        let var_tys: ScopeMap<Type> = ex
            .params
            .iter()
            .map(|p| (p.name.clone(), p.ty.clone()))
            .collect();
        let mut ctx = OblCtx {
            fn_name: ex.name.as_str().into(),
            vars,
            immut_vars,
            mut_ssa: ScopeMap::new(),
            escaped_vars: HashSet::new(),
            var_tys,
            struct_places: HashMap::new(),
            view_place_aliases: HashMap::new(),
            facts: Vec::new(),
            loop_stack: Rc::default(),
            fn_ensures: Rc::default(),
            view_out_params: None,
            ret_ty: Some(ex.ret_ty.clone()),
        };
        gen.walk_expr(&ex.body, &mut ctx, &[]);
        if *ex.body.ty_ref() != Type::Never {
            gen.flush_all_dirty(&mut ctx, &ex.body.loc);
        }
        gen.emit_type_slice_agreement(
            &ctx,
            ex.body.ty_ref(),
            &ex.ret_ty,
            &format!("slice length agreement for return of `{}`", ex.name),
            &ex.body.loc,
            &empty_s,
            &empty_t,
            &[],
        );
    }

    for t in &m.tests {
        let params: &[KParam] = t
            .prop_param
            .as_ref()
            .map(std::slice::from_ref)
            .unwrap_or(&[]);
        let (vars, immut_vars) = init_param_maps(&[], params);
        let var_tys: ScopeMap<Type> = params
            .iter()
            .map(|p| (p.name.clone(), p.ty.clone()))
            .collect();
        let mut ctx = OblCtx {
            fn_name: t.unit_name().as_str().into(),
            vars,
            immut_vars,
            mut_ssa: ScopeMap::new(),
            escaped_vars: HashSet::new(),
            var_tys,
            struct_places: HashMap::new(),
            view_place_aliases: HashMap::new(),
            facts: Vec::new(),
            loop_stack: Rc::default(),
            fn_ensures: Rc::default(),
            view_out_params: None,
            ret_ty: None,
        };
        gen.walk_expr(&t.body, &mut ctx, &[]);
        if *t.body.ty_ref() != Type::Never {
            gen.flush_all_dirty(&mut ctx, &t.body.loc);
        }
    }

    for imp in &m.imports_c {
        let eff_str = if imp.effects.is_empty() {
            String::new()
        } else {
            let names: Vec<&str> = imp.effects.iter().map(|e| e.name.as_str()).collect();
            let non_susp = imp.effects.iter().any(|e| !e.is_suspend());
            format!(
                " [effects: {}{}]",
                names.join(", "),
                if non_susp { " (FFI taint; not intercepted by handle)" } else { "" }
            )
        };
        let pstr: Vec<String> = imp
            .params
            .iter()
            .map(|p| format!("{}:{:?} {}", p.name, p.mode, p.ty))
            .collect();
        gen.emit_audit(
            "import-c",
            format!(
                "trusted import-c `{}` (C symbol `{}`): ({}) -> {}{}",
                imp.name,
                imp.c_name,
                pstr.join(", "),
                imp.ret_ty,
                eff_str
            ),
            &imp.loc,
        );
        let mut inv_structs = Vec::new();
        gen.type_invariant_structs(&imp.ret_ty, &mut HashSet::new(), &mut inv_structs);
        for p in &imp.params {
            if p.mode == Mode::Mut {
                gen.type_invariant_structs(&p.ty, &mut HashSet::new(), &mut inv_structs);
            }
        }
        if !inv_structs.is_empty() {
            gen.emit_audit(
                "import-c-invariant",
                format!(
                    "trusted import-c `{}` assumes C returns/writes valid struct #:invariant on [{}]",
                    imp.name,
                    inv_structs.join(", ")
                ),
                &imp.loc,
            );
        }
    }

    for a in &m.actors {
        for h in &a.handlers {
            let (vars, immut_vars) = init_param_maps(&[], &h.params);
            let var_tys: ScopeMap<Type> = h
                .params
                .iter()
                .map(|p| (p.name.clone(), p.ty.clone()))
                .collect();
            let mut ctx = OblCtx {
                fn_name: format!("{}.{}", a.name, h.msg_name).into(),
                vars,
                immut_vars,
                mut_ssa: ScopeMap::new(),
                escaped_vars: HashSet::new(),
                var_tys,
                struct_places: HashMap::new(),
                view_place_aliases: HashMap::new(),
                facts: Vec::new(),
                loop_stack: Rc::default(),
                fn_ensures: Rc::default(),
                view_out_params: None,
                ret_ty: Some(h.ret_ty.clone()),
            };
            gen.walk_expr(&h.body, &mut ctx, &[]);
            if *h.body.ty_ref() != Type::Never {
                gen.flush_all_dirty(&mut ctx, &h.body.loc);
            }
            gen.emit_type_slice_agreement(
                &ctx,
                h.body.ty_ref(),
                &h.ret_ty,
                &format!("slice length agreement for return of actor handler `{}.{}`", a.name, h.msg_name),
                &h.body.loc,
                &empty_s,
                &empty_t,
                &[],
            );
        }
    }

    (gen.obls, gen.audits)
}
