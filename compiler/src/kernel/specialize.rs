//! Whole-Program Specializer for `#lang bedrock`.
//!
//! Starting from all `export-c` (and actor handler) entrypoints:
//!   1. Specializes generic functions (`#:forall`) on concrete type arguments.
//!   2. Erases ghost indices (`#:ghost` / `ghost_args`).
//!   3. Lifts second-class closures (`Lambda`) and `#:call` effect handlers with
//!      deterministic capture threading, abort retagging (Rule 4), and alpha-canonical dedup.
//!   4. Specializes `#:drop` functions for all concrete struct instantiations.
//!   5. Computes transitive abort effects via fixed-point and prunes dead abort clauses.
//!   6. Verifies `with-epoch` cannot transitively reach `Suspend`.
//!   7. Resolves `sizeof` in deferred obligations for the build target's `ptr_size` and
//!      discharges them via in-process `libz3`.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::rc::Rc;

use crate::kernel::ast::*;
use crate::kernel::layout::{LayoutCache, LayoutEnv};
use crate::kernel::persist::ScopeMap;
use crate::kernel::smt::{discharge_obligations, SmtStats};
use crate::sexpr::Loc;
use crate::sha256::sha256_hex;

#[derive(Clone, Debug)]
pub struct SpecFn {
    pub name: String,
    pub is_export: bool,
    pub is_lifted_callable: bool,
    pub params: Vec<KParam>,
    pub ret_ty: Type,
    pub abort_effects: Vec<KRef>,
    pub body: Expr,
    pub loc: Loc,
    pub attrs: FnAttrs,
    pub requires: Vec<Ip>,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct SpecDispatchTable {
    pub name: String,
    pub cc: CallConv,
    pub entries: Vec<String>,
    pub params: Vec<KParam>,
    pub ret_ty: Type,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct SpecProg {
    pub structs: HashMap<KRef, DStruct>,
    pub unions: HashMap<KRef, DUnion>,
    pub consts: HashMap<KRef, DConst>,
    pub globals: HashMap<KRef, DGlobal>,
    pub dispatch_tables: Vec<SpecDispatchTable>,
    pub imports_c: Vec<DImportC>,
    pub fns: Vec<SpecFn>,
    pub exports_c: Vec<DExportC>,
    pub actors: Vec<DActor>,
    pub audits: Vec<AuditEntry>,
    pub effects: HashMap<KRef, DEffect>,
}

#[derive(Clone, Debug)]
struct ClosureBinding {
    lifted_fn_name: String,
    cap_params: Vec<KParam>,
    cap_arg_exprs: Vec<Expr>,
}

#[derive(Clone, Debug)]
struct HandlerBinding {
    lifted_fn_name: String,
    cap_params: Vec<KParam>,
    cap_arg_exprs: Vec<Expr>,
}

/// Deduplicate identical `(var_name, mode, ty)` captures across a set of
/// `#:call` handlers threaded into a specialized function or dispatch table.
///
/// Preserves exact parameter mode and type while collapsing duplicate captures
/// of the same outer variable across multiple handlers of a `handle` block
/// into a single parameter/argument slot.
fn dedup_handler_captures(
    handler_map: &BTreeMap<KRef, HandlerBinding>,
) -> (Vec<KParam>, Vec<Expr>, Vec<Vec<usize>>, usize) {
    let mut dedup_params: Vec<KParam> = Vec::new();
    let mut dedup_args: Vec<Expr> = Vec::new();
    let mut cap_sharing: Vec<Vec<usize>> = Vec::with_capacity(handler_map.len());
    // Merge identical `(var_name, is_by_ptr, ty)` captures; if one handler captures
    // by `Mut` and another by `Ref`, upgrade the shared slot to `Mut` (both pass
    // a pointer in LLVM, avoiding duplicate aliasing capture parameters).
    let mut seen: HashMap<(String, bool, Type), usize> = HashMap::new();
    let mut total_caps: usize = 0;
    for hb in handler_map.values() {
        let mut slots = Vec::with_capacity(hb.cap_params.len());
        total_caps += hb.cap_params.len();
        for (cp, arg) in hb.cap_params.iter().zip(hb.cap_arg_exprs.iter()) {
            let slot = if let ExprKind::Var { name, top_ref: None } = &arg.kind {
                let is_ptr = matches!(cp.mode, Mode::Ref | Mode::Mut);
                let key = (name.clone(), is_ptr, cp.ty.clone());
                if let Some(&idx) = seen.get(&key) {
                    if cp.mode == Mode::Mut {
                        dedup_params[idx].mode = Mode::Mut;
                    }
                    idx
                } else {
                    let idx = dedup_params.len();
                    dedup_params.push(cp.clone());
                    dedup_args.push(arg.clone());
                    seen.insert(key, idx);
                    idx
                }
            } else {
                let idx = dedup_params.len();
                dedup_params.push(cp.clone());
                dedup_args.push(arg.clone());
                idx
            };
            slots.push(slot);
        }
        cap_sharing.push(slots);
    }
    (dedup_params, dedup_args, cap_sharing, total_caps)
}

fn format_cap_sharing(cap_sharing: &[Vec<usize>]) -> String {
    let mut out = String::new();
    for (i, slots) in cap_sharing.iter().enumerate() {
        if i > 0 {
            out.push(';');
        }
        for (j, s) in slots.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            out.push_str(&s.to_string());
        }
    }
    out
}

pub fn mangle_type_key(ty: &Type) -> String {
    let s = format!("{}", ty);
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect()
}

pub fn mangle_drop_fn_name(base_name: &str, targs: &[Type]) -> String {
    if targs.is_empty() {
        base_name.to_string()
    } else {
        let parts: Vec<String> = targs.iter().map(mangle_type_key).collect();
        format!("{}__drop__{}", base_name, parts.join("__"))
    }
}

fn ref_sort_key(r: &KRef) -> String {
    format!("{}:{}", r.mod_path.as_deref().unwrap_or(""), r.name)
}

fn format_type_qualified(ty: &Type) -> String {
    let mut out = String::new();
    fn go(ty: &Type, out: &mut String) {
        match ty {
            Type::Int(w, s) => out.push_str(&format!("{}{}", if *s { "i" } else { "u" }, w)),
            Type::Bool => out.push_str("bool"),
            Type::F64 => out.push_str("f64"),
            Type::Unit => out.push_str("Unit"),
            Type::Never => out.push_str("Never"),
            Type::Var(v) => out.push_str(&format!("Var({})", v)),
            Type::Array(e, n) => {
                out.push_str("Array(");
                go(e, out);
                out.push_str(&format!(",{})", n));
            }
            Type::Simd(e, n) => {
                out.push_str("Simd(");
                go(e, out);
                out.push_str(&format!(",{})", n));
            }
            Type::Slice(e, len) => {
                out.push_str("Slice(");
                go(e, out);
                out.push_str(&format!(",{})", len));
            }
            Type::Struct(r, args) => {
                out.push_str(&format!("Struct({}", ref_sort_key(r)));
                for a in args {
                    out.push(',');
                    go(a, out);
                }
                out.push(')');
            }
            Type::Union(r, args) => {
                out.push_str(&format!("Union({}", ref_sort_key(r)));
                for a in args {
                    out.push(',');
                    go(a, out);
                }
                out.push(')');
            }
            Type::Ptr(e) => {
                out.push_str("Ptr(");
                go(e, out);
                out.push(')');
            }
            Type::Box(e) => {
                out.push_str("Box(");
                go(e, out);
                out.push(')');
            }
            Type::Shared(e) => {
                out.push_str("Shared(");
                go(e, out);
                out.push(')');
            }
            Type::Arena(r) => out.push_str(&format!("Arena({})", r)),
            Type::In(r, e) => {
                out.push_str(&format!("In({},", r));
                go(e, out);
                out.push(')');
            }
            Type::AtomicU64 => out.push_str("AtomicU64"),
            Type::AtomicPtr(e) => {
                out.push_str("AtomicPtr(");
                go(e, out);
                out.push(')');
            }
            Type::MaybeUninit(e) => {
                out.push_str("MaybeUninit(");
                go(e, out);
                out.push(')');
            }
            Type::Ref(e) => {
                out.push_str("Ref(");
                go(e, out);
                out.push(')');
            }
            Type::Mut(e) => {
                out.push_str("Mut(");
                go(e, out);
                out.push(')');
            }
            Type::Actor(r) => out.push_str(&format!("Actor({})", ref_sort_key(r))),
            Type::Fn(ps, r, qual) => {
                out.push_str("Fn");
                if qual.no_suspend {
                    out.push_str("NS");
                }
                if qual.send {
                    out.push_str("S");
                }
                if qual.static_cap {
                    out.push_str("St");
                }
                out.push('(');
                for p in ps {
                    out.push_str(&format!("{:?}:", p.mode));
                    go(&p.ty, out);
                    out.push(',');
                }
                out.push_str("->");
                go(r, out);
                out.push(')');
            }
            Type::CFn(ps, r) => {
                out.push_str("CFn(");
                for p in ps {
                    go(p, out);
                    out.push(',');
                }
                out.push_str("->");
                go(r, out);
                out.push(')');
            }
        }
    }
    go(ty, &mut out);
    out
}

fn flatten_ip_conjuncts(ips: &[Ip], out: &mut Vec<Ip>) {
    for ip in ips {
        match ip {
            Ip::And(ps) => flatten_ip_conjuncts(ps, out),
            Ip::Bool(true) => {}
            other => out.push(other.clone()),
        }
    }
}

#[allow(dead_code)]
fn parse_max_spec_env() -> (Option<usize>, bool) {
    let Ok(raw) = std::env::var("BEDROCK_MAX_SPECIALIZATIONS") else {
        return (None, false);
    };
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return (None, false);
    }
    if matches!(s.as_str(), "unlimited" | "none" | "0") {
        return (None, true);
    }
    match s.parse::<usize>() {
        Ok(n) if n > 0 => (Some(n), false),
        _ => (None, false),
    }
}

fn parse_max_total_spec_env() -> Option<usize> {
    std::env::var("BEDROCK_MAX_TOTAL_SPECIALIZATIONS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
}

fn resolve_ref_key<V>(
    r: &KRef,
    cur_mod: Option<&str>,
    by_ref: &HashMap<KRef, V>,
    by_name: &HashMap<String, KRef>,
) -> KRef {
    if r.mod_path.is_some() {
        if by_ref.contains_key(r) {
            return r.clone();
        }
        if let Some(k) = by_name.get(r.name.as_str()) {
            return k.clone();
        }
        return r.clone();
    }
    if let Some(mp) = cur_mod {
        let cand = KRef::qualified(mp, &r.name);
        if by_ref.contains_key(&cand) {
            return cand;
        }
    }
    let loc_cand = KRef::local(&r.name);
    if by_ref.contains_key(&loc_cand) {
        return loc_cand;
    }
    if let Some(k) = by_name.get(r.name.as_str()) {
        return k.clone();
    }
    if let Some(mp) = cur_mod {
        KRef::qualified(mp, &r.name)
    } else {
        r.clone()
    }
}

// ============================================================================
// Alpha-renaming, subexpr mapping, free variables, sizeof resolution
// ============================================================================

fn rename_vars_in_view(v: &ViewExpr, ren: &HashMap<String, String>) -> ViewExpr {
    match v {
        ViewExpr::Field(t, f) => ViewExpr::Field(Box::new(rename_vars_in_expr(t, ren)), f.clone()),
        ViewExpr::SliceAt(t, i) => ViewExpr::SliceAt(
            Box::new(rename_vars_in_expr(t, ren)),
            Box::new(rename_vars_in_expr(i, ren)),
        ),
        ViewExpr::SubSlice(t, s, l) => ViewExpr::SubSlice(
            Box::new(rename_vars_in_expr(t, ren)),
            Box::new(rename_vars_in_expr(s, ren)),
            Box::new(rename_vars_in_expr(l, ren)),
        ),
        ViewExpr::SplitAt(t, k) => ViewExpr::SplitAt(
            Box::new(rename_vars_in_expr(t, ren)),
            Box::new(rename_vars_in_expr(k, ren)),
        ),
        ViewExpr::ArraySlice(t) => ViewExpr::ArraySlice(Box::new(rename_vars_in_expr(t, ren))),
        ViewExpr::BoxDeref(t) => ViewExpr::BoxDeref(Box::new(rename_vars_in_expr(t, ren))),
        ViewExpr::SharedDeref(t) => ViewExpr::SharedDeref(Box::new(rename_vars_in_expr(t, ren))),
        ViewExpr::InDeref(t) => ViewExpr::InDeref(Box::new(rename_vars_in_expr(t, ren))),
        ViewExpr::MaybeUninitDeref(t) => {
            ViewExpr::MaybeUninitDeref(Box::new(rename_vars_in_expr(t, ren)))
        }
        ViewExpr::StaticRef(r) => ViewExpr::StaticRef(r.clone()),
        ViewExpr::SliceLit(bs) => ViewExpr::SliceLit(bs.clone()),
        ViewExpr::Alias(t) => ViewExpr::Alias(Box::new(rename_vars_in_expr(t, ren))),
    }
}

fn rename_drop(d: &KDrop, ren: &HashMap<String, String>) -> KDrop {
    KDrop {
        var_name: ren.get(&d.var_name).cloned().unwrap_or_else(|| d.var_name.clone()),
        ty: d.ty.clone(),
        loc: d.loc.clone(),
    }
}

fn rename_vars_in_ix(ix: &Ix, ren: &HashMap<String, String>) -> Ix {
    match ix {
        Ix::Var(name, w, s) => Ix::Var(
            ren.get(name).cloned().unwrap_or_else(|| name.clone()),
            *w,
            *s,
        ),
        Ix::Field(f) => Ix::field(
            ren.get(&f.root).cloned().unwrap_or_else(|| f.root.clone()),
            f.fields.clone(),
            f.width,
            f.signed,
        ),
        Ix::BinOp(op, l, r, w) => Ix::BinOp(
            *op,
            Box::new(rename_vars_in_ix(l, ren)),
            Box::new(rename_vars_in_ix(r, ren)),
            *w,
        ),
        Ix::UnOp(op, a, w) => Ix::UnOp(*op, Box::new(rename_vars_in_ix(a, ren)), *w),
        Ix::Cast(op, a, fw, tw) => {
            Ix::Cast(*op, Box::new(rename_vars_in_ix(a, ren)), *fw, *tw)
        }
        Ix::Lit(_, _) | Ix::SizeOf(_) => ix.clone(),
    }
}

fn rename_vars_in_ip(ip: &Ip, ren: &HashMap<String, String>) -> Ip {
    match ip {
        Ip::Bool(b) => Ip::Bool(*b),
        Ip::Cmp(op, l, r, s) => Ip::Cmp(
            *op,
            rename_vars_in_ix(l, ren),
            rename_vars_in_ix(r, ren),
            *s,
        ),
        Ip::And(ps) => Ip::And(ps.iter().map(|p| rename_vars_in_ip(p, ren)).collect()),
        Ip::Or(ps) => Ip::Or(ps.iter().map(|p| rename_vars_in_ip(p, ren)).collect()),
        Ip::Not(p) => Ip::Not(Box::new(rename_vars_in_ip(p, ren))),
        Ip::NoOvf(op, l, r, w, s) => Ip::NoOvf(
            *op,
            rename_vars_in_ix(l, ren),
            rename_vars_in_ix(r, ren),
            *w,
            *s,
        ),
    }
}

fn rename_vars_in_expr(e: &Expr, ren: &HashMap<String, String>) -> Expr {
    if ren.is_empty() {
        return e.clone();
    }
    let kind = match &e.kind {
        ExprKind::Var { name, top_ref: None } => ExprKind::Var {
            name: ren.get(name).cloned().unwrap_or_else(|| name.clone()),
            top_ref: None,
        },
        ExprKind::Assert(ip) => ExprKind::Assert(rename_vars_in_ip(ip, ren)),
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
        | ExprKind::CfnRef { .. } => e.kind.clone(),
        ExprKind::TlsSet { global_ref, val } => ExprKind::TlsSet {
            global_ref: global_ref.clone(),
            val: Box::new(rename_vars_in_expr(val, ren)),
        },
        ExprKind::Let { bindings, kind, body, drops } => {
            if matches!(kind, LetKind::Sequential | LetKind::Var) {
                let mut r = ren.clone();
                let mut bs2 = Vec::with_capacity(bindings.len());
                for b in bindings {
                    let init2 = rename_vars_in_expr(&b.init, &r);
                    r.remove(&b.name);
                    bs2.push(LetBinding {
                        name: b.name.clone(),
                        mode: b.mode,
                        ty_ann: b.ty_ann.clone(),
                        init: init2,
                    });
                }
                ExprKind::Let {
                    bindings: bs2,
                    kind: *kind,
                    body: Box::new(rename_vars_in_expr(body, &r)),
                    drops: drops.iter().map(|d| rename_drop(d, &r)).collect(),
                }
            } else {
                let bs2: Vec<LetBinding> = bindings
                    .iter()
                    .map(|b| LetBinding {
                        name: b.name.clone(),
                        mode: b.mode,
                        ty_ann: b.ty_ann.clone(),
                        init: rename_vars_in_expr(&b.init, ren),
                    })
                    .collect();
                let mut r = ren.clone();
                for b in bindings {
                    r.remove(&b.name);
                }
                ExprKind::Let {
                    bindings: bs2,
                    kind: *kind,
                    body: Box::new(rename_vars_in_expr(body, &r)),
                    drops: drops.iter().map(|d| rename_drop(d, &r)).collect(),
                }
            }
        }
        ExprKind::If { cond, then_br, else_br } => ExprKind::If {
            cond: Box::new(rename_vars_in_expr(cond, ren)),
            then_br: Box::new(rename_vars_in_expr(then_br, ren)),
            else_br: Box::new(rename_vars_in_expr(else_br, ren)),
        },
        ExprKind::Begin(es) => ExprKind::Begin(es.iter().map(|x| rename_vars_in_expr(x, ren)).collect()),
        ExprKind::Call { callee, type_args, ghost_args, args } => {
            let callee2 = match callee {
                Callee::Local(n) => Callee::Local(ren.get(n).cloned().unwrap_or_else(|| n.clone())),
                Callee::TopLevel(r) => Callee::TopLevel(r.clone()),
            };
            ExprKind::Call {
                callee: callee2,
                type_args: type_args.clone(),
                ghost_args: ghost_args.clone(),
                args: args.iter().map(|a| rename_vars_in_expr(a, ren)).collect(),
            }
        }
        ExprKind::TailCall { callee, type_args, args } => ExprKind::TailCall {
            callee: callee.clone(),
            type_args: type_args.clone(),
            args: args.iter().map(|a| rename_vars_in_expr(a, ren)).collect(),
        },
        ExprKind::Dispatch { table, index, args, tail } => ExprKind::Dispatch {
            table: table.clone(),
            index: Box::new(rename_vars_in_expr(index, ren)),
            args: args.iter().map(|a| rename_vars_in_expr(a, ren)).collect(),
            tail: *tail,
        },
        ExprKind::Prim { op, type_arg, order, args } => ExprKind::Prim {
            op: op.clone(),
            type_arg: type_arg.clone(),
            order: order.clone(),
            args: args.iter().map(|a| rename_vars_in_expr(a, ren)).collect(),
        },
        ExprKind::Lambda { params, body, captures } => {
            let mut r = ren.clone();
            for p in params {
                r.remove(&p.name);
            }
            let caps2 = captures
                .iter()
                .map(|c| KParam {
                    name: ren.get(&c.name).cloned().unwrap_or_else(|| c.name.clone()),
                    mode: c.mode,
                    ty: c.ty.clone(),
                    scoped_to: None,
                })
                .collect();
            ExprKind::Lambda {
                params: params.clone(),
                body: Box::new(rename_vars_in_expr(body, &r)),
                captures: caps2,
            }
        }
        ExprKind::StructMake { struct_ref, type_args, field_exprs, union_field } => ExprKind::StructMake {
            struct_ref: struct_ref.clone(),
            type_args: type_args.clone(),
            field_exprs: field_exprs.iter().map(|x| rename_vars_in_expr(x, ren)).collect(),
            union_field: union_field.clone(),
        },
        ExprKind::DestructStruct { struct_ref, type_args, fields, field_types, target, body, drops } => {
            let mut r = ren.clone();
            for f in fields {
                r.remove(f);
            }
            ExprKind::DestructStruct {
                struct_ref: struct_ref.clone(),
                type_args: type_args.clone(),
                fields: fields.clone(),
                field_types: field_types.clone(),
                target: Box::new(rename_vars_in_expr(target, ren)),
                body: Box::new(rename_vars_in_expr(body, &r)),
                drops: drops.iter().map(|d| rename_drop(d, &r)).collect(),
            }
        }
        ExprKind::Field { target, field_name } => ExprKind::Field {
            target: Box::new(rename_vars_in_expr(target, ren)),
            field_name: field_name.clone(),
        },
        ExprKind::SetField { target, field_name, val, return_old } => ExprKind::SetField {
            target: Box::new(rename_vars_in_expr(target, ren)),
            field_name: field_name.clone(),
            val: Box::new(rename_vars_in_expr(val, ren)),
            return_old: *return_old,
        },
        ExprKind::ArrayMake(es) => ExprKind::ArrayMake(es.iter().map(|x| rename_vars_in_expr(x, ren)).collect()),
        ExprKind::ArrayRepeat { val, count } => ExprKind::ArrayRepeat {
            val: Box::new(rename_vars_in_expr(val, ren)),
            count: *count,
        },
        ExprKind::ArrayRef { target, index } => ExprKind::ArrayRef {
            target: Box::new(rename_vars_in_expr(target, ren)),
            index: Box::new(rename_vars_in_expr(index, ren)),
        },
        ExprKind::ArraySet { target, index, val } => ExprKind::ArraySet {
            target: Box::new(rename_vars_in_expr(target, ren)),
            index: Box::new(rename_vars_in_expr(index, ren)),
            val: Box::new(rename_vars_in_expr(val, ren)),
        },
        ExprKind::SliceRef { target, index } => ExprKind::SliceRef {
            target: Box::new(rename_vars_in_expr(target, ren)),
            index: Box::new(rename_vars_in_expr(index, ren)),
        },
        ExprKind::SliceSet { target, index, val } => ExprKind::SliceSet {
            target: Box::new(rename_vars_in_expr(target, ren)),
            index: Box::new(rename_vars_in_expr(index, ren)),
            val: Box::new(rename_vars_in_expr(val, ren)),
        },
        ExprKind::UnionMake { union_ref, type_args, tag, field_exprs } => ExprKind::UnionMake {
            union_ref: union_ref.clone(),
            type_args: type_args.clone(),
            tag: tag.clone(),
            field_exprs: field_exprs.iter().map(|x| rename_vars_in_expr(x, ren)).collect(),
        },
        ExprKind::Match { target, target_mode, arms } => ExprKind::Match {
            target: Box::new(rename_vars_in_expr(target, ren)),
            target_mode: *target_mode,
            arms: arms
                .iter()
                .map(|arm| {
                    let mut r = ren.clone();
                    for v in &arm.vars {
                        r.remove(v);
                    }
                    MatchArm {
                        tag: arm.tag.clone(),
                        vars: arm.vars.clone(),
                        var_modes: arm.var_modes.clone(),
                        var_types: arm.var_types.clone(),
                        body: rename_vars_in_expr(&arm.body, &r),
                        drops: arm.drops.iter().map(|d| rename_drop(d, &r)).collect(),
                        loc: arm.loc.clone(),
                    }
                })
                .collect(),
        },
        ExprKind::Switch { target, arms, default } => ExprKind::Switch {
            target: Box::new(rename_vars_in_expr(target, ren)),
            arms: arms
                .iter()
                .map(|arm| SwitchArm {
                    keys: arm.keys.clone(),
                    body: rename_vars_in_expr(&arm.body, ren),
                    loc: arm.loc.clone(),
                })
                .collect(),
            default: Box::new(rename_vars_in_expr(default, ren)),
        },
        ExprKind::LetView { is_mut, names, view, body } => {
            let mut r = ren.clone();
            for n in names {
                r.remove(n);
            }
            ExprKind::LetView {
                is_mut: *is_mut,
                names: names.clone(),
                view: rename_vars_in_view(view, ren),
                body: Box::new(rename_vars_in_expr(body, &r)),
            }
        }
        ExprKind::LetViewCall {
            callee,
            type_args,
            args,
            names,
            var_modes,
            var_types,
            body,
            drops,
        } => {
            let mut r = ren.clone();
            for n in names {
                r.remove(n);
            }
            ExprKind::LetViewCall {
                callee: callee.clone(),
                type_args: type_args.clone(),
                args: args.iter().map(|a| rename_vars_in_expr(a, ren)).collect(),
                names: names.clone(),
                var_modes: var_modes.clone(),
                var_types: var_types.clone(),
                body: Box::new(rename_vars_in_expr(body, &r)),
                drops: drops.iter().map(|d| rename_drop(d, &r)).collect(),
            }
        }
        ExprKind::ViewJoin {
            label,
            view_body,
            names,
            var_modes,
            var_types,
            cont_body,
        } => {
            let mut r = ren.clone();
            for n in names {
                r.remove(n);
            }
            ExprKind::ViewJoin {
                label: label.clone(),
                view_body: Box::new(rename_vars_in_expr(view_body, ren)),
                names: names.clone(),
                var_modes: var_modes.clone(),
                var_types: var_types.clone(),
                cont_body: Box::new(rename_vars_in_expr(cont_body, &r)),
            }
        }
        ExprKind::ViewYield { label, args, arg_modes } => ExprKind::ViewYield {
            label: label.clone(),
            args: args.iter().map(|a| rename_vars_in_expr(a, ren)).collect(),
            arg_modes: arg_modes.clone(),
        },
        ExprKind::ForIndex { var, bound, body } => {
            let mut r = ren.clone();
            r.remove(var);
            ExprKind::ForIndex {
                var: var.clone(),
                bound: Box::new(rename_vars_in_expr(bound, ren)),
                body: Box::new(rename_vars_in_expr(body, &r)),
            }
        }
        ExprKind::Loop { label, bindings, invariant, decreases, body } => {
            let bs2: Vec<LetBinding> = bindings
                .iter()
                .map(|b| LetBinding {
                    name: b.name.clone(),
                    mode: b.mode,
                    ty_ann: b.ty_ann.clone(),
                    init: rename_vars_in_expr(&b.init, ren),
                })
                .collect();
            let mut r = ren.clone();
            for b in bindings {
                r.remove(&b.name);
            }
            ExprKind::Loop {
                label: label.clone(),
                bindings: bs2,
                invariant: invariant.as_ref().map(|inv| rename_vars_in_ip(inv, &r)),
                decreases: decreases.as_ref().map(|dec| rename_vars_in_ix(dec, &r)),
                body: Box::new(rename_vars_in_expr(body, &r)),
            }
        }
        ExprKind::Recur { label, args } => ExprKind::Recur {
            label: label.clone(),
            args: args.iter().map(|a| rename_vars_in_expr(a, ren)).collect(),
        },
        ExprKind::Break { label, expr } => ExprKind::Break {
            label: label.clone(),
            expr: Box::new(rename_vars_in_expr(expr, ren)),
        },
        ExprKind::Return(ex) => ExprKind::Return(Box::new(rename_vars_in_expr(ex, ren))),
        ExprKind::Perform { eff_ref, args } => ExprKind::Perform {
            eff_ref: eff_ref.clone(),
            args: args.iter().map(|a| rename_vars_in_expr(a, ren)).collect(),
        },
        ExprKind::Handle { body, clauses } => ExprKind::Handle {
            body: Box::new(rename_vars_in_expr(body, ren)),
            clauses: clauses
                .iter()
                .map(|cl| {
                    let mut r = ren.clone();
                    for v in &cl.vars {
                        r.remove(v);
                    }
                    let caps2 = cl
                        .captures
                        .iter()
                        .map(|c| KParam {
                            name: ren.get(&c.name).cloned().unwrap_or_else(|| c.name.clone()),
                            mode: c.mode,
                            ty: c.ty.clone(),
                            scoped_to: None,
                        })
                        .collect();
                    HandleClause {
                        eff_ref: cl.eff_ref.clone(),
                        vars: cl.vars.clone(),
                        body: rename_vars_in_expr(&cl.body, &r),
                        captures: caps2,
                        loc: cl.loc.clone(),
                    }
                })
                .collect(),
        },
        ExprKind::Defer { cleanup, body } => ExprKind::Defer {
            cleanup: Box::new(rename_vars_in_expr(cleanup, ren)),
            body: Box::new(rename_vars_in_expr(body, ren)),
        },
        ExprKind::Unsafe(b) => ExprKind::Unsafe(Box::new(rename_vars_in_expr(b, ren))),
        ExprKind::WithArena { region, body } => {
            let mut r = ren.clone();
            r.remove(region);
            ExprKind::WithArena {
                region: region.clone(),
                body: Box::new(rename_vars_in_expr(body, &r)),
            }
        }
        ExprKind::WithEpoch(b) => ExprKind::WithEpoch(Box::new(rename_vars_in_expr(b, ren))),
        ExprKind::ActorSpawn { actor_ref, inits } => ExprKind::ActorSpawn {
            actor_ref: actor_ref.clone(),
            inits: inits.iter().map(|x| rename_vars_in_expr(x, ren)).collect(),
        },
        ExprKind::ActorSend { actor, msg, args } => ExprKind::ActorSend {
            actor: Box::new(rename_vars_in_expr(actor, ren)),
            msg: msg.clone(),
            args: args.iter().map(|x| rename_vars_in_expr(x, ren)).collect(),
        },
        ExprKind::ActorAsk { actor, msg, args } => ExprKind::ActorAsk {
            actor: Box::new(rename_vars_in_expr(actor, ren)),
            msg: msg.clone(),
            args: args.iter().map(|x| rename_vars_in_expr(x, ren)).collect(),
        },
        ExprKind::ActorAskOr { actor, msg, args, timeout, fallback } => ExprKind::ActorAskOr {
            actor: Box::new(rename_vars_in_expr(actor, ren)),
            msg: msg.clone(),
            args: args.iter().map(|x| rename_vars_in_expr(x, ren)).collect(),
            timeout: timeout.as_ref().map(|t| Box::new(rename_vars_in_expr(t, ren))),
            fallback: Box::new(rename_vars_in_expr(fallback, ren)),
        },
    };
    Expr::new(kind, e.ty.clone(), e.loc.clone())
}

fn free_vars_ordered(e: &Expr, bound: &HashSet<String>) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut acc: Vec<String> = Vec::new();
    fn walk_view(v: &ViewExpr, bnd: &HashSet<String>, seen: &mut HashSet<String>, acc: &mut Vec<String>) {
        match v {
            ViewExpr::Field(t, _)
            | ViewExpr::ArraySlice(t)
            | ViewExpr::BoxDeref(t)
            | ViewExpr::SharedDeref(t)
            | ViewExpr::InDeref(t)
            | ViewExpr::MaybeUninitDeref(t)
            | ViewExpr::Alias(t) => walk(t, bnd, seen, acc),
            ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => {}
            ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
                walk(t, bnd, seen, acc);
                walk(i, bnd, seen, acc);
            }
            ViewExpr::SubSlice(t, s, l) => {
                walk(t, bnd, seen, acc);
                walk(s, bnd, seen, acc);
                walk(l, bnd, seen, acc);
            }
        }
    }
    fn walk(e: &Expr, bnd: &HashSet<String>, seen: &mut HashSet<String>, acc: &mut Vec<String>) {
        match &e.kind {
            ExprKind::Var { name, top_ref: None } => {
                if !bnd.contains(name) && seen.insert(name.clone()) {
                    acc.push(name.clone());
                }
            }
            ExprKind::Var { top_ref: Some(_), .. }
            | ExprKind::Int(_)
            | ExprKind::Float(_)
            | ExprKind::Bool(_)
            | ExprKind::Unit
            | ExprKind::Assert(_)
            | ExprKind::SizeOf(_)
            | ExprKind::StructMakeNamed { .. }
            | ExprKind::RichMatch { .. } | ExprKind::LetElse { .. } | ExprKind::Try(_) | ExprKind::TryOr { .. }
            | ExprKind::StaticRef { .. }
            | ExprKind::TlsGet { .. }
            | ExprKind::CfnRef { .. } => {}
            ExprKind::TlsSet { val, .. } => walk(val, bnd, seen, acc),
            ExprKind::Let { bindings, kind, body, .. } => {
                let mut b2 = bnd.clone();
                if matches!(kind, LetKind::Sequential | LetKind::Var) {
                    for b in bindings {
                        walk(&b.init, &b2, seen, acc);
                        b2.insert(b.name.clone());
                    }
                } else {
                    for b in bindings {
                        walk(&b.init, bnd, seen, acc);
                    }
                    for b in bindings {
                        b2.insert(b.name.clone());
                    }
                }
                walk(body, &b2, seen, acc);
            }
            ExprKind::If { cond, then_br, else_br } => {
                walk(cond, bnd, seen, acc);
                walk(then_br, bnd, seen, acc);
                walk(else_br, bnd, seen, acc);
            }
            ExprKind::Begin(es) | ExprKind::ArrayMake(es) => {
                for x in es {
                    walk(x, bnd, seen, acc);
                }
            }
            ExprKind::Call { args, .. }
            | ExprKind::Prim { args, .. }
            | ExprKind::Recur { args, .. }
            | ExprKind::Perform { args, .. }
            | ExprKind::StructMake { field_exprs: args, .. }
            | ExprKind::UnionMake { field_exprs: args, .. }
            | ExprKind::ActorSpawn { inits: args, .. } => {
                for a in args {
                    walk(a, bnd, seen, acc);
                }
            }
            ExprKind::Lambda { params, body, .. } => {
                let mut b2 = bnd.clone();
                for p in params {
                    b2.insert(p.name.clone());
                }
                walk(body, &b2, seen, acc);
            }
            ExprKind::Field { target, .. }
            | ExprKind::ArrayRepeat { val: target, .. }
            | ExprKind::Break { expr: target, .. }
            | ExprKind::Return(target)
            | ExprKind::Unsafe(target)
            | ExprKind::WithEpoch(target) => walk(target, bnd, seen, acc),
            ExprKind::SetField { target, val, .. } => {
                walk(target, bnd, seen, acc);
                walk(val, bnd, seen, acc);
            }
            ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
                walk(target, bnd, seen, acc);
                walk(index, bnd, seen, acc);
            }
            ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
                walk(target, bnd, seen, acc);
                walk(index, bnd, seen, acc);
                walk(val, bnd, seen, acc);
            }
            ExprKind::Match { target, arms, .. } => {
                walk(target, bnd, seen, acc);
                for arm in arms {
                    let mut b2 = bnd.clone();
                    for v in &arm.vars {
                        b2.insert(v.clone());
                    }
                    walk(&arm.body, &b2, seen, acc);
                }
            }
            ExprKind::DestructStruct { fields, target, body, .. } => {
                walk(target, bnd, seen, acc);
                let mut b2 = bnd.clone();
                for f in fields {
                    b2.insert(f.clone());
                }
                walk(body, &b2, seen, acc);
            }
            ExprKind::Switch { target, arms, default } => {
                walk(target, bnd, seen, acc);
                for arm in arms {
                    walk(&arm.body, bnd, seen, acc);
                }
                walk(default, bnd, seen, acc);
            }
            ExprKind::TailCall { args, .. } => {
                for a in args {
                    walk(a, bnd, seen, acc);
                }
            }
            ExprKind::Dispatch { index, args, .. } => {
                walk(index, bnd, seen, acc);
                for a in args {
                    walk(a, bnd, seen, acc);
                }
            }
            ExprKind::LetView { names, view, body, .. } => {
                walk_view(view, bnd, seen, acc);
                let mut b2 = bnd.clone();
                for n in names {
                    b2.insert(n.clone());
                }
                walk(body, &b2, seen, acc);
            }
            ExprKind::LetViewCall { args, names, body, .. } => {
                for a in args {
                    walk(a, bnd, seen, acc);
                }
                let mut b2 = bnd.clone();
                for n in names {
                    b2.insert(n.clone());
                }
                walk(body, &b2, seen, acc);
            }
            ExprKind::ViewJoin { view_body, names, cont_body, .. } => {
                walk(view_body, bnd, seen, acc);
                let mut b2 = bnd.clone();
                for n in names {
                    b2.insert(n.clone());
                }
                walk(cont_body, &b2, seen, acc);
            }
            ExprKind::ViewYield { args, .. } => {
                for a in args {
                    walk(a, bnd, seen, acc);
                }
            }
            ExprKind::ForIndex { var, bound, body } => {
                walk(bound, bnd, seen, acc);
                let mut b2 = bnd.clone();
                b2.insert(var.clone());
                walk(body, &b2, seen, acc);
            }
            ExprKind::Loop { bindings, body, .. } => {
                for b in bindings {
                    walk(&b.init, bnd, seen, acc);
                }
                let mut b2 = bnd.clone();
                for b in bindings {
                    b2.insert(b.name.clone());
                }
                walk(body, &b2, seen, acc);
            }
            ExprKind::Handle { body, clauses } => {
                walk(body, bnd, seen, acc);
                for cl in clauses {
                    let mut b2 = bnd.clone();
                    for v in &cl.vars {
                        b2.insert(v.clone());
                    }
                    walk(&cl.body, &b2, seen, acc);
                }
            }
            ExprKind::Defer { cleanup, body } => {
                walk(cleanup, bnd, seen, acc);
                walk(body, bnd, seen, acc);
            }
            ExprKind::WithArena { region, body } => {
                let mut b2 = bnd.clone();
                b2.insert(region.clone());
                walk(body, &b2, seen, acc);
            }
            ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
                walk(actor, bnd, seen, acc);
                for x in args {
                    walk(x, bnd, seen, acc);
                }
            }
            ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
                walk(actor, bnd, seen, acc);
                if let Some(t) = timeout {
                    walk(t, bnd, seen, acc);
                }
                walk(fallback, bnd, seen, acc);
                for x in args {
                    walk(x, bnd, seen, acc);
                }
            }
        }
    }
    walk(e, bound, &mut seen, &mut acc);
    acc
}

fn resolve_ix_sizeof(ix: &Ix, layout: &LayoutEnv<'_>) -> Result<Ix, String> {
    match ix {
        Ix::SizeOf(ty) => Ok(Ix::Lit(layout.type_size(ty)? as i128, 64)),
        Ix::BinOp(op, l, r, w) => Ok(Ix::BinOp(
            *op,
            Box::new(resolve_ix_sizeof(l, layout)?),
            Box::new(resolve_ix_sizeof(r, layout)?),
            *w,
        )),
        Ix::UnOp(op, a, w) => Ok(Ix::UnOp(*op, Box::new(resolve_ix_sizeof(a, layout)?), *w)),
        Ix::Cast(op, a, fw, tw) => Ok(Ix::Cast(
            *op,
            Box::new(resolve_ix_sizeof(a, layout)?),
            *fw,
            *tw,
        )),
        _ => Ok(ix.clone()),
    }
}

fn resolve_ip_sizeof(ip: &Ip, layout: &LayoutEnv<'_>) -> Result<Ip, String> {
    match ip {
        Ip::Bool(v) => Ok(Ip::Bool(*v)),
        Ip::Cmp(op, l, r, s) => Ok(Ip::Cmp(
            *op,
            resolve_ix_sizeof(l, layout)?,
            resolve_ix_sizeof(r, layout)?,
            *s,
        )),
        Ip::And(ps) => Ok(Ip::And(
            ps.iter()
                .map(|p| resolve_ip_sizeof(p, layout))
                .collect::<Result<_, _>>()?,
        )),
        Ip::Or(ps) => Ok(Ip::Or(
            ps.iter()
                .map(|p| resolve_ip_sizeof(p, layout))
                .collect::<Result<_, _>>()?,
        )),
        Ip::Not(p) => Ok(Ip::Not(Box::new(resolve_ip_sizeof(p, layout)?))),
        Ip::NoOvf(op, l, r, w, s) => Ok(Ip::NoOvf(
            *op,
            resolve_ix_sizeof(l, layout)?,
            resolve_ix_sizeof(r, layout)?,
            *w,
            *s,
        )),
    }
}

fn unify_type_var(pat: &Type, conc: &Type, env: &mut HashMap<String, Type>) {
    match (pat, conc) {
        (Type::Var(v), c) => {
            env.entry(v.clone()).or_insert_with(|| c.clone());
        }
        (Type::Array(pe, _), Type::Array(ce, _))
        | (Type::Simd(pe, _), Type::Simd(ce, _))
        | (Type::Slice(pe, _), Type::Slice(ce, _))
        | (Type::Ptr(pe), Type::Ptr(ce))
        | (Type::Box(pe), Type::Box(ce))
        | (Type::Shared(pe), Type::Shared(ce))
        | (Type::In(_, pe), Type::In(_, ce))
        | (Type::AtomicPtr(pe), Type::AtomicPtr(ce))
        | (Type::MaybeUninit(pe), Type::MaybeUninit(ce))
        | (Type::Ref(pe), Type::Ref(ce))
        | (Type::Mut(pe), Type::Mut(ce))
        | (Type::Mut(pe), Type::Ref(ce)) => unify_type_var(pe, ce, env),
        (Type::Struct(_, pas), Type::Struct(_, cas))
        | (Type::Union(_, pas), Type::Union(_, cas)) => {
            for (p, c) in pas.iter().zip(cas.iter()) {
                unify_type_var(p, c, env);
            }
        }
        _ => {}
    }
}

// ============================================================================
// Main Specializer State
// ============================================================================

/// Interns abort-effect refs (user effects and the synthetic retags made per lifted closure)
/// so abort sets hold small integers instead of path-qualified strings.
#[derive(Default)]
struct AbortIds {
    by_ref: HashMap<KRef, u32>,
    refs: Vec<KRef>,
}

impl AbortIds {
    fn id(&mut self, r: &KRef) -> u32 {
        if let Some(&id) = self.by_ref.get(r) {
            return id;
        }
        let id = self.refs.len() as u32;
        self.refs.push(r.clone());
        self.by_ref.insert(r.clone(), id);
        id
    }
}

/// A sorted set of `AbortIds` ids with O(1) `clone`; the storage is shared until modified.
#[derive(Clone, Debug, Default)]
struct AbortSet(Option<Rc<Vec<u32>>>);

impl AbortSet {
    fn ids(&self) -> &[u32] {
        self.0.as_deref().map_or(&[], |v| v.as_slice())
    }

    fn len(&self) -> usize {
        self.ids().len()
    }

    fn contains(&self, id: u32) -> bool {
        self.ids().binary_search(&id).is_ok()
    }

    fn insert(&mut self, id: u32) {
        if let Err(at) = self.ids().binary_search(&id) {
            Rc::make_mut(self.0.get_or_insert_with(Default::default)).insert(at, id);
        }
    }

    fn union(&mut self, other: &AbortSet) {
        let (a, b) = (self.ids(), other.ids());
        if b.is_empty() {
            return;
        }
        if a.is_empty() {
            *self = other.clone();
            return;
        }
        let mut merged = Vec::with_capacity(a.len() + b.len());
        let (mut i, mut j) = (0, 0);
        while i < a.len() && j < b.len() {
            let next = a[i].min(b[j]);
            i += usize::from(a[i] == next);
            j += usize::from(b[j] == next);
            merged.push(next);
        }
        merged.extend_from_slice(&a[i..]);
        merged.extend_from_slice(&b[j..]);
        if merged.len() != a.len() {
            self.0 = Some(Rc::new(merged));
        }
    }
}

struct ActiveFrame {
    spec_name: String,
    fn_ref: KRef,
    type_args: Vec<Type>,
    closure_key: Vec<(String, String)>,
    handler_key: Vec<(KRef, String)>,
    handler_sharing: Vec<Vec<usize>>,
    callee_active_retags: AbortSet,
    /// Sound static upper bound on `#:abort` effects this unfinished ancestor can
    /// raise (declared `#:abort` effects + passed closure/handler aborts + active
    /// retags), or `None` when any passed closure/handler itself lacks a known bound.
    abort_upper_bound: Option<AbortSet>,
}

struct Specializer<'a> {
    ptr_size: usize,
    checked: bool,

    struct_by_ref: HashMap<KRef, DStruct>,
    layout_cache: LayoutCache,
    struct_by_name: HashMap<String, KRef>,
    union_by_ref: HashMap<KRef, DUnion>,
    union_by_name: HashMap<String, KRef>,
    effect_by_ref: HashMap<KRef, DEffect>,
    effect_by_name: HashMap<String, KRef>,
    const_by_ref: HashMap<KRef, DConst>,
    const_by_name: HashMap<String, KRef>,
    global_by_ref: HashMap<KRef, DGlobal>,
    global_by_name: HashMap<String, KRef>,
    dispatch_table_by_ref: HashMap<KRef, (String, DDispatchTable)>,
    dispatch_table_by_name: HashMap<String, KRef>,
    fn_by_ref: HashMap<KRef, (&'a str, &'a DFn)>,
    fn_by_name: HashMap<String, KRef>,
    root_export_c_by_ref: HashMap<KRef, DExportC>,
    root_export_c_by_name: HashMap<String, KRef>,
    impc_by_ref: HashMap<KRef, (String, DImportC)>,
    impc_by_name: HashMap<String, KRef>,
    actor_by_ref: HashMap<KRef, (String, DActor)>,
    actor_by_name: HashMap<String, KRef>,
    deferred_by_fn: HashMap<(String, String), Vec<Obligation>>,

    abort_effect_refs: Vec<KRef>,
    abort_ids: RefCell<AbortIds>,
    all_abort_effects_set: AbortSet,
    fn_call_effs_cache: HashMap<KRef, HashSet<KRef>>,
    plain_name_counts: HashMap<String, usize>,

    used_names: HashSet<String>,
    synth_retag_set: AbortSet,
    spec_memo: HashMap<String, String>, // canonical spec-key string -> spec_fn_name
    callable_memo: HashMap<String, Vec<(String, Vec<(KRef, KRef)>)>>,
    spec_fn_may_abort_map: HashMap<String, AbortSet>,
    spec_fn_retags_map: HashMap<String, AbortSet>,
    spec_fns: Vec<SpecFn>,
    dispatch_table_memo: HashMap<String, String>,
    spec_dispatch_tables: Vec<SpecDispatchTable>,
    used_consts: HashMap<KRef, DConst>,
    used_globals: HashMap<KRef, DGlobal>,
    used_imports_c: HashMap<String, DImportC>,
    used_actors: HashMap<KRef, DActor>,
    instantiated_drop_types: HashSet<(KRef, Vec<Type>)>,
    registered_concrete_types: HashSet<Type>,
    updated_struct_drops: HashMap<KRef, String>,
    seen_deferred_keys: HashSet<(String, String, String)>,
    collected_deferred_obls: Vec<Obligation>,

    max_instances: Option<usize>,
    total_limit: Option<usize>,
    instance_counts: HashMap<KRef, usize>,
    instance_descs: HashMap<KRef, Vec<String>>,
    total_spec_count: usize,
    active_views: HashSet<KRef>,
    view_yield_stack: Vec<String>,
    view_inline_counter: usize,
}

impl<'a> Specializer<'a> {
    fn collect_deferred_for(
        &mut self,
        cur_mod: &str,
        obl_fn_name: &str,
        spec_name: &str,
        tenv: &HashMap<String, Type>,
    ) -> Result<(), String> {
        let key = (cur_mod.to_string(), obl_fn_name.to_string(), spec_name.to_string());
        if !self.seen_deferred_keys.insert(key) {
            return Ok(());
        }
        if let Some(def_obls) = self
            .deferred_by_fn
            .get(&(cur_mod.to_string(), obl_fn_name.to_string()))
            .cloned()
        {
            let mut resolved = Vec::with_capacity(def_obls.len());
            {
                let layout = self.layout();
                for obl in def_obls {
                    let facts2: Vec<Ip> = obl
                        .facts
                        .iter()
                        .map(|p| resolve_ip_sizeof(&p.subst_types(tenv), &layout))
                        .collect::<Result<_, _>>()?;
                    let goal2 = resolve_ip_sizeof(&obl.goal.subst_types(tenv), &layout)?;
                    let reason = if obl_fn_name == spec_name {
                        obl.reason
                    } else {
                        format!("{} (instantiated as {})", obl.reason, spec_name)
                    };
                    resolved.push(Obligation {
                        goal: goal2,
                        facts: facts2,
                        reason,
                        fn_name: spec_name.to_string(),
                        loc: obl.loc,
                        deferred: false,
                        outcome: ObligationOutcome::Pending,
                        canon_key: String::new(),
                        tier: ProofTier::Pending,
                        z3_ms: 0.0,
                    });
                }
            }
            self.collected_deferred_obls.extend(resolved);
        }
        Ok(())
    }
    fn resolve_global_ref(&self, gref: &KRef) -> Result<(KRef, DGlobal), String> {
        if let Some(g) = self.global_by_ref.get(gref) {
            return Ok((gref.clone(), g.clone()));
        }
        if let Some(cr) = self.global_by_name.get(gref.name.as_str()) {
            if let Some(g) = self.global_by_ref.get(cr) {
                return Ok((cr.clone(), g.clone()));
            }
        }
        Err(format!(
            "bedrock [specialize]: unknown global `{}`",
            gref.name
        ))
    }

    fn layout(&self) -> LayoutEnv<'_> {
        LayoutEnv {
            structs: (&self.struct_by_ref).into(),
            unions: (&self.union_by_ref).into(),
            ptr_size: self.ptr_size,
            cache: Some(&self.layout_cache),
        }
    }

    fn resolve_effect(&self, eff_ref: &KRef, cur_mod: &str) -> (KRef, Option<DEffect>) {
        let key = resolve_ref_key(eff_ref, Some(cur_mod), &self.effect_by_ref, &self.effect_by_name);
        let decl = self.effect_by_ref.get(&key).cloned();
        (key, decl)
    }

    fn content_named(&mut self, base: &str, key_str: &str, allow_plain: bool) -> String {
        if allow_plain && !self.used_names.contains(base) {
            self.used_names.insert(base.to_string());
            return base.to_string();
        }
        let h = &sha256_hex(key_str.as_bytes())[..12];
        let cand = format!("{}__h{}", base, h);
        if !self.used_names.contains(&cand) {
            self.used_names.insert(cand.clone());
            return cand;
        }
        let mut n = 2usize;
        loop {
            let c2 = format!("{}__h{}_{}", base, h, n);
            if !self.used_names.contains(&c2) {
                self.used_names.insert(c2.clone());
                return c2;
            }
            n += 1;
        }
    }

    fn make_callable_abort_ref(&mut self, orig_ref: &KRef, lifted_name: &str) -> KRef {
        let r = KRef {
            mod_path: orig_ref.mod_path.clone(),
            name: format!("{}__retag_{}", orig_ref.name, lifted_name).into(),
        };
        let id = self.abort_id(&r);
        self.synth_retag_set.insert(id);
        if let Some(orig_decl) = self.effect_by_ref.get(orig_ref).cloned() {
            self.effect_by_ref.insert(
                r.clone(),
                DEffect {
                    name: r.name.to_string(),
                    kind: EffectKind::Abort,
                    is_taint: false,
                    params: orig_decl.params,
                    ret_ty: Type::Never,
                    requires: orig_decl.requires,
                    loc: orig_decl.loc,
                },
            );
        }
        r
    }

    fn retag_aborts(&self, e: Expr, pairs: &[(KRef, KRef)], ty: &Type, loc: &Loc) -> Expr {
        if pairs.is_empty() {
            return e;
        }
        let mut clauses = Vec::with_capacity(pairs.len());
        for (from_ref, to_ref) in pairs {
            let params = self
                .effect_by_ref
                .get(from_ref)
                .map(|d| d.params.clone())
                .unwrap_or_default();
            let mut vars = Vec::with_capacity(params.len());
            let mut p_args = Vec::with_capacity(params.len());
            for (i, p) in params.iter().enumerate() {
                let vn = format!("__rt_{}", i);
                vars.push(vn.clone());
                p_args.push(Expr::new(
                    ExprKind::Var {
                        name: vn,
                        top_ref: None,
                    },
                    Some(p.ty.clone()),
                    loc.clone(),
                ));
            }
            clauses.push(HandleClause {
                eff_ref: from_ref.clone(),
                vars,
                body: Expr::new(
                    ExprKind::Perform {
                        eff_ref: to_ref.clone(),
                        args: p_args,
                    },
                    Some(Type::Never),
                    loc.clone(),
                ),
                captures: Vec::new(),
                loc: loc.clone(),
            });
        }
        Expr::new(
            ExprKind::Handle {
                body: Box::new(e),
                clauses,
            },
            Some(ty.clone()),
            loc.clone(),
        )
    }

    fn closure_boundary(&self, e: Expr, retags: &[(KRef, KRef)], ty: &Type, loc: &Loc) -> Expr {
        if retags.is_empty() {
            return e;
        }
        let mut seen: HashSet<(&KRef, &KRef)> = HashSet::new();
        let mut rev: Vec<(KRef, KRef)> = Vec::with_capacity(retags.len());
        for (a, b) in retags {
            if seen.insert((a, b)) {
                rev.push((b.clone(), a.clone()));
            }
        }
        self.retag_aborts(e, &rev, ty, loc)
    }

    fn abort_id(&self, r: &KRef) -> u32 {
        self.abort_ids.borrow_mut().id(r)
    }

    /// Abort effects that evaluating `e` may raise past `e` itself.
    fn expr_may_aborts(&self, e: &Expr, active_stack: &[Rc<ActiveFrame>], self_fn: Option<&str>) -> AbortSet {
        let mut out = AbortSet::default();
        self.add_may_aborts(e, active_stack, self_fn, &mut out);
        out
    }

    fn add_may_aborts(&self, e: &Expr, active_stack: &[Rc<ActiveFrame>], self_fn: Option<&str>, out: &mut AbortSet) {
        match &e.kind {
            ExprKind::Perform { eff_ref, args } => {
                if !eff_ref.is_suspend() {
                    out.insert(self.abort_id(eff_ref));
                }
                for a in args {
                    self.add_may_aborts(a, active_stack, self_fn, out);
                }
            }
            ExprKind::Handle { body, clauses } => {
                let raised = self.expr_may_aborts(body, active_stack, self_fn);
                let caught: Vec<u32> = clauses.iter().map(|c| self.abort_id(&c.eff_ref)).collect();
                for &r in raised.ids() {
                    if !caught.contains(&r) {
                        out.insert(r);
                    }
                }
                for (cl, &id) in clauses.iter().zip(&caught) {
                    if raised.contains(id) {
                        self.add_may_aborts(&cl.body, active_stack, self_fn, out);
                    }
                }
            }
            ExprKind::Call { callee, args, .. } => {
                if let Callee::Local(name) = callee {
                    if self_fn != Some(name.as_str()) && !self.used_imports_c.contains_key(name) {
                        if let Some(ab) = self.spec_fn_may_abort_map.get(name) {
                            out.union(ab);
                        } else if let Some(ub) = active_stack
                            .iter()
                            .find(|f| f.spec_name == *name)
                            .and_then(|f| f.abort_upper_bound.as_ref())
                        {
                            // Unfinished ancestor on active_stack with a sound static
                            // upper bound (declared #:abort effects + closure/handler
                            // aborts + active retags): avoids falsely poisoning pure
                            // recursive cycles with unrelated program-wide aborts.
                            out.union(ub);
                        } else {
                            // Unfinished ancestor without a tighter bound: over-approximate soundly
                            out.union(&self.all_abort_effects_set);
                            for f in active_stack {
                                out.union(&f.callee_active_retags);
                            }
                        }
                    }
                }
                for a in args {
                    self.add_may_aborts(a, active_stack, self_fn, out);
                }
            }
            ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
                for b in bindings {
                    self.add_may_aborts(&b.init, active_stack, self_fn, out);
                }
                self.add_may_aborts(body, active_stack, self_fn, out);
            }
            ExprKind::DestructStruct { target, body, .. } => {
                self.add_may_aborts(target, active_stack, self_fn, out);
                self.add_may_aborts(body, active_stack, self_fn, out);
            }
            ExprKind::If { cond, then_br, else_br } => {
                self.add_may_aborts(cond, active_stack, self_fn, out);
                self.add_may_aborts(then_br, active_stack, self_fn, out);
                self.add_may_aborts(else_br, active_stack, self_fn, out);
            }
            ExprKind::Begin(es)
            | ExprKind::ArrayMake(es)
            | ExprKind::Prim { args: es, .. }
            | ExprKind::Recur { args: es, .. }
            | ExprKind::StructMake { field_exprs: es, .. }
            | ExprKind::UnionMake { field_exprs: es, .. }
            | ExprKind::ActorSpawn { inits: es, .. } => {
                for x in es {
                    self.add_may_aborts(x, active_stack, self_fn, out);
                }
            }
            ExprKind::Field { target, .. }
            | ExprKind::ArrayRepeat { val: target, .. }
            | ExprKind::Break { expr: target, .. }
            | ExprKind::Return(target)
            | ExprKind::Unsafe(target)
            | ExprKind::WithArena { body: target, .. }
            | ExprKind::WithEpoch(target) => {
                self.add_may_aborts(target, active_stack, self_fn, out);
            }
            ExprKind::SetField { target, val, .. } => {
                self.add_may_aborts(target, active_stack, self_fn, out);
                self.add_may_aborts(val, active_stack, self_fn, out);
            }
            ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
                self.add_may_aborts(target, active_stack, self_fn, out);
                self.add_may_aborts(index, active_stack, self_fn, out);
            }
            ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
                self.add_may_aborts(target, active_stack, self_fn, out);
                self.add_may_aborts(index, active_stack, self_fn, out);
                self.add_may_aborts(val, active_stack, self_fn, out);
            }
            ExprKind::Match { target, arms, .. } => {
                self.add_may_aborts(target, active_stack, self_fn, out);
                for arm in arms {
                    self.add_may_aborts(&arm.body, active_stack, self_fn, out);
                }
            }
            ExprKind::Switch { target, arms, default } => {
                self.add_may_aborts(target, active_stack, self_fn, out);
                for arm in arms {
                    self.add_may_aborts(&arm.body, active_stack, self_fn, out);
                }
                self.add_may_aborts(default, active_stack, self_fn, out);
            }
            ExprKind::TailCall { args, .. } => {
                for a in args {
                    self.add_may_aborts(a, active_stack, self_fn, out);
                }
            }
            ExprKind::Dispatch { index, args, .. } => {
                self.add_may_aborts(index, active_stack, self_fn, out);
                for a in args {
                    self.add_may_aborts(a, active_stack, self_fn, out);
                }
            }
            ExprKind::LetView { view, body, .. } => {
                match view {
                    ViewExpr::Field(t, _)
                    | ViewExpr::ArraySlice(t)
                    | ViewExpr::BoxDeref(t)
                    | ViewExpr::SharedDeref(t)
                    | ViewExpr::InDeref(t)
                    | ViewExpr::MaybeUninitDeref(t)
                    | ViewExpr::Alias(t) => self.add_may_aborts(t, active_stack, self_fn, out),
                    ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => {}
                    ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
                        self.add_may_aborts(t, active_stack, self_fn, out);
                        self.add_may_aborts(i, active_stack, self_fn, out);
                    }
                    ViewExpr::SubSlice(t, s, l) => {
                        self.add_may_aborts(t, active_stack, self_fn, out);
                        self.add_may_aborts(s, active_stack, self_fn, out);
                        self.add_may_aborts(l, active_stack, self_fn, out);
                    }
                }
                self.add_may_aborts(body, active_stack, self_fn, out);
            }
            ExprKind::ViewJoin { view_body, cont_body, .. } => {
                self.add_may_aborts(view_body, active_stack, self_fn, out);
                self.add_may_aborts(cont_body, active_stack, self_fn, out);
            }
            ExprKind::ViewYield { args, .. } => {
                for a in args {
                    self.add_may_aborts(a, active_stack, self_fn, out);
                }
            }
            ExprKind::ForIndex { bound, body, .. } => {
                self.add_may_aborts(bound, active_stack, self_fn, out);
                self.add_may_aborts(body, active_stack, self_fn, out);
            }
            ExprKind::Defer { cleanup, body } => {
                self.add_may_aborts(cleanup, active_stack, self_fn, out);
                self.add_may_aborts(body, active_stack, self_fn, out);
            }
            ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
                self.add_may_aborts(actor, active_stack, self_fn, out);
                for a in args {
                    self.add_may_aborts(a, active_stack, self_fn, out);
                }
            }
            ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
                self.add_may_aborts(actor, active_stack, self_fn, out);
                if let Some(t) = timeout {
                    self.add_may_aborts(t, active_stack, self_fn, out);
                }
                self.add_may_aborts(fallback, active_stack, self_fn, out);
                for a in args {
                    self.add_may_aborts(a, active_stack, self_fn, out);
                }
            }
            _ => {}
        }
    }

    fn register_concrete_type(&mut self, ty: &Type, active_stack: &[Rc<ActiveFrame>]) -> Result<(), String> {
        let mut pending_drops: Vec<(KRef, Vec<Type>, KRef, KRef)> = Vec::new();
        self.walk_concrete_type(ty, &mut pending_drops)?;
        for (skey, targs, dfn, dfn_key) in pending_drops {
            let desired_name = if targs.is_empty() {
                None
            } else {
                Some(mangle_drop_fn_name(&dfn.name, &targs))
            };
            let spec_drop_name = self.specialize_fn(
                &dfn_key,
                &targs,
                &HashMap::new(),
                &BTreeMap::new(),
                active_stack,
                desired_name.as_deref(),
            )?;
            if targs.is_empty() {
                self.updated_struct_drops.insert(skey, spec_drop_name);
            }
        }
        Ok(())
    }

    fn walk_concrete_type(
        &mut self,
        ty: &Type,
        pending_drops: &mut Vec<(KRef, Vec<Type>, KRef, KRef)>,
    ) -> Result<(), String> {
        if !self.registered_concrete_types.insert(ty.clone()) {
            return Ok(());
        }
        match ty {
            Type::Struct(sref, targs) => {
                for a in targs {
                    self.walk_concrete_type(a, pending_drops)?;
                }
                let skey = resolve_ref_key(sref, None, &self.struct_by_ref, &self.struct_by_name);
                if let Some(sdecl) = self.struct_by_ref.get(&skey).cloned() {
                    let tenv: HashMap<String, Type> = sdecl
                        .forall
                        .iter()
                        .cloned()
                        .zip(targs.iter().cloned())
                        .collect();
                    for f in &sdecl.fields {
                        let fty = f.ty.subst_types(&tenv);
                        self.walk_concrete_type(&fty, pending_drops)?;
                    }
                    if let Some(dfn) = sdecl.drop_fn {
                        if self.instantiated_drop_types.insert((skey.clone(), targs.clone())) {
                            let dfn_key = resolve_ref_key(
                                &dfn,
                                skey.mod_path.as_deref(),
                                &self.fn_by_ref,
                                &self.fn_by_name,
                            );
                            if self.fn_by_ref.contains_key(&dfn_key) {
                                pending_drops.push((skey, targs.clone(), dfn, dfn_key));
                            }
                        }
                    }
                }
            }
            Type::Union(uref, targs) => {
                for a in targs {
                    self.walk_concrete_type(a, pending_drops)?;
                }
                let ukey = resolve_ref_key(uref, None, &self.union_by_ref, &self.union_by_name);
                if let Some(udecl) = self.union_by_ref.get(&ukey).cloned() {
                    let tenv: HashMap<String, Type> = udecl
                        .forall
                        .iter()
                        .cloned()
                        .zip(targs.iter().cloned())
                        .collect();
                    for v in &udecl.variants {
                        for f in &v.fields {
                            let fty = f.ty.subst_types(&tenv);
                            self.walk_concrete_type(&fty, pending_drops)?;
                        }
                    }
                }
            }
            Type::CFn(ps, r) => {
                for p in ps {
                    if !matches!(
                        p,
                        Type::Int(_, _) | Type::Bool | Type::F64 | Type::Ptr(_) | Type::CFn(_, _)
                    ) {
                        return Err(format!(
                            "bedrock [specialize]: instantiated CFn parameter type `{}` is not a C-ABI scalar, pointer, or CFn",
                            p
                        ));
                    }
                    self.walk_concrete_type(p, pending_drops)?;
                }
                if !matches!(
                    r.as_ref(),
                    Type::Unit
                        | Type::Int(_, _)
                        | Type::Bool
                        | Type::F64
                        | Type::Ptr(_)
                        | Type::CFn(_, _)
                ) {
                    return Err(format!(
                        "bedrock [specialize]: instantiated CFn return type `{}` is not Unit, a C-ABI scalar, pointer, or CFn",
                        r
                    ));
                }
                self.walk_concrete_type(r, pending_drops)?;
            }
            Type::Actor(aref) => {
                let akey = resolve_ref_key(aref, None, &self.actor_by_ref, &self.actor_by_name);
                if let Some((_, adecl)) = self.actor_by_ref.get(&akey).cloned() {
                    for f in &adecl.fields {
                        self.walk_concrete_type(&f.ty, pending_drops)?;
                    }
                }
            }
            Type::Array(e, _)
            | Type::Simd(e, _)
            | Type::Slice(e, _)
            | Type::Ptr(e)
            | Type::Box(e)
            | Type::Shared(e)
            | Type::In(_, e)
            | Type::AtomicPtr(e)
            | Type::MaybeUninit(e)
            | Type::Ref(e)
            | Type::Mut(e) => self.walk_concrete_type(e, pending_drops)?,
            _ => {}
        }
        Ok(())
    }

    fn infer_view_types(
        &self,
        v: &ViewExpr,
        is_mut: bool,
        cur_mod: &str,
        tenv: &HashMap<String, Type>,
    ) -> Result<Vec<(Mode, Type)>, String> {
        let mode = if is_mut { Mode::Mut } else { Mode::Ref };
        let unwrap_ref = |t: Type| -> Type {
            match t {
                Type::Ref(inner) | Type::Mut(inner) => *inner,
                other => other,
            }
        };
        match v {
            ViewExpr::Field(target, fname) => {
                let tty = unwrap_ref(target.ty_ref().subst_types(tenv));
                let Type::Struct(sref, targs) = tty else {
                    return Err(format!("bedrock [specialize]: field view on non-struct {}", tty));
                };
                let skey = resolve_ref_key(&sref, Some(cur_mod), &self.struct_by_ref, &self.struct_by_name);
                let sinfo = self.layout().struct_layout(&skey, &targs)?;
                let fty = sinfo.field_types.get(fname).cloned().ok_or_else(|| {
                    format!("bedrock [specialize]: unknown field {}", fname)
                })?;
                Ok(vec![(mode, fty)])
            }
            ViewExpr::SliceAt(target, _) => {
                let tty = unwrap_ref(target.ty_ref().subst_types(tenv));
                match tty {
                    Type::Slice(elem, _) | Type::Array(elem, _) => Ok(vec![(mode, *elem)]),
                    _ => Err(format!("bedrock [specialize]: slice-at on non-slice {}", tty)),
                }
            }
            ViewExpr::SubSlice(target, _, _) => {
                let tty = unwrap_ref(target.ty_ref().subst_types(tenv));
                match tty {
                    Type::Slice(elem, _) | Type::Array(elem, _) => {
                        Ok(vec![(mode, Type::Slice(elem, Box::new(Ix::Lit(0, 64))))])
                    }
                    _ => Err(format!("bedrock [specialize]: sub-slice on non-slice {}", tty)),
                }
            }
            ViewExpr::SplitAt(target, _) => {
                let tty = unwrap_ref(target.ty_ref().subst_types(tenv));
                match tty {
                    Type::Slice(elem, _) => {
                        let st = Type::Slice(elem, Box::new(Ix::Lit(0, 64)));
                        Ok(vec![(mode, st.clone()), (mode, st)])
                    }
                    _ => Err(format!("bedrock [specialize]: split-at on non-slice {}", tty)),
                }
            }
            ViewExpr::ArraySlice(target) => {
                let tty = unwrap_ref(target.ty_ref().subst_types(tenv));
                let Type::Array(elem, len) = tty else {
                    return Err(format!("bedrock [specialize]: array-slice on non-array {}", tty));
                };
                Ok(vec![(mode, Type::Slice(elem, Box::new(Ix::Lit(len as i128, 64))))])
            }
            ViewExpr::BoxDeref(target) => {
                let tty = unwrap_ref(target.ty_ref().subst_types(tenv));
                let Type::Box(elem) = tty else {
                    return Err(format!("bedrock [specialize]: box-deref on non-Box {}", tty));
                };
                Ok(vec![(mode, *elem)])
            }
            ViewExpr::SharedDeref(target) => {
                let tty = unwrap_ref(target.ty_ref().subst_types(tenv));
                let Type::Shared(elem) = tty else {
                    return Err(format!("bedrock [specialize]: shared-deref on non-Shared {}", tty));
                };
                Ok(vec![(Mode::Ref, *elem)])
            }
            ViewExpr::InDeref(target) => {
                let tty = unwrap_ref(target.ty_ref().subst_types(tenv));
                let Type::In(_, elem) = tty else {
                    return Err(format!("bedrock [specialize]: in-deref on non-In {}", tty));
                };
                Ok(vec![(mode, *elem)])
            }
            ViewExpr::MaybeUninitDeref(target) => {
                let tty = unwrap_ref(target.ty_ref().subst_types(tenv));
                let Type::MaybeUninit(elem) = tty else {
                    return Err(format!(
                        "bedrock [specialize]: maybe-uninit-deref on non-MaybeUninit {}",
                        tty
                    ));
                };
                Ok(vec![(mode, *elem)])
            }
            ViewExpr::StaticRef(gref) => {
                let (_, g) = self.resolve_global_ref(gref)?;
                Ok(vec![(Mode::Ref, g.ty)])
            }
            ViewExpr::SliceLit(bs) => Ok(vec![(
                Mode::Ref,
                Type::Slice(Box::new(Type::U8), Box::new(Ix::Lit(bs.len() as i128, 64))),
            )]),
            ViewExpr::Alias(target) => {
                let tty = unwrap_ref(target.ty_ref().subst_types(tenv));
                Ok(vec![(mode, tty)])
            }
        }
    }

    fn canonicalize_callable(&self, all_params: &[KParam], conc_ret: &Type, body: &Expr, cur_mod: &str) -> String {
        let mut out = String::new();
        let mut next_id = 0usize;
        let mut env0: HashMap<String, usize> = HashMap::new();
        for p in all_params {
            env0.insert(p.name.clone(), next_id);
            next_id += 1;
        }
        out.push('(');
        for p in all_params {
            out.push_str(&format!("{:?}:", p.mode));
            self.canon_ty(&p.ty, cur_mod, &mut out);
            out.push(',');
        }
        out.push_str(")->");
        self.canon_ty(conc_ret, cur_mod, &mut out);
        out.push(':');
        self.canon_expr(body, &env0, &mut next_id, cur_mod, &mut out);
        out
    }

    fn canon_ty(&self, ty: &Type, cur_mod: &str, out: &mut String) {
        match ty {
            Type::Int(w, s) => out.push_str(&format!("{}{}", if *s { "i" } else { "u" }, w)),
            Type::Bool => out.push_str("bool"),
            Type::F64 => out.push_str("f64"),
            Type::Unit => out.push_str("Unit"),
            Type::Never => out.push_str("Never"),
            Type::Var(v) => out.push_str(&format!("V({})", v)),
            Type::AtomicU64 => out.push_str("Au64"),
            Type::Array(e, n) => {
                out.push_str("Arr(");
                self.canon_ty(e, cur_mod, out);
                out.push_str(&format!(",{})", n));
            }
            Type::Simd(e, l) => {
                out.push_str("Simd(");
                self.canon_ty(e, cur_mod, out);
                out.push_str(&format!(",{})", l));
            }
            Type::Slice(e, len) => {
                out.push_str("Sl(");
                self.canon_ty(e, cur_mod, out);
                if self.checked {
                    out.push_str(&format!(",{}", len));
                }
                out.push(')');
            }
            Type::Struct(r, args) => {
                let k = resolve_ref_key(r, Some(cur_mod), &self.struct_by_ref, &self.struct_by_name);
                out.push_str(&format!("S({}", ref_sort_key(&k)));
                for a in args {
                    out.push(',');
                    self.canon_ty(a, cur_mod, out);
                }
                out.push(')');
            }
            Type::Union(r, args) => {
                let k = resolve_ref_key(r, Some(cur_mod), &self.union_by_ref, &self.union_by_name);
                out.push_str(&format!("U({}", ref_sort_key(&k)));
                for a in args {
                    out.push(',');
                    self.canon_ty(a, cur_mod, out);
                }
                out.push(')');
            }
            Type::Ptr(e) => { out.push_str("P("); self.canon_ty(e, cur_mod, out); out.push(')'); }
            Type::Box(e) => { out.push_str("B("); self.canon_ty(e, cur_mod, out); out.push(')'); }
            Type::Shared(e) => { out.push_str("Sh("); self.canon_ty(e, cur_mod, out); out.push(')'); }
            Type::Arena(_) => out.push_str("Ar"),
            Type::In(_, e) => { out.push_str("In("); self.canon_ty(e, cur_mod, out); out.push(')'); }
            Type::AtomicPtr(e) => { out.push_str("Ap("); self.canon_ty(e, cur_mod, out); out.push(')'); }
            Type::MaybeUninit(e) => { out.push_str("Mu("); self.canon_ty(e, cur_mod, out); out.push(')'); }
            Type::Ref(e) => { out.push_str("Rf("); self.canon_ty(e, cur_mod, out); out.push(')'); }
            Type::Mut(e) => { out.push_str("Mt("); self.canon_ty(e, cur_mod, out); out.push(')'); }
            Type::Actor(r) => {
                let k = resolve_ref_key(r, Some(cur_mod), &self.actor_by_ref, &self.actor_by_name);
                out.push_str(&format!("Ac({})", ref_sort_key(&k)));
            }
            Type::Fn(ps, r, qual) => {
                out.push_str("Fn");
                if qual.no_suspend {
                    out.push_str("NS");
                }
                if qual.send {
                    out.push_str("S");
                }
                if qual.static_cap {
                    out.push_str("St");
                }
                out.push('(');
                for p in ps {
                    out.push_str(&format!("{:?}:", p.mode));
                    self.canon_ty(&p.ty, cur_mod, out);
                    out.push(',');
                }
                out.push_str("->");
                self.canon_ty(r, cur_mod, out);
                out.push(')');
            }
            Type::CFn(ps, r) => {
                out.push_str("CFn(");
                for p in ps {
                    self.canon_ty(p, cur_mod, out);
                    out.push(',');
                }
                out.push_str("->");
                self.canon_ty(r, cur_mod, out);
                out.push(')');
            }
        }
    }

    fn canon_expr(
        &self,
        e: &Expr,
        env: &HashMap<String, usize>,
        next_id: &mut usize,
        cur_mod: &str,
        out: &mut String,
    ) {
        match &e.kind {
            ExprKind::Var { name, top_ref } => {
                if let Some(r) = top_ref {
                    out.push_str(&format!("C({})", ref_sort_key(r)));
                } else if let Some(id) = env.get(name) {
                    out.push_str(&format!("v{}", id));
                } else {
                    out.push_str(&format!("f({})", name));
                }
            }
            ExprKind::Int(v) => out.push_str(&format!("i({})", v)),
            ExprKind::Float(v) => out.push_str(&format!("f({:x})", v.to_bits())),
            ExprKind::Bool(v) => out.push_str(if *v { "T" } else { "F" }),
            ExprKind::Unit => out.push_str("()"),
            ExprKind::Let { bindings, kind, body, drops } => {
                out.push_str(&format!("L({:?}[", kind));
                let mut e2 = env.clone();
                if matches!(kind, LetKind::Sequential | LetKind::Var) {
                    for b in bindings {
                        self.canon_expr(&b.init, &e2, next_id, cur_mod, out);
                        out.push(',');
                        e2.insert(b.name.clone(), *next_id);
                        *next_id += 1;
                    }
                } else {
                    for b in bindings {
                        self.canon_expr(&b.init, env, next_id, cur_mod, out);
                        out.push(',');
                    }
                    for b in bindings {
                        e2.insert(b.name.clone(), *next_id);
                        *next_id += 1;
                    }
                }
                out.push_str("];");
                self.canon_expr(body, &e2, next_id, cur_mod, out);
                out.push_str(";d[");
                for d in drops {
                    if let Some(id) = e2.get(&d.var_name) {
                        out.push_str(&format!("v{}:", id));
                    } else {
                        out.push_str(&format!("f({}):", d.var_name));
                    }
                    self.canon_ty(&d.ty, cur_mod, out);
                    out.push(',');
                }
                out.push_str("])");
            }
            ExprKind::If { cond, then_br, else_br } => {
                out.push_str("If(");
                self.canon_expr(cond, env, next_id, cur_mod, out);
                out.push(',');
                self.canon_expr(then_br, env, next_id, cur_mod, out);
                out.push(',');
                self.canon_expr(else_br, env, next_id, cur_mod, out);
                out.push(')');
            }
            ExprKind::Begin(es) => {
                out.push_str("Bg(");
                for x in es {
                    self.canon_expr(x, env, next_id, cur_mod, out);
                    out.push(';');
                }
                out.push(')');
            }
            ExprKind::Call { callee, args, .. } => {
                match callee {
                    Callee::Local(n) => out.push_str(&format!("Cl({};", n)),
                    Callee::TopLevel(r) => out.push_str(&format!("Ct({};", ref_sort_key(r))),
                }
                for a in args {
                    self.canon_expr(a, env, next_id, cur_mod, out);
                    out.push(',');
                }
                out.push(')');
            }
            ExprKind::TailCall { callee, args, .. } => {
                out.push_str(&format!("Tc({};", ref_sort_key(callee)));
                for a in args {
                    self.canon_expr(a, env, next_id, cur_mod, out);
                    out.push(',');
                }
                out.push(')');
            }
            ExprKind::Dispatch { table, index, args, tail } => {
                out.push_str(&format!("Dp({},{};", ref_sort_key(table), tail));
                self.canon_expr(index, env, next_id, cur_mod, out);
                out.push(';');
                for a in args {
                    self.canon_expr(a, env, next_id, cur_mod, out);
                    out.push(',');
                }
                out.push(')');
            }
            ExprKind::Prim { op, type_arg, order, args } => {
                out.push_str(&format!("Pr({},{:?},", op, order));
                if let Some(t) = type_arg {
                    self.canon_ty(t, cur_mod, out);
                }
                out.push(';');
                for a in args {
                    self.canon_expr(a, env, next_id, cur_mod, out);
                    out.push(',');
                }
                out.push(')');
            }
            ExprKind::StructMake { struct_ref, type_args, field_exprs, union_field } => {
                out.push_str(&format!("Sm({}[", ref_sort_key(struct_ref)));
                for t in type_args {
                    self.canon_ty(t, cur_mod, out);
                    out.push(',');
                }
                if let Some(uf) = union_field {
                    out.push_str(&format!("]#{};", uf));
                } else {
                    out.push_str("];");
                }
                for f in field_exprs {
                    self.canon_expr(f, env, next_id, cur_mod, out);
                    out.push(',');
                }
                out.push(')');
            }
            ExprKind::DestructStruct { struct_ref, type_args, fields, target, body, .. } => {
                out.push_str(&format!("Ds({}[", ref_sort_key(struct_ref)));
                for t in type_args {
                    self.canon_ty(t, cur_mod, out);
                    out.push(',');
                }
                out.push_str("];");
                self.canon_expr(target, env, next_id, cur_mod, out);
                out.push(';');
                let mut e2 = env.clone();
                for f in fields {
                    let id = *next_id;
                    *next_id += 1;
                    e2.insert(f.clone(), id);
                }
                self.canon_expr(body, &e2, next_id, cur_mod, out);
                out.push(')');
            }
            ExprKind::Field { target, field_name } => {
                out.push_str("Fd(");
                self.canon_expr(target, env, next_id, cur_mod, out);
                out.push_str(&format!(".{})", field_name));
            }
            ExprKind::SetField { target, field_name, val, return_old } => {
                out.push_str("Sf(");
                self.canon_expr(target, env, next_id, cur_mod, out);
                out.push_str(&format!(".{},", field_name));
                self.canon_expr(val, env, next_id, cur_mod, out);
                out.push_str(&format!(",{})", return_old));
            }
            ExprKind::ArrayMake(es) => {
                out.push_str("Am(");
                for x in es {
                    self.canon_expr(x, env, next_id, cur_mod, out);
                    out.push(',');
                }
                out.push(')');
            }
            ExprKind::ArrayRepeat { val, count } => {
                out.push_str("Ar(");
                self.canon_expr(val, env, next_id, cur_mod, out);
                out.push_str(&format!(",{})", count));
            }
            ExprKind::ArrayRef { target, index } => {
                out.push_str("Ai(");
                self.canon_expr(target, env, next_id, cur_mod, out);
                out.push(',');
                self.canon_expr(index, env, next_id, cur_mod, out);
                out.push(')');
            }
            ExprKind::ArraySet { target, index, val } => {
                out.push_str("As(");
                self.canon_expr(target, env, next_id, cur_mod, out);
                out.push(',');
                self.canon_expr(index, env, next_id, cur_mod, out);
                out.push(',');
                self.canon_expr(val, env, next_id, cur_mod, out);
                out.push(')');
            }
            ExprKind::SliceRef { target, index } => {
                out.push_str("Si(");
                self.canon_expr(target, env, next_id, cur_mod, out);
                out.push(',');
                self.canon_expr(index, env, next_id, cur_mod, out);
                out.push(')');
            }
            ExprKind::SliceSet { target, index, val } => {
                out.push_str("Ss(");
                self.canon_expr(target, env, next_id, cur_mod, out);
                out.push(',');
                self.canon_expr(index, env, next_id, cur_mod, out);
                out.push(',');
                self.canon_expr(val, env, next_id, cur_mod, out);
                out.push(')');
            }
            ExprKind::UnionMake { union_ref, type_args, tag, field_exprs } => {
                out.push_str(&format!("Um({}::{}[", ref_sort_key(union_ref), tag));
                for t in type_args {
                    self.canon_ty(t, cur_mod, out);
                    out.push(',');
                }
                out.push_str("];");
                for f in field_exprs {
                    self.canon_expr(f, env, next_id, cur_mod, out);
                    out.push(',');
                }
                out.push(')');
            }
            ExprKind::Match { target, target_mode, arms } => {
                out.push_str(&format!("M({:?};", target_mode));
                self.canon_expr(target, env, next_id, cur_mod, out);
                for arm in arms {
                    let mut e2 = env.clone();
                    for v in &arm.vars {
                        e2.insert(v.clone(), *next_id);
                        *next_id += 1;
                    }
                    out.push_str(&format!("|{:?}[", arm.tag));
                    for m in &arm.var_modes {
                        out.push_str(&format!("{:?},", m));
                    }
                    out.push_str("][");
                    for vt in &arm.var_types {
                        self.canon_ty(vt, cur_mod, out);
                        out.push(',');
                    }
                    out.push_str("]:");
                    self.canon_expr(&arm.body, &e2, next_id, cur_mod, out);
                    out.push_str(";d[");
                    for d in &arm.drops {
                        if let Some(id) = e2.get(&d.var_name) {
                            out.push_str(&format!("v{}:", id));
                        } else {
                            out.push_str(&format!("f({}):", d.var_name));
                        }
                        self.canon_ty(&d.ty, cur_mod, out);
                        out.push(',');
                    }
                    out.push(']');
                }
                out.push(')');
            }
            ExprKind::Switch { target, arms, default } => {
                out.push_str("SW(");
                self.canon_expr(target, env, next_id, cur_mod, out);
                for arm in arms {
                    out.push('|');
                    for k in &arm.keys {
                        match k {
                            SwitchKey::Lit(v) => out.push_str(&format!("{},", v)),
                            SwitchKey::Const(r) => out.push_str(&format!("{},", r.name)),
                        }
                    }
                    out.push(':');
                    self.canon_expr(&arm.body, env, next_id, cur_mod, out);
                }
                out.push_str("|_:");
                self.canon_expr(default, env, next_id, cur_mod, out);
                out.push(')');
            }
            ExprKind::LetView { is_mut, names, view, body } => {
                out.push_str(&format!("Lv({},{};", is_mut, names.len()));
                match view {
                    ViewExpr::Field(t, f) => {
                        out.push_str(&format!("F.{}:", f));
                        self.canon_expr(t, env, next_id, cur_mod, out);
                    }
                    ViewExpr::SliceAt(t, i) => {
                        out.push_str("SA:");
                        self.canon_expr(t, env, next_id, cur_mod, out);
                        out.push(',');
                        self.canon_expr(i, env, next_id, cur_mod, out);
                    }
                    ViewExpr::SubSlice(t, s, l) => {
                        out.push_str("SS:");
                        self.canon_expr(t, env, next_id, cur_mod, out);
                        out.push(',');
                        self.canon_expr(s, env, next_id, cur_mod, out);
                        out.push(',');
                        self.canon_expr(l, env, next_id, cur_mod, out);
                    }
                    ViewExpr::SplitAt(t, k) => {
                        out.push_str("SP:");
                        self.canon_expr(t, env, next_id, cur_mod, out);
                        out.push(',');
                        self.canon_expr(k, env, next_id, cur_mod, out);
                    }
                    ViewExpr::ArraySlice(t) => { out.push_str("AS:"); self.canon_expr(t, env, next_id, cur_mod, out); }
                    ViewExpr::BoxDeref(t) => { out.push_str("BD:"); self.canon_expr(t, env, next_id, cur_mod, out); }
                    ViewExpr::SharedDeref(t) => { out.push_str("SD:"); self.canon_expr(t, env, next_id, cur_mod, out); }
                    ViewExpr::InDeref(t) => { out.push_str("ID:"); self.canon_expr(t, env, next_id, cur_mod, out); }
                    ViewExpr::MaybeUninitDeref(t) => { out.push_str("MD:"); self.canon_expr(t, env, next_id, cur_mod, out); }
                    ViewExpr::StaticRef(r) => {
                        out.push_str("SR:");
                        out.push_str(r.mod_path.as_deref().unwrap_or(""));
                        out.push(':');
                        out.push_str(&r.name);
                    }
                    ViewExpr::SliceLit(bs) => {
                        out.push_str("SL:");
                        out.push_str(&sha256_hex(bs));
                    }
                    ViewExpr::Alias(t) => { out.push_str("AL:"); self.canon_expr(t, env, next_id, cur_mod, out); }
                }
                let mut e2 = env.clone();
                for n in names {
                    e2.insert(n.clone(), *next_id);
                    *next_id += 1;
                }
                out.push(';');
                self.canon_expr(body, &e2, next_id, cur_mod, out);
                out.push(')');
            }
            ExprKind::LetViewCall { callee, args, names, body, .. } => {
                let fkey = resolve_ref_key(callee, Some(cur_mod), &self.fn_by_ref, &self.fn_by_name);
                out.push_str(&format!("Lvc({};", ref_sort_key(&fkey)));
                for a in args {
                    self.canon_expr(a, env, next_id, cur_mod, out);
                    out.push(',');
                }
                let mut e2 = env.clone();
                for n in names {
                    e2.insert(n.clone(), *next_id);
                    *next_id += 1;
                }
                out.push(';');
                self.canon_expr(body, &e2, next_id, cur_mod, out);
                out.push(')');
            }
            ExprKind::ViewJoin { view_body, names, cont_body, .. } => {
                out.push_str("Vj(");
                self.canon_expr(view_body, env, next_id, cur_mod, out);
                let mut e2 = env.clone();
                for n in names {
                    e2.insert(n.clone(), *next_id);
                    *next_id += 1;
                }
                out.push(';');
                self.canon_expr(cont_body, &e2, next_id, cur_mod, out);
                out.push(')');
            }
            ExprKind::ViewYield { args, .. } => {
                out.push_str("Vy(");
                for a in args {
                    self.canon_expr(a, env, next_id, cur_mod, out);
                    out.push(',');
                }
                out.push(')');
            }
            ExprKind::ForIndex { var, bound, body } => {
                out.push_str("Fi(");
                self.canon_expr(bound, env, next_id, cur_mod, out);
                let mut e2 = env.clone();
                e2.insert(var.clone(), *next_id);
                *next_id += 1;
                out.push(';');
                self.canon_expr(body, &e2, next_id, cur_mod, out);
                out.push(')');
            }
            ExprKind::Loop { label, bindings, body, .. } => {
                out.push_str(&format!("Lp({:?};", label));
                for b in bindings {
                    self.canon_expr(&b.init, env, next_id, cur_mod, out);
                    out.push(',');
                }
                let mut e2 = env.clone();
                for b in bindings {
                    e2.insert(b.name.clone(), *next_id);
                    *next_id += 1;
                }
                out.push(';');
                self.canon_expr(body, &e2, next_id, cur_mod, out);
                out.push(')');
            }
            ExprKind::Recur { label, args } => {
                out.push_str(&format!("Rc({:?};", label));
                for a in args {
                    self.canon_expr(a, env, next_id, cur_mod, out);
                    out.push(',');
                }
                out.push(')');
            }
            ExprKind::Break { label, expr } => {
                out.push_str(&format!("Br({:?};", label));
                self.canon_expr(expr, env, next_id, cur_mod, out);
                out.push(')');
            }
            ExprKind::Return(ex) => {
                out.push_str("Rt(");
                self.canon_expr(ex, env, next_id, cur_mod, out);
                out.push(')');
            }
            ExprKind::Perform { eff_ref, args } => {
                out.push_str(&format!("Pf({};", ref_sort_key(eff_ref)));
                for a in args {
                    self.canon_expr(a, env, next_id, cur_mod, out);
                    out.push(',');
                }
                out.push(')');
            }
            ExprKind::Handle { body, clauses } => {
                out.push_str("H(");
                self.canon_expr(body, env, next_id, cur_mod, out);
                for cl in clauses {
                    let mut e2 = env.clone();
                    for v in &cl.vars {
                        e2.insert(v.clone(), *next_id);
                        *next_id += 1;
                    }
                    out.push_str(&format!("|{}:", ref_sort_key(&cl.eff_ref)));
                    self.canon_expr(&cl.body, &e2, next_id, cur_mod, out);
                }
                out.push(')');
            }
            ExprKind::Defer { cleanup, body } => {
                out.push_str("Df(");
                self.canon_expr(cleanup, env, next_id, cur_mod, out);
                out.push(';');
                self.canon_expr(body, env, next_id, cur_mod, out);
                out.push(')');
            }
            ExprKind::Assert(pred) => {
                if self.checked {
                    let ren: HashMap<String, String> = env
                        .iter()
                        .map(|(k, id)| (k.clone(), format!("v{}", id)))
                        .collect();
                    let cpred = rename_vars_in_ip(pred, &ren);
                    out.push_str(&format!("Asrt({})", cpred));
                } else {
                    out.push_str("Asrt()");
                }
            }
            ExprKind::Unsafe(b) => { out.push_str("Un("); self.canon_expr(b, env, next_id, cur_mod, out); out.push(')'); }
            ExprKind::WithArena { region, body } => {
                let mut e2 = env.clone();
                e2.insert(region.clone(), *next_id);
                *next_id += 1;
                out.push_str("Wa(");
                self.canon_expr(body, &e2, next_id, cur_mod, out);
                out.push(')');
            }
            ExprKind::WithEpoch(b) => { out.push_str("We("); self.canon_expr(b, env, next_id, cur_mod, out); out.push(')'); }
            ExprKind::ActorSpawn { actor_ref, inits } => {
                out.push_str(&format!("Sp({};", ref_sort_key(actor_ref)));
                for x in inits {
                    self.canon_expr(x, env, next_id, cur_mod, out);
                    out.push(',');
                }
                out.push(')');
            }
            ExprKind::ActorSend { actor, msg, args } => {
                out.push_str(&format!("Sn({};", msg));
                self.canon_expr(actor, env, next_id, cur_mod, out);
                for x in args {
                    out.push(',');
                    self.canon_expr(x, env, next_id, cur_mod, out);
                }
                out.push(')');
            }
            ExprKind::ActorAsk { actor, msg, args } => {
                out.push_str(&format!("Ak({};", msg));
                self.canon_expr(actor, env, next_id, cur_mod, out);
                for x in args {
                    out.push(',');
                    self.canon_expr(x, env, next_id, cur_mod, out);
                }
                out.push(')');
            }
            ExprKind::ActorAskOr { actor, msg, args, timeout, fallback } => {
                out.push_str(&format!("AkO({};", msg));
                self.canon_expr(actor, env, next_id, cur_mod, out);
                if let Some(t) = timeout {
                    out.push(':');
                    self.canon_expr(t, env, next_id, cur_mod, out);
                }
                out.push('|');
                self.canon_expr(fallback, env, next_id, cur_mod, out);
                for x in args {
                    out.push(',');
                    self.canon_expr(x, env, next_id, cur_mod, out);
                }
                out.push(')');
            }
            ExprKind::Lambda { .. } | ExprKind::SizeOf(_) | ExprKind::StructMakeNamed { .. }
            | ExprKind::RichMatch { .. } | ExprKind::LetElse { .. } | ExprKind::Try(_) | ExprKind::TryOr { .. } => {}
            ExprKind::StaticRef { global_ref } => {
                out.push_str("SR:");
                out.push_str(global_ref.mod_path.as_deref().unwrap_or(""));
                out.push(':');
                out.push_str(&global_ref.name);
            }
            ExprKind::TlsGet { global_ref } => {
                out.push_str("TG:");
                out.push_str(global_ref.mod_path.as_deref().unwrap_or(""));
                out.push(':');
                out.push_str(&global_ref.name);
            }
            ExprKind::TlsSet { global_ref, val } => {
                out.push_str("TS:");
                out.push_str(global_ref.mod_path.as_deref().unwrap_or(""));
                out.push(':');
                out.push_str(&global_ref.name);
                out.push(':');
                self.canon_expr(val, env, next_id, cur_mod, out);
            }
            ExprKind::CfnRef { callee } => {
                out.push_str("CR:");
                out.push_str(callee.mod_path.as_deref().unwrap_or(""));
                out.push(':');
                out.push_str(&callee.name);
            }
        }
        if let Some(ref t) = e.ty {
            out.push(':');
            self.canon_ty(t, cur_mod, out);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn lift_callable(
        &mut self,
        base_name: &str,
        own_params: &[KParam],
        body: &Expr,
        ret_ty: &Type,
        explicit_caps: &[KParam],
        loc: &Loc,
        cur_mod: &str,
        tenv: &HashMap<String, Type>,
        var_env: &ScopeMap<KParam>,
        fn_env: &ScopeMap<ClosureBinding>,
        call_env: &BTreeMap<KRef, HandlerBinding>,
        active_stack: &[Rc<ActiveFrame>],
        active_retags: &AbortSet,
    ) -> Result<(String, Vec<KParam>, Vec<Expr>, Vec<(KRef, KRef)>), String> {
        let mut shadow_idx = 0usize;
        let mut clean_params = Vec::with_capacity(own_params.len());
        let mut ren_map: HashMap<String, String> = HashMap::new();
        for p in own_params {
            let pty = p.ty.subst_types(tenv);
            self.register_concrete_type(&pty, active_stack)?;
            if var_env.contains_key(&p.name) {
                shadow_idx += 1;
                let gn = format!("__sh_{}_{}", p.name, shadow_idx);
                ren_map.insert(p.name.clone(), gn.clone());
                clean_params.push(KParam {
                    name: gn,
                    mode: p.mode,
                    ty: pty,
                    scoped_to: None,
                });
            } else {
                clean_params.push(KParam {
                    name: p.name.clone(),
                    mode: p.mode,
                    ty: pty,
                    scoped_to: None,
                });
            }
        }
        let body_renamed = rename_vars_in_expr(body, &ren_map);
        let mut inner_var_env = var_env.clone();
        for p in &clean_params {
            inner_var_env.insert(p.name.clone(), p.clone());
        }
        let spec_body = self.specialize_expr(
            &body_renamed,
            cur_mod,
            tenv,
            &inner_var_env,
            fn_env,
            call_env,
            active_stack,
            active_retags,
        )?;
        let own_param_set: HashSet<String> = clean_params.iter().map(|p| p.name.clone()).collect();
        let free_names = free_vars_ordered(&spec_body, &own_param_set);
        let mut exp_caps_map: HashMap<String, KParam> = HashMap::new();
        for c in explicit_caps {
            let cty = c.ty.subst_types(tenv);
            self.register_concrete_type(&cty, active_stack)?;
            exp_caps_map.insert(
                c.name.clone(),
                KParam {
                    name: c.name.clone(),
                    mode: c.mode,
                    ty: cty,
                    scoped_to: None,
                },
            );
        }
        let mut cap_params = Vec::new();
        for vn in free_names {
            if let Some(outer_p) = var_env.get(&vn) {
                let cp = if let Some(ep) = exp_caps_map.get(&vn) {
                    ep.clone()
                } else if matches!(outer_p.mode, Mode::Ref | Mode::Mut) {
                    outer_p.clone()
                } else if outer_p.ty.is_aggregate() || self.layout().is_resource(&outer_p.ty) {
                    KParam {
                        name: vn.clone(),
                        mode: Mode::Ref,
                        ty: outer_p.ty.clone(),
                        scoped_to: None,
                    }
                } else {
                    outer_p.clone()
                };
                cap_params.push(cp);
            }
        }
        let cap_arg_exprs: Vec<Expr> = cap_params
            .iter()
            .map(|cp| {
                Expr::new(
                    ExprKind::Var {
                        name: cp.name.clone(),
                        top_ref: None,
                    },
                    Some(cp.ty.clone()),
                    loc.clone(),
                )
            })
            .collect();
        let conc_ret = ret_ty.subst_types(tenv);
        self.register_concrete_type(&conc_ret, active_stack)?;
        let mut all_params = cap_params.clone();
        all_params.extend(clean_params);

        let body_aborts = self.expr_may_aborts(&spec_body, active_stack, None);
        let user_aborts: Vec<KRef> = self
            .abort_effect_refs
            .iter()
            .filter(|ek| body_aborts.contains(self.abort_id(ek)))
            .cloned()
            .collect();
        let mut outer_retags = AbortSet::default();
        for &id in body_aborts.ids() {
            if self.synth_retag_set.contains(id) {
                outer_retags.insert(id);
            }
        }

        let ckey = self.canonicalize_callable(&all_params, &conc_ret, &spec_body, cur_mod);
        if let Some(existing) = self.callable_memo.get(&ckey).cloned() {
            for (cand_name, cand_retags) in existing {
                let covers_all = user_aborts
                    .iter()
                    .all(|ek| cand_retags.iter().any(|(a, _)| a == ek));
                let no_conflict = cand_retags
                    .iter()
                    .all(|(_, synth)| !active_retags.contains(self.abort_id(synth)));
                if covers_all && no_conflict {
                    if outer_retags.len() != 0 {
                        self.spec_fn_retags_map
                            .entry(cand_name.clone())
                            .or_default()
                            .union(&outer_retags);
                        self.spec_fn_may_abort_map
                            .entry(cand_name.clone())
                            .or_default()
                            .union(&outer_retags);
                    }
                    return Ok((cand_name, cap_params, cap_arg_exprs, cand_retags));
                }
            }
        }

        let cand_idx = self.callable_memo.get(&ckey).map(|v| v.len()).unwrap_or(0);
        let name_key = format!("bedrock-callable/v1:{}:{}:{}", base_name, ckey, cand_idx);
        let lifted_name = self.content_named(base_name, &name_key, false);
        let mut retags = Vec::with_capacity(user_aborts.len());
        let mut propagated = outer_retags;
        for ek in &user_aborts {
            let synth = self.make_callable_abort_ref(ek, &lifted_name);
            propagated.insert(self.abort_id(&synth));
            retags.push((ek.clone(), synth));
        }
        self.spec_fn_may_abort_map
            .insert(lifted_name.clone(), propagated.clone());
        self.spec_fn_retags_map.insert(lifted_name.clone(), propagated);
        self.callable_memo
            .entry(ckey)
            .or_default()
            .push((lifted_name.clone(), retags.clone()));
        let retagged_body = self.retag_aborts(spec_body, &retags, &conc_ret, loc);
        self.spec_fns.push(SpecFn {
            name: lifted_name.clone(),
            is_export: false,
            is_lifted_callable: true,
            params: all_params,
            ret_ty: conc_ret,
            abort_effects: Vec::new(),
            body: retagged_body,
            loc: loc.clone(),
            attrs: FnAttrs::default(),
            requires: Vec::new(),
        });
        Ok((lifted_name, cap_params, cap_arg_exprs, retags))
    }

    fn specialize_fn(
        &mut self,
        fn_ref: &KRef,
        type_args: &[Type],
        closure_map: &HashMap<String, ClosureBinding>,
        handler_map: &BTreeMap<KRef, HandlerBinding>,
        active_stack: &[Rc<ActiveFrame>],
        forced_name: Option<&str>,
    ) -> Result<String, String> {
        let (cur_mod, decl) = self.fn_by_ref.get(fn_ref).copied().ok_or_else(|| {
            format!("bedrock [specialize]: unknown function `{}`", fn_ref.name)
        })?;
        let closure_key: Vec<(String, String)> = decl
            .params
            .iter()
            .filter(|p| matches!(p.ty, Type::Fn(_, _, _)))
            .map(|p| (p.name.clone(), closure_map[&p.name].lifted_fn_name.clone()))
            .collect();
        let handler_key: Vec<(KRef, String)> = handler_map
            .iter()
            .map(|(ek, hb)| (ek.clone(), hb.lifted_fn_name.clone()))
            .collect();
        let (dedup_params, _dedup_args, cap_sharing, total_caps) =
            dedup_handler_captures(handler_map);

        let mut spec_key = format!("{}|", ref_sort_key(fn_ref));
        for ta in type_args {
            spec_key.push_str(&format_type_qualified(ta));
            spec_key.push(',');
        }
        spec_key.push('|');
        for (k, v) in &closure_key {
            spec_key.push_str(&format!("{}={},", k, v));
        }
        spec_key.push('|');
        for (k, v) in &handler_key {
            spec_key.push_str(&format!("{}={},", ref_sort_key(k), v));
        }
        if dedup_params.len() < total_caps {
            spec_key.push_str("|s=");
            spec_key.push_str(&format_cap_sharing(&cap_sharing));
        }

        if let Some(existing) = self.spec_memo.get(&spec_key) {
            return Ok(existing.clone());
        }

        // Finiteness check against active stack
        for frame in active_stack {
            if frame.fn_ref == *fn_ref {
                if frame.type_args != type_args {
                    return Err(format!(
                        "bedrock [specialize]: {}: non-terminating polymorphic recursion in `{}`",
                        decl.loc, decl.name
                    ));
                }
                if frame.closure_key != closure_key
                    || frame.handler_key != handler_key
                    || frame.handler_sharing != cap_sharing
                {
                    return Err(format!(
                        "bedrock [specialize]: {}: non-terminating closure/handler specialization in recursive `{}`",
                        decl.loc, decl.name
                    ));
                }
            }
        }

        // Optional per-function instance limit & total runaway-DAG guard
        let cur_count = self.instance_counts.get(fn_ref).copied().unwrap_or(0);
        let mut desc_parts: Vec<String> = Vec::new();
        if !type_args.is_empty() {
            let ts: Vec<String> = type_args.iter().map(format_type_qualified).collect();
            desc_parts.push(format!("types [{}]", ts.join(", ")));
        }
        if !closure_key.is_empty() {
            let cs: Vec<String> = closure_key
                .iter()
                .map(|(k, v)| format!("{}={}", k, v))
                .collect();
            desc_parts.push(format!("closures [{}]", cs.join(", ")));
        }
        if !handler_key.is_empty() {
            let hs: Vec<String> = handler_key.iter().map(|(k, _)| k.name.to_string()).collect();
            desc_parts.push(format!("handlers [{}]", hs.join(", ")));
        }
        let this_desc = if desc_parts.is_empty() {
            "(plain)".to_string()
        } else {
            desc_parts.join(", ")
        };
        if let Some(max_n) = self.max_instances {
            if cur_count >= max_n {
                let descs = self
                    .instance_descs
                    .get(fn_ref)
                    .map(|v| v.as_slice())
                    .unwrap_or(&[]);
                let shown: Vec<&str> = descs.iter().rev().take(8).map(|s| s.as_str()).collect();
                return Err(format!(
                    "bedrock [specialize]: {}: specialization instance limit ({}) exceeded for function `{}`: each distinct closure or type argument makes a new instance.\n  this instance: {}\n  most recent instances:\n    {}\n  hint: share one closure (call a helper that takes the varying parts as values), or raise the limit with --max-specializations N or $BEDROCK_MAX_SPECIALIZATIONS",
                    decl.loc,
                    max_n,
                    decl.name,
                    this_desc,
                    shown.join("\n    ")
                ));
            }
        }
        if let Some(tlim) = self.total_limit {
            if self.total_spec_count >= tlim {
                let mut counts: Vec<(&KRef, usize)> = self
                    .instance_counts
                    .iter()
                    .map(|(k, &c)| (k, c))
                    .collect();
                counts.sort_by(|a, b| {
                    b.1.cmp(&a.1)
                        .then_with(|| ref_sort_key(a.0).cmp(&ref_sort_key(b.0)))
                });
                let top_lines: Vec<String> = counts
                    .into_iter()
                    .take(8)
                    .map(|(k, c)| {
                        let fname = self
                            .fn_by_ref
                            .get(k)
                            .map(|(_, d)| d.name.as_str())
                            .unwrap_or(k.name.as_str());
                        format!("{}: {} instances", fname, c)
                    })
                    .collect();
                return Err(format!(
                    "bedrock [specialize]: {}: specialization runaway limit ({} total instances) exceeded while specializing `{}`.\n  top functions by instance count:\n    {}\n  hint: this usually indicates an exponential DAG of closures or generic types; share closures or pass --max-specializations unlimited (or $BEDROCK_MAX_SPECIALIZATIONS=unlimited) to disable the safety guard",
                    decl.loc,
                    tlim,
                    decl.name,
                    top_lines.join("\n    ")
                ));
            }
        }
        self.instance_counts.insert(fn_ref.clone(), cur_count + 1);
        self.total_spec_count += 1;
        if self.max_instances.is_some() {
            self.instance_descs
                .entry(fn_ref.clone())
                .or_default()
                .push(this_desc);
        }

        let is_plain_unique = type_args.is_empty()
            && closure_key.is_empty()
            && handler_key.is_empty()
            && self.plain_name_counts.get(&decl.name).copied().unwrap_or(0) == 1;
        let spec_name = if let Some(forced) = forced_name {
            self.used_names.insert(forced.to_string());
            forced.to_string()
        } else {
            let key_datum = format!("bedrock-spec/v1:{}", spec_key);
            self.content_named(&decl.name, &key_datum, is_plain_unique)
        };
        self.spec_memo.insert(spec_key, spec_name.clone());

        let mut callee_active_retags = AbortSet::default();
        for cb in closure_map.values() {
            if let Some(rs) = self.spec_fn_retags_map.get(&cb.lifted_fn_name) {
                callee_active_retags.union(rs);
            }
        }
        for hb in handler_map.values() {
            if let Some(rs) = self.spec_fn_retags_map.get(&hb.lifted_fn_name) {
                callee_active_retags.union(rs);
            }
        }
        let mut abort_ub = callee_active_retags.clone();
        let mut abort_ub_exact = true;
        for eff_ref in &decl.effects {
            if eff_ref.is_suspend() {
                continue;
            }
            match self.effect_by_ref.get(eff_ref) {
                Some(de) if de.is_taint => {}
                Some(de) if de.kind == EffectKind::Abort => {
                    abort_ub.insert(self.abort_id(eff_ref));
                }
                Some(de) if de.kind == EffectKind::Call => {
                    if let Some(hb) = handler_map.get(eff_ref) {
                        if let Some(ab) = self.spec_fn_may_abort_map.get(&hb.lifted_fn_name) {
                            abort_ub.union(ab);
                        } else {
                            abort_ub_exact = false;
                        }
                    } else {
                        abort_ub_exact = false;
                    }
                }
                _ => {
                    abort_ub_exact = false;
                }
            }
        }
        for p in &decl.params {
            if matches!(p.ty, Type::Fn(_, _, _)) {
                if let Some(cb) = closure_map.get(&p.name) {
                    if let Some(ab) = self.spec_fn_may_abort_map.get(&cb.lifted_fn_name) {
                        abort_ub.union(ab);
                    } else {
                        abort_ub_exact = false;
                    }
                } else {
                    abort_ub_exact = false;
                }
            }
        }
        let mut next_stack = active_stack.to_vec();
        next_stack.push(Rc::new(ActiveFrame {
            spec_name: spec_name.clone(),
            fn_ref: fn_ref.clone(),
            type_args: type_args.to_vec(),
            closure_key,
            handler_key,
            handler_sharing: cap_sharing.clone(),
            callee_active_retags: callee_active_retags.clone(),
            abort_upper_bound: if abort_ub_exact { Some(abort_ub) } else { None },
        }));

        let mut tenv: HashMap<String, Type> = HashMap::new();
        for (tv, ta) in decl.forall.iter().zip(type_args.iter()) {
            if decl.send_tyvars.contains(tv) && !self.layout().is_sendable(ta) {
                return Err(format!(
                    "bedrock [specialize]: {}: type argument `{}` for type parameter `{}` of `{}` does not satisfy `#:send` bound",
                    decl.loc, ta, tv, decl.name
                ));
            }
            self.register_concrete_type(ta, &next_stack)?;
            tenv.insert(tv.clone(), ta.clone());
        }

        // Collect & resolve deferred sizeof obligations for this instantiation
        self.collect_deferred_for(&cur_mod, &decl.name, &spec_name, &tenv)?;

        let mut local_cap_counter = 0usize;
        let mut fresh_cap = |orig: &str| {
            local_cap_counter += 1;
            format!("__cap_{}_{}", orig, local_cap_counter)
        };

        let mut all_params = Vec::new();
        let mut value_param_names: HashSet<String> = HashSet::new();
        for p in &decl.params {
            if !matches!(p.ty, Type::Fn(_, _, _)) {
                let ty2 = p.ty.subst_types(&tenv);
                self.register_concrete_type(&ty2, &next_stack)?;
                value_param_names.insert(p.name.clone());
                all_params.push(KParam {
                    name: p.name.clone(),
                    mode: p.mode,
                    ty: ty2,
                    scoped_to: None,
                });
            }
        }

        let mut inner_fn_env: ScopeMap<ClosureBinding> = ScopeMap::new();
        for p in &decl.params {
            if matches!(p.ty, Type::Fn(_, _, _)) {
                let cb = &closure_map[&p.name];
                let mut fresh_cps = Vec::with_capacity(cb.cap_params.len());
                let mut fresh_exprs = Vec::with_capacity(cb.cap_params.len());
                for cp in &cb.cap_params {
                    let gn = fresh_cap(&cp.name);
                    fresh_cps.push(KParam {
                        name: gn.clone(),
                        mode: cp.mode,
                        ty: cp.ty.clone(),
                        scoped_to: None,
                    });
                    fresh_exprs.push(Expr::new(
                        ExprKind::Var {
                            name: gn,
                            top_ref: None,
                        },
                        Some(cp.ty.clone()),
                        decl.loc.clone(),
                    ));
                }
                all_params.extend(fresh_cps.clone());
                inner_fn_env.insert(
                    p.name.clone(),
                    ClosureBinding {
                        lifted_fn_name: cb.lifted_fn_name.clone(),
                        cap_params: fresh_cps,
                        cap_arg_exprs: fresh_exprs,
                    },
                );
            }
        }

        let mut slot_params: Vec<KParam> = Vec::with_capacity(dedup_params.len());
        let mut slot_exprs: Vec<Expr> = Vec::with_capacity(dedup_params.len());
        for cp in &dedup_params {
            let gn = fresh_cap(&cp.name);
            slot_params.push(KParam {
                name: gn.clone(),
                mode: cp.mode,
                ty: cp.ty.clone(),
                scoped_to: None,
            });
            slot_exprs.push(Expr::new(
                ExprKind::Var {
                    name: gn,
                    top_ref: None,
                },
                Some(cp.ty.clone()),
                decl.loc.clone(),
            ));
        }
        all_params.extend(slot_params.clone());

        let mut inner_call_env: BTreeMap<KRef, HandlerBinding> = BTreeMap::new();
        for ((ek, hb), slots) in handler_map.iter().zip(cap_sharing.iter()) {
            let mut fresh_cps = Vec::with_capacity(slots.len());
            let mut fresh_exprs = Vec::with_capacity(slots.len());
            for &s in slots {
                fresh_cps.push(slot_params[s].clone());
                fresh_exprs.push(slot_exprs[s].clone());
            }
            inner_call_env.insert(
                ek.clone(),
                HandlerBinding {
                    lifted_fn_name: hb.lifted_fn_name.clone(),
                    cap_params: fresh_cps,
                    cap_arg_exprs: fresh_exprs,
                },
            );
        }

        let inner_var_env: ScopeMap<KParam> = all_params
            .iter()
            .map(|p| (p.name.clone(), p.clone()))
            .collect();
        let conc_ret = decl.ret_ty.subst_types(&tenv);
        self.register_concrete_type(&conc_ret, &next_stack)?;

        let spec_body = self.specialize_expr(
            &decl.body,
            &cur_mod,
            &tenv,
            &inner_var_env,
            &inner_fn_env,
            &inner_call_env,
            &next_stack,
            &callee_active_retags,
        )?;

        // Resolve #:requires conjuncts for type params & ix-sizeof, keeping only
        // predicates whose free variables are all concrete value parameters (no ghosts,
        // no __cpu_features).
        let mut flat_reqs = Vec::new();
        flatten_ip_conjuncts(&decl.requires, &mut flat_reqs);
        let mut spec_requires = Vec::new();
        {
            let layout = self.layout();
            for req in &flat_reqs {
                if matches!(req, Ip::Bool(_)) {
                    continue;
                }
                let mut fvs = HashSet::new();
                req.collect_vars(&mut fvs);
                if fvs.contains(CPU_FEATURES_VAR)
                    || !fvs.iter().all(|v| value_param_names.contains(v))
                {
                    continue;
                }
                let resolved = resolve_ip_sizeof(&req.subst_types(&tenv), &layout)?;
                spec_requires.push(resolved);
            }
        }

        let may_ab = self.expr_may_aborts(&spec_body, &next_stack, Some(&spec_name));
        self.spec_fn_may_abort_map.insert(spec_name.clone(), may_ab);
        self.spec_fns.push(SpecFn {
            name: spec_name.clone(),
            is_export: false,
            is_lifted_callable: false,
            params: all_params,
            ret_ty: conc_ret,
            abort_effects: Vec::new(),
            body: spec_body,
            loc: decl.loc.clone(),
            attrs: decl.attrs.clone(),
            requires: spec_requires,
        });
        Ok(spec_name)
    }

    #[allow(clippy::too_many_arguments)]
    fn specialize_view(
        &mut self,
        v: &ViewExpr,
        cur_mod: &str,
        tenv: &HashMap<String, Type>,
        var_env: &ScopeMap<KParam>,
        fn_env: &ScopeMap<ClosureBinding>,
        call_env: &BTreeMap<KRef, HandlerBinding>,
        active_stack: &[Rc<ActiveFrame>],
        active_retags: &AbortSet,
    ) -> Result<ViewExpr, String> {
        macro_rules! rec {
            ($x:expr) => {
                self.specialize_expr($x, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?
            };
        }
        Ok(match v {
            ViewExpr::Field(t, f) => ViewExpr::Field(Box::new(rec!(t)), f.clone()),
            ViewExpr::SliceAt(t, i) => ViewExpr::SliceAt(Box::new(rec!(t)), Box::new(rec!(i))),
            ViewExpr::SubSlice(t, s, l) => ViewExpr::SubSlice(Box::new(rec!(t)), Box::new(rec!(s)), Box::new(rec!(l))),
            ViewExpr::SplitAt(t, k) => ViewExpr::SplitAt(Box::new(rec!(t)), Box::new(rec!(k))),
            ViewExpr::ArraySlice(t) => ViewExpr::ArraySlice(Box::new(rec!(t))),
            ViewExpr::BoxDeref(t) => ViewExpr::BoxDeref(Box::new(rec!(t))),
            ViewExpr::SharedDeref(t) => ViewExpr::SharedDeref(Box::new(rec!(t))),
            ViewExpr::InDeref(t) => ViewExpr::InDeref(Box::new(rec!(t))),
            ViewExpr::MaybeUninitDeref(t) => ViewExpr::MaybeUninitDeref(Box::new(rec!(t))),
            ViewExpr::StaticRef(gref) => {
                let (cr, g) = self.resolve_global_ref(gref)?;
                self.register_concrete_type(&g.ty, active_stack)?;
                self.used_globals.insert(cr.clone(), g);
                ViewExpr::StaticRef(cr)
            }
            ViewExpr::SliceLit(bs) => ViewExpr::SliceLit(bs.clone()),
            ViewExpr::Alias(t) => ViewExpr::Alias(Box::new(rec!(t))),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn specialize_expr(
        &mut self,
        e: &Expr,
        cur_mod: &str,
        tenv: &HashMap<String, Type>,
        var_env: &ScopeMap<KParam>,
        fn_env: &ScopeMap<ClosureBinding>,
        call_env: &BTreeMap<KRef, HandlerBinding>,
        active_stack: &[Rc<ActiveFrame>],
        active_retags: &AbortSet,
    ) -> Result<Expr, String> {
        let loc = &e.loc;
        let sty = |this: &mut Self, t: &Type| -> Result<Type, String> {
            let t2 = t.subst_types(tenv);
            this.register_concrete_type(&t2, active_stack)?;
            Ok(t2)
        };
        let conc_ty = sty(self, e.ty_ref())?;

        match &e.kind {
            ExprKind::Var { name, top_ref } => {
                if let Some(r) = top_ref {
                    let ckey = resolve_ref_key(r, Some(cur_mod), &self.const_by_ref, &self.const_by_name);
                    if let Some(cdecl) = self.const_by_ref.get(&ckey).cloned() {
                        if !self.used_consts.contains_key(&ckey) {
                            self.register_concrete_type(&cdecl.ty, active_stack)?;
                            self.used_consts.insert(ckey.clone(), cdecl);
                        }
                        return Ok(Expr::new(
                            ExprKind::Var {
                                name: name.clone(),
                                top_ref: Some(ckey),
                            },
                            Some(conc_ty),
                            loc.clone(),
                        ));
                    }
                }
                Ok(Expr::new(
                    ExprKind::Var {
                        name: name.clone(),
                        top_ref: top_ref.clone(),
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }
            ExprKind::Int(v) => Ok(Expr::new(ExprKind::Int(*v), Some(conc_ty), loc.clone())),
            ExprKind::Float(v) => Ok(Expr::new(ExprKind::Float(*v), Some(conc_ty), loc.clone())),
            ExprKind::Bool(v) => Ok(Expr::new(ExprKind::Bool(*v), Some(conc_ty), loc.clone())),
            ExprKind::Unit => Ok(Expr::new(ExprKind::Unit, Some(conc_ty), loc.clone())),
            ExprKind::SizeOf(t) => {
                let t2 = t.subst_types(tenv);
                self.register_concrete_type(&t2, active_stack)?;
                let sz = self.layout().type_size(&t2)? as i128;
                Ok(Expr::new(ExprKind::Int(sz), Some(Type::U64), loc.clone()))
            }
            ExprKind::StructMakeNamed { .. }
            | ExprKind::RichMatch { .. } | ExprKind::LetElse { .. } | ExprKind::Try(_) | ExprKind::TryOr { .. } => {
                unreachable!("parse-only form must be desugared in elaborate")
            }
            ExprKind::StaticRef { global_ref } => {
                let (cr, g) = self.resolve_global_ref(global_ref)?;
                self.register_concrete_type(&g.ty, active_stack)?;
                self.used_globals.insert(cr.clone(), g);
                Ok(Expr::new(
                    ExprKind::StaticRef { global_ref: cr },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }
            ExprKind::TlsGet { global_ref } => {
                let (cr, g) = self.resolve_global_ref(global_ref)?;
                self.register_concrete_type(&g.ty, active_stack)?;
                self.used_globals.insert(cr.clone(), g);
                Ok(Expr::new(
                    ExprKind::TlsGet { global_ref: cr },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }
            ExprKind::TlsSet { global_ref, val } => {
                let (cr, g) = self.resolve_global_ref(global_ref)?;
                self.register_concrete_type(&g.ty, active_stack)?;
                self.used_globals.insert(cr.clone(), g);
                let v2 = self.specialize_expr(
                    val,
                    cur_mod,
                    tenv,
                    var_env,
                    fn_env,
                    call_env,
                    active_stack,
                    active_retags,
                )?;
                Ok(Expr::new(
                    ExprKind::TlsSet {
                        global_ref: cr,
                        val: Box::new(v2),
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }
            ExprKind::CfnRef { callee } => {
                self.register_concrete_type(&conc_ty, active_stack)?;
                let ikey = resolve_ref_key(callee, Some(cur_mod), &self.impc_by_ref, &self.impc_by_name);
                if let Some((_, im)) = self.impc_by_ref.get(&ikey).cloned() {
                    self.used_imports_c.insert(im.c_name.clone(), im.clone());
                    return Ok(Expr::new(
                        ExprKind::CfnRef {
                            callee: KRef::local(&im.c_name),
                        },
                        Some(conc_ty),
                        loc.clone(),
                    ));
                }
                let ekey = resolve_ref_key(
                    callee,
                    Some(cur_mod),
                    &self.root_export_c_by_ref,
                    &self.root_export_c_by_name,
                );
                if let Some(ex) = self.root_export_c_by_ref.get(&ekey) {
                    return Ok(Expr::new(
                        ExprKind::CfnRef {
                            callee: KRef::local(&ex.name),
                        },
                        Some(conc_ty),
                        loc.clone(),
                    ));
                }
                let fkey = resolve_ref_key(callee, Some(cur_mod), &self.fn_by_ref, &self.fn_by_name);
                let spec_name = self.specialize_fn(
                    &fkey,
                    &[],
                    &HashMap::new(),
                    &BTreeMap::new(),
                    active_stack,
                    None,
                )?;
                Ok(Expr::new(
                    ExprKind::CfnRef {
                        callee: KRef::local(&spec_name),
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::Let { bindings, kind, body, drops } => {
                if matches!(kind, LetKind::Sequential | LetKind::Var) {
                    let mut venv = var_env.clone();
                    let mut fenv = fn_env.clone();
                    let mut aretags = active_retags.clone();
                    let mut retags: Vec<(KRef, KRef)> = Vec::new();
                    let mut acc = Vec::new();
                    for b in bindings {
                        if let ExprKind::Lambda { params, body: lbody, captures } = &b.init.kind {
                            let lret = match b.init.ty_ref() {
                                Type::Fn(_, r, _) => (**r).clone(),
                                _ => lbody.ty_ref().clone(),
                            };
                            let (lname, cps, cexprs, rts) = self.lift_callable(
                                &b.name,
                                params,
                                lbody,
                                &lret,
                                captures,
                                &b.init.loc,
                                cur_mod,
                                tenv,
                                &venv,
                                &fenv,
                                call_env,
                                active_stack,
                                &aretags,
                            )?;
                            for (_, s) in &rts {
                                aretags.insert(self.abort_id(s));
                            }
                            retags.extend(rts);
                            fenv.insert(
                                b.name.clone(),
                                ClosureBinding {
                                    lifted_fn_name: lname,
                                    cap_params: cps,
                                    cap_arg_exprs: cexprs,
                                },
                            );
                        } else {
                            let sinit = self.specialize_expr(
                                &b.init,
                                cur_mod,
                                tenv,
                                &venv,
                                &fenv,
                                call_env,
                                active_stack,
                                &aretags,
                            )?;
                            let bty = match &b.ty_ann {
                                Some(ann) => sty(self, ann)?,
                                None => sinit.ty_ref().clone(),
                            };
                            let (vmode, vty) = match &bty {
                                Type::Ref(inner) => (Mode::Ref, (**inner).clone()),
                                Type::Mut(inner) => (Mode::Mut, (**inner).clone()),
                                _ => (Mode::Owned, bty.clone()),
                            };
                            venv.insert(
                                b.name.clone(),
                                KParam {
                                    name: b.name.clone(),
                                    mode: vmode,
                                    ty: vty,
                                    scoped_to: None,
                                },
                            );
                            acc.push(LetBinding {
                                name: b.name.clone(),
                                mode: b.mode,
                                ty_ann: Some(bty),
                                init: sinit,
                            });
                        }
                    }
                    let sbody = self.specialize_expr(
                        body,
                        cur_mod,
                        tenv,
                        &venv,
                        &fenv,
                        call_env,
                        active_stack,
                        &aretags,
                    )?;
                    let mut sdrops = Vec::with_capacity(drops.len());
                    for d in drops {
                        let dty = sty(self, &d.ty)?;
                        sdrops.push(KDrop {
                            var_name: d.var_name.clone(),
                            ty: dty,
                            loc: d.loc.clone(),
                        });
                    }
                    let inner = if acc.is_empty() {
                        sbody
                    } else {
                        Expr::new(
                            ExprKind::Let {
                                bindings: acc,
                                kind: *kind,
                                body: Box::new(sbody),
                                drops: sdrops,
                            },
                            Some(conc_ty.clone()),
                            loc.clone(),
                        )
                    };
                    Ok(self.closure_boundary(inner, &retags, &conc_ty, loc))
                } else {
                    let mut new_fenv = fn_env.clone();
                    let mut retags = Vec::new();
                    for b in bindings {
                        if let ExprKind::Lambda { params, body: lbody, captures } = &b.init.kind {
                            let lret = match b.init.ty_ref() {
                                Type::Fn(_, r, _) => (**r).clone(),
                                _ => lbody.ty_ref().clone(),
                            };
                            let (lname, cps, cexprs, rts) = self.lift_callable(
                                &b.name,
                                params,
                                lbody,
                                &lret,
                                captures,
                                &b.init.loc,
                                cur_mod,
                                tenv,
                                var_env,
                                fn_env,
                                call_env,
                                active_stack,
                                active_retags,
                            )?;
                            retags.extend(rts);
                            new_fenv.insert(
                                b.name.clone(),
                                ClosureBinding {
                                    lifted_fn_name: lname,
                                    cap_params: cps,
                                    cap_arg_exprs: cexprs,
                                },
                            );
                        }
                    }
                    let mut inner_aretags = active_retags.clone();
                    for (_, s) in &retags {
                        inner_aretags.insert(self.abort_id(s));
                    }
                    let mut val_bs = Vec::new();
                    for b in bindings {
                        if !matches!(b.init.kind, ExprKind::Lambda { .. }) {
                            let sinit = self.specialize_expr(
                                &b.init,
                                cur_mod,
                                tenv,
                                var_env,
                                fn_env,
                                call_env,
                                active_stack,
                                &inner_aretags,
                            )?;
                            let bty = match &b.ty_ann {
                                Some(ann) => sty(self, ann)?,
                                None => sinit.ty_ref().clone(),
                            };
                            val_bs.push(LetBinding {
                                name: b.name.clone(),
                                mode: b.mode,
                                ty_ann: Some(bty),
                                init: sinit,
                            });
                        }
                    }
                    let mut venv2 = var_env.clone();
                    for b in &val_bs {
                        let bty = b.ty_ann.clone().unwrap();
                        let (vmode, vty) = match &bty {
                            Type::Ref(inner) => (Mode::Ref, (**inner).clone()),
                            Type::Mut(inner) => (Mode::Mut, (**inner).clone()),
                            _ => (Mode::Owned, bty),
                        };
                        venv2.insert(
                            b.name.clone(),
                            KParam {
                                name: b.name.clone(),
                                mode: vmode,
                                ty: vty,
                                scoped_to: None,
                            },
                        );
                    }
                    let sbody = self.specialize_expr(
                        body,
                        cur_mod,
                        tenv,
                        &venv2,
                        &new_fenv,
                        call_env,
                        active_stack,
                        &inner_aretags,
                    )?;
                    let mut sdrops = Vec::with_capacity(drops.len());
                    for d in drops {
                        let dty = sty(self, &d.ty)?;
                        sdrops.push(KDrop {
                            var_name: d.var_name.clone(),
                            ty: dty,
                            loc: d.loc.clone(),
                        });
                    }
                    let inner = if val_bs.is_empty() {
                        sbody
                    } else {
                        Expr::new(
                            ExprKind::Let {
                                bindings: val_bs,
                                kind: LetKind::Parallel,
                                body: Box::new(sbody),
                                drops: sdrops,
                            },
                            Some(conc_ty.clone()),
                            loc.clone(),
                        )
                    };
                    Ok(self.closure_boundary(inner, &retags, &conc_ty, loc))
                }
            }

            ExprKind::If { cond, then_br, else_br } => {
                let c = self.specialize_expr(cond, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                let t = self.specialize_expr(then_br, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                let f = self.specialize_expr(else_br, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                Ok(Expr::new(
                    ExprKind::If {
                        cond: Box::new(c),
                        then_br: Box::new(t),
                        else_br: Box::new(f),
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::Begin(es) => {
                let mut out = Vec::with_capacity(es.len());
                for x in es {
                    out.push(self.specialize_expr(x, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?);
                }
                Ok(Expr::new(ExprKind::Begin(out), Some(conc_ty), loc.clone()))
            }

            ExprKind::Call { callee, type_args, args, .. } => {
                // Case 1: local Fn param or let-bound closure (or active view `yield`)
                if let Callee::Local(name) = callee {
                    if name == "yield" {
                        if let Some(ym) = self.view_yield_stack.last().cloned() {
                            let mut sargs = Vec::with_capacity(args.len());
                            for a in args {
                                sargs.push(self.specialize_expr(
                                    a,
                                    cur_mod,
                                    tenv,
                                    var_env,
                                    fn_env,
                                    call_env,
                                    active_stack,
                                    active_retags,
                                )?);
                            }
                            return Ok(Expr::new(
                                ExprKind::Call {
                                    callee: Callee::Local(ym),
                                    type_args: Vec::new(),
                                    ghost_args: Vec::new(),
                                    args: sargs,
                                },
                                Some(conc_ty),
                                loc.clone(),
                            ));
                        }
                    }
                    if let Some(cb) = fn_env.get(name) {
                        let mut sargs = cb.cap_arg_exprs.clone();
                        for a in args {
                            sargs.push(self.specialize_expr(a, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?);
                        }
                        return Ok(Expr::new(
                            ExprKind::Call {
                                callee: Callee::Local(cb.lifted_fn_name.clone()),
                                type_args: Vec::new(),
                                ghost_args: Vec::new(),
                                args: sargs,
                            },
                            Some(conc_ty),
                            loc.clone(),
                        ));
                    }
                    return Err(format!("bedrock [specialize]: {}: unbound closure `{}`", loc, name));
                }

                let Callee::TopLevel(cref) = callee else { unreachable!() };
                // Case 2: imported C function
                let ikey = resolve_ref_key(cref, Some(cur_mod), &self.impc_by_ref, &self.impc_by_name);
                if let Some((_, im)) = self.impc_by_ref.get(&ikey).cloned() {
                    self.used_imports_c.insert(im.c_name.clone(), im.clone());
                    let mut sargs = Vec::with_capacity(args.len());
                    for a in args {
                        sargs.push(self.specialize_expr(a, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?);
                    }
                    return Ok(Expr::new(
                        ExprKind::Call {
                            callee: Callee::Local(im.c_name),
                            type_args: Vec::new(),
                            ghost_args: Vec::new(),
                            args: sargs,
                        },
                        Some(conc_ty),
                        loc.clone(),
                    ));
                }

                // Case 3: top-level Bedrock function
                let fkey = resolve_ref_key(cref, Some(cur_mod), &self.fn_by_ref, &self.fn_by_name);
                let (_, fdecl) = self.fn_by_ref.get(&fkey).copied().ok_or_else(|| {
                    format!("bedrock [specialize]: {}: unresolved call target `{}`", loc, cref.name)
                })?;

                let mut closure_map: HashMap<String, ClosureBinding> = HashMap::new();
                let mut closure_cap_args: Vec<Expr> = Vec::new();
                let mut lambda_retags: Vec<(KRef, KRef)> = Vec::new();

                for (p, a) in fdecl.params.iter().zip(args.iter()) {
                    if matches!(p.ty, Type::Fn(_, _, _)) {
                        match &a.kind {
                            ExprKind::Var { name, top_ref: None } if fn_env.contains_key(name) => {
                                let cb = fn_env.get(name).unwrap().clone();
                                closure_cap_args.extend(cb.cap_arg_exprs.clone());
                                closure_map.insert(p.name.clone(), cb);
                            }
                            ExprKind::Lambda { params, body: lbody, captures } => {
                                let lret = match a.ty_ref() {
                                    Type::Fn(_, r, _) => (**r).clone(),
                                    _ => match &p.ty {
                                        Type::Fn(_, r, _) => (**r).clone(),
                                        _ => lbody.ty_ref().clone(),
                                    },
                                };
                                let (lname, cps, cexprs, rts) = self.lift_callable(
                                    &format!("{}_lambda", fdecl.name),
                                    params,
                                    lbody,
                                    &lret,
                                    captures,
                                    &a.loc,
                                    cur_mod,
                                    tenv,
                                    var_env,
                                    fn_env,
                                    call_env,
                                    active_stack,
                                    active_retags,
                                )?;
                                closure_cap_args.extend(cexprs.clone());
                                lambda_retags.extend(rts);
                                closure_map.insert(
                                    p.name.clone(),
                                    ClosureBinding {
                                        lifted_fn_name: lname,
                                        cap_params: cps,
                                        cap_arg_exprs: cexprs,
                                    },
                                );
                            }
                            _ => {
                                return Err(format!(
                                    "bedrock [specialize]: {}: expected lambda or Fn param for `{}` calling `{}`",
                                    loc, p.name, fdecl.name
                                ));
                            }
                        }
                    }
                }

                let mut call_val_aretags = active_retags.clone();
                for (_, s) in &lambda_retags {
                    call_val_aretags.insert(self.abort_id(s));
                }
                let mut val_args = Vec::new();
                for (p, a) in fdecl.params.iter().zip(args.iter()) {
                    if !matches!(p.ty, Type::Fn(_, _, _)) {
                        val_args.push(self.specialize_expr(
                            a,
                            cur_mod,
                            tenv,
                            var_env,
                            fn_env,
                            call_env,
                            active_stack,
                            &call_val_aretags,
                        )?);
                    }
                }

                let conc_targs: Vec<Type> = if fdecl.forall.is_empty() {
                    Vec::new()
                } else if !type_args.is_empty() {
                    let mut ts = Vec::with_capacity(type_args.len());
                    for ta in type_args {
                        ts.push(sty(self, ta)?);
                    }
                    ts
                } else {
                    let mut inferred = HashMap::new();
                    let val_params: Vec<&KParam> = fdecl
                        .params
                        .iter()
                        .filter(|p| !matches!(p.ty, Type::Fn(_, _, _)))
                        .collect();
                    for (p, va) in val_params.iter().zip(val_args.iter()) {
                        unify_type_var(&p.ty, va.ty_ref(), &mut inferred);
                    }
                    let mut ts = Vec::with_capacity(fdecl.forall.len());
                    for tv in &fdecl.forall {
                        ts.push(inferred.get(tv).cloned().ok_or_else(|| {
                            format!(
                                "bedrock [specialize]: {}: could not infer type arg `{}` for `{}`",
                                loc, tv, fdecl.name
                            )
                        })?);
                    }
                    ts
                };

                let needed_call_effs: BTreeSet<KRef> = self
                    .fn_call_effs_cache
                    .get(&fkey)
                    .map(|s| s.iter().cloned().collect())
                    .unwrap_or_default();
                let mut callee_hmap: BTreeMap<KRef, HandlerBinding> = BTreeMap::new();
                for ek in needed_call_effs {
                    let hb = call_env.get(&ek).cloned().ok_or_else(|| {
                        format!(
                            "bedrock [specialize]: {}: unhandled #:call effect `{}` when calling `{}`",
                            loc, ek.name, fdecl.name
                        )
                    })?;
                    callee_hmap.insert(ek, hb);
                }
                let (_, handler_cap_args, _, _) = dedup_handler_captures(&callee_hmap);

                let spec_target = self.specialize_fn(
                    &fkey,
                    &conc_targs,
                    &closure_map,
                    &callee_hmap,
                    active_stack,
                    None,
                )?;
                let mut all_call_args = val_args;
                all_call_args.extend(closure_cap_args);
                all_call_args.extend(handler_cap_args);
                let call_expr = Expr::new(
                    ExprKind::Call {
                        callee: Callee::Local(spec_target),
                        type_args: Vec::new(),
                        ghost_args: Vec::new(),
                        args: all_call_args,
                    },
                    Some(conc_ty.clone()),
                    loc.clone(),
                );
                Ok(self.closure_boundary(call_expr, &lambda_retags, &conc_ty, loc))
            }

            ExprKind::TailCall { callee, type_args, args } => {
                let fkey = resolve_ref_key(callee, Some(cur_mod), &self.fn_by_ref, &self.fn_by_name);
                let (_, fdecl) = self.fn_by_ref.get(&fkey).copied().ok_or_else(|| {
                    format!(
                        "bedrock [specialize]: {}: unknown function `{}` in `tail-call`",
                        loc, callee.name
                    )
                })?;
                let mut val_args = Vec::with_capacity(args.len());
                for a in args {
                    val_args.push(self.specialize_expr(
                        a,
                        cur_mod,
                        tenv,
                        var_env,
                        fn_env,
                        call_env,
                        active_stack,
                        active_retags,
                    )?);
                }
                let conc_targs: Vec<Type> = if fdecl.forall.is_empty() {
                    Vec::new()
                } else if !type_args.is_empty() {
                    let mut ts = Vec::with_capacity(type_args.len());
                    for ta in type_args {
                        ts.push(sty(self, ta)?);
                    }
                    ts
                } else {
                    let mut inferred = HashMap::new();
                    for (p, va) in fdecl.params.iter().zip(val_args.iter()) {
                        unify_type_var(&p.ty, va.ty_ref(), &mut inferred);
                    }
                    let mut ts = Vec::with_capacity(fdecl.forall.len());
                    for tv in &fdecl.forall {
                        ts.push(inferred.get(tv).cloned().ok_or_else(|| {
                            format!(
                                "bedrock [specialize]: {}: could not infer type arg `{}` for tail-call `{}`",
                                loc, tv, fdecl.name
                            )
                        })?);
                    }
                    ts
                };
                let needed_call_effs: BTreeSet<KRef> = self
                    .fn_call_effs_cache
                    .get(&fkey)
                    .map(|s| s.iter().cloned().collect())
                    .unwrap_or_default();
                let mut callee_hmap: BTreeMap<KRef, HandlerBinding> = BTreeMap::new();
                for ek in needed_call_effs {
                    let hb = call_env.get(&ek).cloned().ok_or_else(|| {
                        format!(
                            "bedrock [specialize]: {}: unhandled #:call effect `{}` when tail-calling `{}`",
                            loc, ek.name, fdecl.name
                        )
                    })?;
                    callee_hmap.insert(ek, hb);
                }
                let (_, handler_cap_args, _, _) = dedup_handler_captures(&callee_hmap);
                let spec_target = self.specialize_fn(
                    &fkey,
                    &conc_targs,
                    &HashMap::new(),
                    &callee_hmap,
                    active_stack,
                    None,
                )?;
                let mut all_call_args = val_args;
                all_call_args.extend(handler_cap_args);
                Ok(Expr::new(
                    ExprKind::TailCall {
                        callee: KRef::local(spec_target),
                        type_args: Vec::new(),
                        args: all_call_args,
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::Dispatch { table, index, args, tail } => {
                let dt_key = resolve_ref_key(
                    table,
                    Some(cur_mod),
                    &self.dispatch_table_by_ref,
                    &self.dispatch_table_by_name,
                );
                let (dt_mod, dt) =
                    self.dispatch_table_by_ref.get(&dt_key).cloned().ok_or_else(|| {
                        format!(
                            "bedrock [specialize]: {}: unknown dispatch table `{}`",
                            loc, table.name
                        )
                    })?;
                let sidx = self.specialize_expr(
                    index,
                    cur_mod,
                    tenv,
                    var_env,
                    fn_env,
                    call_env,
                    active_stack,
                    active_retags,
                )?;
                let mut sargs = Vec::with_capacity(args.len());
                for a in args {
                    sargs.push(self.specialize_expr(
                        a,
                        cur_mod,
                        tenv,
                        var_env,
                        fn_env,
                        call_env,
                        active_stack,
                        active_retags,
                    )?);
                }
                let mut needed_call_effs: BTreeSet<KRef> = BTreeSet::new();
                for eref in &dt.entries {
                    let ekey = resolve_ref_key(eref, Some(&dt_mod), &self.fn_by_ref, &self.fn_by_name);
                    if let Some(es) = self.fn_call_effs_cache.get(&ekey) {
                        needed_call_effs.extend(es.iter().cloned());
                    }
                }
                let mut callee_hmap: BTreeMap<KRef, HandlerBinding> = BTreeMap::new();
                let mut hkey_parts: Vec<String> = Vec::new();
                for ek in needed_call_effs {
                    let hb = call_env.get(&ek).cloned().ok_or_else(|| {
                        format!(
                            "bedrock [specialize]: {}: unhandled #:call effect `{}` when dispatching `{}`",
                            loc, ek.name, dt.name
                        )
                    })?;
                    hkey_parts.push(format!("{}={}", ref_sort_key(&ek), hb.lifted_fn_name));
                    callee_hmap.insert(ek, hb);
                }
                let (dedup_params, handler_cap_args, cap_sharing, total_caps) =
                    dedup_handler_captures(&callee_hmap);
                let mut dt_spec_key = format!("{}|h={}", ref_sort_key(&dt_key), hkey_parts.join(","));
                if dedup_params.len() < total_caps {
                    dt_spec_key.push_str("|s=");
                    dt_spec_key.push_str(&format_cap_sharing(&cap_sharing));
                }
                let spec_dt_name = if let Some(existing) = self.dispatch_table_memo.get(&dt_spec_key) {
                    existing.clone()
                } else {
                    let name = self.content_named(&dt.name, &dt_spec_key, hkey_parts.is_empty());
                    self.dispatch_table_memo.insert(dt_spec_key, name.clone());
                    let mut spec_entries = Vec::with_capacity(dt.entries.len());
                    for eref in &dt.entries {
                        let ekey = resolve_ref_key(eref, Some(&dt_mod), &self.fn_by_ref, &self.fn_by_name);
                        let se = self.specialize_fn(
                            &ekey,
                            &[],
                            &HashMap::new(),
                            &callee_hmap,
                            active_stack,
                            None,
                        )?;
                        spec_entries.push(se);
                    }
                    let mut all_params = dt.params.clone();
                    all_params.extend(dedup_params);
                    for p in &all_params {
                        self.register_concrete_type(&p.ty, active_stack)?;
                    }
                    self.register_concrete_type(&dt.ret_ty, active_stack)?;
                    self.spec_dispatch_tables.push(SpecDispatchTable {
                        name: name.clone(),
                        cc: dt.cc,
                        entries: spec_entries,
                        params: all_params,
                        ret_ty: dt.ret_ty.clone(),
                    });
                    name
                };
                sargs.extend(handler_cap_args);
                Ok(Expr::new(
                    ExprKind::Dispatch {
                        table: KRef::local(spec_dt_name),
                        index: Box::new(sidx),
                        args: sargs,
                        tail: *tail,
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::Prim { op, type_arg, order, args } if op == "closure-pack-cfn" => {
                // Lower `(closure-pack-cfn thunk k)` into a synthesized C-ABI trampoline
                // `fn(raw_env: *mut u8) -> Unit` + heap-packed capture env struct (when
                // captures are non-empty) and invoke `k(cfn_ref(tramp), ctx_ptr)`.
                let (thunk_fn, cap_params, cap_arg_exprs) = match &args[0].kind {
                    ExprKind::Var { name, top_ref: None } if fn_env.contains_key(name) => {
                        let cb = fn_env.get(name).unwrap().clone();
                        (cb.lifted_fn_name, cb.cap_params, cb.cap_arg_exprs)
                    }
                    ExprKind::Lambda { params, body: lbody, captures } => {
                        let (lname, cps, cexprs, rts) = self.lift_callable(
                            "thread_thunk",
                            params,
                            lbody,
                            &Type::Unit,
                            captures,
                            &args[0].loc,
                            cur_mod,
                            tenv,
                            var_env,
                            fn_env,
                            call_env,
                            active_stack,
                            active_retags,
                        )?;
                        if !rts.is_empty() {
                            return Err(format!(
                                "bedrock [specialize]: {}: `closure-pack-cfn` thunk cannot perform `#:abort` effects across thread boundary",
                                args[0].loc
                            ));
                        }
                        (lname, cps, cexprs)
                    }
                    _ => {
                        return Err(format!(
                            "bedrock [specialize]: {}: `closure-pack-cfn` expects a closure as its first argument",
                            args[0].loc
                        ));
                    }
                };
                if self
                    .spec_fn_may_abort_map
                    .get(&thunk_fn)
                    .is_some_and(|s| s.len() != 0)
                {
                    return Err(format!(
                        "bedrock [specialize]: {}: `closure-pack-cfn` thunk `{}` cannot perform `#:abort` effects across thread boundary",
                        args[0].loc, thunk_fn
                    ));
                }

                let (k_fn, k_cap_args) = match &args[1].kind {
                    ExprKind::Var { name, top_ref: None } if fn_env.contains_key(name) => {
                        let kb = fn_env.get(name).unwrap().clone();
                        (kb.lifted_fn_name, kb.cap_arg_exprs)
                    }
                    ExprKind::Lambda { params, body: lbody, captures } => {
                        let (lname, _cps, cexprs, _rts) = self.lift_callable(
                            "closure_pack_k",
                            params,
                            lbody,
                            &Type::I64,
                            captures,
                            &args[1].loc,
                            cur_mod,
                            tenv,
                            var_env,
                            fn_env,
                            call_env,
                            active_stack,
                            active_retags,
                        )?;
                        (lname, cexprs)
                    }
                    _ => {
                        return Err(format!(
                            "bedrock [specialize]: {}: `closure-pack-cfn` expects a continuation closure as its second argument",
                            args[1].loc
                        ));
                    }
                };

                let tramp_id = self.view_inline_counter;
                self.view_inline_counter += 1;
                let tramp_name = self.content_named(
                    &format!("__bedrock_thread_tramp_{}", tramp_id),
                    &format!("tramp:{}:{}", thunk_fn, tramp_id),
                    true,
                );
                let u8_ptr_ty = Type::Ptr(Box::new(Type::U8));
                let entry_cfn_ty = Type::CFn(vec![u8_ptr_ty.clone()], Box::new(Type::Unit));
                let entry_ref_expr = Expr::new(
                    ExprKind::CfnRef {
                        callee: KRef::local(&tramp_name),
                    },
                    Some(entry_cfn_ty),
                    loc.clone(),
                );

                if cap_params.is_empty() {
                    let tramp_body = Expr::new(
                        ExprKind::Call {
                            callee: Callee::Local(thunk_fn.clone()),
                            type_args: Vec::new(),
                            ghost_args: Vec::new(),
                            args: Vec::new(),
                        },
                        Some(Type::Unit),
                        loc.clone(),
                    );
                    self.spec_fn_may_abort_map
                        .insert(tramp_name.clone(), AbortSet::default());
                    self.spec_fns.push(SpecFn {
                        name: tramp_name,
                        is_export: false,
                        is_lifted_callable: true,
                        params: vec![KParam {
                            name: "__raw_env".into(),
                            mode: Mode::Owned,
                            ty: u8_ptr_ty.clone(),
                            scoped_to: None,
                        }],
                        ret_ty: Type::Unit,
                        abort_effects: Vec::new(),
                        body: tramp_body,
                        loc: loc.clone(),
                        attrs: FnAttrs::default(),
                        requires: Vec::new(),
                    });
                    let null_ctx = Expr::new(
                        ExprKind::Prim {
                            op: "null-ptr".into(),
                            type_arg: Some(Type::U8),
                            order: None,
                            args: Vec::new(),
                        },
                        Some(u8_ptr_ty),
                        loc.clone(),
                    );
                    let mut all_k_args = k_cap_args;
                    all_k_args.push(entry_ref_expr);
                    all_k_args.push(null_ctx);
                    return Ok(Expr::new(
                        ExprKind::Call {
                            callee: Callee::Local(k_fn),
                            type_args: Vec::new(),
                            ghost_args: Vec::new(),
                            args: all_k_args,
                        },
                        Some(Type::I64),
                        loc.clone(),
                    ));
                }

                // Non-empty captures: synthesize env struct + heap pack + trampoline unpack.
                // Pack immutable copyable scalar `Ref` captures (e.g., `(Ptr T)`, integers, `bool`,
                // `f64`, `(CFn ...)`) by VALUE into the env struct rather than taking a stack
                // pointer via `ref-as-ptr` so frames returning before the trampoline runs never
                // leave dangling stack pointers (e.g., `os-thread-spawn` / `os-scope-fork!`).
                let cap_is_copy_scalar: Vec<bool> = cap_params
                    .iter()
                    .map(|cp| {
                        cp.mode == Mode::Ref
                            && !cp.ty.is_aggregate()
                            && !self.layout().is_resource(&cp.ty)
                            && !matches!(
                                cp.ty,
                                Type::Slice(_, _)
                                    | Type::Fn(_, _, _)
                                    | Type::Var(_)
                                    | Type::Ref(_)
                                    | Type::Mut(_)
                            )
                    })
                    .collect();
                let env_struct_name = format!("__BedrockThreadEnv_{}", tramp_id);
                let env_struct_ref = KRef::local(&env_struct_name);
                let env_struct_ty = Type::Struct(env_struct_ref, Vec::new());
                let env_ptr_ty = Type::Ptr(Box::new(env_struct_ty.clone()));
                let mut fields = Vec::with_capacity(cap_params.len());
                for (i, cp) in cap_params.iter().enumerate() {
                    let fty = if cap_is_copy_scalar[i] {
                        cp.ty.clone()
                    } else {
                        match cp.mode {
                            Mode::Owned => cp.ty.clone(),
                            Mode::Ref | Mode::Mut => match &cp.ty {
                                Type::Slice(elem, _) => Type::Ptr(elem.clone()),
                                other => Type::Ptr(Box::new(other.clone())),
                            },
                        }
                    };
                    fields.push(KField {
                        name: format!("f{}", i),
                        ty: fty,
                        align: None,
                        inline: false,
                    });
                }
                let env_decl = DStruct {
                    name: env_struct_name.clone(),
                    forall: Vec::new(),
                    layout: StructLayoutKind::C,
                    drop_fn: None,
                    fields: fields.clone(),
                    invariant: None,
                    send: true,
                    static_zero: false,
                    linear: false,
                    align: None,
                    derives: Vec::new(),
                    loc: loc.clone(),
                };
                self.struct_by_ref.insert(env_struct_ref, env_decl);
                self.struct_by_name.insert(env_struct_name, env_struct_ref);
                self.register_concrete_type(&env_struct_ty, active_stack)?;

                // Build trampoline body:
                //   let __ep = (ptr-cast Env __raw_env);
                //   let __env = (ptr-read __ep);
                //   let __cap_val_i = (field __env fi); ... (for copyable scalar Ref captures)
                //   (ptr-free! __ep);
                //   <unpack refs via let-view> (thunk_fn args...)
                let env_var = Expr::new(
                    ExprKind::Var {
                        name: "__env".into(),
                        top_ref: None,
                    },
                    Some(env_struct_ty.clone()),
                    loc.clone(),
                );
                let mut call_args = Vec::with_capacity(cap_params.len());
                let mut view_wrappers: Vec<(bool, String, Expr, Type)> = Vec::new();
                let mut scalar_bindings: Vec<LetBinding> = Vec::new();
                for (i, (cp, fld)) in cap_params.iter().zip(fields.iter()).enumerate() {
                    let fexpr = Expr::new(
                        ExprKind::Field {
                            target: Box::new(env_var.clone()),
                            field_name: fld.name.clone(),
                        },
                        Some(fld.ty.clone()),
                        loc.clone(),
                    );
                    if cap_is_copy_scalar[i] {
                        let sname = format!("__cap_val_{}", i);
                        scalar_bindings.push(LetBinding {
                            name: sname.clone(),
                            mode: Mode::Owned,
                            ty_ann: Some(cp.ty.clone()),
                            init: fexpr,
                        });
                        call_args.push(Expr::new(
                            ExprKind::Var {
                                name: sname,
                                top_ref: None,
                            },
                            Some(cp.ty.clone()),
                            loc.clone(),
                        ));
                    } else {
                        match cp.mode {
                            Mode::Owned => call_args.push(fexpr),
                            Mode::Ref | Mode::Mut => {
                                if matches!(cp.ty, Type::Slice(_, _)) {
                                    call_args.push(Expr::new(
                                        ExprKind::Prim {
                                            op: "slice-from-raw-parts".into(),
                                            type_arg: None,
                                            order: None,
                                            args: vec![
                                                fexpr,
                                                Expr::new(
                                                    ExprKind::Int(0),
                                                    Some(Type::U64),
                                                    loc.clone(),
                                                ),
                                            ],
                                        },
                                        Some(cp.ty.clone()),
                                        loc.clone(),
                                    ));
                                } else {
                                    let rname = format!("__cap_ref_{}", i);
                                    call_args.push(Expr::new(
                                        ExprKind::Var {
                                            name: rname.clone(),
                                            top_ref: None,
                                        },
                                        Some(cp.ty.clone()),
                                        loc.clone(),
                                    ));
                                    view_wrappers.push((
                                        cp.mode == Mode::Mut,
                                        rname,
                                        fexpr,
                                        cp.ty.clone(),
                                    ));
                                }
                            }
                        }
                    }
                }
                let mut inner_call = Expr::new(
                    ExprKind::Call {
                        callee: Callee::Local(thunk_fn.clone()),
                        type_args: Vec::new(),
                        ghost_args: Vec::new(),
                        args: call_args,
                    },
                    Some(Type::Unit),
                    loc.clone(),
                );
                for (is_mut, rname, ptr_expr, elem_ty) in view_wrappers.into_iter().rev() {
                    let s1 = Expr::new(
                        ExprKind::Prim {
                            op: "slice-from-raw-parts".into(),
                            type_arg: None,
                            order: None,
                            args: vec![
                                ptr_expr,
                                Expr::new(ExprKind::Int(1), Some(Type::U64), loc.clone()),
                            ],
                        },
                        Some(Type::Slice(Box::new(elem_ty), Box::new(Ix::Lit(1, 64)))),
                        loc.clone(),
                    );
                    inner_call = Expr::new(
                        ExprKind::LetView {
                            is_mut,
                            names: vec![rname],
                            view: ViewExpr::SliceAt(
                                Box::new(s1),
                                Box::new(Expr::new(ExprKind::Int(0), Some(Type::U64), loc.clone())),
                            ),
                            body: Box::new(inner_call),
                        },
                        Some(Type::Unit),
                        loc.clone(),
                    );
                }
                let ep_var = Expr::new(
                    ExprKind::Var {
                        name: "__ep".into(),
                        top_ref: None,
                    },
                    Some(env_ptr_ty.clone()),
                    loc.clone(),
                );
                let free_ep = Expr::new(
                    ExprKind::Prim {
                        op: "ptr-free!".into(),
                        type_arg: None,
                        order: None,
                        args: vec![ep_var.clone()],
                    },
                    Some(Type::Unit),
                    loc.clone(),
                );
                let mut tramp_bindings = vec![
                    LetBinding {
                        name: "__ep".into(),
                        mode: Mode::Owned,
                        ty_ann: Some(env_ptr_ty.clone()),
                        init: Expr::new(
                            ExprKind::Prim {
                                op: "ptr-cast".into(),
                                type_arg: Some(env_struct_ty.clone()),
                                order: None,
                                args: vec![Expr::new(
                                    ExprKind::Var {
                                        name: "__raw_env".into(),
                                        top_ref: None,
                                    },
                                    Some(u8_ptr_ty.clone()),
                                    loc.clone(),
                                )],
                            },
                            Some(env_ptr_ty.clone()),
                            loc.clone(),
                        ),
                    },
                    LetBinding {
                        name: "__env".into(),
                        mode: Mode::Owned,
                        ty_ann: Some(env_struct_ty.clone()),
                        init: Expr::new(
                            ExprKind::Prim {
                                op: "ptr-read".into(),
                                type_arg: None,
                                order: None,
                                args: vec![ep_var.clone()],
                            },
                            Some(env_struct_ty.clone()),
                            loc.clone(),
                        ),
                    },
                ];
                tramp_bindings.extend(scalar_bindings);
                let tramp_body = Expr::new(
                    ExprKind::Let {
                        bindings: tramp_bindings,
                        kind: LetKind::Sequential,
                        body: Box::new(Expr::new(
                            ExprKind::Begin(vec![free_ep, inner_call]),
                            Some(Type::Unit),
                            loc.clone(),
                        )),
                        drops: Vec::new(),
                    },
                    Some(Type::Unit),
                    loc.clone(),
                );
                self.spec_fn_may_abort_map
                    .insert(tramp_name.clone(), AbortSet::default());
                self.spec_fns.push(SpecFn {
                    name: tramp_name,
                    is_export: false,
                    is_lifted_callable: true,
                    params: vec![KParam {
                        name: "__raw_env".into(),
                        mode: Mode::Owned,
                        ty: u8_ptr_ty.clone(),
                        scoped_to: None,
                    }],
                    ret_ty: Type::Unit,
                    abort_effects: Vec::new(),
                    body: tramp_body,
                    loc: loc.clone(),
                    attrs: FnAttrs::default(),
                    requires: Vec::new(),
                });

                // Build call-site pack + call k + free on error (`< 0`).
                let mut packed_fields = Vec::with_capacity(cap_params.len());
                for (i, ((cp, carg), fld)) in cap_params
                    .iter()
                    .zip(cap_arg_exprs.iter())
                    .zip(fields.iter())
                    .enumerate()
                {
                    let packed = if cap_is_copy_scalar[i] {
                        carg.clone()
                    } else {
                        match cp.mode {
                            Mode::Owned => carg.clone(),
                            Mode::Ref | Mode::Mut => {
                                let prim_op = if matches!(cp.ty, Type::Slice(_, _)) {
                                    "slice-as-ptr"
                                } else if cp.mode == Mode::Mut {
                                    "mut-as-ptr"
                                } else {
                                    "ref-as-ptr"
                                };
                                Expr::new(
                                    ExprKind::Prim {
                                        op: prim_op.into(),
                                        type_arg: None,
                                        order: None,
                                        args: vec![carg.clone()],
                                    },
                                    Some(fld.ty.clone()),
                                    loc.clone(),
                                )
                            }
                        }
                    };
                    packed_fields.push(packed);
                }
                let ep_name = format!("__pack_ep_{}", tramp_id);
                let rc_name = format!("__pack_rc_{}", tramp_id);
                let caller_ep_var = Expr::new(
                    ExprKind::Var {
                        name: ep_name.clone(),
                        top_ref: None,
                    },
                    Some(env_ptr_ty.clone()),
                    loc.clone(),
                );
                let alloc_ep = Expr::new(
                    ExprKind::Prim {
                        op: "ptr-alloc".into(),
                        type_arg: Some(env_struct_ty.clone()),
                        order: None,
                        args: vec![Expr::new(ExprKind::Int(1), Some(Type::U64), loc.clone())],
                    },
                    Some(env_ptr_ty.clone()),
                    loc.clone(),
                );
                let write_ep = Expr::new(
                    ExprKind::Prim {
                        op: "ptr-write!".into(),
                        type_arg: None,
                        order: None,
                        args: vec![
                            caller_ep_var.clone(),
                            Expr::new(
                                ExprKind::StructMake {
                                    struct_ref: env_struct_ref,
                                    type_args: Vec::new(),
                                    field_exprs: packed_fields,
                                    union_field: None,
                                },
                                Some(env_struct_ty),
                                loc.clone(),
                            ),
                        ],
                    },
                    Some(Type::Unit),
                    loc.clone(),
                );
                let cast_ctx = Expr::new(
                    ExprKind::Prim {
                        op: "ptr-cast".into(),
                        type_arg: Some(Type::U8),
                        order: None,
                        args: vec![caller_ep_var.clone()],
                    },
                    Some(u8_ptr_ty),
                    loc.clone(),
                );
                let mut all_k_args = k_cap_args;
                all_k_args.push(entry_ref_expr);
                all_k_args.push(cast_ctx);
                let call_k = Expr::new(
                    ExprKind::Call {
                        callee: Callee::Local(k_fn),
                        type_args: Vec::new(),
                        ghost_args: Vec::new(),
                        args: all_k_args,
                    },
                    Some(Type::I64),
                    loc.clone(),
                );
                let rc_var = Expr::new(
                    ExprKind::Var {
                        name: rc_name.clone(),
                        top_ref: None,
                    },
                    Some(Type::I64),
                    loc.clone(),
                );
                let free_on_err = Expr::new(
                    ExprKind::If {
                        cond: Box::new(Expr::new(
                            ExprKind::Prim {
                                op: "<".into(),
                                type_arg: None,
                                order: None,
                                args: vec![
                                    rc_var.clone(),
                                    Expr::new(ExprKind::Int(0), Some(Type::I64), loc.clone()),
                                ],
                            },
                            Some(Type::Bool),
                            loc.clone(),
                        )),
                        then_br: Box::new(Expr::new(
                            ExprKind::Begin(vec![
                                Expr::new(
                                    ExprKind::Prim {
                                        op: "ptr-free!".into(),
                                        type_arg: None,
                                        order: None,
                                        args: vec![caller_ep_var],
                                    },
                                    Some(Type::Unit),
                                    loc.clone(),
                                ),
                                rc_var.clone(),
                            ]),
                            Some(Type::I64),
                            loc.clone(),
                        )),
                        else_br: Box::new(rc_var),
                    },
                    Some(Type::I64),
                    loc.clone(),
                );
                Ok(Expr::new(
                    ExprKind::Let {
                        bindings: vec![LetBinding {
                            name: ep_name,
                            mode: Mode::Owned,
                            ty_ann: Some(env_ptr_ty),
                            init: alloc_ep,
                        }],
                        kind: LetKind::Sequential,
                        body: Box::new(Expr::new(
                            ExprKind::Begin(vec![
                                write_ep,
                                Expr::new(
                                    ExprKind::Let {
                                        bindings: vec![LetBinding {
                                            name: rc_name,
                                            mode: Mode::Owned,
                                            ty_ann: Some(Type::I64),
                                            init: call_k,
                                        }],
                                        kind: LetKind::Sequential,
                                        body: Box::new(free_on_err),
                                        drops: Vec::new(),
                                    },
                                    Some(Type::I64),
                                    loc.clone(),
                                ),
                            ]),
                            Some(Type::I64),
                            loc.clone(),
                        )),
                        drops: Vec::new(),
                    },
                    Some(Type::I64),
                    loc.clone(),
                ))
            }

            ExprKind::Prim { op, type_arg, order, args } => {
                let targ2 = match type_arg {
                    Some(t) => Some(sty(self, t)?),
                    None => None,
                };
                let mut args2 = Vec::with_capacity(args.len());
                for a in args {
                    args2.push(self.specialize_expr(a, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?);
                }
                Ok(Expr::new(
                    ExprKind::Prim {
                        op: op.clone(),
                        type_arg: targ2,
                        order: order.clone(),
                        args: args2,
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::Lambda { .. } => Err(format!(
                "bedrock [specialize]: {}: unexpected standalone lambda outside call/let",
                loc
            )),

            ExprKind::StructMake { struct_ref, type_args, field_exprs, union_field } => {
                let mut conc_targs = Vec::with_capacity(type_args.len());
                for ta in type_args {
                    conc_targs.push(sty(self, ta)?);
                }
                let skey = resolve_ref_key(struct_ref, Some(cur_mod), &self.struct_by_ref, &self.struct_by_name);
                self.register_concrete_type(&Type::Struct(skey.clone(), conc_targs.clone()), active_stack)?;
                let mut fs2 = Vec::with_capacity(field_exprs.len());
                for fe in field_exprs {
                    fs2.push(self.specialize_expr(fe, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?);
                }
                Ok(Expr::new(
                    ExprKind::StructMake {
                        struct_ref: skey,
                        type_args: conc_targs,
                        field_exprs: fs2,
                        union_field: union_field.clone(),
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::DestructStruct { struct_ref, type_args, fields, field_types, target, body, drops } => {
                let mut conc_targs = Vec::with_capacity(type_args.len());
                for ta in type_args {
                    conc_targs.push(sty(self, ta)?);
                }
                let skey = resolve_ref_key(struct_ref, Some(cur_mod), &self.struct_by_ref, &self.struct_by_name);
                self.register_concrete_type(&Type::Struct(skey.clone(), conc_targs.clone()), active_stack)?;
                let starget = self.specialize_expr(target, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                let mut conc_ftys = Vec::with_capacity(field_types.len());
                for ft in field_types {
                    conc_ftys.push(sty(self, ft)?);
                }
                let mut venv2 = var_env.clone();
                for (fn_name, fty) in fields.iter().zip(conc_ftys.iter()) {
                    venv2.insert(
                        fn_name.clone(),
                        KParam {
                            name: fn_name.clone(),
                            mode: Mode::Owned,
                            ty: fty.clone(),
                            scoped_to: None,
                        },
                    );
                }
                let sbody = self.specialize_expr(body, cur_mod, tenv, &venv2, fn_env, call_env, active_stack, active_retags)?;
                let mut sdrops = Vec::with_capacity(drops.len());
                for d in drops {
                    let dty = sty(self, &d.ty)?;
                    sdrops.push(KDrop {
                        var_name: d.var_name.clone(),
                        ty: dty,
                        loc: d.loc.clone(),
                    });
                }
                Ok(Expr::new(
                    ExprKind::DestructStruct {
                        struct_ref: skey,
                        type_args: conc_targs,
                        fields: fields.clone(),
                        field_types: conc_ftys,
                        target: Box::new(starget),
                        body: Box::new(sbody),
                        drops: sdrops,
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::Field { target, field_name } => {
                let t2 = self.specialize_expr(target, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                Ok(Expr::new(
                    ExprKind::Field {
                        target: Box::new(t2),
                        field_name: field_name.clone(),
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::SetField { target, field_name, val, return_old } => {
                let t2 = self.specialize_expr(target, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                let v2 = self.specialize_expr(val, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                Ok(Expr::new(
                    ExprKind::SetField {
                        target: Box::new(t2),
                        field_name: field_name.clone(),
                        val: Box::new(v2),
                        return_old: *return_old,
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::ArrayMake(es) => {
                let mut out = Vec::with_capacity(es.len());
                for x in es {
                    out.push(self.specialize_expr(x, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?);
                }
                Ok(Expr::new(ExprKind::ArrayMake(out), Some(conc_ty), loc.clone()))
            }

            ExprKind::ArrayRepeat { val, count } => {
                let v2 = self.specialize_expr(val, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                Ok(Expr::new(
                    ExprKind::ArrayRepeat {
                        val: Box::new(v2),
                        count: *count,
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::ArrayRef { target, index } => {
                let t2 = self.specialize_expr(target, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                let i2 = self.specialize_expr(index, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                Ok(Expr::new(
                    ExprKind::ArrayRef {
                        target: Box::new(t2),
                        index: Box::new(i2),
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::ArraySet { target, index, val } => {
                let t2 = self.specialize_expr(target, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                let i2 = self.specialize_expr(index, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                let v2 = self.specialize_expr(val, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                Ok(Expr::new(
                    ExprKind::ArraySet {
                        target: Box::new(t2),
                        index: Box::new(i2),
                        val: Box::new(v2),
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::SliceRef { target, index } => {
                let t2 = self.specialize_expr(target, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                let i2 = self.specialize_expr(index, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                Ok(Expr::new(
                    ExprKind::SliceRef {
                        target: Box::new(t2),
                        index: Box::new(i2),
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::SliceSet { target, index, val } => {
                let t2 = self.specialize_expr(target, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                let i2 = self.specialize_expr(index, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                let v2 = self.specialize_expr(val, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                Ok(Expr::new(
                    ExprKind::SliceSet {
                        target: Box::new(t2),
                        index: Box::new(i2),
                        val: Box::new(v2),
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::UnionMake { union_ref, type_args, tag, field_exprs } => {
                let mut conc_targs = Vec::with_capacity(type_args.len());
                for ta in type_args {
                    conc_targs.push(sty(self, ta)?);
                }
                let ukey = resolve_ref_key(union_ref, Some(cur_mod), &self.union_by_ref, &self.union_by_name);
                self.register_concrete_type(&Type::Union(ukey.clone(), conc_targs.clone()), active_stack)?;
                let mut fs2 = Vec::with_capacity(field_exprs.len());
                for fe in field_exprs {
                    fs2.push(self.specialize_expr(fe, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?);
                }
                Ok(Expr::new(
                    ExprKind::UnionMake {
                        union_ref: ukey,
                        type_args: conc_targs,
                        tag: tag.clone(),
                        field_exprs: fs2,
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::Match { target, target_mode, arms } => {
                let starget = self.specialize_expr(target, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                let mut sarms = Vec::with_capacity(arms.len());
                for arm in arms {
                    let mut vtypes = Vec::with_capacity(arm.var_types.len());
                    for vt in &arm.var_types {
                        vtypes.push(sty(self, vt)?);
                    }
                    let mut venv2 = var_env.clone();
                    for ((vn, &vm), vt) in arm.vars.iter().zip(arm.var_modes.iter()).zip(vtypes.iter()) {
                        let (eff_mode, eff_ty) = match vt {
                            Type::Ref(inner) => (Mode::Ref, (**inner).clone()),
                            Type::Mut(inner) => (Mode::Mut, (**inner).clone()),
                            _ => (vm, vt.clone()),
                        };
                        venv2.insert(
                            vn.clone(),
                            KParam {
                                name: vn.clone(),
                                mode: eff_mode,
                                ty: eff_ty,
                                scoped_to: None,
                            },
                        );
                    }
                    let sbody = self.specialize_expr(&arm.body, cur_mod, tenv, &venv2, fn_env, call_env, active_stack, active_retags)?;
                    let mut sdrops = Vec::with_capacity(arm.drops.len());
                    for d in &arm.drops {
                        let dty = sty(self, &d.ty)?;
                        sdrops.push(KDrop {
                            var_name: d.var_name.clone(),
                            ty: dty,
                            loc: d.loc.clone(),
                        });
                    }
                    sarms.push(MatchArm {
                        tag: arm.tag.clone(),
                        vars: arm.vars.clone(),
                        var_modes: arm.var_modes.clone(),
                        var_types: vtypes,
                        body: sbody,
                        drops: sdrops,
                        loc: arm.loc.clone(),
                    });
                }
                Ok(Expr::new(
                    ExprKind::Match {
                        target: Box::new(starget),
                        target_mode: *target_mode,
                        arms: sarms,
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::Switch { target, arms, default } => {
                let starget = self.specialize_expr(target, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                let mut sarms = Vec::with_capacity(arms.len());
                for arm in arms {
                    let sbody = self.specialize_expr(&arm.body, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                    sarms.push(SwitchArm {
                        keys: arm.keys.clone(),
                        body: sbody,
                        loc: arm.loc.clone(),
                    });
                }
                let sdef = self.specialize_expr(default, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                Ok(Expr::new(
                    ExprKind::Switch {
                        target: Box::new(starget),
                        arms: sarms,
                        default: Box::new(sdef),
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::LetView { is_mut, names, view, body } => {
                let sv = self.specialize_view(view, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                let vinfos = self.infer_view_types(view, *is_mut, cur_mod, tenv)?;
                let mut venv2 = var_env.clone();
                for (n, (m, vt)) in names.iter().zip(vinfos.into_iter()) {
                    self.register_concrete_type(&vt, active_stack)?;
                    venv2.insert(
                        n.clone(),
                        KParam {
                            name: n.clone(),
                            mode: m,
                            ty: vt,
                            scoped_to: None,
                        },
                    );
                }
                let sbody = self.specialize_expr(body, cur_mod, tenv, &venv2, fn_env, call_env, active_stack, active_retags)?;
                Ok(Expr::new(
                    ExprKind::LetView {
                        is_mut: *is_mut,
                        names: names.clone(),
                        view: sv,
                        body: Box::new(sbody),
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::LetViewCall {
                callee,
                type_args,
                args,
                names,
                var_modes,
                var_types,
                body,
                drops,
            } => self.specialize_let_view_call(
                callee,
                type_args,
                args,
                names,
                var_modes,
                var_types,
                body,
                drops,
                &conc_ty,
                loc,
                cur_mod,
                tenv,
                var_env,
                fn_env,
                call_env,
                active_stack,
                active_retags,
            ),

            ExprKind::ViewJoin { .. } | ExprKind::ViewYield { .. } => {
                Err(format!("bedrock [specialize]: {}: unexpected internal view-join", loc))
            }

            ExprKind::ForIndex { var, bound, body } => {
                let sbnd = self.specialize_expr(bound, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                let bty = sbnd.ty_ref().clone();
                let mut venv2 = var_env.clone();
                venv2.insert(
                    var.clone(),
                    KParam {
                        name: var.clone(),
                        mode: Mode::Owned,
                        ty: bty,
                        scoped_to: None,
                    },
                );
                let sbody = self.specialize_expr(body, cur_mod, tenv, &venv2, fn_env, call_env, active_stack, active_retags)?;
                Ok(Expr::new(
                    ExprKind::ForIndex {
                        var: var.clone(),
                        bound: Box::new(sbnd),
                        body: Box::new(sbody),
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::Loop { label, bindings, body, .. } => {
                let mut sbs = Vec::with_capacity(bindings.len());
                for b in bindings {
                    let sinit = self.specialize_expr(&b.init, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                    let bty = match &b.ty_ann {
                        Some(ann) => sty(self, ann)?,
                        None => sinit.ty_ref().clone(),
                    };
                    sbs.push(LetBinding {
                        name: b.name.clone(),
                        mode: b.mode,
                        ty_ann: Some(bty),
                        init: sinit,
                    });
                }
                let mut venv2 = var_env.clone();
                for b in &sbs {
                    venv2.insert(
                        b.name.clone(),
                        KParam {
                            name: b.name.clone(),
                            mode: b.mode,
                            ty: b.ty_ann.clone().unwrap(),
                            scoped_to: None,
                        },
                    );
                }
                let sbody = self.specialize_expr(body, cur_mod, tenv, &venv2, fn_env, call_env, active_stack, active_retags)?;
                Ok(Expr::new(
                    ExprKind::Loop {
                        label: label.clone(),
                        bindings: sbs,
                        invariant: None,
                        decreases: None,
                        body: Box::new(sbody),
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::Recur { label, args } => {
                let mut out = Vec::with_capacity(args.len());
                for a in args {
                    out.push(self.specialize_expr(a, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?);
                }
                Ok(Expr::new(
                    ExprKind::Recur {
                        label: label.clone(),
                        args: out,
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::Break { label, expr } => {
                let ex2 = self.specialize_expr(expr, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                Ok(Expr::new(
                    ExprKind::Break {
                        label: label.clone(),
                        expr: Box::new(ex2),
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::Return(expr) => {
                let ex2 = self.specialize_expr(expr, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                Ok(Expr::new(ExprKind::Return(Box::new(ex2)), Some(conc_ty), loc.clone()))
            }

            ExprKind::Perform { eff_ref, args } => {
                let (ek, ed) = self.resolve_effect(eff_ref, cur_mod);
                if ed.as_ref().is_some_and(|d| d.is_taint) {
                    return Ok(Expr::new(ExprKind::Unit, Some(Type::Unit), loc.clone()));
                }
                let kind = ed.as_ref().map(|d| d.kind).unwrap_or(EffectKind::Abort);
                let mut sargs = Vec::with_capacity(args.len());
                for a in args {
                    sargs.push(self.specialize_expr(a, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?);
                }
                match kind {
                    EffectKind::Call => {
                        let hb = call_env.get(&ek).cloned().ok_or_else(|| {
                            format!("bedrock [specialize]: {}: unhandled #:call effect `{}`", loc, ek.name)
                        })?;
                        let mut all_args = hb.cap_arg_exprs;
                        all_args.extend(sargs);
                        Ok(Expr::new(
                            ExprKind::Call {
                                callee: Callee::Local(hb.lifted_fn_name),
                                type_args: Vec::new(),
                                ghost_args: Vec::new(),
                                args: all_args,
                            },
                            Some(conc_ty),
                            loc.clone(),
                        ))
                    }
                    EffectKind::Resumable => Ok(Expr::new(
                        ExprKind::Perform {
                            eff_ref: ek,
                            args: sargs,
                        },
                        Some(conc_ty),
                        loc.clone(),
                    )),
                    EffectKind::Abort => {
                        if let Some(decl) = ed {
                            for p in &decl.params {
                                let pt = p.ty.subst_types(tenv);
                                self.register_concrete_type(&pt, active_stack)?;
                            }
                        }
                        Ok(Expr::new(
                            ExprKind::Perform {
                                eff_ref: ek,
                                args: sargs,
                            },
                            Some(conc_ty),
                            loc.clone(),
                        ))
                    }
                }
            }

            ExprKind::Handle { body, clauses } => {
                let mut call_clauses = Vec::new();
                let mut abort_clauses = Vec::new();
                for cl in clauses {
                    let (ek, ed) = self.resolve_effect(&cl.eff_ref, cur_mod);
                    match ed.as_ref().map(|d| d.kind) {
                        Some(EffectKind::Call) => call_clauses.push((ek, ed.unwrap(), cl.clone())),
                        Some(EffectKind::Resumable) => {}
                        _ => abort_clauses.push((ek, ed, cl.clone())),
                    }
                }

                let mut inner_call_env = call_env.clone();
                let mut handler_retags: Vec<(KRef, KRef)> = Vec::new();
                for (ek, ed, cl) in call_clauses {
                    let eff_params: Vec<KParam> = ed
                        .params
                        .iter()
                        .zip(cl.vars.iter())
                        .map(|(ep, vn)| KParam {
                            name: vn.clone(),
                            mode: ep.mode,
                            ty: ep.ty.clone(),
                            scoped_to: None,
                        })
                        .collect();
                    let (lname, cps, cexprs, rts) = self.lift_callable(
                        &format!("{}_handler", ek.name),
                        &eff_params,
                        &cl.body,
                        &ed.ret_ty,
                        &cl.captures,
                        &cl.loc,
                        cur_mod,
                        tenv,
                        var_env,
                        fn_env,
                        call_env,
                        active_stack,
                        active_retags,
                    )?;
                    handler_retags.extend(rts);
                    inner_call_env.insert(
                        ek,
                        HandlerBinding {
                            lifted_fn_name: lname,
                            cap_params: cps,
                            cap_arg_exprs: cexprs,
                        },
                    );
                }

                let mut inner_aretags = active_retags.clone();
                for (_, s) in &handler_retags {
                    inner_aretags.insert(self.abort_id(s));
                }

                let mut spec_abort_clauses = Vec::with_capacity(abort_clauses.len());
                for (ek, ed, cl) in abort_clauses {
                    let mut cvenv = var_env.clone();
                    if let Some(decl) = ed {
                        for (vn, ep) in cl.vars.iter().zip(decl.params.iter()) {
                            let cty = sty(self, &ep.ty)?;
                            cvenv.insert(
                                vn.clone(),
                                KParam {
                                    name: vn.clone(),
                                    mode: ep.mode,
                                    ty: cty,
                                    scoped_to: None,
                                },
                            );
                        }
                    }
                    let cb = self.specialize_expr(
                        &cl.body,
                        cur_mod,
                        tenv,
                        &cvenv,
                        fn_env,
                        call_env,
                        active_stack,
                        &inner_aretags,
                    )?;
                    spec_abort_clauses.push(HandleClause {
                        eff_ref: ek,
                        vars: cl.vars,
                        body: cb,
                        captures: Vec::new(),
                        loc: cl.loc,
                    });
                }

                let sbody = self.specialize_expr(
                    body,
                    cur_mod,
                    tenv,
                    var_env,
                    fn_env,
                    &inner_call_env,
                    active_stack,
                    &inner_aretags,
                )?;
                let handled = if spec_abort_clauses.is_empty() {
                    sbody
                } else {
                    Expr::new(
                        ExprKind::Handle {
                            body: Box::new(sbody),
                            clauses: spec_abort_clauses,
                        },
                        Some(conc_ty.clone()),
                        loc.clone(),
                    )
                };
                Ok(self.closure_boundary(handled, &handler_retags, &conc_ty, loc))
            }

            ExprKind::Defer { cleanup, body } => {
                let c2 = self.specialize_expr(cleanup, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                let b2 = self.specialize_expr(body, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                Ok(Expr::new(
                    ExprKind::Defer {
                        cleanup: Box::new(c2),
                        body: Box::new(b2),
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::Assert(pred) => {
                let layout = self.layout();
                let pred2 = resolve_ip_sizeof(&pred.subst_types(tenv), &layout)?;
                Ok(Expr::new(ExprKind::Assert(pred2), Some(conc_ty), loc.clone()))
            }

            ExprKind::Unsafe(b) => {
                let b2 = self.specialize_expr(b, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                Ok(Expr::new(ExprKind::Unsafe(Box::new(b2)), Some(conc_ty), loc.clone()))
            }

            ExprKind::WithArena { region, body } => {
                let mut venv2 = var_env.clone();
                venv2.insert(
                    region.clone(),
                    KParam {
                        name: region.clone(),
                        mode: Mode::Owned,
                        ty: Type::Arena(region.clone()),
                        scoped_to: None,
                    },
                );
                let b2 = self.specialize_expr(body, cur_mod, tenv, &venv2, fn_env, call_env, active_stack, active_retags)?;
                Ok(Expr::new(
                    ExprKind::WithArena {
                        region: region.clone(),
                        body: Box::new(b2),
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::WithEpoch(b) => {
                let b2 = self.specialize_expr(b, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                Ok(Expr::new(ExprKind::WithEpoch(Box::new(b2)), Some(conc_ty), loc.clone()))
            }

            ExprKind::ActorSpawn { actor_ref, inits } => {
                let akey = resolve_ref_key(actor_ref, Some(cur_mod), &self.actor_by_ref, &self.actor_by_name);
                self.ensure_actor_compiled(&akey)?;
                let mut inits2 = Vec::with_capacity(inits.len());
                for x in inits {
                    inits2.push(self.specialize_expr(x, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?);
                }
                Ok(Expr::new(
                    ExprKind::ActorSpawn {
                        actor_ref: akey,
                        inits: inits2,
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::ActorSend { actor, msg, args } => {
                let sa = self.specialize_expr(actor, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                let actor_ref_opt = match sa.ty_ref() {
                    Type::Actor(aref) => Some(aref.clone()),
                    Type::Ref(inner) | Type::Mut(inner) => match inner.as_ref() {
                        Type::Actor(aref) => Some(aref.clone()),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(aref) = actor_ref_opt {
                    let akey = resolve_ref_key(&aref, Some(cur_mod), &self.actor_by_ref, &self.actor_by_name);
                    self.ensure_actor_compiled(&akey)?;
                }
                let mut args2 = Vec::with_capacity(args.len());
                for x in args {
                    args2.push(self.specialize_expr(x, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?);
                }
                Ok(Expr::new(
                    ExprKind::ActorSend {
                        actor: Box::new(sa),
                        msg: msg.clone(),
                        args: args2,
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::ActorAsk { actor, msg, args } => {
                let sa = self.specialize_expr(actor, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                let actor_ref_opt = match sa.ty_ref() {
                    Type::Actor(aref) => Some(aref.clone()),
                    Type::Ref(inner) | Type::Mut(inner) => match inner.as_ref() {
                        Type::Actor(aref) => Some(aref.clone()),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(aref) = actor_ref_opt {
                    let akey = resolve_ref_key(&aref, Some(cur_mod), &self.actor_by_ref, &self.actor_by_name);
                    self.ensure_actor_compiled(&akey)?;
                }
                let mut args2 = Vec::with_capacity(args.len());
                for x in args {
                    args2.push(self.specialize_expr(x, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?);
                }
                Ok(Expr::new(
                    ExprKind::ActorAsk {
                        actor: Box::new(sa),
                        msg: msg.clone(),
                        args: args2,
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }

            ExprKind::ActorAskOr { actor, msg, args, timeout, fallback } => {
                let sa = self.specialize_expr(actor, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                let actor_ref_opt = match sa.ty_ref() {
                    Type::Actor(aref) => Some(aref.clone()),
                    Type::Ref(inner) | Type::Mut(inner) => match inner.as_ref() {
                        Type::Actor(aref) => Some(aref.clone()),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(aref) = actor_ref_opt {
                    let akey = resolve_ref_key(&aref, Some(cur_mod), &self.actor_by_ref, &self.actor_by_name);
                    self.ensure_actor_compiled(&akey)?;
                }
                let sto = match timeout {
                    Some(t) => Some(Box::new(self.specialize_expr(t, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?)),
                    None => None,
                };
                let sfb = self.specialize_expr(fallback, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?;
                let mut args2 = Vec::with_capacity(args.len());
                for x in args {
                    args2.push(self.specialize_expr(x, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?);
                }
                Ok(Expr::new(
                    ExprKind::ActorAskOr {
                        actor: Box::new(sa),
                        msg: msg.clone(),
                        args: args2,
                        timeout: sto,
                        fallback: Box::new(sfb),
                    },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }
        }
    }

    fn ensure_actor_compiled(&mut self, akey: &KRef) -> Result<(), String> {
        if self.used_actors.contains_key(akey) {
            return Ok(());
        }
        let Some((cur_mod, adecl)) = self.actor_by_ref.get(akey).cloned() else {
            return Ok(());
        };
        self.used_actors.insert(akey.clone(), adecl.clone());
        let self_ty = Type::Struct(akey.clone(), Vec::new());
        self.register_concrete_type(&self_ty, &[])?;
        for h in &adecl.handlers {
            let hname = format!("{}__on__{}", adecl.name, h.msg_name);
            let obl_hname = format!("{}.{}", adecl.name, h.msg_name);
            self.collect_deferred_for(&cur_mod, &obl_hname, &hname, &HashMap::new())?;
            self.used_names.insert(hname.clone());
            let mut hparams = Vec::with_capacity(1 + h.params.len());
            hparams.push(KParam {
                name: "self".into(),
                mode: Mode::Mut,
                ty: self_ty.clone(),
                scoped_to: None,
            });
            hparams.extend(h.params.clone());
            for p in &hparams {
                self.register_concrete_type(&p.ty, &[])?;
            }
            self.register_concrete_type(&h.ret_ty, &[])?;
            let venv: ScopeMap<KParam> = hparams
                .iter()
                .map(|p| (p.name.clone(), p.clone()))
                .collect();
            let sbody = self.specialize_expr(
                &h.body,
                &cur_mod,
                &HashMap::new(),
                &venv,
                &ScopeMap::new(),
                &BTreeMap::new(),
                &[],
                &AbortSet::default(),
            )?;
            self.spec_fns.push(SpecFn {
                name: hname,
                is_export: false,
                is_lifted_callable: false,
                params: hparams,
                ret_ty: h.ret_ty.clone(),
                abort_effects: Vec::new(),
                body: sbody,
                loc: h.loc.clone(),
                attrs: FnAttrs {
                    no_suspend: h.no_suspend,
                    ..FnAttrs::default()
                },
                requires: Vec::new(),
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn specialize_let_view_call(
        &mut self,
        callee: &KRef,
        type_args: &[Type],
        args: &[Expr],
        names: &[String],
        var_modes: &[Mode],
        var_types: &[Type],
        body: &Expr,
        drops: &[KDrop],
        conc_ty: &Type,
        loc: &Loc,
        cur_mod: &str,
        tenv: &HashMap<String, Type>,
        var_env: &ScopeMap<KParam>,
        fn_env: &ScopeMap<ClosureBinding>,
        call_env: &BTreeMap<KRef, HandlerBinding>,
        active_stack: &[Rc<ActiveFrame>],
        active_retags: &AbortSet,
    ) -> Result<Expr, String> {
        let fkey = resolve_ref_key(callee, Some(cur_mod), &self.fn_by_ref, &self.fn_by_name);
        let (view_mod, vdecl) = self.fn_by_ref.get(&fkey).copied().ok_or_else(|| {
            format!("bedrock [specialize]: {}: unresolved view `{}`", loc, callee.name)
        })?;
        let Some((in_params_slice, _out_params_slice, _no_suspend)) = vdecl.view_sig() else {
            return Err(format!(
                "bedrock [specialize]: {}: `{}` is not a `define-view`",
                loc, vdecl.name
            ));
        };
        let in_params = in_params_slice.to_vec();

        // 1. Specialize concrete type arguments for view_decl
            let mut view_tenv: HashMap<String, Type> = HashMap::new();
            let view_forall = &vdecl.forall[..vdecl.forall.len().saturating_sub(1)];
            for (tv, ta) in view_forall.iter().zip(type_args.iter()) {
                let cta = ta.subst_types(tenv);
                self.register_concrete_type(&cta, active_stack)?;
                view_tenv.insert(tv.clone(), cta);
            }
            if let Some(rv) = vdecl.forall.last() {
                view_tenv.insert(rv.clone(), conc_ty.clone());
            }
            let obl_key_suffix = if view_forall.is_empty() {
                vdecl.name.clone()
            } else {
                let parts: Vec<String> = view_forall
                    .iter()
                    .filter_map(|tv| view_tenv.get(tv).map(mangle_type_key))
                    .collect();
                format!("{}__view__{}", vdecl.name, parts.join("__"))
            };
            self.collect_deferred_for(&view_mod, &vdecl.name, &obl_key_suffix, &view_tenv)?;

            // 2. Lift any Fn-typed input args & specialize value input args in caller context
            let mut view_fenv: ScopeMap<ClosureBinding> = ScopeMap::new();
            let mut lambda_retags: Vec<(KRef, KRef)> = Vec::new();
            let mut raw_fn_bindings: Vec<(String, ClosureBinding)> = Vec::new();

            for (p, a) in in_params.iter().zip(args.iter()) {
                if matches!(p.ty, Type::Fn(_, _, _)) {
                    match &a.kind {
                        ExprKind::Var { name, top_ref: None } if fn_env.contains_key(name) => {
                            raw_fn_bindings.push((p.name.clone(), fn_env.get(name).unwrap().clone()));
                        }
                        ExprKind::Lambda { params, body: lbody, captures } => {
                            let lret = match a.ty_ref() {
                                Type::Fn(_, r, _) => (**r).clone(),
                                _ => match &p.ty {
                                    Type::Fn(_, r, _) => (**r).clone(),
                                    _ => lbody.ty_ref().clone(),
                                },
                            };
                            let (lname, cps, cexprs, rts) = self.lift_callable(
                                &format!("{}_lambda", vdecl.name),
                                params,
                                lbody,
                                &lret,
                                captures,
                                &a.loc,
                                cur_mod,
                                tenv,
                                var_env,
                                fn_env,
                                call_env,
                                active_stack,
                                active_retags,
                            )?;
                            lambda_retags.extend(rts);
                            raw_fn_bindings.push((
                                p.name.clone(),
                                ClosureBinding {
                                    lifted_fn_name: lname,
                                    cap_params: cps,
                                    cap_arg_exprs: cexprs,
                                },
                            ));
                        }
                        _ => {
                            return Err(format!(
                                "bedrock [specialize]: {}: expected lambda or Fn param for `{}` calling view `{}`",
                                loc, p.name, vdecl.name
                            ));
                        }
                    }
                }
            }

            let mut inner_aretags = active_retags.clone();
            for (_, s) in &lambda_retags {
                inner_aretags.insert(self.abort_id(s));
            }

            let mut val_param_args: Vec<(KParam, Expr)> = Vec::new();
            for (p, a) in in_params.iter().zip(args.iter()) {
                if !matches!(p.ty, Type::Fn(_, _, _)) {
                    let sa = self.specialize_expr(
                        a,
                        cur_mod,
                        tenv,
                        var_env,
                        fn_env,
                        call_env,
                        active_stack,
                        &inner_aretags,
                    )?;
                    let pty_conc = p.ty.subst_types(&view_tenv);
                    self.register_concrete_type(&pty_conc, active_stack)?;
                    val_param_args.push((
                        KParam {
                            name: p.name.clone(),
                            mode: p.mode,
                            ty: pty_conc,
                            scoped_to: None,
                        },
                        sa,
                    ));
                }
            }

            // 3. Specialize yielded output types, drops, and caller body (under current yield stack!)
            let mut s_var_types = Vec::with_capacity(var_types.len());
            let mut caller_venv2 = var_env.clone();
            for ((vn, &vm), vt) in names.iter().zip(var_modes.iter()).zip(var_types.iter()) {
                let cvt = vt.subst_types(tenv);
                self.register_concrete_type(&cvt, active_stack)?;
                caller_venv2.insert(
                    vn.clone(),
                    KParam {
                        name: vn.clone(),
                        mode: vm,
                        ty: cvt.clone(),
                        scoped_to: None,
                    },
                );
                s_var_types.push(cvt);
            }
            let mut s_drops = Vec::with_capacity(drops.len());
            for d in drops {
                let dty = d.ty.subst_types(tenv);
                self.register_concrete_type(&dty, active_stack)?;
                s_drops.push(KDrop {
                    var_name: d.var_name.clone(),
                    ty: dty,
                    loc: d.loc.clone(),
                });
            }
            let sbody = self.specialize_expr(
                body,
                cur_mod,
                tenv,
                &caller_venv2,
                fn_env,
                call_env,
                active_stack,
                &inner_aretags,
            )?;

            // 4. Hygienically alpha-prefix ALL input params & internal binders of view_decl
            //    BEFORE specializing view_decl.body (so captures from `view_fenv` never collide!)
            self.view_inline_counter += 1;
            let vid = self.view_inline_counter;
            let prefix = format!("__vi{}_", vid);
            let mut param_ren: HashMap<String, String> = HashMap::new();
            let mut renamed_val_params: Vec<(KParam, Expr)> = Vec::with_capacity(val_param_args.len());
            let mut view_venv: ScopeMap<KParam> = ScopeMap::new();
            for (p, sa) in val_param_args {
                let rname = format!("{}{}", prefix, p.name);
                param_ren.insert(p.name.clone(), rname.clone());
                let rp = KParam {
                    name: rname.clone(),
                    mode: p.mode,
                    ty: p.ty,
                    scoped_to: None,
                };
                view_venv.insert(rname, rp.clone());
                renamed_val_params.push((rp, sa));
            }
            for (pname, cb) in raw_fn_bindings {
                let rname = format!("{}{}", prefix, pname);
                param_ren.insert(pname, rname.clone());
                view_fenv.insert(rname, cb);
            }

            let has_ret = expr_has_return(&vdecl.body);
            let ret_lbl = if has_ret {
                Some(format!("__vw_int_{}ret", prefix))
            } else {
                None
            };
            let mut loop_seq: usize = 0;
            let mut prefixed_vbody = alpha_prefix_view_expr(
                &vdecl.body,
                &prefix,
                &param_ren,
                &HashMap::new(),
                Some((None, ret_lbl.as_deref())),
                &mut loop_seq,
            );
            if let Some(rl) = ret_lbl {
                let vty = vdecl.body.ty.clone();
                let vloc = vdecl.body.loc.clone();
                prefixed_vbody = Expr::new(
                    ExprKind::Loop {
                        label: Some(rl),
                        bindings: Vec::new(),
                        invariant: None,
                        decreases: None,
                        body: Box::new(prefixed_vbody),
                    },
                    vty,
                    vloc,
                );
            }

            // 5. Specialize view_decl.body with stacked yield marker and recursion guard
            if !self.active_views.insert(fkey.clone()) {
                return Err(format!(
                    "bedrock [specialize]: {}: recursive `define-view` `{}` is not supported",
                    loc, vdecl.name
                ));
            }
            let yield_marker = format!("__yield_{}", vid);
            self.view_yield_stack.push(yield_marker.clone());
            let sv_res = self.specialize_expr(
                &prefixed_vbody,
                &view_mod,
                &view_tenv,
                &view_venv,
                &view_fenv,
                call_env,
                active_stack,
                &inner_aretags,
            );
            self.view_yield_stack.pop();
            self.active_views.remove(&fkey);
            let s_view_body = sv_res?;

            // 6. Decide Case A (direct inline) vs Case B (ViewJoin + ViewYield)
            let mut analysis = ViewYieldAnalysis {
                yield_count: 0,
                can_use_join: true,
                yield_in_loop: false,
            };
            // If any Owned output is an aggregate or resource, use Case A (Let + drops)
            for (&vm, vt) in var_modes.iter().zip(s_var_types.iter()) {
                if vm == Mode::Owned && (vt.is_aggregate() || self.layout().is_resource(vt)) {
                    analysis.can_use_join = false;
                }
            }
            analyze_view_yields(
                &s_view_body,
                &yield_marker,
                var_modes,
                false,
                false,
                &HashSet::new(),
                &mut analysis,
            );

            let core_result = if analysis.can_use_join
                && (analysis.yield_count > 1 || analysis.yield_in_loop)
            {
                let join_label = format!("__view_join_{}", vid);
                let joined_vb = replace_yield_with_break(
                    s_view_body,
                    &yield_marker,
                    &join_label,
                    var_modes,
                );
                Expr::new(
                    ExprKind::ViewJoin {
                        label: join_label,
                        view_body: Box::new(joined_vb),
                        names: names.to_vec(),
                        var_modes: var_modes.to_vec(),
                        var_types: s_var_types,
                        cont_body: Box::new(sbody),
                    },
                    Some(conc_ty.clone()),
                    loc.clone(),
                )
            } else {
                replace_yield_inline(
                    s_view_body,
                    &yield_marker,
                    names,
                    var_modes,
                    &s_var_types,
                    &s_drops,
                    &sbody,
                )
            };

            // 7. Wrap input parameter bindings outside the inlined view body
            let wrapped = wrap_view_input_params(renamed_val_params, core_result, conc_ty, loc);
            Ok(self.closure_boundary(wrapped, &lambda_retags, conc_ty, loc))
    }
}

struct ViewYieldAnalysis {
    yield_count: usize,
    can_use_join: bool,
    yield_in_loop: bool,
}

fn expr_has_return(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Return(_) => true,
        ExprKind::Lambda { .. } => false,
        ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
            bindings.iter().any(|b| expr_has_return(&b.init)) || expr_has_return(body)
        }
        ExprKind::If { cond, then_br, else_br } => {
            expr_has_return(cond) || expr_has_return(then_br) || expr_has_return(else_br)
        }
        ExprKind::Begin(es)
        | ExprKind::ArrayMake(es)
        | ExprKind::Prim { args: es, .. }
        | ExprKind::Call { args: es, .. }
        | ExprKind::TailCall { args: es, .. }
        | ExprKind::Recur { args: es, .. }
        | ExprKind::StructMake { field_exprs: es, .. }
        | ExprKind::UnionMake { field_exprs: es, .. }
        | ExprKind::Perform { args: es, .. }
        | ExprKind::ActorSpawn { inits: es, .. }
        | ExprKind::ViewYield { args: es, .. } => es.iter().any(expr_has_return),
        ExprKind::Field { target, .. }
        | ExprKind::ArrayRepeat { val: target, .. }
        | ExprKind::Break { expr: target, .. }
        | ExprKind::Unsafe(target)
        | ExprKind::WithArena { body: target, .. }
        | ExprKind::WithEpoch(target)
        | ExprKind::TlsSet { val: target, .. } => expr_has_return(target),
        ExprKind::SetField { target, val, .. }
        | ExprKind::ArrayRef { target, index: val }
        | ExprKind::SliceRef { target, index: val }
        | ExprKind::ForIndex { bound: target, body: val, .. }
        | ExprKind::Defer { cleanup: target, body: val }
        | ExprKind::DestructStruct { target, body: val, .. } => {
            expr_has_return(target) || expr_has_return(val)
        }
        ExprKind::ArraySet { target, index, val }
        | ExprKind::SliceSet { target, index, val } => {
            expr_has_return(target) || expr_has_return(index) || expr_has_return(val)
        }
        ExprKind::Match { target, arms, .. } => {
            expr_has_return(target) || arms.iter().any(|a| expr_has_return(&a.body))
        }
        ExprKind::Switch { target, arms, default } => {
            expr_has_return(target)
                || arms.iter().any(|a| expr_has_return(&a.body))
                || expr_has_return(default)
        }
        ExprKind::Dispatch { index, args, .. } => {
            expr_has_return(index) || args.iter().any(expr_has_return)
        }
        ExprKind::LetView { view, body, .. } => {
            let v_has = match view {
                ViewExpr::Field(t, _)
                | ViewExpr::ArraySlice(t)
                | ViewExpr::BoxDeref(t)
                | ViewExpr::SharedDeref(t)
                | ViewExpr::InDeref(t)
                | ViewExpr::MaybeUninitDeref(t)
                | ViewExpr::Alias(t) => expr_has_return(t),
                ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => false,
                ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
                    expr_has_return(t) || expr_has_return(i)
                }
                ViewExpr::SubSlice(t, s, l) => {
                    expr_has_return(t) || expr_has_return(s) || expr_has_return(l)
                }
            };
            v_has || expr_has_return(body)
        }
        ExprKind::LetViewCall { args, body, .. } => {
            args.iter().any(expr_has_return) || expr_has_return(body)
        }
        ExprKind::ViewJoin { view_body, cont_body, .. } => {
            expr_has_return(view_body) || expr_has_return(cont_body)
        }
        ExprKind::Handle { body, clauses } => {
            expr_has_return(body) || clauses.iter().any(|c| expr_has_return(&c.body))
        }
        ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
            expr_has_return(actor) || args.iter().any(expr_has_return)
        }
        ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
            expr_has_return(actor)
                || timeout.as_deref().is_some_and(expr_has_return)
                || expr_has_return(fallback)
                || args.iter().any(expr_has_return)
        }
        _ => false,
    }
}

fn alpha_prefix_view_expr(
    e: &Expr,
    prefix: &str,
    ren: &HashMap<String, String>,
    lbl_ren: &HashMap<String, String>,
    view_ctrl: Option<(Option<&str>, Option<&str>)>,
    loop_seq: &mut usize,
) -> Expr {
    let kind = match &e.kind {
        ExprKind::Var { name, top_ref: None } => ExprKind::Var {
            name: ren.get(name).cloned().unwrap_or_else(|| name.clone()),
            top_ref: None,
        },
        ExprKind::Var { name, top_ref: Some(r) } => ExprKind::Var {
            name: name.clone(),
            top_ref: Some(r.clone()),
        },
        ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Unit
        | ExprKind::Assert(_)
        | ExprKind::SizeOf(_)
        | ExprKind::StructMakeNamed { .. }
        | ExprKind::RichMatch { .. } | ExprKind::LetElse { .. } | ExprKind::Try(_) | ExprKind::TryOr { .. }
        | ExprKind::StaticRef { .. }
        | ExprKind::TlsGet { .. }
        | ExprKind::CfnRef { .. } => e.kind.clone(),
        ExprKind::TlsSet { global_ref, val } => ExprKind::TlsSet {
            global_ref: global_ref.clone(),
            val: Box::new(rename_vars_in_expr(val, ren)),
        },
        ExprKind::Let { bindings, kind, body, drops } => {
            if matches!(kind, LetKind::Sequential | LetKind::Var) {
                let mut r = ren.clone();
                let mut bs2 = Vec::with_capacity(bindings.len());
                for b in bindings {
                    let init2 = alpha_prefix_view_expr(&b.init, prefix, &r, lbl_ren, view_ctrl, loop_seq);
                    let new_name = format!("{}{}", prefix, b.name);
                    r.insert(b.name.clone(), new_name.clone());
                    bs2.push(LetBinding {
                        name: new_name,
                        mode: b.mode,
                        ty_ann: b.ty_ann.clone(),
                        init: init2,
                    });
                }
                ExprKind::Let {
                    bindings: bs2,
                    kind: *kind,
                    body: Box::new(alpha_prefix_view_expr(body, prefix, &r, lbl_ren, view_ctrl, loop_seq)),
                    drops: drops.iter().map(|d| rename_drop(d, &r)).collect(),
                }
            } else {
                let mut r = ren.clone();
                let mut bs2 = Vec::with_capacity(bindings.len());
                for b in bindings {
                    let init2 = alpha_prefix_view_expr(&b.init, prefix, ren, lbl_ren, view_ctrl, loop_seq);
                    let new_name = format!("{}{}", prefix, b.name);
                    r.insert(b.name.clone(), new_name.clone());
                    bs2.push(LetBinding {
                        name: new_name,
                        mode: b.mode,
                        ty_ann: b.ty_ann.clone(),
                        init: init2,
                    });
                }
                ExprKind::Let {
                    bindings: bs2,
                    kind: *kind,
                    body: Box::new(alpha_prefix_view_expr(body, prefix, &r, lbl_ren, view_ctrl, loop_seq)),
                    drops: drops.iter().map(|d| rename_drop(d, &r)).collect(),
                }
            }
        }
        ExprKind::If { cond, then_br, else_br } => ExprKind::If {
            cond: Box::new(alpha_prefix_view_expr(cond, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
            then_br: Box::new(alpha_prefix_view_expr(then_br, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
            else_br: Box::new(alpha_prefix_view_expr(else_br, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
        },
        ExprKind::Begin(es) => ExprKind::Begin(
            es.iter()
                .map(|x| alpha_prefix_view_expr(x, prefix, ren, lbl_ren, view_ctrl, loop_seq))
                .collect(),
        ),
        ExprKind::Call { callee, type_args, ghost_args, args } => {
            let callee2 = match callee {
                Callee::Local(n) if n == "yield" => Callee::Local("yield".into()),
                Callee::Local(n) => {
                    Callee::Local(ren.get(n).cloned().unwrap_or_else(|| n.clone()))
                }
                Callee::TopLevel(r) => Callee::TopLevel(r.clone()),
            };
            ExprKind::Call {
                callee: callee2,
                type_args: type_args.clone(),
                ghost_args: ghost_args.clone(),
                args: args
                    .iter()
                    .map(|a| alpha_prefix_view_expr(a, prefix, ren, lbl_ren, view_ctrl, loop_seq))
                    .collect(),
            }
        }
        ExprKind::Prim { op, type_arg, order, args } => ExprKind::Prim {
            op: op.clone(),
            type_arg: type_arg.clone(),
            order: order.clone(),
            args: args
                .iter()
                .map(|a| alpha_prefix_view_expr(a, prefix, ren, lbl_ren, view_ctrl, loop_seq))
                .collect(),
        },
        ExprKind::Lambda { params, body, captures } => {
            let mut r = ren.clone();
            let mut ps2 = Vec::with_capacity(params.len());
            for p in params {
                let nn = format!("{}{}", prefix, p.name);
                r.insert(p.name.clone(), nn.clone());
                ps2.push(KParam {
                    name: nn,
                    mode: p.mode,
                    ty: p.ty.clone(),
                    scoped_to: None,
                });
            }
            let caps2 = captures
                .iter()
                .map(|c| KParam {
                    name: ren.get(&c.name).cloned().unwrap_or_else(|| c.name.clone()),
                    mode: c.mode,
                    ty: c.ty.clone(),
                    scoped_to: None,
                })
                .collect();
            ExprKind::Lambda {
                params: ps2,
                body: Box::new(alpha_prefix_view_expr(body, prefix, &r, &HashMap::new(), None, loop_seq)),
                captures: caps2,
            }
        }
        ExprKind::StructMake { struct_ref, type_args, field_exprs, union_field } => ExprKind::StructMake {
            struct_ref: struct_ref.clone(),
            type_args: type_args.clone(),
            field_exprs: field_exprs
                .iter()
                .map(|x| alpha_prefix_view_expr(x, prefix, ren, lbl_ren, view_ctrl, loop_seq))
                .collect(),
            union_field: union_field.clone(),
        },
        ExprKind::DestructStruct { struct_ref, type_args, fields, field_types, target, body, drops } => {
            let target2 = alpha_prefix_view_expr(target, prefix, ren, lbl_ren, view_ctrl, loop_seq);
            let mut r = ren.clone();
            let mut fs2 = Vec::with_capacity(fields.len());
            for f in fields {
                let nn = format!("{}{}", prefix, f);
                r.insert(f.clone(), nn.clone());
                fs2.push(nn);
            }
            ExprKind::DestructStruct {
                struct_ref: struct_ref.clone(),
                type_args: type_args.clone(),
                fields: fs2,
                field_types: field_types.clone(),
                target: Box::new(target2),
                body: Box::new(alpha_prefix_view_expr(body, prefix, &r, lbl_ren, view_ctrl, loop_seq)),
                drops: drops.iter().map(|d| rename_drop(d, &r)).collect(),
            }
        }
        ExprKind::Field { target, field_name } => ExprKind::Field {
            target: Box::new(alpha_prefix_view_expr(target, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
            field_name: field_name.clone(),
        },
        ExprKind::SetField { target, field_name, val, return_old } => ExprKind::SetField {
            target: Box::new(alpha_prefix_view_expr(target, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
            field_name: field_name.clone(),
            val: Box::new(alpha_prefix_view_expr(val, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
            return_old: *return_old,
        },
        ExprKind::ArrayMake(es) => ExprKind::ArrayMake(
            es.iter()
                .map(|x| alpha_prefix_view_expr(x, prefix, ren, lbl_ren, view_ctrl, loop_seq))
                .collect(),
        ),
        ExprKind::ArrayRepeat { val, count } => ExprKind::ArrayRepeat {
            val: Box::new(alpha_prefix_view_expr(val, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
            count: *count,
        },
        ExprKind::ArrayRef { target, index } => ExprKind::ArrayRef {
            target: Box::new(alpha_prefix_view_expr(target, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
            index: Box::new(alpha_prefix_view_expr(index, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
        },
        ExprKind::ArraySet { target, index, val } => ExprKind::ArraySet {
            target: Box::new(alpha_prefix_view_expr(target, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
            index: Box::new(alpha_prefix_view_expr(index, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
            val: Box::new(alpha_prefix_view_expr(val, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
        },
        ExprKind::SliceRef { target, index } => ExprKind::SliceRef {
            target: Box::new(alpha_prefix_view_expr(target, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
            index: Box::new(alpha_prefix_view_expr(index, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
        },
        ExprKind::SliceSet { target, index, val } => ExprKind::SliceSet {
            target: Box::new(alpha_prefix_view_expr(target, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
            index: Box::new(alpha_prefix_view_expr(index, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
            val: Box::new(alpha_prefix_view_expr(val, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
        },
        ExprKind::UnionMake { union_ref, type_args, tag, field_exprs } => ExprKind::UnionMake {
            union_ref: union_ref.clone(),
            type_args: type_args.clone(),
            tag: tag.clone(),
            field_exprs: field_exprs
                .iter()
                .map(|x| alpha_prefix_view_expr(x, prefix, ren, lbl_ren, view_ctrl, loop_seq))
                .collect(),
        },
        ExprKind::Match { target, target_mode, arms } => ExprKind::Match {
            target: Box::new(alpha_prefix_view_expr(target, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
            target_mode: *target_mode,
            arms: arms
                .iter()
                .map(|arm| {
                    let mut r = ren.clone();
                    let mut vs = Vec::with_capacity(arm.vars.len());
                    for v in &arm.vars {
                        let nn = format!("{}{}", prefix, v);
                        r.insert(v.clone(), nn.clone());
                        vs.push(nn);
                    }
                    MatchArm {
                        tag: arm.tag.clone(),
                        vars: vs,
                        var_modes: arm.var_modes.clone(),
                        var_types: arm.var_types.clone(),
                        body: alpha_prefix_view_expr(&arm.body, prefix, &r, lbl_ren, view_ctrl, loop_seq),
                        drops: arm.drops.iter().map(|d| rename_drop(d, &r)).collect(),
                        loc: arm.loc.clone(),
                    }
                })
                .collect(),
        },
        ExprKind::Switch { target, arms, default } => ExprKind::Switch {
            target: Box::new(alpha_prefix_view_expr(target, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
            arms: arms
                .iter()
                .map(|arm| SwitchArm {
                    keys: arm.keys.clone(),
                    body: alpha_prefix_view_expr(&arm.body, prefix, ren, lbl_ren, view_ctrl, loop_seq),
                    loc: arm.loc.clone(),
                })
                .collect(),
            default: Box::new(alpha_prefix_view_expr(default, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
        },
        ExprKind::TailCall { callee, type_args, args } => ExprKind::TailCall {
            callee: callee.clone(),
            type_args: type_args.clone(),
            args: args
                .iter()
                .map(|a| alpha_prefix_view_expr(a, prefix, ren, lbl_ren, view_ctrl, loop_seq))
                .collect(),
        },
        ExprKind::Dispatch { table, index, args, tail } => ExprKind::Dispatch {
            table: table.clone(),
            index: Box::new(alpha_prefix_view_expr(index, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
            args: args
                .iter()
                .map(|a| alpha_prefix_view_expr(a, prefix, ren, lbl_ren, view_ctrl, loop_seq))
                .collect(),
            tail: *tail,
        },
        ExprKind::LetView { is_mut, names, view, body } => {
            let v2 = match view {
                ViewExpr::Field(t, f) => ViewExpr::Field(Box::new(alpha_prefix_view_expr(t, prefix, ren, lbl_ren, view_ctrl, loop_seq)), f.clone()),
                ViewExpr::SliceAt(t, i) => ViewExpr::SliceAt(
                    Box::new(alpha_prefix_view_expr(t, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
                    Box::new(alpha_prefix_view_expr(i, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
                ),
                ViewExpr::SubSlice(t, s, l) => ViewExpr::SubSlice(
                    Box::new(alpha_prefix_view_expr(t, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
                    Box::new(alpha_prefix_view_expr(s, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
                    Box::new(alpha_prefix_view_expr(l, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
                ),
                ViewExpr::SplitAt(t, k) => ViewExpr::SplitAt(
                    Box::new(alpha_prefix_view_expr(t, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
                    Box::new(alpha_prefix_view_expr(k, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
                ),
                ViewExpr::ArraySlice(t) => ViewExpr::ArraySlice(Box::new(alpha_prefix_view_expr(t, prefix, ren, lbl_ren, view_ctrl, loop_seq))),
                ViewExpr::BoxDeref(t) => ViewExpr::BoxDeref(Box::new(alpha_prefix_view_expr(t, prefix, ren, lbl_ren, view_ctrl, loop_seq))),
                ViewExpr::SharedDeref(t) => ViewExpr::SharedDeref(Box::new(alpha_prefix_view_expr(t, prefix, ren, lbl_ren, view_ctrl, loop_seq))),
                ViewExpr::InDeref(t) => ViewExpr::InDeref(Box::new(alpha_prefix_view_expr(t, prefix, ren, lbl_ren, view_ctrl, loop_seq))),
                ViewExpr::MaybeUninitDeref(t) => ViewExpr::MaybeUninitDeref(Box::new(alpha_prefix_view_expr(t, prefix, ren, lbl_ren, view_ctrl, loop_seq))),
                ViewExpr::StaticRef(r) => ViewExpr::StaticRef(r.clone()),
        ViewExpr::SliceLit(bs) => ViewExpr::SliceLit(bs.clone()),
                ViewExpr::Alias(t) => ViewExpr::Alias(Box::new(alpha_prefix_view_expr(t, prefix, ren, lbl_ren, view_ctrl, loop_seq))),
            };
            let mut r = ren.clone();
            let mut ns = Vec::with_capacity(names.len());
            for n in names {
                let nn = format!("{}{}", prefix, n);
                r.insert(n.clone(), nn.clone());
                ns.push(nn);
            }
            ExprKind::LetView {
                is_mut: *is_mut,
                names: ns,
                view: v2,
                body: Box::new(alpha_prefix_view_expr(body, prefix, &r, lbl_ren, view_ctrl, loop_seq)),
            }
        }
        ExprKind::LetViewCall {
            callee,
            type_args,
            args,
            names,
            var_modes,
            var_types,
            body,
            drops,
        } => {
            let mut r = ren.clone();
            let mut ns = Vec::with_capacity(names.len());
            for n in names {
                let nn = format!("{}{}", prefix, n);
                r.insert(n.clone(), nn.clone());
                ns.push(nn);
            }
            ExprKind::LetViewCall {
                callee: callee.clone(),
                type_args: type_args.clone(),
                args: args
                    .iter()
                    .map(|a| alpha_prefix_view_expr(a, prefix, ren, lbl_ren, view_ctrl, loop_seq))
                    .collect(),
                names: ns,
                var_modes: var_modes.clone(),
                var_types: var_types.clone(),
                body: Box::new(alpha_prefix_view_expr(body, prefix, &r, lbl_ren, view_ctrl, loop_seq)),
                drops: drops.iter().map(|d| rename_drop(d, &r)).collect(),
            }
        }
        ExprKind::ForIndex { var, bound, body } => {
            let mut r = ren.clone();
            let nv = format!("{}{}", prefix, var);
            r.insert(var.clone(), nv.clone());
            ExprKind::ForIndex {
                var: nv,
                bound: Box::new(alpha_prefix_view_expr(bound, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
                body: Box::new(alpha_prefix_view_expr(body, prefix, &r, lbl_ren, view_ctrl, loop_seq)),
            }
        }
        ExprKind::Loop { label, bindings, invariant, decreases, body } => {
            let mut r = ren.clone();
            let mut bs2 = Vec::with_capacity(bindings.len());
            for b in bindings {
                let init2 = alpha_prefix_view_expr(&b.init, prefix, ren, lbl_ren, view_ctrl, loop_seq);
                let nn = format!("{}{}", prefix, b.name);
                r.insert(b.name.clone(), nn.clone());
                bs2.push(LetBinding {
                    name: nn,
                    mode: b.mode,
                    ty_ann: b.ty_ann.clone(),
                    init: init2,
                });
            }
            let mut lr = lbl_ren.clone();
            if let Some((_, ret_lbl)) = view_ctrl {
                let nl = match label {
                    Some(l) => {
                        let nl = format!("__vw_int_{}{}", prefix, l);
                        lr.insert(l.clone(), nl.clone());
                        nl
                    }
                    None => {
                        let id = *loop_seq;
                        *loop_seq += 1;
                        format!("__vw_int_{}L{}", prefix, id)
                    }
                };
                let b2 = alpha_prefix_view_expr(body, prefix, &r, &lr, Some((Some(nl.as_str()), ret_lbl)), loop_seq);
                ExprKind::Loop {
                    label: Some(nl),
                    bindings: bs2,
                    invariant: invariant.clone(),
                    decreases: decreases.as_ref().map(|d| rename_vars_in_ix(d, &r)),
                    body: Box::new(b2),
                }
            } else {
                let new_lbl = label.as_ref().map(|l| {
                    let nl = format!("{}{}", prefix, l);
                    lr.insert(l.clone(), nl.clone());
                    nl
                });
                ExprKind::Loop {
                    label: new_lbl,
                    bindings: bs2,
                    invariant: invariant.clone(),
                    decreases: decreases.as_ref().map(|d| rename_vars_in_ix(d, &r)),
                    body: Box::new(alpha_prefix_view_expr(body, prefix, &r, &lr, None, loop_seq)),
                }
            }
        }
        ExprKind::Recur { label, args } => {
            let new_lbl = match (label, view_ctrl) {
                (Some(l), _) => Some(lbl_ren.get(l).cloned().unwrap_or_else(|| l.clone())),
                (None, Some((cur_loop, _))) => cur_loop.map(|s| s.to_string()),
                (None, None) => None,
            };
            ExprKind::Recur {
                label: new_lbl,
                args: args
                    .iter()
                    .map(|a| alpha_prefix_view_expr(a, prefix, ren, lbl_ren, view_ctrl, loop_seq))
                    .collect(),
            }
        }
        ExprKind::Break { label, expr } => {
            let new_lbl = match (label, view_ctrl) {
                (Some(l), _) => Some(lbl_ren.get(l).cloned().unwrap_or_else(|| l.clone())),
                (None, Some((cur_loop, _))) => cur_loop.map(|s| s.to_string()),
                (None, None) => None,
            };
            ExprKind::Break {
                label: new_lbl,
                expr: Box::new(alpha_prefix_view_expr(expr, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
            }
        }
        ExprKind::Return(v) => {
            let v2 = alpha_prefix_view_expr(v, prefix, ren, lbl_ren, view_ctrl, loop_seq);
            if let Some((_, Some(rl))) = view_ctrl {
                ExprKind::Break {
                    label: Some(rl.to_string()),
                    expr: Box::new(v2),
                }
            } else {
                ExprKind::Return(Box::new(v2))
            }
        }
        ExprKind::Perform { eff_ref, args } => ExprKind::Perform {
            eff_ref: eff_ref.clone(),
            args: args
                .iter()
                .map(|a| alpha_prefix_view_expr(a, prefix, ren, lbl_ren, view_ctrl, loop_seq))
                .collect(),
        },
        ExprKind::Handle { body, clauses } => ExprKind::Handle {
            body: Box::new(alpha_prefix_view_expr(body, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
            clauses: clauses
                .iter()
                .map(|cl| {
                    let mut r = ren.clone();
                    let mut vs = Vec::with_capacity(cl.vars.len());
                    for v in &cl.vars {
                        let nn = format!("{}{}", prefix, v);
                        r.insert(v.clone(), nn.clone());
                        vs.push(nn);
                    }
                    let caps2 = cl
                        .captures
                        .iter()
                        .map(|c| KParam {
                            name: ren.get(&c.name).cloned().unwrap_or_else(|| c.name.clone()),
                            mode: c.mode,
                            ty: c.ty.clone(),
                            scoped_to: None,
                        })
                        .collect();
                    HandleClause {
                        eff_ref: cl.eff_ref.clone(),
                        vars: vs,
                        body: alpha_prefix_view_expr(&cl.body, prefix, &r, lbl_ren, view_ctrl, loop_seq),
                        captures: caps2,
                        loc: cl.loc.clone(),
                    }
                })
                .collect(),
        },
        ExprKind::Defer { cleanup, body } => ExprKind::Defer {
            cleanup: Box::new(alpha_prefix_view_expr(cleanup, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
            body: Box::new(alpha_prefix_view_expr(body, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
        },
        ExprKind::Unsafe(b) => ExprKind::Unsafe(Box::new(alpha_prefix_view_expr(b, prefix, ren, lbl_ren, view_ctrl, loop_seq))),
        ExprKind::WithArena { region, body } => {
            let mut r = ren.clone();
            r.remove(region);
            ExprKind::WithArena {
                region: region.clone(),
                body: Box::new(alpha_prefix_view_expr(body, prefix, &r, lbl_ren, view_ctrl, loop_seq)),
            }
        }
        ExprKind::WithEpoch(b) => ExprKind::WithEpoch(Box::new(alpha_prefix_view_expr(b, prefix, ren, lbl_ren, view_ctrl, loop_seq))),
        ExprKind::ActorSpawn { actor_ref, inits } => ExprKind::ActorSpawn {
            actor_ref: actor_ref.clone(),
            inits: inits
                .iter()
                .map(|x| alpha_prefix_view_expr(x, prefix, ren, lbl_ren, view_ctrl, loop_seq))
                .collect(),
        },
        ExprKind::ActorSend { actor, msg, args } => ExprKind::ActorSend {
            actor: Box::new(alpha_prefix_view_expr(actor, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
            msg: msg.clone(),
            args: args
                .iter()
                .map(|x| alpha_prefix_view_expr(x, prefix, ren, lbl_ren, view_ctrl, loop_seq))
                .collect(),
        },
        ExprKind::ActorAsk { actor, msg, args } => ExprKind::ActorAsk {
            actor: Box::new(alpha_prefix_view_expr(actor, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
            msg: msg.clone(),
            args: args
                .iter()
                .map(|x| alpha_prefix_view_expr(x, prefix, ren, lbl_ren, view_ctrl, loop_seq))
                .collect(),
        },
        ExprKind::ActorAskOr { actor, msg, args, timeout, fallback } => ExprKind::ActorAskOr {
            actor: Box::new(alpha_prefix_view_expr(actor, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
            msg: msg.clone(),
            args: args
                .iter()
                .map(|x| alpha_prefix_view_expr(x, prefix, ren, lbl_ren, view_ctrl, loop_seq))
                .collect(),
            timeout: timeout.as_ref().map(|t| Box::new(alpha_prefix_view_expr(t, prefix, ren, lbl_ren, view_ctrl, loop_seq))),
            fallback: Box::new(alpha_prefix_view_expr(fallback, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
        },
        ExprKind::ViewJoin { label, view_body, names, var_modes, var_types, cont_body } => {
            let mut r = ren.clone();
            let mut ns = Vec::with_capacity(names.len());
            for n in names {
                let nn = format!("{}{}", prefix, n);
                r.insert(n.clone(), nn.clone());
                ns.push(nn);
            }
            ExprKind::ViewJoin {
                label: format!("{}{}", prefix, label),
                view_body: Box::new(alpha_prefix_view_expr(view_body, prefix, ren, lbl_ren, view_ctrl, loop_seq)),
                names: ns,
                var_modes: var_modes.clone(),
                var_types: var_types.clone(),
                cont_body: Box::new(alpha_prefix_view_expr(cont_body, prefix, &r, lbl_ren, view_ctrl, loop_seq)),
            }
        }
        ExprKind::ViewYield { label, args, arg_modes } => ExprKind::ViewYield {
            label: format!("{}{}", prefix, label),
            args: args
                .iter()
                .map(|a| alpha_prefix_view_expr(a, prefix, ren, lbl_ren, view_ctrl, loop_seq))
                .collect(),
            arg_modes: arg_modes.clone(),
        },
    };
    Expr::new(kind, e.ty.clone(), e.loc.clone())
}

fn expr_mentions_any_var(e: &Expr, set: &HashSet<String>) -> bool {
    if set.is_empty() {
        return false;
    }
    match &e.kind {
        ExprKind::Var { name, top_ref: None } => set.contains(name),
        ExprKind::Field { target, .. } => expr_mentions_any_var(target, set),
        ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
            expr_mentions_any_var(target, set) || expr_mentions_any_var(index, set)
        }
        ExprKind::Prim { args, .. } => args.iter().any(|a| expr_mentions_any_var(a, set)),
        _ => false,
    }
}

fn is_safe_join_borrow_expr(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Var { .. } => true,
        ExprKind::Field { target, .. } => is_safe_join_borrow_expr(target),
        ExprKind::Prim { op, args, .. } => match op.as_str() {
            "box-deref" | "shared-deref" | "in-deref" => {
                !args.is_empty() && is_safe_join_borrow_expr(&args[0])
            }
            "slice-from-raw-parts" | "epoch-load" => true,
            _ => false,
        },
        _ => false,
    }
}

fn analyze_view_yields(
    e: &Expr,
    ym: &str,
    var_modes: &[Mode],
    in_cleanup: bool,
    in_loop: bool,
    local_stack_vars: &HashSet<String>,
    out: &mut ViewYieldAnalysis,
) {
    match &e.kind {
        ExprKind::Call { callee: Callee::Local(n), args, .. } if n == ym => {
            out.yield_count += 1;
            if in_cleanup {
                out.can_use_join = false;
            }
            if in_loop {
                out.yield_in_loop = true;
            }
            for (ya, &vm) in args.iter().zip(var_modes.iter()) {
                if vm != Mode::Owned {
                    if expr_mentions_any_var(ya, local_stack_vars) || !is_safe_join_borrow_expr(ya) {
                        out.can_use_join = false;
                    }
                }
            }
        }
        ExprKind::Let { bindings, body, drops, .. } => {
            for b in bindings {
                analyze_view_yields(&b.init, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
            }
            let cl2 = in_cleanup || !drops.is_empty();
            let mut lv2 = local_stack_vars.clone();
            for b in bindings {
                let is_slice = matches!(b.ty_ann, Some(Type::Slice(_, _)))
                    || matches!(b.init.ty, Some(Type::Slice(_, _)));
                if !is_slice {
                    lv2.insert(b.name.clone());
                }
            }
            analyze_view_yields(body, ym, var_modes, cl2, in_loop, &lv2, out);
        }
        ExprKind::DestructStruct { fields, target, body, drops, .. } => {
            analyze_view_yields(target, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
            let cl2 = in_cleanup || !drops.is_empty();
            let mut lv2 = local_stack_vars.clone();
            for f in fields {
                lv2.insert(f.clone());
            }
            analyze_view_yields(body, ym, var_modes, cl2, in_loop, &lv2, out);
        }
        ExprKind::If { cond, then_br, else_br } => {
            analyze_view_yields(cond, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
            analyze_view_yields(then_br, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
            analyze_view_yields(else_br, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
        }
        ExprKind::Begin(es) => {
            for x in es {
                analyze_view_yields(x, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
            }
        }
        ExprKind::Match { target, target_mode, arms } => {
            analyze_view_yields(target, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
            for arm in arms {
                let cl2 = in_cleanup || !arm.drops.is_empty();
                let mut lv2 = local_stack_vars.clone();
                if *target_mode == Mode::Owned || expr_mentions_any_var(target, local_stack_vars) {
                    for v in &arm.vars {
                        lv2.insert(v.clone());
                    }
                }
                analyze_view_yields(&arm.body, ym, var_modes, cl2, in_loop, &lv2, out);
            }
        }
        ExprKind::Switch { target, arms, default } => {
            analyze_view_yields(target, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
            for arm in arms {
                analyze_view_yields(&arm.body, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
            }
            analyze_view_yields(default, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
        }
        ExprKind::TailCall { args, .. } => {
            for a in args {
                analyze_view_yields(a, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
            }
        }
        ExprKind::Dispatch { index, args, .. } => {
            analyze_view_yields(index, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
            for a in args {
                analyze_view_yields(a, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
            }
        }
        ExprKind::LetView { names, view, body, .. } => {
            let derives_local = match view {
                ViewExpr::BoxDeref(t) | ViewExpr::SharedDeref(t) | ViewExpr::InDeref(t) => {
                    analyze_view_yields(t, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
                    false
                }
                ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => false,
                ViewExpr::Field(t, _)
                | ViewExpr::ArraySlice(t)
                | ViewExpr::MaybeUninitDeref(t)
                | ViewExpr::Alias(t) => {
                    analyze_view_yields(t, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
                    expr_mentions_any_var(t, local_stack_vars)
                }
                ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
                    analyze_view_yields(t, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
                    analyze_view_yields(i, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
                    expr_mentions_any_var(t, local_stack_vars)
                }
                ViewExpr::SubSlice(t, s, l) => {
                    analyze_view_yields(t, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
                    analyze_view_yields(s, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
                    analyze_view_yields(l, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
                    expr_mentions_any_var(t, local_stack_vars)
                }
            };
            let mut lv2 = local_stack_vars.clone();
            if derives_local {
                for n in names {
                    lv2.insert(n.clone());
                }
            }
            analyze_view_yields(body, ym, var_modes, in_cleanup, in_loop, &lv2, out);
        }
        ExprKind::ForIndex { bound, body, .. } => {
            analyze_view_yields(bound, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
            analyze_view_yields(body, ym, var_modes, in_cleanup, true, local_stack_vars, out);
        }
        ExprKind::Loop { bindings, body, .. } => {
            for b in bindings {
                analyze_view_yields(&b.init, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
            }
            analyze_view_yields(body, ym, var_modes, in_cleanup, true, local_stack_vars, out);
        }
        ExprKind::Handle { body, clauses } => {
            analyze_view_yields(body, ym, var_modes, true, in_loop, local_stack_vars, out);
            for cl in clauses {
                analyze_view_yields(&cl.body, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
            }
        }
        ExprKind::Defer { cleanup, body } => {
            analyze_view_yields(cleanup, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
            analyze_view_yields(body, ym, var_modes, true, in_loop, local_stack_vars, out);
        }
        ExprKind::Unsafe(b) | ExprKind::WithEpoch(b) => {
            analyze_view_yields(b, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
        }
        ExprKind::WithArena { body, .. } => {
            analyze_view_yields(body, ym, var_modes, true, in_loop, local_stack_vars, out);
        }
        ExprKind::Break { expr, .. } | ExprKind::Return(expr) => {
            analyze_view_yields(expr, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
        }
        ExprKind::ViewJoin { view_body, cont_body, .. } => {
            analyze_view_yields(view_body, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
            analyze_view_yields(cont_body, ym, var_modes, in_cleanup, in_loop, local_stack_vars, out);
        }
        _ => {}
    }
}

fn wrap_view_input_params(
    params_and_args: Vec<(KParam, Expr)>,
    body: Expr,
    res_ty: &Type,
    loc: &Loc,
) -> Expr {
    let mut acc = body;
    for (p, arg) in params_and_args.into_iter().rev() {
        acc = if matches!(p.mode, Mode::Ref | Mode::Mut) {
            Expr::new(
                ExprKind::LetView {
                    is_mut: p.mode == Mode::Mut,
                    names: vec![p.name],
                    view: ViewExpr::Alias(Box::new(arg)),
                    body: Box::new(acc),
                },
                Some(res_ty.clone()),
                loc.clone(),
            )
        } else {
            Expr::new(
                ExprKind::Let {
                    bindings: vec![LetBinding {
                        name: p.name,
                        mode: Mode::Owned,
                        ty_ann: Some(p.ty),
                        init: arg,
                    }],
                    kind: LetKind::Sequential,
                    body: Box::new(acc),
                    drops: Vec::new(),
                },
                Some(res_ty.clone()),
                loc.clone(),
            )
        };
    }
    acc
}

fn wrap_view_outputs_inline(
    names: &[String],
    var_modes: &[Mode],
    var_types: &[Type],
    yargs: Vec<Expr>,
    drops: &[KDrop],
    sbody: Expr,
    loc: &Loc,
) -> Expr {
    let res_ty = sbody.ty_ref().clone();
    let mut acc = sbody;
    for (((nm, &vm), vt), ya) in names
        .iter()
        .zip(var_modes.iter())
        .zip(var_types.iter())
        .zip(yargs.into_iter())
        .rev()
    {
        acc = if matches!(vm, Mode::Ref | Mode::Mut) {
            Expr::new(
                ExprKind::LetView {
                    is_mut: vm == Mode::Mut,
                    names: vec![nm.clone()],
                    view: ViewExpr::Alias(Box::new(ya)),
                    body: Box::new(acc),
                },
                Some(res_ty.clone()),
                loc.clone(),
            )
        } else {
            let my_drops: Vec<KDrop> = drops
                .iter()
                .filter(|d| d.var_name == *nm)
                .cloned()
                .collect();
            Expr::new(
                ExprKind::Let {
                    bindings: vec![LetBinding {
                        name: nm.clone(),
                        mode: Mode::Owned,
                        ty_ann: Some(vt.clone()),
                        init: ya,
                    }],
                    kind: LetKind::Sequential,
                    body: Box::new(acc),
                    drops: my_drops,
                },
                Some(res_ty.clone()),
                loc.clone(),
            )
        };
    }
    acc
}

fn replace_yield_inline(
    e: Expr,
    ym: &str,
    names: &[String],
    var_modes: &[Mode],
    var_types: &[Type],
    drops: &[KDrop],
    sbody: &Expr,
) -> Expr {
    let ty = e.ty;
    let loc = e.loc;
    let kind = match e.kind {
        ExprKind::Call { callee: Callee::Local(ref n), args, .. } if n == ym => {
            return wrap_view_outputs_inline(names, var_modes, var_types, args, drops, sbody.clone(), &loc);
        }
        ExprKind::Let { bindings, kind, body, drops: ldrops } => ExprKind::Let {
            bindings: bindings
                .into_iter()
                .map(|b| LetBinding {
                    name: b.name,
                    mode: b.mode,
                    ty_ann: b.ty_ann,
                    init: replace_yield_inline(b.init, ym, names, var_modes, var_types, drops, sbody),
                })
                .collect(),
            kind,
            body: Box::new(replace_yield_inline(*body, ym, names, var_modes, var_types, drops, sbody)),
            drops: ldrops,
        },
        ExprKind::DestructStruct { struct_ref, type_args, fields, field_types, target, body, drops: ddrops } => ExprKind::DestructStruct {
            struct_ref,
            type_args,
            fields,
            field_types,
            target: Box::new(replace_yield_inline(*target, ym, names, var_modes, var_types, drops, sbody)),
            body: Box::new(replace_yield_inline(*body, ym, names, var_modes, var_types, drops, sbody)),
            drops: ddrops,
        },
        ExprKind::If { cond, then_br, else_br } => ExprKind::If {
            cond: Box::new(replace_yield_inline(*cond, ym, names, var_modes, var_types, drops, sbody)),
            then_br: Box::new(replace_yield_inline(*then_br, ym, names, var_modes, var_types, drops, sbody)),
            else_br: Box::new(replace_yield_inline(*else_br, ym, names, var_modes, var_types, drops, sbody)),
        },
        ExprKind::Begin(es) => ExprKind::Begin(
            es.into_iter()
                .map(|x| replace_yield_inline(x, ym, names, var_modes, var_types, drops, sbody))
                .collect(),
        ),
        ExprKind::Match { target, target_mode, arms } => ExprKind::Match {
            target: Box::new(replace_yield_inline(*target, ym, names, var_modes, var_types, drops, sbody)),
            target_mode,
            arms: arms
                .into_iter()
                .map(|arm| MatchArm {
                    tag: arm.tag,
                    vars: arm.vars,
                    var_modes: arm.var_modes,
                    var_types: arm.var_types,
                    body: replace_yield_inline(arm.body, ym, names, var_modes, var_types, drops, sbody),
                    drops: arm.drops,
                    loc: arm.loc,
                })
                .collect(),
        },
        ExprKind::Switch { target, arms, default } => ExprKind::Switch {
            target: Box::new(replace_yield_inline(*target, ym, names, var_modes, var_types, drops, sbody)),
            arms: arms
                .into_iter()
                .map(|arm| SwitchArm {
                    keys: arm.keys,
                    body: replace_yield_inline(arm.body, ym, names, var_modes, var_types, drops, sbody),
                    loc: arm.loc,
                })
                .collect(),
            default: Box::new(replace_yield_inline(*default, ym, names, var_modes, var_types, drops, sbody)),
        },
        ExprKind::TailCall { callee, type_args, args } => ExprKind::TailCall {
            callee,
            type_args,
            args: args
                .into_iter()
                .map(|a| replace_yield_inline(a, ym, names, var_modes, var_types, drops, sbody))
                .collect(),
        },
        ExprKind::Dispatch { table, index, args, tail } => ExprKind::Dispatch {
            table,
            index: Box::new(replace_yield_inline(*index, ym, names, var_modes, var_types, drops, sbody)),
            args: args
                .into_iter()
                .map(|a| replace_yield_inline(a, ym, names, var_modes, var_types, drops, sbody))
                .collect(),
            tail,
        },
        ExprKind::LetView { is_mut, names: lv_names, view, body } => ExprKind::LetView {
            is_mut,
            names: lv_names,
            view,
            body: Box::new(replace_yield_inline(*body, ym, names, var_modes, var_types, drops, sbody)),
        },
        ExprKind::ForIndex { var, bound, body } => ExprKind::ForIndex {
            var,
            bound,
            body: Box::new(replace_yield_inline(*body, ym, names, var_modes, var_types, drops, sbody)),
        },
        ExprKind::Loop { label, bindings, invariant, decreases, body } => ExprKind::Loop {
            label,
            bindings,
            invariant,
            decreases,
            body: Box::new(replace_yield_inline(*body, ym, names, var_modes, var_types, drops, sbody)),
        },
        ExprKind::Handle { body, clauses } => ExprKind::Handle {
            body: Box::new(replace_yield_inline(*body, ym, names, var_modes, var_types, drops, sbody)),
            clauses: clauses
                .into_iter()
                .map(|cl| HandleClause {
                    eff_ref: cl.eff_ref,
                    vars: cl.vars,
                    body: replace_yield_inline(cl.body, ym, names, var_modes, var_types, drops, sbody),
                    captures: cl.captures,
                    loc: cl.loc,
                })
                .collect(),
        },
        ExprKind::Defer { cleanup, body } => ExprKind::Defer {
            cleanup,
            body: Box::new(replace_yield_inline(*body, ym, names, var_modes, var_types, drops, sbody)),
        },
        ExprKind::Unsafe(b) => ExprKind::Unsafe(Box::new(replace_yield_inline(*b, ym, names, var_modes, var_types, drops, sbody))),
        ExprKind::WithArena { region, body } => ExprKind::WithArena {
            region,
            body: Box::new(replace_yield_inline(*body, ym, names, var_modes, var_types, drops, sbody)),
        },
        ExprKind::WithEpoch(b) => ExprKind::WithEpoch(Box::new(replace_yield_inline(*b, ym, names, var_modes, var_types, drops, sbody))),
        ExprKind::Break { label, expr } => ExprKind::Break {
            label,
            expr: Box::new(replace_yield_inline(*expr, ym, names, var_modes, var_types, drops, sbody)),
        },
        ExprKind::Return(expr) => ExprKind::Return(Box::new(replace_yield_inline(
            *expr, ym, names, var_modes, var_types, drops, sbody,
        ))),
        ExprKind::ViewJoin { label, view_body, names: vj_names, var_modes: vj_modes, var_types: vj_types, cont_body } => ExprKind::ViewJoin {
            label,
            view_body: Box::new(replace_yield_inline(*view_body, ym, names, var_modes, var_types, drops, sbody)),
            names: vj_names,
            var_modes: vj_modes,
            var_types: vj_types,
            cont_body: Box::new(replace_yield_inline(*cont_body, ym, names, var_modes, var_types, drops, sbody)),
        },
        other => other,
    };
    Expr::new(kind, ty, loc)
}

fn replace_yield_with_break(
    e: Expr,
    ym: &str,
    join_label: &str,
    var_modes: &[Mode],
) -> Expr {
    let loc = e.loc;
    let orig_ty = e.ty;
    match e.kind {
        ExprKind::Call { callee: Callee::Local(ref n), args, .. } if n == ym => Expr::new(
            ExprKind::ViewYield {
                label: join_label.to_string(),
                args,
                arg_modes: var_modes.to_vec(),
            },
            Some(Type::Never),
            loc,
        ),
        ExprKind::Let { bindings, kind, body, drops } => {
            let b2 = replace_yield_with_break(*body, ym, join_label, var_modes);
            let rty = b2.ty.clone();
            Expr::new(
                ExprKind::Let {
                    bindings,
                    kind,
                    body: Box::new(b2),
                    drops,
                },
                rty,
                loc,
            )
        }
        ExprKind::DestructStruct { struct_ref, type_args, fields, field_types, target, body, drops } => {
            let b2 = replace_yield_with_break(*body, ym, join_label, var_modes);
            let rty = b2.ty.clone();
            Expr::new(
                ExprKind::DestructStruct {
                    struct_ref,
                    type_args,
                    fields,
                    field_types,
                    target,
                    body: Box::new(b2),
                    drops,
                },
                rty,
                loc,
            )
        }
        ExprKind::If { cond, then_br, else_br } => {
            let t2 = replace_yield_with_break(*then_br, ym, join_label, var_modes);
            let f2 = replace_yield_with_break(*else_br, ym, join_label, var_modes);
            let rty = if t2.ty == Some(Type::Never) && f2.ty == Some(Type::Never) {
                Some(Type::Never)
            } else {
                orig_ty
            };
            Expr::new(
                ExprKind::If {
                    cond,
                    then_br: Box::new(t2),
                    else_br: Box::new(f2),
                },
                rty,
                loc,
            )
        }
        ExprKind::Begin(es) => {
            let es2: Vec<Expr> = es
                .into_iter()
                .map(|x| replace_yield_with_break(x, ym, join_label, var_modes))
                .collect();
            let rty = es2.last().and_then(|x| x.ty.clone()).or(orig_ty);
            Expr::new(ExprKind::Begin(es2), rty, loc)
        }
        ExprKind::Match { target, target_mode, arms } => {
            let arms2: Vec<MatchArm> = arms
                .into_iter()
                .map(|arm| MatchArm {
                    tag: arm.tag,
                    vars: arm.vars,
                    var_modes: arm.var_modes,
                    var_types: arm.var_types,
                    body: replace_yield_with_break(arm.body, ym, join_label, var_modes),
                    drops: arm.drops,
                    loc: arm.loc,
                })
                .collect();
            let all_never = arms2.iter().all(|a| a.body.ty == Some(Type::Never));
            Expr::new(
                ExprKind::Match {
                    target,
                    target_mode,
                    arms: arms2,
                },
                if all_never { Some(Type::Never) } else { orig_ty },
                loc,
            )
        }
        ExprKind::Switch { target, arms, default } => {
            let arms2: Vec<SwitchArm> = arms
                .into_iter()
                .map(|arm| SwitchArm {
                    keys: arm.keys,
                    body: replace_yield_with_break(arm.body, ym, join_label, var_modes),
                    loc: arm.loc,
                })
                .collect();
            let def2 = replace_yield_with_break(*default, ym, join_label, var_modes);
            let all_never =
                arms2.iter().all(|a| a.body.ty == Some(Type::Never)) && def2.ty == Some(Type::Never);
            Expr::new(
                ExprKind::Switch {
                    target,
                    arms: arms2,
                    default: Box::new(def2),
                },
                if all_never { Some(Type::Never) } else { orig_ty },
                loc,
            )
        }
        ExprKind::TailCall { callee, type_args, args } => Expr::new(
            ExprKind::TailCall {
                callee,
                type_args,
                args: args
                    .into_iter()
                    .map(|a| replace_yield_with_break(a, ym, join_label, var_modes))
                    .collect(),
            },
            orig_ty,
            loc,
        ),
        ExprKind::Dispatch { table, index, args, tail } => Expr::new(
            ExprKind::Dispatch {
                table,
                index: Box::new(replace_yield_with_break(*index, ym, join_label, var_modes)),
                args: args
                    .into_iter()
                    .map(|a| replace_yield_with_break(a, ym, join_label, var_modes))
                    .collect(),
                tail,
            },
            orig_ty,
            loc,
        ),
        ExprKind::LetView { is_mut, names, view, body } => {
            let b2 = replace_yield_with_break(*body, ym, join_label, var_modes);
            let rty = b2.ty.clone();
            Expr::new(
                ExprKind::LetView {
                    is_mut,
                    names,
                    view,
                    body: Box::new(b2),
                },
                rty,
                loc,
            )
        }
        ExprKind::ForIndex { var, bound, body } => {
            let b2 = replace_yield_with_break(*body, ym, join_label, var_modes);
            Expr::new(
                ExprKind::ForIndex {
                    var,
                    bound,
                    body: Box::new(b2),
                },
                orig_ty,
                loc,
            )
        }
        ExprKind::Loop { label, bindings, invariant, decreases, body } => {
            let b2 = replace_yield_with_break(*body, ym, join_label, var_modes);
            let b2_never = b2.ty == Some(Type::Never);
            Expr::new(
                ExprKind::Loop {
                    label,
                    bindings,
                    invariant,
                    decreases,
                    body: Box::new(b2),
                },
                if b2_never { Some(Type::Never) } else { orig_ty },
                loc,
            )
        }
        ExprKind::Handle { body, clauses } => {
            let b2 = replace_yield_with_break(*body, ym, join_label, var_modes);
            let cls2: Vec<HandleClause> = clauses
                .into_iter()
                .map(|cl| HandleClause {
                    eff_ref: cl.eff_ref,
                    vars: cl.vars,
                    body: replace_yield_with_break(cl.body, ym, join_label, var_modes),
                    captures: cl.captures,
                    loc: cl.loc,
                })
                .collect();
            let all_never = b2.ty == Some(Type::Never) && cls2.iter().all(|c| c.body.ty == Some(Type::Never));
            Expr::new(
                ExprKind::Handle {
                    body: Box::new(b2),
                    clauses: cls2,
                },
                if all_never { Some(Type::Never) } else { orig_ty },
                loc,
            )
        }
        ExprKind::Defer { cleanup, body } => {
            let b2 = replace_yield_with_break(*body, ym, join_label, var_modes);
            let rty = b2.ty.clone();
            Expr::new(ExprKind::Defer { cleanup, body: Box::new(b2) }, rty, loc)
        }
        ExprKind::Unsafe(b) => {
            let b2 = replace_yield_with_break(*b, ym, join_label, var_modes);
            let rty = b2.ty.clone();
            Expr::new(ExprKind::Unsafe(Box::new(b2)), rty, loc)
        }
        ExprKind::WithArena { region, body } => {
            let b2 = replace_yield_with_break(*body, ym, join_label, var_modes);
            let rty = b2.ty.clone();
            Expr::new(ExprKind::WithArena { region, body: Box::new(b2) }, rty, loc)
        }
        ExprKind::WithEpoch(b) => {
            let b2 = replace_yield_with_break(*b, ym, join_label, var_modes);
            let rty = b2.ty.clone();
            Expr::new(ExprKind::WithEpoch(Box::new(b2)), rty, loc)
        }
        ExprKind::Break { label, expr } => {
            let e2 = replace_yield_with_break(*expr, ym, join_label, var_modes);
            if e2.ty == Some(Type::Never) {
                e2
            } else {
                Expr::new(
                    ExprKind::Break {
                        label,
                        expr: Box::new(e2),
                    },
                    Some(Type::Never),
                    loc,
                )
            }
        }
        ExprKind::Return(expr) => {
            let e2 = replace_yield_with_break(*expr, ym, join_label, var_modes);
            if e2.ty == Some(Type::Never) {
                e2
            } else {
                Expr::new(ExprKind::Return(Box::new(e2)), Some(Type::Never), loc)
            }
        }
        ExprKind::ViewJoin { label, view_body, names, var_modes: vm2, var_types, cont_body } => {
            let vb2 = replace_yield_with_break(*view_body, ym, join_label, var_modes);
            let cb2 = replace_yield_with_break(*cont_body, ym, join_label, var_modes);
            let rty = cb2.ty.clone();
            Expr::new(
                ExprKind::ViewJoin {
                    label,
                    view_body: Box::new(vb2),
                    names,
                    var_modes: vm2,
                    var_types,
                    cont_body: Box::new(cb2),
                },
                rty,
                loc,
            )
        }
        other => Expr::new(other, orig_ty, loc),
    }
}

// ============================================================================
// Post-specialization fixed points (aborts, dead-clause pruning, epoch safety)
// ============================================================================

/// Final per-function abort effects, computed over the specialized program.
struct FnAborts {
    ids: RefCell<AbortIds>,
    by_fn: HashMap<String, AbortSet>,
}

impl FnAborts {
    fn id(&self, r: &KRef) -> u32 {
        self.ids.borrow_mut().id(r)
    }
}

fn collect_expr_aborts(e: &Expr, aborts: &FnAborts) -> AbortSet {
    let mut out = AbortSet::default();
    add_expr_aborts(e, aborts, &mut out);
    out
}

fn add_expr_aborts(e: &Expr, aborts: &FnAborts, out: &mut AbortSet) {
    match &e.kind {
        ExprKind::Perform { eff_ref, args } => {
            if !eff_ref.is_suspend() {
                out.insert(aborts.id(eff_ref));
            }
            for a in args {
                add_expr_aborts(a, aborts, out);
            }
        }
        ExprKind::Handle { body, clauses } => {
            let raised = collect_expr_aborts(body, aborts);
            let caught: Vec<u32> = clauses.iter().map(|c| aborts.id(&c.eff_ref)).collect();
            for &r in raised.ids() {
                if !caught.contains(&r) {
                    out.insert(r);
                }
            }
            for (cl, &id) in clauses.iter().zip(&caught) {
                if raised.contains(id) {
                    add_expr_aborts(&cl.body, aborts, out);
                }
            }
        }
        ExprKind::Call { callee, args, .. } => {
            if let Callee::Local(name) = callee {
                if let Some(ab) = aborts.by_fn.get(name) {
                    out.union(ab);
                }
            }
            for a in args {
                add_expr_aborts(a, aborts, out);
            }
        }
        ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
            for b in bindings {
                add_expr_aborts(&b.init, aborts, out);
            }
            add_expr_aborts(body, aborts, out);
        }
        ExprKind::If { cond, then_br, else_br } => {
            add_expr_aborts(cond, aborts, out);
            add_expr_aborts(then_br, aborts, out);
            add_expr_aborts(else_br, aborts, out);
        }
        ExprKind::Begin(es)
        | ExprKind::ArrayMake(es)
        | ExprKind::Prim { args: es, .. }
        | ExprKind::Recur { args: es, .. }
        | ExprKind::StructMake { field_exprs: es, .. }
        | ExprKind::UnionMake { field_exprs: es, .. }
        | ExprKind::ActorSpawn { inits: es, .. } => {
            for x in es {
                add_expr_aborts(x, aborts, out);
            }
        }
        ExprKind::Field { target, .. }
        | ExprKind::ArrayRepeat { val: target, .. }
        | ExprKind::Break { expr: target, .. }
        | ExprKind::Return(target)
        | ExprKind::Unsafe(target)
        | ExprKind::WithArena { body: target, .. }
        | ExprKind::WithEpoch(target)
        | ExprKind::TlsSet { val: target, .. } => {
            add_expr_aborts(target, aborts, out);
        }
        ExprKind::SetField { target, val, .. } => {
            add_expr_aborts(target, aborts, out);
            add_expr_aborts(val, aborts, out);
        }
        ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
            add_expr_aborts(target, aborts, out);
            add_expr_aborts(index, aborts, out);
        }
        ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
            add_expr_aborts(target, aborts, out);
            add_expr_aborts(index, aborts, out);
            add_expr_aborts(val, aborts, out);
        }
        ExprKind::Match { target, arms, .. } => {
            add_expr_aborts(target, aborts, out);
            for arm in arms {
                add_expr_aborts(&arm.body, aborts, out);
            }
        }
        ExprKind::Switch { target, arms, default } => {
            add_expr_aborts(target, aborts, out);
            for arm in arms {
                add_expr_aborts(&arm.body, aborts, out);
            }
            add_expr_aborts(default, aborts, out);
        }
        ExprKind::TailCall { args, .. } => {
            for a in args {
                add_expr_aborts(a, aborts, out);
            }
        }
        ExprKind::Dispatch { index, args, .. } => {
            add_expr_aborts(index, aborts, out);
            for a in args {
                add_expr_aborts(a, aborts, out);
            }
        }
        ExprKind::LetView { view, body, .. } => {
            match view {
                ViewExpr::Field(t, _)
                | ViewExpr::ArraySlice(t)
                | ViewExpr::BoxDeref(t)
                | ViewExpr::SharedDeref(t)
                | ViewExpr::InDeref(t)
                | ViewExpr::MaybeUninitDeref(t)
                | ViewExpr::Alias(t) => add_expr_aborts(t, aborts, out),
                ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => {}
                ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
                    add_expr_aborts(t, aborts, out);
                    add_expr_aborts(i, aborts, out);
                }
                ViewExpr::SubSlice(t, s, l) => {
                    add_expr_aborts(t, aborts, out);
                    add_expr_aborts(s, aborts, out);
                    add_expr_aborts(l, aborts, out);
                }
            }
            add_expr_aborts(body, aborts, out);
        }
        ExprKind::ViewJoin { view_body, cont_body, .. } => {
            add_expr_aborts(view_body, aborts, out);
            add_expr_aborts(cont_body, aborts, out);
        }
        ExprKind::ViewYield { args, .. } => {
            for a in args {
                add_expr_aborts(a, aborts, out);
            }
        }
        ExprKind::ForIndex { bound, body, .. } => {
            add_expr_aborts(bound, aborts, out);
            add_expr_aborts(body, aborts, out);
        }
        ExprKind::Defer { cleanup, body } => {
            add_expr_aborts(cleanup, aborts, out);
            add_expr_aborts(body, aborts, out);
        }
        ExprKind::DestructStruct { target, body, .. } => {
            add_expr_aborts(target, aborts, out);
            add_expr_aborts(body, aborts, out);
        }
        ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
            add_expr_aborts(actor, aborts, out);
            for a in args {
                add_expr_aborts(a, aborts, out);
            }
        }
        ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
            add_expr_aborts(actor, aborts, out);
            if let Some(t) = timeout {
                add_expr_aborts(t, aborts, out);
            }
            add_expr_aborts(fallback, aborts, out);
            for a in args {
                add_expr_aborts(a, aborts, out);
            }
        }
        _ => {}
    }
}

fn prune_dead_abort_clauses(e: Expr, aborts: &FnAborts) -> Expr {
    let ty = e.ty.clone();
    let loc = e.loc.clone();
    let kind = match e.kind {
        ExprKind::Handle { body, clauses } => {
            let b2 = prune_dead_abort_clauses(*body, aborts);
            let raised = collect_expr_aborts(&b2, aborts);
            let live: Vec<HandleClause> = clauses
                .into_iter()
                .filter(|cl| raised.contains(aborts.id(&cl.eff_ref)))
                .map(|cl| HandleClause {
                    eff_ref: cl.eff_ref,
                    vars: cl.vars,
                    body: prune_dead_abort_clauses(cl.body, aborts),
                    captures: cl.captures,
                    loc: cl.loc,
                })
                .collect();
            if live.is_empty() {
                return b2;
            }
            ExprKind::Handle {
                body: Box::new(b2),
                clauses: live,
            }
        }
        ExprKind::Let { bindings, kind, body, drops } => ExprKind::Let {
            bindings: bindings
                .into_iter()
                .map(|b| LetBinding {
                    name: b.name,
                    mode: b.mode,
                    ty_ann: b.ty_ann,
                    init: prune_dead_abort_clauses(b.init, aborts),
                })
                .collect(),
            kind,
            body: Box::new(prune_dead_abort_clauses(*body, aborts)),
            drops,
        },
        ExprKind::If { cond, then_br, else_br } => ExprKind::If {
            cond: Box::new(prune_dead_abort_clauses(*cond, aborts)),
            then_br: Box::new(prune_dead_abort_clauses(*then_br, aborts)),
            else_br: Box::new(prune_dead_abort_clauses(*else_br, aborts)),
        },
        ExprKind::Begin(es) => ExprKind::Begin(es.into_iter().map(|x| prune_dead_abort_clauses(x, aborts)).collect()),
        ExprKind::Call { callee, type_args, ghost_args, args } => ExprKind::Call {
            callee,
            type_args,
            ghost_args,
            args: args.into_iter().map(|x| prune_dead_abort_clauses(x, aborts)).collect(),
        },
        ExprKind::TailCall { callee, type_args, args } => ExprKind::TailCall {
            callee,
            type_args,
            args: args.into_iter().map(|x| prune_dead_abort_clauses(x, aborts)).collect(),
        },
        ExprKind::Dispatch { table, index, args, tail } => ExprKind::Dispatch {
            table,
            index: Box::new(prune_dead_abort_clauses(*index, aborts)),
            args: args.into_iter().map(|x| prune_dead_abort_clauses(x, aborts)).collect(),
            tail,
        },
        ExprKind::Prim { op, type_arg, order, args } => ExprKind::Prim {
            op,
            type_arg,
            order,
            args: args.into_iter().map(|x| prune_dead_abort_clauses(x, aborts)).collect(),
        },
        ExprKind::StructMake { struct_ref, type_args, field_exprs, union_field } => ExprKind::StructMake {
            struct_ref,
            type_args,
            field_exprs: field_exprs.into_iter().map(|x| prune_dead_abort_clauses(x, aborts)).collect(),
            union_field,
        },
        ExprKind::DestructStruct { struct_ref, type_args, fields, field_types, target, body, drops } => ExprKind::DestructStruct {
            struct_ref,
            type_args,
            fields,
            field_types,
            target: Box::new(prune_dead_abort_clauses(*target, aborts)),
            body: Box::new(prune_dead_abort_clauses(*body, aborts)),
            drops,
        },
        ExprKind::Field { target, field_name } => ExprKind::Field {
            target: Box::new(prune_dead_abort_clauses(*target, aborts)),
            field_name,
        },
        ExprKind::SetField { target, field_name, val, return_old } => ExprKind::SetField {
            target: Box::new(prune_dead_abort_clauses(*target, aborts)),
            field_name,
            val: Box::new(prune_dead_abort_clauses(*val, aborts)),
            return_old,
        },
        ExprKind::ArrayMake(es) => ExprKind::ArrayMake(es.into_iter().map(|x| prune_dead_abort_clauses(x, aborts)).collect()),
        ExprKind::ArrayRepeat { val, count } => ExprKind::ArrayRepeat {
            val: Box::new(prune_dead_abort_clauses(*val, aborts)),
            count,
        },
        ExprKind::ArrayRef { target, index } => ExprKind::ArrayRef {
            target: Box::new(prune_dead_abort_clauses(*target, aborts)),
            index: Box::new(prune_dead_abort_clauses(*index, aborts)),
        },
        ExprKind::ArraySet { target, index, val } => ExprKind::ArraySet {
            target: Box::new(prune_dead_abort_clauses(*target, aborts)),
            index: Box::new(prune_dead_abort_clauses(*index, aborts)),
            val: Box::new(prune_dead_abort_clauses(*val, aborts)),
        },
        ExprKind::SliceRef { target, index } => ExprKind::SliceRef {
            target: Box::new(prune_dead_abort_clauses(*target, aborts)),
            index: Box::new(prune_dead_abort_clauses(*index, aborts)),
        },
        ExprKind::SliceSet { target, index, val } => ExprKind::SliceSet {
            target: Box::new(prune_dead_abort_clauses(*target, aborts)),
            index: Box::new(prune_dead_abort_clauses(*index, aborts)),
            val: Box::new(prune_dead_abort_clauses(*val, aborts)),
        },
        ExprKind::UnionMake { union_ref, type_args, tag, field_exprs } => ExprKind::UnionMake {
            union_ref,
            type_args,
            tag,
            field_exprs: field_exprs.into_iter().map(|x| prune_dead_abort_clauses(x, aborts)).collect(),
        },
        ExprKind::Match { target, target_mode, arms } => ExprKind::Match {
            target: Box::new(prune_dead_abort_clauses(*target, aborts)),
            target_mode,
            arms: arms
                .into_iter()
                .map(|arm| MatchArm {
                    tag: arm.tag,
                    vars: arm.vars,
                    var_modes: arm.var_modes,
                    var_types: arm.var_types,
                    body: prune_dead_abort_clauses(arm.body, aborts),
                    drops: arm.drops,
                    loc: arm.loc,
                })
                .collect(),
        },
        ExprKind::Switch { target, arms, default } => ExprKind::Switch {
            target: Box::new(prune_dead_abort_clauses(*target, aborts)),
            arms: arms
                .into_iter()
                .map(|arm| SwitchArm {
                    keys: arm.keys,
                    body: prune_dead_abort_clauses(arm.body, aborts),
                    loc: arm.loc,
                })
                .collect(),
            default: Box::new(prune_dead_abort_clauses(*default, aborts)),
        },
        ExprKind::LetView { is_mut, names, view, body } => {
            let v2 = match view {
                ViewExpr::Field(t, f) => ViewExpr::Field(Box::new(prune_dead_abort_clauses(*t, aborts)), f),
                ViewExpr::SliceAt(t, i) => ViewExpr::SliceAt(Box::new(prune_dead_abort_clauses(*t, aborts)), Box::new(prune_dead_abort_clauses(*i, aborts))),
                ViewExpr::SubSlice(t, s, l) => ViewExpr::SubSlice(Box::new(prune_dead_abort_clauses(*t, aborts)), Box::new(prune_dead_abort_clauses(*s, aborts)), Box::new(prune_dead_abort_clauses(*l, aborts))),
                ViewExpr::SplitAt(t, k) => ViewExpr::SplitAt(Box::new(prune_dead_abort_clauses(*t, aborts)), Box::new(prune_dead_abort_clauses(*k, aborts))),
                ViewExpr::ArraySlice(t) => ViewExpr::ArraySlice(Box::new(prune_dead_abort_clauses(*t, aborts))),
                ViewExpr::BoxDeref(t) => ViewExpr::BoxDeref(Box::new(prune_dead_abort_clauses(*t, aborts))),
                ViewExpr::SharedDeref(t) => ViewExpr::SharedDeref(Box::new(prune_dead_abort_clauses(*t, aborts))),
                ViewExpr::InDeref(t) => ViewExpr::InDeref(Box::new(prune_dead_abort_clauses(*t, aborts))),
                ViewExpr::MaybeUninitDeref(t) => ViewExpr::MaybeUninitDeref(Box::new(prune_dead_abort_clauses(*t, aborts))),
                ViewExpr::StaticRef(r) => ViewExpr::StaticRef(r),
                ViewExpr::SliceLit(bs) => ViewExpr::SliceLit(bs),
                ViewExpr::Alias(t) => ViewExpr::Alias(Box::new(prune_dead_abort_clauses(*t, aborts))),
            };
            ExprKind::LetView {
                is_mut,
                names,
                view: v2,
                body: Box::new(prune_dead_abort_clauses(*body, aborts)),
            }
        }
        ExprKind::ViewJoin {
            label,
            view_body,
            names,
            var_modes,
            var_types,
            cont_body,
        } => ExprKind::ViewJoin {
            label,
            view_body: Box::new(prune_dead_abort_clauses(*view_body, aborts)),
            names,
            var_modes,
            var_types,
            cont_body: Box::new(prune_dead_abort_clauses(*cont_body, aborts)),
        },
        ExprKind::ViewYield { label, args, arg_modes } => ExprKind::ViewYield {
            label,
            args: args.into_iter().map(|a| prune_dead_abort_clauses(a, aborts)).collect(),
            arg_modes,
        },
        ExprKind::LetViewCall { .. } => unreachable!("LetViewCall should be eliminated during specialization"),
        ExprKind::ForIndex { var, bound, body } => ExprKind::ForIndex {
            var,
            bound: Box::new(prune_dead_abort_clauses(*bound, aborts)),
            body: Box::new(prune_dead_abort_clauses(*body, aborts)),
        },
        ExprKind::Loop { label, bindings, invariant, decreases, body } => ExprKind::Loop {
            label,
            bindings: bindings
                .into_iter()
                .map(|b| LetBinding {
                    name: b.name,
                    mode: b.mode,
                    ty_ann: b.ty_ann,
                    init: prune_dead_abort_clauses(b.init, aborts),
                })
                .collect(),
            invariant,
            decreases,
            body: Box::new(prune_dead_abort_clauses(*body, aborts)),
        },
        ExprKind::Recur { label, args } => ExprKind::Recur {
            label,
            args: args.into_iter().map(|x| prune_dead_abort_clauses(x, aborts)).collect(),
        },
        ExprKind::Break { label, expr } => ExprKind::Break {
            label,
            expr: Box::new(prune_dead_abort_clauses(*expr, aborts)),
        },
        ExprKind::Return(ex) => ExprKind::Return(Box::new(prune_dead_abort_clauses(*ex, aborts))),
        ExprKind::Perform { eff_ref, args } => ExprKind::Perform {
            eff_ref,
            args: args.into_iter().map(|x| prune_dead_abort_clauses(x, aborts)).collect(),
        },
        ExprKind::Defer { cleanup, body } => ExprKind::Defer {
            cleanup: Box::new(prune_dead_abort_clauses(*cleanup, aborts)),
            body: Box::new(prune_dead_abort_clauses(*body, aborts)),
        },
        ExprKind::Unsafe(b) => ExprKind::Unsafe(Box::new(prune_dead_abort_clauses(*b, aborts))),
        ExprKind::WithArena { region, body } => ExprKind::WithArena {
            region,
            body: Box::new(prune_dead_abort_clauses(*body, aborts)),
        },
        ExprKind::WithEpoch(b) => ExprKind::WithEpoch(Box::new(prune_dead_abort_clauses(*b, aborts))),
        ExprKind::ActorSpawn { actor_ref, inits } => ExprKind::ActorSpawn {
            actor_ref,
            inits: inits.into_iter().map(|x| prune_dead_abort_clauses(x, aborts)).collect(),
        },
        ExprKind::ActorSend { actor, msg, args } => ExprKind::ActorSend {
            actor: Box::new(prune_dead_abort_clauses(*actor, aborts)),
            msg,
            args: args.into_iter().map(|x| prune_dead_abort_clauses(x, aborts)).collect(),
        },
        ExprKind::ActorAsk { actor, msg, args } => ExprKind::ActorAsk {
            actor: Box::new(prune_dead_abort_clauses(*actor, aborts)),
            msg,
            args: args.into_iter().map(|x| prune_dead_abort_clauses(x, aborts)).collect(),
        },
        ExprKind::ActorAskOr { actor, msg, args, timeout, fallback } => ExprKind::ActorAskOr {
            actor: Box::new(prune_dead_abort_clauses(*actor, aborts)),
            msg,
            args: args.into_iter().map(|x| prune_dead_abort_clauses(x, aborts)).collect(),
            timeout: timeout.map(|t| Box::new(prune_dead_abort_clauses(*t, aborts))),
            fallback: Box::new(prune_dead_abort_clauses(*fallback, aborts)),
        },
        other => other,
    };
    Expr::new(kind, ty, loc)
}

/// Which specialized functions may suspend, as known so far.
#[derive(Default)]
struct SuspendMap {
    by_fn: HashMap<String, bool>,
    /// Functions asked about and not (yet) known to suspend, since the last `take_asked`.
    asked: RefCell<Vec<String>>,
}

impl SuspendMap {
    fn may_suspend(&self, name: &str) -> bool {
        match self.by_fn.get_key_value(name) {
            Some((_, true)) => true,
            Some((key, false)) => {
                self.asked.borrow_mut().push(key.clone());
                false
            }
            None => false,
        }
    }

    fn take_asked(&self) -> Vec<String> {
        self.asked.take()
    }
}

fn view_suspend_witness(
    v: &ViewExpr,
    susp_by_fn: &SuspendMap,
    used_imports_c: &HashMap<String, DImportC>,
    dt_entries: &HashMap<String, Vec<String>>,
) -> Option<String> {
    match v {
        ViewExpr::Field(t, _)
        | ViewExpr::ArraySlice(t)
        | ViewExpr::BoxDeref(t)
        | ViewExpr::SharedDeref(t)
        | ViewExpr::InDeref(t)
        | ViewExpr::MaybeUninitDeref(t)
        | ViewExpr::Alias(t) => expr_suspend_witness(t, susp_by_fn, used_imports_c, dt_entries),
        ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => None,
        ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
            expr_suspend_witness(t, susp_by_fn, used_imports_c, dt_entries)
                .or_else(|| expr_suspend_witness(i, susp_by_fn, used_imports_c, dt_entries))
        }
        ViewExpr::SubSlice(t, s, l) => {
            expr_suspend_witness(t, susp_by_fn, used_imports_c, dt_entries)
                .or_else(|| expr_suspend_witness(s, susp_by_fn, used_imports_c, dt_entries))
                .or_else(|| expr_suspend_witness(l, susp_by_fn, used_imports_c, dt_entries))
        }
    }
}

fn expr_suspend_witness(
    e: &Expr,
    susp_by_fn: &SuspendMap,
    used_imports_c: &HashMap<String, DImportC>,
    dt_entries: &HashMap<String, Vec<String>>,
) -> Option<String> {
    match &e.kind {
        ExprKind::Perform { eff_ref, args } => {
            if eff_ref.is_suspend() {
                return Some(format!("perform {}", eff_ref.name));
            }
            args.iter()
                .find_map(|a| expr_suspend_witness(a, susp_by_fn, used_imports_c, dt_entries))
        }
        ExprKind::Call { callee, args, .. } => {
            if let Callee::Local(name) = callee {
                if susp_by_fn.may_suspend(name) {
                    return Some(name.clone());
                }
                if used_imports_c.get(name).map_or(false, |im| {
                    im.effects
                        .iter()
                        .any(|ef| ef.name == "Suspend" || ef.name == "SuspendWait")
                }) {
                    return Some(format!("import-c {}", name));
                }
            }
            args.iter()
                .find_map(|a| expr_suspend_witness(a, susp_by_fn, used_imports_c, dt_entries))
        }
        ExprKind::ActorAsk { .. } | ExprKind::ActorAskOr { .. } => Some("actor-ask!".to_string()),
        ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => bindings
            .iter()
            .find_map(|b| expr_suspend_witness(&b.init, susp_by_fn, used_imports_c, dt_entries))
            .or_else(|| expr_suspend_witness(body, susp_by_fn, used_imports_c, dt_entries)),
        ExprKind::If {
            cond,
            then_br,
            else_br,
        } => expr_suspend_witness(cond, susp_by_fn, used_imports_c, dt_entries)
            .or_else(|| expr_suspend_witness(then_br, susp_by_fn, used_imports_c, dt_entries))
            .or_else(|| expr_suspend_witness(else_br, susp_by_fn, used_imports_c, dt_entries)),
        ExprKind::Begin(es)
        | ExprKind::ArrayMake(es)
        | ExprKind::Prim { args: es, .. }
        | ExprKind::StructMake {
            field_exprs: es, ..
        }
        | ExprKind::UnionMake {
            field_exprs: es, ..
        }
        | ExprKind::Recur { args: es, .. }
        | ExprKind::ActorSpawn { inits: es, .. } => es
            .iter()
            .find_map(|x| expr_suspend_witness(x, susp_by_fn, used_imports_c, dt_entries)),
        ExprKind::Field { target, .. }
        | ExprKind::ArrayRepeat { val: target, .. }
        | ExprKind::Break { expr: target, .. }
        | ExprKind::Return(target)
        | ExprKind::Unsafe(target)
        | ExprKind::WithArena { body: target, .. }
        | ExprKind::WithEpoch(target)
        | ExprKind::Lambda { body: target, .. }
        | ExprKind::TlsSet { val: target, .. } => {
            expr_suspend_witness(target, susp_by_fn, used_imports_c, dt_entries)
        }
        ExprKind::SetField { target, val, .. }
        | ExprKind::ArrayRef { target, index: val }
        | ExprKind::SliceRef { target, index: val }
        | ExprKind::ForIndex {
            bound: target,
            body: val,
            ..
        }
        | ExprKind::Defer {
            cleanup: target,
            body: val,
        }
        | ExprKind::DestructStruct {
            target,
            body: val,
            ..
        } => expr_suspend_witness(target, susp_by_fn, used_imports_c, dt_entries)
            .or_else(|| expr_suspend_witness(val, susp_by_fn, used_imports_c, dt_entries)),
        ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
            expr_suspend_witness(target, susp_by_fn, used_imports_c, dt_entries)
                .or_else(|| expr_suspend_witness(index, susp_by_fn, used_imports_c, dt_entries))
                .or_else(|| expr_suspend_witness(val, susp_by_fn, used_imports_c, dt_entries))
        }
        ExprKind::Match { target, arms, .. } => {
            expr_suspend_witness(target, susp_by_fn, used_imports_c, dt_entries).or_else(|| {
                arms.iter().find_map(|arm| {
                    expr_suspend_witness(&arm.body, susp_by_fn, used_imports_c, dt_entries)
                })
            })
        }
        ExprKind::Switch {
            target,
            arms,
            default,
        } => expr_suspend_witness(target, susp_by_fn, used_imports_c, dt_entries)
            .or_else(|| {
                arms.iter().find_map(|arm| {
                    expr_suspend_witness(&arm.body, susp_by_fn, used_imports_c, dt_entries)
                })
            })
            .or_else(|| expr_suspend_witness(default, susp_by_fn, used_imports_c, dt_entries)),
        ExprKind::TailCall { callee, args, .. } => {
            if susp_by_fn.may_suspend(&callee.name) {
                return Some(callee.name.to_string());
            }
            args.iter()
                .find_map(|a| expr_suspend_witness(a, susp_by_fn, used_imports_c, dt_entries))
        }
        ExprKind::Dispatch {
            table, index, args, ..
        } => {
            if let Some(entries) = dt_entries.get(table.name.as_str()) {
                for ent in entries {
                    if susp_by_fn.may_suspend(ent) {
                        return Some(ent.clone());
                    }
                }
            }
            expr_suspend_witness(index, susp_by_fn, used_imports_c, dt_entries).or_else(|| {
                args.iter()
                    .find_map(|a| expr_suspend_witness(a, susp_by_fn, used_imports_c, dt_entries))
            })
        }
        ExprKind::LetView { view, body, .. } => {
            view_suspend_witness(view, susp_by_fn, used_imports_c, dt_entries)
                .or_else(|| expr_suspend_witness(body, susp_by_fn, used_imports_c, dt_entries))
        }
        ExprKind::LetViewCall { args, body, .. } => args
            .iter()
            .find_map(|a| expr_suspend_witness(a, susp_by_fn, used_imports_c, dt_entries))
            .or_else(|| expr_suspend_witness(body, susp_by_fn, used_imports_c, dt_entries)),
        ExprKind::ViewJoin {
            view_body,
            cont_body,
            ..
        } => expr_suspend_witness(view_body, susp_by_fn, used_imports_c, dt_entries)
            .or_else(|| expr_suspend_witness(cont_body, susp_by_fn, used_imports_c, dt_entries)),
        ExprKind::ViewYield { args, .. } => args
            .iter()
            .find_map(|a| expr_suspend_witness(a, susp_by_fn, used_imports_c, dt_entries)),
        ExprKind::Handle { body, clauses } => {
            expr_suspend_witness(body, susp_by_fn, used_imports_c, dt_entries).or_else(|| {
                clauses.iter().find_map(|cl| {
                    expr_suspend_witness(&cl.body, susp_by_fn, used_imports_c, dt_entries)
                })
            })
        }
        ExprKind::ActorSend { actor, args, .. } => {
            expr_suspend_witness(actor, susp_by_fn, used_imports_c, dt_entries).or_else(|| {
                args.iter()
                    .find_map(|x| expr_suspend_witness(x, susp_by_fn, used_imports_c, dt_entries))
            })
        }
        ExprKind::Var { .. }
        | ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Unit
        | ExprKind::Assert(_)
        | ExprKind::SizeOf(_)
        | ExprKind::StructMakeNamed { .. }
        | ExprKind::RichMatch { .. } | ExprKind::LetElse { .. } | ExprKind::Try(_) | ExprKind::TryOr { .. }
        | ExprKind::StaticRef { .. }
        | ExprKind::TlsGet { .. }
        | ExprKind::CfnRef { .. } => None,
    }
}

fn format_suspend_chain(
    start: &str,
    susp_why: &HashMap<String, String>,
) -> String {
    let mut chain = vec![start.to_string()];
    let mut cur = start;
    for _ in 0..16 {
        if let Some(next) = susp_why.get(cur) {
            chain.push(next.clone());
            cur = next.as_str();
        } else {
            break;
        }
    }
    chain.join(" -> ")
}

fn check_view_no_suspend_in_epoch(
    v: &ViewExpr,
    fn_name: &str,
    susp_map: &SuspendMap,
    susp_why: &HashMap<String, String>,
    used_imports_c: &HashMap<String, DImportC>,
    dt_entries: &HashMap<String, Vec<String>>,
) -> Result<(), String> {
    match v {
        ViewExpr::Field(t, _)
        | ViewExpr::ArraySlice(t)
        | ViewExpr::BoxDeref(t)
        | ViewExpr::SharedDeref(t)
        | ViewExpr::InDeref(t)
        | ViewExpr::MaybeUninitDeref(t)
        | ViewExpr::Alias(t) => {
            check_no_suspend_in_epoch(t, fn_name, susp_map, susp_why, used_imports_c, dt_entries)
        }
        ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => Ok(()),
        ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
            check_no_suspend_in_epoch(t, fn_name, susp_map, susp_why, used_imports_c, dt_entries)?;
            check_no_suspend_in_epoch(i, fn_name, susp_map, susp_why, used_imports_c, dt_entries)
        }
        ViewExpr::SubSlice(t, s, l) => {
            check_no_suspend_in_epoch(t, fn_name, susp_map, susp_why, used_imports_c, dt_entries)?;
            check_no_suspend_in_epoch(s, fn_name, susp_map, susp_why, used_imports_c, dt_entries)?;
            check_no_suspend_in_epoch(l, fn_name, susp_map, susp_why, used_imports_c, dt_entries)
        }
    }
}

fn check_no_suspend_in_epoch(
    e: &Expr,
    fn_name: &str,
    susp_map: &SuspendMap,
    susp_why: &HashMap<String, String>,
    used_imports_c: &HashMap<String, DImportC>,
    dt_entries: &HashMap<String, Vec<String>>,
) -> Result<(), String> {
    match &e.kind {
        ExprKind::WithEpoch(body) => {
            if let Some(w) = expr_suspend_witness(body, susp_map, used_imports_c, dt_entries) {
                let chain = format_suspend_chain(&w, susp_why);
                return Err(format!(
                    "bedrock [specialize]: {}: with-epoch in `{}` may reach Suspend through a specialized handler or closure (via {})",
                    e.loc, fn_name, chain
                ));
            }
            check_no_suspend_in_epoch(body, fn_name, susp_map, susp_why, used_imports_c, dt_entries)
        }
        ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
            for b in bindings {
                check_no_suspend_in_epoch(
                    &b.init,
                    fn_name,
                    susp_map,
                    susp_why,
                    used_imports_c,
                    dt_entries,
                )?;
            }
            check_no_suspend_in_epoch(body, fn_name, susp_map, susp_why, used_imports_c, dt_entries)
        }
        ExprKind::If {
            cond,
            then_br,
            else_br,
        } => {
            check_no_suspend_in_epoch(cond, fn_name, susp_map, susp_why, used_imports_c, dt_entries)?;
            check_no_suspend_in_epoch(
                then_br,
                fn_name,
                susp_map,
                susp_why,
                used_imports_c,
                dt_entries,
            )?;
            check_no_suspend_in_epoch(
                else_br,
                fn_name,
                susp_map,
                susp_why,
                used_imports_c,
                dt_entries,
            )
        }
        ExprKind::Begin(es)
        | ExprKind::ArrayMake(es)
        | ExprKind::Call { args: es, .. }
        | ExprKind::TailCall { args: es, .. }
        | ExprKind::Prim { args: es, .. }
        | ExprKind::StructMake {
            field_exprs: es, ..
        }
        | ExprKind::UnionMake {
            field_exprs: es, ..
        }
        | ExprKind::Recur { args: es, .. }
        | ExprKind::Perform { args: es, .. }
        | ExprKind::ActorSpawn { inits: es, .. } => {
            for x in es {
                check_no_suspend_in_epoch(x, fn_name, susp_map, susp_why, used_imports_c, dt_entries)?;
            }
            Ok(())
        }
        ExprKind::Field { target, .. }
        | ExprKind::ArrayRepeat { val: target, .. }
        | ExprKind::Break { expr: target, .. }
        | ExprKind::Return(target)
        | ExprKind::Unsafe(target)
        | ExprKind::WithArena { body: target, .. }
        | ExprKind::Lambda { body: target, .. } => {
            check_no_suspend_in_epoch(target, fn_name, susp_map, susp_why, used_imports_c, dt_entries)
        }
        ExprKind::SetField { target, val, .. }
        | ExprKind::ArrayRef { target, index: val }
        | ExprKind::SliceRef { target, index: val }
        | ExprKind::ForIndex {
            bound: target,
            body: val,
            ..
        }
        | ExprKind::Defer {
            cleanup: target,
            body: val,
        }
        | ExprKind::DestructStruct {
            target,
            body: val,
            ..
        } => {
            check_no_suspend_in_epoch(target, fn_name, susp_map, susp_why, used_imports_c, dt_entries)?;
            check_no_suspend_in_epoch(val, fn_name, susp_map, susp_why, used_imports_c, dt_entries)
        }
        ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
            check_no_suspend_in_epoch(target, fn_name, susp_map, susp_why, used_imports_c, dt_entries)?;
            check_no_suspend_in_epoch(index, fn_name, susp_map, susp_why, used_imports_c, dt_entries)?;
            check_no_suspend_in_epoch(val, fn_name, susp_map, susp_why, used_imports_c, dt_entries)
        }
        ExprKind::Match { target, arms, .. } => {
            check_no_suspend_in_epoch(target, fn_name, susp_map, susp_why, used_imports_c, dt_entries)?;
            for arm in arms {
                check_no_suspend_in_epoch(
                    &arm.body,
                    fn_name,
                    susp_map,
                    susp_why,
                    used_imports_c,
                    dt_entries,
                )?;
            }
            Ok(())
        }
        ExprKind::Switch {
            target,
            arms,
            default,
        } => {
            check_no_suspend_in_epoch(target, fn_name, susp_map, susp_why, used_imports_c, dt_entries)?;
            for arm in arms {
                check_no_suspend_in_epoch(
                    &arm.body,
                    fn_name,
                    susp_map,
                    susp_why,
                    used_imports_c,
                    dt_entries,
                )?;
            }
            check_no_suspend_in_epoch(
                default,
                fn_name,
                susp_map,
                susp_why,
                used_imports_c,
                dt_entries,
            )
        }
        ExprKind::Dispatch { index, args, .. } => {
            check_no_suspend_in_epoch(index, fn_name, susp_map, susp_why, used_imports_c, dt_entries)?;
            for a in args {
                check_no_suspend_in_epoch(a, fn_name, susp_map, susp_why, used_imports_c, dt_entries)?;
            }
            Ok(())
        }
        ExprKind::LetView { view, body, .. } => {
            check_view_no_suspend_in_epoch(
                view,
                fn_name,
                susp_map,
                susp_why,
                used_imports_c,
                dt_entries,
            )?;
            check_no_suspend_in_epoch(body, fn_name, susp_map, susp_why, used_imports_c, dt_entries)
        }
        ExprKind::LetViewCall { args, body, .. } => {
            for a in args {
                check_no_suspend_in_epoch(a, fn_name, susp_map, susp_why, used_imports_c, dt_entries)?;
            }
            check_no_suspend_in_epoch(body, fn_name, susp_map, susp_why, used_imports_c, dt_entries)
        }
        ExprKind::ViewJoin {
            view_body,
            cont_body,
            ..
        } => {
            check_no_suspend_in_epoch(
                view_body,
                fn_name,
                susp_map,
                susp_why,
                used_imports_c,
                dt_entries,
            )?;
            check_no_suspend_in_epoch(
                cont_body,
                fn_name,
                susp_map,
                susp_why,
                used_imports_c,
                dt_entries,
            )
        }
        ExprKind::ViewYield { args, .. } => {
            for a in args {
                check_no_suspend_in_epoch(a, fn_name, susp_map, susp_why, used_imports_c, dt_entries)?;
            }
            Ok(())
        }
        ExprKind::Handle { body, clauses } => {
            check_no_suspend_in_epoch(body, fn_name, susp_map, susp_why, used_imports_c, dt_entries)?;
            for cl in clauses {
                check_no_suspend_in_epoch(
                    &cl.body,
                    fn_name,
                    susp_map,
                    susp_why,
                    used_imports_c,
                    dt_entries,
                )?;
            }
            Ok(())
        }
        ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
            check_no_suspend_in_epoch(actor, fn_name, susp_map, susp_why, used_imports_c, dt_entries)?;
            for x in args {
                check_no_suspend_in_epoch(x, fn_name, susp_map, susp_why, used_imports_c, dt_entries)?;
            }
            Ok(())
        }
        ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
            check_no_suspend_in_epoch(actor, fn_name, susp_map, susp_why, used_imports_c, dt_entries)?;
            if let Some(t) = timeout {
                check_no_suspend_in_epoch(t, fn_name, susp_map, susp_why, used_imports_c, dt_entries)?;
            }
            check_no_suspend_in_epoch(fallback, fn_name, susp_map, susp_why, used_imports_c, dt_entries)?;
            for x in args {
                check_no_suspend_in_epoch(x, fn_name, susp_map, susp_why, used_imports_c, dt_entries)?;
            }
            Ok(())
        }
        ExprKind::Var { .. }
        | ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Unit
        | ExprKind::Assert(_)
        | ExprKind::SizeOf(_)
        | ExprKind::StructMakeNamed { .. }
        | ExprKind::RichMatch { .. } | ExprKind::LetElse { .. } | ExprKind::Try(_) | ExprKind::TryOr { .. }
        | ExprKind::StaticRef { .. }
        | ExprKind::TlsGet { .. }
        | ExprKind::CfnRef { .. } => Ok(()),
        ExprKind::TlsSet { val, .. } => {
            check_no_suspend_in_epoch(val, fn_name, susp_map, susp_why, used_imports_c, dt_entries)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_direct_call_effs(
    e: &Expr,
    cur_mod: &str,
    handled: &HashSet<KRef>,
    effect_by_ref: &HashMap<KRef, DEffect>,
    effect_by_name: &HashMap<String, KRef>,
    fn_by_ref: &HashMap<KRef, (&str, &DFn)>,
    fn_by_name: &HashMap<String, KRef>,
    effs: &mut HashSet<KRef>,
    callees: &mut Vec<(KRef, HashSet<KRef>)>,
    total_source_sites: &mut usize,
) {
    match &e.kind {
        ExprKind::Perform { eff_ref, args } => {
            let ek = resolve_ref_key(eff_ref, Some(cur_mod), effect_by_ref, effect_by_name);
            if let Some(ed) = effect_by_ref.get(&ek) {
                if ed.kind == EffectKind::Call && !ed.is_taint && !handled.contains(&ek) {
                    effs.insert(ek);
                }
            }
            for a in args {
                scan_direct_call_effs(a, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            }
        }
        ExprKind::Handle { body, clauses } => {
            *total_source_sites += 1;
            let mut h2 = handled.clone();
            for cl in clauses {
                let ek = resolve_ref_key(&cl.eff_ref, Some(cur_mod), effect_by_ref, effect_by_name);
                h2.insert(ek);
            }
            scan_direct_call_effs(body, cur_mod, &h2, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            for cl in clauses {
                scan_direct_call_effs(&cl.body, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            }
        }
        ExprKind::Call { callee, args, .. } => {
            *total_source_sites += 1;
            for a in args {
                if let ExprKind::Lambda { body, .. } = &a.kind {
                    *total_source_sites += 1;
                    scan_direct_call_effs(body, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
                } else {
                    scan_direct_call_effs(a, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
                }
            }
            if let Callee::TopLevel(r) = callee {
                let ckey = resolve_ref_key(r, Some(cur_mod), fn_by_ref, fn_by_name);
                if fn_by_ref.contains_key(&ckey) {
                    callees.push((ckey, handled.clone()));
                }
            }
        }
        ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
            for b in bindings {
                scan_direct_call_effs(&b.init, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            }
            scan_direct_call_effs(body, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
        }
        ExprKind::If { cond, then_br, else_br } => {
            scan_direct_call_effs(cond, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            scan_direct_call_effs(then_br, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            scan_direct_call_effs(else_br, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
        }
        ExprKind::Begin(es)
        | ExprKind::ArrayMake(es)
        | ExprKind::Prim { args: es, .. }
        | ExprKind::Recur { args: es, .. }
        | ExprKind::StructMake { field_exprs: es, .. }
        | ExprKind::UnionMake { field_exprs: es, .. }
        | ExprKind::ActorSpawn { inits: es, .. } => {
            for x in es {
                scan_direct_call_effs(x, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            }
        }
        ExprKind::Lambda { body, .. } => {
            *total_source_sites += 1;
            scan_direct_call_effs(body, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
        }
        ExprKind::Field { target: body, .. }
        | ExprKind::ArrayRepeat { val: body, .. }
        | ExprKind::Break { expr: body, .. }
        | ExprKind::Return(body)
        | ExprKind::TlsSet { val: body, .. }
        | ExprKind::Unsafe(body)
        | ExprKind::WithArena { body, .. }
        | ExprKind::WithEpoch(body) => {
            scan_direct_call_effs(body, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
        }
        ExprKind::SetField { target, val, .. }
        | ExprKind::DestructStruct { target, body: val, .. } => {
            scan_direct_call_effs(target, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            scan_direct_call_effs(val, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
        }
        ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
            scan_direct_call_effs(target, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            scan_direct_call_effs(index, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
        }
        ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
            scan_direct_call_effs(target, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            scan_direct_call_effs(index, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            scan_direct_call_effs(val, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
        }
        ExprKind::Match { target, arms, .. } => {
            scan_direct_call_effs(target, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            for arm in arms {
                scan_direct_call_effs(&arm.body, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            }
        }
        ExprKind::Switch { target, arms, default } => {
            scan_direct_call_effs(target, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            for arm in arms {
                scan_direct_call_effs(&arm.body, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            }
            scan_direct_call_effs(default, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
        }
        ExprKind::TailCall { callee, args, .. } => {
            *total_source_sites += 1;
            for a in args {
                scan_direct_call_effs(a, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            }
            let ckey = resolve_ref_key(callee, Some(cur_mod), fn_by_ref, fn_by_name);
            if fn_by_ref.contains_key(&ckey) {
                callees.push((ckey, handled.clone()));
            }
        }
        ExprKind::Dispatch { index, args, .. } => {
            *total_source_sites += 1;
            scan_direct_call_effs(index, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            for a in args {
                scan_direct_call_effs(a, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            }
        }
        ExprKind::LetView { view, body, .. } => {
            match view {
                ViewExpr::Field(t, _)
                | ViewExpr::ArraySlice(t)
                | ViewExpr::BoxDeref(t)
                | ViewExpr::SharedDeref(t)
                | ViewExpr::InDeref(t)
                | ViewExpr::MaybeUninitDeref(t)
                | ViewExpr::Alias(t) => scan_direct_call_effs(t, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites),
                ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => {}
                ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
                    scan_direct_call_effs(t, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
                    scan_direct_call_effs(i, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
                }
                ViewExpr::SubSlice(t, s, l) => {
                    scan_direct_call_effs(t, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
                    scan_direct_call_effs(s, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
                    scan_direct_call_effs(l, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
                }
            }
            scan_direct_call_effs(body, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
        }
        ExprKind::LetViewCall { callee, args, body, .. } => {
            *total_source_sites += 1;
            for a in args {
                if let ExprKind::Lambda { body: lb, .. } = &a.kind {
                    *total_source_sites += 1;
                    scan_direct_call_effs(lb, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
                } else {
                    scan_direct_call_effs(a, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
                }
            }
            let fkey = resolve_ref_key(callee, Some(cur_mod), fn_by_ref, fn_by_name);
            if fn_by_ref.contains_key(&fkey) {
                callees.push((fkey, handled.clone()));
            }
            scan_direct_call_effs(body, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
        }
        ExprKind::ForIndex { bound, body, .. } => {
            scan_direct_call_effs(bound, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            scan_direct_call_effs(body, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
        }
        ExprKind::Defer { cleanup, body } => {
            scan_direct_call_effs(cleanup, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            scan_direct_call_effs(body, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
        }
        ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
            scan_direct_call_effs(actor, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            for x in args {
                scan_direct_call_effs(x, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            }
        }
        ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
            scan_direct_call_effs(actor, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            if let Some(t) = timeout {
                scan_direct_call_effs(t, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            }
            scan_direct_call_effs(fallback, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            for x in args {
                scan_direct_call_effs(x, cur_mod, handled, effect_by_ref, effect_by_name, fn_by_ref, fn_by_name, effs, callees, total_source_sites);
            }
        }
        _ => {}
    }
}

#[allow(dead_code)]
pub fn specialize_program(
    root_mod_path: &str,
    all_arts: &[ModuleArtifact],
    ptr_size: usize,
    checked: bool,
    unknown_trap: bool,
    proof_cache_dir: Option<&Path>,
    rlimit: u32,
) -> Result<(SpecProg, SmtStats, String, Vec<Obligation>), String> {
    let (max_specs, unlimited) = parse_max_spec_env();
    specialize_program_with_limits(
        root_mod_path,
        all_arts,
        ptr_size,
        checked,
        unknown_trap,
        proof_cache_dir,
        rlimit,
        max_specs,
        unlimited,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn specialize_program_with_limits(
    root_mod_path: &str,
    all_arts: &[ModuleArtifact],
    ptr_size: usize,
    checked: bool,
    unknown_trap: bool,
    proof_cache_dir: Option<&Path>,
    rlimit: u32,
    max_specs: Option<usize>,
    unlimited: bool,
) -> Result<(SpecProg, SmtStats, String, Vec<Obligation>), String> {
    let root_art = all_arts
        .iter()
        .find(|a| a.mod_path == root_mod_path)
        .or_else(|| all_arts.last())
        .ok_or_else(|| "bedrock [specialize]: no modules loaded".to_string())?;

    let (max_instances, is_unlimited) = match (max_specs, unlimited) {
        (_, true) | (Some(0), _) => (None, true),
        (Some(n), false) => (Some(n), false),
        (None, false) => (None, false),
    };

    // Non-root `export-c` functions are ordinary call targets. The specializer borrows every
    // declaration, so build theirs first.
    let export_fns: HashMap<KRef, DFn> = all_arts
        .iter()
        .filter(|art| art.mod_path != root_art.mod_path)
        .flat_map(|art| art.exports_c.iter().map(move |ex| (art, ex)))
        .map(|(art, ex)| {
            (
                KRef::qualified(&art.mod_path, &ex.name),
                DFn {
                    name: ex.name.clone(),
                    forall: Vec::new(),
                    send_tyvars: Vec::new(),
                    linear_tyvars: Vec::new(),
                    regions: Vec::new(),
                    ghosts: Vec::new(),
                    params: ex.params.clone(),
                    ret_ty: ex.ret_ty.clone(),
                    borrow_from: None,
                    effects: Vec::new(),
                    requires: Vec::new(),
                    ensures: Vec::new(),
                    attrs: ex.attrs.clone(),
                    body: ex.body.clone(),
                    loc: ex.loc.clone(),
                    derived_for: None,
                },
            )
        })
        .collect();

    let mut sp = Specializer {
        ptr_size,
        checked,
        struct_by_ref: HashMap::new(),
        layout_cache: LayoutCache::default(),
        struct_by_name: HashMap::new(),
        union_by_ref: HashMap::new(),
        union_by_name: HashMap::new(),
        effect_by_ref: HashMap::new(),
        effect_by_name: HashMap::new(),
        const_by_ref: HashMap::new(),
        const_by_name: HashMap::new(),
        global_by_ref: HashMap::new(),
        global_by_name: HashMap::new(),
        dispatch_table_by_ref: HashMap::new(),
        dispatch_table_by_name: HashMap::new(),
        fn_by_ref: HashMap::new(),
        fn_by_name: HashMap::new(),
        root_export_c_by_ref: HashMap::new(),
        root_export_c_by_name: HashMap::new(),
        impc_by_ref: HashMap::new(),
        impc_by_name: HashMap::new(),
        actor_by_ref: HashMap::new(),
        actor_by_name: HashMap::new(),
        deferred_by_fn: HashMap::new(),
        abort_effect_refs: Vec::new(),
        abort_ids: RefCell::default(),
        all_abort_effects_set: AbortSet::default(),
        fn_call_effs_cache: HashMap::new(),
        plain_name_counts: HashMap::new(),
        used_names: HashSet::new(),
        synth_retag_set: AbortSet::default(),
        spec_memo: HashMap::new(),
        callable_memo: HashMap::new(),
        spec_fn_may_abort_map: HashMap::new(),
        spec_fn_retags_map: HashMap::new(),
        spec_fns: Vec::new(),
        dispatch_table_memo: HashMap::new(),
        spec_dispatch_tables: Vec::new(),
        used_consts: HashMap::new(),
        used_globals: HashMap::new(),
        used_imports_c: HashMap::new(),
        used_actors: HashMap::new(),
        instantiated_drop_types: HashSet::new(),
        registered_concrete_types: HashSet::new(),
        updated_struct_drops: HashMap::new(),
        seen_deferred_keys: HashSet::new(),
        collected_deferred_obls: Vec::new(),
        max_instances,
        total_limit: None,
        instance_counts: HashMap::new(),
        instance_descs: HashMap::new(),
        total_spec_count: 0,
        active_views: HashSet::new(),
        view_yield_stack: Vec::new(),
        view_inline_counter: 0,
    };

    // Built-in Suspend & SuspendWait effects
    let susp_ref = KRef::local("Suspend");
    sp.effect_by_ref.insert(
        susp_ref.clone(),
        DEffect {
            name: "Suspend".into(),
            kind: EffectKind::Resumable,
            is_taint: false,
            params: Vec::new(),
            ret_ty: Type::Unit,
            requires: Vec::new(),
            loc: Loc::unknown(),
        },
    );
    sp.effect_by_name.insert("Suspend".into(), susp_ref);
    let suspw_ref = KRef::local("SuspendWait");
    sp.effect_by_ref.insert(
        suspw_ref.clone(),
        DEffect {
            name: "SuspendWait".into(),
            kind: EffectKind::Resumable,
            is_taint: false,
            params: vec![KParam {
                name: "token".into(),
                mode: Mode::Owned,
                ty: Type::U64,
                scoped_to: None,
            }],
            ret_ty: Type::I64,
            requires: Vec::new(),
            loc: Loc::unknown(),
        },
    );
    sp.effect_by_name.insert("SuspendWait".into(), suspw_ref);

    for art in all_arts {
        let mp = &art.mod_path;
        for s in &art.structs {
            let r = KRef::qualified(mp, &s.name);
            sp.struct_by_ref.insert(r.clone(), s.clone());
            sp.struct_by_name.insert(s.name.clone(), r);
        }
        for u in &art.unions {
            let r = KRef::qualified(mp, &u.name);
            sp.union_by_ref.insert(r.clone(), u.clone());
            sp.union_by_name.insert(u.name.clone(), r);
        }
        for ef in &art.effects {
            let r = KRef::qualified(mp, &ef.name);
            sp.effect_by_ref.insert(r.clone(), ef.clone());
            sp.effect_by_name.insert(ef.name.clone(), r);
        }
        for c in &art.consts {
            let r = KRef::qualified(mp, &c.name);
            sp.const_by_ref.insert(r.clone(), c.clone());
            sp.const_by_name.insert(c.name.clone(), r);
        }
        for g in &art.globals {
            let r = KRef::qualified(mp, &g.name);
            sp.global_by_ref.insert(r.clone(), g.clone());
            sp.global_by_name.insert(g.name.clone(), r);
        }
        for dt in &art.dispatch_tables {
            let r = KRef::qualified(mp, &dt.name);
            sp.dispatch_table_by_ref
                .insert(r.clone(), (mp.clone(), dt.clone()));
            sp.dispatch_table_by_name.insert(dt.name.clone(), r);
        }
        for f in &art.fns {
            let r = KRef::qualified(mp, &f.name);
            sp.fn_by_ref.insert(r.clone(), (mp.as_str(), f));
            sp.fn_by_name.insert(f.name.clone(), r);
            *sp.plain_name_counts.entry(f.name.clone()).or_insert(0) += 1;
        }
        for ex in &art.exports_c {
            let r = KRef::qualified(mp, &ex.name);
            if mp == &root_art.mod_path {
                sp.root_export_c_by_ref.insert(r.clone(), ex.clone());
                sp.root_export_c_by_name.insert(ex.name.clone(), r);
            } else {
                let dfn = &export_fns[&r];
                sp.fn_by_ref.insert(r.clone(), (mp.as_str(), dfn));
                sp.fn_by_name.insert(ex.name.clone(), r);
                *sp.plain_name_counts.entry(ex.name.clone()).or_insert(0) += 1;
            }
        }
        for im in &art.imports_c {
            let r = KRef::qualified(mp, &im.name);
            sp.impc_by_ref.insert(r.clone(), (mp.clone(), im.clone()));
            sp.impc_by_name.insert(im.name.clone(), r);
        }
        for ac in &art.actors {
            let r = KRef::qualified(mp, &ac.name);
            sp.actor_by_ref.insert(r.clone(), (mp.clone(), ac.clone()));
            sp.actor_by_name.insert(ac.name.clone(), r.clone());
            if !sp.struct_by_ref.contains_key(&r) {
                let synth_s = DStruct {
                    name: ac.name.clone(),
                    forall: Vec::new(),
                    layout: StructLayoutKind::C,
                    drop_fn: None,
                    linear: false,
                    fields: ac.fields.clone(),
                    send: false,
                    static_zero: false,
                    align: None,
                    invariant: None,
                    derives: Vec::new(),
                    loc: ac.loc.clone(),
                };
                sp.struct_by_ref.insert(r.clone(), synth_s);
                sp.struct_by_name.insert(ac.name.clone(), r);
            }
        }
        for obl in &art.deferred_obls {
            sp.deferred_by_fn
                .entry((mp.clone(), obl.fn_name.clone()))
                .or_default()
                .push(obl.clone());
        }
    }

    // Collect all user abort effect refs in deterministic order
    sp.abort_effect_refs = sp
        .effect_by_ref
        .iter()
        .filter(|(_, d)| d.kind == EffectKind::Abort && !d.is_taint)
        .map(|(r, _)| r.clone())
        .collect();
    sp.abort_effect_refs.sort_by_key(ref_sort_key);
    for r in &sp.abort_effect_refs {
        let id = sp.abort_id(r);
        sp.all_abort_effects_set.insert(id);
    }

    // Fixed-point: transitive unhandled #:call effects per function (also counts total source sites)
    let mut fn_direct_callees: HashMap<KRef, Vec<(KRef, HashSet<KRef>)>> = HashMap::new();
    let mut total_source_sites: usize = 0;
    for (fn_ref, (cur_mod, decl)) in &sp.fn_by_ref {
        let mut effs = HashSet::new();
        for ef in &decl.effects {
            let ek = resolve_ref_key(ef, Some(cur_mod), &sp.effect_by_ref, &sp.effect_by_name);
            if let Some(ed) = sp.effect_by_ref.get(&ek) {
                if ed.kind == EffectKind::Call && !ed.is_taint {
                    effs.insert(ek);
                }
            }
        }
        let mut callees = Vec::new();
        let empty = HashSet::new();
        scan_direct_call_effs(
            &decl.body,
            cur_mod,
            &empty,
            &sp.effect_by_ref,
            &sp.effect_by_name,
            &sp.fn_by_ref,
            &sp.fn_by_name,
            &mut effs,
            &mut callees,
            &mut total_source_sites,
        );
        fn_direct_callees.insert(fn_ref.clone(), callees);
        sp.fn_call_effs_cache.insert(fn_ref.clone(), effs);
    }
    // Also count source call/lambda/handle sites in exports and actors so total_source_sites
    // scales linearly with program size for the runaway-DAG guard.
    for art in all_arts {
        let mp = &art.mod_path;
        let empty = HashSet::new();
        let mut dummy_effs = HashSet::new();
        let mut dummy_callees = Vec::new();
        for ex in &art.exports_c {
            scan_direct_call_effs(
                &ex.body,
                mp,
                &empty,
                &sp.effect_by_ref,
                &sp.effect_by_name,
                &sp.fn_by_ref,
                &sp.fn_by_name,
                &mut dummy_effs,
                &mut dummy_callees,
                &mut total_source_sites,
            );
        }
        for ac in &art.actors {
            for h in &ac.handlers {
                scan_direct_call_effs(
                    &h.body,
                    mp,
                    &empty,
                    &sp.effect_by_ref,
                    &sp.effect_by_name,
                    &sp.fn_by_ref,
                    &sp.fn_by_name,
                    &mut dummy_effs,
                    &mut dummy_callees,
                    &mut total_source_sites,
                );
            }
        }
    }
    sp.total_limit = if is_unlimited {
        None
    } else {
        Some(
            parse_max_total_spec_env()
                .unwrap_or_else(|| 65536usize.max(16usize.saturating_mul(total_source_sites))),
        )
    };
    loop {
        let mut changed = false;
        let keys: Vec<KRef> = fn_direct_callees.keys().cloned().collect();
        for fn_ref in keys {
            let mut next = sp.fn_call_effs_cache[&fn_ref].clone();
            let old_len = next.len();
            for (callee, handled) in &fn_direct_callees[&fn_ref] {
                if let Some(ceffs) = sp.fn_call_effs_cache.get(callee) {
                    for e in ceffs {
                        if !handled.contains(e) {
                            next.insert(e.clone());
                        }
                    }
                }
            }
            if next.len() != old_len {
                sp.fn_call_effs_cache.insert(fn_ref, next);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Reserve export-c names first
    for ex in &root_art.exports_c {
        sp.used_names.insert(ex.name.clone());
    }

    // Entrypoint 1: specialize all export-c functions in root artifact
    let root_mod = root_art.mod_path.clone();
    for ex in &root_art.exports_c {
        sp.collect_deferred_for(&root_mod, &ex.name, &ex.name, &HashMap::new())?;
        for p in &ex.params {
            sp.register_concrete_type(&p.ty, &[])?;
        }
        sp.register_concrete_type(&ex.ret_ty, &[])?;
        let venv: ScopeMap<KParam> = ex
            .params
            .iter()
            .map(|p| (p.name.clone(), p.clone()))
            .collect();
        let sbody = sp.specialize_expr(
            &ex.body,
            &root_mod,
            &HashMap::new(),
            &venv,
            &ScopeMap::new(),
            &BTreeMap::new(),
            &[],
            &AbortSet::default(),
        )?;
        sp.spec_fns.push(SpecFn {
            name: ex.name.clone(),
            is_export: true,
            is_lifted_callable: false,
            params: ex.params.clone(),
            ret_ty: ex.ret_ty.clone(),
            abort_effects: Vec::new(),
            body: sbody,
            loc: ex.loc.clone(),
            attrs: ex.attrs.clone(),
            requires: Vec::new(),
        });
    }

    // Entrypoint 2: compile actors declared in root artifact
    for ac in &root_art.actors {
        sp.ensure_actor_compiled(&KRef::qualified(&root_mod, &ac.name))?;
    }

    // Entrypoint 3: discharge target-dependent deferred sizeof obligations on any
    // non-generic `define-fn` in root artifact not already reached from an export/actor
    for f in &root_art.fns {
        if f.forall.is_empty()
            && sp
                .deferred_by_fn
                .contains_key(&(root_mod.clone(), f.name.clone()))
            && !sp
                .seen_deferred_keys
                .iter()
                .any(|(m, fnm, _)| m == &root_mod && fnm == &f.name)
        {
            sp.collect_deferred_for(&root_mod, &f.name, &f.name, &HashMap::new())?;
        }
    }

    // Fixed-point: transitive abort effects across all specialized functions
    let mut aborts = FnAborts {
        ids: RefCell::new(sp.abort_ids.take()),
        by_fn: sp
            .spec_fns
            .iter()
            .map(|f| (f.name.clone(), AbortSet::default()))
            .collect(),
    };
    loop {
        let mut changed = false;
        for f in &sp.spec_fns {
            let cur = collect_expr_aborts(&f.body, &aborts);
            let entry = aborts.by_fn.get_mut(&f.name).unwrap();
            let old_len = entry.len();
            entry.union(&cur);
            changed |= entry.len() != old_len;
        }
        if !changed {
            break;
        }
    }

    let mut final_fns: Vec<SpecFn> = Vec::with_capacity(sp.spec_fns.len());
    for f in sp.spec_fns {
        let mut ab: Vec<KRef> = {
            let ids = aborts.ids.borrow();
            aborts.by_fn[&f.name]
                .ids()
                .iter()
                .map(|&id| ids.refs[id as usize].clone())
                .collect()
        };
        ab.sort_by_key(ref_sort_key);
        if f.is_export && !ab.is_empty() {
            return Err(format!(
                "bedrock [specialize]: {}: export-c `{}` has unhandled abort effect(s)",
                f.loc, f.name
            ));
        }
        let body2 = prune_dead_abort_clauses(f.body, &aborts);
        final_fns.push(SpecFn {
            name: f.name,
            is_export: f.is_export,
            is_lifted_callable: f.is_lifted_callable,
            params: f.params,
            ret_ty: f.ret_ty,
            abort_effects: ab,
            body: body2,
            loc: f.loc,
            attrs: f.attrs,
            requires: f.requires,
        });
    }
    final_fns.sort_by(|a, b| a.name.cmp(&b.name));

    // Whole-program safety check: verify no `with-epoch` block, `#:no-suspend` function,
    // or `#:drop` function can reach `Suspend` / `SuspendWait` (even transitively through
    // specialized `#:call` handlers, closures, or dispatch tables!).
    let dt_entries_map: HashMap<String, Vec<String>> = sp
        .spec_dispatch_tables
        .iter()
        .map(|dt| (dt.name.clone(), dt.entries.clone()))
        .collect();
    let mut susp_map = SuspendMap {
        by_fn: final_fns.iter().map(|f| (f.name.clone(), false)).collect(),
        ..Default::default()
    };
    let mut susp_why: HashMap<String, String> = HashMap::new();
    // A body without a witness was walked in full, so its answer can only change once one of
    // the functions it asked about does. Later rounds revisit just those callers, in the same
    // order, which keeps the reported witness chains the same as re-walking every body.
    let mut callers: HashMap<String, Vec<usize>> = HashMap::new();
    let mut pending = vec![true; final_fns.len()];
    let mut first_visit = vec![true; final_fns.len()];
    loop {
        let mut changed = false;
        for (i, f) in final_fns.iter().enumerate() {
            if !std::mem::take(&mut pending[i]) || susp_map.by_fn[&f.name] {
                continue;
            }
            let witness = expr_suspend_witness(&f.body, &susp_map, &sp.used_imports_c, &dt_entries_map);
            let mut asked = susp_map.take_asked();
            if let Some(w) = witness {
                susp_map.by_fn.insert(f.name.clone(), true);
                susp_why.insert(f.name.clone(), w);
                changed = true;
                for &c in callers.get(&f.name).into_iter().flatten() {
                    pending[c] = true;
                }
            } else if std::mem::take(&mut first_visit[i]) {
                asked.sort_unstable();
                asked.dedup();
                for name in asked {
                    callers.entry(name).or_default().push(i);
                }
            }
        }
        if !changed {
            break;
        }
    }
    for f in &final_fns {
        check_no_suspend_in_epoch(
            &f.body,
            &f.name,
            &susp_map,
            &susp_why,
            &sp.used_imports_c,
            &dt_entries_map,
        )?;
        if f.attrs.no_suspend && susp_map.by_fn.get(&f.name).copied().unwrap_or(false) {
            let chain = format_suspend_chain(&f.name, &susp_why);
            return Err(format!(
                "bedrock [specialize]: {}: #:no-suspend function `{}` may reach Suspend through a specialized handler or closure (via {})",
                f.loc, f.name, chain
            ));
        }
    }

    // Update monomorphic struct drop_fn refs to specialized names
    let mut final_structs = sp.struct_by_ref;
    for (k, drop_name) in sp.updated_struct_drops {
        if let Some(s) = final_structs.get_mut(&k) {
            s.drop_fn = Some(KRef::local(drop_name));
        }
    }
    for s in final_structs.values() {
        if let Some(ref dr) = s.drop_fn {
            if susp_map.by_fn.get(dr.name.as_str()).copied().unwrap_or(false) {
                let chain = format_suspend_chain(&dr.name, &susp_why);
                return Err(format!(
                    "bedrock [specialize]: {}: #:drop function `{}` for struct `{}` may reach Suspend (via {})",
                    s.loc, dr.name, s.name, chain
                ));
            }
        }
    }

    // Discharge deferred sizeof obligations via SMT
    let mut all_audits: Vec<AuditEntry> = Vec::new();
    let mut seen_audits: HashSet<(String, String, String, u32, u32)> = HashSet::new();
    for art in all_arts {
        for a in &art.audits {
            let key = (
                a.kind.clone(),
                a.detail.clone(),
                a.loc.file.to_string(),
                a.loc.line,
                a.loc.col,
            );
            if seen_audits.insert(key) {
                all_audits.push(a.clone());
            }
        }
    }
    let mut def_stats = SmtStats::default();
    let mut solver_ver = root_art
        .solver_version
        .clone()
        .or_else(|| all_arts.iter().find_map(|a| a.solver_version.clone()))
        .unwrap_or_else(|| "z3".into());
    if !sp.collected_deferred_obls.is_empty() {
        let (t_audits, st, sv) = discharge_obligations(
            &mut sp.collected_deferred_obls,
            proof_cache_dir,
            unknown_trap,
            if rlimit == 0 { 5_000_000 } else { rlimit },
        )?;
        def_stats.merge(&st);
        for a in t_audits {
            let key = (
                a.kind.clone(),
                a.detail.clone(),
                a.loc.file.to_string(),
                a.loc.line,
                a.loc.col,
            );
            if seen_audits.insert(key) {
                all_audits.push(a);
            }
        }
        if !sv.is_empty() {
            solver_ver = sv;
        }
    }
    let trapped_deferred: Vec<Obligation> = sp
        .collected_deferred_obls
        .into_iter()
        .filter(|o| o.outcome == ObligationOutcome::Trapped)
        .collect();

    let mut sorted_imports: Vec<DImportC> = sp.used_imports_c.into_values().collect();
    sorted_imports.sort_by(|a, b| a.c_name.cmp(&b.c_name));
    let mut sorted_actors: Vec<DActor> = sp.used_actors.into_values().collect();
    sorted_actors.sort_by(|a, b| a.name.cmp(&b.name));

    Ok((
        SpecProg {
            structs: final_structs,
            unions: sp.union_by_ref,
            consts: sp.used_consts,
            globals: sp.used_globals,
            dispatch_tables: sp.spec_dispatch_tables,
            imports_c: sorted_imports,
            fns: final_fns,
            exports_c: root_art.exports_c.clone(),
            actors: sorted_actors,
            audits: all_audits,
            effects: sp.effect_by_ref,
        },
        def_stats,
        solver_ver,
        trapped_deferred,
    ))
}
