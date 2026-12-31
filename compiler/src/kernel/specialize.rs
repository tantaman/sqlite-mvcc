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

mod canon;
mod digests;
mod effects;
mod graph;
mod replay;
mod spec_fn;

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;

use self::effects::{AbortIds, AbortSet, Effects, FnAborts, LocalFnAborts, Suspends};
use self::graph::{Event, Lift, ObligationKey, PassedClosure, PassedHandlers, Request, Retags};
use self::replay::UnitId;
pub use self::effects::CallSites;
pub use self::graph::SpecGraph;
pub use self::replay::{check_specializations, respecialize_program, SpecCheck};
pub use self::spec_fn::SpecFn;
use crate::kernel::ast::*;
use crate::kernel::codec::{codec_struct, encode, Codec, Writer};
use crate::kernel::decls::test_signature;
use crate::kernel::elaborate::type_has_tvar;
use crate::kernel::layout::{LayoutCache, LayoutEnv};
use crate::kernel::name::Name;
use crate::kernel::persist::ScopeMap;
use crate::kernel::saved_module::{digest, first_test_body, SavedModule};
use crate::kernel::smt::{discharge_obligations, is_unused_solver, solver_used, SmtStats};
use crate::sexpr::Loc;
use crate::sha256::{sha256_bytes, to_hex};

type Hash = [u8; 32];

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct SpecDispatchTable {
    pub name: String,
    pub cc: CallConv,
    pub entries: Vec<String>,
    pub params: Vec<KParam>,
    pub ret_ty: Type,
}

codec_struct! {
    SpecDispatchTable { name, cc, entries, params, ret_ty }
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
    /// The function that `#:drop` names, for each struct and type arguments in the program.
    pub drop_fns: HashMap<(KRef, Vec<Type>), Name>,
}

#[derive(Clone, Debug)]
struct ClosureBinding {
    lifted_fn_name: Name,
    cap_params: Vec<KParam>,
    cap_arg_exprs: Vec<Expr>,
}

#[derive(Clone, Debug)]
struct HandlerBinding {
    lifted_fn_name: Name,
    cap_params: Vec<KParam>,
    cap_arg_exprs: Vec<Expr>,
}

/// Deduplicate identical `(var_name, mode, ty)` captures across a set of
/// `#:call` handlers threaded into a specialized function or dispatch table.
///
/// Preserves exact parameter mode and type while collapsing duplicate captures
/// of the same outer variable across multiple handlers of a `handle` block
/// into a single parameter/argument slot. Returns the arguments for those slots, too.
fn share_captures(handler_map: &BTreeMap<KRef, HandlerBinding>) -> (PassedHandlers, Vec<Expr>) {
    if handler_map.is_empty() {
        return Default::default();
    }
    let mut dedup_params: Vec<KParam> = Vec::new();
    let mut dedup_args: Vec<Expr> = Vec::new();
    let mut cap_sharing: Vec<Vec<usize>> = Vec::with_capacity(handler_map.len());
    // Merge identical `(var_name, is_by_ptr, ty)` captures; if one handler captures
    // by `Mut` and another by `Ref`, upgrade the shared slot to `Mut` (both pass
    // a pointer in LLVM, avoiding duplicate aliasing capture parameters).
    let mut seen: HashMap<(String, bool, Type), usize> = HashMap::new();
    for hb in handler_map.values() {
        let mut slots = Vec::with_capacity(hb.cap_params.len());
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
    let passed = PassedHandlers {
        handlers: handler_map.iter().map(|(eff, hb)| (*eff, hb.lifted_fn_name)).collect(),
        slots: dedup_params,
        sharing: cap_sharing,
    };
    (passed, dedup_args)
}

/// What to pass on of the handlers in `call_env` to something that performs `effects`, and the
/// arguments for what they capture. `use_` says what that something is.
fn handlers_for(
    effects: BTreeSet<KRef>,
    call_env: &BTreeMap<KRef, HandlerBinding>,
    loc: &Loc,
    use_: std::fmt::Arguments,
) -> Result<(PassedHandlers, Vec<Expr>), String> {
    let mut handlers = BTreeMap::new();
    for eff in effects {
        let hb = call_env.get(&eff).cloned().ok_or_else(|| {
            format!("bedrock [specialize]: {}: unhandled #:call effect `{}` when {}", loc, eff.name, use_)
        })?;
        handlers.insert(eff, hb);
    }
    Ok(share_captures(&handlers))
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
                out.push_str(&format!(",{:?})", len));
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

/// Resolve `r` only in its own module when `r.mod_path` is set; fall back to `resolve_ref_key`
/// only for unqualified references. Prevents cross-namespace hijacking (e.g. a qualified
/// `define-fn` matching an unrelated module's `import-c` by bare name).
fn resolve_exact_or_unqualified<V>(
    r: &KRef,
    cur_mod: Option<&str>,
    by_ref: &HashMap<KRef, V>,
    by_name: &HashMap<String, KRef>,
) -> KRef {
    if r.mod_path.is_some() {
        return *r;
    }
    resolve_ref_key(r, cur_mod, by_ref, by_name)
}

/// Canonical specialized function name for an actor message handler. When `disambiguate` is true
/// and `actor_ref` has a module path, includes an 8-hex-char module hash to avoid collisions
/// between same-named actors in different modules.
pub(crate) fn actor_handler_name(actor_ref: &KRef, msg: &str, disambiguate: bool) -> String {
    if disambiguate {
        if let Some(mp) = actor_ref.mod_path {
            return format!(
                "{}_h{}__on__{}",
                actor_ref.name,
                &to_hex(&sha256_bytes(mp.as_bytes()))[..8],
                msg
            );
        }
    }
    format!("{}__on__{}", actor_ref.name, msg)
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
    fn walk_ix(ix: &Ix, bnd: &HashSet<String>, seen: &mut HashSet<String>, acc: &mut Vec<String>) {
        match ix {
            Ix::Var(name, _, _) => {
                if !bnd.contains(name) && seen.insert(name.clone()) {
                    acc.push(name.clone());
                }
            }
            Ix::Field(f) => {
                if !bnd.contains(&f.root) && seen.insert(f.root.clone()) {
                    acc.push(f.root.clone());
                }
            }
            Ix::BinOp(_, l, r, _) => {
                walk_ix(l, bnd, seen, acc);
                walk_ix(r, bnd, seen, acc);
            }
            Ix::UnOp(_, a, _) | Ix::Cast(_, a, _, _) => walk_ix(a, bnd, seen, acc),
            Ix::Lit(_, _) | Ix::SizeOf(_) => {}
        }
    }
    fn walk_ip(ip: &Ip, bnd: &HashSet<String>, seen: &mut HashSet<String>, acc: &mut Vec<String>) {
        match ip {
            Ip::Bool(_) => {}
            Ip::Cmp(_, l, r, _) | Ip::NoOvf(_, l, r, _, _) => {
                walk_ix(l, bnd, seen, acc);
                walk_ix(r, bnd, seen, acc);
            }
            Ip::And(ps) | Ip::Or(ps) => {
                for p in ps {
                    walk_ip(p, bnd, seen, acc);
                }
            }
            Ip::Not(p) => walk_ip(p, bnd, seen, acc),
        }
    }
    fn walk(e: &Expr, bnd: &HashSet<String>, seen: &mut HashSet<String>, acc: &mut Vec<String>) {
        match &e.kind {
            ExprKind::Var { name, top_ref: None } => {
                if !bnd.contains(name) && seen.insert(name.clone()) {
                    acc.push(name.clone());
                }
            }
            ExprKind::Assert(pred) => walk_ip(pred, bnd, seen, acc),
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

type SizeOf<'a> = &'a dyn Fn(&Type) -> Result<usize, String>;

fn resolve_ix_sizeof(ix: &Ix, size_of: SizeOf<'_>) -> Result<Ix, String> {
    match ix {
        Ix::SizeOf(ty) => Ok(Ix::Lit(size_of(ty)? as i128, 64)),
        Ix::BinOp(op, l, r, w) => Ok(Ix::BinOp(
            *op,
            Box::new(resolve_ix_sizeof(l, size_of)?),
            Box::new(resolve_ix_sizeof(r, size_of)?),
            *w,
        )),
        Ix::UnOp(op, a, w) => Ok(Ix::UnOp(*op, Box::new(resolve_ix_sizeof(a, size_of)?), *w)),
        Ix::Cast(op, a, fw, tw) => Ok(Ix::Cast(
            *op,
            Box::new(resolve_ix_sizeof(a, size_of)?),
            *fw,
            *tw,
        )),
        _ => Ok(ix.clone()),
    }
}

fn resolve_ip_sizeof(ip: &Ip, size_of: SizeOf<'_>) -> Result<Ip, String> {
    match ip {
        Ip::Bool(v) => Ok(Ip::Bool(*v)),
        Ip::Cmp(op, l, r, s) => Ok(Ip::Cmp(
            *op,
            resolve_ix_sizeof(l, size_of)?,
            resolve_ix_sizeof(r, size_of)?,
            *s,
        )),
        Ip::And(ps) => Ok(Ip::And(
            ps.iter()
                .map(|p| resolve_ip_sizeof(p, size_of))
                .collect::<Result<_, _>>()?,
        )),
        Ip::Or(ps) => Ok(Ip::Or(
            ps.iter()
                .map(|p| resolve_ip_sizeof(p, size_of))
                .collect::<Result<_, _>>()?,
        )),
        Ip::Not(p) => Ok(Ip::Not(Box::new(resolve_ip_sizeof(p, size_of)?))),
        Ip::NoOvf(op, l, r, w, s) => Ok(Ip::NoOvf(
            *op,
            resolve_ix_sizeof(l, size_of)?,
            resolve_ix_sizeof(r, size_of)?,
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

/// A checked module, with bodies or saved without them.
#[derive(Clone, Copy)]
pub enum ModuleSource<'a> {
    Checked(&'a ModuleArtifact),
    Saved(&'a SavedModule),
}

impl<'a> ModuleSource<'a> {
    fn decls(self) -> &'a ModuleArtifact {
        match self {
            ModuleSource::Checked(art) => art,
            ModuleSource::Saved(m) => m.decls(),
        }
    }

    /// The body of a declaration, given its number as in `SavedModule::body` and the body it
    /// has if the module was not saved.
    fn body(self, number: usize, checked: &'a Expr) -> Body<'a> {
        match self {
            ModuleSource::Checked(_) => Body::Checked(checked),
            ModuleSource::Saved(m) => Body::Saved(m, number),
        }
    }
}

#[derive(Clone, Copy)]
enum Body<'a> {
    Checked(&'a Expr),
    Saved(&'a SavedModule, usize),
}

impl<'a> Body<'a> {
    fn get(self) -> Result<&'a Expr, String> {
        match self {
            Body::Checked(body) => Ok(body),
            Body::Saved(m, number) => m.body(number),
        }
    }

    fn call_sites(self) -> Cow<'a, CallSites> {
        match self {
            Body::Checked(body) => Cow::Owned(CallSites::of(body)),
            Body::Saved(m, number) => Cow::Borrowed(m.call_sites(number)),
        }
    }
}

#[derive(Clone, Copy)]
struct FnDecl<'a> {
    module: &'a str,
    /// Its own body may be missing; use `body`.
    decl: &'a DFn,
    body: Body<'a>,
}

#[derive(Clone)]
struct ActorDecl<'a> {
    module: &'a str,
    decl: &'a DActor,
    /// Of each handler.
    bodies: Vec<Body<'a>>,
}

struct ActiveFrame {
    spec_name: Name,
    request: Arc<Request>,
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
    dispatch_table_by_ref: HashMap<KRef, (&'a str, &'a DDispatchTable)>,
    dispatch_table_by_name: HashMap<String, KRef>,
    fn_by_ref: HashMap<KRef, FnDecl<'a>>,
    fn_by_name: HashMap<String, KRef>,
    root_export_c_by_ref: HashMap<KRef, &'a DExportC>,
    root_export_c_by_name: HashMap<String, KRef>,
    impc_by_ref: HashMap<KRef, &'a DImportC>,
    impc_by_name: HashMap<String, KRef>,
    actor_by_ref: HashMap<KRef, ActorDecl<'a>>,
    actor_by_name: HashMap<String, KRef>,
    deferred_by_fn: HashMap<KRef, Vec<&'a Obligation>>,

    abort_effect_refs: Vec<KRef>,
    abort_ids: RefCell<AbortIds>,
    all_abort_effects_set: AbortSet,
    fn_call_effs_cache: HashMap<KRef, HashSet<KRef>>,
    plain_name_counts: HashMap<String, usize>,
    actor_name_counts: HashMap<String, usize>,

    used_names: HashSet<Name>,
    synth_retag_set: AbortSet,
    /// Hash of the canonical key of an instance -> the first request for it, and its name
    spec_memo: HashMap<Hash, (Arc<Request>, Name)>,
    /// Hash of a lifted callable's canonical form -> its name and retagged abort effects
    callable_memo: HashMap<Hash, Vec<(Name, Retags)>>,
    spec_fn_may_abort_map: HashMap<Name, AbortSet>,
    spec_fn_retags_map: HashMap<Name, AbortSet>,
    /// What each specialized function does, in the order they were finished
    spec_effects: Vec<(Name, Effects)>,
    /// The functions themselves, except those that `replay` has. Empty if it only checks
    spec_fns: Vec<SpecFn>,
    dispatch_table_memo: HashMap<Hash, Name>,
    spec_dispatch_tables: Vec<SpecDispatchTable>,
    dispatch_table_entries: HashMap<Name, Vec<Name>>,
    used_consts: HashMap<KRef, DConst>,
    used_globals: HashMap<KRef, DGlobal>,
    used_imports_c: HashMap<Name, DImportC>,
    used_actors: HashMap<KRef, DActor>,
    /// Every type seen so far; with a shared copy if dropping it runs code
    registered_types: HashMap<Type, Option<Arc<Type>>>,
    drop_fns: HashMap<(KRef, Vec<Type>), Name>,
    seen_deferred_keys: HashSet<ObligationKey>,
    collected_deferred_obls: Vec<Obligation>,
    /// The key of each run of `collected_deferred_obls`, and where it ends
    collected_ends: Vec<(ObligationKey, usize)>,

    /// As in `SpecSettings`
    checking: bool,
    /// When checking, the functions that may reach obligations left to prove here. None if
    /// dropping a value may, which any function can do.
    reaching_obligations: Option<HashSet<KRef>>,
    max_instances: Option<usize>,
    total_limit: Option<usize>,
    instance_counts: HashMap<KRef, usize>,
    instance_descs: HashMap<KRef, Vec<Arc<Request>>>,
    total_spec_count: usize,
    unit: UnitState,
    /// Set for a run that may reuse what an earlier one did
    replay: Option<replay::Replay<'a>>,
}

/// State of the C export, actor handler or function instance that is being specialized.
#[derive(Default)]
struct UnitState {
    views: ViewInlining,
    /// Retagged effects that the closures and handlers passed to it may raise.
    active_retags: AbortSet,
    /// What it asked for, if that is to be recorded.
    events: Option<Vec<Event>>,
    /// Answers to its first requests to lift something, from when it was replayed.
    lifted: VecDeque<Lifted>,
    /// Closures and handlers that it was the first to make.
    fns: Vec<SpecFn>,
}

/// The answer to a request to lift something.
struct Lifted {
    key: Hash,
    name: Name,
    retags: Retags,
    /// Whether nothing with the same canonical form fit.
    is_new: bool,
}

/// Views being inlined into the function that is being specialized. Each function has its own,
/// so that neither its names nor its errors depend on what was specialized before it.
#[derive(Default)]
struct ViewInlining {
    active: HashSet<KRef>,
    yield_stack: Vec<String>,
    /// How many views were inlined so far.
    count: usize,
}

impl<'a> Specializer<'a> {
    fn record(&mut self, event: impl FnOnce() -> Event) {
        if let Some(events) = &mut self.unit.events {
            events.push(event());
        }
    }

    /// Collect the obligations of a function or view that depend on `types`, its type arguments,
    /// or on the target. `name` is what to call it in errors. Leaves out what depends on the size
    /// of an `unknown_type`.
    fn collect_deferred_for(
        &mut self,
        owner: KRef,
        forall: &[String],
        types: &[Type],
        name: &str,
    ) -> Result<(), String> {
        let Some(def_obls) = self.deferred_by_fn.get(&owner) else {
            return Ok(());
        };
        let key = (owner, types.to_vec());
        if let Some(events) = &mut self.unit.events {
            events.push(Event::Obligations(key.clone()));
        }
        if !self.seen_deferred_keys.insert(key.clone()) {
            return Ok(());
        }
        let tenv: HashMap<String, Type> = forall.iter().cloned().zip(types.iter().cloned()).collect();
        // The result type of a view has a name of its own that no source mentions.
        let shown = forall.iter().zip(types).filter(|(tv, _)| !tv.starts_with("__"));
        let shown: Vec<String> = shown.map(|(tv, ty)| format!("{tv} = {ty}")).collect();
        let instance = if shown.is_empty() { String::new() } else { format!(" (with {})", shown.join(", ")) };
        let mut resolved = Vec::with_capacity(def_obls.len());
        let layout = self.layout();
        let any_unknown = types.iter().any(type_has_tvar);
        let size_of = |ty: &Type| match type_has_tvar(ty) {
            true => Err(format!("the size of {ty:?} is not known")),
            false => layout.type_size(ty),
        };
        for obl in def_obls {
            let resolve = |p: &Ip| resolve_ip_sizeof(&p.subst_types(&tenv), &size_of);
            let facts2: Result<Vec<Ip>, _> = obl.facts.iter().map(resolve).collect();
            let goal2 = resolve(&obl.goal);
            if any_unknown && (facts2.is_err() || goal2.is_err()) {
                continue;
            }
            let (facts2, goal2) = (facts2?, goal2?);
            resolved.push(Obligation {
                goal: goal2,
                facts: facts2,
                reason: format!("{}{instance}", obl.reason),
                fn_name: name.to_string(),
                loc: obl.loc.clone(),
                deferred: false,
                outcome: ObligationOutcome::Pending,
                canon_key: String::new(),
                tier: ProofTier::Pending,
                z3_ms: 0.0,
            });
        }
        self.collected_deferred_obls.extend(resolved);
        self.collected_ends.push((key, self.collected_deferred_obls.len()));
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

    /// Make a global part of the program. Returns the reference to it and its type.
    fn use_global(&mut self, global: &KRef) -> Result<(KRef, Type), String> {
        let (name, decl) = self.resolve_global_ref(global)?;
        self.record(|| Event::Global(name));
        let ty = decl.ty.clone();
        if let Some(mp) = name.mod_path {
            let obl_name = format!("global:{}", decl.name);
            self.collect_deferred_for(KRef::qualified(mp, &obl_name), &[], &[], &obl_name)?;
        }
        self.used_globals.insert(name, decl);
        Ok((name, ty))
    }

    /// Replay a global reference without re-collecting its deferred obligations (handled by
    /// the unit's recorded `Event::Obligations`).
    fn replay_global(&mut self, global: &KRef) -> Result<bool, String> {
        let (name, decl) = self.resolve_global_ref(global)?;
        self.used_globals.insert(name, decl);
        Ok(name == *global)
    }

    /// Make a constant part of the program, if there is one with this name.
    fn use_const(&mut self, name: &KRef) -> Result<(), String> {
        if let Some(decl) = self.const_by_ref.get(name).cloned() {
            self.used_consts.entry(*name).or_insert_with(|| decl.clone());
            self.record(|| Event::Const(*name));
            if let Some(mp) = name.mod_path {
                let obl_name = format!("const:{}", decl.name);
                self.collect_deferred_for(KRef::qualified(mp, &obl_name), &[], &[], &obl_name)?;
            }
        }
        Ok(())
    }

    /// Replay a constant reference without re-collecting its deferred obligations.
    fn replay_const(&mut self, name: &KRef) -> bool {
        let Some(decl) = self.const_by_ref.get(name) else {
            return false;
        };
        self.used_consts.entry(*name).or_insert_with(|| decl.clone());
        true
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

    /// A name for a function or table identified by `key`: `base` itself if `allow_plain`, else
    /// `base` and part of the key's hash.
    fn content_named(&mut self, base: &str, key: &Hash, allow_plain: bool) -> Name {
        let mut name = Name::new(base);
        if allow_plain && self.used_names.insert(name) {
            return name;
        }
        let hashed = format!("{}__h{}", base, &to_hex(key)[..12]);
        name = Name::new(&hashed);
        let mut n = 2usize;
        while !self.used_names.insert(name) {
            name = Name::new(&format!("{}_{}", hashed, n));
            n += 1;
        }
        name
    }

    fn make_callable_abort_ref(&mut self, orig_ref: &KRef, lifted_name: Name) -> KRef {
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

    /// Abort effects these may raise, as far as is known while specializing. `self_fn` is the
    /// function they belong to, unless they are part of a closure.
    fn may_abort(
        &self,
        effects: &Effects,
        active_stack: &[Rc<ActiveFrame>],
        self_fn: Option<Name>,
    ) -> AbortSet {
        effects.aborts(&self.abort_ids, &self.dispatch_table_entries, &|name, out| {
            if self_fn == Some(name) || self.used_imports_c.contains_key(&name) {
                return;
            }
            if let Some(raised) = self.spec_fn_may_abort_map.get(&name) {
                return out.union(raised);
            }
            let unfinished = active_stack.iter().find(|f| f.spec_name == name);
            if let Some(bound) = unfinished.and_then(|f| f.abort_upper_bound.as_ref()) {
                // Keeps pure recursive cycles free of unrelated program-wide aborts.
                return out.union(bound);
            }
            // Unfinished ancestor without a tighter bound: over-approximate soundly
            out.union(&self.all_abort_effects_set);
            for f in active_stack {
                out.union(&f.callee_active_retags);
            }
        })
    }

    fn register_concrete_type(&mut self, ty: &Type, active_stack: &[Rc<ActiveFrame>]) -> Result<(), String> {
        let mut pending_drops: Vec<(KRef, Vec<Type>, KRef)> = Vec::new();
        if self.walk_concrete_type(ty, &mut pending_drops)? {
            if let Some(Some(shared)) = self.registered_types.get(ty) {
                let event = Event::Type(shared.clone());
                self.record(|| event);
            }
        }
        for (skey, targs, dfn_key) in pending_drops {
            let request = Request::new(dfn_key, targs.clone(), Vec::new(), PassedHandlers::default());
            let drop_fn = self.instantiate(&Arc::new(request), active_stack)?;
            self.drop_fns.insert((skey, targs), drop_fn);
        }
        Ok(())
    }

    /// Returns whether dropping a value of the type may run code.
    fn walk_concrete_type(
        &mut self,
        ty: &Type,
        pending_drops: &mut Vec<(KRef, Vec<Type>, KRef)>,
    ) -> Result<bool, String> {
        if let Some(known) = self.registered_types.get(ty) {
            return Ok(known.is_some());
        }
        // Holds for a type that contains itself until all of it has been seen.
        let known = self.replay.as_ref().and_then(|r| r.known_type(ty));
        let shared = known.unwrap_or_else(|| Arc::new(ty.clone()));
        self.registered_types.insert(ty.clone(), Some(shared));
        let has_drop = self.walk_parts_of_type(ty, pending_drops)?;
        if !has_drop {
            self.registered_types.insert(ty.clone(), None);
        }
        Ok(has_drop)
    }

    fn walk_parts_of_type(
        &mut self,
        ty: &Type,
        pending_drops: &mut Vec<(KRef, Vec<Type>, KRef)>,
    ) -> Result<bool, String> {
        let mut has_drop = false;
        match ty {
            Type::Struct(sref, targs) => {
                for a in targs {
                    has_drop |= self.walk_concrete_type(a, pending_drops)?;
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
                        has_drop |= self.walk_concrete_type(&fty, pending_drops)?;
                    }
                    if let Some(dfn) = sdecl.drop_fn {
                        let dfn_key = resolve_ref_key(
                            &dfn,
                            skey.mod_path.as_deref(),
                            &self.fn_by_ref,
                            &self.fn_by_name,
                        );
                        if self.fn_by_ref.contains_key(&dfn_key) {
                            has_drop = true;
                            pending_drops.push((skey, targs.clone(), dfn_key));
                        }
                    }
                }
            }
            Type::Union(uref, targs) => {
                for a in targs {
                    has_drop |= self.walk_concrete_type(a, pending_drops)?;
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
                            has_drop |= self.walk_concrete_type(&fty, pending_drops)?;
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
                    has_drop |= self.walk_concrete_type(p, pending_drops)?;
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
                has_drop |= self.walk_concrete_type(r, pending_drops)?;
            }
            Type::Actor(aref) => {
                let akey = resolve_ref_key(aref, None, &self.actor_by_ref, &self.actor_by_name);
                if let Some(actor) = self.actor_by_ref.get(&akey) {
                    for f in &actor.decl.fields {
                        has_drop |= self.walk_concrete_type(&f.ty, pending_drops)?;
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
            | Type::Mut(e) => has_drop |= self.walk_concrete_type(e, pending_drops)?,
            _ => {}
        }
        Ok(has_drop)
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
    ) -> Result<(Name, Vec<KParam>, Vec<Expr>, Vec<(KRef, KRef)>), String> {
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

        let effects = Effects::of(&spec_body);
        let canonical = self.canonical_callable(&all_params, &conc_ret, &spec_body, cur_mod);
        let key = sha256_bytes(canonical.as_bytes());
        let (lifted_name, retags, is_new) = match self.unit.lifted.pop_front() {
            None => self.name_callable(base_name, &key, &effects, active_stack, active_retags),
            Some(known) if known.key == key => (known.name, known.retags, known.is_new),
            Some(_) => return Err(format!("bedrock [specialize]: {}: replayed a changed body", loc)),
        };
        if self.unit.events.is_some() {
            let ids = self.abort_ids.borrow();
            let in_unit = active_retags.ids().iter().filter(|&&id| !self.unit.active_retags.contains(id));
            let lift = Lift {
                base_name: Name::new(base_name),
                key,
                effects,
                active_retags: in_unit.map(|&id| ids.get(id)).collect(),
                name: lifted_name,
                retags: retags.clone(),
            };
            drop(ids);
            self.record(|| Event::Lift(Arc::new(lift)));
        }
        if is_new && self.keeps_fns() {
            let body = self.retag_aborts(spec_body, &retags, &conc_ret, loc);
            self.unit.fns.push(SpecFn {
                name: lifted_name.to_string(),
                is_export: false,
                is_lifted_callable: true,
                params: all_params,
                ret_ty: conc_ret,
                abort_effects: Vec::new(),
                body: body.into(),
                loc: loc.clone(),
                attrs: FnAttrs::default(),
                requires: Vec::new(),
                digest: None,
            });
        }
        Ok((lifted_name, cap_params, cap_arg_exprs, retags))
    }

    /// The function for a closure or handler with this canonical form, what it raises instead of
    /// each user effect, and whether it is new.
    fn name_callable(
        &mut self,
        base_name: &str,
        key: &Hash,
        effects: &Effects,
        active_stack: &[Rc<ActiveFrame>],
        active_retags: &AbortSet,
    ) -> (Name, Retags, bool) {
        let body_aborts = self.may_abort(effects, active_stack, None);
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

        let existing = self.callable_memo.get(key).map_or(&[][..], Vec::as_slice);
        let fits = |retags: &Retags| {
            user_aborts.iter().all(|ek| retags.iter().any(|(a, _)| a == ek))
                && retags.iter().all(|(_, synth)| !active_retags.contains(self.abort_id(synth)))
        };
        if let Some((name, retags)) = existing.iter().find(|(_, retags)| fits(retags)).cloned() {
            if !outer_retags.is_empty() {
                self.spec_fn_retags_map.entry(name).or_default().union(&outer_retags);
                self.spec_fn_may_abort_map.entry(name).or_default().union(&outer_retags);
            }
            return (name, retags, false);
        }

        let name_key = format!("bedrock-callable/v2:{}:{}:{}", base_name, to_hex(key), existing.len());
        let name = self.content_named(base_name, &sha256_bytes(name_key.as_bytes()), false);
        let mut retags = Vec::with_capacity(user_aborts.len());
        let mut propagated = outer_retags;
        for ek in &user_aborts {
            let synth = self.make_callable_abort_ref(ek, name);
            propagated.insert(self.abort_id(&synth));
            retags.push((*ek, synth));
        }
        self.spec_fn_may_abort_map.insert(name, propagated.clone());
        self.spec_fn_retags_map.insert(name, propagated);
        self.callable_memo.entry(*key).or_default().push((name, retags.clone()));
        self.spec_effects.push((name, effects.clone().retagged(&retags)));
        (name, retags, true)
    }

    /// The instance of a function that a body asks for.
    fn specialize_fn(&mut self, request: Request, active_stack: &[Rc<ActiveFrame>]) -> Result<Name, String> {
        // The same instance may be asked for with captures that are called something else.
        let request = match self.spec_memo.get(&request.key) {
            Some((first, _)) if first.captures().eq(request.captures()) => first.clone(),
            _ => Arc::new(request),
        };
        let name = self.instantiate(&request, active_stack)?;
        self.record(|| Event::Instance(request, name));
        Ok(name)
    }

    fn instantiate(
        &mut self,
        request: &Arc<Request>,
        active_stack: &[Rc<ActiveFrame>],
    ) -> Result<Name, String> {
        if let Some((_, existing)) = self.spec_memo.get(&request.key) {
            return Ok(*existing);
        }
        let fn_ref = &request.target;
        let FnDecl { decl, .. } = self.fn_by_ref.get(fn_ref).copied().ok_or_else(|| {
            format!("bedrock [specialize]: unknown function `{}`", fn_ref.name)
        })?;

        // Finiteness check against active stack
        for frame in active_stack {
            if frame.request.target == *fn_ref {
                if frame.request.type_args != request.type_args {
                    return Err(format!(
                        "bedrock [specialize]: {}: non-terminating polymorphic recursion in `{}`",
                        decl.loc, decl.name
                    ));
                }
                if frame.request.key != request.key {
                    return Err(format!(
                        "bedrock [specialize]: {}: non-terminating closure/handler specialization in recursive `{}`",
                        decl.loc, decl.name
                    ));
                }
            }
        }

        // Optional per-function instance limit & total runaway-DAG guard
        let cur_count = self.instance_counts.get(fn_ref).copied().unwrap_or(0);
        let describe = |req: &Request| {
            let mut parts: Vec<String> = Vec::new();
            if !req.type_args.is_empty() {
                let ts: Vec<String> = req.type_args.iter().map(format_type_qualified).collect();
                parts.push(format!("types [{}]", ts.join(", ")));
            }
            if !req.closures.is_empty() {
                let cs = req.closures.iter().map(|(k, v, _)| format!("{}={}", k, v));
                let cs: Vec<String> = cs.collect();
                parts.push(format!("closures [{}]", cs.join(", ")));
            }
            if !req.passed.handlers.is_empty() {
                let hs: Vec<&str> = req.passed.handlers.iter().map(|(k, _)| k.name.as_str()).collect();
                parts.push(format!("handlers [{}]", hs.join(", ")));
            }
            if parts.is_empty() { "(plain)".to_string() } else { parts.join(", ") }
        };
        if let Some(max_n) = self.max_instances {
            if cur_count >= max_n {
                let descs = self
                    .instance_descs
                    .get(fn_ref)
                    .map(|v| v.as_slice())
                    .unwrap_or(&[]);
                let shown: Vec<String> = descs.iter().rev().take(8).map(|r| describe(r)).collect();
                return Err(format!(
                    "bedrock [specialize]: {}: specialization instance limit ({}) exceeded for function `{}`: each distinct closure or type argument makes a new instance.\n  this instance: {}\n  most recent instances:\n    {}\n  hint: share one closure (call a helper that takes the varying parts as values), or raise the limit with --max-specializations N or $BEDROCK_MAX_SPECIALIZATIONS",
                    decl.loc,
                    max_n,
                    decl.name,
                    describe(request),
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
                            .map(|f| f.decl.name.as_str())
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
                .push(Arc::clone(request));
        }

        let is_plain_unique = request.type_args.is_empty()
            && request.closures.is_empty()
            && request.passed.handlers.is_empty()
            && self.plain_name_counts.get(&decl.name).copied().unwrap_or(0) == 1;
        let spec_name = self.content_named(&decl.name, &request.key, is_plain_unique);
        self.spec_memo.insert(request.key, (request.clone(), spec_name));

        let mut callee_active_retags = AbortSet::default();
        for lifted in request.callables() {
            if let Some(rs) = self.spec_fn_retags_map.get(&lifted) {
                callee_active_retags.union(rs);
            }
        }
        let mut next_stack = active_stack.to_vec();
        next_stack.push(Rc::new(ActiveFrame {
            spec_name,
            request: Arc::clone(request),
            abort_upper_bound: self.abort_upper_bound(decl, request, &callee_active_retags),
            callee_active_retags,
        }));
        let effects = self.run_unit(spec_name, UnitId::Instance(request), &next_stack, |sp| {
            sp.specialize_instance(spec_name, request, &next_stack)
        })?;
        let may_abort = self.may_abort(&effects, &next_stack, Some(spec_name));
        self.spec_fn_may_abort_map.insert(spec_name, may_abort);
        Ok(spec_name)
    }

    /// See `ActiveFrame`.
    fn abort_upper_bound(&self, decl: &DFn, request: &Request, active_retags: &AbortSet) -> Option<AbortSet> {
        let mut bound = active_retags.clone();
        let mut callables = Vec::new();
        for eff in decl.effects.iter().filter(|eff| !eff.is_suspend()) {
            match self.effect_by_ref.get(eff) {
                Some(de) if de.is_taint => {}
                Some(de) if de.kind == EffectKind::Abort => bound.insert(self.abort_id(eff)),
                Some(de) if de.kind == EffectKind::Call => {
                    callables.push(request.passed.handlers.iter().find(|h| h.0 == *eff)?.1);
                }
                _ => return None,
            }
        }
        for p in decl.params.iter().filter(|p| matches!(p.ty, Type::Fn(..))) {
            callables.push(request.closures.iter().find(|c| c.0 == p.name)?.1);
        }
        for lifted in callables {
            bound.union(self.spec_fn_may_abort_map.get(&lifted)?);
        }
        Some(bound)
    }

    fn specialize_dispatch_table(
        &mut self,
        request: &Arc<Request>,
        active_stack: &[Rc<ActiveFrame>],
    ) -> Result<Name, String> {
        if let Some(&existing) = self.dispatch_table_memo.get(&request.key) {
            return Ok(existing);
        }
        let (dt_mod, dt) = self.dispatch_table_by_ref[&request.target];
        let PassedHandlers { handlers, slots, .. } = &request.passed;
        let name = self.content_named(&dt.name, &request.key, handlers.is_empty());
        self.dispatch_table_memo.insert(request.key, name);
        let mut spec_entries = Vec::with_capacity(dt.entries.len());
        for eref in &dt.entries {
            let ekey = resolve_ref_key(eref, Some(dt_mod), &self.fn_by_ref, &self.fn_by_name);
            let entry = Request::new(ekey, Vec::new(), Vec::new(), request.passed.clone());
            spec_entries.push(self.specialize_fn(entry, active_stack)?.to_string());
        }
        let mut all_params = dt.params.clone();
        all_params.extend(slots.iter().cloned());
        for p in &all_params {
            self.register_concrete_type(&p.ty, active_stack)?;
        }
        self.register_concrete_type(&dt.ret_ty, active_stack)?;
        self.dispatch_table_entries
            .insert(name, spec_entries.iter().map(|s| Name::new(s)).collect());
        self.spec_dispatch_tables.push(SpecDispatchTable {
            name: name.to_string(),
            cc: dt.cc,
            entries: spec_entries,
            params: all_params,
            ret_ty: dt.ret_ty.clone(),
        });
        Ok(name)
    }

    fn use_import(&mut self, import: &KRef) -> Option<&'a DImportC> {
        let im = *self.impc_by_ref.get(import)?;
        self.record(|| Event::ImportC(*import));
        self.used_imports_c
            .entry(Name::new(&im.c_name))
            .and_modify(|existing| {
                // Conservatively merge attrs/effects when multiple modules declare the same C symbol.
                existing.attrs.pure &= im.attrs.pure;
                existing.attrs.readonly &= im.attrs.readonly;
                existing.attrs.nounwind &= im.attrs.nounwind;
                existing.attrs.alloc |= im.attrs.alloc;
                for eff in &im.effects {
                    if !existing.effects.contains(eff) {
                        existing.effects.push(*eff);
                    }
                }
            })
            .or_insert_with(|| im.clone());
        Some(im)
    }

    fn specialize_instance(
        &mut self,
        spec_name: Name,
        request: &Request,
        next_stack: &[Rc<ActiveFrame>],
    ) -> Result<SpecFn, String> {
        let FnDecl { module: cur_mod, decl, body } = self.fn_by_ref[&request.target];
        let body = body.get()?;
        let callee_active_retags = self.unit.active_retags.clone();
        let mut tenv: HashMap<String, Type> = HashMap::new();
        for (tv, ta) in decl.forall.iter().zip(&request.type_args) {
            if decl.send_tyvars.contains(tv) && !self.layout().is_sendable(ta) {
                return Err(format!(
                    "bedrock [specialize]: {}: type argument `{}` for type parameter `{}` of `{}` does not satisfy `#:send` bound",
                    decl.loc, ta, tv, decl.name
                ));
            }
            self.register_concrete_type(ta, next_stack)?;
            tenv.insert(tv.clone(), ta.clone());
        }

        // Collect & resolve deferred sizeof obligations for this instantiation
        let owner = KRef::qualified(cur_mod, &decl.name);
        self.collect_deferred_for(owner, &decl.forall, &request.type_args, &spec_name)?;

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
                self.register_concrete_type(&ty2, next_stack)?;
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
        for (param, lifted_fn_name, captured) in &request.closures {
            let mut fresh_cps = Vec::with_capacity(captured.len());
            let mut fresh_exprs = Vec::with_capacity(captured.len());
            for cp in captured {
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
                param.clone(),
                ClosureBinding {
                    lifted_fn_name: *lifted_fn_name,
                    cap_params: fresh_cps,
                    cap_arg_exprs: fresh_exprs,
                },
            );
        }

        let mut slot_params: Vec<KParam> = Vec::with_capacity(request.passed.slots.len());
        let mut slot_exprs: Vec<Expr> = Vec::with_capacity(request.passed.slots.len());
        for cp in &request.passed.slots {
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
        for ((ek, lifted_fn_name), slots) in request.passed.handlers.iter().zip(&request.passed.sharing) {
            let mut fresh_cps = Vec::with_capacity(slots.len());
            let mut fresh_exprs = Vec::with_capacity(slots.len());
            for &s in slots {
                fresh_cps.push(slot_params[s].clone());
                fresh_exprs.push(slot_exprs[s].clone());
            }
            inner_call_env.insert(
                ek.clone(),
                HandlerBinding {
                    lifted_fn_name: *lifted_fn_name,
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
        self.register_concrete_type(&conc_ret, next_stack)?;

        let spec_body = self.specialize_expr(
            body,
            cur_mod,
            &tenv,
            &inner_var_env,
            &inner_fn_env,
            &inner_call_env,
            next_stack,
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
                let resolved = resolve_ip_sizeof(&req.subst_types(&tenv), &|ty| layout.type_size(ty))?;
                spec_requires.push(resolved);
            }
        }

        Ok(SpecFn {
            name: spec_name.to_string(),
            is_export: false,
            is_lifted_callable: false,
            params: all_params,
            ret_ty: conc_ret,
            abort_effects: Vec::new(),
            body: spec_body.into(),
            loc: decl.loc.clone(),
            attrs: decl.attrs.clone(),
            requires: spec_requires,
            digest: None,
        })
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
                let (cr, ty) = self.use_global(gref)?;
                self.register_concrete_type(&ty, active_stack)?;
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
                        self.register_concrete_type(&cdecl.ty, active_stack)?;
                        self.use_const(&ckey)?;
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
                let (cr, ty) = self.use_global(global_ref)?;
                self.register_concrete_type(&ty, active_stack)?;
                Ok(Expr::new(
                    ExprKind::StaticRef { global_ref: cr },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }
            ExprKind::TlsGet { global_ref } => {
                let (cr, ty) = self.use_global(global_ref)?;
                self.register_concrete_type(&ty, active_stack)?;
                Ok(Expr::new(
                    ExprKind::TlsGet { global_ref: cr },
                    Some(conc_ty),
                    loc.clone(),
                ))
            }
            ExprKind::TlsSet { global_ref, val } => {
                let (cr, ty) = self.use_global(global_ref)?;
                self.register_concrete_type(&ty, active_stack)?;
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
                let ikey = resolve_exact_or_unqualified(
                    callee,
                    Some(cur_mod),
                    &self.impc_by_ref,
                    &self.impc_by_name,
                );
                if let Some(im) = self.use_import(&ikey) {
                    return Ok(Expr::new(
                        ExprKind::CfnRef {
                            callee: KRef::local(&im.c_name),
                        },
                        Some(conc_ty),
                        loc.clone(),
                    ));
                }
                let ekey = resolve_exact_or_unqualified(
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
                let spec_name = self.specialize_fn(Request::plain(fkey), active_stack)?;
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
                        if let Some(ym) = self.unit.views.yield_stack.last().cloned() {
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
                                callee: Callee::Local(cb.lifted_fn_name.to_string()),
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
                let ikey = resolve_exact_or_unqualified(
                    cref,
                    Some(cur_mod),
                    &self.impc_by_ref,
                    &self.impc_by_name,
                );
                if let Some(im) = self.use_import(&ikey) {
                    let mut sargs = Vec::with_capacity(args.len());
                    for a in args {
                        sargs.push(self.specialize_expr(a, cur_mod, tenv, var_env, fn_env, call_env, active_stack, active_retags)?);
                    }
                    return Ok(Expr::new(
                        ExprKind::Call {
                            callee: Callee::Local(im.c_name.clone()),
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
                let FnDecl { decl: fdecl, .. } = self.fn_by_ref.get(&fkey).copied().ok_or_else(|| {
                    format!("bedrock [specialize]: {}: unresolved call target `{}`", loc, cref.name)
                })?;

                let mut closures: Vec<PassedClosure> = Vec::new();
                let mut closure_cap_args: Vec<Expr> = Vec::new();
                let mut lambda_retags: Vec<(KRef, KRef)> = Vec::new();

                for (p, a) in fdecl.params.iter().zip(args.iter()) {
                    if matches!(p.ty, Type::Fn(_, _, _)) {
                        match &a.kind {
                            ExprKind::Var { name, top_ref: None } if fn_env.contains_key(name) => {
                                let cb = fn_env.get(name).unwrap().clone();
                                closure_cap_args.extend(cb.cap_arg_exprs);
                                closures.push((p.name.clone(), cb.lifted_fn_name, cb.cap_params));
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
                                closure_cap_args.extend(cexprs);
                                lambda_retags.extend(rts);
                                closures.push((p.name.clone(), lname, cps));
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

                let needed = self.fn_call_effs_cache.get(&fkey).into_iter().flatten().copied().collect();
                let (passed, handler_args) =
                    handlers_for(needed, call_env, loc, format_args!("calling `{}`", fdecl.name))?;
                let request = Request::new(fkey, conc_targs, closures, passed);
                let spec_target = self.specialize_fn(request, active_stack)?;
                let mut all_call_args = val_args;
                all_call_args.extend(closure_cap_args);
                all_call_args.extend(handler_args);
                let call_expr = Expr::new(
                    ExprKind::Call {
                        callee: Callee::Local(spec_target.to_string()),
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
                let FnDecl { decl: fdecl, .. } = self.fn_by_ref.get(&fkey).copied().ok_or_else(|| {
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
                let needed = self.fn_call_effs_cache.get(&fkey).into_iter().flatten().copied().collect();
                let (passed, handler_args) =
                    handlers_for(needed, call_env, loc, format_args!("tail-calling `{}`", fdecl.name))?;
                let request = Request::new(fkey, conc_targs, Vec::new(), passed);
                let spec_target = self.specialize_fn(request, active_stack)?;
                let mut all_call_args = val_args;
                all_call_args.extend(handler_args);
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
                let (dt_mod, dt) = self.dispatch_table_by_ref.get(&dt_key).copied().ok_or_else(|| {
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
                let mut needed: BTreeSet<KRef> = BTreeSet::new();
                for eref in &dt.entries {
                    let ekey = resolve_ref_key(eref, Some(dt_mod), &self.fn_by_ref, &self.fn_by_name);
                    needed.extend(self.fn_call_effs_cache.get(&ekey).into_iter().flatten());
                }
                let (passed, handler_args) =
                    handlers_for(needed, call_env, loc, format_args!("dispatching `{}`", dt.name))?;
                let request = Arc::new(Request::new(dt_key, Vec::new(), Vec::new(), passed));
                let spec_dt_name = self.specialize_dispatch_table(&request, active_stack)?;
                self.record(|| Event::DispatchTable(request, spec_dt_name));
                sargs.extend(handler_args);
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

                let tramp_name = self.thread_trampoline(thunk_fn, &cap_params, loc, active_stack)?;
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
                            callee: Callee::Local(k_fn.to_string()),
                            type_args: Vec::new(),
                            ghost_args: Vec::new(),
                            args: all_k_args,
                        },
                        Some(Type::I64),
                        loc.clone(),
                    ));
                }

                let (cap_is_copy_scalar, fields) = self.thread_env(&cap_params);
                let env_struct_ref = thread_env_ref(thunk_fn);
                let env_struct_ty = Type::Struct(env_struct_ref, Vec::new());
                let env_ptr_ty = Type::Ptr(Box::new(env_struct_ty.clone()));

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
                self.unit.views.count += 1;
                let ep_name = format!("__pack_ep_{}", self.unit.views.count);
                let rc_name = format!("__pack_rc_{}", self.unit.views.count);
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
                        callee: Callee::Local(k_fn.to_string()),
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
                                callee: Callee::Local(hb.lifted_fn_name.to_string()),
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
                let pred2 = resolve_ip_sizeof(&pred.subst_types(tenv), &|ty| layout.type_size(ty))?;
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

    /// What a thread closure's captures become in the struct that carries them to its thread, and
    /// which of them are copied there although it borrows them.
    fn thread_env(&self, cap_params: &[KParam]) -> (Vec<bool>, Vec<KField>) {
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
        (cap_is_copy_scalar, fields)
    }

    /// The C function that runs a closure on another thread: it takes the closure's captures out
    /// of the struct it is passed a pointer to, frees that, and calls `thunk_fn`. There is one for
    /// each closure, named after it.
    fn thread_trampoline(
        &mut self,
        thunk_fn: Name,
        cap_params: &[KParam],
        loc: &Loc,
        active_stack: &[Rc<ActiveFrame>],
    ) -> Result<Name, String> {
        self.record(|| Event::Thread { thunk: thunk_fn, captures: cap_params.to_vec(), loc: loc.clone() });
        if self.spec_fn_may_abort_map.get(&thunk_fn).is_some_and(|s| !s.is_empty()) {
            return Err(format!(
                "bedrock [specialize]: {}: `closure-pack-cfn` thunk `{}` cannot perform `#:abort` effects across thread boundary",
                loc, thunk_fn
            ));
        }
        let tramp_name = Name::new(&format!("__bedrock_thread_tramp_{thunk_fn}"));
        if !self.used_names.insert(tramp_name) {
            return Ok(tramp_name);
        }
        let u8_ptr_ty = Type::Ptr(Box::new(Type::U8));
        let body = if cap_params.is_empty() {
            Expr::new(
                ExprKind::Call {
                    callee: Callee::Local(thunk_fn.to_string()),
                    type_args: Vec::new(),
                    ghost_args: Vec::new(),
                    args: Vec::new(),
                },
                Some(Type::Unit),
                loc.clone(),
            )
        } else {
            self.unpack_thread_env(thunk_fn, cap_params, loc, active_stack)?
        };
        self.spec_fn_may_abort_map.insert(tramp_name, AbortSet::default());
        self.spec_effects.push((tramp_name, Effects::of(&body)));
        if self.keeps_fns() {
            self.spec_fns.push(SpecFn {
                name: tramp_name.to_string(),
                is_export: false,
                is_lifted_callable: true,
                params: vec![KParam {
                    name: "__raw_env".into(),
                    mode: Mode::Owned,
                    ty: u8_ptr_ty,
                    scoped_to: None,
                }],
                ret_ty: Type::Unit,
                abort_effects: Vec::new(),
                body: body.into(),
                loc: loc.clone(),
                attrs: FnAttrs::default(),
                requires: Vec::new(),
                digest: None,
            });
        }
        Ok(tramp_name)
    }

    /// The body of the trampoline of a closure that captures something. Declares the struct for it.
    fn unpack_thread_env(
        &mut self,
        thunk_fn: Name,
        cap_params: &[KParam],
        loc: &Loc,
        active_stack: &[Rc<ActiveFrame>],
    ) -> Result<Expr, String> {
        let (cap_is_copy_scalar, fields) = self.thread_env(cap_params);
        let u8_ptr_ty = Type::Ptr(Box::new(Type::U8));
        let env_struct_ref = thread_env_ref(thunk_fn);
        let env_struct_ty = Type::Struct(env_struct_ref, Vec::new());
        let env_ptr_ty = Type::Ptr(Box::new(env_struct_ty.clone()));
        let env_decl = DStruct {
            name: env_struct_ref.name.to_string(),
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
        self.struct_by_name.insert(env_struct_ref.name.to_string(), env_struct_ref);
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
                callee: Callee::Local(thunk_fn.to_string()),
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
        Ok(Expr::new(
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
        ))
    }

    fn ensure_actor_compiled(&mut self, akey: &KRef) -> Result<(), String> {
        let Some(actor) = self.actor_by_ref.get(akey).cloned() else {
            return Ok(());
        };
        self.record(|| Event::Actor(*akey));
        if self.used_actors.contains_key(akey) {
            return Ok(());
        }
        let adecl = actor.decl;
        self.used_actors.insert(*akey, adecl.clone());
        self.register_concrete_type(&Type::Struct(*akey, Vec::new()), &[])?;
        let disambiguate = self.actor_name_counts.get(&adecl.name).copied().unwrap_or(0) > 1;
        for (number, h) in adecl.handlers.iter().enumerate() {
            let hname = Name::new(&actor_handler_name(akey, &h.msg_name, disambiguate));
            self.used_names.insert(hname);
            self.run_unit(hname, UnitId::Handler(*akey, number), &[], |sp| {
                sp.specialize_handler(hname, akey, &actor, number)
            })?;
        }
        Ok(())
    }

    fn specialize_handler(
        &mut self,
        name: Name,
        akey: &KRef,
        actor: &ActorDecl<'a>,
        number: usize,
    ) -> Result<SpecFn, String> {
        let h = &actor.decl.handlers[number];
        let self_param = KParam {
            name: "self".into(),
            mode: Mode::Mut,
            ty: Type::Struct(*akey, Vec::new()),
            scoped_to: None,
        };
        let params: Vec<KParam> = std::iter::once(self_param).chain(h.params.iter().cloned()).collect();
        let obl_name = format!("{}.{}", actor.decl.name, h.msg_name);
        let body = actor.bodies[number];
        let body = self.specialize_entry(actor.module, &obl_name, &name, &params, &h.ret_ty, body)?;
        Ok(SpecFn {
            name: name.to_string(),
            is_export: false,
            is_lifted_callable: false,
            params,
            ret_ty: h.ret_ty.clone(),
            abort_effects: Vec::new(),
            body: body.into(),
            loc: h.loc.clone(),
            attrs: FnAttrs {
                no_suspend: h.no_suspend,
                ..FnAttrs::default()
            },
            requires: Vec::new(),
            digest: None,
        })
    }

    /// The body of a C export, actor handler or test, which nothing is passed to but values.
    fn specialize_entry(
        &mut self,
        cur_mod: &str,
        obl_name: &str,
        name: &str,
        params: &[KParam],
        ret_ty: &Type,
        body: Body<'a>,
    ) -> Result<Expr, String> {
        self.collect_deferred_for(KRef::qualified(cur_mod, obl_name), &[], &[], name)?;
        for p in params {
            self.register_concrete_type(&p.ty, &[])?;
        }
        self.register_concrete_type(ret_ty, &[])?;
        let venv: ScopeMap<KParam> = params.iter().map(|p| (p.name.clone(), p.clone())).collect();
        self.specialize_expr(
            body.get()?,
            cur_mod,
            &HashMap::new(),
            &venv,
            &ScopeMap::new(),
            &BTreeMap::new(),
            &[],
            &AbortSet::default(),
        )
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
        let view = self.fn_by_ref.get(&fkey).copied().ok_or_else(|| {
            format!("bedrock [specialize]: {}: unresolved view `{}`", loc, callee.name)
        })?;
        let FnDecl { module: view_mod, decl: vdecl, body: vbody } = view;
        let Some((in_params_slice, _out_params_slice, _no_suspend)) = vdecl.view_sig() else {
            return Err(format!(
                "bedrock [specialize]: {}: `{}` is not a `define-view`",
                loc, vdecl.name
            ));
        };
        let in_params = in_params_slice.to_vec();
        let vbody = vbody.get()?;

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
            let types: Vec<Type> = vdecl.forall.iter().map(|tv| view_tenv[tv].clone()).collect();
            self.collect_deferred_for(KRef::qualified(view_mod, &vdecl.name), &vdecl.forall, &types, &vdecl.name)?;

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
            self.unit.views.count += 1;
            let vid = self.unit.views.count;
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

            let has_ret = expr_has_return(vbody);
            let ret_lbl = if has_ret {
                Some(format!("__vw_int_{}ret", prefix))
            } else {
                None
            };
            let mut loop_seq: usize = 0;
            let mut prefixed_vbody = alpha_prefix_view_expr(
                vbody,
                &prefix,
                &param_ren,
                &HashMap::new(),
                Some((None, ret_lbl.as_deref())),
                &mut loop_seq,
            );
            if let Some(rl) = ret_lbl {
                let vty = vbody.ty.clone();
                let vloc = vbody.loc.clone();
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
            if !self.unit.views.active.insert(fkey.clone()) {
                return Err(format!(
                    "bedrock [specialize]: {}: recursive `define-view` `{}` is not supported",
                    loc, vdecl.name
                ));
            }
            let yield_marker = format!("__yield_{}", vid);
            self.unit.views.yield_stack.push(yield_marker.clone());
            let sv_res = self.specialize_expr(
                &prefixed_vbody,
                view_mod,
                &view_tenv,
                &view_venv,
                &view_fenv,
                call_env,
                active_stack,
                &inner_aretags,
            );
            self.unit.views.yield_stack.pop();
            self.unit.views.active.remove(&fkey);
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
        ExprKind::Assert(pred) => ExprKind::Assert(rename_vars_in_ip(pred, ren)),
        ExprKind::Int(_)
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
            val: Box::new(alpha_prefix_view_expr(
                val, prefix, ren, lbl_ren, view_ctrl, loop_seq,
            )),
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

fn has_handler(e: &Expr) -> bool {
    let mut found = matches!(e.kind, ExprKind::Handle { .. });
    e.for_each_child(&mut |child| found = found || has_handler(child));
    found
}

fn prune_dead_abort_clauses(e: Expr, aborts: &LocalFnAborts<'_>) -> Expr {
    let ty = e.ty.clone();
    let loc = e.loc.clone();
    let kind = match e.kind {
        ExprKind::Handle { body, clauses } => {
            let b2 = prune_dead_abort_clauses(*body, aborts);
            let raised = aborts.of(&Effects::of(&b2));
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
        ExprKind::TlsSet { global_ref, val } => ExprKind::TlsSet {
            global_ref,
            val: Box::new(prune_dead_abort_clauses(*val, aborts)),
        },
        other => other,
    };
    Expr::new(kind, ty, loc)
}

/// How to specialize a program, and to prove what depends on it.
#[derive(Clone, Copy)]
pub struct SpecSettings<'a> {
    pub pointer_size: usize,
    pub checked: bool,
    pub unknown_trap: bool,
    pub proof_cache_dir: Option<&'a Path>,
    pub rlimit: u32,
    pub max_specializations: Option<usize>,
    pub unlimited: bool,
    /// Also cover what is not part of the program but has to be right: the tests of the root
    /// module, and the functions there that nothing calls.
    pub checking: bool,
}

/// The struct that carries the captures of a closure to the thread that runs it.
fn thread_env_ref(thunk_fn: Name) -> KRef {
    KRef::local(&format!("__BedrockThreadEnv_{thunk_fn}"))
}

/// Stands for a closure or handler that only a caller knows. No source can write it.
const UNKNOWN: &str = "<unknown>";

/// Stands for a type that only a caller knows. It is a pointer so that code using it has a layout.
fn unknown_type() -> Type {
    Type::Ptr(Box::new(Type::Var(UNKNOWN.to_string())))
}

/// C exports outside the root module are ordinary call targets. The specializer borrows every
/// declaration, so these are built first. They have no bodies of their own.
fn export_fns(root_mod_path: &str, modules: &[ModuleSource]) -> HashMap<KRef, DFn> {
    let modules = modules.iter().map(|m| m.decls()).filter(|art| art.mod_path != root_mod_path);
    modules
        .flat_map(|art| art.exports_c.iter().map(move |ex| (art, ex)))
        .map(|(art, ex)| {
            let decl = DFn {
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
                body: Expr::new(ExprKind::Unit, Some(ex.ret_ty.clone()), ex.loc.clone()),
                loc: ex.loc.clone(),
                derived_for: None,
            };
            (KRef::qualified(&art.mod_path, &ex.name), decl)
        })
        .collect()
}

impl<'a> Specializer<'a> {
    fn new(
        root_mod_path: &str,
        modules: &[ModuleSource<'a>],
        export_fns: &'a HashMap<KRef, DFn>,
        settings: &SpecSettings,
    ) -> Self {
        let (max_instances, is_unlimited) = match (settings.max_specializations, settings.unlimited) {
            (_, true) | (Some(0), _) => (None, true),
            (Some(n), false) => (Some(n), false),
            (None, false) => (None, false),
        };
        let mut sp = Specializer {
            ptr_size: settings.pointer_size,
            checked: settings.checked,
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
            actor_name_counts: HashMap::new(),
            used_names: HashSet::new(),
            synth_retag_set: AbortSet::default(),
            spec_memo: HashMap::new(),
            callable_memo: HashMap::new(),
            spec_fn_may_abort_map: HashMap::new(),
            spec_fn_retags_map: HashMap::new(),
            spec_fns: Vec::new(),
            spec_effects: Vec::new(),
            dispatch_table_memo: HashMap::new(),
            spec_dispatch_tables: Vec::new(),
            dispatch_table_entries: HashMap::new(),
            used_consts: HashMap::new(),
            used_globals: HashMap::new(),
            used_imports_c: HashMap::new(),
            used_actors: HashMap::new(),
            registered_types: HashMap::new(),
            drop_fns: HashMap::new(),
            seen_deferred_keys: HashSet::new(),
            collected_deferred_obls: Vec::new(),
            collected_ends: Vec::new(),
            checking: settings.checking,
            reaching_obligations: Some(HashSet::new()),
            max_instances,
            total_limit: None,
            instance_counts: HashMap::new(),
            instance_descs: HashMap::new(),
            total_spec_count: 0,
            unit: UnitState::default(),
            replay: None,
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

        for &source in modules {
            let art = source.decls();
            let mp = &art.mod_path;
            let mut bodies = 0;
            let mut body = |checked| {
                bodies += 1;
                source.body(bodies - 1, checked)
            };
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
                sp.dispatch_table_by_ref.insert(r, (mp, dt));
                sp.dispatch_table_by_name.insert(dt.name.clone(), r);
            }
            for f in &art.fns {
                let r = KRef::qualified(mp, &f.name);
                sp.fn_by_ref.insert(r, FnDecl { module: mp, decl: f, body: body(&f.body) });
                sp.fn_by_name.insert(f.name.clone(), r);
                *sp.plain_name_counts.entry(f.name.clone()).or_insert(0) += 1;
            }
            for ex in &art.exports_c {
                let r = KRef::qualified(mp, &ex.name);
                let body = body(&ex.body);
                if mp == root_mod_path {
                    sp.root_export_c_by_ref.insert(r, ex);
                    sp.root_export_c_by_name.insert(ex.name.clone(), r);
                } else {
                    sp.fn_by_ref.insert(r, FnDecl { module: mp, decl: &export_fns[&r], body });
                    sp.fn_by_name.insert(ex.name.clone(), r);
                    *sp.plain_name_counts.entry(ex.name.clone()).or_insert(0) += 1;
                }
            }
            for im in &art.imports_c {
                let r = KRef::qualified(mp, &im.name);
                sp.impc_by_ref.insert(r, im);
                sp.impc_by_name.insert(im.name.clone(), r);
            }
            for ac in &art.actors {
                let r = KRef::qualified(mp, &ac.name);
                let bodies = ac.handlers.iter().map(|h| body(&h.body)).collect();
                sp.actor_by_ref.insert(r, ActorDecl { module: mp, decl: ac, bodies });
                sp.actor_by_name.insert(ac.name.clone(), r.clone());
                *sp.actor_name_counts.entry(ac.name.clone()).or_insert(0) += 1;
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
                    .entry(KRef::qualified(mp, &obl.fn_name))
                    .or_default()
                    .push(obl);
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
        let mut indirect_callers: Vec<KRef> = Vec::new();
        let mut total_source_sites: usize = 0;
        for (fn_ref, FnDecl { module: cur_mod, decl, body }) in &sp.fn_by_ref {
            let sites = body.call_sites();
            if sites.indirect {
                indirect_callers.push(*fn_ref);
            }
            total_source_sites += sites.count;
            let effect = |r: &KRef| resolve_ref_key(r, Some(cur_mod), &sp.effect_by_ref, &sp.effect_by_name);
            let is_call = |ek: &KRef| sp.effect_by_ref.get(ek).is_some_and(|d| d.kind == EffectKind::Call && !d.is_taint);
            let handled: Vec<HashSet<KRef>> =
                sites.handled.iter().map(|effs| effs.iter().map(effect).collect()).collect();
            let declared = decl.effects.iter().map(effect);
            let performed = sites
                .performs
                .iter()
                .map(|(r, scope)| (effect(r), scope))
                .filter(|(ek, scope)| !handled[**scope].contains(ek))
                .map(|(ek, _)| ek);
            let effs = declared.chain(performed).filter(is_call).collect();
            let callees = sites
                .calls
                .iter()
                .map(|(r, scope)| (resolve_ref_key(r, Some(cur_mod), &sp.fn_by_ref, &sp.fn_by_name), scope))
                .filter(|(callee, _)| sp.fn_by_ref.contains_key(callee))
                .map(|(callee, scope)| (callee, handled[*scope].clone()))
                .collect();
            fn_direct_callees.insert(*fn_ref, callees);
            sp.fn_call_effs_cache.insert(*fn_ref, effs);
        }
        // Also count source call/lambda/handle sites in exports, actors and tests so total_source_sites
        // scales linearly with program size for the runaway-DAG guard.
        for source in modules {
            let art = source.decls();
            let exports = art.exports_c.iter().map(|ex| &ex.body);
            let handlers = art.actors.iter().flat_map(|ac| &ac.handlers).map(|h| &h.body);
            let tests = art.tests.iter().map(|t| &t.body);
            for (i, body) in exports.chain(handlers).chain(tests).enumerate() {
                total_source_sites += source.body(art.fns.len() + i, body).call_sites().count;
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
        if sp.checking && !sp.deferred_by_fn.is_empty() {
            sp.reaching_obligations = sp.reaching_obligations(&fn_direct_callees, indirect_callers);
        }
        sp
    }

    fn reaching_obligations(
        &self,
        direct_callees: &HashMap<KRef, Vec<(KRef, HashSet<KRef>)>>,
        indirect_callers: Vec<KRef>,
    ) -> Option<HashSet<KRef>> {
        let mut callers: HashMap<KRef, Vec<KRef>> = HashMap::new();
        for (caller, callees) in direct_callees {
            for (callee, _) in callees {
                callers.entry(*callee).or_default().push(*caller);
            }
        }
        let mut reaching = HashSet::new();
        let mut work = indirect_callers;
        work.extend(self.deferred_by_fn.keys());
        while let Some(f) = work.pop() {
            if reaching.insert(f) {
                work.extend(callers.get(&f).into_iter().flatten());
            }
        }
        let any_drop = self.struct_by_ref.iter().any(|(r, s)| {
            let module = r.mod_path.as_deref();
            let resolve = |f| resolve_ref_key(f, module, &self.fn_by_ref, &self.fn_by_name);
            s.drop_fn.as_ref().is_some_and(|f| reaching.contains(&resolve(f)))
        });
        (!any_drop).then_some(reaching)
    }

    /// Specialize everything the root module exports or runs, and all that it reaches.
    fn specialize_from(&mut self, root: ModuleSource<'a>) -> Result<(), String> {
        let art = root.decls();
        let root_mod = &art.mod_path;
        // Reserve export-c names first
        for ex in &art.exports_c {
            self.used_names.insert(Name::new(&ex.name));
        }

        // Entrypoint 1: specialize all export-c functions in root artifact
        for (i, ex) in art.exports_c.iter().enumerate() {
            self.specialize_export(
                root_mod,
                ex,
                UnitId::Export(KRef::qualified(root_mod, &ex.name)),
                root.body(art.fns.len() + i, &ex.body),
            )?;
        }

        // Entrypoint 2: compile actors declared in root artifact
        for ac in &art.actors {
            self.ensure_actor_compiled(&KRef::qualified(root_mod, &ac.name))?;
        }

        // Entrypoint 3: when checking, the tests in root artifact, as if they were C exports
        let tests = if self.checking { &art.tests[..] } else { &[] };
        for (i, t) in tests.iter().enumerate() {
            let export = DExportC {
                name: t.unit_name(),
                params: t.prop_param.iter().cloned().collect(),
                ret_ty: t.body.ty_ref().clone(),
                body: test_signature(t).body,
                loc: t.loc.clone(),
                attrs: FnAttrs::default(),
            };
            self.specialize_export(
                root_mod,
                &export,
                UnitId::Test(KRef::qualified(root_mod, &export.name)),
                root.body(first_test_body(art) + i, &t.body),
            )?;
        }

        // Discharge deferred sizeof obligations on root constants and globals even if unreferenced.
        for c in &art.consts {
            let obl_name = format!("const:{}", c.name);
            self.collect_deferred_for(KRef::qualified(root_mod, &obl_name), &[], &[], &obl_name)?;
        }
        for g in &art.globals {
            let obl_name = format!("global:{}", g.name);
            self.collect_deferred_for(KRef::qualified(root_mod, &obl_name), &[], &[], &obl_name)?;
        }

        // Entrypoint 4: when checking, functions in root artifact that nothing so far has reached
        if self.checking {
            for f in &art.fns {
                self.specialize_alone(KRef::qualified(root_mod, &f.name), f)?;
            }
            return Ok(());
        }

        // Otherwise discharge target-dependent deferred sizeof obligations on any non-generic
        // `define-fn` in root artifact not already reached from an export/actor
        let reached: HashSet<KRef> = self.seen_deferred_keys.iter().map(|(owner, _)| *owner).collect();
        for f in &art.fns {
            let owner = KRef::qualified(root_mod, &f.name);
            if f.forall.is_empty() && !reached.contains(&owner) {
                self.collect_deferred_for(owner, &[], &[], &f.name)?;
            }
        }
        Ok(())
    }

    /// Specialize a function that nothing calls, if that can find obligations to prove. They
    /// depend on types alone, so what it gets for closures and handlers can be a mere name.
    /// Does nothing for a generic function, whose types only a caller knows.
    fn specialize_alone(&mut self, target: KRef, f: &DFn) -> Result<(), String> {
        let is_generic = match f.view_sig() {
            // One is the type of whatever the caller does with the view.
            Some(_) => f.forall.len() > 1,
            None => !f.forall.is_empty(),
        };
        let can_find = self.reaching_obligations.as_ref().is_none_or(|fns| fns.contains(&target));
        if is_generic || !can_find || self.instance_counts.contains_key(&target) {
            return Ok(());
        }
        let unknown = Name::new(UNKNOWN);
        let is_closure = |p: &&KParam| matches!(p.ty, Type::Fn(..));
        let closures = f.params.iter().filter(is_closure);
        let closures = closures.map(|p| (p.name.clone(), unknown, Vec::new())).collect();
        let mut effects: Vec<KRef> = self.fn_call_effs_cache[&target].iter().copied().collect();
        effects.sort();
        let passed = PassedHandlers {
            sharing: vec![Vec::new(); effects.len()],
            handlers: effects.into_iter().map(|eff| (eff, unknown)).collect(),
            slots: Vec::new(),
        };
        let types = vec![unknown_type(); f.forall.len()];
        self.instantiate(&Arc::new(Request::new(target, types, closures, passed)), &[])?;
        Ok(())
    }

    /// Specialize a C export or test of the root module. Its own body may be missing; `body` has it.
    fn specialize_export(
        &mut self,
        root_mod: &str,
        ex: &DExportC,
        unit: UnitId,
        body: Body<'a>,
    ) -> Result<(), String> {
        self.run_unit(Name::new(&ex.name), unit, &[], |sp| {
            let body = sp.specialize_entry(root_mod, &ex.name, &ex.name, &ex.params, &ex.ret_ty, body)?;
            Ok(SpecFn {
                name: ex.name.clone(),
                is_export: true,
                is_lifted_callable: false,
                params: ex.params.clone(),
                ret_ty: ex.ret_ty.clone(),
                abort_effects: Vec::new(),
                body: body.into(),
                loc: ex.loc.clone(),
                attrs: ex.attrs.clone(),
                requires: Vec::new(),
                digest: None,
            })
        })?;
        Ok(())
    }

    /// Abort effects of each function, through everything it calls. Fails if a C export or test of
    /// the root module does not handle one of its own, or if a `with-epoch` block can reach
    /// `Suspend`, even through specialized `#:call` handlers or closures.
    fn check_effects(&mut self, root: &ModuleArtifact) -> Result<FnAborts, String> {
        let mut effects = std::mem::take(&mut self.spec_effects);
        let tables = self.dispatch_table_entries.clone();
        let aborts = FnAborts::new(self.abort_ids.take(), tables.clone(), &effects);
        for dt in &self.spec_dispatch_tables {
            for entry in &dt.entries {
                let raised = aborts.of_fn(Name::new(entry));
                if !raised.is_empty() {
                    let ab_names: Vec<&str> = raised.iter().map(|a| a.name.as_str()).collect();
                    return Err(format!(
                        "bedrock [specialize]: dispatch table `{}` entry `{}` can raise abort effect(s) ({}), which dispatch calls do not support; handle the abort inside the entry or handler",
                        dt.name,
                        entry,
                        ab_names.join(", ")
                    ));
                }
            }
        }
        let exports = root.exports_c.iter().map(|ex| ("export-c", &ex.name, ex.name.clone(), &ex.loc));
        let tests = root.tests.iter().filter(|_| self.checking);
        let tests = tests.map(|t| ("define-test", &t.name, t.unit_name(), &t.loc));
        for (form, name, unit, loc) in exports.chain(tests) {
            if !aborts.of_fn(Name::new(&unit)).is_empty() {
                return Err(format!(
                    "bedrock [specialize]: {loc}: {form} `{name}` has unhandled abort effect(s)"
                ));
            }
        }
        for (_, effects) in &mut effects {
            *effects = aborts.prune(std::mem::take(effects));
        }
        effects.sort_by_key(|(name, _)| *name);
        let suspends = Suspends::new(&self.used_imports_c, tables, &effects);
        for (name, effects) in &effects {
            suspends.check_barriers(*name, effects)?;
        }
        let mut drop_fns: Vec<_> = self.drop_fns.iter().collect();
        drop_fns.sort_by_key(|(_, name)| **name);
        for ((struct_ref, _), name) in drop_fns {
            if let Some(chain) = suspends.chain_of(*name) {
                let s = &self.struct_by_ref[struct_ref];
                return Err(format!(
                    "bedrock [specialize]: {}: #:drop function `{name}` for struct `{}` may reach Suspend (via {chain})",
                    s.loc, s.name
                ));
            }
        }
        Ok(aborts)
    }

    /// The program, once it has passed every check.
    fn finish(self, root: &ModuleArtifact, aborts: &FnAborts, audits: Vec<AuditEntry>) -> SpecProg {
        let sync_aborts = aborts.sync_view();
        let total = self.spec_fns.len();
        let chunk_len = (total / 16).clamp(64, 512);
        let mut iter = self.spec_fns.into_iter();
        let mut chunks: Vec<std::sync::Mutex<Vec<SpecFn>>> = Vec::new();
        loop {
            let chunk: Vec<SpecFn> = iter.by_ref().take(chunk_len).collect();
            if chunk.is_empty() {
                break;
            }
            chunks.push(std::sync::Mutex::new(chunk));
        }
        let finished = crate::parallel::in_parallel(&chunks, |slot| {
            let chunk = std::mem::take(&mut *slot.lock().unwrap());
            let local_aborts = sync_aborts.local();
            chunk
                .into_iter()
                .map(|mut f| {
                    f.abort_effects = local_aborts.of_fn(Name::new(&f.name));
                    f.abort_effects.sort_by_key(ref_sort_key);
                    let has_handler = f.body.has_handler();
                    if has_handler {
                        f.body =
                            prune_dead_abort_clauses(f.body.into_expr(), &local_aborts).into();
                    }
                    // Those of functions that raise nothing and are left as they are stay valid.
                    match f.digest {
                        Some(_) if has_handler => f.set_digest(),
                        Some(unfinished) if !f.abort_effects.is_empty() => {
                            let effects = encode(&f.abort_effects);
                            f.digest = Some(digest(&[&unfinished[..], &effects].concat()));
                        }
                        _ => {}
                    }
                    f
                })
                .collect::<Vec<_>>()
        });
        let mut fns: Vec<SpecFn> = Vec::with_capacity(total);
        for part in finished {
            fns.extend(part);
        }
        fns.sort_by(|a, b| a.name.cmp(&b.name));
        let mut imports_c: Vec<DImportC> = self.used_imports_c.into_values().collect();
        imports_c.sort_by(|a, b| a.c_name.cmp(&b.c_name));
        let mut actors: Vec<DActor> = self.used_actors.into_values().collect();
        actors.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.loc.file.cmp(&b.loc.file))
                .then_with(|| a.loc.line.cmp(&b.loc.line))
        });
        SpecProg {
            structs: self.struct_by_ref,
            unions: self.union_by_ref,
            consts: self.used_consts,
            globals: self.used_globals,
            dispatch_tables: self.spec_dispatch_tables,
            imports_c,
            fns,
            exports_c: root.exports_c.clone(),
            actors,
            audits,
            effects: self.effect_by_ref,
            drop_fns: self.drop_fns,
        }
    }

    /// Prove the deferred obligations of every instance. Also returns the solver's version, if
    /// it was used.
    fn discharge_deferred(
        &mut self,
        settings: &SpecSettings,
    ) -> Result<(Vec<AuditEntry>, SmtStats, String), String> {
        if self.collected_deferred_obls.is_empty() {
            return Ok(Default::default());
        }
        discharge_obligations(
            &mut self.collected_deferred_obls,
            settings.proof_cache_dir,
            settings.unknown_trap,
            if settings.rlimit == 0 { 5_000_000 } else { settings.rlimit },
        )
    }
}

/// Everything to list in an audit report, without repeats, and the solver to name there.
/// `trapped` and `solver`, which may be empty, are about the obligations left to specialization.
fn audited<'a>(
    root: &ModuleArtifact,
    modules: impl IntoIterator<Item = &'a ModuleArtifact> + Clone,
    trapped: Vec<AuditEntry>,
    solver: String,
) -> (Vec<AuditEntry>, String) {
    let of_modules = modules.clone().into_iter().flat_map(|m| &m.audits).cloned();
    let mut audits: Vec<AuditEntry> = of_modules.chain(trapped).collect();
    let mut seen = HashSet::new();
    audits.retain(|a| seen.insert((a.kind.clone(), a.detail.clone(), a.loc.clone())));
    let real_version = |v: &String| !v.is_empty() && !is_unused_solver(v);
    let non_empty = |v: &String| !v.is_empty();
    let solver = Some(&solver)
        .filter(|v| real_version(v))
        .or_else(|| root.solver_version.as_ref().filter(|v| real_version(v)))
        .or_else(|| {
            modules
                .clone()
                .into_iter()
                .find_map(|m| m.solver_version.as_ref().filter(|v| real_version(v)))
        })
        .or_else(|| Some(&solver).filter(|v| non_empty(v)))
        .or_else(|| root.solver_version.as_ref().filter(|v| non_empty(v)))
        .or_else(|| {
            modules
                .into_iter()
                .find_map(|m| m.solver_version.as_ref().filter(|v| non_empty(v)))
        })
        .cloned()
        .unwrap_or_else(|| "z3".into());
    (audits, solver)
}

pub fn specialize_program(
    root_mod_path: &str,
    all_arts: &[ModuleArtifact],
    settings: &SpecSettings,
) -> Result<(SpecProg, SmtStats, String, Vec<Obligation>), String> {
    let root_art = all_arts
        .iter()
        .find(|a| a.mod_path == root_mod_path)
        .or_else(|| all_arts.last())
        .ok_or_else(|| "bedrock [specialize]: no modules loaded".to_string())?;
    let modules: Vec<ModuleSource> = all_arts.iter().map(ModuleSource::Checked).collect();
    let export_fns = export_fns(&root_art.mod_path, &modules);
    let mut sp = Specializer::new(&root_art.mod_path, &modules, &export_fns, settings);
    sp.specialize_from(ModuleSource::Checked(root_art))?;
    let aborts = sp.check_effects(root_art)?;

    // Discharge deferred sizeof obligations via SMT
    let (trapped_audits, def_stats, solver) = sp.discharge_deferred(settings)?;
    let (audits, solver_ver) = audited(root_art, all_arts, trapped_audits, solver);
    let trapped_deferred: Vec<Obligation> = std::mem::take(&mut sp.collected_deferred_obls)
        .into_iter()
        .filter(|o| o.outcome == ObligationOutcome::Trapped)
        .collect();
    Ok((sp.finish(root_art, &aborts, audits), def_stats, solver_ver, trapped_deferred))
}
