//! Multi-pass Lowering from Specialized Kernel (`SpecProg`) to typed Core IR (`CoreProg`).
//!
//! Faithfully ports `bedrock/compiler/lower.rkt` to Rust:
//!   - Abort tag layout (0 aborts -> direct, 1 abort -> `i1`, >= 2 aborts -> `i32`)
//!   - Aggregate return via explicit `__sret` out-pointer parameter (never forwarded to
//!     `import-c` or aborting calls)
//!   - Abort payload slot (`__apayload`) when any abort effect carries non-zero payload
//!   - Structured effect lowering (`Handle` via 1-shot `Loop` + per-path live-var
//!     reconciliation; escaping aborts via tagged `Return`)
//!   - Ownership-aware LIFO drops (`#:drop` structs, `Box`, `Shared` atomic RC dec + free,
//!     automatic EBR drop for `(AtomicPtr (Shared T))`, tagged unions with `LoadRange`,
//!     fixed arrays, nested structs), non-re-entrant `Defer`, `WithArena`, `WithEpoch`,
//!     staged drops on multi-arg evaluations (excluding `epoch-load`), and borrowed temp drops
//!   - Safe `ScopedSlot` (`llvm.lifetime.start`/`end`) guarded by `scope_safe`
//!   - Pointer arithmetic separation (`PtrAdd` wrapping vs proved/checked `ElemAddr`)
//!   - Sound `Assume` lowering (`lower_pure_ip` / `lower_pure_ix`) and lexical facts (`LFacts`)
//!   - Full `--checked` and `--unknown=trap` (`opts.trapped_obls`) runtime trap guards
//!   - Complete primitive, SIMD, atomic, arena, epoch, and actor lowering
//!   - Post-lowering fixed-point `annotate_core_memory_attrs`, `annotate_core_nocapture`,
//!     `verify_core_prog`, and `check_target_feature_abi`.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use crate::kernel::ast::*;
use crate::kernel::core_ir::*;
use crate::kernel::layout::{align_up, LayoutEnv};
use crate::kernel::specialize::{mangle_drop_fn_name, SpecFn, SpecProg};
use crate::sexpr::Loc;
use crate::sha256::sha256_hex;
use crate::target::BuildTarget;

// ============================================================================
// Public Options & Entrypoint Signature
// ============================================================================

#[derive(Clone, Debug)]
pub struct LowerOptions {
    pub checked: bool,
    pub static_cpu_features: Option<u64>,
    pub possible_cpu_features: Option<u64>,
    pub trapped_obls: Vec<Obligation>,
}

impl Default for LowerOptions {
    fn default() -> Self {
        Self {
            checked: false,
            static_cpu_features: None,
            possible_cpu_features: None,
            trapped_obls: Vec::new(),
        }
    }
}

// ============================================================================
// Internal Data Structures
// ============================================================================

type LocKey = (String, u32, u32);

#[derive(Clone, Debug)]
struct FnAbi {
    #[allow(dead_code)]
    name: String,
    #[allow(dead_code)]
    is_export: bool,
    k_params: Vec<KParam>,
    c_params: Vec<(String, CoreType)>,
    ret_type: Type,
    sret: bool,
    aborts: Vec<KRef>,
    tag_ty: Option<CoreType>,
    ret_types: Vec<CoreType>,
    apayload: bool,
    apayload_size: usize,
    apayload_align: usize,
}

#[derive(Clone, Debug)]
struct AbortLayout {
    size: usize,
    align: usize,
    /// `(param_ty, offset, size, align)`
    fields: Vec<(Type, usize, usize, usize)>,
}

#[derive(Clone, Debug)]
struct VarInfo {
    core_name: String,
    mode: Mode,
    ty: Type,
    in_slot: bool,
    core_ty: CoreType,
}

type VarEnv = HashMap<String, VarInfo>;

/// Cleanup entries on the per-scope cleanup stack (outermost at index 0, innermost at end;
/// executed in reverse order for LIFO semantics).
#[derive(Clone, Debug)]
enum Cleanup<'a> {
    DropVar {
        var_core_name: String,
        ty: Type,
        in_slot: bool,
        loc: Loc,
    },
    Defer {
        expr: &'a Expr,
        env: VarEnv,
        loc: Loc,
    },
    DropValue {
        val: CoreExpr,
        ty: Type,
        loc: Loc,
    },
    DropAtAddr {
        addr: CoreExpr,
        ty: Type,
        align: usize,
        loc: Loc,
    },
    ArenaDestroy {
        arena_core_name: String,
        loc: Loc,
    },
    EpochExit {
        loc: Loc,
    },
}

#[derive(Clone, Debug)]
struct ActiveHandler {
    eff_set: HashSet<KRef>,
    scope_depth: usize,
    entry_live: BTreeSet<String>,
    edges_id: usize,
    payload_slot: Option<CoreExpr>,
}

#[derive(Clone, Debug)]
struct ActiveLoop {
    depth: usize,
    #[allow(dead_code)]
    scope_depth: usize,
    #[allow(dead_code)]
    carry_abort: bool,
    break_val_tys: Vec<CoreType>,
}

#[derive(Clone, Debug)]
struct UserLoop {
    label: Option<String>,
    core_lbl: String,
    scope_depth: usize,
    carry_abort: bool,
    res_tys: Vec<CoreType>,
    has_ptr_binding: bool,
    agg_slots: Vec<Option<(String, usize, usize)>>,
}

/// Lexical arithmetic & nonzero facts keyed by unique Core IR SSA name (NEVER `in_slot` vars).
#[derive(Clone, Debug, Default)]
struct LFacts {
    nonzero: HashSet<String>,
    lt_upper: HashSet<String>,
    ge_pairs: HashSet<(String, String)>,
}

impl LFacts {
    fn empty() -> Self {
        Self::default()
    }
}

#[derive(Clone, Debug)]
struct LState<'a> {
    cleanups: Vec<Cleanup<'a>>,
    live_vars: BTreeSet<String>,
    /// Enclosing handlers, innermost FIRST (index 0).
    handlers: Vec<ActiveHandler>,
    loop_ctx: Option<ActiveLoop>,
    /// Enclosing user loops, innermost FIRST (index 0).
    user_loops: Vec<UserLoop>,
    facts: LFacts,
}

impl<'a> LState<'a> {
    fn empty() -> Self {
        Self {
            cleanups: Vec::new(),
            live_vars: BTreeSet::new(),
            handlers: Vec::new(),
            loop_ctx: None,
            user_loops: Vec::new(),
            facts: LFacts::empty(),
        }
    }
}

type Cont<'a> =
    Box<dyn FnOnce(&mut LowerCtx<'a>, CoreExpr, LState<'a>) -> Result<CoreExpr, String> + 'a>;
type AddrCont<'a> = Box<
    dyn FnOnce(&mut LowerCtx<'a>, CoreExpr, LState<'a>, Vec<Cleanup<'a>>) -> Result<CoreExpr, String>
        + 'a,
>;
type ListCont<'a> =
    Box<dyn FnOnce(&mut LowerCtx<'a>, Vec<CoreExpr>, LState<'a>) -> Result<CoreExpr, String> + 'a>;
type CallArgsCont<'a> = Box<
    dyn FnOnce(
            &mut LowerCtx<'a>,
            Vec<CoreExpr>,
            LState<'a>,
            Vec<Cleanup<'a>>,
        ) -> Result<CoreExpr, String>
        + 'a,
>;
type BindCont<'a> =
    Box<dyn FnOnce(&mut LowerCtx<'a>, VarEnv, LState<'a>) -> Result<CoreExpr, String> + 'a>;
type PayloadWriter<'a> =
    Box<dyn FnOnce(&mut LowerCtx<'a>, CoreExpr) -> Result<CoreExpr, String> + 'a>;

// ============================================================================
// Type Conversion & Core IR Construction Helpers
// ============================================================================

fn type_to_core_scalar(ty: &Type) -> Result<CoreType, String> {
    match ty {
        Type::Int(8, _) => Ok(CoreType::I8),
        Type::Int(16, _) => Ok(CoreType::I16),
        Type::Int(32, _) => Ok(CoreType::I32),
        Type::Int(64, _) => Ok(CoreType::I64),
        Type::Bool => Ok(CoreType::I1),
        Type::F64 => Ok(CoreType::F64),
        Type::Ptr(_)
        | Type::Box(_)
        | Type::Shared(_)
        | Type::Arena(_)
        | Type::In(_, _)
        | Type::Actor(_)
        | Type::Slice(_, _) => Ok(CoreType::Ptr),
        Type::Simd(elem, lanes) => CoreType::make_vec(type_to_core_scalar(elem)?, *lanes),
        Type::Unit | Type::Never => Ok(CoreType::Void),
        _ => Err(format!("bedrock [lower]: not a scalar type: {}", ty)),
    }
}

fn param_to_core_type(mode: Mode, ty: &Type) -> Result<CoreType, String> {
    if matches!(mode, Mode::Ref | Mode::Mut) || ty.is_aggregate() {
        Ok(CoreType::Ptr)
    } else if matches!(ty, Type::Unit | Type::Never) {
        Ok(CoreType::I8)
    } else {
        type_to_core_scalar(ty)
    }
}

fn expr_result_core_tys(ty: &Type) -> Result<Vec<CoreType>, String> {
    if matches!(ty, Type::Unit | Type::Never) {
        Ok(Vec::new())
    } else if ty.is_aggregate() {
        Ok(vec![CoreType::Ptr])
    } else {
        Ok(vec![type_to_core_scalar(ty)?])
    }
}

fn expr_result_core_ty(ty: &Type) -> Result<CoreType, String> {
    let ts = expr_result_core_tys(ty)?;
    Ok(ts.first().copied().unwrap_or(CoreType::Void))
}

fn int_core_ty(w: u32) -> Option<CoreType> {
    match w {
        8 => Some(CoreType::I8),
        16 => Some(CoreType::I16),
        32 => Some(CoreType::I32),
        64 => Some(CoreType::I64),
        _ => None,
    }
}

fn int_core_ty_or_i64(w: u32) -> CoreType {
    int_core_ty(w).unwrap_or(CoreType::I64)
}

fn simd_elem_bytes(ty: &Type) -> usize {
    match ty {
        Type::Int(w, _) => (*w / 8) as usize,
        Type::F64 => 8,
        Type::Bool => 1,
        _ => 1,
    }
}

fn all_ones_int(w: u32) -> i128 {
    if w == 1 {
        1
    } else {
        -1
    }
}

fn signed_min_int(w: u32) -> i128 {
    -(1i128 << (w - 1))
}

fn norm_int_lit(w: u32, signed: bool, val: i128) -> i128 {
    let mask = (1u128 << w) - 1;
    let u = (val as u128) & mask;
    if signed {
        let sb = 1u128 << (w - 1);
        if u >= sb {
            (u as i128) - (1i128 << w)
        } else {
            u as i128
        }
    } else {
        u as i128
    }
}

fn var_atom(name: impl Into<String>, ty: CoreType) -> CoreExpr {
    CoreExpr::Atom(CoreAtom::Var(name.into(), ty))
}

fn int_atom(val: i128, ty: CoreType) -> CoreExpr {
    CoreExpr::Atom(CoreAtom::Int(val, ty))
}

fn undef_atom(ty: CoreType) -> CoreExpr {
    CoreExpr::Atom(CoreAtom::Poison(ty))
}

fn empty_begin(loc: Loc) -> CoreExpr {
    CoreExpr::Begin {
        exprs: Vec::new(),
        loc,
    }
}

fn is_empty_begin(e: &CoreExpr) -> bool {
    matches!(e, CoreExpr::Begin { exprs, .. } if exprs.is_empty())
}

fn is_atom(e: &CoreExpr) -> bool {
    matches!(e, CoreExpr::Atom(_))
}

fn is_same_ptr_atom(a: &CoreExpr, b: &CoreExpr) -> bool {
    matches!(
        (a, b),
        (
            CoreExpr::Atom(CoreAtom::Var(na, CoreType::Ptr)),
            CoreExpr::Atom(CoreAtom::Var(nb, CoreType::Ptr))
        ) if na == nb
    )
}

fn c_seq(exprs: Vec<CoreExpr>, loc: Loc) -> CoreExpr {
    let mut flat = Vec::with_capacity(exprs.len());
    for e in exprs {
        match e {
            CoreExpr::Begin { exprs: sub, .. } => flat.extend(sub),
            other => flat.push(other),
        }
    }
    match flat.len() {
        0 => empty_begin(loc),
        1 => flat.pop().unwrap(),
        _ => CoreExpr::Begin { exprs: flat, loc },
    }
}

fn guard_unless_trap(cond: CoreExpr, msg: impl Into<String>, body_ce: CoreExpr, loc: Loc) -> CoreExpr {
    c_seq(
        vec![
            CoreExpr::If {
                cond: Box::new(cond),
                then_br: Box::new(empty_begin(loc.clone())),
                else_br: Box::new(CoreExpr::Trap {
                    msg: msg.into(),
                    loc: loc.clone(),
                }),
                tys: Vec::new(),
                loc: loc.clone(),
            },
            body_ce,
        ],
        loc,
    )
}

fn guard_if_trap(cond: CoreExpr, msg: impl Into<String>, body_ce: CoreExpr, loc: Loc) -> CoreExpr {
    c_seq(
        vec![
            CoreExpr::If {
                cond: Box::new(cond),
                then_br: Box::new(CoreExpr::Trap {
                    msg: msg.into(),
                    loc: loc.clone(),
                }),
                else_br: Box::new(empty_begin(loc.clone())),
                tys: Vec::new(),
                loc: loc.clone(),
            },
            body_ce,
        ],
        loc,
    )
}

fn inbounds_off(base: CoreExpr, off: usize, loc: Loc) -> CoreExpr {
    if off == 0 {
        base
    } else {
        CoreExpr::ElemAddr {
            base: Box::new(base),
            idx: Box::new(int_atom(off as i128, CoreType::I64)),
            stride: 1,
            loc,
        }
    }
}

fn elem_addr(base: CoreExpr, idx64: CoreExpr, stride: usize, loc: Loc) -> CoreExpr {
    if stride == 0 {
        base
    } else {
        CoreExpr::ElemAddr {
            base: Box::new(base),
            idx: Box::new(idx64),
            stride,
            loc,
        }
    }
}

fn scaled_count(cnt: CoreExpr, stride: usize, loc: Loc) -> CoreExpr {
    if stride == 1 {
        cnt
    } else {
        CoreExpr::BinOp {
            op: CoreBinOp::MulNuw,
            ty: CoreType::I64,
            lhs: Box::new(cnt),
            rhs: Box::new(int_atom(stride as i128, CoreType::I64)),
            loc,
        }
    }
}

fn callee_name(c: &Callee) -> &str {
    match c {
        Callee::Local(n) => n.as_str(),
        Callee::TopLevel(r) => r.name.as_str(),
    }
}

fn loc_key(loc: &Loc) -> Option<LocKey> {
    if loc.line > 0 {
        Some((loc.file.to_string(), loc.line, loc.col))
    } else {
        None
    }
}

fn ref_sort_key(r: &KRef) -> String {
    format!("{}:{}", r.mod_path.as_deref().unwrap_or(""), r.name)
}

fn is_epoch_load_expr(e: &Expr) -> bool {
    matches!(&e.kind, ExprKind::Prim { op, .. } if op == "epoch-load")
}

fn is_borrowed_place(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Var { .. } => true,
        ExprKind::Field { target, .. }
        | ExprKind::ArrayRef { target, .. }
        | ExprKind::SliceRef { target, .. } => is_borrowed_place(target),
        ExprKind::Prim { op, args, .. }
            if matches!(op.as_str(), "box-deref" | "shared-deref" | "in-deref")
                && !args.is_empty() =>
        {
            is_borrowed_place(&args[0])
        }
        _ => false,
    }
}

// ============================================================================
// Runtime C Import Signatures
// ============================================================================

fn c_type_ext_attr(ty: &Type) -> Option<CExtAttr> {
    match ty {
        Type::Bool | Type::Int(8, false) | Type::Int(16, false) => Some(CExtAttr::ZeroExt),
        Type::Int(8, true) | Type::Int(16, true) => Some(CExtAttr::SignExt),
        _ => None,
    }
}

fn rt_c_import(name: &str) -> Option<CoreImport> {
    let p = |n: &str, t: CoreType| (n.to_string(), t);
    let attrs = ImportCAttrs::default();
    let (params, ret_type) = match name {
        "bedrock_alloc" => (vec![p("size", CoreType::I64), p("align", CoreType::I64)], CoreType::Ptr),
        "bedrock_try_alloc" => (
            vec![
                p("count", CoreType::I64),
                p("stride", CoreType::I64),
                p("align", CoreType::I64),
            ],
            CoreType::Ptr,
        ),
        "bedrock_alloc_uninit" => (vec![p("size", CoreType::I64), p("align", CoreType::I64)], CoreType::Ptr),
        "bedrock_realloc" => (
            vec![
                p("p", CoreType::Ptr),
                p("old_size", CoreType::I64),
                p("new_size", CoreType::I64),
                p("align", CoreType::I64),
            ],
            CoreType::Ptr,
        ),
        "bedrock_free" => (vec![p("p", CoreType::Ptr)], CoreType::Void),
        "bedrock_arena_create" => (Vec::new(), CoreType::Ptr),
        "bedrock_arena_alloc" => (
            vec![p("a", CoreType::Ptr), p("size", CoreType::I64), p("align", CoreType::I64)],
            CoreType::Ptr,
        ),
        "bedrock_arena_alloc_uninit" => (
            vec![p("a", CoreType::Ptr), p("size", CoreType::I64), p("align", CoreType::I64)],
            CoreType::Ptr,
        ),
        "bedrock_arena_destroy" => (vec![p("a", CoreType::Ptr)], CoreType::Void),
        "bedrock_epoch_enter" => (Vec::new(), CoreType::Void),
        "bedrock_epoch_exit" => (Vec::new(), CoreType::Void),
        "bedrock_epoch_retire" => (
            vec![p("ptr", CoreType::Ptr), p("drop_fn", CoreType::Ptr)],
            CoreType::Void,
        ),
        "bedrock_epoch_stats" => (
            vec![p("out_retired", CoreType::Ptr), p("out_reclaimed", CoreType::Ptr)],
            CoreType::Void,
        ),
        "bedrock_epoch_reclaim" => (Vec::new(), CoreType::Void),
        "bedrock_suspend_yield" => (Vec::new(), CoreType::Void),
        "bedrock_fiber_park" => (vec![p("token", CoreType::I64)], CoreType::I64),
        "bedrock_actor_init" => (vec![p("hdr", CoreType::Ptr), p("self", CoreType::Ptr)], CoreType::Void),
        "bedrock_actor_msg_new" => (vec![p("size", CoreType::I64), p("align", CoreType::I64)], CoreType::Ptr),
        "bedrock_actor_post" => (
            vec![
                p("hdr", CoreType::Ptr),
                p("deliver", CoreType::Ptr),
                p("env", CoreType::Ptr),
            ],
            CoreType::Void,
        ),
        "bedrock_actor_enter" => (vec![p("hdr", CoreType::Ptr)], CoreType::Void),
        "bedrock_actor_exit" => (vec![p("hdr", CoreType::Ptr)], CoreType::Void),
        "bedrock_cpu_features" => (Vec::new(), CoreType::I64),
        _ => return None,
    };
    Some(CoreImport {
        name: name.to_string(),
        params,
        ret_type,
        attrs,
        c_ret_ext: None,
        c_param_ext: BTreeMap::new(),
    })
}

// ============================================================================
// Pre-scans & Static Analyses
// ============================================================================

fn collect_all_aborts_in_expr(e: &Expr, out: &mut Vec<KRef>) {
    match &e.kind {
        ExprKind::Perform { eff_ref, args } => {
            if !eff_ref.is_suspend() {
                out.push(eff_ref.clone());
            }
            for a in args {
                collect_all_aborts_in_expr(a, out);
            }
        }
        ExprKind::Handle { body, clauses } => {
            collect_all_aborts_in_expr(body, out);
            for cl in clauses {
                out.push(cl.eff_ref.clone());
                collect_all_aborts_in_expr(&cl.body, out);
            }
        }
        ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
            for b in bindings {
                collect_all_aborts_in_expr(&b.init, out);
            }
            collect_all_aborts_in_expr(body, out);
        }
        ExprKind::If { cond, then_br, else_br } => {
            collect_all_aborts_in_expr(cond, out);
            collect_all_aborts_in_expr(then_br, out);
            collect_all_aborts_in_expr(else_br, out);
        }
        ExprKind::Begin(es)
        | ExprKind::ArrayMake(es)
        | ExprKind::Call { args: es, .. }
        | ExprKind::Prim { args: es, .. }
        | ExprKind::StructMake { field_exprs: es, .. }
        | ExprKind::UnionMake { field_exprs: es, .. }
        | ExprKind::Recur { args: es, .. }
        | ExprKind::ActorSpawn { inits: es, .. } => {
            for x in es {
                collect_all_aborts_in_expr(x, out);
            }
        }
        ExprKind::Field { target, .. }
        | ExprKind::ArrayRepeat { val: target, .. }
        | ExprKind::Break { expr: target, .. }
        | ExprKind::Return(target)
        | ExprKind::Unsafe(target)
        | ExprKind::WithArena { body: target, .. }
        | ExprKind::WithEpoch(target)
        | ExprKind::Lambda { body: target, .. } => collect_all_aborts_in_expr(target, out),
        ExprKind::SetField { target, val, .. } => {
            collect_all_aborts_in_expr(target, out);
            collect_all_aborts_in_expr(val, out);
        }
        ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
            collect_all_aborts_in_expr(target, out);
            collect_all_aborts_in_expr(index, out);
        }
        ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
            collect_all_aborts_in_expr(target, out);
            collect_all_aborts_in_expr(index, out);
            collect_all_aborts_in_expr(val, out);
        }
        ExprKind::Match { target, arms, .. } => {
            collect_all_aborts_in_expr(target, out);
            for arm in arms {
                collect_all_aborts_in_expr(&arm.body, out);
            }
        }
        ExprKind::LetView { view, body, .. } => {
            match view {
                ViewExpr::Field(t, _)
                | ViewExpr::ArraySlice(t)
                | ViewExpr::BoxDeref(t)
                | ViewExpr::SharedDeref(t)
                | ViewExpr::InDeref(t)
                | ViewExpr::Alias(t) => collect_all_aborts_in_expr(t, out),
                ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
                    collect_all_aborts_in_expr(t, out);
                    collect_all_aborts_in_expr(i, out);
                }
                ViewExpr::SubSlice(t, s, l) => {
                    collect_all_aborts_in_expr(t, out);
                    collect_all_aborts_in_expr(s, out);
                    collect_all_aborts_in_expr(l, out);
                }
            }
            collect_all_aborts_in_expr(body, out);
        }
        ExprKind::LetViewCall { args, body, .. } => {
            for a in args {
                collect_all_aborts_in_expr(a, out);
            }
            collect_all_aborts_in_expr(body, out);
        }
        ExprKind::ViewJoin { view_body, cont_body, .. } => {
            collect_all_aborts_in_expr(view_body, out);
            collect_all_aborts_in_expr(cont_body, out);
        }
        ExprKind::ViewYield { args, .. } => {
            for a in args {
                collect_all_aborts_in_expr(a, out);
            }
        }
        ExprKind::ForIndex { bound, body, .. } => {
            collect_all_aborts_in_expr(bound, out);
            collect_all_aborts_in_expr(body, out);
        }
        ExprKind::Defer { cleanup, body } => {
            collect_all_aborts_in_expr(cleanup, out);
            collect_all_aborts_in_expr(body, out);
        }
        ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
            collect_all_aborts_in_expr(actor, out);
            for a in args {
                collect_all_aborts_in_expr(a, out);
            }
        }
        ExprKind::Var { .. }
        | ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Unit
        | ExprKind::Assert(_)
        | ExprKind::SizeOf(_) => {}
    }
}

/// Find local scalar variables whose address is taken (passed to Ref/Mut scalar param,
/// declared via `var`, mutated via `mut-set!`, deref'd, or `ref-as-ptr`/`mut-as-ptr`/`mut-from-ref`).
fn find_addr_taken_vars(
    e: &Expr,
    fn_abi_map: &HashMap<String, FnAbi>,
    import_c_map: &HashMap<String, &DImportC>,
) -> HashSet<String> {
    let mut taken = HashSet::new();
    fn mark_var(x: &Expr, taken: &mut HashSet<String>) {
        if let ExprKind::Var { name, top_ref: None } = &x.kind {
            taken.insert(name.clone());
        }
    }
    fn walk(
        ex: &Expr,
        fn_abi_map: &HashMap<String, FnAbi>,
        import_c_map: &HashMap<String, &DImportC>,
        taken: &mut HashSet<String>,
    ) {
        match &ex.kind {
            ExprKind::Call { callee, args, .. } => {
                let cn = callee_name(callee);
                let params: Option<&[KParam]> = fn_abi_map
                    .get(cn)
                    .map(|a| a.k_params.as_slice())
                    .or_else(|| import_c_map.get(cn).map(|i| i.params.as_slice()));
                if let Some(ps) = params {
                    for (p, a) in ps.iter().zip(args.iter()) {
                        if matches!(p.mode, Mode::Ref | Mode::Mut)
                            && !matches!(p.ty, Type::Slice(_, _))
                            && !p.ty.is_aggregate()
                        {
                            mark_var(a, taken);
                        }
                    }
                }
                for a in args {
                    walk(a, fn_abi_map, import_c_map, taken);
                }
            }
            ExprKind::Prim { op, args, .. } => {
                if op == "swap!" {
                    for a in args {
                        mark_var(a, taken);
                    }
                } else if matches!(
                    op.as_str(),
                    "mut-set!" | "deref" | "ref-as-ptr" | "mut-as-ptr" | "mut-from-ref"
                ) {
                    if let Some(first) = args.first() {
                        mark_var(first, taken);
                    }
                }
                for a in args {
                    walk(a, fn_abi_map, import_c_map, taken);
                }
            }
            ExprKind::Let { bindings, kind, body, .. } => {
                if *kind == LetKind::Var {
                    for b in bindings {
                        taken.insert(b.name.clone());
                    }
                }
                for b in bindings {
                    walk(&b.init, fn_abi_map, import_c_map, taken);
                }
                walk(body, fn_abi_map, import_c_map, taken);
            }
            ExprKind::If { cond, then_br, else_br } => {
                walk(cond, fn_abi_map, import_c_map, taken);
                walk(then_br, fn_abi_map, import_c_map, taken);
                walk(else_br, fn_abi_map, import_c_map, taken);
            }
            ExprKind::Begin(es)
            | ExprKind::ArrayMake(es)
            | ExprKind::StructMake { field_exprs: es, .. }
            | ExprKind::UnionMake { field_exprs: es, .. }
            | ExprKind::Recur { args: es, .. }
            | ExprKind::Perform { args: es, .. }
            | ExprKind::ActorSpawn { inits: es, .. } => {
                for x in es {
                    walk(x, fn_abi_map, import_c_map, taken);
                }
            }
            ExprKind::Field { target, .. }
            | ExprKind::ArrayRepeat { val: target, .. }
            | ExprKind::Break { expr: target, .. }
            | ExprKind::Return(target)
            | ExprKind::Unsafe(target)
            | ExprKind::WithArena { body: target, .. }
            | ExprKind::WithEpoch(target)
            | ExprKind::Lambda { body: target, .. } => walk(target, fn_abi_map, import_c_map, taken),
            ExprKind::SetField { target, val, .. } => {
                walk(target, fn_abi_map, import_c_map, taken);
                walk(val, fn_abi_map, import_c_map, taken);
            }
            ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
                walk(target, fn_abi_map, import_c_map, taken);
                walk(index, fn_abi_map, import_c_map, taken);
            }
            ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
                walk(target, fn_abi_map, import_c_map, taken);
                walk(index, fn_abi_map, import_c_map, taken);
                walk(val, fn_abi_map, import_c_map, taken);
            }
            ExprKind::Match { target, arms, .. } => {
                walk(target, fn_abi_map, import_c_map, taken);
                for arm in arms {
                    walk(&arm.body, fn_abi_map, import_c_map, taken);
                }
            }
            ExprKind::LetView { view, body, .. } => {
                match view {
                    ViewExpr::Field(t, _)
                    | ViewExpr::ArraySlice(t)
                    | ViewExpr::BoxDeref(t)
                    | ViewExpr::SharedDeref(t)
                    | ViewExpr::InDeref(t) => walk(t, fn_abi_map, import_c_map, taken),
                    ViewExpr::Alias(t) => {
                        if !matches!(t.ty_ref(), Type::Slice(_, _)) && !t.ty_ref().is_aggregate() {
                            mark_var(t, taken);
                        }
                        walk(t, fn_abi_map, import_c_map, taken);
                    }
                    ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
                        walk(t, fn_abi_map, import_c_map, taken);
                        walk(i, fn_abi_map, import_c_map, taken);
                    }
                    ViewExpr::SubSlice(t, s, l) => {
                        walk(t, fn_abi_map, import_c_map, taken);
                        walk(s, fn_abi_map, import_c_map, taken);
                        walk(l, fn_abi_map, import_c_map, taken);
                    }
                }
                walk(body, fn_abi_map, import_c_map, taken);
            }
            ExprKind::LetViewCall { args, body, .. } => {
                for a in args {
                    walk(a, fn_abi_map, import_c_map, taken);
                }
                walk(body, fn_abi_map, import_c_map, taken);
            }
            ExprKind::ViewJoin { view_body, cont_body, .. } => {
                walk(view_body, fn_abi_map, import_c_map, taken);
                walk(cont_body, fn_abi_map, import_c_map, taken);
            }
            ExprKind::ViewYield { args, arg_modes, .. } => {
                for (a, &m) in args.iter().zip(arg_modes.iter()) {
                    if matches!(m, Mode::Ref | Mode::Mut)
                        && !matches!(a.ty_ref(), Type::Slice(_, _))
                        && !a.ty_ref().is_aggregate()
                    {
                        mark_var(a, taken);
                    }
                    walk(a, fn_abi_map, import_c_map, taken);
                }
            }
            ExprKind::ForIndex { bound, body, .. } => {
                walk(bound, fn_abi_map, import_c_map, taken);
                walk(body, fn_abi_map, import_c_map, taken);
            }
            ExprKind::Loop { bindings, body, .. } => {
                for b in bindings {
                    walk(&b.init, fn_abi_map, import_c_map, taken);
                }
                walk(body, fn_abi_map, import_c_map, taken);
            }
            ExprKind::Handle { body, clauses } => {
                walk(body, fn_abi_map, import_c_map, taken);
                for cl in clauses {
                    walk(&cl.body, fn_abi_map, import_c_map, taken);
                }
            }
            ExprKind::Defer { cleanup, body } => {
                walk(cleanup, fn_abi_map, import_c_map, taken);
                walk(body, fn_abi_map, import_c_map, taken);
            }
            ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
                walk(actor, fn_abi_map, import_c_map, taken);
                for a in args {
                    walk(a, fn_abi_map, import_c_map, taken);
                }
            }
            ExprKind::Var { .. }
            | ExprKind::Int(_)
            | ExprKind::Float(_)
            | ExprKind::Bool(_)
            | ExprKind::Unit
            | ExprKind::Assert(_)
            | ExprKind::SizeOf(_) => {}
        }
    }
    walk(e, fn_abi_map, import_c_map, &mut taken);
    taken
}

/// Pure expression whose in-memory byte representation is statically all-zero bytes.
/// Note: `-0.0` has IEEE-754 sign bit set (`0x8000_0000_0000_0000`), so check `to_bits() == 0`.
fn expr_is_zero_bytes(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Int(0) | ExprKind::Bool(false) | ExprKind::Unit => true,
        ExprKind::Float(v) => v.to_bits() == 0,
        ExprKind::StructMake { field_exprs, .. } => field_exprs.iter().all(expr_is_zero_bytes),
        ExprKind::ArrayMake(es) => es.iter().all(expr_is_zero_bytes),
        ExprKind::ArrayRepeat { val, .. } => expr_is_zero_bytes(val),
        _ => false,
    }
}

/// Conservatively check whether `e` contains an `ExprKind::Unsafe` block.
fn expr_contains_unsafe(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Unsafe(_) => true,
        ExprKind::Var { .. }
        | ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Unit
        | ExprKind::Assert(_)
        | ExprKind::SizeOf(_) => false,
        ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
            bindings.iter().any(|b| expr_contains_unsafe(&b.init)) || expr_contains_unsafe(body)
        }
        ExprKind::If { cond, then_br, else_br } => {
            expr_contains_unsafe(cond) || expr_contains_unsafe(then_br) || expr_contains_unsafe(else_br)
        }
        ExprKind::Begin(es)
        | ExprKind::ArrayMake(es)
        | ExprKind::Call { args: es, .. }
        | ExprKind::Prim { args: es, .. }
        | ExprKind::StructMake { field_exprs: es, .. }
        | ExprKind::UnionMake { field_exprs: es, .. }
        | ExprKind::Recur { args: es, .. }
        | ExprKind::Perform { args: es, .. }
        | ExprKind::ActorSpawn { inits: es, .. } => es.iter().any(expr_contains_unsafe),
        ExprKind::Field { target, .. }
        | ExprKind::ArrayRepeat { val: target, .. }
        | ExprKind::Break { expr: target, .. }
        | ExprKind::Return(target)
        | ExprKind::WithArena { body: target, .. }
        | ExprKind::WithEpoch(target) => expr_contains_unsafe(target),
        ExprKind::SetField { target, val, .. } => {
            expr_contains_unsafe(target) || expr_contains_unsafe(val)
        }
        ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
            expr_contains_unsafe(target) || expr_contains_unsafe(index)
        }
        ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
            expr_contains_unsafe(target) || expr_contains_unsafe(index) || expr_contains_unsafe(val)
        }
        ExprKind::Match { target, arms, .. } => {
            expr_contains_unsafe(target) || arms.iter().any(|a| expr_contains_unsafe(&a.body))
        }
        ExprKind::LetView { view, body, .. } => {
            let v_bad = match view {
                ViewExpr::Field(t, _)
                | ViewExpr::ArraySlice(t)
                | ViewExpr::BoxDeref(t)
                | ViewExpr::SharedDeref(t)
                | ViewExpr::InDeref(t)
                | ViewExpr::Alias(t) => expr_contains_unsafe(t),
                ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
                    expr_contains_unsafe(t) || expr_contains_unsafe(i)
                }
                ViewExpr::SubSlice(t, s, l) => {
                    expr_contains_unsafe(t) || expr_contains_unsafe(s) || expr_contains_unsafe(l)
                }
            };
            v_bad || expr_contains_unsafe(body)
        }
        ExprKind::LetViewCall { args, body, .. } => {
            args.iter().any(expr_contains_unsafe) || expr_contains_unsafe(body)
        }
        ExprKind::ViewJoin { view_body, cont_body, .. } => {
            expr_contains_unsafe(view_body) || expr_contains_unsafe(cont_body)
        }
        ExprKind::ViewYield { args, .. } => args.iter().any(expr_contains_unsafe),
        ExprKind::ForIndex { bound, body, .. } => {
            expr_contains_unsafe(bound) || expr_contains_unsafe(body)
        }
        ExprKind::Handle { body, clauses } => {
            expr_contains_unsafe(body) || clauses.iter().any(|c| expr_contains_unsafe(&c.body))
        }
        ExprKind::Defer { cleanup, body } => {
            expr_contains_unsafe(cleanup) || expr_contains_unsafe(body)
        }
        ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
            expr_contains_unsafe(actor) || args.iter().any(expr_contains_unsafe)
        }
        ExprKind::Lambda { .. } => true,
    }
}

/// Collect direct specialized-function callees and detect C-import / actor calls.
fn scan_expr_calls(
    ex: &Expr,
    import_c_map: &HashMap<String, &DImportC>,
) -> (HashSet<String>, bool) {
    let mut callees = HashSet::new();
    let mut hits_extern = false;
    fn walk(
        e: &Expr,
        import_c_map: &HashMap<String, &DImportC>,
        callees: &mut HashSet<String>,
        hits_extern: &mut bool,
    ) {
        match &e.kind {
            ExprKind::Var { .. }
            | ExprKind::Int(_)
            | ExprKind::Float(_)
            | ExprKind::Bool(_)
            | ExprKind::Unit
            | ExprKind::Assert(_)
            | ExprKind::SizeOf(_) => {}
            ExprKind::Call { callee, args, .. } => {
                let cn = callee_name(callee);
                if import_c_map.contains_key(cn) {
                    *hits_extern = true;
                } else {
                    callees.insert(cn.to_string());
                }
                for a in args {
                    walk(a, import_c_map, callees, hits_extern);
                }
            }
            ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
                *hits_extern = true;
                walk(actor, import_c_map, callees, hits_extern);
                for a in args {
                    walk(a, import_c_map, callees, hits_extern);
                }
            }
            ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
                for b in bindings {
                    walk(&b.init, import_c_map, callees, hits_extern);
                }
                walk(body, import_c_map, callees, hits_extern);
            }
            ExprKind::If { cond, then_br, else_br } => {
                walk(cond, import_c_map, callees, hits_extern);
                walk(then_br, import_c_map, callees, hits_extern);
                walk(else_br, import_c_map, callees, hits_extern);
            }
            ExprKind::Begin(es)
            | ExprKind::ArrayMake(es)
            | ExprKind::Prim { args: es, .. }
            | ExprKind::StructMake { field_exprs: es, .. }
            | ExprKind::UnionMake { field_exprs: es, .. }
            | ExprKind::Recur { args: es, .. }
            | ExprKind::Perform { args: es, .. }
            | ExprKind::ActorSpawn { inits: es, .. } => {
                for x in es {
                    walk(x, import_c_map, callees, hits_extern);
                }
            }
            ExprKind::Field { target, .. }
            | ExprKind::ArrayRepeat { val: target, .. }
            | ExprKind::Break { expr: target, .. }
            | ExprKind::Return(target)
            | ExprKind::Unsafe(target)
            | ExprKind::WithArena { body: target, .. }
            | ExprKind::WithEpoch(target) => walk(target, import_c_map, callees, hits_extern),
            ExprKind::SetField { target, val, .. } => {
                walk(target, import_c_map, callees, hits_extern);
                walk(val, import_c_map, callees, hits_extern);
            }
            ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
                walk(target, import_c_map, callees, hits_extern);
                walk(index, import_c_map, callees, hits_extern);
            }
            ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
                walk(target, import_c_map, callees, hits_extern);
                walk(index, import_c_map, callees, hits_extern);
                walk(val, import_c_map, callees, hits_extern);
            }
            ExprKind::Match { target, arms, .. } => {
                walk(target, import_c_map, callees, hits_extern);
                for a in arms {
                    walk(&a.body, import_c_map, callees, hits_extern);
                }
            }
            ExprKind::LetView { view, body, .. } => {
                match view {
                    ViewExpr::Field(t, _)
                    | ViewExpr::ArraySlice(t)
                    | ViewExpr::BoxDeref(t)
                    | ViewExpr::SharedDeref(t)
                    | ViewExpr::InDeref(t)
                    | ViewExpr::Alias(t) => walk(t, import_c_map, callees, hits_extern),
                    ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
                        walk(t, import_c_map, callees, hits_extern);
                        walk(i, import_c_map, callees, hits_extern);
                    }
                    ViewExpr::SubSlice(t, s, l) => {
                        walk(t, import_c_map, callees, hits_extern);
                        walk(s, import_c_map, callees, hits_extern);
                        walk(l, import_c_map, callees, hits_extern);
                    }
                }
                walk(body, import_c_map, callees, hits_extern);
            }
            ExprKind::LetViewCall { args, body, .. } => {
                for a in args {
                    walk(a, import_c_map, callees, hits_extern);
                }
                walk(body, import_c_map, callees, hits_extern);
            }
            ExprKind::ViewJoin { view_body, cont_body, .. } => {
                walk(view_body, import_c_map, callees, hits_extern);
                walk(cont_body, import_c_map, callees, hits_extern);
            }
            ExprKind::ViewYield { args, .. } => {
                for a in args {
                    walk(a, import_c_map, callees, hits_extern);
                }
            }
            ExprKind::ForIndex { bound, body, .. } => {
                walk(bound, import_c_map, callees, hits_extern);
                walk(body, import_c_map, callees, hits_extern);
            }
            ExprKind::Handle { body, clauses } => {
                walk(body, import_c_map, callees, hits_extern);
                for cl in clauses {
                    walk(&cl.body, import_c_map, callees, hits_extern);
                }
            }
            ExprKind::Defer { cleanup, body } => {
                walk(cleanup, import_c_map, callees, hits_extern);
                walk(body, import_c_map, callees, hits_extern);
            }
            ExprKind::Lambda { .. } => {
                *hits_extern = true;
            }
        }
    }
    walk(ex, import_c_map, &mut callees, &mut hits_extern);
    (callees, hits_extern)
}

/// True if `ex` calls any C import, actor send/ask, or function in `fn_may_unsafe`.
fn expr_calls_may_unsafe(
    ex: &Expr,
    import_c_map: &HashMap<String, &DImportC>,
    fn_may_unsafe: &HashSet<String>,
) -> bool {
    let (callees, hits_extern) = scan_expr_calls(ex, import_c_map);
    hits_extern || callees.iter().any(|c| fn_may_unsafe.contains(c))
}

/// Compute the set of specialized functions that may mutate through a `Ref` parameter
/// via `unsafe` pointer casts (`mut-from-ref`, `ref-as-ptr`, or `slice-as-ptr` + `ptr-write!`/FFI),
/// propagated backwards through the call graph.
fn compute_ref_may_mutate_fns(fns: &[SpecFn]) -> HashSet<String> {
    let fn_names: HashSet<&str> = fns.iter().map(|f| f.name.as_str()).collect();
    let mut direct_bad: HashSet<String> = HashSet::new();
    let mut calls_of: HashMap<String, Vec<String>> = HashMap::with_capacity(fns.len());

    fn scan(
        e: &Expr,
        fn_names: &HashSet<&str>,
        callees: &mut HashSet<String>,
        saw_ref_cast: &mut bool,
        saw_slice_cast: &mut bool,
        saw_write_or_ffi: &mut bool,
    ) {
        match &e.kind {
            ExprKind::Prim { op, args, .. } => {
                match op.as_str() {
                    "mut-from-ref" | "ref-as-ptr" => *saw_ref_cast = true,
                    "slice-as-ptr" => *saw_slice_cast = true,
                    "ptr-write!" => *saw_write_or_ffi = true,
                    _ => {}
                }
                for a in args {
                    scan(a, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                }
            }
            ExprKind::Call { callee, args, .. } => {
                let cn = callee_name(callee);
                if fn_names.contains(cn) {
                    callees.insert(cn.to_string());
                } else {
                    *saw_write_or_ffi = true;
                }
                for a in args {
                    scan(a, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                }
            }
            ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
                for b in bindings {
                    scan(&b.init, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                }
                scan(body, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
            }
            ExprKind::If { cond, then_br, else_br } => {
                scan(cond, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                scan(then_br, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                scan(else_br, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
            }
            ExprKind::Begin(es)
            | ExprKind::ArrayMake(es)
            | ExprKind::StructMake { field_exprs: es, .. }
            | ExprKind::UnionMake { field_exprs: es, .. }
            | ExprKind::Recur { args: es, .. }
            | ExprKind::Perform { args: es, .. }
            | ExprKind::ActorSpawn { inits: es, .. } => {
                for x in es {
                    scan(x, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                }
            }
            ExprKind::Return(inner)
            | ExprKind::Break { expr: inner, .. }
            | ExprKind::Unsafe(inner)
            | ExprKind::WithArena { body: inner, .. }
            | ExprKind::WithEpoch(inner)
            | ExprKind::Field { target: inner, .. }
            | ExprKind::ArrayRepeat { val: inner, .. }
            | ExprKind::Lambda { body: inner, .. } => {
                scan(inner, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
            }
            ExprKind::SetField { target, val, .. } => {
                scan(target, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                scan(val, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
            }
            ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
                scan(target, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                scan(index, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
            }
            ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
                scan(target, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                scan(index, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                scan(val, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
            }
            ExprKind::Match { target, arms, .. } => {
                scan(target, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                for arm in arms {
                    scan(&arm.body, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                }
            }
            ExprKind::LetView { view, body, .. } => {
                match view {
                    ViewExpr::Field(t, _)
                    | ViewExpr::ArraySlice(t)
                    | ViewExpr::BoxDeref(t)
                    | ViewExpr::SharedDeref(t)
                    | ViewExpr::InDeref(t)
                    | ViewExpr::Alias(t) => {
                        scan(t, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                    }
                    ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
                        scan(t, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                        scan(i, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                    }
                    ViewExpr::SubSlice(t, s, l) => {
                        scan(t, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                        scan(s, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                        scan(l, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                    }
                }
                scan(body, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
            }
            ExprKind::LetViewCall { args, body, .. } => {
                for a in args {
                    scan(a, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                }
                scan(body, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
            }
            ExprKind::ViewJoin { view_body, cont_body, .. } => {
                scan(view_body, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                scan(cont_body, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
            }
            ExprKind::ViewYield { args, .. } => {
                for a in args {
                    scan(a, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                }
            }
            ExprKind::ForIndex { bound, body, .. } => {
                scan(bound, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                scan(body, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
            }
            ExprKind::Handle { body, clauses } => {
                scan(body, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                for cl in clauses {
                    scan(&cl.body, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                }
            }
            ExprKind::Defer { cleanup, body } => {
                scan(cleanup, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                scan(body, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
            }
            ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
                scan(actor, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                for a in args {
                    scan(a, fn_names, callees, saw_ref_cast, saw_slice_cast, saw_write_or_ffi);
                }
            }
            ExprKind::Var { .. }
            | ExprKind::Int(_)
            | ExprKind::Float(_)
            | ExprKind::Bool(_)
            | ExprKind::Unit
            | ExprKind::Assert(_)
            | ExprKind::SizeOf(_) => {}
        }
    }

    for sf in fns {
        let mut callees = HashSet::new();
        let mut saw_ref_cast = false;
        let mut saw_slice_cast = false;
        let mut saw_write_or_ffi = false;
        scan(
            &sf.body,
            &fn_names,
            &mut callees,
            &mut saw_ref_cast,
            &mut saw_slice_cast,
            &mut saw_write_or_ffi,
        );
        calls_of.insert(sf.name.clone(), callees.into_iter().collect());
        if saw_ref_cast || (saw_slice_cast && saw_write_or_ffi) {
            direct_bad.insert(sf.name.clone());
        }
    }

    let mut bad = direct_bad;
    loop {
        let mut changed = false;
        for (caller, callees) in &calls_of {
            if !bad.contains(caller) && callees.iter().any(|c| bad.contains(c)) {
                bad.insert(caller.clone());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    bad
}

fn canonical_struct_ref(sref: &KRef, structs: &HashMap<KRef, DStruct>) -> KRef {
    if structs.contains_key(sref) {
        return sref.clone();
    }
    structs
        .keys()
        .filter(|k| k.name == sref.name)
        .min_by(|a, b| a.mod_path.cmp(&b.mod_path))
        .cloned()
        .unwrap_or_else(|| sref.clone())
}

fn canonical_union_ref(uref: &KRef, unions: &HashMap<KRef, DUnion>) -> KRef {
    if unions.contains_key(uref) {
        return uref.clone();
    }
    unions
        .keys()
        .filter(|k| k.name == uref.name)
        .min_by(|a, b| a.mod_path.cmp(&b.mod_path))
        .cloned()
        .unwrap_or_else(|| uref.clone())
}

fn canonicalize_ty(
    ty: &Type,
    structs: &HashMap<KRef, DStruct>,
    unions: &HashMap<KRef, DUnion>,
) -> Type {
    match ty {
        Type::Struct(r, ts) => Type::Struct(
            canonical_struct_ref(r, structs),
            ts.iter().map(|t| canonicalize_ty(t, structs, unions)).collect(),
        ),
        Type::Union(r, ts) => Type::Union(
            canonical_union_ref(r, unions),
            ts.iter().map(|t| canonicalize_ty(t, structs, unions)).collect(),
        ),
        Type::Array(e, n) => Type::Array(Box::new(canonicalize_ty(e, structs, unions)), *n),
        Type::Box(e) => Type::Box(Box::new(canonicalize_ty(e, structs, unions))),
        Type::Shared(e) => Type::Shared(Box::new(canonicalize_ty(e, structs, unions))),
        Type::Ptr(e) => Type::Ptr(Box::new(canonicalize_ty(e, structs, unions))),
        Type::In(reg, e) => Type::In(reg.clone(), Box::new(canonicalize_ty(e, structs, unions))),
        Type::AtomicPtr(e) => Type::AtomicPtr(Box::new(canonicalize_ty(e, structs, unions))),
        _ => ty.clone(),
    }
}

/// Collect all concrete types that appear transitively inside any `#:layout packed` struct.
/// Any parameter of a type NOT in this set is guaranteed naturally aligned.
fn compute_packed_inner_types(sp: &SpecProg, layout: &LayoutEnv<'_>) -> HashSet<Type> {
    let mut seen: HashSet<Type> = HashSet::new();

    fn mark_inner(
        raw_ty: &Type,
        sp: &SpecProg,
        layout: &LayoutEnv<'_>,
        seen: &mut HashSet<Type>,
    ) {
        let ty = canonicalize_ty(raw_ty, &sp.structs, &sp.unions);
        if !seen.insert(ty.clone()) {
            return;
        }
        match &ty {
            Type::Struct(sref, targs) => {
                if let Ok(decl) = layout.resolve_struct(sref) {
                    if targs.len() == decl.forall.len() {
                        if let Ok(sinfo) = layout.struct_layout(sref, targs) {
                            for fty in sinfo.field_types.values() {
                                mark_inner(fty, sp, layout, seen);
                            }
                        }
                    }
                }
            }
            Type::Union(uref, targs) => {
                if let Ok(decl) = layout.resolve_union(uref) {
                    if targs.len() == decl.forall.len() {
                        if let Ok(ul) = layout.union_layout(uref, targs) {
                            for v in &ul.variants {
                                for fty in v.field_types.values() {
                                    mark_inner(fty, sp, layout, seen);
                                }
                            }
                        }
                    }
                }
            }
            Type::Array(elem, _) => mark_inner(elem, sp, layout, seen),
            _ => {}
        }
    }

    let mut has_generic_packed = false;
    for decl in sp.structs.values() {
        if decl.layout == StructLayoutKind::Packed {
            if decl.forall.is_empty() {
                for f in &decl.fields {
                    mark_inner(&f.ty, sp, layout, &mut seen);
                }
            } else {
                has_generic_packed = true;
            }
        }
    }

    if has_generic_packed {
        let mut scanned: HashSet<Type> = HashSet::new();
        fn scan_ty(
            ty: &Type,
            sp: &SpecProg,
            layout: &LayoutEnv<'_>,
            scanned: &mut HashSet<Type>,
            seen: &mut HashSet<Type>,
        ) {
            if !scanned.insert(ty.clone()) {
                return;
            }
            match ty {
                Type::Struct(sref, targs) => {
                    if let Ok(decl) = layout.resolve_struct(sref) {
                        if targs.len() == decl.forall.len() {
                            if let Ok(sinfo) = layout.struct_layout(sref, targs) {
                                if decl.layout == StructLayoutKind::Packed {
                                    for fty in sinfo.field_types.values() {
                                        mark_inner(fty, sp, layout, seen);
                                    }
                                }
                                for fty in sinfo.field_types.values() {
                                    scan_ty(fty, sp, layout, scanned, seen);
                                }
                            }
                        }
                    }
                    for ta in targs {
                        scan_ty(ta, sp, layout, scanned, seen);
                    }
                }
                Type::Union(uref, targs) => {
                    for ta in targs {
                        scan_ty(ta, sp, layout, scanned, seen);
                    }
                    if let Ok(decl) = layout.resolve_union(uref) {
                        if targs.len() == decl.forall.len() {
                            if let Ok(ul) = layout.union_layout(uref, targs) {
                                for v in &ul.variants {
                                    for fty in v.field_types.values() {
                                        scan_ty(fty, sp, layout, scanned, seen);
                                    }
                                }
                            }
                        }
                    }
                }
                Type::Array(e, _)
                | Type::Slice(e, _)
                | Type::Box(e)
                | Type::Shared(e)
                | Type::Ptr(e)
                | Type::In(_, e)
                | Type::AtomicPtr(e) => scan_ty(e, sp, layout, scanned, seen),
                _ => {}
            }
        }
        fn scan_expr(
            e: &Expr,
            sp: &SpecProg,
            layout: &LayoutEnv<'_>,
            scanned: &mut HashSet<Type>,
            seen: &mut HashSet<Type>,
        ) {
            if let Some(ref t) = e.ty {
                scan_ty(t, sp, layout, scanned, seen);
            }
            match &e.kind {
                ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
                    for b in bindings {
                        if let Some(ref t) = b.ty_ann {
                            scan_ty(t, sp, layout, scanned, seen);
                        }
                        scan_expr(&b.init, sp, layout, scanned, seen);
                    }
                    scan_expr(body, sp, layout, scanned, seen);
                }
                ExprKind::If { cond, then_br, else_br } => {
                    scan_expr(cond, sp, layout, scanned, seen);
                    scan_expr(then_br, sp, layout, scanned, seen);
                    scan_expr(else_br, sp, layout, scanned, seen);
                }
                ExprKind::Begin(es)
                | ExprKind::ArrayMake(es)
                | ExprKind::Recur { args: es, .. }
                | ExprKind::Perform { args: es, .. }
                | ExprKind::ActorSpawn { inits: es, .. } => {
                    for x in es {
                        scan_expr(x, sp, layout, scanned, seen);
                    }
                }
                ExprKind::Call { type_args, args, .. }
                | ExprKind::StructMake { type_args, field_exprs: args, .. }
                | ExprKind::UnionMake { type_args, field_exprs: args, .. } => {
                    for t in type_args {
                        scan_ty(t, sp, layout, scanned, seen);
                    }
                    for a in args {
                        scan_expr(a, sp, layout, scanned, seen);
                    }
                }
                ExprKind::Prim { type_arg, args, .. } => {
                    if let Some(ref t) = type_arg {
                        scan_ty(t, sp, layout, scanned, seen);
                    }
                    for a in args {
                        scan_expr(a, sp, layout, scanned, seen);
                    }
                }
                ExprKind::Return(inner)
                | ExprKind::Break { expr: inner, .. }
                | ExprKind::Unsafe(inner)
                | ExprKind::WithArena { body: inner, .. }
                | ExprKind::WithEpoch(inner)
                | ExprKind::Field { target: inner, .. }
                | ExprKind::ArrayRepeat { val: inner, .. }
                | ExprKind::Lambda { body: inner, .. } => scan_expr(inner, sp, layout, scanned, seen),
                ExprKind::SetField { target, val, .. } => {
                    scan_expr(target, sp, layout, scanned, seen);
                    scan_expr(val, sp, layout, scanned, seen);
                }
                ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
                    scan_expr(target, sp, layout, scanned, seen);
                    scan_expr(index, sp, layout, scanned, seen);
                }
                ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
                    scan_expr(target, sp, layout, scanned, seen);
                    scan_expr(index, sp, layout, scanned, seen);
                    scan_expr(val, sp, layout, scanned, seen);
                }
                ExprKind::Match { target, arms, .. } => {
                    scan_expr(target, sp, layout, scanned, seen);
                    for arm in arms {
                        for vt in &arm.var_types {
                            scan_ty(vt, sp, layout, scanned, seen);
                        }
                        scan_expr(&arm.body, sp, layout, scanned, seen);
                    }
                }
                ExprKind::LetView { view, body, .. } => {
                    match view {
                        ViewExpr::Field(t, _)
                        | ViewExpr::ArraySlice(t)
                        | ViewExpr::BoxDeref(t)
                        | ViewExpr::SharedDeref(t)
                        | ViewExpr::InDeref(t)
                        | ViewExpr::Alias(t) => scan_expr(t, sp, layout, scanned, seen),
                        ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
                            scan_expr(t, sp, layout, scanned, seen);
                            scan_expr(i, sp, layout, scanned, seen);
                        }
                        ViewExpr::SubSlice(t, s, l) => {
                            scan_expr(t, sp, layout, scanned, seen);
                            scan_expr(s, sp, layout, scanned, seen);
                            scan_expr(l, sp, layout, scanned, seen);
                        }
                    }
                    scan_expr(body, sp, layout, scanned, seen);
                }
                ExprKind::LetViewCall { args, body, .. } => {
                    for a in args {
                        scan_expr(a, sp, layout, scanned, seen);
                    }
                    scan_expr(body, sp, layout, scanned, seen);
                }
                ExprKind::ViewJoin { view_body, cont_body, .. } => {
                    scan_expr(view_body, sp, layout, scanned, seen);
                    scan_expr(cont_body, sp, layout, scanned, seen);
                }
                ExprKind::ViewYield { args, .. } => {
                    for a in args {
                        scan_expr(a, sp, layout, scanned, seen);
                    }
                }
                ExprKind::ForIndex { bound, body, .. } => {
                    scan_expr(bound, sp, layout, scanned, seen);
                    scan_expr(body, sp, layout, scanned, seen);
                }
                ExprKind::Handle { body, clauses } => {
                    scan_expr(body, sp, layout, scanned, seen);
                    for cl in clauses {
                        scan_expr(&cl.body, sp, layout, scanned, seen);
                    }
                }
                ExprKind::Defer { cleanup, body } => {
                    scan_expr(cleanup, sp, layout, scanned, seen);
                    scan_expr(body, sp, layout, scanned, seen);
                }
                ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
                    scan_expr(actor, sp, layout, scanned, seen);
                    for a in args {
                        scan_expr(a, sp, layout, scanned, seen);
                    }
                }
                ExprKind::Var { .. }
                | ExprKind::Int(_)
                | ExprKind::Float(_)
                | ExprKind::Bool(_)
                | ExprKind::Unit
                | ExprKind::Assert(_)
                | ExprKind::SizeOf(_) => {}
            }
        }
        for sf in &sp.fns {
            for p in &sf.params {
                scan_ty(&p.ty, sp, layout, &mut scanned, &mut seen);
            }
            scan_ty(&sf.ret_ty, sp, layout, &mut scanned, &mut seen);
            scan_expr(&sf.body, sp, layout, &mut scanned, &mut seen);
        }
    }

    seen
}

/// Serialize a compile-time constant expression into little-endian bytes.
fn write_const_bytes(
    e: &Expr,
    ty: &Type,
    layout: &LayoutEnv<'_>,
    buf: &mut [u8],
    off: usize,
) -> Result<(), String> {
    match &e.kind {
        ExprKind::Int(v) => {
            let Type::Int(w, _) = *ty else {
                return Err(format!("bedrock [lower]: constant int type mismatch: {}", ty));
            };
            let nbytes = (w / 8) as usize;
            let u = *v as u128;
            for i in 0..nbytes {
                buf[off + i] = ((u >> (8 * i)) & 0xff) as u8;
            }
            Ok(())
        }
        ExprKind::Bool(b) => {
            buf[off] = if *b { 1 } else { 0 };
            Ok(())
        }
        ExprKind::Float(f) => {
            buf[off..off + 8].copy_from_slice(&f.to_le_bytes());
            Ok(())
        }
        ExprKind::Unit => Ok(()),
        ExprKind::Unsafe(inner) => write_const_bytes(inner, ty, layout, buf, off),
        ExprKind::Prim { op, .. } if op == "null-ptr" => Ok(()),
        ExprKind::ArrayMake(es) => {
            let Type::Array(elem, _) = ty else {
                return Err(format!("bedrock [lower]: constant array-make type mismatch: {}", ty));
            };
            let (esz, eal) = layout.type_layout(elem)?;
            let stride = align_up(esz, eal);
            for (i, el) in es.iter().enumerate() {
                write_const_bytes(el, elem, layout, buf, off + i * stride)?;
            }
            Ok(())
        }
        ExprKind::ArrayRepeat { val, .. } => {
            let Type::Array(elem, n) = ty else {
                return Err(format!("bedrock [lower]: constant array-repeat type mismatch: {}", ty));
            };
            let (esz, eal) = layout.type_layout(elem)?;
            let stride = align_up(esz, eal);
            for i in 0..*n {
                write_const_bytes(val, elem, layout, buf, off + i * stride)?;
            }
            Ok(())
        }
        ExprKind::StructMake {
            struct_ref,
            type_args,
            field_exprs,
        } => {
            let decl = layout.resolve_struct(struct_ref)?;
            let sinfo = layout.struct_layout(struct_ref, type_args)?;
            for (f, fe) in decl.fields.iter().zip(field_exprs.iter()) {
                let fty = &sinfo.field_types[&f.name];
                let foff = sinfo.field_offsets[&f.name];
                write_const_bytes(fe, fty, layout, buf, off + foff)?;
            }
            Ok(())
        }
        ExprKind::UnionMake {
            union_ref,
            type_args,
            tag,
            field_exprs,
        } => {
            let decl = layout.resolve_union(union_ref)?;
            let uinfo = layout.union_layout(union_ref, type_args)?;
            let vl = uinfo
                .variants
                .iter()
                .find(|v| v.tag == *tag)
                .ok_or_else(|| format!("bedrock [lower]: unknown union variant `{}`", tag))?;
            let vdecl = decl
                .variants
                .iter()
                .find(|v| v.tag == *tag)
                .ok_or_else(|| format!("bedrock [lower]: unknown union variant `{}`", tag))?;
            if let Some(ref niche) = uinfo.niche {
                if vl.index == niche.empty_idx {
                    for i in 0..uinfo.size {
                        buf[off + i] = 0;
                    }
                } else {
                    let f = &vdecl.fields[0];
                    let fty = &vl.field_types[&f.name];
                    write_const_bytes(&field_exprs[0], fty, layout, buf, off)?;
                }
                return Ok(());
            }
            let tag_id = vl.index as u128;
            for i in 0..uinfo.tag_size {
                buf[off + i] = ((tag_id >> (8 * i)) & 0xff) as u8;
            }
            let p_off = off + uinfo.payload_offset;
            for (f, fe) in vdecl.fields.iter().zip(field_exprs.iter()) {
                let fty = &vl.field_types[&f.name];
                let foff = vl.field_offsets[&f.name];
                write_const_bytes(fe, fty, layout, buf, p_off + foff)?;
            }
            Ok(())
        }
        _ => Err(format!(
            "bedrock [lower]: cannot serialize constant expression at {}",
            e.loc
        )),
    }
}

/// True iff `ty` can be compared soundly with `memcmp` (no floats, no unions, no padding bytes).
fn is_byte_comparable(ty: &Type, layout: &LayoutEnv<'_>) -> bool {
    match ty {
        Type::Int(_, _) | Type::Bool | Type::Unit | Type::Never => true,
        Type::Array(elem, _) => {
            if !is_byte_comparable(elem, layout) {
                return false;
            }
            match layout.type_layout(elem) {
                Ok((esz, eal)) => align_up(esz, eal) == esz,
                Err(_) => false,
            }
        }
        Type::Struct(sref, targs) => {
            let Ok(decl) = layout.resolve_struct(sref) else {
                return false;
            };
            if decl.layout == StructLayoutKind::Opaque {
                return false;
            }
            let Ok(sinfo) = layout.struct_layout(sref, targs) else {
                return false;
            };
            let mut sum = 0usize;
            for f in &decl.fields {
                let Some(fty) = sinfo.field_types.get(&f.name) else {
                    return false;
                };
                if !is_byte_comparable(fty, layout) {
                    return false;
                }
                let Ok(fsz) = layout.type_size(fty) else {
                    return false;
                };
                sum += fsz;
            }
            sum == sinfo.size
        }
        _ => false,
    }
}

fn flatten_ip_and<'a>(p: &'a Ip, out: &mut Vec<&'a Ip>) {
    match p {
        Ip::And(ps) => {
            for sub in ps {
                flatten_ip_and(sub, out);
            }
        }
        other => out.push(other),
    }
}

fn ix_ast_size(ix: &Ix) -> usize {
    match ix {
        Ix::Lit(_, _) | Ix::Var(_, _, _) | Ix::SizeOf(_) => 1,
        Ix::BinOp(_, l, r, _) => 1 + ix_ast_size(l) + ix_ast_size(r),
        Ix::UnOp(_, a, _) | Ix::Cast(_, a, _, _) => 1 + ix_ast_size(a),
    }
}

fn ip_ast_size(ip: &Ip) -> usize {
    match ip {
        Ip::Bool(_) => 1,
        Ip::Cmp(_, l, r, _) => 1 + ix_ast_size(l) + ix_ast_size(r),
        Ip::Not(p) => 1 + ip_ast_size(p),
        Ip::And(ps) | Ip::Or(ps) => 1 + ps.iter().map(ip_ast_size).sum::<usize>(),
        Ip::NoOvf(_, _, _, _, _) => 100,
    }
}

// ============================================================================
// Lowering Context
// ============================================================================

struct LowerCtx<'a> {
    spec: &'a SpecProg,
    ptr_size: usize,
    checked: bool,
    static_cpu_features: Option<u64>,
    possible_cpu_features: u64,
    trapped_loc_set: HashSet<LocKey>,
    uncheckable_trapped_loc_set: HashSet<LocKey>,
    abort_id_map: HashMap<KRef, i32>,
    abort_layout_cache: HashMap<KRef, AbortLayout>,
    const_storage_cache: HashMap<KRef, (Vec<u8>, usize)>,
    import_c_map: HashMap<String, &'a DImportC>,
    fn_abi_map: HashMap<String, FnAbi>,
    fn_may_unsafe: HashSet<String>,
    packed_inner_types: HashSet<Type>,
    ref_may_mutate_fns: HashSet<String>,
    needed_rt_syms: BTreeSet<String>,
    synth_drop_fns: HashMap<Type, String>,
    synth_drop_names_used: HashSet<String>,
    synth_drop_c_fns: Vec<CoreFn>,
    synth_deliver_fns: HashMap<String, String>,
    synth_deliver_c_fns: Vec<CoreFn>,
    // Active per-function state:
    cur_fn_name: String,
    cur_abi: Option<FnAbi>,
    cur_addr_taken: HashSet<String>,
    tmp_counter: usize,
    reserved_names: HashSet<String>,
    next_local_tag: i32,
    handler_edges: Vec<HashMap<KRef, Vec<(i32, BTreeSet<String>)>>>,
    /// Maps unique Core IR var name -> `(ty, in_slot)` for shadowed-var-safe branch reconciliation.
    var_meta_by_core: HashMap<String, (Type, bool)>,
    /// Tracks whether each active `ViewJoin` label carries a leading `I32` abort tag.
    view_join_carry_abort: HashMap<String, bool>,
}

impl<'a> LowerCtx<'a> {
    fn layout(&self) -> LayoutEnv<'a> {
        LayoutEnv {
            structs: &self.spec.structs,
            unions: &self.spec.unions,
            ptr_size: self.ptr_size,
        }
    }

    fn need_rt(&mut self, sym: &str) {
        self.needed_rt_syms.insert(sym.to_string());
    }

    fn is_trapped_loc(&self, loc: &Loc) -> bool {
        if self.trapped_loc_set.is_empty() {
            return false;
        }
        loc_key(loc).map_or(false, |k| self.trapped_loc_set.contains(&k))
    }

    fn is_uncheckable_trapped_loc(&self, loc: &Loc) -> bool {
        if self.uncheckable_trapped_loc_set.is_empty() {
            return false;
        }
        loc_key(loc).map_or(false, |k| self.uncheckable_trapped_loc_set.contains(&k))
    }

    fn should_check(&self, loc: &Loc) -> bool {
        self.checked || self.is_trapped_loc(loc)
    }

    fn fresh_tmp(&mut self, prefix: &str) -> String {
        loop {
            self.tmp_counter += 1;
            let cand = format!("{}__{}", prefix, self.tmp_counter);
            if !self.reserved_names.contains(&cand) {
                return cand;
            }
        }
    }

    fn record_var_meta(&mut self, core_name: &str, ty: &Type, in_slot: bool) {
        self.var_meta_by_core
            .insert(core_name.to_string(), (ty.clone(), in_slot));
    }

    fn canonical_effect_ref(&self, r: &KRef) -> KRef {
        if self.spec.effects.contains_key(r) || self.abort_id_map.contains_key(r) {
            return r.clone();
        }
        if let Some(k) = self
            .spec
            .effects
            .keys()
            .filter(|k| k.name == r.name)
            .min_by(|a, b| a.mod_path.cmp(&b.mod_path))
        {
            return k.clone();
        }
        if let Some(k) = self
            .abort_id_map
            .keys()
            .filter(|k| k.name == r.name)
            .min_by(|a, b| a.mod_path.cmp(&b.mod_path))
        {
            return k.clone();
        }
        r.clone()
    }

    fn resolve_effect(&self, r: &KRef) -> Option<&'a DEffect> {
        let cr = self.canonical_effect_ref(r);
        self.spec.effects.get(&cr)
    }

    fn resolve_const(&self, r: &KRef) -> Result<&'a DConst, String> {
        if let Some(d) = self.spec.consts.get(r) {
            return Ok(d);
        }
        if let Some((_, v)) = self
            .spec
            .consts
            .iter()
            .filter(|(k, _)| k.name == r.name)
            .min_by(|(a, _), (b, _)| a.mod_path.cmp(&b.mod_path))
        {
            return Ok(v);
        }
        Err(format!("bedrock [lower]: unknown constant `{}`", r.name))
    }

    fn abort_id_of(&self, aref: &KRef) -> Result<i32, String> {
        let cr = self.canonical_effect_ref(aref);
        self.abort_id_map
            .get(&cr)
            .copied()
            .ok_or_else(|| format!("bedrock [lower]: unknown abort effect `{}`", aref.name))
    }

    fn abort_layout_of(&mut self, aref: &KRef) -> Result<AbortLayout, String> {
        let cr = self.canonical_effect_ref(aref);
        if let Some(al) = self.abort_layout_cache.get(&cr) {
            return Ok(al.clone());
        }
        let ps = self
            .spec
            .effects
            .get(&cr)
            .map(|ed| ed.params.as_slice())
            .unwrap_or(&[]);
        let al = if ps.is_empty() {
            AbortLayout {
                size: 0,
                align: 1,
                fields: Vec::new(),
            }
        } else {
            let layout = self.layout();
            let mut off = 0usize;
            let mut max_al = 1usize;
            let mut fields = Vec::with_capacity(ps.len());
            for p in ps {
                let sz = layout.type_size(&p.ty)?;
                let fal = layout.type_align(&p.ty)?.max(1);
                let aoff = align_up(off, fal);
                fields.push((p.ty.clone(), aoff, sz, fal));
                off = aoff + sz;
                max_al = max_al.max(fal);
            }
            AbortLayout {
                size: align_up(off, max_al),
                align: max_al,
                fields,
            }
        };
        self.abort_layout_cache.insert(cr, al.clone());
        Ok(al)
    }

    fn const_storage_spec(&mut self, cref: &KRef) -> Result<(Vec<u8>, usize), String> {
        if let Some(cached) = self.const_storage_cache.get(cref) {
            return Ok(cached.clone());
        }
        let decl = self.resolve_const(cref)?;
        let layout = self.layout();
        let sz = layout.type_size(&decl.ty)?;
        let al = layout.type_align(&decl.ty)?.max(1).min(4096);
        let mut bs = vec![0u8; sz.max(1)];
        if sz > 0 {
            write_const_bytes(&decl.init, &decl.ty, &layout, &mut bs, 0)?;
        }
        self.const_storage_cache
            .insert(cref.clone(), (bs.clone(), al));
        Ok((bs, al))
    }

    fn const_scalar_table(&self, cref: &KRef) -> Option<(CoreType, CoreTableData, usize)> {
        let decl = self.resolve_const(cref).ok()?;
        let Type::Array(elem, len) = &decl.ty else {
            return None;
        };
        if *len == 0 {
            return None;
        }
        if !matches!(elem.as_ref(), Type::Int(_, _) | Type::Bool | Type::F64) {
            return None;
        }
        let cty = type_to_core_scalar(elem).ok()?;
        let extract_int = |ex: &Expr| -> Option<i128> {
            match &ex.kind {
                ExprKind::Int(v) => Some(*v),
                ExprKind::Bool(b) => Some(if *b { 1 } else { 0 }),
                _ => None,
            }
        };
        let extract_float = |ex: &Expr| -> Option<f64> {
            match &ex.kind {
                ExprKind::Float(f) => Some(*f),
                _ => None,
            }
        };
        let data = if cty == CoreType::F64 {
            let vals: Option<Vec<f64>> = match &decl.init.kind {
                ExprKind::ArrayMake(es) => es.iter().map(extract_float).collect(),
                ExprKind::ArrayRepeat { val, .. } => extract_float(val).map(|f| vec![f; *len]),
                _ => None,
            };
            CoreTableData::Floats(vals?)
        } else {
            let vals: Option<Vec<i128>> = match &decl.init.kind {
                ExprKind::ArrayMake(es) => es.iter().map(extract_int).collect(),
                ExprKind::ArrayRepeat { val, .. } => extract_int(val).map(|v| vec![v; *len]),
                _ => None,
            };
            CoreTableData::Ints(vals?)
        };
        Some((cty, data, *len))
    }

    fn elem_stride(&self, ty: &Type) -> Result<usize, String> {
        let (esz, eal) = self.layout().type_layout(ty)?;
        Ok(align_up(esz, eal.max(1)))
    }

    fn fn_safe_for_scoped_args(&self, callee: &str) -> bool {
        !self.fn_may_unsafe.contains(callee)
    }

    fn expr_cannot_abort(&self, ex: &Expr) -> bool {
        fn walk(
            ctx: &LowerCtx<'_>,
            e: &Expr,
            handled: &HashSet<KRef>,
            in_loop: bool,
            loop_labels: &HashSet<String>,
        ) -> bool {
            match &e.kind {
                ExprKind::Var { .. }
                | ExprKind::Int(_)
                | ExprKind::Float(_)
                | ExprKind::Bool(_)
                | ExprKind::Unit
                | ExprKind::Assert(_)
                | ExprKind::SizeOf(_) => true,
                ExprKind::Return(_) => false,
                ExprKind::Perform { eff_ref, args } => {
                    let ok = eff_ref.is_suspend()
                        || handled.contains(&ctx.canonical_effect_ref(eff_ref));
                    ok && args
                        .iter()
                        .all(|a| walk(ctx, a, handled, in_loop, loop_labels))
                }
                ExprKind::Call { callee, args, .. } => {
                    let cn = callee_name(callee);
                    let aborts_ok = match ctx.fn_abi_map.get(cn) {
                        None => true,
                        Some(cabi) => cabi.aborts.iter().all(|ab| handled.contains(ab)),
                    };
                    aborts_ok
                        && args
                            .iter()
                            .all(|a| walk(ctx, a, handled, in_loop, loop_labels))
                }
                ExprKind::Prim { args, .. }
                | ExprKind::Begin(args)
                | ExprKind::StructMake { field_exprs: args, .. }
                | ExprKind::ArrayMake(args)
                | ExprKind::UnionMake { field_exprs: args, .. }
                | ExprKind::ActorSpawn { inits: args, .. } => args
                    .iter()
                    .all(|a| walk(ctx, a, handled, in_loop, loop_labels)),
                ExprKind::Let { bindings, body, .. } => {
                    bindings
                        .iter()
                        .all(|b| walk(ctx, &b.init, handled, in_loop, loop_labels))
                        && walk(ctx, body, handled, in_loop, loop_labels)
                }
                ExprKind::If { cond, then_br, else_br } => {
                    walk(ctx, cond, handled, in_loop, loop_labels)
                        && walk(ctx, then_br, handled, in_loop, loop_labels)
                        && walk(ctx, else_br, handled, in_loop, loop_labels)
                }
                ExprKind::Field { target, .. }
                | ExprKind::ArrayRepeat { val: target, .. }
                | ExprKind::Unsafe(target)
                | ExprKind::WithArena { body: target, .. }
                | ExprKind::WithEpoch(target) => walk(ctx, target, handled, in_loop, loop_labels),
                ExprKind::SetField { target, val, .. } => {
                    walk(ctx, target, handled, in_loop, loop_labels)
                        && walk(ctx, val, handled, in_loop, loop_labels)
                }
                ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
                    walk(ctx, target, handled, in_loop, loop_labels)
                        && walk(ctx, index, handled, in_loop, loop_labels)
                }
                ExprKind::ArraySet { target, index, val }
                | ExprKind::SliceSet { target, index, val } => {
                    walk(ctx, target, handled, in_loop, loop_labels)
                        && walk(ctx, index, handled, in_loop, loop_labels)
                        && walk(ctx, val, handled, in_loop, loop_labels)
                }
                ExprKind::Match { target, arms, .. } => {
                    walk(ctx, target, handled, in_loop, loop_labels)
                        && arms
                            .iter()
                            .all(|a| walk(ctx, &a.body, handled, in_loop, loop_labels))
                }
                ExprKind::LetView { view, body, .. } => {
                    let v_ok = match view {
                        ViewExpr::Field(t, _)
                        | ViewExpr::ArraySlice(t)
                        | ViewExpr::BoxDeref(t)
                        | ViewExpr::SharedDeref(t)
                        | ViewExpr::InDeref(t)
                        | ViewExpr::Alias(t) => walk(ctx, t, handled, in_loop, loop_labels),
                        ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
                            walk(ctx, t, handled, in_loop, loop_labels)
                                && walk(ctx, i, handled, in_loop, loop_labels)
                        }
                        ViewExpr::SubSlice(t, s, l) => {
                            walk(ctx, t, handled, in_loop, loop_labels)
                                && walk(ctx, s, handled, in_loop, loop_labels)
                                && walk(ctx, l, handled, in_loop, loop_labels)
                        }
                    };
                    v_ok && walk(ctx, body, handled, in_loop, loop_labels)
                }
                ExprKind::LetViewCall { args, body, .. } => {
                    args.iter().all(|a| walk(ctx, a, handled, in_loop, loop_labels))
                        && walk(ctx, body, handled, in_loop, loop_labels)
                }
                ExprKind::ViewJoin { view_body, cont_body, .. } => {
                    walk(ctx, view_body, handled, in_loop, loop_labels)
                        && walk(ctx, cont_body, handled, in_loop, loop_labels)
                }
                ExprKind::ViewYield { args, .. } => {
                    args.iter().all(|a| walk(ctx, a, handled, in_loop, loop_labels))
                }
                ExprKind::ForIndex { bound, body, .. } => {
                    walk(ctx, bound, handled, in_loop, loop_labels)
                        && walk(ctx, body, handled, in_loop, loop_labels)
                }
                ExprKind::Loop {
                    label,
                    bindings,
                    body,
                    ..
                } => {
                    let inits_ok = bindings
                        .iter()
                        .all(|b| walk(ctx, &b.init, handled, in_loop, loop_labels));
                    let mut ll2 = loop_labels.clone();
                    if let Some(ref l) = label {
                        ll2.insert(l.clone());
                    }
                    inits_ok && walk(ctx, body, handled, true, &ll2)
                }
                ExprKind::Recur { label, args } => {
                    let tgt_ok = match label {
                        Some(l) => loop_labels.contains(l),
                        None => in_loop,
                    };
                    tgt_ok
                        && args
                            .iter()
                            .all(|a| walk(ctx, a, handled, in_loop, loop_labels))
                }
                ExprKind::Break { label, expr } => {
                    let tgt_ok = match label {
                        Some(l) => loop_labels.contains(l),
                        None => in_loop,
                    };
                    tgt_ok && walk(ctx, expr, handled, in_loop, loop_labels)
                }
                ExprKind::Handle { body, clauses } => {
                    let mut h2 = handled.clone();
                    for cl in clauses {
                        h2.insert(ctx.canonical_effect_ref(&cl.eff_ref));
                    }
                    walk(ctx, body, &h2, in_loop, loop_labels)
                        && clauses
                            .iter()
                            .all(|cl| walk(ctx, &cl.body, handled, in_loop, loop_labels))
                }
                ExprKind::Defer { cleanup, body } => {
                    walk(ctx, cleanup, handled, in_loop, loop_labels)
                        && walk(ctx, body, handled, in_loop, loop_labels)
                }
                ExprKind::ActorSend { actor, args, .. }
                | ExprKind::ActorAsk { actor, args, .. } => {
                    walk(ctx, actor, handled, in_loop, loop_labels)
                        && args
                            .iter()
                            .all(|a| walk(ctx, a, handled, in_loop, loop_labels))
                }
                ExprKind::Lambda { .. } => false,
            }
        }
        walk(self, ex, &HashSet::new(), false, &HashSet::new())
    }

    fn expr_accepts_return_slot(&self, ex: &Expr) -> bool {
        match &ex.kind {
            ExprKind::StructMake { .. }
            | ExprKind::UnionMake { .. }
            | ExprKind::ArrayMake(_)
            | ExprKind::ArrayRepeat { .. }
            | ExprKind::Field { .. }
            | ExprKind::ArrayRef { .. }
            | ExprKind::SliceRef { .. } => true,
            ExprKind::Call { callee, .. } => self
                .fn_abi_map
                .get(callee_name(callee))
                .map_or(false, |cabi| cabi.sret && cabi.tag_ty.is_none()),
            ExprKind::Begin(es) => es.last().map_or(false, |x| self.expr_accepts_return_slot(x)),
            ExprKind::Let { body, .. }
            | ExprKind::LetView { body, .. }
            | ExprKind::ViewJoin { cont_body: body, .. }
            | ExprKind::Unsafe(body)
            | ExprKind::Defer { body, .. }
            | ExprKind::WithArena { body, .. }
            | ExprKind::WithEpoch(body) => self.expr_accepts_return_slot(body),
            ExprKind::If { then_br, else_br, .. } => {
                self.expr_accepts_return_slot(then_br) || self.expr_accepts_return_slot(else_br)
            }
            ExprKind::Match { arms, .. } => {
                arms.iter().any(|a| self.expr_accepts_return_slot(&a.body))
            }
            ExprKind::Var { top_ref: Some(_), .. } => true,
            ExprKind::Prim { op, .. } => matches!(op.as_str(), "box-unbox" | "ptr-read"),
            _ => false,
        }
    }
}

// ============================================================================
// Native Actors, Drop Synthesis, Byte-Swap, Equality, Predicates, & Facts
// ============================================================================

const ACTOR_HDR_BYTES: usize = 64;

impl<'a> LowerCtx<'a> {
    // ------------------------------------------------------------------------
    // Native Actors
    // ------------------------------------------------------------------------

    fn actor_hdr_offset(&self, aref: &KRef) -> Result<usize, String> {
        let sinfo = self.layout().struct_layout(aref, &[])?;
        Ok(align_up(sinfo.size, 8))
    }

    fn actor_hdr_addr(&self, ap_atom: &CoreExpr, aref: &KRef, loc: Loc) -> Result<CoreExpr, String> {
        let off = self.actor_hdr_offset(aref)?;
        Ok(inbounds_off(ap_atom.clone(), off, loc))
    }

    fn actor_handler_abi(
        &self,
        aref: &KRef,
        msg: &str,
        loc: &Loc,
    ) -> Result<(String, FnAbi), String> {
        let hname = format!("{}__on__{}", aref.name, msg);
        let cabi = self
            .fn_abi_map
            .get(&hname)
            .cloned()
            .ok_or_else(|| format!("bedrock [lower]: {}: unknown actor handler `{}`", loc, hname))?;
        if cabi.tag_ty.is_some() {
            let ab_names: Vec<&str> = cabi.aborts.iter().map(|a| a.name.as_str()).collect();
            return Err(format!(
                "bedrock [lower]: {}: message `{}` of actor `{}` can end in an abort effect ({}); messages to it cannot be compiled to native code yet. Handle the abort inside the handler",
                loc,
                msg,
                aref.name,
                ab_names.join(", ")
            ));
        }
        Ok((hname, cabi))
    }

    fn msg_env_layout(&self, mparams: &[KParam]) -> Result<(Vec<Option<usize>>, usize, usize), String> {
        let layout = self.layout();
        let mut offs = Vec::with_capacity(mparams.len());
        let mut off = 0usize;
        let mut al = 1usize;
        for p in mparams {
            if matches!(p.ty, Type::Unit | Type::Never) {
                offs.push(None);
            } else {
                let pal = layout.type_align(&p.ty)?.max(1);
                let o = align_up(off, pal);
                offs.push(Some(o));
                off = o + layout.type_size(&p.ty)?;
                al = al.max(pal);
            }
        }
        Ok((offs, off, al))
    }

    fn get_or_make_deliver(
        &mut self,
        hname: &str,
        cabi: &FnAbi,
        loc: &Loc,
    ) -> Result<String, String> {
        if let Some(existing) = self.synth_deliver_fns.get(hname) {
            return Ok(existing.clone());
        }
        let dname = format!("{}__deliver", hname);
        self.synth_deliver_fns
            .insert(hname.to_string(), dname.clone());

        let saved_tmp = std::mem::replace(&mut self.tmp_counter, 0);
        let saved_res = std::mem::replace(
            &mut self.reserved_names,
            ["__actor", "__env"].into_iter().map(String::from).collect(),
        );
        let saved_fn = std::mem::replace(&mut self.cur_fn_name, String::new());

        let res = (|| -> Result<CoreFn, String> {
            let mparams = if cabi.k_params.is_empty() {
                &[][..]
            } else {
                &cabi.k_params[1..]
            };
            let (offs, _sz, _al) = self.msg_env_layout(mparams)?;
            let self_atom = var_atom("__actor", CoreType::Ptr);
            let env_atom = var_atom("__env", CoreType::Ptr);
            let rty = cabi.ret_type.clone();

            let mut arg_atoms: Vec<CoreExpr> = Vec::with_capacity(mparams.len());
            let mut bindings: Vec<(String, CoreType, CoreExpr)> = Vec::new();
            for (p, off_opt) in mparams.iter().zip(offs.iter()) {
                match off_opt {
                    None => arg_atoms.push(int_atom(0, CoreType::I8)),
                    Some(o) => {
                        let addr = inbounds_off(env_atom.clone(), *o, loc.clone());
                        let t = self.fresh_tmp("darg");
                        if p.ty.is_aggregate() {
                            bindings.push((t.clone(), CoreType::Ptr, addr));
                            arg_atoms.push(var_atom(t, CoreType::Ptr));
                        } else {
                            let cty = type_to_core_scalar(&p.ty)?;
                            let pal = self.layout().type_align(&p.ty)?.max(1);
                            bindings.push((
                                t.clone(),
                                cty,
                                CoreExpr::Load {
                                    ty: cty,
                                    addr: Box::new(addr),
                                    align: pal,
                                    loc: loc.clone(),
                                },
                            ));
                            arg_atoms.push(var_atom(t, cty));
                        }
                    }
                }
            }

            let mut call_args = Vec::with_capacity(1 + arg_atoms.len());
            call_args.push(self_atom);
            call_args.extend(arg_atoms);

            let is_res = self.layout().is_resource(&rty);
            let inner = if cabi.sret {
                let sl = self.fresh_tmp("dsret");
                let rsz = self.layout().type_size(&rty)?.max(1);
                let ral = self.layout().type_align(&rty)?.max(1);
                let mut full = call_args;
                full.push(var_atom(&sl, CoreType::Ptr));
                let drop_ce = if is_res {
                    self.emit_drop_value(var_atom(&sl, CoreType::Ptr), &rty, loc.clone(), None)?
                } else {
                    empty_begin(loc.clone())
                };
                CoreExpr::Let {
                    name: sl,
                    ty: CoreType::Ptr,
                    rhs: Box::new(CoreExpr::StackSlot {
                        size: rsz,
                        align: ral,
                        loc: loc.clone(),
                    }),
                    body: Box::new(c_seq(
                        vec![
                            CoreExpr::Call {
                                fn_name: hname.to_string(),
                                args: full,
                                ret_types: Vec::new(),
                                loc: loc.clone(),
                            },
                            drop_ce,
                            CoreExpr::Return {
                                vals: Vec::new(),
                                loc: loc.clone(),
                            },
                        ],
                        loc.clone(),
                    )),
                    loc: loc.clone(),
                }
            } else if cabi.ret_types.is_empty() {
                c_seq(
                    vec![
                        CoreExpr::Call {
                            fn_name: hname.to_string(),
                            args: call_args,
                            ret_types: Vec::new(),
                            loc: loc.clone(),
                        },
                        CoreExpr::Return {
                            vals: Vec::new(),
                            loc: loc.clone(),
                        },
                    ],
                    loc.clone(),
                )
            } else {
                let rcty = cabi.ret_types[0];
                let r = self.fresh_tmp("dres");
                let drop_ce = if is_res {
                    self.emit_drop_value(var_atom(&r, rcty), &rty, loc.clone(), None)?
                } else {
                    empty_begin(loc.clone())
                };
                CoreExpr::Let {
                    name: r,
                    ty: rcty,
                    rhs: Box::new(CoreExpr::Call {
                        fn_name: hname.to_string(),
                        args: call_args,
                        ret_types: cabi.ret_types.clone(),
                        loc: loc.clone(),
                    }),
                    body: Box::new(c_seq(
                        vec![
                            drop_ce,
                            CoreExpr::Return {
                                vals: Vec::new(),
                                loc: loc.clone(),
                            },
                        ],
                        loc.clone(),
                    )),
                    loc: loc.clone(),
                }
            };

            let mut body = inner;
            for (bn, bt, brhs) in bindings.into_iter().rev() {
                body = CoreExpr::Let {
                    name: bn,
                    ty: bt,
                    rhs: Box::new(brhs),
                    body: Box::new(body),
                    loc: loc.clone(),
                };
            }

            Ok(CoreFn {
                name: dname.clone(),
                export: false,
                params: vec![
                    ("__actor".to_string(), CoreType::Ptr),
                    ("__env".to_string(), CoreType::Ptr),
                ],
                ret_types: Vec::new(),
                body,
                loc: loc.clone(),
                attrs: CoreFnAttrs::default(),
            })
        })();

        self.tmp_counter = saved_tmp;
        self.reserved_names = saved_res;
        self.cur_fn_name = saved_fn;

        let cfn = res?;
        self.synth_deliver_c_fns.push(cfn);
        Ok(dname)
    }

    // ------------------------------------------------------------------------
    // Drop Code Generation & Synthesis
    // ------------------------------------------------------------------------

    fn find_drop_fn_name(&self, sref: &KRef, targs: &[Type]) -> Result<Option<String>, String> {
        let decl = self.layout().resolve_struct(sref)?;
        let Some(ref dfn) = decl.drop_fn else {
            return Ok(None);
        };
        let mangled = mangle_drop_fn_name(&dfn.name, targs);
        if self.fn_abi_map.contains_key(&mangled) {
            Ok(Some(mangled))
        } else if self.fn_abi_map.contains_key(&dfn.name) {
            Ok(Some(dfn.name.clone()))
        } else {
            Ok(None)
        }
    }

    fn get_or_make_synth_drop<F>(&mut self, raw_ty: &Type, build_body: F) -> Result<String, String>
    where
        F: FnOnce(&mut LowerCtx<'a>, CoreExpr) -> Result<CoreExpr, String>,
    {
        let ty = canonicalize_ty(raw_ty, &self.spec.structs, &self.spec.unions);
        if let Some(existing) = self.synth_drop_fns.get(&ty) {
            return Ok(existing.clone());
        }
        let h_full = sha256_hex(format!("bedrock-drop/v1:{:?}", ty).as_bytes());
        let h = &h_full[..12];
        let base = format!("__bedrock_drop_{}", h);
        let hname = if !self.synth_drop_names_used.contains(&base) {
            base
        } else {
            let mut n = 2usize;
            loop {
                let cand = format!("__bedrock_drop_{}_{}", h, n);
                if !self.synth_drop_names_used.contains(&cand) {
                    break cand;
                }
                n += 1;
            }
        };
        self.synth_drop_names_used.insert(hname.clone());
        // Register BEFORE building body to break recursive type cycles!
        self.synth_drop_fns.insert(ty, hname.clone());

        let saved_tmp = std::mem::replace(&mut self.tmp_counter, 0);
        let saved_res = std::mem::replace(
            &mut self.reserved_names,
            ["__drop_ptr"].into_iter().map(String::from).collect(),
        );
        let saved_fn = std::mem::replace(&mut self.cur_fn_name, String::new());

        let body_res = build_body(self, var_atom("__drop_ptr", CoreType::Ptr));

        self.tmp_counter = saved_tmp;
        self.reserved_names = saved_res;
        self.cur_fn_name = saved_fn;

        let inner = body_res?;
        let dloc = Loc::unknown();
        let hbody = c_seq(
            vec![
                inner,
                CoreExpr::Return {
                    vals: Vec::new(),
                    loc: dloc.clone(),
                },
            ],
            dloc.clone(),
        );
        self.synth_drop_c_fns.push(CoreFn {
            name: hname.clone(),
            export: false,
            params: vec![("__drop_ptr".to_string(), CoreType::Ptr)],
            ret_types: Vec::new(),
            body: hbody,
            loc: dloc,
            attrs: CoreFnAttrs::default(),
        });
        Ok(hname)
    }

    /// Synthesize/reuse a `CoreFn` destructor for `(Shared elem)`:
    /// decrements atomic refcount (`AcqRel`); if `old_rc == 1`, recursively drops `elem`
    /// (if resource) and frees the `Shared` allocation via `bedrock_free`.
    fn get_or_make_shared_drop(&mut self, ty: &Type) -> Result<String, String> {
        let Type::Shared(elem) = ty else {
            return Err(format!("bedrock [lower]: expected Shared type, got {}", ty));
        };
        let elem = (**elem).clone();
        self.need_rt("bedrock_free");
        let (_tsz, _tal, val_off) = self.layout().shared_header_layout(&elem)?;
        self.get_or_make_synth_drop(ty, move |ctx, p_atom| {
            let loc = Loc::unknown();
            let old_rc = ctx.fresh_tmp("sh_old");
            let vptr = inbounds_off(p_atom.clone(), val_off, loc.clone());
            let inner_drop = if ctx.layout().is_resource(&elem) {
                if elem.is_aggregate() {
                    ctx.emit_drop_value(vptr, &elem, loc.clone(), None)?
                } else {
                    let iv = ctx.fresh_tmp("sh_inner");
                    let ecty = type_to_core_scalar(&elem)?;
                    let eal = ctx.layout().type_align(&elem)?.max(1);
                    let drop_iv = ctx.emit_drop_value(var_atom(&iv, ecty), &elem, loc.clone(), None)?;
                    CoreExpr::Let {
                        name: iv,
                        ty: ecty,
                        rhs: Box::new(CoreExpr::Load {
                            ty: ecty,
                            addr: Box::new(vptr),
                            align: eal,
                            loc: loc.clone(),
                        }),
                        body: Box::new(drop_iv),
                        loc: loc.clone(),
                    }
                }
            } else {
                empty_begin(loc.clone())
            };
            Ok(CoreExpr::Let {
                name: old_rc.clone(),
                ty: CoreType::I64,
                rhs: Box::new(CoreExpr::AtomicRmw {
                    op: CoreAtomicRmwOp::Sub,
                    ty: CoreType::I64,
                    addr: Box::new(p_atom.clone()),
                    delta: Box::new(int_atom(1, CoreType::I64)),
                    order: CoreAtomicOrder::AcqRel,
                    loc: loc.clone(),
                }),
                body: Box::new(CoreExpr::If {
                    cond: Box::new(CoreExpr::BinOp {
                        op: CoreBinOp::Eq,
                        ty: CoreType::I64,
                        lhs: Box::new(var_atom(old_rc, CoreType::I64)),
                        rhs: Box::new(int_atom(1, CoreType::I64)),
                        loc: loc.clone(),
                    }),
                    then_br: Box::new(c_seq(
                        vec![
                            inner_drop,
                            CoreExpr::CallC {
                                fn_name: "bedrock_free".to_string(),
                                args: vec![p_atom],
                                ret_type: CoreType::Void,
                                loc: loc.clone(),
                            },
                        ],
                        loc.clone(),
                    )),
                    else_br: Box::new(empty_begin(loc.clone())),
                    tys: Vec::new(),
                    loc: loc.clone(),
                }),
                loc,
            })
        })
    }

    /// Synthesize/reuse a `CoreFn` destructor for `(Box elem)`:
    /// recursively drops `elem` (if resource) and calls `bedrock_free`.
    fn get_or_make_box_drop(&mut self, ty: &Type) -> Result<String, String> {
        let Type::Box(elem) = ty else {
            return Err(format!("bedrock [lower]: expected Box type, got {}", ty));
        };
        let elem = (**elem).clone();
        self.need_rt("bedrock_free");
        self.get_or_make_synth_drop(ty, move |ctx, p_atom| {
            let dloc = Loc::unknown();
            let inner_drop = if ctx.layout().is_resource(&elem) {
                if elem.is_aggregate() {
                    ctx.emit_drop_value(p_atom.clone(), &elem, dloc.clone(), None)?
                } else {
                    let iv = ctx.fresh_tmp("box_inner");
                    let ecty = type_to_core_scalar(&elem)?;
                    let eal = ctx.layout().type_align(&elem)?.max(1);
                    let drop_iv = ctx.emit_drop_value(var_atom(&iv, ecty), &elem, dloc.clone(), None)?;
                    CoreExpr::Let {
                        name: iv,
                        ty: ecty,
                        rhs: Box::new(CoreExpr::Load {
                            ty: ecty,
                            addr: Box::new(p_atom.clone()),
                            align: eal,
                            loc: dloc.clone(),
                        }),
                        body: Box::new(drop_iv),
                        loc: dloc.clone(),
                    }
                }
            } else {
                empty_begin(dloc.clone())
            };
            Ok(c_seq(
                vec![
                    inner_drop,
                    CoreExpr::CallC {
                        fn_name: "bedrock_free".to_string(),
                        args: vec![p_atom],
                        ret_type: CoreType::Void,
                        loc: dloc.clone(),
                    },
                ],
                dloc,
            ))
        })
    }

    /// Emit Core IR drop code for a value at `val_expr` (`Ptr` if aggregate or `Box`/`Shared`).
    fn emit_drop_value(
        &mut self,
        val_expr: CoreExpr,
        ty: &Type,
        loc: Loc,
        cur_fn_name: Option<&str>,
    ) -> Result<CoreExpr, String> {
        match ty {
            Type::AtomicU64 => Ok(empty_begin(loc)),
            Type::AtomicPtr(inner) if matches!(inner.as_ref(), Type::Shared(_)) => {
                // Automatic EBR drop for `(AtomicPtr (Shared T))`:
                // exchange with NULL (AcqRel) so redundant drops are idempotent, and if
                // non-null retire the displaced `(Shared T)` with its synthesized drop fn!
                self.need_rt("bedrock_epoch_retire");
                let drop_fn_name = self.get_or_make_shared_drop(inner)?;
                let old_v = self.fresh_tmp("ap_drop");
                Ok(CoreExpr::Let {
                    name: old_v.clone(),
                    ty: CoreType::Ptr,
                    rhs: Box::new(CoreExpr::AtomicXchg {
                        ty: CoreType::Ptr,
                        addr: Box::new(val_expr),
                        val: Box::new(CoreExpr::Atom(CoreAtom::Null)),
                        order: CoreAtomicOrder::AcqRel,
                        loc: loc.clone(),
                    }),
                    body: Box::new(CoreExpr::If {
                        cond: Box::new(CoreExpr::BinOp {
                            op: CoreBinOp::Ne,
                            ty: CoreType::Ptr,
                            lhs: Box::new(var_atom(&old_v, CoreType::Ptr)),
                            rhs: Box::new(CoreExpr::Atom(CoreAtom::Null)),
                            loc: loc.clone(),
                        }),
                        then_br: Box::new(CoreExpr::CallC {
                            fn_name: "bedrock_epoch_retire".to_string(),
                            args: vec![
                                var_atom(old_v, CoreType::Ptr),
                                CoreExpr::Atom(CoreAtom::FnPtr(drop_fn_name)),
                            ],
                            ret_type: CoreType::Void,
                            loc: loc.clone(),
                        }),
                        else_br: Box::new(empty_begin(loc.clone())),
                        tys: Vec::new(),
                        loc: loc.clone(),
                    }),
                    loc,
                })
            }
            Type::AtomicPtr(_) => Ok(empty_begin(loc)),
            Type::Box(elem) => {
                self.need_rt("bedrock_free");
                if self.layout().is_resource(elem) {
                    let hname = self.get_or_make_box_drop(ty)?;
                    Ok(CoreExpr::Call {
                        fn_name: hname,
                        args: vec![val_expr],
                        ret_types: Vec::new(),
                        loc,
                    })
                } else {
                    Ok(CoreExpr::CallC {
                        fn_name: "bedrock_free".to_string(),
                        args: vec![val_expr],
                        ret_type: CoreType::Void,
                        loc,
                    })
                }
            }
            Type::Shared(elem) => {
                self.need_rt("bedrock_free");
                if self.layout().is_resource(elem) {
                    let hname = self.get_or_make_shared_drop(ty)?;
                    Ok(CoreExpr::Call {
                        fn_name: hname,
                        args: vec![val_expr],
                        ret_types: Vec::new(),
                        loc,
                    })
                } else {
                    let sp_var = self.fresh_tmp("sh_drop");
                    let old_rc = self.fresh_tmp("sh_old");
                    Ok(CoreExpr::Let {
                        name: sp_var.clone(),
                        ty: CoreType::Ptr,
                        rhs: Box::new(val_expr),
                        body: Box::new(CoreExpr::Let {
                            name: old_rc.clone(),
                            ty: CoreType::I64,
                            rhs: Box::new(CoreExpr::AtomicRmw {
                                op: CoreAtomicRmwOp::Sub,
                                ty: CoreType::I64,
                                addr: Box::new(var_atom(&sp_var, CoreType::Ptr)),
                                delta: Box::new(int_atom(1, CoreType::I64)),
                                order: CoreAtomicOrder::AcqRel,
                                loc: loc.clone(),
                            }),
                            body: Box::new(CoreExpr::If {
                                cond: Box::new(CoreExpr::BinOp {
                                    op: CoreBinOp::Eq,
                                    ty: CoreType::I64,
                                    lhs: Box::new(var_atom(old_rc, CoreType::I64)),
                                    rhs: Box::new(int_atom(1, CoreType::I64)),
                                    loc: loc.clone(),
                                }),
                                then_br: Box::new(CoreExpr::CallC {
                                    fn_name: "bedrock_free".to_string(),
                                    args: vec![var_atom(sp_var, CoreType::Ptr)],
                                    ret_type: CoreType::Void,
                                    loc: loc.clone(),
                                }),
                                else_br: Box::new(empty_begin(loc.clone())),
                                tys: Vec::new(),
                                loc: loc.clone(),
                            }),
                            loc: loc.clone(),
                        }),
                        loc,
                    })
                }
            }
            Type::Struct(sref, targs) => {
                let dfn_name = self.find_drop_fn_name(sref, targs)?;
                // A drop hook can itself own and release other instances of
                // this type (for example the next node of a linked list).
                // Only suppress re-entry on its actual receiver.
                let self_receiver = if let (Some(ref dn), Some(cfn)) = (&dfn_name, cur_fn_name) {
                    if dn == cfn {
                        let (rname, rty) = self
                            .cur_abi
                            .as_ref()
                            .and_then(|abi| abi.c_params.first())
                            .ok_or_else(|| {
                                format!("bedrock [lower]: missing drop receiver in `{}`", cfn)
                            })?;
                        Some((rname.clone(), *rty))
                    } else {
                        None
                    }
                } else {
                    None
                };
                let decl = self.layout().resolve_struct(sref)?.clone();
                let sinfo = self.layout().struct_layout(sref, targs)?;
                let packed = decl.layout == StructLayoutKind::Packed;
                let sp_var = self.fresh_tmp("s_drop");
                let mut field_drops = Vec::new();
                for f in decl.fields.iter().rev() {
                    let fty = sinfo.field_types[&f.name].clone();
                    if !self.layout().is_resource(&fty) {
                        continue;
                    }
                    let foff = sinfo.field_offsets[&f.name];
                    let faddr = inbounds_off(var_atom(&sp_var, CoreType::Ptr), foff, loc.clone());
                    let fd = if fty.is_aggregate() {
                        self.emit_drop_value(faddr, &fty, loc.clone(), cur_fn_name)?
                    } else {
                        let fv = self.fresh_tmp("sf_drop");
                        let cty = type_to_core_scalar(&fty)?;
                        let al = if packed {
                            1
                        } else {
                            self.layout().type_align(&fty)?.max(1)
                        };
                        let d_fv = self.emit_drop_value(
                            var_atom(&fv, cty),
                            &fty,
                            loc.clone(),
                            cur_fn_name,
                        )?;
                        CoreExpr::Let {
                            name: fv,
                            ty: cty,
                            rhs: Box::new(CoreExpr::Load {
                                ty: cty,
                                addr: Box::new(faddr),
                                align: al,
                                loc: loc.clone(),
                            }),
                            body: Box::new(d_fv),
                            loc: loc.clone(),
                        }
                    };
                    field_drops.push(fd);
                }
                // Run custom `#:drop` first, then drop resource fields in reverse order.
                let body_ce = match dfn_name {
                    Some(dn) if field_drops.is_empty() => {
                        let rts = self.fn_abi_map[&dn].ret_types.clone();
                        if self_receiver.is_some() {
                            CoreExpr::Call {
                                fn_name: dn,
                                args: vec![var_atom(&sp_var, CoreType::Ptr)],
                                ret_types: rts,
                                loc: loc.clone(),
                            }
                        } else {
                            return Ok(CoreExpr::Call {
                                fn_name: dn,
                                args: vec![val_expr],
                                ret_types: rts,
                                loc,
                            });
                        }
                    }
                    Some(dn) => {
                        let rts = self.fn_abi_map[&dn].ret_types.clone();
                        let custom_ce = CoreExpr::Call {
                            fn_name: dn,
                            args: vec![var_atom(&sp_var, CoreType::Ptr)],
                            ret_types: rts,
                            loc: loc.clone(),
                        };
                        let mut seq_items = Vec::with_capacity(1 + field_drops.len());
                        seq_items.push(custom_ce);
                        seq_items.extend(field_drops);
                        c_seq(seq_items, loc.clone())
                    }
                    None if field_drops.is_empty() => return Ok(empty_begin(loc)),
                    None => c_seq(field_drops, loc.clone()),
                };
                let guarded = if let Some((rname, rty)) = self_receiver {
                    CoreExpr::If {
                        cond: Box::new(CoreExpr::BinOp {
                            op: CoreBinOp::Eq,
                            ty: CoreType::Ptr,
                            lhs: Box::new(var_atom(&sp_var, CoreType::Ptr)),
                            rhs: Box::new(var_atom(rname, rty)),
                            loc: loc.clone(),
                        }),
                        then_br: Box::new(empty_begin(loc.clone())),
                        else_br: Box::new(body_ce),
                        tys: Vec::new(),
                        loc: loc.clone(),
                    }
                } else {
                    body_ce
                };
                Ok(CoreExpr::Let {
                    name: sp_var,
                    ty: CoreType::Ptr,
                    rhs: Box::new(val_expr),
                    body: Box::new(guarded),
                    loc,
                })
            }
            Type::Union(uref, targs) => {
                if !self.layout().is_resource(ty) {
                    return Ok(empty_begin(loc));
                }
                let ul = self.layout().union_layout(uref, targs)?;
                if let Some(ref niche) = ul.niche {
                    let up_var = self.fresh_tmp("u_drop");
                    let pv_var = self.fresh_tmp("un_ptr");
                    let drop_p = self.emit_drop_value(
                        var_atom(&pv_var, CoreType::Ptr),
                        &niche.payload_ty,
                        loc.clone(),
                        cur_fn_name,
                    )?;
                    return Ok(CoreExpr::Let {
                        name: up_var.clone(),
                        ty: CoreType::Ptr,
                        rhs: Box::new(val_expr),
                        body: Box::new(CoreExpr::Let {
                            name: pv_var.clone(),
                            ty: CoreType::Ptr,
                            rhs: Box::new(CoreExpr::Load {
                                ty: CoreType::Ptr,
                                addr: Box::new(var_atom(up_var, CoreType::Ptr)),
                                align: ul.align,
                                loc: loc.clone(),
                            }),
                            body: Box::new(CoreExpr::If {
                                cond: Box::new(CoreExpr::BinOp {
                                    op: CoreBinOp::Ne,
                                    ty: CoreType::Ptr,
                                    lhs: Box::new(var_atom(pv_var, CoreType::Ptr)),
                                    rhs: Box::new(CoreExpr::Atom(CoreAtom::Null)),
                                    loc: loc.clone(),
                                }),
                                then_br: Box::new(drop_p),
                                else_br: Box::new(empty_begin(loc.clone())),
                                tys: Vec::new(),
                                loc: loc.clone(),
                            }),
                            loc: loc.clone(),
                        }),
                        loc,
                    });
                }
                let decl = self.layout().resolve_union(uref)?.clone();
                let up_var = self.fresh_tmp("u_drop");
                let tag_var = self.fresh_tmp("u_tag");
                let tag_cty = type_to_core_scalar(&ul.tag_ty)?;
                let poff = ul.payload_offset;
                let nvariants = ul.variants.len() as i128;

                let mut chain = empty_begin(loc.clone());
                for (vl, vdecl) in ul.variants.iter().rev().zip(decl.variants.iter().rev()) {
                    let mut vdrops = Vec::new();
                    for f in vdecl.fields.iter().rev() {
                        let fty = vl.field_types[&f.name].clone();
                        if !self.layout().is_resource(&fty) {
                            continue;
                        }
                        let foff = poff + vl.field_offsets[&f.name];
                        let faddr =
                            inbounds_off(var_atom(&up_var, CoreType::Ptr), foff, loc.clone());
                        let vd = if fty.is_aggregate() {
                            self.emit_drop_value(faddr, &fty, loc.clone(), cur_fn_name)?
                        } else {
                            let fv = self.fresh_tmp("vf_drop");
                            let cty = type_to_core_scalar(&fty)?;
                            let fal = self.layout().type_align(&fty)?.max(1);
                            let d_fv = self.emit_drop_value(
                                var_atom(&fv, cty),
                                &fty,
                                loc.clone(),
                                cur_fn_name,
                            )?;
                            CoreExpr::Let {
                                name: fv,
                                ty: cty,
                                rhs: Box::new(CoreExpr::Load {
                                    ty: cty,
                                    addr: Box::new(faddr),
                                    align: fal,
                                    loc: loc.clone(),
                                }),
                                body: Box::new(d_fv),
                                loc: loc.clone(),
                            }
                        };
                        vdrops.push(vd);
                    }
                    if !vdrops.is_empty() {
                        chain = CoreExpr::If {
                            cond: Box::new(CoreExpr::BinOp {
                                op: CoreBinOp::Eq,
                                ty: tag_cty,
                                lhs: Box::new(var_atom(&tag_var, tag_cty)),
                                rhs: Box::new(int_atom(vl.index as i128, tag_cty)),
                                loc: loc.clone(),
                            }),
                            then_br: Box::new(c_seq(vdrops, loc.clone())),
                            else_br: Box::new(chain),
                            tys: Vec::new(),
                            loc: loc.clone(),
                        };
                    }
                }
                Ok(CoreExpr::Let {
                    name: up_var.clone(),
                    ty: CoreType::Ptr,
                    rhs: Box::new(val_expr),
                    body: Box::new(CoreExpr::Let {
                        name: tag_var,
                        ty: tag_cty,
                        rhs: Box::new(CoreExpr::LoadRange {
                            ty: tag_cty,
                            addr: Box::new(var_atom(up_var, CoreType::Ptr)),
                            align: ul.tag_size,
                            lo: 0,
                            hi: nvariants,
                            loc: loc.clone(),
                        }),
                        body: Box::new(chain),
                        loc: loc.clone(),
                    }),
                    loc,
                })
            }
            Type::Array(elem, len) => {
                if *len == 0 || !self.layout().is_resource(elem) {
                    return Ok(empty_begin(loc));
                }
                let ap_var = self.fresh_tmp("arr_drop");
                let i_var = self.fresh_tmp("arr_i");
                let (esz, eal_raw) = self.layout().type_layout(elem)?;
                let eal = eal_raw.max(1);
                let stride = align_up(esz, eal);
                let eaddr = elem_addr(
                    var_atom(&ap_var, CoreType::Ptr),
                    var_atom(&i_var, CoreType::I64),
                    stride,
                    loc.clone(),
                );
                let edrop = if elem.is_aggregate() {
                    self.emit_drop_value(eaddr, elem, loc.clone(), cur_fn_name)?
                } else {
                    let ev = self.fresh_tmp("ae_drop");
                    let cty = type_to_core_scalar(elem)?;
                    let d_ev = self.emit_drop_value(
                        var_atom(&ev, cty),
                        elem,
                        loc.clone(),
                        cur_fn_name,
                    )?;
                    CoreExpr::Let {
                        name: ev,
                        ty: cty,
                        rhs: Box::new(CoreExpr::Load {
                            ty: cty,
                            addr: Box::new(eaddr),
                            align: eal,
                            loc: loc.clone(),
                        }),
                        body: Box::new(d_ev),
                        loc: loc.clone(),
                    }
                };
                Ok(CoreExpr::Let {
                    name: ap_var,
                    ty: CoreType::Ptr,
                    rhs: Box::new(val_expr),
                    body: Box::new(CoreExpr::Loop {
                        label: None,
                        bindings: vec![(
                            i_var.clone(),
                            CoreType::I64,
                            int_atom(*len as i128, CoreType::I64),
                        )],
                        body: Box::new(CoreExpr::If {
                            cond: Box::new(CoreExpr::BinOp {
                                op: CoreBinOp::UGt,
                                ty: CoreType::I64,
                                lhs: Box::new(var_atom(&i_var, CoreType::I64)),
                                rhs: Box::new(int_atom(0, CoreType::I64)),
                                loc: loc.clone(),
                            }),
                            then_br: Box::new(CoreExpr::Let {
                                name: i_var.clone(),
                                ty: CoreType::I64,
                                rhs: Box::new(CoreExpr::BinOp {
                                    op: CoreBinOp::SubNuw,
                                    ty: CoreType::I64,
                                    lhs: Box::new(var_atom(&i_var, CoreType::I64)),
                                    rhs: Box::new(int_atom(1, CoreType::I64)),
                                    loc: loc.clone(),
                                }),
                                body: Box::new(c_seq(
                                    vec![
                                        edrop,
                                        CoreExpr::Continue {
                                            label: None,
                                            args: vec![var_atom(i_var, CoreType::I64)],
                                            loc: loc.clone(),
                                        },
                                    ],
                                    loc.clone(),
                                )),
                                loc: loc.clone(),
                            }),
                            else_br: Box::new(CoreExpr::Break {
                                label: None,
                                vals: Vec::new(),
                                loc: loc.clone(),
                            }),
                            tys: Vec::new(),
                            loc: loc.clone(),
                        }),
                        res_tys: Vec::new(),
                        loc: loc.clone(),
                    }),
                    loc,
                })
            }
            _ => Ok(empty_begin(loc)),
        }
    }

    /// Drop an existing resource stored at memory address `addr_expr` before overwriting it.
    fn wrap_checked_alloc_bytes(
        &mut self,
        cnt_expr: CoreExpr,
        stride: usize,
        trap_msg: &str,
        out_var: &str,
        body: CoreExpr,
        loc: Loc,
    ) -> CoreExpr {
        let max_bytes: u128 = (1u128 << (8 * self.ptr_size - 1)) - 1;
        let max_cnt: i128 = (max_bytes / (stride.max(1) as u128)) as i128;
        let cnt_v = self.fresh_tmp("alloc_cnt");
        let cnt_a = var_atom(&cnt_v, CoreType::I64);
        let bytes_rhs = if stride <= 1 {
            cnt_a.clone()
        } else {
            CoreExpr::BinOp {
                op: CoreBinOp::Mul,
                ty: CoreType::I64,
                lhs: Box::new(cnt_a.clone()),
                rhs: Box::new(int_atom(stride as i128, CoreType::I64)),
                loc: loc.clone(),
            }
        };
        CoreExpr::Let {
            name: cnt_v,
            ty: CoreType::I64,
            rhs: Box::new(cnt_expr),
            body: Box::new(c_seq(
                vec![
                    CoreExpr::If {
                        cond: Box::new(CoreExpr::BinOp {
                            op: CoreBinOp::ULe,
                            ty: CoreType::I64,
                            lhs: Box::new(cnt_a),
                            rhs: Box::new(int_atom(max_cnt, CoreType::I64)),
                            loc: loc.clone(),
                        }),
                        then_br: Box::new(empty_begin(loc.clone())),
                        else_br: Box::new(CoreExpr::Trap {
                            msg: trap_msg.to_string(),
                            loc: loc.clone(),
                        }),
                        tys: Vec::new(),
                        loc: loc.clone(),
                    },
                    CoreExpr::Let {
                        name: out_var.to_string(),
                        ty: CoreType::I64,
                        rhs: Box::new(bytes_rhs),
                        body: Box::new(body),
                        loc: loc.clone(),
                    },
                ],
                loc.clone(),
            )),
            loc,
        }
    }

    fn emit_drop_at_addr(
        &mut self,
        addr_expr: CoreExpr,
        ty: &Type,
        align: usize,
        loc: Loc,
        cur_fn_name: Option<&str>,
    ) -> Result<CoreExpr, String> {
        if !self.layout().is_resource(ty)
            || matches!(ty, Type::AtomicU64)
            || matches!(ty, Type::AtomicPtr(inner) if !matches!(inner.as_ref(), Type::Shared(_)))
        {
            return Ok(empty_begin(loc));
        }
        if ty.is_aggregate() {
            self.emit_drop_value(addr_expr, ty, loc, cur_fn_name)
        } else {
            let cty = type_to_core_scalar(ty)?;
            let old_v = self.fresh_tmp("old_res");
            let d = self.emit_drop_value(var_atom(&old_v, cty), ty, loc.clone(), cur_fn_name)?;
            Ok(CoreExpr::Let {
                name: old_v,
                ty: cty,
                rhs: Box::new(CoreExpr::Load {
                    ty: cty,
                    addr: Box::new(addr_expr),
                    align: align.max(1),
                    loc: loc.clone(),
                }),
                body: Box::new(d),
                loc,
            })
        }
    }

    /// Run a slice of cleanups in LIFO order (iterating from end to start).
    fn run_cleanups(
        &mut self,
        cleanups: &[Cleanup<'a>],
        live_vars: &BTreeSet<String>,
        loc: Loc,
    ) -> Result<CoreExpr, String> {
        if cleanups.is_empty() {
            return Ok(empty_begin(loc));
        }
        let cur_fn = self.cur_fn_name.clone();
        let cur_fn_opt = if cur_fn.is_empty() {
            None
        } else {
            Some(cur_fn.as_str())
        };
        let mut stmts = Vec::with_capacity(cleanups.len());
        for c in cleanups.iter().rev() {
            let ce = match c {
                Cleanup::DropVar {
                    var_core_name,
                    ty,
                    in_slot,
                    loc: dloc,
                } => {
                    if !live_vars.contains(var_core_name) {
                        empty_begin(dloc.clone())
                    } else if *in_slot && !ty.is_aggregate() {
                        let tmp = self.fresh_tmp("ld_drop");
                        let cty = type_to_core_scalar(ty)?;
                        let al = self.layout().type_align(ty)?.max(1);
                        let drop_ce = self.emit_drop_value(
                            var_atom(&tmp, cty),
                            ty,
                            dloc.clone(),
                            cur_fn_opt,
                        )?;
                        CoreExpr::Let {
                            name: tmp,
                            ty: cty,
                            rhs: Box::new(CoreExpr::Load {
                                ty: cty,
                                addr: Box::new(var_atom(var_core_name, CoreType::Ptr)),
                                align: al,
                                loc: dloc.clone(),
                            }),
                            body: Box::new(drop_ce),
                            loc: dloc.clone(),
                        }
                    } else {
                        self.emit_drop_value(
                            var_atom(var_core_name, CoreType::Ptr),
                            ty,
                            dloc.clone(),
                            cur_fn_opt,
                        )?
                    }
                }
                Cleanup::Defer {
                    expr,
                    env,
                    loc: dloc,
                } => {
                    // Non-re-entrant: lower defer cleanup body with an EMPTY cleanup stack & handlers!
                    let dloc_c = dloc.clone();
                    self.lower_k(
                        expr,
                        env,
                        LState::empty(),
                        None,
                        Box::new(move |_ctx, _v, _st| Ok(empty_begin(dloc_c))),
                    )?
                }
                Cleanup::DropValue { val, ty, loc: dloc } => {
                    self.emit_drop_value(val.clone(), ty, dloc.clone(), cur_fn_opt)?
                }
                Cleanup::DropAtAddr {
                    addr,
                    ty,
                    align,
                    loc: dloc,
                } => self.emit_drop_at_addr(addr.clone(), ty, *align, dloc.clone(), cur_fn_opt)?,
                Cleanup::ArenaDestroy {
                    arena_core_name,
                    loc: dloc,
                } => CoreExpr::CallC {
                    fn_name: "bedrock_arena_destroy".to_string(),
                    args: vec![var_atom(arena_core_name, CoreType::Ptr)],
                    ret_type: CoreType::Void,
                    loc: dloc.clone(),
                },
                Cleanup::EpochExit { loc: dloc } => CoreExpr::CallC {
                    fn_name: "bedrock_epoch_exit".to_string(),
                    args: Vec::new(),
                    ret_type: CoreType::Void,
                    loc: dloc.clone(),
                },
            };
            stmts.push(ce);
        }
        Ok(c_seq(stmts, loc))
    }

    /// Emit reconciliation drops at the end of a branch before joining.
    fn append_branch_drops(
        &mut self,
        branch_ce: CoreExpr,
        result_ty: CoreType,
        vars_to_drop: &BTreeSet<String>,
        loc: Loc,
    ) -> Result<CoreExpr, String> {
        if vars_to_drop.is_empty() {
            return Ok(branch_ce);
        }
        let cur_fn = self.cur_fn_name.clone();
        let cur_fn_opt = if cur_fn.is_empty() {
            None
        } else {
            Some(cur_fn.as_str())
        };
        let mut drops = Vec::with_capacity(vars_to_drop.len());
        for vname in vars_to_drop {
            let Some((ty, in_slot)) = self.var_meta_by_core.get(vname).cloned() else {
                continue;
            };
            let ce = if in_slot && !ty.is_aggregate() {
                let tmp = self.fresh_tmp("br_drop");
                let cty = type_to_core_scalar(&ty)?;
                let al = self.layout().type_align(&ty)?.max(1);
                let drop_ce = self.emit_drop_value(
                    var_atom(&tmp, cty),
                    &ty,
                    loc.clone(),
                    cur_fn_opt,
                )?;
                CoreExpr::Let {
                    name: tmp,
                    ty: cty,
                    rhs: Box::new(CoreExpr::Load {
                        ty: cty,
                        addr: Box::new(var_atom(vname, CoreType::Ptr)),
                        align: al,
                        loc: loc.clone(),
                    }),
                    body: Box::new(drop_ce),
                    loc: loc.clone(),
                }
            } else {
                self.emit_drop_value(
                    var_atom(vname, CoreType::Ptr),
                    &ty,
                    loc.clone(),
                    cur_fn_opt,
                )?
            };
            drops.push(ce);
        }
        let drops_ce = c_seq(drops, loc.clone());
        if result_ty == CoreType::Void {
            Ok(c_seq(vec![branch_ce, drops_ce], loc))
        } else {
            let rtmp = self.fresh_tmp("br_val");
            Ok(CoreExpr::Let {
                name: rtmp.clone(),
                ty: result_ty,
                rhs: Box::new(branch_ce),
                body: Box::new(c_seq(vec![drops_ce, var_atom(rtmp, result_ty)], loc.clone())),
                loc,
            })
        }
    }

    // ------------------------------------------------------------------------
    // Byte-Swap & Structural Equality Helpers
    // ------------------------------------------------------------------------

    fn emit_bswap(&mut self, core_ty: CoreType, val_expr: CoreExpr, loc: Loc) -> CoreExpr {
        match core_ty {
            CoreType::I8 | CoreType::I1 => val_expr,
            CoreType::I16 | CoreType::I32 | CoreType::I64 => CoreExpr::UnOp {
                op: CoreUnOp::Bswap,
                from_ty: core_ty,
                to_ty: core_ty,
                arg: Box::new(val_expr),
                loc,
            },
            CoreType::F64 => {
                let iv = self.fresh_tmp("bsf64");
                CoreExpr::Let {
                    name: iv.clone(),
                    ty: CoreType::I64,
                    rhs: Box::new(CoreExpr::UnOp {
                        op: CoreUnOp::Bswap,
                        from_ty: CoreType::I64,
                        to_ty: CoreType::I64,
                        arg: Box::new(CoreExpr::UnOp {
                            op: CoreUnOp::BitcastF64I64,
                            from_ty: CoreType::F64,
                            to_ty: CoreType::I64,
                            arg: Box::new(val_expr),
                            loc: loc.clone(),
                        }),
                        loc: loc.clone(),
                    }),
                    body: Box::new(CoreExpr::UnOp {
                        op: CoreUnOp::BitcastI64F64,
                        from_ty: CoreType::I64,
                        to_ty: CoreType::F64,
                        arg: Box::new(var_atom(iv, CoreType::I64)),
                        loc: loc.clone(),
                    }),
                    loc,
                }
            }
            _ => val_expr,
        }
    }

    /// Structural value equality at two memory addresses `a_ptr` and `b_ptr` of type `ty`,
    /// handling `f64` (`FEq`), padded structs, unions (`LoadRange`), arrays, and SIMD.
    fn emit_val_equal(
        &mut self,
        a_ptr: CoreExpr,
        b_ptr: CoreExpr,
        ty: &Type,
        align_override: Option<usize>,
        loc: Loc,
    ) -> Result<CoreExpr, String> {
        match ty {
            Type::Unit | Type::Never => Ok(int_atom(1, CoreType::I1)),
            Type::F64 => {
                let al = align_override.unwrap_or(8);
                let va = self.fresh_tmp("feq_a");
                let vb = self.fresh_tmp("feq_b");
                Ok(CoreExpr::Let {
                    name: va.clone(),
                    ty: CoreType::F64,
                    rhs: Box::new(CoreExpr::Load {
                        ty: CoreType::F64,
                        addr: Box::new(a_ptr),
                        align: al,
                        loc: loc.clone(),
                    }),
                    body: Box::new(CoreExpr::Let {
                        name: vb.clone(),
                        ty: CoreType::F64,
                        rhs: Box::new(CoreExpr::Load {
                            ty: CoreType::F64,
                            addr: Box::new(b_ptr),
                            align: al,
                            loc: loc.clone(),
                        }),
                        body: Box::new(CoreExpr::BinOp {
                            op: CoreBinOp::FEq,
                            ty: CoreType::F64,
                            lhs: Box::new(var_atom(va, CoreType::F64)),
                            rhs: Box::new(var_atom(vb, CoreType::F64)),
                            loc: loc.clone(),
                        }),
                        loc: loc.clone(),
                    }),
                    loc,
                })
            }
            Type::Simd(elem, lanes) => {
                let vcty = type_to_core_scalar(ty)?;
                let mcty = CoreType::make_vec(CoreType::I1, *lanes)?;
                let al = align_override.unwrap_or(self.layout().type_align(ty)?.max(1));
                let cmp = if **elem == Type::F64 {
                    CoreBinOp::FEq
                } else {
                    CoreBinOp::Eq
                };
                let va = self.fresh_tmp("veq_a");
                let vb = self.fresh_tmp("veq_b");
                Ok(CoreExpr::Let {
                    name: va.clone(),
                    ty: vcty,
                    rhs: Box::new(CoreExpr::Load {
                        ty: vcty,
                        addr: Box::new(a_ptr),
                        align: al,
                        loc: loc.clone(),
                    }),
                    body: Box::new(CoreExpr::Let {
                        name: vb.clone(),
                        ty: vcty,
                        rhs: Box::new(CoreExpr::Load {
                            ty: vcty,
                            addr: Box::new(b_ptr),
                            align: al,
                            loc: loc.clone(),
                        }),
                        body: Box::new(CoreExpr::UnOp {
                            op: CoreUnOp::VAll,
                            from_ty: mcty,
                            to_ty: CoreType::I1,
                            arg: Box::new(CoreExpr::BinOp {
                                op: cmp,
                                ty: vcty,
                                lhs: Box::new(var_atom(va, vcty)),
                                rhs: Box::new(var_atom(vb, vcty)),
                                loc: loc.clone(),
                            }),
                            loc: loc.clone(),
                        }),
                        loc: loc.clone(),
                    }),
                    loc,
                })
            }
            Type::Struct(sref, targs) => {
                if is_byte_comparable(ty, &self.layout()) {
                    let sz = self.layout().type_size(ty)?;
                    if sz == 0 {
                        return Ok(int_atom(1, CoreType::I1));
                    }
                    return Ok(CoreExpr::BinOp {
                        op: CoreBinOp::Eq,
                        ty: CoreType::I32,
                        lhs: Box::new(CoreExpr::Memcmp {
                            a: Box::new(a_ptr),
                            b: Box::new(b_ptr),
                            nbytes: Box::new(int_atom(sz as i128, CoreType::I64)),
                            loc: loc.clone(),
                        }),
                        rhs: Box::new(int_atom(0, CoreType::I32)),
                        loc,
                    });
                }
                let decl = self.layout().resolve_struct(sref)?.clone();
                let sinfo = self.layout().struct_layout(sref, targs)?;
                let packed = decl.layout == StructLayoutKind::Packed;
                let pa = self.fresh_tmp("seq_a");
                let pb = self.fresh_tmp("seq_b");
                let mut chain = int_atom(1, CoreType::I1);
                for f in decl.fields.iter().rev() {
                    let fty = sinfo.field_types[&f.name].clone();
                    let foff = sinfo.field_offsets[&f.name];
                    let fal_ovr = if packed || align_override == Some(1) {
                        Some(1)
                    } else {
                        None
                    };
                    let fa = inbounds_off(var_atom(&pa, CoreType::Ptr), foff, loc.clone());
                    let fb = inbounds_off(var_atom(&pb, CoreType::Ptr), foff, loc.clone());
                    let feq = self.emit_val_equal(fa, fb, &fty, fal_ovr, loc.clone())?;
                    chain = CoreExpr::If {
                        cond: Box::new(feq),
                        then_br: Box::new(chain),
                        else_br: Box::new(int_atom(0, CoreType::I1)),
                        tys: vec![CoreType::I1],
                        loc: loc.clone(),
                    };
                }
                Ok(CoreExpr::Let {
                    name: pa,
                    ty: CoreType::Ptr,
                    rhs: Box::new(a_ptr),
                    body: Box::new(CoreExpr::Let {
                        name: pb,
                        ty: CoreType::Ptr,
                        rhs: Box::new(b_ptr),
                        body: Box::new(chain),
                        loc: loc.clone(),
                    }),
                    loc,
                })
            }
            Type::Array(elem, len) => {
                if *len == 0 {
                    return Ok(int_atom(1, CoreType::I1));
                }
                if is_byte_comparable(ty, &self.layout()) {
                    let sz = self.layout().type_size(ty)?;
                    if sz == 0 {
                        return Ok(int_atom(1, CoreType::I1));
                    }
                    return Ok(CoreExpr::BinOp {
                        op: CoreBinOp::Eq,
                        ty: CoreType::I32,
                        lhs: Box::new(CoreExpr::Memcmp {
                            a: Box::new(a_ptr),
                            b: Box::new(b_ptr),
                            nbytes: Box::new(int_atom(sz as i128, CoreType::I64)),
                            loc: loc.clone(),
                        }),
                        rhs: Box::new(int_atom(0, CoreType::I32)),
                        loc,
                    });
                }
                let stride = self.elem_stride(elem)?;
                let pa = self.fresh_tmp("aeq_a");
                let pb = self.fresh_tmp("aeq_b");
                let iv = self.fresh_tmp("aeq_i");
                let ea = elem_addr(
                    var_atom(&pa, CoreType::Ptr),
                    var_atom(&iv, CoreType::I64),
                    stride,
                    loc.clone(),
                );
                let eb = elem_addr(
                    var_atom(&pb, CoreType::Ptr),
                    var_atom(&iv, CoreType::I64),
                    stride,
                    loc.clone(),
                );
                let eeq = self.emit_val_equal(ea, eb, elem, align_override, loc.clone())?;
                Ok(CoreExpr::Let {
                    name: pa,
                    ty: CoreType::Ptr,
                    rhs: Box::new(a_ptr),
                    body: Box::new(CoreExpr::Let {
                        name: pb,
                        ty: CoreType::Ptr,
                        rhs: Box::new(b_ptr),
                        body: Box::new(CoreExpr::Loop {
                            label: None,
                            bindings: vec![(
                                iv.clone(),
                                CoreType::I64,
                                int_atom(0, CoreType::I64),
                            )],
                            body: Box::new(CoreExpr::If {
                                cond: Box::new(CoreExpr::BinOp {
                                    op: CoreBinOp::ULt,
                                    ty: CoreType::I64,
                                    lhs: Box::new(var_atom(&iv, CoreType::I64)),
                                    rhs: Box::new(int_atom(*len as i128, CoreType::I64)),
                                    loc: loc.clone(),
                                }),
                                then_br: Box::new(CoreExpr::If {
                                    cond: Box::new(eeq),
                                    then_br: Box::new(CoreExpr::Continue {
                                        label: None,
                                        args: vec![CoreExpr::BinOp {
                                            op: CoreBinOp::AddNuw,
                                            ty: CoreType::I64,
                                            lhs: Box::new(var_atom(iv, CoreType::I64)),
                                            rhs: Box::new(int_atom(1, CoreType::I64)),
                                            loc: loc.clone(),
                                        }],
                                        loc: loc.clone(),
                                    }),
                                    else_br: Box::new(CoreExpr::Break {
                                        label: None,
                                        vals: vec![int_atom(0, CoreType::I1)],
                                        loc: loc.clone(),
                                    }),
                                    tys: Vec::new(),
                                    loc: loc.clone(),
                                }),
                                else_br: Box::new(CoreExpr::Break {
                                    label: None,
                                    vals: vec![int_atom(1, CoreType::I1)],
                                    loc: loc.clone(),
                                }),
                                tys: Vec::new(),
                                loc: loc.clone(),
                            }),
                            res_tys: vec![CoreType::I1],
                            loc: loc.clone(),
                        }),
                        loc: loc.clone(),
                    }),
                    loc,
                })
            }
            Type::Union(uref, targs) => {
                let ul = self.layout().union_layout(uref, targs)?;
                if ul.niche.is_some() {
                    let al = align_override.unwrap_or(ul.align.max(1));
                    let va = self.fresh_tmp("uneq_a");
                    let vb = self.fresh_tmp("uneq_b");
                    return Ok(CoreExpr::Let {
                        name: va.clone(),
                        ty: CoreType::Ptr,
                        rhs: Box::new(CoreExpr::Load {
                            ty: CoreType::Ptr,
                            addr: Box::new(a_ptr),
                            align: al,
                            loc: loc.clone(),
                        }),
                        body: Box::new(CoreExpr::Let {
                            name: vb.clone(),
                            ty: CoreType::Ptr,
                            rhs: Box::new(CoreExpr::Load {
                                ty: CoreType::Ptr,
                                addr: Box::new(b_ptr),
                                align: al,
                                loc: loc.clone(),
                            }),
                            body: Box::new(CoreExpr::BinOp {
                                op: CoreBinOp::Eq,
                                ty: CoreType::Ptr,
                                lhs: Box::new(var_atom(va, CoreType::Ptr)),
                                rhs: Box::new(var_atom(vb, CoreType::Ptr)),
                                loc: loc.clone(),
                            }),
                            loc: loc.clone(),
                        }),
                        loc,
                    });
                }
                let decl = self.layout().resolve_union(uref)?.clone();
                let tag_cty = type_to_core_scalar(&ul.tag_ty)?;
                let poff = ul.payload_offset;
                let nvariants = ul.variants.len() as i128;
                let pa = self.fresh_tmp("ueq_a");
                let pb = self.fresh_tmp("ueq_b");
                let ta = self.fresh_tmp("ueq_ta");
                let tb = self.fresh_tmp("ueq_tb");
                let tag_al = align_override.unwrap_or(ul.tag_size);

                let mut cases = Vec::with_capacity(ul.variants.len());
                for (vl, vdecl) in ul.variants.iter().zip(decl.variants.iter()) {
                    let mut vchain = int_atom(1, CoreType::I1);
                    for f in vdecl.fields.iter().rev() {
                        let fty = vl.field_types[&f.name].clone();
                        let foff = poff + vl.field_offsets[&f.name];
                        let fa = inbounds_off(var_atom(&pa, CoreType::Ptr), foff, loc.clone());
                        let fb = inbounds_off(var_atom(&pb, CoreType::Ptr), foff, loc.clone());
                        let feq = self.emit_val_equal(fa, fb, &fty, align_override, loc.clone())?;
                        vchain = CoreExpr::If {
                            cond: Box::new(feq),
                            then_br: Box::new(vchain),
                            else_br: Box::new(int_atom(0, CoreType::I1)),
                            tys: vec![CoreType::I1],
                            loc: loc.clone(),
                        };
                    }
                    cases.push((vl.index as i128, vchain));
                }
                let sw = CoreExpr::Switch {
                    ty: tag_cty,
                    val: Box::new(var_atom(&ta, tag_cty)),
                    cases,
                    default: Box::new(int_atom(0, CoreType::I1)),
                    res_tys: vec![CoreType::I1],
                    loc: loc.clone(),
                };
                Ok(CoreExpr::Let {
                    name: pa.clone(),
                    ty: CoreType::Ptr,
                    rhs: Box::new(a_ptr),
                    body: Box::new(CoreExpr::Let {
                        name: pb.clone(),
                        ty: CoreType::Ptr,
                        rhs: Box::new(b_ptr),
                        body: Box::new(CoreExpr::Let {
                            name: ta.clone(),
                            ty: tag_cty,
                            rhs: Box::new(CoreExpr::LoadRange {
                                ty: tag_cty,
                                addr: Box::new(var_atom(pa, CoreType::Ptr)),
                                align: tag_al,
                                lo: 0,
                                hi: nvariants,
                                loc: loc.clone(),
                            }),
                            body: Box::new(CoreExpr::Let {
                                name: tb.clone(),
                                ty: tag_cty,
                                rhs: Box::new(CoreExpr::LoadRange {
                                    ty: tag_cty,
                                    addr: Box::new(var_atom(pb, CoreType::Ptr)),
                                    align: tag_al,
                                    lo: 0,
                                    hi: nvariants,
                                    loc: loc.clone(),
                                }),
                                body: Box::new(CoreExpr::If {
                                    cond: Box::new(CoreExpr::BinOp {
                                        op: CoreBinOp::Eq,
                                        ty: tag_cty,
                                        lhs: Box::new(var_atom(ta, tag_cty)),
                                        rhs: Box::new(var_atom(tb, tag_cty)),
                                        loc: loc.clone(),
                                    }),
                                    then_br: Box::new(sw),
                                    else_br: Box::new(int_atom(0, CoreType::I1)),
                                    tys: vec![CoreType::I1],
                                    loc: loc.clone(),
                                }),
                                loc: loc.clone(),
                            }),
                            loc: loc.clone(),
                        }),
                        loc: loc.clone(),
                    }),
                    loc,
                })
            }
            _ => {
                let cty = type_to_core_scalar(ty)?;
                let al = align_override.unwrap_or(self.layout().type_align(ty)?.max(1));
                let va = self.fresh_tmp("eq_a");
                let vb = self.fresh_tmp("eq_b");
                Ok(CoreExpr::Let {
                    name: va.clone(),
                    ty: cty,
                    rhs: Box::new(CoreExpr::Load {
                        ty: cty,
                        addr: Box::new(a_ptr),
                        align: al,
                        loc: loc.clone(),
                    }),
                    body: Box::new(CoreExpr::Let {
                        name: vb.clone(),
                        ty: cty,
                        rhs: Box::new(CoreExpr::Load {
                            ty: cty,
                            addr: Box::new(b_ptr),
                            align: al,
                            loc: loc.clone(),
                        }),
                        body: Box::new(CoreExpr::BinOp {
                            op: CoreBinOp::Eq,
                            ty: cty,
                            lhs: Box::new(var_atom(va, cty)),
                            rhs: Box::new(var_atom(vb, cty)),
                            loc: loc.clone(),
                        }),
                        loc: loc.clone(),
                    }),
                    loc,
                })
            }
        }
    }

    // ------------------------------------------------------------------------
    // Index / Predicate Lowering (`--checked` & `--unknown=trap`)
    // ------------------------------------------------------------------------

    fn coerce_int_expr(
        expr: CoreExpr,
        from: CoreType,
        to: CoreType,
        signed: bool,
        loc: Loc,
    ) -> CoreExpr {
        if from == to {
            return expr;
        }
        let fw = from.int_bits().unwrap_or(64);
        let tw = to.int_bits().unwrap_or(64);
        let op = if fw < tw {
            if signed {
                CoreUnOp::Sext
            } else {
                CoreUnOp::Zext
            }
        } else {
            CoreUnOp::Trunc
        };
        CoreExpr::UnOp {
            op,
            from_ty: from,
            to_ty: to,
            arg: Box::new(expr),
            loc,
        }
    }

    fn lower_ix(&self, ix: &Ix, env: &VarEnv, loc: &Loc) -> Option<(CoreExpr, CoreType)> {
        match ix {
            Ix::Lit(val, w) => {
                let ct = int_core_ty_or_i64(*w);
                Some((int_atom(*val, ct), ct))
            }
            Ix::Var(name, w, signed) => {
                let vi = env.get(name)?;
                if !vi.core_ty.is_int() {
                    return None;
                }
                let ct = int_core_ty_or_i64(*w);
                let vct = vi.core_ty;
                let raw = if vi.in_slot {
                    let al = vct.byte_size(self.ptr_size).ok()?.max(1);
                    CoreExpr::Load {
                        ty: vct,
                        addr: Box::new(var_atom(&vi.core_name, CoreType::Ptr)),
                        align: al,
                        loc: loc.clone(),
                    }
                } else {
                    var_atom(&vi.core_name, vct)
                };
                let coerced = Self::coerce_int_expr(raw, vct, ct, *signed, loc.clone());
                Some((coerced, ct))
            }
            Ix::BinOp(op, l, r, w) => {
                let ct = int_core_ty_or_i64(*w);
                let (le, lt) = self.lower_ix(l, env, loc)?;
                let (re, rt) = self.lower_ix(r, env, loc)?;
                let signed = matches!(op, IxBinOp::AShr);
                let le = Self::coerce_int_expr(le, lt, ct, signed, loc.clone());
                let re = Self::coerce_int_expr(re, rt, ct, false, loc.clone());
                let cop = match op {
                    IxBinOp::Add => CoreBinOp::Add,
                    IxBinOp::Sub => CoreBinOp::Sub,
                    IxBinOp::Mul => CoreBinOp::Mul,
                    IxBinOp::BitAnd => CoreBinOp::And,
                    IxBinOp::BitOr => CoreBinOp::Or,
                    IxBinOp::BitXor => CoreBinOp::Xor,
                    IxBinOp::Shl => CoreBinOp::Shl,
                    IxBinOp::LShr => CoreBinOp::LShr,
                    IxBinOp::AShr => CoreBinOp::AShr,
                };
                Some((
                    CoreExpr::BinOp {
                        op: cop,
                        ty: ct,
                        lhs: Box::new(le),
                        rhs: Box::new(re),
                        loc: loc.clone(),
                    },
                    ct,
                ))
            }
            Ix::UnOp(op, a, w) => {
                let ct = int_core_ty_or_i64(*w);
                let (ae, at) = self.lower_ix(a, env, loc)?;
                let ae = Self::coerce_int_expr(ae, at, ct, false, loc.clone());
                let ce = match op {
                    IxUnOp::Neg => CoreExpr::BinOp {
                        op: CoreBinOp::Sub,
                        ty: ct,
                        lhs: Box::new(int_atom(0, ct)),
                        rhs: Box::new(ae),
                        loc: loc.clone(),
                    },
                    IxUnOp::BitNot => CoreExpr::BinOp {
                        op: CoreBinOp::Xor,
                        ty: ct,
                        lhs: Box::new(ae),
                        rhs: Box::new(int_atom(all_ones_int(*w), ct)),
                        loc: loc.clone(),
                    },
                };
                Some((ce, ct))
            }
            Ix::Cast(op, a, fw, tw) => {
                let (ae, at) = self.lower_ix(a, env, loc)?;
                let fct = int_core_ty_or_i64(*fw);
                let tct = int_core_ty_or_i64(*tw);
                let ae = Self::coerce_int_expr(
                    ae,
                    at,
                    fct,
                    matches!(op, IxCastOp::Sext),
                    loc.clone(),
                );
                if fct == tct {
                    Some((ae, tct))
                } else {
                    let cop = match op {
                        IxCastOp::Zext => CoreUnOp::Zext,
                        IxCastOp::Sext => CoreUnOp::Sext,
                        IxCastOp::Trunc => CoreUnOp::Trunc,
                    };
                    Some((
                        CoreExpr::UnOp {
                            op: cop,
                            from_ty: fct,
                            to_ty: tct,
                            arg: Box::new(ae),
                            loc: loc.clone(),
                        },
                        tct,
                    ))
                }
            }
            Ix::SizeOf(ty) => {
                let sz = self.layout().type_size(ty).ok()? as i128;
                Some((int_atom(sz, CoreType::I64), CoreType::I64))
            }
        }
    }

    fn lower_ip(
        &mut self,
        ip: &Ip,
        env: &VarEnv,
        loc: &Loc,
        strict_and: bool,
    ) -> Option<CoreExpr> {
        match ip {
            Ip::Bool(v) => Some(int_atom(if *v { 1 } else { 0 }, CoreType::I1)),
            Ip::Cmp(op, l, r, signed) => {
                let (le, ct1) = self.lower_ix(l, env, loc)?;
                let (re, ct2) = self.lower_ix(r, env, loc)?;
                let (ct, le, re) = if ct1 == ct2 {
                    (ct1, le, re)
                } else {
                    let w1 = ct1.int_bits().unwrap_or(64);
                    let w2 = ct2.int_bits().unwrap_or(64);
                    if w1 < w2 {
                        (
                            ct2,
                            Self::coerce_int_expr(le, ct1, ct2, *signed, loc.clone()),
                            re,
                        )
                    } else {
                        (
                            ct1,
                            le,
                            Self::coerce_int_expr(re, ct2, ct1, *signed, loc.clone()),
                        )
                    }
                };
                let cop = match (op, *signed) {
                    (IxCmpOp::Eq, _) => CoreBinOp::Eq,
                    (IxCmpOp::Ne, _) => CoreBinOp::Ne,
                    (IxCmpOp::Lt, true) => CoreBinOp::SLt,
                    (IxCmpOp::Lt, false) => CoreBinOp::ULt,
                    (IxCmpOp::Le, true) => CoreBinOp::SLe,
                    (IxCmpOp::Le, false) => CoreBinOp::ULe,
                    (IxCmpOp::Gt, true) => CoreBinOp::SGt,
                    (IxCmpOp::Gt, false) => CoreBinOp::UGt,
                    (IxCmpOp::Ge, true) => CoreBinOp::SGe,
                    (IxCmpOp::Ge, false) => CoreBinOp::UGe,
                };
                Some(CoreExpr::BinOp {
                    op: cop,
                    ty: ct,
                    lhs: Box::new(le),
                    rhs: Box::new(re),
                    loc: loc.clone(),
                })
            }
            Ip::And(ps) => {
                let mut lowered = Vec::with_capacity(ps.len());
                for p in ps {
                    match self.lower_ip(p, env, loc, strict_and) {
                        Some(ce) => lowered.push(ce),
                        None if strict_and => return None,
                        None => {}
                    }
                }
                let mut it = lowered.into_iter();
                let Some(first) = it.next() else {
                    return Some(int_atom(1, CoreType::I1));
                };
                Some(it.fold(first, |acc, p| CoreExpr::If {
                    cond: Box::new(acc),
                    then_br: Box::new(p),
                    else_br: Box::new(int_atom(0, CoreType::I1)),
                    tys: vec![CoreType::I1],
                    loc: loc.clone(),
                }))
            }
            Ip::Or(ps) => {
                // Soundness: if ANY disjunct fails to lower, return None (never turn into false-trap).
                let mut lowered = Vec::with_capacity(ps.len());
                for p in ps {
                    lowered.push(self.lower_ip(p, env, loc, strict_and)?);
                }
                let mut it = lowered.into_iter();
                let Some(first) = it.next() else {
                    return Some(int_atom(0, CoreType::I1));
                };
                Some(it.fold(first, |acc, p| CoreExpr::If {
                    cond: Box::new(acc),
                    then_br: Box::new(int_atom(1, CoreType::I1)),
                    else_br: Box::new(p),
                    tys: vec![CoreType::I1],
                    loc: loc.clone(),
                }))
            }
            Ip::Not(p) => {
                let lp = self.lower_ip(p, env, loc, true)?;
                Some(CoreExpr::BinOp {
                    op: CoreBinOp::Xor,
                    ty: CoreType::I1,
                    lhs: Box::new(lp),
                    rhs: Box::new(int_atom(1, CoreType::I1)),
                    loc: loc.clone(),
                })
            }
            Ip::NoOvf(op, l, r, w, signed) => {
                let ct = int_core_ty_or_i64(*w);
                let (le, lt) = self.lower_ix(l, env, loc)?;
                let (re, rt) = self.lower_ix(r, env, loc)?;
                let le = Self::coerce_int_expr(le, lt, ct, *signed, loc.clone());
                let re = Self::coerce_int_expr(re, rt, ct, *signed, loc.clone());
                let cop = match op {
                    NoOvfOp::Add => CoreBinOp::Add,
                    NoOvfOp::Sub => CoreBinOp::Sub,
                    NoOvfOp::Mul => CoreBinOp::Mul,
                };
                let ta = self.fresh_tmp("noovf_a");
                let tb = self.fresh_tmp("noovf_b");
                let tr = self.fresh_tmp("noovf_r");
                let a = var_atom(&ta, ct);
                let b = var_atom(&tb, ct);
                let rv = var_atom(&tr, ct);
                let ovf_cond = match op {
                    NoOvfOp::Add => {
                        if *signed {
                            CoreExpr::BinOp {
                                op: CoreBinOp::SLt,
                                ty: ct,
                                lhs: Box::new(CoreExpr::BinOp {
                                    op: CoreBinOp::And,
                                    ty: ct,
                                    lhs: Box::new(CoreExpr::BinOp {
                                        op: CoreBinOp::Xor,
                                        ty: ct,
                                        lhs: Box::new(a.clone()),
                                        rhs: Box::new(rv.clone()),
                                        loc: loc.clone(),
                                    }),
                                    rhs: Box::new(CoreExpr::BinOp {
                                        op: CoreBinOp::Xor,
                                        ty: ct,
                                        lhs: Box::new(b.clone()),
                                        rhs: Box::new(rv.clone()),
                                        loc: loc.clone(),
                                    }),
                                    loc: loc.clone(),
                                }),
                                rhs: Box::new(int_atom(0, ct)),
                                loc: loc.clone(),
                            }
                        } else {
                            CoreExpr::BinOp {
                                op: CoreBinOp::ULt,
                                ty: ct,
                                lhs: Box::new(rv.clone()),
                                rhs: Box::new(a.clone()),
                                loc: loc.clone(),
                            }
                        }
                    }
                    NoOvfOp::Sub => {
                        if *signed {
                            CoreExpr::BinOp {
                                op: CoreBinOp::SLt,
                                ty: ct,
                                lhs: Box::new(CoreExpr::BinOp {
                                    op: CoreBinOp::And,
                                    ty: ct,
                                    lhs: Box::new(CoreExpr::BinOp {
                                        op: CoreBinOp::Xor,
                                        ty: ct,
                                        lhs: Box::new(a.clone()),
                                        rhs: Box::new(b.clone()),
                                        loc: loc.clone(),
                                    }),
                                    rhs: Box::new(CoreExpr::BinOp {
                                        op: CoreBinOp::Xor,
                                        ty: ct,
                                        lhs: Box::new(a.clone()),
                                        rhs: Box::new(rv.clone()),
                                        loc: loc.clone(),
                                    }),
                                    loc: loc.clone(),
                                }),
                                rhs: Box::new(int_atom(0, ct)),
                                loc: loc.clone(),
                            }
                        } else {
                            CoreExpr::BinOp {
                                op: CoreBinOp::ULt,
                                ty: ct,
                                lhs: Box::new(a.clone()),
                                rhs: Box::new(b.clone()),
                                loc: loc.clone(),
                            }
                        }
                    }
                    NoOvfOp::Mul => {
                        if *signed {
                            CoreExpr::If {
                                cond: Box::new(CoreExpr::BinOp {
                                    op: CoreBinOp::Eq,
                                    ty: ct,
                                    lhs: Box::new(b.clone()),
                                    rhs: Box::new(int_atom(0, ct)),
                                    loc: loc.clone(),
                                }),
                                then_br: Box::new(int_atom(0, CoreType::I1)),
                                else_br: Box::new(CoreExpr::If {
                                    cond: Box::new(CoreExpr::If {
                                        cond: Box::new(CoreExpr::BinOp {
                                            op: CoreBinOp::Eq,
                                            ty: ct,
                                            lhs: Box::new(a.clone()),
                                            rhs: Box::new(int_atom(signed_min_int(*w), ct)),
                                            loc: loc.clone(),
                                        }),
                                        then_br: Box::new(CoreExpr::BinOp {
                                            op: CoreBinOp::Eq,
                                            ty: ct,
                                            lhs: Box::new(b.clone()),
                                            rhs: Box::new(int_atom(all_ones_int(*w), ct)),
                                            loc: loc.clone(),
                                        }),
                                        else_br: Box::new(int_atom(0, CoreType::I1)),
                                        tys: vec![CoreType::I1],
                                        loc: loc.clone(),
                                    }),
                                    then_br: Box::new(int_atom(1, CoreType::I1)),
                                    else_br: Box::new(CoreExpr::BinOp {
                                        op: CoreBinOp::Ne,
                                        ty: ct,
                                        lhs: Box::new(CoreExpr::BinOp {
                                            op: CoreBinOp::SDiv,
                                            ty: ct,
                                            lhs: Box::new(rv.clone()),
                                            rhs: Box::new(b.clone()),
                                            loc: loc.clone(),
                                        }),
                                        rhs: Box::new(a.clone()),
                                        loc: loc.clone(),
                                    }),
                                    tys: vec![CoreType::I1],
                                    loc: loc.clone(),
                                }),
                                tys: vec![CoreType::I1],
                                loc: loc.clone(),
                            }
                        } else {
                            CoreExpr::If {
                                cond: Box::new(CoreExpr::BinOp {
                                    op: CoreBinOp::Eq,
                                    ty: ct,
                                    lhs: Box::new(b.clone()),
                                    rhs: Box::new(int_atom(0, ct)),
                                    loc: loc.clone(),
                                }),
                                then_br: Box::new(int_atom(0, CoreType::I1)),
                                else_br: Box::new(CoreExpr::BinOp {
                                    op: CoreBinOp::Ne,
                                    ty: ct,
                                    lhs: Box::new(CoreExpr::BinOp {
                                        op: CoreBinOp::UDiv,
                                        ty: ct,
                                        lhs: Box::new(rv.clone()),
                                        rhs: Box::new(b.clone()),
                                        loc: loc.clone(),
                                    }),
                                    rhs: Box::new(a.clone()),
                                    loc: loc.clone(),
                                }),
                                tys: vec![CoreType::I1],
                                loc: loc.clone(),
                            }
                        }
                    }
                };
                Some(CoreExpr::Let {
                    name: ta,
                    ty: ct,
                    rhs: Box::new(le),
                    body: Box::new(CoreExpr::Let {
                        name: tb,
                        ty: ct,
                        rhs: Box::new(re),
                        body: Box::new(CoreExpr::Let {
                            name: tr,
                            ty: ct,
                            rhs: Box::new(CoreExpr::BinOp {
                                op: cop,
                                ty: ct,
                                lhs: Box::new(a),
                                rhs: Box::new(b),
                                loc: loc.clone(),
                            }),
                            body: Box::new(CoreExpr::BinOp {
                                op: CoreBinOp::Xor,
                                ty: CoreType::I1,
                                lhs: Box::new(ovf_cond),
                                rhs: Box::new(int_atom(1, CoreType::I1)),
                                loc: loc.clone(),
                            }),
                            loc: loc.clone(),
                        }),
                        loc: loc.clone(),
                    }),
                    loc: loc.clone(),
                })
            }
        }
    }

    // ------------------------------------------------------------------------
    // Pure Predicate Lowering (for `CoreExpr::Assume`) & Lexical Facts
    // ------------------------------------------------------------------------

    /// Pure, branch-free, load-free, trap-free lowering of simple index terms for `Assume`.
    /// Forbids `in_slot` mutable var loads and variable shifts!
    fn lower_pure_ix(&self, ix: &Ix, env: &VarEnv, loc: &Loc) -> Option<(CoreExpr, CoreType)> {
        match ix {
            Ix::Lit(val, w) => {
                let ct = int_core_ty(*w)?;
                Some((int_atom(*val, ct), ct))
            }
            Ix::Var(name, w, _) => {
                let vi = env.get(name)?;
                let ct = int_core_ty(*w)?;
                if vi.in_slot {
                    return None;
                }
                let Type::Int(_, signed) = vi.ty else {
                    return None;
                };
                let vct = vi.core_ty;
                let raw = var_atom(&vi.core_name, vct);
                if vct == ct {
                    Some((raw, ct))
                } else if vct.int_bits()? < ct.int_bits()? {
                    Some((
                        CoreExpr::UnOp {
                            op: if signed { CoreUnOp::Sext } else { CoreUnOp::Zext },
                            from_ty: vct,
                            to_ty: ct,
                            arg: Box::new(raw),
                            loc: loc.clone(),
                        },
                        ct,
                    ))
                } else {
                    Some((
                        CoreExpr::UnOp {
                            op: CoreUnOp::Trunc,
                            from_ty: vct,
                            to_ty: ct,
                            arg: Box::new(raw),
                            loc: loc.clone(),
                        },
                        ct,
                    ))
                }
            }
            Ix::BinOp(op, l, r, w) => {
                let ct = int_core_ty(*w)?;
                let safe_op = match op {
                    IxBinOp::Add => CoreBinOp::Add,
                    IxBinOp::Sub => CoreBinOp::Sub,
                    IxBinOp::Mul => CoreBinOp::Mul,
                    IxBinOp::BitAnd => CoreBinOp::And,
                    IxBinOp::BitOr => CoreBinOp::Or,
                    IxBinOp::BitXor => CoreBinOp::Xor,
                    IxBinOp::Shl => match r.as_ref() {
                        Ix::Lit(v, _) if *v >= 0 && *v < *w as i128 => CoreBinOp::Shl,
                        _ => return None,
                    },
                    IxBinOp::LShr => match r.as_ref() {
                        Ix::Lit(v, _) if *v >= 0 && *v < *w as i128 => CoreBinOp::LShr,
                        _ => return None,
                    },
                    IxBinOp::AShr => match r.as_ref() {
                        Ix::Lit(v, _) if *v >= 0 && *v < *w as i128 => CoreBinOp::AShr,
                        _ => return None,
                    },
                };
                let (le, lt) = self.lower_pure_ix(l, env, loc)?;
                let (re, rt) = self.lower_pure_ix(r, env, loc)?;
                if lt != ct || rt != ct {
                    return None;
                }
                Some((
                    CoreExpr::BinOp {
                        op: safe_op,
                        ty: ct,
                        lhs: Box::new(le),
                        rhs: Box::new(re),
                        loc: loc.clone(),
                    },
                    ct,
                ))
            }
            Ix::UnOp(op, a, w) => {
                let ct = int_core_ty(*w)?;
                let (ae, at) = self.lower_pure_ix(a, env, loc)?;
                if at != ct {
                    return None;
                }
                let ce = match op {
                    IxUnOp::Neg => CoreExpr::BinOp {
                        op: CoreBinOp::Sub,
                        ty: ct,
                        lhs: Box::new(int_atom(0, ct)),
                        rhs: Box::new(ae),
                        loc: loc.clone(),
                    },
                    IxUnOp::BitNot => CoreExpr::BinOp {
                        op: CoreBinOp::Xor,
                        ty: ct,
                        lhs: Box::new(ae),
                        rhs: Box::new(int_atom(all_ones_int(*w), ct)),
                        loc: loc.clone(),
                    },
                };
                Some((ce, ct))
            }
            Ix::Cast(op, a, fw, tw) => {
                let fct = int_core_ty(*fw)?;
                let tct = int_core_ty(*tw)?;
                let (ae, at) = self.lower_pure_ix(a, env, loc)?;
                if at != fct {
                    return None;
                }
                if fct == tct {
                    Some((ae, tct))
                } else {
                    let cop = match op {
                        IxCastOp::Zext => CoreUnOp::Zext,
                        IxCastOp::Sext => CoreUnOp::Sext,
                        IxCastOp::Trunc => CoreUnOp::Trunc,
                    };
                    Some((
                        CoreExpr::UnOp {
                            op: cop,
                            from_ty: fct,
                            to_ty: tct,
                            arg: Box::new(ae),
                            loc: loc.clone(),
                        },
                        tct,
                    ))
                }
            }
            Ix::SizeOf(ty) => {
                let sz = self.layout().type_size(ty).ok()? as i128;
                Some((int_atom(sz, CoreType::I64), CoreType::I64))
            }
        }
    }

    fn lower_pure_ip(&self, ip: &Ip, env: &VarEnv, loc: &Loc) -> Option<CoreExpr> {
        match ip {
            Ip::Bool(v) => Some(int_atom(if *v { 1 } else { 0 }, CoreType::I1)),
            Ip::Cmp(op, l, r, signed) => {
                let (le, ct1) = self.lower_pure_ix(l, env, loc)?;
                let (re, ct2) = self.lower_pure_ix(r, env, loc)?;
                if ct1 != ct2 {
                    return None;
                }
                let cop = match (op, *signed) {
                    (IxCmpOp::Eq, _) => CoreBinOp::Eq,
                    (IxCmpOp::Ne, _) => CoreBinOp::Ne,
                    (IxCmpOp::Lt, true) => CoreBinOp::SLt,
                    (IxCmpOp::Lt, false) => CoreBinOp::ULt,
                    (IxCmpOp::Le, true) => CoreBinOp::SLe,
                    (IxCmpOp::Le, false) => CoreBinOp::ULe,
                    (IxCmpOp::Gt, true) => CoreBinOp::SGt,
                    (IxCmpOp::Gt, false) => CoreBinOp::UGt,
                    (IxCmpOp::Ge, true) => CoreBinOp::SGe,
                    (IxCmpOp::Ge, false) => CoreBinOp::UGe,
                };
                Some(CoreExpr::BinOp {
                    op: cop,
                    ty: ct1,
                    lhs: Box::new(le),
                    rhs: Box::new(re),
                    loc: loc.clone(),
                })
            }
            Ip::Not(p) => {
                let lp = self.lower_pure_ip(p, env, loc)?;
                Some(CoreExpr::BinOp {
                    op: CoreBinOp::Xor,
                    ty: CoreType::I1,
                    lhs: Box::new(lp),
                    rhs: Box::new(int_atom(1, CoreType::I1)),
                    loc: loc.clone(),
                })
            }
            Ip::And(ps) => {
                let mut lps = Vec::with_capacity(ps.len());
                for p in ps {
                    lps.push(self.lower_pure_ip(p, env, loc)?);
                }
                let mut it = lps.into_iter();
                let Some(first) = it.next() else {
                    return Some(int_atom(1, CoreType::I1));
                };
                Some(it.fold(first, |acc, p| CoreExpr::BinOp {
                    op: CoreBinOp::And,
                    ty: CoreType::I1,
                    lhs: Box::new(acc),
                    rhs: Box::new(p),
                    loc: loc.clone(),
                }))
            }
            Ip::Or(ps) => {
                // Soundness: return None if ANY disjunct fails to lower!
                let mut lps = Vec::with_capacity(ps.len());
                for p in ps {
                    lps.push(self.lower_pure_ip(p, env, loc)?);
                }
                let mut it = lps.into_iter();
                let Some(first) = it.next() else {
                    return Some(int_atom(0, CoreType::I1));
                };
                Some(it.fold(first, |acc, p| CoreExpr::BinOp {
                    op: CoreBinOp::Or,
                    ty: CoreType::I1,
                    lhs: Box::new(acc),
                    rhs: Box::new(p),
                    loc: loc.clone(),
                }))
            }
            Ip::NoOvf(_, _, _, _, _) => None,
        }
    }

    fn lower_assume_conjuncts(&self, preds: &[&Ip], env: &VarEnv, loc: &Loc) -> Vec<CoreExpr> {
        let mut out = Vec::new();
        for p in preds {
            if matches!(p, Ip::Bool(_)) || ip_ast_size(p) > 12 {
                continue;
            }
            if let Some(ce) = self.lower_pure_ip(p, env, loc) {
                out.push(CoreExpr::Assume {
                    cond: Box::new(ce),
                    loc: loc.clone(),
                });
            }
        }
        out
    }

    fn imm_int_var_core(
        name: &str,
        env: &VarEnv,
        expected_w: u32,
        expected_signed: bool,
    ) -> Option<String> {
        let vi = env.get(name)?;
        if vi.in_slot {
            return None;
        }
        if matches!(vi.ty, Type::Int(w, s) if w == expected_w && s == expected_signed) {
            Some(vi.core_name.clone())
        } else {
            None
        }
    }

    fn extract_cmp_facts(
        op: IxCmpOp,
        w: u32,
        signed: bool,
        lcore: Option<String>,
        rcore: Option<String>,
        lconst: Option<i128>,
        rconst: Option<i128>,
        facts: &LFacts,
    ) -> LFacts {
        let umax = ((1u128 << w) - 1) as i128;
        let mut out = facts.clone();
        let add_nz = |f: &mut LFacts, c: &Option<String>| {
            if let Some(ref s) = c {
                f.nonzero.insert(s.clone());
            }
        };
        let add_lt = |f: &mut LFacts, c: &Option<String>| {
            if let Some(ref s) = c {
                f.lt_upper.insert(s.clone());
            }
        };
        let add_ge = |f: &mut LFacts, a: &Option<String>, b: &Option<String>| {
            if let (Some(ref sa), Some(ref sb)) = (a, b) {
                f.ge_pairs.insert((sa.clone(), sb.clone()));
            }
        };

        // Nonzero facts (signed and unsigned)
        match op {
            IxCmpOp::Ne => {
                if rconst == Some(0) {
                    add_nz(&mut out, &lcore);
                }
                if lconst == Some(0) {
                    add_nz(&mut out, &rcore);
                }
            }
            IxCmpOp::Eq => {
                if matches!(rconst, Some(v) if v != 0) {
                    add_nz(&mut out, &lcore);
                }
                if matches!(lconst, Some(v) if v != 0) {
                    add_nz(&mut out, &rcore);
                }
            }
            IxCmpOp::Gt => {
                if !signed {
                    add_nz(&mut out, &lcore);
                } else {
                    if matches!(rconst, Some(v) if v >= 0) {
                        add_nz(&mut out, &lcore);
                    }
                    if matches!(lconst, Some(v) if v <= 0) {
                        add_nz(&mut out, &rcore);
                    }
                }
            }
            IxCmpOp::Lt => {
                if !signed {
                    add_nz(&mut out, &rcore);
                } else {
                    if matches!(rconst, Some(v) if v <= 0) {
                        add_nz(&mut out, &lcore);
                    }
                    if matches!(lconst, Some(v) if v >= 0) {
                        add_nz(&mut out, &rcore);
                    }
                }
            }
            IxCmpOp::Ge => {
                if matches!(rconst, Some(v) if v > 0) {
                    add_nz(&mut out, &lcore);
                }
                if signed && matches!(lconst, Some(v) if v < 0) {
                    add_nz(&mut out, &rcore);
                }
            }
            IxCmpOp::Le => {
                if matches!(lconst, Some(v) if v > 0) {
                    add_nz(&mut out, &rcore);
                }
                if signed && matches!(rconst, Some(v) if v < 0) {
                    add_nz(&mut out, &lcore);
                }
            }
        }

        // Unsigned upper-bound (`lt_upper`) and ordering (`ge_pairs`) facts
        if !signed {
            match op {
                IxCmpOp::Lt => {
                    add_lt(&mut out, &lcore);
                    add_ge(&mut out, &rcore, &lcore);
                }
                IxCmpOp::Gt => {
                    add_lt(&mut out, &rcore);
                    add_ge(&mut out, &lcore, &rcore);
                }
                IxCmpOp::Le => {
                    if matches!(rconst, Some(v) if v < umax) {
                        add_lt(&mut out, &lcore);
                    }
                    add_ge(&mut out, &rcore, &lcore);
                }
                IxCmpOp::Ge => {
                    if matches!(lconst, Some(v) if v < umax) {
                        add_lt(&mut out, &rcore);
                    }
                    add_ge(&mut out, &lcore, &rcore);
                }
                IxCmpOp::Ne => {
                    if rconst == Some(umax) {
                        add_lt(&mut out, &lcore);
                    }
                    if lconst == Some(umax) {
                        add_lt(&mut out, &rcore);
                    }
                }
                IxCmpOp::Eq => {
                    if matches!(rconst, Some(v) if v < umax) {
                        add_lt(&mut out, &lcore);
                    }
                    if matches!(lconst, Some(v) if v < umax) {
                        add_lt(&mut out, &rcore);
                    }
                    add_ge(&mut out, &lcore, &rcore);
                    add_ge(&mut out, &rcore, &lcore);
                }
            }
        }
        out
    }

    fn extract_ip_facts(ip: &Ip, env: &VarEnv, facts: &LFacts, truth: bool) -> LFacts {
        match ip {
            Ip::And(ps) => {
                if truth {
                    ps.iter()
                        .fold(facts.clone(), |f, p| Self::extract_ip_facts(p, env, &f, true))
                } else {
                    facts.clone()
                }
            }
            Ip::Or(ps) => {
                if !truth {
                    ps.iter()
                        .fold(facts.clone(), |f, p| Self::extract_ip_facts(p, env, &f, false))
                } else {
                    facts.clone()
                }
            }
            Ip::Not(p) => Self::extract_ip_facts(p, env, facts, !truth),
            Ip::Cmp(op, l, r, signed) => {
                let eff_op = if truth { *op } else { op.negate() };
                let w = match (l, r) {
                    (Ix::Var(_, w, _), _)
                    | (_, Ix::Var(_, w, _))
                    | (Ix::Lit(_, w), _)
                    | (_, Ix::Lit(_, w)) => *w,
                    _ => return facts.clone(),
                };
                if !matches!(w, 8 | 16 | 32 | 64) {
                    return facts.clone();
                }
                let lc = match l {
                    Ix::Var(n, vw, _) if *vw == w => Self::imm_int_var_core(n, env, w, *signed),
                    _ => None,
                };
                let rc = match r {
                    Ix::Var(n, vw, _) if *vw == w => Self::imm_int_var_core(n, env, w, *signed),
                    _ => None,
                };
                let lk = match l {
                    Ix::Lit(v, _) => Some(norm_int_lit(w, *signed, *v)),
                    _ => None,
                };
                let rk = match r {
                    Ix::Lit(v, _) => Some(norm_int_lit(w, *signed, *v)),
                    _ => None,
                };
                Self::extract_cmp_facts(eff_op, w, *signed, lc, rc, lk, rk, facts)
            }
            _ => facts.clone(),
        }
    }

    fn extract_expr_facts(e: &Expr, truth: bool, env: &VarEnv, facts: &LFacts) -> LFacts {
        match &e.kind {
            ExprKind::Prim { op, args, .. } => match op.as_str() {
                "likely" | "unlikely" if args.len() == 1 => {
                    Self::extract_expr_facts(&args[0], truth, env, facts)
                }
                "not" if args.len() == 1 => Self::extract_expr_facts(&args[0], !truth, env, facts),
                "and" => {
                    if truth {
                        args.iter().fold(facts.clone(), |f, a| {
                            Self::extract_expr_facts(a, true, env, &f)
                        })
                    } else {
                        facts.clone()
                    }
                }
                "or" => {
                    if !truth {
                        args.iter().fold(facts.clone(), |f, a| {
                            Self::extract_expr_facts(a, false, env, &f)
                        })
                    } else {
                        facts.clone()
                    }
                }
                "=" | "!=" | "<" | "<=" | ">" | ">=" if args.len() == 2 => {
                    let cmp_op = match op.as_str() {
                        "=" => IxCmpOp::Eq,
                        "!=" => IxCmpOp::Ne,
                        "<" => IxCmpOp::Lt,
                        "<=" => IxCmpOp::Le,
                        ">" => IxCmpOp::Gt,
                        _ => IxCmpOp::Ge,
                    };
                    let eff_op = if truth { cmp_op } else { cmp_op.negate() };
                    let lhs = &args[0];
                    let rhs = &args[1];
                    let Some(Type::Int(w, signed)) = lhs.ty else {
                        return facts.clone();
                    };
                    let lc = match &lhs.kind {
                        ExprKind::Var { name, top_ref: None } => {
                            Self::imm_int_var_core(name, env, w, signed)
                        }
                        _ => None,
                    };
                    let rc = match &rhs.kind {
                        ExprKind::Var { name, top_ref: None } => {
                            Self::imm_int_var_core(name, env, w, signed)
                        }
                        _ => None,
                    };
                    let lk = match lhs.kind {
                        ExprKind::Int(v) => Some(norm_int_lit(w, signed, v)),
                        _ => None,
                    };
                    let rk = match rhs.kind {
                        ExprKind::Int(v) => Some(norm_int_lit(w, signed, v)),
                        _ => None,
                    };
                    Self::extract_cmp_facts(eff_op, w, signed, lc, rc, lk, rk, facts)
                }
                _ => facts.clone(),
            },
            _ => facts.clone(),
        }
    }

    // ------------------------------------------------------------------------
    // Return & Abort Unwinding Helpers
    // ------------------------------------------------------------------------

    fn emit_fn_return(
        &mut self,
        val_expr: CoreExpr,
        state: &LState<'a>,
        loc: Loc,
    ) -> Result<CoreExpr, String> {
        let abi = self.cur_abi.clone().unwrap();
        let clean_expr = self.run_cleanups(&state.cleanups, &state.live_vars, loc.clone())?;
        if abi.sret {
            let sz = self.layout().type_size(&abi.ret_type)?;
            let al = self.layout().type_align(&abi.ret_type)?.max(1);
            let sret_atom = var_atom("__sret", CoreType::Ptr);
            let cp = if sz > 0 && !is_same_ptr_atom(&val_expr, &sret_atom) {
                CoreExpr::Memcpy {
                    dst: Box::new(sret_atom),
                    src: Box::new(val_expr),
                    nbytes: Box::new(int_atom(sz as i128, CoreType::I64)),
                    align: al,
                    loc: loc.clone(),
                }
            } else {
                empty_begin(loc.clone())
            };
            let ret_vals = abi
                .tag_ty
                .map(|tt| vec![int_atom(0, tt)])
                .unwrap_or_default();
            Ok(c_seq(
                vec![
                    cp,
                    clean_expr,
                    CoreExpr::Return {
                        vals: ret_vals,
                        loc: loc.clone(),
                    },
                ],
                loc,
            ))
        } else if matches!(abi.ret_type, Type::Unit | Type::Never) {
            let ret_vals = abi
                .tag_ty
                .map(|tt| vec![int_atom(0, tt)])
                .unwrap_or_default();
            Ok(c_seq(
                vec![
                    val_expr,
                    clean_expr,
                    CoreExpr::Return {
                        vals: ret_vals,
                        loc: loc.clone(),
                    },
                ],
                loc,
            ))
        } else {
            let cty = type_to_core_scalar(&abi.ret_type)?;
            let rtmp = self.fresh_tmp("ret");
            let ret_vals = match abi.tag_ty {
                Some(tt) => vec![int_atom(0, tt), var_atom(&rtmp, cty)],
                None => vec![var_atom(&rtmp, cty)],
            };
            Ok(CoreExpr::Let {
                name: rtmp,
                ty: cty,
                rhs: Box::new(val_expr),
                body: Box::new(c_seq(
                    vec![
                        clean_expr,
                        CoreExpr::Return {
                            vals: ret_vals,
                            loc: loc.clone(),
                        },
                    ],
                    loc.clone(),
                )),
                loc,
            })
        }
    }

    fn emit_fn_abort_return(
        &mut self,
        eff_ref: &KRef,
        state: &LState<'a>,
        loc: Loc,
        payload_writer: Option<PayloadWriter<'a>>,
    ) -> Result<CoreExpr, String> {
        let abi = self.cur_abi.clone().unwrap();
        let pw_ce = match (payload_writer, abi.apayload) {
            (Some(pw), true) => pw(self, var_atom("__apayload", CoreType::Ptr))?,
            _ => empty_begin(loc.clone()),
        };
        let clean_expr = self.run_cleanups(&state.cleanups, &state.live_vars, loc.clone())?;
        let Some(tag_ty) = abi.tag_ty else {
            return Err(format!(
                "bedrock [lower]: {}: abort `{}` escaping function `{}` with no abort effects",
                loc, eff_ref.name, self.cur_fn_name
            ));
        };
        let tag_val = if tag_ty == CoreType::I1 {
            int_atom(1, CoreType::I1)
        } else {
            int_atom(self.abort_id_of(eff_ref)? as i128, CoreType::I32)
        };
        let mut ret_vals = vec![tag_val];
        for &rt in &abi.ret_types[1..] {
            ret_vals.push(undef_atom(rt));
        }
        Ok(c_seq(
            vec![
                pw_ce,
                clean_expr,
                CoreExpr::Return {
                    vals: ret_vals,
                    loc: loc.clone(),
                },
            ],
            loc,
        ))
    }

    fn abort_edge_tag(
        &mut self,
        h: &ActiveHandler,
        eff_ref: &KRef,
        live: &BTreeSet<String>,
    ) -> Result<i32, String> {
        let incoming: BTreeSet<String> = live.intersection(&h.entry_live).cloned().collect();
        let canon = self.canonical_effect_ref(eff_ref);
        if let Some(paths) = self.handler_edges[h.edges_id].get(&canon) {
            for (tag, lv) in paths {
                if *lv == incoming {
                    return Ok(*tag);
                }
            }
        }
        let is_first = self.handler_edges[h.edges_id]
            .get(&canon)
            .map_or(true, |v| v.is_empty());
        let tag = if is_first {
            self.abort_id_of(&canon)?
        } else {
            self.next_local_tag -= 1;
            self.next_local_tag
        };
        self.handler_edges[h.edges_id]
            .entry(canon)
            .or_default()
            .push((tag, incoming));
        Ok(tag)
    }

    fn emit_known_abort(
        &mut self,
        eff_ref: &KRef,
        state: &LState<'a>,
        loc: Loc,
        payload_writer: Option<PayloadWriter<'a>>,
    ) -> Result<CoreExpr, String> {
        let canon = self.canonical_effect_ref(eff_ref);
        let target_h = state
            .handlers
            .iter()
            .find(|h| h.eff_set.contains(&canon))
            .cloned();
        match target_h {
            None => self.emit_fn_abort_return(&canon, state, loc, payload_writer),
            Some(h) => {
                let lctx = state.loop_ctx.clone().ok_or_else(|| {
                    format!(
                        "bedrock [lower]: {}: internal error: active handler without loop_ctx",
                        loc
                    )
                })?;
                let pw_ce = match (payload_writer, h.payload_slot.clone()) {
                    (Some(pw), Some(pslot)) => pw(self, pslot)?,
                    _ => empty_begin(loc.clone()),
                };
                let to_run = if state.cleanups.len() > h.scope_depth {
                    &state.cleanups[h.scope_depth..]
                } else {
                    &[]
                };
                let clean_expr = self.run_cleanups(to_run, &state.live_vars, loc.clone())?;
                let tag = self.abort_edge_tag(&h, &canon, &state.live_vars)?;
                let mut bvals = vec![int_atom(tag as i128, CoreType::I32)];
                for &rt in &lctx.break_val_tys {
                    bvals.push(undef_atom(rt));
                }
                Ok(c_seq(
                    vec![
                        pw_ce,
                        clean_expr,
                        CoreExpr::Break {
                            label: None,
                            vals: bvals,
                            loc: loc.clone(),
                        },
                    ],
                    loc,
                ))
            }
        }
    }

    fn relay_abort(
        &self,
        tag_i32_atom: CoreExpr,
        state: &LState<'a>,
        loc: Loc,
    ) -> Result<CoreExpr, String> {
        let lctx = state.loop_ctx.as_ref().ok_or_else(|| {
            format!(
                "bedrock [lower]: {}: internal error: relay_abort without loop_ctx",
                loc
            )
        })?;
        let mut bvals = vec![tag_i32_atom];
        for &rt in &lctx.break_val_tys {
            bvals.push(undef_atom(rt));
        }
        Ok(CoreExpr::Break {
            label: None,
            vals: bvals,
            loc,
        })
    }
}


// ============================================================================
// CPS Address, Borrow, Staging, Bounds, Lookup, Branch, & Call-Args Helpers
// ============================================================================

impl<'a> LowerCtx<'a> {
    fn maybe_consume_var(&self, e: &Expr, env: &VarEnv, mut state: LState<'a>) -> LState<'a> {
        if let ExprKind::Var { name, top_ref: None } = &e.kind {
            if let Some(vi) = env.get(name) {
                if vi.mode == Mode::Owned && state.live_vars.contains(&vi.core_name) {
                    state.live_vars.remove(&vi.core_name);
                }
            }
        }
        state
    }

    fn lower_addr_scoped_k(
        &mut self,
        e: &'a Expr,
        env: &VarEnv,
        state: LState<'a>,
        track_temps: bool,
        k: AddrCont<'a>,
    ) -> Result<CoreExpr, String> {
        match &e.kind {
            ExprKind::Var {
                top_ref: Some(cref),
                ..
            } => {
                let (bytes, al) = self.const_storage_spec(cref)?;
                let ptr_tmp = self.fresh_tmp("cptr");
                let body = k(self, var_atom(&ptr_tmp, CoreType::Ptr), state, Vec::new())?;
                Ok(CoreExpr::Let {
                    name: ptr_tmp,
                    ty: CoreType::Ptr,
                    rhs: Box::new(CoreExpr::Storage {
                        scope: CoreStorageScope::Static,
                        name: None,
                        bytes,
                        align: al,
                        loc: e.loc.clone(),
                    }),
                    body: Box::new(body),
                    loc: e.loc.clone(),
                })
            }
            ExprKind::Var {
                name,
                top_ref: None,
            } => {
                let vi = env.get(name).ok_or_else(|| {
                    format!(
                        "bedrock [lower]: {}: unbound var `{}` in `{}`",
                        e.loc, name, self.cur_fn_name
                    )
                })?;
                if vi.in_slot || matches!(vi.ty, Type::Slice(_, _)) {
                    k(self, var_atom(&vi.core_name, CoreType::Ptr), state, Vec::new())
                } else {
                    let ty = e.ty.as_ref().unwrap_or(&vi.ty);
                    let cty = vi.core_ty;
                    let sz = self.layout().type_size(ty)?.max(1);
                    let al = self.layout().type_align(ty)?.max(1);
                    let sl = self.fresh_tmp("addr_tmp");
                    let sl_atom = var_atom(&sl, CoreType::Ptr);
                    let v_atom = var_atom(&vi.core_name, cty);
                    let cont = k(self, sl_atom.clone(), state, Vec::new())?;
                    let body = if cty == CoreType::Void {
                        cont
                    } else {
                        c_seq(
                            vec![
                                CoreExpr::Store {
                                    ty: cty,
                                    addr: Box::new(sl_atom),
                                    val: Box::new(v_atom),
                                    align: al,
                                    loc: e.loc.clone(),
                                },
                                cont,
                            ],
                            e.loc.clone(),
                        )
                    };
                    Ok(CoreExpr::Let {
                        name: sl,
                        ty: CoreType::Ptr,
                        rhs: Box::new(CoreExpr::StackSlot {
                            size: sz,
                            align: al,
                            loc: e.loc.clone(),
                        }),
                        body: Box::new(body),
                        loc: e.loc.clone(),
                    })
                }
            }
            ExprKind::Field { target, field_name } => {
                let loc = e.loc.clone();
                let fname = field_name.clone();
                self.lower_addr_scoped_k(
                    target,
                    env,
                    state,
                    track_temps,
                    Box::new(move |ctx, sptr, st1, temps| {
                        let tty = target.ty_ref();
                        let (sref, targs): (&KRef, &[Type]) = match tty {
                            Type::Struct(sr, ta) => (sr, ta),
                            Type::Actor(ar) => (ar, &[]),
                            _ => {
                                return Err(format!(
                                    "bedrock [lower]: {}: field on non-struct: {}",
                                    loc, tty
                                ));
                            }
                        };
                        let sinfo = ctx.layout().struct_layout(sref, targs)?;
                        let foff = *sinfo.field_offsets.get(&fname).ok_or_else(|| {
                            format!(
                                "bedrock [lower]: {}: unknown field `{}` on `{}`",
                                loc, fname, sref.name
                            )
                        })?;
                        if foff == 0 {
                            k(ctx, sptr, st1, temps)
                        } else {
                            let fp = ctx.fresh_tmp("faddr");
                            let body = k(ctx, var_atom(&fp, CoreType::Ptr), st1, temps)?;
                            Ok(CoreExpr::Let {
                                name: fp,
                                ty: CoreType::Ptr,
                                rhs: Box::new(inbounds_off(sptr, foff, loc.clone())),
                                body: Box::new(body),
                                loc,
                            })
                        }
                    }),
                )
            }
            ExprKind::Prim { op, args, .. }
                if matches!(op.as_str(), "box-deref" | "shared-deref" | "in-deref")
                    && !args.is_empty() =>
            {
                let op_str = op.clone();
                let loc = e.loc.clone();
                self.lower_k_borrow_ptr_scoped(
                    &args[0],
                    env,
                    state,
                    Box::new(move |ctx, ptr, st1, temps| {
                        if op_str == "shared-deref" {
                            let Type::Shared(elem_ty) = args[0].ty_ref() else {
                                return Err(format!(
                                    "bedrock [lower]: {}: shared-deref on {}",
                                    loc,
                                    args[0].ty_ref()
                                ));
                            };
                            let (_tsz, _tal, val_off) =
                                ctx.layout().shared_header_layout(elem_ty)?;
                            let fp = ctx.fresh_tmp("sh_val");
                            let body = k(ctx, var_atom(&fp, CoreType::Ptr), st1, temps)?;
                            Ok(CoreExpr::Let {
                                name: fp,
                                ty: CoreType::Ptr,
                                rhs: Box::new(inbounds_off(ptr, val_off, loc.clone())),
                                body: Box::new(body),
                                loc,
                            })
                        } else {
                            k(ctx, ptr, st1, temps)
                        }
                    }),
                )
            }
            _ => {
                let ty = e.ty_ref().clone();
                let loc = e.loc.clone();
                let owned_temp = track_temps
                    && self.layout().is_resource(&ty)
                    && !is_epoch_load_expr(e);
                self.lower_k(
                    e,
                    env,
                    state,
                    None,
                    Box::new(move |ctx, v, st1| {
                        if ty.is_aggregate() || matches!(ty, Type::Slice(_, _)) {
                            if owned_temp {
                                if is_atom(&v) {
                                    let cl = Cleanup::DropValue {
                                        val: v.clone(),
                                        ty: ty.clone(),
                                        loc: loc.clone(),
                                    };
                                    let mut st2 = st1;
                                    st2.cleanups.push(cl.clone());
                                    k(ctx, v, st2, vec![cl])
                                } else {
                                    let rv = ctx.fresh_tmp("rval_res");
                                    let ptr_atom = var_atom(&rv, CoreType::Ptr);
                                    let cl = Cleanup::DropValue {
                                        val: ptr_atom.clone(),
                                        ty: ty.clone(),
                                        loc: loc.clone(),
                                    };
                                    let mut st2 = st1;
                                    st2.cleanups.push(cl.clone());
                                    let body = k(ctx, ptr_atom, st2, vec![cl])?;
                                    Ok(CoreExpr::Let {
                                        name: rv,
                                        ty: CoreType::Ptr,
                                        rhs: Box::new(v),
                                        body: Box::new(body),
                                        loc,
                                    })
                                }
                            } else {
                                k(ctx, v, st1, Vec::new())
                            }
                        } else {
                            let cty = type_to_core_scalar(&ty)?;
                            let sz = ctx.layout().type_size(&ty)?.max(1);
                            let al = ctx.layout().type_align(&ty)?.max(1);
                            let sl = ctx.fresh_tmp("rval_slot");
                            let sl_atom = var_atom(&sl, CoreType::Ptr);
                            let (st2, temps) = if owned_temp {
                                let cl = Cleanup::DropAtAddr {
                                    addr: sl_atom.clone(),
                                    ty: ty.clone(),
                                    align: al,
                                    loc: loc.clone(),
                                };
                                let mut s = st1;
                                s.cleanups.push(cl.clone());
                                (s, vec![cl])
                            } else {
                                (st1, Vec::new())
                            };
                            let cont = k(ctx, sl_atom.clone(), st2, temps)?;
                            let body = if cty == CoreType::Void {
                                c_seq(vec![v, cont], loc.clone())
                            } else {
                                c_seq(
                                    vec![
                                        CoreExpr::Store {
                                            ty: cty,
                                            addr: Box::new(sl_atom),
                                            val: Box::new(v),
                                            align: al,
                                            loc: loc.clone(),
                                        },
                                        cont,
                                    ],
                                    loc.clone(),
                                )
                            };
                            Ok(CoreExpr::Let {
                                name: sl,
                                ty: CoreType::Ptr,
                                rhs: Box::new(CoreExpr::StackSlot {
                                    size: sz,
                                    align: al,
                                    loc: loc.clone(),
                                }),
                                body: Box::new(body),
                                loc,
                            })
                        }
                    }),
                )
            }
        }
    }

    fn lower_addr_k(
        &mut self,
        e: &'a Expr,
        env: &VarEnv,
        state: LState<'a>,
        k: Cont<'a>,
    ) -> Result<CoreExpr, String> {
        self.lower_addr_scoped_k(
            e,
            env,
            state,
            false,
            Box::new(move |ctx, ptr_ce, st1, _temps| k(ctx, ptr_ce, st1)),
        )
    }

    fn finish_with_temp_drops(
        &mut self,
        temps: &[Cleanup<'a>],
        outer_cleanups: Vec<Cleanup<'a>>,
        st_after: LState<'a>,
        val_ce: CoreExpr,
        res_cty: CoreType,
        loc: Loc,
        return_slot: Option<&CoreExpr>,
        k: Cont<'a>,
    ) -> Result<CoreExpr, String> {
        let mut st_popped = st_after.clone();
        st_popped.cleanups = outer_cleanups;
        if temps.is_empty() {
            return k(self, val_ce, st_popped);
        }
        let clean_ce = self.run_cleanups(temps, &st_after.live_vars, loc.clone())?;
        if res_cty == CoreType::Void {
            let cont = k(self, empty_begin(loc.clone()), st_popped)?;
            Ok(c_seq(vec![val_ce, clean_ce, cont], loc))
        } else if let Some(rs) = return_slot {
            if is_same_ptr_atom(&val_ce, rs) {
                let cont = k(self, rs.clone(), st_popped)?;
                return Ok(c_seq(vec![clean_ce, cont], loc));
            }
            if is_atom(&val_ce) {
                let cont = k(self, val_ce, st_popped)?;
                Ok(c_seq(vec![clean_ce, cont], loc))
            } else {
                let t = self.fresh_tmp("td_res");
                let cont = k(self, var_atom(&t, res_cty), st_popped)?;
                Ok(CoreExpr::Let {
                    name: t,
                    ty: res_cty,
                    rhs: Box::new(val_ce),
                    body: Box::new(c_seq(vec![clean_ce, cont], loc.clone())),
                    loc,
                })
            }
        } else if is_atom(&val_ce) {
            let cont = k(self, val_ce, st_popped)?;
            Ok(c_seq(vec![clean_ce, cont], loc))
        } else {
            let t = self.fresh_tmp("td_res");
            let cont = k(self, var_atom(&t, res_cty), st_popped)?;
            Ok(CoreExpr::Let {
                name: t,
                ty: res_cty,
                rhs: Box::new(val_ce),
                body: Box::new(c_seq(vec![clean_ce, cont], loc.clone())),
                loc,
            })
        }
    }

    fn stage_arg(
        &self,
        mut st: LState<'a>,
        val: CoreExpr,
        ty: &Type,
        loc: Loc,
        has_rest: bool,
    ) -> LState<'a> {
        if has_rest && self.layout().is_resource(ty) {
            st.cleanups.push(Cleanup::DropValue {
                val,
                ty: ty.clone(),
                loc,
            });
        }
        st
    }

    fn lower_list_k(
        &mut self,
        exprs: &'a [Expr],
        env: &VarEnv,
        state: LState<'a>,
        k: ListCont<'a>,
    ) -> Result<CoreExpr, String> {
        let outer_cleanups = state.cleanups.clone();
        self.lower_list_k_rec(0, exprs, outer_cleanups, Vec::new(), env.clone(), state, k)
    }

    fn lower_list_k_rec(
        &mut self,
        idx: usize,
        exprs: &'a [Expr],
        outer_cleanups: Vec<Cleanup<'a>>,
        mut acc: Vec<CoreExpr>,
        env: VarEnv,
        mut st: LState<'a>,
        k: ListCont<'a>,
    ) -> Result<CoreExpr, String> {
        if idx >= exprs.len() {
            st.cleanups = outer_cleanups;
            return k(self, acc, st);
        }
        let e = &exprs[idx];
        let has_rest = idx + 1 < exprs.len();
        let env_cl = env.clone();
        self.lower_k(
            e,
            &env,
            st,
            None,
            Box::new(move |ctx, v, st1| {
                let ety = e.ty_ref();
                let cty = expr_result_core_ty(ety)?;
                if is_atom(&v) {
                    let st2 = if is_epoch_load_expr(e) {
                        st1
                    } else {
                        ctx.stage_arg(st1, v.clone(), ety, e.loc.clone(), has_rest)
                    };
                    acc.push(v);
                    ctx.lower_list_k_rec(idx + 1, exprs, outer_cleanups, acc, env_cl, st2, k)
                } else if cty == CoreType::Void {
                    acc.push(int_atom(0, CoreType::I8));
                    let rest =
                        ctx.lower_list_k_rec(idx + 1, exprs, outer_cleanups, acc, env_cl, st1, k)?;
                    Ok(c_seq(vec![v, rest], e.loc.clone()))
                } else {
                    let t = ctx.fresh_tmp("arg");
                    let t_atom = var_atom(&t, cty);
                    let st2 = if is_epoch_load_expr(e) {
                        st1
                    } else {
                        ctx.stage_arg(st1, t_atom.clone(), ety, e.loc.clone(), has_rest)
                    };
                    acc.push(t_atom);
                    let rest =
                        ctx.lower_list_k_rec(idx + 1, exprs, outer_cleanups, acc, env_cl, st2, k)?;
                    Ok(CoreExpr::Let {
                        name: t,
                        ty: cty,
                        rhs: Box::new(v),
                        body: Box::new(rest),
                        loc: e.loc.clone(),
                    })
                }
            }),
        )
    }

    fn maybe_bounds_check(
        &mut self,
        target_expr: &Expr,
        idx_atom: CoreExpr,
        count_lit: usize,
        env: &VarEnv,
        loc: Loc,
        idx_signed: bool,
        body_ce: CoreExpr,
    ) -> CoreExpr {
        if !self.should_check(&loc) {
            return body_ce;
        }
        let body_checked = match target_expr.ty.as_ref() {
            Some(Type::Slice(_, len_ix)) => match self.lower_ix(len_ix, env, &loc) {
                None => {
                    if self.is_trapped_loc(&loc) {
                        CoreExpr::Trap {
                            msg: "unproved slice bounds obligation (--unknown=trap)".to_string(),
                            loc: loc.clone(),
                        }
                    } else {
                        body_ce
                    }
                }
                Some((len_ce, len_cty)) => {
                    let len64 =
                        Self::coerce_int_expr(len_ce, len_cty, CoreType::I64, false, loc.clone());
                    let lv = self.fresh_tmp("chk_len");
                    let lv_atom = var_atom(&lv, CoreType::I64);
                    let check_expr = if count_lit == 1 {
                        guard_unless_trap(
                            CoreExpr::BinOp {
                                op: CoreBinOp::ULt,
                                ty: CoreType::I64,
                                lhs: Box::new(idx_atom.clone()),
                                rhs: Box::new(lv_atom),
                                loc: loc.clone(),
                            },
                            "slice index out of bounds",
                            body_ce,
                            loc.clone(),
                        )
                    } else {
                        let cond = CoreExpr::If {
                            cond: Box::new(CoreExpr::BinOp {
                                op: CoreBinOp::UGe,
                                ty: CoreType::I64,
                                lhs: Box::new(lv_atom.clone()),
                                rhs: Box::new(int_atom(count_lit as i128, CoreType::I64)),
                                loc: loc.clone(),
                            }),
                            then_br: Box::new(CoreExpr::BinOp {
                                op: CoreBinOp::ULe,
                                ty: CoreType::I64,
                                lhs: Box::new(idx_atom.clone()),
                                rhs: Box::new(CoreExpr::BinOp {
                                    op: CoreBinOp::Sub,
                                    ty: CoreType::I64,
                                    lhs: Box::new(lv_atom),
                                    rhs: Box::new(int_atom(count_lit as i128, CoreType::I64)),
                                    loc: loc.clone(),
                                }),
                                loc: loc.clone(),
                            }),
                            else_br: Box::new(int_atom(0, CoreType::I1)),
                            tys: vec![CoreType::I1],
                            loc: loc.clone(),
                        };
                        guard_unless_trap(cond, "byte load/store out of bounds", body_ce, loc.clone())
                    };
                    CoreExpr::Let {
                        name: lv,
                        ty: CoreType::I64,
                        rhs: Box::new(len64),
                        body: Box::new(check_expr),
                        loc: loc.clone(),
                    }
                }
            },
            Some(Type::Array(_, alen)) => {
                let cond = if count_lit == 1 {
                    CoreExpr::BinOp {
                        op: CoreBinOp::ULt,
                        ty: CoreType::I64,
                        lhs: Box::new(idx_atom.clone()),
                        rhs: Box::new(int_atom(*alen as i128, CoreType::I64)),
                        loc: loc.clone(),
                    }
                } else if *alen >= count_lit {
                    CoreExpr::BinOp {
                        op: CoreBinOp::ULe,
                        ty: CoreType::I64,
                        lhs: Box::new(idx_atom.clone()),
                        rhs: Box::new(int_atom((*alen - count_lit) as i128, CoreType::I64)),
                        loc: loc.clone(),
                    }
                } else {
                    int_atom(0, CoreType::I1)
                };
                guard_unless_trap(cond, "array index out of bounds", body_ce, loc.clone())
            }
            _ => body_ce,
        };
        if idx_signed {
            guard_unless_trap(
                CoreExpr::BinOp {
                    op: CoreBinOp::SGe,
                    ty: CoreType::I64,
                    lhs: Box::new(idx_atom),
                    rhs: Box::new(int_atom(0, CoreType::I64)),
                    loc: loc.clone(),
                },
                "negative slice/array index",
                body_checked,
                loc,
            )
        } else {
            body_checked
        }
    }

    fn maybe_range_check(
        &mut self,
        target_expr: &Expr,
        off_atom: CoreExpr,
        cnt_atom: CoreExpr,
        env: &VarEnv,
        loc: Loc,
        off_signed: bool,
        cnt_signed: bool,
        body_ce: CoreExpr,
    ) -> CoreExpr {
        if !self.should_check(&loc) {
            return body_ce;
        }
        let body1 = match target_expr.ty.as_ref() {
            Some(Type::Slice(_, len_ix)) => match self.lower_ix(len_ix, env, &loc) {
                None => {
                    if self.is_trapped_loc(&loc) {
                        CoreExpr::Trap {
                            msg: "unproved slice range obligation (--unknown=trap)".to_string(),
                            loc: loc.clone(),
                        }
                    } else {
                        body_ce
                    }
                }
                Some((len_ce, len_cty)) => {
                    let len64 =
                        Self::coerce_int_expr(len_ce, len_cty, CoreType::I64, false, loc.clone());
                    let lv = self.fresh_tmp("chk_len");
                    let lv_atom = var_atom(&lv, CoreType::I64);
                    let cond = CoreExpr::If {
                        cond: Box::new(CoreExpr::BinOp {
                            op: CoreBinOp::ULe,
                            ty: CoreType::I64,
                            lhs: Box::new(off_atom.clone()),
                            rhs: Box::new(lv_atom.clone()),
                            loc: loc.clone(),
                        }),
                        then_br: Box::new(CoreExpr::BinOp {
                            op: CoreBinOp::ULe,
                            ty: CoreType::I64,
                            lhs: Box::new(cnt_atom.clone()),
                            rhs: Box::new(CoreExpr::BinOp {
                                op: CoreBinOp::Sub,
                                ty: CoreType::I64,
                                lhs: Box::new(lv_atom),
                                rhs: Box::new(off_atom.clone()),
                                loc: loc.clone(),
                            }),
                            loc: loc.clone(),
                        }),
                        else_br: Box::new(int_atom(0, CoreType::I1)),
                        tys: vec![CoreType::I1],
                        loc: loc.clone(),
                    };
                    CoreExpr::Let {
                        name: lv,
                        ty: CoreType::I64,
                        rhs: Box::new(len64),
                        body: Box::new(guard_unless_trap(
                            cond,
                            "slice range out of bounds",
                            body_ce,
                            loc.clone(),
                        )),
                        loc: loc.clone(),
                    }
                }
            },
            Some(Type::Array(_, alen)) => {
                let alen_atom = int_atom(*alen as i128, CoreType::I64);
                let cond = CoreExpr::If {
                    cond: Box::new(CoreExpr::BinOp {
                        op: CoreBinOp::ULe,
                        ty: CoreType::I64,
                        lhs: Box::new(off_atom.clone()),
                        rhs: Box::new(alen_atom.clone()),
                        loc: loc.clone(),
                    }),
                    then_br: Box::new(CoreExpr::BinOp {
                        op: CoreBinOp::ULe,
                        ty: CoreType::I64,
                        lhs: Box::new(cnt_atom.clone()),
                        rhs: Box::new(CoreExpr::BinOp {
                            op: CoreBinOp::Sub,
                            ty: CoreType::I64,
                            lhs: Box::new(alen_atom),
                            rhs: Box::new(off_atom.clone()),
                            loc: loc.clone(),
                        }),
                        loc: loc.clone(),
                    }),
                    else_br: Box::new(int_atom(0, CoreType::I1)),
                    tys: vec![CoreType::I1],
                    loc: loc.clone(),
                };
                guard_unless_trap(cond, "array range out of bounds", body_ce, loc.clone())
            }
            _ => body_ce,
        };
        let body2 = if cnt_signed {
            guard_unless_trap(
                CoreExpr::BinOp {
                    op: CoreBinOp::SGe,
                    ty: CoreType::I64,
                    lhs: Box::new(cnt_atom),
                    rhs: Box::new(int_atom(0, CoreType::I64)),
                    loc: loc.clone(),
                },
                "negative slice range length",
                body1,
                loc.clone(),
            )
        } else {
            body1
        };
        if off_signed {
            guard_unless_trap(
                CoreExpr::BinOp {
                    op: CoreBinOp::SGe,
                    ty: CoreType::I64,
                    lhs: Box::new(off_atom),
                    rhs: Box::new(int_atom(0, CoreType::I64)),
                    loc: loc.clone(),
                },
                "negative slice range offset",
                body2,
                loc,
            )
        } else {
            body2
        }
    }

    fn ensure_i64_k(
        &mut self,
        expr: &'a Expr,
        env: &VarEnv,
        state: LState<'a>,
        k: Cont<'a>,
    ) -> Result<CoreExpr, String> {
        self.lower_k(
            expr,
            env,
            state,
            None,
            Box::new(move |ctx, v, st1| {
                let ety = expr.ty.as_ref();
                let cty = match ety {
                    Some(t) => type_to_core_scalar(t)?,
                    None => CoreType::I64,
                };
                let signed = matches!(ety, Some(Type::Int(_, true)));
                if cty == CoreType::I64 {
                    if is_atom(&v) {
                        k(ctx, v, st1)
                    } else {
                        let t = ctx.fresh_tmp("idx");
                        let body = k(ctx, var_atom(&t, CoreType::I64), st1)?;
                        Ok(CoreExpr::Let {
                            name: t,
                            ty: CoreType::I64,
                            rhs: Box::new(v),
                            body: Box::new(body),
                            loc: expr.loc.clone(),
                        })
                    }
                } else {
                    let t = ctx.fresh_tmp("idx64");
                    let op = if signed {
                        CoreUnOp::Sext
                    } else {
                        CoreUnOp::Zext
                    };
                    let body = k(ctx, var_atom(&t, CoreType::I64), st1)?;
                    Ok(CoreExpr::Let {
                        name: t,
                        ty: CoreType::I64,
                        rhs: Box::new(CoreExpr::UnOp {
                            op,
                            from_ty: cty,
                            to_ty: CoreType::I64,
                            arg: Box::new(v),
                            loc: expr.loc.clone(),
                        }),
                        body: Box::new(body),
                        loc: expr.loc.clone(),
                    })
                }
            }),
        )
    }

    fn extract_literal_table(&self, table: &Expr) -> Option<(CoreType, CoreTableData)> {
        match &table.kind {
            ExprKind::ArrayMake(xs) => {
                if xs.is_empty() {
                    return None;
                }
                let Some(Type::Array(elem, _)) = table.ty.as_ref() else {
                    return None;
                };
                let cty = type_to_core_scalar(elem).ok()?;
                if xs.iter().all(|x| matches!(x.kind, ExprKind::Int(_))) && cty.is_int() {
                    let data = xs
                        .iter()
                        .map(|x| match x.kind {
                            ExprKind::Int(v) => v,
                            _ => unreachable!(),
                        })
                        .collect();
                    Some((cty, CoreTableData::Ints(data)))
                } else if xs.iter().all(|x| matches!(x.kind, ExprKind::Float(_)))
                    && cty == CoreType::F64
                {
                    let data = xs
                        .iter()
                        .map(|x| match x.kind {
                            ExprKind::Float(f) => f,
                            _ => unreachable!(),
                        })
                        .collect();
                    Some((cty, CoreTableData::Floats(data)))
                } else if xs.iter().all(|x| matches!(x.kind, ExprKind::Bool(_))) && cty.is_int() {
                    let data = xs
                        .iter()
                        .map(|x| match x.kind {
                            ExprKind::Bool(b) => if b { 1 } else { 0 },
                            _ => unreachable!(),
                        })
                        .collect();
                    Some((cty, CoreTableData::Ints(data)))
                } else {
                    None
                }
            }
            ExprKind::Var {
                top_ref: Some(cref),
                ..
            } => {
                let (cty, data, _len) = self.const_scalar_table(cref)?;
                Some((cty, data))
            }
            _ => None,
        }
    }

    fn lower_literal_lookup_k(
        &mut self,
        table: &'a Expr,
        cty: CoreType,
        data: CoreTableData,
        idx: &'a Expr,
        env: &VarEnv,
        state: LState<'a>,
        loc: Loc,
        k: Cont<'a>,
    ) -> Result<CoreExpr, String> {
        let env_cl = env.clone();
        let idx_signed = matches!(idx.ty, Some(Type::Int(_, true)));
        self.ensure_i64_k(
            idx,
            env,
            state,
            Box::new(move |ctx, i, st| {
                let tmp = ctx.fresh_tmp("elt");
                let body = k(ctx, var_atom(&tmp, cty), st)?;
                let tref = CoreExpr::Let {
                    name: tmp,
                    ty: cty,
                    rhs: Box::new(CoreExpr::TableRef {
                        ty: cty,
                        data,
                        idx: Box::new(i.clone()),
                        loc: loc.clone(),
                    }),
                    body: Box::new(body),
                    loc: loc.clone(),
                };
                Ok(ctx.maybe_bounds_check(table, i, 1, &env_cl, loc, idx_signed, tref))
            }),
        )
    }

    fn lower_branch(
        &mut self,
        e: &'a Expr,
        env: &VarEnv,
        state: LState<'a>,
        expected_tys: &[CoreType],
        return_slot: Option<&CoreExpr>,
        agg_ty: Option<&Type>,
    ) -> Result<(CoreExpr, bool, BTreeSet<String>), String> {
        let exited = Rc::new(Cell::new(true));
        let live_after = Rc::new(RefCell::new(state.live_vars.clone()));
        let exited_c = exited.clone();
        let live_after_c = live_after.clone();
        let rslot_opt = return_slot.cloned();
        let agg_ty_opt = agg_ty.cloned();
        let expect_empty = expected_tys.is_empty();
        let pass_rslot = if agg_ty_opt.is_some() {
            rslot_opt.clone()
        } else {
            None
        };
        let ce = self.lower_k(
            e,
            env,
            state,
            pass_rslot,
            Box::new(move |ctx, v, st_end| {
                exited_c.set(false);
                *live_after_c.borrow_mut() = st_end.live_vars;
                if let (Some(rs), Some(aty)) = (rslot_opt, agg_ty_opt) {
                    let sz = ctx.layout().type_size(&aty)?;
                    let al = ctx.layout().type_align(&aty)?.max(1);
                    if is_same_ptr_atom(&v, &rs) {
                        Ok(empty_begin(e.loc.clone()))
                    } else if sz > 0 {
                        Ok(CoreExpr::Memcpy {
                            dst: Box::new(rs),
                            src: Box::new(v),
                            nbytes: Box::new(int_atom(sz as i128, CoreType::I64)),
                            align: al,
                            loc: e.loc.clone(),
                        })
                    } else if is_atom(&v) {
                        Ok(empty_begin(e.loc.clone()))
                    } else {
                        Ok(v)
                    }
                } else if expect_empty {
                    if is_atom(&v) {
                        Ok(empty_begin(e.loc.clone()))
                    } else {
                        Ok(v)
                    }
                } else {
                    Ok(v)
                }
            }),
        )?;
        let lv = live_after.borrow().clone();
        Ok((ce, exited.get(), lv))
    }

    fn load_field_k(
        &mut self,
        fty: &Type,
        faddr: CoreExpr,
        fal: usize,
        loc: Loc,
        return_slot: Option<&CoreExpr>,
        k: Box<dyn FnOnce(&mut LowerCtx<'a>, CoreExpr) -> Result<CoreExpr, String> + 'a>,
    ) -> Result<CoreExpr, String> {
        if matches!(fty, Type::Unit | Type::Never) {
            k(self, empty_begin(loc))
        } else if fty.is_aggregate() {
            let sz = self.layout().type_size(fty)?;
            if let Some(rs) = return_slot {
                let cp = if sz > 0 {
                    CoreExpr::Memcpy {
                        dst: Box::new(rs.clone()),
                        src: Box::new(faddr),
                        nbytes: Box::new(int_atom(sz as i128, CoreType::I64)),
                        align: fal,
                        loc: loc.clone(),
                    }
                } else {
                    empty_begin(loc.clone())
                };
                let cont = k(self, rs.clone())?;
                Ok(c_seq(vec![cp, cont], loc))
            } else {
                let sl = self.fresh_tmp("fld_cp");
                let dst = var_atom(&sl, CoreType::Ptr);
                let al = self.layout().type_align(fty)?.max(1);
                let cp = if sz > 0 {
                    CoreExpr::Memcpy {
                        dst: Box::new(dst.clone()),
                        src: Box::new(faddr),
                        nbytes: Box::new(int_atom(sz as i128, CoreType::I64)),
                        align: fal,
                        loc: loc.clone(),
                    }
                } else {
                    empty_begin(loc.clone())
                };
                let cont = k(self, dst)?;
                Ok(CoreExpr::Let {
                    name: sl,
                    ty: CoreType::Ptr,
                    rhs: Box::new(CoreExpr::StackSlot {
                        size: sz.max(1),
                        align: al,
                        loc: loc.clone(),
                    }),
                    body: Box::new(c_seq(vec![cp, cont], loc.clone())),
                    loc,
                })
            }
        } else {
            let cty = type_to_core_scalar(fty)?;
            let tmp = self.fresh_tmp("fld");
            let cont = k(self, var_atom(&tmp, cty))?;
            Ok(CoreExpr::Let {
                name: tmp,
                ty: cty,
                rhs: Box::new(CoreExpr::Load {
                    ty: cty,
                    addr: Box::new(faddr),
                    align: fal,
                    loc: loc.clone(),
                }),
                body: Box::new(cont),
                loc,
            })
        }
    }

    fn lower_actor_ptr_k(
        &mut self,
        aexpr: &'a Expr,
        env: &VarEnv,
        state: LState<'a>,
        loc: Loc,
        k: Cont<'a>,
    ) -> Result<CoreExpr, String> {
        self.lower_k(
            aexpr,
            env,
            state,
            None,
            Box::new(move |ctx, aptr, st1| {
                if matches!(aptr, CoreExpr::Atom(CoreAtom::Var(_, _))) {
                    k(ctx, aptr, st1)
                } else {
                    let ap = ctx.fresh_tmp("act_p");
                    let body = k(ctx, var_atom(&ap, CoreType::Ptr), st1)?;
                    Ok(CoreExpr::Let {
                        name: ap,
                        ty: CoreType::Ptr,
                        rhs: Box::new(aptr),
                        body: Box::new(body),
                        loc,
                    })
                }
            }),
        )
    }

    fn lower_k_borrow_ptr_scoped(
        &mut self,
        target: &'a Expr,
        env: &VarEnv,
        state: LState<'a>,
        k: AddrCont<'a>,
    ) -> Result<CoreExpr, String> {
        match &target.kind {
            ExprKind::Var {
                name,
                top_ref: None,
            } => {
                let vi = env.get(name).ok_or_else(|| {
                    format!(
                        "bedrock [lower]: {}: unbound var `{}` in `{}`",
                        target.loc, name, self.cur_fn_name
                    )
                })?;
                if vi.in_slot {
                    let tmp = self.fresh_tmp("bptr");
                    let rhs = CoreExpr::Load {
                        ty: CoreType::Ptr,
                        addr: Box::new(var_atom(&vi.core_name, CoreType::Ptr)),
                        align: self.ptr_size,
                        loc: target.loc.clone(),
                    };
                    let body = k(self, var_atom(&tmp, CoreType::Ptr), state, Vec::new())?;
                    Ok(CoreExpr::Let {
                        name: tmp,
                        ty: CoreType::Ptr,
                        rhs: Box::new(rhs),
                        body: Box::new(body),
                        loc: target.loc.clone(),
                    })
                } else {
                    k(self, var_atom(&vi.core_name, CoreType::Ptr), state, Vec::new())
                }
            }
            ExprKind::Field { .. } => {
                let loc = target.loc.clone();
                self.lower_addr_scoped_k(
                    target,
                    env,
                    state,
                    true,
                    Box::new(move |ctx, faddr, st1, temps| {
                        let tmp = ctx.fresh_tmp("bptr");
                        let rhs = CoreExpr::Load {
                            ty: CoreType::Ptr,
                            addr: Box::new(faddr),
                            align: ctx.ptr_size,
                            loc: loc.clone(),
                        };
                        let body = k(ctx, var_atom(&tmp, CoreType::Ptr), st1, temps)?;
                        Ok(CoreExpr::Let {
                            name: tmp,
                            ty: CoreType::Ptr,
                            rhs: Box::new(rhs),
                            body: Box::new(body),
                            loc,
                        })
                    }),
                )
            }
            ExprKind::Prim { op, .. }
                if matches!(op.as_str(), "box-deref" | "shared-deref" | "in-deref") =>
            {
                let loc = target.loc.clone();
                self.lower_addr_scoped_k(
                    target,
                    env,
                    state,
                    true,
                    Box::new(move |ctx, faddr, st1, temps| {
                        let tmp = ctx.fresh_tmp("bptr");
                        let rhs = CoreExpr::Load {
                            ty: CoreType::Ptr,
                            addr: Box::new(faddr),
                            align: ctx.ptr_size,
                            loc: loc.clone(),
                        };
                        let body = k(ctx, var_atom(&tmp, CoreType::Ptr), st1, temps)?;
                        Ok(CoreExpr::Let {
                            name: tmp,
                            ty: CoreType::Ptr,
                            rhs: Box::new(rhs),
                            body: Box::new(body),
                            loc,
                        })
                    }),
                )
            }
            _ => {
                let ty = target.ty_ref().clone();
                let loc = target.loc.clone();
                let owned_temp = self.layout().is_resource(&ty)
                    && !is_borrowed_place(target)
                    && !is_epoch_load_expr(target);
                self.lower_k(
                    target,
                    env,
                    state,
                    None,
                    Box::new(move |ctx, v, st1| {
                        if owned_temp {
                            if is_atom(&v) {
                                let cl = Cleanup::DropValue {
                                    val: v.clone(),
                                    ty: ty.clone(),
                                    loc: loc.clone(),
                                };
                                let mut st2 = st1;
                                st2.cleanups.push(cl.clone());
                                k(ctx, v, st2, vec![cl])
                            } else {
                                let rv = ctx.fresh_tmp("bptr_res");
                                let ptr_atom = var_atom(&rv, CoreType::Ptr);
                                let cl = Cleanup::DropValue {
                                    val: ptr_atom.clone(),
                                    ty: ty.clone(),
                                    loc: loc.clone(),
                                };
                                let mut st2 = st1;
                                st2.cleanups.push(cl.clone());
                                let body = k(ctx, ptr_atom, st2, vec![cl])?;
                                Ok(CoreExpr::Let {
                                    name: rv,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(v),
                                    body: Box::new(body),
                                    loc,
                                })
                            }
                        } else {
                            k(ctx, v, st1, Vec::new())
                        }
                    }),
                )
            }
        }
    }

    fn lower_k_borrow_ptr(
        &mut self,
        target: &'a Expr,
        env: &VarEnv,
        state: LState<'a>,
        k: Cont<'a>,
    ) -> Result<CoreExpr, String> {
        self.lower_k_borrow_ptr_scoped(
            target,
            env,
            state,
            Box::new(move |ctx, ptr_ce, st1, _temps| k(ctx, ptr_ce, st1)),
        )
    }

    fn lower_call_args_k(
        &mut self,
        kparams: Vec<KParam>,
        args: &'a [Expr],
        env: &VarEnv,
        state: LState<'a>,
        loc: Loc,
        scoped_arg_copies: bool,
        k: CallArgsCont<'a>,
    ) -> Result<CoreExpr, String> {
        if kparams.len() != args.len() {
            return Err(format!(
                "bedrock [lower]: {}: call argument count mismatch (expected {}, got {})",
                loc,
                kparams.len(),
                args.len()
            ));
        }
        let outer_cls = state.cleanups.clone();
        self.lower_call_args_k_rec(
            0,
            kparams,
            args,
            outer_cls,
            Vec::new(),
            Vec::new(),
            env.clone(),
            state,
            loc,
            scoped_arg_copies,
            k,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn lower_call_args_k_rec(
        &mut self,
        idx: usize,
        kparams: Vec<KParam>,
        args: &'a [Expr],
        outer_cls: Vec<Cleanup<'a>>,
        mut acc: Vec<CoreExpr>,
        mut btemps: Vec<Cleanup<'a>>,
        env: VarEnv,
        mut st: LState<'a>,
        loc: Loc,
        scoped_arg_copies: bool,
        k: CallArgsCont<'a>,
    ) -> Result<CoreExpr, String> {
        if idx >= kparams.len() {
            let mut call_cls = outer_cls;
            call_cls.extend(btemps.clone());
            st.cleanups = call_cls;
            return k(self, acc, st, btemps);
        }
        let pm = kparams[idx].mode;
        let pty = kparams[idx].ty.clone();
        let a = &args[idx];
        let has_rest = idx + 1 < args.len();
        let env_cl = env.clone();
        if matches!(pm, Mode::Ref | Mode::Mut) {
            self.lower_addr_scoped_k(
                a,
                &env,
                st,
                true,
                Box::new(move |ctx, ptr_ce, st1, temps| {
                    btemps.extend(temps);
                    if is_atom(&ptr_ce) {
                        acc.push(ptr_ce);
                        ctx.lower_call_args_k_rec(
                            idx + 1,
                            kparams,
                            args,
                            outer_cls,
                            acc,
                            btemps,
                            env_cl,
                            st1,
                            loc,
                            scoped_arg_copies,
                            k,
                        )
                    } else {
                        let t = ctx.fresh_tmp("parg");
                        acc.push(var_atom(&t, CoreType::Ptr));
                        let body = ctx.lower_call_args_k_rec(
                            idx + 1,
                            kparams,
                            args,
                            outer_cls,
                            acc,
                            btemps,
                            env_cl,
                            st1,
                            loc.clone(),
                            scoped_arg_copies,
                            k,
                        )?;
                        Ok(CoreExpr::Let {
                            name: t,
                            ty: CoreType::Ptr,
                            rhs: Box::new(ptr_ce),
                            body: Box::new(body),
                            loc,
                        })
                    }
                }),
            )
        } else if pty.is_aggregate() {
            let is_plain_var = !self.layout().is_resource(&pty)
                && matches!(a.kind, ExprKind::Var { top_ref: None, .. });
            self.lower_k(
                a,
                &env,
                st,
                None,
                Box::new(move |ctx, aptr, st1| {
                    if is_plain_var {
                        let sz = ctx.layout().type_size(&pty)?;
                        let al = ctx.layout().type_align(&pty)?.max(1);
                        let cp = ctx.fresh_tmp("arg_cp");
                        let cp_atom = var_atom(&cp, CoreType::Ptr);
                        acc.push(cp_atom.clone());
                        let rest = ctx.lower_call_args_k_rec(
                            idx + 1,
                            kparams,
                            args,
                            outer_cls,
                            acc,
                            btemps,
                            env_cl,
                            st1,
                            loc.clone(),
                            scoped_arg_copies,
                            k,
                        )?;
                        let cp_body = c_seq(
                            vec![
                                if sz > 0 {
                                    CoreExpr::Memcpy {
                                        dst: Box::new(cp_atom),
                                        src: Box::new(aptr),
                                        nbytes: Box::new(int_atom(sz as i128, CoreType::I64)),
                                        align: al,
                                        loc: loc.clone(),
                                    }
                                } else {
                                    empty_begin(loc.clone())
                                },
                                rest,
                            ],
                            loc.clone(),
                        );
                        if scoped_arg_copies {
                            Ok(CoreExpr::ScopedSlot {
                                name: cp,
                                size: sz.max(1),
                                align: al,
                                body: Box::new(cp_body),
                                loc,
                            })
                        } else {
                            Ok(CoreExpr::Let {
                                name: cp,
                                ty: CoreType::Ptr,
                                rhs: Box::new(CoreExpr::StackSlot {
                                    size: sz.max(1),
                                    align: al,
                                    loc: loc.clone(),
                                }),
                                body: Box::new(cp_body),
                                loc,
                            })
                        }
                    } else if is_atom(&aptr) {
                        let st2 = if is_epoch_load_expr(a) {
                            st1
                        } else {
                            ctx.stage_arg(st1, aptr.clone(), &pty, loc.clone(), has_rest)
                        };
                        acc.push(aptr);
                        ctx.lower_call_args_k_rec(
                            idx + 1,
                            kparams,
                            args,
                            outer_cls,
                            acc,
                            btemps,
                            env_cl,
                            st2,
                            loc,
                            scoped_arg_copies,
                            k,
                        )
                    } else {
                        let t = ctx.fresh_tmp("aarg");
                        let t_atom = var_atom(&t, CoreType::Ptr);
                        let st2 = if is_epoch_load_expr(a) {
                            st1
                        } else {
                            ctx.stage_arg(st1, t_atom.clone(), &pty, loc.clone(), has_rest)
                        };
                        acc.push(t_atom);
                        let rest = ctx.lower_call_args_k_rec(
                            idx + 1,
                            kparams,
                            args,
                            outer_cls,
                            acc,
                            btemps,
                            env_cl,
                            st2,
                            loc.clone(),
                            scoped_arg_copies,
                            k,
                        )?;
                        Ok(CoreExpr::Let {
                            name: t,
                            ty: CoreType::Ptr,
                            rhs: Box::new(aptr),
                            body: Box::new(rest),
                            loc,
                        })
                    }
                }),
            )
        } else if matches!(pty, Type::Unit | Type::Never) {
            self.lower_k(
                a,
                &env,
                st,
                None,
                Box::new(move |ctx, v, st1| {
                    acc.push(int_atom(0, CoreType::I8));
                    let rest = ctx.lower_call_args_k_rec(
                        idx + 1,
                        kparams,
                        args,
                        outer_cls,
                        acc,
                        btemps,
                        env_cl,
                        st1,
                        loc.clone(),
                        scoped_arg_copies,
                        k,
                    )?;
                    Ok(c_seq(vec![v, rest], loc))
                }),
            )
        } else {
            let cty = type_to_core_scalar(&pty)?;
            self.lower_k(
                a,
                &env,
                st,
                None,
                Box::new(move |ctx, v, st1| {
                    if is_atom(&v) {
                        let st2 = if is_epoch_load_expr(a) {
                            st1
                        } else {
                            ctx.stage_arg(st1, v.clone(), &pty, loc.clone(), has_rest)
                        };
                        acc.push(v);
                        ctx.lower_call_args_k_rec(
                            idx + 1,
                            kparams,
                            args,
                            outer_cls,
                            acc,
                            btemps,
                            env_cl,
                            st2,
                            loc,
                            scoped_arg_copies,
                            k,
                        )
                    } else {
                        let t = ctx.fresh_tmp("sarg");
                        let t_atom = var_atom(&t, cty);
                        let st2 = if is_epoch_load_expr(a) {
                            st1
                        } else {
                            ctx.stage_arg(st1, t_atom.clone(), &pty, loc.clone(), has_rest)
                        };
                        acc.push(t_atom);
                        let rest = ctx.lower_call_args_k_rec(
                            idx + 1,
                            kparams,
                            args,
                            outer_cls,
                            acc,
                            btemps,
                            env_cl,
                            st2,
                            loc.clone(),
                            scoped_arg_copies,
                            k,
                        )?;
                        Ok(CoreExpr::Let {
                            name: t,
                            ty: cty,
                            rhs: Box::new(v),
                            body: Box::new(rest),
                            loc,
                        })
                    }
                }),
            )
        }
    }
}


// ============================================================================
// Core CPS Expression Lowering (`lower_k`)
// ============================================================================

enum LetBodyFinish<'a> {
    Direct {
        k: Cont<'a>,
        body_rslot: Option<CoreExpr>,
    },
    Scoped {
        exited: Rc<Cell<bool>>,
        st_after: Rc<RefCell<Option<LState<'a>>>>,
    },
}

enum CallFinish<'a> {
    Direct(Cont<'a>),
    Scoped {
        exited: Rc<Cell<bool>>,
        st_after: Rc<RefCell<Option<LState<'a>>>>,
    },
}

impl<'a> LowerCtx<'a> {
    fn lower_binding_inits_k(
        &mut self,
        bindings: &'a [LetBinding],
        env: &VarEnv,
        state: LState<'a>,
        k: ListCont<'a>,
    ) -> Result<CoreExpr, String> {
        let outer_cleanups = state.cleanups.clone();
        self.lower_binding_inits_k_rec(
            0,
            bindings,
            outer_cleanups,
            Vec::new(),
            env.clone(),
            state,
            k,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn lower_binding_inits_k_rec(
        &mut self,
        idx: usize,
        bindings: &'a [LetBinding],
        outer_cleanups: Vec<Cleanup<'a>>,
        mut acc: Vec<CoreExpr>,
        env: VarEnv,
        mut st: LState<'a>,
        k: ListCont<'a>,
    ) -> Result<CoreExpr, String> {
        if idx >= bindings.len() {
            st.cleanups = outer_cleanups;
            return k(self, acc, st);
        }
        let e = &bindings[idx].init;
        let has_rest = idx + 1 < bindings.len();
        let env_cl = env.clone();
        self.lower_k(
            e,
            &env,
            st,
            None,
            Box::new(move |ctx, v, st1| {
                let ety = e.ty_ref();
                let cty = expr_result_core_ty(ety)?;
                if is_atom(&v) {
                    let st2 = if is_epoch_load_expr(e) {
                        st1
                    } else {
                        ctx.stage_arg(st1, v.clone(), ety, e.loc.clone(), has_rest)
                    };
                    acc.push(v);
                    ctx.lower_binding_inits_k_rec(
                        idx + 1,
                        bindings,
                        outer_cleanups,
                        acc,
                        env_cl,
                        st2,
                        k,
                    )
                } else if cty == CoreType::Void {
                    acc.push(int_atom(0, CoreType::I8));
                    let rest = ctx.lower_binding_inits_k_rec(
                        idx + 1,
                        bindings,
                        outer_cleanups,
                        acc,
                        env_cl,
                        st1,
                        k,
                    )?;
                    Ok(c_seq(vec![v, rest], e.loc.clone()))
                } else {
                    let t = ctx.fresh_tmp("arg");
                    let t_atom = var_atom(&t, cty);
                    let st2 = if is_epoch_load_expr(e) {
                        st1
                    } else {
                        ctx.stage_arg(st1, t_atom.clone(), ety, e.loc.clone(), has_rest)
                    };
                    acc.push(t_atom);
                    let rest = ctx.lower_binding_inits_k_rec(
                        idx + 1,
                        bindings,
                        outer_cleanups,
                        acc,
                        env_cl,
                        st2,
                        k,
                    )?;
                    Ok(CoreExpr::Let {
                        name: t,
                        ty: cty,
                        rhs: Box::new(v),
                        body: Box::new(rest),
                        loc: e.loc.clone(),
                    })
                }
            }),
        )
    }

    fn lower_begin_rec(
        &mut self,
        idx: usize,
        es: &'a [Expr],
        env: VarEnv,
        st: LState<'a>,
        return_slot: Option<CoreExpr>,
        loc: Loc,
        k: Cont<'a>,
    ) -> Result<CoreExpr, String> {
        if idx + 1 >= es.len() {
            return self.lower_k(&es[idx], &env, st, return_slot, k);
        }
        let env_cl = env.clone();
        self.lower_k(
            &es[idx],
            &env,
            st,
            None,
            Box::new(move |ctx, v, st1| {
                let rest = ctx.lower_begin_rec(idx + 1, es, env_cl, st1, return_slot, loc.clone(), k)?;
                if is_atom(&v) {
                    Ok(rest)
                } else {
                    Ok(c_seq(vec![v, rest], loc))
                }
            }),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn lower_let_bind_one(
        &mut self,
        bname: &str,
        bty: Option<&Type>,
        rhs_val: CoreExpr,
        rhs_expr: &Expr,
        use_scoped_let: bool,
        loc: Loc,
        mut env_cur: VarEnv,
        mut st_cur: LState<'a>,
        cont: BindCont<'a>,
    ) -> Result<CoreExpr, String> {
        let actual_ty = bty.unwrap_or_else(|| rhs_expr.ty_ref()).clone();
        let is_epoch_borrow = is_epoch_load_expr(rhs_expr);
        let is_res = !is_epoch_borrow && self.layout().is_resource(&actual_ty);
        let bmode = if is_epoch_borrow {
            Mode::Ref
        } else {
            Mode::Owned
        };
        let fresh_core = self.fresh_tmp(bname);
        if matches!(actual_ty, Type::Unit | Type::Never) {
            self.record_var_meta(&fresh_core, &actual_ty, false);
            env_cur.insert(
                bname.to_string(),
                VarInfo {
                    core_name: fresh_core,
                    mode: Mode::Owned,
                    ty: actual_ty,
                    in_slot: false,
                    core_ty: CoreType::I8,
                },
            );
            let rest = cont(self, env_cur, st_cur)?;
            Ok(c_seq(vec![rhs_val, rest], loc))
        } else if actual_ty.is_aggregate() {
            let need_copy = !is_res && matches!(rhs_expr.kind, ExprKind::Var { top_ref: None, .. });
            let sz = self.layout().type_size(&actual_ty)?;
            let al = self.layout().type_align(&actual_ty)?.max(1);
            self.record_var_meta(&fresh_core, &actual_ty, true);
            env_cur.insert(
                bname.to_string(),
                VarInfo {
                    core_name: fresh_core.clone(),
                    mode: Mode::Owned,
                    ty: actual_ty.clone(),
                    in_slot: true,
                    core_ty: CoreType::Ptr,
                },
            );
            if is_res {
                st_cur.live_vars.insert(fresh_core.clone());
                st_cur.cleanups.push(Cleanup::DropVar {
                    var_core_name: fresh_core.clone(),
                    ty: actual_ty,
                    in_slot: true,
                    loc: loc.clone(),
                });
            }
            let rest = cont(self, env_cur, st_cur)?;
            if need_copy {
                let cp = if sz > 0 {
                    CoreExpr::Memcpy {
                        dst: Box::new(var_atom(&fresh_core, CoreType::Ptr)),
                        src: Box::new(rhs_val),
                        nbytes: Box::new(int_atom(sz as i128, CoreType::I64)),
                        align: al,
                        loc: loc.clone(),
                    }
                } else {
                    empty_begin(loc.clone())
                };
                let body = c_seq(vec![cp, rest], loc.clone());
                if use_scoped_let {
                    Ok(CoreExpr::ScopedSlot {
                        name: fresh_core,
                        size: sz.max(1),
                        align: al,
                        body: Box::new(body),
                        loc,
                    })
                } else {
                    Ok(CoreExpr::Let {
                        name: fresh_core,
                        ty: CoreType::Ptr,
                        rhs: Box::new(CoreExpr::StackSlot {
                            size: sz.max(1),
                            align: al,
                            loc: loc.clone(),
                        }),
                        body: Box::new(body),
                        loc,
                    })
                }
            } else {
                Ok(CoreExpr::Let {
                    name: fresh_core,
                    ty: CoreType::Ptr,
                    rhs: Box::new(rhs_val),
                    body: Box::new(rest),
                    loc,
                })
            }
        } else if self.cur_addr_taken.contains(bname) {
            let cty = type_to_core_scalar(&actual_ty)?;
            let sz = self.layout().type_size(&actual_ty)?.max(1);
            let al = self.layout().type_align(&actual_ty)?.max(1);
            self.record_var_meta(&fresh_core, &actual_ty, true);
            env_cur.insert(
                bname.to_string(),
                VarInfo {
                    core_name: fresh_core.clone(),
                    mode: bmode,
                    ty: actual_ty.clone(),
                    in_slot: true,
                    core_ty: cty,
                },
            );
            if is_res {
                st_cur.live_vars.insert(fresh_core.clone());
                st_cur.cleanups.push(Cleanup::DropVar {
                    var_core_name: fresh_core.clone(),
                    ty: actual_ty,
                    in_slot: true,
                    loc: loc.clone(),
                });
            }
            let rest = cont(self, env_cur, st_cur)?;
            let st_ce = CoreExpr::Store {
                ty: cty,
                addr: Box::new(var_atom(&fresh_core, CoreType::Ptr)),
                val: Box::new(rhs_val),
                align: al,
                loc: loc.clone(),
            };
            let body = c_seq(vec![st_ce, rest], loc.clone());
            if use_scoped_let {
                Ok(CoreExpr::ScopedSlot {
                    name: fresh_core,
                    size: sz,
                    align: al,
                    body: Box::new(body),
                    loc,
                })
            } else {
                Ok(CoreExpr::Let {
                    name: fresh_core,
                    ty: CoreType::Ptr,
                    rhs: Box::new(CoreExpr::StackSlot {
                        size: sz,
                        align: al,
                        loc: loc.clone(),
                    }),
                    body: Box::new(body),
                    loc,
                })
            }
        } else {
            let cty = type_to_core_scalar(&actual_ty)?;
            self.record_var_meta(&fresh_core, &actual_ty, false);
            env_cur.insert(
                bname.to_string(),
                VarInfo {
                    core_name: fresh_core.clone(),
                    mode: bmode,
                    ty: actual_ty.clone(),
                    in_slot: false,
                    core_ty: cty,
                },
            );
            if is_res {
                st_cur.live_vars.insert(fresh_core.clone());
                st_cur.cleanups.push(Cleanup::DropVar {
                    var_core_name: fresh_core.clone(),
                    ty: actual_ty,
                    in_slot: false,
                    loc: loc.clone(),
                });
            }
            let rest = cont(self, env_cur, st_cur)?;
            Ok(CoreExpr::Let {
                name: fresh_core,
                ty: cty,
                rhs: Box::new(rhs_val),
                body: Box::new(rest),
                loc,
            })
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn lower_let_bind_direct_slot(
        &mut self,
        bn: &str,
        bty: Option<&Type>,
        binit: &'a Expr,
        eval_env: &VarEnv,
        mut env_cur: VarEnv,
        st_cur: LState<'a>,
        loc: Loc,
        cont: BindCont<'a>,
    ) -> Result<CoreExpr, String> {
        let actual_ty = bty.unwrap_or_else(|| binit.ty_ref()).clone();
        let is_epoch_borrow = is_epoch_load_expr(binit);
        let is_res = !is_epoch_borrow && self.layout().is_resource(&actual_ty);
        let fresh_core = self.fresh_tmp(bn);
        let sz = self.layout().type_size(&actual_ty)?;
        let al = self.layout().type_align(&actual_ty)?.max(1);
        let slot_atom = var_atom(&fresh_core, CoreType::Ptr);
        self.record_var_meta(&fresh_core, &actual_ty, true);
        env_cur.insert(
            bn.to_string(),
            VarInfo {
                core_name: fresh_core.clone(),
                mode: Mode::Owned,
                ty: actual_ty.clone(),
                in_slot: true,
                core_ty: CoreType::Ptr,
            },
        );
        let fresh_cl = fresh_core.clone();
        let slot_cl = slot_atom.clone();
        let loc_cl = loc.clone();
        let body = self.lower_k(
            binit,
            eval_env,
            st_cur,
            Some(slot_atom),
            Box::new(move |ctx, rv, mut st1| {
                if is_res {
                    st1.live_vars.insert(fresh_cl.clone());
                    st1.cleanups.push(Cleanup::DropVar {
                        var_core_name: fresh_cl,
                        ty: actual_ty,
                        in_slot: true,
                        loc: loc_cl.clone(),
                    });
                }
                let cp = if sz > 0 && !is_same_ptr_atom(&rv, &slot_cl) {
                    CoreExpr::Memcpy {
                        dst: Box::new(slot_cl),
                        src: Box::new(rv),
                        nbytes: Box::new(int_atom(sz as i128, CoreType::I64)),
                        align: al,
                        loc: loc_cl.clone(),
                    }
                } else {
                    empty_begin(loc_cl.clone())
                };
                let rest = cont(ctx, env_cur, st1)?;
                Ok(c_seq(vec![cp, rest], loc_cl))
            }),
        )?;
        Ok(CoreExpr::ScopedSlot {
            name: fresh_core,
            size: sz.max(1),
            align: al,
            body: Box::new(body),
            loc,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn lower_let_run_body(
        &mut self,
        body: &'a Expr,
        env_inner: &VarEnv,
        st_inner: LState<'a>,
        outer_cleanup_depth: usize,
        res_cty: CoreType,
        loc: Loc,
        finish: LetBodyFinish<'a>,
    ) -> Result<CoreExpr, String> {
        let pass_rslot = match &finish {
            LetBodyFinish::Direct { body_rslot, .. } => body_rslot.clone(),
            LetBodyFinish::Scoped { .. } => None,
        };
        self.lower_k(
            body,
            env_inner,
            st_inner,
            pass_rslot,
            Box::new(move |ctx, bval, st_after_body| {
                let my_cleanups = if st_after_body.cleanups.len() > outer_cleanup_depth {
                    st_after_body.cleanups[outer_cleanup_depth..].to_vec()
                } else {
                    Vec::new()
                };
                let clean_ce =
                    ctx.run_cleanups(&my_cleanups, &st_after_body.live_vars, loc.clone())?;
                let mut popped_cleanups = st_after_body.cleanups;
                popped_cleanups.truncate(outer_cleanup_depth);
                let mut popped_live = st_after_body.live_vars;
                for c in &my_cleanups {
                    if let Cleanup::DropVar { var_core_name, .. } = c {
                        popped_live.remove(var_core_name);
                    }
                }
                let st_popped = LState {
                    cleanups: popped_cleanups,
                    live_vars: popped_live,
                    handlers: st_after_body.handlers,
                    loop_ctx: st_after_body.loop_ctx,
                    user_loops: st_after_body.user_loops,
                    facts: st_after_body.facts,
                };
                let empty_clean = is_empty_begin(&clean_ce);
                match finish {
                    LetBodyFinish::Scoped { exited, st_after } => {
                        exited.set(false);
                        *st_after.borrow_mut() = Some(st_popped);
                        if empty_clean {
                            if res_cty == CoreType::Void {
                                if is_atom(&bval) {
                                    Ok(empty_begin(loc))
                                } else {
                                    Ok(bval)
                                }
                            } else {
                                Ok(bval)
                            }
                        } else if res_cty == CoreType::Void {
                            Ok(c_seq(vec![bval, clean_ce], loc))
                        } else {
                            let btmp = ctx.fresh_tmp("let_res");
                            Ok(CoreExpr::Let {
                                name: btmp.clone(),
                                ty: res_cty,
                                rhs: Box::new(bval),
                                body: Box::new(c_seq(
                                    vec![clean_ce, var_atom(&btmp, res_cty)],
                                    loc.clone(),
                                )),
                                loc,
                            })
                        }
                    }
                    LetBodyFinish::Direct { k, body_rslot } => {
                        if empty_clean {
                            k(ctx, bval, st_popped)
                        } else if res_cty == CoreType::Void {
                            let cont = k(ctx, empty_begin(loc.clone()), st_popped)?;
                            Ok(c_seq(vec![bval, clean_ce, cont], loc))
                        } else if let Some(rs) = body_rslot {
                            if is_same_ptr_atom(&bval, &rs) {
                                let cont = k(ctx, rs, st_popped)?;
                                return Ok(c_seq(vec![clean_ce, cont], loc));
                            }
                            let btmp = ctx.fresh_tmp("let_res");
                            let cont = k(ctx, var_atom(&btmp, res_cty), st_popped)?;
                            Ok(CoreExpr::Let {
                                name: btmp,
                                ty: res_cty,
                                rhs: Box::new(bval),
                                body: Box::new(c_seq(vec![clean_ce, cont], loc.clone())),
                                loc,
                            })
                        } else {
                            let btmp = ctx.fresh_tmp("let_res");
                            let cont = k(ctx, var_atom(&btmp, res_cty), st_popped)?;
                            Ok(CoreExpr::Let {
                                name: btmp,
                                ty: res_cty,
                                rhs: Box::new(bval),
                                body: Box::new(c_seq(vec![clean_ce, cont], loc.clone())),
                                loc,
                            })
                        }
                    }
                }
            }),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn lower_let_seq_rec(
        &mut self,
        idx: usize,
        bindings: &'a [LetBinding],
        direct_flags: Vec<bool>,
        seq: bool,
        use_scoped_let: bool,
        outer_env: VarEnv,
        env_cur: VarEnv,
        st_cur: LState<'a>,
        body: &'a Expr,
        outer_cleanup_depth: usize,
        res_cty: CoreType,
        loc: Loc,
        finish: LetBodyFinish<'a>,
    ) -> Result<CoreExpr, String> {
        if idx >= bindings.len() {
            return self.lower_let_run_body(
                body,
                &env_cur,
                st_cur,
                outer_cleanup_depth,
                res_cty,
                loc,
                finish,
            );
        }
        let b = &bindings[idx];
        let eval_env = if seq {
            env_cur.clone()
        } else {
            outer_env.clone()
        };
        if direct_flags[idx] {
            let loc_cl = loc.clone();
            self.lower_let_bind_direct_slot(
                &b.name,
                b.ty_ann.as_ref(),
                &b.init,
                &eval_env,
                env_cur,
                st_cur,
                loc,
                Box::new(move |ctx, e2, s2| {
                    ctx.lower_let_seq_rec(
                        idx + 1,
                        bindings,
                        direct_flags,
                        seq,
                        use_scoped_let,
                        outer_env,
                        e2,
                        s2,
                        body,
                        outer_cleanup_depth,
                        res_cty,
                        loc_cl,
                        finish,
                    )
                }),
            )
        } else {
            let loc_cl = loc.clone();
            self.lower_k(
                &b.init,
                &eval_env,
                st_cur,
                None,
                Box::new(move |ctx, rv, st1| {
                    let loc_cl2 = loc_cl.clone();
                    ctx.lower_let_bind_one(
                        &b.name,
                        b.ty_ann.as_ref(),
                        rv,
                        &b.init,
                        use_scoped_let,
                        loc_cl,
                        env_cur,
                        st1,
                        Box::new(move |ctx2, e2, s2| {
                            ctx2.lower_let_seq_rec(
                                idx + 1,
                                bindings,
                                direct_flags,
                                seq,
                                use_scoped_let,
                                outer_env,
                                e2,
                                s2,
                                body,
                                outer_cleanup_depth,
                                res_cty,
                                loc_cl2,
                                finish,
                            )
                        }),
                    )
                }),
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn lower_let_par_bind_rec(
        &mut self,
        idx: usize,
        bindings: &'a [LetBinding],
        rvals: Vec<CoreExpr>,
        use_scoped_let: bool,
        env_cur: VarEnv,
        st_cur: LState<'a>,
        body: &'a Expr,
        outer_cleanup_depth: usize,
        res_cty: CoreType,
        loc: Loc,
        finish: LetBodyFinish<'a>,
    ) -> Result<CoreExpr, String> {
        if idx >= bindings.len() {
            return self.lower_let_run_body(
                body,
                &env_cur,
                st_cur,
                outer_cleanup_depth,
                res_cty,
                loc,
                finish,
            );
        }
        let b = &bindings[idx];
        let rv = rvals[idx].clone();
        let loc_cl = loc.clone();
        self.lower_let_bind_one(
            &b.name,
            b.ty_ann.as_ref(),
            rv,
            &b.init,
            use_scoped_let,
            loc,
            env_cur,
            st_cur,
            Box::new(move |ctx, e2, s2| {
                ctx.lower_let_par_bind_rec(
                    idx + 1,
                    bindings,
                    rvals,
                    use_scoped_let,
                    e2,
                    s2,
                    body,
                    outer_cleanup_depth,
                    res_cty,
                    loc_cl,
                    finish,
                )
            }),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn lower_struct_fields_direct_rec(
        &mut self,
        idx: usize,
        field_specs: Vec<(Type, usize, usize)>,
        fexprs: &'a [Expr],
        packed: bool,
        dst: CoreExpr,
        env: VarEnv,
        st_cur: LState<'a>,
        loc: Loc,
        k: Cont<'a>,
    ) -> Result<CoreExpr, String> {
        if idx >= fexprs.len() {
            return k(self, dst, st_cur);
        }
        let (fty, foff, fal) = field_specs[idx].clone();
        let fe = &fexprs[idx];
        let env_cl = env.clone();
        if matches!(fty, Type::Unit | Type::Never) {
            self.lower_k(
                fe,
                &env,
                st_cur,
                None,
                Box::new(move |ctx, fv, st1| {
                    let rest = ctx.lower_struct_fields_direct_rec(
                        idx + 1,
                        field_specs,
                        fexprs,
                        packed,
                        dst,
                        env_cl,
                        st1,
                        loc.clone(),
                        k,
                    )?;
                    if is_atom(&fv) {
                        Ok(rest)
                    } else {
                        Ok(c_seq(vec![fv, rest], loc))
                    }
                }),
            )
        } else if fty.is_aggregate() {
            let fsz = self.layout().type_size(&fty)?;
            if fsz > 0 && !packed {
                let dst_for_off = dst.clone();
                let loc_for_off = loc.clone();
                let eval_into =
                    |ctx: &mut LowerCtx<'a>, fslot: CoreExpr| -> Result<CoreExpr, String> {
                        let fslot_cl = fslot.clone();
                        ctx.lower_k(
                            fe,
                            &env,
                            st_cur,
                            Some(fslot),
                            Box::new(move |ctx2, fv, st1| {
                                let rest = ctx2.lower_struct_fields_direct_rec(
                                    idx + 1,
                                    field_specs,
                                    fexprs,
                                    packed,
                                    dst,
                                    env_cl,
                                    st1,
                                    loc.clone(),
                                    k,
                                )?;
                                if is_same_ptr_atom(&fv, &fslot_cl) {
                                    Ok(rest)
                                } else {
                                    Ok(c_seq(
                                        vec![
                                            CoreExpr::Memcpy {
                                                dst: Box::new(fslot_cl),
                                                src: Box::new(fv),
                                                nbytes: Box::new(int_atom(
                                                    fsz as i128,
                                                    CoreType::I64,
                                                )),
                                                align: fal,
                                                loc: loc.clone(),
                                            },
                                            rest,
                                        ],
                                        loc,
                                    ))
                                }
                            }),
                        )
                    };
                if foff == 0 {
                    eval_into(self, dst_for_off)
                } else {
                    let fsv = self.fresh_tmp("fslot");
                    let rhs = inbounds_off(dst_for_off, foff, loc_for_off.clone());
                    let body = eval_into(self, var_atom(&fsv, CoreType::Ptr))?;
                    Ok(CoreExpr::Let {
                        name: fsv,
                        ty: CoreType::Ptr,
                        rhs: Box::new(rhs),
                        body: Box::new(body),
                        loc: loc_for_off,
                    })
                }
            } else {
                self.lower_k(
                    fe,
                    &env,
                    st_cur,
                    None,
                    Box::new(move |ctx, fv, st1| {
                        let faddr = inbounds_off(dst.clone(), foff, loc.clone());
                        let rest = ctx.lower_struct_fields_direct_rec(
                            idx + 1,
                            field_specs,
                            fexprs,
                            packed,
                            dst,
                            env_cl,
                            st1,
                            loc.clone(),
                            k,
                        )?;
                        if fsz > 0 {
                            Ok(c_seq(
                                vec![
                                    CoreExpr::Memcpy {
                                        dst: Box::new(faddr),
                                        src: Box::new(fv),
                                        nbytes: Box::new(int_atom(fsz as i128, CoreType::I64)),
                                        align: fal,
                                        loc: loc.clone(),
                                    },
                                    rest,
                                ],
                                loc,
                            ))
                        } else if is_atom(&fv) {
                            Ok(rest)
                        } else {
                            Ok(c_seq(vec![fv, rest], loc))
                        }
                    }),
                )
            }
        } else {
            let cty = type_to_core_scalar(&fty)?;
            self.lower_k(
                fe,
                &env,
                st_cur,
                None,
                Box::new(move |ctx, fv, st1| {
                    let faddr = inbounds_off(dst.clone(), foff, loc.clone());
                    let rest = ctx.lower_struct_fields_direct_rec(
                        idx + 1,
                        field_specs,
                        fexprs,
                        packed,
                        dst,
                        env_cl,
                        st1,
                        loc.clone(),
                        k,
                    )?;
                    Ok(c_seq(
                        vec![
                            CoreExpr::Store {
                                ty: cty,
                                addr: Box::new(faddr),
                                val: Box::new(fv),
                                align: fal,
                                loc: loc.clone(),
                            },
                            rest,
                        ],
                        loc,
                    ))
                }),
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn lower_array_elems_direct_rec(
        &mut self,
        idx: usize,
        elems: &'a [Expr],
        elem_ty: Type,
        esz: usize,
        eal: usize,
        stride: usize,
        dst: CoreExpr,
        env: VarEnv,
        st_cur: LState<'a>,
        loc: Loc,
        k: Cont<'a>,
    ) -> Result<CoreExpr, String> {
        if idx >= elems.len() {
            return k(self, dst, st_cur);
        }
        let el = &elems[idx];
        let off = idx * stride;
        let env_cl = env.clone();
        if matches!(elem_ty, Type::Unit | Type::Never) {
            self.lower_k(
                el,
                &env,
                st_cur,
                None,
                Box::new(move |ctx, ev, st1| {
                    let rest = ctx.lower_array_elems_direct_rec(
                        idx + 1,
                        elems,
                        elem_ty,
                        esz,
                        eal,
                        stride,
                        dst,
                        env_cl,
                        st1,
                        loc.clone(),
                        k,
                    )?;
                    if is_atom(&ev) {
                        Ok(rest)
                    } else {
                        Ok(c_seq(vec![ev, rest], loc))
                    }
                }),
            )
        } else if elem_ty.is_aggregate() {
            if esz > 0 {
                let dst_for_off = dst.clone();
                let loc_for_off = loc.clone();
                let eval_into =
                    |ctx: &mut LowerCtx<'a>, eslot: CoreExpr| -> Result<CoreExpr, String> {
                        let eslot_cl = eslot.clone();
                        ctx.lower_k(
                            el,
                            &env,
                            st_cur,
                            Some(eslot),
                            Box::new(move |ctx2, ev, st1| {
                                let rest = ctx2.lower_array_elems_direct_rec(
                                    idx + 1,
                                    elems,
                                    elem_ty,
                                    esz,
                                    eal,
                                    stride,
                                    dst,
                                    env_cl,
                                    st1,
                                    loc.clone(),
                                    k,
                                )?;
                                if is_same_ptr_atom(&ev, &eslot_cl) {
                                    Ok(rest)
                                } else {
                                    Ok(c_seq(
                                        vec![
                                            CoreExpr::Memcpy {
                                                dst: Box::new(eslot_cl),
                                                src: Box::new(ev),
                                                nbytes: Box::new(int_atom(
                                                    esz as i128,
                                                    CoreType::I64,
                                                )),
                                                align: eal,
                                                loc: loc.clone(),
                                            },
                                            rest,
                                        ],
                                        loc,
                                    ))
                                }
                            }),
                        )
                    };
                if off == 0 {
                    eval_into(self, dst_for_off)
                } else {
                    let esv = self.fresh_tmp("eslot");
                    let rhs = inbounds_off(dst_for_off, off, loc_for_off.clone());
                    let body = eval_into(self, var_atom(&esv, CoreType::Ptr))?;
                    Ok(CoreExpr::Let {
                        name: esv,
                        ty: CoreType::Ptr,
                        rhs: Box::new(rhs),
                        body: Box::new(body),
                        loc: loc_for_off,
                    })
                }
            } else {
                self.lower_k(
                    el,
                    &env,
                    st_cur,
                    None,
                    Box::new(move |ctx, ev, st1| {
                        let rest = ctx.lower_array_elems_direct_rec(
                            idx + 1,
                            elems,
                            elem_ty,
                            esz,
                            eal,
                            stride,
                            dst,
                            env_cl,
                            st1,
                            loc.clone(),
                            k,
                        )?;
                        if is_atom(&ev) {
                            Ok(rest)
                        } else {
                            Ok(c_seq(vec![ev, rest], loc))
                        }
                    }),
                )
            }
        } else {
            let cty = type_to_core_scalar(&elem_ty)?;
            self.lower_k(
                el,
                &env,
                st_cur,
                None,
                Box::new(move |ctx, ev, st1| {
                    let addr = inbounds_off(dst.clone(), off, loc.clone());
                    let rest = ctx.lower_array_elems_direct_rec(
                        idx + 1,
                        elems,
                        elem_ty,
                        esz,
                        eal,
                        stride,
                        dst,
                        env_cl,
                        st1,
                        loc.clone(),
                        k,
                    )?;
                    Ok(c_seq(
                        vec![
                            CoreExpr::Store {
                                ty: cty,
                                addr: Box::new(addr),
                                val: Box::new(ev),
                                align: eal,
                                loc: loc.clone(),
                            },
                            rest,
                        ],
                        loc,
                    ))
                }),
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn lower_union_fields_direct_rec(
        &mut self,
        idx: usize,
        field_specs: Vec<(Type, usize, usize)>,
        fexprs: &'a [Expr],
        dst: CoreExpr,
        env: VarEnv,
        st_cur: LState<'a>,
        loc: Loc,
        k: Cont<'a>,
    ) -> Result<CoreExpr, String> {
        if idx >= fexprs.len() {
            return k(self, dst, st_cur);
        }
        let (fty, foff, fal) = field_specs[idx].clone();
        let fe = &fexprs[idx];
        let env_cl = env.clone();
        if matches!(fty, Type::Unit | Type::Never) {
            self.lower_k(
                fe,
                &env,
                st_cur,
                None,
                Box::new(move |ctx, fv, st1| {
                    let rest = ctx.lower_union_fields_direct_rec(
                        idx + 1,
                        field_specs,
                        fexprs,
                        dst,
                        env_cl,
                        st1,
                        loc.clone(),
                        k,
                    )?;
                    if is_atom(&fv) {
                        Ok(rest)
                    } else {
                        Ok(c_seq(vec![fv, rest], loc))
                    }
                }),
            )
        } else if fty.is_aggregate() {
            let fsz = self.layout().type_size(&fty)?;
            if fsz > 0 {
                let fsv = self.fresh_tmp("ufslot");
                let fslot = var_atom(&fsv, CoreType::Ptr);
                let fslot_cl = fslot.clone();
                let loc_let = loc.clone();
                let rhs = inbounds_off(dst.clone(), foff, loc.clone());
                let body = self.lower_k(
                    fe,
                    &env,
                    st_cur,
                    Some(fslot),
                    Box::new(move |ctx, fv, st1| {
                        let rest = ctx.lower_union_fields_direct_rec(
                            idx + 1,
                            field_specs,
                            fexprs,
                            dst,
                            env_cl,
                            st1,
                            loc.clone(),
                            k,
                        )?;
                        if is_same_ptr_atom(&fv, &fslot_cl) {
                            Ok(rest)
                        } else {
                            Ok(c_seq(
                                vec![
                                    CoreExpr::Memcpy {
                                        dst: Box::new(fslot_cl),
                                        src: Box::new(fv),
                                        nbytes: Box::new(int_atom(fsz as i128, CoreType::I64)),
                                        align: fal,
                                        loc: loc.clone(),
                                    },
                                    rest,
                                ],
                                loc,
                            ))
                        }
                    }),
                )?;
                Ok(CoreExpr::Let {
                    name: fsv,
                    ty: CoreType::Ptr,
                    rhs: Box::new(rhs),
                    body: Box::new(body),
                    loc: loc_let,
                })
            } else {
                self.lower_k(
                    fe,
                    &env,
                    st_cur,
                    None,
                    Box::new(move |ctx, fv, st1| {
                        let rest = ctx.lower_union_fields_direct_rec(
                            idx + 1,
                            field_specs,
                            fexprs,
                            dst,
                            env_cl,
                            st1,
                            loc.clone(),
                            k,
                        )?;
                        if is_atom(&fv) {
                            Ok(rest)
                        } else {
                            Ok(c_seq(vec![fv, rest], loc))
                        }
                    }),
                )
            }
        } else {
            let cty = type_to_core_scalar(&fty)?;
            self.lower_k(
                fe,
                &env,
                st_cur,
                None,
                Box::new(move |ctx, fv, st1| {
                    let faddr = inbounds_off(dst.clone(), foff, loc.clone());
                    let rest = ctx.lower_union_fields_direct_rec(
                        idx + 1,
                        field_specs,
                        fexprs,
                        dst,
                        env_cl,
                        st1,
                        loc.clone(),
                        k,
                    )?;
                    Ok(c_seq(
                        vec![
                            CoreExpr::Store {
                                ty: cty,
                                addr: Box::new(faddr),
                                val: Box::new(fv),
                                align: fal,
                                loc: loc.clone(),
                            },
                            rest,
                        ],
                        loc,
                    ))
                }),
            )
        }
    }

    fn lower_k(
        &mut self,
        e: &'a Expr,
        env: &VarEnv,
        state: LState<'a>,
        return_slot: Option<CoreExpr>,
        k: Cont<'a>,
    ) -> Result<CoreExpr, String> {
        if self.is_uncheckable_trapped_loc(&e.loc) {
            return Ok(CoreExpr::Trap {
                msg: "unproved contract/invariant/slice-length obligation (--unknown=trap)"
                    .to_string(),
                loc: e.loc.clone(),
            });
        }
        let loc = e.loc.clone();
        match &e.kind {
            ExprKind::Int(v) => {
                let cty = type_to_core_scalar(e.ty_ref())?;
                k(self, int_atom(*v, cty), state)
            }
            ExprKind::Float(f) => k(self, CoreExpr::Atom(CoreAtom::Float(*f)), state),
            ExprKind::Bool(b) => k(self, int_atom(if *b { 1 } else { 0 }, CoreType::I1), state),
            ExprKind::Unit => k(self, empty_begin(loc), state),
            ExprKind::SizeOf(target_ty) => {
                let sz = self.layout().type_size(target_ty)?;
                let cty = match e.ty.as_ref() {
                    Some(t) => type_to_core_scalar(t)?,
                    None => CoreType::I64,
                };
                k(self, int_atom(sz as i128, cty), state)
            }
            ExprKind::Var { name, top_ref } => {
                if let Some(cref) = top_ref {
                    let decl = self.resolve_const(cref)?;
                    let ty = e.ty.as_ref().unwrap_or(&decl.ty).clone();
                    let mut init = &decl.init;
                    while let ExprKind::Unsafe(inner) = &init.kind {
                        init = inner;
                    }
                    match &init.kind {
                        ExprKind::Int(v) => {
                            let cty = type_to_core_scalar(&ty)?;
                            k(self, int_atom(*v, cty), state)
                        }
                        ExprKind::Bool(b) => {
                            k(self, int_atom(if *b { 1 } else { 0 }, CoreType::I1), state)
                        }
                        ExprKind::Float(f) => {
                            k(self, CoreExpr::Atom(CoreAtom::Float(*f)), state)
                        }
                        ExprKind::Unit => k(self, empty_begin(loc), state),
                        ExprKind::Prim { op, .. } if op == "null-ptr" => {
                            k(self, CoreExpr::Atom(CoreAtom::Null), state)
                        }
                        _ => {
                            let (bytes, al) = self.const_storage_spec(cref)?;
                            let sz = self.layout().type_size(&ty)?;
                            let ro = self.fresh_tmp("const_ro");
                            let ro_atom = var_atom(&ro, CoreType::Ptr);
                            let storage = CoreExpr::Storage {
                                scope: CoreStorageScope::Static,
                                name: None,
                                bytes,
                                align: al,
                                loc: loc.clone(),
                            };
                            if let Some(rs) = return_slot {
                                let cp = if sz > 0 {
                                    CoreExpr::Memcpy {
                                        dst: Box::new(rs.clone()),
                                        src: Box::new(ro_atom),
                                        nbytes: Box::new(int_atom(sz as i128, CoreType::I64)),
                                        align: al,
                                        loc: loc.clone(),
                                    }
                                } else {
                                    empty_begin(loc.clone())
                                };
                                let cont = k(self, rs, state)?;
                                Ok(CoreExpr::Let {
                                    name: ro,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(storage),
                                    body: Box::new(c_seq(vec![cp, cont], loc.clone())),
                                    loc,
                                })
                            } else {
                                let cp_var = self.fresh_tmp("const_cp");
                                let cp_atom = var_atom(&cp_var, CoreType::Ptr);
                                let cp = if sz > 0 {
                                    CoreExpr::Memcpy {
                                        dst: Box::new(cp_atom.clone()),
                                        src: Box::new(ro_atom),
                                        nbytes: Box::new(int_atom(sz as i128, CoreType::I64)),
                                        align: al,
                                        loc: loc.clone(),
                                    }
                                } else {
                                    empty_begin(loc.clone())
                                };
                                let cont = k(self, cp_atom, state)?;
                                Ok(CoreExpr::Let {
                                    name: ro,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(storage),
                                    body: Box::new(CoreExpr::Let {
                                        name: cp_var,
                                        ty: CoreType::Ptr,
                                        rhs: Box::new(CoreExpr::StackSlot {
                                            size: sz.max(1),
                                            align: al,
                                            loc: loc.clone(),
                                        }),
                                        body: Box::new(c_seq(vec![cp, cont], loc.clone())),
                                        loc: loc.clone(),
                                    }),
                                    loc,
                                })
                            }
                        }
                    }
                } else {
                    let vi = env
                        .get(name)
                        .ok_or_else(|| {
                            format!(
                                "bedrock [lower]: {}: unbound variable `{}` in `{}`",
                                loc, name, self.cur_fn_name
                            )
                        })?
                        .clone();
                    let st1 = self.maybe_consume_var(e, env, state);
                    if matches!(vi.ty, Type::Unit | Type::Never) {
                        k(self, empty_begin(loc), st1)
                    } else if matches!(vi.ty, Type::Slice(_, _)) || vi.ty.is_aggregate() {
                        k(self, var_atom(&vi.core_name, CoreType::Ptr), st1)
                    } else if vi.in_slot {
                        let cty = vi.core_ty;
                        let al = self.layout().type_align(&vi.ty)?.max(1);
                        let tmp = self.fresh_tmp(name);
                        let cont = k(self, var_atom(&tmp, cty), st1)?;
                        Ok(CoreExpr::Let {
                            name: tmp,
                            ty: cty,
                            rhs: Box::new(CoreExpr::Load {
                                ty: cty,
                                addr: Box::new(var_atom(&vi.core_name, CoreType::Ptr)),
                                align: al,
                                loc: loc.clone(),
                            }),
                            body: Box::new(cont),
                            loc,
                        })
                    } else {
                        k(self, var_atom(&vi.core_name, vi.core_ty), st1)
                    }
                }
            }
            ExprKind::Begin(es) => {
                if es.is_empty() {
                    k(self, empty_begin(loc), state)
                } else {
                    self.lower_begin_rec(0, es, env.clone(), state, return_slot, loc, k)
                }
            }
            ExprKind::Let {
                bindings,
                kind,
                body,
                ..
            } => {
                let seq = matches!(kind, LetKind::Sequential | LetKind::Var);
                let is_var = matches!(kind, LetKind::Var);
                // Literal array / const scalar table lookup shortcut
                if !is_var && bindings.len() == 1 {
                    if let ExprKind::ArrayRef { target, index } = &body.kind {
                        if let ExprKind::Var {
                            name: tname,
                            top_ref: None,
                        } = &target.kind
                        {
                            let b0 = &bindings[0];
                            let idx_indep = match &index.kind {
                                ExprKind::Int(_) => true,
                                ExprKind::Var { name: iname, .. } => iname != &b0.name,
                                _ => false,
                            };
                            if tname == &b0.name && idx_indep {
                                if let Some((cty, data)) = self.extract_literal_table(&b0.init) {
                                    return self.lower_literal_lookup_k(
                                        &b0.init,
                                        cty,
                                        data,
                                        index,
                                        env,
                                        state,
                                        body.loc.clone(),
                                        k,
                                    );
                                }
                            }
                        }
                    }
                }
                let ty = e.ty_ref();
                let outer_cleanup_depth = state.cleanups.len();
                let res_cty = expr_result_core_ty(ty)?;
                let body_rslot = if ty.is_aggregate() { return_slot } else { None };
                let enclosing_ptr_loop = state.user_loops.iter().any(|ul| {
                    ul.has_ptr_binding || ul.res_tys.contains(&CoreType::Ptr)
                });
                let scope_safe = res_cty != CoreType::Ptr
                    && !enclosing_ptr_loop
                    && !expr_contains_unsafe(body)
                    && !expr_calls_may_unsafe(body, &self.import_c_map, &self.fn_may_unsafe);
                let all_inits_cannot_abort =
                    bindings.iter().all(|b| self.expr_cannot_abort(&b.init));
                let mut direct_flags = Vec::with_capacity(bindings.len());
                let mut any_scoped_slot = false;
                for b in bindings {
                    let actual_ty = b.ty_ann.as_ref().unwrap_or_else(|| b.init.ty_ref());
                    let is_direct = scope_safe
                        && (seq || bindings.len() <= 1 || all_inits_cannot_abort)
                        && actual_ty.is_aggregate()
                        && self.expr_cannot_abort(&b.init)
                        && !expr_contains_unsafe(&b.init)
                        && !expr_calls_may_unsafe(&b.init, &self.import_c_map, &self.fn_may_unsafe)
                        && self.expr_accepts_return_slot(&b.init);
                    direct_flags.push(is_direct);
                    let is_epoch_borrow = is_epoch_load_expr(&b.init);
                    let is_res = !is_epoch_borrow && self.layout().is_resource(actual_ty);
                    let allocs_scoped = scope_safe
                        && !matches!(actual_ty, Type::Unit | Type::Never)
                        && if actual_ty.is_aggregate() {
                            is_direct
                                || (!is_res
                                    && matches!(b.init.kind, ExprKind::Var { top_ref: None, .. }))
                        } else {
                            self.cur_addr_taken.contains(&b.name)
                        };
                    if allocs_scoped {
                        any_scoped_slot = true;
                    }
                }
                let use_scoped_let = scope_safe && any_scoped_slot;
                let use_seq_path =
                    seq || bindings.len() <= 1 || (use_scoped_let && all_inits_cannot_abort);
                if use_scoped_let {
                    let exited = Rc::new(Cell::new(true));
                    let st_after = Rc::new(RefCell::new(None));
                    let finish = LetBodyFinish::Scoped {
                        exited: exited.clone(),
                        st_after: st_after.clone(),
                    };
                    let ce = if use_seq_path {
                        self.lower_let_seq_rec(
                            0,
                            bindings,
                            direct_flags,
                            seq,
                            true,
                            env.clone(),
                            env.clone(),
                            state,
                            body,
                            outer_cleanup_depth,
                            res_cty,
                            loc.clone(),
                            finish,
                        )?
                    } else {
                        let env_cl = env.clone();
                        let loc_cl = loc.clone();
                        self.lower_binding_inits_k(
                            bindings,
                            env,
                            state,
                            Box::new(move |ctx, rvals, st1| {
                                ctx.lower_let_par_bind_rec(
                                    0,
                                    bindings,
                                    rvals,
                                    true,
                                    env_cl,
                                    st1,
                                    body,
                                    outer_cleanup_depth,
                                    res_cty,
                                    loc_cl,
                                    finish,
                                )
                            }),
                        )?
                    };
                    if exited.get() {
                        Ok(ce)
                    } else {
                        let st_done = st_after.borrow_mut().take().unwrap();
                        if res_cty == CoreType::Void {
                            let cont = k(self, empty_begin(loc.clone()), st_done)?;
                            Ok(c_seq(vec![ce, cont], loc))
                        } else {
                            let r = self.fresh_tmp("let_out");
                            let cont = k(self, var_atom(&r, res_cty), st_done)?;
                            Ok(CoreExpr::Let {
                                name: r,
                                ty: res_cty,
                                rhs: Box::new(ce),
                                body: Box::new(cont),
                                loc,
                            })
                        }
                    }
                } else {
                    let finish = LetBodyFinish::Direct { k, body_rslot };
                    if use_seq_path {
                        self.lower_let_seq_rec(
                            0,
                            bindings,
                            direct_flags,
                            seq,
                            false,
                            env.clone(),
                            env.clone(),
                            state,
                            body,
                            outer_cleanup_depth,
                            res_cty,
                            loc,
                            finish,
                        )
                    } else {
                        let env_cl = env.clone();
                        self.lower_binding_inits_k(
                            bindings,
                            env,
                            state,
                            Box::new(move |ctx, rvals, st1| {
                                ctx.lower_let_par_bind_rec(
                                    0,
                                    bindings,
                                    rvals,
                                    false,
                                    env_cl,
                                    st1,
                                    body,
                                    outer_cleanup_depth,
                                    res_cty,
                                    loc,
                                    finish,
                                )
                            }),
                        )
                    }
                }
            }
            ExprKind::If {
                cond,
                then_br,
                else_br,
            } => {
                let ty = e.ty_ref().clone();
                let env_cl = env.clone();
                self.lower_k(
                    cond,
                    env,
                    state,
                    None,
                    Box::new(move |ctx, cval, st1| {
                        let res_tys = expr_result_core_tys(&ty)?;
                        let res_cty = expr_result_core_ty(&ty)?;
                        let base_facts = st1.facts.clone();
                        let then_facts = Self::extract_expr_facts(cond, true, &env_cl, &base_facts);
                        let else_facts = Self::extract_expr_facts(cond, false, &env_cl, &base_facts);
                        let mut then_st = st1.clone();
                        then_st.facts = then_facts.clone();
                        let mut else_st = st1.clone();
                        else_st.facts = else_facts.clone();
                        let use_rslot = return_slot.is_some() && ty.is_aggregate();
                        let if_cty = if use_rslot { CoreType::Void } else { res_cty };
                        let rslot_ref = if use_rslot {
                            return_slot.as_ref()
                        } else {
                            None
                        };
                        let agg_ref = if use_rslot { Some(&ty) } else { None };
                        let (t_ce, t_exited, t_live) = ctx.lower_branch(
                            then_br, &env_cl, then_st, &res_tys, rslot_ref, agg_ref,
                        )?;
                        let (f_ce, f_exited, f_live) = ctx.lower_branch(
                            else_br, &env_cl, else_st, &res_tys, rslot_ref, agg_ref,
                        )?;
                        if t_exited && f_exited {
                            Ok(CoreExpr::If {
                                cond: Box::new(cval),
                                then_br: Box::new(t_ce),
                                else_br: Box::new(f_ce),
                                tys: Vec::new(),
                                loc,
                            })
                        } else if t_exited {
                            let mut st_join = st1;
                            st_join.live_vars = f_live;
                            st_join.facts = else_facts;
                            if use_rslot {
                                let if_ce = CoreExpr::If {
                                    cond: Box::new(cval),
                                    then_br: Box::new(t_ce),
                                    else_br: Box::new(f_ce),
                                    tys: Vec::new(),
                                    loc: loc.clone(),
                                };
                                let cont = k(ctx, return_slot.unwrap(), st_join)?;
                                Ok(c_seq(vec![if_ce, cont], loc))
                            } else if res_cty == CoreType::Void {
                                let if_ce = CoreExpr::If {
                                    cond: Box::new(cval),
                                    then_br: Box::new(t_ce),
                                    else_br: Box::new(f_ce),
                                    tys: Vec::new(),
                                    loc: loc.clone(),
                                };
                                let cont = k(ctx, empty_begin(loc.clone()), st_join)?;
                                Ok(c_seq(vec![if_ce, cont], loc))
                            } else {
                                let r = ctx.fresh_tmp("if_res");
                                let cont = k(ctx, var_atom(&r, res_cty), st_join)?;
                                Ok(CoreExpr::Let {
                                    name: r,
                                    ty: res_cty,
                                    rhs: Box::new(CoreExpr::If {
                                        cond: Box::new(cval),
                                        then_br: Box::new(t_ce),
                                        else_br: Box::new(f_ce),
                                        tys: vec![res_cty],
                                        loc: loc.clone(),
                                    }),
                                    body: Box::new(cont),
                                    loc,
                                })
                            }
                        } else if f_exited {
                            let mut st_join = st1;
                            st_join.live_vars = t_live;
                            st_join.facts = then_facts;
                            if use_rslot {
                                let if_ce = CoreExpr::If {
                                    cond: Box::new(cval),
                                    then_br: Box::new(t_ce),
                                    else_br: Box::new(f_ce),
                                    tys: Vec::new(),
                                    loc: loc.clone(),
                                };
                                let cont = k(ctx, return_slot.unwrap(), st_join)?;
                                Ok(c_seq(vec![if_ce, cont], loc))
                            } else if res_cty == CoreType::Void {
                                let if_ce = CoreExpr::If {
                                    cond: Box::new(cval),
                                    then_br: Box::new(t_ce),
                                    else_br: Box::new(f_ce),
                                    tys: Vec::new(),
                                    loc: loc.clone(),
                                };
                                let cont = k(ctx, empty_begin(loc.clone()), st_join)?;
                                Ok(c_seq(vec![if_ce, cont], loc))
                            } else {
                                let r = ctx.fresh_tmp("if_res");
                                let cont = k(ctx, var_atom(&r, res_cty), st_join)?;
                                Ok(CoreExpr::Let {
                                    name: r,
                                    ty: res_cty,
                                    rhs: Box::new(CoreExpr::If {
                                        cond: Box::new(cval),
                                        then_br: Box::new(t_ce),
                                        else_br: Box::new(f_ce),
                                        tys: vec![res_cty],
                                        loc: loc.clone(),
                                    }),
                                    body: Box::new(cont),
                                    loc,
                                })
                            }
                        } else {
                            let common_live: BTreeSet<String> =
                                t_live.intersection(&f_live).cloned().collect();
                            let t_drops: BTreeSet<String> =
                                t_live.difference(&common_live).cloned().collect();
                            let f_drops: BTreeSet<String> =
                                f_live.difference(&common_live).cloned().collect();
                            let t_final =
                                ctx.append_branch_drops(t_ce, if_cty, &t_drops, loc.clone())?;
                            let f_final =
                                ctx.append_branch_drops(f_ce, if_cty, &f_drops, loc.clone())?;
                            let mut st_join = st1;
                            st_join.live_vars = common_live;
                            st_join.facts = base_facts;
                            if use_rslot {
                                let if_ce = CoreExpr::If {
                                    cond: Box::new(cval),
                                    then_br: Box::new(t_final),
                                    else_br: Box::new(f_final),
                                    tys: Vec::new(),
                                    loc: loc.clone(),
                                };
                                let cont = k(ctx, return_slot.unwrap(), st_join)?;
                                Ok(c_seq(vec![if_ce, cont], loc))
                            } else if res_cty == CoreType::Void {
                                let if_ce = CoreExpr::If {
                                    cond: Box::new(cval),
                                    then_br: Box::new(t_final),
                                    else_br: Box::new(f_final),
                                    tys: Vec::new(),
                                    loc: loc.clone(),
                                };
                                let cont = k(ctx, empty_begin(loc.clone()), st_join)?;
                                Ok(c_seq(vec![if_ce, cont], loc))
                            } else {
                                let r = ctx.fresh_tmp("if_res");
                                let cont = k(ctx, var_atom(&r, res_cty), st_join)?;
                                Ok(CoreExpr::Let {
                                    name: r,
                                    ty: res_cty,
                                    rhs: Box::new(CoreExpr::If {
                                        cond: Box::new(cval),
                                        then_br: Box::new(t_final),
                                        else_br: Box::new(f_final),
                                        tys: vec![res_cty],
                                        loc: loc.clone(),
                                    }),
                                    body: Box::new(cont),
                                    loc,
                                })
                            }
                        }
                    }),
                )
            }
            ExprKind::Call { callee, args, .. } => {
                let cname = callee_name(callee).to_string();
                if let Some(&im) = self.import_c_map.get(&cname) {
                    let is_never = matches!(im.ret_ty, Type::Never);
                    let c_ret_ty = if matches!(im.ret_ty, Type::Unit | Type::Never) {
                        CoreType::Void
                    } else {
                        type_to_core_scalar(&im.ret_ty)?
                    };
                    let outer_cleanups = state.cleanups.clone();
                    let c_name = im.c_name.clone();
                    let kparams = im.params.clone();
                    self.lower_call_args_k(
                        kparams,
                        args,
                        env,
                        state,
                        loc.clone(),
                        false,
                        Box::new(move |ctx, cargs, st1, btemps| {
                            let mut st_after = st1;
                            st_after.cleanups = outer_cleanups;
                            let drop_ce = if btemps.is_empty() {
                                empty_begin(loc.clone())
                            } else {
                                ctx.run_cleanups(&btemps, &st_after.live_vars, loc.clone())?
                            };
                            let call_ce = CoreExpr::CallC {
                                fn_name: c_name,
                                args: cargs,
                                ret_type: c_ret_ty,
                                loc: loc.clone(),
                            };
                            if is_never {
                                Ok(c_seq(
                                    vec![
                                        call_ce,
                                        drop_ce,
                                        CoreExpr::Trap {
                                            msg: "unreachable return from Never C import"
                                                .to_string(),
                                            loc: loc.clone(),
                                        },
                                    ],
                                    loc,
                                ))
                            } else if c_ret_ty == CoreType::Void {
                                let cont = k(ctx, empty_begin(loc.clone()), st_after)?;
                                Ok(c_seq(vec![call_ce, drop_ce, cont], loc))
                            } else {
                                let r = ctx.fresh_tmp("cres");
                                let cont = k(ctx, var_atom(&r, c_ret_ty), st_after)?;
                                Ok(CoreExpr::Let {
                                    name: r,
                                    ty: c_ret_ty,
                                    rhs: Box::new(call_ce),
                                    body: Box::new(c_seq(vec![drop_ce, cont], loc.clone())),
                                    loc,
                                })
                            }
                        }),
                    )
                } else if let Some(cabi) = self.fn_abi_map.get(&cname).cloned() {
                    let use_rslot = return_slot.is_some() && cabi.sret && cabi.tag_ty.is_none();
                    let need_sret_alloc = cabi.sret && !use_rslot;
                    let scope_arg_copies = self.fn_safe_for_scoped_args(&cname)
                        && cabi.k_params.iter().zip(args.iter()).any(|(p, a)| {
                            p.mode == Mode::Owned
                                && p.ty.is_aggregate()
                                && !self.layout().is_resource(&p.ty)
                                && matches!(a.kind, ExprKind::Var { top_ref: None, .. })
                        });
                    let has_scalar_ret = if cabi.tag_ty.is_some() {
                        cabi.ret_types.len() > 1
                    } else {
                        !cabi.ret_types.is_empty()
                    };
                    let scalar_ret_ty = if has_scalar_ret {
                        Some(if cabi.tag_ty.is_some() {
                            cabi.ret_types[1]
                        } else {
                            cabi.ret_types[0]
                        })
                    } else {
                        None
                    };
                    let (sret_alloc_var, sret_slot_atom) = if use_rslot {
                        (None, return_slot)
                    } else if need_sret_alloc {
                        let sl = self.fresh_tmp("sret");
                        let atom = var_atom(&sl, CoreType::Ptr);
                        (Some(sl), Some(atom))
                    } else {
                        (None, None)
                    };
                    let outer_cleanups = state.cleanups.clone();
                    let (call_exited, st_after_call, finish, outer_k) = if scope_arg_copies {
                        let ex = Rc::new(Cell::new(true));
                        let st_c = Rc::new(RefCell::new(None));
                        (
                            Some(ex.clone()),
                            Some(st_c.clone()),
                            CallFinish::Scoped {
                                exited: ex,
                                st_after: st_c,
                            },
                            Some(k),
                        )
                    } else {
                        (None, None, CallFinish::Direct(k), None)
                    };
                    let sret_for_inner = sret_slot_atom.clone();
                    let sret_for_outer = sret_slot_atom.clone();
                    let cabi_cl = cabi.clone();
                    let cname_cl = cname.clone();
                    let loc_cl = loc.clone();
                    let body_ce = self.lower_call_args_k(
                        cabi.k_params.clone(),
                        args,
                        env,
                        state,
                        loc.clone(),
                        scope_arg_copies,
                        Box::new(move |ctx, cargs, st1, btemps| {
                            let mut st_after = st1.clone();
                            st_after.cleanups = outer_cleanups;
                            let drop_ce = if btemps.is_empty() {
                                empty_begin(loc_cl.clone())
                            } else {
                                ctx.run_cleanups(&btemps, &st_after.live_vars, loc_cl.clone())?
                            };
                            let has_btemps = !btemps.is_empty();
                            let deliver_ok = |ctx2: &mut LowerCtx<'a>,
                                              ok_val: CoreExpr,
                                              fin: CallFinish<'a>|
                             -> Result<CoreExpr, String> {
                                if matches!(cabi_cl.ret_type, Type::Never) {
                                    let trap = CoreExpr::Trap {
                                        msg: "unreachable return from Never callee".to_string(),
                                        loc: loc_cl.clone(),
                                    };
                                    return if !has_btemps {
                                        Ok(trap)
                                    } else {
                                        Ok(c_seq(vec![drop_ce, trap], loc_cl.clone()))
                                    };
                                }
                                match fin {
                                    CallFinish::Scoped { exited, st_after: st_cell } => {
                                        exited.set(false);
                                        *st_cell.borrow_mut() = Some(st_after);
                                        if cabi_cl.sret || !has_scalar_ret {
                                            Ok(if !has_btemps {
                                                empty_begin(loc_cl.clone())
                                            } else {
                                                drop_ce
                                            })
                                        } else if !has_btemps {
                                            Ok(ok_val)
                                        } else if is_atom(&ok_val) {
                                            Ok(c_seq(vec![drop_ce, ok_val], loc_cl.clone()))
                                        } else {
                                            let sct = scalar_ret_ty.unwrap();
                                            let rt = ctx2.fresh_tmp("cres");
                                            Ok(CoreExpr::Let {
                                                name: rt.clone(),
                                                ty: sct,
                                                rhs: Box::new(ok_val),
                                                body: Box::new(c_seq(
                                                    vec![drop_ce, var_atom(&rt, sct)],
                                                    loc_cl.clone(),
                                                )),
                                                loc: loc_cl.clone(),
                                            })
                                        }
                                    }
                                    CallFinish::Direct(k_fn) => {
                                        if !has_btemps {
                                            k_fn(ctx2, ok_val, st_after)
                                        } else if cabi_cl.sret || !has_scalar_ret || is_atom(&ok_val) {
                                            let cont = k_fn(ctx2, ok_val, st_after)?;
                                            Ok(c_seq(vec![drop_ce, cont], loc_cl.clone()))
                                        } else {
                                            let sct = scalar_ret_ty.unwrap();
                                            let rt = ctx2.fresh_tmp("cres");
                                            let cont =
                                                k_fn(ctx2, var_atom(&rt, sct), st_after)?;
                                            Ok(CoreExpr::Let {
                                                name: rt,
                                                ty: sct,
                                                rhs: Box::new(ok_val),
                                                body: Box::new(c_seq(
                                                    vec![drop_ce, cont],
                                                    loc_cl.clone(),
                                                )),
                                                loc: loc_cl.clone(),
                                            })
                                        }
                                    }
                                }
                            };

                            let mut full_args = cargs;
                            if let Some(ref sr) = sret_for_inner {
                                full_args.push(sr.clone());
                            }
                            let ap_name = if cabi_cl.apayload {
                                let ap = ctx.fresh_tmp("apay");
                                full_args.push(var_atom(&ap, CoreType::Ptr));
                                Some(ap)
                            } else {
                                None
                            };
                            let call_ce = CoreExpr::Call {
                                fn_name: cname_cl,
                                args: full_args,
                                ret_types: cabi_cl.ret_types.clone(),
                                loc: loc_cl.clone(),
                            };

                            let Some(tag_ty) = cabi_cl.tag_ty else {
                                if matches!(cabi_cl.ret_type, Type::Never) {
                                    let ok =
                                        deliver_ok(ctx, empty_begin(loc_cl.clone()), finish)?;
                                    return Ok(c_seq(vec![call_ce, ok], loc_cl));
                                } else if cabi_cl.sret {
                                    let ok = deliver_ok(ctx, sret_for_inner.unwrap(), finish)?;
                                    return Ok(c_seq(vec![call_ce, ok], loc_cl));
                                } else if !has_scalar_ret {
                                    let ok =
                                        deliver_ok(ctx, empty_begin(loc_cl.clone()), finish)?;
                                    return Ok(c_seq(vec![call_ce, ok], loc_cl));
                                } else {
                                    let sct = scalar_ret_ty.unwrap();
                                    let r = ctx.fresh_tmp("res");
                                    let ok = deliver_ok(ctx, var_atom(&r, sct), finish)?;
                                    return Ok(CoreExpr::Let {
                                        name: r,
                                        ty: sct,
                                        rhs: Box::new(call_ce),
                                        body: Box::new(ok),
                                        loc: loc_cl,
                                    });
                                }
                            };

                            // Callee can abort
                            let tag_var = ctx.fresh_tmp("tag");
                            let val_var = if has_scalar_ret {
                                Some(ctx.fresh_tmp("val"))
                            } else {
                                None
                            };
                            let bind_names = match &val_var {
                                Some(vv) => vec![tag_var.clone(), vv.clone()],
                                None => vec![tag_var.clone()],
                            };
                            let ap_slot_atom = ap_name.as_ref().map(|n| var_atom(n, CoreType::Ptr));
                            let mut abort_branch: Option<CoreExpr> = None;
                            for ab in cabi_cl.aborts.iter().rev() {
                                let al = ctx.abort_layout_of(ab)?;
                                let asz = al.size;
                                let aal = al.align;
                                let relay = if let (Some(ref ap_atom), true) =
                                    (&ap_slot_atom, asz > 0)
                                {
                                    let ap_cl = ap_atom.clone();
                                    let loc_pw = loc_cl.clone();
                                    ctx.emit_known_abort(
                                        ab,
                                        &st1,
                                        loc_cl.clone(),
                                        Some(Box::new(move |_ctx, dest_ptr| {
                                            Ok(CoreExpr::Memcpy {
                                                dst: Box::new(dest_ptr),
                                                src: Box::new(ap_cl),
                                                nbytes: Box::new(int_atom(
                                                    asz as i128,
                                                    CoreType::I64,
                                                )),
                                                align: aal,
                                                loc: loc_pw,
                                            })
                                        })),
                                    )?
                                } else {
                                    ctx.emit_known_abort(ab, &st1, loc_cl.clone(), None)?
                                };
                                abort_branch = match abort_branch {
                                    None => Some(relay),
                                    Some(else_br) => {
                                        let aid = ctx.abort_id_of(ab)?;
                                        Some(CoreExpr::If {
                                            cond: Box::new(CoreExpr::BinOp {
                                                op: CoreBinOp::Eq,
                                                ty: CoreType::I32,
                                                lhs: Box::new(var_atom(&tag_var, CoreType::I32)),
                                                rhs: Box::new(int_atom(aid as i128, CoreType::I32)),
                                                loc: loc_cl.clone(),
                                            }),
                                            then_br: Box::new(relay),
                                            else_br: Box::new(else_br),
                                            tys: Vec::new(),
                                            loc: loc_cl.clone(),
                                        })
                                    }
                                };
                            }
                            let abort_branch = abort_branch.unwrap_or_else(|| CoreExpr::Trap {
                                msg: "unexpected abort from callee".to_string(),
                                loc: loc_cl.clone(),
                            });
                            let raw_cond = if tag_ty == CoreType::I1 {
                                var_atom(&tag_var, CoreType::I1)
                            } else {
                                CoreExpr::BinOp {
                                    op: CoreBinOp::Ne,
                                    ty: CoreType::I32,
                                    lhs: Box::new(var_atom(&tag_var, CoreType::I32)),
                                    rhs: Box::new(int_atom(0, CoreType::I32)),
                                    loc: loc_cl.clone(),
                                }
                            };
                            let tag_nonzero_cond = CoreExpr::UnOp {
                                op: CoreUnOp::ExpectFalse,
                                from_ty: CoreType::I1,
                                to_ty: CoreType::I1,
                                arg: Box::new(raw_cond),
                                loc: loc_cl.clone(),
                            };

                            if let Some(ap_n) = ap_name {
                                let ap_body_tys = match scalar_ret_ty {
                                    Some(sct) => vec![sct],
                                    None => Vec::new(),
                                };
                                let ap_ok_val = match (&val_var, scalar_ret_ty) {
                                    (Some(vv), Some(sct)) => var_atom(vv, sct),
                                    _ => empty_begin(loc_cl.clone()),
                                };
                                let scoped_ce = CoreExpr::ScopedSlot {
                                    name: ap_n,
                                    size: cabi_cl.apayload_size.max(1),
                                    align: cabi_cl.apayload_align.max(1),
                                    body: Box::new(CoreExpr::LetValues {
                                        names: bind_names,
                                        tys: cabi_cl.ret_types.clone(),
                                        rhs: Box::new(call_ce),
                                        body: Box::new(CoreExpr::If {
                                            cond: Box::new(tag_nonzero_cond),
                                            then_br: Box::new(abort_branch),
                                            else_br: Box::new(ap_ok_val),
                                            tys: ap_body_tys,
                                            loc: loc_cl.clone(),
                                        }),
                                        loc: loc_cl.clone(),
                                    }),
                                    loc: loc_cl.clone(),
                                };
                                if matches!(cabi_cl.ret_type, Type::Never) {
                                    let ok =
                                        deliver_ok(ctx, empty_begin(loc_cl.clone()), finish)?;
                                    Ok(c_seq(vec![scoped_ce, ok], loc_cl))
                                } else if let Some(sct) = scalar_ret_ty {
                                    let r = ctx.fresh_tmp("ap_res");
                                    let ok = deliver_ok(ctx, var_atom(&r, sct), finish)?;
                                    Ok(CoreExpr::Let {
                                        name: r,
                                        ty: sct,
                                        rhs: Box::new(scoped_ce),
                                        body: Box::new(ok),
                                        loc: loc_cl,
                                    })
                                } else if cabi_cl.sret {
                                    let ok = deliver_ok(ctx, sret_for_inner.unwrap(), finish)?;
                                    Ok(c_seq(vec![scoped_ce, ok], loc_cl))
                                } else {
                                    let ok =
                                        deliver_ok(ctx, empty_begin(loc_cl.clone()), finish)?;
                                    Ok(c_seq(vec![scoped_ce, ok], loc_cl))
                                }
                            } else {
                                let ok_val = if cabi_cl.sret {
                                    sret_for_inner.unwrap()
                                } else if let (Some(vv), Some(sct)) = (&val_var, scalar_ret_ty) {
                                    var_atom(vv, sct)
                                } else {
                                    empty_begin(loc_cl.clone())
                                };
                                let ok_branch = deliver_ok(ctx, ok_val, finish)?;
                                Ok(CoreExpr::LetValues {
                                    names: bind_names,
                                    tys: cabi_cl.ret_types.clone(),
                                    rhs: Box::new(call_ce),
                                    body: Box::new(c_seq(
                                        vec![
                                            CoreExpr::If {
                                                cond: Box::new(tag_nonzero_cond),
                                                then_br: Box::new(abort_branch),
                                                else_br: Box::new(empty_begin(loc_cl.clone())),
                                                tys: Vec::new(),
                                                loc: loc_cl.clone(),
                                            },
                                            ok_branch,
                                        ],
                                        loc_cl.clone(),
                                    )),
                                    loc: loc_cl,
                                })
                            }
                        }),
                    )?;

                    let finished = if let Some(k_outer) = outer_k {
                        if call_exited.unwrap().get() {
                            body_ce
                        } else {
                            let st_done = st_after_call.unwrap().borrow_mut().take().unwrap();
                            if cabi.sret {
                                let cont = k_outer(self, sret_for_outer.unwrap(), st_done)?;
                                c_seq(vec![body_ce, cont], loc.clone())
                            } else if !has_scalar_ret {
                                let cont = k_outer(self, empty_begin(loc.clone()), st_done)?;
                                c_seq(vec![body_ce, cont], loc.clone())
                            } else {
                                let sct = scalar_ret_ty.unwrap();
                                let r = self.fresh_tmp("res");
                                let cont = k_outer(self, var_atom(&r, sct), st_done)?;
                                CoreExpr::Let {
                                    name: r,
                                    ty: sct,
                                    rhs: Box::new(body_ce),
                                    body: Box::new(cont),
                                    loc: loc.clone(),
                                }
                            }
                        }
                    } else {
                        body_ce
                    };

                    if let Some(sl) = sret_alloc_var {
                        let sz = self.layout().type_size(&cabi.ret_type)?.max(1);
                        let al = self.layout().type_align(&cabi.ret_type)?.max(1);
                        Ok(CoreExpr::Let {
                            name: sl,
                            ty: CoreType::Ptr,
                            rhs: Box::new(CoreExpr::StackSlot {
                                size: sz,
                                align: al,
                                loc: loc.clone(),
                            }),
                            body: Box::new(finished),
                            loc,
                        })
                    } else {
                        Ok(finished)
                    }
                } else {
                    Err(format!(
                        "bedrock [lower]: {}: unknown call target `{}` in `{}`",
                        loc, cname, self.cur_fn_name
                    ))
                }
            }
            ExprKind::Prim {
                op,
                type_arg,
                order,
                args,
            } => self.lower_prim_k(
                op,
                type_arg.as_ref(),
                order.as_deref(),
                args,
                e.ty_ref(),
                loc,
                env,
                state,
                return_slot,
                k,
            ),
            ExprKind::StructMake {
                struct_ref,
                type_args,
                field_exprs,
            } => {
                let decl = self.layout().resolve_struct(struct_ref)?;
                let sinfo = self.layout().struct_layout(struct_ref, type_args)?;
                let packed = decl.layout == StructLayoutKind::Packed;
                let sz = sinfo.size.max(1);
                let al = sinfo.align.max(1);
                let mut field_specs = Vec::with_capacity(decl.fields.len());
                for f in &decl.fields {
                    let fty = sinfo.field_types[&f.name].clone();
                    let foff = sinfo.field_offsets[&f.name];
                    let fal = if packed {
                        1
                    } else {
                        self.layout().type_align(&fty)?.max(1)
                    };
                    field_specs.push((fty, foff, fal));
                }
                if field_exprs.iter().all(|fe| self.expr_cannot_abort(fe)) {
                    if let Some(rs) = return_slot {
                        self.lower_struct_fields_direct_rec(
                            0,
                            field_specs,
                            field_exprs,
                            packed,
                            rs,
                            env.clone(),
                            state,
                            loc,
                            k,
                        )
                    } else {
                        let sl = self.fresh_tmp("s_mk");
                        let dst = var_atom(&sl, CoreType::Ptr);
                        let body = self.lower_struct_fields_direct_rec(
                            0,
                            field_specs,
                            field_exprs,
                            packed,
                            dst,
                            env.clone(),
                            state,
                            loc.clone(),
                            k,
                        )?;
                        Ok(CoreExpr::Let {
                            name: sl,
                            ty: CoreType::Ptr,
                            rhs: Box::new(CoreExpr::StackSlot {
                                size: sz,
                                align: al,
                                loc: loc.clone(),
                            }),
                            body: Box::new(body),
                            loc,
                        })
                    }
                } else {
                    self.lower_list_k(
                        field_exprs,
                        env,
                        state,
                        Box::new(move |ctx, fvals, st1| {
                            let build_writes = |ctx2: &mut LowerCtx<'a>,
                                                dst: CoreExpr|
                             -> Result<CoreExpr, String> {
                                let mut exprs = Vec::with_capacity(fvals.len() + 1);
                                for ((fty, foff, fal), fv) in
                                    field_specs.iter().zip(fvals.into_iter())
                                {
                                    if matches!(fty, Type::Unit | Type::Never) {
                                        continue;
                                    }
                                    let faddr = inbounds_off(dst.clone(), *foff, loc.clone());
                                    if fty.is_aggregate() {
                                        let fsz = ctx2.layout().type_size(fty)?;
                                        if fsz > 0 {
                                            exprs.push(CoreExpr::Memcpy {
                                                dst: Box::new(faddr),
                                                src: Box::new(fv),
                                                nbytes: Box::new(int_atom(
                                                    fsz as i128,
                                                    CoreType::I64,
                                                )),
                                                align: *fal,
                                                loc: loc.clone(),
                                            });
                                        }
                                    } else {
                                        let cty = type_to_core_scalar(fty)?;
                                        exprs.push(CoreExpr::Store {
                                            ty: cty,
                                            addr: Box::new(faddr),
                                            val: Box::new(fv),
                                            align: *fal,
                                            loc: loc.clone(),
                                        });
                                    }
                                }
                                exprs.push(k(ctx2, dst, st1)?);
                                Ok(c_seq(exprs, loc.clone()))
                            };
                            if let Some(rs) = return_slot {
                                build_writes(ctx, rs)
                            } else {
                                let sl = ctx.fresh_tmp("s_mk");
                                let body = build_writes(ctx, var_atom(&sl, CoreType::Ptr))?;
                                Ok(CoreExpr::Let {
                                    name: sl,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(CoreExpr::StackSlot {
                                        size: sz,
                                        align: al,
                                        loc: loc.clone(),
                                    }),
                                    body: Box::new(body),
                                    loc,
                                })
                            }
                        }),
                    )
                }
            }
            ExprKind::Field { target, field_name } => {
                let ty = e.ty_ref().clone();
                let outer_cls = state.cleanups.clone();
                let fld_rslot = if ty.is_aggregate() { return_slot } else { None };
                let fname = field_name.clone();
                self.lower_addr_scoped_k(
                    target,
                    env,
                    state,
                    true,
                    Box::new(move |ctx, sptr, st1, temps| {
                        let tty = target.ty_ref();
                        let (sref, targs): (&KRef, &[Type]) = match tty {
                            Type::Struct(sr, ta) => (sr, ta),
                            Type::Actor(ar) => (ar, &[]),
                            _ => {
                                return Err(format!(
                                    "bedrock [lower]: {}: field on non-struct: {}",
                                    loc, tty
                                ));
                            }
                        };
                        let decl = ctx.layout().resolve_struct(sref)?;
                        let sinfo = ctx.layout().struct_layout(sref, targs)?;
                        let packed = decl.layout == StructLayoutKind::Packed;
                        let foff = sinfo.field_offsets[&fname];
                        let fty = sinfo.field_types[&fname].clone();
                        let faddr = inbounds_off(sptr, foff, loc.clone());
                        let fal = if packed {
                            1
                        } else {
                            ctx.layout().type_align(&fty)?.max(1)
                        };
                        let res_cty = expr_result_core_ty(&ty)?;
                        let rslot_cl = fld_rslot.clone();
                        let loc_cl = loc.clone();
                        ctx.load_field_k(
                            &fty,
                            faddr,
                            fal,
                            loc,
                            fld_rslot.as_ref(),
                            Box::new(move |ctx2, v| {
                                ctx2.finish_with_temp_drops(
                                    &temps,
                                    outer_cls,
                                    st1,
                                    v,
                                    res_cty,
                                    loc_cl,
                                    rslot_cl.as_ref(),
                                    k,
                                )
                            }),
                        )
                    }),
                )
            }
            ExprKind::SetField {
                target,
                field_name,
                val,
                return_old,
            } => {
                let env_cl = env.clone();
                let fname = field_name.clone();
                let ret_old = *return_old;
                self.lower_addr_k(
                    target,
                    env,
                    state,
                    Box::new(move |ctx, sptr, st1| {
                        ctx.lower_k(
                            val,
                            &env_cl,
                            st1,
                            None,
                            Box::new(move |ctx2, v, st2| {
                                let tty = target.ty_ref();
                                let (sref, targs): (&KRef, &[Type]) = match tty {
                                    Type::Struct(sr, ta) => (sr, ta),
                                    Type::Actor(ar) => (ar, &[]),
                                    _ => {
                                        return Err(format!(
                                            "bedrock [lower]: {}: set-field on non-struct: {}",
                                            loc, tty
                                        ));
                                    }
                                };
                                let decl = ctx2.layout().resolve_struct(sref)?;
                                let sinfo = ctx2.layout().struct_layout(sref, targs)?;
                                let packed = decl.layout == StructLayoutKind::Packed;
                                let foff = sinfo.field_offsets[&fname];
                                let fty = sinfo.field_types[&fname].clone();
                                let fal = if packed {
                                    1
                                } else {
                                    ctx2.layout().type_align(&fty)?.max(1)
                                };
                                let faddr_var = ctx2.fresh_tmp("sf_addr");
                                let faddr_expr = inbounds_off(sptr, foff, loc.clone());
                                let faddr = var_atom(&faddr_var, CoreType::Ptr);

                                // Bind non-atom RHS before dropping or reading old field
                                let (bind_val, v_atom) =
                                    if matches!(fty, Type::Unit | Type::Never) || is_atom(&v) {
                                        (None, v)
                                    } else {
                                        let vcty = expr_result_core_ty(&fty)?;
                                        let vn = ctx2.fresh_tmp("sf_val");
                                        let va = var_atom(&vn, vcty);
                                        (Some((vn, vcty, v)), va)
                                    };

                                let wr = if matches!(fty, Type::Unit | Type::Never) {
                                    if is_atom(&v_atom) {
                                        empty_begin(loc.clone())
                                    } else {
                                        v_atom
                                    }
                                } else if fty.is_aggregate() {
                                    let fsz = ctx2.layout().type_size(&fty)?;
                                    if fsz > 0 {
                                        CoreExpr::Memcpy {
                                            dst: Box::new(faddr.clone()),
                                            src: Box::new(v_atom),
                                            nbytes: Box::new(int_atom(
                                                fsz as i128,
                                                CoreType::I64,
                                            )),
                                            align: fal,
                                            loc: loc.clone(),
                                        }
                                    } else {
                                        empty_begin(loc.clone())
                                    }
                                } else {
                                    CoreExpr::Store {
                                        ty: type_to_core_scalar(&fty)?,
                                        addr: Box::new(faddr.clone()),
                                        val: Box::new(v_atom),
                                        align: fal,
                                        loc: loc.clone(),
                                    }
                                };

                                let inner = if ret_old {
                                    let fld_rslot = if fty.is_aggregate() {
                                        return_slot
                                    } else {
                                        None
                                    };
                                    let loc_cl = loc.clone();
                                    ctx2.load_field_k(
                                        &fty,
                                        faddr,
                                        fal,
                                        loc.clone(),
                                        fld_rslot.as_ref(),
                                        Box::new(move |ctx3, old| {
                                            let cont = k(ctx3, old, st2)?;
                                            Ok(c_seq(vec![wr, cont], loc_cl))
                                        }),
                                    )?
                                } else {
                                    let cfn = ctx2.cur_fn_name.clone();
                                    let drop_old = ctx2.emit_drop_at_addr(
                                        faddr,
                                        &fty,
                                        fal,
                                        loc.clone(),
                                        Some(cfn.as_str()),
                                    )?;
                                    let cont = k(ctx2, empty_begin(loc.clone()), st2)?;
                                    c_seq(vec![drop_old, wr, cont], loc.clone())
                                };

                                let with_addr = CoreExpr::Let {
                                    name: faddr_var,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(faddr_expr),
                                    body: Box::new(inner),
                                    loc: loc.clone(),
                                };
                                match bind_val {
                                    Some((vn, vcty, rhs)) => Ok(CoreExpr::Let {
                                        name: vn,
                                        ty: vcty,
                                        rhs: Box::new(rhs),
                                        body: Box::new(with_addr),
                                        loc,
                                    }),
                                    None => Ok(with_addr),
                                }
                            }),
                        )
                    }),
                )
            }
            ExprKind::ArrayMake(elems) => {
                let Type::Array(elem_ty_box, len) = e.ty_ref() else {
                    return Err(format!(
                        "bedrock [lower]: {}: ArrayMake non-array type: {}",
                        loc,
                        e.ty_ref()
                    ));
                };
                let elem_ty = (**elem_ty_box).clone();
                let esz = self.layout().type_size(&elem_ty)?;
                let eal = self.layout().type_align(&elem_ty)?.max(1);
                let stride = align_up(esz, eal);
                let total_sz = (stride * *len).max(1);
                if elems.iter().all(|el| self.expr_cannot_abort(el)) {
                    if let Some(rs) = return_slot {
                        self.lower_array_elems_direct_rec(
                            0,
                            elems,
                            elem_ty,
                            esz,
                            eal,
                            stride,
                            rs,
                            env.clone(),
                            state,
                            loc,
                            k,
                        )
                    } else {
                        let sl = self.fresh_tmp("arr");
                        let body = self.lower_array_elems_direct_rec(
                            0,
                            elems,
                            elem_ty,
                            esz,
                            eal,
                            stride,
                            var_atom(&sl, CoreType::Ptr),
                            env.clone(),
                            state,
                            loc.clone(),
                            k,
                        )?;
                        Ok(CoreExpr::Let {
                            name: sl,
                            ty: CoreType::Ptr,
                            rhs: Box::new(CoreExpr::StackSlot {
                                size: total_sz,
                                align: eal,
                                loc: loc.clone(),
                            }),
                            body: Box::new(body),
                            loc,
                        })
                    }
                } else {
                    self.lower_list_k(
                        elems,
                        env,
                        state,
                        Box::new(move |ctx, evals, st1| {
                            let build = |ctx2: &mut LowerCtx<'a>,
                                         dst: CoreExpr|
                             -> Result<CoreExpr, String> {
                                let mut exprs = Vec::with_capacity(evals.len() + 1);
                                for (i, ev) in evals.into_iter().enumerate() {
                                    if matches!(elem_ty, Type::Unit | Type::Never) {
                                        continue;
                                    }
                                    let addr = inbounds_off(dst.clone(), i * stride, loc.clone());
                                    if elem_ty.is_aggregate() {
                                        if esz > 0 {
                                            exprs.push(CoreExpr::Memcpy {
                                                dst: Box::new(addr),
                                                src: Box::new(ev),
                                                nbytes: Box::new(int_atom(
                                                    esz as i128,
                                                    CoreType::I64,
                                                )),
                                                align: eal,
                                                loc: loc.clone(),
                                            });
                                        }
                                    } else {
                                        let cty = type_to_core_scalar(&elem_ty)?;
                                        exprs.push(CoreExpr::Store {
                                            ty: cty,
                                            addr: Box::new(addr),
                                            val: Box::new(ev),
                                            align: eal,
                                            loc: loc.clone(),
                                        });
                                    }
                                }
                                exprs.push(k(ctx2, dst, st1)?);
                                Ok(c_seq(exprs, loc.clone()))
                            };
                            if let Some(rs) = return_slot {
                                build(ctx, rs)
                            } else {
                                let sl = ctx.fresh_tmp("arr");
                                let body = build(ctx, var_atom(&sl, CoreType::Ptr))?;
                                Ok(CoreExpr::Let {
                                    name: sl,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(CoreExpr::StackSlot {
                                        size: total_sz,
                                        align: eal,
                                        loc: loc.clone(),
                                    }),
                                    body: Box::new(body),
                                    loc,
                                })
                            }
                        }),
                    )
                }
            }
            ExprKind::ArrayRepeat { val, count } => {
                let Type::Array(elem_ty_box, _) = e.ty_ref() else {
                    return Err(format!(
                        "bedrock [lower]: {}: ArrayRepeat non-array type: {}",
                        loc,
                        e.ty_ref()
                    ));
                };
                let elem_ty = (**elem_ty_box).clone();
                let cnt = *count;
                let esz = self.layout().type_size(&elem_ty)?;
                let eal = self.layout().type_align(&elem_ty)?.max(1);
                let stride = align_up(esz, eal);
                let byte_len = stride * cnt;
                let total_sz = byte_len.max(1);
                if expr_is_zero_bytes(val) {
                    let finish_zero = |ctx: &mut LowerCtx<'a>,
                                       dst: CoreExpr|
                     -> Result<CoreExpr, String> {
                        if byte_len == 0 {
                            k(ctx, dst, state)
                        } else {
                            let ms = CoreExpr::Memset {
                                dst: Box::new(dst.clone()),
                                val: Box::new(int_atom(0, CoreType::I8)),
                                nbytes: Box::new(int_atom(byte_len as i128, CoreType::I64)),
                                align: eal,
                                loc: loc.clone(),
                            };
                            let cont = k(ctx, dst, state)?;
                            Ok(c_seq(vec![ms, cont], loc.clone()))
                        }
                    };
                    if let Some(rs) = return_slot {
                        finish_zero(self, rs)
                    } else {
                        let sl = self.fresh_tmp("arr_rep");
                        let body = finish_zero(self, var_atom(&sl, CoreType::Ptr))?;
                        Ok(CoreExpr::Let {
                            name: sl,
                            ty: CoreType::Ptr,
                            rhs: Box::new(CoreExpr::StackSlot {
                                size: total_sz,
                                align: eal,
                                loc: loc.clone(),
                            }),
                            body: Box::new(body),
                            loc,
                        })
                    }
                } else {
                    self.lower_k(
                        val,
                        env,
                        state,
                        None,
                        Box::new(move |ctx, v, st1| {
                            let with_dst =
                                |ctx2: &mut LowerCtx<'a>,
                                 build: Box<
                                    dyn FnOnce(&mut LowerCtx<'a>, CoreExpr) -> Result<CoreExpr, String>
                                        + 'a,
                                >|
                                 -> Result<CoreExpr, String> {
                                    if let Some(rs) = return_slot {
                                        build(ctx2, rs)
                                    } else {
                                        let sl = ctx2.fresh_tmp("arr_rep");
                                        let body = build(ctx2, var_atom(&sl, CoreType::Ptr))?;
                                        Ok(CoreExpr::Let {
                                            name: sl,
                                            ty: CoreType::Ptr,
                                            rhs: Box::new(CoreExpr::StackSlot {
                                                size: total_sz,
                                                align: eal,
                                                loc: loc.clone(),
                                            }),
                                            body: Box::new(body),
                                            loc: loc.clone(),
                                        })
                                    }
                                };
                            if byte_len == 0 {
                                let loc_cl = loc.clone();
                                with_dst(
                                    ctx,
                                    Box::new(move |ctx2, dst| {
                                        let cont = k(ctx2, dst, st1)?;
                                        if is_atom(&v) {
                                            Ok(cont)
                                        } else {
                                            Ok(c_seq(vec![v, cont], loc_cl))
                                        }
                                    }),
                                )
                            } else if stride == 1 && !elem_ty.is_aggregate() {
                                let vcty = type_to_core_scalar(&elem_ty)?;
                                let vv = ctx.fresh_tmp("rep_val");
                                let vv_cl = vv.clone();
                                let loc_cl = loc.clone();
                                let body = with_dst(
                                    ctx,
                                    Box::new(move |ctx2, dst| {
                                        let byte_val = if vcty == CoreType::I8 {
                                            var_atom(&vv_cl, CoreType::I8)
                                        } else {
                                            CoreExpr::UnOp {
                                                op: CoreUnOp::Zext,
                                                from_ty: vcty,
                                                to_ty: CoreType::I8,
                                                arg: Box::new(var_atom(&vv_cl, vcty)),
                                                loc: loc_cl.clone(),
                                            }
                                        };
                                        let ms = CoreExpr::Memset {
                                            dst: Box::new(dst.clone()),
                                            val: Box::new(byte_val),
                                            nbytes: Box::new(int_atom(cnt as i128, CoreType::I64)),
                                            align: 1,
                                            loc: loc_cl.clone(),
                                        };
                                        let cont = k(ctx2, dst, st1)?;
                                        Ok(c_seq(vec![ms, cont], loc_cl))
                                    }),
                                )?;
                                Ok(CoreExpr::Let {
                                    name: vv,
                                    ty: vcty,
                                    rhs: Box::new(v),
                                    body: Box::new(body),
                                    loc,
                                })
                            } else {
                                let vv = ctx.fresh_tmp("rep_val");
                                let vcty = expr_result_core_ty(&elem_ty)?;
                                let iv = ctx.fresh_tmp("rep_i");
                                let vv_cl = vv.clone();
                                let loc_cl = loc.clone();
                                let body = with_dst(
                                    ctx,
                                    Box::new(move |ctx2, dst| {
                                        let addr = elem_addr(
                                            dst.clone(),
                                            var_atom(&iv, CoreType::I64),
                                            stride,
                                            loc_cl.clone(),
                                        );
                                        let wr = if elem_ty.is_aggregate() {
                                            if esz > 0 {
                                                CoreExpr::Memcpy {
                                                    dst: Box::new(addr),
                                                    src: Box::new(var_atom(&vv_cl, CoreType::Ptr)),
                                                    nbytes: Box::new(int_atom(
                                                        esz as i128,
                                                        CoreType::I64,
                                                    )),
                                                    align: eal,
                                                    loc: loc_cl.clone(),
                                                }
                                            } else {
                                                empty_begin(loc_cl.clone())
                                            }
                                        } else {
                                            CoreExpr::Store {
                                                ty: vcty,
                                                addr: Box::new(addr),
                                                val: Box::new(var_atom(&vv_cl, vcty)),
                                                align: eal,
                                                loc: loc_cl.clone(),
                                            }
                                        };
                                        let lp = CoreExpr::Loop {
                                            label: None,
                                            bindings: vec![(
                                                iv.clone(),
                                                CoreType::I64,
                                                int_atom(0, CoreType::I64),
                                            )],
                                            body: Box::new(CoreExpr::If {
                                                cond: Box::new(CoreExpr::BinOp {
                                                    op: CoreBinOp::ULt,
                                                    ty: CoreType::I64,
                                                    lhs: Box::new(var_atom(&iv, CoreType::I64)),
                                                    rhs: Box::new(int_atom(
                                                        cnt as i128,
                                                        CoreType::I64,
                                                    )),
                                                    loc: loc_cl.clone(),
                                                }),
                                                then_br: Box::new(c_seq(
                                                    vec![
                                                        wr,
                                                        CoreExpr::Continue {
                                                            label: None,
                                                            args: vec![CoreExpr::BinOp {
                                                                op: CoreBinOp::AddNuw,
                                                                ty: CoreType::I64,
                                                                lhs: Box::new(var_atom(
                                                                    &iv,
                                                                    CoreType::I64,
                                                                )),
                                                                rhs: Box::new(int_atom(
                                                                    1,
                                                                    CoreType::I64,
                                                                )),
                                                                loc: loc_cl.clone(),
                                                            }],
                                                            loc: loc_cl.clone(),
                                                        },
                                                    ],
                                                    loc_cl.clone(),
                                                )),
                                                else_br: Box::new(CoreExpr::Break {
                                                    label: None,
                                                    vals: Vec::new(),
                                                    loc: loc_cl.clone(),
                                                }),
                                                tys: Vec::new(),
                                                loc: loc_cl.clone(),
                                            }),
                                            res_tys: Vec::new(),
                                            loc: loc_cl.clone(),
                                        };
                                        let cont = k(ctx2, dst, st1)?;
                                        Ok(c_seq(vec![lp, cont], loc_cl))
                                    }),
                                )?;
                                Ok(CoreExpr::Let {
                                    name: vv,
                                    ty: vcty,
                                    rhs: Box::new(v),
                                    body: Box::new(body),
                                    loc,
                                })
                            }
                        }),
                    )
                }
            }
            ExprKind::SliceRef { target, index } | ExprKind::ArrayRef { target, index } => {
                if let Some((cty, data)) = self.extract_literal_table(target) {
                    return self.lower_literal_lookup_k(target, cty, data, index, env, state, loc, k);
                }
                let elem_ty = e.ty_ref().clone();
                let esz = self.layout().type_size(&elem_ty)?;
                let eal = self.layout().type_align(&elem_ty)?.max(1);
                let stride = align_up(esz, eal);
                let env_cl = env.clone();
                let idx_signed = matches!(index.ty, Some(Type::Int(_, true)));
                self.lower_addr_k(
                    target,
                    env,
                    state,
                    Box::new(move |ctx, base, st1| {
                        let env_cl2 = env_cl.clone();
                        ctx.ensure_i64_k(
                            index,
                            &env_cl,
                            st1,
                            Box::new(move |ctx2, idx64, st2| {
                                let addr = elem_addr(base, idx64.clone(), stride, loc.clone());
                                let access_ce = if matches!(elem_ty, Type::Unit | Type::Never) {
                                    k(ctx2, empty_begin(loc.clone()), st2)?
                                } else if elem_ty.is_aggregate() {
                                    if let Some(rs) = return_slot {
                                        let cp = if esz > 0 {
                                            CoreExpr::Memcpy {
                                                dst: Box::new(rs.clone()),
                                                src: Box::new(addr),
                                                nbytes: Box::new(int_atom(
                                                    esz as i128,
                                                    CoreType::I64,
                                                )),
                                                align: eal,
                                                loc: loc.clone(),
                                            }
                                        } else {
                                            empty_begin(loc.clone())
                                        };
                                        let cont = k(ctx2, rs, st2)?;
                                        c_seq(vec![cp, cont], loc.clone())
                                    } else {
                                        let sl = ctx2.fresh_tmp("el_cp");
                                        let sl_atom = var_atom(&sl, CoreType::Ptr);
                                        let cp = if esz > 0 {
                                            CoreExpr::Memcpy {
                                                dst: Box::new(sl_atom.clone()),
                                                src: Box::new(addr),
                                                nbytes: Box::new(int_atom(
                                                    esz as i128,
                                                    CoreType::I64,
                                                )),
                                                align: eal,
                                                loc: loc.clone(),
                                            }
                                        } else {
                                            empty_begin(loc.clone())
                                        };
                                        let cont = k(ctx2, sl_atom, st2)?;
                                        CoreExpr::Let {
                                            name: sl,
                                            ty: CoreType::Ptr,
                                            rhs: Box::new(CoreExpr::StackSlot {
                                                size: esz.max(1),
                                                align: eal,
                                                loc: loc.clone(),
                                            }),
                                            body: Box::new(c_seq(vec![cp, cont], loc.clone())),
                                            loc: loc.clone(),
                                        }
                                    }
                                } else {
                                    let cty = type_to_core_scalar(&elem_ty)?;
                                    let tmp = ctx2.fresh_tmp("el");
                                    let cont = k(ctx2, var_atom(&tmp, cty), st2)?;
                                    CoreExpr::Let {
                                        name: tmp,
                                        ty: cty,
                                        rhs: Box::new(CoreExpr::Load {
                                            ty: cty,
                                            addr: Box::new(addr),
                                            align: eal,
                                            loc: loc.clone(),
                                        }),
                                        body: Box::new(cont),
                                        loc: loc.clone(),
                                    }
                                };
                                Ok(ctx2.maybe_bounds_check(
                                    target, idx64, 1, &env_cl2, loc, idx_signed, access_ce,
                                ))
                            }),
                        )
                    }),
                )
            }
            ExprKind::SliceSet { target, index, val }
            | ExprKind::ArraySet { target, index, val } => {
                let elem_ty = val.ty_ref().clone();
                let esz = self.layout().type_size(&elem_ty)?;
                let eal = self.layout().type_align(&elem_ty)?.max(1);
                let stride = align_up(esz, eal);
                let env_cl = env.clone();
                let idx_signed = matches!(index.ty, Some(Type::Int(_, true)));
                self.lower_addr_k(
                    target,
                    env,
                    state,
                    Box::new(move |ctx, base, st1| {
                        let env_cl2 = env_cl.clone();
                        ctx.ensure_i64_k(
                            index,
                            &env_cl,
                            st1,
                            Box::new(move |ctx2, idx64, st2| {
                                let env_cl3 = env_cl2.clone();
                                ctx2.lower_k(
                                    val,
                                    &env_cl2,
                                    st2,
                                    None,
                                    Box::new(move |ctx3, v, st3| {
                                        let addr_var = ctx3.fresh_tmp("as_addr");
                                        let addr_expr =
                                            elem_addr(base, idx64.clone(), stride, loc.clone());
                                        let addr_atom = var_atom(&addr_var, CoreType::Ptr);
                                        let (bind_v, v_atom) =
                                            if matches!(elem_ty, Type::Unit | Type::Never)
                                                || is_atom(&v)
                                            {
                                                (None, v)
                                            } else {
                                                let vcty = expr_result_core_ty(&elem_ty)?;
                                                let vn = ctx3.fresh_tmp("as_val");
                                                let va = var_atom(&vn, vcty);
                                                (Some((vn, vcty, v)), va)
                                            };
                                        let cfn = ctx3.cur_fn_name.clone();
                                        let old_drop = ctx3.emit_drop_at_addr(
                                            addr_atom.clone(),
                                            &elem_ty,
                                            eal,
                                            loc.clone(),
                                            Some(cfn.as_str()),
                                        )?;
                                        let wr = if matches!(elem_ty, Type::Unit | Type::Never) {
                                            if is_atom(&v_atom) {
                                                empty_begin(loc.clone())
                                            } else {
                                                v_atom
                                            }
                                        } else if elem_ty.is_aggregate() {
                                            if esz > 0 {
                                                CoreExpr::Memcpy {
                                                    dst: Box::new(addr_atom),
                                                    src: Box::new(v_atom),
                                                    nbytes: Box::new(int_atom(
                                                        esz as i128,
                                                        CoreType::I64,
                                                    )),
                                                    align: eal,
                                                    loc: loc.clone(),
                                                }
                                            } else {
                                                empty_begin(loc.clone())
                                            }
                                        } else {
                                            CoreExpr::Store {
                                                ty: type_to_core_scalar(&elem_ty)?,
                                                addr: Box::new(addr_atom),
                                                val: Box::new(v_atom),
                                                align: eal,
                                                loc: loc.clone(),
                                            }
                                        };
                                        let cont = k(ctx3, empty_begin(loc.clone()), st3)?;
                                        let inner = CoreExpr::Let {
                                            name: addr_var,
                                            ty: CoreType::Ptr,
                                            rhs: Box::new(addr_expr),
                                            body: Box::new(c_seq(
                                                vec![old_drop, wr, cont],
                                                loc.clone(),
                                            )),
                                            loc: loc.clone(),
                                        };
                                        let body_ce = match bind_v {
                                            Some((vn, vcty, rhs)) => CoreExpr::Let {
                                                name: vn,
                                                ty: vcty,
                                                rhs: Box::new(rhs),
                                                body: Box::new(inner),
                                                loc: loc.clone(),
                                            },
                                            None => inner,
                                        };
                                        Ok(ctx3.maybe_bounds_check(
                                            target, idx64, 1, &env_cl3, loc, idx_signed, body_ce,
                                        ))
                                    }),
                                )
                            }),
                        )
                    }),
                )
            }
            ExprKind::UnionMake {
                union_ref,
                type_args,
                tag,
                field_exprs,
            } => {
                let ul = self.layout().union_layout(union_ref, type_args)?;
                let decl = self.layout().resolve_union(union_ref)?;
                let vl = ul
                    .variants
                    .iter()
                    .find(|v| v.tag == *tag)
                    .ok_or_else(|| format!("bedrock [lower]: {}: unknown variant `{}`", loc, tag))?;
                let vdecl = decl
                    .variants
                    .iter()
                    .find(|v| v.tag == *tag)
                    .ok_or_else(|| format!("bedrock [lower]: {}: unknown variant `{}`", loc, tag))?;
                let tag_cty = type_to_core_scalar(&ul.tag_ty)?;
                let tag_idx = vl.index;
                let tag_sz = ul.tag_size;
                let poff = ul.payload_offset;
                let usz = ul.size.max(1);
                let ual = ul.align.max(1);
                if let Some(ref niche) = ul.niche {
                    let is_empty = vl.index == niche.empty_idx;
                    if is_empty {
                        let build = |ctx: &mut LowerCtx<'a>, dst: CoreExpr| -> Result<CoreExpr, String> {
                            let wr = CoreExpr::Store {
                                ty: CoreType::Ptr,
                                addr: Box::new(dst.clone()),
                                val: Box::new(CoreExpr::Atom(CoreAtom::Null)),
                                align: ual,
                                loc: loc.clone(),
                            };
                            let cont = k(ctx, dst, state)?;
                            Ok(c_seq(vec![wr, cont], loc.clone()))
                        };
                        if let Some(rs) = return_slot {
                            return build(self, rs);
                        } else {
                            let sl = self.fresh_tmp("un_mk");
                            let body = build(self, var_atom(&sl, CoreType::Ptr))?;
                            return Ok(CoreExpr::Let {
                                name: sl,
                                ty: CoreType::Ptr,
                                rhs: Box::new(CoreExpr::StackSlot {
                                    size: usz,
                                    align: ual,
                                    loc: loc.clone(),
                                }),
                                body: Box::new(body),
                                loc,
                            });
                        }
                    } else {
                        return self.lower_k(
                            &field_exprs[0],
                            env,
                            state,
                            None,
                            Box::new(move |ctx, pv, st1| {
                                let build = |ctx2: &mut LowerCtx<'a>, dst: CoreExpr| -> Result<CoreExpr, String> {
                                    let wr = CoreExpr::Store {
                                        ty: CoreType::Ptr,
                                        addr: Box::new(dst.clone()),
                                        val: Box::new(pv),
                                        align: ual,
                                        loc: loc.clone(),
                                    };
                                    let cont = k(ctx2, dst, st1)?;
                                    Ok(c_seq(vec![wr, cont], loc.clone()))
                                };
                                if let Some(rs) = return_slot {
                                    build(ctx, rs)
                                } else {
                                    let sl = ctx.fresh_tmp("un_mk");
                                    let body = build(ctx, var_atom(&sl, CoreType::Ptr))?;
                                    Ok(CoreExpr::Let {
                                        name: sl,
                                        ty: CoreType::Ptr,
                                        rhs: Box::new(CoreExpr::StackSlot {
                                            size: usz,
                                            align: ual,
                                            loc: loc.clone(),
                                        }),
                                        body: Box::new(body),
                                        loc,
                                    })
                                }
                            }),
                        );
                    }
                }
                let mut field_specs = Vec::with_capacity(vdecl.fields.len());
                for f in &vdecl.fields {
                    let fty = vl.field_types[&f.name].clone();
                    let foff = poff + vl.field_offsets[&f.name];
                    let fal = self.layout().type_align(&fty)?.max(1);
                    field_specs.push((fty, foff, fal));
                }
                if field_exprs.iter().all(|fe| self.expr_cannot_abort(fe)) {
                    let build = |ctx: &mut LowerCtx<'a>,
                                 dst: CoreExpr|
                     -> Result<CoreExpr, String> {
                        let tag_wr = CoreExpr::Store {
                            ty: tag_cty,
                            addr: Box::new(dst.clone()),
                            val: Box::new(int_atom(tag_idx as i128, tag_cty)),
                            align: tag_sz,
                            loc: loc.clone(),
                        };
                        let fields_ce = ctx.lower_union_fields_direct_rec(
                            0,
                            field_specs,
                            field_exprs,
                            dst,
                            env.clone(),
                            state,
                            loc.clone(),
                            k,
                        )?;
                        Ok(c_seq(vec![tag_wr, fields_ce], loc.clone()))
                    };
                    if let Some(rs) = return_slot {
                        build(self, rs)
                    } else {
                        let sl = self.fresh_tmp("u_mk");
                        let body = build(self, var_atom(&sl, CoreType::Ptr))?;
                        Ok(CoreExpr::Let {
                            name: sl,
                            ty: CoreType::Ptr,
                            rhs: Box::new(CoreExpr::StackSlot {
                                size: usz,
                                align: ual,
                                loc: loc.clone(),
                            }),
                            body: Box::new(body),
                            loc,
                        })
                    }
                } else {
                    self.lower_list_k(
                        field_exprs,
                        env,
                        state,
                        Box::new(move |ctx, fvals, st1| {
                            let build = |ctx2: &mut LowerCtx<'a>,
                                         dst: CoreExpr|
                             -> Result<CoreExpr, String> {
                                let mut exprs = Vec::with_capacity(fvals.len() + 2);
                                exprs.push(CoreExpr::Store {
                                    ty: tag_cty,
                                    addr: Box::new(dst.clone()),
                                    val: Box::new(int_atom(tag_idx as i128, tag_cty)),
                                    align: tag_sz,
                                    loc: loc.clone(),
                                });
                                for ((fty, foff, fal), fv) in
                                    field_specs.iter().zip(fvals.into_iter())
                                {
                                    if matches!(fty, Type::Unit | Type::Never) {
                                        continue;
                                    }
                                    let faddr = inbounds_off(dst.clone(), *foff, loc.clone());
                                    if fty.is_aggregate() {
                                        let fsz = ctx2.layout().type_size(fty)?;
                                        if fsz > 0 {
                                            exprs.push(CoreExpr::Memcpy {
                                                dst: Box::new(faddr),
                                                src: Box::new(fv),
                                                nbytes: Box::new(int_atom(
                                                    fsz as i128,
                                                    CoreType::I64,
                                                )),
                                                align: *fal,
                                                loc: loc.clone(),
                                            });
                                        }
                                    } else {
                                        let cty = type_to_core_scalar(fty)?;
                                        exprs.push(CoreExpr::Store {
                                            ty: cty,
                                            addr: Box::new(faddr),
                                            val: Box::new(fv),
                                            align: *fal,
                                            loc: loc.clone(),
                                        });
                                    }
                                }
                                exprs.push(k(ctx2, dst, st1)?);
                                Ok(c_seq(exprs, loc.clone()))
                            };
                            if let Some(rs) = return_slot {
                                build(ctx, rs)
                            } else {
                                let sl = ctx.fresh_tmp("u_mk");
                                let body = build(ctx, var_atom(&sl, CoreType::Ptr))?;
                                Ok(CoreExpr::Let {
                                    name: sl,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(CoreExpr::StackSlot {
                                        size: usz,
                                        align: ual,
                                        loc: loc.clone(),
                                    }),
                                    body: Box::new(body),
                                    loc,
                                })
                            }
                        }),
                    )
                }
            }
            ExprKind::Match {
                target,
                target_mode,
                arms,
            } => {
                let ty = e.ty_ref().clone();
                let tmode = *target_mode;
                let Type::Union(uref, targs) = target.ty_ref() else {
                    return Err(format!(
                        "bedrock [lower]: {}: match on non-union: {}",
                        loc,
                        target.ty_ref()
                    ));
                };
                let ul = self.layout().union_layout(uref, targs)?;
                let niche_opt = ul.niche.clone();
                let ual = ul.align.max(1);
                let decl = self.layout().resolve_union(uref)?;
                let tag_cty = type_to_core_scalar(&ul.tag_ty)?;
                let tag_sz = ul.tag_size;
                let poff = ul.payload_offset;
                let nvariants = ul.variants.len();
                let res_tys = expr_result_core_tys(&ty)?;
                let res_cty = expr_result_core_ty(&ty)?;
                let use_rslot = return_slot.is_some() && ty.is_aggregate();
                let match_cty = if use_rslot { CoreType::Void } else { res_cty };
                let agg_sz = if use_rslot {
                    self.layout().type_size(&ty)?
                } else {
                    0
                };
                let agg_al = if use_rslot {
                    self.layout().type_align(&ty)?.max(1)
                } else {
                    1
                };
                let outer_cls = state.cleanups.clone();
                let track_temps = tmode != Mode::Owned;
                let env_cl = env.clone();
                self.lower_addr_scoped_k(
                    target,
                    env,
                    state,
                    track_temps,
                    Box::new(move |ctx, uptr, st_after_t, temps| {
                        let st1 = if tmode == Mode::Owned {
                            ctx.maybe_consume_var(target, &env_cl, st_after_t)
                        } else {
                            st_after_t
                        };
                        let uvar = ctx.fresh_tmp("m_u");
                        let tvar = ctx.fresh_tmp("m_tag");
                        let mut arm_results: Vec<(
                            Option<String>,
                            Option<usize>,
                            CoreExpr,
                            bool,
                            BTreeSet<String>,
                        )> = Vec::with_capacity(arms.len());
                        for arm in arms {
                            let atag = arm.tag.clone();
                            let vl = atag
                                .as_ref()
                                .and_then(|t| ul.variants.iter().find(|v| v.tag == *t));
                            let vdecl = atag
                                .as_ref()
                                .and_then(|t| decl.variants.iter().find(|v| v.tag == *t));
                            let arm_outer_depth = st1.cleanups.len();
                            let mut arm_env = env_cl.clone();
                            let mut arm_st = st1.clone();
                            // Collect (cn, ty, rhs, loc) bindings to wrap outermost-first
                            let mut wraps: Vec<(String, CoreType, CoreExpr, Loc)> = Vec::new();
                            if atag.is_none()
                                && tmode == Mode::Owned
                                && ctx.layout().is_resource(target.ty_ref())
                            {
                                // Owned resource union consumed by a wildcard `_` arm: drop it on arm exit!
                                arm_st.cleanups.push(Cleanup::DropValue {
                                    val: var_atom(&uvar, CoreType::Ptr),
                                    ty: target.ty_ref().clone(),
                                    loc: arm.loc.clone(),
                                });
                            }
                            if let (Some(vl_ref), Some(vd_ref)) = (vl, vdecl) {
                                for (((vn, vm), vt), vf) in arm
                                    .vars
                                    .iter()
                                    .zip(arm.var_modes.iter())
                                    .zip(arm.var_types.iter())
                                    .zip(vd_ref.fields.iter())
                                {
                                    let foff = poff + vl_ref.field_offsets[&vf.name];
                                    let faddr =
                                        inbounds_off(var_atom(&uvar, CoreType::Ptr), foff, loc.clone());
                                    let cn = ctx.fresh_tmp(vn);
                                    let is_res = *vm == Mode::Owned
                                        && ctx.layout().is_resource(vt);
                                    if matches!(vt, Type::Unit | Type::Never) {
                                        ctx.record_var_meta(&cn, vt, false);
                                        arm_env.insert(
                                            vn.clone(),
                                            VarInfo {
                                                core_name: cn.clone(),
                                                mode: *vm,
                                                ty: vt.clone(),
                                                in_slot: false,
                                                core_ty: CoreType::I8,
                                            },
                                        );
                                        wraps.push((
                                            cn,
                                            CoreType::I8,
                                            int_atom(0, CoreType::I8),
                                            arm.loc.clone(),
                                        ));
                                    } else if matches!(vm, Mode::Ref | Mode::Mut)
                                        || vt.is_aggregate()
                                    {
                                        let vct = if vt.is_aggregate() {
                                            CoreType::Ptr
                                        } else {
                                            type_to_core_scalar(vt)?
                                        };
                                        ctx.record_var_meta(&cn, vt, true);
                                        if is_res {
                                            arm_st.live_vars.insert(cn.clone());
                                            arm_st.cleanups.push(Cleanup::DropVar {
                                                var_core_name: cn.clone(),
                                                ty: vt.clone(),
                                                in_slot: true,
                                                loc: arm.loc.clone(),
                                            });
                                        }
                                        arm_env.insert(
                                            vn.clone(),
                                            VarInfo {
                                                core_name: cn.clone(),
                                                mode: *vm,
                                                ty: vt.clone(),
                                                in_slot: true,
                                                core_ty: vct,
                                            },
                                        );
                                        wraps.push((cn, CoreType::Ptr, faddr, arm.loc.clone()));
                                    } else {
                                        let cty = type_to_core_scalar(vt)?;
                                        let fal = ctx.layout().type_align(vt)?.max(1);
                                        ctx.record_var_meta(&cn, vt, false);
                                        if is_res {
                                            arm_st.live_vars.insert(cn.clone());
                                            arm_st.cleanups.push(Cleanup::DropVar {
                                                var_core_name: cn.clone(),
                                                ty: vt.clone(),
                                                in_slot: false,
                                                loc: arm.loc.clone(),
                                            });
                                        }
                                        arm_env.insert(
                                            vn.clone(),
                                            VarInfo {
                                                core_name: cn.clone(),
                                                mode: Mode::Owned,
                                                ty: vt.clone(),
                                                in_slot: false,
                                                core_ty: cty,
                                            },
                                        );
                                        wraps.push((
                                            cn,
                                            cty,
                                            CoreExpr::Load {
                                                ty: cty,
                                                addr: Box::new(faddr),
                                                align: fal,
                                                loc: arm.loc.clone(),
                                            },
                                            arm.loc.clone(),
                                        ));
                                    }
                                }
                            }
                            let arm_exited = Rc::new(Cell::new(true));
                            let arm_live_after = Rc::new(RefCell::new(st1.live_vars.clone()));
                            let arm_exited_c = arm_exited.clone();
                            let arm_live_c = arm_live_after.clone();
                            let rslot_opt = if use_rslot {
                                return_slot.clone()
                            } else {
                                None
                            };
                            let rslot_pass = rslot_opt.clone();
                            let res_empty = res_tys.is_empty();
                            let loc_arm = arm.loc.clone();
                            let loc_m = loc.clone();
                            let mut arm_body_ce = ctx.lower_k(
                                &arm.body,
                                &arm_env,
                                arm_st,
                                rslot_pass,
                                Box::new(move |ctx2, aval, st_end| {
                                    arm_exited_c.set(false);
                                    let my_cls = if st_end.cleanups.len() > arm_outer_depth {
                                        st_end.cleanups[arm_outer_depth..].to_vec()
                                    } else {
                                        Vec::new()
                                    };
                                    let cl_ce = ctx2.run_cleanups(
                                        &my_cls,
                                        &st_end.live_vars,
                                        loc_arm.clone(),
                                    )?;
                                    let mut live_after = st_end.live_vars;
                                    for c in &my_cls {
                                        if let Cleanup::DropVar { var_core_name, .. } = c {
                                            live_after.remove(var_core_name);
                                        }
                                    }
                                    *arm_live_c.borrow_mut() = live_after;
                                    if let Some(rs) = rslot_opt {
                                        let cp_ce = if is_same_ptr_atom(&aval, &rs) {
                                            empty_begin(loc_m.clone())
                                        } else if agg_sz > 0 {
                                            CoreExpr::Memcpy {
                                                dst: Box::new(rs),
                                                src: Box::new(aval),
                                                nbytes: Box::new(int_atom(
                                                    agg_sz as i128,
                                                    CoreType::I64,
                                                )),
                                                align: agg_al,
                                                loc: loc_m.clone(),
                                            }
                                        } else if is_atom(&aval) {
                                            empty_begin(loc_m.clone())
                                        } else {
                                            aval
                                        };
                                        Ok(c_seq(vec![cp_ce, cl_ce], loc_m))
                                    } else if is_empty_begin(&cl_ce) {
                                        if res_empty && is_atom(&aval) {
                                            Ok(empty_begin(loc_m))
                                        } else {
                                            Ok(aval)
                                        }
                                    } else if res_cty == CoreType::Void {
                                        Ok(c_seq(vec![aval, cl_ce], loc_m))
                                    } else {
                                        let rt = ctx2.fresh_tmp("arm_v");
                                        Ok(CoreExpr::Let {
                                            name: rt.clone(),
                                            ty: res_cty,
                                            rhs: Box::new(aval),
                                            body: Box::new(c_seq(
                                                vec![cl_ce, var_atom(&rt, res_cty)],
                                                loc_m.clone(),
                                            )),
                                            loc: loc_m,
                                        })
                                    }
                                }),
                            )?;
                            for (cn, cty, rhs, wloc) in wraps.into_iter().rev() {
                                arm_body_ce = CoreExpr::Let {
                                    name: cn,
                                    ty: cty,
                                    rhs: Box::new(rhs),
                                    body: Box::new(arm_body_ce),
                                    loc: wloc,
                                };
                            }
                            let lv = arm_live_after.borrow().clone();
                            arm_results.push((
                                atag,
                                vl.map(|v| v.index),
                                arm_body_ce,
                                arm_exited.get(),
                                lv,
                            ));
                        }

                        let live_arms: Vec<&BTreeSet<String>> = arm_results
                            .iter()
                            .filter(|r| !r.3)
                            .map(|r| &r.4)
                            .collect();
                        let all_exited = live_arms.is_empty();
                        let common_live = if all_exited {
                            st1.live_vars.clone()
                        } else {
                            let mut acc = live_arms[0].clone();
                            for lv in &live_arms[1..] {
                                acc = acc.intersection(lv).cloned().collect();
                            }
                            acc
                        };
                        let mut final_arms = Vec::with_capacity(arm_results.len());
                        for (atag, vidx, ce, ex, lv) in arm_results {
                            let ce_final = if ex {
                                ce
                            } else {
                                let drops: BTreeSet<String> =
                                    lv.difference(&common_live).cloned().collect();
                                ctx.append_branch_drops(
                                    ce,
                                    match_cty,
                                    &drops,
                                    loc.clone(),
                                )?
                            };
                            final_arms.push((atag, vidx, ce_final));
                        }
                        let mut seen_tags: HashSet<usize> = HashSet::new();
                        let mut explicit_cases: Vec<(i128, CoreExpr)> = Vec::new();
                        let mut wildcard_ce: Option<CoreExpr> = None;
                        for (atag, vidx, ce) in final_arms.iter() {
                            if atag.is_none() {
                                wildcard_ce = Some(ce.clone());
                                break;
                            }
                            if let Some(vi) = vidx {
                                if seen_tags.insert(*vi) {
                                    explicit_cases.push((*vi as i128, ce.clone()));
                                }
                            }
                        }
                        let match_res_tys = if all_exited || use_rslot || res_cty == CoreType::Void
                        {
                            Vec::new()
                        } else {
                            vec![res_cty]
                        };
                        let wrapped = if let Some(ref niche) = niche_opt {
                            let mut trimmed = Vec::new();
                            for item in final_arms {
                                let is_wc = item.0.is_none();
                                trimmed.push(item);
                                if is_wc {
                                    break;
                                }
                            }
                            let pvar = ctx.fresh_tmp("m_nptr");
                            let niche_body = if trimmed.is_empty() {
                                CoreExpr::Trap {
                                    msg: "non-exhaustive match".to_string(),
                                    loc: loc.clone(),
                                }
                            } else if trimmed.len() == 1 {
                                trimmed.pop().unwrap().2
                            } else {
                                let arm0 = trimmed.remove(0);
                                let arm1 = trimmed.remove(0);
                                let vi0 = arm0.1.unwrap_or(0);
                                let cmp_op = if vi0 == niche.empty_idx {
                                    CoreBinOp::Eq
                                } else {
                                    CoreBinOp::Ne
                                };
                                CoreExpr::If {
                                    cond: Box::new(CoreExpr::BinOp {
                                        op: cmp_op,
                                        ty: CoreType::Ptr,
                                        lhs: Box::new(var_atom(&pvar, CoreType::Ptr)),
                                        rhs: Box::new(CoreExpr::Atom(CoreAtom::Null)),
                                        loc: loc.clone(),
                                    }),
                                    then_br: Box::new(arm0.2),
                                    else_br: Box::new(arm1.2),
                                    tys: match_res_tys,
                                    loc: loc.clone(),
                                }
                            };
                            CoreExpr::Let {
                                name: uvar.clone(),
                                ty: CoreType::Ptr,
                                rhs: Box::new(uptr),
                                body: Box::new(CoreExpr::Let {
                                    name: pvar,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(CoreExpr::Load {
                                        ty: CoreType::Ptr,
                                        addr: Box::new(var_atom(&uvar, CoreType::Ptr)),
                                        align: ual,
                                        loc: loc.clone(),
                                    }),
                                    body: Box::new(niche_body),
                                    loc: loc.clone(),
                                }),
                                loc: loc.clone(),
                            }
                        } else {
                            let match_ce = if explicit_cases.len() >= 3
                                || (explicit_cases.len() >= 2 && wildcard_ce.is_some())
                            {
                                let exhaustive =
                                    wildcard_ce.is_none() && explicit_cases.len() == nvariants;
                                let default_ce = if let Some(wc) = wildcard_ce {
                                    wc
                                } else if exhaustive && !ctx.checked {
                                    CoreExpr::Unreachable { loc: loc.clone() }
                                } else {
                                    CoreExpr::Trap {
                                        msg: "non-exhaustive match".to_string(),
                                        loc: loc.clone(),
                                    }
                                };
                                CoreExpr::Switch {
                                    ty: tag_cty,
                                    val: Box::new(var_atom(&tvar, tag_cty)),
                                    cases: explicit_cases,
                                    default: Box::new(default_ce),
                                    res_tys: match_res_tys,
                                    loc: loc.clone(),
                                }
                            } else {
                                // Nested If chain
                                let mut chain: Option<CoreExpr> = None;
                                let mut trimmed = Vec::new();
                                for item in final_arms {
                                    let is_wc = item.0.is_none();
                                    trimmed.push(item);
                                    if is_wc {
                                        break;
                                    }
                                }
                                if trimmed.is_empty() {
                                    CoreExpr::Trap {
                                        msg: "non-exhaustive match".to_string(),
                                        loc: loc.clone(),
                                    }
                                } else {
                                    for (i, (_atag, vidx, ce)) in trimmed.into_iter().enumerate().rev() {
                                        if chain.is_none() {
                                            // Last arm (either wildcard or single remaining arm)
                                            chain = Some(ce);
                                        } else {
                                            let vi = vidx.unwrap_or(0);
                                            let _ = i;
                                            chain = Some(CoreExpr::If {
                                                cond: Box::new(CoreExpr::BinOp {
                                                    op: CoreBinOp::Eq,
                                                    ty: tag_cty,
                                                    lhs: Box::new(var_atom(&tvar, tag_cty)),
                                                    rhs: Box::new(int_atom(vi as i128, tag_cty)),
                                                    loc: loc.clone(),
                                                }),
                                                then_br: Box::new(ce),
                                                else_br: Box::new(chain.unwrap()),
                                                tys: match_res_tys.clone(),
                                                loc: loc.clone(),
                                            });
                                        }
                                    }
                                    chain.unwrap()
                                }
                            };
                            CoreExpr::Let {
                                name: uvar.clone(),
                                ty: CoreType::Ptr,
                                rhs: Box::new(uptr),
                                body: Box::new(CoreExpr::Let {
                                    name: tvar,
                                    ty: tag_cty,
                                    rhs: Box::new(CoreExpr::LoadRange {
                                        ty: tag_cty,
                                        addr: Box::new(var_atom(&uvar, CoreType::Ptr)),
                                        align: tag_sz,
                                        lo: 0,
                                        hi: nvariants as i128,
                                        loc: loc.clone(),
                                    }),
                                    body: Box::new(match_ce),
                                    loc: loc.clone(),
                                }),
                                loc: loc.clone(),
                            }
                        };
                        if all_exited {
                            Ok(wrapped)
                        } else {
                            let mut st_join = st1;
                            st_join.live_vars = common_live;
                            let mut st_popped = st_join.clone();
                            st_popped.cleanups = outer_cls;
                            let clean_ce = if temps.is_empty() {
                                empty_begin(loc.clone())
                            } else {
                                ctx.run_cleanups(&temps, &st_join.live_vars, loc.clone())?
                            };
                            if use_rslot {
                                let rs = return_slot.unwrap();
                                let cont = k(ctx, rs, st_popped)?;
                                Ok(c_seq(vec![wrapped, clean_ce, cont], loc))
                            } else if res_cty == CoreType::Void {
                                let cont = k(ctx, empty_begin(loc.clone()), st_popped)?;
                                Ok(c_seq(vec![wrapped, clean_ce, cont], loc))
                            } else {
                                let mr = ctx.fresh_tmp("m_res");
                                let cont = k(ctx, var_atom(&mr, res_cty), st_popped)?;
                                Ok(CoreExpr::Let {
                                    name: mr,
                                    ty: res_cty,
                                    rhs: Box::new(wrapped),
                                    body: Box::new(c_seq(vec![clean_ce, cont], loc.clone())),
                                    loc,
                                })
                            }
                        }
                    }),
                )
            }
            ExprKind::LetView {
                is_mut,
                names,
                view,
                body,
            } => {
                let vmode = if *is_mut { Mode::Mut } else { Mode::Ref };
                let outer_cls = state.cleanups.clone();
                let view_ty = e.ty_ref().clone();
                let view_res_cty = expr_result_core_ty(&view_ty)?;
                let view_rslot = if view_ty.is_aggregate() {
                    return_slot
                } else {
                    None
                };
                let run_view_body = move |ctx: &mut LowerCtx<'a>,
                                     env2: &VarEnv,
                                     st1: LState<'a>,
                                     temps: Vec<Cleanup<'a>>,
                                     outer_cls: Vec<Cleanup<'a>>,
                                     view_rslot: Option<CoreExpr>,
                                     k: Cont<'a>,
                                     loc: Loc|
                 -> Result<CoreExpr, String> {
                    if temps.is_empty() {
                        ctx.lower_k(body, env2, st1, view_rslot, k)
                    } else {
                        let vr_pass = view_rslot.clone();
                        ctx.lower_k(
                            body,
                            env2,
                            st1,
                            vr_pass,
                            Box::new(move |ctx2, bval, st_after| {
                                ctx2.finish_with_temp_drops(
                                    &temps,
                                    outer_cls,
                                    st_after,
                                    bval,
                                    view_res_cty,
                                    loc,
                                    view_rslot.as_ref(),
                                    k,
                                )
                            }),
                        )
                    }
                };
                match view {
                    ViewExpr::Field(target, fname) => {
                        let env_cl = env.clone();
                        let vn = names[0].clone();
                        let fname_cl = fname.clone();
                        self.lower_addr_scoped_k(
                            target,
                            env,
                            state,
                            true,
                            Box::new(move |ctx, sptr, st1, temps| {
                                let (sref, targs): (&KRef, &[Type]) = match target.ty_ref() {
                                    Type::Struct(sr, ta) => (sr, ta),
                                    Type::Actor(ar) => (ar, &[]),
                                    other => {
                                        return Err(format!(
                                            "bedrock [lower]: {}: view field on non-struct: {}",
                                            loc, other
                                        ));
                                    }
                                };
                                let sinfo = ctx.layout().struct_layout(sref, targs)?;
                                let foff = sinfo.field_offsets[&fname_cl];
                                let fty = sinfo.field_types[&fname_cl].clone();
                                let cn = ctx.fresh_tmp(&vn);
                                let in_sl = !matches!(fty, Type::Slice(_, _));
                                let vct = if fty.is_aggregate() {
                                    CoreType::Ptr
                                } else {
                                    type_to_core_scalar(&fty)?
                                };
                                ctx.record_var_meta(&cn, &fty, in_sl);
                                let mut env2 = env_cl;
                                env2.insert(
                                    vn,
                                    VarInfo {
                                        core_name: cn.clone(),
                                        mode: vmode,
                                        ty: fty,
                                        in_slot: in_sl,
                                        core_ty: vct,
                                    },
                                );
                                let b = run_view_body(
                                    ctx,
                                    &env2,
                                    st1,
                                    temps,
                                    outer_cls,
                                    view_rslot,
                                    k,
                                    loc.clone(),
                                )?;
                                Ok(CoreExpr::Let {
                                    name: cn,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(inbounds_off(sptr, foff, loc.clone())),
                                    body: Box::new(b),
                                    loc,
                                })
                            }),
                        )
                    }
                    ViewExpr::SliceAt(target, idx) => {
                        let env_cl = env.clone();
                        let vn = names[0].clone();
                        let idx_signed = matches!(idx.ty, Some(Type::Int(_, true)));
                        self.lower_addr_scoped_k(
                            target,
                            env,
                            state,
                            true,
                            Box::new(move |ctx, base, st1, temps| {
                                let env_cl2 = env_cl.clone();
                                ctx.ensure_i64_k(
                                    idx,
                                    &env_cl,
                                    st1,
                                    Box::new(move |ctx2, idx64, st2| {
                                        let elem_ty = match target.ty_ref() {
                                            Type::Slice(e, _) | Type::Array(e, _) => (**e).clone(),
                                            other => {
                                                return Err(format!(
                                                    "bedrock [lower]: {}: slice-at on {}",
                                                    loc, other
                                                ));
                                            }
                                        };
                                        let stride = ctx2.elem_stride(&elem_ty)?;
                                        let cn = ctx2.fresh_tmp(&vn);
                                        let vct = if elem_ty.is_aggregate() {
                                            CoreType::Ptr
                                        } else {
                                            type_to_core_scalar(&elem_ty)?
                                        };
                                        ctx2.record_var_meta(&cn, &elem_ty, true);
                                        let mut env2 = env_cl2.clone();
                                        env2.insert(
                                            vn,
                                            VarInfo {
                                                core_name: cn.clone(),
                                                mode: vmode,
                                                ty: elem_ty,
                                                in_slot: true,
                                                core_ty: vct,
                                            },
                                        );
                                        let b = run_view_body(
                                            ctx2,
                                            &env2,
                                            st2,
                                            temps,
                                            outer_cls,
                                            view_rslot,
                                            k,
                                            loc.clone(),
                                        )?;
                                        let body_ce = CoreExpr::Let {
                                            name: cn,
                                            ty: CoreType::Ptr,
                                            rhs: Box::new(elem_addr(
                                                base,
                                                idx64.clone(),
                                                stride,
                                                loc.clone(),
                                            )),
                                            body: Box::new(b),
                                            loc: loc.clone(),
                                        };
                                        Ok(ctx2.maybe_bounds_check(
                                            target, idx64, 1, &env_cl2, loc, idx_signed, body_ce,
                                        ))
                                    }),
                                )
                            }),
                        )
                    }
                    ViewExpr::SubSlice(target, start, len) => {
                        let env_cl = env.clone();
                        let vn = names[0].clone();
                        let start_signed = matches!(start.ty, Some(Type::Int(_, true)));
                        let len_signed = matches!(len.ty, Some(Type::Int(_, true)));
                        let do_check = self.should_check(&loc);
                        self.lower_addr_scoped_k(
                            target,
                            env,
                            state,
                            true,
                            Box::new(move |ctx, base, st1, temps| {
                                let env_cl2 = env_cl.clone();
                                ctx.ensure_i64_k(
                                    start,
                                    &env_cl,
                                    st1,
                                    Box::new(move |ctx2, start64, st2| {
                                        let env_len = env_cl2.clone();
                                        let finish_sub =
                                            move |ctx3: &mut LowerCtx<'a>,
                                                  len64: Option<CoreExpr>,
                                                  st_fin: LState<'a>|
                                             -> Result<CoreExpr, String> {
                                                let elem_ty = match target.ty_ref() {
                                                    Type::Slice(e, _) | Type::Array(e, _) => {
                                                        (**e).clone()
                                                    }
                                                    other => {
                                                        return Err(format!(
                                                            "bedrock [lower]: {}: sub-slice on {}",
                                                            loc, other
                                                        ));
                                                    }
                                                };
                                                let stride = ctx3.elem_stride(&elem_ty)?;
                                                let cn = ctx3.fresh_tmp(&vn);
                                                let sty = Type::Slice(
                                                    Box::new(elem_ty),
                                                    Box::new(Ix::Lit(0, 64)),
                                                );
                                                ctx3.record_var_meta(&cn, &sty, false);
                                                let mut env2 = env_cl2.clone();
                                                env2.insert(
                                                    vn,
                                                    VarInfo {
                                                        core_name: cn.clone(),
                                                        mode: vmode,
                                                        ty: sty,
                                                        in_slot: false,
                                                        core_ty: CoreType::Ptr,
                                                    },
                                                );
                                                let b = run_view_body(
                                                    ctx3,
                                                    &env2,
                                                    st_fin,
                                                    temps,
                                                    outer_cls,
                                                    view_rslot,
                                                    k,
                                                    loc.clone(),
                                                )?;
                                                let body_ce = CoreExpr::Let {
                                                    name: cn,
                                                    ty: CoreType::Ptr,
                                                    rhs: Box::new(elem_addr(
                                                        base,
                                                        start64.clone(),
                                                        stride,
                                                        loc.clone(),
                                                    )),
                                                    body: Box::new(b),
                                                    loc: loc.clone(),
                                                };
                                                if let Some(l64) = len64 {
                                                    Ok(ctx3.maybe_range_check(
                                                        target,
                                                        start64,
                                                        l64,
                                                        &env_cl2,
                                                        loc,
                                                        start_signed,
                                                        len_signed,
                                                        body_ce,
                                                    ))
                                                } else {
                                                    Ok(body_ce)
                                                }
                                            };
                                        if do_check {
                                            ctx2.ensure_i64_k(
                                                len,
                                                &env_len,
                                                st2,
                                                Box::new(move |ctx3, l64, st3| {
                                                    finish_sub(ctx3, Some(l64), st3)
                                                }),
                                            )
                                        } else {
                                            finish_sub(ctx2, None, st2)
                                        }
                                    }),
                                )
                            }),
                        )
                    }
                    ViewExpr::SplitAt(target, cut) => {
                        let env_cl = env.clone();
                        let lo_n = names[0].clone();
                        let hi_n = names[1].clone();
                        let cut_signed = matches!(cut.ty, Some(Type::Int(_, true)));
                        self.lower_addr_scoped_k(
                            target,
                            env,
                            state,
                            true,
                            Box::new(move |ctx, base, st1, temps| {
                                let env_cl2 = env_cl.clone();
                                ctx.ensure_i64_k(
                                    cut,
                                    &env_cl,
                                    st1,
                                    Box::new(move |ctx2, cut64, st2| {
                                        let elem_ty = match target.ty_ref() {
                                            Type::Slice(e, _) | Type::Array(e, _) => (**e).clone(),
                                            other => {
                                                return Err(format!(
                                                    "bedrock [lower]: {}: split-at on {}",
                                                    loc, other
                                                ));
                                            }
                                        };
                                        let stride = ctx2.elem_stride(&elem_ty)?;
                                        let lo_c = ctx2.fresh_tmp(&lo_n);
                                        let hi_c = ctx2.fresh_tmp(&hi_n);
                                        let sty = Type::Slice(
                                            Box::new(elem_ty),
                                            Box::new(Ix::Lit(0, 64)),
                                        );
                                        ctx2.record_var_meta(&lo_c, &sty, false);
                                        ctx2.record_var_meta(&hi_c, &sty, false);
                                        let mut env2 = env_cl2.clone();
                                        env2.insert(
                                            lo_n,
                                            VarInfo {
                                                core_name: lo_c.clone(),
                                                mode: vmode,
                                                ty: sty.clone(),
                                                in_slot: false,
                                                core_ty: CoreType::Ptr,
                                            },
                                        );
                                        env2.insert(
                                            hi_n,
                                            VarInfo {
                                                core_name: hi_c.clone(),
                                                mode: vmode,
                                                ty: sty,
                                                in_slot: false,
                                                core_ty: CoreType::Ptr,
                                            },
                                        );
                                        let b = run_view_body(
                                            ctx2,
                                            &env2,
                                            st2,
                                            temps,
                                            outer_cls,
                                            view_rslot,
                                            k,
                                            loc.clone(),
                                        )?;
                                        let body_ce = CoreExpr::Let {
                                            name: lo_c.clone(),
                                            ty: CoreType::Ptr,
                                            rhs: Box::new(base),
                                            body: Box::new(CoreExpr::Let {
                                                name: hi_c,
                                                ty: CoreType::Ptr,
                                                rhs: Box::new(elem_addr(
                                                    var_atom(&lo_c, CoreType::Ptr),
                                                    cut64.clone(),
                                                    stride,
                                                    loc.clone(),
                                                )),
                                                body: Box::new(b),
                                                loc: loc.clone(),
                                            }),
                                            loc: loc.clone(),
                                        };
                                        Ok(ctx2.maybe_range_check(
                                            target,
                                            cut64,
                                            int_atom(0, CoreType::I64),
                                            &env_cl2,
                                            loc,
                                            cut_signed,
                                            false,
                                            body_ce,
                                        ))
                                    }),
                                )
                            }),
                        )
                    }
                    ViewExpr::ArraySlice(target) => {
                        let env_cl = env.clone();
                        let vn = names[0].clone();
                        self.lower_addr_scoped_k(
                            target,
                            env,
                            state,
                            true,
                            Box::new(move |ctx, base, st1, temps| {
                                let Type::Array(elem_ty, len) = target.ty_ref() else {
                                    return Err(format!(
                                        "bedrock [lower]: {}: array-slice on {}",
                                        loc,
                                        target.ty_ref()
                                    ));
                                };
                                let cn = ctx.fresh_tmp(&vn);
                                let sty = Type::Slice(
                                    elem_ty.clone(),
                                    Box::new(Ix::Lit(*len as i128, 64)),
                                );
                                ctx.record_var_meta(&cn, &sty, false);
                                let mut env2 = env_cl;
                                env2.insert(
                                    vn,
                                    VarInfo {
                                        core_name: cn.clone(),
                                        mode: vmode,
                                        ty: sty,
                                        in_slot: false,
                                        core_ty: CoreType::Ptr,
                                    },
                                );
                                let b = run_view_body(
                                    ctx,
                                    &env2,
                                    st1,
                                    temps,
                                    outer_cls,
                                    view_rslot,
                                    k,
                                    loc.clone(),
                                )?;
                                Ok(CoreExpr::Let {
                                    name: cn,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(base),
                                    body: Box::new(b),
                                    loc,
                                })
                            }),
                        )
                    }
                    ViewExpr::BoxDeref(target) => {
                        let env_cl = env.clone();
                        let vn = names[0].clone();
                        self.lower_k_borrow_ptr_scoped(
                            target,
                            env,
                            state,
                            Box::new(move |ctx, bptr, st1, temps| {
                                let Type::Box(elem_ty) = target.ty_ref() else {
                                    return Err(format!(
                                        "bedrock [lower]: {}: box-deref on {}",
                                        loc,
                                        target.ty_ref()
                                    ));
                                };
                                let cn = ctx.fresh_tmp(&vn);
                                let vct = if elem_ty.is_aggregate() {
                                    CoreType::Ptr
                                } else {
                                    type_to_core_scalar(elem_ty)?
                                };
                                ctx.record_var_meta(&cn, elem_ty, true);
                                let mut env2 = env_cl;
                                env2.insert(
                                    vn,
                                    VarInfo {
                                        core_name: cn.clone(),
                                        mode: vmode,
                                        ty: (**elem_ty).clone(),
                                        in_slot: true,
                                        core_ty: vct,
                                    },
                                );
                                let b = run_view_body(
                                    ctx,
                                    &env2,
                                    st1,
                                    temps,
                                    outer_cls,
                                    view_rslot,
                                    k,
                                    loc.clone(),
                                )?;
                                Ok(CoreExpr::Let {
                                    name: cn,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(bptr),
                                    body: Box::new(b),
                                    loc,
                                })
                            }),
                        )
                    }
                    ViewExpr::SharedDeref(target) => {
                        let env_cl = env.clone();
                        let vn = names[0].clone();
                        self.lower_k_borrow_ptr_scoped(
                            target,
                            env,
                            state,
                            Box::new(move |ctx, sptr, st1, temps| {
                                let Type::Shared(elem_ty) = target.ty_ref() else {
                                    return Err(format!(
                                        "bedrock [lower]: {}: shared-deref on {}",
                                        loc,
                                        target.ty_ref()
                                    ));
                                };
                                let (_tsz, _tal, val_off) =
                                    ctx.layout().shared_header_layout(elem_ty)?;
                                let cn = ctx.fresh_tmp(&vn);
                                let vct = if elem_ty.is_aggregate() {
                                    CoreType::Ptr
                                } else {
                                    type_to_core_scalar(elem_ty)?
                                };
                                ctx.record_var_meta(&cn, elem_ty, true);
                                let mut env2 = env_cl;
                                env2.insert(
                                    vn,
                                    VarInfo {
                                        core_name: cn.clone(),
                                        mode: Mode::Ref,
                                        ty: (**elem_ty).clone(),
                                        in_slot: true,
                                        core_ty: vct,
                                    },
                                );
                                let b = run_view_body(
                                    ctx,
                                    &env2,
                                    st1,
                                    temps,
                                    outer_cls,
                                    view_rslot,
                                    k,
                                    loc.clone(),
                                )?;
                                Ok(CoreExpr::Let {
                                    name: cn,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(inbounds_off(sptr, val_off, loc.clone())),
                                    body: Box::new(b),
                                    loc,
                                })
                            }),
                        )
                    }
                    ViewExpr::InDeref(target) => {
                        let env_cl = env.clone();
                        let vn = names[0].clone();
                        self.lower_k_borrow_ptr_scoped(
                            target,
                            env,
                            state,
                            Box::new(move |ctx, iptr, st1, temps| {
                                let Type::In(_, elem_ty) = target.ty_ref() else {
                                    return Err(format!(
                                        "bedrock [lower]: {}: in-deref on {}",
                                        loc,
                                        target.ty_ref()
                                    ));
                                };
                                let cn = ctx.fresh_tmp(&vn);
                                let vct = if elem_ty.is_aggregate() {
                                    CoreType::Ptr
                                } else {
                                    type_to_core_scalar(elem_ty)?
                                };
                                ctx.record_var_meta(&cn, elem_ty, true);
                                let mut env2 = env_cl;
                                env2.insert(
                                    vn,
                                    VarInfo {
                                        core_name: cn.clone(),
                                        mode: vmode,
                                        ty: (**elem_ty).clone(),
                                        in_slot: true,
                                        core_ty: vct,
                                    },
                                );
                                let b = run_view_body(
                                    ctx,
                                    &env2,
                                    st1,
                                    temps,
                                    outer_cls,
                                    view_rslot,
                                    k,
                                    loc.clone(),
                                )?;
                                Ok(CoreExpr::Let {
                                    name: cn,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(iptr),
                                    body: Box::new(b),
                                    loc,
                                })
                            }),
                        )
                    }
                    ViewExpr::Alias(target) => {
                        let env_cl = env.clone();
                        let vn = names[0].clone();
                        let tty = target.ty_ref().clone();
                        self.lower_addr_scoped_k(
                            target,
                            env,
                            state,
                            true,
                            Box::new(move |ctx, aptr, st1, temps| {
                                let cn = ctx.fresh_tmp(&vn);
                                let in_sl = !matches!(tty, Type::Slice(_, _));
                                let vct = if tty.is_aggregate() || matches!(tty, Type::Slice(_, _)) {
                                    CoreType::Ptr
                                } else {
                                    type_to_core_scalar(&tty)?
                                };
                                ctx.record_var_meta(&cn, &tty, in_sl);
                                let mut env2 = env_cl;
                                env2.insert(
                                    vn,
                                    VarInfo {
                                        core_name: cn.clone(),
                                        mode: vmode,
                                        ty: tty,
                                        in_slot: in_sl,
                                        core_ty: vct,
                                    },
                                );
                                let b = run_view_body(
                                    ctx,
                                    &env2,
                                    st1,
                                    temps,
                                    outer_cls,
                                    view_rslot,
                                    k,
                                    loc.clone(),
                                )?;
                                Ok(CoreExpr::Let {
                                    name: cn,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(aptr),
                                    body: Box::new(b),
                                    loc,
                                })
                            }),
                        )
                    }
                }
            }
            ExprKind::LetViewCall { .. } => {
                Err(format!("bedrock [lower]: {}: unexpected unspecialized LetViewCall", loc))
            }
            ExprKind::ViewJoin {
                label,
                view_body,
                names,
                var_modes,
                var_types,
                cont_body,
            } => {
                let mut res_core_tys = Vec::with_capacity(names.len());
                let mut cnames = Vec::with_capacity(names.len());
                let mut env2 = env.clone();
                for ((vn, &vm), vt) in names.iter().zip(var_modes.iter()).zip(var_types.iter()) {
                    let cn = self.fresh_tmp(vn);
                    if matches!(vm, Mode::Ref | Mode::Mut) {
                        let in_sl = !matches!(vt, Type::Slice(_, _));
                        let vct = if vt.is_aggregate() || matches!(vt, Type::Slice(_, _)) {
                            CoreType::Ptr
                        } else {
                            type_to_core_scalar(vt)?
                        };
                        self.record_var_meta(&cn, vt, in_sl);
                        env2.insert(
                            vn.clone(),
                            VarInfo {
                                core_name: cn.clone(),
                                mode: vm,
                                ty: vt.clone(),
                                in_slot: in_sl,
                                core_ty: vct,
                            },
                        );
                        res_core_tys.push(CoreType::Ptr);
                    } else if matches!(vt, Type::Unit | Type::Never) {
                        self.record_var_meta(&cn, vt, false);
                        env2.insert(
                            vn.clone(),
                            VarInfo {
                                core_name: cn.clone(),
                                mode: Mode::Owned,
                                ty: vt.clone(),
                                in_slot: false,
                                core_ty: CoreType::I8,
                            },
                        );
                        res_core_tys.push(CoreType::I8);
                    } else {
                        let vct = type_to_core_scalar(vt)?;
                        self.record_var_meta(&cn, vt, false);
                        env2.insert(
                            vn.clone(),
                            VarInfo {
                                core_name: cn.clone(),
                                mode: Mode::Owned,
                                ty: vt.clone(),
                                in_slot: false,
                                core_ty: vct,
                            },
                        );
                        res_core_tys.push(vct);
                    }
                    cnames.push(cn);
                }
                let carry_abort = !state.handlers.is_empty();
                let cur_depth = state.loop_ctx.as_ref().map_or(0, |l| l.depth);
                self.view_join_carry_abort.insert(label.clone(), carry_abort);
                let mut vb_st = state.clone();
                vb_st.loop_ctx = Some(ActiveLoop {
                    depth: cur_depth + 1,
                    scope_depth: state.cleanups.len(),
                    carry_abort,
                    break_val_tys: res_core_tys.clone(),
                });
                let loc_vb = loc.clone();
                let vb_ce = self.lower_k(
                    view_body,
                    env,
                    vb_st,
                    None,
                    Box::new(move |_, _, _| Ok(CoreExpr::Unreachable { loc: loc_vb })),
                )?;
                let cont_ce = self.lower_k(cont_body, &env2, state.clone(), return_slot, k)?;
                if carry_abort {
                    let vjtag = self.fresh_tmp("vjtag");
                    let relay = self.relay_abort(
                        var_atom(&vjtag, CoreType::I32),
                        &state,
                        loc.clone(),
                    )?;
                    let mut loop_ret_tys = Vec::with_capacity(res_core_tys.len() + 1);
                    loop_ret_tys.push(CoreType::I32);
                    loop_ret_tys.extend(res_core_tys.iter().copied());
                    let mut all_names = Vec::with_capacity(cnames.len() + 1);
                    all_names.push(vjtag.clone());
                    all_names.extend(cnames);
                    let loop_ce = CoreExpr::Loop {
                        label: Some(label.clone()),
                        bindings: Vec::new(),
                        body: Box::new(vb_ce),
                        res_tys: loop_ret_tys.clone(),
                        loc: loc.clone(),
                    };
                    let body_with_check = c_seq(
                        vec![
                            CoreExpr::If {
                                cond: Box::new(CoreExpr::BinOp {
                                    op: CoreBinOp::Ne,
                                    ty: CoreType::I32,
                                    lhs: Box::new(var_atom(&vjtag, CoreType::I32)),
                                    rhs: Box::new(int_atom(0, CoreType::I32)),
                                    loc: loc.clone(),
                                }),
                                then_br: Box::new(relay),
                                else_br: Box::new(empty_begin(loc.clone())),
                                tys: Vec::new(),
                                loc: loc.clone(),
                            },
                            cont_ce,
                        ],
                        loc.clone(),
                    );
                    Ok(CoreExpr::LetValues {
                        names: all_names,
                        tys: loop_ret_tys,
                        rhs: Box::new(loop_ce),
                        body: Box::new(body_with_check),
                        loc,
                    })
                } else {
                    let loop_ce = CoreExpr::Loop {
                        label: Some(label.clone()),
                        bindings: Vec::new(),
                        body: Box::new(vb_ce),
                        res_tys: res_core_tys.clone(),
                        loc: loc.clone(),
                    };
                    if cnames.len() == 1 {
                        Ok(CoreExpr::Let {
                            name: cnames.pop().unwrap(),
                            ty: res_core_tys[0],
                            rhs: Box::new(loop_ce),
                            body: Box::new(cont_ce),
                            loc,
                        })
                    } else {
                        Ok(CoreExpr::LetValues {
                            names: cnames,
                            tys: res_core_tys,
                            rhs: Box::new(loop_ce),
                            body: Box::new(cont_ce),
                            loc,
                        })
                    }
                }
            }
            ExprKind::ViewYield { label, args, arg_modes } => {
                let carry_abort = self
                    .view_join_carry_abort
                    .get(label)
                    .copied()
                    .unwrap_or(false);
                let mut init_acc = Vec::with_capacity(args.len() + if carry_abort { 1 } else { 0 });
                if carry_abort {
                    init_acc.push(int_atom(0, CoreType::I32));
                }
                fn lower_vy_rec<'a>(
                    ctx: &mut LowerCtx<'a>,
                    idx: usize,
                    args: &'a [Expr],
                    arg_modes: &'a [Mode],
                    env: VarEnv,
                    st: LState<'a>,
                    mut acc: Vec<CoreExpr>,
                    label: String,
                    loc: Loc,
                ) -> Result<CoreExpr, String> {
                    if idx >= args.len() {
                        return Ok(CoreExpr::Break {
                            label: Some(label),
                            vals: acc,
                            loc,
                        });
                    }
                    let a = &args[idx];
                    let m = arg_modes[idx];
                    let env_cl = env.clone();
                    if matches!(m, Mode::Ref | Mode::Mut) {
                        ctx.lower_addr_scoped_k(
                            a,
                            &env,
                            st,
                            false,
                            Box::new(move |ctx2, ptr, st1, _temps| {
                                acc.push(ptr);
                                lower_vy_rec(ctx2, idx + 1, args, arg_modes, env_cl, st1, acc, label, loc)
                            }),
                        )
                    } else if matches!(a.ty_ref(), Type::Unit | Type::Never) {
                        ctx.lower_k(
                            a,
                            &env,
                            st,
                            None,
                            Box::new(move |ctx2, v, st1| {
                                acc.push(int_atom(0, CoreType::I8));
                                let rest = lower_vy_rec(
                                    ctx2,
                                    idx + 1,
                                    args,
                                    arg_modes,
                                    env_cl,
                                    st1,
                                    acc,
                                    label,
                                    loc.clone(),
                                )?;
                                if is_atom(&v) {
                                    Ok(rest)
                                } else {
                                    Ok(c_seq(vec![v, rest], loc))
                                }
                            }),
                        )
                    } else {
                        ctx.lower_k(
                            a,
                            &env,
                            st,
                            None,
                            Box::new(move |ctx2, v, st1| {
                                acc.push(v);
                                lower_vy_rec(ctx2, idx + 1, args, arg_modes, env_cl, st1, acc, label, loc)
                            }),
                        )
                    }
                }
                lower_vy_rec(
                    self,
                    0,
                    args,
                    arg_modes,
                    env.clone(),
                    state,
                    init_acc,
                    label.clone(),
                    loc,
                )
            }
            ExprKind::ForIndex { var, bound, body } => {
                let bty = bound.ty.clone().unwrap_or(Type::Int(64, false));
                let bcty = type_to_core_scalar(&bty)?;
                let signed = matches!(bty, Type::Int(_, true));
                let cmp_op = if signed {
                    CoreBinOp::SLt
                } else {
                    CoreBinOp::ULt
                };
                let inc_op = if signed {
                    CoreBinOp::AddNsw
                } else {
                    CoreBinOp::AddNuw
                };
                let env_cl = env.clone();
                let var_name = var.clone();
                self.lower_k(
                    bound,
                    env,
                    state,
                    None,
                    Box::new(move |ctx, bval, st1| {
                        let bvar = ctx.fresh_tmp("for_bnd");
                        let ivar = ctx.fresh_tmp(&var_name);
                        let carry_abort = !st1.handlers.is_empty();
                        let cur_depth = st1.loop_ctx.as_ref().map_or(0, |l| l.depth);
                        let mut loop_facts = st1.facts.clone();
                        if let Type::Int(w, false) = bty {
                            loop_facts.lt_upper.insert(ivar.clone());
                            if let ExprKind::Var {
                                name: bname,
                                top_ref: None,
                            } = &bound.kind
                            {
                                if let Some(bcore) =
                                    Self::imm_int_var_core(bname, &env_cl, w, false)
                                {
                                    loop_facts.nonzero.insert(bcore.clone());
                                    loop_facts.ge_pairs.insert((bcore, ivar.clone()));
                                }
                            }
                        }
                        let mut loop_st = st1.clone();
                        loop_st.loop_ctx = Some(ActiveLoop {
                            depth: cur_depth + 1,
                            scope_depth: st1.cleanups.len(),
                            carry_abort,
                            break_val_tys: Vec::new(),
                        });
                        loop_st.facts = loop_facts;
                        ctx.record_var_meta(&ivar, &bty, false);
                        let mut env2 = env_cl;
                        env2.insert(
                            var_name,
                            VarInfo {
                                core_name: ivar.clone(),
                                mode: Mode::Owned,
                                ty: bty,
                                in_slot: false,
                                core_ty: bcty,
                            },
                        );
                        let ivar_cl = ivar.clone();
                        let loc_cl = loc.clone();
                        let iter_body = ctx.lower_k(
                            body,
                            &env2,
                            loop_st,
                            None,
                            Box::new(move |_ctx2, bv, _st_after| {
                                Ok(c_seq(
                                    vec![
                                        bv,
                                        CoreExpr::Continue {
                                            label: None,
                                            args: vec![CoreExpr::BinOp {
                                                op: inc_op,
                                                ty: bcty,
                                                lhs: Box::new(var_atom(&ivar_cl, bcty)),
                                                rhs: Box::new(int_atom(1, bcty)),
                                                loc: loc_cl.clone(),
                                            }],
                                            loc: loc_cl.clone(),
                                        },
                                    ],
                                    loc_cl,
                                ))
                            }),
                        )?;
                        let exit_br = CoreExpr::Break {
                            label: None,
                            vals: if carry_abort {
                                vec![int_atom(0, CoreType::I32)]
                            } else {
                                Vec::new()
                            },
                            loc: loc.clone(),
                        };
                        let loop_ce = CoreExpr::Loop {
                            label: None,
                            bindings: vec![(ivar.clone(), bcty, int_atom(0, bcty))],
                            body: Box::new(CoreExpr::If {
                                cond: Box::new(CoreExpr::BinOp {
                                    op: cmp_op,
                                    ty: bcty,
                                    lhs: Box::new(var_atom(&ivar, bcty)),
                                    rhs: Box::new(var_atom(&bvar, bcty)),
                                    loc: loc.clone(),
                                }),
                                then_br: Box::new(iter_body),
                                else_br: Box::new(exit_br),
                                tys: Vec::new(),
                                loc: loc.clone(),
                            }),
                            res_tys: if carry_abort {
                                vec![CoreType::I32]
                            } else {
                                Vec::new()
                            },
                            loc: loc.clone(),
                        };
                        let after = if carry_abort {
                            let ltag = ctx.fresh_tmp("ltag");
                            let relay =
                                ctx.relay_abort(var_atom(&ltag, CoreType::I32), &st1, loc.clone())?;
                            let ok = k(ctx, empty_begin(loc.clone()), st1)?;
                            CoreExpr::Let {
                                name: ltag.clone(),
                                ty: CoreType::I32,
                                rhs: Box::new(loop_ce),
                                body: Box::new(c_seq(
                                    vec![
                                        CoreExpr::If {
                                            cond: Box::new(CoreExpr::BinOp {
                                                op: CoreBinOp::Ne,
                                                ty: CoreType::I32,
                                                lhs: Box::new(var_atom(&ltag, CoreType::I32)),
                                                rhs: Box::new(int_atom(0, CoreType::I32)),
                                                loc: loc.clone(),
                                            }),
                                            then_br: Box::new(relay),
                                            else_br: Box::new(empty_begin(loc.clone())),
                                            tys: Vec::new(),
                                            loc: loc.clone(),
                                        },
                                        ok,
                                    ],
                                    loc.clone(),
                                )),
                                loc: loc.clone(),
                            }
                        } else {
                            let ok = k(ctx, empty_begin(loc.clone()), st1)?;
                            c_seq(vec![loop_ce, ok], loc.clone())
                        };
                        Ok(CoreExpr::Let {
                            name: bvar,
                            ty: bcty,
                            rhs: Box::new(bval),
                            body: Box::new(after),
                            loc,
                        })
                    }),
                )
            }
            ExprKind::Return(expr) => {
                let sret_slot = if self.cur_abi.as_ref().map_or(false, |a| a.sret) {
                    Some(var_atom("__sret", CoreType::Ptr))
                } else {
                    None
                };
                self.lower_k(
                    expr,
                    env,
                    state,
                    sret_slot,
                    Box::new(move |ctx, v, st1| ctx.emit_fn_return(v, &st1, loc)),
                )
            }
            ExprKind::Loop {
                label,
                bindings,
                body,
                ..
            } => {
                let ty = e.ty_ref().clone();
                let lbl_opt = label.clone();
                let env_cl = env.clone();
                self.lower_binding_inits_k(
                    bindings,
                    env,
                    state,
                    Box::new(move |ctx, inits, st1| {
                        let res_tys = expr_result_core_tys(&ty)?;
                        let res_cty = expr_result_core_ty(&ty)?;
                        let carry_abort = !st1.handlers.is_empty();
                        let cur_depth = st1.loop_ctx.as_ref().map_or(0, |l| l.depth);
                        let core_lbl = ctx.fresh_tmp(lbl_opt.as_deref().unwrap_or("loop"));
                        let scope_depth = st1.cleanups.len();
                        let mut c_binds = Vec::with_capacity(bindings.len());
                        let mut agg_slots = Vec::with_capacity(bindings.len());
                        let mut agg_pre_wraps: Vec<(String, usize, usize, CoreExpr)> = Vec::new();
                        let mut env2 = env_cl;
                        let mut loop_st = st1.clone();
                        for (b, iv) in bindings.iter().zip(inits.into_iter()) {
                            let bty = b
                                .ty_ann
                                .as_ref()
                                .unwrap_or_else(|| b.init.ty_ref())
                                .clone();
                            let cty = expr_result_core_ty(&bty)?;
                            let bcty = if cty == CoreType::Void {
                                CoreType::I8
                            } else {
                                cty
                            };
                            let cn = ctx.fresh_tmp(&b.name);
                            let in_sl = bty.is_aggregate();
                            let is_epoch_borrow = is_epoch_load_expr(&b.init);
                            let is_res = !is_epoch_borrow && ctx.layout().is_resource(&bty);
                            ctx.record_var_meta(&cn, &bty, in_sl);
                            if in_sl {
                                let sz = ctx.layout().type_size(&bty)?;
                                let al = ctx.layout().type_align(&bty)?.max(1);
                                let slot_name = ctx.fresh_tmp(&format!("{}_lslot", b.name));
                                agg_pre_wraps.push((slot_name.clone(), sz, al, iv));
                                agg_slots.push(Some((slot_name.clone(), sz, al)));
                                c_binds.push((
                                    cn.clone(),
                                    CoreType::Ptr,
                                    var_atom(&slot_name, CoreType::Ptr),
                                ));
                            } else {
                                agg_slots.push(None);
                                c_binds.push((cn.clone(), bcty, iv));
                            }
                            if is_res {
                                loop_st.live_vars.insert(cn.clone());
                                loop_st.cleanups.push(Cleanup::DropVar {
                                    var_core_name: cn.clone(),
                                    ty: bty.clone(),
                                    in_slot: in_sl,
                                    loc: loc.clone(),
                                });
                            }
                            env2.insert(
                                b.name.clone(),
                                VarInfo {
                                    core_name: cn,
                                    mode: Mode::Owned,
                                    ty: bty,
                                    in_slot: in_sl,
                                    core_ty: bcty,
                                },
                            );
                        }
                        let has_ptr_binding = c_binds.iter().any(|(_, t, _)| *t == CoreType::Ptr);
                        let ul = UserLoop {
                            label: lbl_opt,
                            core_lbl: core_lbl.clone(),
                            scope_depth,
                            carry_abort,
                            res_tys: res_tys.clone(),
                            has_ptr_binding,
                            agg_slots,
                        };
                        loop_st.loop_ctx = Some(ActiveLoop {
                            depth: cur_depth + 1,
                            scope_depth,
                            carry_abort,
                            break_val_tys: res_tys.clone(),
                        });
                        loop_st.user_loops.insert(0, ul);
                        let core_lbl_cl = core_lbl.clone();
                        let res_empty = res_tys.is_empty();
                        let loc_cl = loc.clone();
                        let body_ce = ctx.lower_k(
                            body,
                            &env2,
                            loop_st,
                            None,
                            Box::new(move |ctx2, bval, st_end| {
                                let inner_cls = if st_end.cleanups.len() > scope_depth {
                                    &st_end.cleanups[scope_depth..]
                                } else {
                                    &[]
                                };
                                let clean_ce = ctx2.run_cleanups(
                                    inner_cls,
                                    &st_end.live_vars,
                                    loc_cl.clone(),
                                )?;
                                if res_empty {
                                    let brk = CoreExpr::Break {
                                        label: Some(core_lbl_cl),
                                        vals: if carry_abort {
                                            vec![int_atom(0, CoreType::I32)]
                                        } else {
                                            Vec::new()
                                        },
                                        loc: loc_cl.clone(),
                                    };
                                    Ok(c_seq(vec![bval, clean_ce, brk], loc_cl))
                                } else {
                                    let bv = ctx2.fresh_tmp("loop_v");
                                    let brk_vals = if carry_abort {
                                        vec![
                                            int_atom(0, CoreType::I32),
                                            var_atom(&bv, res_cty),
                                        ]
                                    } else {
                                        vec![var_atom(&bv, res_cty)]
                                    };
                                    Ok(CoreExpr::Let {
                                        name: bv,
                                        ty: res_cty,
                                        rhs: Box::new(bval),
                                        body: Box::new(c_seq(
                                            vec![
                                                clean_ce,
                                                CoreExpr::Break {
                                                    label: Some(core_lbl_cl),
                                                    vals: brk_vals,
                                                    loc: loc_cl.clone(),
                                                },
                                            ],
                                            loc_cl.clone(),
                                        )),
                                        loc: loc_cl,
                                    })
                                }
                            }),
                        )?;
                        let mut loop_ret_tys = Vec::new();
                        if carry_abort {
                            loop_ret_tys.push(CoreType::I32);
                        }
                        loop_ret_tys.extend(res_tys.iter().copied());
                        let loop_ce = CoreExpr::Loop {
                            label: Some(core_lbl),
                            bindings: c_binds,
                            body: Box::new(body_ce),
                            res_tys: loop_ret_tys.clone(),
                            loc: loc.clone(),
                        };
                        let mut res_ce = if matches!(ty, Type::Never) {
                            if carry_abort {
                                let ltag = ctx.fresh_tmp("ltag");
                                let relay = ctx.relay_abort(
                                    var_atom(&ltag, CoreType::I32),
                                    &st1,
                                    loc.clone(),
                                )?;
                                CoreExpr::Let {
                                    name: ltag.clone(),
                                    ty: CoreType::I32,
                                    rhs: Box::new(loop_ce),
                                    body: Box::new(CoreExpr::If {
                                        cond: Box::new(CoreExpr::BinOp {
                                            op: CoreBinOp::Ne,
                                            ty: CoreType::I32,
                                            lhs: Box::new(var_atom(&ltag, CoreType::I32)),
                                            rhs: Box::new(int_atom(0, CoreType::I32)),
                                            loc: loc.clone(),
                                        }),
                                        then_br: Box::new(relay),
                                        else_br: Box::new(CoreExpr::Trap {
                                            msg: "unreachable loop exit".to_string(),
                                            loc: loc.clone(),
                                        }),
                                        tys: Vec::new(),
                                        loc: loc.clone(),
                                    }),
                                    loc: loc.clone(),
                                }
                            } else {
                                loop_ce
                            }
                        } else if carry_abort {
                            let ltag = ctx.fresh_tmp("ltag");
                            if res_tys.is_empty() {
                                let relay = ctx.relay_abort(
                                    var_atom(&ltag, CoreType::I32),
                                    &st1,
                                    loc.clone(),
                                )?;
                                let ok = k(ctx, empty_begin(loc.clone()), st1)?;
                                CoreExpr::Let {
                                    name: ltag.clone(),
                                    ty: CoreType::I32,
                                    rhs: Box::new(loop_ce),
                                    body: Box::new(c_seq(
                                        vec![
                                            CoreExpr::If {
                                                cond: Box::new(CoreExpr::BinOp {
                                                    op: CoreBinOp::Ne,
                                                    ty: CoreType::I32,
                                                    lhs: Box::new(var_atom(&ltag, CoreType::I32)),
                                                    rhs: Box::new(int_atom(0, CoreType::I32)),
                                                    loc: loc.clone(),
                                                }),
                                                then_br: Box::new(relay),
                                                else_br: Box::new(empty_begin(loc.clone())),
                                                tys: Vec::new(),
                                                loc: loc.clone(),
                                            },
                                            ok,
                                        ],
                                        loc.clone(),
                                    )),
                                    loc: loc.clone(),
                                }
                            } else {
                                let lval = ctx.fresh_tmp("lval");
                                let relay = ctx.relay_abort(
                                    var_atom(&ltag, CoreType::I32),
                                    &st1,
                                    loc.clone(),
                                )?;
                                let ok = k(ctx, var_atom(&lval, res_cty), st1)?;
                                CoreExpr::LetValues {
                                    names: vec![ltag.clone(), lval],
                                    tys: loop_ret_tys,
                                    rhs: Box::new(loop_ce),
                                    body: Box::new(c_seq(
                                        vec![
                                            CoreExpr::If {
                                                cond: Box::new(CoreExpr::BinOp {
                                                    op: CoreBinOp::Ne,
                                                    ty: CoreType::I32,
                                                    lhs: Box::new(var_atom(&ltag, CoreType::I32)),
                                                    rhs: Box::new(int_atom(0, CoreType::I32)),
                                                    loc: loc.clone(),
                                                }),
                                                then_br: Box::new(relay),
                                                else_br: Box::new(empty_begin(loc.clone())),
                                                tys: Vec::new(),
                                                loc: loc.clone(),
                                            },
                                            ok,
                                        ],
                                        loc.clone(),
                                    )),
                                    loc: loc.clone(),
                                }
                            }
                        } else if res_tys.is_empty() {
                            let ok = k(ctx, empty_begin(loc.clone()), st1)?;
                            c_seq(vec![loop_ce, ok], loc.clone())
                        } else {
                            let lv = ctx.fresh_tmp("lres");
                            let ok = k(ctx, var_atom(&lv, res_cty), st1)?;
                            CoreExpr::Let {
                                name: lv,
                                ty: res_cty,
                                rhs: Box::new(loop_ce),
                                body: Box::new(ok),
                                loc: loc.clone(),
                            }
                        };
                        for (slot_name, sz, al, iv) in agg_pre_wraps.into_iter().rev() {
                            let cp = if sz > 0 {
                                CoreExpr::Memcpy {
                                    dst: Box::new(var_atom(&slot_name, CoreType::Ptr)),
                                    src: Box::new(iv),
                                    nbytes: Box::new(int_atom(sz as i128, CoreType::I64)),
                                    align: al,
                                    loc: loc.clone(),
                                }
                            } else {
                                empty_begin(loc.clone())
                            };
                            res_ce = CoreExpr::Let {
                                name: slot_name,
                                ty: CoreType::Ptr,
                                rhs: Box::new(CoreExpr::StackSlot {
                                    size: sz.max(1),
                                    align: al,
                                    loc: loc.clone(),
                                }),
                                body: Box::new(c_seq(vec![cp, res_ce], loc.clone())),
                                loc: loc.clone(),
                            };
                        }
                        Ok(res_ce)
                    }),
                )
            }
            ExprKind::Recur { label, args } => {
                let ul = if state.user_loops.is_empty() {
                    return Err(format!(
                        "bedrock [lower]: {}: recur outside loop in `{}`",
                        loc, self.cur_fn_name
                    ));
                } else if let Some(lbl) = label {
                    state
                        .user_loops
                        .iter()
                        .find(|u| u.label.as_deref() == Some(lbl.as_str()))
                        .ok_or_else(|| {
                            format!(
                                "bedrock [lower]: {}: unknown loop label `{}` in `{}`",
                                loc, lbl, self.cur_fn_name
                            )
                        })?
                        .clone()
                } else {
                    state
                        .user_loops
                        .iter()
                        .find(|u| !u.label.as_deref().is_some_and(|l| l.starts_with("__vw_int_")))
                        .unwrap_or(&state.user_loops[0])
                        .clone()
                };
                self.lower_list_k(
                    args,
                    env,
                    state,
                    Box::new(move |ctx, mut avals, st1| {
                        let inner_cls = if st1.cleanups.len() > ul.scope_depth {
                            &st1.cleanups[ul.scope_depth..]
                        } else {
                            &[]
                        };
                        let clean_ce = ctx.run_cleanups(inner_cls, &st1.live_vars, loc.clone())?;
                        let agg_count = ul.agg_slots.iter().filter(|s| s.is_some()).count();
                        if agg_count == 0 {
                            Ok(c_seq(
                                vec![
                                    clean_ce,
                                    CoreExpr::Continue {
                                        label: Some(ul.core_lbl),
                                        args: avals,
                                        loc: loc.clone(),
                                    },
                                ],
                                loc,
                            ))
                        } else if agg_count == 1 {
                            let mut stmts = vec![clean_ce];
                            for (i, slot_opt) in ul.agg_slots.iter().enumerate() {
                                if let Some((slot_name, sz, al)) = slot_opt {
                                    if i < avals.len() {
                                        let dst_atom = var_atom(slot_name, CoreType::Ptr);
                                        if *sz > 0 && !is_same_ptr_atom(&avals[i], &dst_atom) {
                                            stmts.push(CoreExpr::Memmove {
                                                dst: Box::new(dst_atom.clone()),
                                                src: Box::new(avals[i].clone()),
                                                nbytes: Box::new(int_atom(*sz as i128, CoreType::I64)),
                                                align: *al,
                                                loc: loc.clone(),
                                            });
                                        }
                                        avals[i] = dst_atom;
                                    }
                                }
                            }
                            stmts.push(CoreExpr::Continue {
                                label: Some(ul.core_lbl),
                                args: avals,
                                loc: loc.clone(),
                            });
                            Ok(c_seq(stmts, loc))
                        } else {
                            // Stage aggregate args through fresh temp slots so parallel swaps
                            // like `(recur b a)` never clobber a slot before it is read.
                            let mut staged: Vec<(String, usize, usize, CoreExpr, String)> =
                                Vec::with_capacity(agg_count);
                            for (i, slot_opt) in ul.agg_slots.iter().enumerate() {
                                if let Some((slot_name, sz, al)) = slot_opt {
                                    if i < avals.len() {
                                        let dst_atom = var_atom(slot_name, CoreType::Ptr);
                                        if *sz > 0 {
                                            let rtmp = ctx.fresh_tmp("recur_agg");
                                            staged.push((
                                                rtmp,
                                                *sz,
                                                *al,
                                                avals[i].clone(),
                                                slot_name.clone(),
                                            ));
                                        }
                                        avals[i] = dst_atom;
                                    }
                                }
                            }
                            let mut tail_stmts = Vec::with_capacity(staged.len() + 1);
                            for (rtmp, sz, al, _, slot_name) in &staged {
                                tail_stmts.push(CoreExpr::Memcpy {
                                    dst: Box::new(var_atom(slot_name, CoreType::Ptr)),
                                    src: Box::new(var_atom(rtmp, CoreType::Ptr)),
                                    nbytes: Box::new(int_atom(*sz as i128, CoreType::I64)),
                                    align: *al,
                                    loc: loc.clone(),
                                });
                            }
                            tail_stmts.push(CoreExpr::Continue {
                                label: Some(ul.core_lbl),
                                args: avals,
                                loc: loc.clone(),
                            });
                            let mut inner = c_seq(tail_stmts, loc.clone());
                            for (rtmp, sz, al, src_val, _) in staged.into_iter().rev() {
                                let cp = CoreExpr::Memcpy {
                                    dst: Box::new(var_atom(&rtmp, CoreType::Ptr)),
                                    src: Box::new(src_val),
                                    nbytes: Box::new(int_atom(sz as i128, CoreType::I64)),
                                    align: al,
                                    loc: loc.clone(),
                                };
                                inner = CoreExpr::Let {
                                    name: rtmp,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(CoreExpr::StackSlot {
                                        size: sz.max(1),
                                        align: al,
                                        loc: loc.clone(),
                                    }),
                                    body: Box::new(c_seq(vec![cp, inner], loc.clone())),
                                    loc: loc.clone(),
                                };
                            }
                            Ok(c_seq(vec![clean_ce, inner], loc))
                        }
                    }),
                )
            }
            ExprKind::Break { label, expr } => {
                let ul = if state.user_loops.is_empty() {
                    return Err(format!(
                        "bedrock [lower]: {}: break outside loop in `{}`",
                        loc, self.cur_fn_name
                    ));
                } else if let Some(lbl) = label {
                    state
                        .user_loops
                        .iter()
                        .find(|u| u.label.as_deref() == Some(lbl.as_str()))
                        .ok_or_else(|| {
                            format!(
                                "bedrock [lower]: {}: unknown loop label `{}` in `{}`",
                                loc, lbl, self.cur_fn_name
                            )
                        })?
                        .clone()
                } else {
                    state
                        .user_loops
                        .iter()
                        .find(|u| !u.label.as_deref().is_some_and(|l| l.starts_with("__vw_int_")))
                        .unwrap_or(&state.user_loops[0])
                        .clone()
                };
                self.lower_k(
                    expr,
                    env,
                    state,
                    None,
                    Box::new(move |ctx, bval, st1| {
                        let inner_cls = if st1.cleanups.len() > ul.scope_depth {
                            &st1.cleanups[ul.scope_depth..]
                        } else {
                            &[]
                        };
                        let clean_ce = ctx.run_cleanups(inner_cls, &st1.live_vars, loc.clone())?;
                        if ul.res_tys.is_empty() {
                            let brk = CoreExpr::Break {
                                label: Some(ul.core_lbl),
                                vals: if ul.carry_abort {
                                    vec![int_atom(0, CoreType::I32)]
                                } else {
                                    Vec::new()
                                },
                                loc: loc.clone(),
                            };
                            Ok(c_seq(vec![bval, clean_ce, brk], loc))
                        } else {
                            let rcty = ul.res_tys[0];
                            let bv = ctx.fresh_tmp("brk_v");
                            let brk_vals = if ul.carry_abort {
                                vec![int_atom(0, CoreType::I32), var_atom(&bv, rcty)]
                            } else {
                                vec![var_atom(&bv, rcty)]
                            };
                            Ok(CoreExpr::Let {
                                name: bv,
                                ty: rcty,
                                rhs: Box::new(bval),
                                body: Box::new(c_seq(
                                    vec![
                                        clean_ce,
                                        CoreExpr::Break {
                                            label: Some(ul.core_lbl),
                                            vals: brk_vals,
                                            loc: loc.clone(),
                                        },
                                    ],
                                    loc.clone(),
                                )),
                                loc,
                            })
                        }
                    }),
                )
            }
            ExprKind::Perform { eff_ref, args } => {
                if eff_ref.mod_path.is_none() && eff_ref.name == "Suspend" {
                    self.need_rt("bedrock_suspend_yield");
                    let call_ce = CoreExpr::CallC {
                        fn_name: "bedrock_suspend_yield".to_string(),
                        args: Vec::new(),
                        ret_type: CoreType::Void,
                        loc: loc.clone(),
                    };
                    let cont = k(self, empty_begin(loc.clone()), state)?;
                    Ok(c_seq(vec![call_ce, cont], loc))
                } else if eff_ref.mod_path.is_none() && eff_ref.name == "SuspendWait" {
                    self.need_rt("bedrock_fiber_park");
                    self.lower_k(
                        &args[0],
                        env,
                        state,
                        None,
                        Box::new(move |ctx, tok_ce, st1| {
                            let rv = ctx.fresh_tmp("sw_res");
                            let cont = k(ctx, var_atom(&rv, CoreType::I64), st1)?;
                            Ok(CoreExpr::Let {
                                name: rv,
                                ty: CoreType::I64,
                                rhs: Box::new(CoreExpr::CallC {
                                    fn_name: "bedrock_fiber_park".to_string(),
                                    args: vec![tok_ce],
                                    ret_type: CoreType::I64,
                                    loc: loc.clone(),
                                }),
                                body: Box::new(cont),
                                loc,
                            })
                        }),
                    )
                } else if args.is_empty() {
                    self.emit_known_abort(eff_ref, &state, loc, None)
                } else {
                    let eparams = self
                        .resolve_effect(eff_ref)
                        .map(|ed| ed.params.clone())
                        .unwrap_or_default();
                    let al = self.abort_layout_of(eff_ref)?;
                    let flds = al.fields;
                    let eref_cl = eff_ref.clone();
                    let loc_cl = loc.clone();
                    self.lower_call_args_k(
                        eparams,
                        args,
                        env,
                        state,
                        loc,
                        true,
                        Box::new(move |ctx, cargs, st1, _btemps| {
                            let loc_pw = loc_cl.clone();
                            ctx.emit_known_abort(
                                &eref_cl,
                                &st1,
                                loc_cl,
                                Some(Box::new(move |_ctx, dest_ptr| {
                                    let mut wrs = Vec::with_capacity(cargs.len());
                                    for (fv, (pty, foff, fsz, fal)) in
                                        cargs.into_iter().zip(flds.into_iter())
                                    {
                                        if matches!(pty, Type::Unit | Type::Never) || fsz == 0 {
                                            continue;
                                        }
                                        let faddr =
                                            inbounds_off(dest_ptr.clone(), foff, loc_pw.clone());
                                        if pty.is_aggregate() {
                                            wrs.push(CoreExpr::Memcpy {
                                                dst: Box::new(faddr),
                                                src: Box::new(fv),
                                                nbytes: Box::new(int_atom(
                                                    fsz as i128,
                                                    CoreType::I64,
                                                )),
                                                align: fal,
                                                loc: loc_pw.clone(),
                                            });
                                        } else {
                                            let cty = type_to_core_scalar(&pty)?;
                                            wrs.push(CoreExpr::Store {
                                                ty: cty,
                                                addr: Box::new(faddr),
                                                val: Box::new(fv),
                                                align: fal,
                                                loc: loc_pw.clone(),
                                            });
                                        }
                                    }
                                    Ok(c_seq(wrs, loc_pw))
                                })),
                            )
                        }),
                    )
                }
            }
            ExprKind::Handle { body, clauses } => {
                let ty = e.ty_ref().clone();
                let res_tys = expr_result_core_tys(&ty)?;
                let res_cty = expr_result_core_ty(&ty)?;
                let mut eff_set = HashSet::new();
                let mut max_psize = 0usize;
                let mut max_palign = 1usize;
                for cl in clauses {
                    let canon = self.canonical_effect_ref(&cl.eff_ref);
                    eff_set.insert(canon.clone());
                    let al = self.abort_layout_of(&canon)?;
                    max_psize = max_psize.max(al.size);
                    max_palign = max_palign.max(al.align);
                }
                let cur_depth = state.loop_ctx.as_ref().map_or(0, |l| l.depth);
                let edges_id = self.handler_edges.len();
                self.handler_edges.push(HashMap::new());
                let pslot_var = if max_psize > 0 {
                    Some(self.fresh_tmp("h_pay"))
                } else {
                    None
                };
                let pslot_atom = pslot_var.as_ref().map(|n| var_atom(n, CoreType::Ptr));
                let h_desc = ActiveHandler {
                    eff_set,
                    scope_depth: state.cleanups.len(),
                    entry_live: state.live_vars.clone(),
                    edges_id,
                    payload_slot: pslot_atom.clone(),
                };
                let mut body_st = state.clone();
                body_st.handlers.insert(0, h_desc);
                body_st.loop_ctx = Some(ActiveLoop {
                    depth: cur_depth + 1,
                    scope_depth: state.cleanups.len(),
                    carry_abort: true,
                    break_val_tys: res_tys.clone(),
                });
                let body_normal_exited = Rc::new(Cell::new(true));
                let body_live_after = Rc::new(RefCell::new(state.live_vars.clone()));
                let bne_c = body_normal_exited.clone();
                let bla_c = body_live_after.clone();
                let res_empty = res_tys.is_empty();
                let loc_b = loc.clone();
                let body_ce = self.lower_k(
                    body,
                    env,
                    body_st,
                    None,
                    Box::new(move |_ctx, bval, st_end| {
                        bne_c.set(false);
                        *bla_c.borrow_mut() = st_end.live_vars;
                        let mut vals = vec![int_atom(0, CoreType::I32)];
                        if !res_empty {
                            vals.push(bval);
                        }
                        Ok(CoreExpr::Break {
                            label: None,
                            vals,
                            loc: loc_b,
                        })
                    }),
                )?;
                let htag = self.fresh_tmp("htag");
                let hval = if !res_tys.is_empty() {
                    Some(self.fresh_tmp("hval"))
                } else {
                    None
                };
                let mut h_loop_ret_tys = vec![CoreType::I32];
                h_loop_ret_tys.extend(res_tys.iter().copied());
                let h_loop = CoreExpr::Loop {
                    label: None,
                    bindings: Vec::new(),
                    body: Box::new(body_ce),
                    res_tys: h_loop_ret_tys.clone(),
                    loc: loc.clone(),
                };
                let tag_is = |id: i32| CoreExpr::BinOp {
                    op: CoreBinOp::Eq,
                    ty: CoreType::I32,
                    lhs: Box::new(var_atom(&htag, CoreType::I32)),
                    rhs: Box::new(int_atom(id as i128, CoreType::I32)),
                    loc: loc.clone(),
                };
                let outer_drop_cls: Vec<Cleanup<'a>> = state
                    .cleanups
                    .iter()
                    .filter(|c| matches!(c, Cleanup::DropVar { .. }))
                    .cloned()
                    .collect();

                let mut clause_res: Vec<(CoreExpr, CoreExpr, bool, BTreeSet<String>)> =
                    Vec::with_capacity(clauses.len());
                for cl in clauses {
                    let canon = self.canonical_effect_ref(&cl.eff_ref);
                    let cloc = cl.loc.clone();
                    let al = self.abort_layout_of(&canon)?;
                    let flds = al.fields;
                    let paths = self.handler_edges[edges_id]
                        .get(&canon)
                        .cloned()
                        .filter(|v| !v.is_empty())
                        .unwrap_or_else(|| {
                            vec![(
                                self.abort_id_of(&canon).unwrap_or(1),
                                state.live_vars.clone(),
                            )]
                        });
                    let mut entry = paths[0].1.clone();
                    for (_, lv) in &paths[1..] {
                        entry = entry.intersection(lv).cloned().collect();
                    }
                    let mut matches_ce = tag_is(paths[0].0);
                    for (tid, _) in &paths[1..] {
                        matches_ce = CoreExpr::BinOp {
                            op: CoreBinOp::Or,
                            ty: CoreType::I1,
                            lhs: Box::new(matches_ce),
                            rhs: Box::new(tag_is(*tid)),
                            loc: loc.clone(),
                        };
                    }
                    let mut path_drops = Vec::new();
                    for (tid, lv) in &paths {
                        if *lv != entry {
                            let extra: BTreeSet<String> =
                                lv.difference(&entry).cloned().collect();
                            let dr = self.run_cleanups(&outer_drop_cls, &extra, loc.clone())?;
                            path_drops.push(CoreExpr::If {
                                cond: Box::new(tag_is(*tid)),
                                then_br: Box::new(dr),
                                else_br: Box::new(empty_begin(loc.clone())),
                                tys: Vec::new(),
                                loc: loc.clone(),
                            });
                        }
                    }
                    let mut cl_st = state.clone();
                    cl_st.live_vars = entry.clone();
                    let cl_outer_depth = cl_st.cleanups.len();
                    let mut cl_env = env.clone();
                    // Bind clause payload vars
                    enum ClWrap {
                        Simple(String, CoreType, CoreExpr, Loc),
                        SlotCopy(String, usize, usize, CoreExpr, Loc),
                        SlotStore(String, usize, usize, CoreType, CoreExpr, Loc),
                    }
                    let mut cl_wraps: Vec<ClWrap> = Vec::new();
                    if let Some(ref pa) = pslot_atom {
                        for (vn, (pty, foff, fsz, fal)) in
                            cl.vars.iter().zip(flds.into_iter())
                        {
                            let faddr = inbounds_off(pa.clone(), foff, cloc.clone());
                            let cn = self.fresh_tmp(vn);
                            let is_res = self.layout().is_resource(&pty);
                            if matches!(pty, Type::Unit | Type::Never) {
                                self.record_var_meta(&cn, &pty, false);
                                cl_env.insert(
                                    vn.clone(),
                                    VarInfo {
                                        core_name: cn.clone(),
                                        mode: Mode::Owned,
                                        ty: pty,
                                        in_slot: false,
                                        core_ty: CoreType::I8,
                                    },
                                );
                                cl_wraps.push(ClWrap::Simple(
                                    cn,
                                    CoreType::I8,
                                    int_atom(0, CoreType::I8),
                                    cloc.clone(),
                                ));
                            } else if pty.is_aggregate() {
                                self.record_var_meta(&cn, &pty, true);
                                if is_res {
                                    cl_st.live_vars.insert(cn.clone());
                                    cl_st.cleanups.push(Cleanup::DropVar {
                                        var_core_name: cn.clone(),
                                        ty: pty.clone(),
                                        in_slot: true,
                                        loc: cloc.clone(),
                                    });
                                }
                                cl_env.insert(
                                    vn.clone(),
                                    VarInfo {
                                        core_name: cn.clone(),
                                        mode: Mode::Owned,
                                        ty: pty,
                                        in_slot: true,
                                        core_ty: CoreType::Ptr,
                                    },
                                );
                                cl_wraps.push(ClWrap::SlotCopy(
                                    cn,
                                    fsz,
                                    fal,
                                    faddr,
                                    cloc.clone(),
                                ));
                            } else if self.cur_addr_taken.contains(vn) {
                                let cty = type_to_core_scalar(&pty)?;
                                self.record_var_meta(&cn, &pty, true);
                                if is_res {
                                    cl_st.live_vars.insert(cn.clone());
                                    cl_st.cleanups.push(Cleanup::DropVar {
                                        var_core_name: cn.clone(),
                                        ty: pty.clone(),
                                        in_slot: true,
                                        loc: cloc.clone(),
                                    });
                                }
                                cl_env.insert(
                                    vn.clone(),
                                    VarInfo {
                                        core_name: cn.clone(),
                                        mode: Mode::Owned,
                                        ty: pty,
                                        in_slot: true,
                                        core_ty: cty,
                                    },
                                );
                                cl_wraps.push(ClWrap::SlotStore(
                                    cn,
                                    fsz,
                                    fal,
                                    cty,
                                    faddr,
                                    cloc.clone(),
                                ));
                            } else {
                                let cty = type_to_core_scalar(&pty)?;
                                self.record_var_meta(&cn, &pty, false);
                                if is_res {
                                    cl_st.live_vars.insert(cn.clone());
                                    cl_st.cleanups.push(Cleanup::DropVar {
                                        var_core_name: cn.clone(),
                                        ty: pty.clone(),
                                        in_slot: false,
                                        loc: cloc.clone(),
                                    });
                                }
                                cl_env.insert(
                                    vn.clone(),
                                    VarInfo {
                                        core_name: cn.clone(),
                                        mode: Mode::Owned,
                                        ty: pty,
                                        in_slot: false,
                                        core_ty: cty,
                                    },
                                );
                                cl_wraps.push(ClWrap::Simple(
                                    cn,
                                    cty,
                                    CoreExpr::Load {
                                        ty: cty,
                                        addr: Box::new(faddr),
                                        align: fal,
                                        loc: cloc.clone(),
                                    },
                                    cloc.clone(),
                                ));
                            }
                        }
                    }
                    let cl_exited = Rc::new(Cell::new(true));
                    let cl_live_after = Rc::new(RefCell::new(entry));
                    let cle_c = cl_exited.clone();
                    let cll_c = cl_live_after.clone();
                    let cloc_b = cloc.clone();
                    let mut ce = self.lower_k(
                        &cl.body,
                        &cl_env,
                        cl_st,
                        None,
                        Box::new(move |ctx2, cval, st_end| {
                            cle_c.set(false);
                            let my_cls = if st_end.cleanups.len() > cl_outer_depth {
                                st_end.cleanups[cl_outer_depth..].to_vec()
                            } else {
                                Vec::new()
                            };
                            let cl_ce =
                                ctx2.run_cleanups(&my_cls, &st_end.live_vars, cloc_b.clone())?;
                            let mut lv_after = st_end.live_vars;
                            for c in &my_cls {
                                if let Cleanup::DropVar { var_core_name, .. } = c {
                                    lv_after.remove(var_core_name);
                                }
                            }
                            *cll_c.borrow_mut() = lv_after;
                            if is_empty_begin(&cl_ce) {
                                if res_empty && is_atom(&cval) {
                                    Ok(empty_begin(cloc_b))
                                } else {
                                    Ok(cval)
                                }
                            } else if res_cty == CoreType::Void {
                                Ok(c_seq(vec![cval, cl_ce], cloc_b))
                            } else {
                                let rt = ctx2.fresh_tmp("hcl_v");
                                Ok(CoreExpr::Let {
                                    name: rt.clone(),
                                    ty: res_cty,
                                    rhs: Box::new(cval),
                                    body: Box::new(c_seq(
                                        vec![cl_ce, var_atom(&rt, res_cty)],
                                        cloc_b.clone(),
                                    )),
                                    loc: cloc_b,
                                })
                            }
                        }),
                    )?;
                    for w in cl_wraps.into_iter().rev() {
                        ce = match w {
                            ClWrap::Simple(cn, cty, rhs, wl) => CoreExpr::Let {
                                name: cn,
                                ty: cty,
                                rhs: Box::new(rhs),
                                body: Box::new(ce),
                                loc: wl,
                            },
                            ClWrap::SlotCopy(cn, fsz, fal, faddr, wl) => {
                                let cp = if fsz > 0 {
                                    CoreExpr::Memcpy {
                                        dst: Box::new(var_atom(&cn, CoreType::Ptr)),
                                        src: Box::new(faddr),
                                        nbytes: Box::new(int_atom(fsz as i128, CoreType::I64)),
                                        align: fal,
                                        loc: wl.clone(),
                                    }
                                } else {
                                    empty_begin(wl.clone())
                                };
                                CoreExpr::Let {
                                    name: cn,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(CoreExpr::StackSlot {
                                        size: fsz.max(1),
                                        align: fal,
                                        loc: wl.clone(),
                                    }),
                                    body: Box::new(c_seq(vec![cp, ce], wl.clone())),
                                    loc: wl,
                                }
                            }
                            ClWrap::SlotStore(cn, fsz, fal, cty, faddr, wl) => CoreExpr::Let {
                                name: cn.clone(),
                                ty: CoreType::Ptr,
                                rhs: Box::new(CoreExpr::StackSlot {
                                    size: fsz.max(1),
                                    align: fal,
                                    loc: wl.clone(),
                                }),
                                body: Box::new(c_seq(
                                    vec![
                                        CoreExpr::Store {
                                            ty: cty,
                                            addr: Box::new(var_atom(&cn, CoreType::Ptr)),
                                            val: Box::new(CoreExpr::Load {
                                                ty: cty,
                                                addr: Box::new(faddr),
                                                align: fal,
                                                loc: wl.clone(),
                                            }),
                                            align: fal,
                                            loc: wl.clone(),
                                        },
                                        ce,
                                    ],
                                    wl.clone(),
                                )),
                                loc: wl,
                            },
                        };
                    }
                    path_drops.push(ce);
                    let cl_lv = cl_live_after.borrow().clone();
                    clause_res.push((
                        matches_ce,
                        c_seq(path_drops, loc.clone()),
                        cl_exited.get(),
                        cl_lv,
                    ));
                }

                let b_exited = body_normal_exited.get();
                let b_live = body_live_after.borrow().clone();
                let mut all_live_sets: Vec<&BTreeSet<String>> = Vec::new();
                if !b_exited {
                    all_live_sets.push(&b_live);
                }
                for (_, _, ex, lv) in &clause_res {
                    if !*ex {
                        all_live_sets.push(lv);
                    }
                }
                let all_exited = all_live_sets.is_empty();
                let common_live = if all_exited {
                    state.live_vars.clone()
                } else {
                    let mut acc = all_live_sets[0].clone();
                    for s in &all_live_sets[1..] {
                        acc = acc.intersection(s).cloned().collect();
                    }
                    acc
                };
                let ok_ce = if b_exited {
                    CoreExpr::Trap {
                        msg: "unreachable normal handle path".to_string(),
                        loc: loc.clone(),
                    }
                } else {
                    let ok_val = match &hval {
                        Some(hv) => var_atom(hv, res_cty),
                        None => empty_begin(loc.clone()),
                    };
                    let b_drops: BTreeSet<String> =
                        b_live.difference(&common_live).cloned().collect();
                    self.append_branch_drops(ok_val, res_cty, &b_drops, loc.clone())?
                };
                let has_outer_abort = !state.handlers.is_empty();
                let fallback_abort_ce = if has_outer_abort {
                    self.relay_abort(var_atom(&htag, CoreType::I32), &state, loc.clone())?
                } else {
                    CoreExpr::Trap {
                        msg: "unexpected abort tag".to_string(),
                        loc: loc.clone(),
                    }
                };
                let if_tys = if all_exited || res_cty == CoreType::Void {
                    Vec::new()
                } else {
                    vec![res_cty]
                };
                let mut dispatch_clauses = fallback_abort_ce;
                let n_cl = clause_res.len();
                for (i, (matches_ce, ce, ex, lv)) in clause_res.into_iter().enumerate().rev() {
                    let cl_final = if ex {
                        ce
                    } else {
                        let drops: BTreeSet<String> =
                            lv.difference(&common_live).cloned().collect();
                        self.append_branch_drops(ce, res_cty, &drops, loc.clone())?
                    };
                    let has_rest = i + 1 < n_cl;
                    if has_outer_abort || has_rest {
                        dispatch_clauses = CoreExpr::If {
                            cond: Box::new(matches_ce),
                            then_br: Box::new(cl_final),
                            else_br: Box::new(dispatch_clauses),
                            tys: if_tys.clone(),
                            loc: loc.clone(),
                        };
                    } else {
                        dispatch_clauses = cl_final;
                    }
                }
                let bind_names = match &hval {
                    Some(hv) => vec![htag.clone(), hv.clone()],
                    None => vec![htag.clone()],
                };
                let full_handle_inner = CoreExpr::LetValues {
                    names: bind_names,
                    tys: h_loop_ret_tys,
                    rhs: Box::new(h_loop),
                    body: Box::new(CoreExpr::If {
                        cond: Box::new(CoreExpr::UnOp {
                            op: CoreUnOp::ExpectTrue,
                            from_ty: CoreType::I1,
                            to_ty: CoreType::I1,
                            arg: Box::new(CoreExpr::BinOp {
                                op: CoreBinOp::Eq,
                                ty: CoreType::I32,
                                lhs: Box::new(var_atom(&htag, CoreType::I32)),
                                rhs: Box::new(int_atom(0, CoreType::I32)),
                                loc: loc.clone(),
                            }),
                            loc: loc.clone(),
                        }),
                        then_br: Box::new(ok_ce),
                        else_br: Box::new(dispatch_clauses),
                        tys: if_tys,
                        loc: loc.clone(),
                    }),
                    loc: loc.clone(),
                };
                let full_handle = match pslot_var {
                    Some(pn) => CoreExpr::ScopedSlot {
                        name: pn,
                        size: max_psize.max(1),
                        align: max_palign.max(1),
                        body: Box::new(full_handle_inner),
                        loc: loc.clone(),
                    },
                    None => full_handle_inner,
                };
                if all_exited {
                    Ok(full_handle)
                } else {
                    let mut st_join = state;
                    st_join.live_vars = common_live;
                    if res_cty == CoreType::Void {
                        let cont = k(self, empty_begin(loc.clone()), st_join)?;
                        Ok(c_seq(vec![full_handle, cont], loc))
                    } else {
                        let hr = self.fresh_tmp("h_res");
                        let cont = k(self, var_atom(&hr, res_cty), st_join)?;
                        Ok(CoreExpr::Let {
                            name: hr,
                            ty: res_cty,
                            rhs: Box::new(full_handle),
                            body: Box::new(cont),
                            loc,
                        })
                    }
                }
            }
            ExprKind::Defer { cleanup, body } => {
                let ty = e.ty_ref().clone();
                let def_rslot = if ty.is_aggregate() { return_slot } else { None };
                let mut st_in = state;
                st_in.cleanups.push(Cleanup::Defer {
                    expr: cleanup,
                    env: env.clone(),
                    loc: loc.clone(),
                });
                let dr_pass = def_rslot.clone();
                self.lower_k(
                    body,
                    env,
                    st_in,
                    dr_pass,
                    Box::new(move |ctx, bval, mut st_after| {
                        let top = st_after.cleanups.pop();
                        let clean_ce = match top {
                            Some(cl) => ctx.run_cleanups(&[cl], &st_after.live_vars, loc.clone())?,
                            None => empty_begin(loc.clone()),
                        };
                        let res_cty = expr_result_core_ty(&ty)?;
                        if res_cty == CoreType::Void {
                            let cont = k(ctx, empty_begin(loc.clone()), st_after)?;
                            Ok(c_seq(vec![bval, clean_ce, cont], loc))
                        } else if let Some(rs) = def_rslot {
                            if is_same_ptr_atom(&bval, &rs) {
                                let cont = k(ctx, rs, st_after)?;
                                return Ok(c_seq(vec![clean_ce, cont], loc));
                            }
                            let rt = ctx.fresh_tmp("def_v");
                            let cont = k(ctx, var_atom(&rt, res_cty), st_after)?;
                            Ok(CoreExpr::Let {
                                name: rt,
                                ty: res_cty,
                                rhs: Box::new(bval),
                                body: Box::new(c_seq(vec![clean_ce, cont], loc.clone())),
                                loc,
                            })
                        } else {
                            let rt = ctx.fresh_tmp("def_v");
                            let cont = k(ctx, var_atom(&rt, res_cty), st_after)?;
                            Ok(CoreExpr::Let {
                                name: rt,
                                ty: res_cty,
                                rhs: Box::new(bval),
                                body: Box::new(c_seq(vec![clean_ce, cont], loc.clone())),
                                loc,
                            })
                        }
                    }),
                )
            }
            ExprKind::Assert(pred) => {
                let mut st1 = state;
                st1.facts = Self::extract_ip_facts(pred, env, &st1.facts, true);
                if !self.should_check(&loc) {
                    let mut flat = Vec::new();
                    flatten_ip_and(pred, &mut flat);
                    let assumes = self.lower_assume_conjuncts(&flat, env, &loc);
                    let cont = k(self, empty_begin(loc.clone()), st1)?;
                    if assumes.is_empty() {
                        Ok(cont)
                    } else {
                        let mut seq = assumes;
                        seq.push(cont);
                        Ok(c_seq(seq, loc))
                    }
                } else {
                    let strict_and = self.is_trapped_loc(&loc);
                    match self.lower_ip(pred, env, &loc, strict_and) {
                        None => {
                            if self.is_trapped_loc(&loc) {
                                Ok(CoreExpr::Trap {
                                    msg: "unproved assertion (--unknown=trap)".to_string(),
                                    loc,
                                })
                            } else {
                                k(self, empty_begin(loc), st1)
                            }
                        }
                        Some(p_ce) => {
                            let chk = CoreExpr::If {
                                cond: Box::new(p_ce),
                                then_br: Box::new(empty_begin(loc.clone())),
                                else_br: Box::new(CoreExpr::Trap {
                                    msg: "assertion failed".to_string(),
                                    loc: loc.clone(),
                                }),
                                tys: Vec::new(),
                                loc: loc.clone(),
                            };
                            let cont = k(self, empty_begin(loc.clone()), st1)?;
                            Ok(c_seq(vec![chk, cont], loc))
                        }
                    }
                }
            }
            ExprKind::Unsafe(inner) => self.lower_k(inner, env, state, return_slot, k),
            ExprKind::WithArena { region, body } => {
                let ty = e.ty_ref().clone();
                let ar_rslot = if ty.is_aggregate() { return_slot } else { None };
                self.need_rt("bedrock_arena_create");
                self.need_rt("bedrock_arena_destroy");
                let aname = self.fresh_tmp(region);
                let aty = Type::Arena(region.clone());
                self.record_var_meta(&aname, &aty, false);
                let mut env2 = env.clone();
                env2.insert(
                    region.clone(),
                    VarInfo {
                        core_name: aname.clone(),
                        mode: Mode::Owned,
                        ty: aty,
                        in_slot: false,
                        core_ty: CoreType::Ptr,
                    },
                );
                let mut st_in = state;
                st_in.cleanups.push(Cleanup::ArenaDestroy {
                    arena_core_name: aname.clone(),
                    loc: loc.clone(),
                });
                let aname_cl = aname.clone();
                let ar_pass = ar_rslot.clone();
                let loc_cl = loc.clone();
                let inner = self.lower_k(
                    body,
                    &env2,
                    st_in,
                    ar_pass,
                    Box::new(move |ctx, bval, mut st_after| {
                        st_after.cleanups.pop();
                        let clean_ce = CoreExpr::CallC {
                            fn_name: "bedrock_arena_destroy".to_string(),
                            args: vec![var_atom(&aname_cl, CoreType::Ptr)],
                            ret_type: CoreType::Void,
                            loc: loc_cl.clone(),
                        };
                        let res_cty = expr_result_core_ty(&ty)?;
                        if res_cty == CoreType::Void {
                            let cont = k(ctx, empty_begin(loc_cl.clone()), st_after)?;
                            Ok(c_seq(vec![bval, clean_ce, cont], loc_cl))
                        } else if let Some(rs) = ar_rslot {
                            if is_same_ptr_atom(&bval, &rs) {
                                let cont = k(ctx, rs, st_after)?;
                                return Ok(c_seq(vec![clean_ce, cont], loc_cl));
                            }
                            let rt = ctx.fresh_tmp("ar_v");
                            let cont = k(ctx, var_atom(&rt, res_cty), st_after)?;
                            Ok(CoreExpr::Let {
                                name: rt,
                                ty: res_cty,
                                rhs: Box::new(bval),
                                body: Box::new(c_seq(vec![clean_ce, cont], loc_cl.clone())),
                                loc: loc_cl,
                            })
                        } else {
                            let rt = ctx.fresh_tmp("ar_v");
                            let cont = k(ctx, var_atom(&rt, res_cty), st_after)?;
                            Ok(CoreExpr::Let {
                                name: rt,
                                ty: res_cty,
                                rhs: Box::new(bval),
                                body: Box::new(c_seq(vec![clean_ce, cont], loc_cl.clone())),
                                loc: loc_cl,
                            })
                        }
                    }),
                )?;
                Ok(CoreExpr::Let {
                    name: aname,
                    ty: CoreType::Ptr,
                    rhs: Box::new(CoreExpr::CallC {
                        fn_name: "bedrock_arena_create".to_string(),
                        args: Vec::new(),
                        ret_type: CoreType::Ptr,
                        loc: loc.clone(),
                    }),
                    body: Box::new(inner),
                    loc,
                })
            }
            ExprKind::WithEpoch(body) => {
                let ty = e.ty_ref().clone();
                let ep_rslot = if ty.is_aggregate() { return_slot } else { None };
                self.need_rt("bedrock_epoch_enter");
                self.need_rt("bedrock_epoch_exit");
                let mut st_in = state;
                st_in.cleanups.push(Cleanup::EpochExit { loc: loc.clone() });
                let ep_pass = ep_rslot.clone();
                let loc_cl = loc.clone();
                let inner = self.lower_k(
                    body,
                    env,
                    st_in,
                    ep_pass,
                    Box::new(move |ctx, bval, mut st_after| {
                        st_after.cleanups.pop();
                        let clean_ce = CoreExpr::CallC {
                            fn_name: "bedrock_epoch_exit".to_string(),
                            args: Vec::new(),
                            ret_type: CoreType::Void,
                            loc: loc_cl.clone(),
                        };
                        let res_cty = expr_result_core_ty(&ty)?;
                        if res_cty == CoreType::Void {
                            let cont = k(ctx, empty_begin(loc_cl.clone()), st_after)?;
                            Ok(c_seq(vec![bval, clean_ce, cont], loc_cl))
                        } else if let Some(rs) = ep_rslot {
                            if is_same_ptr_atom(&bval, &rs) {
                                let cont = k(ctx, rs, st_after)?;
                                return Ok(c_seq(vec![clean_ce, cont], loc_cl));
                            }
                            let rt = ctx.fresh_tmp("ep_v");
                            let cont = k(ctx, var_atom(&rt, res_cty), st_after)?;
                            Ok(CoreExpr::Let {
                                name: rt,
                                ty: res_cty,
                                rhs: Box::new(bval),
                                body: Box::new(c_seq(vec![clean_ce, cont], loc_cl.clone())),
                                loc: loc_cl,
                            })
                        } else {
                            let rt = ctx.fresh_tmp("ep_v");
                            let cont = k(ctx, var_atom(&rt, res_cty), st_after)?;
                            Ok(CoreExpr::Let {
                                name: rt,
                                ty: res_cty,
                                rhs: Box::new(bval),
                                body: Box::new(c_seq(vec![clean_ce, cont], loc_cl.clone())),
                                loc: loc_cl,
                            })
                        }
                    }),
                )?;
                Ok(c_seq(
                    vec![
                        CoreExpr::CallC {
                            fn_name: "bedrock_epoch_enter".to_string(),
                            args: Vec::new(),
                            ret_type: CoreType::Void,
                            loc: loc.clone(),
                        },
                        inner,
                    ],
                    loc,
                ))
            }
            ExprKind::ActorSpawn { actor_ref, inits } => {
                self.need_rt("bedrock_alloc_uninit");
                self.need_rt("bedrock_actor_init");
                let decl = self.layout().resolve_struct(actor_ref)?;
                let sinfo = self.layout().struct_layout(actor_ref, &[])?;
                let sz = self.actor_hdr_offset(actor_ref)? + ACTOR_HDR_BYTES;
                let al = sinfo.align.max(8);
                let mut field_specs = Vec::with_capacity(decl.fields.len());
                for f in &decl.fields {
                    let fty = sinfo.field_types[&f.name].clone();
                    let foff = sinfo.field_offsets[&f.name];
                    let fal = self.layout().type_align(&fty)?.max(1);
                    field_specs.push((fty, foff, fal));
                }
                let aref_cl = actor_ref.clone();
                self.lower_list_k(
                    inits,
                    env,
                    state,
                    Box::new(move |ctx, ivals, st1| {
                        let ap = ctx.fresh_tmp("actor");
                        let ap_atom = var_atom(&ap, CoreType::Ptr);
                        let mut exprs = Vec::with_capacity(ivals.len() + 2);
                        for ((fty, foff, fal), fv) in field_specs.iter().zip(ivals.into_iter()) {
                            if matches!(fty, Type::Unit | Type::Never) {
                                continue;
                            }
                            let faddr = inbounds_off(ap_atom.clone(), *foff, loc.clone());
                            if fty.is_aggregate() {
                                let fsz = ctx.layout().type_size(fty)?;
                                if fsz > 0 {
                                    exprs.push(CoreExpr::Memcpy {
                                        dst: Box::new(faddr),
                                        src: Box::new(fv),
                                        nbytes: Box::new(int_atom(fsz as i128, CoreType::I64)),
                                        align: *fal,
                                        loc: loc.clone(),
                                    });
                                }
                            } else {
                                let cty = type_to_core_scalar(fty)?;
                                exprs.push(CoreExpr::Store {
                                    ty: cty,
                                    addr: Box::new(faddr),
                                    val: Box::new(fv),
                                    align: *fal,
                                    loc: loc.clone(),
                                });
                            }
                        }
                        let hv = ctx.fresh_tmp("act_hdr");
                        let hdr_addr = ctx.actor_hdr_addr(&ap_atom, &aref_cl, loc.clone())?;
                        exprs.push(CoreExpr::Let {
                            name: hv.clone(),
                            ty: CoreType::Ptr,
                            rhs: Box::new(hdr_addr),
                            body: Box::new(CoreExpr::CallC {
                                fn_name: "bedrock_actor_init".to_string(),
                                args: vec![var_atom(&hv, CoreType::Ptr), ap_atom.clone()],
                                ret_type: CoreType::Void,
                                loc: loc.clone(),
                            }),
                            loc: loc.clone(),
                        });
                        exprs.push(k(ctx, ap_atom, st1)?);
                        Ok(CoreExpr::Let {
                            name: ap,
                            ty: CoreType::Ptr,
                            rhs: Box::new(CoreExpr::CallC {
                                fn_name: "bedrock_alloc_uninit".to_string(),
                                args: vec![
                                    int_atom(sz as i128, CoreType::I64),
                                    int_atom(al as i128, CoreType::I64),
                                ],
                                ret_type: CoreType::Ptr,
                                loc: loc.clone(),
                            }),
                            body: Box::new(c_seq(exprs, loc.clone())),
                            loc,
                        })
                    }),
                )
            }
            ExprKind::ActorSend { actor, msg, args } => {
                let Type::Actor(aref) = actor.ty_ref() else {
                    return Err(format!(
                        "bedrock [lower]: {}: actor-send on non-actor: {}",
                        loc,
                        actor.ty_ref()
                    ));
                };
                let aref_cl = aref.clone();
                let (hname, cabi) = self.actor_handler_abi(aref, msg, &loc)?;
                let mparams = cabi.k_params[1..].to_vec();
                let (offs, env_sz, env_al) = self.msg_env_layout(&mparams)?;
                let dname = self.get_or_make_deliver(&hname, &cabi, &loc)?;
                self.need_rt("bedrock_actor_msg_new");
                self.need_rt("bedrock_actor_post");
                let env_cl = env.clone();
                self.lower_actor_ptr_k(
                    actor,
                    env,
                    state,
                    loc.clone(),
                    Box::new(move |ctx, ap_atom, st1| {
                        let outer_cls = st1.cleanups.clone();
                        let mparams_cl = mparams.clone();
                        ctx.lower_call_args_k(
                            mparams,
                            args,
                            &env_cl,
                            st1,
                            loc.clone(),
                            false,
                            Box::new(move |ctx2, margs, st2, btemps| {
                                let mut st_after = st2;
                                st_after.cleanups = outer_cls;
                                let drop_ce = if btemps.is_empty() {
                                    empty_begin(loc.clone())
                                } else {
                                    ctx2.run_cleanups(&btemps, &st_after.live_vars, loc.clone())?
                                };
                                let ev = ctx2.fresh_tmp("msg_env");
                                let env_atom = var_atom(&ev, CoreType::Ptr);
                                let hv = ctx2.fresh_tmp("act_hdr");
                                let mut exprs = Vec::with_capacity(margs.len() + 3);
                                for ((p, o_opt), ma) in mparams_cl
                                    .iter()
                                    .zip(offs.iter())
                                    .zip(margs.into_iter())
                                {
                                    let Some(o) = *o_opt else {
                                        continue;
                                    };
                                    let pty = &p.ty;
                                    let pal = ctx2.layout().type_align(pty)?.max(1);
                                    let addr = inbounds_off(env_atom.clone(), o, loc.clone());
                                    if pty.is_aggregate() {
                                        let psz = ctx2.layout().type_size(pty)?;
                                        if psz > 0 {
                                            exprs.push(CoreExpr::Memcpy {
                                                dst: Box::new(addr),
                                                src: Box::new(ma),
                                                nbytes: Box::new(int_atom(
                                                    psz as i128,
                                                    CoreType::I64,
                                                )),
                                                align: pal,
                                                loc: loc.clone(),
                                            });
                                        }
                                    } else {
                                        let cty = type_to_core_scalar(pty)?;
                                        exprs.push(CoreExpr::Store {
                                            ty: cty,
                                            addr: Box::new(addr),
                                            val: Box::new(ma),
                                            align: pal,
                                            loc: loc.clone(),
                                        });
                                    }
                                }
                                let hdr_addr =
                                    ctx2.actor_hdr_addr(&ap_atom, &aref_cl, loc.clone())?;
                                exprs.push(CoreExpr::Let {
                                    name: hv.clone(),
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(hdr_addr),
                                    body: Box::new(CoreExpr::CallC {
                                        fn_name: "bedrock_actor_post".to_string(),
                                        args: vec![
                                            var_atom(&hv, CoreType::Ptr),
                                            CoreExpr::Atom(CoreAtom::FnPtr(dname)),
                                            env_atom,
                                        ],
                                        ret_type: CoreType::Void,
                                        loc: loc.clone(),
                                    }),
                                    loc: loc.clone(),
                                });
                                exprs.push(drop_ce);
                                exprs.push(k(ctx2, empty_begin(loc.clone()), st_after)?);
                                Ok(CoreExpr::Let {
                                    name: ev,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(CoreExpr::CallC {
                                        fn_name: "bedrock_actor_msg_new".to_string(),
                                        args: vec![
                                            int_atom(env_sz as i128, CoreType::I64),
                                            int_atom(env_al as i128, CoreType::I64),
                                        ],
                                        ret_type: CoreType::Ptr,
                                        loc: loc.clone(),
                                    }),
                                    body: Box::new(c_seq(exprs, loc.clone())),
                                    loc,
                                })
                            }),
                        )
                    }),
                )
            }
            ExprKind::ActorAsk { actor, msg, args } => {
                let Type::Actor(aref) = actor.ty_ref() else {
                    return Err(format!(
                        "bedrock [lower]: {}: actor-ask on non-actor: {}",
                        loc,
                        actor.ty_ref()
                    ));
                };
                let aref_cl = aref.clone();
                let (hname, cabi) = self.actor_handler_abi(aref, msg, &loc)?;
                self.need_rt("bedrock_actor_enter");
                self.need_rt("bedrock_actor_exit");
                let env_cl = env.clone();
                self.lower_actor_ptr_k(
                    actor,
                    env,
                    state,
                    loc.clone(),
                    Box::new(move |ctx, ap_atom, st1| {
                        let outer_cls = st1.cleanups.clone();
                        let mparams = cabi.k_params[1..].to_vec();
                        ctx.lower_call_args_k(
                            mparams,
                            args,
                            &env_cl,
                            st1,
                            loc.clone(),
                            false,
                            Box::new(move |ctx2, margs, st2, btemps| {
                                let mut st_after = st2;
                                st_after.cleanups = outer_cls;
                                let drop_ce = if btemps.is_empty() {
                                    empty_begin(loc.clone())
                                } else {
                                    ctx2.run_cleanups(&btemps, &st_after.live_vars, loc.clone())?
                                };
                                let hv = ctx2.fresh_tmp("act_hdr");
                                let hdr_atom = var_atom(&hv, CoreType::Ptr);
                                let enter_ce = CoreExpr::CallC {
                                    fn_name: "bedrock_actor_enter".to_string(),
                                    args: vec![hdr_atom.clone()],
                                    ret_type: CoreType::Void,
                                    loc: loc.clone(),
                                };
                                let exit_ce = CoreExpr::CallC {
                                    fn_name: "bedrock_actor_exit".to_string(),
                                    args: vec![hdr_atom],
                                    ret_type: CoreType::Void,
                                    loc: loc.clone(),
                                };
                                let mut full_args = vec![ap_atom.clone()];
                                full_args.extend(margs);
                                let finish = |ctx3: &mut LowerCtx<'a>,
                                              sret_slot: Option<CoreExpr>,
                                              call_args: Vec<CoreExpr>|
                                 -> Result<CoreExpr, String> {
                                    let call_ce = CoreExpr::Call {
                                        fn_name: hname,
                                        args: call_args,
                                        ret_types: cabi.ret_types.clone(),
                                        loc: loc.clone(),
                                    };
                                    if matches!(cabi.ret_type, Type::Never) {
                                        Ok(c_seq(
                                            vec![
                                                enter_ce,
                                                call_ce,
                                                exit_ce,
                                                drop_ce,
                                                CoreExpr::Trap {
                                                    msg: "unreachable return from Never actor handler"
                                                        .to_string(),
                                                    loc: loc.clone(),
                                                },
                                            ],
                                            loc.clone(),
                                        ))
                                    } else if cabi.sret {
                                        let cont = k(ctx3, sret_slot.unwrap(), st_after)?;
                                        Ok(c_seq(
                                            vec![enter_ce, call_ce, exit_ce, drop_ce, cont],
                                            loc.clone(),
                                        ))
                                    } else if cabi.ret_types.is_empty() {
                                        let cont =
                                            k(ctx3, empty_begin(loc.clone()), st_after)?;
                                        Ok(c_seq(
                                            vec![enter_ce, call_ce, exit_ce, drop_ce, cont],
                                            loc.clone(),
                                        ))
                                    } else {
                                        let rty = cabi.ret_types[0];
                                        let r = ctx3.fresh_tmp("ares");
                                        let cont = k(ctx3, var_atom(&r, rty), st_after)?;
                                        Ok(c_seq(
                                            vec![
                                                enter_ce,
                                                CoreExpr::Let {
                                                    name: r,
                                                    ty: rty,
                                                    rhs: Box::new(call_ce),
                                                    body: Box::new(c_seq(
                                                        vec![exit_ce, drop_ce, cont],
                                                        loc.clone(),
                                                    )),
                                                    loc: loc.clone(),
                                                },
                                            ],
                                            loc.clone(),
                                        ))
                                    }
                                };
                                let hdr_addr =
                                    ctx2.actor_hdr_addr(&ap_atom, &aref_cl, loc.clone())?;
                                let inner = if cabi.sret {
                                    if let Some(rs) = return_slot {
                                        full_args.push(rs.clone());
                                        finish(ctx2, Some(rs), full_args)?
                                    } else {
                                        let sz =
                                            ctx2.layout().type_size(&cabi.ret_type)?.max(1);
                                        let al =
                                            ctx2.layout().type_align(&cabi.ret_type)?.max(1);
                                        let sl = ctx2.fresh_tmp("asret");
                                        let sl_atom = var_atom(&sl, CoreType::Ptr);
                                        full_args.push(sl_atom.clone());
                                        let b = finish(ctx2, Some(sl_atom), full_args)?;
                                        CoreExpr::Let {
                                            name: sl,
                                            ty: CoreType::Ptr,
                                            rhs: Box::new(CoreExpr::StackSlot {
                                                size: sz,
                                                align: al,
                                                loc: loc.clone(),
                                            }),
                                            body: Box::new(b),
                                            loc: loc.clone(),
                                        }
                                    }
                                } else {
                                    finish(ctx2, None, full_args)?
                                };
                                Ok(CoreExpr::Let {
                                    name: hv,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(hdr_addr),
                                    body: Box::new(inner),
                                    loc,
                                })
                            }),
                        )
                    }),
                )
            }
            ExprKind::Lambda { .. } => Err(format!(
                "bedrock [lower]: {}: unspecialized lambda reached Core IR lowering in `{}`",
                loc, self.cur_fn_name
            )),
        }
    }
}


// ============================================================================
// Primitive Operations Lowering (`lower_prim_k`)
// ============================================================================

impl<'a> LowerCtx<'a> {
    fn lower_and_k(
        &mut self,
        idx: usize,
        args: &'a [Expr],
        env: &VarEnv,
        state: LState<'a>,
        loc: Loc,
        k: Cont<'a>,
    ) -> Result<CoreExpr, String> {
        if args.is_empty() {
            return k(self, int_atom(1, CoreType::I1), state);
        }
        if idx + 1 >= args.len() {
            return self.lower_k(&args[idx], env, state, None, k);
        }
        let cond = &args[idx];
        let env_cl = env.clone();
        self.lower_k(
            cond,
            env,
            state,
            None,
            Box::new(move |ctx, cval, st1| {
                let base_facts = st1.facts.clone();
                let then_facts = Self::extract_expr_facts(cond, true, &env_cl, &base_facts);
                let else_facts = Self::extract_expr_facts(cond, false, &env_cl, &base_facts);
                let mut then_st = st1.clone();
                then_st.facts = then_facts;
                let t_exited = Rc::new(Cell::new(true));
                let t_live = Rc::new(RefCell::new(st1.live_vars.clone()));
                let te_c = t_exited.clone();
                let tl_c = t_live.clone();
                let t_ce = ctx.lower_and_k(
                    idx + 1,
                    args,
                    &env_cl,
                    then_st,
                    loc.clone(),
                    Box::new(move |_ctx2, v, st_end| {
                        te_c.set(false);
                        *tl_c.borrow_mut() = st_end.live_vars;
                        Ok(v)
                    }),
                )?;
                let f_ce = int_atom(0, CoreType::I1);
                if t_exited.get() {
                    let mut st_join = st1;
                    st_join.facts = else_facts;
                    let r = ctx.fresh_tmp("and_res");
                    let cont = k(ctx, var_atom(&r, CoreType::I1), st_join)?;
                    Ok(CoreExpr::Let {
                        name: r,
                        ty: CoreType::I1,
                        rhs: Box::new(CoreExpr::If {
                            cond: Box::new(cval),
                            then_br: Box::new(t_ce),
                            else_br: Box::new(f_ce),
                            tys: vec![CoreType::I1],
                            loc: loc.clone(),
                        }),
                        body: Box::new(cont),
                        loc,
                    })
                } else {
                    let tl = t_live.borrow().clone();
                    let fl = st1.live_vars.clone();
                    let common: BTreeSet<String> = tl.intersection(&fl).cloned().collect();
                    let t_drops: BTreeSet<String> = tl.difference(&common).cloned().collect();
                    let f_drops: BTreeSet<String> = fl.difference(&common).cloned().collect();
                    let t_final = ctx.append_branch_drops(
                        t_ce,
                        CoreType::I1,
                        &t_drops,
                        loc.clone(),
                    )?;
                    let f_final = ctx.append_branch_drops(
                        f_ce,
                        CoreType::I1,
                        &f_drops,
                        loc.clone(),
                    )?;
                    let mut st_join = st1;
                    st_join.live_vars = common;
                    st_join.facts = base_facts;
                    let r = ctx.fresh_tmp("and_res");
                    let cont = k(ctx, var_atom(&r, CoreType::I1), st_join)?;
                    Ok(CoreExpr::Let {
                        name: r,
                        ty: CoreType::I1,
                        rhs: Box::new(CoreExpr::If {
                            cond: Box::new(cval),
                            then_br: Box::new(t_final),
                            else_br: Box::new(f_final),
                            tys: vec![CoreType::I1],
                            loc: loc.clone(),
                        }),
                        body: Box::new(cont),
                        loc,
                    })
                }
            }),
        )
    }

    fn lower_or_k(
        &mut self,
        idx: usize,
        args: &'a [Expr],
        env: &VarEnv,
        state: LState<'a>,
        loc: Loc,
        k: Cont<'a>,
    ) -> Result<CoreExpr, String> {
        if args.is_empty() {
            return k(self, int_atom(0, CoreType::I1), state);
        }
        if idx + 1 >= args.len() {
            return self.lower_k(&args[idx], env, state, None, k);
        }
        let cond = &args[idx];
        let env_cl = env.clone();
        self.lower_k(
            cond,
            env,
            state,
            None,
            Box::new(move |ctx, cval, st1| {
                let base_facts = st1.facts.clone();
                let then_facts = Self::extract_expr_facts(cond, true, &env_cl, &base_facts);
                let else_facts = Self::extract_expr_facts(cond, false, &env_cl, &base_facts);
                let mut else_st = st1.clone();
                else_st.facts = else_facts;
                let f_exited = Rc::new(Cell::new(true));
                let f_live = Rc::new(RefCell::new(st1.live_vars.clone()));
                let fe_c = f_exited.clone();
                let fl_c = f_live.clone();
                let f_ce = ctx.lower_or_k(
                    idx + 1,
                    args,
                    &env_cl,
                    else_st,
                    loc.clone(),
                    Box::new(move |_ctx2, v, st_end| {
                        fe_c.set(false);
                        *fl_c.borrow_mut() = st_end.live_vars;
                        Ok(v)
                    }),
                )?;
                let t_ce = int_atom(1, CoreType::I1);
                if f_exited.get() {
                    let mut st_join = st1;
                    st_join.facts = then_facts;
                    let r = ctx.fresh_tmp("or_res");
                    let cont = k(ctx, var_atom(&r, CoreType::I1), st_join)?;
                    Ok(CoreExpr::Let {
                        name: r,
                        ty: CoreType::I1,
                        rhs: Box::new(CoreExpr::If {
                            cond: Box::new(cval),
                            then_br: Box::new(t_ce),
                            else_br: Box::new(f_ce),
                            tys: vec![CoreType::I1],
                            loc: loc.clone(),
                        }),
                        body: Box::new(cont),
                        loc,
                    })
                } else {
                    let tl = st1.live_vars.clone();
                    let fl = f_live.borrow().clone();
                    let common: BTreeSet<String> = tl.intersection(&fl).cloned().collect();
                    let t_drops: BTreeSet<String> = tl.difference(&common).cloned().collect();
                    let f_drops: BTreeSet<String> = fl.difference(&common).cloned().collect();
                    let t_final = ctx.append_branch_drops(
                        t_ce,
                        CoreType::I1,
                        &t_drops,
                        loc.clone(),
                    )?;
                    let f_final = ctx.append_branch_drops(
                        f_ce,
                        CoreType::I1,
                        &f_drops,
                        loc.clone(),
                    )?;
                    let mut st_join = st1;
                    st_join.live_vars = common;
                    st_join.facts = base_facts;
                    let r = ctx.fresh_tmp("or_res");
                    let cont = k(ctx, var_atom(&r, CoreType::I1), st_join)?;
                    Ok(CoreExpr::Let {
                        name: r,
                        ty: CoreType::I1,
                        rhs: Box::new(CoreExpr::If {
                            cond: Box::new(cval),
                            then_br: Box::new(t_final),
                            else_br: Box::new(f_final),
                            tys: vec![CoreType::I1],
                            loc: loc.clone(),
                        }),
                        body: Box::new(cont),
                        loc,
                    })
                }
            }),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn lower_prim_k(
        &mut self,
        op: &str,
        type_arg: Option<&Type>,
        order: Option<&str>,
        args: &'a [Expr],
        ty: &Type,
        loc: Loc,
        env: &VarEnv,
        state: LState<'a>,
        return_slot: Option<CoreExpr>,
        k: Cont<'a>,
    ) -> Result<CoreExpr, String> {
        let do_check = self.should_check(&loc);
        match op {
            "and" => self.lower_and_k(0, args, env, state, loc, k),
            "or" => self.lower_or_k(0, args, env, state, loc, k),
            "not" => self.lower_k(
                &args[0],
                env,
                state,
                None,
                Box::new(move |ctx, v, st1| {
                    k(
                        ctx,
                        CoreExpr::BinOp {
                            op: CoreBinOp::Xor,
                            ty: CoreType::I1,
                            lhs: Box::new(v),
                            rhs: Box::new(int_atom(1, CoreType::I1)),
                            loc,
                        },
                        st1,
                    )
                }),
            ),

            // Wrapping integer (or overloaded float) arithmetic
            "+" | "-" | "*" | "bitand" | "bitor" | "bitxor" => {
                if *ty == Type::F64 {
                    let cop = match op {
                        "+" => CoreBinOp::FAdd,
                        "-" => CoreBinOp::FSub,
                        _ => CoreBinOp::FMul,
                    };
                    return self.lower_list_k(
                        args,
                        env,
                        state,
                        Box::new(move |ctx, avs, st1| {
                            k(
                                ctx,
                                CoreExpr::BinOp {
                                    op: cop,
                                    ty: CoreType::F64,
                                    lhs: Box::new(avs[0].clone()),
                                    rhs: Box::new(avs[1].clone()),
                                    loc,
                                },
                                st1,
                            )
                        }),
                    );
                }
                let cty = type_to_core_scalar(ty)?;
                let (unsigned_int, int_w) = match *ty {
                    Type::Int(w, false) => (true, w),
                    _ => (false, 64),
                };
                let facts = &state.facts;
                let imm_core = |ex: &Expr| -> Option<String> {
                    if !unsigned_int {
                        return None;
                    }
                    if let ExprKind::Var {
                        name,
                        top_ref: None,
                    } = &ex.kind
                    {
                        Self::imm_int_var_core(name, env, int_w, false)
                    } else {
                        None
                    }
                };
                let lit_1 = |ex: &Expr| -> bool {
                    unsigned_int
                        && matches!(ex.kind, ExprKind::Int(v) if norm_int_lit(int_w, false, v) == 1)
                };
                let cop = match op {
                    "+" => {
                        let nuw = (lit_1(&args[1])
                            && imm_core(&args[0]).map_or(false, |c| facts.lt_upper.contains(&c)))
                            || (lit_1(&args[0])
                                && imm_core(&args[1])
                                    .map_or(false, |c| facts.lt_upper.contains(&c)));
                        if nuw {
                            CoreBinOp::AddNuw
                        } else {
                            CoreBinOp::Add
                        }
                    }
                    "-" => {
                        let ca = imm_core(&args[0]);
                        let cb = imm_core(&args[1]);
                        let nuw = match (&ca, &cb) {
                            (Some(a), Some(b))
                                if facts.ge_pairs.contains(&(a.clone(), b.clone())) =>
                            {
                                true
                            }
                            (Some(a), _) if lit_1(&args[1]) && facts.nonzero.contains(a) => true,
                            _ => false,
                        };
                        if nuw {
                            CoreBinOp::SubNuw
                        } else {
                            CoreBinOp::Sub
                        }
                    }
                    "*" => CoreBinOp::Mul,
                    "bitand" => CoreBinOp::And,
                    "bitor" => CoreBinOp::Or,
                    _ => CoreBinOp::Xor,
                };
                self.lower_list_k(
                    args,
                    env,
                    state,
                    Box::new(move |ctx, avs, st1| {
                        k(
                            ctx,
                            CoreExpr::BinOp {
                                op: cop,
                                ty: cty,
                                lhs: Box::new(avs[0].clone()),
                                rhs: Box::new(avs[1].clone()),
                                loc,
                            },
                            st1,
                        )
                    }),
                )
            }

            // Checked integer arithmetic (+! -! *!)
            "+!" | "-!" | "*!" => {
                if *ty == Type::F64 {
                    let cop = match op {
                        "+!" => CoreBinOp::FAdd,
                        "-!" => CoreBinOp::FSub,
                        _ => CoreBinOp::FMul,
                    };
                    return self.lower_list_k(
                        args,
                        env,
                        state,
                        Box::new(move |ctx, avs, st1| {
                            k(
                                ctx,
                                CoreExpr::BinOp {
                                    op: cop,
                                    ty: CoreType::F64,
                                    lhs: Box::new(avs[0].clone()),
                                    rhs: Box::new(avs[1].clone()),
                                    loc,
                                },
                                st1,
                            )
                        }),
                    );
                }
                let cty = type_to_core_scalar(ty)?;
                let w = cty.int_bits().unwrap_or(64);
                let signed = matches!(ty, Type::Int(_, true));
                let op_str = op.to_string();
                let (base_op, nowrap_op) = match op {
                    "+!" => (
                        CoreBinOp::Add,
                        if signed {
                            CoreBinOp::AddNsw
                        } else {
                            CoreBinOp::AddNuw
                        },
                    ),
                    "-!" => (
                        CoreBinOp::Sub,
                        if signed {
                            CoreBinOp::SubNsw
                        } else {
                            CoreBinOp::SubNuw
                        },
                    ),
                    _ => (
                        CoreBinOp::Mul,
                        if signed {
                            CoreBinOp::MulNsw
                        } else {
                            CoreBinOp::MulNuw
                        },
                    ),
                };
                self.lower_list_k(
                    args,
                    env,
                    state,
                    Box::new(move |ctx, avs, st1| {
                        let a = avs[0].clone();
                        let b = avs[1].clone();
                        if !do_check {
                            return k(
                                ctx,
                                CoreExpr::BinOp {
                                    op: nowrap_op,
                                    ty: cty,
                                    lhs: Box::new(a),
                                    rhs: Box::new(b),
                                    loc,
                                },
                                st1,
                            );
                        }
                        let res = ctx.fresh_tmp("chk_ar");
                        let rv = var_atom(&res, cty);
                        let ovf_cond = match op_str.as_str() {
                            "+!" => {
                                if signed {
                                    CoreExpr::BinOp {
                                        op: CoreBinOp::SLt,
                                        ty: cty,
                                        lhs: Box::new(CoreExpr::BinOp {
                                            op: CoreBinOp::And,
                                            ty: cty,
                                            lhs: Box::new(CoreExpr::BinOp {
                                                op: CoreBinOp::Xor,
                                                ty: cty,
                                                lhs: Box::new(a.clone()),
                                                rhs: Box::new(rv.clone()),
                                                loc: loc.clone(),
                                            }),
                                            rhs: Box::new(CoreExpr::BinOp {
                                                op: CoreBinOp::Xor,
                                                ty: cty,
                                                lhs: Box::new(b.clone()),
                                                rhs: Box::new(rv.clone()),
                                                loc: loc.clone(),
                                            }),
                                            loc: loc.clone(),
                                        }),
                                        rhs: Box::new(int_atom(0, cty)),
                                        loc: loc.clone(),
                                    }
                                } else {
                                    CoreExpr::BinOp {
                                        op: CoreBinOp::ULt,
                                        ty: cty,
                                        lhs: Box::new(rv.clone()),
                                        rhs: Box::new(a.clone()),
                                        loc: loc.clone(),
                                    }
                                }
                            }
                            "-!" => {
                                if signed {
                                    CoreExpr::BinOp {
                                        op: CoreBinOp::SLt,
                                        ty: cty,
                                        lhs: Box::new(CoreExpr::BinOp {
                                            op: CoreBinOp::And,
                                            ty: cty,
                                            lhs: Box::new(CoreExpr::BinOp {
                                                op: CoreBinOp::Xor,
                                                ty: cty,
                                                lhs: Box::new(a.clone()),
                                                rhs: Box::new(b.clone()),
                                                loc: loc.clone(),
                                            }),
                                            rhs: Box::new(CoreExpr::BinOp {
                                                op: CoreBinOp::Xor,
                                                ty: cty,
                                                lhs: Box::new(a.clone()),
                                                rhs: Box::new(rv.clone()),
                                                loc: loc.clone(),
                                            }),
                                            loc: loc.clone(),
                                        }),
                                        rhs: Box::new(int_atom(0, cty)),
                                        loc: loc.clone(),
                                    }
                                } else {
                                    CoreExpr::BinOp {
                                        op: CoreBinOp::ULt,
                                        ty: cty,
                                        lhs: Box::new(a.clone()),
                                        rhs: Box::new(b.clone()),
                                        loc: loc.clone(),
                                    }
                                }
                            }
                            _ => {
                                if signed {
                                    CoreExpr::If {
                                        cond: Box::new(CoreExpr::BinOp {
                                            op: CoreBinOp::Eq,
                                            ty: cty,
                                            lhs: Box::new(b.clone()),
                                            rhs: Box::new(int_atom(0, cty)),
                                            loc: loc.clone(),
                                        }),
                                        then_br: Box::new(int_atom(0, CoreType::I1)),
                                        else_br: Box::new(CoreExpr::If {
                                            cond: Box::new(CoreExpr::If {
                                                cond: Box::new(CoreExpr::BinOp {
                                                    op: CoreBinOp::Eq,
                                                    ty: cty,
                                                    lhs: Box::new(a.clone()),
                                                    rhs: Box::new(int_atom(
                                                        signed_min_int(w),
                                                        cty,
                                                    )),
                                                    loc: loc.clone(),
                                                }),
                                                then_br: Box::new(CoreExpr::BinOp {
                                                    op: CoreBinOp::Eq,
                                                    ty: cty,
                                                    lhs: Box::new(b.clone()),
                                                    rhs: Box::new(int_atom(
                                                        all_ones_int(w),
                                                        cty,
                                                    )),
                                                    loc: loc.clone(),
                                                }),
                                                else_br: Box::new(int_atom(0, CoreType::I1)),
                                                tys: vec![CoreType::I1],
                                                loc: loc.clone(),
                                            }),
                                            then_br: Box::new(int_atom(1, CoreType::I1)),
                                            else_br: Box::new(CoreExpr::BinOp {
                                                op: CoreBinOp::Ne,
                                                ty: cty,
                                                lhs: Box::new(CoreExpr::BinOp {
                                                    op: CoreBinOp::SDiv,
                                                    ty: cty,
                                                    lhs: Box::new(rv.clone()),
                                                    rhs: Box::new(b.clone()),
                                                    loc: loc.clone(),
                                                }),
                                                rhs: Box::new(a.clone()),
                                                loc: loc.clone(),
                                            }),
                                            tys: vec![CoreType::I1],
                                            loc: loc.clone(),
                                        }),
                                        tys: vec![CoreType::I1],
                                        loc: loc.clone(),
                                    }
                                } else {
                                    CoreExpr::If {
                                        cond: Box::new(CoreExpr::BinOp {
                                            op: CoreBinOp::Eq,
                                            ty: cty,
                                            lhs: Box::new(b.clone()),
                                            rhs: Box::new(int_atom(0, cty)),
                                            loc: loc.clone(),
                                        }),
                                        then_br: Box::new(int_atom(0, CoreType::I1)),
                                        else_br: Box::new(CoreExpr::BinOp {
                                            op: CoreBinOp::Ne,
                                            ty: cty,
                                            lhs: Box::new(CoreExpr::BinOp {
                                                op: CoreBinOp::UDiv,
                                                ty: cty,
                                                lhs: Box::new(rv.clone()),
                                                rhs: Box::new(b.clone()),
                                                loc: loc.clone(),
                                            }),
                                            rhs: Box::new(a.clone()),
                                            loc: loc.clone(),
                                        }),
                                        tys: vec![CoreType::I1],
                                        loc: loc.clone(),
                                    }
                                }
                            }
                        };
                        let cont = k(ctx, rv, st1)?;
                        Ok(CoreExpr::Let {
                            name: res,
                            ty: cty,
                            rhs: Box::new(CoreExpr::BinOp {
                                op: base_op,
                                ty: cty,
                                lhs: Box::new(a),
                                rhs: Box::new(b),
                                loc: loc.clone(),
                            }),
                            body: Box::new(c_seq(
                                vec![
                                    CoreExpr::If {
                                        cond: Box::new(ovf_cond),
                                        then_br: Box::new(CoreExpr::Trap {
                                            msg: format!(
                                                "checked arithmetic overflow ({})",
                                                op_str
                                            ),
                                            loc: loc.clone(),
                                        }),
                                        else_br: Box::new(empty_begin(loc.clone())),
                                        tys: Vec::new(),
                                        loc: loc.clone(),
                                    },
                                    cont,
                                ],
                                loc.clone(),
                            )),
                            loc,
                        })
                    }),
                )
            }

            // Division & remainder
            "/" | "rem" => {
                if *ty == Type::F64 && op == "/" {
                    return self.lower_list_k(
                        args,
                        env,
                        state,
                        Box::new(move |ctx, avs, st1| {
                            k(
                                ctx,
                                CoreExpr::BinOp {
                                    op: CoreBinOp::FDiv,
                                    ty: CoreType::F64,
                                    lhs: Box::new(avs[0].clone()),
                                    rhs: Box::new(avs[1].clone()),
                                    loc,
                                },
                                st1,
                            )
                        }),
                    );
                }
                let cty = type_to_core_scalar(ty)?;
                let w = cty.int_bits().unwrap_or(64);
                let signed = matches!(ty, Type::Int(_, true));
                let cop = match (op, signed) {
                    ("/", true) => CoreBinOp::SDiv,
                    ("/", false) => CoreBinOp::UDiv,
                    (_, true) => CoreBinOp::SRem,
                    (_, false) => CoreBinOp::URem,
                };
                self.lower_list_k(
                    args,
                    env,
                    state,
                    Box::new(move |ctx, avs, st1| {
                        let a = avs[0].clone();
                        let b = avs[1].clone();
                        let op_ce = k(
                            ctx,
                            CoreExpr::BinOp {
                                op: cop,
                                ty: cty,
                                lhs: Box::new(a.clone()),
                                rhs: Box::new(b.clone()),
                                loc: loc.clone(),
                            },
                            st1,
                        )?;
                        if !do_check {
                            return Ok(op_ce);
                        }
                        let zero_chk = CoreExpr::BinOp {
                            op: CoreBinOp::Eq,
                            ty: cty,
                            lhs: Box::new(b.clone()),
                            rhs: Box::new(int_atom(0, cty)),
                            loc: loc.clone(),
                        };
                        let fault_cond = if signed {
                            CoreExpr::If {
                                cond: Box::new(zero_chk),
                                then_br: Box::new(int_atom(1, CoreType::I1)),
                                else_br: Box::new(CoreExpr::If {
                                    cond: Box::new(CoreExpr::BinOp {
                                        op: CoreBinOp::Eq,
                                        ty: cty,
                                        lhs: Box::new(a),
                                        rhs: Box::new(int_atom(signed_min_int(w), cty)),
                                        loc: loc.clone(),
                                    }),
                                    then_br: Box::new(CoreExpr::BinOp {
                                        op: CoreBinOp::Eq,
                                        ty: cty,
                                        lhs: Box::new(b),
                                        rhs: Box::new(int_atom(all_ones_int(w), cty)),
                                        loc: loc.clone(),
                                    }),
                                    else_br: Box::new(int_atom(0, CoreType::I1)),
                                    tys: vec![CoreType::I1],
                                    loc: loc.clone(),
                                }),
                                tys: vec![CoreType::I1],
                                loc: loc.clone(),
                            }
                        } else {
                            zero_chk
                        };
                        Ok(guard_if_trap(
                            fault_cond,
                            "division/remainder fault",
                            op_ce,
                            loc,
                        ))
                    }),
                )
            }

            "neg" => {
                if *ty == Type::F64 {
                    return self.lower_k(
                        &args[0],
                        env,
                        state,
                        None,
                        Box::new(move |ctx, v, st1| {
                            k(
                                ctx,
                                CoreExpr::UnOp {
                                    op: CoreUnOp::FNeg,
                                    from_ty: CoreType::F64,
                                    to_ty: CoreType::F64,
                                    arg: Box::new(v),
                                    loc,
                                },
                                st1,
                            )
                        }),
                    );
                }
                let cty = type_to_core_scalar(ty)?;
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, v, st1| {
                        k(
                            ctx,
                            CoreExpr::BinOp {
                                op: CoreBinOp::Sub,
                                ty: cty,
                                lhs: Box::new(int_atom(0, cty)),
                                rhs: Box::new(v),
                                loc,
                            },
                            st1,
                        )
                    }),
                )
            }

            "bitnot" => {
                let cty = type_to_core_scalar(ty)?;
                let w = cty.int_bits().unwrap_or(64);
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, v, st1| {
                        k(
                            ctx,
                            CoreExpr::BinOp {
                                op: CoreBinOp::Xor,
                                ty: cty,
                                lhs: Box::new(v),
                                rhs: Box::new(int_atom(all_ones_int(w), cty)),
                                loc,
                            },
                            st1,
                        )
                    }),
                )
            }

            "ctz" | "clz" | "popcnt" => {
                let cty = type_to_core_scalar(ty)?;
                let arg0 = &args[0];
                let nz = matches!(op, "ctz" | "clz")
                    && match (ty, &arg0.kind) {
                        (
                            Type::Int(w, s),
                            ExprKind::Var {
                                name,
                                top_ref: None,
                            },
                        ) => Self::imm_int_var_core(name, env, *w, *s)
                            .map_or(false, |c| state.facts.nonzero.contains(&c)),
                        _ => false,
                    };
                let cop = match (op, nz) {
                    ("ctz", true) => CoreUnOp::CtzNz,
                    ("ctz", false) => CoreUnOp::Ctz,
                    ("clz", true) => CoreUnOp::ClzNz,
                    ("clz", false) => CoreUnOp::Clz,
                    _ => CoreUnOp::Popcnt,
                };
                self.lower_k(
                    arg0,
                    env,
                    state,
                    None,
                    Box::new(move |ctx, v, st1| {
                        k(
                            ctx,
                            CoreExpr::UnOp {
                                op: cop,
                                from_ty: cty,
                                to_ty: cty,
                                arg: Box::new(v),
                                loc,
                            },
                            st1,
                        )
                    }),
                )
            }

            "bswap" => {
                let cty = type_to_core_scalar(ty)?;
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, v, st1| {
                        let res = if cty == CoreType::I8 {
                            v
                        } else {
                            CoreExpr::UnOp {
                                op: CoreUnOp::Bswap,
                                from_ty: cty,
                                to_ty: cty,
                                arg: Box::new(v),
                                loc,
                            }
                        };
                        k(ctx, res, st1)
                    }),
                )
            }

            "rotl" | "rotr" => {
                let cty = type_to_core_scalar(ty)?;
                let bty = args[1].ty.as_ref();
                let bcty = match bty {
                    Some(t) => type_to_core_scalar(t)?,
                    None => cty,
                };
                let cop = if op == "rotl" {
                    CoreBinOp::Rotl
                } else {
                    CoreBinOp::Rotr
                };
                self.lower_list_k(
                    args,
                    env,
                    state,
                    Box::new(move |ctx, avs, st1| {
                        let b_coerced =
                            Self::coerce_int_expr(avs[1].clone(), bcty, cty, false, loc.clone());
                        k(
                            ctx,
                            CoreExpr::BinOp {
                                op: cop,
                                ty: cty,
                                lhs: Box::new(avs[0].clone()),
                                rhs: Box::new(b_coerced),
                                loc,
                            },
                            st1,
                        )
                    }),
                )
            }

            "mul-hi" | "umulhi" | "smulhi" => {
                let cty = type_to_core_scalar(ty)?;
                let signed = op == "smulhi"
                    || (op == "mul-hi" && matches!(ty, Type::Int(_, true)));
                let cop = if signed {
                    CoreBinOp::SMulHi
                } else {
                    CoreBinOp::UMulHi
                };
                self.lower_list_k(
                    args,
                    env,
                    state,
                    Box::new(move |ctx, avs, st1| {
                        k(
                            ctx,
                            CoreExpr::BinOp {
                                op: cop,
                                ty: cty,
                                lhs: Box::new(avs[0].clone()),
                                rhs: Box::new(avs[1].clone()),
                                loc,
                            },
                            st1,
                        )
                    }),
                )
            }

            "clmul64" => self.lower_list_k(
                args,
                env,
                state,
                Box::new(move |ctx, avs, st1| {
                    k(
                        ctx,
                        CoreExpr::BinOp {
                            op: CoreBinOp::Clmul64,
                            ty: CoreType::I64,
                            lhs: Box::new(avs[0].clone()),
                            rhs: Box::new(avs[1].clone()),
                            loc,
                        },
                        st1,
                    )
                }),
            ),

            "crc32-ieee" | "clmul32" | "crc32b" | "crc32h" | "crc32w" | "crc32x" => {
                let word_ty = type_to_core_scalar(args[1].ty_ref())?;
                let is_clmul = op == "clmul32";
                let cop = match op {
                    "clmul32" => CoreBinOp::Clmul32,
                    "crc32b" => CoreBinOp::Crc32B,
                    "crc32h" => CoreBinOp::Crc32H,
                    "crc32w" => CoreBinOp::Crc32W,
                    "crc32x" => CoreBinOp::Crc32X,
                    _ => match word_ty {
                        CoreType::I8 => CoreBinOp::Crc32B,
                        CoreType::I16 => CoreBinOp::Crc32H,
                        CoreType::I32 => CoreBinOp::Crc32W,
                        CoreType::I64 => CoreBinOp::Crc32X,
                        _ => {
                            return Err(format!(
                                "bedrock [lower]: {}: invalid crc32-ieee word type {:?}",
                                loc, word_ty
                            ));
                        }
                    },
                };
                self.lower_list_k(
                    args,
                    env,
                    state,
                    Box::new(move |ctx, avs, st1| {
                        let a_cty = type_to_core_scalar(args[0].ty_ref()).unwrap_or(CoreType::I32);
                        let a = Self::coerce_int_expr(
                            avs[0].clone(),
                            a_cty,
                            CoreType::I64,
                            false,
                            loc.clone(),
                        );
                        let b = Self::coerce_int_expr(
                            avs[1].clone(),
                            word_ty,
                            CoreType::I64,
                            false,
                            loc.clone(),
                        );
                        let prod = CoreExpr::BinOp {
                            op: cop,
                            ty: CoreType::I64,
                            lhs: Box::new(a),
                            rhs: Box::new(b),
                            loc: loc.clone(),
                        };
                        let res = if is_clmul {
                            prod
                        } else {
                            CoreExpr::UnOp {
                                op: CoreUnOp::Trunc,
                                from_ty: CoreType::I64,
                                to_ty: CoreType::I32,
                                arg: Box::new(prod),
                                loc,
                            }
                        };
                        k(ctx, res, st1)
                    }),
                )
            }

            "likely" | "unlikely" | "expect-true" | "expect-false" => {
                let cop = if matches!(op, "likely" | "expect-true") {
                    CoreUnOp::ExpectTrue
                } else {
                    CoreUnOp::ExpectFalse
                };
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, v, st1| {
                        k(
                            ctx,
                            CoreExpr::UnOp {
                                op: cop,
                                from_ty: CoreType::I1,
                                to_ty: CoreType::I1,
                                arg: Box::new(v),
                                loc,
                            },
                            st1,
                        )
                    }),
                )
            }

            "cpu-has?" => {
                let mask: u64 = args.iter().fold(0u64, |m, a| match a.kind {
                    ExprKind::Int(id) if (0..64).contains(&id) => m | (1u64 << (id as u32)),
                    _ => m,
                });
                if let Some(st_mask) = self.static_cpu_features {
                    let yes = (st_mask & mask) == mask;
                    k(self, int_atom(if yes { 1 } else { 0 }, CoreType::I1), state)
                } else if (self.possible_cpu_features & mask) != mask {
                    k(self, int_atom(0, CoreType::I1), state)
                } else {
                    self.need_rt("bedrock_cpu_features");
                    let feats = self.fresh_tmp("cpu_feats");
                    let cmp = CoreExpr::BinOp {
                        op: CoreBinOp::Eq,
                        ty: CoreType::I64,
                        lhs: Box::new(CoreExpr::BinOp {
                            op: CoreBinOp::And,
                            ty: CoreType::I64,
                            lhs: Box::new(var_atom(&feats, CoreType::I64)),
                            rhs: Box::new(int_atom(mask as i128, CoreType::I64)),
                            loc: loc.clone(),
                        }),
                        rhs: Box::new(int_atom(mask as i128, CoreType::I64)),
                        loc: loc.clone(),
                    };
                    let body = k(self, cmp, state)?;
                    Ok(CoreExpr::Let {
                        name: feats,
                        ty: CoreType::I64,
                        rhs: Box::new(CoreExpr::CallC {
                            fn_name: "bedrock_cpu_features".to_string(),
                            args: Vec::new(),
                            ret_type: CoreType::I64,
                            loc: loc.clone(),
                        }),
                        body: Box::new(body),
                        loc,
                    })
                }
            }

            "prefetch" | "prefetch-write" => {
                let elem_ty = type_arg
                    .cloned()
                    .or_else(|| match args[0].ty_ref() {
                        Type::Slice(e, _) | Type::Array(e, _) | Type::Ptr(e) => Some((**e).clone()),
                        _ => None,
                    })
                    .unwrap_or(Type::Int(8, false));
                let stride = self.elem_stride(&elem_ty)?;
                let is_write = op == "prefetch-write";
                let env_cl = env.clone();
                self.lower_addr_k(
                    &args[0],
                    env,
                    state,
                    Box::new(move |ctx, base, st1| {
                        ctx.ensure_i64_k(
                            &args[1],
                            &env_cl,
                            st1,
                            Box::new(move |ctx2, idx64, st2| {
                                let off = if stride == 1 {
                                    idx64
                                } else {
                                    CoreExpr::BinOp {
                                        op: CoreBinOp::Mul,
                                        ty: CoreType::I64,
                                        lhs: Box::new(idx64),
                                        rhs: Box::new(int_atom(stride as i128, CoreType::I64)),
                                        loc: loc.clone(),
                                    }
                                };
                                let pf = CoreExpr::Prefetch {
                                    addr: Box::new(CoreExpr::PtrAdd {
                                        base: Box::new(base),
                                        offset: Box::new(off),
                                        loc: loc.clone(),
                                    }),
                                    write: is_write,
                                    loc: loc.clone(),
                                };
                                let cont = k(ctx2, empty_begin(loc.clone()), st2)?;
                                Ok(c_seq(vec![pf, cont], loc))
                            }),
                        )
                    }),
                )
            }

            "slice-copy!" | "slice-equal?" | "slice-compare" => {
                let elem_ty = type_arg
                    .cloned()
                    .or_else(|| match args[0].ty_ref() {
                        Type::Slice(e, _) | Type::Array(e, _) => Some((**e).clone()),
                        _ => None,
                    })
                    .unwrap_or(Type::Int(8, false));
                let stride = self.elem_stride(&elem_ty)?;
                let eal = self.layout().type_align(&elem_ty)?.max(1);
                let byte_cmp = is_byte_comparable(&elem_ty, &self.layout());
                let op_str = op.to_string();
                let doff_signed = matches!(args[1].ty, Some(Type::Int(_, true)));
                let soff_signed = matches!(args[3].ty, Some(Type::Int(_, true)));
                let cnt_signed = matches!(args[4].ty, Some(Type::Int(_, true)));
                let env_cl = env.clone();
                self.lower_addr_k(
                    &args[0],
                    env,
                    state,
                    Box::new(move |ctx, dbase, st1| {
                        let dv = ctx.fresh_tmp("bulk_a");
                        let dv_cl = dv.clone();
                        let env_cl2 = env_cl.clone();
                        let loc_cl = loc.clone();
                        let inner = ctx.ensure_i64_k(
                            &args[1],
                            &env_cl,
                            st1,
                            Box::new(move |ctx2, doff, st2| {
                                let env_cl3 = env_cl2.clone();
                                ctx2.lower_addr_k(
                                    &args[2],
                                    &env_cl2,
                                    st2,
                                    Box::new(move |ctx3, sbase, st3| {
                                        let sv = ctx3.fresh_tmp("bulk_b");
                                        let sv_cl = sv.clone();
                                        let env_cl4 = env_cl3.clone();
                                        let loc_cl2 = loc_cl.clone();
                                        let inner2 = ctx3.ensure_i64_k(
                                            &args[3],
                                            &env_cl3,
                                            st3,
                                            Box::new(move |ctx4, soff, st4| {
                                                let env_cl5 = env_cl4.clone();
                                                ctx4.ensure_i64_k(
                                                    &args[4],
                                                    &env_cl4,
                                                    st4,
                                                    Box::new(move |ctx5, cnt, st5| {
                                                        let a_addr = elem_addr(
                                                            var_atom(&dv_cl, CoreType::Ptr),
                                                            doff.clone(),
                                                            stride,
                                                            loc_cl2.clone(),
                                                        );
                                                        let b_addr = elem_addr(
                                                            var_atom(&sv_cl, CoreType::Ptr),
                                                            soff.clone(),
                                                            stride,
                                                            loc_cl2.clone(),
                                                        );
                                                        let nbytes = scaled_count(
                                                            cnt.clone(),
                                                            stride,
                                                            loc_cl2.clone(),
                                                        );
                                                        let body = match op_str.as_str() {
                                                            "slice-copy!" => {
                                                                let cp = if stride == 0 {
                                                                    empty_begin(loc_cl2.clone())
                                                                } else {
                                                                    CoreExpr::Memcpy {
                                                                        dst: Box::new(a_addr),
                                                                        src: Box::new(b_addr),
                                                                        nbytes: Box::new(nbytes),
                                                                        align: eal,
                                                                        loc: loc_cl2.clone(),
                                                                    }
                                                                };
                                                                let cont = k(
                                                                    ctx5,
                                                                    empty_begin(loc_cl2.clone()),
                                                                    st5,
                                                                )?;
                                                                c_seq(vec![cp, cont], loc_cl2.clone())
                                                            }
                                                            "slice-equal?" => {
                                                                if matches!(
                                                                    elem_ty,
                                                                    Type::Unit | Type::Never
                                                                ) || stride == 0
                                                                {
                                                                    k(
                                                                        ctx5,
                                                                        int_atom(1, CoreType::I1),
                                                                        st5,
                                                                    )?
                                                                } else if byte_cmp {
                                                                    let gmc = CoreExpr::If {
                                                                        cond: Box::new(
                                                                            CoreExpr::BinOp {
                                                                                op: CoreBinOp::Eq,
                                                                                ty: CoreType::I64,
                                                                                lhs: Box::new(
                                                                                    cnt.clone(),
                                                                                ),
                                                                                rhs: Box::new(
                                                                                    int_atom(
                                                                                        0,
                                                                                        CoreType::I64,
                                                                                    ),
                                                                                ),
                                                                                loc: loc_cl2.clone(),
                                                                            },
                                                                        ),
                                                                        then_br: Box::new(int_atom(
                                                                            0,
                                                                            CoreType::I32,
                                                                        )),
                                                                        else_br: Box::new(
                                                                            CoreExpr::Memcmp {
                                                                                a: Box::new(a_addr),
                                                                                b: Box::new(b_addr),
                                                                                nbytes: Box::new(
                                                                                    nbytes,
                                                                                ),
                                                                                loc: loc_cl2.clone(),
                                                                            },
                                                                        ),
                                                                        tys: vec![CoreType::I32],
                                                                        loc: loc_cl2.clone(),
                                                                    };
                                                                    let r = ctx5.fresh_tmp("bcmp");
                                                                    let cont = k(
                                                                        ctx5,
                                                                        CoreExpr::BinOp {
                                                                            op: CoreBinOp::Eq,
                                                                            ty: CoreType::I32,
                                                                            lhs: Box::new(var_atom(
                                                                                &r,
                                                                                CoreType::I32,
                                                                            )),
                                                                            rhs: Box::new(int_atom(
                                                                                0,
                                                                                CoreType::I32,
                                                                            )),
                                                                            loc: loc_cl2.clone(),
                                                                        },
                                                                        st5,
                                                                    )?;
                                                                    CoreExpr::Let {
                                                                        name: r,
                                                                        ty: CoreType::I32,
                                                                        rhs: Box::new(gmc),
                                                                        body: Box::new(cont),
                                                                        loc: loc_cl2.clone(),
                                                                    }
                                                                } else {
                                                                    // Element-wise equality loop (f64 FEq, SIMD, padded structs, unions, arrays)
                                                                    let ap =
                                                                        ctx5.fresh_tmp("eq_ap");
                                                                    let bp =
                                                                        ctx5.fresh_tmp("eq_bp");
                                                                    let iv = ctx5.fresh_tmp("eq_i");
                                                                    let ea = elem_addr(
                                                                        var_atom(
                                                                            &ap,
                                                                            CoreType::Ptr,
                                                                        ),
                                                                        var_atom(
                                                                            &iv,
                                                                            CoreType::I64,
                                                                        ),
                                                                        stride,
                                                                        loc_cl2.clone(),
                                                                    );
                                                                    let eb = elem_addr(
                                                                        var_atom(
                                                                            &bp,
                                                                            CoreType::Ptr,
                                                                        ),
                                                                        var_atom(
                                                                            &iv,
                                                                            CoreType::I64,
                                                                        ),
                                                                        stride,
                                                                        loc_cl2.clone(),
                                                                    );
                                                                    let eq_el = ctx5
                                                                        .emit_val_equal(
                                                                            ea,
                                                                            eb,
                                                                            &elem_ty,
                                                                            Some(eal),
                                                                            loc_cl2.clone(),
                                                                        )?;
                                                                    let lp = CoreExpr::Loop {
                                                                        label: None,
                                                                        bindings: vec![(
                                                                            iv.clone(),
                                                                            CoreType::I64,
                                                                            int_atom(
                                                                                0,
                                                                                CoreType::I64,
                                                                            ),
                                                                        )],
                                                                        body: Box::new(
                                                                            CoreExpr::If {
                                                                                cond: Box::new(
                                                                                    CoreExpr::BinOp {
                                                                                        op: CoreBinOp::ULt,
                                                                                        ty: CoreType::I64,
                                                                                        lhs: Box::new(var_atom(&iv, CoreType::I64)),
                                                                                        rhs: Box::new(cnt.clone()),
                                                                                        loc: loc_cl2.clone(),
                                                                                    },
                                                                                ),
                                                                                then_br: Box::new(
                                                                                    CoreExpr::If {
                                                                                        cond: Box::new(eq_el),
                                                                                        then_br: Box::new(CoreExpr::Continue {
                                                                                            label: None,
                                                                                            args: vec![CoreExpr::BinOp {
                                                                                                op: CoreBinOp::AddNuw,
                                                                                                ty: CoreType::I64,
                                                                                                lhs: Box::new(var_atom(&iv, CoreType::I64)),
                                                                                                rhs: Box::new(int_atom(1, CoreType::I64)),
                                                                                                loc: loc_cl2.clone(),
                                                                                            }],
                                                                                            loc: loc_cl2.clone(),
                                                                                        }),
                                                                                        else_br: Box::new(CoreExpr::Break {
                                                                                            label: None,
                                                                                            vals: vec![int_atom(0, CoreType::I1)],
                                                                                            loc: loc_cl2.clone(),
                                                                                        }),
                                                                                        tys: Vec::new(),
                                                                                        loc: loc_cl2.clone(),
                                                                                    },
                                                                                ),
                                                                                else_br: Box::new(
                                                                                    CoreExpr::Break {
                                                                                        label: None,
                                                                                        vals: vec![int_atom(1, CoreType::I1)],
                                                                                        loc: loc_cl2.clone(),
                                                                                    },
                                                                                ),
                                                                                tys: Vec::new(),
                                                                                loc: loc_cl2.clone(),
                                                                            },
                                                                        ),
                                                                        res_tys: vec![CoreType::I1],
                                                                        loc: loc_cl2.clone(),
                                                                    };
                                                                    let rv =
                                                                        ctx5.fresh_tmp("eq_res");
                                                                    let cont = k(
                                                                        ctx5,
                                                                        var_atom(&rv, CoreType::I1),
                                                                        st5,
                                                                    )?;
                                                                    CoreExpr::Let {
                                                                        name: ap,
                                                                        ty: CoreType::Ptr,
                                                                        rhs: Box::new(a_addr),
                                                                        body: Box::new(
                                                                            CoreExpr::Let {
                                                                                name: bp,
                                                                                ty: CoreType::Ptr,
                                                                                rhs: Box::new(
                                                                                    b_addr,
                                                                                ),
                                                                                body: Box::new(
                                                                                    CoreExpr::Let {
                                                                                        name: rv,
                                                                                        ty: CoreType::I1,
                                                                                        rhs: Box::new(lp),
                                                                                        body: Box::new(cont),
                                                                                        loc: loc_cl2.clone(),
                                                                                    },
                                                                                ),
                                                                                loc: loc_cl2.clone(),
                                                                            },
                                                                        ),
                                                                        loc: loc_cl2.clone(),
                                                                    }
                                                                }
                                                            }
                                                            _ => {
                                                                // slice-compare
                                                                let gmc = CoreExpr::If {
                                                                    cond: Box::new(
                                                                        CoreExpr::BinOp {
                                                                            op: CoreBinOp::Eq,
                                                                            ty: CoreType::I64,
                                                                            lhs: Box::new(
                                                                                cnt.clone(),
                                                                            ),
                                                                            rhs: Box::new(
                                                                                int_atom(
                                                                                    0,
                                                                                    CoreType::I64,
                                                                                ),
                                                                            ),
                                                                            loc: loc_cl2.clone(),
                                                                        },
                                                                    ),
                                                                    then_br: Box::new(int_atom(
                                                                        0,
                                                                        CoreType::I32,
                                                                    )),
                                                                    else_br: Box::new(
                                                                        CoreExpr::Memcmp {
                                                                            a: Box::new(a_addr),
                                                                            b: Box::new(b_addr),
                                                                            nbytes: Box::new(
                                                                                nbytes,
                                                                            ),
                                                                            loc: loc_cl2.clone(),
                                                                        },
                                                                    ),
                                                                    tys: vec![CoreType::I32],
                                                                    loc: loc_cl2.clone(),
                                                                };
                                                                let r = ctx5.fresh_tmp("mcmp");
                                                                let rv = var_atom(&r, CoreType::I32);
                                                                let sign_ce = CoreExpr::If {
                                                                    cond: Box::new(
                                                                        CoreExpr::BinOp {
                                                                            op: CoreBinOp::SLt,
                                                                            ty: CoreType::I32,
                                                                            lhs: Box::new(
                                                                                rv.clone(),
                                                                            ),
                                                                            rhs: Box::new(
                                                                                int_atom(
                                                                                    0,
                                                                                    CoreType::I32,
                                                                                ),
                                                                            ),
                                                                            loc: loc_cl2.clone(),
                                                                        },
                                                                    ),
                                                                    then_br: Box::new(int_atom(
                                                                        -1,
                                                                        CoreType::I64,
                                                                    )),
                                                                    else_br: Box::new(
                                                                        CoreExpr::If {
                                                                            cond: Box::new(
                                                                                CoreExpr::BinOp {
                                                                                    op: CoreBinOp::SGt,
                                                                                    ty: CoreType::I32,
                                                                                    lhs: Box::new(rv),
                                                                                    rhs: Box::new(int_atom(0, CoreType::I32)),
                                                                                    loc: loc_cl2.clone(),
                                                                                },
                                                                            ),
                                                                            then_br: Box::new(
                                                                                int_atom(
                                                                                    1,
                                                                                    CoreType::I64,
                                                                                ),
                                                                            ),
                                                                            else_br: Box::new(
                                                                                int_atom(
                                                                                    0,
                                                                                    CoreType::I64,
                                                                                ),
                                                                            ),
                                                                            tys: vec![CoreType::I64],
                                                                            loc: loc_cl2.clone(),
                                                                        },
                                                                    ),
                                                                    tys: vec![CoreType::I64],
                                                                    loc: loc_cl2.clone(),
                                                                };
                                                                let cont = k(ctx5, sign_ce, st5)?;
                                                                CoreExpr::Let {
                                                                    name: r,
                                                                    ty: CoreType::I32,
                                                                    rhs: Box::new(gmc),
                                                                    body: Box::new(cont),
                                                                    loc: loc_cl2.clone(),
                                                                }
                                                            }
                                                        };
                                                        let chk2 = ctx5.maybe_range_check(
                                                            &args[2],
                                                            soff,
                                                            cnt.clone(),
                                                            &env_cl5,
                                                            loc_cl2.clone(),
                                                            soff_signed,
                                                            cnt_signed,
                                                            body,
                                                        );
                                                        Ok(ctx5.maybe_range_check(
                                                            &args[0],
                                                            doff,
                                                            cnt,
                                                            &env_cl5,
                                                            loc_cl2,
                                                            doff_signed,
                                                            cnt_signed,
                                                            chk2,
                                                        ))
                                                    }),
                                                )
                                            }),
                                        )?;
                                        Ok(CoreExpr::Let {
                                            name: sv,
                                            ty: CoreType::Ptr,
                                            rhs: Box::new(sbase),
                                            body: Box::new(inner2),
                                            loc: loc_cl,
                                        })
                                    }),
                                )
                            }),
                        )?;
                        Ok(CoreExpr::Let {
                            name: dv,
                            ty: CoreType::Ptr,
                            rhs: Box::new(dbase),
                            body: Box::new(inner),
                            loc,
                        })
                    }),
                )
            }

            "slice-move!" => {
                let elem_ty = type_arg
                    .cloned()
                    .or_else(|| match args[0].ty_ref() {
                        Type::Slice(e, _) | Type::Array(e, _) => Some((**e).clone()),
                        _ => None,
                    })
                    .unwrap_or(Type::Int(8, false));
                let stride = self.elem_stride(&elem_ty)?;
                let eal = self.layout().type_align(&elem_ty)?.max(1);
                let doff_signed = matches!(args[1].ty, Some(Type::Int(_, true)));
                let soff_signed = matches!(args[2].ty, Some(Type::Int(_, true)));
                let cnt_signed = matches!(args[3].ty, Some(Type::Int(_, true)));
                let env_cl = env.clone();
                self.lower_addr_k(
                    &args[0],
                    env,
                    state,
                    Box::new(move |ctx, base, st1| {
                        let bv = ctx.fresh_tmp("mv_base");
                        let bv_cl = bv.clone();
                        let env_cl2 = env_cl.clone();
                        let loc_cl = loc.clone();
                        let inner = ctx.ensure_i64_k(
                            &args[1],
                            &env_cl,
                            st1,
                            Box::new(move |ctx2, doff, st2| {
                                let env_cl3 = env_cl2.clone();
                                ctx2.ensure_i64_k(
                                    &args[2],
                                    &env_cl2,
                                    st2,
                                    Box::new(move |ctx3, soff, st3| {
                                        let env_cl4 = env_cl3.clone();
                                        ctx3.ensure_i64_k(
                                            &args[3],
                                            &env_cl3,
                                            st3,
                                            Box::new(move |ctx4, cnt, st4| {
                                                let mv = if stride == 0 {
                                                    empty_begin(loc_cl.clone())
                                                } else {
                                                    CoreExpr::Memmove {
                                                        dst: Box::new(elem_addr(
                                                            var_atom(&bv_cl, CoreType::Ptr),
                                                            doff.clone(),
                                                            stride,
                                                            loc_cl.clone(),
                                                        )),
                                                        src: Box::new(elem_addr(
                                                            var_atom(&bv_cl, CoreType::Ptr),
                                                            soff.clone(),
                                                            stride,
                                                            loc_cl.clone(),
                                                        )),
                                                        nbytes: Box::new(scaled_count(
                                                            cnt.clone(),
                                                            stride,
                                                            loc_cl.clone(),
                                                        )),
                                                        align: eal,
                                                        loc: loc_cl.clone(),
                                                    }
                                                };
                                                let cont =
                                                    k(ctx4, empty_begin(loc_cl.clone()), st4)?;
                                                let body = c_seq(vec![mv, cont], loc_cl.clone());
                                                let chk2 = ctx4.maybe_range_check(
                                                    &args[0],
                                                    soff,
                                                    cnt.clone(),
                                                    &env_cl4,
                                                    loc_cl.clone(),
                                                    soff_signed,
                                                    cnt_signed,
                                                    body,
                                                );
                                                Ok(ctx4.maybe_range_check(
                                                    &args[0],
                                                    doff,
                                                    cnt,
                                                    &env_cl4,
                                                    loc_cl,
                                                    doff_signed,
                                                    cnt_signed,
                                                    chk2,
                                                ))
                                            }),
                                        )
                                    }),
                                )
                            }),
                        )?;
                        Ok(CoreExpr::Let {
                            name: bv,
                            ty: CoreType::Ptr,
                            rhs: Box::new(base),
                            body: Box::new(inner),
                            loc,
                        })
                    }),
                )
            }

            "slice-fill!" => {
                let elem_ty = type_arg
                    .cloned()
                    .or_else(|| args.get(3).and_then(|e| e.ty.clone()))
                    .unwrap_or(Type::Int(8, false));
                let esz = self.layout().type_size(&elem_ty)?;
                let eal = self.layout().type_align(&elem_ty)?.max(1);
                let stride = align_up(esz, eal);
                let off_signed = matches!(args[1].ty, Some(Type::Int(_, true)));
                let cnt_signed = matches!(args[2].ty, Some(Type::Int(_, true)));
                let env_cl = env.clone();
                self.lower_addr_k(
                    &args[0],
                    env,
                    state,
                    Box::new(move |ctx, base, st1| {
                        let bv = ctx.fresh_tmp("fill_base");
                        let bv_cl = bv.clone();
                        let env_cl2 = env_cl.clone();
                        let loc_cl = loc.clone();
                        let inner = ctx.ensure_i64_k(
                            &args[1],
                            &env_cl,
                            st1,
                            Box::new(move |ctx2, off, st2| {
                                let env_cl3 = env_cl2.clone();
                                ctx2.ensure_i64_k(
                                    &args[2],
                                    &env_cl2,
                                    st2,
                                    Box::new(move |ctx3, cnt, st3| {
                                        let env_cl4 = env_cl3.clone();
                                        ctx3.lower_k(
                                            &args[3],
                                            &env_cl3,
                                            st3,
                                            None,
                                            Box::new(move |ctx4, v, st4| {
                                                if matches!(elem_ty, Type::Unit | Type::Never)
                                                    || stride == 0
                                                {
                                                    let cont = k(
                                                        ctx4,
                                                        empty_begin(loc_cl.clone()),
                                                        st4,
                                                    )?;
                                                    let body = c_seq(vec![v, cont], loc_cl.clone());
                                                    return Ok(ctx4.maybe_range_check(
                                                        &args[0],
                                                        off,
                                                        cnt,
                                                        &env_cl4,
                                                        loc_cl,
                                                        off_signed,
                                                        cnt_signed,
                                                        body,
                                                    ));
                                                }
                                                let ecty = if elem_ty.is_aggregate() {
                                                    CoreType::Ptr
                                                } else {
                                                    type_to_core_scalar(&elem_ty)?
                                                };
                                                let vv = ctx4.fresh_tmp("fill_v");
                                                let start = ctx4.fresh_tmp("fill_p");
                                                let fill = if stride == 1 && !elem_ty.is_aggregate()
                                                {
                                                    let bval = if ecty == CoreType::I8 {
                                                        var_atom(&vv, CoreType::I8)
                                                    } else {
                                                        CoreExpr::UnOp {
                                                            op: CoreUnOp::Zext,
                                                            from_ty: ecty,
                                                            to_ty: CoreType::I8,
                                                            arg: Box::new(var_atom(&vv, ecty)),
                                                            loc: loc_cl.clone(),
                                                        }
                                                    };
                                                    CoreExpr::Memset {
                                                        dst: Box::new(var_atom(
                                                            &start,
                                                            CoreType::Ptr,
                                                        )),
                                                        val: Box::new(bval),
                                                        nbytes: Box::new(cnt.clone()),
                                                        align: 1,
                                                        loc: loc_cl.clone(),
                                                    }
                                                } else {
                                                    let iv = ctx4.fresh_tmp("fill_i");
                                                    let dst_a = elem_addr(
                                                        var_atom(&start, CoreType::Ptr),
                                                        var_atom(&iv, CoreType::I64),
                                                        stride,
                                                        loc_cl.clone(),
                                                    );
                                                    let wr = if elem_ty.is_aggregate() {
                                                        CoreExpr::Memcpy {
                                                            dst: Box::new(dst_a),
                                                            src: Box::new(var_atom(
                                                                &vv,
                                                                CoreType::Ptr,
                                                            )),
                                                            nbytes: Box::new(int_atom(
                                                                esz as i128,
                                                                CoreType::I64,
                                                            )),
                                                            align: eal,
                                                            loc: loc_cl.clone(),
                                                        }
                                                    } else {
                                                        CoreExpr::Store {
                                                            ty: ecty,
                                                            addr: Box::new(dst_a),
                                                            val: Box::new(var_atom(&vv, ecty)),
                                                            align: eal,
                                                            loc: loc_cl.clone(),
                                                        }
                                                    };
                                                    CoreExpr::Loop {
                                                        label: None,
                                                        bindings: vec![(
                                                            iv.clone(),
                                                            CoreType::I64,
                                                            int_atom(0, CoreType::I64),
                                                        )],
                                                        body: Box::new(CoreExpr::If {
                                                            cond: Box::new(CoreExpr::BinOp {
                                                                op: CoreBinOp::ULt,
                                                                ty: CoreType::I64,
                                                                lhs: Box::new(var_atom(
                                                                    &iv,
                                                                    CoreType::I64,
                                                                )),
                                                                rhs: Box::new(cnt.clone()),
                                                                loc: loc_cl.clone(),
                                                            }),
                                                            then_br: Box::new(c_seq(
                                                                vec![
                                                                    wr,
                                                                    CoreExpr::Continue {
                                                                        label: None,
                                                                        args: vec![
                                                                            CoreExpr::BinOp {
                                                                                op: CoreBinOp::AddNuw,
                                                                                ty: CoreType::I64,
                                                                                lhs: Box::new(
                                                                                    var_atom(
                                                                                        &iv,
                                                                                        CoreType::I64,
                                                                                    ),
                                                                                ),
                                                                                rhs: Box::new(
                                                                                    int_atom(
                                                                                        1,
                                                                                        CoreType::I64,
                                                                                    ),
                                                                                ),
                                                                                loc: loc_cl.clone(),
                                                                            },
                                                                        ],
                                                                        loc: loc_cl.clone(),
                                                                    },
                                                                ],
                                                                loc_cl.clone(),
                                                            )),
                                                            else_br: Box::new(CoreExpr::Break {
                                                                label: None,
                                                                vals: Vec::new(),
                                                                loc: loc_cl.clone(),
                                                            }),
                                                            tys: Vec::new(),
                                                            loc: loc_cl.clone(),
                                                        }),
                                                        res_tys: Vec::new(),
                                                        loc: loc_cl.clone(),
                                                    }
                                                };
                                                let cont =
                                                    k(ctx4, empty_begin(loc_cl.clone()), st4)?;
                                                let body = CoreExpr::Let {
                                                    name: vv,
                                                    ty: ecty,
                                                    rhs: Box::new(v),
                                                    body: Box::new(CoreExpr::Let {
                                                        name: start,
                                                        ty: CoreType::Ptr,
                                                        rhs: Box::new(elem_addr(
                                                            var_atom(&bv_cl, CoreType::Ptr),
                                                            off.clone(),
                                                            stride,
                                                            loc_cl.clone(),
                                                        )),
                                                        body: Box::new(c_seq(
                                                            vec![fill, cont],
                                                            loc_cl.clone(),
                                                        )),
                                                        loc: loc_cl.clone(),
                                                    }),
                                                    loc: loc_cl.clone(),
                                                };
                                                Ok(ctx4.maybe_range_check(
                                                    &args[0],
                                                    off,
                                                    cnt,
                                                    &env_cl4,
                                                    loc_cl,
                                                    off_signed,
                                                    cnt_signed,
                                                    body,
                                                ))
                                            }),
                                        )
                                    }),
                                )
                            }),
                        )?;
                        Ok(CoreExpr::Let {
                            name: bv,
                            ty: CoreType::Ptr,
                            rhs: Box::new(base),
                            body: Box::new(inner),
                            loc,
                        })
                    }),
                )
            }

            // Portable SIMD operations
            "simd-splat" => {
                let vty = type_arg.unwrap_or(ty);
                let vcty = type_to_core_scalar(vty)?;
                let (ecty, _) = vcty.vec_info().ok_or_else(|| {
                    format!("bedrock [lower]: {}: simd-splat non-vec {:?}", loc, vcty)
                })?;
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, v, st1| {
                        k(
                            ctx,
                            CoreExpr::UnOp {
                                op: CoreUnOp::VSplat,
                                from_ty: ecty,
                                to_ty: vcty,
                                arg: Box::new(v),
                                loc,
                            },
                            st1,
                        )
                    }),
                )
            }

            "simd-make" => {
                let vty = type_arg.unwrap_or(ty);
                let vcty = type_to_core_scalar(vty)?;
                self.lower_list_k(
                    args,
                    env,
                    state,
                    Box::new(move |ctx, avs, st1| {
                        let mut tmps = Vec::with_capacity(avs.len());
                        let mut acc = CoreExpr::Atom(CoreAtom::Poison(vcty));
                        for (idx, av) in avs.into_iter().enumerate() {
                            let tmp = ctx.fresh_tmp("vins");
                            let ins = CoreExpr::VInsert {
                                vec_ty: vcty,
                                vec: Box::new(acc),
                                idx: Box::new(int_atom(idx as i128, CoreType::I64)),
                                val: Box::new(av),
                                loc: loc.clone(),
                            };
                            acc = var_atom(&tmp, vcty);
                            tmps.push((tmp, ins));
                        }
                        let mut body = k(ctx, acc, st1)?;
                        for (tmp, ins) in tmps.into_iter().rev() {
                            body = CoreExpr::Let {
                                name: tmp,
                                ty: vcty,
                                rhs: Box::new(ins),
                                body: Box::new(body),
                                loc: loc.clone(),
                            };
                        }
                        Ok(body)
                    }),
                )
            }

            "simd-extract" => {
                let vty = args[0].ty_ref();
                let vcty = type_to_core_scalar(vty)?;
                let Type::Simd(_, lanes) = *vty else {
                    return Err(format!(
                        "bedrock [lower]: {}: simd-extract non-simd {}",
                        loc, vty
                    ));
                };
                let env_cl = env.clone();
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, vv, st1| {
                        let vtmp = ctx.fresh_tmp("vext");
                        let vtmp_cl = vtmp.clone();
                        let loc_cl = loc.clone();
                        let inner = ctx.ensure_i64_k(
                            &args[1],
                            &env_cl,
                            st1,
                            Box::new(move |ctx2, idx64, st2| {
                                let do_ext = k(
                                    ctx2,
                                    CoreExpr::VExtract {
                                        vec_ty: vcty,
                                        vec: Box::new(var_atom(&vtmp_cl, vcty)),
                                        idx: Box::new(idx64.clone()),
                                        loc: loc_cl.clone(),
                                    },
                                    st2,
                                )?;
                                if !do_check {
                                    Ok(do_ext)
                                } else {
                                    Ok(guard_if_trap(
                                        CoreExpr::BinOp {
                                            op: CoreBinOp::UGe,
                                            ty: CoreType::I64,
                                            lhs: Box::new(idx64),
                                            rhs: Box::new(int_atom(lanes as i128, CoreType::I64)),
                                            loc: loc_cl.clone(),
                                        },
                                        "SIMD lane index out of bounds",
                                        do_ext,
                                        loc_cl,
                                    ))
                                }
                            }),
                        )?;
                        Ok(CoreExpr::Let {
                            name: vtmp,
                            ty: vcty,
                            rhs: Box::new(vv),
                            body: Box::new(inner),
                            loc,
                        })
                    }),
                )
            }

            "simd-insert" => {
                let vcty = type_to_core_scalar(ty)?;
                let Type::Simd(_, lanes) = *ty else {
                    return Err(format!(
                        "bedrock [lower]: {}: simd-insert non-simd {}",
                        loc, ty
                    ));
                };
                let env_cl = env.clone();
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, vv, st1| {
                        let vtmp = ctx.fresh_tmp("vins_v");
                        let vtmp_cl = vtmp.clone();
                        let env_cl2 = env_cl.clone();
                        let loc_cl = loc.clone();
                        let inner = ctx.ensure_i64_k(
                            &args[1],
                            &env_cl,
                            st1,
                            Box::new(move |ctx2, idx64, st2| {
                                ctx2.lower_k(
                                    &args[2],
                                    &env_cl2,
                                    st2,
                                    None,
                                    Box::new(move |ctx3, val_ce, st3| {
                                        let do_ins = k(
                                            ctx3,
                                            CoreExpr::VInsert {
                                                vec_ty: vcty,
                                                vec: Box::new(var_atom(&vtmp_cl, vcty)),
                                                idx: Box::new(idx64.clone()),
                                                val: Box::new(val_ce),
                                                loc: loc_cl.clone(),
                                            },
                                            st3,
                                        )?;
                                        if !do_check {
                                            Ok(do_ins)
                                        } else {
                                            Ok(guard_if_trap(
                                                CoreExpr::BinOp {
                                                    op: CoreBinOp::UGe,
                                                    ty: CoreType::I64,
                                                    lhs: Box::new(idx64),
                                                    rhs: Box::new(int_atom(
                                                        lanes as i128,
                                                        CoreType::I64,
                                                    )),
                                                    loc: loc_cl.clone(),
                                                },
                                                "SIMD lane index out of bounds",
                                                do_ins,
                                                loc_cl,
                                            ))
                                        }
                                    }),
                                )
                            }),
                        )?;
                        Ok(CoreExpr::Let {
                            name: vtmp,
                            ty: vcty,
                            rhs: Box::new(vv),
                            body: Box::new(inner),
                            loc,
                        })
                    }),
                )
            }

            "simd-shuffle" => {
                let in_cty = type_to_core_scalar(args[0].ty_ref())?;
                let out_cty = type_to_core_scalar(ty)?;
                let mut idxs = Vec::with_capacity(args.len().saturating_sub(2));
                for a in &args[2..] {
                    match a.kind {
                        ExprKind::Int(v) => idxs.push(v as u32),
                        _ => {
                            return Err(format!(
                                "bedrock [lower]: {}: simd-shuffle index must be integer literal",
                                loc
                            ));
                        }
                    }
                }
                self.lower_list_k(
                    &args[..2],
                    env,
                    state,
                    Box::new(move |ctx, avs, st1| {
                        k(
                            ctx,
                            CoreExpr::VShuffle {
                                in_ty: in_cty,
                                out_ty: out_cty,
                                v1: Box::new(avs[0].clone()),
                                v2: Box::new(avs[1].clone()),
                                indices: idxs,
                                loc,
                            },
                            st1,
                        )
                    }),
                )
            }

            "simd-load" => {
                let vty = type_arg.unwrap_or(ty);
                let vcty = type_to_core_scalar(vty)?;
                let Type::Simd(elem, lanes) = vty else {
                    return Err(format!(
                        "bedrock [lower]: {}: simd-load non-simd {}",
                        loc, vty
                    ));
                };
                let eb = simd_elem_bytes(elem);
                let typed_slice = match args[0].ty_ref() {
                    Type::Slice(se, _) | Type::Array(se, _) => se.as_ref() == elem.as_ref(),
                    _ => false,
                };
                let al = if typed_slice { eb } else { 1 };
                let stride = if typed_slice { eb } else { 1 };
                let count_chk = if typed_slice { *lanes } else { *lanes * eb };
                let idx_signed = matches!(args[1].ty, Some(Type::Int(_, true)));
                let env_cl = env.clone();
                self.lower_addr_k(
                    &args[0],
                    env,
                    state,
                    Box::new(move |ctx, base, st1| {
                        let env_cl2 = env_cl.clone();
                        ctx.ensure_i64_k(
                            &args[1],
                            &env_cl,
                            st1,
                            Box::new(move |ctx2, off64, st2| {
                                let addr = elem_addr(base, off64.clone(), stride, loc.clone());
                                let tmp = ctx2.fresh_tmp("vld");
                                let cont = k(ctx2, var_atom(&tmp, vcty), st2)?;
                                let do_ld = CoreExpr::Let {
                                    name: tmp,
                                    ty: vcty,
                                    rhs: Box::new(CoreExpr::Load {
                                        ty: vcty,
                                        addr: Box::new(addr),
                                        align: al,
                                        loc: loc.clone(),
                                    }),
                                    body: Box::new(cont),
                                    loc: loc.clone(),
                                };
                                Ok(ctx2.maybe_bounds_check(
                                    &args[0], off64, count_chk, &env_cl2, loc, idx_signed, do_ld,
                                ))
                            }),
                        )
                    }),
                )
            }

            "simd-store!" => {
                let vty = type_arg.unwrap_or_else(|| args[2].ty_ref());
                let vcty = type_to_core_scalar(vty)?;
                let Type::Simd(elem, lanes) = vty else {
                    return Err(format!(
                        "bedrock [lower]: {}: simd-store! non-simd {}",
                        loc, vty
                    ));
                };
                let eb = simd_elem_bytes(elem);
                let typed_slice = match args[0].ty_ref() {
                    Type::Slice(se, _) | Type::Array(se, _) => se.as_ref() == elem.as_ref(),
                    _ => false,
                };
                let al = if typed_slice { eb } else { 1 };
                let stride = if typed_slice { eb } else { 1 };
                let count_chk = if typed_slice { *lanes } else { *lanes * eb };
                let idx_signed = matches!(args[1].ty, Some(Type::Int(_, true)));
                let env_cl = env.clone();
                self.lower_addr_k(
                    &args[0],
                    env,
                    state,
                    Box::new(move |ctx, base, st1| {
                        let env_cl2 = env_cl.clone();
                        ctx.ensure_i64_k(
                            &args[1],
                            &env_cl,
                            st1,
                            Box::new(move |ctx2, off64, st2| {
                                let env_cl3 = env_cl2.clone();
                                ctx2.lower_k(
                                    &args[2],
                                    &env_cl2,
                                    st2,
                                    None,
                                    Box::new(move |ctx3, vv, st3| {
                                        let addr =
                                            elem_addr(base, off64.clone(), stride, loc.clone());
                                        let cont = k(ctx3, empty_begin(loc.clone()), st3)?;
                                        let do_st = c_seq(
                                            vec![
                                                CoreExpr::Store {
                                                    ty: vcty,
                                                    addr: Box::new(addr),
                                                    val: Box::new(vv),
                                                    align: al,
                                                    loc: loc.clone(),
                                                },
                                                cont,
                                            ],
                                            loc.clone(),
                                        );
                                        Ok(ctx3.maybe_bounds_check(
                                            &args[0], off64, count_chk, &env_cl3, loc, idx_signed,
                                            do_st,
                                        ))
                                    }),
                                )
                            }),
                        )
                    }),
                )
            }

            "simd-bitcast" => {
                let from_cty = type_to_core_scalar(args[0].ty_ref())?;
                let to_cty = type_to_core_scalar(type_arg.unwrap_or(ty))?;
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, v, st1| {
                        if from_cty == to_cty {
                            k(ctx, v, st1)
                        } else {
                            k(
                                ctx,
                                CoreExpr::UnOp {
                                    op: CoreUnOp::Bitcast,
                                    from_ty: from_cty,
                                    to_ty: to_cty,
                                    arg: Box::new(v),
                                    loc,
                                },
                                st1,
                            )
                        }
                    }),
                )
            }

            "simd-add" | "simd-sub" | "simd-mul" | "simd-div" | "simd-min" | "simd-max"
            | "simd-add-sat" | "simd-sub-sat" | "simd-and" | "simd-or" | "simd-xor" => {
                let vcty = type_to_core_scalar(ty)?;
                let Type::Simd(elem, _) = ty else {
                    return Err(format!("bedrock [lower]: {}: {} non-simd {}", loc, op, ty));
                };
                let flt = matches!(elem.as_ref(), Type::F64);
                let signed = matches!(elem.as_ref(), Type::Int(_, true));
                let cop = match op {
                    "simd-add" => if flt { CoreBinOp::FAdd } else { CoreBinOp::Add },
                    "simd-sub" => if flt { CoreBinOp::FSub } else { CoreBinOp::Sub },
                    "simd-mul" => if flt { CoreBinOp::FMul } else { CoreBinOp::Mul },
                    "simd-div" => {
                        if flt {
                            CoreBinOp::FDiv
                        } else if signed {
                            CoreBinOp::SDiv
                        } else {
                            CoreBinOp::UDiv
                        }
                    }
                    "simd-min" => if signed { CoreBinOp::SMin } else { CoreBinOp::UMin },
                    "simd-max" => if signed { CoreBinOp::SMax } else { CoreBinOp::UMax },
                    "simd-add-sat" => {
                        if signed {
                            CoreBinOp::SAddSat
                        } else {
                            CoreBinOp::UAddSat
                        }
                    }
                    "simd-sub-sat" => {
                        if signed {
                            CoreBinOp::SSubSat
                        } else {
                            CoreBinOp::USubSat
                        }
                    }
                    "simd-and" => CoreBinOp::And,
                    "simd-or" => CoreBinOp::Or,
                    _ => CoreBinOp::Xor,
                };
                self.lower_list_k(
                    args,
                    env,
                    state,
                    Box::new(move |ctx, avs, st1| {
                        k(
                            ctx,
                            CoreExpr::BinOp {
                                op: cop,
                                ty: vcty,
                                lhs: Box::new(avs[0].clone()),
                                rhs: Box::new(avs[1].clone()),
                                loc,
                            },
                            st1,
                        )
                    }),
                )
            }

            "simd-neg" => {
                let vcty = type_to_core_scalar(ty)?;
                let (ecty, _) = vcty.vec_info().ok_or_else(|| {
                    format!("bedrock [lower]: {}: simd-neg non-vec {:?}", loc, vcty)
                })?;
                let flt = ecty == CoreType::F64;
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, v, st1| {
                        let res = if flt {
                            CoreExpr::UnOp {
                                op: CoreUnOp::FNeg,
                                from_ty: vcty,
                                to_ty: vcty,
                                arg: Box::new(v),
                                loc,
                            }
                        } else {
                            let zeros = CoreExpr::UnOp {
                                op: CoreUnOp::VSplat,
                                from_ty: ecty,
                                to_ty: vcty,
                                arg: Box::new(int_atom(0, ecty)),
                                loc: loc.clone(),
                            };
                            CoreExpr::BinOp {
                                op: CoreBinOp::Sub,
                                ty: vcty,
                                lhs: Box::new(zeros),
                                rhs: Box::new(v),
                                loc,
                            }
                        };
                        k(ctx, res, st1)
                    }),
                )
            }

            "simd-not" => {
                let vcty = type_to_core_scalar(ty)?;
                let (ecty, _) = vcty.vec_info().ok_or_else(|| {
                    format!("bedrock [lower]: {}: simd-not non-vec {:?}", loc, vcty)
                })?;
                let w = ecty.int_bits().unwrap_or(64);
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, v, st1| {
                        let ones = CoreExpr::UnOp {
                            op: CoreUnOp::VSplat,
                            from_ty: ecty,
                            to_ty: vcty,
                            arg: Box::new(int_atom(all_ones_int(w), ecty)),
                            loc: loc.clone(),
                        };
                        k(
                            ctx,
                            CoreExpr::BinOp {
                                op: CoreBinOp::Xor,
                                ty: vcty,
                                lhs: Box::new(v),
                                rhs: Box::new(ones),
                                loc,
                            },
                            st1,
                        )
                    }),
                )
            }

            "simd-shl" | "simd-shr" => {
                let vcty = type_to_core_scalar(ty)?;
                let Type::Simd(elem, _) = ty else {
                    return Err(format!("bedrock [lower]: {}: {} non-simd {}", loc, op, ty));
                };
                let (ecty, _) = vcty.vec_info().unwrap();
                let Type::Int(ew, signed) = **elem else {
                    return Err(format!(
                        "bedrock [lower]: {}: {} non-int lane {}",
                        loc, op, elem
                    ));
                };
                let cop = if op == "simd-shl" {
                    CoreBinOp::Shl
                } else if signed {
                    CoreBinOp::AShr
                } else {
                    CoreBinOp::LShr
                };
                let env_cl = env.clone();
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, vv, st1| {
                        let vtmp = ctx.fresh_tmp("vsh_v");
                        let vtmp_cl = vtmp.clone();
                        let loc_cl = loc.clone();
                        let inner = ctx.ensure_i64_k(
                            &args[1],
                            &env_cl,
                            st1,
                            Box::new(move |ctx2, amt64, st2| {
                                let amt_lane = if ew < 64 {
                                    CoreExpr::UnOp {
                                        op: CoreUnOp::Trunc,
                                        from_ty: CoreType::I64,
                                        to_ty: ecty,
                                        arg: Box::new(amt64.clone()),
                                        loc: loc_cl.clone(),
                                    }
                                } else {
                                    amt64.clone()
                                };
                                let sh_vec = CoreExpr::UnOp {
                                    op: CoreUnOp::VSplat,
                                    from_ty: ecty,
                                    to_ty: vcty,
                                    arg: Box::new(amt_lane),
                                    loc: loc_cl.clone(),
                                };
                                let do_sh = k(
                                    ctx2,
                                    CoreExpr::BinOp {
                                        op: cop,
                                        ty: vcty,
                                        lhs: Box::new(var_atom(&vtmp_cl, vcty)),
                                        rhs: Box::new(sh_vec),
                                        loc: loc_cl.clone(),
                                    },
                                    st2,
                                )?;
                                if !do_check {
                                    Ok(do_sh)
                                } else {
                                    Ok(guard_if_trap(
                                        CoreExpr::BinOp {
                                            op: CoreBinOp::UGe,
                                            ty: CoreType::I64,
                                            lhs: Box::new(amt64),
                                            rhs: Box::new(int_atom(ew as i128, CoreType::I64)),
                                            loc: loc_cl.clone(),
                                        },
                                        "SIMD shift amount >= lane width",
                                        do_sh,
                                        loc_cl,
                                    ))
                                }
                            }),
                        )?;
                        Ok(CoreExpr::Let {
                            name: vtmp,
                            ty: vcty,
                            rhs: Box::new(vv),
                            body: Box::new(inner),
                            loc,
                        })
                    }),
                )
            }

            "simd-eq" | "simd-ne" | "simd-lt" | "simd-le" | "simd-gt" | "simd-ge" => {
                let op_ty = args[0].ty_ref();
                let vcty = type_to_core_scalar(op_ty)?;
                let Type::Simd(elem, _) = op_ty else {
                    return Err(format!(
                        "bedrock [lower]: {}: {} non-simd {}",
                        loc, op, op_ty
                    ));
                };
                let flt = matches!(elem.as_ref(), Type::F64);
                let signed = matches!(elem.as_ref(), Type::Int(_, true));
                let cop = if flt {
                    match op {
                        "simd-eq" => CoreBinOp::FEq,
                        "simd-ne" => CoreBinOp::FNe,
                        "simd-lt" => CoreBinOp::FLt,
                        "simd-le" => CoreBinOp::FLe,
                        "simd-gt" => CoreBinOp::FGt,
                        _ => CoreBinOp::FGe,
                    }
                } else {
                    match op {
                        "simd-eq" => CoreBinOp::Eq,
                        "simd-ne" => CoreBinOp::Ne,
                        "simd-lt" => if signed { CoreBinOp::SLt } else { CoreBinOp::ULt },
                        "simd-le" => if signed { CoreBinOp::SLe } else { CoreBinOp::ULe },
                        "simd-gt" => if signed { CoreBinOp::SGt } else { CoreBinOp::UGt },
                        _ => if signed { CoreBinOp::SGe } else { CoreBinOp::UGe },
                    }
                };
                self.lower_list_k(
                    args,
                    env,
                    state,
                    Box::new(move |ctx, avs, st1| {
                        k(
                            ctx,
                            CoreExpr::BinOp {
                                op: cop,
                                ty: vcty,
                                lhs: Box::new(avs[0].clone()),
                                rhs: Box::new(avs[1].clone()),
                                loc,
                            },
                            st1,
                        )
                    }),
                )
            }

            "simd-select" => {
                let mcty = type_to_core_scalar(args[0].ty_ref())?;
                let vcty = type_to_core_scalar(ty)?;
                self.lower_list_k(
                    args,
                    env,
                    state,
                    Box::new(move |ctx, avs, st1| {
                        k(
                            ctx,
                            CoreExpr::VSelect {
                                mask_ty: mcty,
                                val_ty: vcty,
                                mask: Box::new(avs[0].clone()),
                                a: Box::new(avs[1].clone()),
                                b: Box::new(avs[2].clone()),
                                loc,
                            },
                            st1,
                        )
                    }),
                )
            }

            "simd-movemask" => {
                let mcty = type_to_core_scalar(args[0].ty_ref())?;
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, m, st1| {
                        k(
                            ctx,
                            CoreExpr::UnOp {
                                op: CoreUnOp::VMovemask,
                                from_ty: mcty,
                                to_ty: CoreType::I64,
                                arg: Box::new(m),
                                loc,
                            },
                            st1,
                        )
                    }),
                )
            }

            "simd-any" | "simd-any?" | "simd-all" | "simd-all?" => {
                let mcty = type_to_core_scalar(args[0].ty_ref())?;
                let cop = if matches!(op, "simd-any" | "simd-any?") {
                    CoreUnOp::VAny
                } else {
                    CoreUnOp::VAll
                };
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, m, st1| {
                        k(
                            ctx,
                            CoreExpr::UnOp {
                                op: cop,
                                from_ty: mcty,
                                to_ty: CoreType::I1,
                                arg: Box::new(m),
                                loc,
                            },
                            st1,
                        )
                    }),
                )
            }

            "simd-mask-count" => {
                let mcty = type_to_core_scalar(args[0].ty_ref())?;
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, m, st1| {
                        k(
                            ctx,
                            CoreExpr::UnOp {
                                op: CoreUnOp::VMaskCount,
                                from_ty: mcty,
                                to_ty: CoreType::I64,
                                arg: Box::new(m),
                                loc,
                            },
                            st1,
                        )
                    }),
                )
            }

            "simd-reduce-add" => {
                let vcty = type_to_core_scalar(args[0].ty_ref())?;
                let (ecty, _) = vcty.vec_info().ok_or_else(|| {
                    format!(
                        "bedrock [lower]: {}: simd-reduce-add non-vec {:?}",
                        loc, vcty
                    )
                })?;
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, v, st1| {
                        k(
                            ctx,
                            CoreExpr::UnOp {
                                op: CoreUnOp::VReduceAdd,
                                from_ty: vcty,
                                to_ty: ecty,
                                arg: Box::new(v),
                                loc,
                            },
                            st1,
                        )
                    }),
                )
            }

            // Shifts (coerce RHS to LHS width; trap on >= bitwidth BEFORE truncating!)
            "shl" | "shr" | "ashr" => {
                let cty = type_to_core_scalar(ty)?;
                let w = cty.int_bits().unwrap_or(64);
                let signed = matches!(ty, Type::Int(_, true));
                let cop = match op {
                    "shl" => CoreBinOp::Shl,
                    "ashr" => CoreBinOp::AShr,
                    _ if signed => CoreBinOp::AShr,
                    _ => CoreBinOp::LShr,
                };
                let bty = args[1].ty.as_ref();
                let bcty = match bty {
                    Some(t) => type_to_core_scalar(t)?,
                    None => cty,
                };
                let b_signed = matches!(bty, Some(Type::Int(_, true)));
                let bw = bcty.int_bits().unwrap_or(w);
                self.lower_list_k(
                    args,
                    env,
                    state,
                    Box::new(move |ctx, avs, st1| {
                        let a = avs[0].clone();
                        let b = avs[1].clone();
                        let b_coerced =
                            Self::coerce_int_expr(b.clone(), bcty, cty, false, loc.clone());
                        let do_sh = k(
                            ctx,
                            CoreExpr::BinOp {
                                op: cop,
                                ty: cty,
                                lhs: Box::new(a),
                                rhs: Box::new(b_coerced),
                                loc: loc.clone(),
                            },
                            st1,
                        )?;
                        if !do_check {
                            return Ok(do_sh);
                        }
                        // Check against the wider of (bcty, cty) so truncating a wide RHS never hides >= w!
                        let chk_ty = if bw >= w { bcty } else { cty };
                        let chk_b =
                            Self::coerce_int_expr(b, bcty, chk_ty, b_signed, loc.clone());
                        Ok(guard_if_trap(
                            CoreExpr::BinOp {
                                op: CoreBinOp::UGe,
                                ty: chk_ty,
                                lhs: Box::new(chk_b),
                                rhs: Box::new(int_atom(w as i128, chk_ty)),
                                loc: loc.clone(),
                            },
                            "shift amount >= bit width",
                            do_sh,
                            loc,
                        ))
                    }),
                )
            }

            // Integer / bool / ptr / overloaded f64 comparisons
            "=" | "!=" | "<" | "<=" | ">" | ">=" => {
                let op_ty = args[0].ty_ref();
                let cty = type_to_core_scalar(op_ty)?;
                let cop = if *op_ty == Type::F64 {
                    match op {
                        "=" => CoreBinOp::FEq,
                        "!=" => CoreBinOp::FNe,
                        "<" => CoreBinOp::FLt,
                        "<=" => CoreBinOp::FLe,
                        ">" => CoreBinOp::FGt,
                        _ => CoreBinOp::FGe,
                    }
                } else {
                    let signed = matches!(op_ty, Type::Int(_, true));
                    match op {
                        "=" => CoreBinOp::Eq,
                        "!=" => CoreBinOp::Ne,
                        "<" => if signed { CoreBinOp::SLt } else { CoreBinOp::ULt },
                        "<=" => if signed { CoreBinOp::SLe } else { CoreBinOp::ULe },
                        ">" => if signed { CoreBinOp::SGt } else { CoreBinOp::UGt },
                        _ => if signed { CoreBinOp::SGe } else { CoreBinOp::UGe },
                    }
                };
                self.lower_list_k(
                    args,
                    env,
                    state,
                    Box::new(move |ctx, avs, st1| {
                        k(
                            ctx,
                            CoreExpr::BinOp {
                                op: cop,
                                ty: cty,
                                lhs: Box::new(avs[0].clone()),
                                rhs: Box::new(avs[1].clone()),
                                loc,
                            },
                            st1,
                        )
                    }),
                )
            }

            // Float operations (f64)
            "f+" | "f-" | "f*" | "f/" | "f=" | "f!=" | "f<" | "f<=" | "f>" | "f>=" => {
                let cop = match op {
                    "f+" => CoreBinOp::FAdd,
                    "f-" => CoreBinOp::FSub,
                    "f*" => CoreBinOp::FMul,
                    "f/" => CoreBinOp::FDiv,
                    "f=" => CoreBinOp::FEq,
                    "f!=" => CoreBinOp::FNe,
                    "f<" => CoreBinOp::FLt,
                    "f<=" => CoreBinOp::FLe,
                    "f>" => CoreBinOp::FGt,
                    _ => CoreBinOp::FGe,
                };
                self.lower_list_k(
                    args,
                    env,
                    state,
                    Box::new(move |ctx, avs, st1| {
                        k(
                            ctx,
                            CoreExpr::BinOp {
                                op: cop,
                                ty: CoreType::F64,
                                lhs: Box::new(avs[0].clone()),
                                rhs: Box::new(avs[1].clone()),
                                loc,
                            },
                            st1,
                        )
                    }),
                )
            }

            "fneg" => self.lower_k(
                &args[0],
                env,
                state,
                None,
                Box::new(move |ctx, v, st1| {
                    k(
                        ctx,
                        CoreExpr::UnOp {
                            op: CoreUnOp::FNeg,
                            from_ty: CoreType::F64,
                            to_ty: CoreType::F64,
                            arg: Box::new(v),
                            loc,
                        },
                        st1,
                    )
                }),
            ),

            "f-nan?" => self.lower_k(
                &args[0],
                env,
                state,
                None,
                Box::new(move |ctx, v, st1| {
                    let tmp = ctx.fresh_tmp("fnan");
                    let body = k(
                        ctx,
                        CoreExpr::BinOp {
                            op: CoreBinOp::FNe,
                            ty: CoreType::F64,
                            lhs: Box::new(var_atom(&tmp, CoreType::F64)),
                            rhs: Box::new(var_atom(&tmp, CoreType::F64)),
                            loc: loc.clone(),
                        },
                        st1,
                    )?;
                    Ok(CoreExpr::Let {
                        name: tmp,
                        ty: CoreType::F64,
                        rhs: Box::new(v),
                        body: Box::new(body),
                        loc,
                    })
                }),
            ),

            "i64->f64" | "u64->f64" | "int->f64" | "f64->bits" | "bits->f64" => {
                let (cop, from_ty, to_ty) = match op {
                    "i64->f64" => (CoreUnOp::SiToFp, CoreType::I64, CoreType::F64),
                    "u64->f64" => (CoreUnOp::UiToFp, CoreType::I64, CoreType::F64),
                    "int->f64" => {
                        let aty = args[0].ty_ref();
                        let acty = type_to_core_scalar(aty)?;
                        let cop = if matches!(aty, Type::Int(_, true)) {
                            CoreUnOp::SiToFp
                        } else {
                            CoreUnOp::UiToFp
                        };
                        (cop, acty, CoreType::F64)
                    }
                    "f64->bits" => (CoreUnOp::BitcastF64I64, CoreType::F64, CoreType::I64),
                    _ => (CoreUnOp::BitcastI64F64, CoreType::I64, CoreType::F64),
                };
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, v, st1| {
                        k(
                            ctx,
                            CoreExpr::UnOp {
                                op: cop,
                                from_ty,
                                to_ty,
                                arg: Box::new(v),
                                loc,
                            },
                            st1,
                        )
                    }),
                )
            }

            // Float -> integer conversions ALWAYS trap on NaN, +/-Inf, or out-of-range
            "f64->i64" | "f64->u64" | "f64->int" | "float->i8" | "float->u8" | "float->i16"
            | "float->u16" | "float->i32" | "float->u32" | "float->i64" | "float->u64" => {
                let (w, signed) = match op {
                    "f64->i64" | "float->i64" => (64u32, true),
                    "f64->u64" | "float->u64" => (64u32, false),
                    "float->i8" => (8u32, true),
                    "float->u8" => (8u32, false),
                    "float->i16" => (16u32, true),
                    "float->u16" => (16u32, false),
                    "float->i32" => (32u32, true),
                    "float->u32" => (32u32, false),
                    _ => match type_arg.unwrap_or(ty) {
                        Type::Int(bits, s) => (*bits, *s),
                        _ => (64u32, true),
                    },
                };
                let to_cty = int_core_ty_or_i64(w);
                let cop = if signed {
                    CoreUnOp::FpToSi
                } else {
                    CoreUnOp::FpToUi
                };
                let (lo_op, lo_val, hi_val): (CoreBinOp, f64, f64) = match (w, signed) {
                    (8, false) => (CoreBinOp::FGt, -1.0, 256.0),
                    (16, false) => (CoreBinOp::FGt, -1.0, 65536.0),
                    (32, false) => (CoreBinOp::FGt, -1.0, 4294967296.0),
                    (64, false) => (CoreBinOp::FGt, -1.0, 18446744073709551616.0),
                    (8, true) => (CoreBinOp::FGt, -129.0, 128.0),
                    (16, true) => (CoreBinOp::FGt, -32769.0, 32768.0),
                    (32, true) => (CoreBinOp::FGt, -2147483649.0, 2147483648.0),
                    _ => (
                        CoreBinOp::FGe,
                        -9223372036854775808.0,
                        9223372036854775808.0,
                    ),
                };
                let msg = format!("{} out of range or NaN", op);
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, v, st1| {
                        let fv = ctx.fresh_tmp("fcast");
                        let fa = var_atom(&fv, CoreType::F64);
                        let ok_ce = CoreExpr::BinOp {
                            op: CoreBinOp::And,
                            ty: CoreType::I1,
                            lhs: Box::new(CoreExpr::BinOp {
                                op: lo_op,
                                ty: CoreType::F64,
                                lhs: Box::new(fa.clone()),
                                rhs: Box::new(CoreExpr::Atom(CoreAtom::Float(lo_val))),
                                loc: loc.clone(),
                            }),
                            rhs: Box::new(CoreExpr::BinOp {
                                op: CoreBinOp::FLt,
                                ty: CoreType::F64,
                                lhs: Box::new(fa.clone()),
                                rhs: Box::new(CoreExpr::Atom(CoreAtom::Float(hi_val))),
                                loc: loc.clone(),
                            }),
                            loc: loc.clone(),
                        };
                        let conv = CoreExpr::UnOp {
                            op: cop,
                            from_ty: CoreType::F64,
                            to_ty: to_cty,
                            arg: Box::new(fa),
                            loc: loc.clone(),
                        };
                        let ok_br = k(ctx, conv, st1)?;
                        Ok(CoreExpr::Let {
                            name: fv,
                            ty: CoreType::F64,
                            rhs: Box::new(v),
                            body: Box::new(guard_unless_trap(ok_ce, msg, ok_br, loc.clone())),
                            loc,
                        })
                    }),
                )
            }

            // Integer casts
            "zext" | "sext" | "trunc" => {
                let from_cty = type_to_core_scalar(args[0].ty_ref())?;
                let to_cty = type_to_core_scalar(type_arg.unwrap_or(ty))?;
                let cop = match op {
                    "zext" => CoreUnOp::Zext,
                    "sext" => CoreUnOp::Sext,
                    _ => CoreUnOp::Trunc,
                };
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, v, st1| {
                        if from_cty == to_cty {
                            k(ctx, v, st1)
                        } else {
                            k(
                                ctx,
                                CoreExpr::UnOp {
                                    op: cop,
                                    from_ty: from_cty,
                                    to_ty: to_cty,
                                    arg: Box::new(v),
                                    loc,
                                },
                                st1,
                            )
                        }
                    }),
                )
            }

            // Unaligned byte-slice loads & stores (align 1!)
            "load-le" | "load-be" => {
                let scalar_ty = type_arg.unwrap_or(ty);
                let cty = type_to_core_scalar(scalar_ty)?;
                let nbytes = cty.byte_size(self.ptr_size)?;
                let is_be = op == "load-be";
                let idx_signed = matches!(args[1].ty, Some(Type::Int(_, true)));
                let env_cl = env.clone();
                self.lower_addr_k(
                    &args[0],
                    env,
                    state,
                    Box::new(move |ctx, base, st1| {
                        let env_cl2 = env_cl.clone();
                        ctx.ensure_i64_k(
                            &args[1],
                            &env_cl,
                            st1,
                            Box::new(move |ctx2, off64, st2| {
                                let raw = CoreExpr::Load {
                                    ty: cty,
                                    addr: Box::new(elem_addr(
                                        base,
                                        off64.clone(),
                                        1,
                                        loc.clone(),
                                    )),
                                    align: 1,
                                    loc: loc.clone(),
                                };
                                let val_ce = if is_be {
                                    ctx2.emit_bswap(cty, raw, loc.clone())
                                } else {
                                    raw
                                };
                                let tmp = ctx2.fresh_tmp("ld_le");
                                let cont = k(ctx2, var_atom(&tmp, cty), st2)?;
                                let do_ld = CoreExpr::Let {
                                    name: tmp,
                                    ty: cty,
                                    rhs: Box::new(val_ce),
                                    body: Box::new(cont),
                                    loc: loc.clone(),
                                };
                                Ok(ctx2.maybe_bounds_check(
                                    &args[0], off64, nbytes, &env_cl2, loc, idx_signed, do_ld,
                                ))
                            }),
                        )
                    }),
                )
            }

            "store-le!" | "store-be!" => {
                let scalar_ty = type_arg.unwrap_or_else(|| args[2].ty_ref());
                let cty = type_to_core_scalar(scalar_ty)?;
                let nbytes = cty.byte_size(self.ptr_size)?;
                let is_be = op == "store-be!";
                let idx_signed = matches!(args[1].ty, Some(Type::Int(_, true)));
                let env_cl = env.clone();
                self.lower_addr_k(
                    &args[0],
                    env,
                    state,
                    Box::new(move |ctx, base, st1| {
                        let env_cl2 = env_cl.clone();
                        ctx.ensure_i64_k(
                            &args[1],
                            &env_cl,
                            st1,
                            Box::new(move |ctx2, off64, st2| {
                                let env_cl3 = env_cl2.clone();
                                ctx2.lower_k(
                                    &args[2],
                                    &env_cl2,
                                    st2,
                                    None,
                                    Box::new(move |ctx3, v, st3| {
                                        let sv = if is_be {
                                            ctx3.emit_bswap(cty, v, loc.clone())
                                        } else {
                                            v
                                        };
                                        let cont = k(ctx3, empty_begin(loc.clone()), st3)?;
                                        let do_st = c_seq(
                                            vec![
                                                CoreExpr::Store {
                                                    ty: cty,
                                                    addr: Box::new(elem_addr(
                                                        base,
                                                        off64.clone(),
                                                        1,
                                                        loc.clone(),
                                                    )),
                                                    val: Box::new(sv),
                                                    align: 1,
                                                    loc: loc.clone(),
                                                },
                                                cont,
                                            ],
                                            loc.clone(),
                                        );
                                        Ok(ctx3.maybe_bounds_check(
                                            &args[0], off64, nbytes, &env_cl3, loc, idx_signed,
                                            do_st,
                                        ))
                                    }),
                                )
                            }),
                        )
                    }),
                )
            }

            "box-deref" | "shared-deref" | "in-deref" => {
                let val_ty = ty.clone();
                let op_str = op.to_string();
                let outer_cls = state.cleanups.clone();
                let dr_rslot = if val_ty.is_aggregate() { return_slot } else { None };
                let res_cty = expr_result_core_ty(&val_ty)?;
                let fal = self.layout().type_align(&val_ty)?.max(1);
                self.lower_k_borrow_ptr_scoped(
                    &args[0],
                    env,
                    state,
                    Box::new(move |ctx, ptr, st1, temps| {
                        let paddr = if op_str == "shared-deref" {
                            let Type::Shared(elem_ty) = args[0].ty_ref() else {
                                return Err(format!(
                                    "bedrock [lower]: {}: shared-deref on {}",
                                    loc,
                                    args[0].ty_ref()
                                ));
                            };
                            let (_tsz, _tal, val_off) =
                                ctx.layout().shared_header_layout(elem_ty)?;
                            inbounds_off(ptr, val_off, loc.clone())
                        } else {
                            ptr
                        };
                        let rslot_cl = dr_rslot.clone();
                        let loc_cl = loc.clone();
                        ctx.load_field_k(
                            &val_ty,
                            paddr,
                            fal,
                            loc,
                            dr_rslot.as_ref(),
                            Box::new(move |ctx2, v| {
                                ctx2.finish_with_temp_drops(
                                    &temps,
                                    outer_cls,
                                    st1,
                                    v,
                                    res_cty,
                                    loc_cl,
                                    rslot_cl.as_ref(),
                                    k,
                                )
                            }),
                        )
                    }),
                )
            }

            // Ref/Mut scalar deref & mut-set!
            "deref" => {
                let val_ty = ty.clone();
                self.lower_addr_k(
                    &args[0],
                    env,
                    state,
                    Box::new(move |ctx, ptr_ce, st1| {
                        if matches!(val_ty, Type::Unit | Type::Never) {
                            k(ctx, empty_begin(loc), st1)
                        } else if val_ty.is_aggregate() {
                            k(ctx, ptr_ce, st1)
                        } else {
                            let cty = type_to_core_scalar(&val_ty)?;
                            let al = ctx.layout().type_align(&val_ty)?.max(1);
                            let tmp = ctx.fresh_tmp("drf");
                            let cont = k(ctx, var_atom(&tmp, cty), st1)?;
                            Ok(CoreExpr::Let {
                                name: tmp,
                                ty: cty,
                                rhs: Box::new(CoreExpr::Load {
                                    ty: cty,
                                    addr: Box::new(ptr_ce),
                                    align: al,
                                    loc: loc.clone(),
                                }),
                                body: Box::new(cont),
                                loc,
                            })
                        }
                    }),
                )
            }

            "mut-set!" => {
                let val_ty = args[1].ty_ref().clone();
                let al = self.layout().type_align(&val_ty)?.max(1);
                let env_cl = env.clone();
                self.lower_addr_k(
                    &args[0],
                    env,
                    state,
                    Box::new(move |ctx, ptr_ce, st1| {
                        ctx.lower_k(
                            &args[1],
                            &env_cl,
                            st1,
                            None,
                            Box::new(move |ctx2, v, st2| {
                                let pvar = ctx2.fresh_tmp("ms_ptr");
                                let p_atom = var_atom(&pvar, CoreType::Ptr);
                                let (bind_v, v_atom) =
                                    if matches!(val_ty, Type::Unit | Type::Never) || is_atom(&v) {
                                        (None, v)
                                    } else {
                                        let vcty = expr_result_core_ty(&val_ty)?;
                                        let vn = ctx2.fresh_tmp("ms_val");
                                        let va = var_atom(&vn, vcty);
                                        (Some((vn, vcty, v)), va)
                                    };
                                let cfn = ctx2.cur_fn_name.clone();
                                let old_drop = ctx2.emit_drop_at_addr(
                                    p_atom.clone(),
                                    &val_ty,
                                    al,
                                    loc.clone(),
                                    Some(cfn.as_str()),
                                )?;
                                let wr = if matches!(val_ty, Type::Unit | Type::Never) {
                                    if is_atom(&v_atom) {
                                        empty_begin(loc.clone())
                                    } else {
                                        v_atom
                                    }
                                } else if val_ty.is_aggregate() {
                                    let sz = ctx2.layout().type_size(&val_ty)?;
                                    if sz > 0 {
                                        CoreExpr::Memcpy {
                                            dst: Box::new(p_atom),
                                            src: Box::new(v_atom),
                                            nbytes: Box::new(int_atom(sz as i128, CoreType::I64)),
                                            align: al,
                                            loc: loc.clone(),
                                        }
                                    } else {
                                        empty_begin(loc.clone())
                                    }
                                } else {
                                    CoreExpr::Store {
                                        ty: type_to_core_scalar(&val_ty)?,
                                        addr: Box::new(p_atom),
                                        val: Box::new(v_atom),
                                        align: al,
                                        loc: loc.clone(),
                                    }
                                };
                                let cont = k(ctx2, empty_begin(loc.clone()), st2)?;
                                let inner = CoreExpr::Let {
                                    name: pvar,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(ptr_ce),
                                    body: Box::new(c_seq(vec![old_drop, wr, cont], loc.clone())),
                                    loc: loc.clone(),
                                };
                                match bind_v {
                                    Some((vn, vcty, rhs)) => Ok(CoreExpr::Let {
                                        name: vn,
                                        ty: vcty,
                                        rhs: Box::new(rhs),
                                        body: Box::new(inner),
                                        loc,
                                    }),
                                    None => Ok(inner),
                                }
                            }),
                        )
                    }),
                )
            }

            "swap!" => {
                let val_ty = args[0].ty_ref().clone();
                let sz = self.layout().type_size(&val_ty)?;
                let al = self.layout().type_align(&val_ty)?.max(1);
                let env_cl = env.clone();
                self.lower_addr_k(
                    &args[0],
                    env,
                    state,
                    Box::new(move |ctx, ptr1_ce, st1| {
                        ctx.lower_addr_k(
                            &args[1],
                            &env_cl,
                            st1,
                            Box::new(move |ctx2, ptr2_ce, st2| {
                                let p1 = ctx2.fresh_tmp("sw_p1");
                                let p2 = ctx2.fresh_tmp("sw_p2");
                                let p1_atom = var_atom(&p1, CoreType::Ptr);
                                let p2_atom = var_atom(&p2, CoreType::Ptr);
                                let cont = k(ctx2, empty_begin(loc.clone()), st2)?;
                                let swap_ce = if matches!(val_ty, Type::Unit | Type::Never) || sz == 0 {
                                    cont
                                } else if val_ty.is_aggregate() {
                                    let tmp = ctx2.fresh_tmp("sw_tmp");
                                    let tmp_atom = var_atom(&tmp, CoreType::Ptr);
                                    CoreExpr::Let {
                                        name: tmp,
                                        ty: CoreType::Ptr,
                                        rhs: Box::new(CoreExpr::StackSlot {
                                            size: sz,
                                            align: al,
                                            loc: loc.clone(),
                                        }),
                                        body: Box::new(c_seq(
                                            vec![
                                                CoreExpr::Memcpy {
                                                    dst: Box::new(tmp_atom.clone()),
                                                    src: Box::new(p1_atom.clone()),
                                                    nbytes: Box::new(int_atom(sz as i128, CoreType::I64)),
                                                    align: al,
                                                    loc: loc.clone(),
                                                },
                                                CoreExpr::Memcpy {
                                                    dst: Box::new(p1_atom),
                                                    src: Box::new(p2_atom.clone()),
                                                    nbytes: Box::new(int_atom(sz as i128, CoreType::I64)),
                                                    align: al,
                                                    loc: loc.clone(),
                                                },
                                                CoreExpr::Memcpy {
                                                    dst: Box::new(p2_atom),
                                                    src: Box::new(tmp_atom),
                                                    nbytes: Box::new(int_atom(sz as i128, CoreType::I64)),
                                                    align: al,
                                                    loc: loc.clone(),
                                                },
                                                cont,
                                            ],
                                            loc.clone(),
                                        )),
                                        loc: loc.clone(),
                                    }
                                } else {
                                    let cty = type_to_core_scalar(&val_ty)?;
                                    let v1 = ctx2.fresh_tmp("sw_v1");
                                    let v2 = ctx2.fresh_tmp("sw_v2");
                                    CoreExpr::Let {
                                        name: v1.clone(),
                                        ty: cty,
                                        rhs: Box::new(CoreExpr::Load {
                                            ty: cty,
                                            addr: Box::new(p1_atom.clone()),
                                            align: al,
                                            loc: loc.clone(),
                                        }),
                                        body: Box::new(CoreExpr::Let {
                                            name: v2.clone(),
                                            ty: cty,
                                            rhs: Box::new(CoreExpr::Load {
                                                ty: cty,
                                                addr: Box::new(p2_atom.clone()),
                                                align: al,
                                                loc: loc.clone(),
                                            }),
                                            body: Box::new(c_seq(
                                                vec![
                                                    CoreExpr::Store {
                                                        ty: cty,
                                                        addr: Box::new(p1_atom),
                                                        val: Box::new(var_atom(v2, cty)),
                                                        align: al,
                                                        loc: loc.clone(),
                                                    },
                                                    CoreExpr::Store {
                                                        ty: cty,
                                                        addr: Box::new(p2_atom),
                                                        val: Box::new(var_atom(v1, cty)),
                                                        align: al,
                                                        loc: loc.clone(),
                                                    },
                                                    cont,
                                                ],
                                                loc.clone(),
                                            )),
                                            loc: loc.clone(),
                                        }),
                                        loc: loc.clone(),
                                    }
                                };
                                Ok(CoreExpr::Let {
                                    name: p1,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(ptr1_ce),
                                    body: Box::new(CoreExpr::Let {
                                        name: p2,
                                        ty: CoreType::Ptr,
                                        rhs: Box::new(ptr2_ce),
                                        body: Box::new(swap_ce),
                                        loc: loc.clone(),
                                    }),
                                    loc,
                                })
                            }),
                        )
                    }),
                )
            }

            // Unsafe raw pointer operations
            "null-ptr" => k(self, CoreExpr::Atom(CoreAtom::Null), state),

            "ptr-null?" => self.lower_k(
                &args[0],
                env,
                state,
                None,
                Box::new(move |ctx, p, st1| {
                    k(
                        ctx,
                        CoreExpr::BinOp {
                            op: CoreBinOp::Eq,
                            ty: CoreType::Ptr,
                            lhs: Box::new(p),
                            rhs: Box::new(CoreExpr::Atom(CoreAtom::Null)),
                            loc,
                        },
                        st1,
                    )
                }),
            ),

            "ptr-add" => {
                let elem_ty = match args[0].ty_ref() {
                    Type::Ptr(e) => (**e).clone(),
                    _ => Type::Int(8, false),
                };
                let stride = self.elem_stride(&elem_ty)?.max(1);
                let env_cl = env.clone();
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, p, st1| {
                        ctx.ensure_i64_k(
                            &args[1],
                            &env_cl,
                            st1,
                            Box::new(move |ctx2, idx64, st2| {
                                let off = if stride == 1 {
                                    idx64
                                } else {
                                    CoreExpr::BinOp {
                                        op: CoreBinOp::Mul,
                                        ty: CoreType::I64,
                                        lhs: Box::new(idx64),
                                        rhs: Box::new(int_atom(stride as i128, CoreType::I64)),
                                        loc: loc.clone(),
                                    }
                                };
                                k(
                                    ctx2,
                                    CoreExpr::PtrAdd {
                                        base: Box::new(p),
                                        offset: Box::new(off),
                                        loc,
                                    },
                                    st2,
                                )
                            }),
                        )
                    }),
                )
            }

            "ptr-atomic-load" => {
                let cty = type_to_core_scalar(ty)?;
                let ord = CoreAtomicOrder::from_str_opt(order, CoreAtomicOrder::Acquire);
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, p, st1| {
                        let tmp = ctx.fresh_tmp("acquire");
                        let cont = k(ctx, var_atom(&tmp, cty), st1)?;
                        Ok(CoreExpr::Let {
                            name: tmp,
                            ty: cty,
                            rhs: Box::new(CoreExpr::AtomicLoad {
                                ty: cty,
                                addr: Box::new(p),
                                order: ord,
                                loc: loc.clone(),
                            }),
                            body: Box::new(cont),
                            loc,
                        })
                    }),
                )
            }

            "ptr-read" => {
                let elem_ty = ty.clone();
                let esz = self.layout().type_size(&elem_ty)?;
                let eal = self.layout().type_align(&elem_ty)?.max(1);
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, p, st1| {
                        if matches!(elem_ty, Type::Unit | Type::Never) {
                            let cont = k(ctx, empty_begin(loc.clone()), st1)?;
                            if is_atom(&p) {
                                Ok(cont)
                            } else {
                                Ok(c_seq(vec![p, cont], loc))
                            }
                        } else if elem_ty.is_aggregate() {
                            if let Some(rs) = return_slot {
                                let cp = if esz > 0 {
                                    CoreExpr::Memcpy {
                                        dst: Box::new(rs.clone()),
                                        src: Box::new(p),
                                        nbytes: Box::new(int_atom(esz as i128, CoreType::I64)),
                                        align: eal,
                                        loc: loc.clone(),
                                    }
                                } else {
                                    empty_begin(loc.clone())
                                };
                                let cont = k(ctx, rs, st1)?;
                                Ok(c_seq(vec![cp, cont], loc))
                            } else {
                                let sl = ctx.fresh_tmp("pread");
                                let sl_atom = var_atom(&sl, CoreType::Ptr);
                                let cp = if esz > 0 {
                                    CoreExpr::Memcpy {
                                        dst: Box::new(sl_atom.clone()),
                                        src: Box::new(p),
                                        nbytes: Box::new(int_atom(esz as i128, CoreType::I64)),
                                        align: eal,
                                        loc: loc.clone(),
                                    }
                                } else {
                                    empty_begin(loc.clone())
                                };
                                let cont = k(ctx, sl_atom, st1)?;
                                Ok(CoreExpr::Let {
                                    name: sl,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(CoreExpr::StackSlot {
                                        size: esz.max(1),
                                        align: eal,
                                        loc: loc.clone(),
                                    }),
                                    body: Box::new(c_seq(vec![cp, cont], loc.clone())),
                                    loc,
                                })
                            }
                        } else {
                            let cty = type_to_core_scalar(&elem_ty)?;
                            let tmp = ctx.fresh_tmp("pr");
                            let cont = k(ctx, var_atom(&tmp, cty), st1)?;
                            Ok(CoreExpr::Let {
                                name: tmp,
                                ty: cty,
                                rhs: Box::new(CoreExpr::Load {
                                    ty: cty,
                                    addr: Box::new(p),
                                    align: eal,
                                    loc: loc.clone(),
                                }),
                                body: Box::new(cont),
                                loc,
                            })
                        }
                    }),
                )
            }

            "ptr-write!" => {
                let elem_ty = args[1].ty_ref().clone();
                let esz = self.layout().type_size(&elem_ty)?;
                let eal = self.layout().type_align(&elem_ty)?.max(1);
                let env_cl = env.clone();
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, p, st1| {
                        ctx.lower_k(
                            &args[1],
                            &env_cl,
                            st1,
                            None,
                            Box::new(move |ctx2, v, st2| {
                                let wr = if matches!(elem_ty, Type::Unit | Type::Never) {
                                    c_seq(vec![p, v], loc.clone())
                                } else if elem_ty.is_aggregate() {
                                    if esz > 0 {
                                        CoreExpr::Memcpy {
                                            dst: Box::new(p),
                                            src: Box::new(v),
                                            nbytes: Box::new(int_atom(esz as i128, CoreType::I64)),
                                            align: eal,
                                            loc: loc.clone(),
                                        }
                                    } else {
                                        c_seq(vec![p, v], loc.clone())
                                    }
                                } else {
                                    CoreExpr::Store {
                                        ty: type_to_core_scalar(&elem_ty)?,
                                        addr: Box::new(p),
                                        val: Box::new(v),
                                        align: eal,
                                        loc: loc.clone(),
                                    }
                                };
                                let cont = k(ctx2, empty_begin(loc.clone()), st2)?;
                                Ok(c_seq(vec![wr, cont], loc))
                            }),
                        )
                    }),
                )
            }

            "ptr-cast" | "slice-as-ptr" => self.lower_k(&args[0], env, state, None, k),

            "ptr-to-int" | "int-to-ptr" => {
                let (cop, from_ty, to_ty) = if op == "ptr-to-int" {
                    (CoreUnOp::PtrToInt, CoreType::Ptr, CoreType::I64)
                } else {
                    (CoreUnOp::IntToPtr, CoreType::I64, CoreType::Ptr)
                };
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, v, st1| {
                        k(
                            ctx,
                            CoreExpr::UnOp {
                                op: cop,
                                from_ty,
                                to_ty,
                                arg: Box::new(v),
                                loc,
                            },
                            st1,
                        )
                    }),
                )
            }

            "ptr-alloc" | "ptr-try-alloc" | "ptr-alloc-uninit" => {
                let rt_sym = match op {
                    "ptr-try-alloc" => "bedrock_try_alloc",
                    "ptr-alloc-uninit" => "bedrock_alloc_uninit",
                    _ => "bedrock_alloc",
                };
                self.need_rt(rt_sym);
                let elem_ty = match ty {
                    Type::Ptr(e) => (**e).clone(),
                    _ => type_arg.cloned().unwrap_or(Type::Int(8, false)),
                };
                let eal = self.layout().type_align(&elem_ty)?.max(1);
                let stride = self.elem_stride(&elem_ty)?.max(1);
                let rt_name = rt_sym.to_string();
                let is_try = op == "ptr-try-alloc";
                self.ensure_i64_k(
                    &args[0],
                    env,
                    state,
                    Box::new(move |ctx, cnt64, st1| {
                        if is_try {
                            let pvar = ctx.fresh_tmp("tryalloc_p");
                            let cont = k(ctx, var_atom(&pvar, CoreType::Ptr), st1)?;
                            return Ok(CoreExpr::Let {
                                name: pvar,
                                ty: CoreType::Ptr,
                                rhs: Box::new(CoreExpr::CallC {
                                    fn_name: rt_name,
                                    args: vec![
                                        cnt64,
                                        int_atom(stride as i128, CoreType::I64),
                                        int_atom(eal as i128, CoreType::I64),
                                    ],
                                    ret_type: CoreType::Ptr,
                                    loc: loc.clone(),
                                }),
                                body: Box::new(cont),
                                loc,
                            });
                        }
                        let bvar = ctx.fresh_tmp("palloc_sz");
                        let zvar = ctx.fresh_tmp("palloc_z");
                        let svar = ctx.fresh_tmp("palloc_safe");
                        let pvar = ctx.fresh_tmp("palloc_p");
                        let cont = k(ctx, var_atom(&pvar, CoreType::Ptr), st1)?;
                        let alloc_body = CoreExpr::Let {
                            name: zvar.clone(),
                            ty: CoreType::I1,
                            rhs: Box::new(CoreExpr::BinOp {
                                op: CoreBinOp::Eq,
                                ty: CoreType::I64,
                                lhs: Box::new(var_atom(&bvar, CoreType::I64)),
                                rhs: Box::new(int_atom(0, CoreType::I64)),
                                loc: loc.clone(),
                            }),
                            body: Box::new(CoreExpr::Let {
                                name: svar.clone(),
                                ty: CoreType::I64,
                                rhs: Box::new(CoreExpr::If {
                                    cond: Box::new(var_atom(&zvar, CoreType::I1)),
                                    then_br: Box::new(int_atom(1, CoreType::I64)),
                                    else_br: Box::new(var_atom(&bvar, CoreType::I64)),
                                    tys: vec![CoreType::I64],
                                    loc: loc.clone(),
                                }),
                                body: Box::new(CoreExpr::Let {
                                    name: pvar,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(CoreExpr::CallC {
                                        fn_name: rt_name,
                                        args: vec![
                                            var_atom(&svar, CoreType::I64),
                                            int_atom(eal as i128, CoreType::I64),
                                        ],
                                        ret_type: CoreType::Ptr,
                                        loc: loc.clone(),
                                    }),
                                    body: Box::new(cont),
                                    loc: loc.clone(),
                                }),
                                loc: loc.clone(),
                            }),
                            loc: loc.clone(),
                        };
                        Ok(ctx.wrap_checked_alloc_bytes(
                            cnt64,
                            stride,
                            "ptr-alloc size overflow",
                            &bvar,
                            alloc_body,
                            loc,
                        ))
                    }),
                )
            }

            "ptr-copy!" => {
                let elem_ty = match args[0].ty_ref() {
                    Type::Ptr(e) => (**e).clone(),
                    _ => type_arg.cloned().unwrap_or(Type::Int(8, false)),
                };
                let eal = self.layout().type_align(&elem_ty)?.max(1);
                let stride = self.elem_stride(&elem_ty)?;
                let env_cl = env.clone();
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, d, st1| {
                        let env_cl2 = env_cl.clone();
                        ctx.lower_k(
                            &args[1],
                            &env_cl,
                            st1,
                            None,
                            Box::new(move |ctx2, s, st2| {
                                ctx2.ensure_i64_k(
                                    &args[2],
                                    &env_cl2,
                                    st2,
                                    Box::new(move |ctx3, cnt64, st3| {
                                        let dv = ctx3.fresh_tmp("pcopy_dst");
                                        let sv = ctx3.fresh_tmp("pcopy_src");
                                        let cv = ctx3.fresh_tmp("pcopy_cnt");
                                        let cont = k(ctx3, empty_begin(loc.clone()), st3)?;
                                        let inner = if stride == 0 {
                                            cont
                                        } else {
                                            let pos = ctx3.fresh_tmp("pcopy_pos");
                                            let nbytes = if stride == 1 {
                                                var_atom(&cv, CoreType::I64)
                                            } else {
                                                CoreExpr::BinOp {
                                                    op: CoreBinOp::Mul,
                                                    ty: CoreType::I64,
                                                    lhs: Box::new(var_atom(&cv, CoreType::I64)),
                                                    rhs: Box::new(int_atom(
                                                        stride as i128,
                                                        CoreType::I64,
                                                    )),
                                                    loc: loc.clone(),
                                                }
                                            };
                                            c_seq(
                                                vec![
                                                    CoreExpr::Let {
                                                        name: pos.clone(),
                                                        ty: CoreType::I1,
                                                        rhs: Box::new(CoreExpr::BinOp {
                                                            op: CoreBinOp::UGt,
                                                            ty: CoreType::I64,
                                                            lhs: Box::new(var_atom(
                                                                &cv,
                                                                CoreType::I64,
                                                            )),
                                                            rhs: Box::new(int_atom(
                                                                0,
                                                                CoreType::I64,
                                                            )),
                                                            loc: loc.clone(),
                                                        }),
                                                        body: Box::new(CoreExpr::If {
                                                            cond: Box::new(var_atom(
                                                                &pos,
                                                                CoreType::I1,
                                                            )),
                                                            then_br: Box::new(CoreExpr::Memcpy {
                                                                dst: Box::new(var_atom(
                                                                    &dv,
                                                                    CoreType::Ptr,
                                                                )),
                                                                src: Box::new(var_atom(
                                                                    &sv,
                                                                    CoreType::Ptr,
                                                                )),
                                                                nbytes: Box::new(nbytes),
                                                                align: eal,
                                                                loc: loc.clone(),
                                                            }),
                                                            else_br: Box::new(empty_begin(
                                                                loc.clone(),
                                                            )),
                                                            tys: Vec::new(),
                                                            loc: loc.clone(),
                                                        }),
                                                        loc: loc.clone(),
                                                    },
                                                    cont,
                                                ],
                                                loc.clone(),
                                            )
                                        };
                                        Ok(CoreExpr::Let {
                                            name: dv,
                                            ty: CoreType::Ptr,
                                            rhs: Box::new(d),
                                            body: Box::new(CoreExpr::Let {
                                                name: sv,
                                                ty: CoreType::Ptr,
                                                rhs: Box::new(s),
                                                body: Box::new(CoreExpr::Let {
                                                    name: cv,
                                                    ty: CoreType::I64,
                                                    rhs: Box::new(cnt64),
                                                    body: Box::new(inner),
                                                    loc: loc.clone(),
                                                }),
                                                loc: loc.clone(),
                                            }),
                                            loc,
                                        })
                                    }),
                                )
                            }),
                        )
                    }),
                )
            }

            "ptr-realloc!" => {
                self.need_rt("bedrock_realloc");
                let elem_ty = match ty {
                    Type::Ptr(e) => (**e).clone(),
                    _ => type_arg.cloned().unwrap_or(Type::Int(8, false)),
                };
                let eal = self.layout().type_align(&elem_ty)?.max(1);
                let stride = self.elem_stride(&elem_ty)?.max(1);
                let env_cl = env.clone();
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, p, st1| {
                        let env_cl2 = env_cl.clone();
                        ctx.ensure_i64_k(
                            &args[1],
                            &env_cl,
                            st1,
                            Box::new(move |ctx2, old_cnt64, st2| {
                                ctx2.ensure_i64_k(
                                    &args[2],
                                    &env_cl2,
                                    st2,
                                    Box::new(move |ctx3, new_cnt64, st3| {
                                        let pv = ctx3.fresh_tmp("prealloc_p");
                                        let old_sz = ctx3.fresh_tmp("prealloc_old");
                                        let new_sz = ctx3.fresh_tmp("prealloc_new");
                                        let rv = ctx3.fresh_tmp("prealloc_r");
                                        let cont = k(ctx3, var_atom(&rv, CoreType::Ptr), st3)?;
                                        let call_ce = CoreExpr::Let {
                                            name: rv,
                                            ty: CoreType::Ptr,
                                            rhs: Box::new(CoreExpr::CallC {
                                                fn_name: "bedrock_realloc".to_string(),
                                                args: vec![
                                                    var_atom(&pv, CoreType::Ptr),
                                                    var_atom(&old_sz, CoreType::I64),
                                                    var_atom(&new_sz, CoreType::I64),
                                                    int_atom(eal as i128, CoreType::I64),
                                                ],
                                                ret_type: CoreType::Ptr,
                                                loc: loc.clone(),
                                            }),
                                            body: Box::new(cont),
                                            loc: loc.clone(),
                                        };
                                        let with_new = ctx3.wrap_checked_alloc_bytes(
                                            new_cnt64,
                                            stride,
                                            "ptr-realloc! new size overflow",
                                            &new_sz,
                                            call_ce,
                                            loc.clone(),
                                        );
                                        let with_old = ctx3.wrap_checked_alloc_bytes(
                                            old_cnt64,
                                            stride,
                                            "ptr-realloc! old size overflow",
                                            &old_sz,
                                            with_new,
                                            loc.clone(),
                                        );
                                        Ok(CoreExpr::Let {
                                            name: pv,
                                            ty: CoreType::Ptr,
                                            rhs: Box::new(p),
                                            body: Box::new(with_old),
                                            loc,
                                        })
                                    }),
                                )
                            }),
                        )
                    }),
                )
            }

            "ptr-free!" => {
                self.need_rt("bedrock_free");
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, p, st1| {
                        let pv = ctx.fresh_tmp("pfree");
                        let cont = k(ctx, empty_begin(loc.clone()), st1)?;
                        Ok(CoreExpr::Let {
                            name: pv.clone(),
                            ty: CoreType::Ptr,
                            rhs: Box::new(p),
                            body: Box::new(c_seq(
                                vec![
                                    CoreExpr::CallC {
                                        fn_name: "bedrock_free".to_string(),
                                        args: vec![var_atom(&pv, CoreType::Ptr)],
                                        ret_type: CoreType::Void,
                                        loc: loc.clone(),
                                    },
                                    cont,
                                ],
                                loc.clone(),
                            )),
                            loc,
                        })
                    }),
                )
            }

            "ptr-drop!" => {
                let elem_ty = match args[0].ty_ref() {
                    Type::Ptr(e) => (**e).clone(),
                    _ => Type::Int(8, false),
                };
                let eal = self.layout().type_align(&elem_ty)?.max(1);
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, p, st1| {
                        let pv = ctx.fresh_tmp("pdrop");
                        let cfn = ctx.cur_fn_name.clone();
                        let dr = ctx.emit_drop_at_addr(
                            var_atom(&pv, CoreType::Ptr),
                            &elem_ty,
                            eal,
                            loc.clone(),
                            Some(cfn.as_str()),
                        )?;
                        let cont = k(ctx, empty_begin(loc.clone()), st1)?;
                        Ok(CoreExpr::Let {
                            name: pv,
                            ty: CoreType::Ptr,
                            rhs: Box::new(p),
                            body: Box::new(c_seq(vec![dr, cont], loc.clone())),
                            loc,
                        })
                    }),
                )
            }

            "slice-from-raw-parts" => {
                let env_cl = env.clone();
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, p, st1| {
                        if args.len() >= 2 {
                            ctx.lower_k(
                                &args[1],
                                &env_cl,
                                st1,
                                None,
                                Box::new(move |ctx2, len_v, st2| {
                                    let cont = k(ctx2, p, st2)?;
                                    if is_atom(&len_v) {
                                        Ok(cont)
                                    } else {
                                        Ok(c_seq(vec![len_v, cont], loc))
                                    }
                                }),
                            )
                        } else {
                            k(ctx, p, st1)
                        }
                    }),
                )
            }

            "ref-as-ptr" | "mut-as-ptr" | "mut-from-ref" => {
                self.lower_addr_k(&args[0], env, state, k)
            }

            // Heap Box<T>
            "box-new" => {
                self.need_rt("bedrock_alloc_uninit");
                let val_e = &args[0];
                let elem_ty = val_e.ty_ref().clone();
                let raw_esz = self.layout().type_size(&elem_ty)?;
                let esz = raw_esz.max(1);
                let eal = self.layout().type_align(&elem_ty)?.max(1);
                if elem_ty.is_aggregate() && self.expr_cannot_abort(val_e) {
                    let bp = self.fresh_tmp("box");
                    let bp_atom = var_atom(&bp, CoreType::Ptr);
                    let bp_cl = bp_atom.clone();
                    let loc_cl = loc.clone();
                    let inner = self.lower_k(
                        val_e,
                        env,
                        state,
                        Some(bp_atom),
                        Box::new(move |ctx, v, st1| {
                            let wr = if raw_esz > 0 && !is_same_ptr_atom(&v, &bp_cl) {
                                CoreExpr::Memcpy {
                                    dst: Box::new(bp_cl.clone()),
                                    src: Box::new(v),
                                    nbytes: Box::new(int_atom(raw_esz as i128, CoreType::I64)),
                                    align: eal,
                                    loc: loc_cl.clone(),
                                }
                            } else {
                                empty_begin(loc_cl.clone())
                            };
                            let cont = k(ctx, bp_cl, st1)?;
                            Ok(c_seq(vec![wr, cont], loc_cl))
                        }),
                    )?;
                    Ok(CoreExpr::Let {
                        name: bp,
                        ty: CoreType::Ptr,
                        rhs: Box::new(CoreExpr::CallC {
                            fn_name: "bedrock_alloc_uninit".to_string(),
                            args: vec![
                                int_atom(esz as i128, CoreType::I64),
                                int_atom(eal as i128, CoreType::I64),
                            ],
                            ret_type: CoreType::Ptr,
                            loc: loc.clone(),
                        }),
                        body: Box::new(inner),
                        loc,
                    })
                } else {
                    self.lower_k(
                        val_e,
                        env,
                        state,
                        None,
                        Box::new(move |ctx, v, st1| {
                            let bp = ctx.fresh_tmp("box");
                            let bp_atom = var_atom(&bp, CoreType::Ptr);
                            let wr = if matches!(elem_ty, Type::Unit | Type::Never) {
                                if is_atom(&v) {
                                    empty_begin(loc.clone())
                                } else {
                                    v
                                }
                            } else if elem_ty.is_aggregate() {
                                if raw_esz > 0 {
                                    CoreExpr::Memcpy {
                                        dst: Box::new(bp_atom.clone()),
                                        src: Box::new(v),
                                        nbytes: Box::new(int_atom(
                                            raw_esz as i128,
                                            CoreType::I64,
                                        )),
                                        align: eal,
                                        loc: loc.clone(),
                                    }
                                } else {
                                    empty_begin(loc.clone())
                                }
                            } else {
                                CoreExpr::Store {
                                    ty: type_to_core_scalar(&elem_ty)?,
                                    addr: Box::new(bp_atom.clone()),
                                    val: Box::new(v),
                                    align: eal,
                                    loc: loc.clone(),
                                }
                            };
                            let cont = k(ctx, bp_atom, st1)?;
                            Ok(CoreExpr::Let {
                                name: bp,
                                ty: CoreType::Ptr,
                                rhs: Box::new(CoreExpr::CallC {
                                    fn_name: "bedrock_alloc_uninit".to_string(),
                                    args: vec![
                                        int_atom(esz as i128, CoreType::I64),
                                        int_atom(eal as i128, CoreType::I64),
                                    ],
                                    ret_type: CoreType::Ptr,
                                    loc: loc.clone(),
                                }),
                                body: Box::new(c_seq(vec![wr, cont], loc.clone())),
                                loc,
                            })
                        }),
                    )
                }
            }

            "box-unbox" => {
                self.need_rt("bedrock_free");
                let elem_ty = ty.clone();
                let esz = self.layout().type_size(&elem_ty)?;
                let eal = self.layout().type_align(&elem_ty)?.max(1);
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, bp, st1| {
                        let bpv = ctx.fresh_tmp("unbox_p");
                        let bp_atom = var_atom(&bpv, CoreType::Ptr);
                        let free_ce = CoreExpr::CallC {
                            fn_name: "bedrock_free".to_string(),
                            args: vec![bp_atom.clone()],
                            ret_type: CoreType::Void,
                            loc: loc.clone(),
                        };
                        let inner = if matches!(elem_ty, Type::Unit | Type::Never) {
                            let cont = k(ctx, empty_begin(loc.clone()), st1)?;
                            c_seq(vec![free_ce, cont], loc.clone())
                        } else if elem_ty.is_aggregate() {
                            if let Some(rs) = return_slot {
                                let cp = if esz > 0 {
                                    CoreExpr::Memcpy {
                                        dst: Box::new(rs.clone()),
                                        src: Box::new(bp_atom),
                                        nbytes: Box::new(int_atom(esz as i128, CoreType::I64)),
                                        align: eal,
                                        loc: loc.clone(),
                                    }
                                } else {
                                    empty_begin(loc.clone())
                                };
                                let cont = k(ctx, rs, st1)?;
                                c_seq(vec![cp, free_ce, cont], loc.clone())
                            } else {
                                let sl = ctx.fresh_tmp("unbox_v");
                                let sl_atom = var_atom(&sl, CoreType::Ptr);
                                let cp = if esz > 0 {
                                    CoreExpr::Memcpy {
                                        dst: Box::new(sl_atom.clone()),
                                        src: Box::new(bp_atom),
                                        nbytes: Box::new(int_atom(esz as i128, CoreType::I64)),
                                        align: eal,
                                        loc: loc.clone(),
                                    }
                                } else {
                                    empty_begin(loc.clone())
                                };
                                let cont = k(ctx, sl_atom, st1)?;
                                CoreExpr::Let {
                                    name: sl,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(CoreExpr::StackSlot {
                                        size: esz.max(1),
                                        align: eal,
                                        loc: loc.clone(),
                                    }),
                                    body: Box::new(c_seq(vec![cp, free_ce, cont], loc.clone())),
                                    loc: loc.clone(),
                                }
                            }
                        } else {
                            let cty = type_to_core_scalar(&elem_ty)?;
                            let vv = ctx.fresh_tmp("unbox_v");
                            let cont = k(ctx, var_atom(&vv, cty), st1)?;
                            CoreExpr::Let {
                                name: vv,
                                ty: cty,
                                rhs: Box::new(CoreExpr::Load {
                                    ty: cty,
                                    addr: Box::new(bp_atom),
                                    align: eal,
                                    loc: loc.clone(),
                                }),
                                body: Box::new(c_seq(vec![free_ce, cont], loc.clone())),
                                loc: loc.clone(),
                            }
                        };
                        Ok(CoreExpr::Let {
                            name: bpv,
                            ty: CoreType::Ptr,
                            rhs: Box::new(bp),
                            body: Box::new(inner),
                            loc,
                        })
                    }),
                )
            }

            // Shared<T>
            "share" => {
                self.need_rt("bedrock_alloc_uninit");
                let val_e = &args[0];
                let elem_ty = val_e.ty_ref().clone();
                let (tsz, tal, val_off) = self.layout().shared_header_layout(&elem_ty)?;
                let esz = self.layout().type_size(&elem_ty)?;
                let eal = self.layout().type_align(&elem_ty)?.max(1);
                if elem_ty.is_aggregate() && self.expr_cannot_abort(val_e) {
                    let sp_v = self.fresh_tmp("sh");
                    let sp_atom = var_atom(&sp_v, CoreType::Ptr);
                    let pv = self.fresh_tmp("sh_pay");
                    let pv_atom = var_atom(&pv, CoreType::Ptr);
                    let wr_rc = CoreExpr::Store {
                        ty: CoreType::I64,
                        addr: Box::new(sp_atom.clone()),
                        val: Box::new(int_atom(1, CoreType::I64)),
                        align: 8,
                        loc: loc.clone(),
                    };
                    let pv_cl = pv_atom.clone();
                    let sp_cl = sp_atom.clone();
                    let loc_cl = loc.clone();
                    let inner = self.lower_k(
                        val_e,
                        env,
                        state,
                        Some(pv_atom),
                        Box::new(move |ctx, v, st1| {
                            let wr_val = if esz > 0 && !is_same_ptr_atom(&v, &pv_cl) {
                                CoreExpr::Memcpy {
                                    dst: Box::new(pv_cl),
                                    src: Box::new(v),
                                    nbytes: Box::new(int_atom(esz as i128, CoreType::I64)),
                                    align: eal,
                                    loc: loc_cl.clone(),
                                }
                            } else {
                                empty_begin(loc_cl.clone())
                            };
                            let cont = k(ctx, sp_cl, st1)?;
                            Ok(c_seq(vec![wr_val, cont], loc_cl))
                        }),
                    )?;
                    Ok(CoreExpr::Let {
                        name: sp_v,
                        ty: CoreType::Ptr,
                        rhs: Box::new(CoreExpr::CallC {
                            fn_name: "bedrock_alloc_uninit".to_string(),
                            args: vec![
                                int_atom(tsz as i128, CoreType::I64),
                                int_atom(tal as i128, CoreType::I64),
                            ],
                            ret_type: CoreType::Ptr,
                            loc: loc.clone(),
                        }),
                        body: Box::new(c_seq(
                            vec![
                                wr_rc,
                                CoreExpr::Let {
                                    name: pv,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(inbounds_off(sp_atom, val_off, loc.clone())),
                                    body: Box::new(inner),
                                    loc: loc.clone(),
                                },
                            ],
                            loc.clone(),
                        )),
                        loc,
                    })
                } else {
                    self.lower_k(
                        val_e,
                        env,
                        state,
                        None,
                        Box::new(move |ctx, v, st1| {
                            let sp_v = ctx.fresh_tmp("sh");
                            let sp_atom = var_atom(&sp_v, CoreType::Ptr);
                            let vptr = inbounds_off(sp_atom.clone(), val_off, loc.clone());
                            let wr_rc = CoreExpr::Store {
                                ty: CoreType::I64,
                                addr: Box::new(sp_atom.clone()),
                                val: Box::new(int_atom(1, CoreType::I64)),
                                align: 8,
                                loc: loc.clone(),
                            };
                            let wr_val = if matches!(elem_ty, Type::Unit | Type::Never) {
                                if is_atom(&v) {
                                    empty_begin(loc.clone())
                                } else {
                                    v
                                }
                            } else if elem_ty.is_aggregate() {
                                if esz > 0 {
                                    CoreExpr::Memcpy {
                                        dst: Box::new(vptr),
                                        src: Box::new(v),
                                        nbytes: Box::new(int_atom(esz as i128, CoreType::I64)),
                                        align: eal,
                                        loc: loc.clone(),
                                    }
                                } else {
                                    empty_begin(loc.clone())
                                }
                            } else {
                                CoreExpr::Store {
                                    ty: type_to_core_scalar(&elem_ty)?,
                                    addr: Box::new(vptr),
                                    val: Box::new(v),
                                    align: eal,
                                    loc: loc.clone(),
                                }
                            };
                            let cont = k(ctx, sp_atom, st1)?;
                            Ok(CoreExpr::Let {
                                name: sp_v,
                                ty: CoreType::Ptr,
                                rhs: Box::new(CoreExpr::CallC {
                                    fn_name: "bedrock_alloc_uninit".to_string(),
                                    args: vec![
                                        int_atom(tsz as i128, CoreType::I64),
                                        int_atom(tal as i128, CoreType::I64),
                                    ],
                                    ret_type: CoreType::Ptr,
                                    loc: loc.clone(),
                                }),
                                body: Box::new(c_seq(vec![wr_rc, wr_val, cont], loc.clone())),
                                loc,
                            })
                        }),
                    )
                }
            }

            "shared-clone" | "retain" => self.lower_k_borrow_ptr(
                &args[0],
                env,
                state,
                Box::new(move |ctx, sptr, st1| {
                    let sp_v = ctx.fresh_tmp("sh_cl");
                    let old_v = ctx.fresh_tmp("sh_inc");
                    let cont = k(ctx, var_atom(&sp_v, CoreType::Ptr), st1)?;
                    Ok(CoreExpr::Let {
                        name: sp_v.clone(),
                        ty: CoreType::Ptr,
                        rhs: Box::new(sptr),
                        body: Box::new(CoreExpr::Let {
                            name: old_v,
                            ty: CoreType::I64,
                            rhs: Box::new(CoreExpr::AtomicRmw {
                                op: CoreAtomicRmwOp::Add,
                                ty: CoreType::I64,
                                addr: Box::new(var_atom(&sp_v, CoreType::Ptr)),
                                delta: Box::new(int_atom(1, CoreType::I64)),
                                order: CoreAtomicOrder::Relaxed,
                                loc: loc.clone(),
                            }),
                            body: Box::new(cont),
                            loc: loc.clone(),
                        }),
                        loc,
                    })
                }),
            ),

            "shared-ref-count" => self.lower_k_borrow_ptr(
                &args[0],
                env,
                state,
                Box::new(move |ctx, sptr, st1| {
                    let rc = ctx.fresh_tmp("sh_rc");
                    let cont = k(ctx, var_atom(&rc, CoreType::I64), st1)?;
                    Ok(CoreExpr::Let {
                        name: rc,
                        ty: CoreType::I64,
                        rhs: Box::new(CoreExpr::AtomicLoad {
                            ty: CoreType::I64,
                            addr: Box::new(sptr),
                            order: CoreAtomicOrder::Acquire,
                            loc: loc.clone(),
                        }),
                        body: Box::new(cont),
                        loc,
                    })
                }),
            ),

            // Epoch-based reclamation
            "epoch-load" => self.lower_addr_k(
                &args[0],
                env,
                state,
                Box::new(move |ctx, aptr, st1| {
                    let pv = ctx.fresh_tmp("ep_ld");
                    let cont = k(ctx, var_atom(&pv, CoreType::Ptr), st1)?;
                    Ok(CoreExpr::Let {
                        name: pv,
                        ty: CoreType::Ptr,
                        rhs: Box::new(CoreExpr::AtomicLoad {
                            ty: CoreType::Ptr,
                            addr: Box::new(aptr),
                            order: CoreAtomicOrder::SeqCst,
                            loc: loc.clone(),
                        }),
                        body: Box::new(cont),
                        loc,
                    })
                }),
            ),

            "epoch-retire" => {
                self.need_rt("bedrock_epoch_retire");
                let arg_ty = args[0].ty_ref();
                let drop_fn_atom = match arg_ty {
                    Type::Shared(_) => {
                        CoreExpr::Atom(CoreAtom::FnPtr(self.get_or_make_shared_drop(arg_ty)?))
                    }
                    Type::Box(_) => {
                        CoreExpr::Atom(CoreAtom::FnPtr(self.get_or_make_box_drop(arg_ty)?))
                    }
                    _ => CoreExpr::Atom(CoreAtom::Null),
                };
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, p, st1| {
                        let ret_ce = CoreExpr::CallC {
                            fn_name: "bedrock_epoch_retire".to_string(),
                            args: vec![p, drop_fn_atom],
                            ret_type: CoreType::Void,
                            loc: loc.clone(),
                        };
                        let cont = k(ctx, empty_begin(loc.clone()), st1)?;
                        Ok(c_seq(vec![ret_ce, cont], loc))
                    }),
                )
            }

            // Arena allocations
            "arena-alloc" => {
                self.need_rt("bedrock_arena_alloc_uninit");
                let ar_e = &args[0];
                let val_e = &args[1];
                let elem_ty = val_e.ty_ref().clone();
                let raw_esz = self.layout().type_size(&elem_ty)?;
                let esz = raw_esz.max(1);
                let eal = self.layout().type_align(&elem_ty)?.max(1);
                let env_cl = env.clone();
                self.lower_k(
                    ar_e,
                    env,
                    state,
                    None,
                    Box::new(move |ctx, ar, st1| {
                        if elem_ty.is_aggregate() && ctx.expr_cannot_abort(val_e) {
                            let p = ctx.fresh_tmp("ar_p");
                            let p_atom = var_atom(&p, CoreType::Ptr);
                            let p_cl = p_atom.clone();
                            let loc_cl = loc.clone();
                            let inner = ctx.lower_k(
                                val_e,
                                &env_cl,
                                st1,
                                Some(p_atom),
                                Box::new(move |ctx2, v, st2| {
                                    let wr = if raw_esz > 0 && !is_same_ptr_atom(&v, &p_cl) {
                                        CoreExpr::Memcpy {
                                            dst: Box::new(p_cl.clone()),
                                            src: Box::new(v),
                                            nbytes: Box::new(int_atom(
                                                raw_esz as i128,
                                                CoreType::I64,
                                            )),
                                            align: eal,
                                            loc: loc_cl.clone(),
                                        }
                                    } else {
                                        empty_begin(loc_cl.clone())
                                    };
                                    let cont = k(ctx2, p_cl, st2)?;
                                    Ok(c_seq(vec![wr, cont], loc_cl))
                                }),
                            )?;
                            Ok(CoreExpr::Let {
                                name: p,
                                ty: CoreType::Ptr,
                                rhs: Box::new(CoreExpr::CallC {
                                    fn_name: "bedrock_arena_alloc_uninit".to_string(),
                                    args: vec![
                                        ar,
                                        int_atom(esz as i128, CoreType::I64),
                                        int_atom(eal as i128, CoreType::I64),
                                    ],
                                    ret_type: CoreType::Ptr,
                                    loc: loc.clone(),
                                }),
                                body: Box::new(inner),
                                loc,
                            })
                        } else {
                            ctx.lower_k(
                                val_e,
                                &env_cl,
                                st1,
                                None,
                                Box::new(move |ctx2, v, st2| {
                                    let p = ctx2.fresh_tmp("ar_p");
                                    let p_atom = var_atom(&p, CoreType::Ptr);
                                    let wr = if matches!(elem_ty, Type::Unit | Type::Never) {
                                        if is_atom(&v) {
                                            empty_begin(loc.clone())
                                        } else {
                                            v
                                        }
                                    } else if elem_ty.is_aggregate() {
                                        if raw_esz > 0 {
                                            CoreExpr::Memcpy {
                                                dst: Box::new(p_atom.clone()),
                                                src: Box::new(v),
                                                nbytes: Box::new(int_atom(
                                                    raw_esz as i128,
                                                    CoreType::I64,
                                                )),
                                                align: eal,
                                                loc: loc.clone(),
                                            }
                                        } else {
                                            empty_begin(loc.clone())
                                        }
                                    } else {
                                        CoreExpr::Store {
                                            ty: type_to_core_scalar(&elem_ty)?,
                                            addr: Box::new(p_atom.clone()),
                                            val: Box::new(v),
                                            align: eal,
                                            loc: loc.clone(),
                                        }
                                    };
                                    let cont = k(ctx2, p_atom, st2)?;
                                    Ok(CoreExpr::Let {
                                        name: p,
                                        ty: CoreType::Ptr,
                                        rhs: Box::new(CoreExpr::CallC {
                                            fn_name: "bedrock_arena_alloc_uninit".to_string(),
                                            args: vec![
                                                ar,
                                                int_atom(esz as i128, CoreType::I64),
                                                int_atom(eal as i128, CoreType::I64),
                                            ],
                                            ret_type: CoreType::Ptr,
                                            loc: loc.clone(),
                                        }),
                                        body: Box::new(c_seq(vec![wr, cont], loc.clone())),
                                        loc,
                                    })
                                }),
                            )
                        }
                    }),
                )
            }

            "arena-alloc-slice" => {
                self.need_rt("bedrock_arena_alloc");
                let elem_ty = match ty {
                    Type::In(_, inner) => match inner.as_ref() {
                        Type::Slice(e, _) => (**e).clone(),
                        _ => type_arg.cloned().unwrap_or(Type::Int(8, false)),
                    },
                    Type::Slice(e, _) => (**e).clone(),
                    _ => type_arg.cloned().unwrap_or(Type::Int(8, false)),
                };
                let esz = self.layout().type_size(&elem_ty)?.max(1);
                let eal = self.layout().type_align(&elem_ty)?.max(1);
                let stride = align_up(esz, eal);
                let max_bytes: u128 = (1u128 << (8 * self.ptr_size - 1)) - 1;
                let max_cnt: i128 = (max_bytes / (stride as u128)) as i128;
                let init_e = args.get(2);
                let static_zero = match init_e {
                    None => true,
                    Some(ie) => {
                        matches!(ie.kind, ExprKind::Int(0) | ExprKind::Bool(false))
                            || matches!(elem_ty, Type::Unit | Type::Never)
                    }
                };
                let env_cl = env.clone();
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, ar, st1| {
                        let env_cl2 = env_cl.clone();
                        ctx.ensure_i64_k(
                            &args[1],
                            &env_cl,
                            st1,
                            Box::new(move |ctx2, cnt, st2| {
                                let do_alloc = move |ctx3: &mut LowerCtx<'a>,
                                                     init_val: Option<CoreExpr>,
                                                     st3: LState<'a>|
                                 -> Result<CoreExpr, String> {
                                    let (bind_init, init_a) = match init_val {
                                        None => (None, None),
                                        Some(iv) => {
                                            if static_zero || is_atom(&iv) {
                                                (None, Some(iv))
                                            } else {
                                                let init_cty = if elem_ty.is_aggregate() {
                                                    CoreType::Ptr
                                                } else {
                                                    type_to_core_scalar(&elem_ty)?
                                                };
                                                let vtmp = ctx3.fresh_tmp("ar_init");
                                                let va = var_atom(&vtmp, init_cty);
                                                (Some((vtmp, init_cty, iv)), Some(va))
                                            }
                                        }
                                    };
                                    let cnt_v = ctx3.fresh_tmp("ar_cnt");
                                    let cnt_a = var_atom(&cnt_v, CoreType::I64);
                                    let nbytes = if stride == 1 {
                                        cnt_a.clone()
                                    } else {
                                        CoreExpr::BinOp {
                                            op: CoreBinOp::Mul,
                                            ty: CoreType::I64,
                                            lhs: Box::new(cnt_a.clone()),
                                            rhs: Box::new(int_atom(stride as i128, CoreType::I64)),
                                            loc: loc.clone(),
                                        }
                                    };
                                    let p = ctx3.fresh_tmp("ar_sl");
                                    let p_a = var_atom(&p, CoreType::Ptr);
                                    let fill_ce = if static_zero {
                                        empty_begin(loc.clone())
                                    } else {
                                        let ia_val = init_a.unwrap();
                                        let iv = ctx3.fresh_tmp("ar_i");
                                        let ia = var_atom(&iv, CoreType::I64);
                                        let off = if stride == 1 {
                                            ia.clone()
                                        } else {
                                            CoreExpr::BinOp {
                                                op: CoreBinOp::Mul,
                                                ty: CoreType::I64,
                                                lhs: Box::new(ia.clone()),
                                                rhs: Box::new(int_atom(
                                                    stride as i128,
                                                    CoreType::I64,
                                                )),
                                                loc: loc.clone(),
                                            }
                                        };
                                        let dst = CoreExpr::PtrAdd {
                                            base: Box::new(p_a.clone()),
                                            offset: Box::new(off),
                                            loc: loc.clone(),
                                        };
                                        let wr = if elem_ty.is_aggregate() {
                                            CoreExpr::Memcpy {
                                                dst: Box::new(dst),
                                                src: Box::new(ia_val),
                                                nbytes: Box::new(int_atom(
                                                    esz as i128,
                                                    CoreType::I64,
                                                )),
                                                align: eal,
                                                loc: loc.clone(),
                                            }
                                        } else {
                                            CoreExpr::Store {
                                                ty: type_to_core_scalar(&elem_ty)?,
                                                addr: Box::new(dst),
                                                val: Box::new(ia_val),
                                                align: eal,
                                                loc: loc.clone(),
                                            }
                                        };
                                        CoreExpr::Loop {
                                            label: None,
                                            bindings: vec![(
                                                iv,
                                                CoreType::I64,
                                                int_atom(0, CoreType::I64),
                                            )],
                                            body: Box::new(CoreExpr::If {
                                                cond: Box::new(CoreExpr::BinOp {
                                                    op: CoreBinOp::ULt,
                                                    ty: CoreType::I64,
                                                    lhs: Box::new(ia.clone()),
                                                    rhs: Box::new(cnt_a.clone()),
                                                    loc: loc.clone(),
                                                }),
                                                then_br: Box::new(c_seq(
                                                    vec![
                                                        wr,
                                                        CoreExpr::Continue {
                                                            label: None,
                                                            args: vec![CoreExpr::BinOp {
                                                                op: CoreBinOp::Add,
                                                                ty: CoreType::I64,
                                                                lhs: Box::new(ia),
                                                                rhs: Box::new(int_atom(
                                                                    1,
                                                                    CoreType::I64,
                                                                )),
                                                                loc: loc.clone(),
                                                            }],
                                                            loc: loc.clone(),
                                                        },
                                                    ],
                                                    loc.clone(),
                                                )),
                                                else_br: Box::new(CoreExpr::Break {
                                                    label: None,
                                                    vals: Vec::new(),
                                                    loc: loc.clone(),
                                                }),
                                                tys: Vec::new(),
                                                loc: loc.clone(),
                                            }),
                                            res_tys: Vec::new(),
                                            loc: loc.clone(),
                                        }
                                    };
                                    let cont = k(ctx3, p_a, st3)?;
                                    let alloc_ce = CoreExpr::Let {
                                        name: p,
                                        ty: CoreType::Ptr,
                                        rhs: Box::new(CoreExpr::CallC {
                                            fn_name: "bedrock_arena_alloc".to_string(),
                                            args: vec![
                                                ar,
                                                nbytes,
                                                int_atom(eal as i128, CoreType::I64),
                                            ],
                                            ret_type: CoreType::Ptr,
                                            loc: loc.clone(),
                                        }),
                                        body: Box::new(c_seq(vec![fill_ce, cont], loc.clone())),
                                        loc: loc.clone(),
                                    };
                                    let checked_ce = CoreExpr::Let {
                                        name: cnt_v,
                                        ty: CoreType::I64,
                                        rhs: Box::new(cnt),
                                        body: Box::new(guard_if_trap(
                                            CoreExpr::BinOp {
                                                op: CoreBinOp::UGt,
                                                ty: CoreType::I64,
                                                lhs: Box::new(cnt_a),
                                                rhs: Box::new(int_atom(max_cnt, CoreType::I64)),
                                                loc: loc.clone(),
                                            },
                                            "arena-alloc-slice size overflow",
                                            alloc_ce,
                                            loc.clone(),
                                        )),
                                        loc: loc.clone(),
                                    };
                                    match bind_init {
                                        Some((vtmp, init_cty, iv)) => Ok(CoreExpr::Let {
                                            name: vtmp,
                                            ty: init_cty,
                                            rhs: Box::new(iv),
                                            body: Box::new(checked_ce),
                                            loc,
                                        }),
                                        None => Ok(checked_ce),
                                    }
                                };
                                if static_zero {
                                    do_alloc(ctx2, None, st2)
                                } else {
                                    ctx2.lower_k(
                                        init_e.unwrap(),
                                        &env_cl2,
                                        st2,
                                        None,
                                        Box::new(move |ctx3, iv, st3| do_alloc(ctx3, Some(iv), st3)),
                                    )
                                }
                            }),
                        )
                    }),
                )
            }

            // Atomics
            "atomic-u64-new" | "atomic-new" => self.lower_k(
                &args[0],
                env,
                state,
                None,
                Box::new(move |ctx, init_v, st1| {
                    let sl = ctx.fresh_tmp("au64");
                    let sl_atom = var_atom(&sl, CoreType::Ptr);
                    let cont = k(ctx, sl_atom.clone(), st1)?;
                    Ok(CoreExpr::Let {
                        name: sl,
                        ty: CoreType::Ptr,
                        rhs: Box::new(CoreExpr::StackSlot {
                            size: 8,
                            align: 8,
                            loc: loc.clone(),
                        }),
                        body: Box::new(c_seq(
                            vec![
                                CoreExpr::Store {
                                    ty: CoreType::I64,
                                    addr: Box::new(sl_atom),
                                    val: Box::new(init_v),
                                    align: 8,
                                    loc: loc.clone(),
                                },
                                cont,
                            ],
                            loc.clone(),
                        )),
                        loc,
                    })
                }),
            ),

            "atomic-ptr-new" => {
                let psz = self.ptr_size;
                self.lower_k(
                    &args[0],
                    env,
                    state,
                    None,
                    Box::new(move |ctx, init_v, st1| {
                        let sl = ctx.fresh_tmp("aptr");
                        let sl_atom = var_atom(&sl, CoreType::Ptr);
                        let cont = k(ctx, sl_atom.clone(), st1)?;
                        Ok(CoreExpr::Let {
                            name: sl,
                            ty: CoreType::Ptr,
                            rhs: Box::new(CoreExpr::StackSlot {
                                size: psz,
                                align: psz,
                                loc: loc.clone(),
                            }),
                            body: Box::new(c_seq(
                                vec![
                                    CoreExpr::Store {
                                        ty: CoreType::Ptr,
                                        addr: Box::new(sl_atom),
                                        val: Box::new(init_v),
                                        align: psz,
                                        loc: loc.clone(),
                                    },
                                    cont,
                                ],
                                loc.clone(),
                            )),
                            loc,
                        })
                    }),
                )
            }

            "atomic-load" | "atomic-ptr-load" => {
                let aty = if op == "atomic-ptr-load" {
                    CoreType::Ptr
                } else {
                    CoreType::I64
                };
                let ord = CoreAtomicOrder::from_str_opt(order, CoreAtomicOrder::Acquire);
                self.lower_addr_k(
                    &args[0],
                    env,
                    state,
                    Box::new(move |ctx, addr, st1| {
                        let tmp = ctx.fresh_tmp("ald");
                        let cont = k(ctx, var_atom(&tmp, aty), st1)?;
                        Ok(CoreExpr::Let {
                            name: tmp,
                            ty: aty,
                            rhs: Box::new(CoreExpr::AtomicLoad {
                                ty: aty,
                                addr: Box::new(addr),
                                order: ord,
                                loc: loc.clone(),
                            }),
                            body: Box::new(cont),
                            loc,
                        })
                    }),
                )
            }

            "atomic-store!" | "atomic-ptr-store!" => {
                let is_ptr = op == "atomic-ptr-store!";
                let aty = if is_ptr {
                    CoreType::Ptr
                } else {
                    CoreType::I64
                };
                let default_ord = if is_ptr {
                    CoreAtomicOrder::SeqCst
                } else {
                    CoreAtomicOrder::Release
                };
                let ord = CoreAtomicOrder::from_str_opt(order, default_ord);
                let env_cl = env.clone();
                self.lower_addr_k(
                    &args[0],
                    env,
                    state,
                    Box::new(move |ctx, addr, st1| {
                        ctx.lower_k(
                            &args[1],
                            &env_cl,
                            st1,
                            None,
                            Box::new(move |ctx2, v, st2| {
                                let st_ce = CoreExpr::AtomicStore {
                                    ty: aty,
                                    addr: Box::new(addr),
                                    val: Box::new(v),
                                    order: ord,
                                    loc: loc.clone(),
                                };
                                let cont = k(ctx2, empty_begin(loc.clone()), st2)?;
                                Ok(c_seq(vec![st_ce, cont], loc))
                            }),
                        )
                    }),
                )
            }

            "atomic-ptr-swap!" | "atomic-shared-swap!" => {
                let ord = CoreAtomicOrder::from_str_opt(order, CoreAtomicOrder::SeqCst);
                let env_cl = env.clone();
                self.lower_addr_k(
                    &args[0],
                    env,
                    state,
                    Box::new(move |ctx, addr, st1| {
                        ctx.lower_k(
                            &args[1],
                            &env_cl,
                            st1,
                            None,
                            Box::new(move |ctx2, v, st2| {
                                let tmp = ctx2.fresh_tmp("axchg");
                                let cont = k(ctx2, var_atom(&tmp, CoreType::Ptr), st2)?;
                                Ok(CoreExpr::Let {
                                    name: tmp,
                                    ty: CoreType::Ptr,
                                    rhs: Box::new(CoreExpr::AtomicXchg {
                                        ty: CoreType::Ptr,
                                        addr: Box::new(addr),
                                        val: Box::new(v),
                                        order: ord,
                                        loc: loc.clone(),
                                    }),
                                    body: Box::new(cont),
                                    loc,
                                })
                            }),
                        )
                    }),
                )
            }

            "atomic-fetch-add!" | "atomic-fetch-sub!" => {
                let rmw_op = if op == "atomic-fetch-add!" {
                    CoreAtomicRmwOp::Add
                } else {
                    CoreAtomicRmwOp::Sub
                };
                let ord = CoreAtomicOrder::from_str_opt(order, CoreAtomicOrder::AcqRel);
                let env_cl = env.clone();
                self.lower_addr_k(
                    &args[0],
                    env,
                    state,
                    Box::new(move |ctx, addr, st1| {
                        ctx.lower_k(
                            &args[1],
                            &env_cl,
                            st1,
                            None,
                            Box::new(move |ctx2, delta, st2| {
                                let tmp = ctx2.fresh_tmp("armw");
                                let cont = k(ctx2, var_atom(&tmp, CoreType::I64), st2)?;
                                Ok(CoreExpr::Let {
                                    name: tmp,
                                    ty: CoreType::I64,
                                    rhs: Box::new(CoreExpr::AtomicRmw {
                                        op: rmw_op,
                                        ty: CoreType::I64,
                                        addr: Box::new(addr),
                                        delta: Box::new(delta),
                                        order: ord,
                                        loc: loc.clone(),
                                    }),
                                    body: Box::new(cont),
                                    loc,
                                })
                            }),
                        )
                    }),
                )
            }

            "atomic-cas!" => {
                let ord = CoreAtomicOrder::from_str_opt(order, CoreAtomicOrder::AcqRel);
                let env_cl = env.clone();
                self.lower_addr_k(
                    &args[0],
                    env,
                    state,
                    Box::new(move |ctx, addr, st1| {
                        let env_cl2 = env_cl.clone();
                        ctx.lower_k(
                            &args[1],
                            &env_cl,
                            st1,
                            None,
                            Box::new(move |ctx2, exp_v, st2| {
                                ctx2.lower_k(
                                    &args[2],
                                    &env_cl2,
                                    st2,
                                    None,
                                    Box::new(move |ctx3, des_v, st3| {
                                        let tmp = ctx3.fresh_tmp("acas");
                                        let cont = k(ctx3, var_atom(&tmp, CoreType::I1), st3)?;
                                        Ok(CoreExpr::Let {
                                            name: tmp,
                                            ty: CoreType::I1,
                                            rhs: Box::new(CoreExpr::AtomicCas {
                                                ty: CoreType::I64,
                                                addr: Box::new(addr),
                                                expected: Box::new(exp_v),
                                                desired: Box::new(des_v),
                                                order: ord,
                                                loc: loc.clone(),
                                            }),
                                            body: Box::new(cont),
                                            loc,
                                        })
                                    }),
                                )
                            }),
                        )
                    }),
                )
            }

            "atomic-ptr-cas!" => {
                let ord = CoreAtomicOrder::from_str_opt(order, CoreAtomicOrder::AcqRel);
                let env_cl = env.clone();
                self.lower_addr_k(
                    &args[0],
                    env,
                    state,
                    Box::new(move |ctx, addr, st1| {
                        let env_cl2 = env_cl.clone();
                        ctx.lower_k_borrow_ptr(
                            &args[1],
                            &env_cl,
                            st1,
                            Box::new(move |ctx2, exp_v, st2| {
                                ctx2.lower_k(
                                    &args[2],
                                    &env_cl2,
                                    st2,
                                    None,
                                    Box::new(move |ctx3, des_v, st3| {
                                        let tmp = ctx3.fresh_tmp("acas");
                                        let cont = k(ctx3, var_atom(&tmp, CoreType::I1), st3)?;
                                        Ok(CoreExpr::Let {
                                            name: tmp,
                                            ty: CoreType::I1,
                                            rhs: Box::new(CoreExpr::AtomicCas {
                                                ty: CoreType::Ptr,
                                                addr: Box::new(addr),
                                                expected: Box::new(exp_v),
                                                desired: Box::new(des_v),
                                                order: ord,
                                                loc: loc.clone(),
                                            }),
                                            body: Box::new(cont),
                                            loc,
                                        })
                                    }),
                                )
                            }),
                        )
                    }),
                )
            }

            _ => Err(format!(
                "bedrock [lower]: {}: unsupported primitive `{}` in `{}`",
                loc, op, self.cur_fn_name
            )),
        }
    }
}


// ============================================================================
// Function Lowering, Codegen Attributes, & Top-Level Entrypoint
// ============================================================================

enum EntryWrap {
    Spill {
        slot_name: String,
        param_name: String,
        cty: CoreType,
        sz: usize,
        al: usize,
        loc: Loc,
    },
    ActorField {
        core_name: String,
        foff: usize,
        loc: Loc,
    },
}

fn canonical_effect_ref_in(r: &KRef, effects: &HashMap<KRef, DEffect>) -> KRef {
    if effects.contains_key(r) {
        return r.clone();
    }
    let mut matches: Vec<&KRef> = effects.keys().filter(|k| k.name == r.name).collect();
    matches.sort_by_key(|k| ref_sort_key(k));
    if let Some(first) = matches.first() {
        return (*first).clone();
    }
    r.clone()
}

fn compute_abort_layout_in(
    cr: &KRef,
    effects: &HashMap<KRef, DEffect>,
    layout: &LayoutEnv<'_>,
) -> Result<AbortLayout, String> {
    let ps = effects
        .get(cr)
        .map(|ed| ed.params.as_slice())
        .unwrap_or(&[]);
    if ps.is_empty() {
        return Ok(AbortLayout {
            size: 0,
            align: 1,
            fields: Vec::new(),
        });
    }
    let mut off = 0usize;
    let mut max_al = 1usize;
    let mut fields = Vec::with_capacity(ps.len());
    for p in ps {
        let sz = layout.type_size(&p.ty)?;
        let fal = layout.type_align(&p.ty)?.max(1);
        let aoff = align_up(off, fal);
        fields.push((p.ty.clone(), aoff, sz, fal));
        off = aoff + sz;
        max_al = max_al.max(fal);
    }
    Ok(AbortLayout {
        size: align_up(off, max_al),
        align: max_al,
        fields,
    })
}

impl<'a> LowerCtx<'a> {
    fn type_freeze(&self, ty: &Type, memo: &mut HashMap<Type, bool>) -> bool {
        if let Some(&v) = memo.get(ty) {
            return v;
        }
        // Cycles through Box are treated as not frozen
        memo.insert(ty.clone(), false);
        let res = match ty {
            Type::Int(_, _)
            | Type::Bool
            | Type::F64
            | Type::Unit
            | Type::Never
            | Type::Simd(_, _) => true,
            Type::Array(e, _) | Type::Slice(e, _) | Type::Box(e) => self.type_freeze(e, memo),
            Type::Struct(sref, targs) => match self.layout().struct_layout(sref, targs) {
                Ok(info) => info
                    .field_types
                    .values()
                    .all(|fty| self.type_freeze(fty, memo)),
                Err(_) => false,
            },
            Type::Union(uref, targs) => match self.layout().union_layout(uref, targs) {
                Ok(ul) => ul
                    .variants
                    .iter()
                    .all(|v| v.field_types.values().all(|fty| self.type_freeze(fty, memo))),
                Err(_) => false,
            },
            _ => false,
        };
        memo.insert(ty.clone(), res);
        res
    }

    fn safe_param_align(&self, pty: &Type) -> Result<Option<usize>, String> {
        let al = self.layout().type_align(pty)?;
        let canon = canonicalize_ty(pty, &self.spec.structs, &self.spec.unions);
        if al > 1 && !self.packed_inner_types.contains(&canon) {
            Ok(Some(al))
        } else {
            Ok(None)
        }
    }

    fn spec_fn_core_attrs(
        &self,
        sf: &SpecFn,
        abi: &FnAbi,
        freeze_memo: &mut HashMap<Type, bool>,
    ) -> Result<CoreFnAttrs, String> {
        let mut attrs = CoreFnAttrs {
            inline: sf.attrs.inline,
            cold: sf.attrs.cold,
            target_features: sf.attrs.target.clone(),
            ..CoreFnAttrs::default()
        };
        let internal = !sf.is_export;
        if !internal {
            if !abi.sret && abi.ret_types.len() == 1 {
                attrs.c_ret_ext = c_type_ext_attr(&abi.ret_type);
            }
            for (idx, p) in sf.params.iter().enumerate() {
                if p.mode == Mode::Owned {
                    if let Some(ext) = c_type_ext_attr(&p.ty) {
                        attrs.c_param_ext.insert(idx, ext);
                    }
                }
            }
            return Ok(attrs);
        }
        let sret = abi.sret;
        let apay = abi.apayload;
        let ref_may_mut = self.ref_may_mutate_fns.contains(&sf.name);

        for (idx, p) in sf.params.iter().enumerate() {
            let cpn = &abi.c_params[idx].0;
            match p.mode {
                Mode::Mut => {
                    attrs.noalias.insert(cpn.clone());
                }
                Mode::Ref => {
                    if !ref_may_mut && self.type_freeze(&p.ty, freeze_memo) {
                        attrs.noalias.insert(cpn.clone());
                        attrs.readonly.insert(cpn.clone());
                    }
                }
                Mode::Owned => {}
            }
            if matches!(p.mode, Mode::Ref | Mode::Mut) && !matches!(p.ty, Type::Slice(_, _)) {
                let sz = self.layout().type_size(&p.ty)?;
                if sz > 0 {
                    attrs
                        .param_deref
                        .insert(cpn.clone(), (sz, self.safe_param_align(&p.ty)?));
                }
            } else if p.mode == Mode::Owned && p.ty.is_aggregate() {
                let sz = self.layout().type_size(&p.ty)?;
                if sz > 0 {
                    attrs
                        .param_deref
                        .insert(cpn.clone(), (sz, self.safe_param_align(&p.ty)?));
                }
            }
        }
        if sret {
            attrs.noalias.insert("__sret".to_string());
            attrs.writeonly.insert("__sret".to_string());
            let sz = self.layout().type_size(&abi.ret_type)?.max(1);
            let al = self.layout().type_align(&abi.ret_type)?.max(1);
            attrs
                .param_deref
                .insert("__sret".to_string(), (sz, if al > 1 { Some(al) } else { None }));
        }
        if apay {
            attrs.noalias.insert("__apayload".to_string());
            attrs.writeonly.insert("__apayload".to_string());
            let sz = abi.apayload_size.max(1);
            let al = abi.apayload_align.max(1);
            attrs.param_deref.insert(
                "__apayload".to_string(),
                (sz, if al > 1 { Some(al) } else { None }),
            );
        }
        Ok(attrs)
    }

    fn lower_spec_fn(
        &mut self,
        sf: &'a SpecFn,
        freeze_memo: &mut HashMap<Type, bool>,
    ) -> Result<CoreFn, String> {
        let abi = self
            .fn_abi_map
            .get(&sf.name)
            .cloned()
            .ok_or_else(|| format!("bedrock [lower]: missing ABI for fn `{}`", sf.name))?;
        let addr_taken = find_addr_taken_vars(&sf.body, &self.fn_abi_map, &self.import_c_map);

        self.cur_fn_name = sf.name.clone();
        self.cur_abi = Some(abi.clone());
        self.cur_addr_taken = addr_taken;
        self.tmp_counter = 0;
        self.reserved_names = sf.params.iter().map(|p| p.name.clone()).collect();
        for (cn, _) in &abi.c_params {
            self.reserved_names.insert(cn.clone());
        }
        self.reserved_names.insert("__sret".to_string());
        self.reserved_names.insert("__apayload".to_string());
        self.next_local_tag = -1;
        self.handler_edges.clear();
        self.var_meta_by_core.clear();
        self.view_join_carry_abort.clear();

        let mut init_env: VarEnv = HashMap::new();
        let mut init_live: BTreeSet<String> = BTreeSet::new();
        let mut init_cleanups: Vec<Cleanup<'a>> = Vec::new();
        let mut entry_wraps: Vec<EntryWrap> = Vec::new();

        for (idx, p) in sf.params.iter().enumerate() {
            let pn = &p.name;
            let cpn = &abi.c_params[idx].0;
            let pm = p.mode;
            let pty = &p.ty;
            if matches!(pm, Mode::Ref | Mode::Mut) && matches!(pty, Type::Slice(_, _)) {
                self.record_var_meta(cpn, pty, false);
                init_env.insert(
                    pn.clone(),
                    VarInfo {
                        core_name: cpn.clone(),
                        mode: pm,
                        ty: pty.clone(),
                        in_slot: false,
                        core_ty: CoreType::Ptr,
                    },
                );
            } else if matches!(pm, Mode::Ref | Mode::Mut) && pty.is_aggregate() {
                self.record_var_meta(cpn, pty, true);
                init_env.insert(
                    pn.clone(),
                    VarInfo {
                        core_name: cpn.clone(),
                        mode: pm,
                        ty: pty.clone(),
                        in_slot: true,
                        core_ty: CoreType::Ptr,
                    },
                );
            } else if matches!(pm, Mode::Ref | Mode::Mut) {
                let cty = if matches!(pty, Type::Unit | Type::Never) {
                    CoreType::I8
                } else {
                    type_to_core_scalar(pty)?
                };
                self.record_var_meta(cpn, pty, true);
                init_env.insert(
                    pn.clone(),
                    VarInfo {
                        core_name: cpn.clone(),
                        mode: pm,
                        ty: pty.clone(),
                        in_slot: true,
                        core_ty: cty,
                    },
                );
            } else if pty.is_aggregate() {
                let is_res = self.layout().is_resource(pty);
                self.record_var_meta(cpn, pty, true);
                init_env.insert(
                    pn.clone(),
                    VarInfo {
                        core_name: cpn.clone(),
                        mode: Mode::Owned,
                        ty: pty.clone(),
                        in_slot: true,
                        core_ty: CoreType::Ptr,
                    },
                );
                if is_res {
                    init_live.insert(cpn.clone());
                    init_cleanups.push(Cleanup::DropVar {
                        var_core_name: cpn.clone(),
                        ty: pty.clone(),
                        in_slot: true,
                        loc: sf.loc.clone(),
                    });
                }
            } else if matches!(pty, Type::Unit | Type::Never) {
                self.record_var_meta(cpn, pty, false);
                init_env.insert(
                    pn.clone(),
                    VarInfo {
                        core_name: cpn.clone(),
                        mode: Mode::Owned,
                        ty: pty.clone(),
                        in_slot: false,
                        core_ty: CoreType::I8,
                    },
                );
            } else if self.cur_addr_taken.contains(pn) {
                let cty = type_to_core_scalar(pty)?;
                let slot_name = self.fresh_tmp(&format!("{}_slot", cpn));
                let is_res = self.layout().is_resource(pty);
                let sz = self.layout().type_size(pty)?.max(1);
                let al = self.layout().type_align(pty)?.max(1);
                self.record_var_meta(&slot_name, pty, true);
                init_env.insert(
                    pn.clone(),
                    VarInfo {
                        core_name: slot_name.clone(),
                        mode: Mode::Owned,
                        ty: pty.clone(),
                        in_slot: true,
                        core_ty: cty,
                    },
                );
                if is_res {
                    init_live.insert(slot_name.clone());
                    init_cleanups.push(Cleanup::DropVar {
                        var_core_name: slot_name.clone(),
                        ty: pty.clone(),
                        in_slot: true,
                        loc: sf.loc.clone(),
                    });
                }
                entry_wraps.push(EntryWrap::Spill {
                    slot_name,
                    param_name: cpn.clone(),
                    cty,
                    sz,
                    al,
                    loc: sf.loc.clone(),
                });
            } else {
                let cty = type_to_core_scalar(pty)?;
                let is_res = self.layout().is_resource(pty);
                self.record_var_meta(cpn, pty, false);
                init_env.insert(
                    pn.clone(),
                    VarInfo {
                        core_name: cpn.clone(),
                        mode: Mode::Owned,
                        ty: pty.clone(),
                        in_slot: false,
                        core_ty: cty,
                    },
                );
                if is_res {
                    init_live.insert(cpn.clone());
                    init_cleanups.push(Cleanup::DropVar {
                        var_core_name: cpn.clone(),
                        ty: pty.clone(),
                        in_slot: false,
                        loc: sf.loc.clone(),
                    });
                }
            }
        }

        // For actor message handlers (`Actor__on__Msg`), bind non-shadowed actor state fields
        // directly into `init_env` pointing into `self`'s struct fields!
        if sf.name.contains("__on__") {
            if let Some(first_p) = sf.params.first() {
                if first_p.name == "self" {
                    if let Type::Struct(ref sref, ref targs) = first_p.ty {
                        if let Ok(sinfo) = self.layout().struct_layout(sref, targs) {
                            let mut fnames: Vec<String> =
                                sinfo.field_offsets.keys().cloned().collect();
                            fnames.sort();
                            for fname in fnames {
                                if !init_env.contains_key(&fname) {
                                    let foff = sinfo.field_offsets[&fname];
                                    let fty = sinfo.field_types[&fname].clone();
                                    let cn = self.fresh_tmp(&format!("self_{}", fname));
                                    let in_sl = !matches!(
                                        fty,
                                        Type::Slice(_, _) | Type::Unit | Type::Never
                                    );
                                    let cty = if matches!(fty, Type::Unit | Type::Never) {
                                        CoreType::I8
                                    } else if fty.is_aggregate() {
                                        CoreType::Ptr
                                    } else {
                                        type_to_core_scalar(&fty)?
                                    };
                                    self.record_var_meta(&cn, &fty, in_sl);
                                    init_env.insert(
                                        fname,
                                        VarInfo {
                                            core_name: cn.clone(),
                                            mode: Mode::Mut,
                                            ty: fty,
                                            in_slot: in_sl,
                                            core_ty: cty,
                                        },
                                    );
                                    entry_wraps.push(EntryWrap::ActorField {
                                        core_name: cn,
                                        foff,
                                        loc: sf.loc.clone(),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        // Seed lexical facts & entry `Assume`s from `sf.requires` on non-exported, unchecked fns
        let mut init_facts = LFacts::empty();
        let entry_assumes = if !sf.is_export && !self.checked && !sf.requires.is_empty() {
            let mut flat = Vec::new();
            for req in &sf.requires {
                init_facts = Self::extract_ip_facts(req, &init_env, &init_facts, true);
                flatten_ip_and(req, &mut flat);
            }
            self.lower_assume_conjuncts(&flat, &init_env, &sf.loc)
        } else {
            Vec::new()
        };

        let init_state = LState {
            cleanups: init_cleanups,
            live_vars: init_live,
            handlers: Vec::new(),
            loop_ctx: None,
            user_loops: Vec::new(),
            facts: init_facts,
        };
        let sret_slot = if abi.sret {
            Some(var_atom("__sret", CoreType::Ptr))
        } else {
            None
        };
        let fn_loc = sf.loc.clone();
        let raw_body = self.lower_k(
            &sf.body,
            &init_env,
            init_state,
            sret_slot,
            Box::new(move |ctx, val, st_end| ctx.emit_fn_return(val, &st_end, fn_loc)),
        )?;

        let mut final_body = if entry_assumes.is_empty() {
            raw_body
        } else {
            let mut seq = entry_assumes;
            seq.push(raw_body);
            c_seq(seq, sf.loc.clone())
        };

        for w in entry_wraps.into_iter().rev() {
            final_body = match w {
                EntryWrap::Spill {
                    slot_name,
                    param_name,
                    cty,
                    sz,
                    al,
                    loc,
                } => CoreExpr::Let {
                    name: slot_name.clone(),
                    ty: CoreType::Ptr,
                    rhs: Box::new(CoreExpr::StackSlot {
                        size: sz,
                        align: al,
                        loc: loc.clone(),
                    }),
                    body: Box::new(c_seq(
                        vec![
                            CoreExpr::Store {
                                ty: cty,
                                addr: Box::new(var_atom(&slot_name, CoreType::Ptr)),
                                val: Box::new(var_atom(&param_name, cty)),
                                align: al,
                                loc: loc.clone(),
                            },
                            final_body,
                        ],
                        loc.clone(),
                    )),
                    loc,
                },
                EntryWrap::ActorField {
                    core_name,
                    foff,
                    loc,
                } => CoreExpr::Let {
                    name: core_name,
                    ty: CoreType::Ptr,
                    rhs: Box::new(inbounds_off(
                        var_atom("self", CoreType::Ptr),
                        foff,
                        loc.clone(),
                    )),
                    body: Box::new(final_body),
                    loc,
                },
            };
        }

        let attrs = self.spec_fn_core_attrs(sf, &abi, freeze_memo)?;
        Ok(CoreFn {
            name: sf.name.clone(),
            export: sf.is_export,
            params: abi.c_params,
            ret_types: abi.ret_types,
            body: final_body,
            loc: sf.loc.clone(),
            attrs,
        })
    }
}

pub fn lower_to_core_ir(
    spec: &SpecProg,
    tgt: &BuildTarget,
    opts: &LowerOptions,
) -> Result<CoreProg, String> {
    let ptr_size = tgt.pointer_size;
    let layout = LayoutEnv {
        structs: &spec.structs,
        unions: &spec.unions,
        ptr_size,
    };

    // Build trapped obligation location sets (--unknown=trap)
    let mut trapped_loc_set: HashSet<LocKey> = HashSet::new();
    let mut uncheckable_trapped_loc_set: HashSet<LocKey> = HashSet::new();
    for o in &opts.trapped_obls {
        if let Some(k) = loc_key(&o.loc) {
            trapped_loc_set.insert(k.clone());
            let r = o.reason.as_str();
            if r.starts_with("precondition")
                || r.starts_with("postcondition")
                || r.starts_with("loop invariant")
                || r.starts_with("slice length agreement")
            {
                uncheckable_trapped_loc_set.insert(k);
            }
        }
    }

    // Map C imports by both c_name and Bedrock name
    let mut import_c_map: HashMap<String, &DImportC> = HashMap::new();
    for im in &spec.imports_c {
        import_c_map.insert(im.c_name.clone(), im);
        import_c_map.insert(im.name.clone(), im);
    }

    // Deterministic content-addressed 31-bit positive abort tag IDs
    let mut raw_aborts: Vec<KRef> = Vec::new();
    for (eref, ed) in &spec.effects {
        if ed.kind == EffectKind::Abort {
            raw_aborts.push(eref.clone());
        }
    }
    for f in &spec.fns {
        for ab in &f.abort_effects {
            raw_aborts.push(canonical_effect_ref_in(ab, &spec.effects));
        }
        let mut body_aborts = Vec::new();
        collect_all_aborts_in_expr(&f.body, &mut body_aborts);
        for ab in body_aborts {
            raw_aborts.push(canonical_effect_ref_in(&ab, &spec.effects));
        }
    }
    raw_aborts.sort_by_key(ref_sort_key);
    raw_aborts.dedup();

    let mut abort_id_map: HashMap<KRef, i32> = HashMap::new();
    let mut used_ids: HashSet<i32> = HashSet::new();
    for aref in &raw_aborts {
        let key = format!(
            "bedrock-abort-id/v1:{}:{}",
            aref.mod_path.as_deref().unwrap_or(""),
            aref.name
        );
        let hex = sha256_hex(key.as_bytes());
        let raw = u32::from_str_radix(&hex[..8], 16).unwrap_or(1) & 0x7FFF_FFFF;
        let mut cand = if raw == 0 { 1i32 } else { raw as i32 };
        while used_ids.contains(&cand) {
            cand = (cand % 0x7FFF_FFFE) + 1;
        }
        used_ids.insert(cand);
        abort_id_map.insert(aref.clone(), cand);
    }

    // Compute abort payload layouts and function ABIs
    let mut abort_layout_cache: HashMap<KRef, AbortLayout> = HashMap::new();
    for aref in &raw_aborts {
        let al = compute_abort_layout_in(aref, &spec.effects, &layout)?;
        abort_layout_cache.insert(aref.clone(), al);
    }

    let mut fn_abi_map: HashMap<String, FnAbi> = HashMap::new();
    for f in &spec.fns {
        let aborts: Vec<KRef> = f
            .abort_effects
            .iter()
            .map(|ab| canonical_effect_ref_in(ab, &spec.effects))
            .collect();
        let tag_ty = match aborts.len() {
            0 => None,
            1 => Some(CoreType::I1),
            _ => Some(CoreType::I32),
        };
        let mut ap_sz = 0usize;
        let mut ap_al = 1usize;
        for ab in &aborts {
            let al = if let Some(cached) = abort_layout_cache.get(ab) {
                cached.clone()
            } else {
                let computed = compute_abort_layout_in(ab, &spec.effects, &layout)?;
                abort_layout_cache.insert(ab.clone(), computed.clone());
                computed
            };
            ap_sz = ap_sz.max(al.size);
            ap_al = ap_al.max(al.align);
        }
        let apayload = ap_sz > 0;
        let sret = f.ret_ty.is_aggregate();
        let mut c_params: Vec<(String, CoreType)> = Vec::with_capacity(f.params.len() + 2);
        let mut used_pnames: HashSet<String> = f.params.iter().map(|p| p.name.clone()).collect();
        used_pnames.insert("__sret".to_string());
        used_pnames.insert("__apayload".to_string());
        let mut seen_cparams: HashSet<String> = HashSet::new();
        for (i, p) in f.params.iter().enumerate() {
            let cpn = if p.name == "__sret"
                || p.name == "__apayload"
                || seen_cparams.contains(&p.name)
            {
                let mut k = i;
                loop {
                    let cand = format!("__arg{}_{}", k, p.name);
                    if !used_pnames.contains(&cand) && !seen_cparams.contains(&cand) {
                        used_pnames.insert(cand.clone());
                        break cand;
                    }
                    k += 1;
                }
            } else {
                p.name.clone()
            };
            seen_cparams.insert(cpn.clone());
            c_params.push((cpn, param_to_core_type(p.mode, &p.ty)?));
        }
        if sret {
            c_params.push(("__sret".to_string(), CoreType::Ptr));
        }
        if apayload {
            c_params.push(("__apayload".to_string(), CoreType::Ptr));
        }
        let mut ret_types: Vec<CoreType> = Vec::new();
        if let Some(tt) = tag_ty {
            ret_types.push(tt);
        }
        if !sret && !matches!(f.ret_ty, Type::Unit | Type::Never) {
            ret_types.push(type_to_core_scalar(&f.ret_ty)?);
        }
        fn_abi_map.insert(
            f.name.clone(),
            FnAbi {
                name: f.name.clone(),
                is_export: f.is_export,
                k_params: f.params.clone(),
                c_params,
                ret_type: f.ret_ty.clone(),
                sret,
                aborts,
                tag_ty,
                ret_types,
                apayload,
                apayload_size: ap_sz,
                apayload_align: ap_al,
            },
        );
    }

    // Transitive unsafe/FFI analysis over specialized functions
    let mut fn_callees_map: HashMap<String, HashSet<String>> = HashMap::new();
    let mut fn_may_unsafe: HashSet<String> = HashSet::new();
    for f in &spec.fns {
        let (callees, hits_extern) = scan_expr_calls(&f.body, &import_c_map);
        fn_callees_map.insert(f.name.clone(), callees);
        if hits_extern || expr_contains_unsafe(&f.body) {
            fn_may_unsafe.insert(f.name.clone());
        }
    }
    loop {
        let mut changed = false;
        for (fn_nm, callees) in &fn_callees_map {
            if !fn_may_unsafe.contains(fn_nm)
                && callees.iter().any(|c| fn_may_unsafe.contains(c))
            {
                fn_may_unsafe.insert(fn_nm.clone());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let packed_inner_types = compute_packed_inner_types(spec, &layout);
    let ref_may_mutate_fns = compute_ref_may_mutate_fns(&spec.fns);

    let mut ctx = LowerCtx {
        spec,
        ptr_size,
        checked: opts.checked,
        static_cpu_features: opts.static_cpu_features.or(tgt.static_cpu_features),
        possible_cpu_features: opts
            .possible_cpu_features
            .unwrap_or(tgt.possible_cpu_features),
        trapped_loc_set,
        uncheckable_trapped_loc_set,
        abort_id_map,
        abort_layout_cache,
        const_storage_cache: HashMap::new(),
        import_c_map,
        fn_abi_map,
        fn_may_unsafe,
        packed_inner_types,
        ref_may_mutate_fns,
        needed_rt_syms: BTreeSet::new(),
        synth_drop_fns: HashMap::new(),
        synth_drop_names_used: HashSet::new(),
        synth_drop_c_fns: Vec::new(),
        synth_deliver_fns: HashMap::new(),
        synth_deliver_c_fns: Vec::new(),
        cur_fn_name: String::new(),
        cur_abi: None,
        cur_addr_taken: HashSet::new(),
        tmp_counter: 0,
        reserved_names: HashSet::new(),
        next_local_tag: -1,
        handler_edges: Vec::new(),
        var_meta_by_core: HashMap::new(),
        view_join_carry_abort: HashMap::new(),
    };

    // Lower all user / specialized functions
    let mut freeze_memo: HashMap<Type, bool> = HashMap::new();
    let mut core_fns: Vec<CoreFn> = Vec::with_capacity(spec.fns.len());
    for sf in &spec.fns {
        core_fns.push(ctx.lower_spec_fn(sf, &mut freeze_memo)?);
    }

    // Append deterministically sorted synthesized actor delivery & drop helpers
    ctx.synth_deliver_c_fns
        .sort_by(|a, b| a.name.cmp(&b.name));
    ctx.synth_drop_c_fns.sort_by(|a, b| a.name.cmp(&b.name));
    core_fns.extend(ctx.synth_deliver_c_fns);
    core_fns.extend(ctx.synth_drop_c_fns);

    // Assemble deduplicated CoreImports: user imports-c + only needed runtime symbols
    let mut user_c_imports: Vec<CoreImport> = Vec::new();
    let mut user_import_names: HashSet<String> = HashSet::new();
    for im in &spec.imports_c {
        if !user_import_names.insert(im.c_name.clone()) {
            continue;
        }
        let mut params = Vec::with_capacity(im.params.len());
        let mut c_param_ext = BTreeMap::new();
        for (idx, p) in im.params.iter().enumerate() {
            params.push((p.name.clone(), param_to_core_type(p.mode, &p.ty)?));
            if p.mode == Mode::Owned {
                if let Some(ext) = c_type_ext_attr(&p.ty) {
                    c_param_ext.insert(idx, ext);
                }
            }
        }
        let ret_type = if matches!(im.ret_ty, Type::Unit | Type::Never) {
            CoreType::Void
        } else {
            type_to_core_scalar(&im.ret_ty)?
        };
        let c_ret_ext = if ret_type == CoreType::Void {
            None
        } else {
            c_type_ext_attr(&im.ret_ty)
        };
        user_c_imports.push(CoreImport {
            name: im.c_name.clone(),
            params,
            ret_type,
            attrs: im.attrs.clone(),
            c_ret_ext,
            c_param_ext,
        });
    }
    let mut all_imports = user_c_imports;
    for sym in &ctx.needed_rt_syms {
        if user_import_names.contains(sym) {
            continue;
        }
        let ci = rt_c_import(sym).ok_or_else(|| {
            format!(
                "bedrock [lower]: internal error: unknown runtime symbol `{}`",
                sym
            )
        })?;
        all_imports.push(ci);
    }

    let mut prog = CoreProg {
        imports: all_imports,
        fns: core_fns,
    };

    // Post-lowering whole-program analyses and verification passes
    annotate_core_memory_attrs(&mut prog);
    annotate_core_nocapture(&mut prog);
    verify_core_prog(&prog)?;
    check_target_feature_abi(&prog, tgt.pointer_size)?;
    Ok(prog)
}
