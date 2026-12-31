//! Pass 3: Effect Checking & Colourless Suspension Barrier Analysis.
//!
//! Enforces:
//! - Rules 1-6 for non-suspend (`#:call` and `#:abort`) effects (including Rule 4
//!   handle clauses going to outer handlers, closures capturing outer effects,
//!   and `export-c` / `define-test` / `#:drop` empty non-suspend effect sets).
//! - Colourless `Suspend` / `SuspendWait` / `actor-ask!`: functions, actors,
//!   tests, and `export-c` roots do NOT need to declare `Suspend`/`SuspendWait`
//!   in `#:effects (...)` or install dummy root handlers.
//! - Module + cross-module fixed-point `may_suspend` inference, enforcing
//!   suspension barriers on `with-epoch`, `#:no-suspend` functions/views/exports/
//!   actor handlers/closures, `#:drop` functions, and no recursion through actor
//!   `Suspend` / `actor-ask!`.

use std::collections::{HashMap, HashSet};

use crate::kernel::ast::*;
use crate::kernel::elaborate::{CheckEnv, FnCalleeDecl};
use crate::kernel::parse::ParsedModule;
use crate::package::EffectPolicy;
use crate::sexpr::Loc;

#[derive(Clone, Copy)]
struct PolicyCtx<'a> {
    handled_in_fn: &'a HashSet<KRef>,
    allow_taint_discharge: bool,
    deterministic_test: Option<&'a str>,
    policy: Option<&'a EffectPolicy>,
}

/// Deterministic Bedrock runtime C symbols allowed inside `define-dst` / `#:deterministic` tests.
pub fn is_deterministic_runtime_symbol(c_name: &str) -> bool {
    c_name.starts_with("bedrock_alloc")
        || c_name == "bedrock_try_alloc"
        || c_name == "bedrock_realloc"
        || c_name == "bedrock_free"
        || c_name.starts_with("bedrock_arena_")
        || c_name.starts_with("bedrock_epoch_")
        || c_name.starts_with("bedrock_fiber_")
        || c_name.starts_with("bedrock_actor_")
        || c_name == "bedrock_suspend_yield"
        || c_name == "bedrock_set_yield_hook"
        || c_name == "bedrock_set_wait_hook"
        || c_name == "bedrock_sync_trap"
        || c_name.starts_with("bedrock_dst_")
        || c_name == "bedrock_cpu_features"
        || c_name.starts_with("bedrock_actor_")
}

fn effect_is_taint(env: &CheckEnv<'_>, r: &KRef) -> bool {
    env.lookup_effect(r).is_some_and(|(_, d)| d.is_taint)
}

fn check_effect_policy(
    env: &CheckEnv<'_>,
    policy: Option<&EffectPolicy>,
    eff_ref: &KRef,
    loc: &Loc,
    ctx_desc: &str,
) -> Result<(), String> {
    let Some(pol) = policy else {
        return Ok(());
    };
    if env.effect_is_local(eff_ref) {
        return Ok(());
    }
    let owner_pkg = env.effect_owner_pkg(eff_ref);
    if !pol.allows(&eff_ref.name, owner_pkg) {
        let pkg = env.pkg_name.as_deref().unwrap_or("<unknown>");
        let from_desc = match owner_pkg {
            Some(op) => format!(" (defined in package `{}`)", op),
            None => String::new(),
        };
        return Err(format!(
            "bedrock [effects]: {}: external effect `{}`{} used in {} is disallowed by package `{}`'s `(effects ...)` policy",
            loc, eff_ref.name, from_desc, ctx_desc, pkg
        ));
    }
    Ok(())
}

/// Per-module suspension inference results exported on `ModuleArtifact` so
/// downstream modules enforce `with-epoch` / `#:no-suspend` / `#:drop` barriers
/// locally without re-scanning imported function bodies.
#[derive(Clone, Debug, Default)]
pub struct ModuleSuspendSummary {
    pub may_suspend_fns: HashMap<String, String>,
    pub may_actor_suspend_fns: HashSet<String>,
    pub may_impure_c_fns: HashMap<String, String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BarrierCtx<'a> {
    None,
    Epoch,
    NoSuspend(&'a str),
    Drop(&'a str),
}

impl<'a> BarrierCtx<'a> {
    fn is_active(self) -> bool {
        !matches!(self, BarrierCtx::None)
    }

    fn describe(self) -> String {
        match self {
            BarrierCtx::None => String::new(),
            BarrierCtx::Epoch => "`with-epoch` (epoch-pinned code may not suspend)".to_string(),
            BarrierCtx::NoSuspend(name) => format!("`#:no-suspend` `{}`", name),
            BarrierCtx::Drop(name) => format!("`#:drop` function `{}`", name),
        }
    }

    fn enter_epoch(self) -> Self {
        BarrierCtx::Epoch
    }

    fn enter_no_suspend_view(self) -> Self {
        match self {
            BarrierCtx::None => BarrierCtx::Epoch,
            other => other,
        }
    }
}

fn effect_is_any_suspend(r: &KRef) -> bool {
    r.name == "Suspend" || r.name == "SuspendWait"
}

fn effect_set_has(avail: &HashSet<KRef>, target: &KRef) -> bool {
    if avail.contains(target) {
        return true;
    }
    avail.iter().any(|e| {
        e.name == target.name
            && (e.mod_path.is_none()
                || target.mod_path.is_none()
                || e.mod_path == target.mod_path)
    })
}

fn init_safe_lams(params: &[KParam]) -> HashSet<String> {
    let mut sl = HashSet::new();
    for p in params {
        if matches!(p.ty, Type::Fn(_, _, q) if q.no_suspend) {
            sl.insert(p.name.clone());
        }
    }
    sl
}

fn format_handle_clause(env: &CheckEnv<'_>, eff_ref: &KRef) -> String {
    let ename = &eff_ref.name;
    let Some((_, decl)) = env.lookup_effect(eff_ref) else {
        return format!("[({}) ...]", ename);
    };
    let head = if decl.params.is_empty() {
        format!("({})", ename)
    } else {
        let pnames: Vec<&str> = decl.params.iter().map(|p| p.name.as_str()).collect();
        format!("({} {})", ename, pnames.join(" "))
    };
    if decl.kind == EffectKind::Abort {
        format!("[{} <recovery>]", head)
    } else {
        format!("[{} <{}>]", head, decl.ret_ty)
    }
}

fn unhandled_effect_err(
    env: &CheckEnv<'_>,
    loc: &Loc,
    eff_ref: &KRef,
    ctx_kind: &str,
    ctx_name: &str,
    callee: Option<(&KRef, &FnCalleeDecl<'_>)>,
) -> String {
    let eff_name = &eff_ref.name;
    let clause_hint = format_handle_clause(env, eff_ref);
    let ctx_prefix = match ctx_kind {
        "export-c" => "export-c ",
        "test" => "define-test ",
        "actor-on" => "actor handler ",
        _ => "",
    };
    let what = match callee {
        Some((cref, decl)) => {
            let callee_kind = if matches!(decl, FnCalleeDecl::ImportC(_)) {
                "imported C function "
            } else {
                ""
            };
            format!(
                "call to {}`{}` in {}`{}` may perform unhandled effect `{}`",
                callee_kind, cref.name, ctx_prefix, ctx_name, eff_name
            )
        }
        None => format!(
            "unhandled effect `{}` performed in {}`{}`",
            eff_name, ctx_prefix, ctx_name
        ),
    };
    let is_taint = effect_is_taint(env, eff_ref);
    let fix = if is_taint {
        match ctx_kind {
            "actor-on" => format!(
                "add `#:taint` capability effect `{}` to `#:effects (...)` on actor handler `{}` (taint effects cannot be intercepted by `handle`)",
                eff_name, ctx_name
            ),
            _ => format!(
                "add `#:taint` capability effect `{}` to `#:effects (...)` on `{}` (taint effects cannot be intercepted by `handle`)",
                eff_name, ctx_name
            ),
        }
    } else {
        match ctx_kind {
            "export-c" => format!(
                "`export-c` must have an empty effect set (Rule 6); handle `{}` inside `{}` with `(handle ... {})`",
                eff_name, ctx_name, clause_hint
            ),
            "test" => format!(
                "`define-test` must handle all effects; wrap the test body in `(handle ... {})`",
                clause_hint
            ),
            "actor-on" => format!(
                "add `{}` to `#:effects (...)` on actor handler `{}`, or wrap in `(handle ... {})`",
                eff_name, ctx_name, clause_hint
            ),
            _ => format!(
                "add `{}` to `#:effects (...)` on `{}`, or wrap in `(handle ... {})`",
                eff_name, ctx_name, clause_hint
            ),
        }
    };
    format!("bedrock [effects]: {}: {}\n  fix: {}", loc, what, fix)
}

// ============================================================================
// Fixed-point colourless suspension inference
// ============================================================================

/// Functions known to suspend, by `"Suspend"` or `"SuspendWait"`: the module's own, over those of
/// the modules it imports.
struct SuspendingFns<'a> {
    env: &'a CheckEnv<'a>,
    /// Whether to leave out those that only `SuspendWait`.
    actor_only: bool,
    own: HashMap<KRef, String>,
}

impl SuspendingFns<'_> {
    fn get(&self, r: &KRef) -> Option<&str> {
        let own = self.own.get(r).map(String::as_str);
        own.or_else(|| self.env.imported_suspension(r, self.actor_only))
    }

    fn contains_key(&self, r: &KRef) -> bool {
        self.get(r).is_some()
    }

    fn insert(&mut self, r: KRef, kind: String) {
        self.own.insert(r, kind);
    }

    /// Add a function that declares these effects.
    fn declare(&mut self, r: KRef, effects: &[KRef]) {
        if let Some(kind) = declared_suspension(effects, self.actor_only) {
            self.insert(r, kind.to_string());
        }
    }
}

/// How a function that declares these effects suspends, if it does. `Suspend` goes first.
pub fn declared_suspension(effects: &[KRef], actor_only: bool) -> Option<&'static str> {
    let declares = |name: &str| effects.iter().any(|eff| eff.name == name);
    if declares("Suspend") {
        Some("Suspend")
    } else {
        (!actor_only && declares("SuspendWait")).then_some("SuspendWait")
    }
}

fn view_suspend_kind<'a>(
    v: &ViewExpr,
    susp_fns: &'a SuspendingFns<'_>,
    dt_susp: &'a HashMap<KRef, String>,
    env: &CheckEnv<'_>,
    actor_only: bool,
) -> Option<&'a str> {
    match v {
        ViewExpr::Field(t, _)
        | ViewExpr::ArraySlice(t)
        | ViewExpr::BoxDeref(t)
        | ViewExpr::SharedDeref(t)
        | ViewExpr::InDeref(t)
        | ViewExpr::MaybeUninitDeref(t)
        | ViewExpr::Alias(t) => expr_suspend_kind(t, susp_fns, dt_susp, env, actor_only),
        ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => None,
        ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
            expr_suspend_kind(t, susp_fns, dt_susp, env, actor_only)
                .or_else(|| expr_suspend_kind(i, susp_fns, dt_susp, env, actor_only))
        }
        ViewExpr::SubSlice(t, s, l) => expr_suspend_kind(t, susp_fns, dt_susp, env, actor_only)
            .or_else(|| expr_suspend_kind(s, susp_fns, dt_susp, env, actor_only))
            .or_else(|| expr_suspend_kind(l, susp_fns, dt_susp, env, actor_only)),
    }
}

fn expr_suspend_kind<'a>(
    e: &Expr,
    susp_fns: &'a SuspendingFns<'_>,
    dt_susp: &'a HashMap<KRef, String>,
    env: &CheckEnv<'_>,
    actor_only: bool,
) -> Option<&'a str> {
    match &e.kind {
        ExprKind::Perform { eff_ref, args } => {
            if eff_ref.name == "Suspend" {
                return Some("Suspend");
            }
            if !actor_only && eff_ref.name == "SuspendWait" {
                return Some("SuspendWait");
            }
            args.iter()
                .find_map(|a| expr_suspend_kind(a, susp_fns, dt_susp, env, actor_only))
        }
        ExprKind::ActorAsk { .. } | ExprKind::ActorAskOr { .. } => Some("Suspend"),
        ExprKind::Call { callee, args, .. } => {
            if let Callee::TopLevel(r) = callee {
                if let Some((cref, _)) = env.lookup_fn(r) {
                    if let Some(kind) = susp_fns.get(&cref) {
                        return Some(kind);
                    }
                }
            }
            args.iter()
                .find_map(|a| expr_suspend_kind(a, susp_fns, dt_susp, env, actor_only))
        }
        ExprKind::TailCall { callee, args, .. } => {
            if let Some((cref, _)) = env.lookup_fn(callee) {
                if let Some(kind) = susp_fns.get(&cref) {
                    return Some(kind);
                }
            }
            args.iter()
                .find_map(|a| expr_suspend_kind(a, susp_fns, dt_susp, env, actor_only))
        }
        ExprKind::Dispatch {
            table, index, args, ..
        } => {
            if let Some((tref, _)) = env.lookup_dispatch_table(table) {
                if let Some(kind) = dt_susp.get(&tref) {
                    return Some(kind.as_str());
                }
            }
            expr_suspend_kind(index, susp_fns, dt_susp, env, actor_only).or_else(|| {
                args.iter()
                    .find_map(|a| expr_suspend_kind(a, susp_fns, dt_susp, env, actor_only))
            })
        }
        ExprKind::LetViewCall {
            callee, args, body, ..
        } => {
            if let Some((cref, _)) = env.lookup_fn(callee) {
                if let Some(kind) = susp_fns.get(&cref) {
                    return Some(kind);
                }
            }
            args.iter()
                .find_map(|a| expr_suspend_kind(a, susp_fns, dt_susp, env, actor_only))
                .or_else(|| expr_suspend_kind(body, susp_fns, dt_susp, env, actor_only))
        }
        ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => bindings
            .iter()
            .find_map(|b| expr_suspend_kind(&b.init, susp_fns, dt_susp, env, actor_only))
            .or_else(|| expr_suspend_kind(body, susp_fns, dt_susp, env, actor_only)),
        ExprKind::If {
            cond,
            then_br,
            else_br,
        } => expr_suspend_kind(cond, susp_fns, dt_susp, env, actor_only)
            .or_else(|| expr_suspend_kind(then_br, susp_fns, dt_susp, env, actor_only))
            .or_else(|| expr_suspend_kind(else_br, susp_fns, dt_susp, env, actor_only)),
        ExprKind::Begin(es)
        | ExprKind::Prim { args: es, .. }
        | ExprKind::Recur { args: es, .. }
        | ExprKind::StructMake {
            field_exprs: es, ..
        }
        | ExprKind::UnionMake {
            field_exprs: es, ..
        }
        | ExprKind::ArrayMake(es)
        | ExprKind::ActorSpawn { inits: es, .. }
        | ExprKind::ViewYield { args: es, .. } => es
            .iter()
            .find_map(|a| expr_suspend_kind(a, susp_fns, dt_susp, env, actor_only)),
        ExprKind::Field { target, .. }
        | ExprKind::ArrayRepeat { val: target, .. }
        | ExprKind::Break { expr: target, .. }
        | ExprKind::Return(target)
        | ExprKind::Unsafe(target)
        | ExprKind::WithArena { body: target, .. }
        | ExprKind::WithEpoch(target)
        | ExprKind::Lambda { body: target, .. }
        | ExprKind::TlsSet { val: target, .. } => {
            expr_suspend_kind(target, susp_fns, dt_susp, env, actor_only)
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
        }
        | ExprKind::ViewJoin {
            view_body: target,
            cont_body: val,
            ..
        } => expr_suspend_kind(target, susp_fns, dt_susp, env, actor_only)
            .or_else(|| expr_suspend_kind(val, susp_fns, dt_susp, env, actor_only)),
        ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
            expr_suspend_kind(target, susp_fns, dt_susp, env, actor_only)
                .or_else(|| expr_suspend_kind(index, susp_fns, dt_susp, env, actor_only))
                .or_else(|| expr_suspend_kind(val, susp_fns, dt_susp, env, actor_only))
        }
        ExprKind::Match { target, arms, .. } => {
            expr_suspend_kind(target, susp_fns, dt_susp, env, actor_only).or_else(|| {
                arms.iter()
                    .find_map(|arm| expr_suspend_kind(&arm.body, susp_fns, dt_susp, env, actor_only))
            })
        }
        ExprKind::Switch {
            target,
            arms,
            default,
        } => expr_suspend_kind(target, susp_fns, dt_susp, env, actor_only)
            .or_else(|| {
                arms.iter()
                    .find_map(|arm| expr_suspend_kind(&arm.body, susp_fns, dt_susp, env, actor_only))
            })
            .or_else(|| expr_suspend_kind(default, susp_fns, dt_susp, env, actor_only)),
        ExprKind::LetView { view, body, .. } => {
            view_suspend_kind(view, susp_fns, dt_susp, env, actor_only)
                .or_else(|| expr_suspend_kind(body, susp_fns, dt_susp, env, actor_only))
        }
        ExprKind::Handle { body, clauses } => {
            // `handle` clauses for `Suspend`/`SuspendWait` do not prevent runtime suspension;
            // trace through both body and clauses.
            expr_suspend_kind(body, susp_fns, dt_susp, env, actor_only).or_else(|| {
                clauses
                    .iter()
                    .find_map(|c| expr_suspend_kind(&c.body, susp_fns, dt_susp, env, actor_only))
            })
        }
        ExprKind::ActorSend { actor, args, .. } => {
            expr_suspend_kind(actor, susp_fns, dt_susp, env, actor_only).or_else(|| {
                args.iter()
                    .find_map(|a| expr_suspend_kind(a, susp_fns, dt_susp, env, actor_only))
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
        | ExprKind::RichMatch { .. }
        | ExprKind::LetElse { .. }
        | ExprKind::Try(_)
        | ExprKind::TryOr { .. }
        | ExprKind::StaticRef { .. }
        | ExprKind::TlsGet { .. }
        | ExprKind::CfnRef { .. } => None,
    }
}

fn compute_suspend_maps<'a>(
    m: &ParsedModule,
    env: &'a CheckEnv<'a>,
) -> (
    SuspendingFns<'a>,
    HashMap<KRef, String>,
    HashSet<KRef>,
) {
    let known = |actor_only| SuspendingFns { env, actor_only, own: HashMap::new() };
    let (mut susp_fns, mut actor_susp_fns) = (known(false), known(true));

    // Seed from `import-c #:effects (Suspend|SuspendWait)` and explicit `#:effects` annotations.
    let imports = m.imports_c.iter().map(|im| (&im.name, &im.effects));
    let fns = m.fns.iter().map(|f| (&f.name, &f.effects));
    for (name, effects) in imports.chain(fns) {
        let r = KRef::qualified(&env.mod_path, name);
        susp_fns.declare(r, effects);
        actor_susp_fns.declare(r, effects);
    }

    let mut dt_susp: HashMap<KRef, String> = HashMap::new();
    let mut dt_actor_susp: HashMap<KRef, String> = HashMap::new();

    // Fixed-point propagation across functions, C exports, and dispatch tables in this module.
    loop {
        let mut changed = false;
        for (tref, dt) in env.dispatch_tables().iter() {
            if !dt_susp.contains_key(tref) {
                for entry in &dt.entries {
                    if let Some((ecr, _)) = env.lookup_fn(entry) {
                        if let Some(kind) = susp_fns.get(&ecr) {
                            dt_susp.insert(tref.clone(), kind.to_string());
                            changed = true;
                            break;
                        }
                    }
                }
            }
            if !dt_actor_susp.contains_key(tref) {
                for entry in &dt.entries {
                    if let Some((ecr, _)) = env.lookup_fn(entry) {
                        if actor_susp_fns.contains_key(&ecr) {
                            dt_actor_susp.insert(tref.clone(), "Suspend".to_string());
                            changed = true;
                            break;
                        }
                    }
                }
            }
        }

        for f in &m.fns {
            let fref = KRef::qualified(&env.mod_path, &f.name);
            if !susp_fns.contains_key(&fref) {
                if let Some(kind) = expr_suspend_kind(&f.body, &susp_fns, &dt_susp, env, false) {
                    susp_fns.insert(fref.clone(), kind.to_string());
                    changed = true;
                }
            }
            if !actor_susp_fns.contains_key(&fref) {
                if expr_suspend_kind(&f.body, &actor_susp_fns, &dt_actor_susp, env, true).is_some()
                {
                    actor_susp_fns.insert(fref.clone(), "Suspend".to_string());
                    // Prefer "Suspend" label if a function does both
                    susp_fns.insert(fref, "Suspend".to_string());
                    changed = true;
                }
            }
        }

        for ex in &m.exports_c {
            let eref = KRef::qualified(&env.mod_path, &ex.name);
            if !susp_fns.contains_key(&eref) {
                if let Some(kind) = expr_suspend_kind(&ex.body, &susp_fns, &dt_susp, env, false) {
                    susp_fns.insert(eref.clone(), kind.to_string());
                    changed = true;
                }
            }
            if !actor_susp_fns.contains_key(&eref) {
                if expr_suspend_kind(&ex.body, &actor_susp_fns, &dt_actor_susp, env, true).is_some()
                {
                    actor_susp_fns.insert(eref.clone(), "Suspend".to_string());
                    susp_fns.insert(eref, "Suspend".to_string());
                    changed = true;
                }
            }
        }

        if !changed {
            break;
        }
    }

    let actor_set: HashSet<KRef> = actor_susp_fns.own.into_keys().collect();
    (susp_fns, dt_susp, actor_set)
}

fn view_impure_c_reason(
    v: &ViewExpr,
    impure_fns: &HashMap<KRef, String>,
    dt_impure: &HashMap<KRef, String>,
    env: &CheckEnv<'_>,
    check_taint: bool,
) -> Option<(String, Loc)> {
    match v {
        ViewExpr::Field(t, _)
        | ViewExpr::ArraySlice(t)
        | ViewExpr::BoxDeref(t)
        | ViewExpr::SharedDeref(t)
        | ViewExpr::InDeref(t)
        | ViewExpr::MaybeUninitDeref(t)
        | ViewExpr::Alias(t) => expr_impure_c_reason(t, impure_fns, dt_impure, env, check_taint),
        ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => None,
        ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
            expr_impure_c_reason(t, impure_fns, dt_impure, env, check_taint)
                .or_else(|| expr_impure_c_reason(i, impure_fns, dt_impure, env, check_taint))
        }
        ViewExpr::SubSlice(t, s, l) => {
            expr_impure_c_reason(t, impure_fns, dt_impure, env, check_taint)
                .or_else(|| expr_impure_c_reason(s, impure_fns, dt_impure, env, check_taint))
                .or_else(|| expr_impure_c_reason(l, impure_fns, dt_impure, env, check_taint))
        }
    }
}

fn drop_impure_c_reason(
    drops: &[KDrop],
    impure_fns: &HashMap<KRef, String>,
    env: &CheckEnv<'_>,
) -> Option<(String, Loc)> {
    for d in drops {
        if let Type::Struct(ref sr, _) = d.ty {
            if let Some((_, sdecl)) = env.lookup_struct(sr) {
                if let Some(ref df) = sdecl.drop_fn {
                    if let Some((dref, _)) = env.lookup_fn(df) {
                        if let Some(reason) = impure_fns.get(&dref) {
                            return Some((reason.clone(), d.loc.clone()));
                        }
                    }
                }
            }
        }
    }
    None
}

fn expr_impure_c_reason(
    e: &Expr,
    impure_fns: &HashMap<KRef, String>,
    dt_impure: &HashMap<KRef, String>,
    env: &CheckEnv<'_>,
    check_taint: bool,
) -> Option<(String, Loc)> {
    let check_callee = |r: &KRef, loc: &Loc| -> Option<(String, Loc)> {
        if let Some((cref, decl)) = env.lookup_fn(r) {
            if check_taint {
                for eff in decl.effects() {
                    if effect_is_taint(env, eff) {
                        return Some((format!("taint:{}", eff.name), loc.clone()));
                    }
                }
            }
            if let FnCalleeDecl::ImportC(im) = decl {
                if !im.attrs.pure && !is_deterministic_runtime_symbol(&im.c_name) {
                    return Some((im.c_name.clone(), loc.clone()));
                }
            }
            if let Some(reason) = impure_fns.get(&cref) {
                return Some((reason.clone(), loc.clone()));
            }
        }
        None
    };

    match &e.kind {
        ExprKind::Perform { eff_ref, args } => {
            if check_taint && effect_is_taint(env, eff_ref) {
                return Some((format!("taint:{}", eff_ref.name), e.loc.clone()));
            }
            args.iter()
                .find_map(|a| expr_impure_c_reason(a, impure_fns, dt_impure, env, check_taint))
        }
        ExprKind::Call { callee, args, .. } => {
            if let Callee::TopLevel(r) = callee {
                if let Some(hit) = check_callee(r, &e.loc) {
                    return Some(hit);
                }
            }
            args.iter()
                .find_map(|a| expr_impure_c_reason(a, impure_fns, dt_impure, env, check_taint))
        }
        ExprKind::TailCall { callee, args, .. } => {
            if let Some(hit) = check_callee(callee, &e.loc) {
                return Some(hit);
            }
            args.iter()
                .find_map(|a| expr_impure_c_reason(a, impure_fns, dt_impure, env, check_taint))
        }
        ExprKind::CfnRef { callee } => check_callee(callee, &e.loc),
        ExprKind::Dispatch {
            table, index, args, ..
        } => {
            if let Some((tref, dt)) = env.lookup_dispatch_table(table) {
                if check_taint {
                    for eff in &dt.effects {
                        if effect_is_taint(env, eff) {
                            return Some((format!("taint:{}", eff.name), e.loc.clone()));
                        }
                    }
                }
                if let Some(reason) = dt_impure.get(&tref) {
                    return Some((reason.clone(), e.loc.clone()));
                }
            }
            expr_impure_c_reason(index, impure_fns, dt_impure, env, check_taint).or_else(|| {
                args.iter()
                    .find_map(|a| expr_impure_c_reason(a, impure_fns, dt_impure, env, check_taint))
            })
        }
        ExprKind::LetViewCall {
            callee, args, body, ..
        } => check_callee(callee, &e.loc)
            .or_else(|| {
                args.iter()
                    .find_map(|a| expr_impure_c_reason(a, impure_fns, dt_impure, env, check_taint))
            })
            .or_else(|| expr_impure_c_reason(body, impure_fns, dt_impure, env, check_taint)),
        ExprKind::Let {
            bindings,
            body,
            drops,
            ..
        } => bindings
            .iter()
            .find_map(|b| expr_impure_c_reason(&b.init, impure_fns, dt_impure, env, check_taint))
            .or_else(|| expr_impure_c_reason(body, impure_fns, dt_impure, env, check_taint))
            .or_else(|| drop_impure_c_reason(drops, impure_fns, env)),
        ExprKind::Loop {
            bindings,
            body,
            ..
        } => bindings
            .iter()
            .find_map(|b| expr_impure_c_reason(&b.init, impure_fns, dt_impure, env, check_taint))
            .or_else(|| expr_impure_c_reason(body, impure_fns, dt_impure, env, check_taint)),
        ExprKind::If {
            cond,
            then_br,
            else_br,
        } => expr_impure_c_reason(cond, impure_fns, dt_impure, env, check_taint)
            .or_else(|| expr_impure_c_reason(then_br, impure_fns, dt_impure, env, check_taint))
            .or_else(|| expr_impure_c_reason(else_br, impure_fns, dt_impure, env, check_taint)),
        ExprKind::StructMake {
            struct_ref,
            field_exprs,
            ..
        } => {
            if let Some((_, sdecl)) = env.lookup_struct(struct_ref) {
                if let Some(ref df) = sdecl.drop_fn {
                    if let Some(hit) = check_callee(df, &e.loc) {
                        return Some(hit);
                    }
                }
            }
            field_exprs
                .iter()
                .find_map(|a| expr_impure_c_reason(a, impure_fns, dt_impure, env, check_taint))
        }
        ExprKind::StructMakeNamed {
            struct_ref,
            named_fields,
            ..
        } => {
            if let Some((_, sdecl)) = env.lookup_struct(struct_ref) {
                if let Some(ref df) = sdecl.drop_fn {
                    if let Some(hit) = check_callee(df, &e.loc) {
                        return Some(hit);
                    }
                }
            }
            named_fields
                .iter()
                .find_map(|(_, a)| expr_impure_c_reason(a, impure_fns, dt_impure, env, check_taint))
        }
        ExprKind::Begin(es)
        | ExprKind::Prim { args: es, .. }
        | ExprKind::Recur { args: es, .. }
        | ExprKind::UnionMake {
            field_exprs: es, ..
        }
        | ExprKind::ArrayMake(es)
        | ExprKind::ActorSpawn { inits: es, .. }
        | ExprKind::ViewYield { args: es, .. } => es
            .iter()
            .find_map(|a| expr_impure_c_reason(a, impure_fns, dt_impure, env, check_taint)),
        ExprKind::Field { target, .. }
        | ExprKind::ArrayRepeat { val: target, .. }
        | ExprKind::Break { expr: target, .. }
        | ExprKind::Return(target)
        | ExprKind::Unsafe(target)
        | ExprKind::WithArena { body: target, .. }
        | ExprKind::WithEpoch(target)
        | ExprKind::Lambda { body: target, .. }
        | ExprKind::TlsSet { val: target, .. } => {
            expr_impure_c_reason(target, impure_fns, dt_impure, env, check_taint)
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
        }
        | ExprKind::ViewJoin {
            view_body: target,
            cont_body: val,
            ..
        } => expr_impure_c_reason(target, impure_fns, dt_impure, env, check_taint)
            .or_else(|| expr_impure_c_reason(val, impure_fns, dt_impure, env, check_taint)),
        ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
            expr_impure_c_reason(target, impure_fns, dt_impure, env, check_taint)
                .or_else(|| expr_impure_c_reason(index, impure_fns, dt_impure, env, check_taint))
                .or_else(|| expr_impure_c_reason(val, impure_fns, dt_impure, env, check_taint))
        }
        ExprKind::Match { target, arms, .. } => {
            expr_impure_c_reason(target, impure_fns, dt_impure, env, check_taint).or_else(|| {
                arms.iter().find_map(|arm| {
                    expr_impure_c_reason(&arm.body, impure_fns, dt_impure, env, check_taint)
                        .or_else(|| drop_impure_c_reason(&arm.drops, impure_fns, env))
                })
            })
        }
        ExprKind::Switch {
            target,
            arms,
            default,
        } => expr_impure_c_reason(target, impure_fns, dt_impure, env, check_taint)
            .or_else(|| {
                arms.iter().find_map(|arm| {
                    expr_impure_c_reason(&arm.body, impure_fns, dt_impure, env, check_taint)
                })
            })
            .or_else(|| expr_impure_c_reason(default, impure_fns, dt_impure, env, check_taint)),
        ExprKind::LetView { view, body, .. } => {
            view_impure_c_reason(view, impure_fns, dt_impure, env, check_taint)
                .or_else(|| expr_impure_c_reason(body, impure_fns, dt_impure, env, check_taint))
        }
        ExprKind::Handle { body, clauses } => {
            expr_impure_c_reason(body, impure_fns, dt_impure, env, check_taint).or_else(|| {
                clauses.iter().find_map(|c| {
                    expr_impure_c_reason(&c.body, impure_fns, dt_impure, env, check_taint)
                })
            })
        }
        ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
            expr_impure_c_reason(actor, impure_fns, dt_impure, env, check_taint).or_else(|| {
                args.iter()
                    .find_map(|a| expr_impure_c_reason(a, impure_fns, dt_impure, env, check_taint))
            })
        }
        ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
            expr_impure_c_reason(actor, impure_fns, dt_impure, env, check_taint)
                .or_else(|| timeout.as_deref().and_then(|t| expr_impure_c_reason(t, impure_fns, dt_impure, env, check_taint)))
                .or_else(|| expr_impure_c_reason(fallback, impure_fns, dt_impure, env, check_taint))
                .or_else(|| {
                    args.iter()
                        .find_map(|a| expr_impure_c_reason(a, impure_fns, dt_impure, env, check_taint))
                })
        }
        ExprKind::Var { .. }
        | ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Unit
        | ExprKind::Assert(_)
        | ExprKind::SizeOf(_)
        | ExprKind::RichMatch { .. }
        | ExprKind::LetElse { .. }
        | ExprKind::Try(_)
        | ExprKind::TryOr { .. }
        | ExprKind::StaticRef { .. }
        | ExprKind::TlsGet { .. } => None,
    }
}

fn compute_impure_c_maps(
    m: &ParsedModule,
    env: &CheckEnv<'_>,
) -> (HashMap<KRef, String>, HashMap<KRef, String>) {
    let mut impure_fns: HashMap<KRef, String> = env.visible_may_impure_c_fns();

    for (kr, im) in env.visible_imports_c() {
        if !im.attrs.pure && !is_deterministic_runtime_symbol(&im.c_name) {
            impure_fns.insert(*kr, im.c_name.clone());
        }
    }

    let mut dt_impure: HashMap<KRef, String> = HashMap::new();

    loop {
        let mut changed = false;
        for (tref, dt) in env.dispatch_tables().iter() {
            if !dt_impure.contains_key(tref) {
                for entry in &dt.entries {
                    if let Some((ecr, _)) = env.lookup_fn(entry) {
                        if let Some(reason) = impure_fns.get(&ecr) {
                            dt_impure.insert(*tref, reason.clone());
                            changed = true;
                            break;
                        }
                    }
                }
            }
        }

        for f in &m.fns {
            let fref = KRef::qualified(&env.mod_path, &f.name);
            if !impure_fns.contains_key(&fref) {
                if let Some((reason, _)) =
                    expr_impure_c_reason(&f.body, &impure_fns, &dt_impure, env, false)
                {
                    impure_fns.insert(fref, reason);
                    changed = true;
                }
            }
        }

        for ex in &m.exports_c {
            let eref = KRef::qualified(&env.mod_path, &ex.name);
            if !impure_fns.contains_key(&eref) {
                // `export-c` can discharge `#:taint` effects, so track those too so a
                // `define-dst` test cannot smuggle non-determinism through an `export-c`.
                if let Some((reason, _)) =
                    expr_impure_c_reason(&ex.body, &impure_fns, &dt_impure, env, true)
                {
                    impure_fns.insert(eref, reason);
                    changed = true;
                }
            }
        }

        if !changed {
            break;
        }
    }

    (impure_fns, dt_impure)
}

#[allow(clippy::too_many_arguments)]
fn check_expr_effects(
    e: &Expr,
    avail: &HashSet<KRef>,
    barrier: BarrierCtx<'_>,
    epoch_safe_lams: &HashSet<String>,
    susp_fns: &SuspendingFns<'_>,
    dt_susp: &HashMap<KRef, String>,
    pctx: PolicyCtx<'_>,
    env: &CheckEnv<'_>,
    ctx_kind: &str,
    ctx_name: &str,
    call_acc: &mut HashSet<KRef>,
) -> Result<(), String> {
    let loc = &e.loc;
    let check_eff_use = |eff: &KRef,
                         callee: Option<(&KRef, &FnCalleeDecl<'_>)>,
                         eloc: &Loc|
     -> Result<(), String> {
        check_effect_policy(env, pctx.policy, eff, eloc, ctx_name)?;
        // Close the loophole: an `import-c` non-Suspend FFI taint effect cannot be silently
        // swallowed by a dummy `handle` clause unless explicitly declared as a normal non-taint
        // `#:abort`/`#:call` effect (`is_taint == false`).
        if let Some((cref, FnCalleeDecl::ImportC(_))) = callee {
            if !effect_is_any_suspend(eff) && effect_set_has(pctx.handled_in_fn, eff) {
                let is_normal = env
                    .lookup_effect(eff)
                    .is_some_and(|(_, d)| {
                        !d.is_taint && matches!(d.kind, EffectKind::Abort | EffectKind::Call)
                    });
                if !is_normal {
                    return Err(format!(
                        "bedrock [effects]: {}: cannot silence `import-c` `{}` FFI taint effect `{}` with `handle`",
                        eloc, cref.name, eff.name
                    ));
                }
            }
        }
        if !effect_set_has(avail, eff) {
            if let Some(tname) = pctx.deterministic_test {
                if effect_is_taint(env, eff) {
                    return Err(format!(
                        "bedrock [effects]: {}: deterministic DST test `{}` cannot use non-deterministic `#:taint` effect `{}`; use a simulated handler instead",
                        eloc, tname, eff.name
                    ));
                }
            }
            if pctx.allow_taint_discharge && effect_is_taint(env, eff) {
                return Ok(());
            }
            return Err(unhandled_effect_err(
                env,
                eloc,
                eff,
                ctx_kind,
                ctx_name,
                callee,
            ));
        }
        Ok(())
    };
    match &e.kind {
        ExprKind::Var { name, top_ref } => {
            if barrier.is_active()
                && top_ref.is_none()
                && matches!(e.ty_ref(), Type::Fn(_, _, q) if !q.no_suspend)
                && !epoch_safe_lams.contains(name)
            {
                return Err(format!(
                    "bedrock [effects]: {}: cannot use closure `{}` inside {} (closures may capture `Suspend`)",
                    loc,
                    name,
                    barrier.describe()
                ));
            }
            Ok(())
        }

        ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Unit
        | ExprKind::Assert(_)
        | ExprKind::SizeOf(_)
        | ExprKind::StructMakeNamed { .. }
        | ExprKind::RichMatch { .. }
        | ExprKind::LetElse { .. }
        | ExprKind::Try(_)
        | ExprKind::TryOr { .. }
        | ExprKind::StaticRef { .. }
        | ExprKind::TlsGet { .. }
        | ExprKind::CfnRef { .. } => Ok(()),
        ExprKind::DestructStruct {
            fields,
            target,
            body,
            ..
        } => {
            check_expr_effects(
                target,
                avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )?;
            let mut sl = epoch_safe_lams.clone();
            for f in fields {
                sl.remove(f);
            }
            check_expr_effects(
                body,
                avail,
                barrier,
                &sl,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )
        }
        ExprKind::TlsSet { val, .. } => check_expr_effects(
            val,
            avail,
            barrier,
            epoch_safe_lams,
            susp_fns,
            dt_susp,
            pctx,
            env,
            ctx_kind,
            ctx_name,
            call_acc,
        ),

        ExprKind::Let {
            bindings,
            kind,
            body,
            ..
        } => {
            let mut sl = epoch_safe_lams.clone();
            if matches!(kind, LetKind::Sequential | LetKind::Var) {
                for b in bindings {
                    check_expr_effects(
                        &b.init,
                        avail,
                        barrier,
                        &sl,
                        susp_fns,
                        dt_susp,
                        pctx,
                        env,
                        ctx_kind,
                        ctx_name,
                        call_acc,
                    )?;
                    let is_safe = matches!(b.init.ty_ref(), Type::Fn(_, _, q) if q.no_suspend)
                        || (barrier.is_active() && matches!(b.init.kind, ExprKind::Lambda { .. }))
                        || matches!(&b.init.kind, ExprKind::Var { name, top_ref: None } if sl.contains(name));
                    if is_safe {
                        sl.insert(b.name.clone());
                    } else {
                        sl.remove(&b.name);
                    }
                }
            } else {
                for b in bindings {
                    check_expr_effects(
                        &b.init,
                        avail,
                        barrier,
                        epoch_safe_lams,
                        susp_fns,
                        dt_susp,
                        pctx,
                        env,
                        ctx_kind,
                        ctx_name,
                        call_acc,
                    )?;
                    let is_safe = matches!(b.init.ty_ref(), Type::Fn(_, _, q) if q.no_suspend)
                        || (barrier.is_active() && matches!(b.init.kind, ExprKind::Lambda { .. }))
                        || matches!(&b.init.kind, ExprKind::Var { name, top_ref: None } if epoch_safe_lams.contains(name));
                    if is_safe {
                        sl.insert(b.name.clone());
                    } else {
                        sl.remove(&b.name);
                    }
                }
            }
            check_expr_effects(
                body,
                avail,
                barrier,
                &sl,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )
        }

        ExprKind::If {
            cond,
            then_br,
            else_br,
        } => {
            check_expr_effects(
                cond,
                avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )?;
            check_expr_effects(
                then_br,
                avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )?;
            check_expr_effects(
                else_br,
                avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )
        }

        ExprKind::Begin(es) => {
            for ex in es {
                check_expr_effects(
                    ex,
                    avail,
                    barrier,
                    epoch_safe_lams,
                    susp_fns,
                    dt_susp,
                    pctx,
                    env,
                    ctx_kind,
                    ctx_name,
                    call_acc,
                )?;
            }
            Ok(())
        }

        ExprKind::TailCall { callee, args, .. } => {
            for a in args {
                check_expr_effects(
                    a,
                    avail,
                    barrier,
                    epoch_safe_lams,
                    susp_fns,
                    dt_susp,
                    pctx,
                    env,
                    ctx_kind,
                    ctx_name,
                    call_acc,
                )?;
            }
            if let Some((cref, decl)) = env.lookup_fn(callee) {
                call_acc.insert(cref.clone());
                if barrier.is_active() {
                    if let Some(skind) = susp_fns.get(&cref) {
                        return Err(format!(
                            "bedrock [effects]: {}: cannot tail-call suspending function `{}` (`{}`) inside {}",
                            loc,
                            cref.name,
                            skind,
                            barrier.describe()
                        ));
                    }
                }
                for eff in decl.effects() {
                    if effect_is_any_suspend(eff) {
                        continue;
                    }
                    check_eff_use(eff, Some((&cref, &decl)), loc)?;
                }
            }
            Ok(())
        }

        ExprKind::Dispatch {
            table, index, args, ..
        } => {
            check_expr_effects(
                index,
                avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )?;
            for a in args {
                check_expr_effects(
                    a,
                    avail,
                    barrier,
                    epoch_safe_lams,
                    susp_fns,
                    dt_susp,
                    pctx,
                    env,
                    ctx_kind,
                    ctx_name,
                    call_acc,
                )?;
            }
            if let Some((tref, dt)) = env.lookup_dispatch_table(table) {
                for entry in &dt.entries {
                    call_acc.insert(entry.clone());
                }
                if barrier.is_active() {
                    if let Some(skind) = dt_susp.get(&tref) {
                        return Err(format!(
                            "bedrock [effects]: {}: cannot dispatch suspending table `{}` (`{}`) inside {}",
                            loc,
                            dt.name,
                            skind,
                            barrier.describe()
                        ));
                    }
                }
                for eff in &dt.effects {
                    if effect_is_any_suspend(eff) {
                        continue;
                    }
                    check_eff_use(eff, None, loc)?;
                }
            }
            Ok(())
        }

        ExprKind::Call { callee, args, .. } => {
            for a in args {
                if barrier.is_active() {
                    if let ExprKind::Var {
                        name,
                        top_ref: None,
                    } = &a.kind
                    {
                        if matches!(a.ty_ref(), Type::Fn(_, _, q) if !q.no_suspend)
                            && !epoch_safe_lams.contains(name)
                        {
                            return Err(format!(
                                "bedrock [effects]: {}: cannot pass closure `{}` inside {} (closures may capture `Suspend`)",
                                a.loc,
                                name,
                                barrier.describe()
                            ));
                        }
                    }
                }
                check_expr_effects(
                    a,
                    avail,
                    barrier,
                    epoch_safe_lams,
                    susp_fns,
                    dt_susp,
                    pctx,
                    env,
                    ctx_kind,
                    ctx_name,
                    call_acc,
                )?;
            }
            match callee {
                Callee::TopLevel(r) => {
                    if let Some((cref, decl)) = env.lookup_fn(r) {
                        call_acc.insert(cref.clone());
                        if barrier.is_active() {
                            if let Some(skind) = susp_fns.get(&cref) {
                                return Err(format!(
                                    "bedrock [effects]: {}: cannot call suspending function `{}` (`{}`) inside {}",
                                    loc,
                                    cref.name,
                                    skind,
                                    barrier.describe()
                                ));
                            }
                        }
                        for eff in decl.effects() {
                            if effect_is_any_suspend(eff) {
                                continue;
                            }
                            check_eff_use(eff, Some((&cref, &decl)), loc)?;
                        }
                    }
                    Ok(())
                }
                Callee::Local(name) => {
                    if barrier.is_active() && !epoch_safe_lams.contains(name) {
                        return Err(format!(
                            "bedrock [effects]: {}: cannot call closure `{}` inside {} (closures may capture `Suspend`)",
                            loc,
                            name,
                            barrier.describe()
                        ));
                    }
                    Ok(())
                }
            }
        }

        ExprKind::Prim { args, .. }
        | ExprKind::Recur { args, .. }
        | ExprKind::StructMake {
            field_exprs: args, ..
        }
        | ExprKind::UnionMake {
            field_exprs: args, ..
        }
        | ExprKind::ArrayMake(args)
        | ExprKind::ActorSpawn { inits: args, .. } => {
            for a in args {
                check_expr_effects(
                    a,
                    avail,
                    barrier,
                    epoch_safe_lams,
                    susp_fns,
                    dt_susp,
                    pctx,
                    env,
                    ctx_kind,
                    ctx_name,
                    call_acc,
                )?;
            }
            Ok(())
        }

        ExprKind::Lambda { params, body, .. } => {
            let lam_no_susp = matches!(e.ty_ref(), Type::Fn(_, _, q) if q.no_suspend);
            let mut sl = epoch_safe_lams.clone();
            for p in params {
                if matches!(p.ty, Type::Fn(_, _, q) if q.no_suspend) {
                    sl.insert(p.name.clone());
                } else {
                    sl.remove(&p.name);
                }
            }
            let inner_barrier = if lam_no_susp {
                barrier.enter_no_suspend_view()
            } else {
                barrier
            };
            check_expr_effects(
                body,
                avail,
                inner_barrier,
                &sl,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )
        }

        ExprKind::Field { target, .. }
        | ExprKind::ArrayRepeat { val: target, .. }
        | ExprKind::Break { expr: target, .. }
        | ExprKind::Return(target)
        | ExprKind::Unsafe(target) => check_expr_effects(
            target,
            avail,
            barrier,
            epoch_safe_lams,
            susp_fns,
            dt_susp,
            pctx,
            env,
            ctx_kind,
            ctx_name,
            call_acc,
        ),

        ExprKind::WithArena { region, body } => {
            let mut sl = epoch_safe_lams.clone();
            sl.remove(region);
            check_expr_effects(
                body,
                avail,
                barrier,
                &sl,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )
        }

        ExprKind::SetField { target, val, .. } => {
            check_expr_effects(
                target,
                avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )?;
            check_expr_effects(
                val,
                avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )
        }

        ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
            check_expr_effects(
                target,
                avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )?;
            check_expr_effects(
                index,
                avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )
        }

        ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
            check_expr_effects(
                target,
                avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )?;
            check_expr_effects(
                index,
                avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )?;
            check_expr_effects(
                val,
                avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )
        }

        ExprKind::Match { target, arms, .. } => {
            check_expr_effects(
                target,
                avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )?;
            for arm in arms {
                let mut sl = epoch_safe_lams.clone();
                for (i, v) in arm.vars.iter().enumerate() {
                    if arm
                        .var_types
                        .get(i)
                        .is_some_and(|t| matches!(t, Type::Fn(_, _, q) if q.no_suspend))
                    {
                        sl.insert(v.clone());
                    } else {
                        sl.remove(v);
                    }
                }
                check_expr_effects(
                    &arm.body,
                    avail,
                    barrier,
                    &sl,
                    susp_fns,
                    dt_susp,
                    pctx,
                    env,
                    ctx_kind,
                    ctx_name,
                    call_acc,
                )?;
            }
            Ok(())
        }

        ExprKind::Switch {
            target,
            arms,
            default,
        } => {
            check_expr_effects(
                target,
                avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )?;
            for arm in arms {
                check_expr_effects(
                    &arm.body,
                    avail,
                    barrier,
                    epoch_safe_lams,
                    susp_fns,
                    dt_susp,
                    pctx,
                    env,
                    ctx_kind,
                    ctx_name,
                    call_acc,
                )?;
            }
            check_expr_effects(
                default,
                avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )
        }

        ExprKind::LetView {
            names, view, body, ..
        } => {
            match view {
                ViewExpr::Field(t, _)
                | ViewExpr::ArraySlice(t)
                | ViewExpr::BoxDeref(t)
                | ViewExpr::SharedDeref(t)
                | ViewExpr::InDeref(t)
                | ViewExpr::MaybeUninitDeref(t)
                | ViewExpr::Alias(t) => {
                    check_expr_effects(
                        t,
                        avail,
                        barrier,
                        epoch_safe_lams,
                        susp_fns,
                        dt_susp,
                        pctx,
                        env,
                        ctx_kind,
                        ctx_name,
                        call_acc,
                    )?;
                }
                ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => {}
                ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
                    check_expr_effects(
                        t,
                        avail,
                        barrier,
                        epoch_safe_lams,
                        susp_fns,
                        dt_susp,
                        pctx,
                        env,
                        ctx_kind,
                        ctx_name,
                        call_acc,
                    )?;
                    check_expr_effects(
                        i,
                        avail,
                        barrier,
                        epoch_safe_lams,
                        susp_fns,
                        dt_susp,
                        pctx,
                        env,
                        ctx_kind,
                        ctx_name,
                        call_acc,
                    )?;
                }
                ViewExpr::SubSlice(t, s, l) => {
                    check_expr_effects(
                        t,
                        avail,
                        barrier,
                        epoch_safe_lams,
                        susp_fns,
                        dt_susp,
                        pctx,
                        env,
                        ctx_kind,
                        ctx_name,
                        call_acc,
                    )?;
                    check_expr_effects(
                        s,
                        avail,
                        barrier,
                        epoch_safe_lams,
                        susp_fns,
                        dt_susp,
                        pctx,
                        env,
                        ctx_kind,
                        ctx_name,
                        call_acc,
                    )?;
                    check_expr_effects(
                        l,
                        avail,
                        barrier,
                        epoch_safe_lams,
                        susp_fns,
                        dt_susp,
                        pctx,
                        env,
                        ctx_kind,
                        ctx_name,
                        call_acc,
                    )?;
                }
            }
            let mut sl = epoch_safe_lams.clone();
            for n in names {
                sl.remove(n);
            }
            check_expr_effects(
                body,
                avail,
                barrier,
                &sl,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )
        }

        ExprKind::LetViewCall {
            callee,
            args,
            names,
            body,
            ..
        } => {
            for a in args {
                if barrier.is_active() {
                    if let ExprKind::Var {
                        name,
                        top_ref: None,
                    } = &a.kind
                    {
                        if matches!(a.ty_ref(), Type::Fn(_, _, q) if !q.no_suspend)
                            && !epoch_safe_lams.contains(name)
                        {
                            return Err(format!(
                                "bedrock [effects]: {}: cannot pass closure `{}` inside {} (closures may capture `Suspend`)",
                                a.loc,
                                name,
                                barrier.describe()
                            ));
                        }
                    }
                }
                check_expr_effects(
                    a,
                    avail,
                    barrier,
                    epoch_safe_lams,
                    susp_fns,
                    dt_susp,
                    pctx,
                    env,
                    ctx_kind,
                    ctx_name,
                    call_acc,
                )?;
            }
            let mut view_no_susp = false;
            if let Some((cref, decl)) = env.lookup_fn(callee) {
                call_acc.insert(cref.clone());
                if let FnCalleeDecl::Fn(vfn) = decl {
                    if let Some((_, _, ns)) = vfn.view_sig() {
                        view_no_susp = ns;
                    }
                }
                if barrier.is_active() {
                    if let Some(skind) = susp_fns.get(&cref) {
                        return Err(format!(
                            "bedrock [effects]: {}: cannot call suspending view `{}` (`{}`) inside {}",
                            loc,
                            cref.name,
                            skind,
                            barrier.describe()
                        ));
                    }
                }
                for eff in decl.effects() {
                    if effect_is_any_suspend(eff) {
                        continue;
                    }
                    check_eff_use(eff, Some((&cref, &decl)), loc)?;
                }
            }
            let mut sl = epoch_safe_lams.clone();
            for n in names {
                sl.remove(n);
            }
            let body_barrier = if view_no_susp {
                barrier.enter_no_suspend_view()
            } else {
                barrier
            };
            check_expr_effects(
                body,
                avail,
                body_barrier,
                &sl,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )
        }

        ExprKind::ViewJoin {
            view_body,
            names,
            cont_body,
            ..
        } => {
            check_expr_effects(
                view_body,
                avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )?;
            let mut sl = epoch_safe_lams.clone();
            for n in names {
                sl.remove(n);
            }
            check_expr_effects(
                cont_body,
                avail,
                barrier,
                &sl,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )
        }

        ExprKind::ViewYield { args, .. } => {
            for a in args {
                check_expr_effects(
                    a,
                    avail,
                    barrier,
                    epoch_safe_lams,
                    susp_fns,
                    dt_susp,
                    pctx,
                    env,
                    ctx_kind,
                    ctx_name,
                    call_acc,
                )?;
            }
            Ok(())
        }

        ExprKind::ForIndex { var, bound, body } => {
            check_expr_effects(
                bound,
                avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )?;
            let mut sl = epoch_safe_lams.clone();
            sl.remove(var);
            check_expr_effects(
                body,
                avail,
                barrier,
                &sl,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )
        }

        ExprKind::Loop { bindings, body, .. } => {
            let mut sl = epoch_safe_lams.clone();
            for b in bindings {
                check_expr_effects(
                    &b.init,
                    avail,
                    barrier,
                    epoch_safe_lams,
                    susp_fns,
                    dt_susp,
                    pctx,
                    env,
                    ctx_kind,
                    ctx_name,
                    call_acc,
                )?;
                if matches!(b.init.ty_ref(), Type::Fn(_, _, q) if q.no_suspend) {
                    sl.insert(b.name.clone());
                } else {
                    sl.remove(&b.name);
                }
            }
            check_expr_effects(
                body,
                avail,
                barrier,
                &sl,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )
        }

        ExprKind::Perform { eff_ref, args } => {
            for a in args {
                check_expr_effects(
                    a,
                    avail,
                    barrier,
                    epoch_safe_lams,
                    susp_fns,
                    dt_susp,
                    pctx,
                    env,
                    ctx_kind,
                    ctx_name,
                    call_acc,
                )?;
            }
            if effect_is_any_suspend(eff_ref) {
                check_effect_policy(env, pctx.policy, eff_ref, loc, ctx_name)?;
                if barrier.is_active() {
                    return Err(format!(
                        "bedrock [effects]: {}: cannot perform `{}` inside {}",
                        loc,
                        eff_ref.name,
                        barrier.describe()
                    ));
                }
                // Colourless: Suspend / SuspendWait do not require `#:effects` or root handlers.
                return Ok(());
            }
            check_eff_use(eff_ref, None, loc)
        }

        ExprKind::Handle { body, clauses } => {
            let mut inner_avail = avail.clone();
            let mut inner_handled = pctx.handled_in_fn.clone();
            for c in clauses {
                if effect_is_taint(env, &c.eff_ref) {
                    return Err(format!(
                        "bedrock [effects]: {}: cannot handle `#:taint` capability effect `{}` (taint capability effects cannot be intercepted by `handle`)",
                        c.loc, c.eff_ref.name
                    ));
                }
                inner_avail.insert(c.eff_ref.clone());
                if !effect_is_any_suspend(&c.eff_ref) {
                    inner_handled.insert(c.eff_ref.clone());
                }
            }
            let inner_pctx = PolicyCtx {
                handled_in_fn: &inner_handled,
                ..pctx
            };
            check_expr_effects(
                body,
                &inner_avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                inner_pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )?;
            // Rule 4: effects in handle clauses go to outer handlers!
            for c in clauses {
                let mut sl = epoch_safe_lams.clone();
                let eparams = env
                    .lookup_effect(&c.eff_ref)
                    .map(|(_, d)| d.params.as_slice());
                for (i, v) in c.vars.iter().enumerate() {
                    if eparams
                        .and_then(|ps| ps.get(i))
                        .is_some_and(|p| matches!(p.ty, Type::Fn(_, _, q) if q.no_suspend))
                    {
                        sl.insert(v.clone());
                    } else {
                        sl.remove(v);
                    }
                }
                check_expr_effects(
                    &c.body,
                    avail,
                    barrier,
                    &sl,
                    susp_fns,
                    dt_susp,
                    pctx,
                    env,
                    ctx_kind,
                    ctx_name,
                    call_acc,
                )?;
            }
            Ok(())
        }

        ExprKind::Defer { cleanup, body } => {
            check_expr_effects(
                cleanup,
                avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )?;
            check_expr_effects(
                body,
                avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )
        }

        ExprKind::WithEpoch(body) => check_expr_effects(
            body,
            avail,
            barrier.enter_epoch(),
            epoch_safe_lams,
            susp_fns,
            dt_susp,
            pctx,
            env,
            ctx_kind,
            ctx_name,
            call_acc,
        ),

        ExprKind::ActorSend { actor, args, .. } => {
            check_expr_effects(
                actor,
                avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )?;
            for a in args {
                check_expr_effects(
                    a,
                    avail,
                    barrier,
                    epoch_safe_lams,
                    susp_fns,
                    dt_susp,
                    pctx,
                    env,
                    ctx_kind,
                    ctx_name,
                    call_acc,
                )?;
            }
            Ok(())
        }

        ExprKind::ActorAsk { actor, args, .. } => {
            check_expr_effects(
                actor,
                avail,
                barrier,
                epoch_safe_lams,
                susp_fns,
                dt_susp,
                pctx,
                env,
                ctx_kind,
                ctx_name,
                call_acc,
            )?;
            for a in args {
                check_expr_effects(
                    a,
                    avail,
                    barrier,
                    epoch_safe_lams,
                    susp_fns,
                    dt_susp,
                    pctx,
                    env,
                    ctx_kind,
                    ctx_name,
                    call_acc,
                )?;
            }
            let susp = KRef::local("Suspend");
            check_effect_policy(env, pctx.policy, &susp, loc, ctx_name)?;
            if barrier.is_active() {
                return Err(format!(
                    "bedrock [effects]: {}: cannot perform `actor-ask!` (`Suspend`) inside {}",
                    loc,
                    barrier.describe()
                ));
            }
            // Colourless: `actor-ask!` does not require `#:effects (Suspend)` or a root handler.
            Ok(())
        }
        ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
            check_expr_effects(
                actor, avail, barrier, epoch_safe_lams, susp_fns, dt_susp, pctx, env, ctx_kind, ctx_name, call_acc,
            )?;
            if let Some(t) = timeout {
                check_expr_effects(
                    t, avail, barrier, epoch_safe_lams, susp_fns, dt_susp, pctx, env, ctx_kind, ctx_name, call_acc,
                )?;
            }
            check_expr_effects(
                fallback, avail, barrier, epoch_safe_lams, susp_fns, dt_susp, pctx, env, ctx_kind, ctx_name, call_acc,
            )?;
            for a in args {
                check_expr_effects(
                    a, avail, barrier, epoch_safe_lams, susp_fns, dt_susp, pctx, env, ctx_kind, ctx_name, call_acc,
                )?;
            }
            let susp = KRef::local("Suspend");
            check_effect_policy(env, pctx.policy, &susp, loc, ctx_name)?;
            if barrier.is_active() {
                return Err(format!(
                    "bedrock [effects]: {}: cannot perform `actor-ask!` (`Suspend`) inside {}",
                    loc,
                    barrier.describe()
                ));
            }
            Ok(())
        }
    }
}

fn reachable_cycle(start: &KRef, graph: &HashMap<KRef, HashSet<KRef>>) -> bool {
    let mut visited: HashSet<KRef> = HashSet::new();
    let mut stack: Vec<KRef> = graph
        .get(start)
        .map(|s| s.iter().cloned().collect())
        .unwrap_or_default();
    while let Some(cur) = stack.pop() {
        if &cur == start {
            return true;
        }
        if visited.insert(cur.clone()) {
            if let Some(nexts) = graph.get(&cur) {
                for n in nexts {
                    stack.push(n.clone());
                }
            }
        }
    }
    false
}

fn collect_direct_view_calls(e: &Expr, env: &CheckEnv<'_>, out: &mut HashSet<KRef>) {
    match &e.kind {
        ExprKind::Lambda { .. } => {}
        ExprKind::LetViewCall {
            callee, args, body, ..
        } => {
            if let Some((cref, FnCalleeDecl::Fn(vfn))) = env.lookup_fn(callee) {
                if vfn.view_sig().is_some() {
                    out.insert(cref);
                }
            }
            for a in args {
                collect_direct_view_calls(a, env, out);
            }
            collect_direct_view_calls(body, env, out);
        }
        ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
            for b in bindings {
                collect_direct_view_calls(&b.init, env, out);
            }
            collect_direct_view_calls(body, env, out);
        }
        ExprKind::If {
            cond,
            then_br,
            else_br,
        } => {
            collect_direct_view_calls(cond, env, out);
            collect_direct_view_calls(then_br, env, out);
            collect_direct_view_calls(else_br, env, out);
        }
        ExprKind::Begin(es)
        | ExprKind::ArrayMake(es)
        | ExprKind::Prim { args: es, .. }
        | ExprKind::Call { args: es, .. }
        | ExprKind::TailCall { args: es, .. }
        | ExprKind::Recur { args: es, .. }
        | ExprKind::StructMake {
            field_exprs: es, ..
        }
        | ExprKind::UnionMake {
            field_exprs: es, ..
        }
        | ExprKind::Perform { args: es, .. }
        | ExprKind::ActorSpawn { inits: es, .. }
        | ExprKind::ViewYield { args: es, .. } => {
            for x in es {
                collect_direct_view_calls(x, env, out);
            }
        }
        ExprKind::Field { target, .. }
        | ExprKind::ArrayRepeat { val: target, .. }
        | ExprKind::Break { expr: target, .. }
        | ExprKind::Return(target)
        | ExprKind::Unsafe(target)
        | ExprKind::WithArena { body: target, .. }
        | ExprKind::WithEpoch(target) => collect_direct_view_calls(target, env, out),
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
        }
        | ExprKind::ViewJoin {
            view_body: target,
            cont_body: val,
            ..
        } => {
            collect_direct_view_calls(target, env, out);
            collect_direct_view_calls(val, env, out);
        }
        ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
            collect_direct_view_calls(target, env, out);
            collect_direct_view_calls(index, env, out);
            collect_direct_view_calls(val, env, out);
        }
        ExprKind::Match { target, arms, .. } => {
            collect_direct_view_calls(target, env, out);
            for a in arms {
                collect_direct_view_calls(&a.body, env, out);
            }
        }
        ExprKind::Switch {
            target,
            arms,
            default,
        } => {
            collect_direct_view_calls(target, env, out);
            for a in arms {
                collect_direct_view_calls(&a.body, env, out);
            }
            collect_direct_view_calls(default, env, out);
        }
        ExprKind::Dispatch { index, args, .. } => {
            collect_direct_view_calls(index, env, out);
            for a in args {
                collect_direct_view_calls(a, env, out);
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
                | ViewExpr::Alias(t) => collect_direct_view_calls(t, env, out),
                ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => {}
                ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
                    collect_direct_view_calls(t, env, out);
                    collect_direct_view_calls(i, env, out);
                }
                ViewExpr::SubSlice(t, s, l) => {
                    collect_direct_view_calls(t, env, out);
                    collect_direct_view_calls(s, env, out);
                    collect_direct_view_calls(l, env, out);
                }
            }
            collect_direct_view_calls(body, env, out);
        }
        ExprKind::Handle { body, clauses } => {
            collect_direct_view_calls(body, env, out);
            for cl in clauses {
                collect_direct_view_calls(&cl.body, env, out);
            }
        }
        ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
            collect_direct_view_calls(actor, env, out);
            for a in args {
                collect_direct_view_calls(a, env, out);
            }
        }
        ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
            collect_direct_view_calls(actor, env, out);
            if let Some(t) = timeout {
                collect_direct_view_calls(t, env, out);
            }
            collect_direct_view_calls(fallback, env, out);
            for a in args {
                collect_direct_view_calls(a, env, out);
            }
        }
        _ => {}
    }
}

/// Pass 3 entrypoint: verify effect discipline and suspension barriers across the module.
pub fn check_effects_module(
    m: &ParsedModule,
    env: &CheckEnv<'_>,
) -> Result<ModuleSuspendSummary, String> {
    let (susp_fns, dt_susp, actor_susp_fns) = compute_suspend_maps(m, env);

    let mut call_graph: HashMap<KRef, HashSet<KRef>> = HashMap::new();
    let mut view_graph: HashMap<KRef, HashSet<KRef>> = HashMap::new();
    let mut view_fns: Vec<(KRef, String, Loc)> = Vec::new();
    let mut suspend_fns: Vec<(KRef, String, Loc)> = Vec::new();
    let mut drop_fn_refs: HashSet<KRef> = HashSet::new();
    let empty_effs: HashSet<KRef> = HashSet::new();
    let empty_lams: HashSet<String> = HashSet::new();
    let policy = m.effect_policy.as_ref();

    for im in &m.imports_c {
        for eff in &im.effects {
            check_effect_policy(env, policy, eff, &im.loc, &format!("import-c `{}`", im.name))?;
        }
    }
    for dt in &m.dispatch_tables {
        for eff in &dt.effects {
            check_effect_policy(
                env,
                policy,
                eff,
                &dt.loc,
                &format!("dispatch-table `{}`", dt.name),
            )?;
        }
    }

    for s in &m.structs {
        if let Some(ref drop_ref) = s.drop_fn {
            if let Some((drop_cref, decl)) = env.lookup_fn(drop_ref) {
                drop_fn_refs.insert(drop_cref.clone());
                let non_susp: Vec<&str> = decl
                    .effects()
                    .iter()
                    .filter(|e| !effect_is_any_suspend(e))
                    .map(|e| e.name.as_str())
                    .collect();
                if !non_susp.is_empty() {
                    return Err(format!(
                        "bedrock [effects]: {}: #:drop function `{}` for struct `{}` must have an empty effect set (got: {})",
                        s.loc,
                        drop_ref.name,
                        s.name,
                        non_susp.join(", ")
                    ));
                }
                if let Some(skind) = susp_fns.get(&drop_cref) {
                    return Err(format!(
                        "bedrock [effects]: {}: #:drop function `{}` for struct `{}` may not suspend (`{}`)",
                        s.loc, drop_ref.name, s.name, skind
                    ));
                }
            }
        }
    }

    let fn_pctx = PolicyCtx {
        handled_in_fn: &empty_effs,
        allow_taint_discharge: false,
        deterministic_test: None,
        policy,
    };
    let root_pctx = PolicyCtx {
        handled_in_fn: &empty_effs,
        allow_taint_discharge: true,
        deterministic_test: None,
        policy,
    };
    let (impure_fns, dt_impure) = compute_impure_c_maps(m, env);

    for f in &m.fns {
        let fref = KRef::qualified(&env.mod_path, &f.name);
        let mut calls = HashSet::new();
        for eff in &f.effects {
            check_effect_policy(env, policy, eff, &f.loc, &format!("fn `{}`", f.name))?;
        }
        let avail: HashSet<KRef> = f.effects.iter().cloned().collect();
        let safe_lams = init_safe_lams(&f.params);
        let barrier = if drop_fn_refs.contains(&fref) {
            BarrierCtx::Drop(&f.name)
        } else if f.attrs.no_suspend {
            BarrierCtx::NoSuspend(&f.name)
        } else {
            BarrierCtx::None
        };
        if barrier.is_active() {
            for eff in &f.effects {
                if effect_is_any_suspend(eff) {
                    return Err(format!(
                        "bedrock [effects]: {}: cannot declare `{}` on {}",
                        f.loc,
                        eff.name,
                        barrier.describe()
                    ));
                }
            }
        }
        check_expr_effects(
            &f.body,
            &avail,
            barrier,
            &safe_lams,
            &susp_fns,
            &dt_susp,
            fn_pctx,
            env,
            "fn",
            &f.name,
            &mut calls,
        )?;
        call_graph.insert(fref.clone(), calls);
        if f.view_sig().is_some() {
            let mut vcalls = HashSet::new();
            collect_direct_view_calls(&f.body, env, &mut vcalls);
            view_graph.insert(fref.clone(), vcalls);
            view_fns.push((fref.clone(), f.name.clone(), f.loc.clone()));
        }
        if actor_susp_fns.contains(&fref) {
            suspend_fns.push((fref, f.name.clone(), f.loc.clone()));
        }
    }

    for ex in &m.exports_c {
        let mut calls = HashSet::new();
        let safe_lams = init_safe_lams(&ex.params);
        let barrier = if ex.attrs.no_suspend {
            BarrierCtx::NoSuspend(&ex.name)
        } else {
            BarrierCtx::None
        };
        check_expr_effects(
            &ex.body,
            &empty_effs,
            barrier,
            &safe_lams,
            &susp_fns,
            &dt_susp,
            root_pctx,
            env,
            "export-c",
            &ex.name,
            &mut calls,
        )?;
    }

    for t in &m.tests {
        let mut calls = HashSet::new();
        let safe_lams = match &t.prop_param {
            Some(p) => init_safe_lams(std::slice::from_ref(p)),
            None => empty_lams.clone(),
        };
        let test_pctx = if t.deterministic {
            PolicyCtx {
                handled_in_fn: &empty_effs,
                allow_taint_discharge: false,
                deterministic_test: Some(&t.name),
                policy,
            }
        } else {
            root_pctx
        };
        check_expr_effects(
            &t.body,
            &empty_effs,
            BarrierCtx::None,
            &safe_lams,
            &susp_fns,
            &dt_susp,
            test_pctx,
            env,
            "test",
            &t.name,
            &mut calls,
        )?;
        if t.deterministic {
            if let Some((reason, iloc)) =
                expr_impure_c_reason(&t.body, &impure_fns, &dt_impure, env, true)
            {
                if let Some(taint_eff) = reason.strip_prefix("taint:") {
                    return Err(format!(
                        "bedrock [effects]: {}: deterministic DST test `{}` cannot use non-deterministic `#:taint` effect `{}`; use a simulated handler instead",
                        iloc, t.name, taint_eff
                    ));
                }
                return Err(format!(
                    "bedrock [effects]: {}: deterministic DST test `{}` cannot call impure `import-c` `{}` (mark it `#:pure` or use a simulated handler instead)",
                    iloc, t.name, reason
                ));
            }
        }
    }

    for a in &m.actors {
        for h in &a.handlers {
            let mut calls = HashSet::new();
            let avail: HashSet<KRef> = h.effects.iter().cloned().collect();
            let safe_lams = init_safe_lams(&h.params);
            let hname = format!("{}.{}", a.name, h.msg_name);
            for eff in &h.effects {
                check_effect_policy(
                    env,
                    policy,
                    eff,
                    &h.loc,
                    &format!("actor handler `{}`", hname),
                )?;
            }
            let barrier = if h.no_suspend {
                BarrierCtx::NoSuspend(&hname)
            } else {
                BarrierCtx::None
            };
            if barrier.is_active() {
                for eff in &h.effects {
                    if effect_is_any_suspend(eff) {
                        return Err(format!(
                            "bedrock [effects]: {}: cannot declare `{}` on {}",
                            h.loc,
                            eff.name,
                            barrier.describe()
                        ));
                    }
                }
            }
            check_expr_effects(
                &h.body,
                &avail,
                barrier,
                &safe_lams,
                &susp_fns,
                &dt_susp,
                fn_pctx,
                env,
                "actor-on",
                &hname,
                &mut calls,
            )?;
        }
    }

    for (vref, vname, loc) in view_fns {
        if reachable_cycle(&vref, &view_graph) {
            return Err(format!(
                "bedrock [effects]: {}: recursive `define-view` `{}` is not supported (use a loop inside `define-view` instead)",
                loc, vname
            ));
        }
    }

    for (fref, fname, loc) in suspend_fns {
        if reachable_cycle(&fref, &call_graph) {
            return Err(format!(
                "bedrock [effects]: {}: recursive call through suspending function `{}` is forbidden (actor suspension frames must have statically bounded size)",
                loc, fname
            ));
        }
    }

    let mut summary = ModuleSuspendSummary::default();
    for f in &m.fns {
        let fref = KRef::qualified(&env.mod_path, &f.name);
        if let Some(kind) = susp_fns.get(&fref) {
            summary.may_suspend_fns.insert(f.name.clone(), kind.to_string());
        }
        if actor_susp_fns.contains(&fref) {
            summary.may_actor_suspend_fns.insert(f.name.clone());
        }
        if let Some(reason) = impure_fns.get(&fref) {
            summary
                .may_impure_c_fns
                .insert(f.name.clone(), reason.clone());
        }
    }
    for ex in &m.exports_c {
        let eref = KRef::qualified(&env.mod_path, &ex.name);
        if let Some(kind) = susp_fns.get(&eref) {
            summary
                .may_suspend_fns
                .insert(ex.name.clone(), kind.to_string());
        }
        if actor_susp_fns.contains(&eref) {
            summary.may_actor_suspend_fns.insert(ex.name.clone());
        }
        if let Some(reason) = impure_fns.get(&eref) {
            summary
                .may_impure_c_fns
                .insert(ex.name.clone(), reason.clone());
        }
    }

    Ok(summary)
}
