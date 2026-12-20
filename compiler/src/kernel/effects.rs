//! Pass 3: Effect Checking.
//! Enforces Rules 1-6 (including handle clauses going to outer handlers,
//! closures capturing outer effects, export-c & #:drop empty effects),
//! `with-epoch` forbidding `Suspend`/`SuspendWait`, and no recursion through `Suspend`.

use std::collections::{HashMap, HashSet};

use crate::kernel::ast::*;
use crate::kernel::elaborate::{CheckEnv, FnCalleeDecl};
use crate::kernel::parse::ParsedModule;
use crate::sexpr::Loc;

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
        if matches!(p.ty, Type::Fn(_, _, true)) {
            sl.insert(p.name.clone());
        }
    }
    sl
}

fn format_handle_clause(env: &CheckEnv, eff_ref: &KRef) -> String {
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
    env: &CheckEnv,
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
    let fix = if effect_is_any_suspend(eff_ref) {
        match ctx_kind {
            "export-c" => format!(
                "`export-c` `{}` must have an empty effect set (Rule 6) and cannot leave `{}` unhandled; handle `{}` at the entry root with `(handle ... {})`",
                ctx_name, eff_name, eff_name, clause_hint
            ),
            "test" => format!(
                "`define-test` `{}` cannot perform unhandled `{}`; handle it with `(handle ... {})`",
                ctx_name, eff_name, clause_hint
            ),
            _ => format!("add `{}` to `#:effects (...)` on `{}`", eff_name, ctx_name),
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

#[allow(clippy::too_many_arguments)]
fn check_expr_effects(
    e: &Expr,
    avail: &HashSet<KRef>,
    in_epoch: bool,
    epoch_safe_lams: &HashSet<String>,
    env: &CheckEnv,
    ctx_kind: &str,
    ctx_name: &str,
    call_acc: &mut HashSet<KRef>,
) -> Result<(), String> {
    let loc = &e.loc;
    match &e.kind {
        ExprKind::Var { name, top_ref } => {
            if in_epoch
                && top_ref.is_none()
                && matches!(e.ty_ref(), Type::Fn(_, _, false))
                && !epoch_safe_lams.contains(name)
            {
                return Err(format!(
                    "bedrock [effects]: {}: cannot use closure `{}` inside `with-epoch` (closures may capture `Suspend`, and epoch-pinned code may not suspend)",
                    loc, name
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
        | ExprKind::StaticRef { .. }
        | ExprKind::TlsGet { .. }
        | ExprKind::CfnRef { .. } => Ok(()),
        ExprKind::TlsSet { val, .. } => {
            check_expr_effects(val, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)
        }

        ExprKind::Let { bindings, kind, body, .. } => {
            let mut sl = epoch_safe_lams.clone();
            if matches!(kind, LetKind::Sequential | LetKind::Var) {
                for b in bindings {
                    check_expr_effects(&b.init, avail, in_epoch, &sl, env, ctx_kind, ctx_name, call_acc)?;
                    let is_safe = matches!(b.init.ty_ref(), Type::Fn(_, _, true))
                        || (in_epoch && matches!(b.init.kind, ExprKind::Lambda { .. }))
                        || matches!(&b.init.kind, ExprKind::Var { name, top_ref: None } if sl.contains(name));
                    if is_safe {
                        sl.insert(b.name.clone());
                    } else {
                        sl.remove(&b.name);
                    }
                }
            } else {
                for b in bindings {
                    check_expr_effects(&b.init, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
                    let is_safe = matches!(b.init.ty_ref(), Type::Fn(_, _, true))
                        || (in_epoch && matches!(b.init.kind, ExprKind::Lambda { .. }))
                        || matches!(&b.init.kind, ExprKind::Var { name, top_ref: None } if epoch_safe_lams.contains(name));
                    if is_safe {
                        sl.insert(b.name.clone());
                    } else {
                        sl.remove(&b.name);
                    }
                }
            }
            check_expr_effects(body, avail, in_epoch, &sl, env, ctx_kind, ctx_name, call_acc)
        }

        ExprKind::If { cond, then_br, else_br } => {
            check_expr_effects(cond, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            check_expr_effects(then_br, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            check_expr_effects(else_br, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)
        }

        ExprKind::Begin(es) => {
            for ex in es {
                check_expr_effects(ex, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            }
            Ok(())
        }

        ExprKind::TailCall { callee, args, .. } => {
            for a in args {
                check_expr_effects(a, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            }
            if let Some((cref, decl)) = env.lookup_fn(callee) {
                call_acc.insert(cref.clone());
                for eff in decl.effects() {
                    if in_epoch && effect_is_any_suspend(eff) {
                        return Err(format!(
                            "bedrock [effects]: {}: cannot tail-call suspending function `{}` (`{}`) inside `with-epoch`",
                            loc, cref.name, eff.name
                        ));
                    }
                    if !effect_set_has(avail, eff) {
                        return Err(unhandled_effect_err(
                            env,
                            loc,
                            eff,
                            ctx_kind,
                            ctx_name,
                            Some((&cref, &decl)),
                        ));
                    }
                }
            }
            Ok(())
        }

        ExprKind::Dispatch {
            table, index, args, ..
        } => {
            check_expr_effects(index, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            for a in args {
                check_expr_effects(a, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            }
            if let Some((_, dt)) = env.lookup_dispatch_table(table) {
                for entry in &dt.entries {
                    call_acc.insert(entry.clone());
                }
                for eff in &dt.effects {
                    if in_epoch && effect_is_any_suspend(eff) {
                        return Err(format!(
                            "bedrock [effects]: {}: cannot dispatch suspending table `{}` (`{}`) inside `with-epoch`",
                            loc, dt.name, eff.name
                        ));
                    }
                    if !effect_set_has(avail, eff) {
                        return Err(unhandled_effect_err(
                            env,
                            loc,
                            eff,
                            ctx_kind,
                            ctx_name,
                            None,
                        ));
                    }
                }
            }
            Ok(())
        }

        ExprKind::Call { callee, args, .. } => {
            for a in args {
                if in_epoch {
                    if let ExprKind::Var { name, top_ref: None } = &a.kind {
                        if matches!(a.ty_ref(), Type::Fn(_, _, false))
                            && !epoch_safe_lams.contains(name)
                        {
                            return Err(format!(
                                "bedrock [effects]: {}: cannot pass closure `{}` inside `with-epoch` (closures may capture `Suspend`, and epoch-pinned code may not suspend)",
                                a.loc, name
                            ));
                        }
                    }
                }
                check_expr_effects(a, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            }
            match callee {
                Callee::TopLevel(r) => {
                    if let Some((cref, decl)) = env.lookup_fn(r) {
                        call_acc.insert(cref.clone());
                        for eff in decl.effects() {
                            if in_epoch && effect_is_any_suspend(eff) {
                                return Err(format!(
                                    "bedrock [effects]: {}: cannot call suspending function `{}` (`{}`) inside `with-epoch` (epoch-pinned code may not suspend)",
                                    loc, cref.name, eff.name
                                ));
                            }
                            if !effect_set_has(avail, eff) {
                                return Err(unhandled_effect_err(
                                    env,
                                    loc,
                                    eff,
                                    ctx_kind,
                                    ctx_name,
                                    Some((&cref, &decl)),
                                ));
                            }
                        }
                    }
                    Ok(())
                }
                Callee::Local(name) => {
                    if in_epoch && !epoch_safe_lams.contains(name) {
                        return Err(format!(
                            "bedrock [effects]: {}: cannot call closure `{}` inside `with-epoch` (closures may capture `Suspend`, and epoch-pinned code may not suspend)",
                            loc, name
                        ));
                    }
                    Ok(())
                }
            }
        }

        ExprKind::Prim { args, .. }
        | ExprKind::Recur { args, .. }
        | ExprKind::StructMake { field_exprs: args, .. }
        | ExprKind::UnionMake { field_exprs: args, .. }
        | ExprKind::ArrayMake(args)
        | ExprKind::ActorSpawn { inits: args, .. } => {
            for a in args {
                check_expr_effects(a, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            }
            Ok(())
        }

        ExprKind::Lambda { params, body, .. } => {
            let lam_no_susp = matches!(e.ty_ref(), Type::Fn(_, _, true));
            let mut sl = epoch_safe_lams.clone();
            for p in params {
                if matches!(p.ty, Type::Fn(_, _, true)) {
                    sl.insert(p.name.clone());
                } else {
                    sl.remove(&p.name);
                }
            }
            check_expr_effects(
                body,
                avail,
                in_epoch || lam_no_susp,
                &sl,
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
        | ExprKind::Unsafe(target) => {
            check_expr_effects(target, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)
        }

        ExprKind::WithArena { region, body } => {
            let mut sl = epoch_safe_lams.clone();
            sl.remove(region);
            check_expr_effects(body, avail, in_epoch, &sl, env, ctx_kind, ctx_name, call_acc)
        }

        ExprKind::SetField { target, val, .. } => {
            check_expr_effects(target, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            check_expr_effects(val, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)
        }

        ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
            check_expr_effects(target, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            check_expr_effects(index, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)
        }

        ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
            check_expr_effects(target, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            check_expr_effects(index, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            check_expr_effects(val, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)
        }

        ExprKind::Match { target, arms, .. } => {
            check_expr_effects(target, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            for arm in arms {
                let mut sl = epoch_safe_lams.clone();
                for (i, v) in arm.vars.iter().enumerate() {
                    if arm
                        .var_types
                        .get(i)
                        .is_some_and(|t| matches!(t, Type::Fn(_, _, true)))
                    {
                        sl.insert(v.clone());
                    } else {
                        sl.remove(v);
                    }
                }
                check_expr_effects(&arm.body, avail, in_epoch, &sl, env, ctx_kind, ctx_name, call_acc)?;
            }
            Ok(())
        }

        ExprKind::Switch { target, arms, default } => {
            check_expr_effects(target, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            for arm in arms {
                check_expr_effects(&arm.body, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            }
            check_expr_effects(default, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)
        }

        ExprKind::LetView { names, view, body, .. } => {
            match view {
                ViewExpr::Field(t, _)
                | ViewExpr::ArraySlice(t)
                | ViewExpr::BoxDeref(t)
                | ViewExpr::SharedDeref(t)
                | ViewExpr::InDeref(t)
                | ViewExpr::MaybeUninitDeref(t)
                | ViewExpr::Alias(t) => {
                    check_expr_effects(t, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
                }
                ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => {}
                ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
                    check_expr_effects(t, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
                    check_expr_effects(i, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
                }
                ViewExpr::SubSlice(t, s, l) => {
                    check_expr_effects(t, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
                    check_expr_effects(s, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
                    check_expr_effects(l, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
                }
            }
            let mut sl = epoch_safe_lams.clone();
            for n in names {
                sl.remove(n);
            }
            check_expr_effects(body, avail, in_epoch, &sl, env, ctx_kind, ctx_name, call_acc)
        }

        ExprKind::LetViewCall { callee, args, names, body, .. } => {
            for a in args {
                if in_epoch {
                    if let ExprKind::Var { name, top_ref: None } = &a.kind {
                        if matches!(a.ty_ref(), Type::Fn(_, _, false))
                            && !epoch_safe_lams.contains(name)
                        {
                            return Err(format!(
                                "bedrock [effects]: {}: cannot pass closure `{}` inside `with-epoch` (closures may capture `Suspend`, and epoch-pinned code may not suspend)",
                                a.loc, name
                            ));
                        }
                    }
                }
                check_expr_effects(a, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            }
            let mut view_no_susp = false;
            if let Some((cref, decl)) = env.lookup_fn(callee) {
                call_acc.insert(cref.clone());
                if let FnCalleeDecl::Fn(vfn) = decl {
                    if let Some((_, _, ns)) = vfn.view_sig() {
                        view_no_susp = ns;
                    }
                }
                for eff in decl.effects() {
                    if in_epoch && effect_is_any_suspend(eff) {
                        return Err(format!(
                            "bedrock [effects]: {}: cannot call suspending view `{}` (`{}`) inside `with-epoch` (epoch-pinned code may not suspend)",
                            loc, cref.name, eff.name
                        ));
                    }
                    if !effect_set_has(avail, eff) {
                        return Err(unhandled_effect_err(
                            env,
                            loc,
                            eff,
                            ctx_kind,
                            ctx_name,
                            Some((&cref, &decl)),
                        ));
                    }
                }
            }
            let mut sl = epoch_safe_lams.clone();
            for n in names {
                sl.remove(n);
            }
            check_expr_effects(body, avail, in_epoch || view_no_susp, &sl, env, ctx_kind, ctx_name, call_acc)
        }

        ExprKind::ViewJoin { view_body, names, cont_body, .. } => {
            check_expr_effects(view_body, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            let mut sl = epoch_safe_lams.clone();
            for n in names {
                sl.remove(n);
            }
            check_expr_effects(cont_body, avail, in_epoch, &sl, env, ctx_kind, ctx_name, call_acc)
        }

        ExprKind::ViewYield { args, .. } => {
            for a in args {
                check_expr_effects(a, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            }
            Ok(())
        }

        ExprKind::ForIndex { var, bound, body } => {
            check_expr_effects(bound, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            let mut sl = epoch_safe_lams.clone();
            sl.remove(var);
            check_expr_effects(body, avail, in_epoch, &sl, env, ctx_kind, ctx_name, call_acc)
        }

        ExprKind::Loop { bindings, body, .. } => {
            let mut sl = epoch_safe_lams.clone();
            for b in bindings {
                check_expr_effects(&b.init, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
                if matches!(b.init.ty_ref(), Type::Fn(_, _, true)) {
                    sl.insert(b.name.clone());
                } else {
                    sl.remove(&b.name);
                }
            }
            check_expr_effects(body, avail, in_epoch, &sl, env, ctx_kind, ctx_name, call_acc)
        }

        ExprKind::Perform { eff_ref, args } => {
            for a in args {
                check_expr_effects(a, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            }
            if in_epoch && effect_is_any_suspend(eff_ref) {
                return Err(format!(
                    "bedrock [effects]: {}: cannot perform `{}` inside `with-epoch` (epoch-pinned code may not suspend)",
                    loc, eff_ref.name
                ));
            }
            if !effect_set_has(avail, eff_ref) {
                return Err(unhandled_effect_err(env, loc, eff_ref, ctx_kind, ctx_name, None));
            }
            Ok(())
        }

        ExprKind::Handle { body, clauses } => {
            let mut inner_avail = avail.clone();
            for c in clauses {
                inner_avail.insert(c.eff_ref.clone());
            }
            check_expr_effects(body, &inner_avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            // Rule 4: effects in handle clauses go to outer handlers!
            for c in clauses {
                let mut sl = epoch_safe_lams.clone();
                let eparams = env.lookup_effect(&c.eff_ref).map(|(_, d)| d.params.as_slice());
                for (i, v) in c.vars.iter().enumerate() {
                    if eparams
                        .and_then(|ps| ps.get(i))
                        .is_some_and(|p| matches!(p.ty, Type::Fn(_, _, true)))
                    {
                        sl.insert(v.clone());
                    } else {
                        sl.remove(v);
                    }
                }
                check_expr_effects(&c.body, avail, in_epoch, &sl, env, ctx_kind, ctx_name, call_acc)?;
            }
            Ok(())
        }

        ExprKind::Defer { cleanup, body } => {
            check_expr_effects(cleanup, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            check_expr_effects(body, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)
        }

        ExprKind::WithEpoch(body) => {
            check_expr_effects(body, avail, true, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)
        }

        ExprKind::ActorSend { actor, args, .. } => {
            check_expr_effects(actor, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            for a in args {
                check_expr_effects(a, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            }
            Ok(())
        }

        ExprKind::ActorAsk { actor, args, .. } => {
            check_expr_effects(actor, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            for a in args {
                check_expr_effects(a, avail, in_epoch, epoch_safe_lams, env, ctx_kind, ctx_name, call_acc)?;
            }
            if in_epoch {
                return Err(format!(
                    "bedrock [effects]: {}: cannot perform `actor-ask!` (`Suspend`) inside `with-epoch` (epoch-pinned code may not suspend)",
                    loc
                ));
            }
            let susp = KRef::local("Suspend");
            if !effect_set_has(avail, &susp) {
                return Err(unhandled_effect_err(env, loc, &susp, ctx_kind, ctx_name, None));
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

fn collect_direct_view_calls(e: &Expr, env: &CheckEnv, out: &mut HashSet<KRef>) {
    match &e.kind {
        ExprKind::Lambda { .. } => {}
        ExprKind::LetViewCall { callee, args, body, .. } => {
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
        ExprKind::If { cond, then_br, else_br } => {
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
        | ExprKind::StructMake { field_exprs: es, .. }
        | ExprKind::UnionMake { field_exprs: es, .. }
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
        | ExprKind::ForIndex { bound: target, body: val, .. }
        | ExprKind::Defer { cleanup: target, body: val }
        | ExprKind::ViewJoin { view_body: target, cont_body: val, .. } => {
            collect_direct_view_calls(target, env, out);
            collect_direct_view_calls(val, env, out);
        }
        ExprKind::ArraySet { target, index, val }
        | ExprKind::SliceSet { target, index, val } => {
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
        ExprKind::Switch { target, arms, default } => {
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
        _ => {}
    }
}

/// Pass 3 entrypoint: verify effect discipline across the module.
pub fn check_effects_module(m: &ParsedModule, env: &CheckEnv) -> Result<(), String> {
    let mut call_graph: HashMap<KRef, HashSet<KRef>> = HashMap::new();
    let mut view_graph: HashMap<KRef, HashSet<KRef>> = HashMap::new();
    let mut view_fns: Vec<(KRef, String, Loc)> = Vec::new();
    let mut suspend_fns: Vec<(KRef, String, Loc)> = Vec::new();
    let empty_effs: HashSet<KRef> = HashSet::new();
    let empty_lams: HashSet<String> = HashSet::new();

    for s in &m.structs {
        if let Some(ref drop_ref) = s.drop_fn {
            if let Some((_, decl)) = env.lookup_fn(drop_ref) {
                if !decl.effects().is_empty() {
                    let eff_list: Vec<&str> = decl.effects().iter().map(|e| e.name.as_str()).collect();
                    return Err(format!(
                        "bedrock [effects]: {}: #:drop function `{}` for struct `{}` must have an empty effect set (got: {})",
                        s.loc,
                        drop_ref.name,
                        s.name,
                        eff_list.join(", ")
                    ));
                }
            }
        }
    }

    for f in &m.fns {
        let fref = KRef::qualified(&env.mod_path, &f.name);
        let mut calls = HashSet::new();
        let avail: HashSet<KRef> = f.effects.iter().cloned().collect();
        let safe_lams = init_safe_lams(&f.params);
        check_expr_effects(&f.body, &avail, false, &safe_lams, env, "fn", &f.name, &mut calls)?;
        call_graph.insert(fref.clone(), calls);
        if f.view_sig().is_some() {
            let mut vcalls = HashSet::new();
            collect_direct_view_calls(&f.body, env, &mut vcalls);
            view_graph.insert(fref.clone(), vcalls);
            view_fns.push((fref.clone(), f.name.clone(), f.loc.clone()));
        }
        if f.effects.iter().any(|e| e.name == "Suspend") {
            suspend_fns.push((fref, f.name.clone(), f.loc.clone()));
        }
    }

    for ex in &m.exports_c {
        let mut calls = HashSet::new();
        let safe_lams = init_safe_lams(&ex.params);
        check_expr_effects(&ex.body, &empty_effs, false, &safe_lams, env, "export-c", &ex.name, &mut calls)?;
    }

    for t in &m.tests {
        let mut calls = HashSet::new();
        check_expr_effects(&t.body, &empty_effs, false, &empty_lams, env, "test", &t.name, &mut calls)?;
    }

    for a in &m.actors {
        for h in &a.handlers {
            let mut calls = HashSet::new();
            let avail: HashSet<KRef> = h.effects.iter().cloned().collect();
            let safe_lams = init_safe_lams(&h.params);
            let hname = format!("{}.{}", a.name, h.msg_name);
            check_expr_effects(&h.body, &avail, false, &safe_lams, env, "actor-on", &hname, &mut calls)?;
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

    Ok(())
}
