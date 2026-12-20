//! Pass 4: Proof Obligation Generation & Audit Collection.
//! Walks elaborated ASTs carrying immutable facts and emits `Obligation` and `AuditEntry` records.

use std::collections::{HashMap, HashSet};

use crate::kernel::ast::*;
use crate::kernel::elaborate::{CheckEnv, FnCalleeDecl};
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

#[derive(Clone)]
struct LoopInfo {
    label: Option<String>,
    bindings: Vec<LetBinding>,
    invariant: Option<Ip>,
    check_ensures: Vec<Ip>,
    loop_ty: Type,
}

#[derive(Clone)]
struct OblCtx {
    fn_name: String,
    /// All known integer SMT variables: name -> (width, signed)
    vars: HashMap<String, (u32, bool)>,
    /// Immutable integer bindings safe to refer to by name in SMT formulas
    immut_vars: HashMap<String, (u32, bool)>,
    /// Variable types (for closure param types, etc.)
    var_tys: HashMap<String, Type>,
    facts: Vec<Ip>,
    loop_stack: Vec<LoopInfo>,
    fn_ensures: Vec<Ip>,
    ret_ty: Option<Type>,
}

impl OblCtx {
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
        c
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
        c.facts = facts;
        c
    }
}

struct OblGen<'a> {
    env: &'a CheckEnv,
    obls: Vec<Obligation>,
    audits: Vec<AuditEntry>,
    counter: usize,
}

impl<'a> OblGen<'a> {
    fn new(env: &'a CheckEnv) -> Self {
        Self {
            env,
            obls: Vec::new(),
            audits: Vec::new(),
            counter: 0,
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
            fn_name: ctx.fn_name.clone(),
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
            | (Type::MaybeUninit(aelem), Type::MaybeUninit(eelem)) => {
                self.emit_type_slice_agreement(ctx, aelem, eelem, reason, loc, subst, &empty_t, ef);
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

    fn expr_to_ix(&self, e: &Expr, immut: &HashMap<String, (u32, bool)>) -> Option<Ix> {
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
                            let ax = self.expr_to_ix(&args[0], immut)?;
                            let bx = self.expr_to_ix(&args[1], immut)?;
                            return Some(Ix::BinOp(binop, Box::new(ax), Box::new(bx), w));
                        }
                    }
                } else if args.len() == 1 {
                    match op.as_str() {
                        "bitnot" | "neg" => {
                            if let Type::Int(w, _) = *ty {
                                let ax = self.expr_to_ix(&args[0], immut)?;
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
                                let ax = self.expr_to_ix(&args[0], immut)?;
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

    fn expr_to_ip_true(&self, e: &Expr, immut: &HashMap<String, (u32, bool)>) -> Vec<Ip> {
        match &e.kind {
            ExprKind::Bool(true) => Vec::new(),
            ExprKind::Bool(false) => vec![Ip::Bool(false)],
            ExprKind::Prim { op, args, .. } => match op.as_str() {
                "likely" | "unlikely" if args.len() == 1 => self.expr_to_ip_true(&args[0], immut),
                "cpu-has?" => cpu_has_expr_to_ip(e).into_iter().collect(),
                "=" | "!=" | "<" | "<=" | ">" | ">=" if args.len() == 2 => {
                    if let (Some(ax), Some(bx), Type::Int(_, s)) = (
                        self.expr_to_ix(&args[0], immut),
                        self.expr_to_ix(&args[1], immut),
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
                    .flat_map(|a| self.expr_to_ip_true(a, immut))
                    .collect(),
                "or" => {
                    let parts: Option<Vec<Ip>> =
                        args.iter().map(|a| self.expr_to_ip_exact(a, immut)).collect();
                    parts.map(|ps| vec![Ip::Or(ps)]).unwrap_or_default()
                }
                "not" if args.len() == 1 => self.expr_to_ip_false(&args[0], immut),
                _ => Vec::new(),
            },
            _ => Vec::new(),
        }
    }

    fn expr_to_ip_false(&self, e: &Expr, immut: &HashMap<String, (u32, bool)>) -> Vec<Ip> {
        match &e.kind {
            ExprKind::Bool(true) => vec![Ip::Bool(false)],
            ExprKind::Bool(false) => Vec::new(),
            ExprKind::Prim { op, args, .. } => match op.as_str() {
                "likely" | "unlikely" if args.len() == 1 => self.expr_to_ip_false(&args[0], immut),
                "cpu-has?" => cpu_has_expr_to_ip(e)
                    .map(|p| vec![Ip::Not(Box::new(p))])
                    .unwrap_or_default(),
                "=" | "!=" | "<" | "<=" | ">" | ">=" if args.len() == 2 => {
                    if let (Some(ax), Some(bx), Type::Int(_, s)) = (
                        self.expr_to_ix(&args[0], immut),
                        self.expr_to_ix(&args[1], immut),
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
                    .flat_map(|a| self.expr_to_ip_false(a, immut))
                    .collect(),
                "and" => {
                    let parts: Option<Vec<Ip>> =
                        args.iter().map(|a| self.expr_to_ip_exact(a, immut)).collect();
                    parts
                        .map(|ps| vec![Ip::Not(Box::new(Ip::And(ps)))])
                        .unwrap_or_default()
                }
                "not" if args.len() == 1 => self.expr_to_ip_true(&args[0], immut),
                _ => Vec::new(),
            },
            _ => Vec::new(),
        }
    }

    fn expr_to_ip_exact(&self, e: &Expr, immut: &HashMap<String, (u32, bool)>) -> Option<Ip> {
        match &e.kind {
            ExprKind::Bool(v) => Some(Ip::Bool(*v)),
            ExprKind::Prim { op, args, .. } => match op.as_str() {
                "likely" | "unlikely" if args.len() == 1 => self.expr_to_ip_exact(&args[0], immut),
                "cpu-has?" => cpu_has_expr_to_ip(e),
                "=" | "!=" | "<" | "<=" | ">" | ">=" if args.len() == 2 => {
                    let ax = self.expr_to_ix(&args[0], immut)?;
                    let bx = self.expr_to_ix(&args[1], immut)?;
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
                    let ps: Option<Vec<Ip>> =
                        args.iter().map(|a| self.expr_to_ip_exact(a, immut)).collect();
                    ps.map(Ip::And)
                }
                "or" => {
                    let ps: Option<Vec<Ip>> =
                        args.iter().map(|a| self.expr_to_ip_exact(a, immut)).collect();
                    ps.map(Ip::Or)
                }
                "not" if args.len() == 1 => self
                    .expr_to_ip_exact(&args[0], immut)
                    .map(|p| Ip::Not(Box::new(p))),
                _ => None,
            },
            _ => None,
        }
    }

    fn expr_unsigned_bit_bound(&self, e: &Expr, facts: &[Ip], w: u32) -> u32 {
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
                    .expr_unsigned_bit_bound(&args[0], facts, w)
                    .min(self.expr_unsigned_bit_bound(&args[1], facts, w)),
                "shr" if args.len() == 2 => {
                    if let (Type::Int(_, false), ExprKind::Int(s)) = (e.ty_ref(), &args[1].kind) {
                        self.expr_unsigned_bit_bound(&args[0], facts, w)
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
                let vmask = bv_mask(vw);
                let mut flat = Vec::new();
                for f in facts {
                    flatten_conjuncts(f, &mut flat);
                }
                let mut best = w;
                for f in flat {
                    let cand: Option<u32> = match f {
                        Ip::Cmp(IxCmpOp::Lt, Ix::Var(n, var_w, false), Ix::Lit(b, _), false)
                        | Ip::Cmp(IxCmpOp::Gt, Ix::Lit(b, _), Ix::Var(n, var_w, false), false)
                            if n == name && *var_w == vw =>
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
                            if n == name && *var_w == vw =>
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
                    let k = self.expr_unsigned_bit_bound(&args[0], &ctx.facts, w);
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
                if let Some(x_ix) = self.expr_to_ix(&args[0], &ctx.immut_vars) {
                    let k = if s {
                        w
                    } else {
                        self.expr_unsigned_bit_bound(&args[0], &ctx.facts, w)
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
                if let Some(x_ix) = self.expr_to_ix(&args[0], &ctx.immut_vars) {
                    out.push(Ip::Or(vec![
                        Ip::Cmp(IxCmpOp::Eq, x_ix, Ix::Lit(0, w), false),
                        Ip::Cmp(IxCmpOp::Lt, res_ix.clone(), Ix::Lit(w as i128, w), s),
                    ]));
                }
                out
            }
            "rem" if args.len() == 2 => {
                if let Type::Int(w, false) = *ty {
                    if let Some(b_ix) = self.expr_to_ix(&args[1], &ctx.immut_vars) {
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
                        self.expr_to_ix(&args[0], &ctx.immut_vars),
                        self.expr_to_ix(&args[1], &ctx.immut_vars),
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
                let (mut subst, ex, mut ef) = self.build_call_subst(&decl, ghost_args, args, ctx);
                if let Some(rix) = res_ix {
                    subst.insert("result".into(), rix.clone());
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
                        let ens_f = self.fold_const_ip_sizeof(&ens_t.subst_ix(&subst));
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
                let (mut subst, ex, mut ef) = self.build_call_subst(&decl, &[], args, ctx);
                if let Some(rix) = res_ix {
                    subst.insert("result".into(), rix.clone());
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
                        let ens_f = self.fold_const_ip_sizeof(&ens_t.subst_ix(&subst));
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
                let (mut subst, ex, mut ef) = self.build_params_subst(&[], &dt_params, &[], args, ctx);
                if let Some(rix) = res_ix {
                    subst.insert("result".into(), rix.clone());
                }
                let mut res_set = HashSet::new();
                res_set.insert("result".to_string());
                for ens in &dt_ensures {
                    if res_ix.is_some() || !ens.mentions_any(&res_set) {
                        let ens_f = self.fold_const_ip_sizeof(&ens.subst_ix(&subst));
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
        if let Some(exact) = self.expr_to_ix(e, &ctx.immut_vars) {
            return (exact, Vec::new(), Vec::new());
        }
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
                    let t_facts = self.expr_to_ip_true(cond, &ctx.immut_vars);
                    let tctx = ctx.add_facts(t_facts.clone());
                    let (t_ix, ex_t, ef_t) = self.expr_to_ix_or_fresh(then_br, &tctx, target_ix, if_depth + 1);
                    let mut all_ef = t_facts;
                    all_ef.extend(ef_t);
                    return (t_ix, ex_t, all_ef);
                }
                if t_aborts {
                    let f_facts = self.expr_to_ip_false(cond, &ctx.immut_vars);
                    let fctx = ctx.add_facts(f_facts.clone());
                    let (f_ix, ex_f, ef_f) = self.expr_to_ix_or_fresh(else_br, &fctx, target_ix, if_depth + 1);
                    let mut all_ef = f_facts;
                    all_ef.extend(ef_f);
                    return (f_ix, ex_f, all_ef);
                }
                let t_facts = self.expr_to_ip_true(cond, &ctx.immut_vars);
                let f_facts = self.expr_to_ip_false(cond, &ctx.immut_vars);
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
                if let Some(c_ip) = self.expr_to_ip_exact(cond, &ctx.immut_vars) {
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
                                self.expr_to_ip_false(cond, &c.immut_vars)
                            } else if *else_br.ty_ref() == Type::Never && *then_br.ty_ref() != Type::Never {
                                self.expr_to_ip_true(cond, &c.immut_vars)
                            } else {
                                Vec::new()
                            }
                        }
                        ExprKind::Assert(pred) => vec![pred.clone()],
                        _ => Vec::new(),
                    };
                    c = c.add_facts(added.clone());
                    acc_facts.extend(added);
                }
                unreachable!()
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
        let Type::Slice(_, n_ix) = buf.ty_ref() else { return };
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

    fn check_tail_ensures(&mut self, tail_expr: &Expr, tail_ctx: &OblCtx, check_ensures: &[Ip]) {
        if check_ensures.is_empty() || *tail_expr.ty_ref() == Type::Never {
            return;
        }
        let (subst, ef) = if tail_expr.ty_ref().is_int() {
            let (rix, _ex, r_ef) = self.expr_to_ix_or_fresh(tail_expr, tail_ctx, None, 0);
            let mut m = HashMap::new();
            m.insert("result".to_string(), rix);
            (m, r_ef)
        } else {
            (HashMap::new(), Vec::new())
        };
        for ens in check_ensures {
            self.emit_obl(
                tail_ctx,
                ens.subst_ix(&subst),
                format!("postcondition (#:ensures) of `{}`", tail_ctx.fn_name),
                &tail_expr.loc,
                ef.clone(),
            );
        }
    }

    fn walk_expr(&mut self, e: &Expr, ctx: &OblCtx, check_ensures: &[Ip]) {
        let loc = &e.loc;
        match &e.kind {
            ExprKind::Var { .. }
            | ExprKind::Int(_)
            | ExprKind::Float(_)
            | ExprKind::Bool(_)
            | ExprKind::Unit
            | ExprKind::SizeOf(_)
            | ExprKind::StructMakeNamed { .. }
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
                let is_var = *kind == LetKind::Var;
                let empty_s = HashMap::new();
                let empty_t = HashMap::new();
                let body_ctx = if matches!(kind, LetKind::Sequential | LetKind::Var) {
                    let mut c = ctx.clone();
                    for b in bindings {
                        self.walk_expr(&b.init, &c, &[]);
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
                        c.var_tys.insert(b.name.clone(), bty.clone());
                        if !is_var && bty.is_int() {
                            let Type::Int(w, s) = bty else { unreachable!() };
                            let bix = Ix::Var(b.name.clone(), w, s);
                            let old_info = c.vars.get(&b.name).copied();
                            let shadowed = old_info.is_some() || c.immut_vars.contains_key(&b.name);
                            let (rhs_ix, ex, ef) = self.expr_to_ix_or_fresh(
                                &b.init,
                                &c,
                                if shadowed { None } else { Some(bix.clone()) },
                                0,
                            );
                            let (c_base, rhs_ix2, ef2) = if let Some((ow, os)) = old_info {
                                let prev = self.next_id("shadow");
                                let mut smap = HashMap::new();
                                smap.insert(b.name.clone(), (prev.clone(), ow, os));
                                let mut subst = HashMap::new();
                                subst.insert(b.name.clone(), Ix::Var(prev, ow, os));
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
                        } else {
                            let old_info = c.vars.get(&b.name).copied();
                            let c_pre = if is_var {
                                c
                            } else {
                                self.add_call_ensures_fact(&b.init, None, &bty, &c)
                            };
                            c = if let Some((ow, os)) = old_info {
                                let prev = self.next_id("shadow");
                                let mut smap = HashMap::new();
                                smap.insert(b.name.clone(), (prev, ow, os));
                                c_pre.rename_shadowed(&smap)
                            } else {
                                let mut ds = HashSet::new();
                                ds.insert(b.name.clone());
                                let mut cc = c_pre;
                                cc.facts = drop_facts_mentioning(&cc.facts, &ds);
                                cc.immut_vars.remove(&b.name);
                                cc
                            };
                        }
                    }
                    c
                } else {
                    for b in bindings {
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
                    }
                    let mut shadow_map: HashMap<String, (String, u32, bool)> = HashMap::new();
                    for b in bindings {
                        if let Some(&(ow, os)) = ctx.vars.get(&b.name) {
                            if !shadow_map.contains_key(&b.name) {
                                shadow_map.insert(b.name.clone(), (self.next_id("shadow"), ow, os));
                            }
                        }
                    }
                    let shadow_subst: HashMap<String, Ix> = shadow_map
                        .iter()
                        .map(|(old, (new_n, ow, os))| (old.clone(), Ix::Var(new_n.clone(), *ow, *os)))
                        .collect();
                    let mut c = ctx.rename_shadowed(&shadow_map);
                    for b in bindings {
                        let bty = b.ty_ann.clone().unwrap_or_else(|| b.init.ty_ref().clone());
                        c.var_tys.insert(b.name.clone(), bty.clone());
                        if let Type::Int(w, s) = bty {
                            let bix = Ix::Var(b.name.clone(), w, s);
                            let shadowed = shadow_map.contains_key(&b.name);
                            let (rhs_ix, ex, ef) = self.expr_to_ix_or_fresh(
                                &b.init,
                                ctx,
                                if shadowed { None } else { Some(bix.clone()) },
                                0,
                            );
                            let rhs_ix2 = if shadow_subst.is_empty() { rhs_ix } else { rhs_ix.subst_ix(&shadow_subst) };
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
                            let (cex, cef) = self.call_ensures_facts(&b.init, None, ctx);
                            let cef2: Vec<Ip> = if shadow_subst.is_empty() {
                                cef
                            } else {
                                cef.iter().map(|f| f.subst_ix(&shadow_subst)).collect()
                            };
                            c = c.add_extra_vars(&cex);
                            c.immut_vars.remove(&b.name);
                            c.facts.extend(cef2);
                        }
                    }
                    c
                };
                self.walk_expr(body, &body_ctx, check_ensures);
            }

            ExprKind::If { cond, then_br, else_br } => {
                self.walk_expr(cond, ctx, &[]);
                let t_facts = self.expr_to_ip_true(cond, &ctx.immut_vars);
                let f_facts = self.expr_to_ip_false(cond, &ctx.immut_vars);
                let tctx = ctx.add_facts(t_facts);
                let fctx = ctx.add_facts(f_facts);
                self.walk_expr(then_br, &tctx, check_ensures);
                self.walk_expr(else_br, &fctx, check_ensures);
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
            }

            ExprKind::Begin(es) => {
                let mut c = ctx.clone();
                for (i, cur) in es.iter().enumerate() {
                    if i + 1 == es.len() {
                        self.walk_expr(cur, &c, check_ensures);
                    } else {
                        self.walk_expr(cur, &c, &[]);
                        match &cur.kind {
                            ExprKind::If { cond, then_br, else_br } => {
                                if *then_br.ty_ref() == Type::Never && *else_br.ty_ref() != Type::Never {
                                    let ff = self.expr_to_ip_false(cond, &c.immut_vars);
                                    c = c.add_facts(ff);
                                } else if *else_br.ty_ref() == Type::Never && *then_br.ty_ref() != Type::Never {
                                    let tf = self.expr_to_ip_true(cond, &c.immut_vars);
                                    c = c.add_facts(tf);
                                }
                            }
                            ExprKind::Assert(pred) => {
                                c = c.add_facts(vec![pred.clone()]);
                            }
                            ExprKind::Call { .. }
                            | ExprKind::TailCall { .. }
                            | ExprKind::Dispatch { .. } => {
                                c = self.add_call_ensures_fact(cur, None, &Type::Unit, &c);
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
                if let Some((cref, decl)) = self.env.lookup_fn(callee) {
                    let tenv = Self::build_fn_tenv(&decl, type_args);
                    let (subst, _ex, ef) = self.build_call_subst(&decl, &[], args, ctx);
                    for req in decl.requires() {
                        let req_t = if tenv.is_empty() {
                            req.clone()
                        } else {
                            req.subst_types(&tenv)
                        };
                        let req_f = self.fold_const_ip_sizeof(&req_t.subst_ix(&subst));
                        self.emit_obl(
                            ctx,
                            req_f,
                            format!("precondition (#:requires) of `{}`", cref.name),
                            loc,
                            ef.clone(),
                        );
                    }
                    for (p, a) in decl.params().iter().zip(args.iter()) {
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
                if let Some((_, dt)) = self.env.lookup_dispatch_table(table) {
                    let dt_name = dt.name.clone();
                    let dt_len = dt.entries.len();
                    let dt_params = dt.params.clone();
                    let dt_requires = dt.requires.clone();
                    let kw = if *tail { "tail-dispatch" } else { "dispatch" };
                    self.emit_index_bounds(
                        ctx,
                        index,
                        Ix::Lit(dt_len as i128, 64),
                        &format!("`{}` index in bounds for `{}` (len={})", kw, dt_name, dt_len),
                        loc,
                    );
                    let (subst, _ex, ef) = self.build_params_subst(&[], &dt_params, &[], args, ctx);
                    let empty_t = HashMap::new();
                    for req in &dt_requires {
                        let req_f = self.fold_const_ip_sizeof(&req.subst_ix(&subst));
                        self.emit_obl(
                            ctx,
                            req_f,
                            format!("precondition (#:requires) of dispatch table `{}`", dt_name),
                            loc,
                            ef.clone(),
                        );
                    }
                    for (p, a) in dt_params.iter().zip(args.iter()) {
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
                }
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::Call { callee, type_args, ghost_args, args } => {
                for a in args {
                    self.walk_expr(a, ctx, &[]);
                }
                match callee {
                    Callee::TopLevel(r) => {
                        if let Some((cref, decl)) = self.env.lookup_fn(r) {
                            let tenv = Self::build_fn_tenv(&decl, type_args);
                            let (subst, _ex, ef) = self.build_call_subst(&decl, ghost_args, args, ctx);
                            let mut cpu_set = HashSet::new();
                            cpu_set.insert(CPU_FEATURES_VAR.to_string());
                            for req in decl.requires() {
                                let req_t = if tenv.is_empty() {
                                    req.clone()
                                } else {
                                    req.subst_types(&tenv)
                                };
                                let req_f = self.fold_const_ip_sizeof(&req_t.subst_ix(&subst));
                                let reason = match decl {
                                    FnCalleeDecl::Fn(dfn)
                                        if !dfn.attrs.target.is_empty() && req.mentions_any(&cpu_set) =>
                                    {
                                        let fs = dfn.attrs.target.join(" ");
                                        format!(
                                            "`{}` is compiled with #:target {}: call it under `(if (cpu-has? {}) ...)` or from a function with the same #:target",
                                            cref.name, fs, fs
                                        )
                                    }
                                    _ => format!("precondition (#:requires) of `{}`", cref.name),
                                };
                                self.emit_obl(ctx, req_f, reason, loc, ef.clone());
                            }
                            for (p, a) in decl.params().iter().zip(args.iter()) {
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
                        }
                    }
                    Callee::Local(lname) => {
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
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::Prim { op, type_arg, args, .. } => {
                match op.as_str() {
                    "and" => {
                        let mut c = ctx.clone();
                        for a in args {
                            self.walk_expr(a, &c, &[]);
                            let tf = self.expr_to_ip_true(a, &c.immut_vars);
                            c = c.add_facts(tf);
                        }
                    }
                    "or" => {
                        let mut c = ctx.clone();
                        for a in args {
                            self.walk_expr(a, &c, &[]);
                            let ff = self.expr_to_ip_false(a, &c.immut_vars);
                            c = c.add_facts(ff);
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
                        if let (Type::Slice(_, n_ix), Some(targ)) = (args[0].ty_ref(), type_arg) {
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
                        if let Type::Slice(selem, n_ix) = args[0].ty_ref() {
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
                let mut lctx = ctx.clone();
                lctx.loop_stack.clear();
                lctx.fn_ensures.clear();
                lctx.ret_ty = match e.ty_ref() {
                    Type::Fn(_, r, _) => Some((**r).clone()),
                    _ => None,
                };
                for p in params {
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
                self.walk_expr(body, &lctx, &[]);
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

            ExprKind::StructMake { field_exprs, .. }
            | ExprKind::UnionMake { field_exprs, .. }
            | ExprKind::ArrayMake(field_exprs)
            | ExprKind::ActorSpawn { inits: field_exprs, .. } => {
                for fe in field_exprs {
                    self.walk_expr(fe, ctx, &[]);
                }
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::Field { target, .. } | ExprKind::ArrayRepeat { val: target, .. } => {
                self.walk_expr(target, ctx, &[]);
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::SetField { target, val, .. } => {
                self.walk_expr(target, ctx, &[]);
                self.walk_expr(val, ctx, &[]);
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
                if let Type::Slice(_, n_ix) = target.ty_ref() {
                    self.emit_index_bounds(ctx, index, (**n_ix).clone(), "slice-ref index in bounds", loc);
                }
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::SliceSet { target, index, val } => {
                self.walk_expr(target, ctx, &[]);
                self.walk_expr(index, ctx, &[]);
                self.walk_expr(val, ctx, &[]);
                if let Type::Slice(_, n_ix) = target.ty_ref() {
                    self.emit_index_bounds(ctx, index, (**n_ix).clone(), "slice-set! index in bounds", loc);
                }
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::Match { target, arms, .. } => {
                self.walk_expr(target, ctx, &[]);
                let empty_s = HashMap::new();
                let empty_t = HashMap::new();
                for arm in arms {
                    let mut actx = ctx.clone();
                    for ((vn, &vm), vt) in arm.vars.iter().zip(arm.var_modes.iter()).zip(arm.var_types.iter()) {
                        actx.var_tys.insert(vn.clone(), vt.clone());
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
                    self.walk_expr(&arm.body, &actx, check_ensures);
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
                }
            }

            ExprKind::Switch { target, arms, default } => {
                self.walk_expr(target, ctx, &[]);
                let empty_s = HashMap::new();
                let empty_t = HashMap::new();
                let tgt_ix = self.expr_to_ix(target, &ctx.immut_vars);
                let (tw, ts) = match *target.ty_ref() {
                    Type::Int(w, s) => (w, s),
                    _ => (64, true),
                };
                let mut all_keys: Vec<i128> = Vec::new();
                for arm in arms {
                    let mut arm_ks: Vec<i128> = Vec::with_capacity(arm.keys.len());
                    for k in &arm.keys {
                        if let SwitchKey::Lit(v) = k {
                            arm_ks.push(*v);
                            all_keys.push(*v);
                        }
                    }
                    let actx = if let Some(ref tix) = tgt_ix {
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
                    self.walk_expr(&arm.body, &actx, check_ensures);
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
                }
                let dctx = if let Some(ref tix) = tgt_ix {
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
                self.walk_expr(default, &dctx, check_ensures);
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
            }

            ExprKind::LetView { names, view, body, .. } => {
                match view {
                    ViewExpr::Field(t, _)
                    | ViewExpr::ArraySlice(t)
                    | ViewExpr::BoxDeref(t)
                    | ViewExpr::SharedDeref(t)
                    | ViewExpr::InDeref(t)
                    | ViewExpr::MaybeUninitDeref(t)
                    | ViewExpr::Alias(t) => self.walk_expr(t, ctx, &[]),
                    ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => {}
                    ViewExpr::SliceAt(t, idx) => {
                        self.walk_expr(t, ctx, &[]);
                        self.walk_expr(idx, ctx, &[]);
                        let bound_ix = match t.ty_ref() {
                            Type::Slice(_, n_ix) => (**n_ix).clone(),
                            Type::Array(_, len) => Ix::Lit(*len as i128, 64),
                            _ => Ix::Lit(0, 64),
                        };
                        self.emit_index_bounds(ctx, idx, bound_ix, "slice-at index in bounds", loc);
                    }
                    ViewExpr::SubSlice(t, start, len) => {
                        self.walk_expr(t, ctx, &[]);
                        self.walk_expr(start, ctx, &[]);
                        self.walk_expr(len, ctx, &[]);
                        if let Type::Slice(_, n_ix) = t.ty_ref() {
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
                        if let Type::Slice(_, n_ix) = t.ty_ref() {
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
                // Shadow any length/int variables overwritten by let-view bindings!
                let mut shadow_map: HashMap<String, (String, u32, bool)> = HashMap::new();
                for vn in names {
                    if let Some(&(ow, os)) = ctx.vars.get(vn) {
                        shadow_map.insert(vn.clone(), (self.next_id("shadow"), ow, os));
                    }
                }
                let mut view_ctx = ctx.rename_shadowed(&shadow_map);
                for vn in names {
                    view_ctx.immut_vars.remove(vn);
                    view_ctx.var_tys.remove(vn);
                }
                self.walk_expr(body, &view_ctx, check_ensures);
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
                for a in args {
                    self.walk_expr(a, ctx, &[]);
                }
                if let Some((cref, decl)) = self.env.lookup_fn(callee) {
                    if let FnCalleeDecl::Fn(vfn) = decl {
                        if let Some((in_params, _, _)) = vfn.view_sig() {
                            let mut tenv = HashMap::new();
                            for (tv, ta) in vfn.forall.iter().zip(type_args.iter()) {
                                tenv.insert(tv.clone(), ta.clone());
                            }
                            let (subst, _ex, ef) =
                                self.build_params_subst(&vfn.ghosts, in_params, &[], args, ctx);
                            let mut cpu_set = HashSet::new();
                            cpu_set.insert(CPU_FEATURES_VAR.to_string());
                            for req in &vfn.requires {
                                let req_t = if tenv.is_empty() {
                                    req.clone()
                                } else {
                                    req.subst_types(&tenv)
                                };
                                let req_f = self.fold_const_ip_sizeof(&req_t.subst_ix(&subst));
                                let reason = if !vfn.attrs.target.is_empty() && req.mentions_any(&cpu_set) {
                                    let fs = vfn.attrs.target.join(" ");
                                    format!(
                                        "`{}` is compiled with #:target {}: call it under `(if (cpu-has? {}) ...)` or from a function with the same #:target",
                                        cref.name, fs, fs
                                    )
                                } else {
                                    format!("precondition (#:requires) of `{}`", cref.name)
                                };
                                self.emit_obl(ctx, req_f, reason, loc, ef.clone());
                            }
                            for (p, a) in in_params.iter().zip(args.iter()) {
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
                        }
                    }
                }
                let mut shadow_map: HashMap<String, (String, u32, bool)> = HashMap::new();
                for vn in names {
                    if let Some(&(ow, os)) = ctx.vars.get(vn) {
                        shadow_map.insert(vn.clone(), (self.next_id("shadow"), ow, os));
                    }
                }
                let mut vctx = ctx.rename_shadowed(&shadow_map);
                for ((vn, &vm), vt) in names.iter().zip(var_modes.iter()).zip(var_types.iter()) {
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
                self.walk_expr(body, &vctx, check_ensures);
            }

            ExprKind::ViewJoin { view_body, cont_body, .. } => {
                self.walk_expr(view_body, ctx, &[]);
                self.walk_expr(cont_body, ctx, check_ensures);
            }

            ExprKind::ViewYield { args, .. } => {
                for a in args {
                    self.walk_expr(a, ctx, &[]);
                }
            }

            ExprKind::ForIndex { var, bound, body } => {
                self.walk_expr(bound, ctx, &[]);
                let Type::Int(w, s) = *bound.ty_ref() else {
                    self.walk_expr(body, ctx, &[]);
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
                self.walk_expr(body, &c2.add_facts(bound_facts), &[]);
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::Return(expr) => {
                self.walk_expr(expr, ctx, &[]);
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
                }
            }

            ExprKind::Loop { label, bindings, invariant, body } => {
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
                if let Some(inv) = invariant {
                    let mut subst = HashMap::new();
                    let mut efacts = Vec::new();
                    for b in bindings {
                        let bty = b.ty_ann.clone().unwrap_or_else(|| b.init.ty_ref().clone());
                        if b.mode == Mode::Owned && bty.is_int() {
                            let (bix, _, ef) = self.expr_to_ix_or_fresh(&b.init, ctx, None, 0);
                            subst.insert(b.name.clone(), bix);
                            efacts.extend(ef);
                        }
                    }
                    self.emit_obl(
                        ctx,
                        inv.subst_ix(&subst),
                        "loop invariant holds on entry".into(),
                        loc,
                        efacts,
                    );
                }
                let loop_var_set: HashSet<String> = bindings.iter().map(|b| b.name.clone()).collect();
                let mut c = ctx.clone();
                c.facts = drop_facts_mentioning(&c.facts, &loop_var_set);
                c.loop_stack.push(LoopInfo {
                    label: label.clone(),
                    bindings: bindings.clone(),
                    invariant: invariant.clone(),
                    check_ensures: check_ensures.to_vec(),
                    loop_ty: e.ty_ref().clone(),
                });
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
                if let Some(inv) = invariant {
                    c = c.add_facts(vec![inv.clone()]);
                } else {
                    let inferred = self.infer_loop_invariants(label, bindings, body, ctx, &c);
                    if !inferred.is_empty() {
                        c = c.add_facts(inferred);
                    }
                }
                self.walk_expr(body, &c, check_ensures);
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
            }

            ExprKind::Recur { label, args } => {
                for a in args {
                    self.walk_expr(a, ctx, &[]);
                }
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
                    if let Some(ref inv) = li.invariant {
                        let mut subst = HashMap::new();
                        let mut efacts = Vec::new();
                        for (b, a) in li.bindings.iter().zip(args.iter()) {
                            let bty = b.ty_ann.clone().unwrap_or_else(|| b.init.ty_ref().clone());
                            if b.mode == Mode::Owned && bty.is_int() {
                                let (aix, _, ef) = self.expr_to_ix_or_fresh(a, ctx, None, 0);
                                subst.insert(b.name.clone(), aix);
                                efacts.extend(ef);
                            }
                        }
                        self.emit_obl(
                            ctx,
                            inv.subst_ix(&subst),
                            "loop invariant preserved by recur".into(),
                            loc,
                            efacts,
                        );
                    }
                }
            }

            ExprKind::Perform { eff_ref, args } => {
                for a in args {
                    self.walk_expr(a, ctx, &[]);
                }
                if let Some((cref, edecl)) = self.env.lookup_effect(eff_ref) {
                    let eparams = edecl.params.clone();
                    let (subst, _ex, efacts) = self.build_params_subst(&[], &eparams, &[], args, ctx);
                    let empty_t = HashMap::new();
                    for (p, a) in eparams.iter().zip(args.iter()) {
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
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::Handle { body, clauses } => {
                let empty_s = HashMap::new();
                let empty_t = HashMap::new();
                self.walk_expr(body, ctx, check_ensures);
                self.emit_type_slice_agreement(
                    ctx,
                    body.ty_ref(),
                    e.ty_ref(),
                    "slice length agreement in `handle` body",
                    &body.loc,
                    &empty_s,
                    &empty_t,
                    &[],
                );
                for c in clauses {
                    let Some((_, edecl)) = self.env.lookup_effect(&c.eff_ref) else {
                        continue;
                    };
                    let is_abort = edecl.kind == EffectKind::Abort;
                    let eparams = edecl.params.clone();
                    let eret_ty = edecl.ret_ty.clone();
                    let mut cctx = ctx.clone();
                    if !is_abort {
                        cctx.loop_stack.clear();
                        cctx.fn_ensures.clear();
                        cctx.ret_ty = Some(eret_ty.clone());
                    }
                    for (vn, ep) in c.vars.iter().zip(eparams.iter()) {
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
                    let cens = if is_abort { check_ensures } else { &[] };
                    self.walk_expr(&c.body, &cctx, cens);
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
            }

            ExprKind::Defer { cleanup, body } => {
                self.walk_expr(body, ctx, check_ensures);
                self.walk_expr(cleanup, ctx, &[]);
            }

            ExprKind::Assert(pred) => {
                self.emit_obl(ctx, pred.clone(), "explicit assertion".into(), loc, Vec::new());
                self.check_tail_ensures(e, ctx, check_ensures);
            }

            ExprKind::Unsafe(body) => {
                self.emit_audit("unsafe-block", format!("unsafe block in `{}`", ctx.fn_name), loc);
                self.walk_expr(body, ctx, check_ensures);
            }

            ExprKind::WithArena { body, .. } | ExprKind::WithEpoch(body) => {
                self.walk_expr(body, ctx, check_ensures);
            }

            ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
                self.walk_expr(actor, ctx, &[]);
                for a in args {
                    self.walk_expr(a, ctx, &[]);
                }
                self.check_tail_ensures(e, ctx, check_ensures);
            }
        }
    }

    /// Sound, self-verifying Tier-1 loop invariant inference (Houdini fixed point).
    /// Runs only when a `loop` has no explicit `#:invariant`, never invokes Z3, and
    /// never emits user-facing obligations: only candidates proven in Tier-1 at entry
    /// AND preserved at every `recur` targeting this loop are returned.
    fn infer_loop_invariants(
        &self,
        loop_label: &Option<String>,
        bindings: &[LetBinding],
        body: &Expr,
        entry_ctx: &OblCtx,
        body_ctx: &OblCtx,
    ) -> Vec<Ip> {
        let mut int_binds: Vec<(usize, String, u32, bool, Option<Ix>)> = Vec::new();
        let mut loop_var_set: HashSet<String> = HashSet::new();
        for (idx, b) in bindings.iter().enumerate() {
            loop_var_set.insert(b.name.clone());
            let bty = b.ty_ann.clone().unwrap_or_else(|| b.init.ty_ref().clone());
            if b.mode == Mode::Owned {
                if let Type::Int(w, s) = bty {
                    let init_ix = self.expr_to_ix(&b.init, &entry_ctx.immut_vars);
                    int_binds.push((idx, b.name.clone(), w, s, init_ix));
                }
            }
        }
        if int_binds.is_empty() || int_binds.len() > 6 {
            return Vec::new();
        }

        const MAX_CANDS: usize = 16;
        const MAX_RECURS: usize = 12;
        const MAX_NODES: usize = 256;

        let mut candidates: Vec<Ip> = Vec::new();
        let mut push_cand = |ip: Ip| {
            if candidates.len() < MAX_CANDS && !candidates.contains(&ip) {
                candidates.push(ip);
            }
        };

        // Init-derived bounds (`(<= i init)` for decrementing loops, `(<= init i)` for offset loops)
        for &(_, ref nm, w, s, ref init_ix) in &int_binds {
            let vix = Ix::Var(nm.clone(), w, s);
            if s {
                push_cand(Ip::Cmp(IxCmpOp::Ge, vix.clone(), Ix::Lit(0, w), true));
            }
            if let Some(ix) = init_ix {
                if !ix.mentions_any(&loop_var_set) {
                    push_cand(Ip::Cmp(IxCmpOp::Le, vix.clone(), ix.clone(), s));
                    if !matches!(ix, Ix::Lit(0, _)) {
                        push_cand(Ip::Cmp(IxCmpOp::Le, ix.clone(), vix.clone(), s));
                    }
                }
            }
        }
        // Pairwise bounds between same-typed loop counters (e.g. filter/compact `(<= w i)`)
        if int_binds.len() <= 6 {
            for a in 0..int_binds.len() {
                for b in 0..int_binds.len() {
                    if a == b {
                        continue;
                    }
                    let (_, ref na, wa, sa, _) = int_binds[a];
                    let (_, ref nb, wb, sb, _) = int_binds[b];
                    if wa == wb && sa == sb {
                        push_cand(Ip::Cmp(
                            IxCmpOp::Le,
                            Ix::Var(na.clone(), wa, sa),
                            Ix::Var(nb.clone(), wb, sb),
                            sa,
                        ));
                    }
                }
            }
        }

        let int_var_names: HashSet<String> = int_binds.iter().map(|x| x.1.clone()).collect();
        let mut recurs: Vec<(Vec<Ip>, Vec<Option<Ix>>)> = Vec::new();
        let mut node_budget: usize = MAX_NODES;

        #[allow(clippy::too_many_arguments)]
        fn collect(
            this: &OblGen<'_>,
            e: &Expr,
            target_label: &Option<String>,
            shadowed_unnamed: bool,
            int_binds: &[(usize, String, u32, bool, Option<Ix>)],
            loop_var_set: &HashSet<String>,
            int_var_names: &HashSet<String>,
            immut: &HashMap<String, (u32, bool)>,
            path_facts: &[Ip],
            recurs: &mut Vec<(Vec<Ip>, Vec<Option<Ix>>)>,
            candidates: &mut Vec<Ip>,
            node_budget: &mut usize,
        ) -> bool {
            if *node_budget == 0 {
                return false;
            }
            *node_budget -= 1;
            let add_guard_cands = |facts: &[Ip], cands: &mut Vec<Ip>| {
                for f in facts {
                    if let Ip::Cmp(op, l, r, signed) = f {
                        let mut add_one = |ip: Ip| {
                            if cands.len() < MAX_CANDS && !cands.contains(&ip) {
                                cands.push(ip);
                            }
                        };
                        if let Ix::Var(lv, w, s) = l {
                            if int_var_names.contains(lv) && !r.mentions_any(loop_var_set) {
                                match op {
                                    IxCmpOp::Lt | IxCmpOp::Le | IxCmpOp::Ne => {
                                        add_one(Ip::Cmp(IxCmpOp::Le, l.clone(), r.clone(), *signed));
                                        if *s {
                                            add_one(Ip::Cmp(IxCmpOp::Ge, l.clone(), Ix::Lit(0, *w), true));
                                        }
                                    }
                                    IxCmpOp::Gt | IxCmpOp::Ge => {
                                        add_one(Ip::Cmp(IxCmpOp::Ge, l.clone(), r.clone(), *signed));
                                    }
                                    IxCmpOp::Eq => {}
                                }
                            }
                        } else if let Ix::Var(rv, w, s) = r {
                            if int_var_names.contains(rv) && !l.mentions_any(loop_var_set) {
                                match op {
                                    IxCmpOp::Gt | IxCmpOp::Ge | IxCmpOp::Ne => {
                                        add_one(Ip::Cmp(IxCmpOp::Le, r.clone(), l.clone(), *signed));
                                        if *s {
                                            add_one(Ip::Cmp(IxCmpOp::Ge, r.clone(), Ix::Lit(0, *w), true));
                                        }
                                    }
                                    IxCmpOp::Lt | IxCmpOp::Le => {
                                        add_one(Ip::Cmp(IxCmpOp::Ge, r.clone(), l.clone(), *signed));
                                    }
                                    IxCmpOp::Eq => {}
                                }
                            }
                        }
                    }
                }
            };

            match &e.kind {
                ExprKind::Int(_)
                | ExprKind::Float(_)
                | ExprKind::Bool(_)
                | ExprKind::Unit
                | ExprKind::Var { .. }
                | ExprKind::Assert(_)
                | ExprKind::SizeOf(_)
                | ExprKind::StructMakeNamed { .. }
                | ExprKind::StaticRef { .. }
                | ExprKind::TlsGet { .. }
                | ExprKind::CfnRef { .. } => true,

                ExprKind::Recur { label, args } => {
                    for a in args {
                        if !collect(this, a, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget) {
                            return false;
                        }
                    }
                    let hits_this = match label {
                        None => !shadowed_unnamed,
                        Some(rl) => target_label.as_deref() == Some(rl.as_str()),
                    };
                    if hits_this {
                        if recurs.len() >= MAX_RECURS {
                            return false;
                        }
                        let r_args: Vec<Option<Ix>> = int_binds
                            .iter()
                            .map(|&(idx, _, _, _, _)| {
                                args.get(idx).and_then(|a| this.expr_to_ix(a, immut))
                            })
                            .collect();
                        recurs.push((path_facts.to_vec(), r_args));
                    }
                    true
                }

                ExprKind::If { cond, then_br, else_br } => {
                    if !collect(this, cond, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget) {
                        return false;
                    }
                    let tf = this.expr_to_ip_true(cond, immut);
                    let ff = this.expr_to_ip_false(cond, immut);
                    add_guard_cands(&tf, candidates);
                    add_guard_cands(&ff, candidates);
                    let mut p_then = path_facts.to_vec();
                    p_then.extend(tf);
                    let mut p_else = path_facts.to_vec();
                    p_else.extend(ff);
                    collect(this, then_br, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, &p_then, recurs, candidates, node_budget)
                        && collect(this, else_br, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, &p_else, recurs, candidates, node_budget)
                }

                ExprKind::Begin(es) => {
                    let mut pf = path_facts.to_vec();
                    for cur in es {
                        if !collect(this, cur, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, &pf, recurs, candidates, node_budget) {
                            return false;
                        }
                        if let ExprKind::If { cond, then_br, else_br } = &cur.kind {
                            if *then_br.ty_ref() == Type::Never && *else_br.ty_ref() != Type::Never {
                                let ff = this.expr_to_ip_false(cond, immut);
                                add_guard_cands(&ff, candidates);
                                pf.extend(ff);
                            } else if *else_br.ty_ref() == Type::Never && *then_br.ty_ref() != Type::Never {
                                let tf = this.expr_to_ip_true(cond, immut);
                                add_guard_cands(&tf, candidates);
                                pf.extend(tf);
                            }
                        } else if let ExprKind::Assert(pred) = &cur.kind {
                            pf.push(pred.clone());
                        }
                    }
                    true
                }

                ExprKind::Let { bindings: lbs, kind, body: lbody, .. } => {
                    let mut im2 = immut.clone();
                    let mut pf2 = path_facts.to_vec();
                    for b in lbs {
                        if !collect(this, &b.init, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, &im2, &pf2, recurs, candidates, node_budget) {
                            return false;
                        }
                        if loop_var_set.contains(&b.name) {
                            return false;
                        }
                        let bty = b.ty_ann.clone().unwrap_or_else(|| b.init.ty_ref().clone());
                        if *kind != LetKind::Var && b.mode == Mode::Owned {
                            if let Type::Int(w, s) = bty {
                                let init_src = if *kind == LetKind::Parallel { immut } else { &im2 };
                                if let Some(ix) = this.expr_to_ix(&b.init, init_src) {
                                    pf2.push(Ip::Cmp(IxCmpOp::Eq, Ix::Var(b.name.clone(), w, s), ix, s));
                                }
                                im2.insert(b.name.clone(), (w, s));
                            } else {
                                im2.remove(&b.name);
                            }
                        } else {
                            im2.remove(&b.name);
                        }
                    }
                    collect(this, lbody, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, &im2, &pf2, recurs, candidates, node_budget)
                }

                ExprKind::Loop { label: inner_lbl, bindings: ibs, body: ibody, .. } => {
                    for b in ibs {
                        if !collect(this, &b.init, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget) {
                            return false;
                        }
                    }
                    if target_label.is_some() && inner_lbl == target_label {
                        return true;
                    }
                    let mut im2 = immut.clone();
                    for b in ibs {
                        if loop_var_set.contains(&b.name) {
                            return false;
                        }
                        im2.remove(&b.name);
                    }
                    collect(this, ibody, target_label, true, int_binds, loop_var_set, int_var_names, &im2, path_facts, recurs, candidates, node_budget)
                }

                ExprKind::ForIndex { var, bound, body: fbody } => {
                    if !collect(this, bound, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget) {
                        return false;
                    }
                    if loop_var_set.contains(var) {
                        return false;
                    }
                    let mut im2 = immut.clone();
                    im2.remove(var);
                    collect(this, fbody, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, &im2, path_facts, recurs, candidates, node_budget)
                }

                ExprKind::Match { target, arms, .. } => {
                    if !collect(this, target, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget) {
                        return false;
                    }
                    for a in arms {
                        let mut im2 = immut.clone();
                        for v in &a.vars {
                            if loop_var_set.contains(v) {
                                return false;
                            }
                            im2.remove(v);
                        }
                        if !collect(this, &a.body, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, &im2, path_facts, recurs, candidates, node_budget) {
                            return false;
                        }
                    }
                    true
                }

                ExprKind::Switch { target, arms, default } => {
                    if !collect(this, target, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget) {
                        return false;
                    }
                    for a in arms {
                        if !collect(this, &a.body, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget) {
                            return false;
                        }
                    }
                    collect(this, default, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget)
                }

                ExprKind::LetView { names, view, body: vbody, .. } => {
                    let ok = match view {
                        ViewExpr::Field(t, _)
                        | ViewExpr::ArraySlice(t)
                        | ViewExpr::BoxDeref(t)
                        | ViewExpr::SharedDeref(t)
                        | ViewExpr::InDeref(t)
                        | ViewExpr::MaybeUninitDeref(t)
                        | ViewExpr::Alias(t) => collect(this, t, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget),
                        ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => true,
                        ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
                            collect(this, t, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget)
                                && collect(this, i, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget)
                        }
                        ViewExpr::SubSlice(t, s, l) => {
                            collect(this, t, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget)
                                && collect(this, s, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget)
                                && collect(this, l, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget)
                        }
                    };
                    if !ok {
                        return false;
                    }
                    let mut im2 = immut.clone();
                    for n in names {
                        if loop_var_set.contains(n) {
                            return false;
                        }
                        im2.remove(n);
                    }
                    collect(this, vbody, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, &im2, path_facts, recurs, candidates, node_budget)
                }

                ExprKind::LetViewCall { args, names, body: vbody, .. } => {
                    for a in args {
                        if !collect(this, a, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget) {
                            return false;
                        }
                    }
                    let mut im2 = immut.clone();
                    for n in names {
                        if loop_var_set.contains(n) {
                            return false;
                        }
                        im2.remove(n);
                    }
                    collect(this, vbody, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, &im2, path_facts, recurs, candidates, node_budget)
                }

                ExprKind::ViewJoin { view_body, cont_body, .. } => {
                    collect(this, view_body, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget)
                        && collect(this, cont_body, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget)
                }

                ExprKind::Handle { body: hbody, clauses } => {
                    if !collect(this, hbody, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget) {
                        return false;
                    }
                    for c in clauses {
                        let mut im2 = immut.clone();
                        for v in &c.vars {
                            if loop_var_set.contains(v) {
                                return false;
                            }
                            im2.remove(v);
                        }
                        if !collect(this, &c.body, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, &im2, path_facts, recurs, candidates, node_budget) {
                            return false;
                        }
                    }
                    true
                }

                ExprKind::Lambda { .. } => true,

                ExprKind::Call { args, .. }
                | ExprKind::TailCall { args, .. }
                | ExprKind::Prim { args, .. }
                | ExprKind::StructMake { field_exprs: args, .. }
                | ExprKind::UnionMake { field_exprs: args, .. }
                | ExprKind::ArrayMake(args)
                | ExprKind::Perform { args, .. }
                | ExprKind::ViewYield { args, .. }
                | ExprKind::ActorSpawn { inits: args, .. } => args.iter().all(|a| {
                    collect(this, a, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget)
                }),

                ExprKind::Dispatch { index, args, .. } => {
                    collect(this, index, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget)
                        && args.iter().all(|a| {
                            collect(this, a, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget)
                        })
                }

                ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
                    collect(this, actor, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget)
                        && args.iter().all(|a| {
                            collect(this, a, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget)
                        })
                }

                ExprKind::Field { target: inner, .. }
                | ExprKind::ArrayRepeat { val: inner, .. }
                | ExprKind::Break { expr: inner, .. }
                | ExprKind::Return(inner)
                | ExprKind::Unsafe(inner)
                | ExprKind::WithArena { body: inner, .. }
                | ExprKind::WithEpoch(inner)
                | ExprKind::TlsSet { val: inner, .. } => collect(this, inner, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget),

                ExprKind::SetField { target: a, val: b, .. }
                | ExprKind::ArrayRef { target: a, index: b }
                | ExprKind::SliceRef { target: a, index: b }
                | ExprKind::Defer { cleanup: a, body: b } => {
                    collect(this, a, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget)
                        && collect(this, b, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget)
                }

                ExprKind::ArraySet { target, index, val }
                | ExprKind::SliceSet { target, index, val } => {
                    collect(this, target, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget)
                        && collect(this, index, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget)
                        && collect(this, val, target_label, shadowed_unnamed, int_binds, loop_var_set, int_var_names, immut, path_facts, recurs, candidates, node_budget)
                }
            }
        }

        if !collect(
            self,
            body,
            loop_label,
            false,
            &int_binds,
            &loop_var_set,
            &int_var_names,
            &body_ctx.immut_vars,
            &[],
            &mut recurs,
            &mut candidates,
            &mut node_budget,
        ) {
            return Vec::new();
        }
        if candidates.is_empty() || recurs.is_empty() {
            return Vec::new();
        }

        // Entry filter: single batched Tier-1 check on entry_ctx.facts.
        let mut entry_subst: HashMap<String, Ix> = HashMap::new();
        let mut entry_missing: HashSet<String> = HashSet::new();
        for &(_, ref nm, _, _, ref init_ix) in &int_binds {
            match init_ix {
                Some(ix) => {
                    entry_subst.insert(nm.clone(), ix.clone());
                }
                None => {
                    entry_missing.insert(nm.clone());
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

        // Houdini fixed point: 1 batched FactIndex build per `recur` per round.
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
                    for (slot_i, &(_, ref nm, _, _, _)) in int_binds.iter().enumerate() {
                        if vs.contains(nm) {
                            match &r_args[slot_i] {
                                Some(ix) => {
                                    r_subst.insert(nm.clone(), ix.clone());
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

fn init_param_maps(ghosts: &[KGhost], params: &[KParam]) -> (HashMap<String, (u32, bool)>, HashMap<String, (u32, bool)>) {
    let mut vars = HashMap::new();
    let mut immut = HashMap::new();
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
pub fn collect_obligations_module(m: &ParsedModule, env: &CheckEnv) -> (Vec<Obligation>, Vec<AuditEntry>) {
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

    for f in &m.fns {
        let (vars, immut_vars) = init_param_maps(&f.ghosts, &f.params);
        let var_tys: HashMap<String, Type> = f
            .params
            .iter()
            .map(|p| (p.name.clone(), p.ty.clone()))
            .collect();
        let ctx = OblCtx {
            fn_name: f.name.clone(),
            vars,
            immut_vars,
            var_tys,
            facts: f.requires.clone(),
            loop_stack: Vec::new(),
            fn_ensures: f.ensures.clone(),
            ret_ty: Some(f.ret_ty.clone()),
        };
        gen.walk_expr(&f.body, &ctx, &f.ensures);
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
        }
        let (vars, immut_vars) = init_param_maps(&[], &ex.params);
        let var_tys: HashMap<String, Type> = ex
            .params
            .iter()
            .map(|p| (p.name.clone(), p.ty.clone()))
            .collect();
        let ctx = OblCtx {
            fn_name: ex.name.clone(),
            vars,
            immut_vars,
            var_tys,
            facts: Vec::new(),
            loop_stack: Vec::new(),
            fn_ensures: Vec::new(),
            ret_ty: Some(ex.ret_ty.clone()),
        };
        gen.walk_expr(&ex.body, &ctx, &[]);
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
        let ctx = OblCtx {
            fn_name: t.name.clone(),
            vars: HashMap::new(),
            immut_vars: HashMap::new(),
            var_tys: HashMap::new(),
            facts: Vec::new(),
            loop_stack: Vec::new(),
            fn_ensures: Vec::new(),
            ret_ty: None,
        };
        gen.walk_expr(&t.body, &ctx, &[]);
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
    }

    for a in &m.actors {
        for h in &a.handlers {
            let (vars, immut_vars) = init_param_maps(&[], &h.params);
            let var_tys: HashMap<String, Type> = h
                .params
                .iter()
                .map(|p| (p.name.clone(), p.ty.clone()))
                .collect();
            let ctx = OblCtx {
                fn_name: format!("{}.{}", a.name, h.msg_name),
                vars,
                immut_vars,
                var_tys,
                facts: Vec::new(),
                loop_stack: Vec::new(),
                fn_ensures: Vec::new(),
                ret_ty: Some(h.ret_ty.clone()),
            };
            gen.walk_expr(&h.body, &ctx, &[]);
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
