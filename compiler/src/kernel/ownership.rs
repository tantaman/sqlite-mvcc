//! Pass 2: Ownership, Move Semantics, Borrowing/Exclusivity, Views,
//! Closure/Handler Capture Analysis, Escape Checks, Actor Sendability, and Drop Plans.

use std::collections::{HashMap, HashSet};

use crate::kernel::ast::*;
use crate::kernel::elaborate::{CheckEnv, FnCalleeDecl};
use crate::kernel::parse::ParsedModule;
use crate::sexpr::Loc;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlaceSeg {
    Root(String),
    Const(KRef),
    Tmp(usize),
    Field(String),
    Elem,
    Deref,
    SplitLeft,
    SplitRight,
}

pub type Place = Vec<PlaceSeg>;

fn prefix_of(a: &[PlaceSeg], b: &[PlaceSeg]) -> bool {
    a.len() <= b.len() && a.iter().zip(b.iter()).all(|(x, y)| x == y)
}

pub fn places_overlap(p1: &[PlaceSeg], p2: &[PlaceSeg]) -> bool {
    prefix_of(p1, p2) || prefix_of(p2, p1)
}

const STATIC_BORROW_ROOT_ID: usize = 0;

#[derive(Clone, Debug)]
struct OwnVar {
    id: usize,
    name: String,
    mode: Mode,
    ty: Type,
    place: Place,
    derived_from: HashSet<usize>,
    borrow_root_ids: HashSet<usize>,
    mutable_scalar: bool,
    fn_caps: Vec<(OwnVar, Mode)>,
}

#[derive(Clone, Debug)]
struct LoopOwnScope {
    label: Option<String>,
    bind_modes: Vec<Mode>,
    allowed_ref_root_ids: HashSet<usize>,
    allowed_mut_root_ids: HashSet<usize>,
}

#[derive(Clone, Debug)]
struct Loan {
    id: usize,
    kind: Mode, // Ref or Mut
    place: Place,
    loc: Loc,
}

#[derive(Clone)]
struct OwnCtx {
    oenv: HashMap<String, OwnVar>,
    loans: Vec<Loan>,
    no_move: HashSet<String>,
    in_epoch: bool,
}

struct OwnChecker<'a> {
    env: &'a CheckEnv,
    next_id: usize,
    discard_counter: usize,
    /// Stack of active `handle` abort edge accumulators (innermost last).
    abort_scopes: Vec<HashMap<KRef, HashSet<usize>>>,
    /// Stack of active `defer` early-exit move accumulators (innermost last).
    exit_scopes: Vec<HashSet<usize>>,
    /// Enclosing `define-fn` parameter names that are passed by borrow (`Ref`/`Mut`),
    /// which may safely be forwarded through `tail-call` / `tail-dispatch`.
    borrow_param_roots: HashSet<String>,
    /// VarIds of enclosing `define-fn` / `export-c` immutable `Ref` parameters (valid loop `Ref` borrow roots).
    fn_ref_param_ids: HashSet<usize>,
    /// Stack of active `loop` ownership scopes (innermost last).
    loop_scopes: Vec<LoopOwnScope>,
}

impl<'a> OwnChecker<'a> {
    fn new(env: &'a CheckEnv) -> Self {
        Self {
            env,
            next_id: 1,
            discard_counter: 0,
            abort_scopes: Vec::new(),
            exit_scopes: Vec::new(),
            borrow_param_roots: HashSet::new(),
            fn_ref_param_ids: HashSet::new(),
            loop_scopes: Vec::new(),
        }
    }

    fn fresh_id(&mut self) -> usize {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn next_discard_name(&mut self) -> String {
        let n = self.discard_counter;
        self.discard_counter += 1;
        format!("__discard_{}", n)
    }

    fn is_resource(&self, ty: &Type) -> bool {
        self.env.layout(8).is_resource(ty)
    }

    fn needs_drop(&self, ty: &Type) -> bool {
        self.env.layout(8).needs_drop(ty)
    }

    fn is_sendable(&self, ty: &Type) -> bool {
        self.env.layout(8).is_sendable(ty)
    }

    fn mk_var(&mut self, name: &str, mode: Mode, ty: Type, place: Place, df: HashSet<usize>) -> OwnVar {
        self.mk_var_ext(name, mode, ty, place, df, mode == Mode::Mut, Vec::new())
    }

    #[allow(clippy::too_many_arguments)]
    fn mk_var_ext(
        &mut self,
        name: &str,
        mode: Mode,
        ty: Type,
        place: Place,
        df: HashSet<usize>,
        mutable_scalar: bool,
        fn_caps: Vec<(OwnVar, Mode)>,
    ) -> OwnVar {
        let id = self.fresh_id();
        let mut borrow_root_ids = HashSet::new();
        borrow_root_ids.insert(id);
        OwnVar {
            id,
            name: name.to_string(),
            mode,
            ty,
            place,
            derived_from: df,
            borrow_root_ids,
            mutable_scalar,
            fn_caps,
        }
    }

    fn with_borrow_roots(mut ov: OwnVar, roots: HashSet<usize>) -> OwnVar {
        if !roots.is_empty() {
            ov.borrow_root_ids = roots;
        }
        ov
    }

    fn expr_borrow_roots(&self, e: &Expr, oenv: &HashMap<String, OwnVar>) -> HashSet<usize> {
        match &e.kind {
            ExprKind::Var { name, top_ref } => {
                if top_ref.is_some() {
                    let mut s = HashSet::new();
                    s.insert(STATIC_BORROW_ROOT_ID);
                    s
                } else {
                    oenv.get(name)
                        .map(|ov| ov.borrow_root_ids.clone())
                        .unwrap_or_default()
                }
            }
            ExprKind::StaticRef { .. } => {
                let mut s = HashSet::new();
                s.insert(STATIC_BORROW_ROOT_ID);
                s
            }
            ExprKind::Field { target, .. }
            | ExprKind::SliceRef { target, .. }
            | ExprKind::ArrayRef { target, .. } => self.expr_borrow_roots(target, oenv),
            ExprKind::Prim { op, args, .. }
                if matches!(op.as_str(), "box-deref" | "shared-deref" | "in-deref")
                    && !args.is_empty() =>
            {
                self.expr_borrow_roots(&args[0], oenv)
            }
            _ => HashSet::new(),
        }
    }

    fn ctx_with_loan(&mut self, ctx: &OwnCtx, kind: Mode, place: Option<Place>, loc: &Loc) -> OwnCtx {
        if let Some(pl) = place {
            let mut c2 = ctx.clone();
            c2.loans.push(Loan {
                id: self.fresh_id(),
                kind,
                place: pl,
                loc: loc.clone(),
            });
            c2
        } else {
            ctx.clone()
        }
    }

    fn record_exit(&mut self, moved: &HashSet<usize>) {
        if moved.is_empty() {
            return;
        }
        for es in self.exit_scopes.iter_mut() {
            es.extend(moved.iter().copied());
        }
    }

    fn record_abort(&mut self, eff: Option<&KRef>, moved: &HashSet<usize>) {
        if (self.abort_scopes.is_empty() && self.exit_scopes.is_empty()) || moved.is_empty() {
            return;
        }
        let lookup = eff.and_then(|e| self.env.lookup_effect(e));
        match lookup {
            Some((ref cref, decl)) if decl.kind == EffectKind::Abort => {
                self.record_exit(moved);
                // Direct abort goes to nearest enclosing matching handler
                for scope in self.abort_scopes.iter_mut().rev() {
                    if let Some(cell) = scope.get_mut(cref) {
                        cell.extend(moved.iter().copied());
                        return;
                    }
                }
            }
            _ => {
                self.record_exit(moved);
                // Unknown/closure/call/resumable effect could abort to any enclosing handler
                for scope in self.abort_scopes.iter_mut() {
                    for cell in scope.values_mut() {
                        cell.extend(moved.iter().copied());
                    }
                }
            }
        }
    }

    fn maybe_wrap_discard(&mut self, ex: Expr) -> Expr {
        let ty = ex.ty_ref().clone();
        if ty != Type::Never && self.needs_drop(&ty) {
            let tmp = self.next_discard_name();
            let loc = ex.loc.clone();
            Expr::new(
                ExprKind::Let {
                    bindings: vec![LetBinding {
                        name: tmp.clone(),
                        mode: Mode::Owned,
                        ty_ann: Some(ty.clone()),
                        init: ex,
                    }],
                    kind: LetKind::Sequential,
                    body: Box::new(Expr::new(ExprKind::Unit, Some(Type::Unit), loc.clone())),
                    drops: vec![KDrop {
                        var_name: tmp,
                        ty,
                        loc: loc.clone(),
                    }],
                },
                Some(Type::Unit),
                loc,
            )
        } else {
            ex
        }
    }

    fn expr_place(&self, e: &Expr, oenv: &HashMap<String, OwnVar>) -> Option<(String, Place, Mode, HashSet<usize>)> {
        match &e.kind {
            ExprKind::Var { name, top_ref } => {
                if let Some(r) = top_ref {
                    Some((name.clone(), vec![PlaceSeg::Const(r.clone())], Mode::Ref, HashSet::new()))
                } else {
                    oenv.get(name).map(|ov| {
                        (name.clone(), ov.place.clone(), ov.mode, ov.derived_from.clone())
                    })
                }
            }
            ExprKind::StaticRef { global_ref } => Some((
                global_ref.name.clone(),
                vec![PlaceSeg::Const(global_ref.clone())],
                Mode::Ref,
                HashSet::new(),
            )),
            ExprKind::Field { target, field_name } => {
                let (vname, mut pl, mode, df) = self.expr_place(target, oenv)?;
                pl.push(PlaceSeg::Field(self.canon_field_seg(target.ty.as_ref(), field_name)));
                Some((vname, pl, mode, df))
            }
            ExprKind::Prim { op, args, .. }
                if matches!(op.as_str(), "box-deref" | "shared-deref" | "in-deref")
                    && !args.is_empty() =>
            {
                let (vname, mut pl, mode, df) = self.expr_place(&args[0], oenv)?;
                pl.push(PlaceSeg::Deref);
                let out_mode = if op == "shared-deref" { Mode::Ref } else { mode };
                Some((vname, pl, out_mode, df))
            }
            ExprKind::SliceRef { target, .. } | ExprKind::ArrayRef { target, .. } => {
                let (vname, mut pl, mode, df) = self.expr_place(target, oenv)?;
                pl.push(PlaceSeg::Elem);
                Some((vname, pl, mode, df))
            }
            _ => None,
        }
    }

    fn check_place_access(
        &self,
        var_name: &str,
        place: &[PlaceSeg],
        derived_from: &HashSet<usize>,
        access: &str, // "read" | "mut" | "move"
        ctx: &OwnCtx,
        moved: &HashSet<usize>,
        loc: &Loc,
    ) -> Result<(), String> {
        let is_moved = |n: &str| {
            ctx.oenv
                .get(n)
                .map(|ov| moved.contains(&ov.id))
                .unwrap_or(false)
        };
        if is_moved(var_name) {
            return Err(format!(
                "bedrock [ownership]: {}: use after move of `{}`",
                loc, var_name
            ));
        }
        if let Some(PlaceSeg::Root(root)) = place.first() {
            if is_moved(root) {
                return Err(format!(
                    "bedrock [ownership]: {}: use after move of `{}`",
                    loc, root
                ));
            }
        }
        for ln in &ctx.loans {
            if derived_from.contains(&ln.id) {
                continue;
            }
            if places_overlap(place, &ln.place) {
                match ln.kind {
                    Mode::Mut => {
                        return Err(format!(
                            "bedrock [ownership]: {}: cannot {} `{}`: place is exclusively borrowed (borrowed at {})",
                            loc, access, var_name, ln.loc
                        ));
                    }
                    Mode::Ref if access != "read" => {
                        return Err(format!(
                            "bedrock [ownership]: {}: cannot {} `{}`: place is shared-borrowed as read-only (borrowed at {})",
                            loc, access, var_name, ln.loc
                        ));
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn check_ov_access(
        &self,
        ov: &OwnVar,
        access: &str,
        ctx: &OwnCtx,
        moved: &HashSet<usize>,
        loc: &Loc,
    ) -> Result<(), String> {
        if moved.contains(&ov.id) {
            return Err(format!(
                "bedrock [ownership]: {}: use after move of `{}`",
                loc, ov.name
            ));
        }
        if let Some(PlaceSeg::Root(root)) = ov.place.first() {
            if root != &ov.name {
                if let Some(rov) = ctx.oenv.get(root) {
                    if moved.contains(&rov.id) {
                        return Err(format!(
                            "bedrock [ownership]: {}: use after move of `{}`",
                            loc, root
                        ));
                    }
                }
            }
        }
        for ln in &ctx.loans {
            if ov.derived_from.contains(&ln.id) {
                continue;
            }
            if places_overlap(&ov.place, &ln.place) {
                match ln.kind {
                    Mode::Mut => {
                        return Err(format!(
                            "bedrock [ownership]: {}: cannot {} `{}`: place is exclusively borrowed (borrowed at {})",
                            loc, access, ov.name, ln.loc
                        ));
                    }
                    Mode::Ref if access != "read" => {
                        return Err(format!(
                            "bedrock [ownership]: {}: cannot {} `{}`: place is shared-borrowed as read-only (borrowed at {})",
                            loc, access, ov.name, ln.loc
                        ));
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn check_mut_binding(
        &self,
        ov: Option<&OwnVar>,
        place: &[PlaceSeg],
        loc: &Loc,
        op_desc: &str,
    ) -> Result<(), String> {
        if let Some(ov) = ov {
            if place.len() == 1
                && place[0] == PlaceSeg::Root(ov.name.clone())
                && matches!(ov.ty, Type::Int(_, _))
                && !ov.mutable_scalar
            {
                return Err(format!(
                    "bedrock [ownership]: {}: {} cannot take Mut borrow of immutable integer `{}` (immutable integers may appear in contracts/slice lengths; declare with `(var [{} ...])` or take `(Mut ...)`)",
                    loc, op_desc, ov.name, ov.name
                ));
            }
        }
        Ok(())
    }

    fn require_mut_place(
        &self,
        e: &Expr,
        ctx: &OwnCtx,
        moved: &HashSet<usize>,
        loc: &Loc,
        op_desc: &str,
    ) -> Result<(String, Place, Mode, HashSet<usize>), String> {
        let pinfo = self.expr_place(e, &ctx.oenv).ok_or_else(|| {
            format!(
                "bedrock [ownership]: {}: {} requires a mutable variable or field place",
                loc, op_desc
            )
        })?;
        let (ref vname, ref place, mode, ref df) = pinfo;
        if mode == Mode::Ref {
            if matches!(place.first(), Some(PlaceSeg::Const(_))) {
                return Err(format!(
                    "bedrock [ownership]: {}: {} cannot write or take Mut borrow of read-only constant `{}`",
                    loc, op_desc, vname
                ));
            }
            return Err(format!(
                "bedrock [ownership]: {}: {} cannot write or take Mut borrow of shared Ref `{}`",
                loc, op_desc, vname
            ));
        }
        self.check_mut_binding(ctx.oenv.get(vname), place, loc, op_desc)?;
        self.check_place_access(vname, place, df, "mut", ctx, moved, loc)?;
        Ok(pinfo)
    }

    fn canon_field_seg(&self, target_ty: Option<&Type>, field_name: &str) -> String {
        if let Some(Type::Struct(sref, _)) = target_ty {
            if let Some((_, sdecl)) = self.env.lookup_struct(sref) {
                if sdecl.layout == StructLayoutKind::Union {
                    return "__union".to_string();
                }
                if !sdecl.fields.iter().any(|f| f.name == field_name) {
                    for f in &sdecl.fields {
                        if f.inline {
                            if let Type::Struct(ref sub_r, _) = f.ty {
                                if let Some((_, sub_decl)) = self.env.lookup_struct(sub_r) {
                                    if sub_decl.fields.iter().any(|sf| sf.name == field_name) {
                                        return f.name.clone();
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        field_name.to_string()
    }

    fn check_field_place_access(
        &self,
        target: &Expr,
        fname: &str,
        access_mode: Mode,
        ctx: &OwnCtx,
        moved: &HashSet<usize>,
        loc: &Loc,
        op_desc: &str,
    ) -> Result<Option<(String, Place, Mode, HashSet<usize>)>, String> {
        if !matches!(
            target.kind,
            ExprKind::Var { .. }
                | ExprKind::Field { .. }
                | ExprKind::Prim { .. }
        ) {
            return Ok(None);
        }
        let fexpr = Expr::new(
            ExprKind::Field {
                target: Box::new(target.clone()),
                field_name: fname.to_string(),
            },
            None,
            loc.clone(),
        );
        let Some(pinfo) = self.expr_place(&fexpr, &ctx.oenv) else {
            return Ok(None);
        };
        if access_mode == Mode::Mut {
            let checked = self.require_mut_place(&fexpr, ctx, moved, loc, op_desc)?;
            Ok(Some(checked))
        } else {
            self.check_place_access(&pinfo.0, &pinfo.1, &pinfo.3, "read", ctx, moved, loc)?;
            Ok(Some(pinfo))
        }
    }

    fn analyze_captures(
        &self,
        expr: &Expr,
        bound: &HashSet<String>,
        oenv: &HashMap<String, OwnVar>,
    ) -> (Vec<KParam>, Vec<(OwnVar, Mode)>) {
        let mut caps: HashMap<String, Mode> = HashMap::new();
        let mut ov_caps: HashMap<usize, (OwnVar, Mode)> = HashMap::new();
        self.walk_captures(expr, bound, oenv, &mut caps, &mut ov_caps);
        let mut names: Vec<String> = caps.keys().cloned().collect();
        names.sort();
        let kparams = names
            .into_iter()
            .map(|n| {
                let ov = &oenv[&n];
                KParam {
                    name: n.clone(),
                    mode: caps[&n],
                    ty: ov.ty.clone(),
                }
            })
            .collect();
        let mut ov_list: Vec<(OwnVar, Mode)> = ov_caps
            .into_values()
            .filter(|(ov, _)| !matches!(ov.ty, Type::Fn(_, _, _)))
            .collect();
        ov_list.sort_by_key(|(ov, _)| ov.id);
        (kparams, ov_list)
    }

    fn record_ov_cap(
        ov: &OwnVar,
        mode: Mode,
        oenv: &HashMap<String, OwnVar>,
        caps: &mut HashMap<String, Mode>,
        ov_caps: &mut HashMap<usize, (OwnVar, Mode)>,
    ) {
        let prev = ov_caps.get(&ov.id).map(|(_, m)| *m);
        if prev.is_none() || mode == Mode::Mut {
            ov_caps.insert(ov.id, (ov.clone(), mode));
        }
        if oenv.get(&ov.name).map(|cur| cur.id) == Some(ov.id) {
            let cprev = caps.get(&ov.name).copied();
            if cprev.is_none() || mode == Mode::Mut {
                caps.insert(ov.name.clone(), mode);
            }
        }
    }

    fn record_cap(
        name: &str,
        mode: Mode,
        bound: &HashSet<String>,
        oenv: &HashMap<String, OwnVar>,
        caps: &mut HashMap<String, Mode>,
        ov_caps: &mut HashMap<usize, (OwnVar, Mode)>,
    ) {
        if !bound.contains(name) {
            if let Some(ov) = oenv.get(name) {
                Self::record_ov_cap(ov, mode, oenv, caps, ov_caps);
                // Transitively inherit captures of any referenced local closure variable!
                for (inner_ov, inner_mode) in &ov.fn_caps {
                    Self::record_ov_cap(inner_ov, *inner_mode, oenv, caps, ov_caps);
                }
            }
        }
    }

    fn record_place_cap(
        &self,
        e: &Expr,
        mode: Mode,
        bound: &HashSet<String>,
        oenv: &HashMap<String, OwnVar>,
        caps: &mut HashMap<String, Mode>,
        ov_caps: &mut HashMap<usize, (OwnVar, Mode)>,
    ) {
        match &e.kind {
            ExprKind::Var { name, top_ref: None } => Self::record_cap(name, mode, bound, oenv, caps, ov_caps),
            ExprKind::Var { top_ref: Some(_), .. } | ExprKind::StaticRef { .. } => {}
            ExprKind::Field { target, .. } => self.record_place_cap(target, mode, bound, oenv, caps, ov_caps),
            ExprKind::Prim { op, args, .. }
                if matches!(op.as_str(), "box-deref" | "shared-deref" | "in-deref")
                    && !args.is_empty() =>
            {
                let cmode = if op == "shared-deref" { Mode::Ref } else { mode };
                self.record_place_cap(&args[0], cmode, bound, oenv, caps, ov_caps);
            }
            ExprKind::SliceRef { target, index } | ExprKind::ArrayRef { target, index } => {
                self.record_place_cap(target, mode, bound, oenv, caps, ov_caps);
                self.walk_captures(index, bound, oenv, caps, ov_caps);
            }
            _ => self.walk_captures(e, bound, oenv, caps, ov_caps),
        }
    }

    fn walk_captures(
        &self,
        e: &Expr,
        bset: &HashSet<String>,
        oenv: &HashMap<String, OwnVar>,
        caps: &mut HashMap<String, Mode>,
        ov_caps: &mut HashMap<usize, (OwnVar, Mode)>,
    ) {
        match &e.kind {
            ExprKind::Var { name, top_ref: None } => Self::record_cap(name, Mode::Ref, bset, oenv, caps, ov_caps),
            ExprKind::Var { top_ref: Some(_), .. }
            | ExprKind::Int(_)
            | ExprKind::Float(_)
            | ExprKind::Bool(_)
            | ExprKind::Unit
            | ExprKind::Assert(_)
            | ExprKind::SizeOf(_)
            | ExprKind::StructMakeNamed { .. }
            | ExprKind::StaticRef { .. }
            | ExprKind::TlsGet { .. }
            | ExprKind::CfnRef { .. } => {}
            ExprKind::TlsSet { val, .. } => self.walk_captures(val, bset, oenv, caps, ov_caps),
            ExprKind::Let { bindings, kind, body, .. } => {
                let mut bs = bset.clone();
                if matches!(kind, LetKind::Sequential | LetKind::Var) {
                    for b in bindings {
                        self.walk_captures(&b.init, &bs, oenv, caps, ov_caps);
                        bs.insert(b.name.clone());
                    }
                } else {
                    for b in bindings {
                        self.walk_captures(&b.init, bset, oenv, caps, ov_caps);
                    }
                    for b in bindings {
                        bs.insert(b.name.clone());
                    }
                }
                self.walk_captures(body, &bs, oenv, caps, ov_caps);
            }
            ExprKind::If { cond, then_br, else_br } => {
                self.walk_captures(cond, bset, oenv, caps, ov_caps);
                self.walk_captures(then_br, bset, oenv, caps, ov_caps);
                self.walk_captures(else_br, bset, oenv, caps, ov_caps);
            }
            ExprKind::Begin(es) => {
                for ex in es {
                    self.walk_captures(ex, bset, oenv, caps, ov_caps);
                }
            }
            ExprKind::Call { callee, args, .. } => {
                let fparams: Option<Vec<KParam>> = match callee {
                    Callee::Local(name) => {
                        Self::record_cap(name, Mode::Ref, bset, oenv, caps, ov_caps);
                        if !bset.contains(name) {
                            oenv.get(name).and_then(|ov| match &ov.ty {
                                Type::Fn(ps, _, _) => Some(ps.clone()),
                                _ => None,
                            })
                        } else {
                            None
                        }
                    }
                    Callee::TopLevel(r) => self.env.lookup_fn(r).map(|(_, d)| d.params().to_vec()),
                };
                if let Some(ps) = fparams {
                    for (a, p) in args.iter().zip(ps.iter()) {
                        match p.mode {
                            Mode::Mut => self.record_place_cap(a, Mode::Mut, bset, oenv, caps, ov_caps),
                            Mode::Ref => self.record_place_cap(a, Mode::Ref, bset, oenv, caps, ov_caps),
                            Mode::Owned => self.walk_captures(a, bset, oenv, caps, ov_caps),
                        }
                    }
                } else {
                    for a in args {
                        self.walk_captures(a, bset, oenv, caps, ov_caps);
                    }
                }
            }
            ExprKind::TailCall { callee, args, .. } => {
                if let Some((_, d)) = self.env.lookup_fn(callee) {
                    for (a, p) in args.iter().zip(d.params().iter()) {
                        match p.mode {
                            Mode::Mut => self.record_place_cap(a, Mode::Mut, bset, oenv, caps, ov_caps),
                            Mode::Ref => self.record_place_cap(a, Mode::Ref, bset, oenv, caps, ov_caps),
                            Mode::Owned => self.walk_captures(a, bset, oenv, caps, ov_caps),
                        }
                    }
                } else {
                    for a in args {
                        self.walk_captures(a, bset, oenv, caps, ov_caps);
                    }
                }
            }
            ExprKind::Dispatch {
                table, index, args, ..
            } => {
                self.walk_captures(index, bset, oenv, caps, ov_caps);
                if let Some((_, dt)) = self.env.lookup_dispatch_table(table) {
                    for (a, p) in args.iter().zip(dt.params.iter()) {
                        match p.mode {
                            Mode::Mut => self.record_place_cap(a, Mode::Mut, bset, oenv, caps, ov_caps),
                            Mode::Ref => self.record_place_cap(a, Mode::Ref, bset, oenv, caps, ov_caps),
                            Mode::Owned => self.walk_captures(a, bset, oenv, caps, ov_caps),
                        }
                    }
                } else {
                    for a in args {
                        self.walk_captures(a, bset, oenv, caps, ov_caps);
                    }
                }
            }
            ExprKind::Prim { op, args, .. } => match op.as_str() {
                "swap!" => {
                    for a in args {
                        self.record_place_cap(a, Mode::Mut, bset, oenv, caps, ov_caps);
                    }
                }
                "store-le!" | "store-be!" | "simd-store!" | "mut-set!" | "mut-as-ptr"
                | "slice-copy!" | "slice-move!" | "slice-fill!"
                | "maybe-uninit-write!" | "maybe-uninit-take!" | "maybe-uninit-drop-in-place!" => {
                    if let Some((first, rest)) = args.split_first() {
                        self.record_place_cap(first, Mode::Mut, bset, oenv, caps, ov_caps);
                        for a in rest {
                            self.walk_captures(a, bset, oenv, caps, ov_caps);
                        }
                    }
                }
                "box-unbox" | "epoch-retire" => {
                    if let Some(first) = args.first() {
                        self.record_place_cap(first, Mode::Mut, bset, oenv, caps, ov_caps);
                    }
                }
                _ => {
                    for a in args {
                        self.walk_captures(a, bset, oenv, caps, ov_caps);
                    }
                }
            },
            ExprKind::Lambda { params, body, .. } => {
                let mut bs = bset.clone();
                for p in params {
                    bs.insert(p.name.clone());
                }
                self.walk_captures(body, &bs, oenv, caps, ov_caps);
            }
            ExprKind::StructMake { field_exprs, .. } | ExprKind::UnionMake { field_exprs, .. } => {
                for fe in field_exprs {
                    self.walk_captures(fe, bset, oenv, caps, ov_caps);
                }
            }
            ExprKind::Field { target, .. } => self.walk_captures(target, bset, oenv, caps, ov_caps),
            ExprKind::SetField { target, val, .. } => {
                self.record_place_cap(target, Mode::Mut, bset, oenv, caps, ov_caps);
                self.walk_captures(val, bset, oenv, caps, ov_caps);
            }
            ExprKind::ArrayMake(es) => {
                for ex in es {
                    self.walk_captures(ex, bset, oenv, caps, ov_caps);
                }
            }
            ExprKind::ArrayRepeat { val, .. } => self.walk_captures(val, bset, oenv, caps, ov_caps),
            ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
                self.walk_captures(target, bset, oenv, caps, ov_caps);
                self.walk_captures(index, bset, oenv, caps, ov_caps);
            }
            ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
                self.record_place_cap(target, Mode::Mut, bset, oenv, caps, ov_caps);
                self.walk_captures(index, bset, oenv, caps, ov_caps);
                self.walk_captures(val, bset, oenv, caps, ov_caps);
            }
            ExprKind::Match { target, target_mode, arms } => {
                if *target_mode == Mode::Mut {
                    self.record_place_cap(target, Mode::Mut, bset, oenv, caps, ov_caps);
                } else {
                    self.walk_captures(target, bset, oenv, caps, ov_caps);
                }
                for arm in arms {
                    let mut bs = bset.clone();
                    for v in &arm.vars {
                        bs.insert(v.clone());
                    }
                    self.walk_captures(&arm.body, &bs, oenv, caps, ov_caps);
                }
            }
            ExprKind::Switch { target, arms, default } => {
                self.walk_captures(target, bset, oenv, caps, ov_caps);
                for arm in arms {
                    self.walk_captures(&arm.body, bset, oenv, caps, ov_caps);
                }
                self.walk_captures(default, bset, oenv, caps, ov_caps);
            }
            ExprKind::LetView { is_mut, names, view, body } => {
                let vmode = if *is_mut { Mode::Mut } else { Mode::Ref };
                match view {
                    ViewExpr::Field(t, _)
                    | ViewExpr::ArraySlice(t)
                    | ViewExpr::BoxDeref(t)
                    | ViewExpr::InDeref(t)
                    | ViewExpr::MaybeUninitDeref(t)
                    | ViewExpr::Alias(t) => self.record_place_cap(t, vmode, bset, oenv, caps, ov_caps),
                    ViewExpr::SharedDeref(t) => self.record_place_cap(t, Mode::Ref, bset, oenv, caps, ov_caps),
                    ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => {}
                    ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
                        self.record_place_cap(t, vmode, bset, oenv, caps, ov_caps);
                        self.walk_captures(i, bset, oenv, caps, ov_caps);
                    }
                    ViewExpr::SubSlice(t, s, l) => {
                        self.record_place_cap(t, vmode, bset, oenv, caps, ov_caps);
                        self.walk_captures(s, bset, oenv, caps, ov_caps);
                        self.walk_captures(l, bset, oenv, caps, ov_caps);
                    }
                }
                let mut bs = bset.clone();
                for n in names {
                    bs.insert(n.clone());
                }
                self.walk_captures(body, &bs, oenv, caps, ov_caps);
            }
            ExprKind::LetViewCall { callee, args, names, body, .. } => {
                let in_params: Option<Vec<KParam>> = self.env.lookup_fn(callee).and_then(|(_, d)| match d {
                    FnCalleeDecl::Fn(f) => f.view_sig().map(|(ips, _, _)| ips.to_vec()),
                    _ => None,
                });
                if let Some(ps) = in_params {
                    for (a, p) in args.iter().zip(ps.iter()) {
                        match p.mode {
                            Mode::Mut => self.record_place_cap(a, Mode::Mut, bset, oenv, caps, ov_caps),
                            Mode::Ref => self.record_place_cap(a, Mode::Ref, bset, oenv, caps, ov_caps),
                            Mode::Owned => self.walk_captures(a, bset, oenv, caps, ov_caps),
                        }
                    }
                } else {
                    for a in args {
                        self.walk_captures(a, bset, oenv, caps, ov_caps);
                    }
                }
                let mut bs = bset.clone();
                for n in names {
                    bs.insert(n.clone());
                }
                self.walk_captures(body, &bs, oenv, caps, ov_caps);
            }
            ExprKind::ViewJoin { view_body, names, cont_body, .. } => {
                self.walk_captures(view_body, bset, oenv, caps, ov_caps);
                let mut bs = bset.clone();
                for n in names {
                    bs.insert(n.clone());
                }
                self.walk_captures(cont_body, &bs, oenv, caps, ov_caps);
            }
            ExprKind::ViewYield { args, .. } => {
                for a in args {
                    self.walk_captures(a, bset, oenv, caps, ov_caps);
                }
            }
            ExprKind::ForIndex { var, bound, body } => {
                self.walk_captures(bound, bset, oenv, caps, ov_caps);
                let mut bs = bset.clone();
                bs.insert(var.clone());
                self.walk_captures(body, &bs, oenv, caps, ov_caps);
            }
            ExprKind::Loop { bindings, body, .. } => {
                for b in bindings {
                    if b.mode == Mode::Mut {
                        self.record_place_cap(&b.init, Mode::Mut, bset, oenv, caps, ov_caps);
                    } else {
                        self.walk_captures(&b.init, bset, oenv, caps, ov_caps);
                    }
                }
                let mut bs = bset.clone();
                for b in bindings {
                    bs.insert(b.name.clone());
                }
                self.walk_captures(body, &bs, oenv, caps, ov_caps);
            }
            ExprKind::Recur { args, .. } | ExprKind::Perform { args, .. } => {
                for a in args {
                    self.walk_captures(a, bset, oenv, caps, ov_caps);
                }
            }
            ExprKind::Break { expr, .. }
            | ExprKind::Return(expr)
            | ExprKind::Unsafe(expr)
            | ExprKind::WithEpoch(expr) => self.walk_captures(expr, bset, oenv, caps, ov_caps),
            ExprKind::Handle { body, clauses } => {
                self.walk_captures(body, bset, oenv, caps, ov_caps);
                for c in clauses {
                    let mut bs = bset.clone();
                    for v in &c.vars {
                        bs.insert(v.clone());
                    }
                    self.walk_captures(&c.body, &bs, oenv, caps, ov_caps);
                }
            }
            ExprKind::Defer { cleanup, body } => {
                self.walk_captures(cleanup, bset, oenv, caps, ov_caps);
                self.walk_captures(body, bset, oenv, caps, ov_caps);
            }
            ExprKind::WithArena { region, body } => {
                let mut bs = bset.clone();
                bs.insert(region.clone());
                self.walk_captures(body, &bs, oenv, caps, ov_caps);
            }
            ExprKind::ActorSpawn { inits, .. } => {
                for ex in inits {
                    self.walk_captures(ex, bset, oenv, caps, ov_caps);
                }
            }
            ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
                self.walk_captures(actor, bset, oenv, caps, ov_caps);
                for ex in args {
                    self.walk_captures(ex, bset, oenv, caps, ov_caps);
                }
            }
        }
    }

    fn check_expr_borrowed(
        &mut self,
        e: &Expr,
        borrow_mode: Mode,
        ctx: &OwnCtx,
        moved: HashSet<usize>,
    ) -> Result<(Expr, HashSet<usize>), String> {
        let loc = &e.loc;
        match &e.kind {
            ExprKind::StaticRef { global_ref } => {
                if borrow_mode == Mode::Mut {
                    return Err(format!(
                        "bedrock [ownership]: {}: cannot pass static `{}` as Mut",
                        loc, global_ref.name
                    ));
                }
                Ok((e.clone(), moved))
            }
            ExprKind::Var { name, top_ref } => {
                if top_ref.is_some() {
                    if borrow_mode == Mode::Mut {
                        return Err(format!(
                            "bedrock [ownership]: {}: cannot pass constant `{}` as Mut",
                            loc, name
                        ));
                    }
                    return Ok((e.clone(), moved));
                }
                let ov = ctx.oenv.get(name).ok_or_else(|| {
                    format!("bedrock [ownership]: {}: unknown variable `{}`", loc, name)
                })?;
                if borrow_mode == Mode::Mut {
                    if ov.mode == Mode::Ref {
                        return Err(format!(
                            "bedrock [ownership]: {}: cannot pass shared Ref `{}` as Mut",
                            loc, name
                        ));
                    }
                    self.check_mut_binding(Some(ov), &ov.place, loc, "Mut borrow")?;
                }
                let acc = if borrow_mode == Mode::Mut { "mut" } else { "read" };
                self.check_place_access(name, &ov.place, &ov.derived_from, acc, ctx, &moved, loc)?;
                Ok((e.clone(), moved))
            }
            ExprKind::Field { .. } => {
                if borrow_mode == Mode::Mut {
                    self.require_mut_place(e, ctx, &moved, loc, "Mut borrow")?;
                    Ok((e.clone(), moved))
                } else if let Some((vname, place, _mode, df)) = self.expr_place(e, &ctx.oenv) {
                    self.check_place_access(&vname, &place, &df, "read", ctx, &moved, loc)?;
                    Ok((e.clone(), moved))
                } else {
                    self.check_expr(e, ctx, moved)
                }
            }
            ExprKind::Prim { op, args, .. }
                if matches!(op.as_str(), "box-deref" | "shared-deref" | "in-deref")
                    && !args.is_empty() =>
            {
                if borrow_mode == Mode::Mut {
                    if op == "shared-deref" {
                        return Err(format!(
                            "bedrock [ownership]: {}: cannot take Mut borrow through `shared-deref` (Shared values are immutable)",
                            loc
                        ));
                    }
                    self.require_mut_place(e, ctx, &moved, loc, "Mut borrow")?;
                    Ok((e.clone(), moved))
                } else if let Some((vname, place, _mode, df)) = self.expr_place(e, &ctx.oenv) {
                    self.check_place_access(&vname, &place, &df, "read", ctx, &moved, loc)?;
                    Ok((e.clone(), moved))
                } else {
                    let (a0, mv1) = self.check_expr_borrowed(&args[0], Mode::Ref, ctx, moved)?;
                    Ok((
                        Expr::new(
                            ExprKind::Prim {
                                op: op.clone(),
                                type_arg: None,
                                order: None,
                                args: vec![a0],
                            },
                            e.ty.clone(),
                            loc.clone(),
                        ),
                        mv1,
                    ))
                }
            }
            ExprKind::Prim { op, type_arg, order, args } if op == "epoch-load" => {
                if borrow_mode == Mode::Mut {
                    return Err(format!(
                        "bedrock [ownership]: {}: cannot take Mut borrow of epoch-load result",
                        loc
                    ));
                }
                if !ctx.in_epoch {
                    return Err(format!(
                        "bedrock [ownership]: {}: epoch-load may only be called inside (with-epoch ...)",
                        loc
                    ));
                }
                let (a0, mv1) = self.check_expr_borrowed(&args[0], Mode::Ref, ctx, moved)?;
                Ok((
                    Expr::new(
                        ExprKind::Prim {
                            op: op.clone(),
                            type_arg: type_arg.clone(),
                            order: order.clone(),
                            args: vec![a0],
                        },
                        e.ty.clone(),
                        loc.clone(),
                    ),
                    mv1,
                ))
            }
            _ => {
                if borrow_mode == Mode::Mut {
                    return Err(format!(
                        "bedrock [ownership]: {}: Mut argument must be a mutable variable or struct field place",
                        loc
                    ));
                }
                self.check_expr(e, ctx, moved)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_call_args_and_tail(
        &mut self,
        fparams: &[KParam],
        args: &[Expr],
        ctx: &OwnCtx,
        moved: HashSet<usize>,
        is_tail: bool,
        label: &str,
        loc: &Loc,
    ) -> Result<(Vec<Expr>, HashSet<usize>), String> {
        let mut accesses: Vec<(isize, Mode, Place, String)> = Vec::new();
        let mut cur_ctx = ctx.clone();
        let mut mv = moved;
        let mut args2 = Vec::with_capacity(args.len());
        for (idx, (a, p)) in args.iter().zip(fparams.iter()).enumerate() {
            let i_idx = idx as isize;
            match p.mode {
                Mode::Mut => {
                    let pinfo = self.require_mut_place(a, &cur_ctx, &mv, &a.loc, "Mut argument")?;
                    if is_tail {
                        let ok_root = matches!(
                            pinfo.1.first(),
                            Some(PlaceSeg::Root(r)) if self.borrow_param_roots.contains(r)
                        );
                        if !ok_root {
                            return Err(format!(
                                "bedrock [ownership]: {}: `{}` cannot forward Mut borrow of local or owned binding `{}` across a guaranteed tail call (only borrows derived from caller Ref/Mut parameters remain valid)",
                                a.loc, label, pinfo.0
                            ));
                        }
                    }
                    let (a2, mv2) = self.check_expr_borrowed(a, Mode::Mut, &cur_ctx, mv)?;
                    cur_ctx = self.ctx_with_loan(&cur_ctx, Mode::Ref, Some(pinfo.1.clone()), &a.loc);
                    accesses.push((i_idx, Mode::Mut, pinfo.1, pinfo.0));
                    mv = mv2;
                    args2.push(a2);
                }
                Mode::Ref => {
                    let pinfo = self.expr_place(a, &cur_ctx.oenv);
                    if is_tail {
                        let ok_root = match &pinfo {
                            Some((_, pl, _, _)) => matches!(
                                pl.first(),
                                Some(PlaceSeg::Root(r)) if self.borrow_param_roots.contains(r)
                            ),
                            None => false,
                        };
                        if !ok_root {
                            return Err(format!(
                                "bedrock [ownership]: {}: `{}` cannot pass Ref borrow of caller-local value or temporary across a guaranteed tail call (only borrows derived from caller Ref/Mut parameters remain valid)",
                                a.loc, label
                            ));
                        }
                    }
                    let (a2, mv2) = self.check_expr_borrowed(a, Mode::Ref, &cur_ctx, mv)?;
                    if let Some(pi) = pinfo {
                        cur_ctx = self.ctx_with_loan(&cur_ctx, Mode::Ref, Some(pi.1.clone()), &a.loc);
                        accesses.push((i_idx, Mode::Ref, pi.1, pi.0));
                    }
                    mv = mv2;
                    args2.push(a2);
                }
                Mode::Owned => {
                    let pinfo = self.expr_place(a, &cur_ctx.oenv);
                    let (a2, mv2) = self.check_expr(a, &cur_ctx, mv)?;
                    if let Some(pi) = pinfo {
                        accesses.push((i_idx, Mode::Ref, pi.1, pi.0));
                    }
                    mv = mv2;
                    args2.push(a2);
                }
            }
        }
        check_pairwise_exclusivity(&accesses, loc)?;
        if is_tail {
            // Ensure no live owned resource remains to be dropped after the tail call.
            let mut live_drops: Vec<String> = ctx
                .oenv
                .values()
                .filter(|ov| {
                    ov.mode == Mode::Owned && self.needs_drop(&ov.ty) && !mv.contains(&ov.id)
                })
                .map(|ov| ov.name.clone())
                .collect();
            live_drops.sort();
            if let Some(first) = live_drops.first() {
                return Err(format!(
                    "bedrock [ownership]: {}: `{}` cannot execute while owned resource `{}` still requires drop in the caller frame (consume or drop it before the tail call)",
                    loc, label, first
                ));
            }
        }
        Ok((args2, mv))
    }

    fn check_expr(
        &mut self,
        e: &Expr,
        ctx: &OwnCtx,
        moved: HashSet<usize>,
    ) -> Result<(Expr, HashSet<usize>), String> {
        let loc = &e.loc;
        let ty = e.ty_ref().clone();

        match &e.kind {
            ExprKind::Int(_)
            | ExprKind::Float(_)
            | ExprKind::Bool(_)
            | ExprKind::Unit
            | ExprKind::Assert(_)
            | ExprKind::SizeOf(_)
            | ExprKind::StructMakeNamed { .. }
            | ExprKind::TlsGet { .. }
            | ExprKind::CfnRef { .. } => Ok((e.clone(), moved)),
            ExprKind::StaticRef { global_ref } => Err(format!(
                "bedrock [ownership]: {}: static `{}` cannot be moved by value (pass `(static-ref {})` as `(Ref ...)` or bind via `let-view`)",
                loc, global_ref.name, global_ref.name
            )),
            ExprKind::TlsSet { global_ref, val } => {
                let (v2, mv1) = self.check_expr(val, ctx, moved)?;
                Ok((
                    Expr::new(
                        ExprKind::TlsSet {
                            global_ref: global_ref.clone(),
                            val: Box::new(v2),
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv1,
                ))
            }

            ExprKind::Var { name, top_ref } => {
                if top_ref.is_some() {
                    return Ok((e.clone(), moved));
                }
                let ov = ctx.oenv.get(name).ok_or_else(|| {
                    format!("bedrock [ownership]: {}: unknown variable `{}`", loc, name)
                })?;
                if self.is_resource(&ty) {
                    if ov.mode != Mode::Owned {
                        return Err(format!(
                            "bedrock [ownership]: {}: cannot move resource `{}` out of a `{:?}` borrow",
                            loc, name, ov.mode
                        ));
                    }
                    if ctx.no_move.contains(name) {
                        return Err(format!(
                            "bedrock [ownership]: {}: cannot move outer resource `{}` inside a loop, closure, or #:call handler",
                            loc, name
                        ));
                    }
                    self.check_place_access(name, &ov.place, &ov.derived_from, "move", ctx, &moved, loc)?;
                    let mut mv2 = moved;
                    mv2.insert(ov.id);
                    Ok((e.clone(), mv2))
                } else {
                    self.check_place_access(name, &ov.place, &ov.derived_from, "read", ctx, &moved, loc)?;
                    Ok((e.clone(), moved))
                }
            }

            ExprKind::Let { bindings, kind, body, .. } => {
                if matches!(ty, Type::Fn(_, _, _)) {
                    return Err(format!(
                        "bedrock [ownership]: {}: cannot return closure of type `{}` from `let` (closures are second-class)",
                        loc, ty
                    ));
                }
                // Split sequential `let*` / `var` blocks on shadowed duplicate binding names so
                // every `Let` scope has unique binding names and unambiguous `KDrop` plans.
                if matches!(kind, LetKind::Sequential | LetKind::Var) {
                    let mut seen: HashSet<&str> = HashSet::new();
                    if let Some(split_idx) = bindings.iter().position(|b| !seen.insert(b.name.as_str())) {
                        let inner = Expr::new(
                            ExprKind::Let {
                                bindings: bindings[split_idx..].to_vec(),
                                kind: *kind,
                                body: body.clone(),
                                drops: Vec::new(),
                            },
                            Some(ty.clone()),
                            loc.clone(),
                        );
                        let outer = Expr::new(
                            ExprKind::Let {
                                bindings: bindings[..split_idx].to_vec(),
                                kind: *kind,
                                body: Box::new(inner),
                                drops: Vec::new(),
                            },
                            Some(ty),
                            loc.clone(),
                        );
                        return self.check_expr(&outer, ctx, moved);
                    }
                }
                let is_var = *kind == LetKind::Var;
                let is_epoch_load = |ex: &Expr| matches!(&ex.kind, ExprKind::Prim { op, .. } if op == "epoch-load");
                let mut ctx2 = ctx.clone();
                let mut bs2 = Vec::with_capacity(bindings.len());
                let mut binding_ids = Vec::with_capacity(bindings.len());
                let mut mv = moved;

                if matches!(kind, LetKind::Sequential | LetKind::Var) {
                    for b in bindings {
                        let ep_borrow = is_epoch_load(&b.init);
                        let (init2, mv2, b_fn_caps) = if ep_borrow {
                            let (i2, m2) = self.check_expr_borrowed(&b.init, Mode::Ref, &ctx2, mv)?;
                            (i2, m2, Vec::new())
                        } else if matches!(b.init.kind, ExprKind::Lambda { .. }) {
                            let (i2, m2, _, ov_caps) = self.check_lambda_with_caps(&b.init, &ctx2, mv)?;
                            (i2, m2, ov_caps)
                        } else if matches!(&b.init.kind, ExprKind::Var { top_ref: None, .. })
                            && matches!(b.init.ty_ref(), Type::Fn(_, _, _))
                        {
                            let (i2, m2) = self.check_expr_borrowed(&b.init, Mode::Ref, &ctx2, mv)?;
                            let fcaps = if let ExprKind::Var { name, .. } = &b.init.kind {
                                ctx2.oenv
                                    .get(name)
                                    .map(|ov| ov.fn_caps.clone())
                                    .unwrap_or_default()
                            } else {
                                Vec::new()
                            };
                            (i2, m2, fcaps)
                        } else {
                            let (i2, m2) = self.check_expr(&b.init, &ctx2, mv)?;
                            (i2, m2, Vec::new())
                        };
                        mv = mv2;
                        let bty = b.ty_ann.clone().unwrap_or_else(|| init2.ty_ref().clone());
                        let bmode = if ep_borrow { Mode::Ref } else { Mode::Owned };
                        let ov = self.mk_var_ext(
                            &b.name,
                            bmode,
                            bty.clone(),
                            vec![PlaceSeg::Root(b.name.clone())],
                            HashSet::new(),
                            is_var,
                            b_fn_caps,
                        );
                        binding_ids.push(ov.id);
                        ctx2.oenv.insert(b.name.clone(), ov);
                        bs2.push(LetBinding {
                            name: b.name.clone(),
                            mode: Mode::Owned,
                            ty_ann: Some(bty),
                            init: init2,
                        });
                    }
                } else {
                    let mut all_fcaps: Vec<Vec<(OwnVar, Mode)>> = Vec::with_capacity(bindings.len());
                    for b in bindings {
                        let ep_borrow = is_epoch_load(&b.init);
                        let (init2, mv2, b_fn_caps) = if ep_borrow {
                            let (i2, m2) = self.check_expr_borrowed(&b.init, Mode::Ref, ctx, mv)?;
                            (i2, m2, Vec::new())
                        } else if matches!(b.init.kind, ExprKind::Lambda { .. }) {
                            let (i2, m2, _, ov_caps) = self.check_lambda_with_caps(&b.init, ctx, mv)?;
                            (i2, m2, ov_caps)
                        } else if matches!(&b.init.kind, ExprKind::Var { top_ref: None, .. })
                            && matches!(b.init.ty_ref(), Type::Fn(_, _, _))
                        {
                            let (i2, m2) = self.check_expr_borrowed(&b.init, Mode::Ref, ctx, mv)?;
                            let fcaps = if let ExprKind::Var { name, .. } = &b.init.kind {
                                ctx.oenv
                                    .get(name)
                                    .map(|ov| ov.fn_caps.clone())
                                    .unwrap_or_default()
                            } else {
                                Vec::new()
                            };
                            (i2, m2, fcaps)
                        } else {
                            let (i2, m2) = self.check_expr(&b.init, ctx, mv)?;
                            (i2, m2, Vec::new())
                        };
                        mv = mv2;
                        let bty = b.ty_ann.clone().unwrap_or_else(|| init2.ty_ref().clone());
                        all_fcaps.push(b_fn_caps);
                        bs2.push(LetBinding {
                            name: b.name.clone(),
                            mode: Mode::Owned,
                            ty_ann: Some(bty),
                            init: init2,
                        });
                    }
                    for (b, fcaps) in bs2.iter().zip(all_fcaps.into_iter()) {
                        let bmode = if is_epoch_load(&b.init) { Mode::Ref } else { Mode::Owned };
                        let bty = b.ty_ann.clone().unwrap();
                        let ov = self.mk_var_ext(
                            &b.name,
                            bmode,
                            bty,
                            vec![PlaceSeg::Root(b.name.clone())],
                            HashSet::new(),
                            false,
                            fcaps,
                        );
                        binding_ids.push(ov.id);
                        ctx2.oenv.insert(b.name.clone(), ov);
                    }
                }

                let (body2, mut mv_after) = self.check_expr(body, &ctx2, mv)?;
                // Compute drops in REVERSE order of bindings for still-live owned resources
                let mut drops = Vec::new();
                for (b, &ov_id) in bs2.iter().zip(binding_ids.iter()).rev() {
                    if !is_epoch_load(&b.init) {
                        let bty = b.ty_ann.as_ref().unwrap();
                        if self.needs_drop(bty) && !mv_after.contains(&ov_id) {
                            drops.push(KDrop {
                                var_name: b.name.clone(),
                                ty: bty.clone(),
                                loc: loc.clone(),
                            });
                        }
                    }
                }
                for &ov_id in &binding_ids {
                    mv_after.remove(&ov_id);
                }
                Ok((
                    Expr::new(
                        ExprKind::Let {
                            bindings: bs2,
                            kind: *kind,
                            body: Box::new(body2),
                            drops,
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv_after,
                ))
            }

            ExprKind::If { cond, then_br, else_br } => {
                if matches!(ty, Type::Fn(_, _, _)) {
                    return Err(format!(
                        "bedrock [ownership]: {}: cannot return closure of type `{}` from `if` (closures are second-class)",
                        loc, ty
                    ));
                }
                let (c2, mv1) = self.check_expr(cond, ctx, moved)?;
                let (t2, mv_t) = self.check_expr(then_br, ctx, mv1.clone())?;
                let (f2, mv_f) = self.check_expr(else_br, ctx, mv1)?;
                let mv_out = if *t2.ty_ref() == Type::Never && *f2.ty_ref() != Type::Never {
                    mv_f
                } else if *f2.ty_ref() == Type::Never && *t2.ty_ref() != Type::Never {
                    mv_t
                } else {
                    mv_t.union(&mv_f).copied().collect()
                };
                Ok((
                    Expr::new(
                        ExprKind::If {
                            cond: Box::new(c2),
                            then_br: Box::new(t2),
                            else_br: Box::new(f2),
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv_out,
                ))
            }

            ExprKind::Begin(es) => {
                if matches!(ty, Type::Fn(_, _, _)) {
                    return Err(format!(
                        "bedrock [ownership]: {}: cannot return closure of type `{}` from `begin` (closures are second-class)",
                        loc, ty
                    ));
                }
                let n = es.len();
                let mut mv = moved;
                let mut out = Vec::with_capacity(n);
                for (i, ex) in es.iter().enumerate() {
                    let (ex2, mv2) = self.check_expr(ex, ctx, mv)?;
                    mv = mv2;
                    let ex3 = if i + 1 < n {
                        self.maybe_wrap_discard(ex2)
                    } else {
                        ex2
                    };
                    out.push(ex3);
                }
                Ok((Expr::new(ExprKind::Begin(out), Some(ty), loc.clone()), mv))
            }

            ExprKind::Call { callee, type_args, ghost_args, args } => {
                let mut accesses: Vec<(isize, Mode, Place, String)> = Vec::new();
                let (fparams, effects, mut cur_ctx): (Vec<KParam>, Vec<KRef>, OwnCtx) = match callee {
                    Callee::Local(name) => {
                        let ov = ctx.oenv.get(name).cloned().ok_or_else(|| {
                            format!("bedrock [ownership]: {}: unknown closure variable `{}`", loc, name)
                        })?;
                        self.check_place_access(name, &ov.place, &ov.derived_from, "read", ctx, &moved, loc)?;
                        let mut c_ctx = ctx.clone();
                        for (cap_ov, cmode) in &ov.fn_caps {
                            if *cmode == Mode::Mut && cap_ov.mode == Mode::Ref {
                                return Err(format!(
                                    "bedrock [ownership]: {}: closure `{}` cannot mutably capture shared Ref `{}`",
                                    loc, name, cap_ov.name
                                ));
                            }
                            if *cmode == Mode::Mut {
                                self.check_mut_binding(
                                    Some(cap_ov),
                                    &cap_ov.place,
                                    loc,
                                    &format!("closure `{}`", name),
                                )?;
                            }
                            let acc = if *cmode == Mode::Mut { "mut" } else { "read" };
                            self.check_ov_access(cap_ov, acc, &c_ctx, &moved, loc)?;
                            accesses.push((-1, *cmode, cap_ov.place.clone(), cap_ov.name.clone()));
                            c_ctx = self.ctx_with_loan(&c_ctx, Mode::Ref, Some(cap_ov.place.clone()), loc);
                        }
                        let Type::Fn(ps, _, _) = &ov.ty else {
                            return Err(format!("bedrock [ownership]: {}: `{}` is not callable", loc, name));
                        };
                        (ps.clone(), Vec::new(), c_ctx)
                    }
                    Callee::TopLevel(r) => {
                        let (_, decl) = self.env.lookup_fn(r).ok_or_else(|| {
                            format!("bedrock [ownership]: {}: unknown function `{}`", loc, r.name)
                        })?;
                        (decl.params().to_vec(), decl.effects().to_vec(), ctx.clone())
                    }
                };

                let mut mv = moved;
                let mut args2 = Vec::with_capacity(args.len());
                for (idx, (a, p)) in args.iter().zip(fparams.iter()).enumerate() {
                    let i_idx = idx as isize;
                    if matches!(a.kind, ExprKind::Lambda { .. }) {
                        let (a2, mv2, _, lam_ov_caps) = self.check_lambda_with_caps(a, &cur_ctx, mv)?;
                        for (cap_ov, cmode) in &lam_ov_caps {
                            if *cmode == Mode::Mut && cap_ov.mode == Mode::Ref {
                                return Err(format!(
                                    "bedrock [ownership]: {}: closure cannot mutably capture shared Ref `{}`",
                                    a.loc, cap_ov.name
                                ));
                            }
                            if *cmode == Mode::Mut {
                                self.check_mut_binding(Some(cap_ov), &cap_ov.place, &a.loc, "closure")?;
                            }
                            let acc = if *cmode == Mode::Mut { "mut" } else { "read" };
                            self.check_ov_access(cap_ov, acc, &cur_ctx, &mv2, &a.loc)?;
                            accesses.push((i_idx, *cmode, cap_ov.place.clone(), cap_ov.name.clone()));
                            cur_ctx = self.ctx_with_loan(&cur_ctx, Mode::Ref, Some(cap_ov.place.clone()), &a.loc);
                        }
                        mv = mv2;
                        args2.push(a2);
                    } else if matches!(&a.kind, ExprKind::Var { top_ref: None, .. })
                        && matches!(a.ty_ref(), Type::Fn(_, _, _))
                    {
                        let (a2, mv2) = self.check_expr_borrowed(a, Mode::Ref, &cur_ctx, mv)?;
                        let aname = match &a.kind {
                            ExprKind::Var { name, .. } => name.as_str(),
                            _ => "",
                        };
                        let fcaps = ctx
                            .oenv
                            .get(aname)
                            .map(|ov| ov.fn_caps.clone())
                            .unwrap_or_default();
                        for (cap_ov, cmode) in &fcaps {
                            if *cmode == Mode::Mut && cap_ov.mode == Mode::Ref {
                                return Err(format!(
                                    "bedrock [ownership]: {}: closure `{}` cannot mutably capture shared Ref `{}`",
                                    a.loc, aname, cap_ov.name
                                ));
                            }
                            if *cmode == Mode::Mut {
                                self.check_mut_binding(
                                    Some(cap_ov),
                                    &cap_ov.place,
                                    &a.loc,
                                    &format!("closure `{}`", aname),
                                )?;
                            }
                            let acc = if *cmode == Mode::Mut { "mut" } else { "read" };
                            self.check_ov_access(cap_ov, acc, &cur_ctx, &mv2, &a.loc)?;
                            accesses.push((i_idx, *cmode, cap_ov.place.clone(), cap_ov.name.clone()));
                            cur_ctx = self.ctx_with_loan(&cur_ctx, Mode::Ref, Some(cap_ov.place.clone()), &a.loc);
                        }
                        mv = mv2;
                        args2.push(a2);
                    } else {
                        match p.mode {
                            Mode::Mut => {
                                let pinfo = self.require_mut_place(a, &cur_ctx, &mv, &a.loc, "Mut argument")?;
                                let (a2, mv2) = self.check_expr_borrowed(a, Mode::Mut, &cur_ctx, mv)?;
                                cur_ctx = self.ctx_with_loan(&cur_ctx, Mode::Ref, Some(pinfo.1.clone()), &a.loc);
                                accesses.push((i_idx, Mode::Mut, pinfo.1, pinfo.0));
                                mv = mv2;
                                args2.push(a2);
                            }
                            Mode::Ref => {
                                let pinfo = self.expr_place(a, &cur_ctx.oenv);
                                let (a2, mv2) = self.check_expr_borrowed(a, Mode::Ref, &cur_ctx, mv)?;
                                if let Some(pi) = pinfo {
                                    cur_ctx = self.ctx_with_loan(&cur_ctx, Mode::Ref, Some(pi.1.clone()), &a.loc);
                                    accesses.push((i_idx, Mode::Ref, pi.1, pi.0));
                                }
                                mv = mv2;
                                args2.push(a2);
                            }
                            Mode::Owned => {
                                let pinfo = self.expr_place(a, &cur_ctx.oenv);
                                let (a2, mv2) = self.check_expr(a, &cur_ctx, mv)?;
                                if let Some(pi) = pinfo {
                                    accesses.push((i_idx, Mode::Ref, pi.1, pi.0));
                                }
                                mv = mv2;
                                args2.push(a2);
                            }
                        }
                    }
                }
                check_pairwise_exclusivity(&accesses, loc)?;
                for eff in &effects {
                    self.record_abort(Some(eff), &mv);
                }
                if matches!(callee, Callee::Local(_))
                    || fparams.iter().any(|p| matches!(p.ty, Type::Fn(_, _, _)))
                {
                    self.record_abort(None, &mv);
                }
                Ok((
                    Expr::new(
                        ExprKind::Call {
                            callee: callee.clone(),
                            type_args: type_args.clone(),
                            ghost_args: ghost_args.clone(),
                            args: args2,
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv,
                ))
            }

            ExprKind::TailCall {
                callee,
                type_args,
                args,
            } => {
                let (_, decl) = self.env.lookup_fn(callee).ok_or_else(|| {
                    format!(
                        "bedrock [ownership]: {}: unknown function `{}` in `tail-call`",
                        loc, callee.name
                    )
                })?;
                let fparams = decl.params().to_vec();
                let effects = decl.effects().to_vec();
                let (args2, mv) = self.check_call_args_and_tail(
                    &fparams,
                    args,
                    ctx,
                    moved,
                    true,
                    &format!("tail-call `{}`", callee.name),
                    loc,
                )?;
                for eff in &effects {
                    self.record_abort(Some(eff), &mv);
                }
                Ok((
                    Expr::new(
                        ExprKind::TailCall {
                            callee: callee.clone(),
                            type_args: type_args.clone(),
                            args: args2,
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv,
                ))
            }

            ExprKind::Dispatch {
                table,
                index,
                args,
                tail,
            } => {
                let (_, dt) = self.env.lookup_dispatch_table(table).ok_or_else(|| {
                    format!(
                        "bedrock [ownership]: {}: unknown dispatch table `{}`",
                        loc, table.name
                    )
                })?;
                let fparams = dt.params.clone();
                let effects = dt.effects.clone();
                let dt_name = dt.name.clone();
                let (idx2, mv1) = self.check_expr(index, ctx, moved)?;
                let label = if *tail {
                    format!("tail-dispatch `{}`", dt_name)
                } else {
                    format!("dispatch `{}`", dt_name)
                };
                let (args2, mv) =
                    self.check_call_args_and_tail(&fparams, args, ctx, mv1, *tail, &label, loc)?;
                for eff in &effects {
                    self.record_abort(Some(eff), &mv);
                }
                Ok((
                    Expr::new(
                        ExprKind::Dispatch {
                            table: table.clone(),
                            index: Box::new(idx2),
                            args: args2,
                            tail: *tail,
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv,
                ))
            }

            ExprKind::Lambda { .. } => {
                let (lam2, mv2, _, _) = self.check_lambda_with_caps(e, ctx, moved)?;
                Ok((lam2, mv2))
            }

            ExprKind::Prim { op, type_arg, order, args } => {
                self.check_prim_ownership(op, type_arg, order, args, &ty, ctx, moved, loc)
            }

            ExprKind::StructMake { struct_ref, type_args, field_exprs, union_field } => {
                let mut mv = moved;
                let mut fs2 = Vec::with_capacity(field_exprs.len());
                for fe in field_exprs {
                    let (fe2, mv2) = self.check_expr(fe, ctx, mv)?;
                    mv = mv2;
                    fs2.push(fe2);
                }
                Ok((
                    Expr::new(
                        ExprKind::StructMake {
                            struct_ref: struct_ref.clone(),
                            type_args: type_args.clone(),
                            field_exprs: fs2,
                            union_field: union_field.clone(),
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv,
                ))
            }

            ExprKind::Field { target, field_name } => {
                if self.is_resource(&ty) {
                    return Err(format!(
                        "bedrock [ownership]: {}: cannot copy resource field `{}` of type `{}`; borrow it with `let-view` instead",
                        loc, field_name, ty
                    ));
                }
                let (t2, mv2) = if self
                    .check_field_place_access(target, field_name, Mode::Ref, ctx, &moved, loc, "field read")?
                    .is_some()
                {
                    ((**target).clone(), moved)
                } else {
                    self.check_expr_borrowed(target, Mode::Ref, ctx, moved)?
                };
                Ok((
                    Expr::new(
                        ExprKind::Field {
                            target: Box::new(t2),
                            field_name: field_name.clone(),
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv2,
                ))
            }

            ExprKind::SetField { target, field_name, val, return_old } => {
                let op_desc = format!(
                    "{} `{}`",
                    if *return_old { "replace-field!" } else { "set-field!" },
                    field_name
                );
                let (t2, mv1) = if self
                    .check_field_place_access(target, field_name, Mode::Mut, ctx, &moved, loc, &op_desc)?
                    .is_some()
                {
                    ((**target).clone(), moved)
                } else {
                    self.require_mut_place(target, ctx, &moved, loc, &op_desc)?;
                    self.check_expr_borrowed(target, Mode::Mut, ctx, moved)?
                };
                let (v2, mv2) = self.check_expr(val, ctx, mv1.clone())?;
                if mv1 != mv2 {
                    let fexpr = Expr::new(
                        ExprKind::Field {
                            target: target.clone(),
                            field_name: field_name.clone(),
                        },
                        None,
                        loc.clone(),
                    );
                    self.require_mut_place(&fexpr, ctx, &mv2, loc, &op_desc)?;
                }
                Ok((
                    Expr::new(
                        ExprKind::SetField {
                            target: Box::new(t2),
                            field_name: field_name.clone(),
                            val: Box::new(v2),
                            return_old: *return_old,
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv2,
                ))
            }

            ExprKind::ArrayMake(es) => {
                let mut mv = moved;
                let mut es2 = Vec::with_capacity(es.len());
                for ex in es {
                    let (ex2, mv2) = self.check_expr(ex, ctx, mv)?;
                    mv = mv2;
                    es2.push(ex2);
                }
                Ok((Expr::new(ExprKind::ArrayMake(es2), Some(ty), loc.clone()), mv))
            }

            ExprKind::ArrayRepeat { val, count } => {
                if *count > 1 && self.is_resource(val.ty_ref()) {
                    return Err(format!(
                        "bedrock [ownership]: {}: cannot repeat non-copyable resource type `{}` in array-repeat",
                        loc,
                        val.ty_ref()
                    ));
                }
                let (v2, mv2) = self.check_expr(val, ctx, moved)?;
                Ok((
                    Expr::new(
                        ExprKind::ArrayRepeat {
                            val: Box::new(v2),
                            count: *count,
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv2,
                ))
            }

            ExprKind::ArrayRef { target, index } => {
                if self.is_resource(&ty) {
                    return Err(format!(
                        "bedrock [ownership]: {}: cannot copy resource element out of array with `array-ref`; use `let-view` instead",
                        loc
                    ));
                }
                let tp = self.expr_place(target, &ctx.oenv).map(|p| p.1);
                let (t2, mv1) = self.check_expr_borrowed(target, Mode::Ref, ctx, moved)?;
                let idx_ctx = self.ctx_with_loan(ctx, Mode::Ref, tp, loc);
                let (i2, mv2) = self.check_expr(index, &idx_ctx, mv1)?;
                Ok((
                    Expr::new(
                        ExprKind::ArrayRef {
                            target: Box::new(t2),
                            index: Box::new(i2),
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv2,
                ))
            }

            ExprKind::ArraySet { target, index, val } => {
                let tp = self.require_mut_place(target, ctx, &moved, loc, "array-set!")?;
                let (t2, mv1) = self.check_expr_borrowed(target, Mode::Mut, ctx, moved)?;
                let ctx1 = self.ctx_with_loan(ctx, Mode::Ref, Some(tp.1), loc);
                let (i2, mv2) = self.check_expr(index, &ctx1, mv1)?;
                let (v2, mv3) = self.check_expr(val, &ctx1, mv2)?;
                Ok((
                    Expr::new(
                        ExprKind::ArraySet {
                            target: Box::new(t2),
                            index: Box::new(i2),
                            val: Box::new(v2),
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv3,
                ))
            }

            ExprKind::SliceRef { target, index } => {
                if self.is_resource(&ty) {
                    return Err(format!(
                        "bedrock [ownership]: {}: cannot copy resource element out of slice with `slice-ref`; use `let-view` with `slice-at` instead",
                        loc
                    ));
                }
                let tp = self.expr_place(target, &ctx.oenv).map(|p| p.1);
                let (t2, mv1) = self.check_expr_borrowed(target, Mode::Ref, ctx, moved)?;
                let idx_ctx = self.ctx_with_loan(ctx, Mode::Ref, tp, loc);
                let (i2, mv2) = self.check_expr(index, &idx_ctx, mv1)?;
                Ok((
                    Expr::new(
                        ExprKind::SliceRef {
                            target: Box::new(t2),
                            index: Box::new(i2),
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv2,
                ))
            }

            ExprKind::SliceSet { target, index, val } => {
                let tp = self.require_mut_place(target, ctx, &moved, loc, "slice-set!")?;
                let (t2, mv1) = self.check_expr_borrowed(target, Mode::Mut, ctx, moved)?;
                let ctx1 = self.ctx_with_loan(ctx, Mode::Ref, Some(tp.1), loc);
                let (i2, mv2) = self.check_expr(index, &ctx1, mv1)?;
                let (v2, mv3) = self.check_expr(val, &ctx1, mv2)?;
                Ok((
                    Expr::new(
                        ExprKind::SliceSet {
                            target: Box::new(t2),
                            index: Box::new(i2),
                            val: Box::new(v2),
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv3,
                ))
            }

            ExprKind::UnionMake { union_ref, type_args, tag, field_exprs } => {
                let mut mv = moved;
                let mut fs2 = Vec::with_capacity(field_exprs.len());
                for fe in field_exprs {
                    let (fe2, mv2) = self.check_expr(fe, ctx, mv)?;
                    mv = mv2;
                    fs2.push(fe2);
                }
                Ok((
                    Expr::new(
                        ExprKind::UnionMake {
                            union_ref: union_ref.clone(),
                            type_args: type_args.clone(),
                            tag: tag.clone(),
                            field_exprs: fs2,
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv,
                ))
            }

            ExprKind::Match { target, target_mode, arms } => {
                if matches!(ty, Type::Fn(_, _, _)) {
                    return Err(format!(
                        "bedrock [ownership]: {}: cannot return closure of type `{}` from `match` (closures are second-class)",
                        loc, ty
                    ));
                }
                let (t2, mv1) = match target_mode {
                    Mode::Owned => self.check_expr(target, ctx, moved)?,
                    Mode::Ref => self.check_expr_borrowed(target, Mode::Ref, ctx, moved)?,
                    Mode::Mut => {
                        self.require_mut_place(target, ctx, &moved, loc, "match on Mut")?;
                        self.check_expr_borrowed(target, Mode::Mut, ctx, moved)?
                    }
                };
                let target_pinfo = self.expr_place(&t2, &ctx.oenv);
                let lid = self.fresh_id();
                let mut arm_loans = ctx.loans.clone();
                let mut arm_df = HashSet::new();
                if matches!(target_mode, Mode::Ref | Mode::Mut) {
                    if let Some(ref pi) = target_pinfo {
                        arm_loans.push(Loan {
                            id: lid,
                            kind: *target_mode,
                            place: pi.1.clone(),
                            loc: loc.clone(),
                        });
                        arm_df = pi.3.clone();
                        arm_df.insert(lid);
                    }
                }
                let target_roots = if matches!(target_mode, Mode::Ref | Mode::Mut) {
                    self.expr_borrow_roots(target, &ctx.oenv)
                } else {
                    HashSet::new()
                };
                let mut arms2 = Vec::with_capacity(arms.len());
                let mut arm_mvs: Vec<(bool, HashSet<usize>)> = Vec::with_capacity(arms.len());
                for arm in arms {
                    let mut arm_ctx = ctx.clone();
                    arm_ctx.loans = arm_loans.clone();
                    for ((vn, &vm), vt) in arm.vars.iter().zip(arm.var_modes.iter()).zip(arm.var_types.iter()) {
                        let pl = if matches!(target_mode, Mode::Ref | Mode::Mut) {
                            if let Some(ref pi) = target_pinfo {
                                let mut p = pi.1.clone();
                                p.push(PlaceSeg::Field(vn.clone()));
                                p
                            } else {
                                vec![PlaceSeg::Root(vn.clone())]
                            }
                        } else {
                            vec![PlaceSeg::Root(vn.clone())]
                        };
                        let ov = Self::with_borrow_roots(
                            self.mk_var(vn, vm, vt.clone(), pl, arm_df.clone()),
                            target_roots.clone(),
                        );
                        arm_ctx.oenv.insert(vn.clone(), ov);
                    }
                    let (ab2, mut mv_end) = self.check_expr(&arm.body, &arm_ctx, mv1.clone())?;
                    let mut drops = Vec::new();
                    if *target_mode == Mode::Owned {
                        for (vn, vt) in arm.vars.iter().rev().zip(arm.var_types.iter().rev()) {
                            if self.needs_drop(vt) {
                                let ov = &arm_ctx.oenv[vn];
                                if !mv_end.contains(&ov.id) {
                                    drops.push(KDrop {
                                        var_name: vn.clone(),
                                        ty: vt.clone(),
                                        loc: arm.loc.clone(),
                                    });
                                }
                            }
                        }
                    }
                    for vn in &arm.vars {
                        if let Some(ov) = arm_ctx.oenv.get(vn) {
                            mv_end.remove(&ov.id);
                        }
                    }
                    let is_never = *ab2.ty_ref() == Type::Never;
                    arm_mvs.push((is_never, mv_end));
                    arms2.push(MatchArm {
                        tag: arm.tag.clone(),
                        vars: arm.vars.clone(),
                        var_modes: arm.var_modes.clone(),
                        var_types: arm.var_types.clone(),
                        body: ab2,
                        drops,
                        loc: arm.loc.clone(),
                    });
                }
                let has_non_abort = arm_mvs.iter().any(|(n, _)| !n);
                let mut mv_out = if has_non_abort { HashSet::new() } else { mv1 };
                for (is_never, m) in arm_mvs {
                    if !has_non_abort || !is_never {
                        mv_out.extend(m);
                    }
                }
                Ok((
                    Expr::new(
                        ExprKind::Match {
                            target: Box::new(t2),
                            target_mode: *target_mode,
                            arms: arms2,
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv_out,
                ))
            }

            ExprKind::Switch { target, arms, default } => {
                if matches!(ty, Type::Fn(_, _, _)) {
                    return Err(format!(
                        "bedrock [ownership]: {}: cannot return closure of type `{}` from `switch` (closures are second-class)",
                        loc, ty
                    ));
                }
                let (t2, mv1) = self.check_expr(target, ctx, moved)?;
                let mut arms2 = Vec::with_capacity(arms.len());
                let mut arm_mvs: Vec<(bool, HashSet<usize>)> = Vec::with_capacity(arms.len() + 1);
                for arm in arms {
                    let (ab2, mv_end) = self.check_expr(&arm.body, ctx, mv1.clone())?;
                    let is_never = *ab2.ty_ref() == Type::Never;
                    arm_mvs.push((is_never, mv_end));
                    arms2.push(SwitchArm {
                        keys: arm.keys.clone(),
                        body: ab2,
                        loc: arm.loc.clone(),
                    });
                }
                let (def2, mv_def) = self.check_expr(default, ctx, mv1.clone())?;
                arm_mvs.push((*def2.ty_ref() == Type::Never, mv_def));
                let has_non_abort = arm_mvs.iter().any(|(n, _)| !n);
                let mut mv_out = if has_non_abort { HashSet::new() } else { mv1 };
                for (is_never, m) in arm_mvs {
                    if !has_non_abort || !is_never {
                        mv_out.extend(m);
                    }
                }
                Ok((
                    Expr::new(
                        ExprKind::Switch {
                            target: Box::new(t2),
                            arms: arms2,
                            default: Box::new(def2),
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv_out,
                ))
            }

            ExprKind::LetView { is_mut, names, view, body } => {
                if matches!(ty, Type::Fn(_, _, _)) {
                    return Err(format!(
                        "bedrock [ownership]: {}: cannot return closure of type `{}` from `let-view` (closures cannot escape a view borrow)",
                        loc, ty
                    ));
                }
                let vmode = if *is_mut { Mode::Mut } else { Mode::Ref };
                let lid = self.fresh_id();
                let (view2, src_place, mv1, new_bindings): (ViewExpr, Place, HashSet<usize>, Vec<(String, OwnVar)>) =
                    match view {
                        ViewExpr::Field(target, fname) => {
                            let field_pinfo = self.check_field_place_access(
                                target, fname, vmode, ctx, &moved, loc, "let-view #:mut field",
                            )?;
                            let (pinfo, t2, mv1) = if let Some(fp) = field_pinfo {
                                (Some(fp), (**target).clone(), moved)
                            } else {
                                let tp = if *is_mut {
                                    Some(self.require_mut_place(target, ctx, &moved, loc, "let-view #:mut field")?)
                                } else {
                                    self.expr_place(target, &ctx.oenv)
                                };
                                let (t2, mv1) = self.check_expr_borrowed(target, vmode, ctx, moved)?;
                                let fp = tp.map(|(vn, mut pl, m, df)| {
                                    pl.push(PlaceSeg::Field(self.canon_field_seg(target.ty.as_ref(), fname)));
                                    (vn, pl, m, df)
                                });
                                (fp, t2, mv1)
                            };
                            let sp = pinfo
                                .as_ref()
                                .map(|p| p.1.clone())
                                .unwrap_or_else(|| vec![PlaceSeg::Tmp(self.fresh_id())]);
                            let mut df = pinfo.map(|p| p.3).unwrap_or_default();
                            df.insert(lid);
                            let tty = t2.ty_ref().clone();
                            let fty = match &tty {
                                Type::Struct(sref, targs) => {
                                    let (_, sdecl) = self.env.lookup_struct(sref).ok_or_else(|| {
                                        format!("bedrock [ownership]: {}: unknown struct {}", loc, sref.name)
                                    })?;
                                    crate::kernel::elaborate::lookup_struct_field_ty(
                                        self.env, sdecl, targs, fname,
                                    )
                                    .ok_or_else(|| {
                                        format!("bedrock [ownership]: {}: unknown field {}", loc, fname)
                                    })?
                                }
                                _ => return Err(format!("bedrock [ownership]: {}: field view on non-struct", loc)),
                            };
                            let ov = self.mk_var(&names[0], vmode, fty, sp.clone(), df);
                            (ViewExpr::Field(Box::new(t2), fname.clone()), sp, mv1, vec![(names[0].clone(), ov)])
                        }
                        ViewExpr::SliceAt(target, idx) => {
                            let pinfo = if *is_mut {
                                Some(self.require_mut_place(target, ctx, &moved, loc, "let-view #:mut slice-at")?)
                            } else {
                                self.expr_place(target, &ctx.oenv)
                            };
                            let (t2, mv1) = self.check_expr_borrowed(target, vmode, ctx, moved)?;
                            let idx_ctx = self.ctx_with_loan(ctx, Mode::Ref, pinfo.as_ref().map(|p| p.1.clone()), loc);
                            let (i2, mv2) = self.check_expr(idx, &idx_ctx, mv1)?;
                            let sp = pinfo.as_ref().map(|p| p.1.clone()).unwrap_or_else(|| vec![PlaceSeg::Tmp(self.fresh_id())]);
                            let mut ep = sp.clone();
                            ep.push(PlaceSeg::Elem);
                            let mut df = pinfo.map(|p| p.3).unwrap_or_default();
                            df.insert(lid);
                            let ety = match t2.ty_ref() {
                                Type::Slice(e, _) | Type::Array(e, _) => (**e).clone(),
                                _ => return Err(format!("bedrock [ownership]: {}: slice-at on non-slice/array", loc)),
                            };
                            let ov = self.mk_var(&names[0], vmode, ety, ep, df);
                            (ViewExpr::SliceAt(Box::new(t2), Box::new(i2)), sp, mv2, vec![(names[0].clone(), ov)])
                        }
                        ViewExpr::SubSlice(target, start, len) => {
                            let pinfo = if *is_mut {
                                Some(self.require_mut_place(target, ctx, &moved, loc, "let-view #:mut sub-slice")?)
                            } else {
                                self.expr_place(target, &ctx.oenv)
                            };
                            let (t2, mv1) = self.check_expr_borrowed(target, vmode, ctx, moved)?;
                            let idx_ctx = self.ctx_with_loan(ctx, Mode::Ref, pinfo.as_ref().map(|p| p.1.clone()), loc);
                            let (s2, mv2) = self.check_expr(start, &idx_ctx, mv1)?;
                            let (l2, mv3) = self.check_expr(len, &idx_ctx, mv2)?;
                            let sp = pinfo.as_ref().map(|p| p.1.clone()).unwrap_or_else(|| vec![PlaceSeg::Tmp(self.fresh_id())]);
                            let mut ep = sp.clone();
                            ep.push(PlaceSeg::Elem);
                            let mut df = pinfo.map(|p| p.3).unwrap_or_default();
                            df.insert(lid);
                            let tty = t2.ty_ref().clone();
                            let ov = self.mk_var(&names[0], vmode, tty, ep, df);
                            (ViewExpr::SubSlice(Box::new(t2), Box::new(s2), Box::new(l2)), sp, mv3, vec![(names[0].clone(), ov)])
                        }
                        ViewExpr::SplitAt(target, k) => {
                            let pinfo = if *is_mut {
                                Some(self.require_mut_place(target, ctx, &moved, loc, "let-view #:mut split-at")?)
                            } else {
                                self.expr_place(target, &ctx.oenv)
                            };
                            let (t2, mv1) = self.check_expr_borrowed(target, vmode, ctx, moved)?;
                            let idx_ctx = self.ctx_with_loan(ctx, Mode::Ref, pinfo.as_ref().map(|p| p.1.clone()), loc);
                            let (k2, mv2) = self.check_expr(k, &idx_ctx, mv1)?;
                            let sp = pinfo.as_ref().map(|p| p.1.clone()).unwrap_or_else(|| vec![PlaceSeg::Tmp(self.fresh_id())]);
                            let mut lp = sp.clone();
                            lp.push(PlaceSeg::SplitLeft);
                            let mut rp = sp.clone();
                            rp.push(PlaceSeg::SplitRight);
                            let mut df = pinfo.map(|p| p.3).unwrap_or_default();
                            df.insert(lid);
                            let tty = t2.ty_ref().clone();
                            let ov1 = self.mk_var(&names[0], vmode, tty.clone(), lp, df.clone());
                            let ov2 = self.mk_var(&names[1], vmode, tty, rp, df);
                            (
                                ViewExpr::SplitAt(Box::new(t2), Box::new(k2)),
                                sp,
                                mv2,
                                vec![(names[0].clone(), ov1), (names[1].clone(), ov2)],
                            )
                        }
                        ViewExpr::ArraySlice(target) => {
                            let pinfo = if *is_mut {
                                Some(self.require_mut_place(target, ctx, &moved, loc, "let-view #:mut array-slice")?)
                            } else {
                                self.expr_place(target, &ctx.oenv)
                            };
                            let (t2, mv1) = self.check_expr_borrowed(target, vmode, ctx, moved)?;
                            let sp = pinfo.as_ref().map(|p| p.1.clone()).unwrap_or_else(|| vec![PlaceSeg::Tmp(self.fresh_id())]);
                            let mut ep = sp.clone();
                            ep.push(PlaceSeg::Elem);
                            let mut df = pinfo.map(|p| p.3).unwrap_or_default();
                            df.insert(lid);
                            let Type::Array(elem, n) = t2.ty_ref().clone() else {
                                return Err(format!("bedrock [ownership]: {}: array-slice on non-array", loc));
                            };
                            let sty = Type::Slice(elem, Box::new(Ix::Lit(n as i128, 64)));
                            let ov = self.mk_var(&names[0], vmode, sty, ep, df);
                            (ViewExpr::ArraySlice(Box::new(t2)), sp, mv1, vec![(names[0].clone(), ov)])
                        }
                        ViewExpr::BoxDeref(target) => {
                            let pinfo = if *is_mut {
                                Some(self.require_mut_place(target, ctx, &moved, loc, "let-view #:mut box-deref")?)
                            } else {
                                self.expr_place(target, &ctx.oenv)
                            };
                            let (t2, mv1) = self.check_expr_borrowed(target, vmode, ctx, moved)?;
                            let sp = pinfo.as_ref().map(|p| p.1.clone()).unwrap_or_else(|| vec![PlaceSeg::Tmp(self.fresh_id())]);
                            let mut dp = sp.clone();
                            dp.push(PlaceSeg::Deref);
                            let mut df = pinfo.map(|p| p.3).unwrap_or_default();
                            df.insert(lid);
                            let Type::Box(elem) = t2.ty_ref().clone() else {
                                return Err(format!("bedrock [ownership]: {}: box-deref on non-Box", loc));
                            };
                            let ov = self.mk_var(&names[0], vmode, *elem, dp, df);
                            (ViewExpr::BoxDeref(Box::new(t2)), sp, mv1, vec![(names[0].clone(), ov)])
                        }
                        ViewExpr::MaybeUninitDeref(target) => {
                            let pinfo = if *is_mut {
                                Some(self.require_mut_place(
                                    target,
                                    ctx,
                                    &moved,
                                    loc,
                                    "let-view #:mut maybe-uninit-deref",
                                )?)
                            } else {
                                self.expr_place(target, &ctx.oenv)
                            };
                            let (t2, mv1) = self.check_expr_borrowed(target, vmode, ctx, moved)?;
                            let sp = pinfo
                                .as_ref()
                                .map(|p| p.1.clone())
                                .unwrap_or_else(|| vec![PlaceSeg::Tmp(self.fresh_id())]);
                            let mut dp = sp.clone();
                            dp.push(PlaceSeg::Deref);
                            let mut df = pinfo.map(|p| p.3).unwrap_or_default();
                            df.insert(lid);
                            let Type::MaybeUninit(elem) = t2.ty_ref().clone() else {
                                return Err(format!(
                                    "bedrock [ownership]: {}: maybe-uninit-deref on non-MaybeUninit",
                                    loc
                                ));
                            };
                            let ov = self.mk_var(&names[0], vmode, *elem, dp, df);
                            (
                                ViewExpr::MaybeUninitDeref(Box::new(t2)),
                                sp,
                                mv1,
                                vec![(names[0].clone(), ov)],
                            )
                        }
                        ViewExpr::StaticRef(gref) => {
                            if *is_mut {
                                return Err(format!(
                                    "bedrock [ownership]: {}: cannot take #:mut view of static `{}`",
                                    loc, gref.name
                                ));
                            }
                            let gty = self
                                .env
                                .lookup_global(gref)
                                .map(|(_, g)| g.ty.clone())
                                .ok_or_else(|| {
                                    format!(
                                        "bedrock [ownership]: {}: unknown static `{}`",
                                        loc, gref.name
                                    )
                                })?;
                            let sp = vec![PlaceSeg::Const(gref.clone())];
                            let mut df = HashSet::new();
                            df.insert(lid);
                            let ov = self.mk_var(&names[0], Mode::Ref, gty, sp.clone(), df);
                            (
                                ViewExpr::StaticRef(gref.clone()),
                                sp,
                                moved,
                                vec![(names[0].clone(), ov)],
                            )
                        }
                        ViewExpr::SliceLit(bs) => {
                            if *is_mut {
                                return Err(format!(
                                    "bedrock [ownership]: {}: cannot take #:mut view of `slice-lit`",
                                    loc
                                ));
                            }
                            let sp = vec![PlaceSeg::Tmp(self.fresh_id())];
                            let mut df = HashSet::new();
                            df.insert(lid);
                            let sty = Type::Slice(
                                Box::new(Type::U8),
                                Box::new(Ix::Lit(bs.len() as i128, 64)),
                            );
                            let ov = self.mk_var(&names[0], Mode::Ref, sty, sp.clone(), df);
                            (
                                ViewExpr::SliceLit(bs.clone()),
                                sp,
                                moved,
                                vec![(names[0].clone(), ov)],
                            )
                        }
                        ViewExpr::SharedDeref(target) => {
                            if *is_mut {
                                return Err(format!(
                                    "bedrock [ownership]: {}: cannot take #:mut view of a Shared value (Shared data is immutable)",
                                    loc
                                ));
                            }
                            let pinfo = self.expr_place(target, &ctx.oenv);
                            let (t2, mv1) = self.check_expr_borrowed(target, Mode::Ref, ctx, moved)?;
                            let sp = pinfo.as_ref().map(|p| p.1.clone()).unwrap_or_else(|| vec![PlaceSeg::Tmp(self.fresh_id())]);
                            let mut dp = sp.clone();
                            dp.push(PlaceSeg::Deref);
                            let mut df = pinfo.map(|p| p.3).unwrap_or_default();
                            df.insert(lid);
                            let Type::Shared(elem) = t2.ty_ref().clone() else {
                                return Err(format!("bedrock [ownership]: {}: shared-deref on non-Shared", loc));
                            };
                            let ov = self.mk_var(&names[0], Mode::Ref, *elem, dp, df);
                            (ViewExpr::SharedDeref(Box::new(t2)), sp, mv1, vec![(names[0].clone(), ov)])
                        }
                        ViewExpr::InDeref(target) => {
                            let pinfo = if *is_mut {
                                Some(self.require_mut_place(target, ctx, &moved, loc, "let-view #:mut in-deref")?)
                            } else {
                                self.expr_place(target, &ctx.oenv)
                            };
                            let (t2, mv1) = self.check_expr_borrowed(target, vmode, ctx, moved)?;
                            let sp = pinfo.as_ref().map(|p| p.1.clone()).unwrap_or_else(|| vec![PlaceSeg::Tmp(self.fresh_id())]);
                            let mut dp = sp.clone();
                            dp.push(PlaceSeg::Deref);
                            let mut df = pinfo.map(|p| p.3).unwrap_or_default();
                            df.insert(lid);
                            let Type::In(_, elem) = t2.ty_ref().clone() else {
                                return Err(format!("bedrock [ownership]: {}: in-deref on non-In", loc));
                            };
                            let ov = self.mk_var(&names[0], vmode, *elem, dp, df);
                            (ViewExpr::InDeref(Box::new(t2)), sp, mv1, vec![(names[0].clone(), ov)])
                        }
                        ViewExpr::Alias(_) => {
                            return Err(format!("bedrock [ownership]: {}: internal view alias", loc));
                        }
                    };
                let view_roots = match view {
                    ViewExpr::Field(t, _)
                    | ViewExpr::SliceAt(t, _)
                    | ViewExpr::SubSlice(t, _, _)
                    | ViewExpr::SplitAt(t, _)
                    | ViewExpr::ArraySlice(t)
                    | ViewExpr::BoxDeref(t)
                    | ViewExpr::MaybeUninitDeref(t)
                    | ViewExpr::SharedDeref(t)
                    | ViewExpr::InDeref(t)
                    | ViewExpr::Alias(t) => self.expr_borrow_roots(t, &ctx.oenv),
                    ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => {
                        let mut s = HashSet::new();
                        s.insert(STATIC_BORROW_ROOT_ID);
                        s
                    }
                };
                let mut ctx2 = ctx.clone();
                ctx2.loans.push(Loan {
                    id: lid,
                    kind: vmode,
                    place: src_place,
                    loc: loc.clone(),
                });
                for (n, ov) in new_bindings {
                    ctx2.oenv
                        .insert(n, Self::with_borrow_roots(ov, view_roots.clone()));
                }
                let (body2, mv2) = self.check_expr(body, &ctx2, mv1)?;
                Ok((
                    Expr::new(
                        ExprKind::LetView {
                            is_mut: *is_mut,
                            names: names.clone(),
                            view: view2,
                            body: Box::new(body2),
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv2,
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
                ..
            } => {
                if matches!(ty, Type::Fn(_, _, _)) {
                    return Err(format!(
                        "bedrock [ownership]: {}: cannot return closure of type `{}` from `let-view` (closures cannot escape a view borrow)",
                        loc, ty
                    ));
                }
                let (_, decl) = self.env.lookup_fn(callee).ok_or_else(|| {
                    format!("bedrock [ownership]: {}: unknown view `{}`", loc, callee.name)
                })?;
                let FnCalleeDecl::Fn(vfn) = decl else {
                    return Err(format!("bedrock [ownership]: {}: `{}` is not a view", loc, callee.name));
                };
                let Some((in_params_slice, _, _)) = vfn.view_sig() else {
                    return Err(format!("bedrock [ownership]: {}: `{}` is not a view", loc, callee.name));
                };
                let in_params = in_params_slice.to_vec();
                let effects = vfn.effects.clone();

                let mut accesses: Vec<(isize, Mode, Place, String)> = Vec::new();
                let mut cur_ctx = ctx.clone();
                let mut mv = moved;
                let mut args2 = Vec::with_capacity(args.len());
                let mut body_loans: Vec<Loan> = Vec::new();
                let mut derived_lids: HashSet<usize> = HashSet::new();
                let mut view_borrow_roots: HashSet<usize> = HashSet::new();
                let mut has_unknown_view_root = false;

                for (idx, (a, p)) in args.iter().zip(in_params.iter()).enumerate() {
                    let i_idx = idx as isize;
                    if matches!(a.kind, ExprKind::Lambda { .. }) {
                        let (a2, mv2, _, lam_ov_caps) = self.check_lambda_with_caps(a, &cur_ctx, mv)?;
                        for (cap_ov, cmode) in &lam_ov_caps {
                            if *cmode == Mode::Mut && cap_ov.mode == Mode::Ref {
                                return Err(format!(
                                    "bedrock [ownership]: {}: closure cannot mutably capture shared Ref `{}`",
                                    a.loc, cap_ov.name
                                ));
                            }
                            if *cmode == Mode::Mut {
                                self.check_mut_binding(Some(cap_ov), &cap_ov.place, &a.loc, "closure")?;
                            }
                            let acc = if *cmode == Mode::Mut { "mut" } else { "read" };
                            self.check_ov_access(cap_ov, acc, &cur_ctx, &mv2, &a.loc)?;
                            accesses.push((i_idx, *cmode, cap_ov.place.clone(), cap_ov.name.clone()));
                            cur_ctx = self.ctx_with_loan(&cur_ctx, Mode::Ref, Some(cap_ov.place.clone()), &a.loc);
                        }
                        mv = mv2;
                        args2.push(a2);
                    } else if matches!(&a.kind, ExprKind::Var { top_ref: None, .. })
                        && matches!(a.ty_ref(), Type::Fn(_, _, _))
                    {
                        let (a2, mv2) = self.check_expr_borrowed(a, Mode::Ref, &cur_ctx, mv)?;
                        let aname = match &a.kind {
                            ExprKind::Var { name, .. } => name.as_str(),
                            _ => "",
                        };
                        let fcaps = ctx
                            .oenv
                            .get(aname)
                            .map(|ov| ov.fn_caps.clone())
                            .unwrap_or_default();
                        for (cap_ov, cmode) in &fcaps {
                            if *cmode == Mode::Mut && cap_ov.mode == Mode::Ref {
                                return Err(format!(
                                    "bedrock [ownership]: {}: closure `{}` cannot mutably capture shared Ref `{}`",
                                    a.loc, aname, cap_ov.name
                                ));
                            }
                            if *cmode == Mode::Mut {
                                self.check_mut_binding(
                                    Some(cap_ov),
                                    &cap_ov.place,
                                    &a.loc,
                                    &format!("closure `{}`", aname),
                                )?;
                            }
                            let acc = if *cmode == Mode::Mut { "mut" } else { "read" };
                            self.check_ov_access(cap_ov, acc, &cur_ctx, &mv2, &a.loc)?;
                            accesses.push((i_idx, *cmode, cap_ov.place.clone(), cap_ov.name.clone()));
                            cur_ctx = self.ctx_with_loan(&cur_ctx, Mode::Ref, Some(cap_ov.place.clone()), &a.loc);
                        }
                        mv = mv2;
                        args2.push(a2);
                    } else {
                        match p.mode {
                            Mode::Mut => {
                                let pinfo = self.require_mut_place(a, &cur_ctx, &mv, &a.loc, "Mut view argument")?;
                                let rs = self.expr_borrow_roots(a, &cur_ctx.oenv);
                                if rs.is_empty() {
                                    has_unknown_view_root = true;
                                } else {
                                    view_borrow_roots.extend(rs);
                                }
                                let (a2, mv2) = self.check_expr_borrowed(a, Mode::Mut, &cur_ctx, mv)?;
                                let lid = self.fresh_id();
                                body_loans.push(Loan {
                                    id: lid,
                                    kind: Mode::Mut,
                                    place: pinfo.1.clone(),
                                    loc: a.loc.clone(),
                                });
                                derived_lids.extend(pinfo.3.iter().copied());
                                derived_lids.insert(lid);
                                cur_ctx = self.ctx_with_loan(&cur_ctx, Mode::Ref, Some(pinfo.1.clone()), &a.loc);
                                accesses.push((i_idx, Mode::Mut, pinfo.1, pinfo.0));
                                mv = mv2;
                                args2.push(a2);
                            }
                            Mode::Ref => {
                                let pinfo = self.expr_place(a, &cur_ctx.oenv);
                                let rs = self.expr_borrow_roots(a, &cur_ctx.oenv);
                                if rs.is_empty() {
                                    has_unknown_view_root = true;
                                } else {
                                    view_borrow_roots.extend(rs);
                                }
                                let (a2, mv2) = self.check_expr_borrowed(a, Mode::Ref, &cur_ctx, mv)?;
                                if let Some(pi) = pinfo {
                                    let lid = self.fresh_id();
                                    body_loans.push(Loan {
                                        id: lid,
                                        kind: Mode::Ref,
                                        place: pi.1.clone(),
                                        loc: a.loc.clone(),
                                    });
                                    derived_lids.extend(pi.3.iter().copied());
                                    derived_lids.insert(lid);
                                    cur_ctx = self.ctx_with_loan(&cur_ctx, Mode::Ref, Some(pi.1.clone()), &a.loc);
                                    accesses.push((i_idx, Mode::Ref, pi.1, pi.0));
                                }
                                mv = mv2;
                                args2.push(a2);
                            }
                            Mode::Owned => {
                                let pinfo = self.expr_place(a, &cur_ctx.oenv);
                                let (a2, mv2) = self.check_expr(a, &cur_ctx, mv)?;
                                if let Some(pi) = pinfo {
                                    accesses.push((i_idx, Mode::Ref, pi.1, pi.0));
                                }
                                mv = mv2;
                                args2.push(a2);
                            }
                        }
                    }
                }
                check_pairwise_exclusivity(&accesses, loc)?;
                for eff in &effects {
                    self.record_abort(Some(eff), &mv);
                }
                if in_params.iter().any(|p| matches!(p.ty, Type::Fn(_, _, _))) {
                    self.record_abort(None, &mv);
                }

                let mut body_ctx = ctx.clone();
                body_ctx.loans.extend(body_loans);
                let mut bound_ids: Vec<(String, usize, Mode, Type)> = Vec::with_capacity(names.len());
                for ((vn, &vm), vt) in names.iter().zip(var_modes.iter()).zip(var_types.iter()) {
                    let df = if matches!(vm, Mode::Ref | Mode::Mut) {
                        derived_lids.clone()
                    } else {
                        HashSet::new()
                    };
                    let ov = self.mk_var(vn, vm, vt.clone(), vec![PlaceSeg::Root(vn.clone())], df);
                    let ov = if matches!(vm, Mode::Ref | Mode::Mut)
                        && !has_unknown_view_root
                        && !view_borrow_roots.is_empty()
                    {
                        Self::with_borrow_roots(ov, view_borrow_roots.clone())
                    } else {
                        ov
                    };
                    let id = ov.id;
                    body_ctx.oenv.insert(vn.clone(), ov);
                    bound_ids.push((vn.clone(), id, vm, vt.clone()));
                }

                let (body2, mut mv_end) = self.check_expr(body, &body_ctx, mv)?;
                let mut drops = Vec::new();
                for (vn, id, vm, vt) in bound_ids.iter().rev() {
                    if *vm == Mode::Owned && self.needs_drop(vt) && !mv_end.contains(id) {
                        drops.push(KDrop {
                            var_name: vn.clone(),
                            ty: vt.clone(),
                            loc: loc.clone(),
                        });
                    }
                    mv_end.remove(id);
                }
                Ok((
                    Expr::new(
                        ExprKind::LetViewCall {
                            callee: callee.clone(),
                            type_args: type_args.clone(),
                            args: args2,
                            names: names.clone(),
                            var_modes: var_modes.clone(),
                            var_types: var_types.clone(),
                            body: Box::new(body2),
                            drops,
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv_end,
                ))
            }

            ExprKind::ViewJoin { .. } | ExprKind::ViewYield { .. } => {
                Err(format!("bedrock [ownership]: {}: internal view-join form", loc))
            }

            ExprKind::ForIndex { var, bound, body } => {
                let (b2, mv1) = self.check_expr(bound, ctx, moved)?;
                let mut ctx2 = ctx.clone();
                for k in ctx.oenv.keys() {
                    ctx2.no_move.insert(k.clone());
                }
                let ov = self.mk_var(var, Mode::Owned, b2.ty_ref().clone(), vec![PlaceSeg::Root(var.clone())], HashSet::new());
                ctx2.oenv.insert(var.clone(), ov);
                let (body2, mv2) = self.check_expr(body, &ctx2, mv1)?;
                let body3 = self.maybe_wrap_discard(body2);
                Ok((
                    Expr::new(
                        ExprKind::ForIndex {
                            var: var.clone(),
                            bound: Box::new(b2),
                            body: Box::new(body3),
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv2,
                ))
            }

            ExprKind::Return(expr) => {
                let (ex2, mv2) = self.check_expr(expr, ctx, moved)?;
                self.record_exit(&mv2);
                Ok((Expr::new(ExprKind::Return(Box::new(ex2)), Some(ty), loc.clone()), mv2))
            }

            ExprKind::Break { label, expr } => {
                let (ex2, mv2) = self.check_expr(expr, ctx, moved)?;
                self.record_exit(&mv2);
                Ok((
                    Expr::new(
                        ExprKind::Break {
                            label: label.clone(),
                            expr: Box::new(ex2),
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv2,
                ))
            }

            ExprKind::Loop { label, bindings, invariant, decreases, body } => {
                if matches!(ty, Type::Fn(_, _, _)) {
                    return Err(format!(
                        "bedrock [ownership]: {}: cannot return closure of type `{}` from `loop` (closures are second-class)",
                        loc, ty
                    ));
                }
                let mut mv = moved;
                let mut cur_ctx = ctx.clone();
                let mut bs2 = Vec::with_capacity(bindings.len());
                let mut accesses: Vec<(isize, Mode, Place, String)> = Vec::new();
                let mut loop_loans: Vec<Loan> = Vec::new();
                let mut bind_loan_info: Vec<Option<(usize, HashSet<usize>)>> =
                    Vec::with_capacity(bindings.len());
                for (idx, b) in bindings.iter().enumerate() {
                    let i_idx = idx as isize;
                    let (init2, mv2, linfo) = match b.mode {
                        Mode::Owned => {
                            let pinfo = self.expr_place(&b.init, &cur_ctx.oenv);
                            let (i2, m2) = self.check_expr(&b.init, &cur_ctx, mv)?;
                            if let Some(pi) = pinfo {
                                accesses.push((i_idx, Mode::Ref, pi.1, pi.0));
                            }
                            (i2, m2, None)
                        }
                        Mode::Ref => {
                            let pinfo = self.expr_place(&b.init, &cur_ctx.oenv).ok_or_else(|| {
                                format!(
                                    "bedrock [ownership]: {}: `loop` Ref binding `{}` requires a borrowable place",
                                    b.init.loc, b.name
                                )
                            })?;
                            let (i2, m2) = self.check_expr_borrowed(&b.init, Mode::Ref, &cur_ctx, mv)?;
                            let lid = self.fresh_id();
                            loop_loans.push(Loan {
                                id: lid,
                                kind: Mode::Ref,
                                place: pinfo.1.clone(),
                                loc: b.init.loc.clone(),
                            });
                            cur_ctx = self.ctx_with_loan(&cur_ctx, Mode::Ref, Some(pinfo.1.clone()), &b.init.loc);
                            accesses.push((i_idx, Mode::Ref, pinfo.1, pinfo.0));
                            let mut df = pinfo.3;
                            df.insert(lid);
                            (i2, m2, Some((lid, df)))
                        }
                        Mode::Mut => {
                            let pinfo = self.require_mut_place(
                                &b.init,
                                &cur_ctx,
                                &mv,
                                &b.init.loc,
                                &format!("loop Mut binding `{}`", b.name),
                            )?;
                            let (i2, m2) = self.check_expr_borrowed(&b.init, Mode::Mut, &cur_ctx, mv)?;
                            let lid = self.fresh_id();
                            loop_loans.push(Loan {
                                id: lid,
                                kind: Mode::Mut,
                                place: pinfo.1.clone(),
                                loc: b.init.loc.clone(),
                            });
                            cur_ctx = self.ctx_with_loan(&cur_ctx, Mode::Ref, Some(pinfo.1.clone()), &b.init.loc);
                            accesses.push((i_idx, Mode::Mut, pinfo.1, pinfo.0));
                            let mut df = pinfo.3;
                            df.insert(lid);
                            (i2, m2, Some((lid, df)))
                        }
                    };
                    mv = mv2;
                    let bty = b.ty_ann.clone().unwrap_or_else(|| init2.ty_ref().clone());
                    bind_loan_info.push(linfo);
                    bs2.push(LetBinding {
                        name: b.name.clone(),
                        mode: b.mode,
                        ty_ann: Some(bty),
                        init: init2,
                    });
                }
                check_pairwise_exclusivity(&accesses, loc)?;
                let loop_names: HashSet<String> = bs2.iter().map(|b| b.name.clone()).collect();
                let mut ctx2 = ctx.clone();
                ctx2.loans.extend(loop_loans);
                for k in ctx.oenv.keys() {
                    if !loop_names.contains(k) {
                        ctx2.no_move.insert(k.clone());
                    }
                }
                let mut allowed_ref_root_ids: HashSet<usize> = self.fn_ref_param_ids.clone();
                allowed_ref_root_ids.insert(STATIC_BORROW_ROOT_ID);
                if let Some(outer) = self.loop_scopes.last() {
                    allowed_ref_root_ids.extend(outer.allowed_ref_root_ids.iter().copied());
                }
                let mut allowed_mut_root_ids: HashSet<usize> = HashSet::new();
                let mut bind_modes = Vec::with_capacity(bs2.len());
                for (b, linfo) in bs2.iter().zip(bind_loan_info.into_iter()) {
                    let bty = b.ty_ann.clone().unwrap();
                    bind_modes.push(b.mode);
                    let ov = match b.mode {
                        Mode::Owned => self.mk_var(
                            &b.name,
                            Mode::Owned,
                            bty,
                            vec![PlaceSeg::Root(b.name.clone())],
                            HashSet::new(),
                        ),
                        Mode::Ref => {
                            let (lid, df) = linfo.unwrap();
                            let ov = self.mk_var(&b.name, Mode::Ref, bty, vec![PlaceSeg::Tmp(lid)], df);
                            allowed_ref_root_ids.insert(ov.id);
                            ov
                        }
                        Mode::Mut => {
                            let (lid, df) = linfo.unwrap();
                            let ov = self.mk_var(&b.name, Mode::Mut, bty, vec![PlaceSeg::Tmp(lid)], df);
                            allowed_ref_root_ids.insert(ov.id);
                            allowed_mut_root_ids.insert(ov.id);
                            ov
                        }
                    };
                    ctx2.oenv.insert(b.name.clone(), ov);
                }
                self.loop_scopes.push(LoopOwnScope {
                    label: label.clone(),
                    bind_modes,
                    allowed_ref_root_ids,
                    allowed_mut_root_ids,
                });
                let body_res = self.check_expr(body, &ctx2, mv);
                self.loop_scopes.pop();
                let (body2, mut mv2) = body_res?;
                for b in &bs2 {
                    if let Some(ov) = ctx2.oenv.get(&b.name) {
                        mv2.remove(&ov.id);
                    }
                }
                Ok((
                    Expr::new(
                        ExprKind::Loop {
                            label: label.clone(),
                            bindings: bs2,
                            invariant: invariant.clone(),
                            decreases: decreases.clone(),
                            body: Box::new(body2),
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv2,
                ))
            }

            ExprKind::Recur { label, args } => {
                let lscope = if let Some(lbl) = label {
                    self.loop_scopes
                        .iter()
                        .rev()
                        .find(|s| s.label.as_deref() == Some(lbl.as_str()))
                        .cloned()
                } else {
                    self.loop_scopes.last().cloned()
                };
                let mut mv = moved;
                let mut cur_ctx = ctx.clone();
                let mut accesses: Vec<(isize, Mode, Place, String)> = Vec::new();
                let mut args2 = Vec::with_capacity(args.len());
                for (idx, a) in args.iter().enumerate() {
                    let i_idx = idx as isize;
                    let pmode = lscope
                        .as_ref()
                        .and_then(|s| s.bind_modes.get(idx).copied())
                        .unwrap_or(Mode::Owned);
                    match pmode {
                        Mode::Owned => {
                            let pinfo = self.expr_place(a, &cur_ctx.oenv);
                            let (a2, mv2) = self.check_expr(a, &cur_ctx, mv)?;
                            if let Some(pi) = pinfo {
                                accesses.push((i_idx, Mode::Ref, pi.1, pi.0));
                            }
                            mv = mv2;
                            args2.push(a2);
                        }
                        Mode::Ref => {
                            let pinfo = self.expr_place(a, &cur_ctx.oenv).ok_or_else(|| {
                                format!(
                                    "bedrock [ownership]: {}: `recur` Ref argument requires a borrowable place",
                                    a.loc
                                )
                            })?;
                            let (a2, mv2) = self.check_expr_borrowed(a, Mode::Ref, &cur_ctx, mv)?;
                            let roots = self.expr_borrow_roots(a, &cur_ctx.oenv);
                            if let Some(ref ls) = lscope {
                                if roots.is_empty()
                                    || !roots.iter().all(|id| ls.allowed_ref_root_ids.contains(id))
                                {
                                    return Err(format!(
                                        "bedrock [ownership]: {}: `recur` Ref argument `{}` cannot borrow a loop-local or unlocked outer value (borrow must derive from a loop borrow binding or immutable Ref parameter)",
                                        a.loc, pinfo.0
                                    ));
                                }
                            }
                            cur_ctx = self.ctx_with_loan(&cur_ctx, Mode::Ref, Some(pinfo.1.clone()), &a.loc);
                            accesses.push((i_idx, Mode::Ref, pinfo.1, pinfo.0));
                            mv = mv2;
                            args2.push(a2);
                        }
                        Mode::Mut => {
                            let pinfo = self.require_mut_place(
                                a,
                                &cur_ctx,
                                &mv,
                                &a.loc,
                                "recur Mut argument",
                            )?;
                            let (a2, mv2) = self.check_expr_borrowed(a, Mode::Mut, &cur_ctx, mv)?;
                            let roots = self.expr_borrow_roots(a, &cur_ctx.oenv);
                            if let Some(ref ls) = lscope {
                                if roots.is_empty()
                                    || !roots.iter().all(|id| ls.allowed_mut_root_ids.contains(id))
                                {
                                    return Err(format!(
                                        "bedrock [ownership]: {}: `recur` Mut argument `{}` must derive from a loop Mut borrow binding",
                                        a.loc, pinfo.0
                                    ));
                                }
                            }
                            cur_ctx = self.ctx_with_loan(&cur_ctx, Mode::Ref, Some(pinfo.1.clone()), &a.loc);
                            accesses.push((i_idx, Mode::Mut, pinfo.1, pinfo.0));
                            mv = mv2;
                            args2.push(a2);
                        }
                    }
                }
                check_pairwise_exclusivity(&accesses, loc)?;
                Ok((
                    Expr::new(
                        ExprKind::Recur {
                            label: label.clone(),
                            args: args2,
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv,
                ))
            }

            ExprKind::Perform { eff_ref, args } => {
                let (_, decl) = self.env.lookup_effect(eff_ref).ok_or_else(|| {
                    format!("bedrock [ownership]: {}: unknown effect `{}`", loc, eff_ref.name)
                })?;
                let eparams = decl.params.clone();
                let mut accesses: Vec<(isize, Mode, Place, String)> = Vec::new();
                let mut mv = moved;
                let mut cur_ctx = ctx.clone();
                let mut args2 = Vec::with_capacity(args.len());
                for (idx, (a, p)) in args.iter().zip(eparams.iter()).enumerate() {
                    let i_idx = idx as isize;
                    match p.mode {
                        Mode::Mut => {
                            let pi = self.require_mut_place(a, &cur_ctx, &mv, &a.loc, "perform Mut argument")?;
                            let (a2, mv2) = self.check_expr_borrowed(a, Mode::Mut, &cur_ctx, mv)?;
                            cur_ctx = self.ctx_with_loan(&cur_ctx, Mode::Ref, Some(pi.1.clone()), &a.loc);
                            accesses.push((i_idx, Mode::Mut, pi.1, pi.0));
                            mv = mv2;
                            args2.push(a2);
                        }
                        Mode::Ref => {
                            let pi = self.expr_place(a, &cur_ctx.oenv);
                            let (a2, mv2) = self.check_expr_borrowed(a, Mode::Ref, &cur_ctx, mv)?;
                            if let Some(pinfo) = pi {
                                cur_ctx = self.ctx_with_loan(&cur_ctx, Mode::Ref, Some(pinfo.1.clone()), &a.loc);
                                accesses.push((i_idx, Mode::Ref, pinfo.1, pinfo.0));
                            }
                            mv = mv2;
                            args2.push(a2);
                        }
                        Mode::Owned => {
                            let (a2, mv2) = self.check_expr(a, &cur_ctx, mv)?;
                            mv = mv2;
                            args2.push(a2);
                        }
                    }
                }
                check_pairwise_exclusivity(&accesses, loc)?;
                self.record_abort(Some(eff_ref), &mv);
                Ok((
                    Expr::new(
                        ExprKind::Perform {
                            eff_ref: eff_ref.clone(),
                            args: args2,
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv,
                ))
            }

            ExprKind::Handle { body, clauses } => {
                if matches!(ty, Type::Fn(_, _, _)) {
                    return Err(format!(
                        "bedrock [ownership]: {}: cannot return closure of type `{}` from `handle` (closures are second-class)",
                        loc, ty
                    ));
                }
                // Step 1: check #:call / resumable clauses and build capture loans for body
                let mut call_loans = Vec::new();
                let mut call_checked: HashMap<usize, HandleClause> = HashMap::new();
                let mut abort_edges: HashMap<KRef, HashSet<usize>> = HashMap::new();

                for (cidx, c) in clauses.iter().enumerate() {
                    let (eref_canon, edecl) = self.env.lookup_effect(&c.eff_ref).ok_or_else(|| {
                        format!("bedrock [ownership]: {}: unknown effect `{}`", c.loc, c.eff_ref.name)
                    })?;
                    let ekind = edecl.kind;
                    let eparams = edecl.params.clone();
                    let ename = edecl.name.clone();
                    if matches!(ekind, EffectKind::Call | EffectKind::Resumable) {
                        let bound: HashSet<String> = c.vars.iter().cloned().collect();
                        let (cap_params, ov_caps) = self.analyze_captures(&c.body, &bound, &ctx.oenv);
                        for (cap_ov, cmode) in &ov_caps {
                            if *cmode == Mode::Mut && cap_ov.mode == Mode::Ref {
                                return Err(format!(
                                    "bedrock [ownership]: {}: handler clause for `{}` cannot mutably capture shared Ref `{}`",
                                    c.loc, ename, cap_ov.name
                                ));
                            }
                            if *cmode == Mode::Mut {
                                self.check_mut_binding(
                                    Some(cap_ov),
                                    &cap_ov.place,
                                    &c.loc,
                                    &format!("handler clause for `{}`", ename),
                                )?;
                            }
                            let acc = if *cmode == Mode::Mut { "mut" } else { "read" };
                            self.check_ov_access(cap_ov, acc, ctx, &moved, &c.loc)?;
                            call_loans.push(Loan {
                                id: self.fresh_id(),
                                kind: *cmode,
                                place: cap_ov.place.clone(),
                                loc: c.loc.clone(),
                            });
                        }
                        let mut cctx = ctx.clone();
                        for k in ctx.oenv.keys() {
                            if !bound.contains(k) {
                                cctx.no_move.insert(k.clone());
                            }
                        }
                        for (vn, ep) in c.vars.iter().zip(eparams.iter()) {
                            let ov = self.mk_var(vn, ep.mode, ep.ty.clone(), vec![PlaceSeg::Root(vn.clone())], HashSet::new());
                            cctx.oenv.insert(vn.clone(), ov);
                        }
                        let (cb2, _) = self.check_expr(&c.body, &cctx, moved.clone())?;
                        call_checked.insert(
                            cidx,
                            HandleClause {
                                eff_ref: c.eff_ref.clone(),
                                vars: c.vars.clone(),
                                body: cb2,
                                captures: cap_params,
                                loc: c.loc.clone(),
                            },
                        );
                    } else {
                        abort_edges.insert(eref_canon, moved.clone());
                    }
                }

                // Step 2: check body with call_loans and abort_edges active
                let mut body_ctx = ctx.clone();
                body_ctx.loans.extend(call_loans);
                self.abort_scopes.push(abort_edges);
                let body_res = self.check_expr(body, &body_ctx, moved);
                let popped_edges = self.abort_scopes.pop().unwrap();
                let (b2, mv_body) = body_res?;

                // Step 3: check #:abort clauses
                let mut clauses2 = Vec::with_capacity(clauses.len());
                let mut mv_final = mv_body;
                for (cidx, c) in clauses.iter().enumerate() {
                    if let Some(checked) = call_checked.remove(&cidx) {
                        clauses2.push(checked);
                    } else {
                        let (eref_canon, edecl) = self.env.lookup_effect(&c.eff_ref).unwrap();
                        let eparams = edecl.params.clone();
                        let bound: HashSet<String> = c.vars.iter().cloned().collect();
                        let (cap_params, _) = self.analyze_captures(&c.body, &bound, &ctx.oenv);
                        let mut cctx = ctx.clone();
                        for (vn, ep) in c.vars.iter().zip(eparams.iter()) {
                            let ov = self.mk_var(vn, ep.mode, ep.ty.clone(), vec![PlaceSeg::Root(vn.clone())], HashSet::new());
                            cctx.oenv.insert(vn.clone(), ov);
                        }
                        let edge_mv = popped_edges.get(&eref_canon).cloned().unwrap_or_default();
                        let (cb2, mut mv_c) = self.check_expr(&c.body, &cctx, edge_mv)?;
                        for vn in &c.vars {
                            if let Some(ov) = cctx.oenv.get(vn) {
                                mv_c.remove(&ov.id);
                            }
                        }
                        if *cb2.ty_ref() != Type::Never {
                            mv_final.extend(mv_c);
                        }
                        clauses2.push(HandleClause {
                            eff_ref: c.eff_ref.clone(),
                            vars: c.vars.clone(),
                            body: cb2,
                            captures: cap_params,
                            loc: c.loc.clone(),
                        });
                    }
                }
                Ok((
                    Expr::new(
                        ExprKind::Handle {
                            body: Box::new(b2),
                            clauses: clauses2,
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv_final,
                ))
            }

            ExprKind::Defer { cleanup, body } => {
                if matches!(ty, Type::Fn(_, _, _)) {
                    return Err(format!(
                        "bedrock [ownership]: {}: cannot return closure of type `{}` from `defer` (closures are second-class)",
                        loc, ty
                    ));
                }
                // Track moves on BOTH normal exit and any early return/break/abort inside `body`!
                self.exit_scopes.push(HashSet::new());
                let body_res = self.check_expr(body, ctx, moved);
                let exit_moves = self.exit_scopes.pop().unwrap();
                let (b2, mv1) = body_res?;
                let mut mv_into_cleanup = mv1.clone();
                mv_into_cleanup.extend(exit_moves.iter().copied());
                let (c2, mv2) = self.check_expr(cleanup, ctx, mv_into_cleanup.clone())?;
                // Any resource moved by `cleanup` itself is also moved on outer early exits and abort edges!
                let cleanup_moves: HashSet<usize> = mv2
                    .difference(&mv_into_cleanup)
                    .copied()
                    .collect();
                if !cleanup_moves.is_empty() {
                    self.record_exit(&cleanup_moves);
                    for scope in self.abort_scopes.iter_mut() {
                        for cell in scope.values_mut() {
                            cell.extend(cleanup_moves.iter().copied());
                        }
                    }
                }
                let mv_after = if *b2.ty_ref() == Type::Never {
                    mv2
                } else {
                    let mut m = mv1;
                    m.extend(cleanup_moves.iter().copied());
                    m
                };
                let c3 = self.maybe_wrap_discard(c2);
                Ok((
                    Expr::new(
                        ExprKind::Defer {
                            cleanup: Box::new(c3),
                            body: Box::new(b2),
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv_after,
                ))
            }

            ExprKind::Unsafe(body) => {
                let (b2, mv2) = self.check_expr(body, ctx, moved)?;
                Ok((Expr::new(ExprKind::Unsafe(Box::new(b2)), Some(ty), loc.clone()), mv2))
            }

            ExprKind::WithArena { region, body } => {
                if matches!(ty, Type::Fn(_, _, _)) {
                    return Err(format!(
                        "bedrock [ownership]: {}: cannot return closure of type `{}` from `with-arena` (closures are second-class)",
                        loc, ty
                    ));
                }
                if ty.mentions_region(region) {
                    return Err(format!(
                        "bedrock [ownership]: {}: arena region `{}` escapes `with-arena` in return type `{}`",
                        loc, region, ty
                    ));
                }
                let mut ctx2 = ctx.clone();
                let ov = self.mk_var(
                    region,
                    Mode::Owned,
                    Type::Arena(region.clone()),
                    vec![PlaceSeg::Root(region.clone())],
                    HashSet::new(),
                );
                let reg_id = ov.id;
                ctx2.oenv.insert(region.clone(), ov);
                let (b2, mut mv2) = self.check_expr(body, &ctx2, moved)?;
                mv2.remove(&reg_id);
                Ok((
                    Expr::new(
                        ExprKind::WithArena {
                            region: region.clone(),
                            body: Box::new(b2),
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv2,
                ))
            }

            ExprKind::WithEpoch(body) => {
                if matches!(ty, Type::Fn(_, _, _)) {
                    return Err(format!(
                        "bedrock [ownership]: {}: cannot return closure of type `{}` from `with-epoch` (closures are second-class)",
                        loc, ty
                    ));
                }
                let mut ctx2 = ctx.clone();
                ctx2.in_epoch = true;
                let (b2, mv2) = self.check_expr(body, &ctx2, moved)?;
                Ok((Expr::new(ExprKind::WithEpoch(Box::new(b2)), Some(ty), loc.clone()), mv2))
            }

            ExprKind::ActorSpawn { actor_ref, inits } => {
                let mut mv = moved;
                let mut inits2 = Vec::with_capacity(inits.len());
                for ex in inits {
                    let (ex2, mv2) = self.check_expr(ex, ctx, mv)?;
                    mv = mv2;
                    inits2.push(ex2);
                }
                Ok((
                    Expr::new(
                        ExprKind::ActorSpawn {
                            actor_ref: actor_ref.clone(),
                            inits: inits2,
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv,
                ))
            }

            ExprKind::ActorSend { actor, msg, args } => {
                let (a2, mut mv) = self.check_expr(actor, ctx, moved)?;
                let mut args2 = Vec::with_capacity(args.len());
                for ex in args {
                    let (ex2, mv2) = self.check_expr(ex, ctx, mv)?;
                    mv = mv2;
                    args2.push(ex2);
                }
                Ok((
                    Expr::new(
                        ExprKind::ActorSend {
                            actor: Box::new(a2),
                            msg: msg.clone(),
                            args: args2,
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv,
                ))
            }

            ExprKind::ActorAsk { actor, msg, args } => {
                let (a2, mut mv) = self.check_expr(actor, ctx, moved)?;
                let mut args2 = Vec::with_capacity(args.len());
                for ex in args {
                    let (ex2, mv2) = self.check_expr(ex, ctx, mv)?;
                    mv = mv2;
                    args2.push(ex2);
                }
                // actor-ask! performs Suspend, which can unwind through enclosing handles/defers
                self.record_abort(None, &mv);
                Ok((
                    Expr::new(
                        ExprKind::ActorAsk {
                            actor: Box::new(a2),
                            msg: msg.clone(),
                            args: args2,
                        },
                        Some(ty),
                        loc.clone(),
                    ),
                    mv,
                ))
            }
        }
    }

    fn check_lambda_with_caps(
        &mut self,
        lam: &Expr,
        ctx: &OwnCtx,
        moved: HashSet<usize>,
    ) -> Result<(Expr, HashSet<usize>, Vec<KParam>, Vec<(OwnVar, Mode)>), String> {
        let ExprKind::Lambda { params, body, .. } = &lam.kind else {
            unreachable!();
        };
        let bound: HashSet<String> = params.iter().map(|p| p.name.clone()).collect();
        let (cap_params, ov_caps) = self.analyze_captures(body, &bound, &ctx.oenv);
        let mut lctx = ctx.clone();
        for k in ctx.oenv.keys() {
            if !bound.contains(k) {
                lctx.no_move.insert(k.clone());
            }
        }
        for p in params {
            let ov = self.mk_var(&p.name, p.mode, p.ty.clone(), vec![PlaceSeg::Root(p.name.clone())], HashSet::new());
            lctx.oenv.insert(p.name.clone(), ov);
        }
        let (b2, _) = self.check_expr(body, &lctx, moved.clone())?;
        Ok((
            Expr::new(
                ExprKind::Lambda {
                    params: params.clone(),
                    body: Box::new(b2),
                    captures: cap_params.clone(),
                },
                lam.ty.clone(),
                lam.loc.clone(),
            ),
            moved,
            cap_params,
            ov_caps,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn check_prim_ownership(
        &mut self,
        op: &str,
        type_arg: &Option<Type>,
        order: &Option<String>,
        args: &[Expr],
        ty: &Type,
        ctx: &OwnCtx,
        moved: HashSet<usize>,
        loc: &Loc,
    ) -> Result<(Expr, HashSet<usize>), String> {
        let mk = |args2: Vec<Expr>| {
            Expr::new(
                ExprKind::Prim {
                    op: op.to_string(),
                    type_arg: type_arg.clone(),
                    order: order.clone(),
                    args: args2,
                },
                Some(ty.clone()),
                loc.clone(),
            )
        };
        match op {
            "load-le" | "load-be" | "simd-load" | "prefetch" | "prefetch-write" => {
                let bp = self.expr_place(&args[0], &ctx.oenv).map(|p| p.1);
                let (b2, mv1) = self.check_expr_borrowed(&args[0], Mode::Ref, ctx, moved)?;
                let ctx1 = self.ctx_with_loan(ctx, Mode::Ref, bp, loc);
                let (o2, mv2) = self.check_expr(&args[1], &ctx1, mv1)?;
                Ok((mk(vec![b2, o2]), mv2))
            }
            "store-le!" | "store-be!" | "simd-store!" => {
                let bp = self.require_mut_place(&args[0], ctx, &moved, loc, op)?;
                let (b2, mv1) = self.check_expr_borrowed(&args[0], Mode::Mut, ctx, moved)?;
                let ctx1 = self.ctx_with_loan(ctx, Mode::Ref, Some(bp.1), loc);
                let (o2, mv2) = self.check_expr(&args[1], &ctx1, mv1)?;
                let (v2, mv3) = self.check_expr(&args[2], &ctx1, mv2)?;
                Ok((mk(vec![b2, o2, v2]), mv3))
            }
            "slice-copy!" | "slice-equal?" | "slice-compare" => {
                let is_write = op == "slice-copy!";
                let dp = if is_write {
                    Some(self.require_mut_place(&args[0], ctx, &moved, loc, op)?)
                } else {
                    self.expr_place(&args[0], &ctx.oenv)
                };
                if is_write {
                    if let Some(elem) = type_arg {
                        if self.is_resource(elem) {
                            return Err(format!(
                                "bedrock [ownership]: {}: `slice-copy!` cannot copy elements of resource type `{}` (it would duplicate ownership)",
                                loc, elem
                            ));
                        }
                    }
                }
                let m0 = if is_write { Mode::Mut } else { Mode::Ref };
                let (d2, mv1) = self.check_expr_borrowed(&args[0], m0, ctx, moved)?;
                let ctx1 = self.ctx_with_loan(ctx, Mode::Ref, dp.as_ref().map(|p| p.1.clone()), loc);
                let (do2, mv2) = self.check_expr(&args[1], &ctx1, mv1)?;
                let sp = self.expr_place(&args[2], &ctx.oenv);
                let (s2, mv3) = self.check_expr_borrowed(&args[2], Mode::Ref, &ctx1, mv2)?;
                let ctx2 = self.ctx_with_loan(&ctx1, Mode::Ref, sp.as_ref().map(|p| p.1.clone()), loc);
                let (so2, mv4) = self.check_expr(&args[3], &ctx2, mv3)?;
                let (c2, mv5) = self.check_expr(&args[4], &ctx2, mv4)?;
                if is_write {
                    if let (Some(dp), Some(sp)) = (dp, sp) {
                        check_pairwise_exclusivity(
                            &[(0, Mode::Mut, dp.1, dp.0), (2, Mode::Ref, sp.1, sp.0)],
                            loc,
                        )?;
                    }
                }
                Ok((mk(vec![d2, do2, s2, so2, c2]), mv5))
            }
            "slice-move!" | "slice-fill!" => {
                let bp = self.require_mut_place(&args[0], ctx, &moved, loc, op)?;
                if op == "slice-move!" {
                    if let Some(elem) = type_arg {
                        if self.is_resource(elem) {
                            return Err(format!(
                                "bedrock [ownership]: {}: `slice-move!` cannot move elements of resource type `{}`",
                                loc, elem
                            ));
                        }
                    }
                }
                let (b2, mut mv) = self.check_expr_borrowed(&args[0], Mode::Mut, ctx, moved)?;
                let ctx1 = self.ctx_with_loan(ctx, Mode::Ref, Some(bp.1), loc);
                let mut out = vec![b2];
                for a in &args[1..] {
                    let (a2, mv2) = self.check_expr(a, &ctx1, mv)?;
                    mv = mv2;
                    out.push(a2);
                }
                Ok((mk(out), mv))
            }
            "deref" => {
                if self.is_resource(ty) {
                    return Err(format!(
                        "bedrock [ownership]: {}: cannot `deref` non-copyable resource type `{}`",
                        loc, ty
                    ));
                }
                let (t2, mv1) = self.check_expr_borrowed(&args[0], Mode::Ref, ctx, moved)?;
                Ok((mk(vec![t2]), mv1))
            }
            "box-deref" | "shared-deref" | "in-deref" => {
                if self.is_resource(ty) {
                    return Err(format!(
                        "bedrock [ownership]: {}: cannot move non-copyable resource type `{}` out of `{}` (borrow it or use `box-unbox`)",
                        loc, ty, op
                    ));
                }
                let (t2, mv1) = self.check_expr_borrowed(&args[0], Mode::Ref, ctx, moved)?;
                Ok((mk(vec![t2]), mv1))
            }
            "mut-set!" => {
                self.require_mut_place(&args[0], ctx, &moved, loc, "set!/mut-set!")?;
                let (t2, mv1) = self.check_expr_borrowed(&args[0], Mode::Mut, ctx, moved)?;
                let (v2, mv2) = self.check_expr(&args[1], ctx, mv1.clone())?;
                if mv1 != mv2 {
                    self.require_mut_place(&args[0], ctx, &mv2, loc, "set!/mut-set!")?;
                }
                Ok((mk(vec![t2, v2]), mv2))
            }
            "maybe-uninit-write!" => {
                let bp = self.require_mut_place(&args[0], ctx, &moved, loc, "maybe-uninit-write!")?;
                let (s2, mv1) = self.check_expr_borrowed(&args[0], Mode::Mut, ctx, moved)?;
                let ctx1 = self.ctx_with_loan(ctx, Mode::Ref, Some(bp.1), loc);
                let (v2, mv2) = self.check_expr(&args[1], &ctx1, mv1.clone())?;
                if mv1 != mv2 {
                    self.require_mut_place(&args[0], ctx, &mv2, loc, "maybe-uninit-write!")?;
                }
                Ok((mk(vec![s2, v2]), mv2))
            }
            "maybe-uninit-take!" | "maybe-uninit-drop-in-place!" => {
                self.require_mut_place(&args[0], ctx, &moved, loc, op)?;
                let (s2, mv1) = self.check_expr_borrowed(&args[0], Mode::Mut, ctx, moved)?;
                Ok((mk(vec![s2]), mv1))
            }
            "swap!" => {
                let p1 = self.require_mut_place(&args[0], ctx, &moved, loc, "swap!")?;
                let p2 = self.require_mut_place(&args[1], ctx, &moved, loc, "swap!")?;
                if places_overlap(&p1.1, &p2.1) {
                    return Err(format!(
                        "bedrock [ownership]: {}: `swap!` requires two disjoint mutable places (overlapping `{}` and `{}`)",
                        loc, p1.0, p2.0
                    ));
                }
                let (a1, mv1) = self.check_expr_borrowed(&args[0], Mode::Mut, ctx, moved)?;
                let (a2, mv2) = self.check_expr_borrowed(&args[1], Mode::Mut, ctx, mv1)?;
                Ok((mk(vec![a1, a2]), mv2))
            }
            "epoch-load" => {
                if !ctx.in_epoch {
                    return Err(format!(
                        "bedrock [ownership]: {}: epoch-load may only be called inside (with-epoch ...)",
                        loc
                    ));
                }
                Err(format!(
                    "bedrock [ownership]: {}: epoch-load returns a borrowed epoch-pinned (Shared T); use (retain (epoch-load ...)) or bind in `let`",
                    loc
                ))
            }
            "shared-clone" | "shared-ref-count" | "retain" | "slice-as-ptr" | "ref-as-ptr"
            | "mut-from-ref" | "atomic-load" | "atomic-store!" | "atomic-fetch-add!"
            | "atomic-fetch-sub!" | "atomic-fetch-or!" | "atomic-fetch-and!"
            | "atomic-fetch-xor!" | "atomic-swap!" | "atomic-cas!" | "atomic-ptr-load"
            | "atomic-ptr-store!"
            | "atomic-ptr-swap!" | "atomic-shared-swap!" | "arena-alloc" | "arena-alloc-slice" => {
                if op == "arena-alloc-slice" && args.len() >= 3 && self.is_resource(args[2].ty_ref()) {
                    return Err(format!(
                        "bedrock [ownership]: {}: cannot allocate slice of non-copyable resource type `{}` in arena-alloc-slice",
                        loc,
                        args[2].ty_ref()
                    ));
                }
                let p0 = self.expr_place(&args[0], &ctx.oenv).map(|p| p.1);
                let (a0, mut mv) = self.check_expr_borrowed(&args[0], Mode::Ref, ctx, moved)?;
                let ctx1 = self.ctx_with_loan(ctx, Mode::Ref, p0, loc);
                let mut out = vec![a0];
                for a in &args[1..] {
                    let (a2, mv2) = self.check_expr(a, &ctx1, mv)?;
                    mv = mv2;
                    out.push(a2);
                }
                Ok((mk(out), mv))
            }
            "atomic-ptr-cas!" => {
                let ap = self.expr_place(&args[0], &ctx.oenv).map(|p| p.1);
                let (a0, mv1) = self.check_expr_borrowed(&args[0], Mode::Ref, ctx, moved)?;
                let ctx1 = self.ctx_with_loan(ctx, Mode::Ref, ap, loc);
                let ep = self.expr_place(&args[1], &ctx.oenv).map(|p| p.1);
                let (e1, mv2) = self.check_expr_borrowed(&args[1], Mode::Ref, &ctx1, mv1)?;
                let ctx2 = self.ctx_with_loan(&ctx1, Mode::Ref, ep, loc);
                let (d2, mv3) = self.check_expr(&args[2], &ctx2, mv2)?;
                Ok((mk(vec![a0, e1, d2]), mv3))
            }
            "mut-as-ptr" => {
                let ap = self.require_mut_place(&args[0], ctx, &moved, loc, "mut-as-ptr")?;
                let (a0, mut mv) = self.check_expr_borrowed(&args[0], Mode::Mut, ctx, moved)?;
                let ctx1 = self.ctx_with_loan(ctx, Mode::Ref, Some(ap.1), loc);
                let mut out = vec![a0];
                for a in &args[1..] {
                    let (a2, mv2) = self.check_expr(a, &ctx1, mv)?;
                    mv = mv2;
                    out.push(a2);
                }
                Ok((mk(out), mv))
            }
            _ => {
                let mut mv = moved;
                let mut out = Vec::with_capacity(args.len());
                for a in args {
                    let (a2, mv2) = self.check_expr(a, ctx, mv)?;
                    mv = mv2;
                    out.push(a2);
                }
                Ok((mk(out), mv))
            }
        }
    }
}

fn check_pairwise_exclusivity(accesses: &[(isize, Mode, Place, String)], loc: &Loc) -> Result<(), String> {
    for (idx1, m1, p1, n1) in accesses {
        for (idx2, m2, p2, n2) in accesses {
            if idx1 < idx2 && (*m1 == Mode::Mut || *m2 == Mode::Mut) && places_overlap(p1, p2) {
                let who1 = if *idx1 < 0 {
                    "callee closure capture".to_string()
                } else {
                    format!("argument {}", idx1 + 1)
                };
                let who2 = if *idx2 < 0 {
                    "callee closure capture".to_string()
                } else {
                    format!("argument {}", idx2 + 1)
                };
                return Err(format!(
                    "bedrock [ownership]: {}: overlapping borrow at call site: {} (`{}`, {:?}) conflicts with {} (`{}`, {:?})",
                    loc, who1, n1, m1, who2, n2, m2
                ));
            }
        }
    }
    Ok(())
}

/// Pass 2 entrypoint: check ownership/borrowing and insert deterministic drop plans.
pub fn check_ownership_module(m: &ParsedModule, env: &CheckEnv) -> Result<ParsedModule, String> {
    let mut out = m.clone();
    out.fns.clear();
    out.exports_c.clear();
    out.actors.clear();
    out.tests.clear();

    for f in &m.fns {
        let mut chk = OwnChecker::new(env);
        let mut oenv = HashMap::new();
        for p in &f.params {
            let ov = chk.mk_var(&p.name, p.mode, p.ty.clone(), vec![PlaceSeg::Root(p.name.clone())], HashSet::new());
            if p.mode == Mode::Ref {
                chk.fn_ref_param_ids.insert(ov.id);
            }
            oenv.insert(p.name.clone(), ov);
            if p.mode != Mode::Owned {
                chk.borrow_param_roots.insert(p.name.clone());
            }
        }
        let ctx = OwnCtx {
            oenv,
            loans: Vec::new(),
            no_move: HashSet::new(),
            in_epoch: false,
        };
        let (body2, _) = chk.check_expr(&f.body, &ctx, HashSet::new())?;
        let mut f2 = f.clone();
        f2.body = body2;
        out.fns.push(f2);
    }

    for ex in &m.exports_c {
        let mut chk = OwnChecker::new(env);
        let mut oenv = HashMap::new();
        for p in &ex.params {
            let ov = chk.mk_var(&p.name, p.mode, p.ty.clone(), vec![PlaceSeg::Root(p.name.clone())], HashSet::new());
            if p.mode == Mode::Ref {
                chk.fn_ref_param_ids.insert(ov.id);
            }
            oenv.insert(p.name.clone(), ov);
        }
        let ctx = OwnCtx {
            oenv,
            loans: Vec::new(),
            no_move: HashSet::new(),
            in_epoch: false,
        };
        let (body2, _) = chk.check_expr(&ex.body, &ctx, HashSet::new())?;
        let mut ex2 = ex.clone();
        ex2.body = body2;
        out.exports_c.push(ex2);
    }

    for t in &m.tests {
        let mut chk = OwnChecker::new(env);
        let ctx = OwnCtx {
            oenv: HashMap::new(),
            loans: Vec::new(),
            no_move: HashSet::new(),
            in_epoch: false,
        };
        let (body2, _) = chk.check_expr(&t.body, &ctx, HashSet::new())?;
        let mut t2 = t.clone();
        t2.body = body2;
        out.tests.push(t2);
    }

    for a in &m.actors {
        let actor_ref = KRef::qualified(&env.mod_path, &a.name);
        let mut handlers2 = Vec::with_capacity(a.handlers.len());
        for h in &a.handlers {
            let mut chk = OwnChecker::new(env);
            for p in &h.params {
                if p.mode != Mode::Owned {
                    return Err(format!(
                        "bedrock [ownership]: {}: actor `{}` message `{}` parameter `{}` cannot be a borrow ({:?})",
                        h.loc, a.name, h.msg_name, p.name, p.mode
                    ));
                }
                if !chk.is_sendable(&p.ty) {
                    return Err(format!(
                        "bedrock [ownership]: {}: actor `{}` message `{}` parameter `{}` of type `{}` is not sendable",
                        h.loc, a.name, h.msg_name, p.name, p.ty
                    ));
                }
            }
            if !chk.is_sendable(&h.ret_ty) {
                return Err(format!(
                    "bedrock [ownership]: {}: actor `{}` message `{}` return type `{}` is not sendable",
                    h.loc, a.name, h.msg_name, h.ret_ty
                ));
            }
            let mut oenv = HashMap::new();
            let self_ov = chk.mk_var("self", Mode::Mut, Type::Actor(actor_ref.clone()), vec![PlaceSeg::Root("self".into())], HashSet::new());
            oenv.insert("self".into(), self_ov);
            for fld in &a.fields {
                let fov = chk.mk_var(
                    &fld.name,
                    Mode::Mut,
                    fld.ty.clone(),
                    vec![PlaceSeg::Root("self".into()), PlaceSeg::Field(fld.name.clone())],
                    HashSet::new(),
                );
                oenv.insert(fld.name.clone(), fov);
            }
            for p in &h.params {
                let ov = chk.mk_var(&p.name, p.mode, p.ty.clone(), vec![PlaceSeg::Root(p.name.clone())], HashSet::new());
                oenv.insert(p.name.clone(), ov);
            }
            let ctx = OwnCtx {
                oenv,
                loans: Vec::new(),
                no_move: HashSet::new(),
                in_epoch: false,
            };
            let (hb2, _) = chk.check_expr(&h.body, &ctx, HashSet::new())?;
            let mut h2 = h.clone();
            h2.body = hb2;
            handlers2.push(h2);
        }
        let mut a2 = a.clone();
        a2.handlers = handlers2;
        out.actors.push(a2);
    }

    Ok(out)
}
