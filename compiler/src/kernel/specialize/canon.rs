//! Canonical text of lifted closures and handlers.
//!
//! Two callables with the same text do the same, so the specializer keeps one of them, and its
//! name is a hash of the text. Variables and labels are numbered by where they are bound: their
//! names carry no meaning, and some come from the function the callable was lifted out of.

use std::fmt::Write;

use super::{ref_sort_key, resolve_ref_key, Specializer};
use crate::kernel::ast::*;
use crate::kernel::persist::ScopeMap;
use crate::sha256::sha256_hex;

struct Canon<'s, 'a> {
    sp: &'s Specializer<'a>,
    cur_mod: &'s str,
    next_id: usize,
    /// Enclosing loops and view joins, outermost first.
    labels: Vec<Option<String>>,
    out: String,
}

/// `write!` to the output, which cannot fail.
macro_rules! put {
    ($canon:expr, $($arg:tt)*) => {
        write!($canon.out, $($arg)*).expect("writing to a string")
    };
}

impl Specializer<'_> {
    pub(super) fn canonical_callable(
        &self,
        params: &[KParam],
        ret: &Type,
        body: &Expr,
        cur_mod: &str,
    ) -> String {
        let mut c = Canon {
            sp: self,
            cur_mod,
            next_id: 0,
            labels: Vec::new(),
            out: String::new(),
        };
        let mut env = ScopeMap::new();
        for p in params {
            c.bind(&mut env, &p.name);
        }
        c.out.push('(');
        for p in params {
            put!(c, "{:?}:", p.mode);
            c.ty(&p.ty);
            c.out.push(',');
        }
        c.out.push_str(")->");
        c.ty(ret);
        c.out.push(':');
        c.expr(body, &env);
        c.out
    }
}

impl Canon<'_, '_> {
    fn bind(&mut self, env: &mut ScopeMap<usize>, name: &str) {
        env.insert(name.to_string(), self.next_id);
        self.next_id += 1;
    }

    /// Where a jump goes: how many enclosing loops and joins are around its target. A jump
    /// without a label goes to the innermost loop.
    fn label(&mut self, label: &Option<String>) {
        if label.is_some() {
            match self.labels.iter().rposition(|l| l == label) {
                Some(depth) => put!(self, "@{}", depth),
                None => put!(self, "@{:?}", label),
            }
        }
        self.out.push(';');
    }

    fn ix(&mut self, ix: &Ix, env: &ScopeMap<usize>) {
        match ix {
            Ix::Lit(v, w) => put!(self, "L({},{})", v, w),
            Ix::Var(n, w, s) => {
                if let Some(id) = env.get(n) {
                    put!(self, "V(v{},{},{})", id, w, s);
                } else {
                    put!(self, "V(f({}),{},{})", n, w, s);
                }
            }
            Ix::Field(f) => {
                if let Some(id) = env.get(&f.root) {
                    put!(self, "F(v{}", id);
                } else {
                    put!(self, "F(f({})", f.root);
                }
                for seg in &f.fields {
                    put!(self, ".{}", seg);
                }
                put!(self, ",{},{})", f.width, f.signed);
            }
            Ix::BinOp(op, l, r, w) => {
                put!(self, "B({:?},{},", op, w);
                self.ix(l, env);
                self.out.push(',');
                self.ix(r, env);
                self.out.push(')');
            }
            Ix::UnOp(op, a, w) => {
                put!(self, "U({:?},{},", op, w);
                self.ix(a, env);
                self.out.push(')');
            }
            Ix::Cast(op, a, fw, tw) => {
                put!(self, "C({:?},{},{},", op, fw, tw);
                self.ix(a, env);
                self.out.push(')');
            }
            Ix::SizeOf(t) => {
                self.out.push_str("Sz(");
                self.ty(t);
                self.out.push(')');
            }
        }
    }

    fn ip(&mut self, ip: &Ip, env: &ScopeMap<usize>) {
        match ip {
            Ip::Bool(b) => put!(self, "B({})", b),
            Ip::Cmp(op, l, r, s) => {
                put!(self, "Cmp({:?},{},", op, s);
                self.ix(l, env);
                self.out.push(',');
                self.ix(r, env);
                self.out.push(')');
            }
            Ip::And(ps) => {
                self.out.push_str("And(");
                for p in ps {
                    self.ip(p, env);
                    self.out.push(',');
                }
                self.out.push(')');
            }
            Ip::Or(ps) => {
                self.out.push_str("Or(");
                for p in ps {
                    self.ip(p, env);
                    self.out.push(',');
                }
                self.out.push(')');
            }
            Ip::Not(p) => {
                self.out.push_str("Not(");
                self.ip(p, env);
                self.out.push(')');
            }
            Ip::NoOvf(op, l, r, w, s) => {
                put!(self, "NoOvf({:?},{},{},", op, w, s);
                self.ix(l, env);
                self.out.push(',');
                self.ix(r, env);
                self.out.push(')');
            }
        }
    }

    fn drops(&mut self, drops: &[KDrop], env: &ScopeMap<usize>) {
        self.out.push_str(";d[");
        for d in drops {
            if let Some(id) = env.get(&d.var_name) {
                put!(self, "v{}:", id);
            } else {
                put!(self, "f({}):", d.var_name);
            }
            self.ty(&d.ty);
            self.out.push(',');
        }
        self.out.push(']');
    }

    fn ty(&mut self, ty: &Type) {
        match ty {
            Type::Int(w, s) => put!(self, "{}{}", if *s { "i" } else { "u" }, w),
            Type::Bool => self.out.push_str("bool"),
            Type::F64 => self.out.push_str("f64"),
            Type::Unit => self.out.push_str("Unit"),
            Type::Never => self.out.push_str("Never"),
            Type::Var(v) => put!(self, "V({})", v),
            Type::AtomicU64 => self.out.push_str("Au64"),
            Type::Array(e, n) => {
                self.out.push_str("Arr(");
                self.ty(e);
                put!(self, ",{})", n);
            }
            Type::Simd(e, l) => {
                self.out.push_str("Simd(");
                self.ty(e);
                put!(self, ",{})", l);
            }
            Type::Slice(e, len) => {
                self.out.push_str("Sl(");
                self.ty(e);
                if self.sp.checked {
                    put!(self, ",{}", len);
                }
                self.out.push(')');
            }
            Type::Struct(r, args) => {
                let k = resolve_ref_key(
                    r,
                    Some(self.cur_mod),
                    &self.sp.struct_by_ref,
                    &self.sp.struct_by_name,
                );
                put!(self, "S({}", ref_sort_key(&k));
                for a in args {
                    self.out.push(',');
                    self.ty(a);
                }
                self.out.push(')');
            }
            Type::Union(r, args) => {
                let k = resolve_ref_key(
                    r,
                    Some(self.cur_mod),
                    &self.sp.union_by_ref,
                    &self.sp.union_by_name,
                );
                put!(self, "U({}", ref_sort_key(&k));
                for a in args {
                    self.out.push(',');
                    self.ty(a);
                }
                self.out.push(')');
            }
            Type::Ptr(e) => {
                self.out.push_str("P(");
                self.ty(e);
                self.out.push(')');
            }
            Type::Box(e) => {
                self.out.push_str("B(");
                self.ty(e);
                self.out.push(')');
            }
            Type::Shared(e) => {
                self.out.push_str("Sh(");
                self.ty(e);
                self.out.push(')');
            }
            Type::Arena(_) => self.out.push_str("Ar"),
            Type::In(_, e) => {
                self.out.push_str("In(");
                self.ty(e);
                self.out.push(')');
            }
            Type::AtomicPtr(e) => {
                self.out.push_str("Ap(");
                self.ty(e);
                self.out.push(')');
            }
            Type::MaybeUninit(e) => {
                self.out.push_str("Mu(");
                self.ty(e);
                self.out.push(')');
            }
            Type::Actor(r) => {
                let k = resolve_ref_key(
                    r,
                    Some(self.cur_mod),
                    &self.sp.actor_by_ref,
                    &self.sp.actor_by_name,
                );
                put!(self, "Ac({})", ref_sort_key(&k));
            }
            Type::Ref(e) => {
                self.out.push_str("Rf(");
                self.ty(e);
                self.out.push(')');
            }
            Type::Mut(e) => {
                self.out.push_str("Mt(");
                self.ty(e);
                self.out.push(')');
            }
            Type::Fn(ps, r, qual) => {
                self.out.push_str("Fn");
                if qual.no_suspend {
                    self.out.push_str("NS");
                }
                if qual.send {
                    self.out.push_str("S");
                }
                if qual.static_cap {
                    self.out.push_str("St");
                }
                self.out.push('(');
                for p in ps {
                    put!(self, "{:?}:", p.mode);
                    self.ty(&p.ty);
                    self.out.push(',');
                }
                self.out.push_str("->");
                self.ty(r);
                self.out.push(')');
            }
            Type::CFn(ps, r) => {
                self.out.push_str("CFn(");
                for p in ps {
                    self.ty(p);
                    self.out.push(',');
                }
                self.out.push_str("->");
                self.ty(r);
                self.out.push(')');
            }
        }
    }

    fn expr(&mut self, e: &Expr, env: &ScopeMap<usize>) {
        match &e.kind {
            ExprKind::Var { name, top_ref } => {
                if let Some(r) = top_ref {
                    put!(self, "C({})", ref_sort_key(r));
                } else if let Some(id) = env.get(name) {
                    put!(self, "v{}", id);
                } else {
                    put!(self, "f({})", name);
                }
            }
            ExprKind::Int(v) => put!(self, "i({})", v),
            ExprKind::Float(v) => put!(self, "f({:x})", v.to_bits()),
            ExprKind::Bool(v) => self.out.push_str(if *v { "T" } else { "F" }),
            ExprKind::Unit => self.out.push_str("()"),
            ExprKind::Let {
                bindings,
                kind,
                body,
                drops,
            } => {
                put!(self, "L({:?}[", kind);
                let mut e2 = env.clone();
                if matches!(kind, LetKind::Sequential | LetKind::Var) {
                    for b in bindings {
                        put!(self, "{:?}:", b.mode);
                        self.expr(&b.init, &e2);
                        self.out.push(',');
                        self.bind(&mut e2, &b.name);
                    }
                } else {
                    for b in bindings {
                        put!(self, "{:?}:", b.mode);
                        self.expr(&b.init, env);
                        self.out.push(',');
                    }
                    for b in bindings {
                        self.bind(&mut e2, &b.name);
                    }
                }
                self.out.push_str("];");
                self.expr(body, &e2);
                self.drops(drops, &e2);
                self.out.push(')');
            }
            ExprKind::If {
                cond,
                then_br,
                else_br,
            } => {
                self.out.push_str("If(");
                self.expr(cond, env);
                self.out.push(',');
                self.expr(then_br, env);
                self.out.push(',');
                self.expr(else_br, env);
                self.out.push(')');
            }
            ExprKind::Begin(es) => {
                self.out.push_str("Bg(");
                for x in es {
                    self.expr(x, env);
                    self.out.push(';');
                }
                self.out.push(')');
            }
            ExprKind::Call { callee, args, .. } => {
                match callee {
                    Callee::Local(n) => put!(self, "Cl({};", n),
                    Callee::TopLevel(r) => put!(self, "Ct({};", ref_sort_key(r)),
                }
                for a in args {
                    self.expr(a, env);
                    self.out.push(',');
                }
                self.out.push(')');
            }
            ExprKind::TailCall { callee, args, .. } => {
                put!(self, "Tc({};", ref_sort_key(callee));
                for a in args {
                    self.expr(a, env);
                    self.out.push(',');
                }
                self.out.push(')');
            }
            ExprKind::Dispatch {
                table,
                index,
                args,
                tail,
            } => {
                put!(self, "Dp({},{};", ref_sort_key(table), tail);
                self.expr(index, env);
                self.out.push(';');
                for a in args {
                    self.expr(a, env);
                    self.out.push(',');
                }
                self.out.push(')');
            }
            ExprKind::Prim {
                op,
                type_arg,
                order,
                args,
            } => {
                put!(self, "Pr({},{:?},", op, order);
                if let Some(t) = type_arg {
                    self.ty(t);
                }
                self.out.push(';');
                for a in args {
                    self.expr(a, env);
                    self.out.push(',');
                }
                self.out.push(')');
            }
            ExprKind::StructMake {
                struct_ref,
                type_args,
                field_exprs,
                union_field,
            } => {
                put!(self, "Sm({}[", ref_sort_key(struct_ref));
                for t in type_args {
                    self.ty(t);
                    self.out.push(',');
                }
                if let Some(uf) = union_field {
                    put!(self, "]#{};", uf);
                } else {
                    self.out.push_str("];");
                }
                for f in field_exprs {
                    self.expr(f, env);
                    self.out.push(',');
                }
                self.out.push(')');
            }
            ExprKind::DestructStruct {
                struct_ref,
                type_args,
                fields,
                target,
                body,
                drops,
                ..
            } => {
                put!(self, "Ds({}[", ref_sort_key(struct_ref));
                for t in type_args {
                    self.ty(t);
                    self.out.push(',');
                }
                self.out.push_str("];");
                self.expr(target, env);
                self.out.push(';');
                let mut e2 = env.clone();
                for f in fields {
                    self.bind(&mut e2, f);
                }
                self.expr(body, &e2);
                self.drops(drops, &e2);
                self.out.push(')');
            }
            ExprKind::Field { target, field_name } => {
                self.out.push_str("Fd(");
                self.expr(target, env);
                put!(self, ".{})", field_name);
            }
            ExprKind::SetField {
                target,
                field_name,
                val,
                return_old,
            } => {
                self.out.push_str("Sf(");
                self.expr(target, env);
                put!(self, ".{},", field_name);
                self.expr(val, env);
                put!(self, ",{})", return_old);
            }
            ExprKind::ArrayMake(es) => {
                self.out.push_str("Am(");
                for x in es {
                    self.expr(x, env);
                    self.out.push(',');
                }
                self.out.push(')');
            }
            ExprKind::ArrayRepeat { val, count } => {
                self.out.push_str("Ar(");
                self.expr(val, env);
                put!(self, ",{})", count);
            }
            ExprKind::ArrayRef { target, index } => {
                self.out.push_str("Ai(");
                self.expr(target, env);
                self.out.push(',');
                self.expr(index, env);
                self.out.push(')');
            }
            ExprKind::ArraySet { target, index, val } => {
                self.out.push_str("As(");
                self.expr(target, env);
                self.out.push(',');
                self.expr(index, env);
                self.out.push(',');
                self.expr(val, env);
                self.out.push(')');
            }
            ExprKind::SliceRef { target, index } => {
                self.out.push_str("Si(");
                self.expr(target, env);
                self.out.push(',');
                self.expr(index, env);
                self.out.push(')');
            }
            ExprKind::SliceSet { target, index, val } => {
                self.out.push_str("Ss(");
                self.expr(target, env);
                self.out.push(',');
                self.expr(index, env);
                self.out.push(',');
                self.expr(val, env);
                self.out.push(')');
            }
            ExprKind::UnionMake {
                union_ref,
                type_args,
                tag,
                field_exprs,
            } => {
                put!(self, "Um({}::{}[", ref_sort_key(union_ref), tag);
                for t in type_args {
                    self.ty(t);
                    self.out.push(',');
                }
                self.out.push_str("];");
                for f in field_exprs {
                    self.expr(f, env);
                    self.out.push(',');
                }
                self.out.push(')');
            }
            ExprKind::Match {
                target,
                target_mode,
                arms,
            } => {
                put!(self, "M({:?};", target_mode);
                self.expr(target, env);
                for arm in arms {
                    let mut e2 = env.clone();
                    for v in &arm.vars {
                        self.bind(&mut e2, &v);
                    }
                    put!(self, "|{:?}[", arm.tag);
                    for m in &arm.var_modes {
                        put!(self, "{:?},", m);
                    }
                    self.out.push_str("][");
                    for vt in &arm.var_types {
                        self.ty(vt);
                        self.out.push(',');
                    }
                    self.out.push_str("]:");
                    self.expr(&arm.body, &e2);
                    self.drops(&arm.drops, &e2);
                }
                self.out.push(')');
            }
            ExprKind::Switch {
                target,
                arms,
                default,
            } => {
                self.out.push_str("SW(");
                self.expr(target, env);
                for arm in arms {
                    self.out.push('|');
                    for k in &arm.keys {
                        match k {
                            SwitchKey::Lit(v) => put!(self, "{},", v),
                            SwitchKey::Const(r) => put!(self, "{},", r.name),
                        }
                    }
                    self.out.push(':');
                    self.expr(&arm.body, env);
                }
                self.out.push_str("|_:");
                self.expr(default, env);
                self.out.push(')');
            }
            ExprKind::LetView {
                is_mut,
                names,
                view,
                body,
            } => {
                put!(self, "Lv({},{};", is_mut, names.len());
                match view {
                    ViewExpr::Field(t, f) => {
                        put!(self, "F.{}:", f);
                        self.expr(t, env);
                    }
                    ViewExpr::SliceAt(t, i) => {
                        self.out.push_str("SA:");
                        self.expr(t, env);
                        self.out.push(',');
                        self.expr(i, env);
                    }
                    ViewExpr::SubSlice(t, s, l) => {
                        self.out.push_str("SS:");
                        self.expr(t, env);
                        self.out.push(',');
                        self.expr(s, env);
                        self.out.push(',');
                        self.expr(l, env);
                    }
                    ViewExpr::SplitAt(t, k) => {
                        self.out.push_str("SP:");
                        self.expr(t, env);
                        self.out.push(',');
                        self.expr(k, env);
                    }
                    ViewExpr::ArraySlice(t) => {
                        self.out.push_str("AS:");
                        self.expr(t, env);
                    }
                    ViewExpr::BoxDeref(t) => {
                        self.out.push_str("BD:");
                        self.expr(t, env);
                    }
                    ViewExpr::SharedDeref(t) => {
                        self.out.push_str("SD:");
                        self.expr(t, env);
                    }
                    ViewExpr::InDeref(t) => {
                        self.out.push_str("ID:");
                        self.expr(t, env);
                    }
                    ViewExpr::MaybeUninitDeref(t) => {
                        self.out.push_str("MD:");
                        self.expr(t, env);
                    }
                    ViewExpr::StaticRef(r) => {
                        self.out.push_str("SR:");
                        self.out.push_str(r.mod_path.as_deref().unwrap_or(""));
                        self.out.push(':');
                        self.out.push_str(&r.name);
                    }
                    ViewExpr::SliceLit(bs) => {
                        self.out.push_str("SL:");
                        self.out.push_str(&sha256_hex(bs));
                    }
                    ViewExpr::Alias(t) => {
                        self.out.push_str("AL:");
                        self.expr(t, env);
                    }
                }
                let mut e2 = env.clone();
                for n in names {
                    self.bind(&mut e2, &n);
                }
                self.out.push(';');
                self.expr(body, &e2);
                self.out.push(')');
            }
            ExprKind::LetViewCall {
                callee,
                args,
                names,
                body,
                ..
            } => {
                let fkey = resolve_ref_key(
                    callee,
                    Some(self.cur_mod),
                    &self.sp.fn_by_ref,
                    &self.sp.fn_by_name,
                );
                put!(self, "Lvc({};", ref_sort_key(&fkey));
                for a in args {
                    self.expr(a, env);
                    self.out.push(',');
                }
                let mut e2 = env.clone();
                for n in names {
                    self.bind(&mut e2, &n);
                }
                self.out.push(';');
                self.expr(body, &e2);
                self.out.push(')');
            }
            ExprKind::ViewJoin {
                label,
                view_body,
                names,
                var_modes,
                var_types,
                cont_body,
            } => {
                self.out.push_str("Vj(");
                self.labels.push(Some(label.clone()));
                self.expr(view_body, env);
                self.labels.pop();
                self.out.push('[');
                for m in var_modes {
                    put!(self, "{:?},", m);
                }
                self.out.push_str("][");
                for vt in var_types {
                    self.ty(vt);
                    self.out.push(',');
                }
                self.out.push(']');
                let mut e2 = env.clone();
                for n in names {
                    self.bind(&mut e2, &n);
                }
                self.out.push(';');
                self.expr(cont_body, &e2);
                self.out.push(')');
            }
            ExprKind::ViewYield { label, args, arg_modes } => {
                self.out.push_str("Vy(");
                self.label(&Some(label.clone()));
                self.out.push('[');
                for m in arg_modes {
                    put!(self, "{:?},", m);
                }
                self.out.push(']');
                for a in args {
                    self.expr(a, env);
                    self.out.push(',');
                }
                self.out.push(')');
            }
            ExprKind::ForIndex { var, bound, body } => {
                self.out.push_str("Fi(");
                self.expr(bound, env);
                let mut e2 = env.clone();
                self.bind(&mut e2, &var);
                self.out.push(';');
                self.expr(body, &e2);
                self.out.push(')');
            }
            ExprKind::Loop {
                label,
                bindings,
                body,
                ..
            } => {
                self.out.push_str("Lp(");
                for b in bindings {
                    put!(self, "{:?}:", b.mode);
                    self.expr(&b.init, env);
                    self.out.push(',');
                }
                let mut e2 = env.clone();
                for b in bindings {
                    self.bind(&mut e2, &b.name);
                }
                self.out.push(';');
                self.labels.push(label.clone());
                self.expr(body, &e2);
                self.labels.pop();
                self.out.push(')');
            }
            ExprKind::Recur { label, args } => {
                self.out.push_str("Rc(");
                self.label(label);
                for a in args {
                    self.expr(a, env);
                    self.out.push(',');
                }
                self.out.push(')');
            }
            ExprKind::Break { label, expr } => {
                self.out.push_str("Br(");
                self.label(label);
                self.expr(expr, env);
                self.out.push(')');
            }
            ExprKind::Return(ex) => {
                self.out.push_str("Rt(");
                self.expr(ex, env);
                self.out.push(')');
            }
            ExprKind::Perform { eff_ref, args } => {
                put!(self, "Pf({};", ref_sort_key(eff_ref));
                for a in args {
                    self.expr(a, env);
                    self.out.push(',');
                }
                self.out.push(')');
            }
            ExprKind::Handle { body, clauses } => {
                self.out.push_str("H(");
                self.expr(body, env);
                for cl in clauses {
                    let mut e2 = env.clone();
                    for v in &cl.vars {
                        self.bind(&mut e2, &v);
                    }
                    put!(self, "|{}:", ref_sort_key(&cl.eff_ref));
                    self.expr(&cl.body, &e2);
                }
                self.out.push(')');
            }
            ExprKind::Defer { cleanup, body } => {
                self.out.push_str("Df(");
                self.expr(cleanup, env);
                self.out.push(';');
                self.expr(body, env);
                self.out.push(')');
            }
            ExprKind::Assert(pred) => {
                self.out.push_str("Asrt(");
                self.ip(pred, env);
                self.out.push(')');
            }
            ExprKind::Unsafe(b) => {
                self.out.push_str("Un(");
                self.expr(b, env);
                self.out.push(')');
            }
            ExprKind::WithArena { region, body } => {
                let mut e2 = env.clone();
                self.bind(&mut e2, &region);
                self.out.push_str("Wa(");
                self.expr(body, &e2);
                self.out.push(')');
            }
            ExprKind::WithEpoch(b) => {
                self.out.push_str("We(");
                self.expr(b, env);
                self.out.push(')');
            }
            ExprKind::ActorSpawn { actor_ref, inits } => {
                put!(self, "Sp({};", ref_sort_key(actor_ref));
                for x in inits {
                    self.expr(x, env);
                    self.out.push(',');
                }
                self.out.push(')');
            }
            ExprKind::ActorSend { actor, msg, args } => {
                put!(self, "Sn({};", msg);
                self.expr(actor, env);
                for x in args {
                    self.out.push(',');
                    self.expr(x, env);
                }
                self.out.push(')');
            }
            ExprKind::ActorAsk { actor, msg, args } => {
                put!(self, "Ak({};", msg);
                self.expr(actor, env);
                for x in args {
                    self.out.push(',');
                    self.expr(x, env);
                }
                self.out.push(')');
            }
            ExprKind::ActorAskOr {
                actor,
                msg,
                args,
                timeout,
                fallback,
            } => {
                put!(self, "AkO({};", msg);
                self.expr(actor, env);
                if let Some(t) = timeout {
                    self.out.push(':');
                    self.expr(t, env);
                }
                self.out.push('|');
                self.expr(fallback, env);
                for x in args {
                    self.out.push(',');
                    self.expr(x, env);
                }
                self.out.push(')');
            }
            ExprKind::Lambda { .. }
            | ExprKind::SizeOf(_)
            | ExprKind::StructMakeNamed { .. }
            | ExprKind::RichMatch { .. }
            | ExprKind::LetElse { .. }
            | ExprKind::Try(_)
            | ExprKind::TryOr { .. } => {}
            ExprKind::StaticRef { global_ref } => {
                self.out.push_str("SR:");
                self.out
                    .push_str(global_ref.mod_path.as_deref().unwrap_or(""));
                self.out.push(':');
                self.out.push_str(&global_ref.name);
            }
            ExprKind::TlsGet { global_ref } => {
                self.out.push_str("TG:");
                self.out
                    .push_str(global_ref.mod_path.as_deref().unwrap_or(""));
                self.out.push(':');
                self.out.push_str(&global_ref.name);
            }
            ExprKind::TlsSet { global_ref, val } => {
                self.out.push_str("TS:");
                self.out
                    .push_str(global_ref.mod_path.as_deref().unwrap_or(""));
                self.out.push(':');
                self.out.push_str(&global_ref.name);
                self.out.push(':');
                self.expr(val, env);
            }
            ExprKind::CfnRef { callee } => {
                self.out.push_str("CR:");
                self.out.push_str(callee.mod_path.as_deref().unwrap_or(""));
                self.out.push(':');
                self.out.push_str(&callee.name);
            }
        }
        if let Some(ref t) = e.ty {
            self.out.push(':');
            self.ty(t);
        }
    }
}
