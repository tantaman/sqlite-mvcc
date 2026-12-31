//! What a specialized body says about itself, without looking at any other function, and what
//! follows from that for the functions that reach it.

use std::collections::{HashMap, HashSet};

use crate::kernel::ast::*;
use crate::kernel::codec::{codec_struct, encode, Codec, Writer};
use crate::kernel::core_attrs::solve;
use crate::kernel::name::Name;

/// What a whole-program decision may need to know about a body.
#[derive(Clone, Debug, Default)]
pub(super) struct BodyScan {
    /// Everything it calls: functions and C functions.
    pub calls: Vec<Name>,
    /// Functions it only calls in tail position.
    pub tail_calls: Vec<Name>,
    pub tables: Vec<Name>,
    /// Functions whose address it takes.
    pub fn_refs: Vec<Name>,
    /// Effects it raises or handles.
    pub aborts: Vec<KRef>,
    /// Distinct `Struct`, `Union`, and `Actor` types mentioned anywhere in the body (used for
    /// packed-inner-type detection and implicit `#:drop` reachability without decoding lazy bodies).
    pub composite_types: Vec<Type>,
    /// Has an `unsafe` block, or uses memory that may not be initialized.
    pub is_unsafe: bool,
    /// Runs code that is not in the program, such as another actor's.
    pub leaves_program: bool,
    /// Makes a raw or mutable pointer from a reference.
    pub casts_ref: bool,
    pub casts_slice: bool,
    /// Writes through a raw pointer, or calls through one.
    pub writes_raw: bool,
}

codec_struct! {
    BodyScan {
        calls, tail_calls, tables, fn_refs, aborts, composite_types, is_unsafe, leaves_program,
        casts_ref, casts_slice, writes_raw,
    }
}

pub(super) fn collect_composite_types(ty: &Type, out: &mut HashSet<Type>) {
    match ty {
        Type::Struct(_, targs) | Type::Union(_, targs) => {
            if out.insert(ty.clone()) {
                for ta in targs {
                    collect_composite_types(ta, out);
                }
            }
        }
        Type::Actor(_) => {
            out.insert(ty.clone());
        }
        Type::Array(e, _)
        | Type::Simd(e, _)
        | Type::Slice(e, _)
        | Type::Box(e)
        | Type::Shared(e)
        | Type::Ptr(e)
        | Type::In(_, e)
        | Type::AtomicPtr(e)
        | Type::MaybeUninit(e)
        | Type::Ref(e)
        | Type::Mut(e) => collect_composite_types(e, out),
        Type::Fn(ps, r, _) => {
            for p in ps {
                collect_composite_types(&p.ty, out);
            }
            collect_composite_types(r, out);
        }
        Type::CFn(ps, r) => {
            for p in ps {
                collect_composite_types(p, out);
            }
            collect_composite_types(r, out);
        }
        _ => {}
    }
}

impl BodyScan {
    pub fn of(body: &Expr) -> Self {
        let mut scan = Self::default();
        let mut types = HashSet::new();
        scan.expr(body, &mut types);
        let Self { calls, tail_calls, tables, fn_refs, aborts, .. } = &mut scan;
        for names in [calls, tail_calls, tables, fn_refs] {
            names.sort_unstable();
            names.dedup();
        }
        aborts.sort_unstable();
        aborts.dedup();
        let mut composite_types: Vec<Type> = types.into_iter().collect();
        composite_types.sort_unstable_by_key(|t| encode(t));
        scan.composite_types = composite_types;
        scan
    }

    fn expr(&mut self, e: &Expr, types: &mut HashSet<Type>) {
        if let Some(ref t) = e.ty {
            collect_composite_types(t, types);
        }
        match &e.kind {
            ExprKind::Call { callee, type_args, .. } => {
                self.calls.push(match callee {
                    Callee::TopLevel(r) => r.name,
                    Callee::Local(name) => Name::new(name),
                });
                for t in type_args {
                    collect_composite_types(t, types);
                }
            }
            ExprKind::TailCall { callee, type_args, .. } => {
                self.tail_calls.push(callee.name);
                for t in type_args {
                    collect_composite_types(t, types);
                }
            }
            ExprKind::Dispatch { table, .. } => self.tables.push(table.name),
            ExprKind::CfnRef { callee } => self.fn_refs.push(callee.name),
            ExprKind::Perform { eff_ref, .. } if !eff_ref.is_suspend() => self.aborts.push(*eff_ref),
            ExprKind::Handle { clauses, .. } => {
                self.aborts.extend(clauses.iter().map(|clause| clause.eff_ref));
            }
            ExprKind::Unsafe(_) => self.is_unsafe = true,
            ExprKind::LetView { view: ViewExpr::MaybeUninitDeref(_), .. } => self.is_unsafe = true,
            ExprKind::ActorSpawn { actor_ref, .. } => {
                collect_composite_types(&Type::Actor(*actor_ref), types);
            }
            ExprKind::ActorSend { .. } | ExprKind::ActorAsk { .. } | ExprKind::ActorAskOr { .. } => {
                self.leaves_program = true;
            }
            ExprKind::Lambda { params, captures, .. } => {
                self.is_unsafe = true;
                self.leaves_program = true;
                for p in params.iter().chain(captures) {
                    collect_composite_types(&p.ty, types);
                }
            }
            ExprKind::TlsSet { .. } => self.writes_raw = true,
            ExprKind::Let { bindings, drops, .. } => {
                for b in bindings {
                    if let Some(ref t) = b.ty_ann {
                        collect_composite_types(t, types);
                    }
                }
                for d in drops {
                    collect_composite_types(&d.ty, types);
                }
            }
            ExprKind::Loop { bindings, .. } => {
                for b in bindings {
                    if let Some(ref t) = b.ty_ann {
                        collect_composite_types(t, types);
                    }
                }
            }
            ExprKind::DestructStruct { type_args, field_types, drops, .. } => {
                for t in type_args.iter().chain(field_types) {
                    collect_composite_types(t, types);
                }
                for d in drops {
                    collect_composite_types(&d.ty, types);
                }
            }
            ExprKind::StructMake { struct_ref, type_args, .. } => {
                collect_composite_types(&Type::Struct(*struct_ref, type_args.clone()), types);
            }
            ExprKind::UnionMake { union_ref, type_args, .. } => {
                collect_composite_types(&Type::Union(*union_ref, type_args.clone()), types);
            }
            ExprKind::Match { arms, .. } => {
                for arm in arms {
                    for vt in &arm.var_types {
                        collect_composite_types(vt, types);
                    }
                    for d in &arm.drops {
                        collect_composite_types(&d.ty, types);
                    }
                }
            }
            ExprKind::ViewJoin { var_types, .. } => {
                for vt in var_types {
                    collect_composite_types(vt, types);
                }
            }
            ExprKind::Prim { op, type_arg, .. } => {
                if let Some(ref t) = type_arg {
                    collect_composite_types(t, types);
                }
                match op.as_str() {
                    "mut-from-ref" | "ref-as-ptr" | "int-to-ptr" => self.casts_ref = true,
                    "slice-as-ptr" => self.casts_slice = true,
                    "ptr-write!"
                    | "ptr-copy!"
                    | "ptr-realloc!"
                    | "ptr-free!"
                    | "ptr-drop!"
                    | "cfn-call" => self.writes_raw = true,
                    _ => {}
                }
            }
            _ => {}
        }
        e.for_each_child(&mut |child| self.expr(child, types));
    }
}

/// Numbers the functions of a program, in order, and after them its dispatch tables. A table
/// calls each of its entries.
pub(super) struct Numbering {
    fns: HashMap<&'static str, usize>,
    tables: HashMap<&'static str, usize>,
}

impl Numbering {
    pub fn new(fns: &[Name], tables: &[Name]) -> Self {
        let number = |names: &[Name], first: usize| {
            names.iter().enumerate().map(|(i, name)| (name.as_str(), first + i)).collect()
        };
        Self { fns: number(fns, 0), tables: number(tables, fns.len()) }
    }

    pub fn function(&self, name: &str) -> Option<usize> {
        self.fns.get(name).copied()
    }

    /// The functions and tables a body reaches directly.
    fn callees<'a>(&'a self, scan: &'a BodyScan) -> impl Iterator<Item = usize> + 'a {
        let fns = scan.calls.iter().chain(&scan.tail_calls);
        let fns = fns.filter_map(|name| self.function(name));
        fns.chain(scan.tables.iter().filter_map(|name| self.tables.get(name.as_str()).copied()))
    }
}

/// What a function may do itself or through what it calls.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(super) struct Reach {
    /// Run unsafe or foreign code.
    pub may_be_unsafe: bool,
    /// Write to memory it was only given a `Ref` to.
    pub may_write_refs: bool,
    /// Write through a raw pointer or call foreign/unknown code.
    pub may_write_raw: bool,
}

/// `Reach` of every function. `tables` lists the entries of each dispatch table by number.
/// `extra_callees` adds implicit edges (such as `#:drop` functions reachable from each function).
pub(super) fn reach(
    scans: &[&BodyScan],
    tables: &[Vec<usize>],
    extra_callees: &[Vec<usize>],
    numbering: &Numbering,
    is_import: impl Fn(&Name) -> bool,
) -> Vec<Reach> {
    let mut found: Vec<Reach> = scans
        .iter()
        .map(|scan| {
            let is_known = |name: &Name| numbering.function(name).is_some();
            let may_write_raw = scan.writes_raw
                || scan.leaves_program
                || scan.calls.iter().any(&is_import)
                || !scan.calls.iter().chain(&scan.tail_calls).all(is_known);
            Reach {
                may_be_unsafe: scan.is_unsafe
                    || scan.leaves_program
                    || scan.calls.iter().any(&is_import),
                may_write_refs: scan.casts_ref || (scan.casts_slice && may_write_raw),
                may_write_raw,
            }
        })
        .collect();
    found.resize(scans.len() + tables.len(), Reach::default());
    let mut callees: Vec<Vec<usize>> = scans
        .iter()
        .enumerate()
        .map(|(i, scan)| {
            let mut cs: Vec<usize> = numbering.callees(scan).collect();
            if let Some(extra) = extra_callees.get(i) {
                cs.extend_from_slice(extra);
            }
            cs.sort_unstable();
            cs.dedup();
            cs
        })
        .collect();
    callees.extend(tables.iter().cloned());
    solve(&callees, |node| {
        let before = found[node];
        for &callee in &callees[node] {
            let Reach { may_be_unsafe, may_write_refs, may_write_raw } = found[callee];
            found[node].may_be_unsafe |= may_be_unsafe;
            found[node].may_write_refs |= may_write_refs;
            found[node].may_write_raw |= may_write_raw;
        }
        if node < scans.len() && scans[node].casts_slice && found[node].may_write_raw {
            found[node].may_write_refs = true;
        }
        found[node] != before
    });
    found.truncate(scans.len());
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sexpr::Loc;

    #[test]
    fn transitive_slice_as_ptr_write_via_ptr_copy_marks_may_write_refs() {
        let f_body = Expr::new(
            ExprKind::Begin(vec![
                Expr::new(
                    ExprKind::Prim {
                        op: "slice-as-ptr".into(),
                        type_arg: None,
                        order: None,
                        args: Vec::new(),
                    },
                    Some(Type::Ptr(Box::new(Type::U8))),
                    Loc::unknown(),
                ),
                Expr::new(
                    ExprKind::Call {
                        callee: Callee::Local("helper".into()),
                        type_args: Vec::new(),
                        ghost_args: Vec::new(),
                        args: Vec::new(),
                    },
                    Some(Type::Unit),
                    Loc::unknown(),
                ),
            ]),
            Some(Type::Unit),
            Loc::unknown(),
        );
        let g_body = Expr::new(
            ExprKind::Prim {
                op: "ptr-copy!".into(),
                type_arg: None,
                order: None,
                args: Vec::new(),
            },
            Some(Type::Unit),
            Loc::unknown(),
        );
        let s_f = BodyScan::of(&f_body);
        let s_g = BodyScan::of(&g_body);
        assert!(s_f.casts_slice && !s_f.writes_raw);
        assert!(s_g.writes_raw && !s_g.casts_slice);
        let names = [Name::new("caller"), Name::new("helper")];
        let numbering = Numbering::new(&names, &[]);
        let r = reach(&[&s_f, &s_g], &[], &[], &numbering, |_| false);
        assert!(r[0].may_write_refs, "caller casting slice and calling ptr-copy! must set may_write_refs");
        assert!(!r[1].may_write_refs, "helper without slice-as-ptr need not set may_write_refs");
    }
}
