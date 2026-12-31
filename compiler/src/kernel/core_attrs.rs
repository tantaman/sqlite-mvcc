//! Function attributes that depend on the whole program: what memory a function touches
//! (`memory(...)`) and which pointer parameters it does not keep (`nocapture`).
//!
//! What a body contributes to either answer depends on the answers for its callees, but which
//! callees and with what arguments does not. So each body is walked once, into a summary: a base
//! answer and its calls. The fixed point is solved over those.

use std::collections::{BTreeSet, HashMap, VecDeque};

use crate::kernel::codec::{codec_enum, codec_struct, Codec, Writer};
use crate::kernel::core_facts::BodyFacts;
use crate::kernel::core_ir::*;
use crate::kernel::name::Name;
use crate::parallel::in_parallel;

// ============================================================================
// Scopes
// ============================================================================

/// Variables in scope at one point of a body. Extended and restored in place: bodies nest
/// thousands of `Let`s, so copying the scope at each would be quadratic.
type Scope<'a, V> = HashMap<&'a str, V>;

/// Bind `name`, or unbind it when `val` is None, and return its old binding. Passing that back
/// in restores the scope.
fn rebind<'a, V>(env: &mut Scope<'a, V>, name: &'a str, val: Option<V>) -> Option<V> {
    match val {
        Some(v) => env.insert(name, v),
        None => env.remove(name),
    }
}

/// `rebind` for several names. Undo it with `restore_all`.
fn rebind_all<'a, V>(
    env: &mut Scope<'a, V>,
    names: impl IntoIterator<Item = (&'a String, Option<V>)>,
) -> Vec<(&'a str, Option<V>)> {
    names
        .into_iter()
        .map(|(n, val)| (n.as_str(), rebind(env, n, val)))
        .collect()
}

fn restore_all<'a, V>(env: &mut Scope<'a, V>, outer: Vec<(&'a str, Option<V>)>) {
    // Last first, for a name that was bound twice.
    for (n, val) in outer.into_iter().rev() {
        rebind(env, n, val);
    }
}

// ============================================================================
// Call Graph
// ============================================================================

/// What a call names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Target {
    Function(Name),
    Table(Name),
}

/// Numbers everything a call can reach: the functions, in program order, then the dispatch
/// tables.
struct CallGraph<'a> {
    prog: &'a CoreProg,
    numbers: HashMap<Target, usize>,
}

impl<'a> CallGraph<'a> {
    fn new(prog: &'a CoreProg) -> Self {
        let functions = prog.fns.iter().map(|f| Target::Function(Name::new(&f.name)));
        let tables = prog.dispatch_tables.iter().map(|t| Target::Table(Name::new(&t.name)));
        let numbers = functions.chain(tables).enumerate().map(|(i, target)| (target, i)).collect();
        Self { prog, numbers }
    }

    fn number(&self, target: Target) -> Option<usize> {
        self.numbers.get(&target).copied()
    }

    /// The entries of each dispatch table that the program has.
    fn entries(&self, table: &CoreDispatchTable) -> Vec<Option<usize>> {
        table.entries.iter().map(|e| self.number(Target::Function(Name::new(e)))).collect()
    }

    fn takes_ptr(&self, callee: usize, arg: usize) -> bool {
        let ty = match self.prog.fns.get(callee) {
            Some(f) => f.params.get(arg).map(|(_, t)| *t),
            None => {
                let table = &self.prog.dispatch_tables[callee - self.prog.fns.len()];
                table.param_types.get(arg).copied()
            }
        };
        ty == Some(CoreType::Ptr)
    }
}

/// Run `update` on every node, and again on the callers of each node it reports as changed,
/// until nothing changes. The result does not depend on the order as long as `update` only
/// ever moves a node in one direction.
pub(super) fn solve(callees: &[Vec<usize>], mut update: impl FnMut(usize) -> bool) {
    let mut callers: Vec<Vec<usize>> = vec![Vec::new(); callees.len()];
    for (node, cs) in callees.iter().enumerate() {
        for &c in cs {
            callers[c].push(node);
        }
    }
    for cs in &mut callers {
        cs.sort_unstable();
        cs.dedup();
    }
    let mut queued = vec![true; callees.len()];
    let mut work: VecDeque<usize> = (0..callees.len()).collect();
    while let Some(node) = work.pop_front() {
        queued[node] = false;
        if update(node) {
            for &c in &callers[node] {
                if !std::mem::replace(&mut queued[c], true) {
                    work.push_back(c);
                }
            }
        }
    }
}

// ============================================================================
// Memory Effects
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PtrOrig {
    Local,
    Static,
    Param,
    Other,
}

fn mem_join(a: Option<MemoryAttr>, b: Option<MemoryAttr>) -> Option<MemoryAttr> {
    match (a, b) {
        (None, _) | (_, None) => None,
        (Some(MemoryAttr::None), x) | (x, Some(MemoryAttr::None)) => x,
        (Some(x), Some(y)) if x == y => Some(x),
        (Some(MemoryAttr::ArgMemRead), Some(y)) => Some(y),
        (Some(x), Some(MemoryAttr::ArgMemRead)) => Some(x),
        // Read join ArgMemRw -> Top (None)
        _ => None,
    }
}

fn orig_join(a: Option<PtrOrig>, b: Option<PtrOrig>) -> Option<PtrOrig> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(x), Some(y)) if x == y => Some(x),
        _ => Some(PtrOrig::Other),
    }
}

fn read_eff_for(orig: Option<PtrOrig>) -> Option<MemoryAttr> {
    match orig {
        Some(PtrOrig::Local) | Some(PtrOrig::Static) => Some(MemoryAttr::None),
        Some(PtrOrig::Param) => Some(MemoryAttr::ArgMemRead),
        _ => Some(MemoryAttr::Read),
    }
}

fn write_eff_for(orig: Option<PtrOrig>) -> Option<MemoryAttr> {
    match orig {
        Some(PtrOrig::Local) => Some(MemoryAttr::None),
        Some(PtrOrig::Param) => Some(MemoryAttr::ArgMemRw),
        _ => None,
    }
}

/// `None` for a variable that holds no pointer, so that it hides an outer pointer of that name.
fn unknown_origin(ty: CoreType) -> Option<PtrOrig> {
    (ty == CoreType::Ptr).then_some(PtrOrig::Other)
}

/// The memory effect of one body: `base`, joined with that of its calls.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MemorySummary {
    base: Option<MemoryAttr>,
    /// Each with the origin of its arguments, where that is a pointer. Empty if `base` is
    /// already the largest effect, which no callee can change.
    calls: Vec<(Target, Vec<Option<PtrOrig>>)>,
}

/// A call, as the caller sees its memory effect.
struct CallMemory {
    callee: usize,
    /// The effect if the callee only reads through its pointer arguments.
    if_arg_read: Option<MemoryAttr>,
    /// The effect if the callee also writes through them.
    if_arg_write: Option<MemoryAttr>,
}

impl MemorySummary {
    pub fn of(f: &CoreFn, imports: &Imports) -> Self {
        let ptr_params = f.params.iter().filter(|(_, t)| *t == CoreType::Ptr);
        let mut walk = MemoryWalk {
            imports,
            env: ptr_params.map(|(n, _)| (n.as_str(), PtrOrig::Param)).collect(),
            calls: Vec::new(),
        };
        let (base, _) = walk.expr(&f.body);
        Self { base, calls: if base.is_none() { Vec::new() } else { walk.calls } }
    }

    /// Its calls, and whether any target was not found in `graph` (caller fails closed to Top).
    fn resolve(&self, graph: &CallGraph) -> (Vec<CallMemory>, bool) {
        let mut calls = Vec::with_capacity(self.calls.len());
        let mut has_unknown = false;
        for (target, args) in &self.calls {
            let Some(callee) = graph.number(*target) else {
                has_unknown = true;
                continue;
            };
            let mut if_arg_read = Some(MemoryAttr::None);
            let mut if_arg_write = Some(MemoryAttr::None);
            for (_, orig) in args.iter().enumerate().filter(|(i, _)| graph.takes_ptr(callee, *i)) {
                if_arg_read = mem_join(if_arg_read, read_eff_for(*orig));
                if_arg_write = mem_join(if_arg_write, write_eff_for(*orig));
            }
            calls.push(CallMemory { callee, if_arg_read, if_arg_write });
        }
        (calls, has_unknown)
    }
}

struct MemoryWalk<'a, 'g> {
    imports: &'g Imports<'g>,
    env: Scope<'a, PtrOrig>,
    calls: Vec<(Target, Vec<Option<PtrOrig>>)>,
}

impl<'a> MemoryWalk<'a, '_> {
    /// Record a call and return the effect of evaluating its arguments.
    fn call(&mut self, target: Target, args: &'a [CoreExpr]) -> Option<MemoryAttr> {
        let mut args_eff = Some(MemoryAttr::None);
        let mut origins = Vec::with_capacity(args.len());
        for a in args {
            let (ae, ao) = self.expr(a);
            args_eff = mem_join(args_eff, ae);
            origins.push(ao);
        }
        self.calls.push((target, origins));
        args_eff
    }

    /// The effect of `e`, leaving out its calls, and the origin of the pointer it returns.
    fn expr(&mut self, e: &'a CoreExpr) -> (Option<MemoryAttr>, Option<PtrOrig>) {
        match e {
            CoreExpr::Atom(CoreAtom::Var(nm, CoreType::Ptr)) => (
                Some(MemoryAttr::None),
                Some(self.env.get(nm.as_str()).copied().unwrap_or(PtrOrig::Other)),
            ),
            CoreExpr::Atom(_) => (Some(MemoryAttr::None), Some(PtrOrig::Other)),
            CoreExpr::StackSlot { .. } => (Some(MemoryAttr::None), Some(PtrOrig::Local)),
            CoreExpr::ScopedSlot { name, body, .. } => {
                let outer = rebind(&mut self.env, name, Some(PtrOrig::Local));
                let res = self.expr(body);
                rebind(&mut self.env, name, outer);
                res
            }
            CoreExpr::Storage { scope, .. } => match scope {
                CoreStorageScope::Static => (Some(MemoryAttr::None), Some(PtrOrig::Static)),
                CoreStorageScope::ThreadLocal | CoreStorageScope::Global => {
                    (Some(MemoryAttr::Read), Some(PtrOrig::Other))
                }
            },
            CoreExpr::Let {
                name,
                ty,
                rhs,
                body,
                ..
            } => {
                let (re, ro) = self.expr(rhs);
                if *ty == CoreType::Void {
                    let (be, bo) = self.expr(body);
                    return (mem_join(re, be), bo);
                }
                let orig = (*ty == CoreType::Ptr).then(|| ro.unwrap_or(PtrOrig::Other));
                let outer = rebind(&mut self.env, name, orig);
                let (be, bo) = self.expr(body);
                rebind(&mut self.env, name, outer);
                (mem_join(re, be), bo)
            }
            CoreExpr::LetValues {
                names,
                tys,
                rhs,
                body,
                ..
            } => {
                let (re, _) = self.expr(rhs);
                let bound = names
                    .iter()
                    .zip(tys)
                    .filter(|(_, t)| **t != CoreType::Void)
                    .map(|(n, t)| (n, unknown_origin(*t)));
                let outer = rebind_all(&mut self.env, bound);
                let (be, bo) = self.expr(body);
                restore_all(&mut self.env, outer);
                (mem_join(re, be), bo)
            }
            CoreExpr::Begin { exprs, .. } => {
                let mut eff = Some(MemoryAttr::None);
                let mut orig = Some(PtrOrig::Other);
                for x in exprs {
                    let (xe, xo) = self.expr(x);
                    eff = mem_join(eff, xe);
                    orig = xo;
                }
                (eff, orig)
            }
            CoreExpr::If {
                cond,
                then_br,
                else_br,
                ..
            } => {
                let (ce, _) = self.expr(cond);
                let (te, to) = self.expr(then_br);
                let (fe, fo) = self.expr(else_br);
                (mem_join(ce, mem_join(te, fe)), orig_join(to, fo))
            }
            CoreExpr::Switch {
                val,
                cases,
                default,
                ..
            } => {
                let (ve, _) = self.expr(val);
                let (de, do_) =
                    self.expr(default);
                let mut eff = mem_join(ve, de);
                let mut orig = do_;
                for (_, c) in cases {
                    let (ce, co) = self.expr(c);
                    eff = mem_join(eff, ce);
                    orig = orig_join(orig, co);
                }
                (eff, orig)
            }
            CoreExpr::Loop { bindings, body, .. } => {
                let mut ieff = Some(MemoryAttr::None);
                for (_, _, init) in bindings {
                    let (be, _) = self.expr(init);
                    ieff = mem_join(ieff, be);
                }
                let bound = bindings.iter().map(|(n, t, _)| (n, unknown_origin(*t)));
                let outer = rebind_all(&mut self.env, bound);
                let (be, _) = self.expr(body);
                restore_all(&mut self.env, outer);
                (mem_join(ieff, be), Some(PtrOrig::Other))
            }
            CoreExpr::Continue { args, .. }
            | CoreExpr::Break { vals: args, .. }
            | CoreExpr::Return { vals: args, .. } => {
                let mut eff = Some(MemoryAttr::None);
                for x in args {
                    let (xe, _) = self.expr(x);
                    eff = mem_join(eff, xe);
                }
                (eff, None)
            }
            CoreExpr::Trap { .. } => (None, None),
            CoreExpr::Unreachable { .. } => (Some(MemoryAttr::None), None),
            CoreExpr::Assume { cond, .. } => {
                let (ce, _) = self.expr(cond);
                (ce, Some(PtrOrig::Other))
            }
            CoreExpr::BinOp { lhs, rhs, .. }
            | CoreExpr::VExtract {
                vec: lhs, idx: rhs, ..
            }
            | CoreExpr::VShuffle {
                v1: lhs, v2: rhs, ..
            } => {
                let (le, _) = self.expr(lhs);
                let (re, _) = self.expr(rhs);
                (mem_join(le, re), Some(PtrOrig::Other))
            }
            CoreExpr::UnOp { arg, .. } | CoreExpr::TableRef { idx: arg, .. } => {
                let (ae, _) = self.expr(arg);
                (ae, Some(PtrOrig::Other))
            }
            CoreExpr::VSelect { mask: a, a: b, b: c, .. }
            | CoreExpr::VInsert {
                vec: a,
                idx: b,
                val: c,
                ..
            } => {
                let (ae, _) = self.expr(a);
                let (be, _) = self.expr(b);
                let (ce, _) = self.expr(c);
                (mem_join(ae, mem_join(be, ce)), Some(PtrOrig::Other))
            }
            CoreExpr::PtrAdd {
                base, offset: idx, ..
            }
            | CoreExpr::ElemAddr { base, idx, .. } => {
                let (be, bo) = self.expr(base);
                let (oe, _) = self.expr(idx);
                (mem_join(be, oe), bo)
            }
            CoreExpr::Load { addr, .. } | CoreExpr::LoadRange { addr, .. } => {
                let (ae, ao) = self.expr(addr);
                (mem_join(ae, read_eff_for(ao)), Some(PtrOrig::Other))
            }
            CoreExpr::Store { addr, val, .. } => {
                let (ae, ao) = self.expr(addr);
                let (ve, _) = self.expr(val);
                (
                    mem_join(mem_join(ae, ve), write_eff_for(ao)),
                    Some(PtrOrig::Other),
                )
            }
            CoreExpr::Memcpy {
                dst, src, nbytes, ..
            }
            | CoreExpr::Memmove {
                dst, src, nbytes, ..
            } => {
                let (de, do_) = self.expr(dst);
                let (se, so) = self.expr(src);
                let (ne, _) = self.expr(nbytes);
                (
                    mem_join(
                        mem_join(de, mem_join(se, ne)),
                        mem_join(write_eff_for(do_), read_eff_for(so)),
                    ),
                    Some(PtrOrig::Other),
                )
            }
            CoreExpr::Memset {
                dst, val, nbytes, ..
            } => {
                let (de, do_) = self.expr(dst);
                let (ve, _) = self.expr(val);
                let (ne, _) = self.expr(nbytes);
                (
                    mem_join(mem_join(de, mem_join(ve, ne)), write_eff_for(do_)),
                    Some(PtrOrig::Other),
                )
            }
            CoreExpr::Memcmp { a, b, nbytes, .. } => {
                let (ae, ao) = self.expr(a);
                let (be, bo) = self.expr(b);
                let (ne, _) = self.expr(nbytes);
                (
                    mem_join(
                        mem_join(ae, mem_join(be, ne)),
                        mem_join(read_eff_for(ao), read_eff_for(bo)),
                    ),
                    Some(PtrOrig::Other),
                )
            }
            CoreExpr::Prefetch { .. }
            | CoreExpr::AtomicLoad { .. }
            | CoreExpr::AtomicStore { .. }
            | CoreExpr::AtomicRmw { .. }
            | CoreExpr::AtomicXchg { .. }
            | CoreExpr::AtomicCas { .. } => (None, Some(PtrOrig::Other)),
            CoreExpr::CallC { fn_name, args, .. } => {
                let base_eff = match self.imports.get(fn_name.as_str()) {
                    Some(im) if im.attrs.pure => Some(MemoryAttr::None),
                    Some(im) if im.attrs.readonly => Some(MemoryAttr::Read),
                    _ => None,
                };
                let mut eff = base_eff;
                for a in args {
                    let (ae, _) = self.expr(a);
                    eff = mem_join(eff, ae);
                }
                (eff, Some(PtrOrig::Other))
            }
            CoreExpr::Call { fn_name, args, .. } => {
                (self.call(Target::Function(Name::new(fn_name)), args), Some(PtrOrig::Other))
            }
            CoreExpr::Dispatch { table, idx, args, .. } => {
                let (ie, _) = self.expr(idx);
                let ae = self.call(Target::Table(Name::new(table)), args);
                // Selecting the entry reads the table.
                (mem_join(Some(MemoryAttr::Read), mem_join(ie, ae)), Some(PtrOrig::Other))
            }
            CoreExpr::CallIndirect { callee, args, .. } => {
                let _ = self.expr(callee);
                for a in args {
                    let _ = self.expr(a);
                }
                (None, Some(PtrOrig::Other))
            }
        }
    }
}

/// Sound post-lowering memory effect inference on Core IR: the effect of each function of
/// `prog`, in order. Every load, store, drop, and call is explicit in Core IR, making this
/// analysis sound by construction (matching `bedrock/compiler/lower.rkt:6609-6818`).
fn memory_effects(graph: &CallGraph, facts: &[BodyFacts]) -> Vec<Option<MemoryAttr>> {
    let mut bases: Vec<Option<MemoryAttr>> = facts.iter().map(|f| f.memory.base).collect();
    let resolved = in_parallel(facts, |f| f.memory.resolve(graph));
    let mut calls: Vec<Vec<CallMemory>> =
        Vec::with_capacity(resolved.len() + graph.prog.dispatch_tables.len());
    for (base, (cs, has_unknown)) in bases.iter_mut().zip(resolved) {
        if has_unknown {
            *base = None;
        }
        calls.push(cs);
    }
    for t in &graph.prog.dispatch_tables {
        // A table does what any of its entries does, to the same arguments.
        let entries = graph.entries(t);
        bases.push(entries.iter().all(Option::is_some).then_some(MemoryAttr::None));
        let entries = entries.into_iter().flatten().map(|callee| CallMemory {
            callee,
            if_arg_read: Some(MemoryAttr::ArgMemRead),
            if_arg_write: Some(MemoryAttr::ArgMemRw),
        });
        calls.push(entries.collect());
    }

    let callees: Vec<Vec<usize>> =
        calls.iter().map(|calls| calls.iter().map(|c| c.callee).collect()).collect();
    // Starts with the least effect, and only grows.
    let mut effects = vec![Some(MemoryAttr::None); calls.len()];
    solve(&callees, |node| {
        let calls = calls[node].iter().map(|c| match effects[c.callee] {
            Some(MemoryAttr::ArgMemRead) => c.if_arg_read,
            Some(MemoryAttr::ArgMemRw) => c.if_arg_write,
            other => other,
        });
        let eff = calls.fold(bases[node], mem_join);
        std::mem::replace(&mut effects[node], eff) != eff
    });
    effects.truncate(graph.prog.fns.len());
    effects
}

// ============================================================================
// Captured Pointers
// ============================================================================

/// Positions of the parameters that a pointer may be derived from.
type ParamSet = BTreeSet<usize>;

/// Pointers derived from `params`, passed as argument `arg` of a call.
#[derive(Clone, Debug, PartialEq)]
struct PassedPtr {
    callee: Target,
    arg: usize,
    params: ParamSet,
}

/// What one body captures: `base`, and what it passes to a callee that captures it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CaptureSummary {
    base: ParamSet,
    passed: Vec<PassedPtr>,
}

codec_enum! {
    PtrOrig { 0 Local, 1 Static, 2 Param, 3 Other }
    Target { 0 Function(name), 1 Table(name) }
}

codec_struct! {
    MemorySummary { base, calls }
    PassedPtr { callee, arg, params }
    CaptureSummary { base, passed }
}

/// The parameters whose capture is of interest: the pointers of internal functions. Exported
/// functions are left alone, for C callers that are linked in.
fn capture_candidates(f: &CoreFn) -> ParamSet {
    let params = f.params.iter().enumerate();
    params.filter(|(_, (_, t))| !f.export && *t == CoreType::Ptr).map(|(i, _)| i).collect()
}

impl CaptureSummary {
    pub fn of(f: &CoreFn) -> Self {
        let ptrs = capture_candidates(f);
        if ptrs.is_empty() {
            return Self::default();
        }
        let mut walk = CaptureWalk {
            env: ptrs.iter().map(|&i| (f.params[i].0.as_str(), ParamSet::from([i]))).collect(),
            loops: Vec::new(),
            captured: ParamSet::new(),
            passed: Vec::new(),
        };
        let returned = walk.expr(&f.body);
        walk.captured.extend(returned);
        Self { base: walk.captured, passed: walk.passed }
    }
}

struct CaptureWalk<'a> {
    env: Scope<'a, ParamSet>,
    /// The loops around this point, with what their `Break`s have passed out so far.
    loops: Vec<(Option<&'a str>, ParamSet)>,
    captured: ParamSet,
    passed: Vec<PassedPtr>,
}

impl<'a> CaptureWalk<'a> {
    fn call(&mut self, callee: Target, args: &'a [CoreExpr]) {
        for (arg, a) in args.iter().enumerate() {
            let params = self.expr(a);
            if !params.is_empty() {
                self.passed.push(PassedPtr { callee, arg, params });
            }
        }
    }

    /// Which parameters the pointer that `e` returns may be derived from.
    fn expr(&mut self, e: &'a CoreExpr) -> ParamSet {
        match e {
            CoreExpr::Atom(CoreAtom::Var(nm, CoreType::Ptr)) => {
                self.env.get(nm.as_str()).cloned().unwrap_or_default()
            }
            CoreExpr::Atom(_)
            | CoreExpr::StackSlot { .. }
            | CoreExpr::Storage { .. }
            | CoreExpr::Trap { .. }
            | CoreExpr::Unreachable { .. } => BTreeSet::new(),
            CoreExpr::ScopedSlot { name, body, .. } => {
                let outer = rebind(&mut self.env, name, None);
                let res = self.expr(body);
                rebind(&mut self.env, name, outer);
                res
            }
            CoreExpr::Let {
                name,
                ty,
                rhs,
                body,
                ..
            } => {
                let rs = self.expr(rhs);
                if *ty == CoreType::Void {
                    return self.expr(body);
                }
                let outer = rebind(&mut self.env, name, (*ty == CoreType::Ptr).then_some(rs));
                let res = self.expr(body);
                rebind(&mut self.env, name, outer);
                res
            }
            CoreExpr::LetValues {
                names,
                tys,
                rhs,
                body,
                ..
            } => {
                // Which of the values a pointer went into is not tracked, so count it for each.
                let rs = self.expr(rhs);
                let bound = names
                    .iter()
                    .zip(tys)
                    .filter(|(_, t)| **t != CoreType::Void)
                    .map(|(n, t)| (n, (*t == CoreType::Ptr).then(|| rs.clone())));
                let outer = rebind_all(&mut self.env, bound);
                let res = self.expr(body);
                restore_all(&mut self.env, outer);
                res
            }
            CoreExpr::Begin { exprs, .. } => {
                let mut last = BTreeSet::new();
                for x in exprs {
                    last = self.expr(x);
                }
                last
            }
            CoreExpr::If {
                cond,
                then_br,
                else_br,
                ..
            } => {
                let _ = self.expr(cond);
                let mut ts = self.expr(then_br);
                let fs = self.expr(else_br);
                ts.extend(fs);
                ts
            }
            CoreExpr::Switch {
                val,
                cases,
                default,
                ..
            } => {
                let _ = self.expr(val);
                let mut res = self.expr(default);
                for (_, c) in cases {
                    let cs = self.expr(c);
                    res.extend(cs);
                }
                res
            }
            CoreExpr::Loop { label, bindings, body, .. } => {
                let inits: Vec<_> = bindings
                    .iter()
                    .map(|(n, t, init)| {
                        let s = self.expr(init);
                        (n, (*t == CoreType::Ptr).then_some(s))
                    })
                    .collect();
                // What later rounds bind these names to is covered by `Continue`, which counts
                // every pointer it passes on as captured.
                let outer = rebind_all(&mut self.env, inits);
                self.loops.push((label.as_deref(), ParamSet::new()));
                let mut res = self.expr(body);
                let (_, broken_out) = self.loops.pop().expect("pushed above");
                res.extend(broken_out);
                restore_all(&mut self.env, outer);
                res
            }
            CoreExpr::Continue { args, .. } => {
                // Conservative: a pointer passed to `continue` could flow to any loop ptr var
                for a in args {
                    let s = self.expr(a);
                    self.captured.extend(s);
                }
                BTreeSet::new()
            }
            CoreExpr::Break { label, vals, .. } => {
                let mut out = BTreeSet::new();
                for v in vals {
                    out.extend(self.expr(v));
                }
                let is_target = |l: &Option<&str>| label.is_none() || *l == label.as_deref();
                match self.loops.iter_mut().rev().find(|(l, _)| is_target(l)) {
                    Some((_, broken_out)) => broken_out.extend(out),
                    None => self.captured.extend(out),
                }
                BTreeSet::new()
            }
            CoreExpr::Return { vals, .. } => {
                for v in vals {
                    let s = self.expr(v);
                    self.captured.extend(s);
                }
                BTreeSet::new()
            }
            CoreExpr::Assume { cond, .. } => {
                let _ = self.expr(cond);
                BTreeSet::new()
            }
            CoreExpr::PtrAdd {
                base, offset: idx, ..
            }
            | CoreExpr::ElemAddr { base, idx, .. } => {
                let bs = self.expr(base);
                let _ = self.expr(idx);
                bs
            }
            CoreExpr::UnOp { op, arg, .. } => {
                let s = self.expr(arg);
                if matches!(op, CoreUnOp::PtrToInt | CoreUnOp::Bitcast) {
                    self.captured.extend(s);
                    BTreeSet::new()
                } else {
                    BTreeSet::new()
                }
            }
            CoreExpr::BinOp {
                op,
                ty,
                lhs,
                rhs,
                ..
            } => {
                let mut ls = self.expr(lhs);
                let rs = self.expr(rhs);
                // Any pointer comparison (including against null, e.g. `PtrAdd(p, -guess) == null`
                // and LLVM 21's `captures(none)` semantics) or pointer-valued binop can expose
                // pointer address/identity.
                if matches!(
                    op,
                    CoreBinOp::Eq
                        | CoreBinOp::Ne
                        | CoreBinOp::ULt
                        | CoreBinOp::ULe
                        | CoreBinOp::UGt
                        | CoreBinOp::UGe
                        | CoreBinOp::SLt
                        | CoreBinOp::SLe
                        | CoreBinOp::SGt
                        | CoreBinOp::SGe
                ) {
                    self.captured.extend(&ls);
                    self.captured.extend(&rs);
                }
                if *ty == CoreType::Ptr
                    || matches!(
                        op,
                        CoreBinOp::UMin | CoreBinOp::SMin | CoreBinOp::UMax | CoreBinOp::SMax
                    ) && (!ls.is_empty() || !rs.is_empty())
                {
                    self.captured.extend(&ls);
                    self.captured.extend(&rs);
                    ls.extend(rs);
                    ls
                } else {
                    BTreeSet::new()
                }
            }
            CoreExpr::Load { addr, .. }
            | CoreExpr::LoadRange { addr, .. }
            | CoreExpr::Prefetch { addr, .. }
            | CoreExpr::AtomicLoad { addr, .. }
            | CoreExpr::TableRef { idx: addr, .. } => {
                let _ = self.expr(addr);
                BTreeSet::new()
            }
            CoreExpr::Store { addr, val, .. } | CoreExpr::AtomicStore { addr, val, .. } => {
                let _ = self.expr(addr);
                let vs = self.expr(val);
                self.captured.extend(vs);
                BTreeSet::new()
            }
            CoreExpr::AtomicRmw { addr, delta, .. } => {
                let _ = self.expr(addr);
                let ds = self.expr(delta);
                self.captured.extend(ds);
                BTreeSet::new()
            }
            CoreExpr::AtomicXchg { addr, val, .. } => {
                let _ = self.expr(addr);
                let vs = self.expr(val);
                self.captured.extend(vs);
                BTreeSet::new()
            }
            CoreExpr::AtomicCas {
                addr,
                expected,
                desired,
                ..
            } => {
                let _ = self.expr(addr);
                let es = self.expr(expected);
                let ds = self.expr(desired);
                self.captured.extend(es);
                self.captured.extend(ds);
                BTreeSet::new()
            }
            CoreExpr::Memcpy {
                dst, src, nbytes, ..
            }
            | CoreExpr::Memmove {
                dst, src, nbytes, ..
            } => {
                let _ = self.expr(dst);
                let _ = self.expr(src);
                let _ = self.expr(nbytes);
                BTreeSet::new()
            }
            CoreExpr::Memset {
                dst, val, nbytes, ..
            } => {
                let _ = self.expr(dst);
                let _ = self.expr(val);
                let _ = self.expr(nbytes);
                BTreeSet::new()
            }
            CoreExpr::Memcmp { a, b, nbytes, .. } => {
                let _ = self.expr(a);
                let _ = self.expr(b);
                let _ = self.expr(nbytes);
                BTreeSet::new()
            }
            CoreExpr::VSelect {
                val_ty,
                mask,
                a,
                b,
                ..
            } => {
                let _ = self.expr(mask);
                let mut as_ = self.expr(a);
                let bs = self.expr(b);
                if *val_ty == CoreType::Ptr {
                    as_.extend(bs);
                    as_
                } else {
                    BTreeSet::new()
                }
            }
            CoreExpr::VInsert {
                vec: a,
                idx: b,
                val: c,
                ..
            } => {
                let _ = self.expr(a);
                let _ = self.expr(b);
                let _ = self.expr(c);
                BTreeSet::new()
            }
            CoreExpr::VExtract { vec: a, idx: b, .. }
            | CoreExpr::VShuffle { v1: a, v2: b, .. } => {
                let _ = self.expr(a);
                let _ = self.expr(b);
                BTreeSet::new()
            }
            CoreExpr::CallC { args, .. } => {
                // External C functions may capture any pointer argument
                for a in args {
                    let s = self.expr(a);
                    self.captured.extend(s);
                }
                BTreeSet::new()
            }
            CoreExpr::Call { fn_name, args, .. } => {
                self.call(Target::Function(Name::new(fn_name)), args);
                BTreeSet::new()
            }
            CoreExpr::Dispatch { table, idx, args, .. } => {
                let _ = self.expr(idx);
                self.call(Target::Table(Name::new(table)), args);
                BTreeSet::new()
            }
            CoreExpr::CallIndirect { callee, args, .. } => {
                let sc = self.expr(callee);
                self.captured.extend(sc);
                for a in args {
                    let s = self.expr(a);
                    self.captured.extend(s);
                }
                BTreeSet::new()
            }
        }
    }
}

/// Sound post-lowering `nocapture` inference on Core IR: the parameters that each function of
/// `prog` does not capture, in order.
/// A pointer parameter `p` of an internal function is `nocapture` if no pointer derived
/// from `p` (via `PtrAdd`/`ElemAddr`/`Let`/`If`/`Switch`/`Loop`) is ever:
/// - stored into memory (`Store`/`AtomicStore`/`AtomicXchg`/`AtomicCas` value operand),
/// - converted to integer (`PtrToInt`),
/// - returned (`Return`),
/// - passed to an external C call (`CallC`), or
/// - passed to a Core `Call` at a parameter position that is NOT `nocapture`!
fn kept_out_params(graph: &CallGraph, facts: &[BodyFacts]) -> Vec<ParamSet> {
    type Passed<'a> = (usize, usize, &'a ParamSet);
    // Starts with every candidate, and only shrinks.
    let mut nocapture: Vec<ParamSet> = graph.prog.fns.iter().map(capture_candidates).collect();
    let mut bases: Vec<ParamSet> = facts.iter().map(|f| f.captures.base.clone()).collect();
    let mut passed: Vec<Vec<Passed>> = Vec::with_capacity(facts.len());
    for (f, base) in facts.iter().zip(&mut bases) {
        let mut resolved = Vec::with_capacity(f.captures.passed.len());
        for p in &f.captures.passed {
            match graph.number(p.callee) {
                Some(callee) => resolved.push((callee, p.arg, &p.params)),
                None => base.extend(&p.params),
            }
        }
        passed.push(resolved);
    }
    let most = graph.prog.dispatch_tables.iter().map(|t| t.param_types.len()).max().unwrap_or(0);
    let single: Vec<ParamSet> = (0..most).map(|arg| ParamSet::from([arg])).collect();
    for t in &graph.prog.dispatch_tables {
        // A table captures what any of its entries captures.
        let args = 0..t.param_types.len();
        let entries = graph.entries(t);
        let unknown = entries.iter().any(Option::is_none);
        bases.push(if unknown { args.clone().collect() } else { ParamSet::new() });
        let of_entry = |callee| args.clone().map(move |arg| (callee, arg));
        let of_entries = entries.into_iter().flatten().flat_map(of_entry);
        passed.push(of_entries.map(|(callee, arg)| (callee, arg, &single[arg])).collect());
        nocapture.push(args.collect());
    }

    let callees: Vec<Vec<usize>> =
        passed.iter().map(|passed| passed.iter().map(|p| p.0).collect()).collect();
    solve(&callees, |node| {
        let mut captured = bases[node].clone();
        for (callee, arg, params) in &passed[node] {
            if !nocapture[*callee].contains(arg) {
                captured.extend(*params);
            }
        }
        let before = nocapture[node].len();
        nocapture[node].retain(|p| !captured.contains(p));
        nocapture[node].len() != before
    });
    nocapture.truncate(graph.prog.fns.len());
    nocapture
}

/// Fill in the attributes that depend on the whole program. `facts` are about its functions, in
/// order.
pub fn annotate_core_attrs(prog: &mut CoreProg, facts: &[BodyFacts]) {
    let graph = CallGraph::new(prog);
    let memory = memory_effects(&graph, facts);
    let nocapture = kept_out_params(&graph, facts);
    for ((f, memory), nocapture) in prog.fns.iter_mut().zip(memory).zip(nocapture) {
        let CoreFn { params, attrs, .. } = f;
        attrs.memory = memory;
        attrs.nocapture = nocapture.into_iter().map(|p| params[p].0.clone()).collect();
    }
}

/// Whether `annotate_core_attrs` looks at nothing that differs between two versions of a
/// function.
pub fn are_annotated_alike(a: (&CoreFn, &BodyFacts), b: (&CoreFn, &BodyFacts)) -> bool {
    (a.0.export, &a.0.params) == (b.0.export, &b.0.params)
        && a.1.memory == b.1.memory
        && a.1.captures == b.1.captures
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::ast::CallConv;
    use crate::sexpr::Loc;

    fn ptr(name: &str) -> CoreExpr {
        CoreExpr::Atom(CoreAtom::Var(name.into(), CoreType::Ptr))
    }

    fn begin(exprs: Vec<CoreExpr>) -> CoreExpr {
        CoreExpr::Begin { exprs, loc: Loc::unknown() }
    }

    fn store(addr: &str, val: CoreExpr) -> CoreExpr {
        CoreExpr::Store {
            ty: CoreType::Ptr,
            addr: Box::new(ptr(addr)),
            val: Box::new(val),
            align: 8,
            loc: Loc::unknown(),
        }
    }

    fn slot(name: &str, body: CoreExpr) -> CoreExpr {
        CoreExpr::Let {
            name: name.into(),
            ty: CoreType::Ptr,
            rhs: Box::new(CoreExpr::StackSlot { size: 8, align: 8, loc: Loc::unknown() }),
            body: Box::new(body),
            loc: Loc::unknown(),
        }
    }

    fn call(name: &str, args: &[&str]) -> CoreExpr {
        CoreExpr::Call {
            fn_name: name.into(),
            args: args.iter().map(|a| ptr(a)).collect(),
            ret_types: Vec::new(),
            musttail: false,
            loc: Loc::unknown(),
        }
    }

    /// A program of internal functions that take pointers and return nothing.
    fn program(fns: Vec<(&str, &[&str], CoreExpr)>) -> CoreProg {
        let fns = fns.into_iter().map(|(name, params, body)| CoreFn {
            name: name.into(),
            export: false,
            params: params.iter().map(|p| (p.to_string(), CoreType::Ptr)).collect(),
            ret_types: Vec::new(),
            body: body.into(),
            loc: Loc::unknown(),
            attrs: CoreFnAttrs::default(),
        });
        CoreProg { imports: Vec::new(), fns: fns.collect(), dispatch_tables: Vec::new() }
    }

    fn annotated(mut prog: CoreProg) -> CoreProg {
        let facts = BodyFacts::of_program(&prog);
        annotate_core_attrs(&mut prog, &facts);
        prog
    }

    /// The names of the parameters each function does not capture.
    fn nocapture(prog: CoreProg) -> Vec<Vec<String>> {
        let prog = annotated(prog);
        prog.fns.into_iter().map(|f| f.attrs.nocapture.into_iter().collect()).collect()
    }

    fn memory(prog: CoreProg) -> Vec<Option<MemoryAttr>> {
        let prog = annotated(prog);
        prog.fns.iter().map(|f| f.attrs.memory).collect()
    }

    #[test]
    fn capture_reaches_every_caller() {
        // `top` comes before what it calls, and `keep` captures only its second parameter.
        let prog = program(vec![
            ("top", &["a", "b"], call("mid", &["b", "a"])),
            ("mid", &["x", "y"], call("keep", &["x", "y"])),
            ("keep", &["to", "p"], store("to", ptr("p"))),
        ]);
        assert_eq!(nocapture(prog), [["b"], ["x"], ["to"]]);
    }

    #[test]
    fn pointer_that_leaves_a_loop_is_followed() {
        // loop { if (..) { break p } continue }
        let search = |target: Option<&str>| {
            let leave = CoreExpr::If {
                cond: Box::new(CoreExpr::Atom(CoreAtom::Int(1, CoreType::I1))),
                then_br: Box::new(CoreExpr::Break {
                    label: target.map(String::from),
                    vals: vec![ptr("p")],
                    loc: Loc::unknown(),
                }),
                else_br: Box::new(begin(Vec::new())),
                tys: Vec::new(),
                loc: Loc::unknown(),
            };
            let again = CoreExpr::Continue { label: None, args: Vec::new(), loc: Loc::unknown() };
            begin(vec![leave, again])
        };
        let repeat = |label: &str, body| CoreExpr::Loop {
            label: Some(label.into()),
            bindings: Vec::new(),
            body: Box::new(body),
            res_tys: vec![CoreType::Ptr],
            loc: Loc::unknown(),
        };
        let store_all = CoreExpr::LetValues {
            names: vec!["found".into()],
            tys: vec![CoreType::Ptr],
            rhs: Box::new(repeat("l", search(None))),
            body: Box::new(store("to", ptr("found"))),
            loc: Loc::unknown(),
        };
        let nested = repeat("outer", begin(vec![repeat("inner", search(Some("outer")))]));
        let prog = program(vec![
            ("keep", &["to", "p"], store("to", repeat("l", search(None)))),
            ("keep_nested", &["to", "p"], store("to", nested)),
            ("keep_values", &["to", "p"], store_all),
            ("drop", &["to", "p"], begin(vec![repeat("l", search(None)), begin(Vec::new())])),
        ]);
        assert_eq!(nocapture(prog), [vec!["to"], vec!["to"], vec!["to"], vec!["p", "to"]]);
    }

    #[test]
    fn functions_that_only_call_each_other_capture_nothing() {
        let prog = program(vec![
            ("even", &["p"], call("odd", &["p"])),
            ("odd", &["p"], call("even", &["p"])),
        ]);
        assert_eq!(nocapture(prog), [["p"], ["p"]]);
    }

    #[test]
    fn inner_binding_hides_a_parameter_only_in_its_body() {
        let inner = |after| begin(vec![slot("p", store("to", ptr("p"))), after]);
        let prog = program(vec![
            ("inside", &["to", "p"], inner(begin(Vec::new()))),
            ("after", &["to", "p"], inner(store("to", ptr("p")))),
        ]);
        assert_eq!(nocapture(prog), [vec!["p", "to"], vec!["to"]]);
    }

    #[test]
    fn memory_effect_depends_on_what_a_caller_passes() {
        let prog = program(vec![
            ("own_slot", &[], slot("s", call("write", &["s"]))),
            ("own_param", &["p"], call("write", &["p"])),
            ("elsewhere", &[], call("write", &["unknown"])),
            ("write", &["to"], store("to", ptr("to"))),
        ]);
        let expected =
            [Some(MemoryAttr::None), Some(MemoryAttr::ArgMemRw), None, Some(MemoryAttr::ArgMemRw)];
        assert_eq!(memory(prog), expected);
    }

    #[test]
    fn dispatch_table_does_what_any_entry_does() {
        let dispatch = CoreExpr::Dispatch {
            table: "ops".into(),
            idx: Box::new(CoreExpr::Atom(CoreAtom::Int(0, CoreType::I64))),
            args: vec![ptr("a"), ptr("b")],
            ret_types: Vec::new(),
            musttail: false,
            loc: Loc::unknown(),
        };
        let mut prog = program(vec![
            ("pick", &["a", "b"], dispatch),
            ("nothing", &["to", "p"], begin(Vec::new())),
            ("keep", &["to", "p"], store("to", ptr("p"))),
        ]);
        prog.dispatch_tables.push(CoreDispatchTable {
            name: "ops".into(),
            cc: CallConv::default(),
            entries: vec!["nothing".into(), "keep".into()],
            param_types: vec![CoreType::Ptr; 2],
            ret_types: Vec::new(),
        });
        assert_eq!(nocapture(prog.clone()), [vec!["a"], vec!["p", "to"], vec!["to"]]);
        // Reading the table and writing through an argument is more than either attribute allows.
        assert_eq!(memory(prog), [None, Some(MemoryAttr::None), Some(MemoryAttr::ArgMemRw)]);
    }

    #[test]
    fn ptr_comparisons_minmax_vselect_and_void_let_preserve_capture_soundness() {
        // 1. `PtrAdd(p, -guess) == null` must capture `p`.
        let add_then_null = CoreExpr::BinOp {
            op: CoreBinOp::Eq,
            ty: CoreType::Ptr,
            lhs: Box::new(CoreExpr::PtrAdd {
                base: Box::new(ptr("p")),
                offset: Box::new(CoreExpr::Atom(CoreAtom::Int(-16, CoreType::I64))),
                loc: Loc::unknown(),
            }),
            rhs: Box::new(CoreExpr::Atom(CoreAtom::Null)),
            loc: Loc::unknown(),
        };
        // 2. Signed pointer comparison must capture both operands.
        let signed_cmp = CoreExpr::BinOp {
            op: CoreBinOp::SLt,
            ty: CoreType::Ptr,
            lhs: Box::new(ptr("p")),
            rhs: Box::new(ptr("q")),
            loc: Loc::unknown(),
        };
        // 3. Pointer UMin captures and propagates pointer provenance.
        let ptr_umin = CoreExpr::BinOp {
            op: CoreBinOp::UMin,
            ty: CoreType::Ptr,
            lhs: Box::new(ptr("p")),
            rhs: Box::new(ptr("q")),
            loc: Loc::unknown(),
        };
        // 4. `Let` and `LetValues` with `CoreType::Void` must NOT hide an outer pointer param.
        let void_let = CoreExpr::Let {
            name: "p".into(),
            ty: CoreType::Void,
            rhs: Box::new(begin(Vec::new())),
            body: Box::new(store("to", ptr("p"))),
            loc: Loc::unknown(),
        };
        let void_let_values = CoreExpr::LetValues {
            names: vec!["p".into()],
            tys: vec![CoreType::Void],
            rhs: Box::new(begin(Vec::new())),
            body: Box::new(store("to", ptr("p"))),
            loc: Loc::unknown(),
        };
        // 5. `VSelect` with `CoreType::Ptr` must propagate both branches' param sets.
        let ptr_vselect = store(
            "to",
            CoreExpr::VSelect {
                mask_ty: CoreType::I1,
                val_ty: CoreType::Ptr,
                mask: Box::new(CoreExpr::Atom(CoreAtom::Int(1, CoreType::I1))),
                a: Box::new(ptr("p")),
                b: Box::new(ptr("q")),
                loc: Loc::unknown(),
            },
        );
        let prog = program(vec![
            ("cmp_null", &["p"], add_then_null),
            ("cmp_signed", &["p", "q"], signed_cmp),
            ("umin_ptr", &["p", "q"], ptr_umin),
            ("void_let", &["to", "p"], void_let),
            ("void_let_values", &["to", "p"], void_let_values),
            ("vselect_ptr", &["to", "p", "q"], ptr_vselect),
        ]);
        assert_eq!(
            nocapture(prog),
            vec![
                Vec::<String>::new(),
                Vec::<String>::new(),
                Vec::<String>::new(),
                vec!["to".to_string()],
                vec!["to".to_string()],
                vec!["to".to_string()],
            ]
        );
    }

    #[test]
    fn unresolved_callee_fails_closed_for_memory_effect() {
        let prog = program(vec![("caller", &["p"], call("missing_fn", &["p"]))]);
        assert_eq!(memory(prog), [None]);
    }
}
