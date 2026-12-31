//! What a function can do besides compute: raise abort effects, suspend, and call.
//!
//! The specializer asks which abort effects a body may raise while it lifts closures, and
//! again for the whole program, together with what may suspend. Each answer needs only a small
//! part of the body, which `Effects` keeps, so no analysis walks whole bodies.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::SpecFn;
use crate::kernel::ast::*;
use crate::kernel::codec::{codec_enum, codec_struct, Codec, Reader, Writer};
use crate::kernel::name::Name;
use crate::sexpr::Loc;

/// Interns abort-effect refs (user effects and the synthetic retags made per lifted closure)
/// so abort sets hold small integers instead of path-qualified strings.
#[derive(Clone, Default)]
pub(super) struct AbortIds {
    by_ref: HashMap<KRef, u32>,
    refs: Vec<KRef>,
}

impl AbortIds {
    pub fn id(&mut self, r: &KRef) -> u32 {
        if let Some(&id) = self.by_ref.get(r) {
            return id;
        }
        let id = self.refs.len() as u32;
        self.refs.push(*r);
        self.by_ref.insert(*r, id);
        id
    }

    pub fn get(&self, id: u32) -> KRef {
        self.refs[id as usize]
    }
}

/// A sorted set of `AbortIds` ids with O(1) `clone`; the storage is shared until modified.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct AbortSet(Option<Arc<Vec<u32>>>);

impl AbortSet {
    pub fn ids(&self) -> &[u32] {
        self.0.as_deref().map_or(&[], |v| v.as_slice())
    }

    pub fn len(&self) -> usize {
        self.ids().len()
    }

    pub fn is_empty(&self) -> bool {
        self.ids().is_empty()
    }

    pub fn contains(&self, id: u32) -> bool {
        self.ids().binary_search(&id).is_ok()
    }

    pub fn insert(&mut self, id: u32) {
        if let Err(at) = self.ids().binary_search(&id) {
            Arc::make_mut(self.0.get_or_insert_with(Default::default)).insert(at, id);
        }
    }

    pub fn union(&mut self, other: &AbortSet) {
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
            self.0 = Some(Arc::new(merged));
        }
    }
}

/// One thing evaluating a specialized body may do.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Effect {
    /// An abort effect, or `Suspend`.
    Perform(KRef),
    /// Of a specialized function or an imported C function.
    Call(Name),
    /// Does not return here, so what the callee raises passes this function by.
    TailCall(Name),
    ActorAsk,
    Handle(Effects, Vec<(KRef, Effects)>),
    /// `with-epoch`, which must not suspend.
    Epoch(Loc, Effects),
    /// All of a `#:no-suspend` function or actor handler.
    NoSuspend(Loc, Effects),
    /// Of a specialized dispatch table. What its entries perform is declared, and never aborts.
    Dispatch(Name),
}

/// In evaluation order, without repeats.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Effects(Vec<Effect>);

codec_enum! {
    Effect {
        0 Perform(eff), 1 Call(f), 2 TailCall(f), 3 ActorAsk, 4 Handle(body, clauses),
        5 Epoch(loc, body), 6 NoSuspend(loc, body), 7 Dispatch(table),
    }
}

impl Codec for Effects {
    fn put(&self, w: &mut Writer) {
        self.0.put(w);
    }
    fn get(r: &mut Reader) -> Option<Self> {
        Codec::get(r).map(Effects)
    }
}

/// Abort effects a callee may raise, added to the set.
pub(super) type CalleeAborts<'a> = &'a dyn Fn(Name, &mut AbortSet);

impl Effects {
    pub fn of(e: &Expr) -> Self {
        let mut out = Effects::default();
        out.collect(e);
        out
    }

    pub fn of_fn(f: &SpecFn) -> Self {
        let body = Self::of(&f.body);
        match f.attrs.no_suspend {
            true => Effects(vec![Effect::NoSuspend(f.loc.clone(), body)]),
            false => body,
        }
    }

    fn push(&mut self, effect: Effect) {
        if !self.0.contains(&effect) {
            self.0.push(effect);
        }
    }

    fn collect(&mut self, e: &Expr) {
        match &e.kind {
            ExprKind::Perform { eff_ref, .. } => self.push(Effect::Perform(*eff_ref)),
            ExprKind::Call {
                callee: Callee::Local(name),
                ..
            } => {
                self.push(Effect::Call(Name::new(name)));
            }
            ExprKind::TailCall { callee, .. } => self.push(Effect::TailCall(callee.name)),
            ExprKind::ActorAsk { .. } | ExprKind::ActorAskOr { .. } => self.push(Effect::ActorAsk),
            ExprKind::Dispatch { table, .. } => self.push(Effect::Dispatch(table.name)),
            ExprKind::Handle { body, clauses } => {
                let clauses = clauses
                    .iter()
                    .map(|c| (c.eff_ref, Effects::of(&c.body)))
                    .collect();
                return self.push_handle(Effects::of(body), clauses);
            }
            ExprKind::WithEpoch(body) => {
                let body = Effects::of(body);
                if !body.0.is_empty() {
                    self.push(Effect::Epoch(e.loc.clone(), body));
                }
                return;
            }
            _ => {}
        }
        e.for_each_child(&mut |child| self.collect(child));
    }

    fn push_handle(&mut self, body: Effects, clauses: Vec<(KRef, Effects)>) {
        // A body that does nothing raises nothing, so no clause of it ever runs.
        if !body.0.is_empty() {
            self.push(Effect::Handle(body, clauses));
        }
    }

    /// The effects of handling each `from` in these by performing the `to` that goes with it.
    pub fn retagged(self, pairs: &[(KRef, KRef)]) -> Self {
        if pairs.is_empty() {
            return self;
        }
        let clause = |&(from, to): &(KRef, KRef)| (from, Effects(vec![Effect::Perform(to)]));
        let mut out = Effects::default();
        out.push_handle(self, pairs.iter().map(clause).collect());
        out
    }

    /// Abort effects these may raise.
    pub fn aborts(
        &self,
        ids: &RefCell<AbortIds>,
        tables: &HashMap<Name, Vec<Name>>,
        callee: CalleeAborts,
    ) -> AbortSet {
        let mut out = AbortSet::default();
        self.add_aborts(ids, tables, callee, &mut out);
        out
    }

    fn add_aborts(
        &self,
        ids: &RefCell<AbortIds>,
        tables: &HashMap<Name, Vec<Name>>,
        callee: CalleeAborts,
        out: &mut AbortSet,
    ) {
        let id = |r: &KRef| ids.borrow_mut().id(r);
        for effect in &self.0 {
            match effect {
                Effect::Perform(eff) if !eff.is_suspend() => out.insert(id(eff)),
                Effect::Call(name) | Effect::TailCall(name) => callee(*name, out),
                Effect::Dispatch(table) => {
                    for entry in tables.get(table).into_iter().flatten() {
                        callee(*entry, out);
                    }
                }
                Effect::Epoch(_, body) | Effect::NoSuspend(_, body) => {
                    body.add_aborts(ids, tables, callee, out)
                }
                Effect::Handle(body, clauses) => {
                    let raised = body.aborts(ids, tables, callee);
                    let caught: Vec<u32> = clauses.iter().map(|(eff, _)| id(eff)).collect();
                    for &r in raised.ids() {
                        if !caught.contains(&r) {
                            out.insert(r);
                        }
                    }
                    for ((_, clause), caught) in clauses.iter().zip(caught) {
                        if raised.contains(caught) {
                            clause.add_aborts(ids, tables, callee, out);
                        }
                    }
                }
                Effect::Perform(_) | Effect::ActorAsk => {}
            }
        }
    }
}

/// Abort effects of every function in a finished program.
pub(super) struct FnAborts {
    pub ids: RefCell<AbortIds>,
    tables: HashMap<Name, Vec<Name>>,
    by_fn: HashMap<Name, AbortSet>,
}

/// Read-only thread-shareable view of `FnAborts` for parallel post-specialization finishing.
pub(super) struct SyncFnAborts<'a> {
    ids: AbortIds,
    tables: &'a HashMap<Name, Vec<Name>>,
    by_fn: &'a HashMap<Name, AbortSet>,
}

/// Per-worker handle borrowing `SyncFnAborts` with a local mutable `AbortIds` clone.
pub(super) struct LocalFnAborts<'a> {
    ids: RefCell<AbortIds>,
    tables: &'a HashMap<Name, Vec<Name>>,
    by_fn: &'a HashMap<Name, AbortSet>,
}

impl<'a> SyncFnAborts<'a> {
    pub fn local(&self) -> LocalFnAborts<'a> {
        LocalFnAborts {
            ids: RefCell::new(self.ids.clone()),
            tables: self.tables,
            by_fn: self.by_fn,
        }
    }
}

fn aborts_of_effects(
    effects: &Effects,
    ids: &RefCell<AbortIds>,
    tables: &HashMap<Name, Vec<Name>>,
    by_fn: &HashMap<Name, AbortSet>,
) -> AbortSet {
    effects.aborts(ids, tables, &|name, out| {
        if let Some(raised) = by_fn.get(&name) {
            out.union(raised);
        }
    })
}

fn aborts_of_fn(
    ids: &RefCell<AbortIds>,
    by_fn: &HashMap<Name, AbortSet>,
    name: Name,
) -> Vec<KRef> {
    let ids = ids.borrow();
    by_fn[&name].ids().iter().map(|&id| ids.get(id)).collect()
}

impl LocalFnAborts<'_> {
    pub fn of(&self, effects: &Effects) -> AbortSet {
        aborts_of_effects(effects, &self.ids, self.tables, self.by_fn)
    }

    pub fn of_fn(&self, name: Name) -> Vec<KRef> {
        aborts_of_fn(&self.ids, self.by_fn, name)
    }

    pub fn id(&self, r: &KRef) -> u32 {
        self.ids.borrow_mut().id(r)
    }
}

impl FnAborts {
    pub fn sync_view(&self) -> SyncFnAborts<'_> {
        SyncFnAborts {
            ids: self.ids.borrow().clone(),
            tables: &self.tables,
            by_fn: &self.by_fn,
        }
    }

    pub fn new(
        ids: AbortIds,
        tables: HashMap<Name, Vec<Name>>,
        fns: &[(Name, Effects)],
    ) -> Self {
        let mut aborts = Self {
            ids: RefCell::new(ids),
            tables,
            by_fn: fns
                .iter()
                .map(|(name, _)| (*name, AbortSet::default()))
                .collect(),
        };
        let mut changed = true;
        while changed {
            changed = false;
            for (name, effects) in fns {
                let raised = aborts.of(effects);
                let known = aborts
                    .by_fn
                    .get_mut(name)
                    .expect("every function is listed");
                let before = known.len();
                known.union(&raised);
                changed |= known.len() != before;
            }
        }
        aborts
    }

    pub fn of(&self, effects: &Effects) -> AbortSet {
        aborts_of_effects(effects, &self.ids, &self.tables, &self.by_fn)
    }

    pub fn of_fn(&self, name: Name) -> Vec<KRef> {
        aborts_of_fn(&self.ids, &self.by_fn, name)
    }

    pub fn id(&self, r: &KRef) -> u32 {
        self.ids.borrow_mut().id(r)
    }

    /// Leave out handler clauses for effects that are never raised.
    pub fn prune(&self, effects: Effects) -> Effects {
        let mut out = Effects::default();
        for effect in effects.0 {
            match effect {
                Effect::Handle(body, clauses) => {
                    let body = self.prune(body);
                    let raised = self.of(&body);
                    let live: Vec<_> = clauses
                        .into_iter()
                        .filter(|(eff, _)| raised.contains(self.id(eff)))
                        .map(|(eff, clause)| (eff, self.prune(clause)))
                        .collect();
                    if live.is_empty() {
                        body.0.into_iter().for_each(|e| out.push(e));
                    } else {
                        out.push(Effect::Handle(body, live));
                    }
                }
                Effect::Epoch(loc, body) => out.push(Effect::Epoch(loc, self.prune(body))),
                Effect::NoSuspend(loc, body) => {
                    out.push(Effect::NoSuspend(loc, self.prune(body)));
                }
                other => out.push(other),
            }
        }
        out
    }
}

/// Which functions may suspend, and what each does first that may.
pub(super) struct Suspends<'a> {
    imports: &'a HashMap<Name, DImportC>,
    /// The entries of each dispatch table.
    tables: HashMap<Name, Vec<Name>>,
    why: HashMap<Name, String>,
    /// Functions asked about and not (yet) known to suspend.
    asked: RefCell<Vec<Name>>,
}

impl<'a> Suspends<'a> {
    pub fn new(
        imports: &'a HashMap<Name, DImportC>,
        tables: HashMap<Name, Vec<Name>>,
        fns: &[(Name, Effects)],
    ) -> Self {
        let mut suspends = Self {
            imports,
            tables,
            why: HashMap::new(),
            asked: RefCell::default(),
        };
        // Effects without a witness were read in full, so that answer can only change once one
        // of the functions it asked about does. Later rounds revisit just those callers.
        let mut callers: HashMap<Name, Vec<usize>> = HashMap::new();
        let mut pending = vec![true; fns.len()];
        let mut first_visit = vec![true; fns.len()];
        let mut changed = true;
        while changed {
            changed = false;
            for (i, (name, effects)) in fns.iter().enumerate() {
                if !std::mem::take(&mut pending[i]) || suspends.why.contains_key(name) {
                    continue;
                }
                let witness = suspends.witness(effects);
                let asked = suspends.asked.take();
                if let Some(witness) = witness {
                    suspends.why.insert(*name, witness);
                    changed = true;
                    for &caller in callers.get(name).into_iter().flatten() {
                        pending[caller] = true;
                    }
                } else if std::mem::take(&mut first_visit[i]) {
                    for callee in asked.into_iter().collect::<HashSet<_>>() {
                        callers.entry(callee).or_default().push(i);
                    }
                }
            }
        }
        suspends
    }

    fn witness(&self, effects: &Effects) -> Option<String> {
        effects.0.iter().find_map(|effect| match effect {
            Effect::Perform(eff) => eff.is_suspend().then(|| format!("perform {}", eff.name)),
            Effect::ActorAsk => Some("actor-ask!".to_string()),
            Effect::Call(name) | Effect::TailCall(name) => {
                if self.why.contains_key(name) {
                    return Some(name.to_string());
                }
                self.asked.borrow_mut().push(*name);
                let is_call = matches!(effect, Effect::Call(_));
                let import = self.imports.get(name).filter(|_| is_call)?;
                let suspends = |ef: &KRef| ef.name == "Suspend" || ef.name == "SuspendWait";
                import
                    .effects
                    .iter()
                    .any(suspends)
                    .then(|| format!("import-c {name}"))
            }
            Effect::Dispatch(table) => {
                let entries = self.tables.get(table).into_iter().flatten();
                entries.copied().find_map(|entry| {
                    if self.why.contains_key(&entry) {
                        return Some(entry.to_string());
                    }
                    self.asked.borrow_mut().push(entry);
                    None
                })
            }
            Effect::Epoch(_, body) | Effect::NoSuspend(_, body) => self.witness(body),
            Effect::Handle(body, clauses) => self
                .witness(body)
                .or_else(|| clauses.iter().find_map(|(_, clause)| self.witness(clause))),
        })
    }

    /// The calls by which a function may come to suspend, if it may.
    pub fn chain_of(&self, f: Name) -> Option<String> {
        self.why.contains_key(&f).then(|| self.chain(f.to_string()))
    }

    fn chain(&self, start: String) -> String {
        let mut chain = vec![start];
        while let Some(next) = self.why.get(&Name::new(&chain[chain.len() - 1])) {
            if chain.len() > 16 {
                break;
            }
            chain.push(next.clone());
        }
        chain.join(" -> ")
    }

    /// Fails if a function with these effects may suspend where it must not.
    pub fn check_barriers(&self, fn_name: Name, effects: &Effects) -> Result<(), String> {
        for effect in &effects.0 {
            match effect {
                Effect::Epoch(loc, body) => {
                    if let Some(witness) = self.witness(body) {
                        return Err(format!(
                            "bedrock [specialize]: {}: with-epoch in `{}` may reach Suspend through a specialized handler or closure (via {})",
                            loc, fn_name, self.chain(witness)
                        ));
                    }
                    self.check_barriers(fn_name, body)?;
                }
                Effect::NoSuspend(loc, body) => {
                    self.check_barriers(fn_name, body)?;
                    if self.witness(body).is_some() {
                        return Err(format!(
                            "bedrock [specialize]: {}: #:no-suspend function `{}` may reach Suspend through a specialized handler or closure (via {})",
                            loc, fn_name, self.chain(fn_name.to_string())
                        ));
                    }
                }
                Effect::Handle(body, clauses) => {
                    self.check_barriers(fn_name, body)?;
                    for (_, clause) in clauses {
                        self.check_barriers(fn_name, clause)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// What a source body performs and calls, each with the effects handled around it. References
/// are as written, to be resolved against the whole program.
#[derive(Clone, Debug, Default)]
pub struct CallSites {
    /// Places that can start a specialization, for the runaway limit.
    pub count: usize,
    pub handled: Vec<Vec<KRef>>,
    /// With an index into `handled`.
    pub performs: Vec<(KRef, usize)>,
    pub calls: Vec<(KRef, usize)>,
    /// Whether it uses a dispatch table, an actor or a function pointer, and so needs functions
    /// that are not in `calls`.
    pub indirect: bool,
}

codec_struct! { CallSites { count, handled, performs, calls, indirect } }

impl CallSites {
    pub fn of(body: &Expr) -> Self {
        let mut sites = Self {
            handled: vec![Vec::new()],
            ..Self::default()
        };
        sites.collect(body, 0);
        sites
    }

    fn collect(&mut self, e: &Expr, handled: usize) {
        fn push(list: &mut Vec<(KRef, usize)>, item: (KRef, usize)) {
            if !list.contains(&item) {
                list.push(item);
            }
        }
        match &e.kind {
            ExprKind::Perform { eff_ref, .. } => push(&mut self.performs, (*eff_ref, handled)),
            ExprKind::Call { callee, .. } => {
                self.count += 1;
                if let Callee::TopLevel(callee) = callee {
                    push(&mut self.calls, (*callee, handled));
                }
            }
            ExprKind::TailCall { callee, .. } | ExprKind::LetViewCall { callee, .. } => {
                self.count += 1;
                push(&mut self.calls, (*callee, handled));
            }
            ExprKind::Dispatch { .. } => {
                self.count += 1;
                self.indirect = true;
            }
            ExprKind::CfnRef { .. }
            | ExprKind::ActorSpawn { .. }
            | ExprKind::ActorSend { .. }
            | ExprKind::ActorAsk { .. }
            | ExprKind::ActorAskOr { .. } => self.indirect = true,
            ExprKind::Lambda { .. } => self.count += 1,
            ExprKind::Handle { body, clauses } => {
                self.count += 1;
                let mut inner = self.handled[handled].clone();
                inner.extend(clauses.iter().map(|cl| cl.eff_ref));
                self.handled.push(inner);
                self.collect(body, self.handled.len() - 1);
                clauses
                    .iter()
                    .for_each(|cl| self.collect(&cl.body, handled));
                return;
            }
            _ => {}
        }
        e.for_each_child(&mut |child| self.collect(child, handled));
    }
}
