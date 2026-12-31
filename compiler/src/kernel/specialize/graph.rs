//! What a specialization run did, kept so that the next run repeats only what changed.
//!
//! A program is specialized in units: one for each C export, actor handler and instance of a
//! function. What a unit makes of its body depends on the declarations the body mentions,
//! which its digest covers, and on what the rest of the program decides while the unit runs:
//! the names of the instances and closures it asks for. A `Unit` lists those requests in
//! order. If they get the same answers again, the unit's result is the same as before: the
//! functions it made can be used again too, if they were kept.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::effects::Effects;
use super::spec_fn::SavedFn;
use super::{format_cap_sharing, format_type_qualified, ref_sort_key, Hash};
use crate::kernel::ast::*;
use crate::kernel::codec::{codec_enum, codec_struct, Codec, Reader, Writer};
use crate::kernel::name::Name;
use crate::kernel::saved_module::Digest;
use crate::sexpr::Loc;
use crate::sha256::sha256_bytes;

/// The closure passed for a function-typed parameter: the parameter, the closure's function, and
/// what it captures.
pub(super) type PassedClosure = (String, Name, Vec<KParam>);

/// The handlers passed to a function or dispatch table.
#[derive(Clone, Debug, Default)]
pub(super) struct PassedHandlers {
    pub handlers: Vec<(KRef, Name)>,
    /// What the handlers capture between them.
    pub slots: Vec<KParam>,
    /// Which of `slots` each handler takes.
    pub sharing: Vec<Vec<usize>>,
}

/// An instance of a function, or of a dispatch table.
#[derive(Clone, Debug)]
pub(super) struct Request {
    pub target: KRef,
    pub type_args: Vec<Type>,
    pub closures: Vec<PassedClosure>,
    pub passed: PassedHandlers,
    /// Equal for requests for the same instance.
    pub key: Hash,
}

impl Request {
    pub fn new(
        target: KRef,
        type_args: Vec<Type>,
        closures: Vec<PassedClosure>,
        passed: PassedHandlers,
    ) -> Self {
        let mut key = format!("bedrock-spec/v1:{}|", ref_sort_key(&target));
        for ty in &type_args {
            key.push_str(&format_type_qualified(ty));
            key.push(',');
        }
        key.push('|');
        for (param, closure, _) in &closures {
            key.push_str(&format!("{}={},", param, closure));
        }
        key.push('|');
        for (eff, handler) in &passed.handlers {
            key.push_str(&format!("{}={},", ref_sort_key(eff), handler));
        }
        if passed.slots.len() < passed.sharing.iter().map(Vec::len).sum() {
            key.push_str("|s=");
            key.push_str(&format_cap_sharing(&passed.sharing));
        }
        Self {
            target,
            type_args,
            closures,
            passed,
            key: sha256_bytes(key.as_bytes()),
        }
    }

    pub fn plain(target: KRef) -> Self {
        Self::new(target, Vec::new(), Vec::new(), PassedHandlers::default())
    }

    /// The functions of the closures and handlers passed.
    pub fn callables(&self) -> impl Iterator<Item = Name> + '_ {
        self.closures
            .iter()
            .map(|c| c.1)
            .chain(self.passed.handlers.iter().map(|h| h.1))
    }

    /// Everything those capture.
    pub fn captures(&self) -> impl Iterator<Item = &KParam> {
        self.closures
            .iter()
            .flat_map(|c| &c.2)
            .chain(&self.passed.slots)
    }
}

/// Abort effects of a lifted callable, each with the one it raises instead.
pub(super) type Retags = Vec<(KRef, KRef)>;

/// A closure or handler made into a function.
#[derive(Clone, Debug)]
pub(super) struct Lift {
    pub base_name: Name,
    /// Hash of its canonical form.
    pub key: Hash,
    pub effects: Effects,
    /// Retagged effects that may be raised where it is made, besides those that the closures
    /// and handlers passed to the unit may raise.
    pub active_retags: Vec<KRef>,
    pub name: Name,
    pub retags: Retags,
}

/// The obligations of a function or view that depend on its type arguments or the target, as
/// they are for these type arguments.
pub(super) type ObligationKey = (KRef, Vec<Type>);

/// Something a unit asked of the rest of the program.
#[derive(Clone, Debug)]
pub(super) enum Event {
    /// A type with something to drop.
    Type(Arc<Type>),
    Instance(Arc<Request>, Name),
    Lift(Arc<Lift>),
    DispatchTable(Arc<Request>, Name),
    ImportC(KRef),
    Const(KRef),
    Global(KRef),
    Actor(KRef),
    Obligations(ObligationKey),
    /// A closure that is run on another thread.
    Thread {
        thunk: Name,
        captures: Vec<KParam>,
        loc: Loc,
    },
}

#[derive(Debug)]
pub(super) struct Unit {
    /// None for C exports and actor handlers.
    pub request: Option<Arc<Request>>,
    pub digest: Digest,
    pub events: Vec<Event>,
    pub effects: Effects,
}

codec_struct! {
    PassedHandlers { handlers, slots, sharing }
    Request { target, type_args, closures, passed, key }
    Lift { base_name, key, effects, active_retags, name, retags }
    Unit { request, digest, events, effects }
}

codec_enum! {
    Event {
        0 Type(ty), 1 Instance(request, name), 2 Lift(lift), 3 DispatchTable(request, name),
        4 ImportC(import), 5 Const(name), 6 Global(name), 7 Actor(actor), 8 Obligations(key),
        9 Thread { thunk, captures, loc },
    }
}

/// The functions a unit made: its own, and one for every closure and handler that no unit
/// before it had made.
pub(super) type UnitFns = Vec<Arc<SavedFn>>;

/// All units of a program that passed.
#[derive(Debug, Default)]
pub struct SpecGraph {
    units: HashMap<Name, Arc<Unit>>,
    order: Vec<Name>,
    /// Of each unit, if the run was to return them.
    pub(super) fns: HashMap<Name, UnitFns>,
    /// How many obligations each key stands for, and how many of those needed no solver.
    pub(super) proven: HashMap<ObligationKey, (usize, usize)>,
    /// The types in the events.
    pub(super) types: HashSet<Arc<Type>>,
}

impl SpecGraph {
    pub(super) fn add(&mut self, name: Name, unit: Arc<Unit>) {
        if self.units.insert(name, unit).is_none() {
            self.order.push(name);
        }
    }

    pub(super) fn unit(&self, name: Name) -> Option<&Arc<Unit>> {
        self.units.get(&name)
    }
}

impl Codec for (String, Name, Vec<KParam>) {
    fn put(&self, w: &mut Writer) {
        self.0.put(w);
        self.1.put(w);
        self.2.put(w);
    }
    fn get(r: &mut Reader) -> Option<Self> {
        Some((Codec::get(r)?, Codec::get(r)?, Codec::get(r)?))
    }
}

impl Codec for SpecGraph {
    fn put(&self, w: &mut Writer) {
        self.order.len().put(w);
        let mut slab_len = 0usize;
        for name in &self.order {
            name.put(w);
            self.units[name].put(w);
            let unit_fns = self.fns.get(name).map_or(&[][..], Vec::as_slice);
            unit_fns.len().put(w);
            for f in unit_fns {
                let len = f.bytes().len();
                f.name.put(w);
                f.digest().put(w);
                f.has_handler().put(w);
                slab_len.put(w);
                len.put(w);
                slab_len += len;
            }
        }
        self.proven.len().put(w);
        for (key, counts) in &self.proven {
            key.put(w);
            counts.put(w);
        }
        slab_len.put(w);
        w.out.reserve(slab_len);
        for name in &self.order {
            if let Some(unit_fns) = self.fns.get(name) {
                for f in unit_fns {
                    w.out.extend_from_slice(f.bytes());
                }
            }
        }
    }

    fn get(r: &mut Reader) -> Option<Self> {
        let mut graph = SpecGraph::default();
        let count = usize::get(r)?;
        let mut pending_fns: Vec<(Name, Vec<(Name, Digest, bool, usize, usize)>)> = Vec::new();
        for _ in 0..count {
            let (name, unit) = <(Name, Arc<Unit>)>::get(r)?;
            let fn_count = usize::get(r)?;
            if fn_count > 0 {
                let mut entries = Vec::with_capacity(fn_count);
                for _ in 0..fn_count {
                    let fname = Name::get(r)?;
                    let digest = Digest::get(r)?;
                    let has_handler = bool::get(r)?;
                    let start = usize::get(r)?;
                    let len = usize::get(r)?;
                    entries.push((fname, digest, has_handler, start, len));
                }
                pending_fns.push((name, entries));
            }
            for event in &unit.events {
                if let Event::Type(ty) = event {
                    graph.types.insert(ty.clone());
                }
            }
            graph.add(name, unit);
        }
        graph.proven = Vec::get(r)?.into_iter().collect();
        let slab_len = usize::get(r)?;
        let slab: Arc<[u8]> = Arc::from(r.take(slab_len)?);
        for (unit_name, entries) in pending_fns {
            let mut unit_fns = Vec::with_capacity(entries.len());
            for (fname, digest, has_handler, start, len) in entries {
                let end = start.checked_add(len)?;
                if end > slab.len() {
                    return None;
                }
                unit_fns.push(Arc::new(SavedFn::from_slab(
                    fname,
                    digest,
                    has_handler,
                    Arc::clone(&slab),
                    start..end,
                )));
            }
            graph.fns.insert(unit_name, unit_fns);
        }
        Some(graph)
    }
}

/// Leave out requests that repeat an earlier one: the answer is the same.
pub(super) fn without_repeats(mut events: Vec<Event>) -> Vec<Event> {
    #[derive(PartialEq, Eq, Hash)]
    enum Id {
        Type(*const Type),
        Instance(Hash),
        DispatchTable(Hash),
        ImportC(KRef),
        Const(KRef),
        Global(KRef),
        Actor(KRef),
        Obligations(ObligationKey),
        Thread(Name),
    }
    let mut seen = HashSet::new();
    events.retain(|event| {
        seen.insert(match event {
            Event::Type(ty) => Id::Type(Arc::as_ptr(ty)),
            Event::Instance(request, _) => Id::Instance(request.key),
            Event::DispatchTable(request, _) => Id::DispatchTable(request.key),
            Event::ImportC(import) => Id::ImportC(*import),
            Event::Const(name) => Id::Const(*name),
            Event::Global(name) => Id::Global(*name),
            Event::Actor(actor) => Id::Actor(*actor),
            Event::Obligations(key) => Id::Obligations(key.clone()),
            Event::Thread { thunk, .. } => Id::Thread(*thunk),
            Event::Lift(_) => return true,
        })
    });
    events
}
