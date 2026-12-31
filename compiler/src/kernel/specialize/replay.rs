//! Specializing a program by repeating only what an edit could change.
//!
//! A unit whose digest is unchanged is replayed: each request it made is made again, through
//! the same functions that serve it when it runs. That keeps limits, names and the order of
//! everything as they would be without a recording. As soon as an answer differs, the unit runs
//! for real, on top of what it has already asked for.
//!
//! A run that is to return the functions gets those of replayed units from the recording. They
//! are the ones a run without it would make, down to locations and the names of variables.

use std::collections::VecDeque;
use std::ops::Range;
use std::rc::Rc;
use std::sync::Arc;

use super::digests::{Digests, UnitKey};
use super::effects::Effects;
use super::graph::{without_repeats, Event, Request, SpecGraph, Unit};
use super::spec_fn::SavedFn;
use super::*;
use crate::parallel::in_parallel;

/// Names a unit within the program.
pub(super) enum UnitId<'r> {
    Export(KRef),
    Test(KRef),
    Handler(KRef, usize),
    Instance(&'r Arc<Request>),
}

pub(super) struct Replay<'a> {
    digests: Digests<'a>,
    recorded: SpecGraph,
    /// What this run does.
    graph: SpecGraph,
    /// Whether to return the functions.
    pub keep_fns: bool,
    /// Those of replayed units that are part of the program.
    reused: Vec<Arc<SavedFn>>,
    /// Units that ran, and which of `Specializer::spec_fns` each made.
    made: Vec<(Name, Range<usize>)>,
}

impl Replay<'_> {
    /// The copy of a type that recorded events share.
    pub fn known_type(&self, ty: &Type) -> Option<Arc<Type>> {
        self.recorded.types.get(ty).cloned()
    }

    /// Take over a unit and the functions it made. False if one of those that the program now
    /// needs from it was not kept, because another unit made it first in the recorded run.
    fn reuse(&mut self, name: Name, unit: &Arc<Unit>, lifted: &VecDeque<Lifted>) -> bool {
        if self.keep_fns {
            let Some(fns) = self.recorded.fns.get(&name) else {
                return false;
            };
            let new = lifted.iter().filter(|l| l.is_new).map(|l| l.name);
            let needed = std::iter::once(name).chain(new);
            let find = |name| fns.iter().find(|f| f.name == name).cloned();
            let Some(needed) = needed.map(find).collect::<Option<Vec<_>>>() else {
                return false;
            };
            self.reused.extend(needed);
            self.graph.fns.insert(name, fns.clone());
        }
        self.graph.add(name, unit.clone());
        true
    }
}

impl<'a> Specializer<'a> {
    /// Specialize one body, or replay it, and return its effects.
    pub(super) fn run_unit(
        &mut self,
        name: Name,
        id: UnitId,
        active_stack: &[Rc<ActiveFrame>],
        run: impl FnOnce(&mut Self) -> Result<SpecFn, String>,
    ) -> Result<Effects, String> {
        let active_retags = active_stack
            .last()
            .map(|frame| frame.callee_active_retags.clone())
            .unwrap_or_default();
        let mut inner = UnitState {
            active_retags,
            ..UnitState::default()
        };
        let mut recorded = None;
        if let Some(replay) = &self.replay {
            let (request, digest) = match id {
                UnitId::Export(target) => (None, replay.digests.entry(UnitKey::Export(target))),
                UnitId::Test(target) => (None, replay.digests.entry(UnitKey::Test(target))),
                UnitId::Handler(target, number) => {
                    (None, replay.digests.entry(UnitKey::Handler(target, number)))
                }
                UnitId::Instance(request) => (Some(request), replay.digests.instance(request)),
            };
            let key = |request: Option<&Arc<Request>>| request.map(|r| r.key);
            let known = replay
                .recorded
                .unit(name)
                .filter(|unit| unit.digest == digest && key(unit.request.as_ref()) == key(request));
            if let Some(unit) = known.cloned() {
                let caller = std::mem::take(&mut self.unit);
                let same =
                    self.replay(&unit, active_stack, &inner.active_retags, &mut inner.lifted);
                self.unit = caller;
                let replay = self.replay.as_mut().expect("it was set above");
                if same? && replay.reuse(name, &unit, &inner.lifted) {
                    self.spec_effects.push((name, unit.effects.clone()));
                    return Ok(unit.effects.clone());
                }
            }
            inner.events = Some(Vec::new());
            recorded = Some((request.cloned(), digest));
        }

        let caller = std::mem::replace(&mut self.unit, inner);
        let spec_fn = run(self)?;
        let inner = std::mem::replace(&mut self.unit, caller);
        if !inner.lifted.is_empty() {
            return Err(format!(
                "bedrock [specialize]: {name}: replayed a changed body"
            ));
        }
        let effects = Effects::of_fn(&spec_fn);
        self.spec_effects.push((name, effects.clone()));
        let first = self.spec_fns.len();
        if self.keeps_fns() {
            self.spec_fns.extend(inner.fns);
            self.spec_fns.push(spec_fn);
        }
        if let (Some(replay), Some((request, digest))) = (&mut self.replay, recorded) {
            let unit = Unit {
                request,
                digest,
                events: without_repeats(inner.events.unwrap_or_default()),
                effects: effects.clone(),
            };
            replay.graph.add(name, Arc::new(unit));
            replay.made.push((name, first..self.spec_fns.len()));
        }
        Ok(effects)
    }

    /// Whether this run is to return the functions it makes, and not only check them.
    pub(super) fn keeps_fns(&self) -> bool {
        self.replay.as_ref().is_none_or(|replay| replay.keep_fns)
    }

    /// Make the requests of a recorded unit again. False if one of them got a different answer.
    /// `lifted` receives the answers to requests to lift something, which must not be repeated.
    fn replay(
        &mut self,
        unit: &Unit,
        active_stack: &[Rc<ActiveFrame>],
        active_retags: &AbortSet,
        lifted: &mut VecDeque<Lifted>,
    ) -> Result<bool, String> {
        for event in &unit.events {
            let same = match event {
                Event::Type(ty) => {
                    self.register_concrete_type(ty, active_stack)?;
                    true
                }
                Event::Instance(request, name) => self.instantiate(request, active_stack)? == *name,
                Event::Lift(lift) => {
                    let mut active_retags = active_retags.clone();
                    for retag in &lift.active_retags {
                        active_retags.insert(self.abort_id(retag));
                    }
                    let (name, retags, is_new) = self.name_callable(
                        &lift.base_name,
                        &lift.key,
                        &lift.effects,
                        active_stack,
                        &active_retags,
                    );
                    let same = name == lift.name && retags == lift.retags;
                    lifted.push_back(Lifted {
                        key: lift.key,
                        name,
                        retags,
                        is_new,
                    });
                    same
                }
                Event::DispatchTable(request, name) => {
                    self.specialize_dispatch_table(request, active_stack)? == *name
                }
                Event::ImportC(import) => self.use_import(import).is_some(),
                Event::Const(name) => self.replay_const(name),
                Event::Global(name) => self.replay_global(name)?,
                Event::Actor(actor) => {
                    self.ensure_actor_compiled(actor)?;
                    true
                }
                Event::Thread {
                    thunk,
                    captures,
                    loc,
                } => {
                    self.thread_trampoline(*thunk, captures, loc, active_stack)?;
                    true
                }
                Event::Obligations(key) => {
                    let replay = self.replay.as_mut().expect("replaying");
                    let Some(&counts) = replay.recorded.proven.get(key) else {
                        return Ok(false);
                    };
                    if self.seen_deferred_keys.insert(key.clone()) {
                        replay.graph.proven.insert(key.clone(), counts);
                    }
                    true
                }
            };
            if !same {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// How a run went in which every specialization passed.
pub struct SpecCheck {
    /// Names of all specialized functions, sorted.
    pub fns: Vec<Name>,
    pub stats: SmtStats,
    /// The solver to name in an audit report.
    pub solver: String,
    /// For the next run.
    pub graph: SpecGraph,
}

/// Like `specialize_program`, without returning the program. `recorded` is what an earlier
/// run with the same settings returned, for any version of the program.
pub fn check_specializations(
    root: &SavedModule,
    modules: &[&SavedModule],
    settings: &SpecSettings,
    recorded: SpecGraph,
) -> Result<SpecCheck, String> {
    respecialize(root, modules, settings, recorded, false).map(|(_, check)| check)
}

/// Like `check_specializations`, and also returns the program. If an obligation is trapped,
/// neither the functions nor the audits say so.
pub fn respecialize_program(
    root: &SavedModule,
    modules: &[&SavedModule],
    settings: &SpecSettings,
    recorded: SpecGraph,
) -> Result<(SpecProg, SpecCheck), String> {
    respecialize(root, modules, settings, recorded, true)
}

fn respecialize(
    root: &SavedModule,
    modules: &[&SavedModule],
    settings: &SpecSettings,
    recorded: SpecGraph,
    keep_fns: bool,
) -> Result<(SpecProg, SpecCheck), String> {
    let root_mod_path = &root.decls().mod_path;
    let sources: Vec<ModuleSource> = modules.iter().map(|m| ModuleSource::Saved(m)).collect();
    let export_fns = export_fns(root_mod_path, &sources);
    let mut sp = Specializer::new(root_mod_path, &sources, &export_fns, settings);
    let digests = Digests::new(modules, keep_fns, |f| {
        let mut effects: Vec<KRef> = sp
            .fn_call_effs_cache
            .get(f)
            .into_iter()
            .flatten()
            .copied()
            .collect();
        effects.sort();
        effects
    });
    sp.replay = Some(Replay {
        digests,
        recorded,
        graph: SpecGraph::default(),
        keep_fns,
        reused: Vec::new(),
        made: Vec::new(),
    });
    sp.specialize_from(ModuleSource::Saved(root))?;
    let mut fns: Vec<Name> = sp.spec_effects.iter().map(|(name, _)| *name).collect();
    fns.sort();
    let aborts = sp.check_effects(root.decls())?;

    let (_, mut stats, _) = sp.discharge_deferred(settings)?;
    let Replay {
        mut graph,
        reused,
        made,
        ..
    } = sp.replay.take().expect("it was set above");
    let (proven, proven_tier1) = graph
        .proven
        .values()
        .fold((0, 0), |(total, tier1), counts| {
            (total + counts.0, tier1 + counts.1)
        });
    stats.merge(&SmtStats {
        total: proven,
        tier1_proven: proven_tier1,
        tier2_cache_hits: proven - proven_tier1,
        ..Default::default()
    });
    let mut start = 0;
    for (key, end) in std::mem::take(&mut sp.collected_ends) {
        let proven = &sp.collected_deferred_obls[start..end];
        let tier1 = proven.iter().filter(|o| o.tier == ProofTier::Tier1).count();
        graph.proven.insert(key, (proven.len(), tier1));
        start = end;
    }

    let saved = in_parallel(&sp.spec_fns, |f| Arc::new(SavedFn::new(f)));
    for (f, saved) in sp.spec_fns.iter_mut().zip(&saved) {
        f.digest = Some(saved.digest());
    }
    for (unit, range) in made.into_iter().filter(|_| keep_fns) {
        graph.fns.insert(unit, saved[range].to_vec());
    }
    for f in in_parallel(&reused, SavedFn::open) {
        let damaged = || "bedrock [specialize]: a recorded function is damaged".to_string();
        sp.spec_fns.push(f.ok_or_else(damaged)?);
    }
    let decls = modules.iter().map(|m| m.decls());
    let (audits, solver) = audited(root.decls(), decls, Vec::new(), solver_used(&stats)?);
    let program = sp.finish(root.decls(), &aborts, audits);
    let check = SpecCheck {
        fns,
        stats,
        solver,
        graph,
    };
    Ok((program, check))
}
