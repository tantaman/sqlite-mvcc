pub mod artifact_emit;
pub mod ast;
pub mod backend;
pub mod check_cache;
pub mod codec;
pub mod core_interp;
pub mod core_attrs;
pub mod core_facts;
pub mod core_ir;
pub mod decls;
pub mod effects;
pub mod elaborate;
pub mod layout;
pub mod llvm_emit;
pub mod lower;
pub mod name;
pub mod obligations;
pub mod ownership;
pub mod parse;
pub mod persist;
pub mod runtime;
pub mod saved_module;
pub mod smt;
pub mod specialize;
pub mod test_cache;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::kernel::ast::{Callee, Expr, ExprKind, KRef, ModuleArtifact, Obligation, ViewExpr};
use crate::kernel::decls::DeclStore;
use crate::kernel::effects::check_effects_module;
use crate::kernel::elaborate::elaborate_module;
use crate::kernel::obligations::collect_obligations_module;
use crate::kernel::ownership::check_ownership_module;
use crate::kernel::parse::{
    load_program_modules_with_overrides_and_pkgs, ParsedModule,
};
use crate::kernel::smt::{discharge_obligations_with_store, ProofStore, SmtStats};
use crate::package::PackageRegistry;

#[derive(Clone, Debug)]
pub struct CheckOptions {
    pub proof_cache_dir: Option<std::path::PathBuf>,
    pub use_expand_cache: bool,
    pub checked_mode: bool,
    pub rlimit: u32,
}

impl Default for CheckOptions {
    fn default() -> Self {
        Self {
            proof_cache_dir: None,
            use_expand_cache: true,
            checked_mode: false,
            rlimit: 5_000_000,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct CheckTimings {
    pub parse_ms: f64,
    pub elaborate_ms: f64,
    pub ownership_ms: f64,
    pub effects_ms: f64,
    pub obligations_ms: f64,
    pub smt_ms: f64,
    pub smt_stats: SmtStats,
    pub cached_modules: usize,
    pub checked_modules: usize,
}

/// Run all 5 Bedrock checker passes on a single parsed module, given the declarations of the
/// modules checked before it.
#[allow(dead_code)]
pub fn check_module(
    m: &ParsedModule,
    imported: &DeclStore,
    opts: &CheckOptions,
    timings: &mut CheckTimings,
) -> Result<ModuleArtifact, String> {
    check_module_with_store(m, imported, opts, timings, None)
}

/// Like `check_module`, with an optional external `ProofStore` (e.g., backed by `sqlite-mvcc`).
pub fn check_module_with_store(
    m: &ParsedModule,
    imported: &DeclStore,
    opts: &CheckOptions,
    timings: &mut CheckTimings,
    proof_store: Option<&mut ProofStore>,
) -> Result<ModuleArtifact, String> {
    let t0 = Instant::now();
    let (elab_m, env) = elaborate_module(m, imported)?;
    timings.elaborate_ms += t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = Instant::now();
    let own_m = check_ownership_module(elab_m, &env)?;
    timings.ownership_ms += t1.elapsed().as_secs_f64() * 1000.0;

    let t2 = Instant::now();
    let suspend_summary = check_effects_module(&own_m, &env)?;
    timings.effects_ms += t2.elapsed().as_secs_f64() * 1000.0;

    let t3 = Instant::now();
    let (all_obls, mut audits) = collect_obligations_module(&own_m, &env);
    timings.obligations_ms += t3.elapsed().as_secs_f64() * 1000.0;

    let mut deferred_obls: Vec<Obligation> = Vec::new();
    let mut immediate_obls: Vec<Obligation> = Vec::new();
    for o in all_obls {
        if o.deferred {
            deferred_obls.push(o);
        } else {
            immediate_obls.push(o);
        }
    }

    let t4 = Instant::now();
    let rlimit = if opts.rlimit == 0 { 5_000_000 } else { opts.rlimit };
    let (smt_audits, smt_stats, solver_ver) = discharge_obligations_with_store(
        &mut immediate_obls,
        opts.proof_cache_dir.as_deref(),
        opts.checked_mode,
        rlimit,
        proof_store,
    )?;
    timings.smt_ms += t4.elapsed().as_secs_f64() * 1000.0;
    timings.smt_stats.merge(&smt_stats);
    audits.extend(smt_audits);

    Ok(ModuleArtifact {
        mod_path: own_m.mod_path,
        pkg_name: own_m.pkg_name,
        opaque_types: own_m.opaque_types,
        public_effects: own_m.public_effects,
        imports: own_m.direct_imports,
        provides: own_m.provides,
        provide_all: own_m.provide_all,
        structs: own_m.structs,
        unions: own_m.unions,
        effects: own_m.effects,
        consts: own_m.consts,
        globals: own_m.globals,
        dispatch_tables: own_m.dispatch_tables,
        fns: own_m.fns,
        exports_c: own_m.exports_c,
        imports_c: own_m.imports_c,
        actors: own_m.actors,
        tests: own_m.tests,
        deferred_obls,
        checked_obls: immediate_obls,
        audits,
        solver_version: if solver_ver.is_empty() {
            None
        } else {
            Some(solver_ver)
        },
        may_suspend_fns: suspend_summary.may_suspend_fns,
        may_actor_suspend_fns: suspend_summary.may_actor_suspend_fns,
        may_impure_c_fns: suspend_summary.may_impure_c_fns,
    })
}

/// Load and fully check an entry `#lang bedrock` file and all its transitive dependencies,
/// reusing cached full `ModuleArtifact`s when `opts.proof_cache_dir` is enabled.
pub fn check_program(
    entry_path: &Path,
    opts: &CheckOptions,
) -> Result<(String, Vec<ModuleArtifact>, CheckTimings), String> {
    check_program_with_store(entry_path, opts, None)
}

/// Like `check_program`, with an optional external `ProofStore` (e.g., backed by `sqlite-mvcc`).
pub fn check_program_with_store(
    entry_path: &Path,
    opts: &CheckOptions,
    mut proof_store: Option<&mut ProofStore>,
) -> Result<(String, Vec<ModuleArtifact>, CheckTimings), String> {
    if opts.proof_cache_dir.is_some() {
        let empty = HashMap::new();
        if let Some(res) = check_cache::check_program_cached(
            entry_path,
            &empty,
            opts,
            proof_store.as_deref_mut(),
        )? {
            return Ok(res);
        }
    }
    check_program_uncached(entry_path, opts, proof_store)
}

/// Uncached fallback that loads and checks every module from scratch.
pub fn check_program_uncached(
    entry_path: &Path,
    opts: &CheckOptions,
    proof_store: Option<&mut ProofStore>,
) -> Result<(String, Vec<ModuleArtifact>, CheckTimings), String> {
    check_program_with_root_override_uncached(entry_path, None, opts, proof_store)
}

/// Like `check_program`, but allows supplying already-expanded `#lang bedrock` source for the
/// root module (used by `bedrockc emit-artifact --stdin --mod-path ...`).
pub fn check_program_with_root_override(
    entry_path: &Path,
    expanded_root_src: Option<String>,
    opts: &CheckOptions,
) -> Result<(String, Vec<ModuleArtifact>, CheckTimings), String> {
    if opts.proof_cache_dir.is_some() {
        let mut overrides = HashMap::new();
        if let Some(ref src) = expanded_root_src {
            let canon =
                std::fs::canonicalize(entry_path).unwrap_or_else(|_| entry_path.to_path_buf());
            overrides.insert(canon, src.clone());
        }
        if let Some(res) = check_cache::check_program_cached(entry_path, &overrides, opts, None)? {
            return Ok(res);
        }
    }
    check_program_with_root_override_uncached(entry_path, expanded_root_src, opts, None)
}

fn collect_expr_used_effects(
    e: &Expr,
    fn_effs: &HashMap<KRef, Vec<KRef>>,
    dt_effs: &HashMap<KRef, Vec<KRef>>,
    out: &mut Vec<KRef>,
) {
    match &e.kind {
        ExprKind::Perform { eff_ref, args } => {
            out.push(*eff_ref);
            for a in args {
                collect_expr_used_effects(a, fn_effs, dt_effs, out);
            }
        }
        ExprKind::Call { callee, args, .. } => {
            for a in args {
                collect_expr_used_effects(a, fn_effs, dt_effs, out);
            }
            if let Callee::TopLevel(r) = callee {
                if let Some(es) = fn_effs.get(r) {
                    out.extend(es.iter().copied());
                }
            }
        }
        ExprKind::TailCall { callee, args, .. } => {
            for a in args {
                collect_expr_used_effects(a, fn_effs, dt_effs, out);
            }
            if let Some(es) = fn_effs.get(callee) {
                out.extend(es.iter().copied());
            }
        }
        ExprKind::Dispatch { table, index, args, .. } => {
            collect_expr_used_effects(index, fn_effs, dt_effs, out);
            for a in args {
                collect_expr_used_effects(a, fn_effs, dt_effs, out);
            }
            if let Some(es) = dt_effs.get(table) {
                out.extend(es.iter().copied());
            }
        }
        ExprKind::LetViewCall { callee, args, body, .. } => {
            for a in args {
                collect_expr_used_effects(a, fn_effs, dt_effs, out);
            }
            if let Some(es) = fn_effs.get(callee) {
                out.extend(es.iter().copied());
            }
            collect_expr_used_effects(body, fn_effs, dt_effs, out);
        }
        ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
            for b in bindings {
                collect_expr_used_effects(&b.init, fn_effs, dt_effs, out);
            }
            collect_expr_used_effects(body, fn_effs, dt_effs, out);
        }
        ExprKind::If { cond, then_br, else_br } => {
            collect_expr_used_effects(cond, fn_effs, dt_effs, out);
            collect_expr_used_effects(then_br, fn_effs, dt_effs, out);
            collect_expr_used_effects(else_br, fn_effs, dt_effs, out);
        }
        ExprKind::Begin(es)
        | ExprKind::ArrayMake(es)
        | ExprKind::Prim { args: es, .. }
        | ExprKind::StructMake { field_exprs: es, .. }
        | ExprKind::UnionMake { field_exprs: es, .. }
        | ExprKind::Recur { args: es, .. }
        | ExprKind::ActorSpawn { inits: es, .. }
        | ExprKind::ViewYield { args: es, .. } => {
            for x in es {
                collect_expr_used_effects(x, fn_effs, dt_effs, out);
            }
        }
        ExprKind::Lambda { body, .. }
        | ExprKind::Field { target: body, .. }
        | ExprKind::ArrayRepeat { val: body, .. }
        | ExprKind::Break { expr: body, .. }
        | ExprKind::Return(body)
        | ExprKind::Unsafe(body)
        | ExprKind::WithArena { body, .. }
        | ExprKind::WithEpoch(body)
        | ExprKind::TlsSet { val: body, .. } => {
            collect_expr_used_effects(body, fn_effs, dt_effs, out);
        }
        ExprKind::SetField { target, val, .. }
        | ExprKind::ArrayRef { target, index: val }
        | ExprKind::SliceRef { target, index: val }
        | ExprKind::ForIndex { bound: target, body: val, .. }
        | ExprKind::Defer { cleanup: target, body: val }
        | ExprKind::ViewJoin { view_body: target, cont_body: val, .. } => {
            collect_expr_used_effects(target, fn_effs, dt_effs, out);
            collect_expr_used_effects(val, fn_effs, dt_effs, out);
        }
        ExprKind::ArraySet { target, index, val }
        | ExprKind::SliceSet { target, index, val } => {
            collect_expr_used_effects(target, fn_effs, dt_effs, out);
            collect_expr_used_effects(index, fn_effs, dt_effs, out);
            collect_expr_used_effects(val, fn_effs, dt_effs, out);
        }
        ExprKind::Match { target, arms, .. } => {
            collect_expr_used_effects(target, fn_effs, dt_effs, out);
            for a in arms {
                collect_expr_used_effects(&a.body, fn_effs, dt_effs, out);
            }
        }
        ExprKind::Switch { target, arms, default } => {
            collect_expr_used_effects(target, fn_effs, dt_effs, out);
            for a in arms {
                collect_expr_used_effects(&a.body, fn_effs, dt_effs, out);
            }
            collect_expr_used_effects(default, fn_effs, dt_effs, out);
        }
        ExprKind::LetView { view, body, .. } => {
            match view {
                ViewExpr::Field(t, _)
                | ViewExpr::ArraySlice(t)
                | ViewExpr::BoxDeref(t)
                | ViewExpr::SharedDeref(t)
                | ViewExpr::InDeref(t)
                | ViewExpr::MaybeUninitDeref(t)
                | ViewExpr::Alias(t) => collect_expr_used_effects(t, fn_effs, dt_effs, out),
                ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => {}
                ViewExpr::SliceAt(t, i) | ViewExpr::SplitAt(t, i) => {
                    collect_expr_used_effects(t, fn_effs, dt_effs, out);
                    collect_expr_used_effects(i, fn_effs, dt_effs, out);
                }
                ViewExpr::SubSlice(t, s, l) => {
                    collect_expr_used_effects(t, fn_effs, dt_effs, out);
                    collect_expr_used_effects(s, fn_effs, dt_effs, out);
                    collect_expr_used_effects(l, fn_effs, dt_effs, out);
                }
            }
            collect_expr_used_effects(body, fn_effs, dt_effs, out);
        }
        ExprKind::Handle { body, clauses } => {
            collect_expr_used_effects(body, fn_effs, dt_effs, out);
            for cl in clauses {
                collect_expr_used_effects(&cl.body, fn_effs, dt_effs, out);
            }
        }
        ExprKind::ActorSend { actor, args, .. } => {
            collect_expr_used_effects(actor, fn_effs, dt_effs, out);
            for a in args {
                collect_expr_used_effects(a, fn_effs, dt_effs, out);
            }
        }
        ExprKind::ActorAsk { actor, args, .. } => {
            out.push(KRef::local("Suspend"));
            collect_expr_used_effects(actor, fn_effs, dt_effs, out);
            for a in args {
                collect_expr_used_effects(a, fn_effs, dt_effs, out);
            }
        }
        ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
            out.push(KRef::local("Suspend"));
            collect_expr_used_effects(actor, fn_effs, dt_effs, out);
            if let Some(t) = timeout {
                collect_expr_used_effects(t, fn_effs, dt_effs, out);
            }
            collect_expr_used_effects(fallback, fn_effs, dt_effs, out);
            for a in args {
                collect_expr_used_effects(a, fn_effs, dt_effs, out);
            }
        }
        _ => {}
    }
}

/// Summarize the external/taint effects and C imports used by a single module, for
/// whole-program `(grant (via dep) ...)` verification and incremental check caching.
pub fn summarize_module_capabilities(
    art: &ModuleArtifact,
    env_effects: &HashMap<KRef, (Option<String>, bool)>,
    fn_effs: &HashMap<KRef, Vec<KRef>>,
    dt_effs: &HashMap<KRef, Vec<KRef>>,
    pkg_reg: &PackageRegistry,
) -> (Vec<(String, Option<String>)>, Vec<(String, String)>) {
    let mut raw_effs = Vec::new();
    for f in &art.fns {
        raw_effs.extend(f.effects.iter().copied());
        collect_expr_used_effects(&f.body, fn_effs, dt_effs, &mut raw_effs);
    }
    for im in &art.imports_c {
        raw_effs.extend(im.effects.iter().copied());
    }
    for dt in &art.dispatch_tables {
        raw_effs.extend(dt.effects.iter().copied());
    }
    for ex in &art.exports_c {
        collect_expr_used_effects(&ex.body, fn_effs, dt_effs, &mut raw_effs);
    }
    for t in &art.tests {
        collect_expr_used_effects(&t.body, fn_effs, dt_effs, &mut raw_effs);
    }
    for a in &art.actors {
        for h in &a.handlers {
            raw_effs.extend(h.effects.iter().copied());
            collect_expr_used_effects(&h.body, fn_effs, dt_effs, &mut raw_effs);
        }
    }

    let mut ext_effs: BTreeSet<(String, Option<String>)> = BTreeSet::new();
    for er in raw_effs {
        let info = env_effects.get(&er).cloned().or_else(|| {
            if er.is_suspend() {
                Some((None, false))
            } else {
                None
            }
        });
        let (owner_pkg, is_taint) = info.unwrap_or((None, false));
        let is_local_non_taint = !is_taint
            && owner_pkg.is_some()
            && owner_pkg.as_deref() == art.pkg_name.as_deref();
        if !is_local_non_taint {
            ext_effs.insert((er.name.to_string(), owner_pkg));
        }
    }

    let rel_path = art
        .pkg_name
        .as_deref()
        .and_then(|pn| pkg_reg.get(pn))
        .and_then(|pkg| pkg.rel_path_of(Path::new(&art.mod_path)))
        .unwrap_or_else(|| art.mod_path.clone());
    let mut imp_cs: BTreeSet<(String, String)> = BTreeSet::new();
    for im in &art.imports_c {
        imp_cs.insert((rel_path.clone(), im.c_name.clone()));
    }
    (ext_effs.into_iter().collect(), imp_cs.into_iter().collect())
}

/// Verify transitive supply-chain `(grant (via dep) ...)` ceilings across every module in `arts`.
pub fn verify_program_grants(
    arts: &[ModuleArtifact],
    pkg_reg: &PackageRegistry,
) -> Result<(), String> {
    let mut env_effects: HashMap<KRef, (Option<String>, bool)> = HashMap::new();
    let mut fn_effs: HashMap<KRef, Vec<KRef>> = HashMap::new();
    let mut dt_effs: HashMap<KRef, Vec<KRef>> = HashMap::new();
    let mut present_pkgs: HashSet<&str> = HashSet::new();

    for art in arts {
        if let Some(ref pn) = art.pkg_name {
            present_pkgs.insert(pn.as_str());
        }
        for e in &art.effects {
            env_effects.insert(
                KRef::qualified(&art.mod_path, &e.name),
                (art.pkg_name.clone(), e.is_taint),
            );
        }
        for f in &art.fns {
            if !f.effects.is_empty() {
                fn_effs.insert(KRef::qualified(&art.mod_path, &f.name), f.effects.clone());
            }
        }
        for im in &art.imports_c {
            if !im.effects.is_empty() {
                fn_effs.insert(KRef::qualified(&art.mod_path, &im.name), im.effects.clone());
            }
        }
        for dt in &art.dispatch_tables {
            if !dt.effects.is_empty() {
                dt_effs.insert(KRef::qualified(&art.mod_path, &dt.name), dt.effects.clone());
            }
        }
    }

    let mut caps_by_mod: Vec<(&str, &str, Vec<(String, Option<String>)>, Vec<(String, String)>)> =
        Vec::new();
    for art in arts {
        let Some(ref pn) = art.pkg_name else {
            continue;
        };
        let (effs, ics) =
            summarize_module_capabilities(art, &env_effects, &fn_effs, &dt_effs, pkg_reg);
        if !effs.is_empty() || !ics.is_empty() {
            caps_by_mod.push((pn.as_str(), art.mod_path.as_str(), effs, ics));
        }
    }

    verify_grant_summaries(&present_pkgs, &caps_by_mod, pkg_reg)
}

/// Shared verifier used by both `verify_program_grants` and cached `CheckSession::check_entry`.
pub fn verify_grant_summaries(
    present_pkgs: &HashSet<&str>,
    caps_by_mod: &[(&str, &str, Vec<(String, Option<String>)>, Vec<(String, String)>)],
    pkg_reg: &PackageRegistry,
) -> Result<(), String> {
    let mut sorted_pkgs: Vec<&str> = present_pkgs.iter().copied().collect();
    sorted_pkgs.sort_unstable();
    for pname in sorted_pkgs {
        let Some(pkg) = pkg_reg.get(pname) else {
            continue;
        };
        for g in &pkg.grants {
            let cone = pkg_reg.transitive_cone(&g.via);
            for (dep_pkg, mod_path, effs, ics) in caps_by_mod {
                if !cone.contains(*dep_pkg) {
                    continue;
                }
                if let Some(ref eff_ceiling) = g.effects {
                    for (eff_name, owner_pkg) in effs {
                        if !eff_ceiling.allows(eff_name, owner_pkg.as_deref()) {
                            return Err(format!(
                                "bedrock [package]: {}: package `{}` grants `(via {})` effects {:?}, which disallows effect `{}` used in dependency package `{}` ({})",
                                g.loc, pname, g.via, eff_ceiling, eff_name, dep_pkg, mod_path
                            ));
                        }
                    }
                }
                if let Some(ref ic_ceiling) = g.import_c {
                    for (rel_path, c_sym) in ics {
                        if !ic_ceiling.allows(rel_path, c_sym) {
                            return Err(format!(
                                "bedrock [package]: {}: package `{}` grants `(via {})` import-c {:?}, which disallows `(import-c ...)` of `{}` in dependency package `{}` ({})",
                                g.loc, pname, g.via, ic_ceiling, c_sym, dep_pkg, rel_path
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn check_program_with_root_override_uncached(
    entry_path: &Path,
    expanded_root_src: Option<String>,
    opts: &CheckOptions,
    mut proof_store: Option<&mut ProofStore>,
) -> Result<(String, Vec<ModuleArtifact>, CheckTimings), String> {
    let mut timings = CheckTimings::default();
    let t0 = Instant::now();
    let mut overrides = HashMap::new();
    if let Some(src) = expanded_root_src {
        let canon = std::fs::canonicalize(entry_path).unwrap_or_else(|_| entry_path.to_path_buf());
        overrides.insert(canon, src);
    }
    let (entry_mod_path, mods, pkg_reg) = load_program_modules_with_overrides_and_pkgs(
        entry_path,
        &overrides,
        opts.use_expand_cache,
    )?;
    timings.parse_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let mut decls = DeclStore::default();
    let mut arts: Vec<ModuleArtifact> = Vec::with_capacity(mods.len());
    for m in &mods {
        let art = check_module_with_store(m, &decls, opts, &mut timings, proof_store.as_deref_mut())?;
        timings.checked_modules += 1;
        decls.add(&art);
        arts.push(art);
    }
    verify_program_grants(&arts, &pkg_reg)?;
    Ok((entry_mod_path, arts, timings))
}

/// Full check with in-memory module source overrides and an optional external `ProofStore`,
/// returning both the parsed modules (with `source_text`) and checked `ModuleArtifact`s.
pub fn check_program_full(
    entry_path: &Path,
    overrides: &HashMap<PathBuf, String>,
    opts: &CheckOptions,
    mut proof_store: Option<&mut ProofStore>,
) -> Result<(String, Vec<ParsedModule>, Vec<ModuleArtifact>, CheckTimings), String> {
    let mut timings = CheckTimings::default();
    let t0 = Instant::now();
    let (entry_mod_path, mods, pkg_reg) =
        load_program_modules_with_overrides_and_pkgs(entry_path, overrides, opts.use_expand_cache)?;
    timings.parse_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let mut decls = DeclStore::default();
    let mut arts: Vec<ModuleArtifact> = Vec::with_capacity(mods.len());
    for m in &mods {
        let art = check_module_with_store(m, &decls, opts, &mut timings, proof_store.as_deref_mut())?;
        timings.checked_modules += 1;
        decls.add(&art);
        arts.push(art);
    }
    verify_program_grants(&arts, &pkg_reg)?;
    Ok((entry_mod_path, mods, arts, timings))
}

#[cfg(test)]
mod tests {
    use super::ast::{Ip, Ix, IxBinOp, IxCmpOp, NoOvfOp, Obligation, ObligationOutcome, ProofTier};
    use super::smt::discharge_obligations;
    use super::specialize::SpecSettings;
    use super::{check_program, CheckOptions};
    use crate::sexpr::Loc;
    use std::path::Path;
    use std::time::Instant;

    fn spec_settings() -> SpecSettings<'static> {
        SpecSettings {
            pointer_size: 8,
            checked: false,
            unknown_trap: false,
            proof_cache_dir: None,
            rlimit: 5_000_000,
            max_specializations: None,
            unlimited: false,
            checking: true,
        }
    }

    #[test]
    fn test_in_process_libz3_prove_and_refute() {
        let i = Ix::Var("i".into(), 64, false);
        let n = Ix::Var("n".into(), 64, false);
        let f1 = Ip::Cmp(IxCmpOp::Ge, n.clone(), Ix::Lit(8, 64), false);
        let f2 = Ip::Cmp(
            IxCmpOp::Le,
            i.clone(),
            Ix::BinOp(IxBinOp::Sub, Box::new(n.clone()), Box::new(Ix::Lit(4, 64)), 64),
            false,
        );
        let goal_ok = Ip::Cmp(
            IxCmpOp::Lt,
            Ix::BinOp(IxBinOp::Add, Box::new(i.clone()), Box::new(Ix::Lit(3, 64)), 64),
            n.clone(),
            false,
        );
        let goal_no_ovf = Ip::NoOvf(NoOvfOp::Add, i.clone(), Ix::Lit(3, 64), 64, false);

        let goal_xor_id = Ip::Cmp(
            IxCmpOp::Eq,
            Ix::BinOp(
                IxBinOp::BitXor,
                Box::new(Ix::BinOp(
                    IxBinOp::BitXor,
                    Box::new(i.clone()),
                    Box::new(n.clone()),
                    64,
                )),
                Box::new(n.clone()),
                64,
            ),
            i.clone(),
            false,
        );

        let mut obls = vec![
            Obligation {
                goal: goal_ok,
                facts: vec![f1.clone(), f2.clone()],
                reason: "slice bounds".into(),
                fn_name: "test_fn".into(),
                loc: Loc::unknown(),
                deferred: false,
                outcome: ObligationOutcome::Pending,
                canon_key: String::new(),
                tier: ProofTier::Pending,
                z3_ms: 0.0,
            },
            Obligation {
                goal: goal_no_ovf,
                facts: vec![f1.clone(), f2.clone()],
                reason: "checked add".into(),
                fn_name: "test_fn".into(),
                loc: Loc::unknown(),
                deferred: false,
                outcome: ObligationOutcome::Pending,
                canon_key: String::new(),
                tier: ProofTier::Pending,
                z3_ms: 0.0,
            },
            Obligation {
                goal: goal_xor_id,
                facts: vec![],
                reason: "bv xor identity".into(),
                fn_name: "test_fn".into(),
                loc: Loc::unknown(),
                deferred: false,
                outcome: ObligationOutcome::Pending,
                canon_key: String::new(),
                tier: ProofTier::Pending,
                z3_ms: 0.0,
            },
        ];

        let t0 = Instant::now();
        let (_audits, stats, ver) =
            discharge_obligations(&mut obls, None, false, 5_000_000).expect("must prove");
        let dt_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(stats.tier1_proven + stats.tier3_z3_calls, 3);
        assert!(stats.tier3_z3_calls >= 1, "expected at least 1 Z3 call");
        assert!(ver.starts_with("Z3 version"), "got version: {}", ver);
        eprintln!(
            "in-process libz3 proved {} QF_BV obligations (+{} T1) in {:.2} ms (z3 total {:.2} ms, {})",
            stats.tier3_z3_calls, stats.tier1_proven, dt_ms, stats.z3_total_ms, ver
        );

        let mut bad = vec![Obligation {
            goal: Ip::Cmp(
                IxCmpOp::Lt,
                Ix::BinOp(IxBinOp::Add, Box::new(i), Box::new(Ix::Lit(5, 64)), 64),
                n,
                false,
            ),
            facts: vec![f1, f2],
            reason: "bad slice bounds".into(),
            fn_name: "test_fn".into(),
            loc: Loc::unknown(),
            deferred: false,
            outcome: ObligationOutcome::Pending,
            canon_key: String::new(),
            tier: ProofTier::Pending,
            z3_ms: 0.0,
        }];
        let err = discharge_obligations(&mut bad, None, false, 5_000_000)
            .err()
            .expect("must refute");
        assert!(err.contains("obligation refuted"), "unexpected err: {}", err);
        assert!(err.contains("counterexample:"), "missing cex: {}", err);
    }

    #[test]
    fn test_full_5_pass_check_all_eval_tasks_and_std() {
        std::thread::Builder::new()
            .name("bedrock-5pass-test".into())
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
                let entries = [
                    "experiments/packet/packet.rkt",
                    "eval/tasks/checksums/solutions/bedrock/solution.rkt",
                    "eval/tasks/varint/solutions/bedrock/solution.rkt",
                    "eval/tasks/utf8/solutions/bedrock/solution.rkt",
                    "eval/tasks/base64/solutions/bedrock/solution.rkt",
                    "eval/tasks/tlv/solutions/bedrock/solution.rkt",
                    "eval/tasks/distinct/solutions/bedrock/solution.rkt",
                    "eval/tasks/counter/solutions/bedrock/solution.rkt",
                    "eval/tasks/lru/solutions/bedrock/solution.rkt",
                    "bedrock/std/vec.rkt",
                    "bedrock/std/hashmap.rkt",
                    "bedrock/std/once.rkt",
                    "bedrock/std/option.rkt",
                    "bedrock/std/result.rkt",
                    "bedrock/std/sync.rkt",
                ];
                // Test COLD (no disk proof cache!) so every Tier-3 obligation hits in-process libz3!
                let opts = CheckOptions {
                    proof_cache_dir: None,
                    use_expand_cache: true,
                    checked_mode: false,
                    rlimit: 5_000_000,
                };
                let t0 = Instant::now();
                let mut total_obls = 0usize;
                let mut total_t1 = 0usize;
                let mut total_t3 = 0usize;
                for rel in entries {
                    let p = repo.join(rel);
                    let (_, _arts, timings) = check_program(&p, &opts)
                        .unwrap_or_else(|e| panic!("5-pass check failed on {}: {}", rel, e));
                    total_obls += timings.smt_stats.total;
                    total_t1 += timings.smt_stats.tier1_proven;
                    total_t3 += timings.smt_stats.tier3_z3_calls;
                    eprintln!(
                        "  [OK] {:52} parse={:.1}ms elab={:.1}ms own={:.1}ms eff={:.1}ms obl={:.1}ms smt={:.1}ms (obls={} T1={} Z3={})",
                        rel,
                        timings.parse_ms,
                        timings.elaborate_ms,
                        timings.ownership_ms,
                        timings.effects_ms,
                        timings.obligations_ms,
                        timings.smt_ms,
                        timings.smt_stats.total,
                        timings.smt_stats.tier1_proven,
                        timings.smt_stats.tier3_z3_calls
                    );
                }
                eprintln!(
                    "ALL {} programs checked & proved COLD (0 cache, 0 Racket!) in {:.2} ms total ({} obls: {} Tier-1, {} in-process libz3)!",
                    entries.len(),
                    t0.elapsed().as_secs_f64() * 1000.0,
                    total_obls,
                    total_t1,
                    total_t3
                );
            })
            .unwrap()
            .join()
            .unwrap();
    }

    fn run_with_stack<F: FnOnce() + Send + 'static>(f: F) {
        std::thread::Builder::new()
            .name("bedrock-kernel-test".into())
            .stack_size(16 * 1024 * 1024)
            .spawn(f)
            .unwrap()
            .join()
            .unwrap();
    }

    fn check_src(src: &str) -> Result<(String, Vec<super::ast::ModuleArtifact>), String> {
        let opts = CheckOptions {
            proof_cache_dir: None,
            use_expand_cache: false,
            checked_mode: false,
            rlimit: 5_000_000,
        };
        let (mod_path, arts, _timings) = super::check_program_with_root_override(
            Path::new("/tmp/bedrock_test_invariants.rkt"),
            Some(src.to_string()),
            &opts,
        )?;
        Ok((mod_path, arts))
    }

    #[test]
    fn test_struct_invariant_positive_lazy_and_lowering() {
        run_with_stack(|| {
        use super::core_interp::{interp_core_prog, InterpOptions, InterpResult, InterpVal};
        use super::core_ir::CoreType;
        use super::llvm_emit::{emit_core_prog_llvm, LlvmEmitOptions};
        use super::lower::{lower_to_core_ir, LowerOptions};
        use super::specialize::specialize_program;
        use crate::target::{find_clang, resolve_target};

        let src = r#"#lang bedrock

(define-const MAX_KEYS : u32 64)
(define-const count : u32 999) ; intentionally same name as struct field to verify shadowing

(define-struct LeafNode #:layout c
  #:invariant (<= count MAX_KEYS)
  [count : u32]
  [tag : u32]
  [keys : (Array u64 64)])

(define-struct PageCache #:layout c
  #:invariant (and (>= num-sets 4)
                   (<= num-sets 65536)
                   (= set-mask (- num-sets 1))
                   (= (bitand num-sets set-mask) 0))
  [num-sets : u32]
  [set-mask : u32])

(define-struct Range #:layout c
  #:invariant (<= lo hi)
  [lo : u32]
  [hi : u32]
  [meta : u32])

(define-struct BoxedCount #:forall (T) #:layout c
  #:invariant (<= n 10)
  [n : u32]
  [payload : T])

(define-struct Outer #:layout c
  #:invariant (<= flags 3)
  [inner : LeafNode]
  [flags : u32])

(define-const ZERO_RANGE : Range (Range 0 0 0))
(define-thread-local GLOBAL_LEAF : LeafNode)

(define-fn (leaf-last-key [leaf : (Ref LeafNode)]) -> u64
  (if (> (field leaf count) 0)
      (let ([c (field leaf count)])
        (array-ref (field leaf keys) (zext u64 (- c 1))))
      0))

(define-fn (cache-set-idx [c : (Ref PageCache)] [raw : u32]) -> u32
  #:ensures (< result 65536)
  (let ([ns (field c num-sets)]
        [idx (bitand raw (field c set-mask))])
    (assert (< idx ns))
    idx))

(define-fn (range-shift [r : (Mut Range)] [delta : u32]) -> Unit
  #:requires (<= delta 100)
  (if (< (field r hi) 1000)
      (begin
        ; Lazy multi-field mutation: temporarily break lo <= hi, then restore!
        (let ([new-lo (+ (field r lo) delta)]
              [new-hi (+ (field r hi) delta)])
          (set-field! r lo new-lo)
          ; Mutating a non-invariant field while dirty is fine too
          (set-field! r meta 42)
          (set-field! r hi new-hi))
        (void))
      (void)))

(define-fn (mutate-non-inv-keeps-facts [r : (Mut Range)]) -> u32
  (let ([a (field r lo)])
    (set-field! r meta 7)
    (let ([b (field r hi)])
      (assert (<= a b))
      (- b a))))

(define-fn (mutate-non-inv-via-ref-ok [r : (Mut Range)]) -> Unit
  (let-view #:mut ([m (field r meta)])
    (mut-set! m 9))
  (void))

(define-fn (use-generic [b : (Ref (BoxedCount u64))]) -> u32
  #:ensures (<= result 10)
  (field b n))

(define-fn (read-nested [o : (Ref Outer)]) -> u32
  #:ensures (<= result 67)
  (+ (field (field o inner) count) (field o flags)))

(export-c (test_run [raw : u32]) -> u32
  (let ([pc (PageCache 16 15)]
        [r (Range 5 10 0)]
        [bc (BoxedCount #:types (u64) 4 99)])
    (range-shift r 20)
    (let ([diff (mutate-non-inv-keeps-facts r)]
          [idx (cache-set-idx pc raw)]
          [gn (use-generic bc)])
      (mutate-non-inv-via-ref-ok r)
      (+ (+ diff idx) gn))))
"#;

        let (mod_path, arts) = check_src(src).expect("positive struct invariant module must check");
        // Verify specialization + lowering emits CoreExpr::Assume + LLVM @llvm.assume + core_interp runs cleanly!
        let (spec, _st, _ver, _obls) =
            specialize_program(&mod_path, &arts, &spec_settings())
                .expect("specialize");
        let clang = find_clang().expect("clang");
        let tgt = resolve_target(&clang, None, None).expect("host target");
        let prog = lower_to_core_ir(&spec, &tgt, &LowerOptions::default()).expect("lower");

        // Confirm CoreExpr::Assume was emitted for internal fn with struct invariant param
        let has_assume = prog.fns.iter().any(|f| {
            f.name.contains("cache-set-idx") && format!("{:?}", f.body).contains("Assume")
        });
        assert!(
            has_assume,
            "expected CoreExpr::Assume in lowered internal fn taking PageCache"
        );

        // Confirm LLVM IR emits @llvm.assume when ub_attrs=true
        let emitted = emit_core_prog_llvm(&prog, &tgt, &LlvmEmitOptions::default())
            .expect("llvm emit");
        let all_ir: String = emitted.cgus.iter().map(|c| c.ir.as_str()).collect();
        assert!(
            all_ir.contains("@llvm.assume"),
            "expected @llvm.assume in emitted LLVM IR"
        );

        // Confirm core_interp executes cleanly without Assume trapping!
        // diff = (10+20)-(5+20) = 5, idx = (37 & 15) = 5, gn = 4 => 14
        let res = interp_core_prog(
            &prog,
            "test_run",
            &[InterpVal::Int(37, CoreType::I32)],
            &InterpOptions::default(),
        )
        .expect("core_interp must succeed");
        assert_eq!(res, InterpResult::Values(vec![InterpVal::Int(14, CoreType::I32)]));
        });
    }

    #[test]
    fn test_struct_invariant_refutations_and_soundness() {
        run_with_stack(|| {
        // 1. Bad struct-make
        let err = check_src(
            r#"#lang bedrock
(define-struct Leaf #:layout c #:invariant (<= count 64) [count : u32])
(define-fn (bad) -> Leaf (Leaf 65))
"#,
        )
        .expect_err("bad struct-make must fail");
        assert!(err.contains("struct invariant (#:invariant)"), "got: {}", err);
        assert!(err.contains("hint:"), "missing hint: {}", err);

        // 2. Lazy check catches forgotten restore before function exit (Mut param)
        let err = check_src(
            r#"#lang bedrock
(define-struct Range #:layout c #:invariant (<= lo hi) [lo : u32] [hi : u32])
(define-fn (bad-mut [r : (Mut Range)]) -> Unit
  (set-field! r lo 100)
  (void))
"#,
        )
        .expect_err("dirty Mut param at fn exit must fail");
        assert!(err.contains("struct invariant (#:invariant)"), "got: {}", err);

        // 3. Lazy check catches dirty struct passed to another function
        let err = check_src(
            r#"#lang bedrock
(define-struct Range #:layout c #:invariant (<= lo hi) [lo : u32] [hi : u32])
(define-fn (observe [r : (Ref Range)]) -> u32 (field r lo))
(define-fn (bad-call [r : (Mut Range)]) -> Unit
  (set-field! r lo 100)
  (let ([_ (observe r)])
    (set-field! r hi 100))
  (void))
"#,
        )
        .expect_err("calling fn on dirty struct must fail");
        assert!(err.contains("struct invariant (#:invariant)"), "got: {}", err);

        // 4. Lazy check catches dirty struct across if branch join
        let err = check_src(
            r#"#lang bedrock
(define-struct Range #:layout c #:invariant (<= lo hi) [lo : u32] [hi : u32])
(define-fn (bad-branch [r : (Mut Range)] [b : bool]) -> Unit
  (if b
      (set-field! r lo 100)
      (void))
  (set-field! r hi 100)
  (void))
"#,
        )
        .expect_err("dirty struct leaving if branch must fail");
        assert!(err.contains("struct invariant (#:invariant)"), "got: {}", err);

        // 5. Soundness: reading a dirty field MUST NOT assume the broken invariant!
        let err = check_src(
            r#"#lang bedrock
(define-struct Range #:layout c #:invariant (<= lo hi) [lo : u32] [hi : u32])
(define-fn (bad-dirty-read [r : (Mut Range)]) -> Unit
  (set-field! r lo 100)
  (let ([a (field r lo)]
        [b (field r hi)])
    (assert (<= a b)))
  (set-field! r hi 100)
  (void))
"#,
        )
        .expect_err("reading dirty struct field must not assume broken invariant");
        assert!(err.contains("obligation refuted"), "got: {}", err);

        // 6. Zero-init define-thread-local violating invariant must fail
        let err = check_src(
            r#"#lang bedrock
(define-struct NonZero #:layout c #:invariant (>= n 4) [n : u32])
(define-thread-local BAD_GLOBAL : NonZero)
"#,
        )
        .expect_err("zero-init thread-local violating invariant must fail");
        assert!(err.contains("struct invariant (#:invariant)"), "got: {}", err);

        // 7. define-const violating invariant must fail
        let err = check_src(
            r#"#lang bedrock
(define-struct NonZero #:layout c #:invariant (>= n 4) [n : u32])
(define-const BAD_CONST : NonZero (NonZero 2))
"#,
        )
        .expect_err("const violating invariant must fail");
        assert!(err.contains("struct invariant (#:invariant)"), "got: {}", err);

        // 8. Bypass via mut-set! / let-view #:mut / Mut call arg on invariant field rejected
        let err = check_src(
            r#"#lang bedrock
(define-struct Range #:layout c #:invariant (<= lo hi) [lo : u32] [hi : u32])
(define-fn (bad-view [r : (Mut Range)]) -> Unit
  (let-view #:mut ([x (field r lo)])
    (mut-set! x 999))
  (void))
"#,
        )
        .expect_err("let-view #:mut on invariant field must be rejected");
        assert!(err.contains("constrained by `#:invariant`"), "got: {}", err);

        let err = check_src(
            r#"#lang bedrock
(define-struct Range #:layout c #:invariant (<= lo hi) [lo : u32] [hi : u32])
(define-fn (clobber [x : (Mut u32)]) -> Unit (mut-set! x 999))
(define-fn (bad-mut-arg [r : (Mut Range)]) -> Unit (clobber (field r lo)))
"#,
        )
        .expect_err("Mut arg on invariant field must be rejected");
        assert!(err.contains("constrained by `#:invariant`"), "got: {}", err);

        let err = check_src(
            r#"#lang bedrock
(define-struct Range #:layout c #:invariant (<= lo hi) [lo : u32] [hi : u32])
(define-fn (bad-mut-set [r : (Mut Range)]) -> Unit (mut-set! (field r lo) 999))
"#,
        )
        .expect_err("mut-set! on invariant field must be rejected");
        assert!(err.contains("constrained by `#:invariant`"), "got: {}", err);

        // 9. Parser rejects #:invariant on #:layout union and duplicate #:invariant
        let err = check_src(
            r#"#lang bedrock
(define-struct U #:layout union #:invariant (<= a 10) [a : u32] [b : u32])
"#,
        )
        .expect_err("#:invariant on #:layout union must fail");
        assert!(err.contains("not allowed on #:layout union"), "got: {}", err);

        // 10. FFI audit entries for export-c (receiving Ref/Owned/Mut Leaf from C)
        // and import-c (C returning Leaf or mutating Mut Leaf)
        let (_mp, arts) = check_src(
            r#"#lang bedrock
(define-struct Leaf #:layout c #:invariant (<= count 64) [count : u32])
(import-c ext_mut_leaf ([x : (Mut Leaf)]) -> Leaf)
(export-c (api_leaf [x : (Mut Leaf)]) -> u32
  (let ([y (ext_mut_leaf x)])
    (field y count)))
"#,
        )
        .expect("FFI struct invariant should check and emit audits");
        let art = arts.last().expect("root artifact");
        assert!(
            art.audits.iter().any(|a| a.kind == "export-c-invariant"),
            "missing export-c-invariant audit: {:?}",
            art.audits
        );
        assert!(
            art.audits.iter().any(|a| a.kind == "import-c-invariant"),
            "missing import-c-invariant audit: {:?}",
            art.audits
        );
        });
    }

    #[test]
    fn test_loop_decreases_positive_and_refutations() {
        run_with_stack(|| {
        // Positive cases: unsigned, signed, both keyword orders, nested labeled recur,
        // unannotated loop var type inference, inner shadowing, combined with struct invariant.
        let src = r#"#lang bedrock

(define-struct Cursor #:layout c #:invariant (<= depth 16) [depth : u32])

(define-fn (unsigned-scan [n : u64]) -> u64
  (loop ([i 0])
    #:invariant (<= i n)
    #:decreases (- n i)
    (if (< i n)
        (recur (+ i 1))
        i)))

(define-fn (decreases-before-invariant [n : u32]) -> u32
  (loop ([i : u32 0])
    #:decreases (- n i)
    #:invariant (<= i n)
    (if (< i n)
        (recur (+ i 1))
        i)))

(define-fn (signed-countdown [lo0 : i32] [hi : i32]) -> i32
  #:requires (and (<= lo0 hi) (< hi 1000) (> lo0 -1000))
  (loop ([lo : i32 lo0])
    #:invariant (and (<= lo hi) (>= lo lo0))
    #:decreases (- hi lo)
    (if (< lo hi)
        (recur (+ lo 1))
        lo)))

(define-fn (nested-labeled-decreases [n : u32]) -> u32
  (loop outer ([i : u32 0])
    #:invariant (<= i n)
    #:decreases (- n i)
    (if (< i n)
        (loop inner ([j : u32 0])
          #:invariant (<= j 4)
          #:decreases (- 4 j)
          (if (< j 4)
              (recur inner (+ j 1))
              (recur outer (+ i 1))))
        i)))

(define-fn (shadowing-safe-decreases [n : u32]) -> u32
  (loop ([i : u32 0])
    #:invariant (<= i n)
    #:decreases (- n i)
    (if (< i n)
        (let ([next (+ i 1)])
          ; Shadow both `n` and `i` inside the body before `recur`!
          (let ([n : u32 0]
                [i : u32 999])
            (recur next)))
        i)))

(define-fn (cursor-descend [c : (Ref Cursor)]) -> u32
  (loop ([d : u32 (field c depth)])
    #:invariant (<= d 16)
    #:decreases (- 16 d)
    (if (< d 16)
        (recur (+ d 1))
        d)))
"#;
        check_src(src).expect("positive loop #:decreases cases must prove");

        // Negative 1: non-decreasing unsigned measure (step might be 0)
        let err = check_src(
            r#"#lang bedrock
(define-fn (bad-step [n : u32] [step : u32]) -> u32
  (loop ([i : u32 0])
    #:invariant (<= i n)
    #:decreases (- n i)
    (if (and (< i n) (<= step (- n i)))
        (recur (+ i step))
        i)))
"#,
        )
        .expect_err("step=0 must refute #:decreases");
        assert!(err.contains("loop termination measure (#:decreases)"), "got: {}", err);
        assert!(err.contains("counterexample:"), "missing cex: {}", err);
        assert!(err.contains("hint:"), "missing hint: {}", err);

        // Negative 2: unsigned wrap-around (i can exceed n)
        let err = check_src(
            r#"#lang bedrock
(define-fn (bad-wrap [n : u32]) -> u32
  (loop ([i : u32 0])
    #:decreases (- n i)
    (if (< i 100)
        (recur (+ i 1))
        i)))
"#,
        )
        .expect_err("unsigned wrap-around on #:decreases must refute");
        assert!(err.contains("loop termination measure (#:decreases)"), "got: {}", err);

        // Negative 3: signed measure negative when recurring
        let err = check_src(
            r#"#lang bedrock
(define-fn (bad-signed [x0 : i32]) -> i32
  #:requires (> x0 -1000)
  (loop ([x : i32 x0])
    #:invariant (> x -1000)
    #:decreases x
    (if (> x -500)
        (recur (- x 1))
        x)))
"#,
        )
        .expect_err("signed measure going below 0 must refute");
        assert!(err.contains("loop termination measure (#:decreases)"), "got: {}", err);

        // Negative 4: shadowing a variable in #:decreases MUST NOT fool the checker!
        let err = check_src(
            r#"#lang bedrock
(define-fn (bad-shadow [n : u32]) -> u32
  (loop ([i : u32 0])
    #:invariant (<= i n)
    #:decreases (- n i)
    (if (< i n)
        (let ([n : u32 0])
          (recur i))
        i)))
"#,
        )
        .expect_err("non-decreasing recur under shadowed outer var must refute");
        assert!(err.contains("loop termination measure (#:decreases)"), "got: {}", err);

        // Negative 5: duplicate #:decreases rejected by parser
        let err = check_src(
            r#"#lang bedrock
(define-fn (dup-dec [n : u32]) -> u32
  (loop ([i : u32 0])
    #:decreases (- n i)
    #:decreases (- n i)
    i))
"#,
        )
        .expect_err("duplicate #:decreases must be rejected");
        assert!(err.contains("duplicate #:decreases"), "got: {}", err);
        });
    }

    #[test]
    fn test_nested_field_ix_view_ensures_and_effect_requires() {
        use crate::kernel::core_interp::{interp_core_prog, InterpOptions, InterpResult, InterpVal};
        use crate::kernel::core_ir::CoreType;
        use crate::kernel::lower::{lower_to_core_ir, LowerOptions};
        use crate::kernel::specialize::specialize_program;
        use crate::{find_clang, resolve_target};
        run_with_stack(|| {
            // 1. Positive: nested Ix::Field in struct #:invariant, fn #:requires/#:ensures,
            //    define-view #:ensures (including let-view field aliasing), and define-effect #:requires.
            let src = r#"#lang bedrock

(define-struct RawBuf #:layout c
  [len : u64]
  [cap : u64])

(define-struct FakeBytes #:layout c
  [data : RawBuf])

(define-struct MiniCache #:layout c
  #:invariant (and (>= num-sets 4)
                   (<= num-sets 64)
                   (= (field slots len) (* num-sets 4)))
  [num-sets : u64]
  [tag      : u64]
  [slots    : RawBuf])

(define-fn (make-buf [n : u64]) -> RawBuf
  #:ensures (= (field result len) n)
  (RawBuf n n))

(define-fn (make-cache [ns : u64]) -> MiniCache
  #:requires (and (>= ns 4) (<= ns 64))
  (let* ([total (* ns 4)]
         [s (make-buf total)])
    (MiniCache ns 7 s)))

(define-fn (raw-buf-len [v : (Ref RawBuf)]) -> u64
  #:ensures (= result (field v len))
  (field v len))

(define-fn (fake-bytes-len [b : (Ref FakeBytes)]) -> u64
  #:ensures (= result (field (field b data) len))
  (let-view ([v (field b data)])
    (raw-buf-len v)))

(define-view (raw-buf-view [v : (Ref RawBuf)]) -> ([n : u64])
  #:ensures (= n (field v len))
  (let ([n (field v len)])
    (yield n)))

(define-view (raw-buf-mut-view [v : (Mut RawBuf)]) -> ([n : u64])
  #:ensures (= n (field v len))
  (let ([n (field v len)])
    (yield n)))

(define-view (fake-bytes-view [b : (Ref FakeBytes)]) -> ([n : u64])
  #:ensures (= n (field (field b data) len))
  (let-view ([v (field b data)])
    (let-view ([n (raw-buf-view v)])
      (yield n))))

;; Opening MiniCache invariant solely via `slots` (never touching `num-sets` first!)
(define-fn (cache-slots-at-least-16 [c : (Ref MiniCache)]) -> u64
  #:ensures (>= result 16)
  (let-view ([sv (field c slots)])
    (let-view ([n (raw-buf-view sv)])
      n)))

;; Unrelated accessor: does NOT access `num-sets` or `slots`, so lower.rs skips dead entry assume!
(define-fn (cache-get-tag [c : (Ref MiniCache)]) -> u64
  (field c tag))

;; Effect with nested-field #:requires
(define-effect (EmitSpan [buf : (Ref FakeBytes)] [off : u64] [len : u64]) -> u64 #:call
  #:requires (and (<= off (field (field buf data) len))
                  (<= len (- (field (field buf data) len) off))))

(define-fn (consume-span [buf : (Ref FakeBytes)] [off : u64] [len : u64]) -> u64
  #:requires (and (<= off (field (field buf data) len))
                  (<= len (- (field (field buf data) len) off)))
  (let-view ([n (fake-bytes-view buf)])
    (assert (<= off n))
    (assert (<= len (- n off)))
    (+ off len)))

(define-fn (emit-first-half [buf : (Ref FakeBytes)]) -> u64
  #:effects (EmitSpan)
  (let ([n (fake-bytes-len buf)])
    (if (>= n 4)
        (perform EmitSpan buf 2 2)
        0)))

(define-fn (run-emit-handled [n : u64]) -> u64
  (let ([b (FakeBytes (make-buf n))])
    (handle (emit-first-half b)
      [(EmitSpan buf off len)
       (consume-span buf off len)])))

(export-c (entry_nested [n : u64]) -> u64
  (let ([c (make-cache 4)])
    (+ (+ (cache-slots-at-least-16 c) (cache-get-tag c))
       (run-emit-handled n))))
"#;
            let (mod_path, arts) =
                check_src(src).expect("nested Ix::Field + view ensures + effect requires must prove");
            let (spec, _st, _ver, _obls) =
                specialize_program(&mod_path, &arts, &spec_settings())
                    .expect("specialize");
            let clang = find_clang().expect("clang");
            let tgt = resolve_target(&clang, None, None).expect("host target");
            let core_prog = lower_to_core_ir(&spec, &tgt, &LowerOptions::default()).expect("lower");

            // Verify targeted entry Assume lowering:
            // `cache-slots-at-least-16` accesses `slots` (in invariant) -> MUST have Assume.
            // `cache-get-tag` accesses only `tag` (not in invariant) -> MUST NOT have Assume.
            let f_slots = core_prog
                .fns
                .iter()
                .find(|f| f.name.contains("cache-slots-at-least-16"))
                .expect("cache-slots-at-least-16 lowered");
            assert!(
                format!("{:?}", f_slots.body).contains("Assume"),
                "cache-slots-at-least-16 accesses invariant field `slots` and must emit CoreExpr::Assume"
            );
            let f_tag = core_prog
                .fns
                .iter()
                .find(|f| f.name.contains("cache-get-tag"))
                .expect("cache-get-tag lowered");
            assert!(
                !format!("{:?}", f_tag.body).contains("Assume"),
                "cache-get-tag accesses only non-invariant field `tag` and must NOT emit dead CoreExpr::Assume"
            );

            // Verify core_interp runs cleanly with nested-field Assume!
            // 16 + 7 + 4 = 27
            let res = interp_core_prog(
                &core_prog,
                "entry_nested",
                &[InterpVal::Int(10, CoreType::I64)],
                &InterpOptions::default(),
            )
            .expect("core_interp entry_nested(10)");
            assert_eq!(res, InterpResult::Values(vec![InterpVal::Int(27, CoreType::I64)]));

            // 2. Negative: invalid construction violating nested struct invariant
            let err = check_src(
                r#"#lang bedrock
(define-struct RawBuf #:layout c [len : u64])
(define-struct MiniCache #:layout c
  #:invariant (and (>= num-sets 4) (= (field slots len) (* num-sets 4)))
  [num-sets : u64]
  [slots    : RawBuf])
(define-fn (bad-cache) -> MiniCache
  (MiniCache 4 (RawBuf 15)))
"#,
            )
            .expect_err("nested invariant violation on construction must refute");
            assert!(err.contains("struct invariant (#:invariant)"), "got: {}", err);

            // 3. Negative: let-view #:mut on nested struct field in #:invariant rejected
            let err = check_src(
                r#"#lang bedrock
(define-struct RawBuf #:layout c [len : u64])
(define-struct MiniCache #:layout c
  #:invariant (= (field slots len) (* num-sets 4))
  [num-sets : u64]
  [slots    : RawBuf])
(define-fn (bad-mut-slots [c : (Mut MiniCache)]) -> Unit
  (let-view #:mut ([sv (field c slots)])
    (set-field! sv len 0))
  (void))
"#,
            )
            .expect_err("let-view #:mut on invariant-constrained nested struct field must be rejected");
            assert!(err.contains("constrained by `#:invariant`"), "got: {}", err);

            // 4. Negative: define-view violating #:ensures at yield
            let err = check_src(
                r#"#lang bedrock
(define-struct RawBuf #:layout c [len : u64])
(define-view (bad-view [v : (Ref RawBuf)]) -> ([n : u64])
  #:ensures (= n (field v len))
  (yield (+ (field v len) 1)))
"#,
            )
            .expect_err("view yield violating #:ensures must refute");
            assert!(err.contains("postcondition (#:ensures) of view"), "got: {}", err);

            // 5. Negative: define-effect violating #:requires at perform
            let err = check_src(
                r#"#lang bedrock
(define-struct RawBuf #:layout c [len : u64])
(define-effect (NeedLen [v : (Ref RawBuf)] [k : u64]) -> Unit #:call
  #:requires (<= k (field v len)))
(define-fn (bad-perform [v : (Ref RawBuf)]) -> Unit
  #:effects (NeedLen)
  (perform NeedLen v (+ (field v len) 1)))
"#,
            )
            .expect_err("perform violating effect #:requires must refute");
            assert!(err.contains("precondition (#:requires) of effect"), "got: {}", err);

            // 6. Soundness: shadowing param `b` MUST NOT fool fn #:ensures (= result (field b len))
            let err = check_src(
                r#"#lang bedrock
(define-struct RawBuf #:layout c [len : u64])
(define-fn (sneaky-shadow [b : (Ref RawBuf)]) -> u64
  #:ensures (= result (field b len))
  (let ([b (RawBuf 0)])
    (field b len)))
"#,
            )
            .expect_err("shadowing param in fn body must not fool #:ensures");
            assert!(err.contains("postcondition (#:ensures)"), "got: {}", err);

            // 7. Soundness: Mut param mutated before yield MUST NOT equate post-call n with pre-call len
            let err = check_src(
                r#"#lang bedrock
(define-struct RawBuf #:layout c [len : u64])
(define-view (mut-view [v : (Mut RawBuf)]) -> ([n : u64])
  #:ensures (= n (field v len))
  (set-field! v len 0)
  (yield 0))
(define-fn (bad-mut-view-assume [v : (Mut RawBuf)]) -> Unit
  (let ([old (field v len)])
    (let-view ([n (mut-view v)])
      (assert (= n old))))
  (void))
"#,
            )
            .expect_err("Mut view call must invalidate pre-call field facts before assuming ensures");
            assert!(err.contains("obligation refuted"), "got: {}", err);

            // 8. Soundness: let-view #:mut on scalar field invalidates cached field_ix
            let err = check_src(
                r#"#lang bedrock
(define-struct RawBuf #:layout c [len : u64])
(define-fn (bad-mut-scalar-view [v : (Mut RawBuf)]) -> Unit
  (let ([old (field v len)])
    (let-view #:mut ([r (field v len)])
      (mut-set! r 99))
    (assert (= (field v len) old)))
  (void))
"#,
            )
            .expect_err("let-view #:mut mutating scalar field must invalidate cached field_ix");
            assert!(err.contains("obligation refuted"), "got: {}", err);

            // 9. Soundness: let-view #:mut alias mutated inside `if` branch invalidates cached field_ix
            let err = check_src(
                r#"#lang bedrock
(define-struct Inner #:layout c [len : u64])
(define-struct Outer #:layout c [sub : Inner])
(define-fn (bad-mut-alias-if [o : (Mut Outer)] [cond : bool]) -> Unit
  (let-view #:mut ([sv (field o sub)])
    (let ([old (field sv len)])
      (if cond
          (set-field! sv len 99)
          (void))
      (assert (= (field sv len) old))))
  (void))
"#,
            )
            .expect_err("mutating aliased #:mut view inside if must invalidate cached field_ix");
            assert!(err.contains("obligation refuted"), "got: {}", err);
        });
    }

    fn check_src_with_timings(
        src: &str,
    ) -> Result<(String, Vec<super::ast::ModuleArtifact>, super::CheckTimings), String> {
        let opts = CheckOptions {
            proof_cache_dir: None,
            use_expand_cache: false,
            checked_mode: false,
            rlimit: 5_000_000,
        };
        super::check_program_with_root_override(
            Path::new("/tmp/bedrock_test_proof_ergonomics.rkt"),
            Some(src.to_string()),
            &opts,
        )
    }

    #[test]
    fn test_var_ssa_and_loop_inference_positive() {
        run_with_stack(|| {
            let src = r#"#lang bedrock

;; 1. Zero-annotation while loop over unsigned `var` (zero manual snapshots or invariants!)
(define-fn (while-sum-u64 [buf : (Ref (Slice u8 n))] [n : u64]) -> u64
  (var [i : u64 0]
       [acc : u64 0])
  (while (< i n)
    (set! acc (+ acc (zext u64 (slice-ref buf i))))
    (set! i (+ i 1)))
  acc)

;; 2. Post-while exit invariant + negated guard propagation: i == n after loop!
(define-fn (while-exit-eq-n [n : u64]) -> u64
  #:ensures (= result n)
  (var [i : u64 0])
  (while (< i n)
    (set! i (+ i 1)))
  i)

;; 3. while with break: surviving loop invariant (<= i n) propagates past break!
(define-fn (while-find-zero [buf : (Ref (Slice u8 n))] [n : u64]) -> u64
  #:ensures (<= result n)
  (var [i : u64 0])
  (while (< i n)
    (if (= (slice-ref buf i) (trunc u8 0))
        (break)
        (set! i (+ i 1))))
  i)

;; 4. Filter/compact while loop: w <= i <= n inferred automatically with branch phi!
(define-fn (while-compact [src : (Ref (Slice u8 n))] [dst : (Mut (Slice u8 n))] [n : u64]) -> u64
  #:ensures (<= result n)
  (var [i : u64 0]
       [w : u64 0])
  (while (< i n)
    (let ([b (slice-ref src i)])
      (if (!= b (trunc u8 0))
          (begin
            (slice-set! dst w b)
            (set! w (+ w 1)))
          (void)))
    (set! i (+ i 1)))
  w)

;; 5. Signed while loop counter: (>= i 0) and (<= i lim) inferred automatically!
(define-fn (signed-while-array [a : (Ref (Array u64 16))] [lim : i64]) -> u64
  #:requires (and (>= lim 0) (<= lim 16))
  (var [i : i64 0]
       [sum : u64 0])
  (while (< i lim)
    (set! sum (+ sum (array-ref a i)))
    (set! i (+ i 1)))
  sum)

;; 6. Signed explicit loop counter: (>= i 0) and (<= i lim) inferred!
(define-fn (signed-loop-counter [lim : i64]) -> i64
  #:requires (>= lim 0)
  #:ensures (and (>= result 0) (= result lim))
  (loop ([i : i64 0])
    (if (< i lim)
        (recur (+ i 1))
        i)))

;; 7. Partial #:invariant supplemented by Houdini!
;;    User only writes (<= w i); Houdini infers (<= i n) too!
(define-fn (partial-inv-compact [src : (Ref (Slice u8 n))] [dst : (Mut (Slice u8 n))] [n : u64]) -> u64
  #:ensures (<= result n)
  (loop ([i : u64 0] [w : u64 0])
    #:invariant (<= w i)
    (if (< i n)
        (let ([b (slice-ref src i)])
          (if (!= b (trunc u8 0))
              (begin
                (slice-set! dst w b)
                (recur (+ i 1) (+ w 1)))
              (recur (+ i 1) w)))
        w)))

;; 8. Relaxed guard bounds: (>= (- n i) 4) and (<= i (- n 4)) with stride +4
(define-fn (while-stride4-slack [buf : (Ref (Slice u8 n))] [n : u64]) -> u64
  #:ensures (<= result n)
  (var [i : u64 0] [acc : u64 0])
  (while (and (<= i n) (>= (- n i) 4))
    (set! acc (+ acc (zext u64 (load-le u32 buf i))))
    (set! i (+ i 4)))
  i)

(define-fn (while-stride4-sub [buf : (Ref (Slice u8 n))] [n : u64]) -> u64
  #:requires (>= n 4)
  #:ensures (<= result n)
  (var [i : u64 0])
  (while (<= i (- n 4))
    (let ([_ (load-le u32 buf i)]) (void))
    (set! i (+ i 4)))
  i)

;; 9. Snapshot preservation across mutation (old SSA symbol facts never dropped!)
(define-fn (var-snapshot-ok [buf : (Ref (Slice u8 n))] [n : u64]) -> u8
  (var [i : u64 0])
  (if (< i n)
      (let ([old i])
        (set! i 999)
        (slice-ref buf old))
      (trunc u8 0)))

;; 10. swap! preserves bounds across tracked vars, if-join min pattern, Never early exit,
;;     let-scoped mutation propagation, signed MIN/-1 and signed checked arithmetic in Tier-1!
(define-fn (var-swap-and-phi [buf : (Ref (Slice u8 n))] [n : u64] [a : u64] [b : u64]) -> u8
  #:requires (and (< a n) (< b n))
  (var [x : u64 a] [y : u64 b])
  (swap! x y)
  (var [m : u64 0])
  (if (< x y)
      (set! m x)
      (set! m y))
  (let ([_ (slice-ref buf m)]) (void))
  (var [k : u64 0])
  (if (>= k n) (return (trunc u8 0)) (void))
  (slice-ref buf k))

(define-fn (signed-arith-tier1 [a : i32] [b : i32]) -> i32
  #:requires (and (>= a 0) (<= a 1000) (>= b 1) (<= b 1000))
  #:ensures (and (>= result 0) (<= result 2000))
  (let* ([s (+! a b)]
         [d (-! s a)]
         [q (/ s b)])
    (let ([_ q])
      (+! a d))))
"#;
            let (_mp, _arts, timings) =
                check_src_with_timings(src).expect("all positive proof ergonomics cases must prove");
            assert_eq!(
                timings.smt_stats.tier3_z3_calls, 0,
                "expected ALL positive proof ergonomics obligations to discharge in Tier-1 (got {} Z3 calls out of {} total)",
                timings.smt_stats.tier3_z3_calls, timings.smt_stats.total
            );
            assert!(
                timings.smt_stats.tier1_proven >= 20,
                "expected >= 20 Tier-1 proven obligations, got {}",
                timings.smt_stats.tier1_proven
            );
        });
    }

    #[test]
    fn test_var_ssa_and_loop_inference_negative_soundness() {
        run_with_stack(|| {
            // 1. Shadowing outer var inside loop MUST NOT produce unsound invariant!
            let err = check_src(
                r#"#lang bedrock
(define-fn (bad-loop-shadow [buf : (Ref (Slice u8 n))] [n : u64]) -> u8
  (loop ([i : u64 0])
    (if (< i 100)
        (let ([n : u64 200])
          (recur (+ i 1)))
        (slice-ref buf i))))
"#,
            )
            .expect_err("shadowing outer n inside loop must not produce unsound invariant");
            assert!(err.contains("obligation refuted"), "got: {}", err);

            // 2. Contradictory shadow of outer var inside loop MUST NOT trigger UNSAT!
            let err = check_src(
                r#"#lang bedrock
(define-fn (bad-loop-shadow-unsat [buf : (Ref (Slice u8 n))] [n : u64]) -> u8
  #:requires (>= n 10)
  (loop ([i : u64 0])
    (if (< i 100)
        (let ([n : u64 0])
          (recur (+ i 1)))
        (slice-ref buf i))))
"#,
            )
            .expect_err("contradictory shadow of outer n must not make Houdini see UNSAT");
            assert!(err.contains("obligation refuted"), "got: {}", err);

            // 3. Duplicate local shadow inside sequential let* in loop MUST NOT trigger UNSAT!
            let err = check_src(
                r#"#lang bedrock
(define-fn (bad-loop-rebind-unsat [buf : (Ref (Slice u8 n))] [n : u64]) -> u8
  (loop ([i : u64 0])
    (if (< i 100)
        (let* ([t (+ i 1)]
               [t (+ t 1)])
          (recur t))
        (slice-ref buf i))))
"#,
            )
            .expect_err("duplicate local shadow inside loop let* must not trigger UNSAT");
            assert!(err.contains("obligation refuted"), "got: {}", err);

            // 4. var TOCTOU still refuted
            let err = check_src(
                r#"#lang bedrock
(define-fn (bad-toctou [s : (Ref (Slice u8 n))] [n : u64]) -> u8
  (var [i : u64 0])
  (if (< i n)
      (begin
        (set! i 999)
        (slice-ref s i))
      (trunc u8 0)))
"#,
            )
            .expect_err("var TOCTOU must still refute");
            assert!(err.contains("obligation refuted"), "got: {}", err);

            // 5. var inside surface contract still rejected by elaborate
            let err = check_src(
                r#"#lang bedrock
(define-fn (bad-var-contract) -> u64
  (var [x : u64 5])
  (assert (= x 5))
  x)
"#,
            )
            .expect_err("var inside surface assert must still be rejected");
            assert!(
                err.contains("mutable variable `x` cannot appear in an index expression or contract"),
                "got: {}",
                err
            );

            // 6. Condition-mutation TOCTOU in `if` + `and` refuted!
            let err = check_src(
                r#"#lang bedrock
(define-fn (bad-cond-mut [s : (Ref (Slice u8 n))] [n : u64]) -> u8
  (var [i : u64 0])
  (if (and (< i n) (begin (set! i 999) #t))
      (slice-ref s i)
      (trunc u8 0)))
"#,
            )
            .expect_err("condition-mutation TOCTOU must refute");
            assert!(err.contains("obligation refuted"), "got: {}", err);

            // 7. Surviving branch mutating var after Never branch MUST NOT re-apply negated cond to new SSA!
            let err = check_src(
                r#"#lang bedrock
(define-fn (bad-never-branch-mut [n : u64]) -> u64
  #:ensures (>= result n)
  (var [i : u64 10])
  (if (< i n)
      (return n)
      (set! i 0))
  i)
"#,
            )
            .expect_err("mutating var in surviving branch after Never must not assert cond on new value");
            assert!(err.contains("obligation refuted"), "got: {}", err);

            // 8. Break after violating invariant MUST NOT assume invariant after loop!
            let err = check_src(
                r#"#lang bedrock
(define-fn (bad-break-mut [n : u64] [flag : bool]) -> u64
  #:ensures (<= result n)
  (var [i : u64 0])
  (while (< i n)
    (if flag
        (begin (set! i 999) (break))
        (set! i (+ i 1))))
  i)
"#,
            )
            .expect_err("break after set! i 999 must not assume i <= n after loop");
            assert!(err.contains("obligation refuted"), "got: {}", err);

            // 9. Break inside shadowing let MUST NOT fool break invariant check!
            let err = check_src(
                r#"#lang bedrock
(define-fn (bad-break-shadow [n : u64] [flag : bool]) -> u64
  #:ensures (<= result n)
  (var [i : u64 0])
  (while (< i n)
    (if flag
        (let ([n : u64 999])
          (set! i n)
          (break))
        (set! i (+ i 1))))
  i)
"#,
            )
            .expect_err("break inside shadowed n must not fool break invariant check");
            assert!(err.contains("obligation refuted"), "got: {}", err);

            // 10. Pointer-escaped var (`mut-as-ptr`) MUST NOT retain stale SSA value!
            let err = check_src(
                r#"#lang bedrock
(require bedrock/unsafe)
(define-fn (bad-escaped-ptr [buf : (Ref (Slice u8 n))] [n : u64]) -> u8
  #:requires (> n 0)
  (var [i : u64 0])
  (unsafe
    (let ([p (mut-as-ptr i)])
      (ptr-write! p 999)))
  (slice-ref buf i))
"#,
            )
            .expect_err("mut-as-ptr escaped var must not keep stale SSA value");
            assert!(err.contains("obligation refuted"), "got: {}", err);

            // 10b. Escaped var stays escaped even after a later pure `set!` -> `mut-as-ptr` -> read!
            let err = check_src(
                r#"#lang bedrock
(require bedrock/unsafe)
(define-fn (bad-escaped-ptr-direct [buf : (Ref (Slice u8 n))] [n : u64]) -> u8
  #:requires (> n 0)
  (var [i : u64 0])
  (let ([p (unsafe (mut-as-ptr i))])
    (set! i 0)
    (unsafe (ptr-write! p 999))
    (slice-ref buf i)))
"#,
            )
            .expect_err("escaped var must not re-enable SSA after mut-as-ptr");
            assert!(err.contains("obligation refuted"), "got: {}", err);

            // 11. Mut parameter call on var MUST havoc SSA!
            let err = check_src(
                r#"#lang bedrock
(define-fn (clobber-u64 [x : (Mut u64)]) -> Unit (mut-set! x 999))
(define-fn (bad-mut-call [buf : (Ref (Slice u8 n))] [n : u64]) -> u8
  #:requires (> n 0)
  (var [i : u64 0])
  (clobber-u64 i)
  (slice-ref buf i))
"#,
            )
            .expect_err("Mut call on var must havoc SSA");
            assert!(err.contains("obligation refuted"), "got: {}", err);

            // 12. Unsigned wraparound in while guard MUST still refute!
            let err = check_src(
                r#"#lang bedrock
(define-fn (bad-while-wrap [buf : (Ref (Slice u8 n))] [n : u64]) -> u8
  (var [i : u64 0])
  (while (<= (+ i 4) n)
    (let ([_ (load-le u32 buf i)]) (void))
    (set! i (+ i 4)))
  (trunc u8 0))
"#,
            )
            .expect_err("wrapping (+ i 4) <= n while guard must still refute");
            assert!(err.contains("obligation refuted"), "got: {}", err);

            // 13. Parallel let order: earlier init mutating var affects later init!
            let err = check_src(
                r#"#lang bedrock
(define-fn (bad-parallel-let-order [buf : (Ref (Slice u8 n))] [n : u64]) -> u8
  #:requires (> n 0)
  (var [i : u64 0])
  (let ([a (begin (set! i 999) (trunc u64 0))]
        [b i])
    (let ([_ a])
      (slice-ref buf b))))
"#,
            )
            .expect_err("parallel let earlier init mutating var must be seen by later init");
            assert!(err.contains("obligation refuted"), "got: {}", err);

            // 14. Signed loop counter starting from unconstrained signed var MUST NOT infer (>= i 0)!
            let err = check_src(
                r#"#lang bedrock
(define-fn (bad-signed-start [a : (Ref (Array u64 16))] [start : i64]) -> u64
  (var [i : i64 start] [sum : u64 0])
  (while (< i 16)
    (set! sum (+ sum (array-ref a i)))
    (set! i (+ i 1)))
  sum)
"#,
            )
            .expect_err("signed counter starting from arbitrary start must refute non-negative bound");
            assert!(err.contains("obligation refuted"), "got: {}", err);

            // 15. Sequential let*/var init mutating outer var before shadowing it MUST NOT leave stale outer SSA!
            let err = check_src(
                r#"#lang bedrock
(define-fn (bad-shadow-init-mut [buf : (Ref (Slice u8 n))] [n : u64]) -> u8
  #:requires (> n 0)
  (var [i : u64 0])
  (let* ([i (begin (set! i 999) (trunc u64 1))])
    (let ([_ i]) (void)))
  (slice-ref buf i))
"#,
            )
            .expect_err("let* init mutating outer var before shadowing must havoc outer var");
            assert!(err.contains("obligation refuted"), "got: {}", err);

            // 16. for-index mutating outer var MUST havoc it inside and after the loop!
            let err = check_src(
                r#"#lang bedrock
(define-fn (bad-for-index-mut [buf : (Ref (Slice u8 n))] [n : u64]) -> u8
  #:requires (> n 0)
  (var [i : u64 0])
  (for-index ([k 4])
    (let ([_ k])
      (set! i 999)))
  (slice-ref buf i))
"#,
            )
            .expect_err("for-index mutating outer var must havoc it after loop");
            assert!(err.contains("obligation refuted"), "got: {}", err);

            // 17. defer cleanup mutating outer var MUST havoc it after defer!
            let err = check_src(
                r#"#lang bedrock
(define-fn (bad-defer-cleanup-mut [buf : (Ref (Slice u8 n))] [n : u64]) -> u8
  #:requires (> n 0)
  (var [i : u64 0])
  (defer (set! i 999)
    (void))
  (slice-ref buf i))
"#,
            )
            .expect_err("defer cleanup mutating outer var must havoc it after defer");
            assert!(err.contains("obligation refuted"), "got: {}", err);

            // 18. Effect handler mutating outer var MUST havoc it after perform / handle!
            let err = check_src(
                r#"#lang bedrock
(define-effect (Ping) -> Unit #:call)
(define-fn (bad-handle-mut [buf : (Ref (Slice u8 n))] [n : u64]) -> u8
  #:requires (> n 0)
  (var [i : u64 0])
  (handle (perform Ping)
    [(Ping) (set! i 999)])
  (slice-ref buf i))
"#,
            )
            .expect_err("handle clause mutating outer var must havoc it");
            assert!(err.contains("obligation refuted"), "got: {}", err);
        });
    }

    #[test]
    fn test_define_dst_parse_codec_effects_and_cache() {
        run_with_stack(|| {
            use super::codec::{Codec, Reader, Writer};
            use super::test_cache::{analyze_test, ProgramIndex, TestVerdictConfig};
            use std::path::PathBuf;

            let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .expect("repo root")
                .to_path_buf();
            let virtual_path = repo_root.join("__unit_test_dst_gate.rkt");

            let check_in_repo = |src: &str| {
                let opts = CheckOptions {
                    proof_cache_dir: None,
                    use_expand_cache: false,
                    checked_mode: false,
                    rlimit: 5_000_000,
                };
                super::check_program_with_root_override(&virtual_path, Some(src.to_string()), &opts)
            };

            // 1. Valid `define-dst` + `define-test #:deterministic` + pure import-c + deterministic runtime + simulated effect handler
            let ok_src = r#"#lang bedrock
(require bedrock/std/prop)
(import-c (pure_mix [x : u64]) -> u64 #:pure)
(import-c (bedrock_dst_state [tag : u64] [h : u64]) -> Unit)
(import-c (bedrock_fiber_in_fiber) -> i32)
(define-effect (SimClock) -> u64 #:call)
(define-fn (step-sim [x : u64]) -> u64
  #:effects (SimClock)
  (let ([now (perform SimClock)])
    (bedrock_dst_state 1 (+ x now))
    (pure_mix (+ x now))))
(define-dst (dst-good [t : (Mut Tape)])
  #:max-allocs 1024
  #:max-bytes 65536
  (let ([x (prop-u64 t)])
    (let ([_ (bedrock_fiber_in_fiber)])
      (handle (= (step-sim x) (step-sim x))
        [(SimClock) 42]))))
(define-test (det-flag-ok [t : (Mut Tape)]) #:deterministic
  (>= (prop-u64 t) 0))
"#;
            let (entry_mp, arts, _) = check_in_repo(ok_src).expect("valid define-dst must pass");
            let root = arts.iter().find(|a| a.mod_path == entry_mp).unwrap();
            assert_eq!(root.tests.len(), 2);
            assert!(root.tests[0].deterministic);
            assert_eq!(root.tests[0].name, "dst-good");
            assert!(root.tests[0].prop_param.is_some());
            assert_eq!(root.tests[0].max_allocs, Some(1024));
            assert_eq!(root.tests[0].max_bytes, Some(65536));
            assert!(root.tests[1].deterministic);
            assert_eq!(root.tests[1].name, "det-flag-ok");

            // 2. Codec roundtrip preserves `deterministic: true` on DTest
            let mut w = Writer::default();
            root.tests[0].put(&mut w);
            let mut r = Reader::new(&w.out);
            let rt_test = super::ast::DTest::get(&mut r).expect("decode DTest");
            assert_eq!(rt_test.name, "dst-good");
            assert!(rt_test.deterministic);
            assert_eq!(rt_test.max_allocs, Some(1024));
            assert_eq!(rt_test.max_bytes, Some(65536));

            // 3. test_cache classifies deterministic DST tests using bedrock_dst_* & bedrock_fiber_*
            //    as pure/cacheable when not fuzzing, and impure when fuzz/replay/trace is active!
            let idx = ProgramIndex::new(&arts);
            let mut vcfg = TestVerdictConfig {
                test_mode: "native".into(),
                target_triple: "x86_64-unknown-linux-gnu".into(),
                pointer_size: 8,
                static_cpu_features: None,
                checked: false,
                unknown_mode: "error".into(),
                sanitize: None,
                ub_attrs: true,
                debug: false,
                frame_pointers: false,
                opt_level: Some("-O2".into()),
                clang_ver: Some("clang 17".into()),
                step_limit: None,
                has_extra_c: false,
                max_specializations: None,
                unlimited_specializations: false,
                prop_seed: Some(1),
                prop_seeds: 100,
                prop_uncached: false,
            };
            let an_cached = analyze_test(&idx, &entry_mp, &root.tests[0], &vcfg);
            assert!(
                !an_cached.purity.always_run,
                "deterministic DST test should be cacheable when not fuzzing, got: {:?}",
                an_cached.purity.reason
            );
            vcfg.prop_uncached = true;
            let an_fuzz = analyze_test(&idx, &entry_mp, &root.tests[0], &vcfg);
            assert!(an_fuzz.purity.always_run);

            // 4. Parse error when `define-dst` omits `[t : (Mut Tape)]`
            let bad_parse = r#"#lang bedrock
(define-dst missing-param #t)
"#;
            let err = check_in_repo(bad_parse).expect_err("define-dst without param must fail");
            assert!(
                err.contains("define-dst"),
                "expected clear define-dst parse error, got: {}",
                err
            );

            // 5. Static rejection of OsClock (`#:taint`) transitively in `define-dst`
            let bad_clock = r#"#lang bedrock
(require bedrock/std/prop bedrock/std/os)
(define-fn (read-real-clock) -> u64
  #:effects (OsClock)
  (os-clock-monotonic-ns))
(define-dst (dst-bad-clock [t : (Mut Tape)])
  (let ([_ (prop-u64 t)])
    (>= (read-real-clock) 0)))
"#;
            let err = check_in_repo(bad_clock).expect_err("define-dst using OsClock must fail");
            assert!(
                err.contains("deterministic DST test `dst-bad-clock`") && err.contains("OsClock"),
                "unexpected error: {}",
                err
            );

            // 6. Static rejection of OsFs (`#:taint`) in `define-test #:deterministic`
            let bad_fs = r#"#lang bedrock
(require bedrock/std/prop bedrock/std/os)
(define-test (det-bad-fs [t : (Mut Tape)]) #:deterministic
  (let ([_ (prop-u64 t)])
    (let-view ([p (slice-lit "/tmp")])
      (let ([_ (os-file-exists? p 4)])
        #t))))
"#;
            let err = check_in_repo(bad_fs).expect_err("#:deterministic test using OsFs must fail");
            assert!(
                err.contains("deterministic DST test `det-bad-fs`") && err.contains("OsFs"),
                "unexpected error: {}",
                err
            );

            // 7. Static rejection of impure external `import-c` (both direct and transitive)
            let bad_ffi = r#"#lang bedrock
(require bedrock/std/prop)
(import-c (external_nondet_c) -> u64)
(define-fn (helper-ffi) -> u64 (external_nondet_c))
(define-dst (dst-bad-ffi [t : (Mut Tape)])
  (let ([_ (prop-u64 t)])
    (>= (helper-ffi) 0)))
"#;
            let err = check_in_repo(bad_ffi).expect_err("define-dst calling impure import-c must fail");
            assert!(
                err.contains("deterministic DST test `dst-bad-ffi`")
                    && err.contains("external_nondet_c"),
                "unexpected error: {}",
                err
            );
        });
    }
}
