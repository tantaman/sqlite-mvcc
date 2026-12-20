pub mod artifact_emit;
pub mod ast;
pub mod core_interp;
pub mod core_ir;
pub mod effects;
pub mod elaborate;
pub mod layout;
pub mod llvm_emit;
pub mod lower;
pub mod obligations;
pub mod ownership;
pub mod parse;
pub mod runtime;
pub mod smt;
pub mod specialize;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::kernel::ast::{ModuleArtifact, Obligation};
use crate::kernel::effects::check_effects_module;
use crate::kernel::elaborate::elaborate_module;
use crate::kernel::obligations::collect_obligations_module;
use crate::kernel::ownership::check_ownership_module;
use crate::kernel::parse::{
    load_program_modules_with_overrides, load_program_modules_with_root_override, ParsedModule,
};
use crate::kernel::smt::{discharge_obligations_with_store, ProofStore, SmtStats};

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
}

/// Run all 5 Bedrock checker passes on a single parsed module given its checked dependencies.
pub fn check_module(
    m: &ParsedModule,
    imported: &[ModuleArtifact],
    opts: &CheckOptions,
    timings: &mut CheckTimings,
) -> Result<ModuleArtifact, String> {
    check_module_with_store(m, imported, opts, timings, None)
}

/// Like `check_module`, with an optional external `ProofStore` (e.g., backed by `sqlite-mvcc`).
pub fn check_module_with_store(
    m: &ParsedModule,
    imported: &[ModuleArtifact],
    opts: &CheckOptions,
    timings: &mut CheckTimings,
    proof_store: Option<&mut ProofStore>,
) -> Result<ModuleArtifact, String> {
    let t0 = Instant::now();
    let (elab_m, env) = elaborate_module(m, imported)?;
    timings.elaborate_ms += t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = Instant::now();
    let own_m = check_ownership_module(&elab_m, &env)?;
    timings.ownership_ms += t1.elapsed().as_secs_f64() * 1000.0;

    let t2 = Instant::now();
    check_effects_module(&own_m, &env)?;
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
    })
}

/// Load and fully check an entry `#lang bedrock` file and all its transitive dependencies.
pub fn check_program(
    entry_path: &Path,
    opts: &CheckOptions,
) -> Result<(String, Vec<ModuleArtifact>, CheckTimings), String> {
    check_program_with_root_override(entry_path, None, opts)
}

/// Like `check_program`, but allows supplying already-expanded `#lang bedrock` source for the
/// root module (used by `bedrockc emit-artifact --stdin --mod-path ...`).
pub fn check_program_with_root_override(
    entry_path: &Path,
    expanded_root_src: Option<String>,
    opts: &CheckOptions,
) -> Result<(String, Vec<ModuleArtifact>, CheckTimings), String> {
    let mut timings = CheckTimings::default();
    let t0 = Instant::now();
    let (entry_mod_path, mods) = load_program_modules_with_root_override(
        entry_path,
        expanded_root_src,
        opts.use_expand_cache,
    )?;
    timings.parse_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let mut arts: Vec<ModuleArtifact> = Vec::with_capacity(mods.len());
    for m in &mods {
        let art = check_module(m, &arts, opts, &mut timings)?;
        arts.push(art);
    }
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
    let (entry_mod_path, mods) =
        load_program_modules_with_overrides(entry_path, overrides, opts.use_expand_cache)?;
    timings.parse_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let mut arts: Vec<ModuleArtifact> = Vec::with_capacity(mods.len());
    for m in &mods {
        let art = check_module_with_store(m, &arts, opts, &mut timings, proof_store.as_deref_mut())?;
        arts.push(art);
    }
    Ok((entry_mod_path, mods, arts, timings))
}

#[cfg(test)]
mod tests {
    use super::ast::{Ip, Ix, IxBinOp, IxCmpOp, NoOvfOp, Obligation, ObligationOutcome, ProofTier};
    use super::smt::discharge_obligations;
    use super::{check_program, CheckOptions};
    use crate::sexpr::Loc;
    use std::path::Path;
    use std::time::Instant;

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
}
