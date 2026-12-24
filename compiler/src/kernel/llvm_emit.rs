//! Textual LLVM IR Emitter for Core IR (`compiler/src/kernel/core_ir.rs`).
//!
//! Clean, fast, parallel Rust port of `bedrock/compiler/llvm-emit.rkt` supporting
//! both monolithic and module-grouped multi-CGU emission:
//! - Uses LLVM opaque `ptr` throughout.
//! - Emits explicit `align N` on every load, store, alloca, atomic op, and bulk memory op.
//! - Hoists ALL `alloca`s (`StackSlot` and `ScopedSlot`) into `%entry`.
//! - Multi-value returns (`ret_types.len() >= 2`) never emit aggregate phis or aggregate
//!   constants; all return sites branch to a single `%exit` block with scalar `phi`s
//!   followed by `insertvalue` from `poison`.
//! - Emits UB-carrying attributes (`inbounds`, `nuw`/`nsw`, `noalias`, `readonly`,
//!   `writeonly`, `nocapture`, `nonnull`, `align`, `dereferenceable`, `noundef`,
//!   `memory(...)`, `allocsize(...)`, `!range`, `@llvm.assume`, `@llvm.lifetime.*`,
//!   `i1 true` on `cttz`/`ctlz`, bare `unreachable`) ONLY when `opts.ub_attrs == true`.
//! - Full DWARF `-g` line-table metadata sharing ONE sequential metadata counter with
//!   `!range` metadata so metadata IDs never collide; function attributes always precede
//!   `!dbg !N` on `define` lines.
//! - Deterministic `source_filename = "bedrock_cgu_<id>"`, SHA-256 module bucket splitting,
//!   transitive cross-CGU `available_externally` inlining, and `std::thread::scope` parallel
//!   CGU / function emission with 100% deterministic output.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;

use crate::kernel::ast::{
    cpu_features_to_llvm_string_for_target, CallConv, InlineAttr, CPU_FEATURE_TABLE,
};
use crate::kernel::core_ir::{
    core_expr_size_at_most, needed_runtime_symbols, walk_core_expr, CExtAttr, CoreAtom,
    CoreAtomicOrder, CoreAtomicRmwOp, CoreBinOp, CoreDispatchTable, CoreExpr, CoreFn, CoreImport,
    CoreProg, CoreStorageScope, CoreTableData, CoreType, CoreUnOp, MemoryAttr,
};
use crate::sexpr::Loc;
use crate::sha256::{sha256_hex, Sha256};
use crate::target::BuildTarget;

// ============================================================================
// Public API Contract
// ============================================================================

#[derive(Clone, Debug)]
pub struct LlvmEmitOptions {
    pub debug: bool,
    pub ub_attrs: bool,
    pub frame_pointers: bool,
    pub sanitize: Option<String>, // "address" | "thread"
    pub static_cpu_features: Option<u64>,
    pub whole_program: bool,
    pub max_fns_per_cgu: usize,
    pub inline_small_limit: usize,
    /// Optional prefix applied to non-exported internal/hidden LLVM symbol names
    /// (used by `--external-runtime` multi-CGU roots to prevent cross-root hidden collisions).
    pub symbol_prefix: Option<String>,
    /// Emit fast AFL++-style edge-hit + comparison-distance coverage instrumentation
    /// (used by `bedrockc test --fuzz`). Default `false` produces zero IR change.
    pub coverage_guided: bool,
}

impl Default for LlvmEmitOptions {
    fn default() -> Self {
        Self {
            debug: false,
            ub_attrs: true,
            frame_pointers: false,
            sanitize: None,
            static_cpu_features: None,
            whole_program: false,
            max_fns_per_cgu: 240,
            inline_small_limit: 0,
            symbol_prefix: None,
            coverage_guided: false,
        }
    }
}

/// Deterministic 16-bit coverage site hash from `(fn_name, local_idx)`.
pub fn cov_hash_id(fn_name: &str, counter: u32) -> u32 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in fn_name.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h ^= counter as u64;
    h = h.wrapping_mul(0x0000_0100_0000_01B3);
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    (h as u32) & 0xFFFF
}

/// Returns `true` if `f` should receive coverage-guided instrumentation (skipping synthetic
/// test-runner wrappers and `bedrock/std/prop.rkt` / `bedrock/std/dst.rkt` internals).
pub fn should_instrument_core_fn(f: &CoreFn) -> bool {
    if f.name.starts_with("__bedrock_test_") || f.name.starts_with("tape-") {
        return false;
    }
    let file = f.loc.file.as_ref();
    if file.ends_with("/bedrock/std/prop.rkt")
        || file.ends_with("\\bedrock\\std\\prop.rkt")
        || file == "bedrock/std/prop.rkt"
        || file.ends_with("/bedrock/std/dst.rkt")
        || file.ends_with("\\bedrock\\std\\dst.rkt")
        || file == "bedrock/std/dst.rkt"
    {
        return false;
    }
    true
}

#[allow(dead_code)]
pub struct EmittedKernelCgu {
    pub id: String,
    pub ir: String,
    pub fn_count: usize,
}

pub struct EmittedKernelProgram {
    pub cgus: Vec<EmittedKernelCgu>,
    pub needed_runtime_syms: HashSet<String>,
    pub total_ir_lines: usize,
}

/// Emit a verified `CoreProg` as one monolithic or multiple module-grouped LLVM IR CGUs.
pub fn emit_core_prog_llvm(
    prog: &CoreProg,
    tgt: &BuildTarget,
    opts: &LlvmEmitOptions,
) -> Result<EmittedKernelProgram, String> {
    let tables = ProgramNameTables::build(prog, opts);
    let needed_runtime_syms = needed_runtime_symbols(prog);

    let max_per = opts.max_fns_per_cgu.max(1);

    // Single monolithic CGU path
    if opts.whole_program {
        let all_fn_idxs: Vec<usize> = (0..prog.fns.len()).collect();
        let mut used_imp_idxs: HashSet<usize> = HashSet::new();
        for f in &prog.fns {
            let (_, im_refs) = collect_expr_refs(&f.body, &tables);
            used_imp_idxs.extend(im_refs);
        }
        let mut ext_imp_decls: Vec<usize> = used_imp_idxs.into_iter().collect();
        ext_imp_decls.sort_by(|&a, &b| {
            let na = &tables.fn_llvm_names[prog.imports[a].name.as_str()];
            let nb = &tables.fn_llvm_names[prog.imports[b].name.as_str()];
            na.cmp(nb)
        });

        let empty_set: HashSet<usize> = HashSet::new();
        let ir = emit_llvm_unit(
            prog,
            &tables,
            tgt,
            opts,
            "all",
            &all_fn_idxs,
            &empty_set,
            &empty_set,
            &empty_set,
            &[],
            &ext_imp_decls,
            true,
            None,
            None,
        )?;
        let total_ir_lines = ir.bytes().filter(|&b| b == b'\n').count();
        return Ok(EmittedKernelProgram {
            cgus: vec![EmittedKernelCgu {
                id: "all".to_string(),
                ir,
                fn_count: prog.fns.len(),
            }],
            needed_runtime_syms,
            total_ir_lines,
        });
    }

    // Multi-CGU path:
    // 1. Precompute direct references & cross-CGU `available_externally` eligibility.
    let fn_count = prog.fns.len();
    let mut direct_fn_refs: Vec<Vec<usize>> = Vec::with_capacity(fn_count);
    let mut direct_imp_refs: Vec<Vec<usize>> = Vec::with_capacity(fn_count);
    let mut self_rec: Vec<bool> = Vec::with_capacity(fn_count);
    let mut caller_counts: Vec<usize> = vec![0; fn_count];

    for (idx, f) in prog.fns.iter().enumerate() {
        let (fr_set, ir_set) = collect_expr_refs(&f.body, &tables);
        self_rec.push(fr_set.contains(&idx));
        for &callee in &fr_set {
            if callee != idx {
                caller_counts[callee] += 1;
            }
        }

        let mut fr: Vec<usize> = fr_set.into_iter().collect();
        fr.sort_unstable();
        direct_fn_refs.push(fr);

        let mut ir_v: Vec<usize> = ir_set.into_iter().collect();
        ir_v.sort_unstable();
        direct_imp_refs.push(ir_v);
    }

    let mut inline_eligible: Vec<bool> = Vec::with_capacity(fn_count);
    let mut sole_caller_hint: HashSet<usize> = HashSet::new();
    for (idx, f) in prog.fns.iter().enumerate() {
        let is_sole_caller = caller_counts[idx] == 1
            && !self_rec[idx]
            && tables.fastcc_fns.contains(f.name.as_str());
        let size_limit = if is_sole_caller {
            opts.inline_small_limit.saturating_mul(6)
        } else {
            opts.inline_small_limit
        };
        let eligible = !f.export
            && (f.attrs.inline == Some(InlineAttr::Always)
                || (size_limit > 0
                    && f.attrs.inline != Some(InlineAttr::Never)
                    && !f.attrs.cold
                    && !self_rec[idx]
                    && core_expr_size_at_most(&f.body, size_limit)));
        if eligible && is_sole_caller && f.attrs.inline.is_none() && !f.attrs.cold {
            sole_caller_hint.insert(idx);
        }
        inline_eligible.push(eligible);
    }

    let raw_cgus = partition_fns_into_cgus(&prog.fns, &direct_fn_refs, max_per);
    if raw_cgus.len() <= 1 {
        let all_fn_idxs: Vec<usize> = (0..fn_count).collect();
        let mut used_imp_idxs: HashSet<usize> = HashSet::new();
        for irs in &direct_imp_refs {
            used_imp_idxs.extend(irs.iter().copied());
        }
        let mut ext_imp_decls: Vec<usize> = used_imp_idxs.into_iter().collect();
        ext_imp_decls.sort_by(|&a, &b| {
            let na = &tables.fn_llvm_names[prog.imports[a].name.as_str()];
            let nb = &tables.fn_llvm_names[prog.imports[b].name.as_str()];
            na.cmp(nb)
        });

        let empty_set: HashSet<usize> = HashSet::new();
        let ir = emit_llvm_unit(
            prog,
            &tables,
            tgt,
            opts,
            "all",
            &all_fn_idxs,
            &empty_set,
            &empty_set,
            &empty_set,
            &[],
            &ext_imp_decls,
            true,
            None,
            None,
        )?;
        let total_ir_lines = ir.bytes().filter(|&b| b == b'\n').count();
        return Ok(EmittedKernelProgram {
            cgus: vec![EmittedKernelCgu {
                id: "all".to_string(),
                ir,
                fn_count,
            }],
            needed_runtime_syms,
            total_ir_lines,
        });
    }

    // 2. Plan each CGU: collect transitive cross-CGU `available_externally` helpers
    //    and track every non-exported function referenced outside its home CGU.
    struct CguPlan {
        id: String,
        own_count: usize,
        all_unit_fns: Vec<usize>,
        inline_ext_set: HashSet<usize>,
        ext_fn_decls: Vec<usize>,
        ext_imp_decls: Vec<usize>,
    }

    let mut cross_cgu_fns: HashSet<usize> = HashSet::new();
    let mut plans: Vec<CguPlan> = Vec::with_capacity(raw_cgus.len());

    for (cgu_id, own_fns) in raw_cgus {
        let own_set: HashSet<usize> = own_fns.iter().copied().collect();
        let mut inline_ext_set: HashSet<usize> = HashSet::new();
        let mut worklist: Vec<usize> = Vec::new();
        for &fi in &own_fns {
            for &ref_idx in &direct_fn_refs[fi] {
                if !own_set.contains(&ref_idx) {
                    worklist.push(ref_idx);
                }
            }
        }
        while let Some(ci) = worklist.pop() {
            if inline_eligible[ci] && !own_set.contains(&ci) && inline_ext_set.insert(ci) {
                for &sub in &direct_fn_refs[ci] {
                    if !own_set.contains(&sub) && !inline_ext_set.contains(&sub) {
                        worklist.push(sub);
                    }
                }
            }
        }

        let mut inline_ext_fns: Vec<usize> = inline_ext_set.iter().copied().collect();
        inline_ext_fns.sort_by(|&a, &b| prog.fns[a].name.cmp(&prog.fns[b].name));

        let own_count = own_fns.len();
        let mut all_unit_fns = own_fns;
        all_unit_fns.extend(inline_ext_fns);

        let mut ext_fn_set: HashSet<usize> = HashSet::new();
        let mut ext_imp_set: HashSet<usize> = HashSet::new();
        for &fi in &all_unit_fns {
            for &ref_idx in &direct_fn_refs[fi] {
                if !own_set.contains(&ref_idx) {
                    cross_cgu_fns.insert(ref_idx);
                    if !inline_ext_set.contains(&ref_idx) {
                        ext_fn_set.insert(ref_idx);
                    }
                }
            }
            for &im_idx in &direct_imp_refs[fi] {
                ext_imp_set.insert(im_idx);
            }
        }
        // Any `available_externally` helper also needs its authoritative home
        // definition to have `hidden` linkage (fallback at -O0 or if not inlined).
        for &ci in &inline_ext_set {
            cross_cgu_fns.insert(ci);
        }

        let mut ext_fn_decls: Vec<usize> = ext_fn_set.into_iter().collect();
        ext_fn_decls.sort_by(|&a, &b| {
            let na = &tables.fn_llvm_names[prog.fns[a].name.as_str()];
            let nb = &tables.fn_llvm_names[prog.fns[b].name.as_str()];
            na.cmp(nb)
        });

        let mut ext_imp_decls: Vec<usize> = ext_imp_set.into_iter().collect();
        ext_imp_decls.sort_by(|&a, &b| {
            let na = &tables.fn_llvm_names[prog.imports[a].name.as_str()];
            let nb = &tables.fn_llvm_names[prog.imports[b].name.as_str()];
            na.cmp(nb)
        });

        plans.push(CguPlan {
            id: cgu_id,
            own_count,
            all_unit_fns,
            inline_ext_set,
            ext_fn_decls,
            ext_imp_decls,
        });
    }

    // 2b. Assign a unique owning CGU & deterministic symbol name for every non-anonymous
    //     storage global (`Global`, `ThreadLocal`, or named `Static`) so multi-CGU builds
    //     preserve a single address identity across CGUs without collapsing into 1 CGU.
    let mut shared_storage: HashMap<StorageKey, SharedStorageEntry> = HashMap::new();
    for (cgu_idx, plan) in plans.iter().enumerate() {
        for &fi in &plan.all_unit_fns[..plan.own_count] {
            walk_core_expr(&prog.fns[fi].body, &mut |e| {
                if let CoreExpr::Storage {
                    scope,
                    name,
                    bytes,
                    align,
                    ..
                } = e
                {
                    if !matches!(scope, CoreStorageScope::Static) || name.is_some() {
                        let key = StorageKey {
                            scope: StorageScopeKey::from(scope),
                            name: name.clone(),
                            bytes: bytes.clone(),
                            align: (*align).max(1),
                        };
                        shared_storage.entry(key.clone()).or_insert_with(|| {
                            let llvm_sym = make_shared_storage_sym(
                                &key,
                                opts.symbol_prefix.as_deref(),
                            );
                            SharedStorageEntry {
                                owner_cgu: cgu_idx,
                                multi_cgu: false,
                                llvm_sym,
                            }
                        });
                    }
                }
            });
        }
    }
    if !shared_storage.is_empty() {
        for (cgu_idx, plan) in plans.iter().enumerate() {
            for &fi in &plan.all_unit_fns {
                walk_core_expr(&prog.fns[fi].body, &mut |e| {
                    if let CoreExpr::Storage {
                        scope,
                        name,
                        bytes,
                        align,
                        ..
                    } = e
                    {
                        if !matches!(scope, CoreStorageScope::Static) || name.is_some() {
                            let key = StorageKey {
                                scope: StorageScopeKey::from(scope),
                                name: name.clone(),
                                bytes: bytes.clone(),
                                align: (*align).max(1),
                            };
                            if let Some(entry) = shared_storage.get_mut(&key) {
                                if entry.owner_cgu != cgu_idx {
                                    entry.multi_cgu = true;
                                }
                            }
                        }
                    }
                });
            }
        }
    }

    // 3. Emit all CGUs in parallel while preserving exact deterministic order.
    let num_plans = plans.len();
    let max_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(if cfg!(target_family = "wasm") { 1 } else { 4 })
        .min(12)
        .min(num_plans)
        .max(1);

    let shared_storage_opt = if shared_storage.is_empty() {
        None
    } else {
        Some(&shared_storage)
    };

    let cgus: Vec<EmittedKernelCgu> = if max_threads <= 1 {
        let mut out = Vec::with_capacity(num_plans);
        for (cgu_idx, plan) in plans.iter().enumerate() {
            let ir = emit_llvm_unit(
                prog,
                &tables,
                tgt,
                opts,
                &plan.id,
                &plan.all_unit_fns,
                &plan.inline_ext_set,
                &sole_caller_hint,
                &cross_cgu_fns,
                &plan.ext_fn_decls,
                &plan.ext_imp_decls,
                false,
                Some(cgu_idx),
                shared_storage_opt,
            )?;
            out.push(EmittedKernelCgu {
                id: plan.id.clone(),
                ir,
                fn_count: plan.own_count,
            });
        }
        out
    } else {
        let chunk_sz = (num_plans + max_threads - 1) / max_threads;
        let tables_ref = &tables;
        let cross_ref = &cross_cgu_fns;
        let hint_ref = &sole_caller_hint;
        let indexed_plans: Vec<(usize, &CguPlan)> = plans.iter().enumerate().collect();
        let mut chunk_results: Vec<Result<Vec<EmittedKernelCgu>, String>> =
            Vec::with_capacity(max_threads);

        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for chunk in indexed_plans.chunks(chunk_sz) {
                let h = std::thread::Builder::new()
                    .name("bedrock-llvm-cgu".into())
                    .stack_size(16 * 1024 * 1024)
                    .spawn_scoped(s, move || -> Result<Vec<EmittedKernelCgu>, String> {
                        let mut local = Vec::with_capacity(chunk.len());
                        for &(cgu_idx, plan) in chunk {
                            let ir = emit_llvm_unit(
                                prog,
                                tables_ref,
                                tgt,
                                opts,
                                &plan.id,
                                &plan.all_unit_fns,
                                &plan.inline_ext_set,
                                hint_ref,
                                cross_ref,
                                &plan.ext_fn_decls,
                                &plan.ext_imp_decls,
                                false,
                                Some(cgu_idx),
                                shared_storage_opt,
                            )?;
                            local.push(EmittedKernelCgu {
                                id: plan.id.clone(),
                                ir,
                                fn_count: plan.own_count,
                            });
                        }
                        Ok(local)
                    })
                    .expect("failed to spawn LLVM CGU emitter thread");
                handles.push(h);
            }
            for h in handles {
                chunk_results.push(
                    h.join()
                        .map_err(|_| "LLVM CGU emitter thread panicked".to_string())
                        .and_then(|r| r),
                );
            }
        });

        let mut out = Vec::with_capacity(num_plans);
        for res in chunk_results {
            out.extend(res?);
        }
        out
    };

    let total_ir_lines: usize = cgus
        .iter()
        .map(|c| c.ir.bytes().filter(|&b| b == b'\n').count())
        .sum();

    Ok(EmittedKernelProgram {
        cgus,
        needed_runtime_syms,
        total_ir_lines,
    })
}

// ============================================================================
// Private Scalar Fallbacks (matching `bedrock/compiler/llvm-emit.rkt`)
// ============================================================================

const CRC32_FALLBACK_LL: &str = r#"define private i64 @bedrock.crc32.ieee(i64 %state, i64 %word, i32 %width) alwaysinline nounwind {
entry:
  %init = xor i64 %state, %word
  br label %loop
loop:
  %v = phi i64 [ %init, %entry ], [ %next, %loop ]
  %n = phi i32 [ %width, %entry ], [ %left, %loop ]
  %low = trunc i64 %v to i1
  %poly = select i1 %low, i64 3988292384, i64 0
  %shift = lshr i64 %v, 1
  %next = xor i64 %shift, %poly
  %left = sub i32 %n, 1
  %done = icmp eq i32 %left, 0
  br i1 %done, label %exit, label %loop
exit:
  ret i64 %next
}"#;

const CLMUL64_FALLBACK_LL: &str = r#"define private <2 x i64> @bedrock.clmul64(i64 %x, i64 %y) alwaysinline nounwind {
entry:
  %wide = zext i64 %x to i128
  br label %loop
loop:
  %a = phi i128 [ %wide, %entry ], [ %a1, %loop ]
  %b = phi i64 [ %y, %entry ], [ %b1, %loop ]
  %p = phi i128 [ 0, %entry ], [ %p1, %loop ]
  %low = trunc i64 %b to i1
  %term = select i1 %low, i128 %a, i128 0
  %p1 = xor i128 %p, %term
  %a1 = shl i128 %a, 1
  %b1 = lshr i64 %b, 1
  %done = icmp eq i64 %b1, 0
  br i1 %done, label %exit, label %loop
exit:
  %lo = trunc i128 %p1 to i64
  %hi128 = lshr i128 %p1, 64
  %hi = trunc i128 %hi128 to i64
  %v = insertelement <2 x i64> poison, i64 %lo, i32 0
  %out = insertelement <2 x i64> %v, i64 %hi, i32 1
  ret <2 x i64> %out
}"#;

// ============================================================================
// Formatting, Type, and Naming Helpers
// ============================================================================

fn normalize_res_tys(tys: &[CoreType]) -> Vec<CoreType> {
    tys.iter()
        .copied()
        .filter(|&t| t != CoreType::Void)
        .collect()
}

fn llvm_ret_ty(ret_types: &[CoreType]) -> String {
    match ret_types.len() {
        0 => "void".to_string(),
        1 => ret_types[0].llvm_name().to_string(),
        _ => {
            let mut s = String::from("{ ");
            for (i, t) in ret_types.iter().enumerate() {
                if i > 0 {
                    s.push_str(", ");
                }
                s.push_str(t.llvm_name());
            }
            s.push_str(" }");
            s
        }
    }
}

fn core_type_intrinsic_suffix(ty: CoreType) -> &'static str {
    match ty {
        CoreType::I1 => "i1",
        CoreType::I8 => "i8",
        CoreType::I16 => "i16",
        CoreType::I32 => "i32",
        CoreType::I64 => "i64",
        CoreType::F64 => "f64",
        CoreType::Ptr => "p0",
        CoreType::Void => "void",
        CoreType::V16I8 => "v16i8",
        CoreType::V8I16 => "v8i16",
        CoreType::V4I32 => "v4i32",
        CoreType::V2I64 => "v2i64",
        CoreType::V2F64 => "v2f64",
        CoreType::V32I8 => "v32i8",
        CoreType::V16I16 => "v16i16",
        CoreType::V8I32 => "v8i32",
        CoreType::V4I64 => "v4i64",
        CoreType::V4F64 => "v4f64",
        CoreType::V2I1 => "v2i1",
        CoreType::V4I1 => "v4i1",
        CoreType::V8I1 => "v8i1",
        CoreType::V16I1 => "v16i1",
        CoreType::V32I1 => "v32i1",
    }
}

/// Natural alignment for an atomic access (follows target pointer size for `Ptr`).
fn atomic_align(ty: CoreType, ptr_size: usize) -> usize {
    match ty {
        CoreType::I8 => 1,
        CoreType::I16 => 2,
        CoreType::I32 => 4,
        CoreType::Ptr => ptr_size.max(1),
        _ => 8,
    }
}

fn cas_fail_ordering(ord: CoreAtomicOrder) -> &'static str {
    match ord {
        CoreAtomicOrder::Relaxed | CoreAtomicOrder::Release => "monotonic",
        CoreAtomicOrder::Acquire | CoreAtomicOrder::AcqRel => "acquire",
        CoreAtomicOrder::SeqCst => "seq_cst",
    }
}

fn memory_attr_to_llvm(mem: MemoryAttr) -> &'static str {
    match mem {
        MemoryAttr::None => "memory(none)",
        MemoryAttr::Read => "memory(read)",
        MemoryAttr::ArgMemRead => "memory(argmem: read)",
        MemoryAttr::ArgMemRw => "memory(argmem: readwrite)",
    }
}

fn valid_bare_ident(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    let ok_first = first.is_ascii_alphabetic() || matches!(first, b'_' | b'.' | b'$');
    if !ok_first {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$'))
}

fn llvm_global_ref(name: &str) -> String {
    if valid_bare_ident(name) {
        format!("@{}", name)
    } else {
        let mut out = String::with_capacity(name.len() + 3);
        out.push_str("@\"");
        for ch in name.chars() {
            if ch == '"' || ch == '\\' {
                out.push('_');
            } else {
                out.push(ch);
            }
        }
        out.push('"');
        out
    }
}

fn sanitize_ident(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '-' => out.push('_'),
            '?' => out.push_str("_p"),
            '!' => out.push_str("_b"),
            c if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$') => out.push(c),
            _ => out.push('_'),
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        format!("f_{}", out)
    } else {
        out
    }
}

fn escape_md_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out
}

/// Exact IEEE-754 binary64 hex constant (`0x...`), lossless for NaN, +/-Inf, and -0.0.
fn format_llvm_double(v: f64) -> String {
    format!("0x{:016X}", v.to_bits())
}

fn format_llvm_int(ty: CoreType, val: i128) -> Result<String, String> {
    match ty {
        CoreType::I1 => Ok(if (val & 1) == 0 {
            "false".to_string()
        } else {
            "true".to_string()
        }),
        CoreType::I8 => Ok((val as u8).to_string()),
        CoreType::I16 => Ok((val as u16).to_string()),
        CoreType::I32 => Ok((val as u32).to_string()),
        CoreType::I64 => Ok((val as u64).to_string()),
        _ => Err(format!("format_llvm_int: not an integer type: {:?}", ty)),
    }
}

fn format_llvm_zero(ty: CoreType) -> &'static str {
    if ty.is_vec() {
        "zeroinitializer"
    } else {
        match ty {
            CoreType::I1 => "false",
            CoreType::I8 | CoreType::I16 | CoreType::I32 | CoreType::I64 => "0",
            CoreType::F64 => "0x0000000000000000",
            CoreType::Ptr => "null",
            _ => "0",
        }
    }
}

fn format_llvm_byte_array(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "zeroinitializer".to_string();
    }
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(bytes.len() * 3 + 3);
    s.push_str("c\"");
    for &b in bytes {
        if (0x20..=0x7E).contains(&b) && b != b'"' && b != b'\\' {
            s.push(b as char);
        } else {
            s.push('\\');
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    s.push('"');
    s
}

fn core_expr_loc(e: &CoreExpr) -> Option<&Loc> {
    match e {
        CoreExpr::Atom(_) => None,
        CoreExpr::Let { loc, .. }
        | CoreExpr::LetValues { loc, .. }
        | CoreExpr::Begin { loc, .. }
        | CoreExpr::If { loc, .. }
        | CoreExpr::Switch { loc, .. }
        | CoreExpr::Loop { loc, .. }
        | CoreExpr::Continue { loc, .. }
        | CoreExpr::Break { loc, .. }
        | CoreExpr::Return { loc, .. }
        | CoreExpr::Trap { loc, .. }
        | CoreExpr::Unreachable { loc, .. }
        | CoreExpr::Assume { loc, .. }
        | CoreExpr::BinOp { loc, .. }
        | CoreExpr::UnOp { loc, .. }
        | CoreExpr::VSelect { loc, .. }
        | CoreExpr::VExtract { loc, .. }
        | CoreExpr::VInsert { loc, .. }
        | CoreExpr::VShuffle { loc, .. }
        | CoreExpr::StackSlot { loc, .. }
        | CoreExpr::ScopedSlot { loc, .. }
        | CoreExpr::Storage { loc, .. }
        | CoreExpr::PtrAdd { loc, .. }
        | CoreExpr::ElemAddr { loc, .. }
        | CoreExpr::Load { loc, .. }
        | CoreExpr::LoadRange { loc, .. }
        | CoreExpr::Store { loc, .. }
        | CoreExpr::Memcpy { loc, .. }
        | CoreExpr::Memmove { loc, .. }
        | CoreExpr::Memset { loc, .. }
        | CoreExpr::Memcmp { loc, .. }
        | CoreExpr::TableRef { loc, .. }
        | CoreExpr::Prefetch { loc, .. }
        | CoreExpr::AtomicLoad { loc, .. }
        | CoreExpr::AtomicStore { loc, .. }
        | CoreExpr::AtomicRmw { loc, .. }
        | CoreExpr::AtomicXchg { loc, .. }
        | CoreExpr::AtomicCas { loc, .. }
        | CoreExpr::Call { loc, .. }
        | CoreExpr::Dispatch { loc, .. }
        | CoreExpr::CallC { loc, .. }
        | CoreExpr::CallIndirect { loc, .. } => Some(loc),
    }
}

// ============================================================================
// Program-Wide Name & Calling Convention Tables
// ============================================================================

struct ProgramNameTables<'a> {
    fn_idx_by_name: HashMap<&'a str, usize>,
    imp_idx_by_name: HashMap<&'a str, usize>,
    dt_by_name: HashMap<&'a str, &'a CoreDispatchTable>,
    fn_llvm_names: HashMap<&'a str, String>,
    fastcc_fns: HashSet<&'a str>,
    c_abi_fns: HashSet<&'a str>,
    allow_preserve_none: bool,
}

impl<'a> ProgramNameTables<'a> {
    fn cc_prefix_for_cc(&self, cc: CallConv, tgt: &BuildTarget) -> &'static str {
        match cc {
            CallConv::PreserveNone if self.allow_preserve_none && tgt.preserve_none => {
                "preserve_nonecc "
            }
            _ => "fastcc ",
        }
    }

    fn fn_cc_prefix(&self, f: &CoreFn, tgt: &BuildTarget) -> &'static str {
        if !self.fastcc_fns.contains(f.name.as_str()) {
            ""
        } else {
            self.cc_prefix_for_cc(f.attrs.cc, tgt)
        }
    }

    fn build(prog: &'a CoreProg, opts: &LlvmEmitOptions) -> Self {
        // Under ASan (`--sanitize=address|address-undefined|fuzzer`), LLVM's fake-stack
        // instrumentation emits 32B stack realignment + conditional dynamic allocas, causing
        // AArch64 to assign callee-saved `x19` as the frame base pointer; Apple LLVM's AArch64
        // `preserve_nonecc` lowering does not preserve `x19` across non-tail calls. Fall back
        // to `fastcc` (still preserving `musttail` O(1)-stack dispatch) when ASan is active.
        let allow_preserve_none = !matches!(
            opts.sanitize.as_deref(),
            Some("address" | "address-undefined" | "fuzzer")
        );
        let mut fn_idx_by_name: HashMap<&'a str, usize> = HashMap::with_capacity(prog.fns.len());
        for (i, f) in prog.fns.iter().enumerate() {
            fn_idx_by_name.insert(f.name.as_str(), i);
        }

        let mut imp_idx_by_name: HashMap<&'a str, usize> =
            HashMap::with_capacity(prog.imports.len());
        for (i, im) in prog.imports.iter().enumerate() {
            imp_idx_by_name.entry(im.name.as_str()).or_insert(i);
        }

        let mut dt_by_name: HashMap<&'a str, &'a CoreDispatchTable> =
            HashMap::with_capacity(prog.dispatch_tables.len());
        for dt in &prog.dispatch_tables {
            dt_by_name.insert(dt.name.as_str(), dt);
        }

        // Functions whose address is taken via `CoreAtom::FnPtr` MUST retain the C calling
        // convention; all other non-exported Bedrock functions use `fastcc`.
        let mut addr_taken: HashSet<&'a str> = HashSet::new();
        for f in &prog.fns {
            walk_core_expr(&f.body, &mut |x| {
                if let CoreExpr::Atom(CoreAtom::FnPtr(name)) = x {
                    if let Some((&k, _)) = fn_idx_by_name.get_key_value(name.as_str()) {
                        addr_taken.insert(k);
                    }
                }
            });
        }

        let mut fastcc_fns: HashSet<&'a str> = HashSet::with_capacity(prog.fns.len());
        let mut c_abi_fns: HashSet<&'a str> = HashSet::new();
        for f in &prog.fns {
            if !f.export && !addr_taken.contains(f.name.as_str()) {
                fastcc_fns.insert(f.name.as_str());
            } else {
                c_abi_fns.insert(f.name.as_str());
            }
        }

        let mut fn_llvm_names: HashMap<&'a str, String> =
            HashMap::with_capacity(prog.fns.len() + prog.imports.len());
        let mut used_globals: HashSet<String> =
            HashSet::with_capacity(prog.fns.len() + prog.imports.len());

        // 1. Reserve all imported C symbol names verbatim first.
        for im in &prog.imports {
            used_globals.insert(im.name.clone());
            fn_llvm_names
                .entry(im.name.as_str())
                .or_insert_with(|| im.name.clone());
        }

        // 2. Reserve all exported C function names verbatim.
        for f in &prog.fns {
            if f.export {
                used_globals.insert(f.name.clone());
                fn_llvm_names.insert(f.name.as_str(), f.name.clone());
            }
        }

        // 3. Sanitize internal function names deterministically with SHA-256 disambiguation
        //    on collision (matching `build-program-name-tables` in `llvm-emit.rkt`).
        for f in &prog.fns {
            if f.export {
                continue;
            }
            let raw_base = sanitize_ident(&f.name);
            let base = match opts.symbol_prefix.as_deref() {
                Some(pfx) if !pfx.is_empty() => format!("{}{}", pfx, raw_base),
                _ => raw_base,
            };
            let final_name = if !used_globals.contains(&base) {
                base
            } else {
                let h = &sha256_hex(f.name.as_bytes())[..8];
                let cand0 = format!("{}_h{}", base, h);
                if !used_globals.contains(&cand0) {
                    cand0
                } else {
                    let mut n = 2usize;
                    loop {
                        let cand = format!("{}_h{}_{}", base, h, n);
                        if !used_globals.contains(&cand) {
                            break cand;
                        }
                        n += 1;
                    }
                }
            };
            used_globals.insert(final_name.clone());
            fn_llvm_names.insert(f.name.as_str(), final_name);
        }

        Self {
            fn_idx_by_name,
            imp_idx_by_name,
            dt_by_name,
            fn_llvm_names,
            fastcc_fns,
            c_abi_fns,
            allow_preserve_none,
        }
    }
}

// ============================================================================
// Multi-CGU Partitioning & Reference Collection
// ============================================================================

struct SharedStorageEntry {
    owner_cgu: usize,
    multi_cgu: bool,
    llvm_sym: String,
}

fn make_shared_storage_sym(key: &StorageKey, symbol_prefix: Option<&str>) -> String {
    let mut h = Sha256::new();
    h.update(&[match key.scope {
        StorageScopeKey::Static => 0u8,
        StorageScopeKey::ThreadLocal => 1u8,
        StorageScopeKey::Global => 2u8,
    }]);
    if let Some(ref n) = key.name {
        h.update(n.as_bytes());
    }
    h.update(&[0xff]);
    h.update(&key.bytes);
    h.update(&(key.align as u64).to_le_bytes());
    let dig = h.finalize();
    let hex16: String = dig[..8].iter().map(|b| format!("{:02x}", b)).collect();
    let pfx = symbol_prefix.unwrap_or("");
    let tag = key
        .name
        .as_deref()
        .map(sanitize_ident)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "anon".to_string());
    format!("@__bk_s_{}{}_{}", pfx, tag, hex16)
}

fn fn_bucket_hash(name: &str) -> u32 {
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    let digest = h.finalize();
    u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
}

/// Partition functions into deterministic edit-stable CGUs grouped by `f.loc.file`,
/// co-locating every non-exported single-caller function (lifted lambdas, effect
/// handlers, and closure-specialized views) into its enclosing caller's CGU so LLVM
/// can inline and eliminate dead internal stubs without cross-CGU calls.
fn partition_fns_into_cgus(
    fns: &[CoreFn],
    direct_fn_refs: &[Vec<usize>],
    max_fns_per_cgu: usize,
) -> Vec<(String, Vec<usize>)> {
    const NONE: usize = usize::MAX;
    const MULTI: usize = usize::MAX - 1;
    let n = fns.len();

    // Find the unique external caller (if any) for each non-exported function.
    let mut sole_caller: Vec<usize> = vec![NONE; n];
    for (caller, callees) in direct_fn_refs.iter().enumerate() {
        for &callee in callees {
            if callee == caller || fns[callee].export {
                continue;
            }
            if sole_caller[callee] == NONE {
                sole_caller[callee] = caller;
            } else if sole_caller[callee] != caller {
                sole_caller[callee] = MULTI;
            }
        }
    }

    // Only co-locate into a sole caller when the callee is either in the same
    // source file (preventing bucket hashing from splitting private helpers) or
    // is a monomorphized / closure-lifted specialization (`__h...`), keeping
    // hand-written cross-module functions anchored in their defining module.
    for callee in 0..n {
        let caller = sole_caller[callee];
        if caller < n {
            let same_file = fns[callee].loc.file == fns[caller].loc.file;
            let is_specialized = fns[callee].name.contains("__h");
            if !same_file && !is_specialized {
                sole_caller[callee] = NONE;
            }
        }
    }

    // Resolve each function to its root ancestor (an exported, multi-caller, or
    // dead-cycle function), breaking pure single-caller cycles cleanly.
    let mut root_of: Vec<usize> = vec![NONE; n];
    let mut chain: Vec<usize> = Vec::new();
    let mut in_chain: HashSet<usize> = HashSet::new();
    for i in 0..n {
        if root_of[i] != NONE {
            continue;
        }
        chain.clear();
        in_chain.clear();
        let mut cur = i;
        let root = loop {
            if root_of[cur] != NONE {
                break root_of[cur];
            }
            if !in_chain.insert(cur) {
                // Pure single-caller cycle with no external root: keep each
                // member as its own root so it stays in its defining file.
                for &node in &chain {
                    root_of[node] = node;
                }
                break NONE;
            }
            chain.push(cur);
            let p = sole_caller[cur];
            if p == NONE || p == MULTI {
                break cur;
            }
            cur = p;
        };
        if root != NONE {
            for &node in &chain {
                root_of[node] = root;
            }
        }
    }

    // Collect each root's attached single-caller descendants.
    let mut attached: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, &r) in root_of.iter().enumerate() {
        if r != i {
            attached[r].push(i);
        }
    }

    let mut by_mod: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, f) in fns.iter().enumerate() {
        if root_of[i] != i {
            continue;
        }
        let src = if f.loc.file.is_empty() || f.loc.file.as_ref() == "<unknown>" {
            "__synth"
        } else {
            f.loc.file.as_ref()
        };
        by_mod.entry(src).or_default().push(i);
    }

    let max_per = max_fns_per_cgu.max(1);
    let mut cgus: Vec<(String, Vec<usize>)> = Vec::new();

    for (src, mut mod_roots) in by_mod {
        mod_roots.sort_by(|&a, &b| fns[a].name.cmp(&fns[b].name));
        let total_cnt: usize = mod_roots.iter().map(|&r| 1 + attached[r].len()).sum();
        let k = ((total_cnt + max_per - 1) / max_per).max(1);
        if k == 1 {
            let mut unit = Vec::with_capacity(total_cnt);
            for r in mod_roots {
                unit.push(r);
                unit.extend_from_slice(&attached[r]);
            }
            unit.sort_by(|&a, &b| fns[a].name.cmp(&fns[b].name));
            cgus.push((src.to_string(), unit));
        } else {
            let mut buckets: Vec<Vec<usize>> = vec![Vec::new(); k];
            for r in mod_roots {
                let bi = (fn_bucket_hash(&fns[r].name) as usize) % k;
                buckets[bi].push(r);
                buckets[bi].extend_from_slice(&attached[r]);
            }
            for (bi, mut bfns) in buckets.into_iter().enumerate() {
                if !bfns.is_empty() {
                    bfns.sort_by(|&a, &b| fns[a].name.cmp(&fns[b].name));
                    cgus.push((format!("{}#{}", src, bi), bfns));
                }
            }
        }
    }

    cgus
}

fn collect_expr_refs(e: &CoreExpr, tables: &ProgramNameTables<'_>) -> (HashSet<usize>, HashSet<usize>) {
    let mut fn_refs = HashSet::new();
    let mut imp_refs = HashSet::new();
    walk_core_expr(e, &mut |x| match x {
        CoreExpr::Call { fn_name, .. } => {
            if let Some(&idx) = tables.fn_idx_by_name.get(fn_name.as_str()) {
                fn_refs.insert(idx);
            }
        }
        CoreExpr::Dispatch { table, .. } => {
            if let Some(dt) = tables.dt_by_name.get(table.as_str()) {
                for entry in &dt.entries {
                    if let Some(&idx) = tables.fn_idx_by_name.get(entry.as_str()) {
                        fn_refs.insert(idx);
                    }
                }
            }
        }
        CoreExpr::CallC { fn_name, .. } => {
            if let Some(&idx) = tables.imp_idx_by_name.get(fn_name.as_str()) {
                imp_refs.insert(idx);
            }
        }
        CoreExpr::Atom(CoreAtom::FnPtr(name)) => {
            if let Some(&idx) = tables.fn_idx_by_name.get(name.as_str()) {
                fn_refs.insert(idx);
            } else if let Some(&idx) = tables.imp_idx_by_name.get(name.as_str()) {
                imp_refs.insert(idx);
            }
        }
        _ => {}
    });
    (fn_refs, imp_refs)
}

// ============================================================================
// Unit-Scoped Deterministic Resources (Tables, Storage, !range & DWARF MD)
// ============================================================================

#[derive(Clone, PartialEq, Eq, Hash)]
enum TableKey {
    Ints(CoreType, Vec<i128>),
    Floats(Vec<u64>),
}

impl TableKey {
    fn from_table(ty: CoreType, data: &CoreTableData) -> Self {
        match data {
            CoreTableData::Ints(vs) => TableKey::Ints(ty, vs.clone()),
            CoreTableData::Floats(vs) => {
                TableKey::Floats(vs.iter().map(|v| v.to_bits()).collect())
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum StorageScopeKey {
    Static,
    ThreadLocal,
    Global,
}

impl From<&CoreStorageScope> for StorageScopeKey {
    fn from(s: &CoreStorageScope) -> Self {
        match s {
            CoreStorageScope::Static => StorageScopeKey::Static,
            CoreStorageScope::ThreadLocal => StorageScopeKey::ThreadLocal,
            CoreStorageScope::Global => StorageScopeKey::Global,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct StorageKey {
    scope: StorageScopeKey,
    name: Option<String>,
    bytes: Vec<u8>,
    align: usize,
}

struct UnitResources {
    tables: HashMap<TableKey, String>,
    storage: HashMap<StorageKey, String>,
    dispatch_tables: HashMap<String, String>,
    global_defs: Vec<String>,

    // ONE sequential metadata counter shared across BOTH `!range` AND DWARF metadata!
    md_counter: usize,
    md_defs: Vec<String>,
    range_md_cache: HashMap<(CoreType, i128, i128), usize>,
    di_file_cache: HashMap<String, usize>,
    di_loc_cache: HashMap<(usize, u32, u32), usize>,
    di_cu_id: Option<usize>,
    di_subroutine_ty_id: Option<usize>,
    /// Parallel to `unit_fns`: optional `!DISubprogram` metadata ID for each function in this CGU.
    fn_di_scopes: Vec<Option<usize>>,
}

impl UnitResources {
    fn build(
        prog: &CoreProg,
        tables: &ProgramNameTables<'_>,
        unit_fns: &[usize],
        tgt: &BuildTarget,
        opts: &LlvmEmitOptions,
        cgu_idx: Option<usize>,
        shared_storage: Option<&HashMap<StorageKey, SharedStorageEntry>>,
        is_wasm: bool,
    ) -> Result<Self, String> {
        let mut res = Self {
            tables: HashMap::new(),
            storage: HashMap::new(),
            dispatch_tables: HashMap::new(),
            global_defs: Vec::new(),
            md_counter: 0,
            md_defs: Vec::new(),
            range_md_cache: HashMap::new(),
            di_file_cache: HashMap::new(),
            di_loc_cache: HashMap::new(),
            di_cu_id: None,
            di_subroutine_ty_id: None,
            fn_di_scopes: Vec::with_capacity(unit_fns.len()),
        };

        if opts.debug {
            let first_src = unit_fns.iter().find_map(|&fi| {
                let s = prog.fns[fi].loc.file.as_ref();
                if !s.is_empty() && s != "<unknown>" {
                    Some(s)
                } else {
                    None
                }
            });
            let root_file_id = res.get_di_file(first_src);
            let empty_md_id = res.new_md("!{}".to_string());
            let sub_ty_id = res.new_md(format!("!DISubroutineType(types: !{})", empty_md_id));
            let cu_id = res.new_md(format!(
                "distinct !DICompileUnit(language: DW_LANG_C99, file: !{}, producer: \"lang-maker\", isOptimized: false, runtimeVersion: 0, emissionKind: LineTablesOnly)",
                root_file_id
            ));
            res.di_subroutine_ty_id = Some(sub_ty_id);
            res.di_cu_id = Some(cu_id);
        }

        // Deterministically pre-intern all tables, storage globals, `!range` metadata,
        // and DWARF subprogram/location metadata across `unit_fns` so per-function emission
        // is completely read-only and safe to parallelize with `std::thread::scope`.
        for &fi in unit_fns {
            let f = &prog.fns[fi];
            let fn_scope = if opts.debug {
                let llvm_name = &tables.fn_llvm_names[f.name.as_str()];
                let esc = escape_md_str(llvm_name);
                let src_opt = {
                    let s = f.loc.file.as_ref();
                    if !s.is_empty() && s != "<unknown>" {
                        Some(s)
                    } else {
                        None
                    }
                };
                let fid = res.get_di_file(src_opt);
                let line = f.loc.line.max(1);
                let sub_ty = res.di_subroutine_ty_id.unwrap();
                let cu = res.di_cu_id.unwrap();
                let sid = res.new_md(format!(
                    "distinct !DISubprogram(name: \"{}\", linkageName: \"{}\", scope: !{}, file: !{}, line: {}, type: !{}, scopeLine: {}, spFlags: DISPFlagDefinition, unit: !{})",
                    esc, esc, fid, fid, line, sub_ty, line, cu
                ));
                if f.loc.line > 0 {
                    res.get_di_loc(sid, f.loc.line, f.loc.col);
                }
                Some(sid)
            } else {
                None
            };
            res.fn_di_scopes.push(fn_scope);

            let mut scan_err: Option<String> = None;
            walk_core_expr(&f.body, &mut |e| {
                if scan_err.is_some() {
                    return;
                }
                if let Some(sid) = fn_scope {
                    if let Some(loc) = core_expr_loc(e) {
                        if loc.line > 0 {
                            res.get_di_loc(sid, loc.line, loc.col);
                        } else if matches!(e, CoreExpr::Call { .. } | CoreExpr::Dispatch { .. }) {
                            // LLVM requires inlinable calls inside debug-annotated functions
                            // to carry a `!dbg` location; `line: 0` is DWARF artificial loc.
                            res.get_di_loc(sid, 0, 0);
                        }
                    }
                }
                match e {
                    CoreExpr::Dispatch { table, .. } => {
                        if !res.dispatch_tables.contains_key(table) {
                            if let Some(dt) = tables.dt_by_name.get(table.as_str()) {
                                let gname = format!(
                                    "@__br_dt_{}_{}",
                                    res.dispatch_tables.len(),
                                    sanitize_ident(&dt.name)
                                );
                                let mut elems = Vec::with_capacity(dt.entries.len());
                                for entry in &dt.entries {
                                    if let Some(ln) = tables.fn_llvm_names.get(entry.as_str()) {
                                        elems.push(format!("ptr {}", llvm_global_ref(ln)));
                                    } else {
                                        scan_err = Some(format!(
                                            "llvm-emit: unknown dispatch table `{}` entry `{}`",
                                            dt.name, entry
                                        ));
                                        break;
                                    }
                                }
                                if scan_err.is_none() {
                                    res.global_defs.push(format!(
                                        "{} = private unnamed_addr constant [{} x ptr] [{}], align {}",
                                        gname,
                                        elems.len(),
                                        elems.join(", "),
                                        tgt.pointer_size
                                    ));
                                    res.dispatch_tables.insert(table.clone(), gname);
                                }
                            } else {
                                scan_err = Some(format!(
                                    "llvm-emit: unknown dispatch table `{}`",
                                    table
                                ));
                            }
                        }
                    }
                    CoreExpr::TableRef { ty, data, .. } => {
                        if let Err(err) = res.intern_table(*ty, data, tgt.pointer_size) {
                            scan_err = Some(err);
                        }
                    }
                    CoreExpr::Storage {
                        scope,
                        name,
                        bytes,
                        align,
                        ..
                    } => {
                        res.intern_storage(
                            scope,
                            name.as_deref(),
                            bytes,
                            *align,
                            cgu_idx,
                            shared_storage,
                            is_wasm,
                        );
                    }
                    CoreExpr::LoadRange { ty, lo, hi, .. } => {
                        if opts.ub_attrs {
                            let w = ty.int_bits().unwrap_or(0);
                            if w > 1 && *lo >= 0 && *hi > *lo && *hi < (1i128 << w) {
                                if let Err(err) = res.get_range_md(*ty, *lo, *hi) {
                                    scan_err = Some(err);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            });
            if let Some(err) = scan_err {
                return Err(err);
            }
        }

        Ok(res)
    }

    fn new_md(&mut self, def_str: String) -> usize {
        let id = self.md_counter;
        self.md_counter += 1;
        self.md_defs.push(format!("!{} = {}", id, def_str));
        id
    }

    fn get_di_file(&mut self, src_opt: Option<&str>) -> usize {
        let key = src_opt.unwrap_or("<bedrock>");
        if let Some(&id) = self.di_file_cache.get(key) {
            return id;
        }
        let (dir, fname) = match src_opt {
            Some(s) if !s.is_empty() && s != "<unknown>" => {
                let p = Path::new(s);
                let fname = p.file_name().and_then(|x| x.to_str()).unwrap_or(s);
                let dir = p
                    .parent()
                    .and_then(|x| x.to_str())
                    .filter(|x| !x.is_empty())
                    .unwrap_or(".");
                (dir, fname)
            }
            _ => (".", "<bedrock>"),
        };
        let id = self.new_md(format!(
            "!DIFile(filename: \"{}\", directory: \"{}\")",
            escape_md_str(fname),
            escape_md_str(dir)
        ));
        self.di_file_cache.insert(key.to_string(), id);
        id
    }

    fn get_di_loc(&mut self, scope_id: usize, line: u32, col: u32) -> usize {
        let key = (scope_id, line, col);
        if let Some(&id) = self.di_loc_cache.get(&key) {
            return id;
        }
        let id = self.new_md(format!(
            "!DILocation(line: {}, column: {}, scope: !{})",
            line, col, scope_id
        ));
        self.di_loc_cache.insert(key, id);
        id
    }

    fn get_range_md(&mut self, ty: CoreType, lo: i128, hi: i128) -> Result<usize, String> {
        let key = (ty, lo, hi);
        if let Some(&id) = self.range_md_cache.get(&key) {
            return Ok(id);
        }
        let lt = ty.llvm_name();
        let lo_s = format_llvm_int(ty, lo)?;
        let hi_s = format_llvm_int(ty, hi)?;
        let id = self.new_md(format!("!{{{} {}, {} {}}}", lt, lo_s, lt, hi_s));
        self.range_md_cache.insert(key, id);
        Ok(id)
    }

    fn intern_table(
        &mut self,
        ty: CoreType,
        data: &CoreTableData,
        ptr_size: usize,
    ) -> Result<String, String> {
        let key = TableKey::from_table(ty, data);
        if let Some(name) = self.tables.get(&key) {
            return Ok(name.clone());
        }
        let name = format!("@.bedrock.table.{}", self.tables.len());
        let lt = ty.llvm_name();
        let elem_bytes = ty.byte_size(ptr_size)?.max(1);
        let (len, init_str) = match data {
            CoreTableData::Ints(vs) => {
                if vs.is_empty() {
                    (0, "zeroinitializer".to_string())
                } else {
                    let mut s = String::with_capacity(vs.len() * 12 + 2);
                    s.push('[');
                    for (i, &v) in vs.iter().enumerate() {
                        if i > 0 {
                            s.push_str(", ");
                        }
                        let fv = format_llvm_int(ty, v)?;
                        let _ = write!(s, "{} {}", lt, fv);
                    }
                    s.push(']');
                    (vs.len(), s)
                }
            }
            CoreTableData::Floats(vs) => {
                if vs.is_empty() {
                    (0, "zeroinitializer".to_string())
                } else {
                    let mut s = String::with_capacity(vs.len() * 28 + 2);
                    s.push('[');
                    for (i, &v) in vs.iter().enumerate() {
                        if i > 0 {
                            s.push_str(", ");
                        }
                        let _ = write!(s, "{} {}", lt, format_llvm_double(v));
                    }
                    s.push(']');
                    (vs.len(), s)
                }
            }
        };
        self.global_defs.push(format!(
            "{} = private unnamed_addr constant [{} x {}] {}, align {}",
            name, len, lt, init_str, elem_bytes
        ));
        self.tables.insert(key, name.clone());
        Ok(name)
    }

    #[allow(clippy::too_many_arguments)]
    fn intern_storage(
        &mut self,
        scope: &CoreStorageScope,
        id: Option<&str>,
        bytes: &[u8],
        align: usize,
        cgu_idx: Option<usize>,
        shared_storage: Option<&HashMap<StorageKey, SharedStorageEntry>>,
        is_wasm: bool,
    ) -> String {
        let eff_align = align.max(1);
        let key = StorageKey {
            scope: StorageScopeKey::from(scope),
            name: id.map(|s| s.to_string()),
            bytes: bytes.to_vec(),
            align: eff_align,
        };
        if let Some(sym) = self.storage.get(&key) {
            return sym.clone();
        }
        if let Some(entry) = shared_storage.and_then(|m| m.get(&key)) {
            let name = entry.llvm_sym.clone();
            let vis = if is_wasm { "hidden " } else { "dso_local hidden " };
            if cgu_idx == Some(entry.owner_cgu) {
                let init = format_llvm_byte_array(bytes);
                let decl = if entry.multi_cgu {
                    let kind = match scope {
                        CoreStorageScope::ThreadLocal => "thread_local global",
                        CoreStorageScope::Global => "global",
                        CoreStorageScope::Static => "constant",
                    };
                    format!(
                        "{} = {}{} [{} x i8] {}, align {}",
                        name,
                        vis,
                        kind,
                        bytes.len(),
                        init,
                        eff_align
                    )
                } else {
                    let linkage = match scope {
                        CoreStorageScope::ThreadLocal => "internal thread_local global",
                        CoreStorageScope::Global => "internal global",
                        CoreStorageScope::Static => "private constant",
                    };
                    format!(
                        "{} = {} [{} x i8] {}, align {}",
                        name,
                        linkage,
                        bytes.len(),
                        init,
                        eff_align
                    )
                };
                self.global_defs.push(decl);
            } else {
                let kind = match scope {
                    CoreStorageScope::ThreadLocal => "thread_local global",
                    CoreStorageScope::Global => "global",
                    CoreStorageScope::Static => "constant",
                };
                self.global_defs.push(format!(
                    "{} = external {}{} [{} x i8], align {}",
                    name,
                    vis,
                    kind,
                    bytes.len(),
                    eff_align
                ));
            }
            self.storage.insert(key, name.clone());
            return name;
        }
        let name = format!("@.bedrock.storage.{}", self.storage.len());
        let linkage = match scope {
            CoreStorageScope::ThreadLocal => "internal thread_local global",
            CoreStorageScope::Global => "internal global",
            CoreStorageScope::Static => {
                if id.is_some() {
                    "private constant"
                } else {
                    "private unnamed_addr constant"
                }
            }
        };
        let init = format_llvm_byte_array(bytes);
        self.global_defs.push(format!(
            "{} = {} [{} x i8] {}, align {}",
            name,
            linkage,
            bytes.len(),
            init,
            eff_align
        ));
        self.storage.insert(key, name.clone());
        name
    }

    fn lookup_table(&self, ty: CoreType, data: &CoreTableData) -> Result<&str, String> {
        let key = TableKey::from_table(ty, data);
        self.tables
            .get(&key)
            .map(|s| s.as_str())
            .ok_or_else(|| "internal error: table not pre-interned".to_string())
    }

    fn lookup_storage(
        &self,
        scope: &CoreStorageScope,
        id: Option<&str>,
        bytes: &[u8],
        align: usize,
    ) -> Result<&str, String> {
        let key = StorageKey {
            scope: StorageScopeKey::from(scope),
            name: id.map(|s| s.to_string()),
            bytes: bytes.to_vec(),
            align: align.max(1),
        };
        self.storage
            .get(&key)
            .map(|s| s.as_str())
            .ok_or_else(|| "internal error: storage not pre-interned".to_string())
    }

    fn lookup_range_md(&self, ty: CoreType, lo: i128, hi: i128) -> Option<usize> {
        self.range_md_cache.get(&(ty, lo, hi)).copied()
    }

    fn lookup_di_loc(&self, scope_id: usize, line: u32, col: u32) -> Option<usize> {
        self.di_loc_cache.get(&(scope_id, line, col)).copied()
    }
}

// ============================================================================
// Per-Function LLVM IR Emitter
// ============================================================================

struct BasicBlock {
    label: String,
    phis: Vec<String>,
    insts: Vec<String>,
    terminated: bool,
}

impl BasicBlock {
    fn new(label: String) -> Self {
        Self {
            label,
            phis: Vec::new(),
            insts: Vec::new(),
            terminated: false,
        }
    }
}

struct LoopFrame {
    label: Option<String>,
    hdr_lbl: String,
    latch_lbl: Option<String>,
    exit_lbl: String,
    cont_sites: Vec<(String, Vec<String>)>,
    brk_sites: Vec<(String, Vec<String>)>,
    dispatch: Option<LoopDispatch>,
}

/// The arms of the `switch` on a loop variable that a loop starts with, if it does. A `continue`
/// that sets the variable to a constant branches straight to the arm for it, as long as that
/// arm comes later in the source. It is what falling through a `case` does in C.
///
/// Jumps to earlier arms still go through the header, so that it stays the loop's only entry.
struct LoopDispatch {
    state: usize,
    arms: Vec<DispatchArm>,
    /// Arms before this one have been emitted, or are being emitted.
    next: usize,
}

struct DispatchArm {
    label: String,
    /// The constants that select the arm. Empty for the default, which is last.
    constants: Vec<String>,
    /// Blocks that branch here directly, with the loop variables' new values.
    entries: Vec<(String, Vec<String>)>,
}

impl LoopDispatch {
    /// The arm that a `continue` with these values can branch to, if it is still to come.
    fn later_arm(&mut self, vals: &[String]) -> Option<&mut DispatchArm> {
        let v = vals.get(self.state)?;
        let i = match self.arms.iter().position(|a| a.constants.contains(v)) {
            Some(i) => i,
            None if v.parse::<u64>().is_ok() => self.arms.len() - 1,
            None => return None,
        };
        if i < self.next {
            return None;
        }
        Some(&mut self.arms[i])
    }
}

/// The `switch` that `body` evaluates before anything else, and the index of the loop variable
/// it is on.
fn leading_switch<'a>(
    bindings: &[(String, CoreType, CoreExpr)],
    body: &'a CoreExpr,
) -> Option<(&'a CoreExpr, usize)> {
    match body {
        CoreExpr::Let { rhs, .. } | CoreExpr::LetValues { rhs, .. } => {
            leading_switch(bindings, rhs)
        }
        CoreExpr::Begin { exprs, .. }
        | CoreExpr::Break { vals: exprs, .. }
        | CoreExpr::Return { vals: exprs, .. } => leading_switch(bindings, exprs.first()?),
        CoreExpr::Switch { val, .. } => {
            let CoreExpr::Atom(CoreAtom::Var(v, _)) = val.as_ref() else {
                return None;
            };
            Some((body, bindings.iter().rposition(|(name, _, _)| name == v)?))
        }
        _ => None,
    }
}

struct ActiveSlot {
    reg: String,
    eff_sz: usize,
    loop_depth: usize,
}

struct FnEmitResult {
    ir: String,
    used_trap: bool,
    used_memcpy: bool,
    used_intrinsics: BTreeMap<String, String>,
}

struct FnEmitter<'a> {
    prog: &'a CoreProg,
    tables: &'a ProgramNameTables<'a>,
    unit: &'a UnitResources,
    tgt: &'a BuildTarget,
    opts: &'a LlvmEmitOptions,
    is_x86: bool,
    is_arm64: bool,
    is_wasm: bool,
    baseline_features: &'a [String],

    cur_fn: &'a CoreFn,
    fn_di_scope: Option<usize>,
    ret_tys: Vec<CoreType>,
    multi_ret: bool,

    reg_counter: usize,
    bb_counter: usize,
    blocks: Vec<BasicBlock>,
    cur_bb: usize,
    entry_allocas: Vec<String>,

    env: HashMap<String, String>,
    loop_stack: Vec<LoopFrame>,
    /// Depth of the void loop whose body we are currently in tail position of (`Some(depth)`).
    /// Used to emit direct conditional loop latches (`br i1 %c, %hdr, %exit`) without an
    /// intervening unconditional latch block so LLVM does not over-rotate post-tested loops.
    loop_tail: Option<usize>,
    /// The `switch` that starts the innermost loop, until it is emitted, with the index of the
    /// loop variable it is on, and the loop variables with their registers in the header.
    leading_switch: Option<(*const CoreExpr, usize, Vec<(String, CoreType, String)>)>,
    active_slots: Vec<ActiveSlot>,
    ret_sites: Vec<(String, Vec<String>)>,

    used_trap: bool,
    used_memcpy: bool,
    used_intrinsics: BTreeMap<String, String>,

    cov_instrument: bool,
    cov_bb_counter: u32,
    cov_cmp_counter: u32,

    nibble_vars: HashSet<String>,
    nibble_masked_vars: HashSet<String>,
    nibble_sub1_of: HashMap<String, String>,
}

const ARM64_NIBBLE_MASK: u64 = 0x1111_1111_1111_1111;

fn is_zero_int_atom(e: &CoreExpr) -> bool {
    matches!(e, CoreExpr::Atom(CoreAtom::Int(0, _)))
}

fn is_sub1_of_var<'a>(e: &'a CoreExpr) -> Option<&'a str> {
    match e {
        CoreExpr::BinOp {
            op: CoreBinOp::Sub | CoreBinOp::SubNuw | CoreBinOp::SubNsw,
            lhs,
            rhs,
            ..
        } if matches!(rhs.as_ref(), CoreExpr::Atom(CoreAtom::Int(1, _))) => {
            if let CoreExpr::Atom(CoreAtom::Var(v, _)) = lhs.as_ref() {
                Some(v.as_str())
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Matches `(bitand x (- x 1))` (either operand order, inline or via a 1-use `sub1` temp).
fn match_bit_clear<'a>(
    e: &'a CoreExpr,
    sub1_of: &'a HashMap<String, String>,
) -> Option<(&'a str, Option<&'a str>)> {
    let CoreExpr::BinOp {
        op: CoreBinOp::And,
        lhs,
        rhs,
        ..
    } = e
    else {
        return None;
    };
    let check_pair = |a: &'a CoreExpr, b: &'a CoreExpr| -> Option<(&'a str, Option<&'a str>)> {
        let CoreExpr::Atom(CoreAtom::Var(v, _)) = a else {
            return None;
        };
        if is_sub1_of_var(b) == Some(v.as_str()) {
            return Some((v.as_str(), None));
        }
        if let CoreExpr::Atom(CoreAtom::Var(sv, _)) = b {
            if sub1_of.get(sv).map(|s| s.as_str()) == Some(v.as_str()) {
                return Some((v.as_str(), Some(sv.as_str())));
            }
        }
        None
    };
    check_pair(lhs, rhs).or_else(|| check_pair(rhs, lhs))
}

fn expr_uses_any_var(e: &CoreExpr, vars: &HashSet<String>) -> bool {
    if vars.is_empty() {
        return false;
    }
    let mut found = false;
    walk_core_expr(e, &mut |sub| {
        if let CoreExpr::Atom(CoreAtom::Var(v, _)) = sub {
            if vars.contains(v) {
                found = true;
            }
        }
    });
    found
}

/// Sound closed-world Core IR analysis for ARM64 16-lane `VMovemask` nibble lowering:
/// identifies uniquely-bound `i64` variables originating from `<16 x i1>` `VMovemask` whose
/// every use is strictly in `{ == 0, != 0, ctz, popcnt, x & (x - 1) }` (including across
/// `Let` and `Loop`/`Continue`). Returns `(nibble_vars, nibble_masked_roots, sub1_of)`.
fn compute_arm64_nibble_vars(
    f: &CoreFn,
) -> (HashSet<String>, HashSet<String>, HashMap<String, String>) {
    let mut bind_count: HashMap<String, usize> = HashMap::new();
    for (p, _) in &f.params {
        *bind_count.entry(p.clone()).or_insert(0) += 1;
    }
    walk_core_expr(&f.body, &mut |e| match e {
        CoreExpr::Let { name, .. } | CoreExpr::ScopedSlot { name, .. } => {
            *bind_count.entry(name.clone()).or_insert(0) += 1;
        }
        CoreExpr::LetValues { names, .. } => {
            for n in names {
                *bind_count.entry(n.clone()).or_insert(0) += 1;
            }
        }
        CoreExpr::Loop { bindings, .. } => {
            for (n, _, _) in bindings {
                *bind_count.entry(n.clone()).or_insert(0) += 1;
            }
        }
        _ => {}
    });

    let is_unique = |name: &str| bind_count.get(name).copied().unwrap_or(0) == 1;

    let mut roots: HashSet<String> = HashSet::new();
    let mut sub1_of: HashMap<String, String> = HashMap::new();
    let mut edges: Vec<(String, String, bool)> = Vec::new(); // (src, dst, via_bit_clear)

    walk_core_expr(&f.body, &mut |e| {
        if let CoreExpr::Let { name, ty, rhs, .. } = e {
            if *ty == CoreType::I64 && is_unique(name) {
                if let CoreExpr::UnOp {
                    op: CoreUnOp::VMovemask,
                    from_ty,
                    ..
                } = rhs.as_ref()
                {
                    if from_ty.vec_info() == Some((CoreType::I1, 16)) {
                        roots.insert(name.clone());
                    }
                } else if let Some(src) = is_sub1_of_var(rhs) {
                    sub1_of.insert(name.clone(), src.to_string());
                }
            }
        }
    });

    if roots.is_empty() {
        return (HashSet::new(), HashSet::new(), HashMap::new());
    }

    // Collect derivation edges (`Let` copy/bit-clear and `Loop` init).
    walk_core_expr(&f.body, &mut |e| match e {
        CoreExpr::Let { name, ty, rhs, .. } if *ty == CoreType::I64 && is_unique(name) => {
            if let CoreExpr::Atom(CoreAtom::Var(src, _)) = rhs.as_ref() {
                edges.push((src.clone(), name.clone(), false));
            } else if let Some((src, _)) = match_bit_clear(rhs, &sub1_of) {
                edges.push((src.to_string(), name.clone(), true));
            }
        }
        CoreExpr::Loop { bindings, .. } => {
            for (bname, bty, init) in bindings {
                if *bty == CoreType::I64 && is_unique(bname) {
                    if let CoreExpr::Atom(CoreAtom::Var(src, _)) = init {
                        edges.push((src.clone(), bname.clone(), false));
                    } else if let Some((src, _)) = match_bit_clear(init, &sub1_of) {
                        edges.push((src.to_string(), bname.clone(), true));
                    }
                }
            }
        }
        _ => {}
    });

    // Transitively close `good` starting from `roots`.
    let mut good: HashSet<String> = roots.clone();
    loop {
        let mut added = false;
        for (src, dst, _) in &edges {
            if good.contains(src) && !good.contains(dst) && is_unique(dst) {
                good.insert(dst.clone());
                added = true;
            }
        }
        if !added {
            break;
        }
    }

    // Build undirected adjacency for component invalidation and mask propagation.
    let mut adj: HashMap<String, Vec<String>> = HashMap::new();
    for (src, dst, _) in &edges {
        if good.contains(src) && good.contains(dst) {
            adj.entry(src.clone()).or_default().push(dst.clone());
            adj.entry(dst.clone()).or_default().push(src.clone());
        }
    }

    // Iteratively validate all uses of `good` variables (and any `sub1` temps feeding them).
    let mut needs_mask: HashSet<String> = HashSet::new();
    loop {
        needs_mask.clear();
        for (src, dst, via_bc) in &edges {
            if *via_bc && good.contains(src) && good.contains(dst) {
                needs_mask.insert(src.clone());
                needs_mask.insert(dst.clone());
            }
        }

        // Track which `sub1_of` temps are used inside valid `match_bit_clear` of `good` vars.
        let mut bad: HashSet<String> = HashSet::new();
        let mut loop_stack: Vec<(Option<String>, Vec<String>)> = Vec::new();
        let mut continue_edges: Vec<(String, String)> = Vec::new();

        #[allow(clippy::too_many_arguments)]
        fn validate_expr(
            e: &CoreExpr,
            good: &HashSet<String>,
            roots: &HashSet<String>,
            sub1_of: &HashMap<String, String>,
            bad: &mut HashSet<String>,
            needs_mask: &mut HashSet<String>,
            loop_stack: &mut Vec<(Option<String>, Vec<String>)>,
            continue_edges: &mut Vec<(String, String)>,
        ) {
            match e {
                CoreExpr::Atom(CoreAtom::Var(v, _)) => {
                    if good.contains(v) {
                        bad.insert(v.clone());
                    } else if let Some(src) = sub1_of.get(v) {
                        if good.contains(src) {
                            bad.insert(src.clone());
                        }
                    }
                }
                CoreExpr::Atom(_)
                | CoreExpr::Trap { .. }
                | CoreExpr::Unreachable { .. }
                | CoreExpr::StackSlot { .. }
                | CoreExpr::Storage { .. }
                | CoreExpr::Assume { .. } => {}

                CoreExpr::Let { name, rhs, body, .. } => {
                    if good.contains(name) {
                        if roots.contains(name) {
                            if let CoreExpr::UnOp { arg, .. } = rhs.as_ref() {
                                validate_expr(arg, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                            }
                        } else if let CoreExpr::Atom(CoreAtom::Var(src, _)) = rhs.as_ref() {
                            if !good.contains(src) {
                                bad.insert(name.clone());
                            }
                        } else if let Some((src, _)) = match_bit_clear(rhs, sub1_of) {
                            if !good.contains(src) {
                                bad.insert(name.clone());
                            } else {
                                needs_mask.insert(src.to_string());
                                needs_mask.insert(name.clone());
                            }
                        } else {
                            bad.insert(name.clone());
                        }
                    } else if let Some(src) = sub1_of.get(name) {
                        if !good.contains(src) {
                            validate_expr(rhs, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                        }
                        // If `src` IS in `good`, `rhs` is `(sub src 1)`; any invalid use of `name`
                        // outside `match_bit_clear` will mark `src` bad above.
                    } else {
                        validate_expr(rhs, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                    }
                    validate_expr(body, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                }

                CoreExpr::LetValues { rhs, body, .. } => {
                    validate_expr(rhs, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                    validate_expr(body, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                }

                CoreExpr::ScopedSlot { body, .. } => {
                    validate_expr(body, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                }

                CoreExpr::Begin { exprs, .. } => {
                    let last = exprs.len().saturating_sub(1);
                    for (idx, x) in exprs.iter().enumerate() {
                        if idx < last {
                            if let CoreExpr::Atom(CoreAtom::Var(v, _)) = x {
                                if good.contains(v) {
                                    continue;
                                }
                            }
                        }
                        validate_expr(x, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                    }
                }

                CoreExpr::BinOp {
                    op: CoreBinOp::Eq | CoreBinOp::Ne,
                    lhs,
                    rhs,
                    ..
                } => {
                    let ok_side = |a: &CoreExpr, b: &CoreExpr, nm: &mut HashSet<String>| -> bool {
                        if !is_zero_int_atom(b) {
                            return false;
                        }
                        if let CoreExpr::Atom(CoreAtom::Var(v, _)) = a {
                            return good.contains(v);
                        }
                        if let Some((v, _)) = match_bit_clear(a, sub1_of) {
                            if good.contains(v) {
                                nm.insert(v.to_string());
                                return true;
                            }
                        }
                        false
                    };
                    if ok_side(lhs, rhs, needs_mask) || ok_side(rhs, lhs, needs_mask) {
                        return;
                    }
                    validate_expr(lhs, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                    validate_expr(rhs, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                }

                CoreExpr::UnOp {
                    op: CoreUnOp::Ctz | CoreUnOp::CtzNz | CoreUnOp::Popcnt,
                    arg,
                    ..
                } => {
                    let is_pop = matches!(e, CoreExpr::UnOp { op: CoreUnOp::Popcnt, .. });
                    if let CoreExpr::Atom(CoreAtom::Var(v, _)) = arg.as_ref() {
                        if good.contains(v) {
                            if is_pop {
                                needs_mask.insert(v.clone());
                            }
                            return;
                        }
                    }
                    if let Some((v, _)) = match_bit_clear(arg, sub1_of) {
                        if good.contains(v) {
                            needs_mask.insert(v.to_string());
                            return;
                        }
                    }
                    validate_expr(arg, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                }

                CoreExpr::Loop {
                    label,
                    bindings,
                    body,
                    ..
                } => {
                    let mut bnames = Vec::with_capacity(bindings.len());
                    for (bname, _, init) in bindings {
                        bnames.push(bname.clone());
                        if good.contains(bname) {
                            if let CoreExpr::Atom(CoreAtom::Var(src, _)) = init {
                                if !good.contains(src) {
                                    bad.insert(bname.clone());
                                }
                            } else if let Some((src, _)) = match_bit_clear(init, sub1_of) {
                                if !good.contains(src) {
                                    bad.insert(bname.clone());
                                } else {
                                    needs_mask.insert(src.to_string());
                                    needs_mask.insert(bname.clone());
                                }
                            } else {
                                bad.insert(bname.clone());
                                validate_expr(init, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                            }
                        } else {
                            validate_expr(init, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                        }
                    }
                    loop_stack.push((label.clone(), bnames));
                    validate_expr(body, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                    loop_stack.pop();
                }

                CoreExpr::Continue { label, args, .. } => {
                    let target_bnames = loop_stack
                        .iter()
                        .rev()
                        .find(|(lbl, _)| match label {
                            Some(want) => lbl.as_deref() == Some(want.as_str()),
                            None => true,
                        })
                        .map(|(_, bs)| bs.clone());
                    if let Some(bs) = target_bnames {
                        for (idx, arg) in args.iter().enumerate() {
                            if let Some(bname) = bs.get(idx) {
                                if good.contains(bname) {
                                    if let CoreExpr::Atom(CoreAtom::Var(src, _)) = arg {
                                        if good.contains(src) {
                                            continue_edges.push((src.clone(), bname.clone()));
                                            continue;
                                        }
                                    } else if let Some((src, _)) = match_bit_clear(arg, sub1_of) {
                                        if good.contains(src) {
                                            needs_mask.insert(src.to_string());
                                            needs_mask.insert(bname.clone());
                                            continue_edges.push((src.to_string(), bname.clone()));
                                            continue;
                                        }
                                    }
                                    bad.insert(bname.clone());
                                }
                            }
                            validate_expr(arg, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                        }
                    } else {
                        for arg in args {
                            validate_expr(arg, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                        }
                    }
                }

                // All other CoreExpr variants: recurse into children (any `Var` in `good` will fail).
                CoreExpr::If { cond, then_br, else_br, .. } => {
                    validate_expr(cond, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                    validate_expr(then_br, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                    validate_expr(else_br, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                }
                CoreExpr::Switch { val, cases, default, .. } => {
                    validate_expr(val, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                    for (_, body) in cases {
                        validate_expr(body, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                    }
                    validate_expr(default, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                }
                CoreExpr::Break { vals, .. } | CoreExpr::Return { vals, .. } => {
                    for v in vals {
                        validate_expr(v, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                    }
                }
                CoreExpr::BinOp { lhs, rhs, .. } => {
                    validate_expr(lhs, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                    validate_expr(rhs, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                }
                CoreExpr::UnOp { arg, .. }
                | CoreExpr::Load { addr: arg, .. }
                | CoreExpr::LoadRange { addr: arg, .. }
                | CoreExpr::TableRef { idx: arg, .. }
                | CoreExpr::Prefetch { addr: arg, .. }
                | CoreExpr::AtomicLoad { addr: arg, .. } => {
                    validate_expr(arg, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                }
                CoreExpr::VSelect { mask, a, b, .. } => {
                    validate_expr(mask, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                    validate_expr(a, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                    validate_expr(b, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                }
                CoreExpr::VExtract { vec: a, idx: b, .. }
                | CoreExpr::VShuffle { v1: a, v2: b, .. }
                | CoreExpr::PtrAdd { base: a, offset: b, .. }
                | CoreExpr::ElemAddr { base: a, idx: b, .. }
                | CoreExpr::Store { addr: a, val: b, .. }
                | CoreExpr::AtomicStore { addr: a, val: b, .. }
                | CoreExpr::AtomicRmw { addr: a, delta: b, .. }
                | CoreExpr::AtomicXchg { addr: a, val: b, .. } => {
                    validate_expr(a, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                    validate_expr(b, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                }
                CoreExpr::VInsert { vec: a, idx: b, val: c, .. }
                | CoreExpr::Memcpy { dst: a, src: b, nbytes: c, .. }
                | CoreExpr::Memmove { dst: a, src: b, nbytes: c, .. }
                | CoreExpr::Memset { dst: a, val: b, nbytes: c, .. }
                | CoreExpr::Memcmp { a, b, nbytes: c, .. }
                | CoreExpr::AtomicCas { addr: a, expected: b, desired: c, .. } => {
                    validate_expr(a, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                    validate_expr(b, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                    validate_expr(c, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                }
                CoreExpr::Call { args, .. } | CoreExpr::CallC { args, .. } => {
                    for a in args {
                        validate_expr(a, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                    }
                }
                CoreExpr::CallIndirect { callee, args, .. } => {
                    validate_expr(callee, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                    for a in args {
                        validate_expr(a, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                    }
                }
                CoreExpr::Dispatch { idx, args, .. } => {
                    validate_expr(idx, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                    for a in args {
                        validate_expr(a, good, roots, sub1_of, bad, needs_mask, loop_stack, continue_edges);
                    }
                }
            }
        }

        validate_expr(
            &f.body,
            &good,
            &roots,
            &sub1_of,
            &mut bad,
            &mut needs_mask,
            &mut loop_stack,
            &mut continue_edges,
        );

        for (s, d) in &continue_edges {
            adj.entry(s.clone()).or_default().push(d.clone());
            adj.entry(d.clone()).or_default().push(s.clone());
        }

        if bad.is_empty() {
            // Propagate `needs_mask` across connected components so every root feeding a masked loop gets masked.
            let mut q: Vec<String> = needs_mask.iter().cloned().collect();
            while let Some(v) = q.pop() {
                if let Some(ns) = adj.get(&v) {
                    for nb in ns {
                        if good.contains(nb) && needs_mask.insert(nb.clone()) {
                            q.push(nb.clone());
                        }
                    }
                }
            }
            break;
        }

        // Remove bad variables and their entire connected components from `good`.
        let mut q: Vec<String> = bad.into_iter().collect();
        while let Some(v) = q.pop() {
            if good.remove(&v) {
                if let Some(ns) = adj.get(&v) {
                    for nb in ns {
                        if good.contains(nb) {
                            q.push(nb.clone());
                        }
                    }
                }
            }
        }
        if good.is_empty() {
            return (HashSet::new(), HashSet::new(), HashMap::new());
        }
    }

    let masked_roots: HashSet<String> = roots
        .into_iter()
        .filter(|r| good.contains(r) && needs_mask.contains(r))
        .collect();
    (good, masked_roots, sub1_of)
}

impl<'a> FnEmitter<'a> {
    fn is_nibble_arg(&self, arg: &CoreExpr) -> bool {
        if let CoreExpr::Atom(CoreAtom::Var(v, _)) = arg {
            return self.nibble_vars.contains(v);
        }
        if let Some((v, _)) = match_bit_clear(arg, &self.nibble_sub1_of) {
            return self.nibble_vars.contains(v);
        }
        false
    }

    fn emit_arm64_nibble_movemask(
        &mut self,
        arg: &CoreExpr,
        masked: bool,
        loc: &Loc,
    ) -> Result<Vec<String>, String> {
        let Some(av) = self.emit_scalar(arg)? else {
            return Ok(Vec::new());
        };
        let ms = self.fresh_reg("nibs");
        let mw = self.fresh_reg("nibw");
        let sh = self.fresh_reg("nibsh");
        let tr = self.fresh_reg("nibtr");
        let nib = self.fresh_reg("nib");
        self.emit(format!("{} = sext <16 x i1> {} to <16 x i8>", ms, av), Some(loc));
        self.emit(format!("{} = bitcast <16 x i8> {} to <8 x i16>", mw, ms), Some(loc));
        self.emit(
            format!(
                "{} = lshr <8 x i16> {}, <i16 4, i16 4, i16 4, i16 4, i16 4, i16 4, i16 4, i16 4>",
                sh, mw
            ),
            Some(loc),
        );
        self.emit(format!("{} = trunc <8 x i16> {} to <8 x i8>", tr, sh), Some(loc));
        self.emit(format!("{} = bitcast <8 x i8> {} to i64", nib, tr), Some(loc));
        if masked {
            let m4 = self.fresh_reg("nib4");
            self.emit(
                format!("{} = and i64 {}, {}", m4, nib, ARM64_NIBBLE_MASK),
                Some(loc),
            );
            Ok(vec![m4])
        } else {
            Ok(vec![nib])
        }
    }

    fn fresh_reg(&mut self, prefix: &str) -> String {
        let n = self.reg_counter;
        self.reg_counter += 1;
        format!("%{}.{}", prefix, n)
    }

    fn fresh_label(&mut self, prefix: &str) -> String {
        let n = self.bb_counter;
        self.bb_counter += 1;
        format!("{}.{}", prefix, n)
    }

    fn start_bb(&mut self, label: String) -> usize {
        let idx = self.blocks.len();
        self.blocks.push(BasicBlock::new(label));
        self.cur_bb = idx;
        idx
    }

    fn cur_terminated(&self) -> bool {
        self.blocks[self.cur_bb].terminated
    }

    fn cur_label(&self) -> String {
        self.blocks[self.cur_bb].label.clone()
    }

    fn dbg_suffix(&self, loc: Option<&Loc>) -> String {
        if let (Some(scope), Some(l)) = (self.fn_di_scope, loc) {
            if l.line > 0 {
                if let Some(id) = self.unit.lookup_di_loc(scope, l.line, l.col) {
                    return format!(", !dbg !{}", id);
                }
            }
        }
        String::new()
    }

    fn dbg_suffix_for_call(&self, loc: &Loc) -> String {
        if let Some(scope) = self.fn_di_scope {
            let (line, col) = if loc.line > 0 {
                (loc.line, loc.col)
            } else {
                (0, 0)
            };
            if let Some(id) = self.unit.lookup_di_loc(scope, line, col) {
                return format!(", !dbg !{}", id);
            }
        }
        String::new()
    }

    fn emit(&mut self, inst: String, loc: Option<&Loc>) {
        if !self.cur_terminated() {
            let dbg = self.dbg_suffix(loc);
            self.blocks[self.cur_bb]
                .insts
                .push(format!("  {}{}", inst, dbg));
        }
    }

    fn emit_call_inst(&mut self, inst: String, loc: &Loc) {
        if !self.cur_terminated() {
            let dbg = self.dbg_suffix_for_call(loc);
            self.blocks[self.cur_bb]
                .insts
                .push(format!("  {}{}", inst, dbg));
        }
    }

    fn emit_term(&mut self, inst: String, loc: Option<&Loc>) {
        if !self.cur_terminated() {
            let dbg = self.dbg_suffix(loc);
            let bb = &mut self.blocks[self.cur_bb];
            bb.insts.push(format!("  {}{}", inst, dbg));
            bb.terminated = true;
        }
    }

    fn hoist_alloca(&mut self, sz: usize, al: usize) -> String {
        let reg = self.fresh_reg("slot");
        self.entry_allocas.push(format!(
            "  {} = alloca [{} x i8], align {}",
            reg,
            sz.max(1),
            al.max(1)
        ));
        reg
    }

    fn use_intrinsic(&mut self, name: impl Into<String>, decl: impl Into<String>) {
        self.used_intrinsics.entry(name.into()).or_insert_with(|| decl.into());
    }

    fn emit_cov_edge(&mut self, loc: &Loc) {
        if !self.cov_instrument || self.cur_terminated() {
            return;
        }
        let local_idx = self.cov_bb_counter;
        self.cov_bb_counter = self.cov_bb_counter.wrapping_add(1);
        let bb_id = cov_hash_id(&self.cur_fn.name, local_idx);
        let shifted = bb_id >> 1;
        self.use_intrinsic(
            "@llvm.uadd.sat.i8",
            "declare i8 @llvm.uadd.sat.i8(i8, i8)",
        );
        let r_prev = self.fresh_reg("cov.prev");
        let r_idx = self.fresh_reg("cov.idx");
        let r_gep = self.fresh_reg("cov.gep");
        let r_c = self.fresh_reg("cov.c");
        let r_c1 = self.fresh_reg("cov.c1");
        self.emit(
            format!("{} = load i32, ptr @__bedrock_cov_prev, align 4", r_prev),
            Some(loc),
        );
        self.emit(
            format!("{} = xor i32 {}, {}", r_idx, r_prev, bb_id),
            Some(loc),
        );
        self.emit(
            format!(
                "{} = getelementptr inbounds [65536 x i8], ptr @__bedrock_cov_map, i64 0, i32 {}",
                r_gep, r_idx
            ),
            Some(loc),
        );
        self.emit(
            format!("{} = load i8, ptr {}, align 1", r_c, r_gep),
            Some(loc),
        );
        self.emit_call_inst(
            format!("{} = call i8 @llvm.uadd.sat.i8(i8 {}, i8 1)", r_c1, r_c),
            loc,
        );
        self.emit(
            format!("store i8 {}, ptr {}, align 1", r_c1, r_gep),
            Some(loc),
        );
        self.emit(
            format!("store i32 {}, ptr @__bedrock_cov_prev, align 4", shifted),
            Some(loc),
        );
    }

    fn emit_lifetime_start(&mut self, eff_sz: usize, slot_reg: &str, loc: &Loc) {
        if self.opts.ub_attrs {
            self.use_intrinsic(
                "@llvm.lifetime.start.p0",
                "declare void @llvm.lifetime.start.p0(i64 immarg, ptr nocapture)",
            );
            self.emit(
                format!(
                    "call void @llvm.lifetime.start.p0(i64 {}, ptr {})",
                    eff_sz, slot_reg
                ),
                Some(loc),
            );
        }
    }

    fn emit_lifetime_end(&mut self, eff_sz: usize, slot_reg: &str, loc: &Loc) {
        if self.opts.ub_attrs {
            self.use_intrinsic(
                "@llvm.lifetime.end.p0",
                "declare void @llvm.lifetime.end.p0(i64 immarg, ptr nocapture)",
            );
            self.emit(
                format!(
                    "call void @llvm.lifetime.end.p0(i64 {}, ptr {})",
                    eff_sz, slot_reg
                ),
                Some(loc),
            );
        }
    }

    fn emit_exit_lifetimes(&mut self, min_loop_depth: usize, loc: &Loc) {
        if !self.opts.ub_attrs || self.active_slots.is_empty() {
            return;
        }
        // End innermost-first for all scoped slots at or inside `min_loop_depth`.
        let to_end: Vec<(usize, String)> = self
            .active_slots
            .iter()
            .rev()
            .filter(|s| s.loop_depth >= min_loop_depth)
            .map(|s| (s.eff_sz, s.reg.clone()))
            .collect();
        for (eff_sz, reg) in to_end {
            self.emit_lifetime_end(eff_sz, &reg, loc);
        }
    }

    fn emit_return_vals(&mut self, vals: Vec<String>, loc: &Loc) -> Result<(), String> {
        if self.cur_terminated() {
            return Ok(());
        }
        if self.multi_ret {
            if vals.len() != self.ret_tys.len() {
                return Err(format!(
                    "llvm-emit: return arity mismatch in `{}`: got {}, expected {}",
                    self.cur_fn.name,
                    vals.len(),
                    self.ret_tys.len()
                ));
            }
            let pred_lbl = self.cur_label();
            self.ret_sites.push((pred_lbl, vals));
            self.emit_term("br label %exit".to_string(), Some(loc));
        } else if self.ret_tys.is_empty() {
            self.emit_term("ret void".to_string(), Some(loc));
        } else {
            let v = vals.into_iter().next().ok_or_else(|| {
                format!(
                    "llvm-emit: missing scalar return value in `{}`",
                    self.cur_fn.name
                )
            })?;
            let rt = self.ret_tys[0].llvm_name();
            self.emit_term(format!("ret {} {}", rt, v), Some(loc));
        }
        Ok(())
    }

    fn fn_has_guaranteed_feature(&self, feat: &str) -> bool {
        self.cur_fn
            .attrs
            .target_features
            .iter()
            .any(|s| s == feat)
            || self.baseline_features.iter().any(|s| s == feat)
    }

    fn emit_atom(&self, atom: &CoreAtom) -> Result<String, String> {
        match atom {
            CoreAtom::Var(name, _) => self.env.get(name).cloned().ok_or_else(|| {
                format!("llvm-emit: unbound var `{}` in `{}`", name, self.cur_fn.name)
            }),
            CoreAtom::Int(val, ty) => format_llvm_int(*ty, *val),
            CoreAtom::Float(val) => Ok(format_llvm_double(*val)),
            CoreAtom::Null => Ok("null".to_string()),
            CoreAtom::Undef(ty) => Ok(format_llvm_zero(*ty).to_string()),
            CoreAtom::Poison(_) => Ok("poison".to_string()),
            CoreAtom::FnPtr(name) => {
                let llvm_n = self
                    .tables
                    .fn_llvm_names
                    .get(name.as_str())
                    .ok_or_else(|| {
                        format!(
                            "llvm-emit: unknown fn-ptr `{}` in `{}`",
                            name, self.cur_fn.name
                        )
                    })?;
                Ok(llvm_global_ref(llvm_n))
            }
        }
    }

    fn emit_scalar(&mut self, e: &CoreExpr) -> Result<Option<String>, String> {
        let vs = self.emit_expr(e)?;
        if self.cur_terminated() {
            return Ok(None);
        }
        match vs.into_iter().next() {
            Some(v) => Ok(Some(v)),
            None => Err(format!(
                "llvm-emit: expected scalar value in `{}`",
                self.cur_fn.name
            )),
        }
    }

    fn is_empty_void_expr(e: &CoreExpr) -> bool {
        matches!(e, CoreExpr::Begin { exprs, .. } if exprs.is_empty())
    }

    fn unwrap_pure_continue<'b>(
        mut e: &'b CoreExpr,
    ) -> Option<(Vec<(&'b str, &'b CoreExpr)>, &'b Option<String>, &'b [CoreExpr])> {
        let mut lets: Vec<(&'b str, &'b CoreExpr)> = Vec::new();
        loop {
            match e {
                CoreExpr::Continue { label, args, .. } => {
                    return Some((lets, label, args));
                }
                CoreExpr::Let {
                    name,
                    ty,
                    rhs,
                    body,
                    ..
                } if *ty != CoreType::Void && lets.len() < 8 => {
                    lets.push((name.as_str(), rhs.as_ref()));
                    e = body.as_ref();
                }
                CoreExpr::Begin { exprs, .. } if exprs.len() == 1 => {
                    e = &exprs[0];
                }
                _ => return None,
            }
        }
    }

    fn match_conditional_continue<'b>(
        then_br: &'b CoreExpr,
        else_br: &'b CoreExpr,
    ) -> Option<(
        bool,
        Vec<(&'b str, &'b CoreExpr)>,
        &'b Option<String>,
        &'b [CoreExpr],
    )> {
        if Self::is_empty_void_expr(else_br) {
            if let Some((lets, label, args)) = Self::unwrap_pure_continue(then_br) {
                return Some((true, lets, label, args));
            }
        }
        if Self::is_empty_void_expr(then_br) {
            if let Some((lets, label, args)) = Self::unwrap_pure_continue(else_br) {
                return Some((false, lets, label, args));
            }
        }
        None
    }

    fn is_speculatable_pure_scalar(&self, e: &CoreExpr) -> bool {
        match e {
            CoreExpr::Atom(CoreAtom::Int(_, _) | CoreAtom::Null) => true,
            CoreExpr::Atom(CoreAtom::Var(v, _)) => !self.nibble_vars.contains(v),
            CoreExpr::BinOp {
                op,
                ty,
                lhs,
                rhs,
                ..
            } => {
                matches!(
                    ty,
                    CoreType::I8 | CoreType::I16 | CoreType::I32 | CoreType::I64
                ) && matches!(
                    op,
                    CoreBinOp::Add
                        | CoreBinOp::Sub
                        | CoreBinOp::Mul
                        | CoreBinOp::AddNuw
                        | CoreBinOp::AddNsw
                        | CoreBinOp::SubNuw
                        | CoreBinOp::SubNsw
                        | CoreBinOp::MulNuw
                        | CoreBinOp::MulNsw
                        | CoreBinOp::And
                        | CoreBinOp::Or
                        | CoreBinOp::Xor
                ) && self.is_speculatable_pure_scalar(lhs)
                    && self.is_speculatable_pure_scalar(rhs)
            }
            _ => false,
        }
    }

    /// Emit a pure, non-trapping scalar expression speculatively (stripping `nuw`/`nsw` so
    /// evaluating it before a branch never produces poison on the untaken path).
    fn emit_speculative_scalar(&mut self, e: &CoreExpr) -> Result<String, String> {
        match e {
            CoreExpr::Atom(atom) => self.emit_atom(atom),
            CoreExpr::BinOp {
                op,
                ty,
                lhs,
                rhs,
                loc,
            } => {
                let lv = self.emit_speculative_scalar(lhs)?;
                let rv = self.emit_speculative_scalar(rhs)?;
                let (opc, prefix) = match op {
                    CoreBinOp::Add | CoreBinOp::AddNuw | CoreBinOp::AddNsw => ("add", "add"),
                    CoreBinOp::Sub | CoreBinOp::SubNuw | CoreBinOp::SubNsw => ("sub", "sub"),
                    CoreBinOp::Mul | CoreBinOp::MulNuw | CoreBinOp::MulNsw => ("mul", "mul"),
                    CoreBinOp::And => ("and", "and"),
                    CoreBinOp::Or => ("or", "or"),
                    CoreBinOp::Xor => ("xor", "xor"),
                    _ => unreachable!("guarded by is_speculatable_pure_scalar"),
                };
                let r = self.fresh_reg(prefix);
                self.emit(
                    format!("{} = {} {} {}, {}", r, opc, ty.llvm_name(), lv, rv),
                    Some(loc),
                );
                Ok(r)
            }
            _ => unreachable!("guarded by is_speculatable_pure_scalar"),
        }
    }

    /// Emit a Core IR expression, returning 0 values (void/terminated), 1 value (scalar),
    /// or N values (multi-value tuple). Uses an iterative tail loop for `Let`/`LetValues`/
    /// `Begin` so deeply nested ANF chains never overflow the host call stack.
    fn emit_expr(&mut self, mut expr: &CoreExpr) -> Result<Vec<String>, String> {
        let outer_tail = self.loop_tail;
        let mut saved_env: Vec<(String, Option<String>)> = Vec::new();
        let result: Result<Vec<String>, String> = loop {
            if self.cur_terminated() {
                break Ok(Vec::new());
            }
            match expr {
                CoreExpr::Let {
                    name,
                    ty,
                    rhs,
                    body,
                    ..
                } => {
                    self.loop_tail = None;
                    let rvals = if self.is_arm64 && self.nibble_vars.contains(name) {
                        if let CoreExpr::UnOp {
                            op: CoreUnOp::VMovemask,
                            arg,
                            loc,
                            ..
                        } = rhs.as_ref()
                        {
                            match self.emit_arm64_nibble_movemask(
                                arg,
                                self.nibble_masked_vars.contains(name),
                                loc,
                            ) {
                                Ok(v) => v,
                                Err(e) => break Err(e),
                            }
                        } else {
                            match self.emit_expr(rhs) {
                                Ok(v) => v,
                                Err(e) => break Err(e),
                            }
                        }
                    } else {
                        match self.emit_expr(rhs) {
                            Ok(v) => v,
                            Err(e) => break Err(e),
                        }
                    };
                    self.loop_tail = outer_tail;
                    if self.cur_terminated() {
                        break Ok(Vec::new());
                    }
                    if *ty != CoreType::Void {
                        let Some(rv) = rvals.into_iter().next() else {
                            break Err(format!(
                                "llvm-emit: let `{}` expected value of type {:?} in `{}`",
                                name, ty, self.cur_fn.name
                            ));
                        };
                        let prev = self.env.insert(name.clone(), rv);
                        saved_env.push((name.clone(), prev));
                    }
                    expr = body;
                }

                CoreExpr::LetValues {
                    names,
                    tys,
                    rhs,
                    body,
                    ..
                } => {
                    self.loop_tail = None;
                    let rvals = match self.emit_expr(rhs) {
                        Ok(v) => v,
                        Err(e) => break Err(e),
                    };
                    self.loop_tail = outer_tail;
                    if self.cur_terminated() {
                        break Ok(Vec::new());
                    }
                    if rvals.len() != names.len() {
                        break Err(format!(
                            "llvm-emit: let-values arity mismatch in `{}`: got {}, expected {}",
                            self.cur_fn.name,
                            rvals.len(),
                            names.len()
                        ));
                    }
                    for ((n, t), v) in names.iter().zip(tys.iter()).zip(rvals.into_iter()) {
                        if *t != CoreType::Void {
                            let prev = self.env.insert(n.clone(), v);
                            saved_env.push((n.clone(), prev));
                        }
                    }
                    expr = body;
                }

                CoreExpr::Begin { exprs, .. } => {
                    if exprs.is_empty() {
                        break Ok(Vec::new());
                    }
                    // `lower.rs` terminates void loops with `Begin([..., body, Break(lbl, [])])`.
                    // When the final expression is an empty `Break` targeting `outer_tail`,
                    // the immediately preceding expression is also in loop-tail position
                    // (nothing runs between it and exiting the loop).
                    let penult_is_tail = exprs.len() >= 2
                        && outer_tail.is_some_and(|tgt_depth| {
                            matches!(
                                exprs.last(),
                                Some(CoreExpr::Break { label, vals, .. })
                                    if vals.is_empty()
                                        && self
                                            .find_loop_target(label.as_deref(), "break")
                                            .ok()
                                            == Some(tgt_depth - 1)
                            )
                        });
                    let prefix_end = if penult_is_tail {
                        exprs.len() - 2
                    } else {
                        exprs.len() - 1
                    };
                    let mut early_err = None;
                    self.loop_tail = None;
                    for e in &exprs[..prefix_end] {
                        if let Err(err) = self.emit_expr(e) {
                            early_err = Some(err);
                            break;
                        }
                        if self.cur_terminated() {
                            break;
                        }
                    }
                    if early_err.is_none() && !self.cur_terminated() && penult_is_tail {
                        self.loop_tail = outer_tail;
                        if let Err(err) = self.emit_expr(&exprs[exprs.len() - 2]) {
                            early_err = Some(err);
                        }
                    }
                    self.loop_tail = outer_tail;
                    if let Some(err) = early_err {
                        break Err(err);
                    }
                    if self.cur_terminated() {
                        break Ok(Vec::new());
                    }
                    expr = &exprs[exprs.len() - 1];
                }

                other => {
                    break self.emit_expr_inner(other);
                }
            }
        };

        self.loop_tail = outer_tail;
        for (k, prev) in saved_env.into_iter().rev() {
            match prev {
                Some(v) => {
                    self.env.insert(k, v);
                }
                None => {
                    self.env.remove(&k);
                }
            }
        }
        result
    }

    fn emit_expr_inner(&mut self, e: &CoreExpr) -> Result<Vec<String>, String> {
        let my_tail = self.loop_tail;
        if !matches!(
            e,
            CoreExpr::If { .. } | CoreExpr::Switch { .. } | CoreExpr::ScopedSlot { .. }
        ) {
            self.loop_tail = None;
        }
        match e {
            CoreExpr::Let { .. } | CoreExpr::LetValues { .. } | CoreExpr::Begin { .. } => {
                unreachable!("handled in emit_expr tail loop")
            }

            CoreExpr::Atom(atom) => Ok(vec![self.emit_atom(atom)?]),

            CoreExpr::If {
                cond,
                then_br,
                else_br,
                tys,
                loc,
            } => {
                if !self.cov_instrument && normalize_res_tys(tys).is_empty() {
                    if let Some((cont_on_true, lets, label, args)) =
                        Self::match_conditional_continue(then_br, else_br)
                    {
                        if let Ok(tgt_idx) = self.find_loop_target(label.as_deref(), "continue") {
                            let tgt_depth = tgt_idx + 1;
                            let is_innermost = tgt_depth == self.loop_stack.len();
                            let no_dispatch = self.loop_stack[tgt_idx].dispatch.is_none();
                            let slots_clear =
                                self.active_slots.iter().all(|s| s.loop_depth < tgt_depth);
                            let is_tail_of_target = my_tail == Some(tgt_depth);
                            let lets_ok = lets.iter().all(|(name, rhs)| {
                                !self.nibble_vars.contains(*name)
                                    && self.is_speculatable_pure_scalar(rhs)
                            });
                            if is_innermost
                                && no_dispatch
                                && (is_tail_of_target || slots_clear)
                                && lets_ok
                                && args.iter().all(|a| self.is_speculatable_pure_scalar(a))
                            {
                                self.loop_tail = None;
                                let Some(cstr) = self.emit_scalar(cond)? else {
                                    return Ok(Vec::new());
                                };
                                let mut let_saved: Vec<(String, Option<String>)> =
                                    Vec::with_capacity(lets.len());
                                let eval_res: Result<Vec<String>, String> = (|| {
                                    for (name, rhs) in &lets {
                                        let v = self.emit_speculative_scalar(rhs)?;
                                        let prev = self.env.insert((*name).to_string(), v);
                                        let_saved.push(((*name).to_string(), prev));
                                    }
                                    let mut avals = Vec::with_capacity(args.len());
                                    for a in args {
                                        avals.push(self.emit_speculative_scalar(a)?);
                                    }
                                    Ok(avals)
                                })();
                                for (k, prev) in let_saved.into_iter().rev() {
                                    match prev {
                                        Some(v) => {
                                            self.env.insert(k, v);
                                        }
                                        None => {
                                            self.env.remove(&k);
                                        }
                                    }
                                }
                                let avals = eval_res?;
                                if is_tail_of_target {
                                    self.emit_exit_lifetimes(tgt_depth, loc);
                                    let pred_lbl = self.cur_label();
                                    let frame = &mut self.loop_stack[tgt_idx];
                                    let hdr_lbl = frame.hdr_lbl.clone();
                                    let exit_lbl = frame.exit_lbl.clone();
                                    frame.cont_sites.push((pred_lbl.clone(), avals));
                                    frame.brk_sites.push((pred_lbl, Vec::new()));
                                    let (t_lbl, f_lbl) = if cont_on_true {
                                        (&hdr_lbl, &exit_lbl)
                                    } else {
                                        (&exit_lbl, &hdr_lbl)
                                    };
                                    self.emit_term(
                                        format!("br i1 {}, label %{}, label %{}", cstr, t_lbl, f_lbl),
                                        Some(loc),
                                    );
                                    return Ok(Vec::new());
                                } else {
                                    let pred_lbl = self.cur_label();
                                    let merge_lbl = self.fresh_label("merge");
                                    let frame = &mut self.loop_stack[tgt_idx];
                                    let hdr_lbl = frame.hdr_lbl.clone();
                                    frame.cont_sites.push((pred_lbl, avals));
                                    let (t_lbl, f_lbl) = if cont_on_true {
                                        (&hdr_lbl, &merge_lbl)
                                    } else {
                                        (&merge_lbl, &hdr_lbl)
                                    };
                                    self.emit_term(
                                        format!("br i1 {}, label %{}, label %{}", cstr, t_lbl, f_lbl),
                                        Some(loc),
                                    );
                                    self.start_bb(merge_lbl);
                                    return Ok(Vec::new());
                                }
                            }
                        }
                    }
                }
                self.loop_tail = None;
                let Some(cstr) = self.emit_scalar(cond)? else {
                    return Ok(Vec::new());
                };
                let then_lbl = self.fresh_label("then");
                let else_lbl = self.fresh_label("else");
                let merge_lbl = self.fresh_label("merge");
                self.emit_term(
                    format!("br i1 {}, label %{}, label %{}", cstr, then_lbl, else_lbl),
                    Some(loc),
                );

                // Emit then branch
                self.start_bb(then_lbl);
                self.emit_cov_edge(loc);
                self.loop_tail = my_tail;
                let tvals = self.emit_expr(then_br)?;
                let then_alive = !self.cur_terminated();
                let then_end_lbl = self.cur_label();
                if then_alive {
                    self.emit_term(format!("br label %{}", merge_lbl), Some(loc));
                }

                // Emit else branch
                self.start_bb(else_lbl);
                self.emit_cov_edge(loc);
                self.loop_tail = my_tail;
                let evals = self.emit_expr(else_br)?;
                self.loop_tail = None;
                let else_alive = !self.cur_terminated();
                let else_end_lbl = self.cur_label();
                if else_alive {
                    self.emit_term(format!("br label %{}", merge_lbl), Some(loc));
                }

                let res_tys = normalize_res_tys(tys);
                match (then_alive, else_alive) {
                    (false, false) => Ok(Vec::new()),
                    (true, false) => {
                        self.start_bb(merge_lbl);
                        if res_tys.is_empty() {
                            Ok(Vec::new())
                        } else {
                            Ok(tvals)
                        }
                    }
                    (false, true) => {
                        self.start_bb(merge_lbl);
                        if res_tys.is_empty() {
                            Ok(Vec::new())
                        } else {
                            Ok(evals)
                        }
                    }
                    (true, true) => {
                        self.start_bb(merge_lbl);
                        if res_tys.is_empty() {
                            return Ok(Vec::new());
                        }
                        if tvals.len() != res_tys.len() || evals.len() != res_tys.len() {
                            return Err(format!(
                                "llvm-emit: if branch value arity mismatch in `{}`",
                                self.cur_fn.name
                            ));
                        }
                        let mut out = Vec::with_capacity(res_tys.len());
                        for ((rt, tv), ev) in
                            res_tys.iter().zip(tvals.iter()).zip(evals.iter())
                        {
                            let r = self.fresh_reg("phi");
                            self.emit(
                                format!(
                                    "{} = phi {} [ {}, %{} ], [ {}, %{} ]",
                                    r,
                                    rt.llvm_name(),
                                    tv,
                                    then_end_lbl,
                                    ev,
                                    else_end_lbl
                                ),
                                Some(loc),
                            );
                            out.push(r);
                        }
                        Ok(out)
                    }
                }
            }

            CoreExpr::Switch { .. } => self.emit_switch(e),

            CoreExpr::Loop {
                label,
                bindings,
                body,
                res_tys,
                loc,
            } => {
                // Evaluate ALL initial binding values BEFORE capturing `preheader_lbl`.
                let mut init_vals: Vec<String> = Vec::with_capacity(bindings.len());
                for (_, bt, init_e) in bindings {
                    let vs = self.emit_expr(init_e)?;
                    if self.cur_terminated() {
                        return Ok(Vec::new());
                    }
                    let v = vs
                        .into_iter()
                        .next()
                        .unwrap_or_else(|| format_llvm_zero(*bt).to_string());
                    init_vals.push(v);
                }
                if self.cur_terminated() {
                    return Ok(Vec::new());
                }

                let preheader_lbl = self.cur_label();
                let hdr_lbl = self.fresh_label("loop.hdr");
                let exit_lbl = self.fresh_label("loop.exit");
                self.emit_term(format!("br label %{}", hdr_lbl), Some(loc));

                let hdr_bb_idx = self.start_bb(hdr_lbl.clone());
                self.emit_cov_edge(loc);

                // Bind loop variables to their header phi SSA registers.
                let mut phi_regs: Vec<String> = Vec::with_capacity(bindings.len());
                let mut vars = Vec::with_capacity(bindings.len());
                let mut saved_env: Vec<(String, Option<String>)> =
                    Vec::with_capacity(bindings.len());
                for (bn, bt, _) in bindings {
                    let r = self.fresh_reg(&sanitize_ident(bn));
                    let prev = self.env.insert(bn.clone(), r.clone());
                    vars.push((bn.clone(), *bt, r.clone()));
                    saved_env.push((bn.clone(), prev));
                    phi_regs.push(r);
                }

                let leading_sw = leading_switch(bindings, body);
                // Multi-variable state-machine loops (`switch` on state) merge all
                // backedges through a single latch block so LLVM's `LoopSimplify`
                // cannot falsely split a cold state cycle into a nested "inner" loop
                // above the hot state transitions.
                let latch_lbl = if leading_sw.is_some() && bindings.len() >= 2 {
                    Some(self.fresh_label("loop.latch"))
                } else {
                    None
                };

                self.loop_stack.push(LoopFrame {
                    label: label.clone(),
                    hdr_lbl: hdr_lbl.clone(),
                    latch_lbl,
                    exit_lbl: exit_lbl.clone(),
                    cont_sites: Vec::new(),
                    brk_sites: Vec::new(),
                    dispatch: None,
                });

                let outer_leading = self.leading_switch.take();
                self.leading_switch = leading_sw
                    .map(|(switch, state)| (std::ptr::from_ref(switch), state, vars));
                self.loop_tail = if normalize_res_tys(res_tys).is_empty() {
                    Some(self.loop_stack.len())
                } else {
                    None
                };
                let body_res = self.emit_expr(body);
                self.loop_tail = None;
                self.leading_switch = outer_leading;

                // Restore env and pop loop frame even on error.
                for (k, prev) in saved_env.into_iter().rev() {
                    match prev {
                        Some(v) => {
                            self.env.insert(k, v);
                        }
                        None => {
                            self.env.remove(&k);
                        }
                    }
                }
                let mut frame = self.loop_stack.pop().unwrap();
                let fallthrough_vals = body_res?;

                // If loop body falls through without continue/break, treat as break!
                if !self.cur_terminated() {
                    let ft_lbl = self.cur_label();
                    frame.brk_sites.push((ft_lbl, fallthrough_vals));
                    self.emit_term(format!("br label %{}", exit_lbl), Some(loc));
                }

                // Backfill header phi nodes now that all continue backedges are known.
                let dbg = self.dbg_suffix(Some(loc));
                let mut phi_lines: Vec<String> = Vec::with_capacity(bindings.len());
                if let (Some(latch_lbl), false) = (&frame.latch_lbl, frame.cont_sites.is_empty()) {
                    self.start_bb(latch_lbl.clone());
                    let mut latch_vals: Vec<String> = Vec::with_capacity(bindings.len());
                    if frame.cont_sites.len() == 1 {
                        let (_, cargs) = &frame.cont_sites[0];
                        for idx in 0..bindings.len() {
                            let cv = cargs.get(idx).ok_or_else(|| {
                                format!(
                                    "llvm-emit: continue arg arity mismatch in `{}`",
                                    self.cur_fn.name
                                )
                            })?;
                            latch_vals.push(cv.clone());
                        }
                    } else {
                        for (idx, (bn, bt, _)) in bindings.iter().enumerate() {
                            let r = self.fresh_reg(&format!("{}.latch", sanitize_ident(bn)));
                            let mut incoming = String::new();
                            for (ci, (pred_lbl, cargs)) in frame.cont_sites.iter().enumerate() {
                                if ci > 0 {
                                    incoming.push_str(", ");
                                }
                                let cv = cargs.get(idx).ok_or_else(|| {
                                    format!(
                                        "llvm-emit: continue arg arity mismatch in `{}`",
                                        self.cur_fn.name
                                    )
                                })?;
                                let _ = write!(incoming, "[ {}, %{} ]", cv, pred_lbl);
                            }
                            self.emit(
                                format!("{} = phi {} {}", r, bt.llvm_name(), incoming),
                                Some(loc),
                            );
                            latch_vals.push(r);
                        }
                    }
                    self.emit_term(format!("br label %{}", hdr_lbl), Some(loc));
                    for (((_, bt, _), reg), (init_v, latch_v)) in bindings
                        .iter()
                        .zip(phi_regs.iter())
                        .zip(init_vals.iter().zip(latch_vals.iter()))
                    {
                        phi_lines.push(format!(
                            "  {} = phi {} [ {}, %{} ], [ {}, %{} ]{}",
                            reg,
                            bt.llvm_name(),
                            init_v,
                            preheader_lbl,
                            latch_v,
                            latch_lbl,
                            dbg
                        ));
                    }
                } else {
                    for (idx, (((_, bt, _), reg), init_v)) in bindings
                        .iter()
                        .zip(phi_regs.iter())
                        .zip(init_vals.iter())
                        .enumerate()
                    {
                        let mut incoming = format!("[ {}, %{} ]", init_v, preheader_lbl);
                        for (pred_lbl, cargs) in &frame.cont_sites {
                            let cv = cargs.get(idx).ok_or_else(|| {
                                format!(
                                    "llvm-emit: continue arg arity mismatch in `{}`",
                                    self.cur_fn.name
                                )
                            })?;
                            let _ = write!(incoming, ", [ {}, %{} ]", cv, pred_lbl);
                        }
                        phi_lines.push(format!(
                            "  {} = phi {} {}{}",
                            reg,
                            bt.llvm_name(),
                            incoming,
                            dbg
                        ));
                    }
                }
                self.blocks[hdr_bb_idx].phis = phi_lines;

                if frame.brk_sites.is_empty() {
                    return Ok(Vec::new());
                }

                self.start_bb(exit_lbl);
                let norm_res = normalize_res_tys(res_tys);
                if norm_res.is_empty() {
                    return Ok(Vec::new());
                }
                if frame.brk_sites.len() == 1 {
                    return Ok(frame.brk_sites.into_iter().next().unwrap().1);
                }
                let mut out = Vec::with_capacity(norm_res.len());
                for (idx, rt) in norm_res.iter().enumerate() {
                    let r = self.fresh_reg("lphi");
                    let mut incoming = String::new();
                    for (bi, (pred_lbl, bvals)) in frame.brk_sites.iter().enumerate() {
                        if bi > 0 {
                            incoming.push_str(", ");
                        }
                        let bv = bvals.get(idx).ok_or_else(|| {
                            format!(
                                "llvm-emit: break value arity mismatch in `{}`",
                                self.cur_fn.name
                            )
                        })?;
                        let _ = write!(incoming, "[ {}, %{} ]", bv, pred_lbl);
                    }
                    self.emit(
                        format!("{} = phi {} {}", r, rt.llvm_name(), incoming),
                        Some(loc),
                    );
                    out.push(r);
                }
                Ok(out)
            }

            CoreExpr::Continue { label, args, loc } => {
                let tgt_idx = self.find_loop_target(label.as_deref(), "continue")?;
                let tgt_depth = tgt_idx + 1;
                let mut avals = Vec::with_capacity(args.len());
                for a in args {
                    let vs = self.emit_expr(a)?;
                    if self.cur_terminated() {
                        return Ok(Vec::new());
                    }
                    avals.extend(vs);
                }
                if !self.cur_terminated() {
                    self.emit_exit_lifetimes(tgt_depth, loc);
                    let pred_lbl = self.cur_label();
                    let frame = &mut self.loop_stack[tgt_idx];
                    let to = match frame.dispatch.as_mut().and_then(|d| d.later_arm(&avals)) {
                        Some(arm) => {
                            arm.entries.push((pred_lbl, avals));
                            arm.label.clone()
                        }
                        None => {
                            frame.cont_sites.push((pred_lbl, avals));
                            frame
                                .latch_lbl
                                .clone()
                                .unwrap_or_else(|| frame.hdr_lbl.clone())
                        }
                    };
                    self.emit_term(format!("br label %{}", to), Some(loc));
                }
                Ok(Vec::new())
            }

            CoreExpr::Break { label, vals, loc } => {
                let tgt_idx = self.find_loop_target(label.as_deref(), "break")?;
                let tgt_depth = tgt_idx + 1;
                let mut bvals = Vec::with_capacity(vals.len());
                for v in vals {
                    let vs = self.emit_expr(v)?;
                    if self.cur_terminated() {
                        return Ok(Vec::new());
                    }
                    bvals.extend(vs);
                }
                if !self.cur_terminated() {
                    self.emit_exit_lifetimes(tgt_depth, loc);
                    let pred_lbl = self.cur_label();
                    let exit_lbl = self.loop_stack[tgt_idx].exit_lbl.clone();
                    self.loop_stack[tgt_idx].brk_sites.push((pred_lbl, bvals));
                    self.emit_term(format!("br label %{}", exit_lbl), Some(loc));
                }
                Ok(Vec::new())
            }

            CoreExpr::Return { vals, loc } => {
                let mut rvals = Vec::with_capacity(vals.len());
                for v in vals {
                    let vs = self.emit_expr(v)?;
                    if self.cur_terminated() {
                        return Ok(Vec::new());
                    }
                    rvals.extend(vs);
                }
                if !self.cur_terminated() {
                    self.emit_exit_lifetimes(0, loc);
                    self.emit_return_vals(rvals, loc)?;
                }
                Ok(Vec::new())
            }

            CoreExpr::Trap { msg: _, loc } => {
                self.used_trap = true;
                self.emit("call void @llvm.trap()".to_string(), Some(loc));
                self.emit_term("unreachable".to_string(), Some(loc));
                Ok(Vec::new())
            }

            CoreExpr::Unreachable { loc } => {
                if self.opts.ub_attrs {
                    self.emit_term("unreachable".to_string(), Some(loc));
                } else {
                    self.used_trap = true;
                    self.emit("call void @llvm.trap()".to_string(), Some(loc));
                    self.emit_term("unreachable".to_string(), Some(loc));
                }
                Ok(Vec::new())
            }

            CoreExpr::Assume { cond, loc } => {
                if self.opts.ub_attrs && !expr_uses_any_var(cond, &self.nibble_vars) {
                    if let Some(cv) = self.emit_scalar(cond)? {
                        self.use_intrinsic("@llvm.assume", "declare void @llvm.assume(i1)");
                        self.emit(format!("call void @llvm.assume(i1 {})", cv), Some(loc));
                    }
                }
                Ok(Vec::new())
            }

            CoreExpr::BinOp {
                op,
                ty,
                lhs,
                rhs,
                loc,
            } => self.emit_binop(*op, *ty, lhs, rhs, loc),

            CoreExpr::UnOp {
                op,
                from_ty,
                to_ty,
                arg,
                loc,
            } => self.emit_unop(*op, *from_ty, *to_ty, arg, loc),

            CoreExpr::VSelect {
                mask_ty,
                val_ty,
                mask,
                a,
                b,
                loc,
            } => {
                let Some(mv) = self.emit_scalar(mask)? else {
                    return Ok(Vec::new());
                };
                let Some(av) = self.emit_scalar(a)? else {
                    return Ok(Vec::new());
                };
                let Some(bv) = self.emit_scalar(b)? else {
                    return Ok(Vec::new());
                };
                let r = self.fresh_reg("vsel");
                let vlt = val_ty.llvm_name();
                self.emit(
                    format!(
                        "{} = select {} {}, {} {}, {} {}",
                        r,
                        mask_ty.llvm_name(),
                        mv,
                        vlt,
                        av,
                        vlt,
                        bv
                    ),
                    Some(loc),
                );
                Ok(vec![r])
            }

            CoreExpr::VExtract {
                vec_ty,
                vec,
                idx,
                loc,
            } => {
                let Some(vv) = self.emit_scalar(vec)? else {
                    return Ok(Vec::new());
                };
                let Some(iv) = self.emit_scalar(idx)? else {
                    return Ok(Vec::new());
                };
                let r = self.fresh_reg("vext");
                self.emit(
                    format!(
                        "{} = extractelement {} {}, i64 {}",
                        r,
                        vec_ty.llvm_name(),
                        vv,
                        iv
                    ),
                    Some(loc),
                );
                Ok(vec![r])
            }

            CoreExpr::VInsert {
                vec_ty,
                vec,
                idx,
                val,
                loc,
            } => {
                let Some(vv) = self.emit_scalar(vec)? else {
                    return Ok(Vec::new());
                };
                let Some(iv) = self.emit_scalar(idx)? else {
                    return Ok(Vec::new());
                };
                let Some(xv) = self.emit_scalar(val)? else {
                    return Ok(Vec::new());
                };
                let (elem_ty, _) = vec_ty.vec_info().ok_or_else(|| {
                    format!(
                        "llvm-emit: vinsert on non-vector type {:?} in `{}`",
                        vec_ty, self.cur_fn.name
                    )
                })?;
                let r = self.fresh_reg("vins");
                self.emit(
                    format!(
                        "{} = insertelement {} {}, {} {}, i64 {}",
                        r,
                        vec_ty.llvm_name(),
                        vv,
                        elem_ty.llvm_name(),
                        xv,
                        iv
                    ),
                    Some(loc),
                );
                Ok(vec![r])
            }

            CoreExpr::VShuffle {
                in_ty,
                out_ty: _,
                v1,
                v2,
                indices,
                loc,
            } => {
                let Some(av) = self.emit_scalar(v1)? else {
                    return Ok(Vec::new());
                };
                let Some(bv) = self.emit_scalar(v2)? else {
                    return Ok(Vec::new());
                };
                let r = self.fresh_reg("vshuf");
                let ilt = in_ty.llvm_name();
                let mut mask_elems = String::with_capacity(indices.len() * 8);
                for (i, &idx) in indices.iter().enumerate() {
                    if i > 0 {
                        mask_elems.push_str(", ");
                    }
                    let _ = write!(mask_elems, "i32 {}", idx);
                }
                self.emit(
                    format!(
                        "{} = shufflevector {} {}, {} {}, <{} x i32> <{}>",
                        r,
                        ilt,
                        av,
                        ilt,
                        bv,
                        indices.len(),
                        mask_elems
                    ),
                    Some(loc),
                );
                Ok(vec![r])
            }

            CoreExpr::StackSlot { size, align, .. } => {
                let reg = self.hoist_alloca(*size, *align);
                Ok(vec![reg])
            }

            CoreExpr::ScopedSlot {
                name,
                size,
                align,
                body,
                loc,
            } => {
                let eff_sz = (*size).max(1);
                let slot_reg = self.hoist_alloca(eff_sz, *align);
                self.emit_lifetime_start(eff_sz, &slot_reg, loc);
                self.active_slots.push(ActiveSlot {
                    reg: slot_reg.clone(),
                    eff_sz,
                    loop_depth: self.loop_stack.len(),
                });
                let prev = self.env.insert(name.clone(), slot_reg.clone());
                let res = self.emit_expr(body);
                match prev {
                    Some(v) => {
                        self.env.insert(name.clone(), v);
                    }
                    None => {
                        self.env.remove(name);
                    }
                }
                self.active_slots.pop();
                let vals = res?;
                if !self.cur_terminated() {
                    self.emit_lifetime_end(eff_sz, &slot_reg, loc);
                }
                Ok(vals)
            }

            CoreExpr::Storage {
                scope,
                name,
                bytes,
                align,
                ..
            } => {
                let sym = self
                    .unit
                    .lookup_storage(scope, name.as_deref(), bytes, *align)?;
                Ok(vec![sym.to_string()])
            }

            CoreExpr::PtrAdd { base, offset, loc } => {
                let Some(bv) = self.emit_scalar(base)? else {
                    return Ok(Vec::new());
                };
                let Some(ov) = self.emit_scalar(offset)? else {
                    return Ok(Vec::new());
                };
                let r = self.fresh_reg("ptr");
                // Wrapping byte-offset arithmetic: NEVER emit `inbounds`.
                self.emit(
                    format!("{} = getelementptr i8, ptr {}, i64 {}", r, bv, ov),
                    Some(loc),
                );
                Ok(vec![r])
            }

            CoreExpr::ElemAddr {
                base,
                idx,
                stride,
                loc,
            } => {
                let Some(bv) = self.emit_scalar(base)? else {
                    return Ok(Vec::new());
                };
                let Some(iv) = self.emit_scalar(idx)? else {
                    return Ok(Vec::new());
                };
                let r = self.fresh_reg("eptr");
                let ib = if self.opts.ub_attrs { "inbounds " } else { "" };
                if *stride == 1 {
                    self.emit(
                        format!("{} = getelementptr {}i8, ptr {}, i64 {}", r, ib, bv, iv),
                        Some(loc),
                    );
                } else {
                    let off = self.fresh_reg("eoff");
                    let nuw_nsw = if self.opts.ub_attrs {
                        "nuw nsw "
                    } else {
                        ""
                    };
                    self.emit(
                        format!("{} = mul {}i64 {}, {}", off, nuw_nsw, iv, stride),
                        Some(loc),
                    );
                    self.emit(
                        format!("{} = getelementptr {}i8, ptr {}, i64 {}", r, ib, bv, off),
                        Some(loc),
                    );
                }
                Ok(vec![r])
            }

            CoreExpr::Load {
                ty,
                addr,
                align,
                loc,
            } => {
                let Some(av) = self.emit_scalar(addr)? else {
                    return Ok(Vec::new());
                };
                let r = self.fresh_reg("ld");
                self.emit(
                    format!(
                        "{} = load {}, ptr {}, align {}",
                        r,
                        ty.llvm_name(),
                        av,
                        (*align).max(1)
                    ),
                    Some(loc),
                );
                Ok(vec![r])
            }

            CoreExpr::LoadRange {
                ty,
                addr,
                align,
                lo,
                hi,
                loc,
            } => {
                let Some(av) = self.emit_scalar(addr)? else {
                    return Ok(Vec::new());
                };
                let r = self.fresh_reg("ld");
                let w = ty.int_bits().unwrap_or(0);
                let range_suffix = if self.opts.ub_attrs
                    && w > 1
                    && *lo >= 0
                    && *hi > *lo
                    && *hi < (1i128 << w)
                {
                    if let Some(md_id) = self.unit.lookup_range_md(*ty, *lo, *hi) {
                        format!(", !range !{}", md_id)
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                };
                self.emit(
                    format!(
                        "{} = load {}, ptr {}, align {}{}",
                        r,
                        ty.llvm_name(),
                        av,
                        (*align).max(1),
                        range_suffix
                    ),
                    Some(loc),
                );
                Ok(vec![r])
            }

            CoreExpr::Store {
                ty,
                addr,
                val,
                align,
                loc,
            } => {
                let Some(av) = self.emit_scalar(addr)? else {
                    return Ok(Vec::new());
                };
                let Some(vv) = self.emit_scalar(val)? else {
                    return Ok(Vec::new());
                };
                self.emit(
                    format!(
                        "store {} {}, ptr {}, align {}",
                        ty.llvm_name(),
                        vv,
                        av,
                        (*align).max(1)
                    ),
                    Some(loc),
                );
                Ok(Vec::new())
            }

            CoreExpr::Memcpy {
                dst,
                src,
                nbytes,
                align,
                loc,
            } => {
                let Some(dv) = self.emit_scalar(dst)? else {
                    return Ok(Vec::new());
                };
                let Some(sv) = self.emit_scalar(src)? else {
                    return Ok(Vec::new());
                };
                let Some(nv) = self.emit_scalar(nbytes)? else {
                    return Ok(Vec::new());
                };
                self.used_memcpy = true;
                let al = (*align).max(1);
                self.emit(
                    format!(
                        "call void @llvm.memcpy.p0.p0.i64(ptr align {} {}, ptr align {} {}, i64 {}, i1 false)",
                        al, dv, al, sv, nv
                    ),
                    Some(loc),
                );
                Ok(Vec::new())
            }

            CoreExpr::Memmove {
                dst,
                src,
                nbytes,
                align,
                loc,
            } => {
                let Some(dv) = self.emit_scalar(dst)? else {
                    return Ok(Vec::new());
                };
                let Some(sv) = self.emit_scalar(src)? else {
                    return Ok(Vec::new());
                };
                let Some(nv) = self.emit_scalar(nbytes)? else {
                    return Ok(Vec::new());
                };
                self.use_intrinsic(
                    "@llvm.memmove.p0.p0.i64",
                    "declare void @llvm.memmove.p0.p0.i64(ptr, ptr, i64, i1)",
                );
                let al = (*align).max(1);
                self.emit(
                    format!(
                        "call void @llvm.memmove.p0.p0.i64(ptr align {} {}, ptr align {} {}, i64 {}, i1 false)",
                        al, dv, al, sv, nv
                    ),
                    Some(loc),
                );
                Ok(Vec::new())
            }

            CoreExpr::Memset {
                dst,
                val,
                nbytes,
                align,
                loc,
            } => {
                let Some(dv) = self.emit_scalar(dst)? else {
                    return Ok(Vec::new());
                };
                let Some(vv) = self.emit_scalar(val)? else {
                    return Ok(Vec::new());
                };
                let Some(nv) = self.emit_scalar(nbytes)? else {
                    return Ok(Vec::new());
                };
                self.use_intrinsic(
                    "@llvm.memset.p0.i64",
                    "declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)",
                );
                let al = (*align).max(1);
                self.emit(
                    format!(
                        "call void @llvm.memset.p0.i64(ptr align {} {}, i8 {}, i64 {}, i1 false)",
                        al, dv, vv, nv
                    ),
                    Some(loc),
                );
                Ok(Vec::new())
            }

            CoreExpr::Memcmp { a, b, nbytes, loc } => {
                let Some(av) = self.emit_scalar(a)? else {
                    return Ok(Vec::new());
                };
                let Some(bv) = self.emit_scalar(b)? else {
                    return Ok(Vec::new());
                };
                let Some(nv) = self.emit_scalar(nbytes)? else {
                    return Ok(Vec::new());
                };
                if self.is_wasm {
                    // No libc on freestanding wasm: emit an inline unsigned-byte comparison loop.
                    let pre = self.cur_label();
                    let hdr = self.fresh_label("mcmp.hdr");
                    let body = self.fresh_label("mcmp.body");
                    let diff = self.fresh_label("mcmp.diff");
                    let done = self.fresh_label("mcmp.done");
                    let i = self.fresh_reg("mci");
                    let i2 = self.fresh_reg("mci");
                    let more = self.fresh_reg("mcm");
                    let pa = self.fresh_reg("mcpa");
                    let pb = self.fresh_reg("mcpb");
                    let xa = self.fresh_reg("mcxa");
                    let xb = self.fresh_reg("mcxb");
                    let ne = self.fresh_reg("mcne");
                    let lt = self.fresh_reg("mclt");
                    let dres = self.fresh_reg("mcd");
                    let r = self.fresh_reg("mcmp");

                    self.emit_term(format!("br label %{}", hdr), Some(loc));
                    self.start_bb(hdr.clone());
                    self.emit(
                        format!("{} = phi i64 [ 0, %{} ], [ {}, %{} ]", i, pre, i2, body),
                        Some(loc),
                    );
                    self.emit(format!("{} = icmp ult i64 {}, {}", more, i, nv), Some(loc));
                    self.emit_term(
                        format!("br i1 {}, label %{}, label %{}", more, body, done),
                        Some(loc),
                    );
                    self.start_bb(body);
                    self.emit(
                        format!("{} = getelementptr i8, ptr {}, i64 {}", pa, av, i),
                        Some(loc),
                    );
                    self.emit(
                        format!("{} = getelementptr i8, ptr {}, i64 {}", pb, bv, i),
                        Some(loc),
                    );
                    self.emit(format!("{} = load i8, ptr {}, align 1", xa, pa), Some(loc));
                    self.emit(format!("{} = load i8, ptr {}, align 1", xb, pb), Some(loc));
                    self.emit(format!("{} = add i64 {}, 1", i2, i), Some(loc));
                    self.emit(format!("{} = icmp ne i8 {}, {}", ne, xa, xb), Some(loc));
                    self.emit_term(
                        format!("br i1 {}, label %{}, label %{}", ne, diff, hdr),
                        Some(loc),
                    );
                    self.start_bb(diff.clone());
                    self.emit(format!("{} = icmp ult i8 {}, {}", lt, xa, xb), Some(loc));
                    self.emit(
                        format!("{} = select i1 {}, i32 -1, i32 1", dres, lt),
                        Some(loc),
                    );
                    self.emit_term(format!("br label %{}", done), Some(loc));
                    self.start_bb(done);
                    self.emit(
                        format!("{} = phi i32 [ 0, %{} ], [ {}, %{} ]", r, hdr, dres, diff),
                        Some(loc),
                    );
                    Ok(vec![r])
                } else {
                    let r = self.fresh_reg("mcmp");
                    let decl = if self.opts.ub_attrs {
                        "declare i32 @memcmp(ptr nocapture readonly, ptr nocapture readonly, i64) nounwind willreturn memory(argmem: read)"
                    } else {
                        "declare i32 @memcmp(ptr, ptr, i64) nounwind"
                    };
                    self.use_intrinsic("@memcmp", decl);
                    self.emit(
                        format!("{} = call i32 @memcmp(ptr {}, ptr {}, i64 {})", r, av, bv, nv),
                        Some(loc),
                    );
                    Ok(vec![r])
                }
            }

            CoreExpr::TableRef { ty, data, idx, loc } => {
                let Some(iv) = self.emit_scalar(idx)? else {
                    return Ok(Vec::new());
                };
                let base = self.unit.lookup_table(*ty, data)?.to_string();
                let addr = self.fresh_reg("table");
                let val = self.fresh_reg("elt");
                let lt = ty.llvm_name();
                let elem_bytes = ty.byte_size(self.tgt.pointer_size)?.max(1);
                let ib = if self.opts.ub_attrs { "inbounds " } else { "" };
                self.emit(
                    format!("{} = getelementptr {}{}, ptr {}, i64 {}", addr, ib, lt, base, iv),
                    Some(loc),
                );
                self.emit(
                    format!("{} = load {}, ptr {}, align {}", val, lt, addr, elem_bytes),
                    Some(loc),
                );
                Ok(vec![val])
            }

            CoreExpr::Prefetch { addr, write, loc } => {
                if let Some(av) = self.emit_scalar(addr)? {
                    self.use_intrinsic(
                        "@llvm.prefetch.p0",
                        "declare void @llvm.prefetch.p0(ptr, i32, i32, i32)",
                    );
                    // rw: 0 read / 1 write; locality 3 = keep in all cache levels; 1 = data cache.
                    self.emit(
                        format!(
                            "call void @llvm.prefetch.p0(ptr {}, i32 {}, i32 3, i32 1)",
                            av,
                            if *write { 1 } else { 0 }
                        ),
                        Some(loc),
                    );
                }
                Ok(Vec::new())
            }

            CoreExpr::AtomicLoad {
                ty,
                addr,
                order,
                loc,
            } => {
                let Some(av) = self.emit_scalar(addr)? else {
                    return Ok(Vec::new());
                };
                let r = self.fresh_reg("ald");
                let al = atomic_align(*ty, self.tgt.pointer_size);
                self.emit(
                    format!(
                        "{} = load atomic {}, ptr {} {}, align {}",
                        r,
                        ty.llvm_name(),
                        av,
                        order.llvm_str(),
                        al
                    ),
                    Some(loc),
                );
                Ok(vec![r])
            }

            CoreExpr::AtomicStore {
                ty,
                addr,
                val,
                order,
                loc,
            } => {
                let Some(av) = self.emit_scalar(addr)? else {
                    return Ok(Vec::new());
                };
                let Some(vv) = self.emit_scalar(val)? else {
                    return Ok(Vec::new());
                };
                let al = atomic_align(*ty, self.tgt.pointer_size);
                self.emit(
                    format!(
                        "store atomic {} {}, ptr {} {}, align {}",
                        ty.llvm_name(),
                        vv,
                        av,
                        order.llvm_str(),
                        al
                    ),
                    Some(loc),
                );
                Ok(Vec::new())
            }

            CoreExpr::AtomicRmw {
                op,
                ty,
                addr,
                delta,
                order,
                loc,
            } => {
                let Some(av) = self.emit_scalar(addr)? else {
                    return Ok(Vec::new());
                };
                let Some(dv) = self.emit_scalar(delta)? else {
                    return Ok(Vec::new());
                };
                let r = self.fresh_reg("armw");
                let op_str = match op {
                    CoreAtomicRmwOp::Add => "add",
                    CoreAtomicRmwOp::Sub => "sub",
                    CoreAtomicRmwOp::Or => "or",
                    CoreAtomicRmwOp::And => "and",
                    CoreAtomicRmwOp::Xor => "xor",
                };
                let al = atomic_align(*ty, self.tgt.pointer_size);
                self.emit(
                    format!(
                        "{} = atomicrmw {} ptr {}, {} {} {}, align {}",
                        r,
                        op_str,
                        av,
                        ty.llvm_name(),
                        dv,
                        order.llvm_str(),
                        al
                    ),
                    Some(loc),
                );
                Ok(vec![r])
            }

            CoreExpr::AtomicXchg {
                ty,
                addr,
                val,
                order,
                loc,
            } => {
                let Some(av) = self.emit_scalar(addr)? else {
                    return Ok(Vec::new());
                };
                let Some(vv) = self.emit_scalar(val)? else {
                    return Ok(Vec::new());
                };
                let r = self.fresh_reg("axchg");
                let al = atomic_align(*ty, self.tgt.pointer_size);
                self.emit(
                    format!(
                        "{} = atomicrmw xchg ptr {}, {} {} {}, align {}",
                        r,
                        av,
                        ty.llvm_name(),
                        vv,
                        order.llvm_str(),
                        al
                    ),
                    Some(loc),
                );
                Ok(vec![r])
            }

            CoreExpr::AtomicCas {
                ty,
                addr,
                expected,
                desired,
                order,
                loc,
            } => {
                let Some(av) = self.emit_scalar(addr)? else {
                    return Ok(Vec::new());
                };
                let Some(ev) = self.emit_scalar(expected)? else {
                    return Ok(Vec::new());
                };
                let Some(dv) = self.emit_scalar(desired)? else {
                    return Ok(Vec::new());
                };
                let raw = self.fresh_reg("cas");
                let ok = self.fresh_reg("cas.ok");
                let lt = ty.llvm_name();
                let al = atomic_align(*ty, self.tgt.pointer_size);
                self.emit(
                    format!(
                        "{} = cmpxchg ptr {}, {} {}, {} {} {} {}, align {}",
                        raw,
                        av,
                        lt,
                        ev,
                        lt,
                        dv,
                        order.llvm_str(),
                        cas_fail_ordering(*order),
                        al
                    ),
                    Some(loc),
                );
                self.emit(
                    format!("{} = extractvalue {{ {}, i1 }} {}, 1", ok, lt, raw),
                    Some(loc),
                );
                Ok(vec![ok])
            }

            CoreExpr::Call {
                fn_name,
                args,
                ret_types,
                musttail,
                loc,
            } => {
                let &target_idx = self
                    .tables
                    .fn_idx_by_name
                    .get(fn_name.as_str())
                    .ok_or_else(|| {
                        format!(
                            "llvm-emit: call to unknown core fn `{}` in `{}`",
                            fn_name, self.cur_fn.name
                        )
                    })?;
                let target_fn = &self.prog.fns[target_idx];
                if args.len() != target_fn.params.len() {
                    return Err(format!(
                        "llvm-emit: arity mismatch calling `{}` in `{}`: got {}, expected {}",
                        fn_name,
                        self.cur_fn.name,
                        args.len(),
                        target_fn.params.len()
                    ));
                }

                // AArch64 cross-feature call-site `noinline`: prevent LLVM from mis-inlining
                // target-specific intrinsics (e.g. CRC32/PMULL) into a caller lacking those
                // target features.
                let needs_noinline = self.is_arm64
                    && target_fn.attrs.target_features.iter().any(|feat| {
                        self.tgt.feature_supported(feat)
                            && !self.baseline_features.iter().any(|b| b == feat)
                            && !self.cur_fn.attrs.target_features.iter().any(|c| c == feat)
                    });
                let call_attrs = if needs_noinline { " noinline" } else { "" };

                let mut avals = Vec::with_capacity(args.len());
                for a in args {
                    let Some(av) = self.emit_scalar(a)? else {
                        return Ok(Vec::new());
                    };
                    avals.push(av);
                }

                let use_c_ext = self.tables.c_abi_fns.contains(target_fn.name.as_str())
                    && target_uses_c_small_int_ext(self.tgt);
                let mut arg_str = String::new();
                for (i, ((_, pt), av)) in target_fn.params.iter().zip(avals.iter()).enumerate() {
                    if i > 0 {
                        arg_str.push_str(", ");
                    }
                    let ext_s = if use_c_ext {
                        c_ext_param_suffix(target_fn.attrs.c_param_ext.get(&i).copied())
                    } else {
                        ""
                    };
                    let _ = write!(arg_str, "{}{} {}", pt.llvm_name(), ext_s, av);
                }

                let gref = llvm_global_ref(&self.tables.fn_llvm_names[fn_name.as_str()]);
                let cc_prefix = self.tables.fn_cc_prefix(target_fn, self.tgt);
                let norm_ret = normalize_res_tys(ret_types);
                if *musttail {
                    self.emit_exit_lifetimes(0, loc);
                    let tail_kw = if self.is_wasm { "tail call" } else { "musttail call" };
                    match norm_ret.len() {
                        0 => {
                            self.emit_call_inst(
                                format!(
                                    "{} {}void {}({}){}",
                                    tail_kw, cc_prefix, gref, arg_str, call_attrs
                                ),
                                loc,
                            );
                            self.emit_term("ret void".to_string(), Some(loc));
                        }
                        1 => {
                            let r = self.fresh_reg("tcall");
                            let rt_str = norm_ret[0].llvm_name();
                            self.emit_call_inst(
                                format!(
                                    "{} = {} {}{} {}({}){}",
                                    r, tail_kw, cc_prefix, rt_str, gref, arg_str, call_attrs
                                ),
                                loc,
                            );
                            self.emit_term(format!("ret {} {}", rt_str, r), Some(loc));
                        }
                        _ => {
                            let r = self.fresh_reg("tcall");
                            let rt_str = llvm_ret_ty(&norm_ret);
                            self.emit_call_inst(
                                format!(
                                    "{} = {} {}{} {}({}){}",
                                    r, tail_kw, cc_prefix, rt_str, gref, arg_str, call_attrs
                                ),
                                loc,
                            );
                            self.emit_term(format!("ret {} {}", rt_str, r), Some(loc));
                        }
                    }
                    return Ok(Vec::new());
                }
                match norm_ret.len() {
                    0 => {
                        self.emit_call_inst(
                            format!("call {}void {}({}){}", cc_prefix, gref, arg_str, call_attrs),
                            loc,
                        );
                        Ok(Vec::new())
                    }
                    1 => {
                        let r = self.fresh_reg("call");
                        let rt_str = norm_ret[0].llvm_name();
                        let ret_ext = if use_c_ext {
                            c_ext_ret_prefix(target_fn.attrs.c_ret_ext)
                        } else {
                            ""
                        };
                        self.emit_call_inst(
                            format!(
                                "{} = call {}{}{} {}({}){}",
                                r, cc_prefix, ret_ext, rt_str, gref, arg_str, call_attrs
                            ),
                            loc,
                        );
                        Ok(vec![r])
                    }
                    n => {
                        let raw = self.fresh_reg("call");
                        let rt_str = llvm_ret_ty(&norm_ret);
                        self.emit_call_inst(
                            format!(
                                "{} = call {}{} {}({}){}",
                                raw, cc_prefix, rt_str, gref, arg_str, call_attrs
                            ),
                            loc,
                        );
                        let mut exts = Vec::with_capacity(n);
                        for idx in 0..n {
                            let ex = self.fresh_reg("ext");
                            self.emit(
                                format!("{} = extractvalue {} {}, {}", ex, rt_str, raw, idx),
                                Some(loc),
                            );
                            exts.push(ex);
                        }
                        Ok(exts)
                    }
                }
            }

            CoreExpr::Dispatch {
                table,
                idx,
                args,
                ret_types,
                musttail,
                loc,
            } => {
                let dt = *self.tables.dt_by_name.get(table.as_str()).ok_or_else(|| {
                    format!(
                        "llvm-emit: dispatch to unknown table `{}` in `{}`",
                        table, self.cur_fn.name
                    )
                })?;
                let gname = self
                    .unit
                    .dispatch_tables
                    .get(table.as_str())
                    .ok_or_else(|| {
                        format!(
                            "llvm-emit: missing global for dispatch table `{}` in `{}`",
                            table, self.cur_fn.name
                        )
                    })?
                    .clone();
                let Some(idx_v) = self.emit_scalar(idx)? else {
                    return Ok(Vec::new());
                };
                let mut avals = Vec::with_capacity(args.len());
                for a in args {
                    let Some(av) = self.emit_scalar(a)? else {
                        return Ok(Vec::new());
                    };
                    avals.push(av);
                }
                let gep_idx = if self.is_wasm {
                    let t = self.fresh_reg("dtidx");
                    self.emit(format!("{} = trunc i64 {} to i32", t, idx_v), Some(loc));
                    format!("i32 {}", t)
                } else {
                    format!("i64 {}", idx_v)
                };
                let gep = self.fresh_reg("dtp");
                let inbounds = if self.opts.ub_attrs { "inbounds " } else { "" };
                self.emit(
                    format!(
                        "{} = getelementptr {}[{} x ptr], ptr {}, i64 0, {}",
                        gep,
                        inbounds,
                        dt.entries.len(),
                        gname,
                        gep_idx
                    ),
                    Some(loc),
                );
                let fp = self.fresh_reg("dtfn");
                self.emit(
                    format!(
                        "{} = load ptr, ptr {}, align {}",
                        fp, gep, self.tgt.pointer_size
                    ),
                    Some(loc),
                );
                let mut arg_str = String::new();
                for (i, (pt, av)) in dt.param_types.iter().zip(avals.iter()).enumerate() {
                    if i > 0 {
                        arg_str.push_str(", ");
                    }
                    let _ = write!(arg_str, "{} {}", pt.llvm_name(), av);
                }
                let cc_prefix = self.tables.cc_prefix_for_cc(dt.cc, self.tgt);
                let norm_ret = normalize_res_tys(ret_types);
                if *musttail {
                    self.emit_exit_lifetimes(0, loc);
                    let tail_kw = if self.is_wasm { "tail call" } else { "musttail call" };
                    match norm_ret.len() {
                        0 => {
                            self.emit_call_inst(
                                format!("{} {}void {}({})", tail_kw, cc_prefix, fp, arg_str),
                                loc,
                            );
                            self.emit_term("ret void".to_string(), Some(loc));
                        }
                        1 => {
                            let r = self.fresh_reg("tdisp");
                            let rt_str = norm_ret[0].llvm_name();
                            self.emit_call_inst(
                                format!(
                                    "{} = {} {}{} {}({})",
                                    r, tail_kw, cc_prefix, rt_str, fp, arg_str
                                ),
                                loc,
                            );
                            self.emit_term(format!("ret {} {}", rt_str, r), Some(loc));
                        }
                        _ => {
                            let r = self.fresh_reg("tdisp");
                            let rt_str = llvm_ret_ty(&norm_ret);
                            self.emit_call_inst(
                                format!(
                                    "{} = {} {}{} {}({})",
                                    r, tail_kw, cc_prefix, rt_str, fp, arg_str
                                ),
                                loc,
                            );
                            self.emit_term(format!("ret {} {}", rt_str, r), Some(loc));
                        }
                    }
                    return Ok(Vec::new());
                }
                match norm_ret.len() {
                    0 => {
                        self.emit_call_inst(
                            format!("call {}void {}({})", cc_prefix, fp, arg_str),
                            loc,
                        );
                        Ok(Vec::new())
                    }
                    1 => {
                        let r = self.fresh_reg("disp");
                        let rt_str = norm_ret[0].llvm_name();
                        self.emit_call_inst(
                            format!("{} = call {}{} {}({})", r, cc_prefix, rt_str, fp, arg_str),
                            loc,
                        );
                        Ok(vec![r])
                    }
                    n => {
                        let raw = self.fresh_reg("disp");
                        let rt_str = llvm_ret_ty(&norm_ret);
                        self.emit_call_inst(
                            format!("{} = call {}{} {}({})", raw, cc_prefix, rt_str, fp, arg_str),
                            loc,
                        );
                        let mut exts = Vec::with_capacity(n);
                        for idx in 0..n {
                            let ex = self.fresh_reg("ext");
                            self.emit(
                                format!("{} = extractvalue {} {}, {}", ex, rt_str, raw, idx),
                                Some(loc),
                            );
                            exts.push(ex);
                        }
                        Ok(exts)
                    }
                }
            }

            CoreExpr::CallC {
                fn_name,
                args,
                ret_type,
                loc,
            } => {
                let &imp_idx = self
                    .tables
                    .imp_idx_by_name
                    .get(fn_name.as_str())
                    .ok_or_else(|| {
                        format!(
                            "llvm-emit: call-c to unknown import `{}` in `{}`",
                            fn_name, self.cur_fn.name
                        )
                    })?;
                let imp = &self.prog.imports[imp_idx];
                if args.len() != imp.params.len() {
                    return Err(format!(
                        "llvm-emit: arity mismatch calling C import `{}` in `{}`: got {}, expected {}",
                        fn_name,
                        self.cur_fn.name,
                        args.len(),
                        imp.params.len()
                    ));
                }

                let mut avals = Vec::with_capacity(args.len());
                for a in args {
                    let Some(av) = self.emit_scalar(a)? else {
                        return Ok(Vec::new());
                    };
                    avals.push(av);
                }

                let use_c_ext = target_uses_c_small_int_ext(self.tgt);
                let mut arg_str = String::new();
                for (i, ((_, pt), av)) in imp.params.iter().zip(avals.iter()).enumerate() {
                    if i > 0 {
                        arg_str.push_str(", ");
                    }
                    let ext_s = if use_c_ext {
                        c_ext_param_suffix(imp.c_param_ext.get(&i).copied())
                    } else {
                        ""
                    };
                    let _ = write!(arg_str, "{}{} {}", pt.llvm_name(), ext_s, av);
                }
                let gref = llvm_global_ref(&self.tables.fn_llvm_names[fn_name.as_str()]);

                if *ret_type == CoreType::Void {
                    self.emit(format!("call void {}({})", gref, arg_str), Some(loc));
                    Ok(Vec::new())
                } else {
                    let r = self.fresh_reg("ccall");
                    let ret_ext = if use_c_ext {
                        c_ext_ret_prefix(imp.c_ret_ext)
                    } else {
                        ""
                    };
                    self.emit(
                        format!(
                            "{} = call {}{} {}({})",
                            r,
                            ret_ext,
                            ret_type.llvm_name(),
                            gref,
                            arg_str
                        ),
                        Some(loc),
                    );
                    Ok(vec![r])
                }
            }

            CoreExpr::CallIndirect {
                callee,
                args,
                arg_types,
                param_ext,
                ret_type,
                ret_ext,
                loc,
            } => {
                let Some(fp_val) = self.emit_scalar(callee)? else {
                    return Ok(Vec::new());
                };
                let mut avals = Vec::with_capacity(args.len());
                for a in args {
                    let Some(av) = self.emit_scalar(a)? else {
                        return Ok(Vec::new());
                    };
                    avals.push(av);
                }
                let use_c_ext = target_uses_c_small_int_ext(self.tgt);
                let mut arg_str = String::new();
                for (i, (pt, av)) in arg_types.iter().zip(avals.iter()).enumerate() {
                    if i > 0 {
                        arg_str.push_str(", ");
                    }
                    let ext_s = if use_c_ext {
                        c_ext_param_suffix(param_ext.get(i).copied().flatten())
                    } else {
                        ""
                    };
                    let _ = write!(arg_str, "{}{} {}", pt.llvm_name(), ext_s, av);
                }
                if *ret_type == CoreType::Void {
                    self.emit(format!("call void {}({})", fp_val, arg_str), Some(loc));
                    Ok(Vec::new())
                } else {
                    let r = self.fresh_reg("icall");
                    let ret_ext_s = if use_c_ext {
                        c_ext_ret_prefix(*ret_ext)
                    } else {
                        ""
                    };
                    self.emit(
                        format!(
                            "{} = call {}{} {}({})",
                            r,
                            ret_ext_s,
                            ret_type.llvm_name(),
                            fp_val,
                            arg_str
                        ),
                        Some(loc),
                    );
                    Ok(vec![r])
                }
            }
        }
    }

    fn emit_switch(&mut self, e: &CoreExpr) -> Result<Vec<String>, String> {
        let CoreExpr::Switch {
            ty,
            val,
            cases,
            default,
            res_tys,
            loc,
        } = e
        else {
            return Err("llvm-emit: emit_switch needs a switch".to_string());
        };
        let my_tail = self.loop_tail;
        let leading = self.leading_switch.take_if(|(switch, _, _)| std::ptr::eq(*switch, e));
        self.loop_tail = None;
        let Some(vstr) = self.emit_scalar(val)? else {
            return Ok(Vec::new());
        };
        let lt = ty.llvm_name();
        let mut arms: Vec<DispatchArm> = Vec::with_capacity(cases.len() + 1);
        for (cvals, _) in cases {
            arms.push(DispatchArm {
                label: self.fresh_label("sw.case"),
                constants: cvals
                    .iter()
                    .map(|c| format_llvm_int(*ty, *c))
                    .collect::<Result<_, _>>()?,
                entries: Vec::new(),
            });
        }
        arms.push(DispatchArm {
            label: self.fresh_label("sw.def"),
            constants: Vec::new(),
            entries: Vec::new(),
        });
        let merge_lbl = self.fresh_label("sw.merge");

        let mut arm_str = String::new();
        for arm in &arms {
            for c in &arm.constants {
                if !arm_str.is_empty() {
                    arm_str.push(' ');
                }
                let _ = write!(arm_str, "{} {}, label %{}", lt, c, arm.label);
            }
        }
        let switch_lbl = self.cur_label();
        let def_lbl = &arms[cases.len()].label;
        self.emit_term(
            format!("switch {} {}, label %{} [ {} ]", lt, vstr, def_lbl, arm_str),
            Some(loc),
        );

        let labels: Vec<String> = arms.iter().map(|a| a.label.clone()).collect();
        let vars = match (leading, self.loop_stack.last_mut()) {
            (Some((_, state, vars)), Some(frame)) => {
                frame.dispatch = Some(LoopDispatch { state, arms, next: 0 });
                vars
            }
            _ => Vec::new(),
        };

        // The blocks that reach the end, with the result and the loop variables' values there.
        let mut alive: Vec<(String, Vec<String>, Vec<String>)> = Vec::new();
        let bodies = cases.iter().map(|(_, body)| body).chain([default.as_ref()]);
        for (i, (body, lbl)) in bodies.zip(labels).enumerate() {
            self.start_bb(lbl);
            let regs = self.enter_dispatch_arm(i, &switch_lbl, &vars, loc)?;
            self.emit_cov_edge(loc);
            self.loop_tail = my_tail;
            let vals = self.emit_expr(body)?;
            self.loop_tail = None;
            if !self.cur_terminated() {
                let end_lbl = self.cur_label();
                alive.push((end_lbl, vals, regs));
                self.emit_term(format!("br label %{}", merge_lbl), Some(loc));
            }
        }

        if alive.is_empty() {
            return Ok(Vec::new());
        }
        self.start_bb(merge_lbl);
        let norm_res = normalize_res_tys(res_tys);
        if alive.len() == 1 {
            let (_, vals, regs) = alive.remove(0);
            for ((name, _, _), reg) in vars.iter().zip(regs) {
                self.env.insert(name.clone(), reg);
            }
            return Ok(if norm_res.is_empty() { Vec::new() } else { vals });
        }
        for (idx, (name, vt, _)) in vars.iter().enumerate() {
            let mut reg = alive[0].2[idx].clone();
            if alive.iter().any(|(_, _, regs)| regs[idx] != reg) {
                let incoming: Vec<String> =
                    alive.iter().map(|(l, _, regs)| format!("[ {}, %{} ]", regs[idx], l)).collect();
                reg = self.fresh_reg(&sanitize_ident(name));
                self.emit(
                    format!("{} = phi {} {}", reg, vt.llvm_name(), incoming.join(", ")),
                    Some(loc),
                );
            }
            self.env.insert(name.clone(), reg);
        }
        let mut out = Vec::with_capacity(norm_res.len());
        for (idx, rt) in norm_res.iter().enumerate() {
            let r = self.fresh_reg("sphi");
            let mut incoming = String::new();
            for (ai, (lbl, vals, _)) in alive.iter().enumerate() {
                if ai > 0 {
                    incoming.push_str(", ");
                }
                let v = vals.get(idx).ok_or_else(|| {
                    format!("llvm-emit: switch arm arity mismatch in `{}`", self.cur_fn.name)
                })?;
                let _ = write!(incoming, "[ {}, %{} ]", v, lbl);
            }
            self.emit(
                format!("{} = phi {} {}", r, rt.llvm_name(), incoming),
                Some(loc),
            );
            out.push(r);
        }
        Ok(out)
    }

    /// Starts arm `i` of the innermost loop's dispatch on `vars`, and returns their registers in
    /// it. Where other arms branch to it, that is a merge of the values from there and from the
    /// `switch`. All those branches come from earlier arms, so they are all known by now.
    fn enter_dispatch_arm(
        &mut self,
        i: usize,
        switch_lbl: &str,
        vars: &[(String, CoreType, String)],
        loc: &Loc,
    ) -> Result<Vec<String>, String> {
        if vars.is_empty() {
            return Ok(Vec::new());
        }
        let Some(d) = self.loop_stack.last_mut().and_then(|f| f.dispatch.as_mut()) else {
            return Err(format!("llvm-emit: no loop dispatch in `{}`", self.cur_fn.name));
        };
        d.next = i + 1;
        let entries = std::mem::take(&mut d.arms[i].entries);
        // A phi has one input per edge. The switch has one to the default, and one per constant.
        let is_default = i + 1 == d.arms.len();
        let switch_edges = if is_default { 1 } else { d.arms[i].constants.len() };
        let mut regs = Vec::with_capacity(vars.len());
        for (idx, (name, ty, header_reg)) in vars.iter().enumerate() {
            let mut reg = header_reg.clone();
            if !entries.is_empty() {
                let mut incoming =
                    vec![format!("[ {}, %{} ]", header_reg, switch_lbl); switch_edges];
                for (pred, vals) in &entries {
                    let v = vals.get(idx).ok_or_else(|| {
                        format!("llvm-emit: continue arg arity mismatch in `{}`", self.cur_fn.name)
                    })?;
                    incoming.push(format!("[ {}, %{} ]", v, pred));
                }
                reg = self.fresh_reg(&sanitize_ident(name));
                self.emit(
                    format!("{} = phi {} {}", reg, ty.llvm_name(), incoming.join(", ")),
                    Some(loc),
                );
            }
            self.env.insert(name.clone(), reg.clone());
            regs.push(reg);
        }
        Ok(regs)
    }

    fn find_loop_target(&self, label: Option<&str>, kind: &str) -> Result<usize, String> {
        if self.loop_stack.is_empty() {
            return Err(format!(
                "llvm-emit: {} outside loop in `{}`",
                kind, self.cur_fn.name
            ));
        }
        match label {
            None => Ok(self.loop_stack.len() - 1),
            Some(lbl) => self
                .loop_stack
                .iter()
                .enumerate()
                .rev()
                .find(|(_, fr)| fr.label.as_deref() == Some(lbl))
                .map(|(i, _)| i)
                .ok_or_else(|| {
                    format!(
                        "llvm-emit: unknown loop label `{}` in {} in `{}`",
                        lbl, kind, self.cur_fn.name
                    )
                }),
        }
    }

    fn emit_binop(
        &mut self,
        op: CoreBinOp,
        ty: CoreType,
        lhs: &CoreExpr,
        rhs: &CoreExpr,
        loc: &Loc,
    ) -> Result<Vec<String>, String> {
        let Some(lv) = self.emit_scalar(lhs)? else {
            return Ok(Vec::new());
        };
        let Some(rv) = self.emit_scalar(rhs)? else {
            return Ok(Vec::new());
        };

        // Keep register prefixes free of attribute tokens (`nuw`, `nsw`, etc.).
        let prefix = match op {
            CoreBinOp::Add | CoreBinOp::AddNuw | CoreBinOp::AddNsw => "add",
            CoreBinOp::Sub | CoreBinOp::SubNuw | CoreBinOp::SubNsw => "sub",
            CoreBinOp::Mul | CoreBinOp::MulNuw | CoreBinOp::MulNsw => "mul",
            CoreBinOp::UDiv => "udiv",
            CoreBinOp::SDiv => "sdiv",
            CoreBinOp::URem => "urem",
            CoreBinOp::SRem => "srem",
            CoreBinOp::And => "and",
            CoreBinOp::Or => "or",
            CoreBinOp::Xor => "xor",
            CoreBinOp::Shl => "shl",
            CoreBinOp::LShr => "lshr",
            CoreBinOp::AShr => "ashr",
            CoreBinOp::Rotl => "rotl",
            CoreBinOp::Rotr => "rotr",
            CoreBinOp::UMulHi => "umulhi",
            CoreBinOp::SMulHi => "smulhi",
            CoreBinOp::Crc32B => "crc32b",
            CoreBinOp::Crc32H => "crc32h",
            CoreBinOp::Crc32W => "crc32w",
            CoreBinOp::Crc32X => "crc32x",
            CoreBinOp::Clmul32 => "clmul32",
            CoreBinOp::Clmul64 => "clmul64",
            CoreBinOp::UAddSat => "uadd",
            CoreBinOp::SAddSat => "sadd",
            CoreBinOp::USubSat => "usub",
            CoreBinOp::SSubSat => "ssub",
            CoreBinOp::UMin => "umin",
            CoreBinOp::SMin => "smin",
            CoreBinOp::UMax => "umax",
            CoreBinOp::SMax => "smax",
            CoreBinOp::Eq => "eq",
            CoreBinOp::Ne => "ne",
            CoreBinOp::ULt => "ult",
            CoreBinOp::ULe => "ule",
            CoreBinOp::UGt => "ugt",
            CoreBinOp::UGe => "uge",
            CoreBinOp::SLt => "slt",
            CoreBinOp::SLe => "sle",
            CoreBinOp::SGt => "sgt",
            CoreBinOp::SGe => "sge",
            CoreBinOp::FAdd => "fadd",
            CoreBinOp::FSub => "fsub",
            CoreBinOp::FMul => "fmul",
            CoreBinOp::FDiv => "fdiv",
            CoreBinOp::FEq => "feq",
            CoreBinOp::FNe => "fne",
            CoreBinOp::FLt => "flt",
            CoreBinOp::FLe => "fle",
            CoreBinOp::FGt => "fgt",
            CoreBinOp::FGe => "fge",
        };
        let r = self.fresh_reg(prefix);
        let lt = ty.llvm_name();

        match op {
            CoreBinOp::Add
            | CoreBinOp::Sub
            | CoreBinOp::Mul
            | CoreBinOp::UDiv
            | CoreBinOp::SDiv
            | CoreBinOp::URem
            | CoreBinOp::SRem
            | CoreBinOp::And
            | CoreBinOp::Or
            | CoreBinOp::Xor
            | CoreBinOp::Shl
            | CoreBinOp::LShr
            | CoreBinOp::AShr
            | CoreBinOp::FAdd
            | CoreBinOp::FSub
            | CoreBinOp::FMul
            | CoreBinOp::FDiv => {
                self.emit(format!("{} = {} {} {}, {}", r, prefix, lt, lv, rv), Some(loc));
            }

            CoreBinOp::AddNuw
            | CoreBinOp::AddNsw
            | CoreBinOp::SubNuw
            | CoreBinOp::SubNsw
            | CoreBinOp::MulNuw
            | CoreBinOp::MulNsw => {
                let (base, flag) = match op {
                    CoreBinOp::AddNuw => ("add", " nuw"),
                    CoreBinOp::AddNsw => ("add", " nsw"),
                    CoreBinOp::SubNuw => ("sub", " nuw"),
                    CoreBinOp::SubNsw => ("sub", " nsw"),
                    CoreBinOp::MulNuw => ("mul", " nuw"),
                    CoreBinOp::MulNsw => ("mul", " nsw"),
                    _ => unreachable!(),
                };
                let eff_flag = if self.opts.ub_attrs { flag } else { "" };
                self.emit(
                    format!("{} = {}{} {} {}, {}", r, base, eff_flag, lt, lv, rv),
                    Some(loc),
                );
            }

            CoreBinOp::Rotl | CoreBinOp::Rotr => {
                let fsh = if op == CoreBinOp::Rotl { "fshl" } else { "fshr" };
                let suf = core_type_intrinsic_suffix(ty);
                let iname = format!("@llvm.{}.{}", fsh, suf);
                self.use_intrinsic(
                    iname.clone(),
                    format!("declare {} {}({}, {}, {})", lt, iname, lt, lt, lt),
                );
                self.emit(
                    format!(
                        "{} = call {} {}({} {}, {} {}, {} {})",
                        r, lt, iname, lt, lv, lt, lv, lt, rv
                    ),
                    Some(loc),
                );
            }

            CoreBinOp::Crc32B | CoreBinOp::Crc32H | CoreBinOp::Crc32W | CoreBinOp::Crc32X => {
                if self.is_arm64 && self.fn_has_guaranteed_feature("arm-crc32") {
                    let op_name = match op {
                        CoreBinOp::Crc32B => "crc32b",
                        CoreBinOp::Crc32H => "crc32h",
                        CoreBinOp::Crc32W => "crc32w",
                        CoreBinOp::Crc32X => "crc32x",
                        _ => unreachable!(),
                    };
                    let iname = format!("@llvm.aarch64.{}", op_name);
                    let word_ty = if op == CoreBinOp::Crc32X { "i64" } else { "i32" };
                    let acc = self.fresh_reg("crc");
                    let word = if op == CoreBinOp::Crc32X {
                        rv
                    } else {
                        let w = self.fresh_reg("word");
                        self.emit(format!("{} = trunc i64 {} to i32", w, rv), Some(loc));
                        w
                    };
                    let sum = self.fresh_reg("sum");
                    self.use_intrinsic(
                        iname.clone(),
                        format!("declare i32 {}(i32, {})", iname, word_ty),
                    );
                    self.emit(format!("{} = trunc i64 {} to i32", acc, lv), Some(loc));
                    self.emit(
                        format!(
                            "{} = call i32 {}(i32 {}, {} {})",
                            sum, iname, acc, word_ty, word
                        ),
                        Some(loc),
                    );
                    self.emit(format!("{} = zext i32 {} to i64", r, sum), Some(loc));
                } else {
                    let width = match op {
                        CoreBinOp::Crc32B => 8,
                        CoreBinOp::Crc32H => 16,
                        CoreBinOp::Crc32W => 32,
                        CoreBinOp::Crc32X => 64,
                        _ => unreachable!(),
                    };
                    self.use_intrinsic("@bedrock.crc32.ieee", CRC32_FALLBACK_LL);
                    self.emit(
                        format!(
                            "{} = call i64 @bedrock.crc32.ieee(i64 {}, i64 {}, i32 {})",
                            r, lv, rv, width
                        ),
                        Some(loc),
                    );
                }
            }

            CoreBinOp::Clmul32 | CoreBinOp::Clmul64 => {
                let wide = if op == CoreBinOp::Clmul64 {
                    r.clone()
                } else {
                    self.fresh_reg("wide")
                };
                if self.is_arm64 && self.fn_has_guaranteed_feature("arm-pmull") {
                    let prod = self.fresh_reg("prod");
                    self.use_intrinsic(
                        "@llvm.aarch64.neon.pmull64",
                        "declare <16 x i8> @llvm.aarch64.neon.pmull64(i64, i64)",
                    );
                    self.emit(
                        format!(
                            "{} = call <16 x i8> @llvm.aarch64.neon.pmull64(i64 {}, i64 {})",
                            prod, lv, rv
                        ),
                        Some(loc),
                    );
                    self.emit(
                        format!("{} = bitcast <16 x i8> {} to <2 x i64>", wide, prod),
                        Some(loc),
                    );
                } else if self.is_x86 && self.fn_has_guaranteed_feature("pclmul") {
                    let x = self.fresh_reg("pclmulx");
                    let y = self.fresh_reg("pclmuly");
                    self.use_intrinsic(
                        "@llvm.x86.pclmulqdq",
                        "declare <2 x i64> @llvm.x86.pclmulqdq(<2 x i64>, <2 x i64>, i8 immarg)",
                    );
                    self.emit(
                        format!("{} = insertelement <2 x i64> poison, i64 {}, i32 0", x, lv),
                        Some(loc),
                    );
                    self.emit(
                        format!("{} = insertelement <2 x i64> poison, i64 {}, i32 0", y, rv),
                        Some(loc),
                    );
                    self.emit(
                        format!(
                            "{} = call <2 x i64> @llvm.x86.pclmulqdq(<2 x i64> {}, <2 x i64> {}, i8 0)",
                            wide, x, y
                        ),
                        Some(loc),
                    );
                } else {
                    self.use_intrinsic("@bedrock.clmul64", CLMUL64_FALLBACK_LL);
                    self.emit(
                        format!(
                            "{} = call <2 x i64> @bedrock.clmul64(i64 {}, i64 {})",
                            wide, lv, rv
                        ),
                        Some(loc),
                    );
                }
                if op == CoreBinOp::Clmul32 {
                    self.emit(
                        format!("{} = extractelement <2 x i64> {}, i32 0", r, wide),
                        Some(loc),
                    );
                }
            }

            CoreBinOp::UMulHi | CoreBinOp::SMulHi => {
                let w: u32 = match ty {
                    CoreType::I8 => 8,
                    CoreType::I16 => 16,
                    CoreType::I32 => 32,
                    _ => 64,
                };
                let wt = format!("i{}", w * 2);
                let ext = if op == CoreBinOp::UMulHi {
                    "zext"
                } else {
                    "sext"
                };
                let xa = self.fresh_reg("mhx");
                let xb = self.fresh_reg("mhy");
                let pr = self.fresh_reg("mhp");
                let hi = self.fresh_reg("mhh");
                self.emit(format!("{} = {} {} {} to {}", xa, ext, lt, lv, wt), Some(loc));
                self.emit(format!("{} = {} {} {} to {}", xb, ext, lt, rv, wt), Some(loc));
                self.emit(format!("{} = mul {} {}, {}", pr, wt, xa, xb), Some(loc));
                self.emit(format!("{} = lshr {} {}, {}", hi, wt, pr, w), Some(loc));
                self.emit(format!("{} = trunc {} {} to {}", r, wt, hi, lt), Some(loc));
            }

            CoreBinOp::Eq
            | CoreBinOp::Ne
            | CoreBinOp::ULt
            | CoreBinOp::ULe
            | CoreBinOp::UGt
            | CoreBinOp::UGe
            | CoreBinOp::SLt
            | CoreBinOp::SLe
            | CoreBinOp::SGt
            | CoreBinOp::SGe => {
                if self.cov_instrument
                    && matches!(
                        ty,
                        CoreType::I8 | CoreType::I16 | CoreType::I32 | CoreType::I64
                    )
                {
                    let local_cmp = self.cov_cmp_counter;
                    self.cov_cmp_counter = self.cov_cmp_counter.wrapping_add(1);
                    let site_id = cov_hash_id(&self.cur_fn.name, local_cmp ^ 0x5A5A_0000);
                    let (l64, r64) = if ty == CoreType::I64 {
                        (lv.clone(), rv.clone())
                    } else {
                        let zl = self.fresh_reg("cov.cl");
                        let zr = self.fresh_reg("cov.cr");
                        self.emit(format!("{} = zext {} {} to i64", zl, lt, lv), Some(loc));
                        self.emit(format!("{} = zext {} {} to i64", zr, lt, rv), Some(loc));
                        (zl, zr)
                    };
                    self.emit_call_inst(
                        format!(
                            "call void @bedrock_cov_cmp(i32 {}, i64 {}, i64 {})",
                            site_id, l64, r64
                        ),
                        loc,
                    );
                }
                self.emit(
                    format!("{} = icmp {} {} {}, {}", r, prefix, lt, lv, rv),
                    Some(loc),
                );
            }

            CoreBinOp::FEq
            | CoreBinOp::FNe
            | CoreBinOp::FLt
            | CoreBinOp::FLe
            | CoreBinOp::FGt
            | CoreBinOp::FGe => {
                let pred = match op {
                    CoreBinOp::FEq => "oeq",
                    CoreBinOp::FNe => "une",
                    CoreBinOp::FLt => "olt",
                    CoreBinOp::FLe => "ole",
                    CoreBinOp::FGt => "ogt",
                    CoreBinOp::FGe => "oge",
                    _ => unreachable!(),
                };
                self.emit(
                    format!("{} = fcmp {} {} {}, {}", r, pred, lt, lv, rv),
                    Some(loc),
                );
            }

            CoreBinOp::UAddSat | CoreBinOp::SAddSat | CoreBinOp::USubSat | CoreBinOp::SSubSat => {
                let base_name = match op {
                    CoreBinOp::UAddSat => "llvm.uadd.sat",
                    CoreBinOp::SAddSat => "llvm.sadd.sat",
                    CoreBinOp::USubSat => "llvm.usub.sat",
                    CoreBinOp::SSubSat => "llvm.ssub.sat",
                    _ => unreachable!(),
                };
                let suf = core_type_intrinsic_suffix(ty);
                let iname = format!("@{}.{}", base_name, suf);
                self.use_intrinsic(
                    iname.clone(),
                    format!("declare {} {}({}, {})", lt, iname, lt, lt),
                );
                self.emit(
                    format!("{} = call {} {}({} {}, {} {})", r, lt, iname, lt, lv, lt, rv),
                    Some(loc),
                );
            }

            CoreBinOp::UMin | CoreBinOp::SMin | CoreBinOp::UMax | CoreBinOp::SMax => {
                let pred = match op {
                    CoreBinOp::UMin => "ult",
                    CoreBinOp::SMin => "slt",
                    CoreBinOp::UMax => "ugt",
                    CoreBinOp::SMax => "sgt",
                    _ => unreachable!(),
                };
                let cmp_r = self.fresh_reg("mm");
                let mty = match ty.vec_info() {
                    Some((_, lanes)) => format!("<{} x i1>", lanes),
                    None => "i1".to_string(),
                };
                self.emit(
                    format!("{} = icmp {} {} {}, {}", cmp_r, pred, lt, lv, rv),
                    Some(loc),
                );
                self.emit(
                    format!(
                        "{} = select {} {}, {} {}, {} {}",
                        r, mty, cmp_r, lt, lv, lt, rv
                    ),
                    Some(loc),
                );
            }
        }

        Ok(vec![r])
    }

    fn emit_unop(
        &mut self,
        op: CoreUnOp,
        from_ty: CoreType,
        to_ty: CoreType,
        arg: &CoreExpr,
        loc: &Loc,
    ) -> Result<Vec<String>, String> {
        let Some(av) = self.emit_scalar(arg)? else {
            return Ok(Vec::new());
        };

        let prefix = match op {
            CoreUnOp::Zext => "zext",
            CoreUnOp::Sext => "sext",
            CoreUnOp::Trunc => "trunc",
            CoreUnOp::FNeg => "fneg",
            CoreUnOp::SiToFp => "sitofp",
            CoreUnOp::UiToFp => "uitofp",
            CoreUnOp::FpToSi => "fptosi",
            CoreUnOp::FpToUi => "fptoui",
            CoreUnOp::BitcastF64I64 | CoreUnOp::BitcastI64F64 | CoreUnOp::Bitcast => "bitcast",
            CoreUnOp::PtrToInt => "ptrtoint",
            CoreUnOp::IntToPtr => "inttoptr",
            CoreUnOp::Ctz | CoreUnOp::CtzNz => "ctz",
            CoreUnOp::Clz | CoreUnOp::ClzNz => "clz",
            CoreUnOp::Popcnt => "popcnt",
            CoreUnOp::Bswap => "bswap",
            CoreUnOp::ExpectTrue | CoreUnOp::ExpectFalse => "expect",
            CoreUnOp::VSplat => "vsplat",
            CoreUnOp::VMovemask => "vmovemask",
            CoreUnOp::VAny => "vany",
            CoreUnOp::VAll => "vall",
            CoreUnOp::VMaskCount => "vmask",
            CoreUnOp::VReduceAdd => "vreduce",
        };
        let r = self.fresh_reg(prefix);
        let flt = from_ty.llvm_name();
        let tlt = to_ty.llvm_name();

        match op {
            CoreUnOp::Zext
            | CoreUnOp::Sext
            | CoreUnOp::Trunc
            | CoreUnOp::SiToFp
            | CoreUnOp::UiToFp
            | CoreUnOp::FpToSi
            | CoreUnOp::FpToUi
            | CoreUnOp::PtrToInt
            | CoreUnOp::IntToPtr
            | CoreUnOp::Bitcast => {
                self.emit(
                    format!("{} = {} {} {} to {}", r, prefix, flt, av, tlt),
                    Some(loc),
                );
            }

            CoreUnOp::FNeg => {
                self.emit(format!("{} = fneg {} {}", r, flt, av), Some(loc));
            }

            CoreUnOp::BitcastF64I64 => {
                self.emit(format!("{} = bitcast double {} to i64", r, av), Some(loc));
            }

            CoreUnOp::BitcastI64F64 => {
                self.emit(format!("{} = bitcast i64 {} to double", r, av), Some(loc));
            }

            CoreUnOp::Ctz | CoreUnOp::Clz | CoreUnOp::CtzNz | CoreUnOp::ClzNz => {
                let is_ctz = matches!(op, CoreUnOp::Ctz | CoreUnOp::CtzNz);
                let is_nz = self.opts.ub_attrs && matches!(op, CoreUnOp::CtzNz | CoreUnOp::ClzNz);
                let is_nibble_ctz = is_ctz && self.is_arm64 && self.is_nibble_arg(arg);
                let suf = core_type_intrinsic_suffix(from_ty);
                let iname = format!("@llvm.{}.{}", if is_ctz { "cttz" } else { "ctlz" }, suf);
                self.use_intrinsic(
                    iname.clone(),
                    format!("declare {} {}({}, i1)", flt, iname, flt),
                );
                if is_nibble_ctz {
                    let raw = self.fresh_reg("nctz");
                    self.emit(
                        format!(
                            "{} = call {} {}({} {}, i1 {})",
                            raw,
                            flt,
                            iname,
                            flt,
                            av,
                            if is_nz { "true" } else { "false" }
                        ),
                        Some(loc),
                    );
                    if is_nz {
                        self.emit(format!("{} = lshr exact {} {}, 2", r, flt, raw), Some(loc));
                    } else {
                        let isz = self.fresh_reg("nctzz");
                        let shr = self.fresh_reg("nctzs");
                        self.emit(format!("{} = icmp eq {} {}, 0", isz, flt, av), Some(loc));
                        self.emit(format!("{} = lshr {} {}, 2", shr, flt, raw), Some(loc));
                        self.emit(
                            format!("{} = select i1 {}, {} 64, {} {}", r, isz, flt, flt, shr),
                            Some(loc),
                        );
                    }
                } else {
                    self.emit(
                        format!(
                            "{} = call {} {}({} {}, i1 {})",
                            r,
                            flt,
                            iname,
                            flt,
                            av,
                            if is_nz { "true" } else { "false" }
                        ),
                        Some(loc),
                    );
                }
            }

            CoreUnOp::Popcnt => {
                let suf = core_type_intrinsic_suffix(from_ty);
                let iname = format!("@llvm.ctpop.{}", suf);
                self.use_intrinsic(iname.clone(), format!("declare {} {}({})", flt, iname, flt));
                self.emit(
                    format!("{} = call {} {}({} {})", r, flt, iname, flt, av),
                    Some(loc),
                );
            }

            CoreUnOp::Bswap => {
                let suf = core_type_intrinsic_suffix(from_ty);
                let iname = format!("@llvm.bswap.{}", suf);
                self.use_intrinsic(iname.clone(), format!("declare {} {}({})", flt, iname, flt));
                self.emit(
                    format!("{} = call {} {}({} {})", r, flt, iname, flt, av),
                    Some(loc),
                );
            }

            CoreUnOp::ExpectTrue | CoreUnOp::ExpectFalse => {
                self.use_intrinsic(
                    "@llvm.expect.i1",
                    "declare i1 @llvm.expect.i1(i1, i1)",
                );
                self.emit(
                    format!(
                        "{} = call i1 @llvm.expect.i1(i1 {}, i1 {})",
                        r,
                        av,
                        if op == CoreUnOp::ExpectTrue {
                            "true"
                        } else {
                            "false"
                        }
                    ),
                    Some(loc),
                );
            }

            CoreUnOp::VSplat => {
                if matches!(arg, CoreExpr::Atom(CoreAtom::Int(0, _))) {
                    return Ok(vec!["zeroinitializer".to_string()]);
                }
                let (_, lanes) = to_ty.vec_info().ok_or_else(|| {
                    format!(
                        "llvm-emit: vsplat target {:?} is not a vector in `{}`",
                        to_ty, self.cur_fn.name
                    )
                })?;
                let ins = self.fresh_reg("splat");
                self.emit(
                    format!(
                        "{} = insertelement {} poison, {} {}, i32 0",
                        ins, tlt, flt, av
                    ),
                    Some(loc),
                );
                self.emit(
                    format!(
                        "{} = shufflevector {} {}, {} poison, <{} x i32> zeroinitializer",
                        r, tlt, ins, tlt, lanes
                    ),
                    Some(loc),
                );
            }

            CoreUnOp::VMovemask => {
                let (_, lanes) = from_ty.vec_info().ok_or_else(|| {
                    format!(
                        "llvm-emit: vmovemask source {:?} is not a vector in `{}`",
                        from_ty, self.cur_fn.name
                    )
                })?;
                if self.is_arm64 && lanes == 16 {
                    // ARM64 NEON: `bitcast <16 x i1> to i16` lowers to `umaxv` + branch + `zip1`/`ext`/`addv`.
                    // Instead emit branchless weighted `and` + 3x `addp.16b` -> 16-bit bitmask.
                    let iname = "@llvm.aarch64.neon.addp.v16i8";
                    self.use_intrinsic(
                        iname.to_string(),
                        format!("declare <16 x i8> {}(<16 x i8>, <16 x i8>)", iname),
                    );
                    let ms = self.fresh_reg("mms");
                    let ma = self.fresh_reg("mma");
                    let p0 = self.fresh_reg("mmp0");
                    let p1 = self.fresh_reg("mmp1");
                    let p2 = self.fresh_reg("mmp2");
                    let v16 = self.fresh_reg("mmv");
                    let e16 = self.fresh_reg("mme");
                    self.emit(format!("{} = sext <16 x i1> {} to <16 x i8>", ms, av), Some(loc));
                    self.emit(
                        format!(
                            "{} = and <16 x i8> {}, <i8 1, i8 2, i8 4, i8 8, i8 16, i8 32, i8 64, i8 -128, i8 1, i8 2, i8 4, i8 8, i8 16, i8 32, i8 64, i8 -128>",
                            ma, ms
                        ),
                        Some(loc),
                    );
                    self.emit(
                        format!("{} = call <16 x i8> {}(<16 x i8> {}, <16 x i8> zeroinitializer)", p0, iname, ma),
                        Some(loc),
                    );
                    self.emit(
                        format!("{} = call <16 x i8> {}(<16 x i8> {}, <16 x i8> {})", p1, iname, p0, p0),
                        Some(loc),
                    );
                    self.emit(
                        format!("{} = call <16 x i8> {}(<16 x i8> {}, <16 x i8> {})", p2, iname, p1, p1),
                        Some(loc),
                    );
                    self.emit(format!("{} = bitcast <16 x i8> {} to <8 x i16>", v16, p2), Some(loc));
                    self.emit(format!("{} = extractelement <8 x i16> {}, i32 0", e16, v16), Some(loc));
                    self.emit(format!("{} = zext i16 {} to i64", r, e16), Some(loc));
                } else {
                    let bty = format!("i{}", lanes);
                    let bits = self.fresh_reg("mmask");
                    self.emit(format!("{} = bitcast {} {} to {}", bits, flt, av, bty), Some(loc));
                    self.emit(format!("{} = zext {} {} to i64", r, bty, bits), Some(loc));
                }
            }

            CoreUnOp::VAny | CoreUnOp::VAll => {
                let (_, lanes) = from_ty.vec_info().unwrap_or((CoreType::I1, 0));
                if self.is_arm64 && lanes == 16 {
                    // ARM64 NEON: `sext <16 x i1> -> <16 x i8>`, `lshr <8 x i16> 4`, `trunc <8 x i8>`,
                    // `bitcast i64` lowers to `shrn.8b` + `fmov` (no `umaxv`/`uminv` horizontal stall).
                    let ms = self.fresh_reg("nibs");
                    let mw = self.fresh_reg("nibw");
                    let sh = self.fresh_reg("nibsh");
                    let tr = self.fresh_reg("nibtr");
                    let nib = self.fresh_reg("nib");
                    self.emit(format!("{} = sext <16 x i1> {} to <16 x i8>", ms, av), Some(loc));
                    self.emit(format!("{} = bitcast <16 x i8> {} to <8 x i16>", mw, ms), Some(loc));
                    self.emit(
                        format!(
                            "{} = lshr <8 x i16> {}, <i16 4, i16 4, i16 4, i16 4, i16 4, i16 4, i16 4, i16 4>",
                            sh, mw
                        ),
                        Some(loc),
                    );
                    self.emit(format!("{} = trunc <8 x i16> {} to <8 x i8>", tr, sh), Some(loc));
                    self.emit(format!("{} = bitcast <8 x i8> {} to i64", nib, tr), Some(loc));
                    if op == CoreUnOp::VAny {
                        self.emit(format!("{} = icmp ne i64 {}, 0", r, nib), Some(loc));
                    } else {
                        self.emit(format!("{} = icmp eq i64 {}, -1", r, nib), Some(loc));
                    }
                } else {
                    let red = if op == CoreUnOp::VAny { "or" } else { "and" };
                    let suf = core_type_intrinsic_suffix(from_ty);
                    let iname = format!("@llvm.vector.reduce.{}.{}", red, suf);
                    self.use_intrinsic(iname.clone(), format!("declare i1 {}({})", iname, flt));
                    self.emit(format!("{} = call i1 {}({} {})", r, iname, flt, av), Some(loc));
                }
            }

            CoreUnOp::VMaskCount => {
                let (_, lanes) = from_ty.vec_info().ok_or_else(|| {
                    format!(
                        "llvm-emit: vmask-count source {:?} is not a vector in `{}`",
                        from_ty, self.cur_fn.name
                    )
                })?;
                let zty = format!("<{} x i8>", lanes);
                let iname = format!("@llvm.vector.reduce.add.v{}i8", lanes);
                self.use_intrinsic(iname.clone(), format!("declare i8 {}({})", iname, zty));
                let zv = self.fresh_reg("mcz");
                let sum8 = self.fresh_reg("mcs");
                self.emit(format!("{} = zext {} {} to {}", zv, flt, av, zty), Some(loc));
                self.emit(
                    format!("{} = call i8 {}({} {})", sum8, iname, zty, zv),
                    Some(loc),
                );
                self.emit(format!("{} = zext i8 {} to i64", r, sum8), Some(loc));
            }

            CoreUnOp::VReduceAdd => {
                let suf = core_type_intrinsic_suffix(from_ty);
                let iname = format!("@llvm.vector.reduce.add.{}", suf);
                self.use_intrinsic(iname.clone(), format!("declare {} {}({})", tlt, iname, flt));
                self.emit(
                    format!("{} = call {} {}({} {})", r, tlt, iname, flt, av),
                    Some(loc),
                );
            }
        }

        Ok(vec![r])
    }
}

fn target_uses_c_small_int_ext(tgt: &BuildTarget) -> bool {
    // SysV x86_64, Darwin ARM64 (Apple AAPCS64), and wasm32 C ABIs require
    // `zeroext`/`signext` on sub-32-bit integer params & returns; non-Apple
    // AArch64 (Linux ELF AAPCS64) leaves upper register bits unspecified.
    !(tgt.is_arm64() && !tgt.triple.contains("apple"))
}

fn c_ext_ret_prefix(ext: Option<CExtAttr>) -> &'static str {
    match ext {
        Some(CExtAttr::ZeroExt) => "zeroext ",
        Some(CExtAttr::SignExt) => "signext ",
        None => "",
    }
}

fn c_ext_param_suffix(ext: Option<CExtAttr>) -> &'static str {
    match ext {
        Some(CExtAttr::ZeroExt) => " zeroext",
        Some(CExtAttr::SignExt) => " signext",
        None => "",
    }
}

fn format_param_attrs(
    f: &CoreFn,
    idx: usize,
    pname: &str,
    pty: CoreType,
    ub_attrs: bool,
    use_c_ext: bool,
    is_c_abi: bool,
) -> String {
    let mut attrs: Vec<String> = Vec::new();
    if is_c_abi && use_c_ext {
        match f.attrs.c_param_ext.get(&idx).copied() {
            Some(CExtAttr::ZeroExt) => attrs.push("zeroext".to_string()),
            Some(CExtAttr::SignExt) => attrs.push("signext".to_string()),
            None => {}
        }
    }
    if ub_attrs {
        if pty == CoreType::Ptr {
            if f.attrs.noalias.contains(pname) {
                attrs.push("noalias".to_string());
            }
            if f.attrs.readonly.contains(pname) {
                attrs.push("readonly".to_string());
            }
            if f.attrs.writeonly.contains(pname) {
                attrs.push("writeonly".to_string());
            }
            if f.attrs.nocapture.contains(pname) {
                attrs.push("nocapture".to_string());
            }
            if let Some(&(sz, opt_align)) = f.attrs.param_deref.get(pname) {
                attrs.push("nonnull".to_string());
                if let Some(al) = opt_align {
                    attrs.push(format!("align {}", al));
                }
                attrs.push(format!("dereferenceable({})", sz));
            }
        }
        if !is_c_abi {
            attrs.push("noundef".to_string());
        }
    }
    if attrs.is_empty() {
        String::new()
    } else {
        format!(" {}", attrs.join(" "))
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_single_fn(
    prog: &CoreProg,
    tables: &ProgramNameTables<'_>,
    unit: &UnitResources,
    tgt: &BuildTarget,
    opts: &LlvmEmitOptions,
    baseline_features: &[String],
    f: &CoreFn,
    fn_di_scope: Option<usize>,
    raw_linkage: &str,
    inline_hint: bool,
) -> Result<FnEmitResult, String> {
    let is_x86 = tgt.is_x86();
    let is_arm64 = tgt.is_arm64();
    let is_wasm = tgt.wasm || tgt.triple.starts_with("wasm");

    let ret_tys = normalize_res_tys(&f.ret_types);
    let multi_ret = ret_tys.len() >= 2;
    let agg_ret_ty = llvm_ret_ty(&ret_tys);

    let use_c_ext = target_uses_c_small_int_ext(tgt);
    let is_c_abi = tables.c_abi_fns.contains(f.name.as_str());
    let mut param_sig_strs: Vec<String> = Vec::with_capacity(f.params.len());
    let mut init_env: HashMap<String, String> = HashMap::with_capacity(f.params.len() * 2 + 8);
    for (idx, (pname, pty)) in f.params.iter().enumerate() {
        let preg = format!("%p.{}.{}", sanitize_ident(pname), idx);
        let pattrs = format_param_attrs(f, idx, pname, *pty, opts.ub_attrs, use_c_ext, is_c_abi);
        param_sig_strs.push(format!("{}{} {}", pty.llvm_name(), pattrs, preg));
        init_env.insert(pname.clone(), preg);
    }

    let (nibble_vars, nibble_masked_vars, nibble_sub1_of) = if is_arm64 {
        compute_arm64_nibble_vars(f)
    } else {
        (HashSet::new(), HashSet::new(), HashMap::new())
    };

    let cov_instrument = opts.coverage_guided && should_instrument_core_fn(f);

    let mut emitter = FnEmitter {
        prog,
        tables,
        unit,
        tgt,
        opts,
        is_x86,
        is_arm64,
        is_wasm,
        baseline_features,
        cur_fn: f,
        fn_di_scope,
        ret_tys: ret_tys.clone(),
        multi_ret,
        reg_counter: 0,
        bb_counter: 0,
        blocks: vec![BasicBlock::new("entry".to_string())],
        cur_bb: 0,
        entry_allocas: Vec::new(),
        env: init_env,
        loop_stack: Vec::new(),
        loop_tail: None,
        leading_switch: None,
        active_slots: Vec::new(),
        ret_sites: Vec::new(),
        used_trap: false,
        used_memcpy: false,
        used_intrinsics: BTreeMap::new(),
        cov_instrument,
        cov_bb_counter: 0,
        cov_cmp_counter: 0,
        nibble_vars,
        nibble_masked_vars,
        nibble_sub1_of,
    };

    // Emit function entry coverage edge (if enabled for this function).
    emitter.emit_cov_edge(&f.loc);

    // Emit function body and handle implicit tail return.
    let tail_vals = emitter.emit_expr(&f.body)?;
    if !emitter.cur_terminated() {
        emitter.emit_return_vals(tail_vals, &f.loc)?;
    }

    // Emit single `%exit` block with SCALAR phis + `insertvalue` from `poison`
    // for multi-value return functions (no aggregate phis!).
    if multi_ret {
        emitter.start_bb("exit".to_string());
        let sites = std::mem::take(&mut emitter.ret_sites);
        if sites.is_empty() {
            emitter.emit_term("unreachable".to_string(), Some(&f.loc));
        } else if sites.len() == 1 {
            let vals = &sites[0].1;
            let mut agg = "poison".to_string();
            for (idx, (rt, v)) in ret_tys.iter().zip(vals.iter()).enumerate() {
                let next = emitter.fresh_reg("agg");
                emitter.emit(
                    format!(
                        "{} = insertvalue {} {}, {} {}, {}",
                        next,
                        agg_ret_ty,
                        agg,
                        rt.llvm_name(),
                        v,
                        idx
                    ),
                    Some(&f.loc),
                );
                agg = next;
            }
            emitter.emit_term(format!("ret {} {}", agg_ret_ty, agg), Some(&f.loc));
        } else {
            let mut scalar_rets = Vec::with_capacity(ret_tys.len());
            for (idx, rt) in ret_tys.iter().enumerate() {
                let r = emitter.fresh_reg("ret");
                let mut incoming = String::new();
                for (si, (pred_lbl, vals)) in sites.iter().enumerate() {
                    if si > 0 {
                        incoming.push_str(", ");
                    }
                    let _ = write!(incoming, "[ {}, %{} ]", vals[idx], pred_lbl);
                }
                emitter.emit(
                    format!("{} = phi {} {}", r, rt.llvm_name(), incoming),
                    Some(&f.loc),
                );
                scalar_rets.push(r);
            }
            let mut agg = "poison".to_string();
            for (idx, (rt, v)) in ret_tys.iter().zip(scalar_rets.iter()).enumerate() {
                let next = emitter.fresh_reg("agg");
                emitter.emit(
                    format!(
                        "{} = insertvalue {} {}, {} {}, {}",
                        next,
                        agg_ret_ty,
                        agg,
                        rt.llvm_name(),
                        v,
                        idx
                    ),
                    Some(&f.loc),
                );
                agg = next;
            }
            emitter.emit_term(format!("ret {} {}", agg_ret_ty, agg), Some(&f.loc));
        }
    }

    // Format function header (`define` attributes MUST precede `!dbg !N`!).
    let linkage = if raw_linkage == "hidden " && !is_wasm {
        "dso_local hidden "
    } else {
        raw_linkage
    };
    let cc_prefix = tables.fn_cc_prefix(f, tgt);
    // Multi-value returns (aborting functions) carry `poison` in the unused value
    // slot on the abort path, so `noundef` applies only to single-value returns.
    let ret_attr_prefix = if is_c_abi {
        if use_c_ext && ret_tys.len() == 1 {
            c_ext_ret_prefix(f.attrs.c_ret_ext)
        } else {
            ""
        }
    } else if opts.ub_attrs && ret_tys.len() == 1 {
        "noundef "
    } else {
        ""
    };

    let mut fn_attrs: Vec<String> = Vec::with_capacity(8);
    fn_attrs.push("nounwind".to_string());
    if opts.ub_attrs {
        fn_attrs.push("mustprogress".to_string());
        if !emitter.cov_instrument {
            if let Some(mem) = f.attrs.memory {
                fn_attrs.push(memory_attr_to_llvm(mem).to_string());
            }
        }
    }
    if is_wasm {
        fn_attrs.push("\"no-builtins\"".to_string());
    }
    match f.attrs.inline {
        Some(InlineAttr::Always) => fn_attrs.push("alwaysinline".to_string()),
        Some(InlineAttr::Never) => fn_attrs.push("noinline".to_string()),
        None => {
            if inline_hint && !f.attrs.cold {
                fn_attrs.push("inlinehint".to_string());
            }
        }
    }
    if f.attrs.cold {
        fn_attrs.push("cold".to_string());
    }
    if opts.frame_pointers {
        fn_attrs.push("\"frame-pointer\"=\"all\"".to_string());
    }
    if !is_wasm {
        let mut combined_feats: Vec<String> =
            Vec::with_capacity(baseline_features.len() + f.attrs.target_features.len());
        combined_feats.extend(baseline_features.iter().cloned());
        combined_feats.extend(f.attrs.target_features.iter().cloned());
        if !combined_feats.is_empty() {
            let tf = cpu_features_to_llvm_string_for_target(&combined_feats, is_x86, is_arm64);
            if !tf.is_empty() {
                fn_attrs.push(format!("\"target-features\"=\"{}\"", tf));
            }
        }
    }
    if let Some(ref san) = opts.sanitize {
        match san.as_str() {
            "address" | "address-undefined" | "fuzzer" => {
                fn_attrs.push("sanitize_address".to_string())
            }
            "thread" => fn_attrs.push("sanitize_thread".to_string()),
            _ => {}
        }
    }

    let llvm_name = &tables.fn_llvm_names[f.name.as_str()];
    let dbg_fn_tag = match fn_di_scope {
        Some(id) => format!(" !dbg !{}", id),
        None => String::new(),
    };

    let est_cap = emitter
        .blocks
        .iter()
        .map(|b| (b.phis.len() + b.insts.len()) * 48 + 32)
        .sum::<usize>()
        + emitter.entry_allocas.len() * 48
        + 256;
    let mut out = String::with_capacity(est_cap);

    let _ = writeln!(
        out,
        "define {}{}{}{} {}({}) {}{} {{",
        linkage,
        cc_prefix,
        ret_attr_prefix,
        agg_ret_ty,
        llvm_global_ref(llvm_name),
        param_sig_strs.join(", "),
        fn_attrs.join(" "),
        dbg_fn_tag
    );

    for (bi, bb) in emitter.blocks.iter().enumerate() {
        let _ = writeln!(out, "{}:", bb.label);
        if bi == 0 {
            for al in &emitter.entry_allocas {
                out.push_str(al);
                out.push('\n');
            }
        }
        for phi in &bb.phis {
            out.push_str(phi);
            out.push('\n');
        }
        for inst in &bb.insts {
            out.push_str(inst);
            out.push('\n');
        }
    }
    out.push_str("}\n");

    Ok(FnEmitResult {
        ir: out,
        used_trap: emitter.used_trap,
        used_memcpy: emitter.used_memcpy,
        used_intrinsics: emitter.used_intrinsics,
    })
}

// ============================================================================
// Runtime & Cross-CGU External Declarations
// ============================================================================

fn is_rt_nounwind(name: &str) -> bool {
    matches!(
        name,
        "bedrock_alloc"
            | "bedrock_try_alloc"
            | "bedrock_alloc_uninit"
            | "bedrock_alloc_zeroed"
            | "bedrock_realloc"
            | "bedrock_free"
            | "bedrock_arena_create"
            | "bedrock_arena_alloc"
            | "bedrock_arena_alloc_uninit"
            | "bedrock_arena_destroy"
            | "bedrock_shared_alloc"
            | "bedrock_epoch_enter"
            | "bedrock_epoch_exit"
            | "bedrock_epoch_retire"
            | "bedrock_epoch_stats"
            | "bedrock_epoch_reclaim"
            | "bedrock_suspend_yield"
            | "bedrock_fiber_park"
            | "bedrock_cpu_features"
            | "bedrock_actor_init"
            | "bedrock_actor_msg_new"
            | "bedrock_actor_post"
            | "bedrock_actor_enter"
            | "bedrock_actor_exit"
            | "bedrock_dst_state"
            | "bedrock_dst_maximize"
            | "bedrock_dst_minimize"
            | "bedrock_dst_assert"
            | "bedrock_dst_expect"
            | "bedrock_dst_event"
            | "bedrock_dst_swarm_mask"
    )
}

fn is_rt_alloc(name: &str) -> bool {
    matches!(
        name,
        "bedrock_alloc"
            | "bedrock_alloc_uninit"
            | "bedrock_alloc_zeroed"
            | "bedrock_realloc"
            | "bedrock_arena_alloc"
            | "bedrock_arena_alloc_uninit"
            | "bedrock_arena_create"
            | "bedrock_shared_alloc"
    )
}

fn rt_allocsize_arg(name: &str) -> Option<usize> {
    match name {
        "bedrock_alloc" | "bedrock_alloc_uninit" | "bedrock_alloc_zeroed" => Some(0),
        "bedrock_arena_alloc" | "bedrock_arena_alloc_uninit" => Some(1),
        "bedrock_realloc" => Some(2),
        _ => None,
    }
}

fn format_import_decl(
    im: &CoreImport,
    tables: &ProgramNameTables<'_>,
    ub_attrs: bool,
    use_c_ext: bool,
) -> String {
    let iname = im.name.as_str();
    let ptys: Vec<String> = im
        .params
        .iter()
        .enumerate()
        .map(|(i, (_, t))| {
            let ext_s = if use_c_ext {
                c_ext_param_suffix(im.c_param_ext.get(&i).copied())
            } else {
                ""
            };
            format!("{}{}", t.llvm_name(), ext_s)
        })
        .collect();
    let alloc = is_rt_alloc(iname) || im.attrs.alloc;
    let pure = im.attrs.pure;
    let readonly = im.attrs.readonly;
    let nounwind = is_rt_nounwind(iname) || im.attrs.nounwind || alloc || pure || readonly;

    let ret_prefix = if ub_attrs && im.ret_type == CoreType::Ptr {
        if alloc {
            "noalias nonnull "
        } else if iname == "bedrock_try_alloc" {
            "noalias "
        } else {
            ""
        }
    } else if use_c_ext {
        c_ext_ret_prefix(im.c_ret_ext)
    } else {
        ""
    };
    let allocsize_idx = if ub_attrs {
        rt_allocsize_arg(iname).filter(|&i| i < im.params.len())
    } else {
        None
    };

    let mut imp_attrs: Vec<String> = Vec::new();
    if nounwind {
        imp_attrs.push("nounwind".to_string());
    }
    if ub_attrs && (pure || iname == "bedrock_cpu_features") {
        imp_attrs.push("willreturn".to_string());
    }
    if let Some(idx) = allocsize_idx {
        imp_attrs.push(format!("allocsize({})", idx));
    }
    if ub_attrs && pure {
        imp_attrs.push("memory(none)".to_string());
    } else if ub_attrs && readonly {
        imp_attrs.push("memory(read)".to_string());
    }

    let fn_attrs = if imp_attrs.is_empty() {
        String::new()
    } else {
        format!(" {}", imp_attrs.join(" "))
    };
    let gref = llvm_global_ref(&tables.fn_llvm_names[iname]);
    format!(
        "declare {}{} {}({}){}",
        ret_prefix,
        im.ret_type.llvm_name(),
        gref,
        ptys.join(", "),
        fn_attrs
    )
}

fn format_extern_fn_decl(
    ef: &CoreFn,
    tables: &ProgramNameTables<'_>,
    tgt: &BuildTarget,
    is_wasm: bool,
    ub_attrs: bool,
    use_c_ext: bool,
    coverage_guided: bool,
) -> String {
    let is_c_abi = tables.c_abi_fns.contains(ef.name.as_str());
    let mut ptys: Vec<String> = Vec::with_capacity(ef.params.len());
    for (idx, (pn, pt)) in ef.params.iter().enumerate() {
        let pattrs = format_param_attrs(ef, idx, pn, *pt, ub_attrs, use_c_ext, is_c_abi);
        ptys.push(format!("{}{}", pt.llvm_name(), pattrs));
    }
    let norm_ret = normalize_res_tys(&ef.ret_types);
    let ret_prefix = if is_c_abi {
        if use_c_ext && norm_ret.len() == 1 {
            c_ext_ret_prefix(ef.attrs.c_ret_ext)
        } else {
            ""
        }
    } else if ub_attrs && norm_ret.len() == 1 {
        "noundef "
    } else {
        ""
    };
    let ef_vis = if !ef.export && !is_wasm {
        "dso_local hidden "
    } else {
        ""
    };
    let ef_cc = tables.fn_cc_prefix(ef, tgt);
    let ef_fn_attrs = if ub_attrs && !(coverage_guided && should_instrument_core_fn(ef)) {
        match ef.attrs.memory {
            Some(mem) => format!("nounwind {}", memory_attr_to_llvm(mem)),
            None => "nounwind".to_string(),
        }
    } else {
        "nounwind".to_string()
    };
    let gref = llvm_global_ref(&tables.fn_llvm_names[ef.name.as_str()]);
    format!(
        "declare {}{}{}{} {}({}) {}",
        ef_vis,
        ef_cc,
        ret_prefix,
        llvm_ret_ty(&norm_ret),
        gref,
        ptys.join(", "),
        ef_fn_attrs
    )
}

// ============================================================================
// Single Compilation Unit (CGU) Assembly
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn emit_llvm_unit(
    prog: &CoreProg,
    tables: &ProgramNameTables<'_>,
    tgt: &BuildTarget,
    opts: &LlvmEmitOptions,
    unit_id: &str,
    unit_fns: &[usize],
    inline_ext_set: &HashSet<usize>,
    sole_caller_hint: &HashSet<usize>,
    cross_cgu_fns: &HashSet<usize>,
    extern_fn_decls: &[usize],
    extern_imp_decls: &[usize],
    monolithic: bool,
    cgu_idx: Option<usize>,
    shared_storage: Option<&HashMap<StorageKey, SharedStorageEntry>>,
) -> Result<String, String> {
    let is_wasm = tgt.wasm || tgt.triple.starts_with("wasm");

    // Preserve guaranteed target features from `opts.static_cpu_features` through ThinLTO.
    let baseline_features: Vec<String> = match opts.static_cpu_features {
        Some(mask) => CPU_FEATURE_TABLE
            .iter()
            .filter(|row| tgt.feature_supported(row.name) && ((mask >> row.id) & 1) != 0)
            .map(|row| row.name.to_string())
            .collect(),
        None => Vec::new(),
    };

    // Pre-intern all tables, storage globals, `!range` metadata, and DWARF metadata
    // deterministically so per-function emission is completely read-only.
    let mut unit_res = UnitResources::build(
        prog,
        tables,
        unit_fns,
        tgt,
        opts,
        cgu_idx,
        shared_storage,
        is_wasm,
    )?;

    let linkage_for = |fi: usize| -> &'static str {
        let f = &prog.fns[fi];
        if monolithic {
            if f.export { "" } else { "internal " }
        } else if inline_ext_set.contains(&fi) {
            "available_externally "
        } else if f.export {
            ""
        } else if cross_cgu_fns.contains(&fi) {
            "hidden "
        } else {
            "internal "
        }
    };

    // Emit functions — parallelize across threads when emitting a large monolithic unit!
    let has_threads = !cfg!(target_family = "wasm");
    let fn_results: Vec<FnEmitResult> = if has_threads && monolithic && unit_fns.len() >= 32 {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .min(12)
            .min(unit_fns.len())
            .max(1);
        let chunk_sz = (unit_fns.len() + threads - 1) / threads;
        let unit_ref = &unit_res;
        let baseline_ref = &baseline_features;
        let indexed: Vec<(usize, usize)> = unit_fns.iter().copied().enumerate().collect();
        let mut chunk_outs: Vec<Result<Vec<FnEmitResult>, String>> = Vec::with_capacity(threads);

        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for chunk in indexed.chunks(chunk_sz) {
                let h = std::thread::Builder::new()
                    .name("bedrock-llvm-fn".into())
                    .stack_size(16 * 1024 * 1024)
                    .spawn_scoped(s, move || -> Result<Vec<FnEmitResult>, String> {
                        let mut local = Vec::with_capacity(chunk.len());
                        for &(pos, fi) in chunk {
                            let f = &prog.fns[fi];
                            let lk = if f.export { "" } else { "internal " };
                            local.push(emit_single_fn(
                                prog,
                                tables,
                                unit_ref,
                                tgt,
                                opts,
                                baseline_ref,
                                f,
                                unit_ref.fn_di_scopes[pos],
                                lk,
                                false,
                            )?);
                        }
                        Ok(local)
                    })
                    .expect("failed to spawn LLVM fn emitter thread");
                handles.push(h);
            }
            for h in handles {
                chunk_outs.push(
                    h.join()
                        .map_err(|_| "LLVM fn emitter thread panicked".to_string())
                        .and_then(|r| r),
                );
            }
        });

        let mut all = Vec::with_capacity(unit_fns.len());
        for r in chunk_outs {
            all.extend(r?);
        }
        all
    } else {
        let mut all = Vec::with_capacity(unit_fns.len());
        for (pos, &fi) in unit_fns.iter().enumerate() {
            let f = &prog.fns[fi];
            let lk = linkage_for(fi);
            let hint = !monolithic
                && inline_ext_set.contains(&fi)
                && sole_caller_hint.contains(&fi);
            all.push(emit_single_fn(
                prog,
                tables,
                &unit_res,
                tgt,
                opts,
                &baseline_features,
                f,
                unit_res.fn_di_scopes[pos],
                lk,
                hint,
            )?);
        }
        all
    };

    // Merge intrinsic/helper usage deterministically across all functions in this CGU.
    let mut used_trap = false;
    let mut used_memcpy = false;
    let mut used_intrinsics: BTreeMap<String, String> = BTreeMap::new();
    let mut est_body_bytes = 0usize;
    for fr in &fn_results {
        used_trap |= fr.used_trap;
        used_memcpy |= fr.used_memcpy;
        est_body_bytes += fr.ir.len() + 1;
        for (k, v) in &fr.used_intrinsics {
            used_intrinsics.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }

    // Avoid duplicating `@memcmp` if the program already explicitly declared it as an import.
    let imp_names_declared: HashSet<&str> = extern_imp_decls
        .iter()
        .map(|&idx| prog.imports[idx].name.as_str())
        .collect();
    if imp_names_declared.contains("memcmp") {
        used_intrinsics.remove("@memcmp");
    }

    let mut ir = String::with_capacity(est_body_bytes + 1024);

    // Deterministic `source_filename` for PGO profile matching across builds.
    let _ = writeln!(ir, "source_filename = \"bedrock_cgu_{}\"", escape_md_str(unit_id));
    if !tgt.datalayout.is_empty() {
        let _ = writeln!(ir, "target datalayout = \"{}\"", escape_md_str(&tgt.datalayout));
    }
    if !tgt.triple.is_empty() {
        let _ = writeln!(ir, "target triple = \"{}\"", escape_md_str(&tgt.triple));
    }
    ir.push('\n');

    // Constant tables and global/TLS storage definitions.
    for def in &unit_res.global_defs {
        ir.push_str(def);
        ir.push('\n');
    }

    // External C import declarations.
    let use_c_ext = target_uses_c_small_int_ext(tgt);
    for &imp_idx in extern_imp_decls {
        let decl = format_import_decl(&prog.imports[imp_idx], tables, opts.ub_attrs, use_c_ext);
        ir.push_str(&decl);
        ir.push('\n');
    }

    // Cross-CGU internal Bedrock function declarations.
    for &ef_idx in extern_fn_decls {
        let decl = format_extern_fn_decl(
            &prog.fns[ef_idx],
            tables,
            tgt,
            is_wasm,
            opts.ub_attrs,
            use_c_ext,
            opts.coverage_guided,
        );
        ir.push_str(&decl);
        ir.push('\n');
    }

    if opts.coverage_guided {
        ir.push_str("@__bedrock_cov_map = external global [65536 x i8]\n");
        ir.push_str("@__bedrock_cov_prev = external global i32\n");
        ir.push_str("declare void @bedrock_cov_cmp(i32, i64, i64) nounwind\n");
    }

    // Used LLVM intrinsics and private scalar fallback helpers.
    if used_trap {
        ir.push_str("declare void @llvm.trap()\n");
    }
    if used_memcpy {
        ir.push_str("declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1)\n");
    }
    for decl in used_intrinsics.values() {
        ir.push_str(decl);
        ir.push('\n');
    }
    if !extern_imp_decls.is_empty()
        || !extern_fn_decls.is_empty()
        || used_trap
        || used_memcpy
        || !used_intrinsics.is_empty()
    {
        ir.push('\n');
    }

    // Function definitions.
    for fr in &fn_results {
        ir.push_str(&fr.ir);
        ir.push('\n');
    }

    // DWARF module flags + all emitted metadata nodes (`!range` and `!dbg`).
    if opts.debug {
        let flag_dwarf = unit_res.new_md("!{i32 2, !\"Dwarf Version\", i32 4}".to_string());
        let flag_di = unit_res.new_md("!{i32 2, !\"Debug Info Version\", i32 3}".to_string());
        let cu_id = unit_res.di_cu_id.unwrap();
        let _ = writeln!(ir, "!llvm.dbg.cu = !{{!{}}}", cu_id);
        let _ = writeln!(ir, "!llvm.module.flags = !{{!{}, !{}}}", flag_dwarf, flag_di);
    }
    if !unit_res.md_defs.is_empty() {
        ir.push('\n');
        for md in &unit_res.md_defs {
            ir.push_str(md);
            ir.push('\n');
        }
    }

    Ok(ir)
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::ast::ImportCAttrs;
    use crate::kernel::core_ir::CoreFnAttrs;
    use std::sync::Arc;

    fn test_loc(file: &str, line: u32, col: u32) -> Loc {
        Loc {
            file: Arc::from(file),
            line,
            col,
        }
    }

    fn arm64_target(static_mask: Option<u64>) -> BuildTarget {
        BuildTarget {
            name: "arm64-apple-macosx".into(),
            triple: "arm64-apple-macosx14.0.0".into(),
            datalayout: "e-m:o-i64:64-i128:128-n32:64-S128".into(),
            pointer_size: 8,
            wasm: false,
            clang_flags: vec![],
            static_cpu_features: static_mask,
            possible_cpu_features: 0,
            preserve_none: true,
            no_dfa_jump_threading: false,
        }
    }

    fn x86_target() -> BuildTarget {
        BuildTarget {
            name: "x86_64-unknown-linux-gnu".into(),
            triple: "x86_64-unknown-linux-gnu".into(),
            datalayout: "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-f80:128-n8:16:32:64-S128"
                .into(),
            pointer_size: 8,
            wasm: false,
            clang_flags: vec![],
            static_cpu_features: None,
            possible_cpu_features: 0,
            preserve_none: false,
            no_dfa_jump_threading: false,
        }
    }

    fn wasm32_target() -> BuildTarget {
        BuildTarget {
            name: "wasm32".into(),
            triple: "wasm32-unknown-unknown".into(),
            datalayout: "e-m:e-p:32:32-i64:64-n32:64-S128".into(),
            pointer_size: 4,
            wasm: true,
            clang_flags: vec![],
            static_cpu_features: Some(0),
            possible_cpu_features: 0,
            preserve_none: false,
            no_dfa_jump_threading: false,
        }
    }

    #[test]
    fn test_format_llvm_double_ieee754() {
        assert_eq!(format_llvm_double(0.0), "0x0000000000000000");
        assert_eq!(format_llvm_double(-0.0), "0x8000000000000000");
        assert_eq!(format_llvm_double(-1.25), "0xBFF4000000000000");
        assert_eq!(format_llvm_double(f64::INFINITY), "0x7FF0000000000000");
        assert_eq!(format_llvm_double(f64::NEG_INFINITY), "0xFFF0000000000000");
        assert!(format_llvm_double(f64::NAN).starts_with("0x7FF"));
    }

    #[test]
    fn test_fastcc_and_fnptr_disables_fastcc() {
        let loc = test_loc("a.rkt", 10, 1);
        let prog = CoreProg {
            dispatch_tables: vec![],
            imports: vec![],
            fns: vec![
                CoreFn {
                    name: "helper-fast".into(),
                    export: false,
                    params: vec![("x".into(), CoreType::I64)],
                    ret_types: vec![CoreType::I64],
                    body: CoreExpr::Atom(CoreAtom::Var("x".into(), CoreType::I64)),
                    loc: loc.clone(),
                    attrs: CoreFnAttrs::default(),
                },
                CoreFn {
                    name: "cb-fn".into(),
                    export: false,
                    params: vec![("p".into(), CoreType::Ptr)],
                    ret_types: vec![],
                    body: CoreExpr::Begin {
                        exprs: vec![],
                        loc: loc.clone(),
                    },
                    loc: loc.clone(),
                    attrs: CoreFnAttrs::default(),
                },
                CoreFn {
                    name: "entry_c".into(),
                    export: true,
                    params: vec![("x".into(), CoreType::I64)],
                    ret_types: vec![CoreType::Ptr],
                    body: CoreExpr::Let {
                        name: "r".into(),
                        ty: CoreType::I64,
                        rhs: Box::new(CoreExpr::Call {
                            fn_name: "helper-fast".into(),
                            args: vec![CoreExpr::Atom(CoreAtom::Var("x".into(), CoreType::I64))],
                            ret_types: vec![CoreType::I64],
                            musttail: false,
                            loc: loc.clone(),
                        }),
                        body: Box::new(CoreExpr::Atom(CoreAtom::FnPtr("cb-fn".into()))),
                        loc: loc.clone(),
                    },
                    loc,
                    attrs: CoreFnAttrs::default(),
                },
            ],
        };

        let out = emit_core_prog_llvm(&prog, &x86_target(), &LlvmEmitOptions::default()).unwrap();
        let ir = &out.cgus[0].ir;
        assert!(ir.contains("define internal fastcc noundef i64 @helper_fast("));
        assert!(ir.contains("define internal void @cb_fn("));
        assert!(!ir.contains("fastcc void @cb_fn"));
        assert!(ir.contains("define ptr @entry_c("));
        assert!(ir.contains("call fastcc i64 @helper_fast("));
        assert!(ir.contains("ret ptr @cb_fn"));
    }

    #[test]
    fn test_multi_value_return_scalar_phis_and_debug_range_no_collision() {
        let loc = test_loc("src/mod.rkt", 42, 3);
        let prog = CoreProg {
            dispatch_tables: vec![],
            imports: vec![],
            fns: vec![CoreFn {
                name: "maybe_load".into(),
                export: false,
                params: vec![
                    ("flag".into(), CoreType::I1),
                    ("p".into(), CoreType::Ptr),
                ],
                ret_types: vec![CoreType::I1, CoreType::I8],
                body: CoreExpr::If {
                    cond: Box::new(CoreExpr::Atom(CoreAtom::Var("flag".into(), CoreType::I1))),
                    then_br: Box::new(CoreExpr::Return {
                        vals: vec![
                            CoreExpr::Atom(CoreAtom::Int(0, CoreType::I1)),
                            CoreExpr::LoadRange {
                                ty: CoreType::I8,
                                addr: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                    "p".into(),
                                    CoreType::Ptr,
                                ))),
                                align: 1,
                                lo: 0,
                                hi: 3,
                                loc: test_loc("src/mod.rkt", 44, 5),
                            },
                        ],
                        loc: test_loc("src/mod.rkt", 44, 5),
                    }),
                    else_br: Box::new(CoreExpr::Return {
                        vals: vec![
                            CoreExpr::Atom(CoreAtom::Int(1, CoreType::I1)),
                            CoreExpr::Atom(CoreAtom::Poison(CoreType::I8)),
                        ],
                        loc: test_loc("src/mod.rkt", 46, 5),
                    }),
                    tys: vec![CoreType::I1, CoreType::I8],
                    loc: loc.clone(),
                },
                loc,
                attrs: CoreFnAttrs::default(),
            }],
        };

        let opts = LlvmEmitOptions {
            debug: true,
            ub_attrs: true,
            frame_pointers: true,
            sanitize: Some("address".into()),
            ..Default::default()
        };
        let out = emit_core_prog_llvm(&prog, &x86_target(), &opts).unwrap();
        let ir = &out.cgus[0].ir;

        // Multi-value return uses scalar phis in %exit + insertvalue from poison
        assert!(ir.contains("exit:\n"));
        assert!(ir.contains("= phi i1 "));
        assert!(ir.contains("= phi i8 "));
        assert!(ir.contains("insertvalue { i1, i8 } poison"));
        assert!(!ir.contains("phi { i1, i8 }"));

        // Attribute ordering: frame-pointer + sanitize_address BEFORE !dbg !N
        assert!(ir.contains("\"frame-pointer\"=\"all\" sanitize_address !dbg !"));
        assert!(ir.contains("!llvm.dbg.cu = !{!"));
        assert!(ir.contains("!llvm.module.flags = !{!"));
        assert!(ir.contains(", !range !"));

        // Verify strictly unique sequential metadata definitions !0, !1, ...
        let md_ids: Vec<usize> = ir
            .lines()
            .filter_map(|line| {
                let rest = line.strip_prefix('!')?;
                let (id_s, _) = rest.split_once(" = ")?;
                id_s.parse::<usize>().ok()
            })
            .collect();
        assert!(!md_ids.is_empty());
        for (expected, actual) in md_ids.iter().copied().enumerate() {
            assert_eq!(actual, expected, "metadata ID collision or gap in:\n{}", ir);
        }
    }

    #[test]
    fn test_no_ub_attrs_strict_compliance() {
        let loc = test_loc("noub.rkt", 10, 1);
        let mut attrs = CoreFnAttrs::default();
        attrs.noalias.insert("p".into());
        attrs.readonly.insert("p".into());
        attrs.nocapture.insert("p".into());
        attrs.param_deref.insert("p".into(), (16, Some(8)));
        attrs.memory = Some(MemoryAttr::ArgMemRead);

        let prog = CoreProg {
            dispatch_tables: vec![],
            imports: vec![CoreImport {
                name: "bedrock_alloc".into(),
                params: vec![("sz".into(), CoreType::I64), ("al".into(), CoreType::I64)],
                ret_type: CoreType::Ptr,
                attrs: ImportCAttrs {
                    nounwind: true,
                    alloc: true,
                    ..Default::default()
                },
                c_ret_ext: None,
                c_param_ext: BTreeMap::new(),
            }],
            fns: vec![CoreFn {
                name: "f".into(),
                export: false,
                params: vec![
                    ("p".into(), CoreType::Ptr),
                    ("i".into(), CoreType::I64),
                ],
                ret_types: vec![CoreType::I64],
                body: CoreExpr::ScopedSlot {
                    name: "tmp".into(),
                    size: 16,
                    align: 8,
                    body: Box::new(CoreExpr::Begin {
                        exprs: vec![
                            CoreExpr::Assume {
                                cond: Box::new(CoreExpr::Atom(CoreAtom::Int(1, CoreType::I1))),
                                loc: loc.clone(),
                            },
                            CoreExpr::Let {
                                name: "q".into(),
                                ty: CoreType::Ptr,
                                rhs: Box::new(CoreExpr::ElemAddr {
                                    base: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                        "p".into(),
                                        CoreType::Ptr,
                                    ))),
                                    idx: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                        "i".into(),
                                        CoreType::I64,
                                    ))),
                                    stride: 8,
                                    loc: loc.clone(),
                                }),
                                body: Box::new(CoreExpr::Let {
                                    name: "a".into(),
                                    ty: CoreType::I64,
                                    rhs: Box::new(CoreExpr::BinOp {
                                        op: CoreBinOp::AddNuw,
                                        ty: CoreType::I64,
                                        lhs: Box::new(CoreExpr::UnOp {
                                            op: CoreUnOp::CtzNz,
                                            from_ty: CoreType::I64,
                                            to_ty: CoreType::I64,
                                            arg: Box::new(CoreExpr::LoadRange {
                                                ty: CoreType::I64,
                                                addr: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                                    "q".into(),
                                                    CoreType::Ptr,
                                                ))),
                                                align: 8,
                                                lo: 0,
                                                hi: 10,
                                                loc: loc.clone(),
                                            }),
                                            loc: loc.clone(),
                                        }),
                                        rhs: Box::new(CoreExpr::TableRef {
                                            ty: CoreType::I64,
                                            data: CoreTableData::Ints(vec![1, 2, 3]),
                                            idx: Box::new(CoreExpr::Atom(CoreAtom::Int(
                                                0,
                                                CoreType::I64,
                                            ))),
                                            loc: loc.clone(),
                                        }),
                                        loc: loc.clone(),
                                    }),
                                    body: Box::new(CoreExpr::Switch {
                                        ty: CoreType::I64,
                                        val: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                            "a".into(),
                                            CoreType::I64,
                                        ))),
                                        cases: vec![(
                                            vec![0],
                                            CoreExpr::Let {
                                                name: "m".into(),
                                                ty: CoreType::Ptr,
                                                rhs: Box::new(CoreExpr::CallC {
                                                    fn_name: "bedrock_alloc".into(),
                                                    args: vec![
                                                        CoreExpr::Atom(CoreAtom::Int(
                                                            8,
                                                            CoreType::I64,
                                                        )),
                                                        CoreExpr::Atom(CoreAtom::Int(
                                                            8,
                                                            CoreType::I64,
                                                        )),
                                                    ],
                                                    ret_type: CoreType::Ptr,
                                                    loc: loc.clone(),
                                                }),
                                                body: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                                    "a".into(),
                                                    CoreType::I64,
                                                ))),
                                                loc: loc.clone(),
                                            },
                                        )],
                                        default: Box::new(CoreExpr::Unreachable {
                                            loc: loc.clone(),
                                        }),
                                        res_tys: vec![CoreType::I64],
                                        loc: loc.clone(),
                                    }),
                                    loc: loc.clone(),
                                }),
                                loc: loc.clone(),
                            },
                        ],
                        loc: loc.clone(),
                    }),
                    loc: loc.clone(),
                },
                loc,
                attrs,
            }],
        };

        let opts = LlvmEmitOptions {
            ub_attrs: false,
            ..Default::default()
        };
        let out = emit_core_prog_llvm(&prog, &x86_target(), &opts).unwrap();
        let ir = &out.cgus[0].ir;

        for forbidden in [
            "getelementptr inbounds",
            "add nuw",
            "mul nuw",
            "nsw",
            "noalias",
            "readonly",
            "writeonly",
            "nocapture",
            "nonnull",
            "dereferenceable(",
            "noundef",
            "allocsize(",
            "llvm.assume",
            "llvm.lifetime.",
            "!range",
            "memory(",
            ", i1 true)",
        ] {
            assert!(
                !ir.contains(forbidden),
                "forbidden UB token `{}` appeared under ub_attrs=false:\n{}",
                forbidden,
                ir
            );
        }
        assert!(ir.contains("call void @llvm.trap()\n  unreachable"));
        assert!(ir.contains("@llvm.cttz.i64(i64 "));
        assert!(ir.contains(", i1 false)"));
    }

    #[test]
    fn test_aarch64_cross_feature_noinline_and_crc_fallback() {
        let loc = test_loc("crc.rkt", 1, 1);
        let mut crc_attrs = CoreFnAttrs::default();
        crc_attrs.target_features.push("arm-crc32".into());

        let prog = CoreProg {
            dispatch_tables: vec![],
            imports: vec![],
            fns: vec![
                CoreFn {
                    name: "crc_hw".into(),
                    export: false,
                    params: vec![("s".into(), CoreType::I64), ("w".into(), CoreType::I64)],
                    ret_types: vec![CoreType::I64],
                    body: CoreExpr::BinOp {
                        op: CoreBinOp::Crc32X,
                        ty: CoreType::I64,
                        lhs: Box::new(CoreExpr::Atom(CoreAtom::Var("s".into(), CoreType::I64))),
                        rhs: Box::new(CoreExpr::Atom(CoreAtom::Var("w".into(), CoreType::I64))),
                        loc: loc.clone(),
                    },
                    loc: loc.clone(),
                    attrs: crc_attrs,
                },
                CoreFn {
                    name: "caller".into(),
                    export: true,
                    params: vec![("s".into(), CoreType::I64), ("w".into(), CoreType::I64)],
                    ret_types: vec![CoreType::I64],
                    body: CoreExpr::BinOp {
                        op: CoreBinOp::Xor,
                        ty: CoreType::I64,
                        lhs: Box::new(CoreExpr::Call {
                            fn_name: "crc_hw".into(),
                            args: vec![
                                CoreExpr::Atom(CoreAtom::Var("s".into(), CoreType::I64)),
                                CoreExpr::Atom(CoreAtom::Var("w".into(), CoreType::I64)),
                            ],
                            ret_types: vec![CoreType::I64],
                            musttail: false,
                            loc: loc.clone(),
                        }),
                        rhs: Box::new(CoreExpr::BinOp {
                            op: CoreBinOp::Crc32B,
                            ty: CoreType::I64,
                            lhs: Box::new(CoreExpr::Atom(CoreAtom::Var("s".into(), CoreType::I64))),
                            rhs: Box::new(CoreExpr::Atom(CoreAtom::Var("w".into(), CoreType::I64))),
                            loc: loc.clone(),
                        }),
                        loc: loc.clone(),
                    },
                    loc,
                    attrs: CoreFnAttrs::default(),
                },
            ],
        };

        // Generic AArch64 (no static baseline features): cross-feature call gets `noinline`,
        // `crc_hw` uses `@llvm.aarch64.crc32x`, unguarded `caller` uses `@bedrock.crc32.ieee`.
        let out = emit_core_prog_llvm(&prog, &arm64_target(None), &LlvmEmitOptions::default())
            .unwrap();
        let ir = &out.cgus[0].ir;
        assert!(ir.contains("\"target-features\"=\"+crc\""));
        assert!(ir.contains("@llvm.aarch64.crc32x"));
        assert!(ir.contains("call fastcc i64 @crc_hw(i64 %p.s.0, i64 %p.w.1) noinline"));
        assert!(ir.contains("call i64 @bedrock.crc32.ieee("));
        assert!(ir.contains("define private i64 @bedrock.crc32.ieee("));

        // On x86_64: neither function emits AArch64 intrinsics; both use fallback.
        let out_x86 =
            emit_core_prog_llvm(&prog, &x86_target(), &LlvmEmitOptions::default()).unwrap();
        assert!(!out_x86.cgus[0].ir.contains("@llvm.aarch64."));
        assert!(out_x86.cgus[0].ir.contains("@bedrock.crc32.ieee"));
    }

    #[test]
    fn test_multi_cgu_split_available_externally_and_wasm_memcmp() {
        let loc_a = test_loc("mod_a.rkt", 5, 1);
        let loc_b = test_loc("mod_b.rkt", 5, 1);
        let mut inline_attrs = CoreFnAttrs::default();
        inline_attrs.inline = Some(InlineAttr::Always);

        let prog = CoreProg {
            dispatch_tables: vec![],
            imports: vec![],
            fns: vec![
                CoreFn {
                    name: "hot_helper".into(),
                    export: false,
                    params: vec![("x".into(), CoreType::I64)],
                    ret_types: vec![CoreType::I64],
                    body: CoreExpr::Atom(CoreAtom::Var("x".into(), CoreType::I64)),
                    loc: loc_a.clone(),
                    attrs: inline_attrs,
                },
                CoreFn {
                    name: "local_only".into(),
                    export: false,
                    params: vec![("x".into(), CoreType::I64)],
                    ret_types: vec![CoreType::I64],
                    body: CoreExpr::Atom(CoreAtom::Var("x".into(), CoreType::I64)),
                    loc: loc_a,
                    attrs: CoreFnAttrs::default(),
                },
                CoreFn {
                    name: "entry_b".into(),
                    export: true,
                    params: vec![
                        ("a".into(), CoreType::Ptr),
                        ("b".into(), CoreType::Ptr),
                        ("n".into(), CoreType::I64),
                    ],
                    ret_types: vec![CoreType::I64],
                    body: CoreExpr::Let {
                        name: "c".into(),
                        ty: CoreType::I32,
                        rhs: Box::new(CoreExpr::Memcmp {
                            a: Box::new(CoreExpr::Atom(CoreAtom::Var("a".into(), CoreType::Ptr))),
                            b: Box::new(CoreExpr::Atom(CoreAtom::Var("b".into(), CoreType::Ptr))),
                            nbytes: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                "n".into(),
                                CoreType::I64,
                            ))),
                            loc: loc_b.clone(),
                        }),
                        body: Box::new(CoreExpr::Call {
                            fn_name: "hot_helper".into(),
                            args: vec![CoreExpr::UnOp {
                                op: CoreUnOp::Sext,
                                from_ty: CoreType::I32,
                                to_ty: CoreType::I64,
                                arg: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                    "c".into(),
                                    CoreType::I32,
                                ))),
                                loc: loc_b.clone(),
                            }],
                            ret_types: vec![CoreType::I64],
                            musttail: false,
                            loc: loc_b.clone(),
                        }),
                        loc: loc_b.clone(),
                    },
                    loc: loc_b,
                    attrs: CoreFnAttrs::default(),
                },
            ],
        };

        let out = emit_core_prog_llvm(&prog, &wasm32_target(), &LlvmEmitOptions::default())
            .unwrap();
        assert_eq!(out.cgus.len(), 2);
        assert_eq!(out.cgus[0].id, "mod_a.rkt");
        assert_eq!(out.cgus[1].id, "mod_b.rkt");
        assert!(out.cgus[0]
            .ir
            .contains("source_filename = \"bedrock_cgu_mod_a.rkt\""));
        assert!(out.cgus[0].ir.contains("define hidden fastcc "));
        assert!(out.cgus[0].ir.contains("define internal fastcc "));
        assert!(out.cgus[1].ir.contains("define available_externally fastcc "));
        assert!(out.cgus[1].ir.contains("\"no-builtins\""));
        assert!(!out.cgus[1].ir.contains("@memcmp"));
        assert!(out.cgus[1].ir.contains("mcmp.hdr."));
    }

    fn verify_ir_with_clang(ir: &str, extra_args: &[&str]) {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let Ok(clang) = crate::target::find_clang() else {
            return;
        };
        let mut cmd = Command::new(clang);
        cmd.args(["-x", "ir", "-S", "-O2", "-Wno-override-module", "-o", "/dev/null"]);
        cmd.args(extra_args);
        cmd.arg("-");
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn clang");
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(ir.as_bytes()).expect("write IR to clang");
        }
        let output = child.wait_with_output().expect("wait clang");
        assert!(
            output.status.success(),
            "clang rejected emitted LLVM IR:\n--- STDERR ---\n{}\n--- IR ---\n{}",
            String::from_utf8_lossy(&output.stderr),
            ir
        );
    }

    #[test]
    fn test_nested_labeled_loops_scoped_slots_hoisted_allocas_and_clang_verify() {
        let loc = test_loc("loop_test.rkt", 20, 1);
        let prog = CoreProg {
            dispatch_tables: vec![],
            imports: vec![],
            fns: vec![CoreFn {
                name: "nested_loop".into(),
                export: true,
                params: vec![("n".into(), CoreType::I64)],
                ret_types: vec![CoreType::I64],
                body: CoreExpr::ScopedSlot {
                    name: "outer_slot".into(),
                    size: 16,
                    align: 8,
                    body: Box::new(CoreExpr::Loop {
                        label: Some("outer".into()),
                        bindings: vec![(
                            "i".into(),
                            CoreType::I64,
                            CoreExpr::Atom(CoreAtom::Int(0, CoreType::I64)),
                        )],
                        body: Box::new(CoreExpr::ScopedSlot {
                            name: "loop_slot".into(),
                            size: 8,
                            align: 8,
                            body: Box::new(CoreExpr::If {
                                cond: Box::new(CoreExpr::BinOp {
                                    op: CoreBinOp::UGe,
                                    ty: CoreType::I64,
                                    lhs: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                        "i".into(),
                                        CoreType::I64,
                                    ))),
                                    rhs: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                        "n".into(),
                                        CoreType::I64,
                                    ))),
                                    loc: loc.clone(),
                                }),
                                then_br: Box::new(CoreExpr::Break {
                                    label: Some("outer".into()),
                                    vals: vec![CoreExpr::Atom(CoreAtom::Var(
                                        "i".into(),
                                        CoreType::I64,
                                    ))],
                                    loc: loc.clone(),
                                }),
                                else_br: Box::new(CoreExpr::Loop {
                                    label: Some("inner".into()),
                                    bindings: vec![(
                                        "j".into(),
                                        CoreType::I64,
                                        CoreExpr::Atom(CoreAtom::Int(0, CoreType::I64)),
                                    )],
                                    body: Box::new(CoreExpr::ScopedSlot {
                                        name: "inner_slot".into(),
                                        size: 4,
                                        align: 4,
                                        body: Box::new(CoreExpr::Begin {
                                            exprs: vec![
                                                CoreExpr::Let {
                                                    name: "st".into(),
                                                    ty: CoreType::Ptr,
                                                    rhs: Box::new(CoreExpr::StackSlot {
                                                        size: 8,
                                                        align: 8,
                                                        loc: loc.clone(),
                                                    }),
                                                    body: Box::new(CoreExpr::Store {
                                                        ty: CoreType::I64,
                                                        addr: Box::new(CoreExpr::Atom(
                                                            CoreAtom::Var(
                                                                "st".into(),
                                                                CoreType::Ptr,
                                                            ),
                                                        )),
                                                        val: Box::new(CoreExpr::Atom(
                                                            CoreAtom::Var(
                                                                "j".into(),
                                                                CoreType::I64,
                                                            ),
                                                        )),
                                                        align: 8,
                                                        loc: loc.clone(),
                                                    }),
                                                    loc: loc.clone(),
                                                },
                                                CoreExpr::If {
                                                    cond: Box::new(CoreExpr::BinOp {
                                                        op: CoreBinOp::Eq,
                                                        ty: CoreType::I64,
                                                        lhs: Box::new(CoreExpr::Atom(
                                                            CoreAtom::Var(
                                                                "j".into(),
                                                                CoreType::I64,
                                                            ),
                                                        )),
                                                        rhs: Box::new(CoreExpr::Atom(
                                                            CoreAtom::Int(3, CoreType::I64),
                                                        )),
                                                        loc: loc.clone(),
                                                    }),
                                                    then_br: Box::new(CoreExpr::Continue {
                                                        label: Some("outer".into()),
                                                        args: vec![CoreExpr::BinOp {
                                                            op: CoreBinOp::AddNuw,
                                                            ty: CoreType::I64,
                                                            lhs: Box::new(CoreExpr::Atom(
                                                                CoreAtom::Var(
                                                                    "i".into(),
                                                                    CoreType::I64,
                                                                ),
                                                            )),
                                                            rhs: Box::new(CoreExpr::Atom(
                                                                CoreAtom::Int(1, CoreType::I64),
                                                            )),
                                                            loc: loc.clone(),
                                                        }],
                                                        loc: loc.clone(),
                                                    }),
                                                    else_br: Box::new(CoreExpr::Continue {
                                                        label: None,
                                                        args: vec![CoreExpr::BinOp {
                                                            op: CoreBinOp::AddNuw,
                                                            ty: CoreType::I64,
                                                            lhs: Box::new(CoreExpr::Atom(
                                                                CoreAtom::Var(
                                                                    "j".into(),
                                                                    CoreType::I64,
                                                                ),
                                                            )),
                                                            rhs: Box::new(CoreExpr::Atom(
                                                                CoreAtom::Int(1, CoreType::I64),
                                                            )),
                                                            loc: loc.clone(),
                                                        }],
                                                        loc: loc.clone(),
                                                    }),
                                                    tys: vec![],
                                                    loc: loc.clone(),
                                                },
                                            ],
                                            loc: loc.clone(),
                                        }),
                                        loc: loc.clone(),
                                    }),
                                    res_tys: vec![],
                                    loc: loc.clone(),
                                }),
                                tys: vec![],
                                loc: loc.clone(),
                            }),
                            loc: loc.clone(),
                        }),
                        res_tys: vec![CoreType::I64],
                        loc: loc.clone(),
                    }),
                    loc: loc.clone(),
                },
                loc,
                attrs: CoreFnAttrs::default(),
            }],
        };

        let host_tgt = crate::target::find_clang()
            .and_then(|c| crate::target::resolve_target(&c, None, None))
            .unwrap_or_else(|_| arm64_target(None));

        let opts = LlvmEmitOptions {
            debug: true,
            ub_attrs: true,
            ..Default::default()
        };
        let out = emit_core_prog_llvm(&prog, &host_tgt, &opts).unwrap();
        let ir = &out.cgus[0].ir;

        // All 4 allocas (3 ScopedSlots + 1 StackSlot inside inner loop) MUST be hoisted to entry!
        let entry_section = ir.split("loop.hdr.").next().unwrap();
        assert_eq!(entry_section.matches("= alloca ").count(), 4);
        let after_entry = &ir[entry_section.len()..];
        assert_eq!(after_entry.matches("= alloca ").count(), 0);
        assert!(ir.contains("@llvm.lifetime.start.p0"));
        assert!(ir.contains("@llvm.lifetime.end.p0"));
        assert!(out.total_ir_lines > 20);

        verify_ir_with_clang(ir, &[]);
    }

    #[test]
    fn test_simd_atomics_storage_tables_clmul_and_clang_verify() {
        let loc = test_loc("all_ops.rkt", 5, 1);
        let prog = CoreProg {
            dispatch_tables: vec![],
            imports: vec![CoreImport {
                name: "bedrock_alloc".into(),
                params: vec![("sz".into(), CoreType::I64), ("al".into(), CoreType::I64)],
                ret_type: CoreType::Ptr,
                attrs: ImportCAttrs::default(),
                c_ret_ext: None,
                c_param_ext: BTreeMap::new(),
            }],
            fns: vec![CoreFn {
                name: "exercise_all".into(),
                export: true,
                params: vec![
                    ("p".into(), CoreType::Ptr),
                    ("x".into(), CoreType::I64),
                    ("y".into(), CoreType::I64),
                ],
                ret_types: vec![CoreType::I64],
                body: CoreExpr::Begin {
                    exprs: vec![
                        // Atomic ops
                        CoreExpr::AtomicStore {
                            ty: CoreType::I64,
                            addr: Box::new(CoreExpr::Atom(CoreAtom::Var("p".into(), CoreType::Ptr))),
                            val: Box::new(CoreExpr::Atom(CoreAtom::Var("x".into(), CoreType::I64))),
                            order: CoreAtomicOrder::Release,
                            loc: loc.clone(),
                        },
                        CoreExpr::AtomicRmw {
                            op: CoreAtomicRmwOp::Add,
                            ty: CoreType::I64,
                            addr: Box::new(CoreExpr::Atom(CoreAtom::Var("p".into(), CoreType::Ptr))),
                            delta: Box::new(CoreExpr::Atom(CoreAtom::Int(1, CoreType::I64))),
                            order: CoreAtomicOrder::AcqRel,
                            loc: loc.clone(),
                        },
                        CoreExpr::AtomicXchg {
                            ty: CoreType::I64,
                            addr: Box::new(CoreExpr::Atom(CoreAtom::Var("p".into(), CoreType::Ptr))),
                            val: Box::new(CoreExpr::Atom(CoreAtom::Var("y".into(), CoreType::I64))),
                            order: CoreAtomicOrder::SeqCst,
                            loc: loc.clone(),
                        },
                        CoreExpr::AtomicCas {
                            ty: CoreType::I64,
                            addr: Box::new(CoreExpr::Atom(CoreAtom::Var("p".into(), CoreType::Ptr))),
                            expected: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                "y".into(),
                                CoreType::I64,
                            ))),
                            desired: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                "x".into(),
                                CoreType::I64,
                            ))),
                            order: CoreAtomicOrder::AcqRel,
                            loc: loc.clone(),
                        },
                        CoreExpr::Prefetch {
                            addr: Box::new(CoreExpr::Atom(CoreAtom::Var("p".into(), CoreType::Ptr))),
                            write: true,
                            loc: loc.clone(),
                        },
                        // Bulk memory ops
                        CoreExpr::Memset {
                            dst: Box::new(CoreExpr::Atom(CoreAtom::Var("p".into(), CoreType::Ptr))),
                            val: Box::new(CoreExpr::Atom(CoreAtom::Int(0, CoreType::I8))),
                            nbytes: Box::new(CoreExpr::Atom(CoreAtom::Int(8, CoreType::I64))),
                            align: 8,
                            loc: loc.clone(),
                        },
                        CoreExpr::Memcpy {
                            dst: Box::new(CoreExpr::Atom(CoreAtom::Var("p".into(), CoreType::Ptr))),
                            src: Box::new(CoreExpr::Storage {
                                scope: CoreStorageScope::Static,
                                name: None,
                                bytes: b"hello\x00\xff\"".to_vec(),
                                align: 8,
                                loc: loc.clone(),
                            }),
                            nbytes: Box::new(CoreExpr::Atom(CoreAtom::Int(8, CoreType::I64))),
                            align: 8,
                            loc: loc.clone(),
                        },
                        CoreExpr::Memmove {
                            dst: Box::new(CoreExpr::Atom(CoreAtom::Var("p".into(), CoreType::Ptr))),
                            src: Box::new(CoreExpr::Atom(CoreAtom::Var("p".into(), CoreType::Ptr))),
                            nbytes: Box::new(CoreExpr::Atom(CoreAtom::Int(8, CoreType::I64))),
                            align: 8,
                            loc: loc.clone(),
                        },
                        // SIMD ops + Clmul + bit ops + TableRef + CallC
                        CoreExpr::Let {
                            name: "v".into(),
                            ty: CoreType::V4I32,
                            rhs: Box::new(CoreExpr::UnOp {
                                op: CoreUnOp::VSplat,
                                from_ty: CoreType::I32,
                                to_ty: CoreType::V4I32,
                                arg: Box::new(CoreExpr::UnOp {
                                    op: CoreUnOp::Trunc,
                                    from_ty: CoreType::I64,
                                    to_ty: CoreType::I32,
                                    arg: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                        "x".into(),
                                        CoreType::I64,
                                    ))),
                                    loc: loc.clone(),
                                }),
                                loc: loc.clone(),
                            }),
                            body: Box::new(CoreExpr::Let {
                                name: "v2".into(),
                                ty: CoreType::V4I32,
                                rhs: Box::new(CoreExpr::VInsert {
                                    vec_ty: CoreType::V4I32,
                                    vec: Box::new(CoreExpr::VShuffle {
                                        in_ty: CoreType::V4I32,
                                        out_ty: CoreType::V4I32,
                                        v1: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                            "v".into(),
                                            CoreType::V4I32,
                                        ))),
                                        v2: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                            "v".into(),
                                            CoreType::V4I32,
                                        ))),
                                        indices: vec![3, 2, 1, 0],
                                        loc: loc.clone(),
                                    }),
                                    idx: Box::new(CoreExpr::Atom(CoreAtom::Int(1, CoreType::I64))),
                                    val: Box::new(CoreExpr::Atom(CoreAtom::Int(7, CoreType::I32))),
                                    loc: loc.clone(),
                                }),
                                body: Box::new(CoreExpr::Let {
                                    name: "m".into(),
                                    ty: CoreType::V4I1,
                                    rhs: Box::new(CoreExpr::BinOp {
                                        op: CoreBinOp::Eq,
                                        ty: CoreType::V4I32,
                                        lhs: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                            "v".into(),
                                            CoreType::V4I32,
                                        ))),
                                        rhs: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                            "v2".into(),
                                            CoreType::V4I32,
                                        ))),
                                        loc: loc.clone(),
                                    }),
                                    body: Box::new(CoreExpr::Let {
                                        name: "sel".into(),
                                        ty: CoreType::V4I32,
                                        rhs: Box::new(CoreExpr::VSelect {
                                            mask_ty: CoreType::V4I1,
                                            val_ty: CoreType::V4I32,
                                            mask: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                                "m".into(),
                                                CoreType::V4I1,
                                            ))),
                                            a: Box::new(CoreExpr::BinOp {
                                                op: CoreBinOp::UAddSat,
                                                ty: CoreType::V4I32,
                                                lhs: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                                    "v".into(),
                                                    CoreType::V4I32,
                                                ))),
                                                rhs: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                                    "v2".into(),
                                                    CoreType::V4I32,
                                                ))),
                                                loc: loc.clone(),
                                            }),
                                            b: Box::new(CoreExpr::BinOp {
                                                op: CoreBinOp::UMin,
                                                ty: CoreType::V4I32,
                                                lhs: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                                    "v".into(),
                                                    CoreType::V4I32,
                                                ))),
                                                rhs: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                                    "v2".into(),
                                                    CoreType::V4I32,
                                                ))),
                                                loc: loc.clone(),
                                            }),
                                            loc: loc.clone(),
                                        }),
                                        body: Box::new(CoreExpr::Let {
                                            name: "sum32".into(),
                                            ty: CoreType::I32,
                                            rhs: Box::new(CoreExpr::UnOp {
                                                op: CoreUnOp::VReduceAdd,
                                                from_ty: CoreType::V4I32,
                                                to_ty: CoreType::I32,
                                                arg: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                                    "sel".into(),
                                                    CoreType::V4I32,
                                                ))),
                                                loc: loc.clone(),
                                            }),
                                            body: Box::new(CoreExpr::Let {
                                                name: "mc".into(),
                                                ty: CoreType::I64,
                                                rhs: Box::new(CoreExpr::BinOp {
                                                    op: CoreBinOp::Add,
                                                    ty: CoreType::I64,
                                                    lhs: Box::new(CoreExpr::UnOp {
                                                        op: CoreUnOp::VMovemask,
                                                        from_ty: CoreType::V4I1,
                                                        to_ty: CoreType::I64,
                                                        arg: Box::new(CoreExpr::Atom(
                                                            CoreAtom::Var(
                                                                "m".into(),
                                                                CoreType::V4I1,
                                                            ),
                                                        )),
                                                        loc: loc.clone(),
                                                    }),
                                                    rhs: Box::new(CoreExpr::UnOp {
                                                        op: CoreUnOp::VMaskCount,
                                                        from_ty: CoreType::V4I1,
                                                        to_ty: CoreType::I64,
                                                        arg: Box::new(CoreExpr::Atom(
                                                            CoreAtom::Var(
                                                                "m".into(),
                                                                CoreType::V4I1,
                                                            ),
                                                        )),
                                                        loc: loc.clone(),
                                                    }),
                                                    loc: loc.clone(),
                                                }),
                                                body: Box::new(CoreExpr::Let {
                                                    name: "cl".into(),
                                                    ty: CoreType::I64,
                                                    rhs: Box::new(CoreExpr::BinOp {
                                                        op: CoreBinOp::Clmul32,
                                                        ty: CoreType::I64,
                                                        lhs: Box::new(CoreExpr::Atom(
                                                            CoreAtom::Var(
                                                                "x".into(),
                                                                CoreType::I64,
                                                            ),
                                                        )),
                                                        rhs: Box::new(CoreExpr::Atom(
                                                            CoreAtom::Var(
                                                                "y".into(),
                                                                CoreType::I64,
                                                            ),
                                                        )),
                                                        loc: loc.clone(),
                                                    }),
                                                    body: Box::new(CoreExpr::Let {
                                                        name: "flt".into(),
                                                        ty: CoreType::F64,
                                                        rhs: Box::new(CoreExpr::TableRef {
                                                            ty: CoreType::F64,
                                                            data: CoreTableData::Floats(vec![
                                                                -1.25,
                                                                0.0,
                                                                1.5,
                                                            ]),
                                                            idx: Box::new(CoreExpr::Atom(
                                                                CoreAtom::Int(0, CoreType::I64),
                                                            )),
                                                            loc: loc.clone(),
                                                        }),
                                                        body: Box::new(CoreExpr::BinOp {
                                                            op: CoreBinOp::Xor,
                                                            ty: CoreType::I64,
                                                            lhs: Box::new(CoreExpr::BinOp {
                                                                op: CoreBinOp::Add,
                                                                ty: CoreType::I64,
                                                                lhs: Box::new(CoreExpr::Atom(
                                                                    CoreAtom::Var(
                                                                        "mc".into(),
                                                                        CoreType::I64,
                                                                    ),
                                                                )),
                                                                rhs: Box::new(CoreExpr::BinOp {
                                                                    op: CoreBinOp::UMulHi,
                                                                    ty: CoreType::I64,
                                                                    lhs: Box::new(CoreExpr::Atom(
                                                                        CoreAtom::Var(
                                                                            "cl".into(),
                                                                            CoreType::I64,
                                                                        ),
                                                                    )),
                                                                    rhs: Box::new(CoreExpr::UnOp {
                                                                        op: CoreUnOp::Zext,
                                                                        from_ty: CoreType::I32,
                                                                        to_ty: CoreType::I64,
                                                                        arg: Box::new(
                                                                            CoreExpr::Atom(
                                                                                CoreAtom::Var(
                                                                                    "sum32".into(),
                                                                                    CoreType::I32,
                                                                                ),
                                                                            ),
                                                                        ),
                                                                        loc: loc.clone(),
                                                                    }),
                                                                    loc: loc.clone(),
                                                                }),
                                                                loc: loc.clone(),
                                                            }),
                                                            rhs: Box::new(CoreExpr::UnOp {
                                                                op: CoreUnOp::BitcastF64I64,
                                                                from_ty: CoreType::F64,
                                                                to_ty: CoreType::I64,
                                                                arg: Box::new(CoreExpr::Atom(
                                                                    CoreAtom::Var(
                                                                        "flt".into(),
                                                                        CoreType::F64,
                                                                    ),
                                                                )),
                                                                loc: loc.clone(),
                                                            }),
                                                            loc: loc.clone(),
                                                        }),
                                                        loc: loc.clone(),
                                                    }),
                                                    loc: loc.clone(),
                                                }),
                                                loc: loc.clone(),
                                            }),
                                            loc: loc.clone(),
                                        }),
                                        loc: loc.clone(),
                                    }),
                                    loc: loc.clone(),
                                }),
                                loc: loc.clone(),
                            }),
                            loc: loc.clone(),
                        },
                    ],
                    loc: loc.clone(),
                },
                loc,
                attrs: CoreFnAttrs::default(),
            }],
        };

        let host_tgt = crate::target::find_clang()
            .and_then(|c| crate::target::resolve_target(&c, None, None))
            .unwrap_or_else(|_| arm64_target(None));

        let opts = LlvmEmitOptions {
            debug: true,
            ub_attrs: true,
            frame_pointers: true,
            sanitize: Some("address".into()),
            ..Default::default()
        };
        let out = emit_core_prog_llvm(&prog, &host_tgt, &opts).unwrap();
        assert!(out.needed_runtime_syms.contains("bedrock_alloc"));
        let ir = &out.cgus[0].ir;
        assert!(ir.contains("cmpxchg ptr"));
        assert!(ir.contains("atomicrmw add ptr"));
        assert!(ir.contains("atomicrmw xchg ptr"));
        assert!(ir.contains("shufflevector <4 x i32>"));
        assert!(ir.contains("@llvm.vector.reduce.add.v4i32"));
        assert!(ir.contains("@bedrock.clmul64"));
        verify_ir_with_clang(ir, &["-fsanitize=address"]);
    }

    #[test]
    fn test_parallel_determinism_and_bucket_splitting() {
        let mut fns = Vec::new();
        for i in 0..40 {
            let loc = test_loc("big_mod.rkt", (i + 1) as u32, 1);
            fns.push(CoreFn {
                name: format!("fn_{:02}", i),
                export: i == 0,
                params: vec![("x".into(), CoreType::I64)],
                ret_types: vec![CoreType::I64],
                body: CoreExpr::BinOp {
                    op: CoreBinOp::Add,
                    ty: CoreType::I64,
                    lhs: Box::new(CoreExpr::Atom(CoreAtom::Var("x".into(), CoreType::I64))),
                    rhs: Box::new(CoreExpr::Atom(CoreAtom::Int(i as i128, CoreType::I64))),
                    loc: loc.clone(),
                },
                loc,
                attrs: CoreFnAttrs::default(),
            });
        }
        let prog = CoreProg {
            dispatch_tables: vec![],
            imports: vec![],
            fns,
        };

        // 1. Parallel monolithic emission (>= 32 fns) must be 100% deterministic.
        let mono_opts = LlvmEmitOptions {
            whole_program: true,
            debug: true,
            ..Default::default()
        };
        let m1 = emit_core_prog_llvm(&prog, &x86_target(), &mono_opts).unwrap();
        let m2 = emit_core_prog_llvm(&prog, &x86_target(), &mono_opts).unwrap();
        assert_eq!(m1.cgus.len(), 1);
        assert_eq!(m1.cgus[0].ir, m2.cgus[0].ir);
        assert_eq!(m1.total_ir_lines, m2.total_ir_lines);

        // 2. Bucket splitting with max_fns_per_cgu = 10 -> 4 deterministic buckets.
        let split_opts = LlvmEmitOptions {
            max_fns_per_cgu: 10,
            debug: true,
            ..Default::default()
        };
        let s1 = emit_core_prog_llvm(&prog, &x86_target(), &split_opts).unwrap();
        let s2 = emit_core_prog_llvm(&prog, &x86_target(), &split_opts).unwrap();
        assert!(s1.cgus.len() >= 2);
        assert_eq!(s1.cgus.len(), s2.cgus.len());
        let sum_fns: usize = s1.cgus.iter().map(|c| c.fn_count).sum();
        assert_eq!(sum_fns, 40);
        for (a, b) in s1.cgus.iter().zip(s2.cgus.iter()) {
            assert_eq!(a.id, b.id);
            assert_eq!(a.ir, b.ir);
            assert!(a.id.starts_with("big_mod.rkt#"));
        }

        // 3. ThreadLocal & Global storage preserve multi-CGU splitting with single-identity
        //    hidden linkage when referenced across CGUs (and internal linkage when local).
        let mut tls_prog = prog;
        let loc_b = test_loc("other_mod.rkt", 1, 1);
        let loc_c = test_loc("third_mod.rkt", 1, 1);
        tls_prog.fns.push(CoreFn {
            name: "tls_fn".into(),
            export: true,
            params: vec![],
            ret_types: vec![CoreType::Ptr],
            body: CoreExpr::Storage {
                scope: CoreStorageScope::ThreadLocal,
                name: Some("counter".into()),
                bytes: vec![0; 8],
                align: 8,
                loc: loc_b.clone(),
            },
            loc: loc_b.clone(),
            attrs: CoreFnAttrs::default(),
        });
        // Single-CGU reference: stays multi-CGU, owner emits `internal thread_local global`.
        let tls_local = emit_core_prog_llvm(&tls_prog, &x86_target(), &split_opts).unwrap();
        assert!(tls_local.cgus.len() >= 2);
        assert_eq!(
            tls_local
                .cgus
                .iter()
                .filter(|c| c.ir.contains("internal thread_local global"))
                .count(),
            1
        );
        // Cross-CGU reference: owner emits `dso_local hidden thread_local global`,
        // second CGU emits `external dso_local hidden thread_local global` referencing the same sym.
        tls_prog.fns.push(CoreFn {
            name: "tls_fn_other".into(),
            export: true,
            params: vec![],
            ret_types: vec![CoreType::Ptr],
            body: CoreExpr::Storage {
                scope: CoreStorageScope::ThreadLocal,
                name: Some("counter".into()),
                bytes: vec![0; 8],
                align: 8,
                loc: loc_c.clone(),
            },
            loc: loc_c,
            attrs: CoreFnAttrs::default(),
        });
        let tls_cross = emit_core_prog_llvm(&tls_prog, &x86_target(), &split_opts).unwrap();
        assert!(tls_cross.cgus.len() >= 3);
        assert_eq!(
            tls_cross
                .cgus
                .iter()
                .filter(|c| c.ir.contains("= dso_local hidden thread_local global"))
                .count(),
            1
        );
        assert_eq!(
            tls_cross
                .cgus
                .iter()
                .filter(|c| c.ir.contains("= external dso_local hidden thread_local global"))
                .count(),
            1
        );
    }

    #[test]
    fn test_host_clang_verify_multi_ret_let_values_crc_pmull_and_noub() {
        let Ok(clang) = crate::target::find_clang() else {
            return;
        };
        let Ok(host_tgt) = crate::target::resolve_target(&clang, None, None) else {
            return;
        };
        let loc = test_loc("host_verify.rkt", 12, 1);

        let mut hw_attrs = CoreFnAttrs::default();
        if host_tgt.is_arm64() {
            hw_attrs.target_features.push("arm-crc32".into());
            hw_attrs.target_features.push("arm-pmull".into());
        } else if host_tgt.is_x86() {
            hw_attrs.target_features.push("pclmul".into());
        }

        let prog = CoreProg {
            dispatch_tables: vec![],
            imports: vec![],
            fns: vec![
                CoreFn {
                    name: "pair_callee".into(),
                    export: false,
                    params: vec![("c".into(), CoreType::I1), ("x".into(), CoreType::I64)],
                    ret_types: vec![CoreType::I1, CoreType::I64],
                    body: CoreExpr::If {
                        cond: Box::new(CoreExpr::Atom(CoreAtom::Var("c".into(), CoreType::I1))),
                        then_br: Box::new(CoreExpr::Return {
                            vals: vec![
                                CoreExpr::Atom(CoreAtom::Int(0, CoreType::I1)),
                                CoreExpr::BinOp {
                                    op: CoreBinOp::Crc32X,
                                    ty: CoreType::I64,
                                    lhs: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                        "x".into(),
                                        CoreType::I64,
                                    ))),
                                    rhs: Box::new(CoreExpr::VExtract {
                                        vec_ty: CoreType::V2I64,
                                        vec: Box::new(CoreExpr::BinOp {
                                            op: CoreBinOp::Clmul64,
                                            ty: CoreType::I64,
                                            lhs: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                                "x".into(),
                                                CoreType::I64,
                                            ))),
                                            rhs: Box::new(CoreExpr::Atom(CoreAtom::Int(
                                                7,
                                                CoreType::I64,
                                            ))),
                                            loc: loc.clone(),
                                        }),
                                        idx: Box::new(CoreExpr::Atom(CoreAtom::Int(
                                            0,
                                            CoreType::I64,
                                        ))),
                                        loc: loc.clone(),
                                    }),
                                    loc: loc.clone(),
                                },
                            ],
                            loc: loc.clone(),
                        }),
                        else_br: Box::new(CoreExpr::Return {
                            vals: vec![
                                CoreExpr::Atom(CoreAtom::Int(1, CoreType::I1)),
                                CoreExpr::Atom(CoreAtom::Poison(CoreType::I64)),
                            ],
                            loc: loc.clone(),
                        }),
                        tys: vec![CoreType::I1, CoreType::I64],
                        loc: loc.clone(),
                    },
                    loc: loc.clone(),
                    attrs: hw_attrs,
                },
                CoreFn {
                    name: "call_pair".into(),
                    export: true,
                    params: vec![
                        ("c".into(), CoreType::I1),
                        ("p".into(), CoreType::Ptr),
                    ],
                    ret_types: vec![CoreType::I64],
                    body: CoreExpr::Let {
                        name: "v".into(),
                        ty: CoreType::I64,
                        rhs: Box::new(CoreExpr::AtomicLoad {
                            ty: CoreType::I64,
                            addr: Box::new(CoreExpr::PtrAdd {
                                base: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                    "p".into(),
                                    CoreType::Ptr,
                                ))),
                                offset: Box::new(CoreExpr::Atom(CoreAtom::Int(0, CoreType::I64))),
                                loc: loc.clone(),
                            }),
                            order: CoreAtomicOrder::Acquire,
                            loc: loc.clone(),
                        }),
                        body: Box::new(CoreExpr::LetValues {
                            names: vec!["tag".into(), "res".into()],
                            tys: vec![CoreType::I1, CoreType::I64],
                            rhs: Box::new(CoreExpr::Call {
                                fn_name: "pair_callee".into(),
                                args: vec![
                                    CoreExpr::Atom(CoreAtom::Var("c".into(), CoreType::I1)),
                                    CoreExpr::Atom(CoreAtom::Var("v".into(), CoreType::I64)),
                                ],
                                ret_types: vec![CoreType::I1, CoreType::I64],
                                musttail: false,
                                // Intentionally test synthetic Loc::unknown() on a Call under -g!
                                loc: Loc::unknown(),
                            }),
                            body: Box::new(CoreExpr::If {
                                cond: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                    "tag".into(),
                                    CoreType::I1,
                                ))),
                                then_br: Box::new(CoreExpr::Trap {
                                    msg: "aborted".into(),
                                    loc: loc.clone(),
                                }),
                                else_br: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                    "res".into(),
                                    CoreType::I64,
                                ))),
                                tys: vec![CoreType::I64],
                                loc: loc.clone(),
                            }),
                            loc: loc.clone(),
                        }),
                        loc: loc.clone(),
                    },
                    loc,
                    attrs: CoreFnAttrs::default(),
                },
            ],
        };

        // 1. With debug=true, ub_attrs=true, static_cpu_features=None (exercises AArch64 noinline + -g artificial loc on synthetic call!)
        let opts_dbg = LlvmEmitOptions {
            debug: true,
            ub_attrs: true,
            static_cpu_features: None,
            ..Default::default()
        };
        let out_dbg = emit_core_prog_llvm(&prog, &host_tgt, &opts_dbg).unwrap();
        verify_ir_with_clang(&out_dbg.cgus[0].ir, &[]);

        // 2. With debug=true, ub_attrs=false
        let opts_noub = LlvmEmitOptions {
            debug: true,
            ub_attrs: false,
            static_cpu_features: host_tgt.static_cpu_features,
            ..Default::default()
        };
        let out_noub = emit_core_prog_llvm(&prog, &host_tgt, &opts_noub).unwrap();
        verify_ir_with_clang(&out_noub.cgus[0].ir, &[]);
    }

    #[test]
    fn test_single_caller_cgu_colocation() {
        let loc_a = test_loc("mod_a.rkt", 10, 1);
        let loc_b = test_loc("mod_b.rkt", 20, 1);
        let loc_c = test_loc("mod_c.rkt", 30, 1);
        // Specialized single-caller lambda in mod_b and specialized view in mod_c
        // called exclusively from exported entry_a in mod_a must co-locate into
        // mod_a's CGU with internal linkage, even when max_fns_per_cgu == 1.
        let prog = CoreProg {
            dispatch_tables: vec![],
            imports: vec![],
            fns: vec![
                CoreFn {
                    name: "view_lambda__h111111111111".into(),
                    export: false,
                    params: vec![("x".into(), CoreType::I64)],
                    ret_types: vec![CoreType::I64],
                    body: CoreExpr::BinOp {
                        op: CoreBinOp::Add,
                        ty: CoreType::I64,
                        lhs: Box::new(CoreExpr::Atom(CoreAtom::Var("x".into(), CoreType::I64))),
                        rhs: Box::new(CoreExpr::Atom(CoreAtom::Int(7, CoreType::I64))),
                        loc: loc_b.clone(),
                    },
                    loc: loc_b,
                    attrs: CoreFnAttrs::default(),
                },
                CoreFn {
                    name: "with_slice__h222222222222".into(),
                    export: false,
                    params: vec![("x".into(), CoreType::I64)],
                    ret_types: vec![CoreType::I64],
                    body: CoreExpr::Call {
                        fn_name: "view_lambda__h111111111111".into(),
                        args: vec![CoreExpr::Atom(CoreAtom::Var("x".into(), CoreType::I64))],
                        ret_types: vec![CoreType::I64],
                        musttail: false,
                        loc: loc_c.clone(),
                    },
                    loc: loc_c,
                    attrs: CoreFnAttrs::default(),
                },
                CoreFn {
                    name: "local_helper".into(),
                    export: false,
                    params: vec![("x".into(), CoreType::I64)],
                    ret_types: vec![CoreType::I64],
                    body: CoreExpr::Call {
                        fn_name: "with_slice__h222222222222".into(),
                        args: vec![CoreExpr::Atom(CoreAtom::Var("x".into(), CoreType::I64))],
                        ret_types: vec![CoreType::I64],
                        musttail: false,
                        loc: loc_a.clone(),
                    },
                    loc: loc_a.clone(),
                    attrs: CoreFnAttrs::default(),
                },
                CoreFn {
                    name: "entry_a".into(),
                    export: true,
                    params: vec![("x".into(), CoreType::I64)],
                    ret_types: vec![CoreType::I64],
                    body: CoreExpr::Call {
                        fn_name: "local_helper".into(),
                        args: vec![CoreExpr::Atom(CoreAtom::Var("x".into(), CoreType::I64))],
                        ret_types: vec![CoreType::I64],
                        musttail: false,
                        loc: loc_a.clone(),
                    },
                    loc: loc_a.clone(),
                    attrs: CoreFnAttrs::default(),
                },
                CoreFn {
                    name: "entry_a2".into(),
                    export: true,
                    params: vec![("x".into(), CoreType::I64)],
                    ret_types: vec![CoreType::I64],
                    body: CoreExpr::Atom(CoreAtom::Var("x".into(), CoreType::I64)),
                    loc: loc_a,
                    attrs: CoreFnAttrs::default(),
                },
            ],
        };

        let opts = LlvmEmitOptions {
            max_fns_per_cgu: 1,
            inline_small_limit: 0,
            ..Default::default()
        };
        let out = emit_core_prog_llvm(&prog, &x86_target(), &opts).unwrap();
        assert!(out.cgus.len() >= 2);
        let entry_cgu = out
            .cgus
            .iter()
            .find(|c| c.ir.contains("@entry_a("))
            .expect("entry_a CGU");
        assert!(entry_cgu.ir.contains("define internal fastcc noundef i64 @local_helper("));
        assert!(entry_cgu.ir.contains("define internal fastcc noundef i64 @with_slice__h222222222222("));
        assert!(entry_cgu.ir.contains("define internal fastcc noundef i64 @view_lambda__h111111111111("));
    }

    #[test]
    fn test_c_abi_small_int_ext_attrs() {
        let loc = test_loc("c_ext.rkt", 1, 1);
        let mut fn_attrs = CoreFnAttrs::default();
        fn_attrs.c_ret_ext = Some(CExtAttr::ZeroExt);
        fn_attrs.c_param_ext.insert(0, CExtAttr::SignExt);
        let mut imp_param_ext = BTreeMap::new();
        imp_param_ext.insert(0, CExtAttr::ZeroExt);
        let prog = CoreProg {
            dispatch_tables: vec![],
            imports: vec![CoreImport {
                name: "c_helper".into(),
                params: vec![("b".into(), CoreType::I1)],
                ret_type: CoreType::I8,
                attrs: ImportCAttrs::default(),
                c_ret_ext: Some(CExtAttr::ZeroExt),
                c_param_ext: imp_param_ext,
            }],
            fns: vec![CoreFn {
                name: "exported_u8".into(),
                export: true,
                params: vec![("x".into(), CoreType::I8)],
                ret_types: vec![CoreType::I8],
                body: CoreExpr::CallC {
                    fn_name: "c_helper".into(),
                    args: vec![CoreExpr::Atom(CoreAtom::Int(1, CoreType::I1))],
                    ret_type: CoreType::I8,
                    loc: loc.clone(),
                },
                loc,
                attrs: fn_attrs,
            }],
        };

        let opts = LlvmEmitOptions {
            ub_attrs: false,
            ..Default::default()
        };
        let ir_darwin = &emit_core_prog_llvm(&prog, &arm64_target(None), &opts).unwrap().cgus[0].ir;
        assert!(ir_darwin.contains("define zeroext i8 @exported_u8(i8 signext %p.x.0)"));
        assert!(ir_darwin.contains("declare zeroext i8 @c_helper(i1 zeroext)"));
        assert!(ir_darwin.contains("call zeroext i8 @c_helper(i1 zeroext true)"));

        let ir_x86 = &emit_core_prog_llvm(&prog, &x86_target(), &opts).unwrap().cgus[0].ir;
        assert!(ir_x86.contains("define zeroext i8 @exported_u8(i8 signext %p.x.0)"));

        let linux_arm64 = BuildTarget {
            name: "aarch64-unknown-linux-gnu".into(),
            triple: "aarch64-unknown-linux-gnu".into(),
            ..arm64_target(None)
        };
        let ir_linux_arm64 = &emit_core_prog_llvm(&prog, &linux_arm64, &opts).unwrap().cgus[0].ir;
        assert!(ir_linux_arm64.contains("define i8 @exported_u8(i8 %p.x.0)"));
        assert!(ir_linux_arm64.contains("declare i8 @c_helper(i1)"));
    }

    #[test]
    fn test_loop_dispatch_branches_forward_only() {
        let loc = test_loc("machine.rkt", 1, 1);
        let int = |v| CoreExpr::Atom(CoreAtom::Int(v, CoreType::I8));
        let var = |v: &str| CoreExpr::Atom(CoreAtom::Var(v.into(), CoreType::I8));
        let go = |to: CoreExpr| CoreExpr::Continue {
            label: None,
            args: vec![to],
            loc: loc.clone(),
        };
        // 0 goes to 1, 1 back to 0, 2 to the default, and the default to an unknown state.
        // What 3 returns is read after the switch.
        let switch = CoreExpr::Switch {
            ty: CoreType::I8,
            val: Box::new(var("s")),
            cases: vec![
                (vec![0], go(int(1))),
                (vec![1], go(int(0))),
                (vec![2], go(int(-1))),
                (vec![3, 4], int(9)),
            ],
            default: Box::new(go(var("x"))),
            res_tys: vec![CoreType::I8],
            loc: loc.clone(),
        };
        let prog = CoreProg {
            dispatch_tables: vec![],
            imports: vec![],
            fns: vec![CoreFn {
                name: "machine".into(),
                export: true,
                params: vec![("x".into(), CoreType::I8)],
                ret_types: vec![CoreType::I8],
                body: CoreExpr::Loop {
                    label: None,
                    bindings: vec![("s".into(), CoreType::I8, var("x"))],
                    body: Box::new(CoreExpr::Let {
                        name: "r".into(),
                        ty: CoreType::I8,
                        rhs: Box::new(switch),
                        body: Box::new(CoreExpr::Break {
                            label: None,
                            vals: vec![var("r")],
                            loc: loc.clone(),
                        }),
                        loc: loc.clone(),
                    }),
                    res_tys: vec![CoreType::I8],
                    loc: loc.clone(),
                },
                loc: loc.clone(),
                attrs: CoreFnAttrs::default(),
            }],
        };
        let out = emit_core_prog_llvm(&prog, &x86_target(), &LlvmEmitOptions::default()).unwrap();
        let ir = &out.cgus[0].ir;
        // The label after `sw.case.` or `sw.def.` in the switch, by position, and what each
        // arm's block ends with.
        let block = |label: &str| {
            let at = ir.find(&format!("\n{}:\n", label)).expect(label);
            ir[at + 1..].lines().skip(1).take_while(|l| l.starts_with("  ")).collect::<Vec<_>>()
        };
        let labels: Vec<&str> = ["sw.case.", "sw.def."]
            .iter()
            .flat_map(|p| ir.lines().filter(move |l| l.starts_with(p)))
            .map(|l| l.trim_end_matches(':'))
            .collect();
        let [zero, one, two, _, other] = labels[..] else { panic!("{:?}", labels) };
        let header = ir.lines().find(|l| l.starts_with("loop.hdr.")).unwrap().trim_end_matches(':');
        let ends = |l: &str| block(l).last().unwrap().trim_start().to_string();
        assert_eq!(ends(zero), format!("br label %{}", one));
        assert_eq!(ends(one), format!("br label %{}", header));
        assert_eq!(ends(two), format!("br label %{}", other));
        assert_eq!(ends(other), format!("br label %{}", header));
        assert!(block(one)[0].contains(&format!("%{} ], [ 1, %{} ]", header, zero)), "{}", ir);
        assert!(block(other)[0].contains(&format!("%{} ], [ 255, %{} ]", header, two)), "{}", ir);
        assert!(!block(zero).iter().any(|l| l.contains(" = phi ")), "{}", ir);
    }

    #[test]
    fn test_conditional_loop_latch_let_chain_and_scoped_slot_safety() {
        let loc = test_loc("latch.rkt", 1, 1);
        let var64 = |v: &str| CoreExpr::Atom(CoreAtom::Var(v.into(), CoreType::I64));
        let int64 = |n: i128| CoreExpr::Atom(CoreAtom::Int(n, CoreType::I64));

        // Positive case: void Loop with ScopedSlot + trailing Break + tail If with Let(SubNuw) -> Continue.
        let tail_if = CoreExpr::If {
            cond: Box::new(CoreExpr::BinOp {
                op: CoreBinOp::UGt,
                ty: CoreType::I64,
                lhs: Box::new(var64("i")),
                rhs: Box::new(var64("m")),
                loc: loc.clone(),
            }),
            then_br: Box::new(CoreExpr::Let {
                name: "next_i".into(),
                ty: CoreType::I64,
                rhs: Box::new(CoreExpr::BinOp {
                    op: CoreBinOp::SubNuw,
                    ty: CoreType::I64,
                    lhs: Box::new(var64("i")),
                    rhs: Box::new(var64("m")),
                    loc: loc.clone(),
                }),
                body: Box::new(CoreExpr::Continue {
                    label: Some("sift".into()),
                    args: vec![var64("next_i")],
                    loc: loc.clone(),
                }),
                loc: loc.clone(),
            }),
            else_br: Box::new(CoreExpr::Begin {
                exprs: vec![],
                loc: loc.clone(),
            }),
            tys: vec![],
            loc: loc.clone(),
        };

        let pos_fn = CoreFn {
            name: "tail_latch".into(),
            export: true,
            params: vec![
                ("j".into(), CoreType::I64),
                ("m".into(), CoreType::I64),
            ],
            ret_types: vec![],
            body: CoreExpr::Loop {
                label: Some("sift".into()),
                bindings: vec![("i".into(), CoreType::I64, var64("j"))],
                body: Box::new(CoreExpr::Begin {
                    exprs: vec![
                        CoreExpr::ScopedSlot {
                            name: "tmp".into(),
                            size: 8,
                            align: 8,
                            body: Box::new(tail_if.clone()),
                            loc: loc.clone(),
                        },
                        CoreExpr::Break {
                            label: Some("sift".into()),
                            vals: vec![],
                            loc: loc.clone(),
                        },
                    ],
                    loc: loc.clone(),
                }),
                res_tys: vec![],
                loc: loc.clone(),
            },
            loc: loc.clone(),
            attrs: CoreFnAttrs::default(),
        };

        // Negative case: non-tail If inside ScopedSlot followed by a store to the slot before Break
        // MUST NOT fold into a conditional latch or end `tmp`'s lifetime before the store!
        let neg_fn = CoreFn {
            name: "nontail_slot".into(),
            export: true,
            params: vec![
                ("j".into(), CoreType::I64),
                ("m".into(), CoreType::I64),
            ],
            ret_types: vec![],
            body: CoreExpr::Loop {
                label: Some("sift".into()),
                bindings: vec![("i".into(), CoreType::I64, var64("j"))],
                body: Box::new(CoreExpr::Begin {
                    exprs: vec![
                        CoreExpr::ScopedSlot {
                            name: "tmp".into(),
                            size: 8,
                            align: 8,
                            body: Box::new(CoreExpr::Begin {
                                exprs: vec![
                                    tail_if,
                                    CoreExpr::Store {
                                        ty: CoreType::I64,
                                        addr: Box::new(CoreExpr::Atom(CoreAtom::Var(
                                            "tmp".into(),
                                            CoreType::Ptr,
                                        ))),
                                        val: Box::new(int64(42)),
                                        align: 8,
                                        loc: loc.clone(),
                                    },
                                ],
                                loc: loc.clone(),
                            }),
                            loc: loc.clone(),
                        },
                        CoreExpr::Break {
                            label: Some("sift".into()),
                            vals: vec![],
                            loc: loc.clone(),
                        },
                    ],
                    loc: loc.clone(),
                }),
                res_tys: vec![],
                loc: loc.clone(),
            },
            loc: loc.clone(),
            attrs: CoreFnAttrs::default(),
        };

        let prog = CoreProg {
            dispatch_tables: vec![],
            imports: vec![],
            fns: vec![pos_fn, neg_fn],
        };
        let out = emit_core_prog_llvm(&prog, &x86_target(), &LlvmEmitOptions::default()).unwrap();
        let ir = &out.cgus[0].ir;

        // In `tail_latch`: speculative `sub i64` (no `nuw`), lifetime.end before direct br i1 to loop.hdr/loop.exit!
        let pos_start = ir.find("define void @tail_latch(").unwrap();
        let neg_start = ir.find("define void @nontail_slot(").unwrap();
        let pos_ir = &ir[pos_start..neg_start];
        let neg_ir = &ir[neg_start..];

        assert!(pos_ir.contains(" = sub i64 "), "expected poison-free sub:\n{}", pos_ir);
        assert!(!pos_ir.contains("sub nuw"), "must strip nuw on speculative sub:\n{}", pos_ir);
        assert!(
            pos_ir.contains("label %loop.hdr.0, label %loop.exit.1"),
            "expected direct conditional latch branch:\n{}",
            pos_ir
        );

        // In `nontail_slot`: `store i64 42` MUST occur BEFORE `lifetime.end` on the fallthrough path!
        assert!(
            !neg_ir.contains("label %loop.hdr.0, label %loop.exit.1"),
            "non-tail If with active ScopedSlot must not fold into latch:\n{}",
            neg_ir
        );
        assert!(neg_ir.contains("store i64 42, ptr %slot."), "{}", neg_ir);
    }

    #[test]
    fn test_multi_var_dispatch_loop_shared_latch_and_sole_caller_inlinehint() {
        let loc_a = test_loc("a.rkt", 1, 1);
        let loc_b = test_loc("b.rkt", 1, 1);
        let int8 = |v| CoreExpr::Atom(CoreAtom::Int(v, CoreType::I8));
        let int64 = |v| CoreExpr::Atom(CoreAtom::Int(v, CoreType::I64));
        let var8 = |v: &str| CoreExpr::Atom(CoreAtom::Var(v.into(), CoreType::I8));
        let var64 = |v: &str| CoreExpr::Atom(CoreAtom::Var(v.into(), CoreType::I64));

        // 2-variable state machine with 2 backedges: arm 1 updates both (st, acc), arm 2 keeps acc invariant.
        let sw = CoreExpr::Switch {
            ty: CoreType::I8,
            val: Box::new(var8("st")),
            cases: vec![
                (
                    vec![0],
                    CoreExpr::Continue {
                        label: None,
                        args: vec![int8(1), var64("acc")],
                        loc: loc_a.clone(),
                    },
                ),
                (
                    vec![1],
                    CoreExpr::Continue {
                        label: None,
                        args: vec![
                            int8(0),
                            CoreExpr::BinOp {
                                op: CoreBinOp::Add,
                                ty: CoreType::I64,
                                lhs: Box::new(var64("acc")),
                                rhs: Box::new(int64(1)),
                                loc: loc_a.clone(),
                            },
                        ],
                        loc: loc_a.clone(),
                    },
                ),
                (
                    vec![2],
                    CoreExpr::Continue {
                        label: None,
                        args: vec![int8(0), var64("acc")],
                        loc: loc_a.clone(),
                    },
                ),
            ],
            default: Box::new(CoreExpr::Break {
                label: None,
                vals: vec![var64("acc")],
                loc: loc_a.clone(),
            }),
            res_tys: vec![CoreType::I64],
            loc: loc_a.clone(),
        };

        let prog = CoreProg {
            dispatch_tables: vec![],
            imports: vec![],
            fns: vec![
                CoreFn {
                    name: "helper_state".into(),
                    export: false,
                    params: vec![("s".into(), CoreType::I8)],
                    ret_types: vec![CoreType::I64],
                    body: CoreExpr::Loop {
                        label: None,
                        bindings: vec![
                            ("st".into(), CoreType::I8, var8("s")),
                            ("acc".into(), CoreType::I64, int64(0)),
                        ],
                        body: Box::new(sw),
                        res_tys: vec![CoreType::I64],
                        loc: loc_a.clone(),
                    },
                    loc: loc_a,
                    attrs: CoreFnAttrs::default(),
                },
                CoreFn {
                    name: "run_state".into(),
                    export: true,
                    params: vec![("s".into(), CoreType::I8)],
                    ret_types: vec![CoreType::I64],
                    body: CoreExpr::Call {
                        fn_name: "helper_state".into(),
                        args: vec![var8("s")],
                        ret_types: vec![CoreType::I64],
                        musttail: false,
                        loc: loc_b.clone(),
                    },
                    loc: loc_b,
                    attrs: CoreFnAttrs::default(),
                },
            ],
        };

        let opts = LlvmEmitOptions {
            inline_small_limit: 96,
            ..Default::default()
        };
        let out = emit_core_prog_llvm(&prog, &x86_target(), &opts).unwrap();
        assert_eq!(out.cgus.len(), 2, "expected 2 CGUs");
        let caller_cgu = out.cgus.iter().find(|c| c.ir.contains("define i64 @run_state(")).unwrap();
        assert!(
            caller_cgu.ir.contains("define available_externally fastcc noundef i64 @helper_state(")
                && caller_cgu.ir.contains("inlinehint"),
            "expected sole-caller available_externally with inlinehint:\n{}",
            caller_cgu.ir
        );
        assert!(
            caller_cgu.ir.contains("loop.latch."),
            "expected shared loop.latch for multi-var dispatch loop:\n{}",
            caller_cgu.ir
        );
        let hdr_phi_line = caller_cgu
            .ir
            .lines()
            .find(|l| l.contains(" = phi i8 ") && l.contains("%entry"))
            .unwrap();
        assert!(
            hdr_phi_line.contains("%loop.latch.") && !hdr_phi_line.contains("sw.case."),
            "loop header should receive a single backedge from loop.latch:\n{}",
            hdr_phi_line
        );
    }

    #[test]
    fn test_preserve_none_only_where_target_supports_it() {
        let prog = CoreProg {
            imports: vec![],
            fns: vec![],
            dispatch_tables: vec![],
        };
        let cc = |tgt: &BuildTarget, sanitize: Option<&str>| {
            let opts = LlvmEmitOptions {
                sanitize: sanitize.map(str::to_string),
                ..Default::default()
            };
            ProgramNameTables::build(&prog, &opts).cc_prefix_for_cc(CallConv::PreserveNone, tgt)
        };
        assert_eq!(cc(&arm64_target(None), None), "preserve_nonecc ");
        assert_eq!(cc(&arm64_target(None), Some("address")), "fastcc ");
        assert_eq!(cc(&x86_target(), None), "fastcc ");
        assert_eq!(cc(&wasm32_target(), None), "fastcc ");

        let old_clang = BuildTarget { preserve_none: false, ..arm64_target(None) };
        assert_eq!(cc(&old_clang, None), "fastcc ");
    }

    #[test]
    fn test_coverage_guided_ir_and_runtime_link_with_clang() {
        let loc_sut = test_loc("sut.rkt", 10, 1);
        let loc_prop = test_loc("bedrock/std/prop.rkt", 20, 1);
        let loc_dst = test_loc("bedrock/std/dst.rkt", 30, 1);

        let mut pure_attrs = CoreFnAttrs::default();
        pure_attrs.memory = Some(MemoryAttr::None);

        let prog = CoreProg {
            dispatch_tables: vec![],
            imports: vec![
                CoreImport {
                    name: "bedrock_dst_state".into(),
                    params: vec![("tag".into(), CoreType::I64), ("h".into(), CoreType::I64)],
                    ret_type: CoreType::Void,
                    attrs: ImportCAttrs::default(),
                    c_ret_ext: None,
                    c_param_ext: BTreeMap::new(),
                },
                CoreImport {
                    name: "bedrock_dst_assert".into(),
                    params: vec![
                        ("sid".into(), CoreType::I64),
                        ("kind".into(), CoreType::I32),
                        ("cond".into(), CoreType::I32),
                        ("name".into(), CoreType::Ptr),
                        ("nlen".into(), CoreType::I64),
                    ],
                    ret_type: CoreType::Void,
                    attrs: ImportCAttrs::default(),
                    c_ret_ext: None,
                    c_param_ext: BTreeMap::new(),
                },
            ],
            fns: vec![
                // SUT function with If, Switch, Loop, and integer comparison + memory(none)
                CoreFn {
                    name: "sut_check".into(),
                    export: true,
                    params: vec![("x".into(), CoreType::I64), ("y".into(), CoreType::I32)],
                    ret_types: vec![CoreType::I64],
                    body: CoreExpr::Loop {
                        label: Some("outer".into()),
                        bindings: vec![("i".into(), CoreType::I64, CoreExpr::Atom(CoreAtom::Int(0, CoreType::I64)))],
                        body: Box::new(CoreExpr::If {
                            cond: Box::new(CoreExpr::BinOp {
                                op: CoreBinOp::ULt,
                                ty: CoreType::I64,
                                lhs: Box::new(CoreExpr::Atom(CoreAtom::Var("i".into(), CoreType::I64))),
                                rhs: Box::new(CoreExpr::Atom(CoreAtom::Int(4, CoreType::I64))),
                                loc: loc_sut.clone(),
                            }),
                            then_br: Box::new(CoreExpr::Switch {
                                ty: CoreType::I32,
                                val: Box::new(CoreExpr::Atom(CoreAtom::Var("y".into(), CoreType::I32))),
                                cases: vec![(
                                    vec![1],
                                    CoreExpr::Continue {
                                        label: Some("outer".into()),
                                        args: vec![CoreExpr::BinOp {
                                            op: CoreBinOp::Add,
                                            ty: CoreType::I64,
                                            lhs: Box::new(CoreExpr::Atom(CoreAtom::Var("i".into(), CoreType::I64))),
                                            rhs: Box::new(CoreExpr::Atom(CoreAtom::Int(1, CoreType::I64))),
                                            loc: loc_sut.clone(),
                                        }],
                                        loc: loc_sut.clone(),
                                    },
                                )],
                                default: Box::new(CoreExpr::Break {
                                    label: Some("outer".into()),
                                    vals: vec![CoreExpr::If {
                                        cond: Box::new(CoreExpr::BinOp {
                                            op: CoreBinOp::Eq,
                                            ty: CoreType::I64,
                                            lhs: Box::new(CoreExpr::Atom(CoreAtom::Var("x".into(), CoreType::I64))),
                                            rhs: Box::new(CoreExpr::Atom(CoreAtom::Int(0x1337, CoreType::I64))),
                                            loc: loc_sut.clone(),
                                        }),
                                        then_br: Box::new(CoreExpr::Atom(CoreAtom::Int(1, CoreType::I64))),
                                        else_br: Box::new(CoreExpr::Atom(CoreAtom::Int(0, CoreType::I64))),
                                        tys: vec![CoreType::I64],
                                        loc: loc_sut.clone(),
                                    }],
                                    loc: loc_sut.clone(),
                                }),
                                res_tys: vec![CoreType::I64],
                                loc: loc_sut.clone(),
                            }),
                            else_br: Box::new(CoreExpr::Begin {
                                exprs: vec![
                                    CoreExpr::CallC {
                                        fn_name: "bedrock_dst_state".into(),
                                        args: vec![
                                            CoreExpr::Atom(CoreAtom::Int(1, CoreType::I64)),
                                            CoreExpr::Atom(CoreAtom::Var("x".into(), CoreType::I64)),
                                        ],
                                        ret_type: CoreType::Void,
                                        loc: loc_sut.clone(),
                                    },
                                    CoreExpr::Atom(CoreAtom::Var("i".into(), CoreType::I64)),
                                ],
                                loc: loc_sut.clone(),
                            }),
                            tys: vec![CoreType::I64],
                            loc: loc_sut.clone(),
                        }),
                        res_tys: vec![CoreType::I64],
                        loc: loc_sut.clone(),
                    },
                    loc: loc_sut.clone(),
                    attrs: pure_attrs,
                },
                // Skipped synthetic wrapper & stdlib prop/dst helpers
                CoreFn {
                    name: "__bedrock_test_0".into(),
                    export: true,
                    params: vec![],
                    ret_types: vec![CoreType::I32],
                    body: CoreExpr::Atom(CoreAtom::Int(1, CoreType::I32)),
                    loc: loc_sut,
                    attrs: CoreFnAttrs::default(),
                },
                CoreFn {
                    name: "prop_internal".into(),
                    export: false,
                    params: vec![("v".into(), CoreType::I64)],
                    ret_types: vec![CoreType::I64],
                    body: CoreExpr::Atom(CoreAtom::Var("v".into(), CoreType::I64)),
                    loc: loc_prop,
                    attrs: CoreFnAttrs::default(),
                },
                CoreFn {
                    name: "dst_internal".into(),
                    export: false,
                    params: vec![("v".into(), CoreType::I64)],
                    ret_types: vec![CoreType::I64],
                    body: CoreExpr::Atom(CoreAtom::Var("v".into(), CoreType::I64)),
                    loc: loc_dst,
                    attrs: CoreFnAttrs::default(),
                },
            ],
        };

        let host_tgt = crate::target::find_clang()
            .and_then(|c| crate::target::resolve_target(&c, None, None))
            .unwrap_or_else(|_| x86_target());

        // 1. coverage_guided: false => zero coverage IR symbols!
        let off_opts = LlvmEmitOptions {
            whole_program: true,
            coverage_guided: false,
            ..Default::default()
        };
        let out_off = emit_core_prog_llvm(&prog, &host_tgt, &off_opts).unwrap();
        let ir_off = &out_off.cgus[0].ir;
        assert!(!ir_off.contains("__bedrock_cov_map"));
        assert!(!ir_off.contains("__bedrock_cov_prev"));
        assert!(!ir_off.contains("bedrock_cov_cmp"));

        // 2. coverage_guided: true => instruments sut_check, skips __bedrock_test_0 & prop/dst.rkt,
        //    suppresses memory(none) on sut_check, and verifies cleanly with clang (with & without -g)!
        for dbg in [false, true] {
            let on_opts = LlvmEmitOptions {
                whole_program: true,
                debug: dbg,
                ub_attrs: true,
                coverage_guided: true,
                ..Default::default()
            };
            let out_on = emit_core_prog_llvm(&prog, &host_tgt, &on_opts).unwrap();
            let ir_on = &out_on.cgus[0].ir;
            assert!(ir_on.contains("@__bedrock_cov_map = external global [65536 x i8]"));
            assert!(ir_on.contains("@__bedrock_cov_prev = external global i32"));
            assert!(ir_on.contains("declare void @bedrock_cov_cmp(i32, i64, i64)"));
            assert!(ir_on.contains("declare i8 @llvm.uadd.sat.i8(i8, i8)"));
            assert!(ir_on.contains("call void @bedrock_cov_cmp("));
            // Instrumented sut_check must NOT retain `memory(none)`!
            let sut_hdr = ir_on
                .lines()
                .find(|l| l.contains("@sut_check("))
                .expect("sut_check header");
            assert!(
                !sut_hdr.contains("memory(none)"),
                "instrumented function must not carry memory(none): {}",
                sut_hdr
            );
            // Skipped wrapper __bedrock_test_0 must NOT touch __bedrock_cov_map
            let wrap_body = ir_on
                .split("@__bedrock_test_0(")
                .nth(1)
                .unwrap()
                .split("\n}\n")
                .next()
                .unwrap();
            assert!(!wrap_body.contains("__bedrock_cov_map"));

            verify_ir_with_clang(ir_on, &[]);
        }

        // 3. Verify linking instrumented LLVM IR + runtime.rs weak DST_C + prop_runner strong
        //    C_DST_RUNTIME_PRELUDE via real clang succeeds with zero duplicate symbol errors!
        if let Ok(clang) = crate::target::find_clang() {
            let on_opts = LlvmEmitOptions {
                whole_program: true,
                coverage_guided: true,
                ..Default::default()
            };
            let out_on = emit_core_prog_llvm(&prog, &host_tgt, &on_opts).unwrap();
            let rt_src = crate::kernel::runtime::emit_c_runtime_source(&out_on.needed_runtime_syms)
                .expect("runtime source for bedrock_dst_state");
            let tmp = std::env::temp_dir().join(format!(
                "bedrock-cov-link-test-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&tmp);
            std::fs::create_dir_all(&tmp).unwrap();
            let ll_p = tmp.join("sut.ll");
            let rt_p = tmp.join("rt.c");
            let main_p = tmp.join("main.c");
            let exe_p = tmp.join("cov_test");
            std::fs::write(&ll_p, &out_on.cgus[0].ir).unwrap();
            std::fs::write(&rt_p, &rt_src).unwrap();
            let main_c = format!(
                "#include <stdio.h>\n#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n{}\n\
                 extern int64_t sut_check(int64_t, int32_t);\n\
                 int main(void) {{\n\
                   dst_reset_campaign();\n\
                   dst_reset_trial(~0ULL, 0, 1);\n\
                   int64_t r = sut_check(0x1337, 1);\n\
                   int edges = 0;\n\
                   for (int i = 0; i < 65536; i++) if (__bedrock_cov_map[i]) edges++;\n\
                   int states = 0;\n\
                   for (int i = 0; i < 16384; i++) if (g_dst_state_map[i]) states++;\n\
                   return (r == 4 && edges >= 2 && g_cov_cmp_dirty && states == 1) ? 0 : 1;\n\
                 }}\n",
                crate::prop_runner::C_DST_RUNTIME_PRELUDE
            );
            std::fs::write(&main_p, main_c).unwrap();
            let link_out = std::process::Command::new(&clang)
                .args(["-O1", "-Wno-override-module"])
                .arg(&ll_p)
                .arg(&rt_p)
                .arg(&main_p)
                .arg("-o")
                .arg(&exe_p)
                .output()
                .expect("run clang link");
            assert!(
                link_out.status.success(),
                "clang link failed:\n{}",
                String::from_utf8_lossy(&link_out.stderr)
            );
            let run_out = std::process::Command::new(&exe_p)
                .output()
                .expect("run cov_test");
            let _ = std::fs::remove_dir_all(&tmp);
            assert!(
                run_out.status.success(),
                "cov_test returned non-zero (expected live edge + cmp + dst_state signals)"
            );
        }
    }
}
