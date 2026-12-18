//! Direct multi-CGU LLVM IR emitter for `#lang bedrock/abi`.
//!
//! Splits functions and globals by source `.brk` file (`unit_id`) so editing one
//! `.brk` file only regenerates and recompiles that single CGU!

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;

use crate::abi::parse::{
    align_up, AbiExpr, AbiFn, AbiProgram, AbiType, AtomicOp, AtomicOrdering, BinOp, FnKind, FnSig,
    GlobalDecl, InlinePolicy, OverflowOp, StaticDatum, StorageScope, StructLayout, Terminator,
    UnOp,
};
use crate::sexpr::Loc;
use crate::sha256::sha256_hex;

#[derive(Clone, Debug)]
pub struct EmitOptions {
    pub triple: String,
    pub datalayout: String,
    pub pointer_size: usize,
    pub ub_attrs: bool,
    pub sanitize: Option<String>, // "thread" | "address"
    pub frame_pointers: bool,
    pub whole_program: bool,
    pub opt_level: String,
    pub debug: bool,
}

#[allow(dead_code)]
pub struct EmittedCgu {
    pub id: String,
    pub ir: String,
}

pub fn emit_abi_llvm(prog: &AbiProgram, opts: &EmitOptions) -> Vec<EmittedCgu> {
    let tables = NameTables::build(prog);
    if opts.whole_program || prog.units_order.len() <= 1 {
        let all_fns: Vec<usize> = (0..prog.fns.len()).collect();
        let all_globals: Vec<&GlobalDecl> = {
            let mut gs: Vec<&GlobalDecl> = prog.globals.values().collect();
            gs.sort_by(|a, b| a.name.cmp(&b.name));
            gs
        };
        let source_name = if opts.whole_program {
            "bedrock-abi-whole"
        } else {
            prog.units_order
                .first()
                .map(|s| s.as_str())
                .unwrap_or("bedrock-abi-whole")
        };
        let empty_fns: HashSet<usize> = HashSet::new();
        let empty_globs: HashSet<&str> = HashSet::new();
        let ir = emit_unit(
            prog,
            &tables,
            opts,
            source_name,
            &all_fns,
            &empty_fns,
            &empty_fns,
            &empty_fns,
            &empty_globs,
            &all_globals,
            true,
        );
        return vec![EmittedCgu {
            id: "all".to_string(),
            ir,
        }];
    }

    // Group functions and globals by unit_id (each `.brk` file = 1 CGU)
    let mut fns_by_unit: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, f) in prog.fns.iter().enumerate() {
        fns_by_unit.entry(f.unit_id.as_str()).or_default().push(idx);
    }
    let mut globs_by_unit: HashMap<&str, Vec<&GlobalDecl>> = HashMap::new();
    for g in prog.globals.values() {
        globs_by_unit.entry(g.unit_id.as_str()).or_default().push(g);
    }
    for gs in globs_by_unit.values_mut() {
        gs.sort_by(|a, b| a.name.cmp(&b.name));
    }

    // Identify cross-CGU `#:inline always` internal helpers (for `available_externally`
    // replication) and all cross-CGU function/callback/global references (so purely
    // unit-local definitions get `internal` linkage while cross-CGU callees get
    // `dso_local hidden`).
    let fn_idx_by_name: HashMap<&str, usize> = prog
        .fns
        .iter()
        .enumerate()
        .map(|(i, f)| (f.name.as_str(), i))
        .collect();
    let mut fn_idx_by_csym: HashMap<&str, usize> = HashMap::new();
    for (i, f) in prog.fns.iter().enumerate() {
        if let Some(csym) = &f.c_symbol {
            fn_idx_by_csym.insert(csym.as_str(), i);
        }
    }

    let mut direct_calls: Vec<Vec<usize>> = vec![Vec::new(); prog.fns.len()];
    let mut fn_ptr_refs: Vec<Vec<usize>> = vec![Vec::new(); prog.fns.len()];
    let mut global_refs: Vec<Vec<&str>> = vec![Vec::new(); prog.fns.len()];
    for (idx, f) in prog.fns.iter().enumerate() {
        let mut called = HashSet::new();
        let mut ptrs = HashSet::new();
        let mut globs = HashSet::new();
        collect_refs_in_fn(
            f,
            &fn_idx_by_name,
            &fn_idx_by_csym,
            &mut called,
            &mut ptrs,
            &mut globs,
        );
        let mut vc: Vec<usize> = called.into_iter().collect();
        vc.sort_unstable();
        direct_calls[idx] = vc;
        let mut vp: Vec<usize> = ptrs.into_iter().collect();
        vp.sort_unstable();
        fn_ptr_refs[idx] = vp;
        let mut vg: Vec<&str> = globs.into_iter().collect();
        vg.sort_unstable();
        global_refs[idx] = vg;
    }

    let allow_cross_inline = matches!(opts.opt_level.as_str(), "-O2" | "-O3");

    // Prepare CGU plans and collect cross-CGU escaping functions/globals & replicated fns
    struct UnitPlan<'a> {
        id: String,
        unit_fns: Vec<usize>,
        avail_ext: HashSet<usize>,
        own_globals: Vec<&'a GlobalDecl>,
    }

    let mut cross_cgu_fns: HashSet<usize> = HashSet::new();
    let mut replicated_fns: HashSet<usize> = HashSet::new();
    let mut cross_cgu_globals: HashSet<&str> = HashSet::new();
    let mut plans = Vec::new();
    for uid in &prog.units_order {
        let own_fns = fns_by_unit.get(uid.as_str()).cloned().unwrap_or_default();
        let own_globs = globs_by_unit.get(uid.as_str()).cloned().unwrap_or_default();
        if own_fns.is_empty() && own_globs.is_empty() {
            continue;
        }
        let own_set: HashSet<usize> = own_fns.iter().copied().collect();
        let own_glob_set: HashSet<&str> = own_globs.iter().map(|g| g.name.as_str()).collect();
        let mut avail_ext: HashSet<usize> = HashSet::new();
        if allow_cross_inline {
            let mut wl: Vec<usize> = Vec::new();
            for &fi in &own_fns {
                for &callee in &direct_calls[fi] {
                    if !own_set.contains(&callee) {
                        wl.push(callee);
                    }
                }
            }
            while let Some(ci) = wl.pop() {
                let cf = &prog.fns[ci];
                if cf.kind == FnKind::Internal
                    && cf.inline == InlinePolicy::Always
                    && !own_set.contains(&ci)
                    && avail_ext.insert(ci)
                {
                    for &sub in &direct_calls[ci] {
                        if !own_set.contains(&sub) && !avail_ext.contains(&sub) {
                            wl.push(sub);
                        }
                    }
                }
            }
        }
        let mut unit_fns = own_fns;
        let mut ext_sorted: Vec<usize> = avail_ext.iter().copied().collect();
        ext_sorted.sort_unstable();
        unit_fns.extend(ext_sorted);

        for &fi in &unit_fns {
            for &ref_idx in direct_calls[fi].iter().chain(fn_ptr_refs[fi].iter()) {
                if !own_set.contains(&ref_idx) {
                    cross_cgu_fns.insert(ref_idx);
                }
            }
            for &gname in &global_refs[fi] {
                if !own_glob_set.contains(gname) {
                    cross_cgu_globals.insert(gname);
                }
            }
        }
        for &ci in &avail_ext {
            cross_cgu_fns.insert(ci);
            replicated_fns.insert(ci);
        }

        plans.push(UnitPlan {
            id: uid.clone(),
            unit_fns,
            avail_ext,
            own_globals: own_globs,
        });
    }

    // Emit all CGUs in parallel across CPU cores!
    let mut results: Vec<Option<EmittedCgu>> = (0..plans.len()).map(|_| None).collect();
    std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(plans.len());
        let cross_fns_ref = &cross_cgu_fns;
        let rep_fns_ref = &replicated_fns;
        let cross_globs_ref = &cross_cgu_globals;
        for (i, plan) in plans.iter().enumerate() {
            let tables_ref = &tables;
            handles.push((
                i,
                s.spawn(move || EmittedCgu {
                    id: plan.id.clone(),
                    ir: emit_unit(
                        prog,
                        tables_ref,
                        opts,
                        &plan.id,
                        &plan.unit_fns,
                        &plan.avail_ext,
                        cross_fns_ref,
                        rep_fns_ref,
                        cross_globs_ref,
                        &plan.own_globals,
                        false,
                    ),
                }),
            ));
        }
        for (i, h) in handles {
            results[i] = Some(h.join().expect("codegen thread panicked"));
        }
    });

    results.into_iter().map(|r| r.unwrap()).collect()
}

fn collect_refs_in_fn<'a>(
    f: &'a AbiFn,
    fn_idx_by_name: &HashMap<&str, usize>,
    fn_idx_by_csym: &HashMap<&str, usize>,
    out_calls: &mut HashSet<usize>,
    out_ptrs: &mut HashSet<usize>,
    out_globals: &mut HashSet<&'a str>,
) {
    for e in &f.param_inits {
        collect_refs_in_expr(
            e,
            fn_idx_by_name,
            fn_idx_by_csym,
            out_calls,
            out_ptrs,
            out_globals,
        );
    }
    for b in &f.blocks {
        for (e, _) in &b.stmts {
            collect_refs_in_expr(
                e,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            );
        }
        match &b.term {
            Terminator::Return(e) => collect_refs_in_expr(
                e,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            ),
            Terminator::Jump(_) => {}
            Terminator::Branch { cond, .. } => collect_refs_in_expr(
                cond,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            ),
            Terminator::Switch { selector, .. } => collect_refs_in_expr(
                selector,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            ),
        }
    }
}

fn collect_refs_in_expr<'a>(
    e: &'a AbiExpr,
    fn_idx_by_name: &HashMap<&str, usize>,
    fn_idx_by_csym: &HashMap<&str, usize>,
    out_calls: &mut HashSet<usize>,
    out_ptrs: &mut HashSet<usize>,
    out_globals: &mut HashSet<&'a str>,
) {
    match e {
        AbiExpr::Call { target, args, .. } => {
            if let Some(&idx) = fn_idx_by_name.get(target.as_str()) {
                out_calls.insert(idx);
            }
            for a in args {
                collect_refs_in_expr(
                    a,
                    fn_idx_by_name,
                    fn_idx_by_csym,
                    out_calls,
                    out_ptrs,
                    out_globals,
                );
            }
        }
        AbiExpr::FnPtr { c_symbol, .. } => {
            if let Some(&idx) = fn_idx_by_csym.get(c_symbol.as_str()) {
                out_ptrs.insert(idx);
            }
        }
        AbiExpr::GlobalAddr(name, _) => {
            out_globals.insert(name.as_str());
        }
        AbiExpr::Seq(es, _) | AbiExpr::ShortAnd(es) | AbiExpr::ShortOr(es) => {
            for x in es {
                collect_refs_in_expr(
                    x,
                    fn_idx_by_name,
                    fn_idx_by_csym,
                    out_calls,
                    out_ptrs,
                    out_globals,
                );
            }
        }
        AbiExpr::Let { rhs, body, .. } => {
            collect_refs_in_expr(
                rhs,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            );
            collect_refs_in_expr(
                body,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            );
        }
        AbiExpr::If {
            cond,
            then_br,
            else_br,
            ..
        } => {
            collect_refs_in_expr(
                cond,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            );
            collect_refs_in_expr(
                then_br,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            );
            collect_refs_in_expr(
                else_br,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            );
        }
        AbiExpr::BinOp { lhs, rhs, .. } => {
            collect_refs_in_expr(
                lhs,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            );
            collect_refs_in_expr(
                rhs,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            );
        }
        AbiExpr::UnOp { arg, .. }
        | AbiExpr::FieldAddr { base: arg, .. }
        | AbiExpr::RValueField { target: arg, .. }
        | AbiExpr::PtrRead { addr: arg, .. }
        | AbiExpr::MemClear { addr: arg, .. } => {
            collect_refs_in_expr(
                arg,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            );
        }
        AbiExpr::PtrAdd { base, index, .. } | AbiExpr::ArrayIndex { base, index, .. } => {
            collect_refs_in_expr(
                base,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            );
            collect_refs_in_expr(
                index,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            );
        }
        AbiExpr::PtrWrite { addr, val, .. } => {
            collect_refs_in_expr(
                addr,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            );
            collect_refs_in_expr(
                val,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            );
        }
        AbiExpr::MemCopy { dst, src, .. } => {
            collect_refs_in_expr(
                dst,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            );
            collect_refs_in_expr(
                src,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            );
        }
        AbiExpr::VariadicCall { args, .. } => {
            for a in args {
                collect_refs_in_expr(
                    a,
                    fn_idx_by_name,
                    fn_idx_by_csym,
                    out_calls,
                    out_ptrs,
                    out_globals,
                );
            }
        }
        AbiExpr::Invoke { callee, args, .. } => {
            collect_refs_in_expr(
                callee,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            );
            for a in args {
                collect_refs_in_expr(
                    a,
                    fn_idx_by_name,
                    fn_idx_by_csym,
                    out_calls,
                    out_ptrs,
                    out_globals,
                );
            }
        }
        AbiExpr::Atomic { addr, val, .. } => {
            collect_refs_in_expr(
                addr,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            );
            if let Some(v) = val {
                collect_refs_in_expr(
                    v,
                    fn_idx_by_name,
                    fn_idx_by_csym,
                    out_calls,
                    out_ptrs,
                    out_globals,
                );
            }
        }
        AbiExpr::Overflow { a, b, out: o, .. } => {
            collect_refs_in_expr(
                a,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            );
            collect_refs_in_expr(
                b,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            );
            collect_refs_in_expr(
                o,
                fn_idx_by_name,
                fn_idx_by_csym,
                out_calls,
                out_ptrs,
                out_globals,
            );
        }
        _ => {}
    }
}

struct NameTables {
    /// Map function source name -> LLVM symbol name (without leading '@')
    fn_llvm_name: HashMap<String, String>,
    /// Map top-level global name -> LLVM symbol name (without leading '@')
    global_llvm_name: HashMap<String, String>,
    /// Deterministic map C symbol -> signature source name (for `ref_fn_ptr`)
    sig_by_csym: HashMap<String, String>,
}

fn disambiguate_sym(base: String, orig: &str, used: &mut HashSet<String>) -> String {
    if used.insert(base.clone()) {
        base
    } else {
        let h = &sha256_hex(orig.as_bytes())[..8];
        let cand0 = format!("{}_h{}", base, h);
        if used.insert(cand0.clone()) {
            cand0
        } else {
            let mut n = 2usize;
            loop {
                let cand = format!("{}_h{}_{}", base, h, n);
                if used.insert(cand.clone()) {
                    break cand;
                }
                n += 1;
            }
        }
    }
}

impl NameTables {
    fn build(prog: &AbiProgram) -> Self {
        let mut fn_llvm_name = HashMap::new();
        let mut used: HashSet<String> = HashSet::new();

        // Reserve C imports, ExportC, and Callback symbols verbatim first (deterministic order)
        let mut sorted_imports: Vec<_> = prog.imports.values().collect();
        sorted_imports.sort_by(|a, b| a.name.cmp(&b.name));
        for imp in sorted_imports {
            used.insert(imp.c_name.clone());
            fn_llvm_name.insert(imp.name.clone(), imp.c_name.clone());
        }
        for f in &prog.fns {
            if let Some(csym) = &f.c_symbol {
                used.insert(csym.clone());
                fn_llvm_name.insert(f.name.clone(), csym.clone());
            }
        }
        // Internal functions get deterministic sanitized & collision-disambiguated names
        for f in &prog.fns {
            if f.c_symbol.is_none() {
                let base = format!("br_fn_{}", sanitize_ident(&f.name));
                let final_name = disambiguate_sym(base, &f.name, &mut used);
                fn_llvm_name.insert(f.name.clone(), final_name);
            }
        }

        // Top-level globals/statics/thread-locals get deterministic sanitized & disambiguated names
        let mut global_llvm_name = HashMap::new();
        let mut sorted_globals: Vec<&GlobalDecl> = prog.globals.values().collect();
        sorted_globals.sort_by(|a, b| a.name.cmp(&b.name));
        for g in sorted_globals {
            let base = format!(".bedrock.g.{}", sanitize_ident(&g.name));
            let sym = disambiguate_sym(base, &g.name, &mut used);
            global_llvm_name.insert(g.name.clone(), sym);
        }

        // Deterministic C symbol -> FnSig index (prefer non-import definitions, then sort by name)
        let mut sig_by_csym: HashMap<String, String> = HashMap::new();
        let mut sorted_sigs: Vec<&FnSig> = prog.sigs.values().collect();
        sorted_sigs.sort_by(|a, b| a.is_import.cmp(&b.is_import).then_with(|| a.name.cmp(&b.name)));
        for sig in sorted_sigs {
            if let Some(csym) = &sig.c_symbol {
                sig_by_csym
                    .entry(csym.clone())
                    .or_insert_with(|| sig.name.clone());
            }
        }

        Self {
            fn_llvm_name,
            global_llvm_name,
            sig_by_csym,
        }
    }
}

fn escape_llvm_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn sanitize_ident(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '-' => out.push('_'),
            '?' => out.push_str("_p"),
            '!' => out.push_str("_b"),
            c if c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '$' => out.push(c),
            _ => out.push('_'),
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        format!("f_{}", out)
    } else {
        out
    }
}

fn llvm_global_ref(name: &str) -> String {
    let bare = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$'));
    if bare {
        format!("@{}", name)
    } else {
        let escaped = name.replace(['"', '\\'], "_");
        format!("@\"{}\"", escaped)
    }
}

fn triple_uses_c_small_int_ext(triple: &str) -> bool {
    let is_arm64 = triple.starts_with("aarch64") || triple.starts_with("arm64");
    !(is_arm64 && !triple.contains("apple"))
}

fn abi_c_ext_ret_prefix(ty: &AbiType, use_c_ext: bool) -> &'static str {
    if !use_c_ext {
        return "";
    }
    match ty {
        AbiType::Bool | AbiType::U8 | AbiType::U16 => "zeroext ",
        AbiType::I8 | AbiType::I16 => "signext ",
        _ => "",
    }
}

fn abi_c_ext_param_suffix(ty: &AbiType, use_c_ext: bool) -> &'static str {
    if !use_c_ext {
        return "";
    }
    match ty {
        AbiType::Bool | AbiType::U8 | AbiType::U16 => " zeroext",
        AbiType::I8 | AbiType::I16 => " signext",
        _ => "",
    }
}

fn llvm_scalar_ty(ty: &AbiType) -> &'static str {
    match ty {
        AbiType::U8 | AbiType::I8 => "i8",
        AbiType::U16 | AbiType::I16 => "i16",
        AbiType::U32 | AbiType::I32 => "i32",
        AbiType::U64 | AbiType::I64 => "i64",
        AbiType::Bool => "i1",
        AbiType::F64 => "double",
        AbiType::Unit => "void",
        AbiType::Ptr(_) | AbiType::Callback { .. } | AbiType::Struct(_) | AbiType::Array(_, _) => {
            "ptr"
        }
    }
}

fn llvm_storage_ty_exact(ty: &AbiType) -> String {
    match ty {
        AbiType::Array(elem, len) => format!("[{} x {}]", len, llvm_storage_ty_exact(elem)),
        other => llvm_scalar_ty(other).to_string(),
    }
}

fn format_llvm_double(v: f64) -> String {
    format!("0x{:016X}", v.to_bits())
}

fn format_llvm_int(ty: &AbiType, val: i128) -> String {
    match ty {
        AbiType::Bool => {
            if (val & 1) == 0 {
                "false".to_string()
            } else {
                "true".to_string()
            }
        }
        AbiType::U8 | AbiType::I8 => ((val as u64) & 0xff).to_string(),
        AbiType::U16 | AbiType::I16 => ((val as u64) & 0xffff).to_string(),
        AbiType::U32 | AbiType::I32 => ((val as u64) & 0xffff_ffff).to_string(),
        AbiType::U64 | AbiType::I64 => (val as u64).to_string(),
        _ => "0".to_string(),
    }
}

fn llvm_ordering(ord: AtomicOrdering) -> &'static str {
    match ord {
        AtomicOrdering::Relaxed => "monotonic",
        AtomicOrdering::Acquire => "acquire",
        AtomicOrdering::Release => "release",
        AtomicOrdering::AcqRel => "acq_rel",
        AtomicOrdering::SeqCst => "seq_cst",
    }
}

fn atomic_align(ty: &AbiType, ptr_size: usize) -> usize {
    match ty {
        AbiType::U8 | AbiType::I8 | AbiType::Bool => 1,
        AbiType::U16 | AbiType::I16 => 2,
        AbiType::U32 | AbiType::I32 => 4,
        AbiType::Ptr(_) | AbiType::Callback { .. } => ptr_size,
        _ => 8,
    }
}

struct UnitEmitter<'a> {
    prog: &'a AbiProgram,
    tables: &'a NameTables,
    opts: &'a EmitOptions,
    whole_program: bool,
    cross_cgu_fns: &'a HashSet<usize>,
    replicated_fns: &'a HashSet<usize>,
    defined_fns: HashSet<&'a str>,
    defined_fn_syms: HashSet<&'a str>,
    defined_globals: HashSet<&'a str>,
    /// External function declarations needed in this CGU (key = llvm sym name)
    ext_fn_decls: BTreeMap<String, String>,
    /// External global declarations needed in this CGU (key = llvm sym name)
    ext_glob_decls: BTreeMap<String, String>,
    /// Intrinsics used in this CGU (key = intrinsic name, val = declare line)
    intrinsics: BTreeMap<String, String>,
    /// Private constant / local static definitions in this CGU
    local_consts: Vec<String>,
    /// Named function-local statics already defined in this CGU (key = sym name, val = `@...`)
    emitted_local_statics: HashMap<String, String>,
    /// Interned anonymous byte arrays (string literals) -> global name
    interned_bytes: HashMap<Vec<u8>, String>,
    local_const_counter: usize,
    /// Optional DWARF debug metadata state (only populated when `opts.debug` is true)
    md_counter: usize,
    md_defs: Vec<String>,
    di_file_cache: HashMap<String, usize>,
    di_loc_cache: HashMap<(usize, u32, u32), usize>,
    di_cu_id: Option<usize>,
    di_subroutine_ty_id: Option<usize>,
}

impl<'a> UnitEmitter<'a> {
    fn new_md(&mut self, def: String) -> usize {
        let id = self.md_counter;
        self.md_counter += 1;
        self.md_defs.push(format!("!{} = {}", id, def));
        id
    }

    fn get_di_file(&mut self, src: &str) -> usize {
        let key = if src.is_empty() { "<bedrock>" } else { src };
        if let Some(&id) = self.di_file_cache.get(key) {
            return id;
        }
        let (dir, fname) = if !src.is_empty() && src != "<unknown>" {
            let p = Path::new(src);
            let f = p
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| src.to_string());
            let d = p
                .parent()
                .map(|s| s.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| ".".to_string());
            (d, f)
        } else {
            (".".to_string(), "<bedrock>".to_string())
        };
        let id = self.new_md(format!(
            "!DIFile(filename: \"{}\", directory: \"{}\")",
            escape_llvm_str(&fname),
            escape_llvm_str(&dir)
        ));
        self.di_file_cache.insert(key.to_string(), id);
        id
    }

    fn init_debug_cu(&mut self, first_src: &str) {
        let root_file_id = self.get_di_file(first_src);
        let empty_md_id = self.new_md("!{}".to_string());
        let sub_ty_id = self.new_md(format!("!DISubroutineType(types: !{})", empty_md_id));
        let cu_id = self.new_md(format!(
            "distinct !DICompileUnit(language: DW_LANG_C99, file: !{}, producer: \"bedrockc\", isOptimized: false, runtimeVersion: 0, emissionKind: LineTablesOnly)",
            root_file_id
        ));
        self.di_subroutine_ty_id = Some(sub_ty_id);
        self.di_cu_id = Some(cu_id);
    }

    fn get_di_subprogram(&mut self, name: &str, llvm_sym: &str, loc: &Loc) -> Option<usize> {
        let (cu_id, sub_ty_id) = (self.di_cu_id?, self.di_subroutine_ty_id?);
        let fid = self.get_di_file(&loc.file);
        let line = loc.line.max(1);
        Some(self.new_md(format!(
            "distinct !DISubprogram(name: \"{}\", linkageName: \"{}\", scope: !{}, file: !{}, line: {}, type: !{}, scopeLine: {}, spFlags: DISPFlagDefinition, unit: !{})",
            escape_llvm_str(name),
            escape_llvm_str(llvm_sym),
            fid,
            fid,
            line,
            sub_ty_id,
            line,
            cu_id
        )))
    }

    fn get_di_loc(&mut self, scope_id: usize, loc: &Loc) -> usize {
        let line = loc.line.max(1);
        let col = loc.col;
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

    fn use_intrinsic(&mut self, name: &str, decl: &str) {
        self.intrinsics
            .entry(name.to_string())
            .or_insert_with(|| decl.to_string());
    }

    fn intern_bytes(&mut self, bytes: &[u8]) -> String {
        if let Some(existing) = self.interned_bytes.get(bytes) {
            return existing.clone();
        }
        let id = self.local_const_counter;
        self.local_const_counter += 1;
        let sym = format!("@.bedrock.str.{}", id);
        let escaped = escape_llvm_bytes(bytes);
        self.local_consts.push(format!(
            "{} = private unnamed_addr constant [{} x i8] c\"{}\", align 1",
            sym,
            bytes.len(),
            escaped
        ));
        self.interned_bytes.insert(bytes.to_vec(), sym.clone());
        sym
    }

    fn emit_static_datum(&mut self, ty: &AbiType, datum: &StaticDatum) -> String {
        match (ty, datum) {
            (AbiType::Array(elem, _), StaticDatum::ByteArray(bs)) if **elem == AbiType::U8 => {
                format!("c\"{}\"", escape_llvm_bytes(bs))
            }
            (AbiType::Array(elem, _), StaticDatum::Array(items)) => {
                let item_ty = llvm_storage_ty_exact(elem);
                let mut s = String::from("[");
                for (i, it) in items.iter().enumerate() {
                    if i > 0 {
                        s.push_str(", ");
                    }
                    let v = self.emit_static_datum(elem, it);
                    let _ = write!(s, "{} {}", item_ty, v);
                }
                s.push(']');
                s
            }
            (AbiType::Ptr(_), StaticDatum::CStr(bs)) => self.intern_bytes(bs),
            (t, StaticDatum::NullPtr) if t.is_address() => "null".to_string(),
            (AbiType::F64, StaticDatum::Float(f)) => format_llvm_double(*f),
            (AbiType::Bool, StaticDatum::Bool(b)) => {
                if *b { "true" } else { "false" }.to_string()
            }
            (_, StaticDatum::Int(v, _)) => v.to_string(),
            _ => "zeroinitializer".to_string(),
        }
    }

    fn emit_local_static(
        &mut self,
        static_id: Option<&(String, usize)>,
        ty: &AbiType,
        datum: &StaticDatum,
        is_avail_ext: bool,
        fn_is_replicated: bool,
    ) -> String {
        if let Some((fn_name, seq_id)) = static_id {
            let fn_sym = &self.tables.fn_llvm_name[fn_name];
            let sym = format!(".bedrock.lstat.{}.{}", fn_sym, seq_id);
            let gref = llvm_global_ref(&sym);
            let wasm = self.opts.triple.starts_with("wasm");
            if is_avail_ext {
                // Replicated `available_externally` function in an importing CGU:
                // declare external reference to the single authoritative global in
                // the function's home CGU so pointer identity is preserved across CGUs.
                self.ext_glob_decls.entry(sym).or_insert_with(|| {
                    let (_, al) = self.prog.type_layout(ty);
                    let vis = if wasm { "hidden " } else { "dso_local hidden " };
                    format!(
                        "{} = external {}constant {}, align {}",
                        gref,
                        vis,
                        llvm_storage_ty_exact(ty),
                        al.max(1)
                    )
                });
                return gref;
            }
            if let Some(existing) = self.emitted_local_statics.get(&sym) {
                return existing.clone();
            }
            let init_str = self.emit_static_datum(ty, datum);
            let (_, al) = self.prog.type_layout(ty);
            let linkage = if !self.whole_program && fn_is_replicated {
                if wasm {
                    "hidden constant"
                } else {
                    "dso_local hidden constant"
                }
            } else {
                "private constant"
            };
            self.local_consts.push(format!(
                "{} = {} {} {}, align {}",
                gref,
                linkage,
                llvm_storage_ty_exact(ty),
                init_str,
                al.max(1)
            ));
            self.emitted_local_statics.insert(sym, gref.clone());
            return gref;
        }

        if let (AbiType::Array(elem, _), StaticDatum::ByteArray(bs)) = (ty, datum) {
            if **elem == AbiType::U8 {
                return self.intern_bytes(bs);
            }
        }
        let id = self.local_const_counter;
        self.local_const_counter += 1;
        let sym = format!("@.bedrock.anon.{}", id);
        let init_str = self.emit_static_datum(ty, datum);
        let (_, al) = self.prog.type_layout(ty);
        self.local_consts.push(format!(
            "{} = private unnamed_addr constant {} {}, align {}",
            sym,
            llvm_storage_ty_exact(ty),
            init_str,
            al.max(1)
        ));
        sym
    }

    fn ref_global(&mut self, name: &str) -> String {
        let g = &self.prog.globals[name];
        let sym = &self.tables.global_llvm_name[name];
        let gref = llvm_global_ref(sym);
        if !self.defined_globals.contains(name) {
            self.ext_glob_decls.entry(sym.clone()).or_insert_with(|| {
                let wasm = self.opts.triple.starts_with("wasm");
                let vis = if wasm { "hidden " } else { "dso_local hidden " };
                let kind = match g.scope {
                    StorageScope::ThreadLocal => "thread_local global",
                    StorageScope::Global => "global",
                    StorageScope::Static => "constant",
                };
                let (_, al) = self.prog.type_layout(&g.ty);
                format!(
                    "{} = external {}{} {}, align {}",
                    gref,
                    vis,
                    kind,
                    llvm_storage_ty_exact(&g.ty),
                    al.max(1)
                )
            });
        }
        gref
    }

    fn ref_fn(&mut self, name: &str) -> (String, bool) {
        let sig = &self.prog.sigs[name];
        let sym = &self.tables.fn_llvm_name[name];
        let gref = llvm_global_ref(sym);
        let is_fastcc = !sig.is_import && sig.kind == FnKind::Internal;
        if !self.defined_fns.contains(name) {
            self.ext_fn_decls.entry(sym.clone()).or_insert_with(|| {
                let wasm = self.opts.triple.starts_with("wasm");
                let vis = if !sig.is_import && sig.kind != FnKind::ExportC {
                    if wasm {
                        "hidden "
                    } else {
                        "dso_local hidden "
                    }
                } else {
                    ""
                };
                let cc = if is_fastcc { "fastcc " } else { "" };
                let use_c_ext = !is_fastcc && triple_uses_c_small_int_ext(&self.opts.triple);
                let sret = sig.ret.is_aggregate();
                let ret_str = if sret || sig.ret == AbiType::Unit {
                    "void".to_string()
                } else {
                    format!(
                        "{}{}",
                        abi_c_ext_ret_prefix(&sig.ret, use_c_ext),
                        llvm_scalar_ty(&sig.ret)
                    )
                };
                let mut ps: Vec<String> = sig
                    .params
                    .iter()
                    .map(|t| format!("{}{}", llvm_scalar_ty(t), abi_c_ext_param_suffix(t, use_c_ext)))
                    .collect();
                if sret {
                    ps.push("ptr".to_string());
                }
                format!("declare {}{}{} {}({})", vis, cc, ret_str, gref, ps.join(", "))
            });
        }
        (gref, is_fastcc)
    }

    fn ref_fn_ptr(&mut self, c_symbol: &str) -> String {
        // Find matching fn or import for declare if not defined in this CGU (deterministic lookup)
        let gref = llvm_global_ref(c_symbol);
        if !self.defined_fn_syms.contains(c_symbol) {
            self.ext_fn_decls
                .entry(c_symbol.to_string())
                .or_insert_with(|| {
                    if let Some(sig_name) = self.tables.sig_by_csym.get(c_symbol) {
                        let sig = &self.prog.sigs[sig_name];
                        let wasm = self.opts.triple.starts_with("wasm");
                        let vis = if !sig.is_import && sig.kind != FnKind::ExportC {
                            if wasm {
                                "hidden "
                            } else {
                                "dso_local hidden "
                            }
                        } else {
                            ""
                        };
                        let use_c_ext = triple_uses_c_small_int_ext(&self.opts.triple);
                        let sret = sig.ret.is_aggregate();
                        let ret_str = if sret || sig.ret == AbiType::Unit {
                            "void".to_string()
                        } else {
                            format!(
                                "{}{}",
                                abi_c_ext_ret_prefix(&sig.ret, use_c_ext),
                                llvm_scalar_ty(&sig.ret)
                            )
                        };
                        let mut ps: Vec<String> = sig
                            .params
                            .iter()
                            .map(|t| {
                                format!(
                                    "{}{}",
                                    llvm_scalar_ty(t),
                                    abi_c_ext_param_suffix(t, use_c_ext)
                                )
                            })
                            .collect();
                        if sret {
                            ps.push("ptr".to_string());
                        }
                        format!("declare {}{} {}({})", vis, ret_str, gref, ps.join(", "))
                    } else {
                        format!("declare void {}()", gref)
                    }
                });
        }
        gref
    }
}

fn escape_llvm_bytes(bs: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(bs.len() * 3);
    for &b in bs {
        s.push('\\');
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

#[allow(clippy::too_many_arguments)]
fn emit_unit<'a>(
    prog: &'a AbiProgram,
    tables: &'a NameTables,
    opts: &'a EmitOptions,
    source_name: &str,
    unit_fns: &[usize],
    avail_ext: &HashSet<usize>,
    cross_cgu_fns: &'a HashSet<usize>,
    replicated_fns: &'a HashSet<usize>,
    cross_cgu_globals: &HashSet<&str>,
    own_globals: &[&'a GlobalDecl],
    whole_program: bool,
) -> String {
    let defined_fns: HashSet<&str> = unit_fns.iter().map(|&i| prog.fns[i].name.as_str()).collect();
    let defined_fn_syms: HashSet<&str> = unit_fns
        .iter()
        .map(|&i| tables.fn_llvm_name[&prog.fns[i].name].as_str())
        .collect();
    let defined_globals: HashSet<&str> = own_globals.iter().map(|g| g.name.as_str()).collect();

    let mut ue = UnitEmitter {
        prog,
        tables,
        opts,
        whole_program,
        cross_cgu_fns,
        replicated_fns,
        defined_fns,
        defined_fn_syms,
        defined_globals,
        ext_fn_decls: BTreeMap::new(),
        ext_glob_decls: BTreeMap::new(),
        intrinsics: BTreeMap::new(),
        local_consts: Vec::new(),
        emitted_local_statics: HashMap::new(),
        interned_bytes: HashMap::new(),
        local_const_counter: 0,
        md_counter: 0,
        md_defs: Vec::new(),
        di_file_cache: HashMap::new(),
        di_loc_cache: HashMap::new(),
        di_cu_id: None,
        di_subroutine_ty_id: None,
    };

    if opts.debug {
        let first_src = unit_fns
            .first()
            .map(|&fi| prog.fns[fi].loc.file.as_ref())
            .unwrap_or(prog.entry_path.as_str());
        ue.init_debug_cu(first_src);
    }

    let wasm = opts.triple.starts_with("wasm");

    // Emit own top-level globals first
    let mut own_glob_defs = Vec::with_capacity(own_globals.len());
    for g in own_globals {
        let sym = &tables.global_llvm_name[&g.name];
        let gref = llvm_global_ref(sym);
        let init_str = ue.emit_static_datum(&g.ty, &g.init);
        let (_, al) = prog.type_layout(&g.ty);
        let is_local = whole_program || !cross_cgu_globals.contains(g.name.as_str());
        let linkage = match (is_local, wasm, g.scope) {
            (true, _, StorageScope::ThreadLocal) => "internal thread_local global",
            (true, _, StorageScope::Global) => "internal global",
            (true, _, StorageScope::Static) => "private constant",
            (false, true, StorageScope::ThreadLocal) => "hidden thread_local global",
            (false, true, StorageScope::Global) => "hidden global",
            (false, true, StorageScope::Static) => "hidden constant",
            (false, false, StorageScope::ThreadLocal) => "dso_local hidden thread_local global",
            (false, false, StorageScope::Global) => "dso_local hidden global",
            (false, false, StorageScope::Static) => "dso_local hidden constant",
        };
        own_glob_defs.push(format!(
            "{} = {} {} {}, align {}",
            gref,
            linkage,
            llvm_storage_ty_exact(&g.ty),
            init_str,
            al.max(1)
        ));
    }

    // Emit all functions in this CGU
    let mut fn_defs = Vec::with_capacity(unit_fns.len());
    for &fi in unit_fns {
        let f = &prog.fns[fi];
        let is_avail_ext = avail_ext.contains(&fi);
        fn_defs.push(emit_function(&mut ue, fi, f, is_avail_ext));
    }

    // Assemble final LLVM IR text
    let est_size = fn_defs.iter().map(|s| s.len() + 2).sum::<usize>() + 4096;
    let mut out = String::with_capacity(est_size);
    let _ = writeln!(out, "; Generated by bedrockc (native Rust ABI compiler)");
    let _ = writeln!(out, "source_filename = \"{}\"", escape_llvm_str(source_name));
    let _ = writeln!(out, "target datalayout = \"{}\"", opts.datalayout);
    let _ = writeln!(out, "target triple = \"{}\"\n", opts.triple);

    for decl in ue.intrinsics.values() {
        out.push_str(decl);
        out.push('\n');
    }
    for decl in ue.ext_glob_decls.values() {
        out.push_str(decl);
        out.push('\n');
    }
    for decl in ue.ext_fn_decls.values() {
        out.push_str(decl);
        out.push('\n');
    }
    for def in &ue.local_consts {
        out.push_str(def);
        out.push('\n');
    }
    for def in &own_glob_defs {
        out.push_str(def);
        out.push('\n');
    }
    out.push('\n');
    for fdef in &fn_defs {
        out.push_str(fdef);
        out.push('\n');
    }
    if let Some(cu_id) = ue.di_cu_id {
        let flag_dwarf = ue.new_md("!{i32 2, !\"Dwarf Version\", i32 4}".to_string());
        let flag_di = ue.new_md("!{i32 2, !\"Debug Info Version\", i32 3}".to_string());
        let _ = writeln!(out, "!llvm.dbg.cu = !{{!{}}}", cu_id);
        let _ = writeln!(
            out,
            "!llvm.module.flags = !{{!{}, !{}}}",
            flag_dwarf, flag_di
        );
        out.push('\n');
        for md in &ue.md_defs {
            out.push_str(md);
            out.push('\n');
        }
    }
    out
}

struct FnEmitter<'a, 'b> {
    ue: &'a mut UnitEmitter<'b>,
    f: &'b AbiFn,
    sret: bool,
    is_avail_ext: bool,
    fn_is_replicated: bool,
    di_scope: Option<usize>,
    cur_dbg: Option<usize>,
    reg_counter: usize,
    lbl_counter: usize,
    allocas: Vec<String>,
    insts: Vec<String>,
    terminated: bool,
    cur_label: String,
    locals: HashMap<usize, String>,
    slot_regs: Vec<String>,
}

impl<'a, 'b> FnEmitter<'a, 'b> {
    fn set_dbg_loc(&mut self, loc: &Loc) {
        if let Some(sp) = self.di_scope {
            let use_loc = if loc.line > 0 { loc } else { &self.f.loc };
            self.cur_dbg = Some(self.ue.get_di_loc(sp, use_loc));
        }
    }

    fn fresh_reg(&mut self, prefix: &str) -> String {
        let id = self.reg_counter;
        self.reg_counter += 1;
        format!("%{}.{}", prefix, id)
    }

    fn fresh_label(&mut self, prefix: &str) -> String {
        let id = self.lbl_counter;
        self.lbl_counter += 1;
        format!("{}.{}", prefix, id)
    }

    fn emit(&mut self, s: String) {
        if !self.terminated {
            if let Some(dbg_id) = self.cur_dbg {
                self.insts.push(format!("  {}, !dbg !{}", s, dbg_id));
            } else {
                self.insts.push(format!("  {}", s));
            }
        }
    }

    fn emit_term(&mut self, s: String) {
        if !self.terminated {
            if let Some(dbg_id) = self.cur_dbg {
                self.insts.push(format!("  {}, !dbg !{}", s, dbg_id));
            } else {
                self.insts.push(format!("  {}", s));
            }
            self.terminated = true;
        }
    }

    fn start_bb(&mut self, label: String) {
        self.cur_label = label.clone();
        self.insts.push(format!("{}:", label));
        self.terminated = false;
    }

    fn hoist_alloca(&mut self, sz: usize, al: usize) -> String {
        let reg = self.fresh_reg("slot");
        self.allocas.push(format!(
            "  {} = alloca [{} x i8], align {}",
            reg,
            sz.max(1),
            al.max(1)
        ));
        reg
    }

    fn emit_expr(&mut self, e: &AbiExpr) -> String {
        if self.terminated {
            return zero_val(&e.ty());
        }
        match e {
            AbiExpr::Unit => String::new(),
            AbiExpr::IntLit(v, t) => format_llvm_int(t, *v),
            AbiExpr::FloatLit(v) => format_llvm_double(*v),
            AbiExpr::BoolLit(b) => if *b { "true" } else { "false" }.to_string(),
            AbiExpr::NullPtr(_) => "null".to_string(),
            AbiExpr::SlotAddr(id, _) => self.slot_regs[*id].clone(),
            AbiExpr::Local(id, _) => self.locals[id].clone(),
            AbiExpr::GlobalAddr(name, _) => self.ue.ref_global(name),
            AbiExpr::LocalStatic {
                static_id,
                ty,
                datum,
            } => self.ue.emit_local_static(
                static_id.as_ref(),
                ty,
                datum,
                self.is_avail_ext,
                self.fn_is_replicated,
            ),
            AbiExpr::FnPtr { c_symbol, .. } => self.ue.ref_fn_ptr(c_symbol),
            AbiExpr::Seq(es, _) => {
                let mut last = String::new();
                for sub in es {
                    if self.terminated {
                        break;
                    }
                    last = self.emit_expr(sub);
                }
                last
            }
            AbiExpr::Let {
                id,
                ty,
                rhs,
                body,
                ..
            } => {
                let rv = self.emit_expr(rhs);
                if self.terminated {
                    return zero_val(&body.ty());
                }
                if *ty != AbiType::Unit {
                    self.locals.insert(*id, rv);
                }
                self.emit_expr(body)
            }
            AbiExpr::If {
                cond,
                then_br,
                else_br,
                ty,
            } => {
                let cv = self.emit_expr(cond);
                if self.terminated {
                    return zero_val(ty);
                }
                let then_lbl = self.fresh_label("then");
                let else_lbl = self.fresh_label("else");
                let merge_lbl = self.fresh_label("merge");
                self.emit_term(format!(
                    "br i1 {}, label %{}, label %{}",
                    cv, then_lbl, else_lbl
                ));

                self.start_bb(then_lbl);
                let tv = self.emit_expr(then_br);
                let then_alive = !self.terminated;
                let then_end = self.cur_label.clone();
                if then_alive {
                    self.emit_term(format!("br label %{}", merge_lbl));
                }

                self.start_bb(else_lbl);
                let ev = self.emit_expr(else_br);
                let else_alive = !self.terminated;
                let else_end = self.cur_label.clone();
                if else_alive {
                    self.emit_term(format!("br label %{}", merge_lbl));
                }

                match (then_alive, else_alive) {
                    (false, false) => zero_val(ty),
                    (true, false) => {
                        self.start_bb(merge_lbl);
                        tv
                    }
                    (false, true) => {
                        self.start_bb(merge_lbl);
                        ev
                    }
                    (true, true) => {
                        self.start_bb(merge_lbl);
                        if *ty == AbiType::Unit {
                            String::new()
                        } else {
                            let r = self.fresh_reg("phi");
                            self.emit(format!(
                                "{} = phi {} [ {}, %{} ], [ {}, %{} ]",
                                r,
                                llvm_scalar_ty(ty),
                                tv,
                                then_end,
                                ev,
                                else_end
                            ));
                            r
                        }
                    }
                }
            }
            AbiExpr::ShortAnd(parts) => self.emit_short_circuit(parts, true),
            AbiExpr::ShortOr(parts) => self.emit_short_circuit(parts, false),
            AbiExpr::BinOp { op, lhs, rhs, ty } => self.emit_binop(*op, lhs, rhs, ty),
            AbiExpr::UnOp { op, arg, ty } => self.emit_unop(*op, arg, ty),
            AbiExpr::PtrAdd {
                base,
                index,
                elem_ty,
                ..
            } => {
                let bv = self.emit_expr(base);
                let iv = self.emit_expr(index);
                if self.terminated {
                    return "null".to_string();
                }
                let (esz, eal) = self.ue.prog.type_layout(elem_ty);
                let stride = align_up(esz, eal.max(1)).max(1);
                let off = if stride == 1 {
                    iv
                } else {
                    let m = self.fresh_reg("poff");
                    self.emit(format!("{} = mul i64 {}, {}", m, iv, stride));
                    m
                };
                let r = self.fresh_reg("ptr");
                self.emit(format!("{} = getelementptr i8, ptr {}, i64 {}", r, bv, off));
                r
            }
            AbiExpr::FieldAddr {
                base,
                struct_name,
                field_name,
                ..
            } => {
                let bv = self.emit_expr(base);
                if self.terminated {
                    return "null".to_string();
                }
                let off = self.ue.prog.structs[struct_name]
                    .field(field_name)
                    .unwrap()
                    .offset;
                if off == 0 {
                    bv
                } else {
                    let r = self.fresh_reg("fld");
                    self.emit(format!(
                        "{} = getelementptr i8, ptr {}, i64 {}",
                        r, bv, off
                    ));
                    r
                }
            }
            AbiExpr::RValueField {
                target,
                struct_name,
                field_name,
                ty,
            } => {
                let tv = self.emit_expr(target);
                if self.terminated {
                    return zero_val(ty);
                }
                let off = self.ue.prog.structs[struct_name]
                    .field(field_name)
                    .unwrap()
                    .offset;
                let addr = if off == 0 {
                    tv
                } else {
                    let p = self.fresh_reg("rfld");
                    self.emit(format!("{} = getelementptr i8, ptr {}, i64 {}", p, tv, off));
                    p
                };
                if ty.is_aggregate() {
                    addr
                } else {
                    let (_, al) = self.ue.prog.type_layout(ty);
                    let r = self.fresh_reg("ld");
                    self.emit(format!(
                        "{} = load {}, ptr {}, align {}",
                        r,
                        llvm_scalar_ty(ty),
                        addr,
                        al.max(1)
                    ));
                    r
                }
            }
            AbiExpr::ArrayIndex {
                base,
                index,
                len,
                elem_ty,
                ..
            } => {
                let bv = self.emit_expr(base);
                let iv = self.emit_expr(index);
                if self.terminated {
                    return "null".to_string();
                }
                let cmp = self.fresh_reg("abnd");
                self.emit(format!("{} = icmp ult i64 {}, {}", cmp, iv, len));
                let ok_lbl = self.fresh_label("aok");
                let trap_lbl = self.fresh_label("atrap");
                self.emit_term(format!(
                    "br i1 {}, label %{}, label %{}",
                    cmp, ok_lbl, trap_lbl
                ));

                self.start_bb(trap_lbl);
                self.emit_trap();

                self.start_bb(ok_lbl);
                let (esz, eal) = self.ue.prog.type_layout(elem_ty);
                let stride = align_up(esz, eal.max(1)).max(1);
                let ib = if self.ue.opts.ub_attrs { "inbounds " } else { "" };
                let r = self.fresh_reg("eptr");
                if stride == 1 {
                    self.emit(format!(
                        "{} = getelementptr {}i8, ptr {}, i64 {}",
                        r, ib, bv, iv
                    ));
                } else {
                    let off = self.fresh_reg("eoff");
                    let nuw = if self.ue.opts.ub_attrs { "nuw nsw " } else { "" };
                    self.emit(format!("{} = mul {}i64 {}, {}", off, nuw, iv, stride));
                    self.emit(format!(
                        "{} = getelementptr {}i8, ptr {}, i64 {}",
                        r, ib, bv, off
                    ));
                }
                r
            }
            AbiExpr::PtrRead { addr, ty } => {
                let av = self.emit_expr(addr);
                if self.terminated {
                    return zero_val(ty);
                }
                let (sz, al) = self.ue.prog.type_layout(ty);
                if ty.is_aggregate() {
                    let sl = self.hoist_alloca(sz, al);
                    if sz > 0 {
                        self.emit_memcpy(&sl, &av, sz, al);
                    }
                    sl
                } else {
                    let r = self.fresh_reg("ld");
                    self.emit(format!(
                        "{} = load {}, ptr {}, align {}",
                        r,
                        llvm_scalar_ty(ty),
                        av,
                        al.max(1)
                    ));
                    r
                }
            }
            AbiExpr::PtrWrite { addr, val, elem_ty } => {
                let av = self.emit_expr(addr);
                let vv = self.emit_expr(val);
                if self.terminated {
                    return String::new();
                }
                let (sz, al) = self.ue.prog.type_layout(elem_ty);
                if elem_ty.is_aggregate() {
                    if sz > 0 {
                        self.emit_memcpy(&av, &vv, sz, al);
                    }
                } else if *elem_ty != AbiType::Unit {
                    self.emit(format!(
                        "store {} {}, ptr {}, align {}",
                        llvm_scalar_ty(elem_ty),
                        vv,
                        av,
                        al.max(1)
                    ));
                }
                String::new()
            }
            AbiExpr::MemClear { addr, elem_ty } => {
                let av = self.emit_expr(addr);
                if self.terminated {
                    return String::new();
                }
                let (sz, al) = self.ue.prog.type_layout(elem_ty);
                if sz > 0 {
                    self.ue.use_intrinsic(
                        "@llvm.memset.p0.i64",
                        "declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)",
                    );
                    self.emit(format!(
                        "call void @llvm.memset.p0.i64(ptr align {} {}, i8 0, i64 {}, i1 false)",
                        al.max(1),
                        av,
                        sz
                    ));
                }
                String::new()
            }
            AbiExpr::MemCopy { dst, src, elem_ty } => {
                let dv = self.emit_expr(dst);
                let sv = self.emit_expr(src);
                if self.terminated {
                    return String::new();
                }
                let (sz, al) = self.ue.prog.type_layout(elem_ty);
                if sz > 0 {
                    self.emit_memcpy(&dv, &sv, sz, al);
                }
                String::new()
            }
            AbiExpr::SizeOf(t) => {
                let (sz, _) = self.ue.prog.type_layout(t);
                sz.to_string()
            }
            AbiExpr::Call { target, args, ty } => {
                let mut avals = Vec::with_capacity(args.len());
                let mut atys = Vec::with_capacity(args.len());
                for a in args {
                    atys.push(a.ty());
                    avals.push(self.emit_expr(a));
                }
                if self.terminated {
                    return zero_val(ty);
                }
                let (gref, is_fastcc) = self.ue.ref_fn(target);
                let cc = if is_fastcc { "fastcc " } else { "" };
                let use_c_ext = !is_fastcc && triple_uses_c_small_int_ext(&self.ue.opts.triple);
                let sret = ty.is_aggregate();
                let mut arg_parts: Vec<String> = atys
                    .iter()
                    .zip(avals.iter())
                    .map(|(t, v)| {
                        format!(
                            "{}{} {}",
                            llvm_scalar_ty(t),
                            abi_c_ext_param_suffix(t, use_c_ext),
                            v
                        )
                    })
                    .collect();
                if sret {
                    let (sz, al) = self.ue.prog.type_layout(ty);
                    let sl = self.hoist_alloca(sz, al);
                    arg_parts.push(format!("ptr {}", sl));
                    self.emit(format!("call {}void {}({})", cc, gref, arg_parts.join(", ")));
                    sl
                } else if *ty == AbiType::Unit {
                    self.emit(format!("call {}void {}({})", cc, gref, arg_parts.join(", ")));
                    String::new()
                } else {
                    let r = self.fresh_reg("call");
                    self.emit(format!(
                        "{} = call {}{}{} {}({})",
                        r,
                        cc,
                        abi_c_ext_ret_prefix(ty, use_c_ext),
                        llvm_scalar_ty(ty),
                        gref,
                        arg_parts.join(", ")
                    ));
                    r
                }
            }
            AbiExpr::VariadicCall {
                c_name,
                fixed_count,
                arg_types,
                args,
                ty,
            } => {
                let mut avals = Vec::with_capacity(args.len());
                for a in args {
                    avals.push(self.emit_expr(a));
                }
                if self.terminated {
                    return zero_val(ty);
                }
                let gref = llvm_global_ref(c_name);
                let rt = llvm_scalar_ty(ty);
                let mut fixed_tys: Vec<&str> = arg_types[..*fixed_count]
                    .iter()
                    .map(llvm_scalar_ty)
                    .collect();
                fixed_tys.push("...");
                let sig_str = fixed_tys.join(", ");
                self.ue.use_intrinsic(&gref, &format!("declare {} {}({})", rt, gref, sig_str));
                let parts: Vec<String> = arg_types
                    .iter()
                    .zip(avals.iter())
                    .map(|(t, v)| format!("{} {}", llvm_scalar_ty(t), v))
                    .collect();
                if *ty == AbiType::Unit {
                    self.emit(format!(
                        "call void ({}) {}({})",
                        sig_str,
                        gref,
                        parts.join(", ")
                    ));
                    String::new()
                } else {
                    let r = self.fresh_reg("vcall");
                    self.emit(format!(
                        "{} = call {} ({}) {}({})",
                        r,
                        rt,
                        sig_str,
                        gref,
                        parts.join(", ")
                    ));
                    r
                }
            }
            AbiExpr::Invoke {
                callee,
                arg_types,
                args,
                ty,
            } => {
                let cv = self.emit_expr(callee);
                let mut avals = Vec::with_capacity(args.len());
                for a in args {
                    avals.push(self.emit_expr(a));
                }
                if self.terminated {
                    return zero_val(ty);
                }
                let use_c_ext = triple_uses_c_small_int_ext(&self.ue.opts.triple);
                let parts: Vec<String> = arg_types
                    .iter()
                    .zip(avals.iter())
                    .map(|(t, v)| {
                        format!(
                            "{}{} {}",
                            llvm_scalar_ty(t),
                            abi_c_ext_param_suffix(t, use_c_ext),
                            v
                        )
                    })
                    .collect();
                if ty.is_aggregate() {
                    let (sz, al) = self.ue.prog.type_layout(ty);
                    let sl = self.hoist_alloca(sz, al);
                    let mut all_parts = parts;
                    all_parts.push(format!("ptr {}", sl));
                    self.emit(format!("call void {}({})", cv, all_parts.join(", ")));
                    sl
                } else if *ty == AbiType::Unit {
                    self.emit(format!("call void {}({})", cv, parts.join(", ")));
                    String::new()
                } else {
                    let r = self.fresh_reg("invoke");
                    self.emit(format!(
                        "{} = call {}{} {}({})",
                        r,
                        abi_c_ext_ret_prefix(ty, use_c_ext),
                        llvm_scalar_ty(ty),
                        cv,
                        parts.join(", ")
                    ));
                    r
                }
            }
            AbiExpr::Atomic {
                op,
                addr,
                val,
                order,
                wire_ty,
                ..
            } => {
                let av = self.emit_expr(addr);
                let vv = val.as_ref().map(|v| self.emit_expr(v));
                if self.terminated {
                    return zero_val(wire_ty);
                }
                let lt = llvm_scalar_ty(wire_ty);
                let ord = llvm_ordering(*order);
                let al = atomic_align(wire_ty, self.ue.opts.pointer_size);
                match op {
                    AtomicOp::Load => {
                        let r = self.fresh_reg("ald");
                        self.emit(format!(
                            "{} = load atomic {}, ptr {} {}, align {}",
                            r, lt, av, ord, al
                        ));
                        r
                    }
                    AtomicOp::Store => {
                        self.emit(format!(
                            "store atomic {} {}, ptr {} {}, align {}",
                            lt,
                            vv.unwrap(),
                            av,
                            ord,
                            al
                        ));
                        String::new()
                    }
                    AtomicOp::FetchAdd => {
                        let r = self.fresh_reg("armw");
                        self.emit(format!(
                            "{} = atomicrmw add ptr {}, {} {} {}, align {}",
                            r,
                            av,
                            lt,
                            vv.unwrap(),
                            ord,
                            al
                        ));
                        r
                    }
                    AtomicOp::FetchSub => {
                        let r = self.fresh_reg("armw");
                        self.emit(format!(
                            "{} = atomicrmw sub ptr {}, {} {} {}, align {}",
                            r,
                            av,
                            lt,
                            vv.unwrap(),
                            ord,
                            al
                        ));
                        r
                    }
                }
            }
            AbiExpr::Overflow { op, a, b, out } => {
                let av = self.emit_expr(a);
                let bv = self.emit_expr(b);
                let ov = self.emit_expr(out);
                if self.terminated {
                    return "false".to_string();
                }
                let iname = match op {
                    OverflowOp::SAdd => "@llvm.sadd.with.overflow.i64",
                    OverflowOp::SSub => "@llvm.ssub.with.overflow.i64",
                    OverflowOp::SMul => "@llvm.smul.with.overflow.i64",
                };
                self.ue
                    .use_intrinsic(iname, &format!("declare {{i64, i1}} {}(i64, i64)", iname));
                let pair = self.fresh_reg("checked");
                let res = self.fresh_reg("res");
                let flag = self.fresh_reg("overflow");
                self.emit(format!(
                    "{} = call {{i64, i1}} {}(i64 {}, i64 {})",
                    pair, iname, av, bv
                ));
                self.emit(format!("{} = extractvalue {{i64, i1}} {}, 0", res, pair));
                self.emit(format!("{} = extractvalue {{i64, i1}} {}, 1", flag, pair));
                self.emit(format!("store i64 {}, ptr {}, align 8", res, ov));
                flag
            }
        }
    }

    fn emit_short_circuit(&mut self, parts: &[AbiExpr], is_and: bool) -> String {
        if parts.is_empty() {
            return if is_and { "true" } else { "false" }.to_string();
        }
        if parts.len() == 1 {
            return self.emit_expr(&parts[0]);
        }
        let first_v = self.emit_expr(&parts[0]);
        if self.terminated {
            return "false".to_string();
        }
        let rhs_lbl = self.fresh_label("sc.rhs");
        let merge_lbl = self.fresh_label("sc.merge");
        let short_from = self.cur_label.clone();
        if is_and {
            self.emit_term(format!(
                "br i1 {}, label %{}, label %{}",
                first_v, rhs_lbl, merge_lbl
            ));
        } else {
            self.emit_term(format!(
                "br i1 {}, label %{}, label %{}",
                first_v, merge_lbl, rhs_lbl
            ));
        }
        self.start_bb(rhs_lbl);
        let rhs_v = self.emit_short_circuit(&parts[1..], is_and);
        let rhs_alive = !self.terminated;
        let rhs_end = self.cur_label.clone();
        if rhs_alive {
            self.emit_term(format!("br label %{}", merge_lbl));
        }
        self.start_bb(merge_lbl);
        let short_lit = if is_and { "false" } else { "true" };
        if !rhs_alive {
            short_lit.to_string()
        } else {
            let r = self.fresh_reg("sc");
            self.emit(format!(
                "{} = phi i1 [ {}, %{} ], [ {}, %{} ]",
                r, short_lit, short_from, rhs_v, rhs_end
            ));
            r
        }
    }

    fn emit_binop(&mut self, op: BinOp, lhs: &AbiExpr, rhs: &AbiExpr, ty: &AbiType) -> String {
        let lty = lhs.ty();
        let lv = self.emit_expr(lhs);
        let rv = self.emit_expr(rhs);
        if self.terminated {
            return zero_val(ty);
        }
        let lt = llvm_scalar_ty(&lty);

        // Division and remainder always guard zero divisor and signed MIN / -1!
        if matches!(op, BinOp::Div | BinOp::Rem) {
            let signed = lty.is_signed();
            let zero_chk = self.fresh_reg("divz");
            self.emit(format!("{} = icmp eq {} {}, 0", zero_chk, lt, rv));
            let ok_lbl = self.fresh_label("divok");
            let trap_lbl = self.fresh_label("divtrap");
            if signed {
                let ovf_chk_lbl = self.fresh_label("divovf");
                self.emit_term(format!(
                    "br i1 {}, label %{}, label %{}",
                    zero_chk, trap_lbl, ovf_chk_lbl
                ));
                self.start_bb(ovf_chk_lbl);
                let w = lty.int_width();
                let min_val: u64 = 1u64 << (w - 1);
                let all_ones: u64 = if w == 64 { u64::MAX } else { (1u64 << w) - 1 };
                let is_min = self.fresh_reg("dmin");
                let is_neg1 = self.fresh_reg("dneg1");
                let both = self.fresh_reg("dovf");
                self.emit(format!("{} = icmp eq {} {}, {}", is_min, lt, lv, min_val));
                self.emit(format!("{} = icmp eq {} {}, {}", is_neg1, lt, rv, all_ones));
                self.emit(format!("{} = and i1 {}, {}", both, is_min, is_neg1));
                self.emit_term(format!(
                    "br i1 {}, label %{}, label %{}",
                    both, trap_lbl, ok_lbl
                ));
            } else {
                self.emit_term(format!(
                    "br i1 {}, label %{}, label %{}",
                    zero_chk, trap_lbl, ok_lbl
                ));
            }
            self.start_bb(trap_lbl);
            self.emit_trap();

            self.start_bb(ok_lbl);
            let instr = match (op, signed) {
                (BinOp::Div, true) => "sdiv",
                (BinOp::Div, false) => "udiv",
                (BinOp::Rem, true) => "srem",
                (BinOp::Rem, false) => "urem",
                _ => unreachable!(),
            };
            let r = self.fresh_reg(instr);
            self.emit(format!("{} = {} {} {}, {}", r, instr, lt, lv, rv));
            return r;
        }

        let r = self.fresh_reg("b");
        let line = match op {
            BinOp::Add => format!("{} = add {} {}, {}", r, lt, lv, rv),
            BinOp::Sub => format!("{} = sub {} {}, {}", r, lt, lv, rv),
            BinOp::Mul => format!("{} = mul {} {}, {}", r, lt, lv, rv),
            BinOp::BitAnd => format!("{} = and {} {}, {}", r, lt, lv, rv),
            BinOp::BitOr => format!("{} = or {} {}, {}", r, lt, lv, rv),
            BinOp::BitXor => format!("{} = xor {} {}, {}", r, lt, lv, rv),
            BinOp::Shl => format!("{} = shl {} {}, {}", r, lt, lv, rv),
            BinOp::Shr => {
                let instr = if lty.is_signed() { "ashr" } else { "lshr" };
                format!("{} = {} {} {}, {}", r, instr, lt, lv, rv)
            }
            BinOp::Eq => format!("{} = icmp eq {} {}, {}", r, lt, lv, rv),
            BinOp::Ne => format!("{} = icmp ne {} {}, {}", r, lt, lv, rv),
            BinOp::Lt => format!(
                "{} = icmp {} {} {}, {}",
                r,
                if lty.is_signed() { "slt" } else { "ult" },
                lt,
                lv,
                rv
            ),
            BinOp::Le => format!(
                "{} = icmp {} {} {}, {}",
                r,
                if lty.is_signed() { "sle" } else { "ule" },
                lt,
                lv,
                rv
            ),
            BinOp::Gt => format!(
                "{} = icmp {} {} {}, {}",
                r,
                if lty.is_signed() { "sgt" } else { "ugt" },
                lt,
                lv,
                rv
            ),
            BinOp::Ge => format!(
                "{} = icmp {} {} {}, {}",
                r,
                if lty.is_signed() { "sge" } else { "uge" },
                lt,
                lv,
                rv
            ),
            BinOp::FAdd => format!("{} = fadd double {}, {}", r, lv, rv),
            BinOp::FSub => format!("{} = fsub double {}, {}", r, lv, rv),
            BinOp::FMul => format!("{} = fmul double {}, {}", r, lv, rv),
            BinOp::FDiv => format!("{} = fdiv double {}, {}", r, lv, rv),
            BinOp::FEq => format!("{} = fcmp oeq double {}, {}", r, lv, rv),
            BinOp::FNe => format!("{} = fcmp une double {}, {}", r, lv, rv),
            BinOp::FLt => format!("{} = fcmp olt double {}, {}", r, lv, rv),
            BinOp::FLe => format!("{} = fcmp ole double {}, {}", r, lv, rv),
            BinOp::FGt => format!("{} = fcmp ogt double {}, {}", r, lv, rv),
            BinOp::FGe => format!("{} = fcmp oge double {}, {}", r, lv, rv),
            BinOp::Div | BinOp::Rem => unreachable!(),
        };
        self.emit(line);
        r
    }

    fn emit_unop(&mut self, op: UnOp, arg: &AbiExpr, ty: &AbiType) -> String {
        let from_ty = arg.ty();
        let av = self.emit_expr(arg);
        if self.terminated {
            return zero_val(ty);
        }
        let flt = llvm_scalar_ty(&from_ty);
        let tlt = llvm_scalar_ty(ty);
        match op {
            UnOp::PtrCast => av,
            UnOp::Not => {
                let r = self.fresh_reg("not");
                self.emit(format!("{} = xor i1 {}, true", r, av));
                r
            }
            UnOp::Neg => {
                let r = self.fresh_reg("neg");
                self.emit(format!("{} = sub {} 0, {}", r, tlt, av));
                r
            }
            UnOp::FNeg => {
                let r = self.fresh_reg("fneg");
                self.emit(format!("{} = fneg double {}", r, av));
                r
            }
            UnOp::BitNot => {
                let w = ty.int_width();
                let mask: u64 = if w == 64 { u64::MAX } else { (1u64 << w) - 1 };
                let r = self.fresh_reg("bnot");
                self.emit(format!("{} = xor {} {}, {}", r, tlt, av, mask));
                r
            }
            UnOp::Ctz => {
                let iname = format!("@llvm.cttz.{}", flt);
                self.ue.use_intrinsic(
                    &iname,
                    &format!("declare {} {}({}, i1)", flt, iname, flt),
                );
                let r = self.fresh_reg("ctz");
                self.emit(format!(
                    "{} = call {} {}({} {}, i1 false)",
                    r, flt, iname, flt, av
                ));
                r
            }
            UnOp::Clz => {
                let iname = format!("@llvm.ctlz.{}", flt);
                self.ue.use_intrinsic(
                    &iname,
                    &format!("declare {} {}({}, i1)", flt, iname, flt),
                );
                let r = self.fresh_reg("clz");
                self.emit(format!(
                    "{} = call {} {}({} {}, i1 false)",
                    r, flt, iname, flt, av
                ));
                r
            }
            UnOp::FNan => {
                let r = self.fresh_reg("fnan");
                self.emit(format!("{} = fcmp une double {}, {}", r, av, av));
                r
            }
            UnOp::Likely => {
                self.ue
                    .use_intrinsic("@llvm.expect.i1", "declare i1 @llvm.expect.i1(i1, i1)");
                let r = self.fresh_reg("expect-true");
                self.emit(format!("{} = call i1 @llvm.expect.i1(i1 {}, i1 true)", r, av));
                r
            }
            UnOp::Unlikely => {
                self.ue
                    .use_intrinsic("@llvm.expect.i1", "declare i1 @llvm.expect.i1(i1, i1)");
                let r = self.fresh_reg("expect-false");
                self.emit(format!(
                    "{} = call i1 @llvm.expect.i1(i1 {}, i1 false)",
                    r, av
                ));
                r
            }
            UnOp::PtrNull => {
                let r = self.fresh_reg("pnull");
                self.emit(format!("{} = icmp eq ptr {}, null", r, av));
                r
            }
            UnOp::I64ToF64 => {
                let r = self.fresh_reg("sitofp");
                self.emit(format!("{} = sitofp i64 {} to double", r, av));
                r
            }
            UnOp::U64ToF64 => {
                let r = self.fresh_reg("uitofp");
                self.emit(format!("{} = uitofp i64 {} to double", r, av));
                r
            }
            UnOp::F64ToI64 => {
                let r = self.fresh_reg("fptosi");
                self.emit(format!("{} = fptosi double {} to i64", r, av));
                r
            }
            UnOp::F64ToU64 => {
                let r = self.fresh_reg("fptoui");
                self.emit(format!("{} = fptoui double {} to i64", r, av));
                r
            }
            UnOp::F64ToBits => {
                let r = self.fresh_reg("fbits");
                self.emit(format!("{} = bitcast double {} to i64", r, av));
                r
            }
            UnOp::BitsToF64 => {
                let r = self.fresh_reg("bitsf");
                self.emit(format!("{} = bitcast i64 {} to double", r, av));
                r
            }
            UnOp::PtrToInt => {
                let r = self.fresh_reg("p2i");
                self.emit(format!("{} = ptrtoint ptr {} to i64", r, av));
                r
            }
            UnOp::IntToPtr => {
                let r = self.fresh_reg("i2p");
                self.emit(format!("{} = inttoptr i64 {} to ptr", r, av));
                r
            }
            UnOp::Zext => {
                if flt == tlt {
                    av
                } else {
                    let r = self.fresh_reg("zext");
                    self.emit(format!("{} = zext {} {} to {}", r, flt, av, tlt));
                    r
                }
            }
            UnOp::Sext => {
                if flt == tlt {
                    av
                } else {
                    let r = self.fresh_reg("sext");
                    self.emit(format!("{} = sext {} {} to {}", r, flt, av, tlt));
                    r
                }
            }
            UnOp::Trunc => {
                if flt == tlt {
                    av
                } else {
                    let r = self.fresh_reg("trunc");
                    self.emit(format!("{} = trunc {} {} to {}", r, flt, av, tlt));
                    r
                }
            }
        }
    }

    fn emit_memcpy(&mut self, dst: &str, src: &str, nbytes: usize, align: usize) {
        self.ue.use_intrinsic(
            "@llvm.memcpy.p0.p0.i64",
            "declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1)",
        );
        self.emit(format!(
            "call void @llvm.memcpy.p0.p0.i64(ptr align {} {}, ptr align {} {}, i64 {}, i1 false)",
            align.max(1),
            dst,
            align.max(1),
            src,
            nbytes
        ));
    }

    fn emit_trap(&mut self) {
        self.ue
            .use_intrinsic("@llvm.trap", "declare void @llvm.trap()");
        self.emit("call void @llvm.trap()".to_string());
        self.emit_term("unreachable".to_string());
    }
}

fn zero_val(ty: &AbiType) -> String {
    match ty {
        AbiType::Bool => "false".to_string(),
        AbiType::F64 => "0x0000000000000000".to_string(),
        AbiType::Ptr(_) | AbiType::Callback { .. } | AbiType::Struct(_) | AbiType::Array(_, _) => {
            "null".to_string()
        }
        _ => "0".to_string(),
    }
}

fn emit_function<'a>(
    ue: &mut UnitEmitter<'a>,
    fn_idx: usize,
    f: &'a AbiFn,
    is_avail_ext: bool,
) -> String {
    let sym = ue.tables.fn_llvm_name[&f.name].clone();
    let gref = llvm_global_ref(&sym);
    let sret = f.ret.is_aggregate();
    let is_fastcc = f.kind == FnKind::Internal;
    let wasm = ue.opts.triple.starts_with("wasm");
    let fn_is_replicated = ue.replicated_fns.contains(&fn_idx);

    let linkage = if is_avail_ext {
        "available_externally "
    } else if f.kind == FnKind::ExportC {
        ""
    } else if ue.whole_program || !ue.cross_cgu_fns.contains(&fn_idx) {
        "internal "
    } else if wasm {
        "hidden "
    } else {
        "dso_local hidden "
    };
    let di_scope = if ue.opts.debug {
        ue.get_di_subprogram(&f.name, &sym, &f.loc)
    } else {
        None
    };
    let init_dbg = di_scope.map(|sp| ue.get_di_loc(sp, &f.loc));
    let cc = if is_fastcc { "fastcc " } else { "" };
    let use_c_ext = !is_fastcc && triple_uses_c_small_int_ext(&ue.opts.triple);
    let ret_str = if sret || f.ret == AbiType::Unit {
        "void"
    } else {
        llvm_scalar_ty(&f.ret)
    };
    let ret_ext_prefix = if sret || f.ret == AbiType::Unit {
        ""
    } else {
        abi_c_ext_ret_prefix(&f.ret, use_c_ext)
    };

    let mut param_strs = Vec::with_capacity(f.params.len() + usize::from(sret));
    let mut init_locals = HashMap::new();
    for (idx, (pname, pty)) in f.params.iter().enumerate() {
        let preg = format!("%p.{}.{}", sanitize_ident(pname), idx);
        let noundef = if ue.opts.ub_attrs && is_fastcc {
            " noundef"
        } else {
            ""
        };
        let ext_s = abi_c_ext_param_suffix(pty, use_c_ext);
        param_strs.push(format!("{}{}{} {}", llvm_scalar_ty(pty), noundef, ext_s, preg));
        init_locals.insert(idx, preg);
    }
    if sret {
        let (sz, al) = ue.prog.type_layout(&f.ret);
        if ue.opts.ub_attrs && is_fastcc {
            param_strs.push(format!(
                "ptr noalias writeonly nocapture nonnull align {} dereferenceable({}) noundef %__sret",
                al.max(1),
                sz.max(1)
            ));
        } else {
            param_strs.push("ptr %__sret".to_string());
        }
    }

    let mut attrs = Vec::new();
    attrs.push("nounwind");
    if ue.opts.triple.starts_with("wasm") {
        attrs.push("\"no-builtins\"");
    }
    let minsize = ue.opts.opt_level == "-Oz";
    match f.inline {
        InlinePolicy::Always if !minsize => attrs.push("alwaysinline"),
        InlinePolicy::Never => attrs.push("noinline"),
        _ => {}
    }
    match ue.opts.opt_level.as_str() {
        "-Oz" => {
            attrs.push("optsize");
            attrs.push("minsize");
        }
        "-Os" => {
            attrs.push("optsize");
        }
        _ => {}
    }
    if ue.opts.frame_pointers {
        attrs.push("\"frame-pointer\"=\"all\"");
    }
    if let Some(san) = ue.opts.sanitize.as_deref() {
        match san {
            "thread" => attrs.push("sanitize_thread"),
            "address" | "address-undefined" | "fuzzer" => attrs.push("sanitize_address"),
            _ => {}
        }
    }

    let mut fe = FnEmitter {
        ue,
        f,
        sret,
        is_avail_ext,
        fn_is_replicated,
        di_scope,
        cur_dbg: init_dbg,
        reg_counter: 0,
        lbl_counter: 0,
        allocas: Vec::new(),
        insts: Vec::new(),
        terminated: false,
        cur_label: "entry".to_string(),
        locals: init_locals,
        slot_regs: Vec::with_capacity(f.slots.len()),
    };

    // Allocate all local slots hoisted in entry
    for sl in &f.slots {
        let (sz, al) = fe.ue.prog.type_layout(&sl.ty);
        let reg = fe.hoist_alloca(sz, al);
        fe.slot_regs.push(reg);
    }

    // Parameter store initializers in entry block
    for init in &f.param_inits {
        fe.emit_expr(init);
    }

    // Jump from entry to block 0
    if !f.blocks.is_empty() {
        fe.emit_term("br label %bb.0".to_string());
    } else if sret || f.ret == AbiType::Unit {
        fe.emit_term("ret void".to_string());
    } else {
        fe.emit_term(format!("ret {} {}", ret_str, zero_val(&f.ret)));
    }

    for (bi, blk) in f.blocks.iter().enumerate() {
        fe.start_bb(format!("bb.{}", bi));
        for (stmt, sloc) in &blk.stmts {
            fe.set_dbg_loc(sloc);
            fe.emit_expr(stmt);
        }
        if !fe.terminated {
            fe.set_dbg_loc(&blk.term_loc);
            match &blk.term {
                Terminator::Return(e) => {
                    if fe.sret {
                        if let AbiExpr::Call { target, args, ty } = e {
                            if ty.is_aggregate() {
                                let mut avals = Vec::with_capacity(args.len());
                                let mut atys = Vec::with_capacity(args.len());
                                for a in args {
                                    atys.push(a.ty());
                                    avals.push(fe.emit_expr(a));
                                }
                                if !fe.terminated {
                                    let (gref, is_fastcc) = fe.ue.ref_fn(target);
                                    let cc = if is_fastcc { "fastcc " } else { "" };
                                    let use_c_ext = !is_fastcc
                                        && triple_uses_c_small_int_ext(&fe.ue.opts.triple);
                                    let mut arg_parts: Vec<String> = atys
                                        .iter()
                                        .zip(avals.iter())
                                        .map(|(t, v)| {
                                            format!(
                                                "{}{} {}",
                                                llvm_scalar_ty(t),
                                                abi_c_ext_param_suffix(t, use_c_ext),
                                                v
                                            )
                                        })
                                        .collect();
                                    arg_parts.push("ptr %__sret".to_string());
                                    fe.emit(format!(
                                        "call {}void {}({})",
                                        cc,
                                        gref,
                                        arg_parts.join(", ")
                                    ));
                                    fe.emit_term("ret void".to_string());
                                }
                                continue;
                            }
                        }
                    }
                    let v = fe.emit_expr(e);
                    if !fe.terminated {
                        if fe.sret {
                            let (sz, al) = fe.ue.prog.type_layout(&f.ret);
                            if sz > 0 && v != "%__sret" {
                                fe.emit_memcpy("%__sret", &v, sz, al);
                            }
                            fe.emit_term("ret void".to_string());
                        } else if f.ret == AbiType::Unit {
                            fe.emit_term("ret void".to_string());
                        } else {
                            fe.emit_term(format!("ret {} {}", llvm_scalar_ty(&f.ret), v));
                        }
                    }
                }
                Terminator::Jump(dst) => {
                    fe.emit_term(format!("br label %bb.{}", dst));
                }
                Terminator::Branch {
                    cond,
                    then_bb,
                    else_bb,
                } => {
                    let cv = fe.emit_expr(cond);
                    if !fe.terminated {
                        fe.emit_term(format!(
                            "br i1 {}, label %bb.{}, label %bb.{}",
                            cv, then_bb, else_bb
                        ));
                    }
                }
                Terminator::Switch {
                    selector,
                    default_bb,
                    cases,
                } => {
                    let sv = fe.emit_expr(selector);
                    if !fe.terminated {
                        let mut arm_str = String::new();
                        for (i, (val, dst)) in cases.iter().enumerate() {
                            if i > 0 {
                                arm_str.push(' ');
                            }
                            let _ = write!(arm_str, "i64 {}, label %bb.{}", val, dst);
                        }
                        fe.emit_term(format!(
                            "switch i64 {}, label %bb.{} [ {} ]",
                            sv, default_bb, arm_str
                        ));
                    }
                }
            }
        }
    }

    // Assemble function text with hoisted allocas at top of `entry:`
    let mut out = String::with_capacity(fe.insts.len() * 48 + fe.allocas.len() * 48 + 128);
    let dbg_tag = di_scope
        .map(|sp| format!(" !dbg !{}", sp))
        .unwrap_or_default();
    let _ = writeln!(
        out,
        "define {}{}{}{} {}({}) {}{} {{",
        linkage,
        cc,
        ret_ext_prefix,
        ret_str,
        gref,
        param_strs.join(", "),
        attrs.join(" "),
        dbg_tag
    );
    out.push_str("entry:\n");
    for a in &fe.allocas {
        out.push_str(a);
        out.push('\n');
    }
    for line in &fe.insts {
        out.push_str(line);
        out.push('\n');
    }
    out.push_str("}\n");
    out
}

// ============================================================================
// C Header Generation (--emit-h) for `#lang bedrock/abi`
// ============================================================================

fn c_ident(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn c_scalar_or_struct(ty: &AbiType) -> String {
    match ty {
        AbiType::U8 => "uint8_t".to_string(),
        AbiType::I8 => "int8_t".to_string(),
        AbiType::U16 => "uint16_t".to_string(),
        AbiType::I16 => "int16_t".to_string(),
        AbiType::U32 => "uint32_t".to_string(),
        AbiType::I32 => "int32_t".to_string(),
        AbiType::U64 => "uint64_t".to_string(),
        AbiType::I64 => "int64_t".to_string(),
        AbiType::Bool => "bool".to_string(),
        AbiType::F64 => "double".to_string(),
        AbiType::Unit => "void".to_string(),
        AbiType::Struct(name) => c_ident(name),
        _ => "void *".to_string(),
    }
}

fn abi_param_c_type(ty: &AbiType) -> AbiType {
    match ty {
        AbiType::Struct(_) => AbiType::ptr(ty.clone()),
        AbiType::Array(elem, _) => AbiType::ptr((**elem).clone()),
        other => other.clone(),
    }
}

fn abi_sret_c_type(ty: &AbiType) -> AbiType {
    match ty {
        AbiType::Array(elem, _) => AbiType::ptr((**elem).clone()),
        other => AbiType::ptr(other.clone()),
    }
}

fn format_c_decl(ty: &AbiType, decl: &str) -> String {
    match ty {
        AbiType::Ptr(elem) => {
            let new_decl = match elem.as_ref() {
                AbiType::Array(_, _) | AbiType::Callback { .. } => format!("(*{})", decl),
                _ => format!("*{}", decl),
            };
            format_c_decl(elem, &new_decl)
        }
        AbiType::Array(elem, len) => {
            let new_decl = format!("{}[{}]", decl, len);
            format_c_decl(elem, &new_decl)
        }
        AbiType::Callback { params, ret } => {
            let mut pstrs: Vec<String> = params
                .iter()
                .map(|p| {
                    let cty = abi_param_c_type(p);
                    format_c_decl(&cty, "")
                })
                .collect();
            if ret.is_aggregate() {
                let sret_ty = abi_sret_c_type(ret);
                pstrs.push(format_c_decl(&sret_ty, ""));
            }
            let plist = if pstrs.is_empty() {
                "void".to_string()
            } else {
                pstrs.join(", ")
            };
            let inner = format!("(*{})({})", decl, plist);
            if ret.is_aggregate() {
                format!("void {}", inner)
            } else {
                format_c_decl(ret, &inner)
            }
        }
        other => {
            let base = c_scalar_or_struct(other);
            if decl.is_empty() {
                base
            } else {
                format!("{} {}", base, decl)
            }
        }
    }
}

fn collect_reachable_structs<'a>(
    ty: &AbiType,
    structs: &'a HashMap<String, StructLayout>,
    visited: &mut HashSet<String>,
    reachable: &mut Vec<&'a StructLayout>,
) {
    match ty {
        AbiType::Struct(name) => {
            if let Some(layout) = structs.get(name) {
                if visited.insert(layout.name.clone()) {
                    reachable.push(layout);
                    if !layout.opaque {
                        for f in &layout.fields {
                            collect_reachable_structs(&f.ty, structs, visited, reachable);
                        }
                    }
                }
            }
        }
        AbiType::Ptr(e) | AbiType::Array(e, _) => {
            collect_reachable_structs(e, structs, visited, reachable);
        }
        AbiType::Callback { params, ret } => {
            for p in params {
                collect_reachable_structs(p, structs, visited, reachable);
            }
            collect_reachable_structs(ret, structs, visited, reachable);
        }
        _ => {}
    }
}

fn order_struct_body<'a>(
    layout: &'a StructLayout,
    structs: &'a HashMap<String, StructLayout>,
    emitted: &mut HashSet<String>,
    ordered: &mut Vec<&'a StructLayout>,
) {
    if layout.opaque || !emitted.insert(layout.name.clone()) {
        return;
    }
    for f in &layout.fields {
        collect_value_deps(&f.ty, structs, emitted, ordered);
    }
    ordered.push(layout);
}

fn collect_value_deps<'a>(
    ty: &AbiType,
    structs: &'a HashMap<String, StructLayout>,
    emitted: &mut HashSet<String>,
    ordered: &mut Vec<&'a StructLayout>,
) {
    match ty {
        AbiType::Struct(name) => {
            if let Some(layout) = structs.get(name) {
                order_struct_body(layout, structs, emitted, ordered);
            }
        }
        AbiType::Array(e, _) => collect_value_deps(e, structs, emitted, ordered),
        _ => {}
    }
}

/// Generate a self-contained C header with struct typedefs and C prototypes
/// for all `export-c` declarations in a `#lang bedrock/abi` program.
pub fn generate_abi_c_header(prog: &AbiProgram) -> String {
    let exports: Vec<&AbiFn> = prog
        .fns
        .iter()
        .filter(|f| f.kind == FnKind::ExportC)
        .collect();

    let mut visited: HashSet<String> = HashSet::new();
    let mut reachable: Vec<&StructLayout> = Vec::new();
    for ex in &exports {
        for (_, pty) in &ex.params {
            collect_reachable_structs(pty, &prog.structs, &mut visited, &mut reachable);
        }
        collect_reachable_structs(&ex.ret, &prog.structs, &mut visited, &mut reachable);
    }

    let mut emitted_bodies: HashSet<String> = HashSet::new();
    let mut ordered_bodies: Vec<&StructLayout> = Vec::new();
    for layout in &reachable {
        order_struct_body(layout, &prog.structs, &mut emitted_bodies, &mut ordered_bodies);
    }

    let mut lines: Vec<String> = vec![
        "/* Auto-generated C header by bedrockc (lang-maker) */".into(),
        "#pragma once".into(),
        "".into(),
        "#include <stdint.h>".into(),
        "#include <stdbool.h>".into(),
        "#include <stddef.h>".into(),
        "".into(),
        "#ifdef __cplusplus".into(),
        "extern \"C\" {".into(),
        "#endif".into(),
        "".into(),
    ];

    if !reachable.is_empty() {
        for layout in &reachable {
            let sname = c_ident(&layout.name);
            lines.push(format!("typedef struct {} {};", sname, sname));
        }
        lines.push("".into());
    }

    for layout in ordered_bodies {
        let sname = c_ident(&layout.name);
        lines.push(format!("struct {} {{", sname));
        for fld in &layout.fields {
            lines.push(format!("    {};", format_c_decl(&fld.ty, &c_ident(&fld.name))));
        }
        lines.push("};".into());
        lines.push("".into());
    }

    for ex in &exports {
        let cname = ex.c_symbol.as_deref().unwrap_or(&ex.name);
        let sret = ex.ret.is_aggregate();
        let mut params: Vec<String> = ex
            .params
            .iter()
            .map(|(pname, pty)| {
                let cty = abi_param_c_type(pty);
                format_c_decl(&cty, &c_ident(pname))
            })
            .collect();
        if sret {
            let sret_ty = abi_sret_c_type(&ex.ret);
            params.push(format_c_decl(&sret_ty, "__sret"));
        }
        let pstr = if params.is_empty() {
            "void".to_string()
        } else {
            params.join(", ")
        };
        let proto = if sret {
            format!("void {}({});", cname, pstr)
        } else {
            format!(
                "{};",
                format_c_decl(&ex.ret, &format!("{}({})", cname, pstr))
            )
        };
        lines.push(proto);
    }

    lines.push("".into());
    lines.push("#ifdef __cplusplus".into());
    lines.push("}".into());
    lines.push("#endif".into());
    lines.push("".into());
    lines.join("\n")
}
