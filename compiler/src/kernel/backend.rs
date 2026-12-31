//! From a specialized program to the text of each unit that is compiled.
//!
//! With results of the build before, functions are lowered only if something they depend on
//! changed, and text is written only for units whose object is not in the cache. What comes out
//! is the same as without: see `lower/keys.rs` for functions, and `LlvmPlan::keys` for units.

use std::collections::{HashMap, HashSet};
use std::mem::ManuallyDrop;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::cache::ObjectCache;
use crate::kernel::codec::{codec_struct, read_file, write_file, Codec, Writer};
use crate::kernel::llvm_emit::{emit_core_prog_llvm, LlvmEmitOptions, LlvmPlan};
use crate::kernel::lower::{lower_program, KeptProgram, LowerOptions};
use crate::kernel::saved_module::Digest;
use crate::kernel::specialize::SpecProg;
use crate::parallel::{in_parallel, Background, Saves};
use crate::target::BuildTarget;

pub struct BackendOptions<'a> {
    pub target: &'a BuildTarget,
    pub lower: LowerOptions,
    pub emit: LlvmEmitOptions,
    /// Where results are kept for the next build of the same program with the same options.
    pub kept: Option<&'a Path>,
    /// Optional background read of `kept` started earlier in the build.
    pub prefetched_kept: Option<Background<Option<Kept>>>,
    /// Whether to return the text of every unit, even if its object is in the cache.
    pub all_texts: bool,
    /// Whether to return the text of the program as a single unit too.
    pub whole_text: bool,
}

pub struct BuiltUnit {
    pub id: String,
    /// None if its object is in the cache.
    pub text: Option<String>,
    lines: usize,
    /// What its object is called in the cache.
    pub object: Option<String>,
}

pub struct Built {
    pub units: Vec<BuiltUnit>,
    pub whole_text: Option<String>,
    pub needed_runtime_syms: HashSet<String>,
    pub core_fns: usize,
    /// How many functions were lowered, and how many units written.
    pub lowered: usize,
    pub written: usize,
    pub ir_lines: usize,
    pub lower_ms: f64,
    pub emit_ms: f64,
    /// What the next build needs of this one.
    pub saves: Saves,
}

/// What became of a unit in an earlier build.
#[derive(Clone)]
struct KeptUnit {
    object: String,
    lines: usize,
}

pub struct Kept {
    program: KeptProgram,
    units: HashMap<Digest, KeptUnit>,
}

pub fn prefetch_kept(file: PathBuf) -> Background<Option<Kept>> {
    Background::start(move || read_file::<Kept>(&file))
}

codec_struct! {
    KeptUnit { object, lines }
    Kept { program, units }
}

pub fn build_units(
    spec: &SpecProg,
    mut opts: BackendOptions,
    objects: &ObjectCache,
) -> Result<Built, String> {
    let t_lower = Instant::now();
    let kept_file = opts.kept.filter(|_| objects.dir.is_some());
    let kept = match (kept_file, opts.prefetched_kept.take()) {
        (Some(_), Some(bg)) => Some(bg.wait()),
        (Some(file), None) => Some(read_file::<Kept>(file)),
        (None, _) => None,
    };
    let (kept_program, kept_units) = match kept {
        Some(Some(Kept { program, units })) => (Some(program), units),
        Some(None) => (Some(KeptProgram::default()), HashMap::new()),
        None => (None, HashMap::new()),
    };
    let lowering = lower_program(spec, opts.target, &opts.lower, kept_program)?;
    // Freeing all of a program one node at a time takes longer than the process has left.
    let lowering = ManuallyDrop::new(lowering);
    let lower_ms = t_lower.elapsed().as_secs_f64() * 1000.0;

    let t_emit = Instant::now();
    let plan = LlvmPlan::new(&lowering.prog, &lowering.facts, opts.target, &opts.emit);
    let keys = match kept_file {
        Some(_) => plan.keys(&lowering.keys),
        None => Vec::new(),
    };
    let known: Vec<Option<&KeptUnit>> =
        (0..plan.units.len()).map(|i| kept_units.get(keys.get(i)?)).collect();
    let needs_text =
        |i: usize| opts.all_texts || !known[i].is_some_and(|unit| objects.has(&unit.object));
    let to_write = (0..plan.units.len()).filter(|&i| needs_text(i));
    lowering.fill(to_write.flat_map(|i| plan.units[i].fns.iter().copied()))?;
    let numbers: Vec<usize> = (0..plan.units.len()).collect();
    let units = in_parallel(&numbers, |&i| -> Result<BuiltUnit, String> {
        let id = plan.units[i].id.clone();
        if let (false, Some(KeptUnit { object, lines })) = (needs_text(i), known[i]) {
            return Ok(BuiltUnit { id, text: None, lines: *lines, object: Some(object.clone()) });
        }
        let text = plan.emit(&plan.units[i])?;
        let object = objects.key("ll", text.as_bytes());
        if known[i].is_some_and(|kept| object.as_ref() != Some(&kept.object)) {
            return Err(format!("bedrock [build]: internal error: unit `{id}` would be reused, but it changed"));
        }
        let lines = text.bytes().filter(|&b| b == b'\n').count();
        Ok(BuiltUnit { id, text: Some(text), lines, object })
    });
    let units = units.into_iter().collect::<Result<Vec<_>, _>>()?;

    let whole_text = match (opts.whole_text, &units[..]) {
        (false, _) => None,
        (true, [BuiltUnit { text: Some(text), .. }]) => Some(text.clone()),
        (true, _) => {
            lowering.fill(0..lowering.prog.fns.len())?;
            let emit = LlvmEmitOptions { whole_program: true, ..opts.emit.clone() };
            let whole = emit_core_prog_llvm(&lowering.prog, opts.target, &emit)?;
            whole.cgus.into_iter().next().map(|cgu| cgu.ir)
        }
    };
    let mut built = Built {
        written: units.iter().filter(|unit| unit.text.is_some()).count(),
        ir_lines: units.iter().map(|unit| unit.lines).sum(),
        units,
        whole_text,
        needed_runtime_syms: plan.needed_runtime_syms,
        core_fns: lowering.prog.fns.len(),
        lowered: lowering.lowered,
        lower_ms,
        emit_ms: t_emit.elapsed().as_secs_f64() * 1000.0,
        saves: Saves::default(),
    };
    if let Some(file) = kept_file {
        let keep = |(key, unit): (Digest, &BuiltUnit)| {
            Some((key, KeptUnit { object: unit.object.clone()?, lines: unit.lines }))
        };
        let units = keys.into_iter().zip(&built.units).filter_map(keep).collect();
        let program = ManuallyDrop::into_inner(lowering).keep();
        let kept = ManuallyDrop::new(Kept { program, units });
        let file = file.to_path_buf();
        built.saves.start(move || {
            write_file(&file, &*kept);
            crate::kernel::check_cache::prune_output_files(&file);
        });
    }
    Ok(built)
}
