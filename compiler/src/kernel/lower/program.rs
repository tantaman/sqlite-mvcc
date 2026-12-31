//! Lowering a whole program, or as much of it as differs from an earlier build.

use std::collections::BTreeSet;

use super::abi::{FnAbi, FnTable};
use super::keys::{names, Header, Keys};
use super::scan::BodyScan;
use super::*;
use crate::kernel::codec::{
    codec_enum, codec_struct, encode, get_in_parts, put_in_parts, Codec, Reader, Writer,
};
use crate::kernel::core_attrs::{annotate_core_attrs, are_annotated_alike};
use crate::kernel::core_facts::BodyFacts;
use crate::kernel::name::Name;
use crate::kernel::saved_module::{digest, Digest};

/// A function that lowering makes up, for the functions of the program to call or point to.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Helper {
    /// Drops a `Box` or `Shared`.
    Drop(Type),
    DropActor(KRef),
    /// Drops the reply to a message, of this type, that comes too late.
    DropReply(Type),
    /// Runs or drops a message to `handler`. `loc` is where the first is sent.
    Deliver { handler: String, loc: Loc },
}

impl Helper {
    pub fn name(&self, spec: &SpecProg) -> String {
        if let Helper::Deliver { handler, .. } = self {
            return format!("{handler}__deliver");
        }
        let ty = self.dropped(spec).expect("it drops something");
        let hash = sha256_hex(format!("bedrock-drop/v1:{ty:?}").as_bytes());
        format!("__bedrock_drop_{}", &hash[..12])
    }

    /// The type that stands for what it drops.
    fn dropped(&self, spec: &SpecProg) -> Option<Type> {
        let ty = match self {
            Helper::Drop(ty) => ty.clone(),
            Helper::DropActor(actor) => Type::Actor(*actor),
            Helper::DropReply(ty) => Type::Ptr(Box::new(ty.clone())),
            Helper::Deliver { .. } => return None,
        };
        Some(canonicalize_ty(&ty, &spec.structs, &spec.unions))
    }
}

/// What lowering a function asked for, as it goes.
#[derive(Default)]
pub(super) struct Trace {
    pub functions: HashSet<Name>,
    pub drops: HashSet<(KRef, Vec<Type>)>,
    pub helpers: Vec<Helper>,
    pub runtime: BTreeSet<String>,
}

/// What lowering a function asked for.
#[derive(Debug, Default)]
pub(super) struct Requests {
    /// The functions it asked about.
    pub functions: Vec<Name>,
    /// The structs whose `#:drop` function it asked for.
    pub drops: Vec<(KRef, Vec<Type>)>,
    pub helpers: Vec<Helper>,
    /// The runtime's functions it uses.
    pub runtime: Vec<Name>,
}

impl From<Trace> for Requests {
    fn from(trace: Trace) -> Self {
        let mut functions: Vec<Name> = trace.functions.into_iter().collect();
        functions.sort_unstable();
        let mut drops: Vec<(KRef, Vec<Type>)> = trace.drops.into_iter().collect();
        drops.sort_unstable_by_key(|d| encode(d));
        Self {
            functions,
            drops,
            helpers: trace.helpers,
            runtime: trace.runtime.iter().map(|name| Name::new(name)).collect(),
        }
    }
}

/// What follows from the text of a function alone.
#[derive(Debug, Default)]
pub(super) struct SourceFacts {
    scan: BodyScan,
    /// Every name the text mentions, for reuse in a later build.
    pub mentions: Vec<Name>,
    pub header: Header,
}

/// What a function is lowered to.
#[derive(Debug)]
struct LoweredFn {
    /// `Keys::of` it, if this is for reuse.
    key: Digest,
    asked: Requests,
    core: CoreFn,
    /// None until the imports of the program are known.
    facts: Option<BodyFacts>,
}

#[derive(Debug)]
struct KeptFn {
    source: Digest,
    source_facts: SourceFacts,
    lowered: LoweredFn,
}

/// What a build learned about each function it lowered, without the bodies.
#[derive(Debug, Default)]
pub struct KeptProgram {
    /// Of its dispatch tables.
    tables: Digest,
    fns: HashMap<Name, KeptFn>,
}

codec_enum! {
    Helper { 0 Drop(ty), 1 DropActor(actor), 2 DropReply(ty), 3 Deliver { handler, loc } }
}

codec_struct! {
    Requests { functions, drops, helpers, runtime }
    SourceFacts { scan, mentions, header }
    LoweredFn { key, asked, core, facts }
    KeptFn { source, source_facts, lowered }
}

impl Codec for KeptProgram {
    fn put(&self, w: &mut Writer) {
        self.tables.put(w);
        put_in_parts(&self.fns, w);
    }
    fn get(r: &mut Reader) -> Option<Self> {
        Some(Self { tables: Codec::get(r)?, fns: get_in_parts(r)? })
    }
}

/// Something to lower.
#[derive(Clone, Copy)]
enum Source<'a> {
    Function(&'a SpecFn),
    Helper(&'a Helper),
}

/// Everything outside of a function that lowering it can read.
pub(super) struct Program<'a> {
    pub spec: &'a SpecProg,
    pub ptr_size: usize,
    pub checked: bool,
    pub static_cpu_features: Option<u64>,
    pub possible_cpu_features: u64,
    /// Where obligations are trapped (`--unknown=trap`).
    pub trapped_locs: HashSet<LocKey>,
    /// Those of them that no check at run time can stand in for.
    pub uncheckable_trapped_locs: HashSet<LocKey>,
    pub import_c_map: HashMap<String, &'a DImportC>,
    pub dispatch_table_map: HashMap<String, &'a SpecDispatchTable>,
    pub abort_id_map: HashMap<KRef, i32>,
    pub abort_layouts: HashMap<KRef, AbortLayout>,
    pub packed_inner_types: HashSet<Type>,
    pub fns: FnTable<'a>,
}

pub(super) fn layout_env<'a>(
    spec: &'a SpecProg,
    ptr_size: usize,
    cache: &'a LayoutCache,
) -> LayoutEnv<'a> {
    LayoutEnv {
        structs: (&spec.structs).into(),
        unions: (&spec.unions).into(),
        ptr_size,
        cache: Some(cache),
    }
}

/// Functions lowered by one `LowerCtx`: enough of them to reuse its caches, and few enough to
/// spread over the cores evenly.
fn chunk_size(functions: usize) -> usize {
    (functions / 32).clamp(16, 256)
}

impl<'a> Program<'a> {
    /// `scans` are of the bodies of `spec.fns`, in order.
    fn new(
        spec: &'a SpecProg,
        tgt: &BuildTarget,
        opts: &LowerOptions,
        scans: &[&BodyScan],
    ) -> Result<Self, String> {
        let cache = LayoutCache::default();
        let layout = layout_env(spec, tgt.pointer_size, &cache);

        let mut trapped_locs = HashSet::new();
        let mut uncheckable_trapped_locs = HashSet::new();
        for o in &opts.trapped_obls {
            if let Some(k) = loc_key(&o.loc) {
                let uncheckable = [
                    "precondition",
                    "postcondition",
                    "loop invariant",
                    "loop termination measure",
                    "struct invariant",
                    "slice length agreement",
                ];
                if uncheckable.iter().any(|kind| o.reason.starts_with(kind)) {
                    uncheckable_trapped_locs.insert(k.clone());
                }
                trapped_locs.insert(k);
            }
        }

        // Map C imports by both c_name and Bedrock name
        let mut import_c_map: HashMap<String, &DImportC> = HashMap::new();
        for im in &spec.imports_c {
            import_c_map.insert(im.c_name.clone(), im);
            import_c_map.insert(im.name.clone(), im);
        }

        let abort_id_map = abort_ids(spec, scans);
        let mut abort_layouts = HashMap::new();
        for aref in abort_id_map.keys() {
            abort_layouts.insert(*aref, compute_abort_layout_in(aref, &spec.effects, &layout)?);
        }

        let chunks: Vec<&[SpecFn]> = spec.fns.chunks(chunk_size(spec.fns.len())).collect();
        let abis = in_parallel(&chunks, |fns| -> Result<Vec<FnAbi>, String> {
            let cache = LayoutCache::default();
            let layout = layout_env(spec, tgt.pointer_size, &cache);
            let abi = |f| FnAbi::of(f, spec, &layout, &abort_layouts, tgt.is_arm64());
            fns.iter().map(abi).collect()
        });
        let abis = abis.into_iter().collect::<Result<Vec<_>, _>>()?.into_iter().flatten().collect();

        Ok(Self {
            spec,
            ptr_size: tgt.pointer_size,
            checked: opts.checked,
            static_cpu_features: opts.static_cpu_features.or(tgt.static_cpu_features),
            possible_cpu_features: opts
                .possible_cpu_features
                .unwrap_or(tgt.possible_cpu_features),
            trapped_locs,
            uncheckable_trapped_locs,
            import_c_map,
            dispatch_table_map: spec.dispatch_tables.iter().map(|dt| (dt.name.clone(), dt)).collect(),
            abort_id_map,
            abort_layouts,
            packed_inner_types: compute_packed_inner_types(spec, &layout, scans),
            fns: FnTable::new(spec, abis, scans),
        })
    }

    /// Lower functions, with what each asked for. What comes out for one does not depend on
    /// which others it is lowered together with.
    fn lower(&self, sources: &[Source]) -> Result<Vec<LoweredFn>, String> {
        let chunks: Vec<&[Source]> = sources.chunks(chunk_size(sources.len())).collect();
        let lowered = in_parallel(&chunks, |sources| -> Result<Vec<LoweredFn>, String> {
            let layout_cache = LayoutCache::default();
            let mut ctx = LowerCtx::new(self, &layout_cache);
            let mut freeze_memo = HashMap::new();
            let mut lowered = Vec::with_capacity(sources.len());
            for &source in *sources {
                let core = match source {
                    Source::Function(f) => ctx.lower_spec_fn(f, &mut freeze_memo),
                    Source::Helper(helper) => ctx.lower_helper(helper),
                }?;
                let asked = ctx.take_trace().into();
                lowered.push(LoweredFn { key: Digest::default(), asked, core, facts: None });
            }
            Ok(lowered)
        });
        Ok(lowered.into_iter().collect::<Result<Vec<_>, _>>()?.into_iter().flatten().collect())
    }
}

/// Deterministic content-addressed 31-bit positive tags, one for each abort effect.
fn abort_ids(spec: &SpecProg, scans: &[&BodyScan]) -> HashMap<KRef, i32> {
    let declared = spec.effects.iter().filter(|(_, d)| d.kind == EffectKind::Abort).map(|(r, _)| *r);
    let raised = spec.fns.iter().flat_map(|f| &f.abort_effects);
    let used: HashSet<&KRef> = raised.chain(scans.iter().flat_map(|scan| &scan.aborts)).collect();
    let used = used.into_iter().map(|r| canonical_effect_ref_in(r, &spec.effects));
    let mut aborts: Vec<KRef> = declared.chain(used).collect();
    aborts.sort_by_key(ref_sort_key);
    aborts.dedup();

    let mut ids = HashMap::new();
    let mut used_ids: HashSet<i32> = HashSet::new();
    for aref in aborts {
        let module = aref.mod_path.as_deref().unwrap_or("");
        let hex = sha256_hex(format!("bedrock-abort-id/v1:{module}:{}", aref.name).as_bytes());
        let raw = u32::from_str_radix(&hex[..8], 16).unwrap_or(1) & 0x7FFF_FFFF;
        let mut id = raw.max(1) as i32;
        while !used_ids.insert(id) {
            id = (id % 0x7FFF_FFFE) + 1;
        }
        ids.insert(aref, id);
    }
    ids
}

/// The C functions a program declares: its own imports, and what it needs of the runtime.
fn core_imports(spec: &SpecProg, runtime: BTreeSet<Name>) -> Result<Vec<CoreImport>, String> {
    let mut imports: Vec<CoreImport> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for im in &spec.imports_c {
        if !seen.insert(&im.c_name) {
            continue;
        }
        let mut params = Vec::with_capacity(im.params.len());
        let mut c_param_ext = BTreeMap::new();
        for (idx, p) in im.params.iter().enumerate() {
            params.push((p.name.clone(), param_to_core_type(p.mode, &p.ty)?));
            if p.mode == Mode::Owned {
                if let Some(ext) = c_type_ext_attr(&p.ty) {
                    c_param_ext.insert(idx, ext);
                }
            }
        }
        let ret_type = if matches!(im.ret_ty, Type::Unit | Type::Never) {
            CoreType::Void
        } else {
            type_to_core_scalar(&im.ret_ty)?
        };
        let c_ret_ext =
            if ret_type == CoreType::Void { None } else { c_type_ext_attr(&im.ret_ty) };
        imports.push(CoreImport {
            name: im.c_name.clone(),
            params,
            ret_type,
            attrs: im.attrs.clone(),
            c_ret_ext,
            c_param_ext,
        });
    }
    for sym in runtime.iter().filter(|sym| !seen.contains(sym.as_str())) {
        imports.push(rt_c_import(sym).ok_or_else(|| {
            format!("bedrock [lower]: internal error: unknown runtime symbol `{sym}`")
        })?);
    }
    Ok(imports)
}

fn core_dispatch_tables(program: &Program) -> Result<Vec<CoreDispatchTable>, String> {
    let lower = |dt: &SpecDispatchTable| {
        let entry = dt.entries.first().ok_or_else(|| {
            format!("bedrock [lower]: dispatch table `{}` has no entries", dt.name)
        })?;
        let (_, abi, _) = program.fns.find(entry).ok_or_else(|| {
            format!(
                "bedrock [lower]: missing ABI for dispatch table `{}` entry `{}`",
                dt.name, entry
            )
        })?;
        Ok(CoreDispatchTable {
            name: dt.name.clone(),
            cc: dt.cc,
            entries: dt.entries.clone(),
            param_types: abi.c_params.iter().map(|(_, t)| *t).collect(),
            ret_types: abi.ret_types.clone(),
        })
    };
    program.spec.dispatch_tables.iter().map(lower).collect()
}

/// A program in Core IR, and what it takes to lower the parts of it that were left out.
pub struct Lowering<'a> {
    /// The bodies of functions that are the same as in the earlier build are missing.
    pub prog: CoreProg,
    /// About the functions of `prog`, in order.
    pub facts: Vec<BodyFacts>,
    /// Of what each function is lowered to, if this is for reuse.
    pub keys: Vec<Digest>,
    /// How many functions were lowered.
    pub lowered: usize,
    program: Program<'a>,
    helpers: Vec<Helper>,
    tables: Digest,
    /// For the next build.
    kept: Vec<(Name, Digest, SourceFacts, Requests)>,
}

/// Lower a program. `kept` is from an earlier build with the same target and options, if any;
/// without it, nothing is prepared for reuse. The functions of `spec` must then have digests.
pub fn lower_program<'a>(
    spec: &'a SpecProg,
    tgt: &BuildTarget,
    opts: &LowerOptions,
    kept: Option<KeptProgram>,
) -> Result<Lowering<'a>, String> {
    let is_incremental = kept.is_some();
    let KeptProgram { tables: old_tables, fns: mut kept } = kept.unwrap_or_default();

    // What each function says about itself
    let old: Vec<Option<KeptFn>> =
        spec.fns.iter().map(|f| kept.remove(&Name::new(&f.name))).collect();
    let has_facts =
        |f: &SpecFn, old: &Option<KeptFn>| old.as_ref().is_some_and(|old| Some(old.source) == f.digest);
    let new = spec.fns.iter().zip(&old).filter(|(f, old)| !has_facts(f, old));
    let todo: Vec<&SpecFn> = new.map(|(f, _)| f).collect();
    let mut new_facts = in_parallel(&todo, |f| {
        let scan = BodyScan::of(&f.body);
        if !is_incremental {
            return SourceFacts { scan, ..SourceFacts::default() };
        }
        let mut w = Writer::for_hash();
        f.put(&mut w);
        let mut mentions = names(&w.refs);
        mentions.extend(&scan.calls);
        SourceFacts { scan, mentions, header: Header::of(f) }
    })
    .into_iter();
    let mut source_facts: Vec<SourceFacts> = Vec::with_capacity(spec.fns.len());
    let mut lowered: Vec<Option<LoweredFn>> = Vec::with_capacity(spec.fns.len());
    let mut same_source: Vec<bool> = Vec::with_capacity(spec.fns.len());
    for (f, old) in spec.fns.iter().zip(old) {
        let matched = has_facts(f, &old);
        same_source.push(matched);
        let (old_facts, old) = old.map(|old| (old.source_facts, old.lowered)).unzip();
        source_facts.push(match old_facts {
            Some(facts) if matched => facts,
            _ => new_facts.next().expect("scanned above"),
        });
        lowered.push(old);
    }

    let scans: Vec<&BodyScan> = source_facts.iter().map(|facts| &facts.scan).collect();
    let program = Program::new(spec, tgt, opts, &scans)?;
    let keys = is_incremental.then(|| Keys::new(&program, &source_facts));
    let key_of = |name: &str, source: &Digest, facts: &SourceFacts, asked: &Requests| {
        keys.as_ref().map(|keys| keys.of(name, source, facts, asked)).unwrap_or_default()
    };
    let source_of = |f: &SpecFn| f.digest.unwrap_or_default();

    // The functions of the program
    let numbers: Vec<usize> = (0..spec.fns.len()).collect();
    let is_same = in_parallel(&numbers, |&i| {
        let f = &spec.fns[i];
        is_incremental
            && same_source[i]
            && lowered[i].as_ref().is_some_and(|old| {
                key_of(&f.name, &source_of(f), &source_facts[i], &old.asked) == old.key
            })
    });
    let todo: Vec<usize> = numbers.into_iter().filter(|&i| !is_same[i]).collect();
    let sources: Vec<Source> = todo.iter().map(|&i| Source::Function(&spec.fns[i])).collect();
    let mut lowered_count = todo.len();
    // What functions that had to be lowered again came to before.
    let mut before: HashMap<Name, LoweredFn> = HashMap::new();
    for (&i, mut new) in todo.iter().zip(program.lower(&sources)?) {
        let f = &spec.fns[i];
        new.key = key_of(&f.name, &source_of(f), &source_facts[i], &new.asked);
        before.extend(lowered[i].replace(new).map(|old| (Name::new(&f.name), old)));
    }
    let mut lowered: Vec<LoweredFn> =
        lowered.into_iter().map(|f| f.expect("reused or lowered above")).collect();
    let mut kept_sources: Vec<(Name, Digest, SourceFacts)> = spec
        .fns
        .iter()
        .zip(source_facts)
        .map(|(f, facts)| (Name::new(&f.name), source_of(f), facts))
        .collect();

    // The helpers they need, and those that these need
    let mut helpers: Vec<Helper> = Vec::new();
    let mut by_name: HashMap<Name, Option<Type>> = HashMap::new();
    let mut from = 0;
    while from < lowered.len() {
        let mut new: Vec<(Name, Helper)> = Vec::new();
        for helper in lowered[from..].iter().flat_map(|f| &f.asked.helpers) {
            if new.iter().any(|(_, known)| known == helper) || helpers.contains(helper) {
                continue;
            }
            let name = Name::new(&helper.name(spec));
            let dropped = helper.dropped(spec);
            match by_name.get(&name) {
                None => {
                    by_name.insert(name, dropped);
                    new.push((name, helper.clone()));
                }
                Some(other) if *other != dropped => {
                    return Err(format!(
                        "bedrock [lower]: internal error: `{name}` would drop both `{dropped:?}` and `{other:?}`"
                    ));
                }
                Some(_) => {}
            }
        }
        from = lowered.len();
        let mut done: Vec<Option<LoweredFn>> = Vec::with_capacity(new.len());
        let mut facts: Vec<(Digest, SourceFacts)> = Vec::with_capacity(new.len());
        for (name, helper) in &new {
            let mut w = Writer::default();
            helper.put(&mut w);
            let source = digest(&w.out);
            let of_source = SourceFacts { mentions: names(&w.refs), ..SourceFacts::default() };
            let old = kept.remove(name).filter(|old| old.source == source);
            done.push(old.map(|old| old.lowered).filter(|old| {
                is_incremental && key_of(name, &source, &of_source, &old.asked) == old.key
            }));
            facts.push((source, of_source));
        }
        let missing = new.iter().zip(&done).filter(|(_, done)| done.is_none());
        let sources: Vec<Source> =
            missing.map(|((_, helper), _)| Source::Helper(helper)).collect();
        lowered_count += sources.len();
        let mut made = program.lower(&sources)?.into_iter();
        for (((name, helper), done), (source, facts)) in new.into_iter().zip(done).zip(facts) {
            let f = done.unwrap_or_else(|| {
                let mut f = made.next().expect("lowered above");
                f.key = key_of(&name, &source, &facts, &f.asked);
                f
            });
            lowered.push(f);
            helpers.push(helper);
            kept_sources.push((name, source, facts));
        }
    }
    drop(keys);

    // Those that deliver messages go first, then those that drop something, each by name.
    let mut order: Vec<usize> = (0..helpers.len()).collect();
    let is_drop = |i: usize| !matches!(helpers[i], Helper::Deliver { .. });
    order.sort_by_key(|&i| (is_drop(i), kept_sources[spec.fns.len() + i].0));
    let mut parts: Vec<_> = lowered.into_iter().zip(kept_sources).map(Some).collect();
    let mut take = |i: usize| parts[i].take().expect("each is used once");
    let in_order: Vec<_> = (0..spec.fns.len())
        .chain(order.iter().map(|i| spec.fns.len() + i))
        .map(&mut take)
        .collect();
    let mut helpers: Vec<Option<Helper>> = helpers.into_iter().map(Some).collect();
    let helpers = order.iter().map(|&i| helpers[i].take().expect("each is used once")).collect();

    let runtime = in_order.iter().flat_map(|(f, _)| &f.asked.runtime).copied().collect();
    let mut prog = CoreProg {
        imports: core_imports(spec, runtime)?,
        fns: Vec::with_capacity(in_order.len()),
        dispatch_tables: core_dispatch_tables(&program)?,
    };
    let mut facts = Vec::with_capacity(in_order.len());
    let mut fn_keys = Vec::with_capacity(in_order.len());
    let mut kept = Vec::with_capacity(in_order.len());
    for (f, (name, source, source_facts)) in in_order {
        prog.fns.push(f.core);
        facts.push(f.facts);
        fn_keys.push(f.key);
        kept.push((name, source, source_facts, f.asked));
    }

    // Post-lowering whole-program analyses and verification passes
    let imports = imports_by_name(&prog);
    let new: Vec<usize> = (0..facts.len()).filter(|&i| facts[i].is_none()).collect();
    let mut new_facts = in_parallel(&new, |&i| BodyFacts::of(&prog.fns[i], &imports)).into_iter();
    let facts: Vec<BodyFacts> = facts
        .into_iter()
        .map(|facts| facts.unwrap_or_else(|| new_facts.next().expect("collected above")))
        .collect();
    let tables = digest(&encode(&prog.dispatch_tables));
    let is_annotated = is_incremental
        && tables == old_tables
        && restore_attrs(&mut prog, &facts, &new, &before).is_some();
    if !is_annotated {
        annotate_core_attrs(&mut prog, &facts);
    }
    verify_core_prog(&prog)?;
    check_target_feature_abi(&prog, tgt.pointer_size)?;
    let (keys, lowered) = (fn_keys, lowered_count);
    Ok(Lowering { prog, facts, keys, lowered, program, helpers, tables, kept })
}

/// Give the functions numbered `new` the attributes they had before, where those depend on the
/// whole program. The others must still have theirs. None if attributes may have changed.
///
/// A function has the same attributes as before if it and everything it reaches are the same in
/// all that `annotate_core_attrs` looks at. One that is gone matters to others only through its
/// callers, which then differ too. The dispatch tables must be the same.
fn restore_attrs(
    prog: &mut CoreProg,
    facts: &[BodyFacts],
    new: &[usize],
    before: &HashMap<Name, LoweredFn>,
) -> Option<()> {
    let old_attrs = |&i: &usize| {
        let f = &prog.fns[i];
        let LoweredFn { core, facts: old_facts, .. } = before.get(&Name::new(&f.name))?;
        let is_same = are_annotated_alike((f, &facts[i]), (core, old_facts.as_ref()?));
        is_same.then(|| (core.attrs.memory, core.attrs.nocapture.clone()))
    };
    let old: Vec<_> = new.iter().map(old_attrs).collect::<Option<_>>()?;
    for (&i, (memory, nocapture)) in new.iter().zip(old) {
        prog.fns[i].attrs.memory = memory;
        prog.fns[i].attrs.nocapture = nocapture;
    }
    Some(())
}

impl Lowering<'_> {
    /// Lower the bodies that are missing from these functions of `prog`.
    pub fn fill(&self, fns: impl IntoIterator<Item = usize>) -> Result<(), String> {
        let mut missing: Vec<usize> =
            fns.into_iter().filter(|&i| self.prog.fns[i].body.is_missing()).collect();
        missing.sort_unstable();
        missing.dedup();
        let source = |&i: &usize| match self.program.spec.fns.get(i) {
            Some(f) => Source::Function(f),
            None => Source::Helper(&self.helpers[i - self.program.spec.fns.len()]),
        };
        let sources: Vec<Source> = missing.iter().map(source).collect();
        let imports = imports_by_name(&self.prog);
        let lowered: Vec<(usize, CoreFn)> =
            missing.into_iter().zip(self.program.lower(&sources)?.into_iter().map(|f| f.core)).collect();
        let same_meta = |a: &CoreFn, b: &CoreFn| {
            a.name == b.name
                && a.export == b.export
                && a.params == b.params
                && a.ret_types == b.ret_types
                && a.loc == b.loc
                && a.attrs.inline == b.attrs.inline
                && a.attrs.cold == b.attrs.cold
                && a.attrs.cc == b.attrs.cc
                && a.attrs.target_features == b.attrs.target_features
                && a.attrs.noalias == b.attrs.noalias
                && a.attrs.readonly == b.attrs.readonly
                && a.attrs.writeonly == b.attrs.writeonly
                && a.attrs.param_deref == b.attrs.param_deref
                && a.attrs.c_ret_ext == b.attrs.c_ret_ext
                && a.attrs.c_param_ext == b.attrs.c_param_ext
        };
        let is_same = in_parallel(&lowered, |(i, core)| {
            same_meta(core, &self.prog.fns[*i]) && BodyFacts::of(core, &imports) == self.facts[*i]
        });
        for ((i, core), is_same) in lowered.into_iter().zip(is_same) {
            if !is_same {
                return Err(format!(
                    "bedrock [lower]: internal error: `{}` was reused, but it changed",
                    core.name
                ));
            }
            self.prog.fns[i].body.set(core.body);
        }
        Ok(())
    }

    /// What the next build can use of this one.
    pub fn keep(self) -> KeptProgram {
        let Self { prog, facts, keys, tables, kept, program, .. } = self;
        // Not worth the time it takes to free, this late.
        std::mem::forget(program);
        let parts = kept.into_iter().zip(prog.fns).zip(facts.into_iter().zip(keys));
        let keep = |(((name, source, source_facts, asked), core), (facts, key))| {
            let lowered = LoweredFn { key, asked, core, facts: Some(facts) };
            (name, KeptFn { source, source_facts, lowered })
        };
        KeptProgram { tables, fns: parts.map(keep).collect() }
    }
}

pub fn lower_to_core_ir(
    spec: &SpecProg,
    tgt: &BuildTarget,
    opts: &LowerOptions,
) -> Result<CoreProg, String> {
    Ok(lower_program(spec, tgt, opts, None)?.prog)
}
