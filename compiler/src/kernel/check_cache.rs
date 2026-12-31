//! Module check results, kept between runs of `bedrockc check`.
//!
//! A module is checked against the interfaces of the modules it can see, never their bodies.
//! So a pass holds until the module's own text or one of those interfaces changes, and a run
//! only has to check the modules for which that happened. Everything else a check reads is in
//! the key too: the compiler, its options, the solver, and the rules of the packages involved.
//!
//! Failures are not kept. Neither is a pass that left obligations as traps, or one that had to
//! resolve a name by load order.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::cache::write_file_atomic;
use crate::expand::{find_repo_root, resolve_collection_path};
use crate::kernel::ast::{DUnion, KRef, ModuleArtifact, ObligationOutcome};
use crate::kernel::codec::{codec_struct, read_file, write_file, Codec, Reader, Writer};
use crate::kernel::decls::{
    actor_signature, export_c_signature, fn_signature, global_signature, DeclStore,
};
use crate::kernel::name::Name;
use crate::kernel::parse::{ImportedSymbols, ModuleLoader, ParsedModule, Requirement};
use crate::kernel::saved_module::SavedModule;
use crate::kernel::smt::{effective_settings, ProofStore, SmtStats};
use crate::kernel::specialize::{
    check_specializations, respecialize_program, SpecCheck, SpecGraph, SpecProg, SpecSettings,
};
use crate::kernel::{
    check_module_with_store, check_program_uncached, summarize_module_capabilities,
    verify_grant_summaries, verify_program_grants, CheckOptions, CheckTimings,
};
use crate::parallel::{in_parallel, Background, Saves};
use crate::package::{EffectPolicy, ImportAccess, ImportCFileRule, ImportCPolicy};
use crate::sexpr::parse_file;
use crate::sha256::{sha256_bytes, to_hex};
use crate::z3_ffi::z3_version_string;

const COMPILER_ID: &str = env!("BEDROCKC_SOURCE_ID");

/// Results kept for each module, so that undoing an edit or switching options finds them again.
const KEPT_PER_MODULE: usize = 8;
/// How many combinations of target and flags to keep a program's functions for. They take tens
/// of megabytes in a program of thousands of functions.
const KEPT_PROGRAMS: usize = 3;

type Hash = [u8; 32];

/// Start of a hash, for comparisons that only decide what is worth checking again.
type ShortHash = [u8; 8];

fn short(h: &Hash) -> ShortHash {
    h[..8].try_into().expect("a hash is longer than 8 bytes")
}

/// Names a module's interface in `Pass::seen`.
fn interface_id(path_hash: &Hash) -> ShortHash {
    short(path_hash)
}

/// Names the text of a package manifest in `Pass::seen`.
fn manifest_id(path: &str) -> ShortHash {
    short(&sha256_bytes(format!("manifest {path}").as_bytes()))
}

// ============================================================================
// Interfaces
// ============================================================================

/// What the importers of a checked module can see of it: the declarations it exports and those
/// they mention, without bodies.
struct Interface {
    decls: ModuleArtifact,
    raw_provides: HashSet<String>,
    was_expanded: bool,
    reexports: ImportedSymbols,
}

impl Interface {
    fn new(m: &ParsedModule, art: &ModuleArtifact) -> Self {
        let own = Name::new(&art.mod_path);
        let mentions = |d: &dyn Fn(&mut Writer)| -> Vec<Name> {
            let mut w = Writer::for_hash();
            d(&mut w);
            let is_own = |r: &crate::kernel::ast::KRef| r.mod_path.is_none_or(|p| p == own);
            w.refs.into_iter().filter(is_own).map(|r| r.name).collect()
        };
        let provided: HashSet<&str> = art.provides.iter().map(String::as_str).collect();
        let exported = |name: &str| art.provide_all || provided.contains(name);

        let fns: Vec<_> = art.fns.iter().map(fn_signature).collect();
        let exports_c: Vec<_> = art.exports_c.iter().map(export_c_signature).collect();
        let globals: Vec<_> = art.globals.iter().map(global_signature).collect();
        let actors: Vec<_> = art.actors.iter().map(actor_signature).collect();

        // Start from the exports and follow what they mention.
        let mut mentioned_by: HashMap<&str, Vec<Name>> = HashMap::new();
        let mut work: Vec<Name> = mentions(&|w| m.reexports.put(w));
        macro_rules! scan {
            ($($decls:expr),*) => {$(
                for d in $decls {
                    if exported(&d.name) {
                        work.push(Name::new(&d.name));
                    }
                    mentioned_by.entry(&d.name).or_default().extend(mentions(&|w| d.put(w)));
                }
            )*};
        }
        scan!(
            &art.structs,
            &art.unions,
            &art.effects,
            &art.consts,
            &globals,
            &art.dispatch_tables,
            &fns,
            &exports_c,
            &art.imports_c,
            &actors
        );
        let exports_variant = |u: &&DUnion| u.variants.iter().any(|v| exported(&v.tag));
        work.extend(
            art.unions
                .iter()
                .filter(exports_variant)
                .map(|u| Name::new(&u.name)),
        );
        let mut visible: HashSet<Name> = HashSet::new();
        while let Some(name) = work.pop() {
            if visible.insert(name) {
                work.extend(mentioned_by.get(name.as_str()).into_iter().flatten());
            }
        }
        let visible: HashSet<&str> = visible.iter().map(Name::as_str).collect();
        let named = |names: &HashSet<String>| -> HashSet<String> {
            names
                .iter()
                .filter(|n| visible.contains(n.as_str()))
                .cloned()
                .collect()
        };
        macro_rules! keep {
            ($decls:expr) => {
                $decls
                    .iter()
                    .filter(|d| visible.contains(d.name.as_str()))
                    .cloned()
                    .collect()
            };
        }
        Self {
            decls: ModuleArtifact {
                mod_path: art.mod_path.clone(),
                pkg_name: art.pkg_name.clone(),
                opaque_types: named(&art.opaque_types),
                public_effects: named(&art.public_effects),
                imports: art.imports.clone(),
                provides: art.provides.clone(),
                provide_all: art.provide_all,
                structs: keep!(art.structs),
                unions: keep!(art.unions),
                effects: keep!(art.effects),
                consts: keep!(art.consts),
                globals: keep!(globals),
                dispatch_tables: keep!(art.dispatch_tables),
                fns: keep!(fns),
                exports_c: keep!(exports_c),
                imports_c: keep!(art.imports_c),
                actors: keep!(actors),
                tests: Vec::new(),
                deferred_obls: Vec::new(),
                checked_obls: Vec::new(),
                audits: Vec::new(),
                solver_version: None,
                may_suspend_fns: art
                    .may_suspend_fns
                    .iter()
                    .filter(|(name, _)| visible.contains(name.as_str()))
                    .map(|(name, kind)| (name.clone(), kind.clone()))
                    .collect(),
                may_actor_suspend_fns: named(&art.may_actor_suspend_fns),
                may_impure_c_fns: art
                    .may_impure_c_fns
                    .iter()
                    .filter(|(n, _)| visible.contains(n.as_str()))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            },
            raw_provides: m.raw_provides.clone(),
            was_expanded: m.was_expanded,
            reexports: m.reexports.clone(),
        }
    }

    /// Equal for interfaces that importers cannot tell apart.
    fn hash(&self) -> Hash {
        let mut w = Writer::for_hash();
        self.put(&mut w);
        sha256_bytes(&w.out)
    }

    /// The module as the loader needs it to resolve the names its importers use.
    fn into_module(self) -> ParsedModule {
        let d = self.decls;
        ParsedModule {
            mod_path: d.mod_path,
            pkg_name: d.pkg_name,
            effect_policy: None,
            opaque_types: d.opaque_types,
            public_effects: d.public_effects,
            raw_provides: self.raw_provides,
            source_text: String::new(),
            was_expanded: self.was_expanded,
            direct_imports: d.imports,
            provides: d.provides,
            provide_all: d.provide_all,
            has_unsafe_import: false,
            reexports: self.reexports,
            structs: d.structs,
            unions: d.unions,
            effects: d.effects,
            consts: d.consts,
            globals: d.globals,
            dispatch_tables: d.dispatch_tables,
            fns: d.fns,
            exports_c: d.exports_c,
            imports_c: d.imports_c,
            actors: d.actors,
            tests: Vec::new(),
        }
    }
}

impl Codec for Interface {
    fn put(&self, w: &mut Writer) {
        let Interface { decls, raw_provides, was_expanded, reexports } = self;
        let ModuleArtifact {
            mod_path, pkg_name, opaque_types, public_effects, imports, provides, provide_all,
            structs, unions, effects, consts, globals, dispatch_tables, fns, exports_c, imports_c,
            actors, tests: _, deferred_obls: _, checked_obls: _, audits: _, solver_version: _,
            may_suspend_fns, may_actor_suspend_fns, may_impure_c_fns,
        } = decls;
        raw_provides.put(w);
        was_expanded.put(w);
        reexports.put(w);
        mod_path.put(w);
        pkg_name.put(w);
        opaque_types.put(w);
        public_effects.put(w);
        imports.put(w);
        provides.put(w);
        provide_all.put(w);
        structs.put(w);
        unions.put(w);
        effects.put(w);
        consts.put(w);
        globals.put(w);
        dispatch_tables.put(w);
        fns.put(w);
        exports_c.put(w);
        imports_c.put(w);
        actors.put(w);
        may_suspend_fns.put(w);
        may_actor_suspend_fns.put(w);
        may_impure_c_fns.put(w);
    }

    fn get(r: &mut Reader) -> Option<Self> {
        Some(Interface {
            raw_provides: Codec::get(r)?,
            was_expanded: Codec::get(r)?,
            reexports: Codec::get(r)?,
            decls: ModuleArtifact {
                mod_path: Codec::get(r)?,
                pkg_name: Codec::get(r)?,
                opaque_types: Codec::get(r)?,
                public_effects: Codec::get(r)?,
                imports: Codec::get(r)?,
                provides: Codec::get(r)?,
                provide_all: Codec::get(r)?,
                structs: Codec::get(r)?,
                unions: Codec::get(r)?,
                effects: Codec::get(r)?,
                consts: Codec::get(r)?,
                globals: Codec::get(r)?,
                dispatch_tables: Codec::get(r)?,
                fns: Codec::get(r)?,
                exports_c: Codec::get(r)?,
                imports_c: Codec::get(r)?,
                actors: Codec::get(r)?,
                tests: Vec::new(),
                deferred_obls: Vec::new(),
                checked_obls: Vec::new(),
                audits: Vec::new(),
                solver_version: None,
                may_suspend_fns: Codec::get(r)?,
                may_actor_suspend_fns: Codec::get(r)?,
                may_impure_c_fns: Codec::get(r)?,
            },
        })
    }
}

// ============================================================================
// Stored results
// ============================================================================

/// A module check that passed.
#[derive(Clone, Debug)]
struct Pass {
    /// The build of `bedrockc` that wrote this. What another found says nothing about what this
    /// one would.
    compiler: String,
    path: String,
    pkg_name: Option<String>,
    key: Hash,
    interface: Hash,
    /// The interface of every module it could see, and the text of the package manifests that
    /// say what it may import. See `interface_id` and `manifest_id`.
    seen: Vec<(ShortHash, ShortHash)>,
    obligations: usize,
    tier1_proven: usize,
    /// The solver's version, if any obligation needed it.
    solver: Option<String>,
    /// Whether it has C exports, actors or tests, which a check of it specializes.
    has_entries: bool,
    /// Whether it left obligations to specialization, as they depend on types or the target.
    left_obligations: bool,
    /// External/taint effects used by this module (for cached `(grant ...)` verification).
    used_external_effects: Vec<(String, Option<String>)>,
    /// C imports declared by this module `(rel_path, c_sym)` (for cached `(grant ...)` verification).
    used_import_c: Vec<(String, String)>,
}

codec_struct! {
    Pass {
        compiler, path, pkg_name, key, interface, seen, obligations, tier1_proven, solver,
        has_entries, left_obligations, used_external_effects, used_import_c,
    }
}

fn put_effect_policy(pol: &EffectPolicy, w: &mut Writer) {
    match pol {
        EffectPolicy::None => w.uint(0),
        EffectPolicy::Any => w.uint(1),
        EffectPolicy::Allow(set) => {
            w.uint(2 + set.len() as u64);
            for s in set {
                w.str(s);
            }
        }
    }
}

fn put_import_c_policy(pol: &ImportCPolicy, w: &mut Writer) {
    match pol {
        ImportCPolicy::None => w.uint(0),
        ImportCPolicy::Any => w.uint(1),
        ImportCPolicy::Allow(map) => {
            w.uint(2 + map.len() as u64);
            for (file, rule) in map {
                w.str(file);
                match rule {
                    ImportCFileRule::All => w.uint(0),
                    ImportCFileRule::Symbols(pats) => {
                        w.uint(1 + pats.len() as u64);
                        for p in pats {
                            w.str(p);
                        }
                    }
                }
            }
        }
    }
}

fn encode_artifact(key: &Hash, interface: &Hash, art: &ModuleArtifact) -> Vec<u8> {
    let mut w = Writer::default();
    key.put(&mut w);
    interface.put(&mut w);
    art.put(&mut w);
    let hash = sha256_bytes(&w.out);
    let mut out = Vec::with_capacity(32 + w.out.len());
    out.extend_from_slice(&hash);
    out.extend_from_slice(&w.out);
    out
}

/// One directory per module. For each kept result it holds the pass, what importers see
/// (`decls`), what specialization reads (`whole` and `bodies`) and all of the checked module
/// (`art`), and again the most recent pass as `latest`. An entry module also has its whole-program results there: `program` for
/// each kept one, in `graph` how the most recent one came about, and in `fns` the same for the
/// most recent build with some target and flags, with the functions of the program. `out` says
/// what these were compiled to.
struct Store {
    dir: PathBuf,
}

impl Store {
    fn module_dir(&self, path: &str) -> PathBuf {
        self.dir.join(&to_hex(&sha256_bytes(path.as_bytes()))[..24])
    }

    fn file(&self, path: &str, key: &Hash, kind: &str) -> PathBuf {
        self.module_dir(path)
            .join(format!("{}.{}", &to_hex(key)[..32], kind))
    }

    fn latest(&self, path: &str) -> Option<Pass> {
        read_latest(&self.module_dir(path)).filter(|p| p.path == path)
    }

    fn find(&self, path: &str, key: &Hash) -> Option<Pass> {
        read_file(&self.file(path, key, "pass")).filter(|p: &Pass| p.path == path && p.key == *key)
    }

    fn load_artifact(&self, path: &str, key: &Hash, interface: &Hash) -> Option<ModuleArtifact> {
        let bytes = std::fs::read(self.file(path, key, "art")).ok()?;
        if bytes.len() < 32 {
            return None;
        }
        let (expected, payload) = bytes.split_at(32);
        if sha256_bytes(payload) != expected {
            return None;
        }
        let mut r = Reader::new(payload);
        let stored_key = Hash::get(&mut r)?;
        let stored_interface = Hash::get(&mut r)?;
        if stored_key != *key || stored_interface != *interface {
            return None;
        }
        let art = ModuleArtifact::get(&mut r)?;
        if !r.is_empty() || art.mod_path != path {
            return None;
        }
        Some(art)
    }

    fn make_latest(&self, pass: &Pass) {
        write_file(&self.module_dir(&pass.path).join("latest"), pass);
    }

    /// The declarations of a module without its bodies, and its bodies.
    fn saved_files(&self, path: &str, key: &Hash) -> [PathBuf; 2] {
        ["whole", "bodies"].map(|kind| self.file(path, key, kind))
    }

    fn save(&self, pass: &Pass, interface: &Interface, module: &SavedModule, art: &ModuleArtifact) {
        write_file(&self.file(&pass.path, &pass.key, "decls"), interface);
        let [decls, bodies] = self.saved_files(&pass.path, &pass.key);
        module.write(&decls, &bodies);
        write_file_atomic(
            &self.file(&pass.path, &pass.key, "art"),
            &encode_artifact(&pass.key, &pass.interface, art),
        );
        write_file(&self.file(&pass.path, &pass.key, "pass"), pass);
        self.make_latest(pass);
        prune(
            &self.module_dir(&pass.path),
            "pass",
            &["pass", "decls", "whole", "bodies", "art"],
            KEPT_PER_MODULE,
        );
    }

    fn forget(&self, path: &str, key: &Hash) {
        for kind in ["pass", "decls", "whole", "bodies", "art"] {
            let _ = std::fs::remove_file(self.file(path, key, kind));
        }
        let _ = std::fs::remove_file(self.module_dir(path).join("latest"));
    }

    /// The most recent pass of every module whose file still exists.
    fn all_latest(&self) -> Vec<Pass> {
        let dirs = std::fs::read_dir(&self.dir).into_iter().flatten().flatten();
        dirs.filter_map(|dir| {
            let pass = read_latest(&dir.path())?;
            if Path::new(&pass.path).is_file() {
                return Some(pass);
            }
            let _ = std::fs::remove_dir_all(dir.path());
            None
        })
        .collect()
    }
}

fn read_latest(module_dir: &Path) -> Option<Pass> {
    read_file(&module_dir.join("latest")).filter(|p: &Pass| p.compiler == COMPILER_ID)
}

/// Keep the newest results, going by their `kind` files.
fn prune(dir: &Path, kind: &str, kinds: &[&str], kept: usize) {
    let mut found: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == kind))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    found.sort();
    let excess = found.len().saturating_sub(kept);
    for (_, file) in &found[..excess] {
        for kind in kinds {
            let _ = std::fs::remove_file(file.with_extension(kind));
        }
    }
}

// ============================================================================
// Checking with stored results
// ============================================================================

/// A set of indices into `CheckSession::modules`.
#[derive(Clone, Default)]
struct ModuleSet(Vec<u64>);

impl ModuleSet {
    fn insert(&mut self, i: usize) {
        if self.0.len() <= i / 64 {
            self.0.resize(i / 64 + 1, 0);
        }
        self.0[i / 64] |= 1 << (i % 64);
    }

    fn extend(&mut self, other: &ModuleSet) {
        if self.0.len() < other.0.len() {
            self.0.resize(other.0.len(), 0);
        }
        for (a, b) in self.0.iter_mut().zip(&other.0) {
            *a |= b;
        }
    }

    fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.0.iter().enumerate().flat_map(|(i, &word)| {
            (0..64)
                .filter(move |bit| word >> bit & 1 == 1)
                .map(move |bit| i * 64 + bit)
        })
    }
}

/// A module that passed, in this run or an earlier one.
struct Module {
    pass: Pass,
    path_hash: Hash,
    source: Hash,
    is_package: bool,
    /// Everything it imports, directly or not.
    visible: ModuleSet,
    unchanged: bool,
    interface_changed: bool,
    /// True if this module or a visible dependency used an in-memory source override.
    has_override: bool,
    /// Full checked artifact when freshly checked or loaded for build/test/interp/emit-artifact.
    artifact: Option<ModuleArtifact>,
    /// Read when it is first needed.
    saved: Option<SavedModule>,
}

#[derive(Clone, Copy)]
enum Stop {
    /// This module or one it imports failed. The error is in `CheckSession::failures`.
    Failed,
    /// Only the full check can tell. This does not happen unless files change meanwhile, a
    /// stored result is damaged, or this file and the loader disagree on what a module needs.
    Unsupported,
}

pub struct CheckReport {
    pub modules: usize,
    pub unchanged: usize,
    pub spec_fns: usize,
    pub stats: SmtStats,
    pub spec_ms: f64,
}

pub enum EntryCheck {
    Passed(CheckReport),
    /// Every module passed, but the program as a whole did not, or not enough was kept to tell.
    /// The full check decides. Report the outcome with `record_program`.
    NeedsWholeProgram,
    Unsupported,
}

/// What `check_entry` is to find out besides whether the program is right.
#[derive(Clone, Copy, PartialEq)]
pub enum Want {
    Nothing,
    /// The names of all specialized functions, in `CheckSession::spec_fns`.
    Names,
    /// The specialized program and the solver to name in an audit report, in
    /// `CheckSession::program`.
    Program,
}

#[derive(Default)]
pub struct ImporterReport {
    /// Modules whose interface changed.
    pub changed: Vec<String>,
    pub passed: usize,
    /// Path and error of each module that failed.
    pub failures: Vec<(String, String)>,
    /// Modules not checked because one they import failed.
    pub blocked: usize,
    /// Modules that use the changed ones but have never passed here.
    pub unknown: usize,
}

/// One run of `bedrockc check`.
/// The settings of a run that passed, and what its units asked for.
type Recorded = (Hash, SpecGraph);

pub struct CheckSession<'a> {
    entry: PathBuf,
    opts: &'a CheckOptions,
    spec_settings: SpecSettings<'a>,
    settings: Hash,
    solver: Option<Option<String>>,
    store: Store,
    loader: ModuleLoader,
    decls: DeclStore,
    /// Dependencies first.
    modules: Vec<Module>,
    by_path: HashMap<String, usize>,
    /// How many of `modules` are in `decls` and `loader.loaded`.
    declared: usize,
    visiting: HashSet<String>,
    stopped: HashMap<String, Stop>,
    failures: Vec<(String, String)>,
    need_artifacts: bool,
    overridden: HashSet<PathBuf>,
    pub spec_fns: Vec<Name>,
    pub program: Option<(SpecProg, String)>,
    /// What the next build of the program needs of this one.
    pub saves: Saves,
    /// Optional background read of `graph` started on the first module cache miss during `check`.
    pending_graph: Option<Background<Option<Recorded>>>,
    want_for_graph: Option<Want>,
    pub timings: CheckTimings,
}

impl<'a> CheckSession<'a> {
    /// None if results cannot be kept, because caching is off.
    pub fn new(
        entry: &Path,
        opts: &'a CheckOptions,
        spec_settings: SpecSettings<'a>,
    ) -> Option<Self> {
        let store = Store {
            dir: opts.proof_cache_dir.as_ref()?.join("check"),
        };
        let settings = format!(
            "{COMPILER_ID} {:?}",
            effective_settings(opts.rlimit, opts.checked_mode)
        );
        let mut loader = ModuleLoader::new(find_repo_root(entry), opts.use_expand_cache);
        Some(Self {
            entry: loader.sources.canonical(entry),
            opts,
            spec_settings,
            settings: sha256_bytes(settings.as_bytes()),
            solver: None,
            store,
            loader,
            decls: DeclStore::default(),
            modules: Vec::new(),
            by_path: HashMap::new(),
            declared: 0,
            visiting: HashSet::new(),
            stopped: HashMap::new(),
            failures: Vec::new(),
            need_artifacts: false,
            overridden: HashSet::new(),
            spec_fns: Vec::new(),
            program: None,
            saves: Saves::default(),
            pending_graph: None,
            want_for_graph: None,
            timings: CheckTimings::default(),
        })
    }

    pub fn entry_path(&self) -> String {
        self.entry.to_string_lossy().to_string()
    }

    /// Check the entry module and everything it imports.
    pub fn check_entry(&mut self, want: Want) -> Result<EntryCheck, String> {
        let t0 = Instant::now();
        let entry = self.entry.clone();
        self.want_for_graph = Some(want);
        self.pending_graph = None;
        let recorded = (want == Want::Program).then(|| {
            let file = self.recorded_file(want);
            Background::start(move || read_file::<Recorded>(&file))
        });
        self.loader.expand_reachable(std::slice::from_ref(&entry), &HashMap::new())?;
        let mut no_store = None;
        let i = match self.visit(&entry, &mut no_store) {
            Ok(i) => i,
            Err(Stop::Failed) => return Err(self.failures.swap_remove(0).1),
            Err(Stop::Unsupported) => return Ok(EntryCheck::Unsupported),
        };
        let repo_root = self.loader.repo_root.clone();
        self.loader.pkg_reg.validate_loaded_graph(&repo_root, false)?;
        let present_pkgs: HashSet<&str> = self
            .modules
            .iter()
            .filter_map(|m| m.pass.pkg_name.as_deref())
            .collect();
        let caps_by_mod: Vec<(&str, &str, Vec<(String, Option<String>)>, Vec<(String, String)>)> =
            self.modules
                .iter()
                .filter_map(|m| {
                    let pn = m.pass.pkg_name.as_deref()?;
                    if m.pass.used_external_effects.is_empty() && m.pass.used_import_c.is_empty() {
                        return None;
                    }
                    Some((
                        pn,
                        m.pass.path.as_str(),
                        m.pass.used_external_effects.clone(),
                        m.pass.used_import_c.clone(),
                    ))
                })
                .collect();
        verify_grant_summaries(&present_pkgs, &caps_by_mod, &self.loader.pkg_reg)?;
        let t = &mut self.timings;
        let checking =
            t.elaborate_ms + t.ownership_ms + t.effects_ms + t.obligations_ms + t.smt_ms;
        t.parse_ms = (t0.elapsed().as_secs_f64() * 1000.0 - checking).max(0.0);

        let t_spec = Instant::now();
        if want == Want::Program && self.timings.smt_stats.trapped > 0 {
            return Ok(EntryCheck::NeedsWholeProgram);
        }
        let left_obligations = self.modules.iter().any(|m| m.pass.left_obligations);
        let needed = self.modules[i].pass.has_entries || left_obligations;
        let program = if needed || want == Want::Program {
            let stored = match want {
                Want::Nothing => read_file(&self.program_file()),
                Want::Names | Want::Program => None,
            };
            match stored {
                Some((spec_fns, (total, tier1_proven))) => {
                    (spec_fns, reused_stats(total, tier1_proven))
                }
                None => {
                    let recorded = recorded.or_else(|| self.pending_graph.take());
                    match self.specialize(i, want, recorded) {
                        Some(done) => done,
                        None => return Ok(EntryCheck::NeedsWholeProgram),
                    }
                }
            }
        } else {
            (0, SmtStats::default())
        };
        let mut stats = self.timings.smt_stats.clone();
        stats.merge(&program.1);
        Ok(EntryCheck::Passed(CheckReport {
            modules: self.modules.len(),
            unchanged: self.modules.iter().filter(|m| m.unchanged).count(),
            spec_fns: program.0,
            stats,
            spec_ms: t_spec.elapsed().as_secs_f64() * 1000.0,
        }))
    }

    /// Collect the full `ModuleArtifact`s for every module visited by `check_entry`, loading
    /// cached `.art` entries for unchanged modules. Returns `None` if any cached `.art` file is
    /// missing or corrupt (caller can then fall back cleanly).
    pub fn take_artifacts(&mut self) -> Option<(String, Vec<ModuleArtifact>, usize)> {
        let mut arts = Vec::with_capacity(self.modules.len());
        let mut unchanged = 0usize;
        for m in &mut self.modules {
            if m.unchanged {
                unchanged += 1;
            }
            let art = match m.artifact.take() {
                Some(art) => art,
                None => self
                    .store
                    .load_artifact(&m.pass.path, &m.pass.key, &m.pass.interface)?,
            };
            arts.push(art);
        }
        Some((self.entry_path(), arts, unchanged))
    }

    /// Specialize the entry's program from what is kept of its modules, repeating only what may
    /// differ from the last time. Records and returns the number of functions and the proofs.
    /// None if that failed for any reason: a full check then finds the error to report.
    fn specialize(
        &mut self,
        entry: usize,
        want: Want,
        recorded: Option<Background<Option<Recorded>>>,
    ) -> Option<(usize, SmtStats)> {
        let missing: Vec<(usize, [PathBuf; 2])> = self
            .modules
            .iter()
            .enumerate()
            .filter(|(_, m)| m.saved.is_none())
            .map(|(i, m)| (i, self.store.saved_files(&m.pass.path, &m.pass.key)))
            .collect();
        let loaded = in_parallel(&missing, |(_, [decls, bodies])| SavedModule::read(decls, bodies));
        for ((i, _), saved) in missing.into_iter().zip(loaded) {
            if saved.is_none() {
                let Pass { path, key, .. } = &self.modules[i].pass;
                self.store.forget(path, key);
            }
            self.modules[i].saved = saved;
        }
        if self.modules.iter().any(|m| m.saved.is_none()) {
            return None;
        }
        let builds = want == Want::Program;
        let graph_file = self.recorded_file(want);
        let settings = self.program_settings();
        let recorded = match recorded {
            Some(reading) => reading.wait(),
            None => read_file::<Recorded>(&graph_file),
        };
        let recorded = recorded.filter(|(with, _)| *with == settings);
        let recorded = recorded.map(|(_, graph)| graph).unwrap_or_default();
        let modules: Vec<&SavedModule> = self
            .modules
            .iter()
            .filter_map(|m| m.saved.as_ref())
            .collect();
        let settings_of_run = &self.spec_settings;
        let checked = match want {
            Want::Program => {
                respecialize_program(modules[entry], &modules, settings_of_run, recorded)
                    .map(|(program, checked)| (Some(program), checked))
            }
            Want::Nothing | Want::Names => {
                check_specializations(modules[entry], &modules, settings_of_run, recorded)
                    .map(|checked| (None, checked))
            }
        };
        let (program, SpecCheck { fns, stats, solver, graph }) = match checked {
            Ok(checked) if checked.1.stats.trapped == 0 && self.timings.smt_stats.trapped == 0 => {
                checked
            }
            _ => {
                for m in self
                    .modules
                    .iter()
                    .filter(|m| m.saved.as_ref().is_some_and(|s| s.text().is_none()))
                {
                    self.store.forget(&m.pass.path, &m.pass.key);
                }
                return None;
            }
        };
        let graph = std::mem::ManuallyDrop::new((settings, graph));
        self.saves.start(move || {
            write_file(&graph_file, &*graph);
            if builds {
                let dir = graph_file.parent().expect("module directory");
                prune(dir, "fns", &["fns"], KEPT_PROGRAMS);
            }
        });
        if !builds {
            self.record_program(fns.len(), &stats);
        }
        let spec_fns = fns.len();
        self.spec_fns = fns;
        self.program = program.map(|program| (program, solver));
        Some((spec_fns, stats))
    }

    /// Everything a whole-program result depends on besides the program.
    fn program_settings(&mut self) -> Hash {
        let mut w = Writer::default();
        self.settings.put(&mut w);
        self.solver().put(&mut w);
        let SpecSettings {
            pointer_size,
            checked,
            unknown_trap,
            proof_cache_dir: _,
            rlimit,
            max_specializations,
            unlimited,
            checking,
        } = self.spec_settings;
        let (eff_rlimit, eff_unknown_trap) = effective_settings(rlimit, unknown_trap);
        pointer_size.put(&mut w);
        checked.put(&mut w);
        eff_unknown_trap.put(&mut w);
        eff_rlimit.put(&mut w);
        max_specializations.put(&mut w);
        unlimited.put(&mut w);
        checking.put(&mut w);
        w.str(&std::env::var("BEDROCK_MAX_TOTAL_SPECIALIZATIONS").unwrap_or_default());
        sha256_bytes(&w.out)
    }

    /// Where the graph of the entry's last program is kept: of the last one that passed, or of
    /// the last one built with these settings.
    fn recorded_file(&mut self, want: Want) -> PathBuf {
        let settings = self.program_settings();
        let entry = self.entry.to_string_lossy();
        match want {
            Want::Program => self.store.file(&entry, &settings, "fns"),
            Want::Nothing | Want::Names => self.store.module_dir(&entry).join("graph"),
        }
    }

    /// Where whole-program results of the entry are kept for exactly this program and these
    /// settings. The entry must have passed.
    fn program_file(&mut self) -> PathBuf {
        let settings = self.program_settings();
        let entry = &self.modules[self.by_path[&*self.entry.to_string_lossy()]].pass;
        let mut w = Writer::default();
        settings.put(&mut w);
        entry.key.put(&mut w);
        let sources: BTreeMap<&str, &Hash> = self
            .modules
            .iter()
            .map(|m| (m.pass.path.as_str(), &m.source))
            .collect();
        for (path, source) in sources {
            w.str(path);
            source.put(&mut w);
        }
        self.store.file(&entry.path, &sha256_bytes(&w.out), "program")
    }

    /// Keep a successful whole-program result. `stats` is for that part alone.
    pub fn record_program(&mut self, spec_fns: usize, stats: &SmtStats) {
        if stats.trapped == 0 {
            let file = self.program_file();
            write_file(&file, &(spec_fns, (stats.total, stats.tier1_proven)));
            prune(
                file.parent().expect("module directory"),
                "program",
                &["program"],
                KEPT_PER_MODULE,
            );
        }
    }

    /// Where a build of the entry keeps what it knows of its output, given everything besides
    /// the program that this depends on. The entry must have passed.
    pub fn output_file(&mut self, settings: &str) -> PathBuf {
        let mut w = Writer::default();
        self.program_settings().put(&mut w);
        w.str(settings);
        let entry = self.entry.to_string_lossy();
        self.store.file(&entry, &sha256_bytes(&w.out), "out")
    }

    fn fail(&mut self, path: &str, error: String) -> Stop {
        self.failures.push((path.to_string(), error));
        Stop::Failed
    }

    /// Check a module after everything it imports. Returns its index in `modules`.
    fn visit(
        &mut self,
        path: &Path,
        proof_store: &mut Option<&mut ProofStore>,
    ) -> Result<usize, Stop> {
        let canon = self.loader.sources.canonical(path);
        let key = canon.to_string_lossy().to_string();
        if let Some(&known) = self.by_path.get(&key) {
            return Ok(known);
        }
        if let Some(&stop) = self.stopped.get(&key) {
            return Err(stop);
        }
        if !self.visiting.insert(key.clone()) {
            return Err(self.fail(&key, format!("cyclic module require involving {}", key)));
        }
        let checked = self.check(&canon, &key, proof_store);
        self.visiting.remove(&key);
        match checked {
            Ok(module) => {
                self.modules.push(module);
                self.by_path.insert(key, self.modules.len() - 1);
                Ok(self.modules.len() - 1)
            }
            Err(stop) => {
                self.stopped.insert(key, stop);
                Err(stop)
            }
        }
    }

    fn check(
        &mut self,
        canon: &Path,
        path: &str,
        proof_store: &mut Option<&mut ProofStore>,
    ) -> Result<Module, Stop> {
        let repo_root = self.loader.repo_root.clone();
        macro_rules! attempt {
            ($e:expr) => {
                match $e {
                    Ok(v) => v,
                    Err(e) => return Err(self.fail(path, e)),
                }
            };
        }
        let (source, was_expanded) = attempt!(self.loader.effective_source(canon));
        let Some(outline) = source.outline() else {
            attempt!(parse_file(path, &source.text));
            return Err(Stop::Unsupported);
        };
        let is_package = outline.lang.as_deref() == Some("bedrock/package");

        // Everything the check reads, except the interfaces it sees
        let mut inputs = Writer::default();
        self.settings.put(&mut inputs);
        inputs.str(path);
        source.hash().put(&mut inputs);
        was_expanded.put(&mut inputs);
        let owner = attempt!(self.loader.pkg_reg.owner_of_file(canon, &repo_root));
        owner.put(&mut inputs);
        let package = owner
            .as_ref()
            .and_then(|name| self.loader.pkg_reg.get(name));
        package
            .and_then(|pkg| pkg.export_transparency.get(canon).cloned())
            .put(&mut inputs);
        if let Some(pkg) = package {
            inputs.str(&pkg.dir.to_string_lossy());
            put_effect_policy(&pkg.effect_policy, &mut inputs);
            put_import_c_policy(&pkg.import_c_policy, &mut inputs);
            inputs.uint(pkg.grants.len() as u64);
            for g in &pkg.grants {
                inputs.str(&g.via);
                match &g.effects {
                    Some(ep) => {
                        inputs.uint(1);
                        put_effect_policy(ep, &mut inputs);
                    }
                    None => inputs.uint(0),
                }
                match &g.import_c {
                    Some(ic) => {
                        inputs.uint(1);
                        put_import_c_policy(ic, &mut inputs);
                    }
                    None => inputs.uint(0),
                }
            }
        }

        // The packages whose manifests decide what it may import
        let mut packages: BTreeSet<String> = owner.into_iter().collect();
        let mut direct: Vec<String> = Vec::new();
        let mut visible = ModuleSet::default();
        for req in attempt!(self.loader.requirements(canon, outline)) {
            match req {
                Requirement::Missing => inputs.uint(0),
                Requirement::Unsafe => {
                    attempt!(self.loader.pkg_reg.check_unsafe_allowed(canon, &repo_root));
                    inputs.uint(1);
                }
                Requirement::Module(file) => {
                    let dep = self.loader.sources.canonical(&file);
                    let access = if is_package {
                        ImportAccess::Internal
                    } else {
                        attempt!(self
                            .loader
                            .pkg_reg
                            .check_require_access(canon, &dep, &repo_root))
                    };
                    packages.extend(attempt!(self.loader.pkg_reg.owner_of_file(&dep, &repo_root)));
                    let i = self.visit(&dep, proof_store)?;
                    visible.extend(&self.modules[i].visible);
                    visible.insert(i);
                    let dep_path = &self.modules[i].pass.path;
                    if !direct.contains(dep_path) {
                        direct.push(dep_path.clone());
                    }
                    inputs.uint(2);
                    inputs.str(dep_path);
                    match access {
                        ImportAccess::Internal => inputs.uint(0),
                        ImportAccess::PackageRoot => inputs.uint(1),
                        ImportAccess::PublicEntry(items) => {
                            inputs.uint(2 + items.len() as u64);
                            for item in items {
                                inputs.str(&item.orig_name);
                                inputs.str(&item.public_name);
                                item.opaque.put(&mut inputs);
                            }
                        }
                    }
                }
            }
        }
        let mut seen: Vec<(Hash, Hash)> = visible
            .iter()
            .map(|i| &self.modules[i])
            .map(|m| (m.path_hash, m.pass.interface))
            .collect();
        seen.sort_unstable();
        for (path, interface) in &seen {
            path.put(&mut inputs);
            interface.put(&mut inputs);
        }
        let key = sha256_bytes(&inputs.out);

        let has_override = self.overridden.contains(canon)
            || visible.iter().any(|i| self.modules[i].has_override);
        let latest = if has_override { None } else { self.store.latest(path) };
        let previous = latest.as_ref().map(|p| p.interface);
        if !has_override {
            let is_latest = latest.as_ref().is_some_and(|p| p.key == key);
            let known = if is_latest { latest } else { self.store.find(path, &key) };
            if let Some(pass) = known.filter(|p| p.solver.is_none() || p.solver == self.solver()) {
                let loaded_art = if self.need_artifacts {
                    self.store.load_artifact(path, &key, &pass.interface)
                } else {
                    None
                };
                if !self.need_artifacts || loaded_art.is_some() {
                    if !is_latest {
                        self.store.make_latest(&pass);
                    }
                    self.timings.cached_modules += 1;
                    self.timings
                        .smt_stats
                        .merge(&reused_stats(pass.obligations, pass.tier1_proven));
                    return Ok(Module {
                        interface_changed: previous.is_some_and(|h| h != pass.interface),
                        pass,
                        path_hash: sha256_bytes(path.as_bytes()),
                        source: *source.hash(),
                        is_package,
                        visible,
                        unchanged: true,
                        has_override: false,
                        artifact: loaded_art,
                        saved: None,
                    });
                }
            }
        }

        if self.pending_graph.is_none()
            && matches!(self.want_for_graph, Some(Want::Nothing | Want::Names))
        {
            let file = self.recorded_file(Want::Nothing);
            self.pending_graph = Some(Background::start(move || read_file::<Recorded>(&file)));
        }
        self.declare_modules()?;
        let loads_before = self.loader.order.len();
        attempt!(self.loader.load(canon));
        let m = &self.loader.loaded[path];
        if self.loader.order.len() != loads_before + 1 || m.direct_imports != direct {
            debug_assert!(
                false,
                "{path}: imports {:?}, expected {direct:?}",
                m.direct_imports
            );
            return Err(Stop::Unsupported);
        }
        let stats_before = std::mem::take(&mut self.timings.smt_stats);
        self.decls.load_order_mattered.set(false);
        let checked = check_module_with_store(
            m,
            &self.decls,
            self.opts,
            &mut self.timings,
            proof_store.as_deref_mut(),
        );
        let load_order_mattered = self.decls.load_order_mattered.get();
        let stats = std::mem::replace(&mut self.timings.smt_stats, stats_before);
        self.timings.smt_stats.merge(&stats);
        if load_order_mattered && self.entry_passed() {
            // Checking an importer alone would load modules in a different order.
            return Err(Stop::Unsupported);
        }
        let art = attempt!(checked);
        self.timings.checked_modules += 1;
        let (used_external_effects, used_import_c) = {
            let mut env_effects: HashMap<KRef, (Option<String>, bool)> = HashMap::new();
            for (r, s) in &self.decls.effects {
                let pkg = self.decls.module_pkg(s.module).map(str::to_string);
                env_effects.insert(*r, (pkg, s.decl.is_taint));
            }
            for e in &art.effects {
                env_effects.insert(
                    KRef::qualified(&art.mod_path, &e.name),
                    (art.pkg_name.clone(), e.is_taint),
                );
            }
            let mut fn_effs: HashMap<KRef, Vec<KRef>> = HashMap::new();
            for (r, s) in &self.decls.fns {
                if !s.decl.effects.is_empty() {
                    fn_effs.insert(*r, s.decl.effects.clone());
                }
            }
            for (r, s) in &self.decls.imports_c {
                if !s.decl.effects.is_empty() {
                    fn_effs.insert(*r, s.decl.effects.clone());
                }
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
            let mut dt_effs: HashMap<KRef, Vec<KRef>> = HashMap::new();
            for (r, s) in &self.decls.dispatch_tables {
                if !s.decl.effects.is_empty() {
                    dt_effs.insert(*r, s.decl.effects.clone());
                }
            }
            for dt in &art.dispatch_tables {
                if !dt.effects.is_empty() {
                    dt_effs.insert(KRef::qualified(&art.mod_path, &dt.name), dt.effects.clone());
                }
            }
            summarize_module_capabilities(&art, &env_effects, &fn_effs, &dt_effs, &self.loader.pkg_reg)
        };
        let interface = Interface::new(&self.loader.loaded[path], &art);
        self.decls.add(&interface.decls);
        self.declared += 1;

        let interfaces = seen
            .iter()
            .map(|(path, hash)| (interface_id(path), short(hash)));
        let manifests = packages.iter().filter_map(|name| {
            let file = self.loader.pkg_reg.get(name)?.manifest_path.clone();
            let file = self.loader.sources.canonical(&file);
            let text = self.loader.sources.get(&file)?;
            Some((manifest_id(&file.to_string_lossy()), short(text.hash())))
        });
        let pass = Pass {
            compiler: COMPILER_ID.to_string(),
            path: path.to_string(),
            pkg_name: art.pkg_name.clone(),
            key,
            interface: interface.hash(),
            seen: interfaces.chain(manifests).collect(),
            obligations: stats.total,
            tier1_proven: stats.tier1_proven,
            // The checker names a solver even when it did not need one.
            solver: art
                .solver_version
                .clone()
                .filter(|_| stats.total > stats.tier1_proven),
            has_entries: !(art.exports_c.is_empty() && art.actors.is_empty() && art.tests.is_empty()),
            left_obligations: !art.deferred_obls.is_empty(),
            used_external_effects,
            used_import_c,
        };
        let saved = SavedModule::new(&art);
        let has_unproven = art.checked_obls.iter().any(|o| {
            matches!(
                o.outcome,
                ObligationOutcome::Trapped
                    | ObligationOutcome::Refuted
                    | ObligationOutcome::Unknown
            )
        });
        if !has_override && stats.trapped == 0 && !load_order_mattered && !has_unproven {
            self.store.save(&pass, &interface, &saved, &art);
        }
        Ok(Module {
            interface_changed: previous.is_some_and(|h| h != pass.interface),
            pass,
            path_hash: sha256_bytes(path.as_bytes()),
            source: *source.hash(),
            is_package,
            visible,
            unchanged: false,
            has_override,
            artifact: Some(art),
            saved: Some(saved),
        })
    }

    fn entry_passed(&self) -> bool {
        self.by_path.contains_key(&*self.entry.to_string_lossy())
    }

    fn solver(&mut self) -> Option<String> {
        self.solver
            .get_or_insert_with(|| z3_version_string().ok())
            .clone()
    }

    /// Give the loader and the checker the interfaces of all modules so far, in load order.
    fn declare_modules(&mut self) -> Result<(), Stop> {
        for m in &self.modules[self.declared..] {
            let file = self.store.file(&m.pass.path, &m.pass.key, "decls");
            let found = read_file::<Interface>(&file).filter(|i| i.hash() == m.pass.interface);
            let Some(interface) = found else {
                self.store.forget(&m.pass.path, &m.pass.key);
                return Err(Stop::Unsupported);
            };
            self.decls.add(&interface.decls);
            self.loader
                .loaded
                .insert(m.pass.path.clone(), interface.into_module());
        }
        self.declared = self.modules.len();
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Importers
    // ------------------------------------------------------------------------

    /// After the entry passed: check the modules that last passed against an interface that has
    /// since changed. With `all`, check everything in the repository that imports the entry.
    pub fn check_importers(&mut self, all: bool) -> ImporterReport {
        let mut report = ImporterReport::default();
        let mut current: HashMap<ShortHash, (usize, ShortHash)> = HashMap::new();
        for (i, m) in self.modules.iter().enumerate() {
            current.insert(interface_id(&m.path_hash), (i, short(&m.pass.interface)));
            if m.is_package {
                current.insert(manifest_id(&m.pass.path), (i, short(&m.source)));
            }
        }
        let mut changed: HashSet<usize> = (0..self.modules.len())
            .filter(|&i| self.modules[i].interface_changed)
            .collect();
        let mut known: HashSet<String> = HashSet::new();
        let mut importers: HashSet<String> = HashSet::new();
        for pass in self.store.all_latest() {
            if self.by_path.contains_key(&pass.path) {
                continue;
            }
            for (id, seen) in &pass.seen {
                if let Some((i, _)) = current.get(id).filter(|(_, now)| now != seen) {
                    changed.insert(*i);
                    importers.insert(pass.path.clone());
                }
            }
            known.insert(pass.path);
        }
        if changed.is_empty() && !all {
            return report;
        }
        let changed: Vec<String> = changed
            .into_iter()
            .map(|i| self.modules[i].pass.path.clone())
            .collect();
        let entry = self.entry.to_string_lossy().to_string();
        let users = self.modules_using(if all { vec![entry] } else { changed.clone() });
        if all {
            importers.extend(users);
        } else {
            report.unknown = users.iter().filter(|u| !known.contains(*u)).count();
        }
        report.changed = changed;
        report.changed.sort();
        let mut importers: Vec<PathBuf> = importers.into_iter().map(PathBuf::from).collect();
        importers.sort();

        // One Racket run for all of them, unless one fails to expand.
        let none = HashMap::new();
        let expanded = self.loader.expand_reachable(&importers, &none).is_ok();
        self.failures.clear();
        for file in &importers {
            let path = file.to_string_lossy();
            if !expanded {
                if let Err(e) = self
                    .loader
                    .expand_reachable(std::slice::from_ref(file), &none)
                {
                    self.stopped.insert(path.to_string(), Stop::Failed);
                    self.fail(&path, e);
                    continue;
                }
            }
            let mut no_store = None;
            match self.visit(file, &mut no_store) {
                Ok(_) => report.passed += 1,
                Err(Stop::Failed) => {}
                Err(Stop::Unsupported) => match check_program_uncached(file, self.opts, None) {
                    Ok(_) => report.passed += 1,
                    Err(e) => drop(self.fail(&path, e)),
                },
            }
        }
        report.failures = std::mem::take(&mut self.failures);
        report.blocked = importers
            .len()
            .saturating_sub(report.passed + report.failures.len());
        report
    }

    /// Bedrock modules in the repository that import one of `targets`, directly or not, and
    /// are not part of this run. Goes by their sources, so it misses imports that only macro
    /// expansion adds.
    fn modules_using(&mut self, targets: Vec<String>) -> HashSet<String> {
        let mut files = Vec::new();
        let repo_root = self.loader.repo_root.clone();
        // For a module outside any repository, the root is only where the compiler runs.
        if self.entry.starts_with(&repo_root) && repo_root.join("bedrock/main.rkt").is_file() {
            rkt_files(&repo_root, &mut files);
        }
        let mut users: HashMap<PathBuf, Vec<PathBuf>> = HashMap::new();
        for file in files {
            let file = self.loader.sources.canonical(&file);
            let Some(source) = self.loader.sources.get(&file) else {
                continue;
            };
            let is_bedrock = |lang: &String| resolve_collection_path(lang, &repo_root).is_some();
            let Some(outline) = source
                .outline()
                .filter(|_| source.lang.as_ref().is_some_and(is_bedrock))
            else {
                continue;
            };
            for req in self.loader.requirements(&file, outline).unwrap_or_default() {
                if let Requirement::Module(dep) = req {
                    let dep = self.loader.sources.canonical(&dep);
                    users.entry(dep).or_default().push(file.clone());
                }
            }
        }
        let mut found: HashSet<PathBuf> = HashSet::new();
        let mut work: Vec<PathBuf> = targets.into_iter().map(PathBuf::from).collect();
        while let Some(file) = work.pop() {
            for user in users.get(&file).into_iter().flatten() {
                if found.insert(user.clone()) {
                    work.push(user.clone());
                }
            }
        }
        found
            .into_iter()
            .map(|f| f.to_string_lossy().to_string())
            .filter(|f| !self.by_path.contains_key(f))
            .collect()
    }
}

/// Counts obligations of a reused result as found in the cache, where the check would have
/// found their proofs.
fn reused_stats(total: usize, tier1_proven: usize) -> SmtStats {
    SmtStats {
        total,
        tier1_proven,
        tier2_cache_hits: total - tier1_proven,
        ..Default::default()
    }
}

fn rkt_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() && !name.starts_with('.') && name != "target" && name != "compiled" {
            rkt_files(&entry.path(), out);
        } else if kind.is_file() && name.ends_with(".rkt") {
            out.push(entry.path());
        }
    }
}

/// Keep at most `KEPT_PROGRAMS` `.out` files alongside `file`, after writing `file`.
pub fn prune_output_files(file: &Path) {
    if let Some(dir) = file.parent() {
        prune(dir, "out", &["out"], KEPT_PROGRAMS);
    }
}

/// Check `entry` and all transitive dependencies, reusing full checked `ModuleArtifact`s from
/// the check cache whenever a module's source, settings, package policy, and visible
/// dependency interfaces have not changed.
///
/// Returns `Ok(None)` when caching is disabled or when this run cannot safely use the
/// incremental path (caller should fall back to `check_program_uncached`).
pub fn check_program_cached(
    entry: &Path,
    overrides: &HashMap<PathBuf, String>,
    opts: &CheckOptions,
    mut proof_store: Option<&mut ProofStore>,
) -> Result<Option<(String, Vec<ModuleArtifact>, CheckTimings)>, String> {
    let Some(mut session) = CheckSession::new(
        entry,
        opts,
        SpecSettings {
            pointer_size: 8,
            checked: false,
            unknown_trap: false,
            proof_cache_dir: None,
            rlimit: opts.rlimit,
            max_specializations: None,
            unlimited: false,
            checking: false,
        },
    ) else {
        return Ok(None);
    };
    session.need_artifacts = true;
    for p in overrides.keys() {
        let c = session.loader.sources.canonical(p);
        session.overridden.insert(c);
    }

    let t0 = Instant::now();
    let entry_canon = session.entry.clone();
    session
        .loader
        .expand_reachable(std::slice::from_ref(&entry_canon), overrides)?;
    match session.visit(&entry_canon, &mut proof_store) {
        Ok(_) => {}
        Err(Stop::Failed) => return Err(session.failures.swap_remove(0).1),
        Err(Stop::Unsupported) => return Ok(None),
    }
    let repo_root = session.loader.repo_root.clone();
    session
        .loader
        .pkg_reg
        .validate_loaded_graph(&repo_root, false)?;
    let t = &mut session.timings;
    let checking = t.elaborate_ms + t.ownership_ms + t.effects_ms + t.obligations_ms + t.smt_ms;
    t.parse_ms = (t0.elapsed().as_secs_f64() * 1000.0 - checking).max(0.0);

    let entry_mod_path = entry_canon.to_string_lossy().to_string();
    let mut arts = Vec::with_capacity(session.modules.len());
    for m in session.modules {
        let Some(art) = m.artifact else {
            return Ok(None);
        };
        arts.push(art);
    }
    verify_program_grants(&arts, &session.loader.pkg_reg)?;
    Ok(Some((entry_mod_path, arts, session.timings)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::check_program;

    #[test]
    fn test_module_artifact_cache_timings_and_body_edit_reuse() {
        let dir = std::env::temp_dir().join(format!(
            "bedrock-modart-unit-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();
        let bedrock = Path::new(env!("CARGO_MANIFEST_DIR")).join("../bedrock");
        std::os::unix::fs::symlink(bedrock, dir.join("bedrock")).unwrap();

        let base_p = dir.join("base.rkt");
        let mid_p = dir.join("mid.rkt");
        let top_p = dir.join("top.rkt");
        std::fs::write(
            &base_p,
            "#lang bedrock\n(provide inc)\n(define-fn (inc [x : u64]) -> u64 (+ x 1))\n",
        )
        .unwrap();
        std::fs::write(
            &mid_p,
            "#lang bedrock\n(require \"base.rkt\")\n(provide inc2)\n(define-fn (inc2 [x : u64]) -> u64 (inc (inc x)))\n",
        )
        .unwrap();
        std::fs::write(
            &top_p,
            "#lang bedrock\n(require \"mid.rkt\")\n(export-c (run [x : u64]) -> u64 (inc2 x))\n",
        )
        .unwrap();

        let cache_dir = dir.join(".bedrock-proof-cache");
        let opts = CheckOptions {
            proof_cache_dir: Some(cache_dir.clone()),
            use_expand_cache: true,
            checked_mode: false,
            rlimit: 5_000_000,
        };

        // 1. Cold run checks all 3 modules.
        let (_, arts1, t1) = check_program(&top_p, &opts).unwrap();
        assert_eq!(arts1.len(), 3);
        assert_eq!((t1.checked_modules, t1.cached_modules), (3, 0));

        // 2. Warm run hits cache on all 3 modules.
        let (_, arts2, t2) = check_program(&top_p, &opts).unwrap();
        assert_eq!(arts2.len(), 3);
        assert_eq!((t2.checked_modules, t2.cached_modules), (0, 3));

        // 3. Body-only edit in base.rkt preserves its interface hash -> mid & top stay cached!
        std::fs::write(
            &base_p,
            "#lang bedrock\n(provide inc)\n(define-fn (inc [x : u64]) -> u64 (+ x 10))\n",
        )
        .unwrap();
        let (_, arts3, t3) = check_program(&top_p, &opts).unwrap();
        assert_eq!(arts3.len(), 3);
        assert_eq!((t3.checked_modules, t3.cached_modules), (1, 2));

        // 4. Interface edit in base.rkt invalidates dependents.
        std::fs::write(
            &base_p,
            "#lang bedrock\n(provide inc)\n(define-fn (inc [x : u64]) -> u64 #:ensures (>= result 0) (+ x 10))\n",
        )
        .unwrap();
        let (_, arts4, t4) = check_program(&top_p, &opts).unwrap();
        assert_eq!(arts4.len(), 3);
        assert_eq!((t4.checked_modules, t4.cached_modules), (3, 0));

        // 5. Corrupting all `.art` files cleanly recovers and re-populates them.
        for entry in std::fs::read_dir(cache_dir.join("check")).unwrap() {
            for file in std::fs::read_dir(entry.unwrap().path()).unwrap() {
                let p = file.unwrap().path();
                if p.extension().is_some_and(|e| e == "art") {
                    std::fs::write(&p, b"corrupt-art-bytes").unwrap();
                }
            }
        }
        let (_, arts5, t5) = check_program(&top_p, &opts).unwrap();
        assert_eq!(arts5.len(), 3);
        assert_eq!((t5.checked_modules, t5.cached_modules), (3, 0));
        let (_, _, t6) = check_program(&top_p, &opts).unwrap();
        assert_eq!((t6.checked_modules, t6.cached_modules), (0, 3));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
