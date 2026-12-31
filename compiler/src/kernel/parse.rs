//! Native `#lang bedrock` surface parser and multi-module loader.
//!
//! Handles all `#lang bedrock` declarations, types, index predicates, expressions,
//! ergonomic forms (`with-view`, `define-view`, `var`/`set!`/`while`/`return`,
//! `cond`/`when`/`unless`/`ignore`/`min`/`max`/`clamp`), unsafe gating, and
//! recursive `require` module loading.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::expand::{
    expand_batch_via_racket_cached, expand_via_racket_cached, find_repo_root,
    needs_racket_expansion, raw_source_needs_racket, resolve_collection_path, SourceFile,
    SourceIndex,
};
use crate::kernel::ast::*;
use crate::kernel::name::Name;
use crate::macros::{
    is_kernel_keyword, is_native_syntax_def, parse_macro_def, parse_syntax_rules,
    populate_macro_def_macros, populate_macro_def_refs, DefRef, MacroDef, MacroExpander,
    MAX_EXPANSION_DEPTH,
};
use crate::package::{
    EffectPolicy, ExportFrom, ExportItem, ImportAccess, PackageDef, PackageRegistry,
};
use crate::sexpr::{parse_file, Loc, ParsedFile, SExpr, SExprKind};

#[derive(Clone, Debug)]
pub struct ParsedModule {
    pub mod_path: String,
    pub pkg_name: Option<String>,
    pub effect_policy: Option<EffectPolicy>,
    pub opaque_types: HashSet<String>,
    pub public_effects: HashSet<String>,
    pub raw_provides: HashSet<String>,
    pub source_text: String,
    pub was_expanded: bool,
    pub direct_imports: Vec<String>,
    pub provides: Vec<String>,
    pub provide_all: bool,
    pub has_unsafe_import: bool,
    pub reexports: ImportedSymbols,
    pub structs: Vec<DStruct>,
    pub unions: Vec<DUnion>,
    pub effects: Vec<DEffect>,
    pub consts: Vec<DConst>,
    pub globals: Vec<DGlobal>,
    pub dispatch_tables: Vec<DDispatchTable>,
    pub fns: Vec<DFn>,
    pub exports_c: Vec<DExportC>,
    pub imports_c: Vec<DImportC>,
    pub actors: Vec<DActor>,
    pub tests: Vec<DTest>,
}

impl ParsedModule {
    #[allow(dead_code)]
    pub fn exported_macros(&self) -> &HashMap<String, MacroDef> {
        &self.reexports.macros
    }
}

const UNSAFE_FORMS: &[&str] = &[
    "unsafe",
    "null-ptr",
    "ptr-null?",
    "ptr-add",
    "ptr-read",
    "ptr-atomic-load",
    "ptr-write!",
    "ptr-cast",
    "ptr-to-int",
    "int-to-ptr",
    "slice-from-raw-parts",
    "slice-as-ptr",
    "ref-as-ptr",
    "mut-as-ptr",
    "mut-from-ref",
    "ptr-alloc",
    "ptr-try-alloc",
    "ptr-alloc-uninit",
    "ptr-copy!",
    "ptr-realloc!",
    "ptr-free!",
    "ptr-drop!",
    "maybe-uninit-deref",
    "maybe-uninit-take!",
    "maybe-uninit-drop-in-place!",
    "cfn-call",
    "closure-pack-cfn",
];

const TYPED_PRIMS: &[&str] = &[
    "zext",
    "sext",
    "trunc",
    "load-le",
    "load-be",
    "store-le!",
    "store-be!",
    "null-ptr",
    "ptr-cast",
    "int-to-ptr",
    "ptr-alloc",
    "ptr-try-alloc",
    "ptr-alloc-uninit",
    "simd-splat",
    "simd-make",
    "simd-load",
    "simd-bitcast",
    "maybe-uninit-uninit",
];

const ATOMIC_ORDER_OPS: &[&str] = &[
    "atomic-load",
    "atomic-store!",
    "atomic-fetch-add!",
    "atomic-fetch-sub!",
    "atomic-fetch-or!",
    "atomic-fetch-and!",
    "atomic-fetch-xor!",
    "atomic-swap!",
    "atomic-cas!",
    "atomic-ptr-load",
    "atomic-ptr-store!",
    "atomic-ptr-cas!",
    "atomic-ptr-swap!",
    "atomic-shared-swap!",
    "actor-clone",
    "actor-self",
    "actor-stop!",
    "actor-is-stopped?",
    "actor-drain!",
    "actor-set-workers!",
];

const SAFE_PRIMS: &[&str] = &[
    "+",
    "-",
    "*",
    "+!",
    "-!",
    "*!",
    "/",
    "rem",
    "neg",
    "min",
    "max",
    "clamp",
    "bitand",
    "bitor",
    "bitxor",
    "bitnot",
    "shl",
    "shr",
    "ctz",
    "clz",
    "popcnt",
    "bswap",
    "rotl",
    "rotr",
    "mul-hi",
    "crc32-ieee",
    "clmul32",
    "clmul64",
    "likely",
    "unlikely",
    "prefetch",
    "prefetch-write",
    "cpu-has?",
    "slice-copy!",
    "slice-move!",
    "slice-fill!",
    "slice-equal?",
    "slice-compare",
    "simd-splat",
    "simd-make",
    "simd-extract",
    "simd-insert",
    "simd-shuffle",
    "simd-load",
    "simd-store!",
    "simd-bitcast",
    "simd-add",
    "simd-sub",
    "simd-mul",
    "simd-div",
    "simd-neg",
    "simd-min",
    "simd-max",
    "simd-add-sat",
    "simd-sub-sat",
    "simd-and",
    "simd-or",
    "simd-xor",
    "simd-not",
    "simd-shl",
    "simd-shr",
    "simd-eq",
    "simd-ne",
    "simd-lt",
    "simd-le",
    "simd-gt",
    "simd-ge",
    "simd-select",
    "simd-movemask",
    "simd-any",
    "simd-all",
    "simd-mask-count",
    "simd-reduce-add",
    "=",
    "!=",
    "<",
    "<=",
    ">",
    ">=",
    "and",
    "or",
    "not",
    "f+",
    "f-",
    "f*",
    "f/",
    "fneg",
    "f=",
    "f!=",
    "f<",
    "f<=",
    "f>",
    "f>=",
    "f-nan?",
    "i64->f64",
    "u64->f64",
    "f64->i64",
    "f64->u64",
    "f64->bits",
    "bits->f64",
    "zext",
    "sext",
    "trunc",
    "load-le",
    "load-be",
    "store-le!",
    "store-be!",
    "deref",
    "mut-set!",
    "swap!",
    "box-new",
    "box-unbox",
    "box-deref",
    "maybe-uninit-uninit",
    "maybe-uninit-new",
    "maybe-uninit-write!",
    "maybe-uninit-take!",
    "maybe-uninit-drop-in-place!",
    "cfn-null",
    "cfn-null?",
    "share",
    "shared-clone",
    "shared-ref-count",
    "shared-deref",
    "retain",
    "epoch-load",
    "epoch-retire",
    "arena-alloc",
    "arena-alloc-slice",
    "in-deref",
    "atomic-u64-new",
    "atomic-load",
    "atomic-store!",
    "atomic-fetch-add!",
    "atomic-fetch-sub!",
    "atomic-fetch-or!",
    "atomic-fetch-and!",
    "atomic-fetch-xor!",
    "atomic-swap!",
    "atomic-cas!",
    "atomic-ptr-new",
    "atomic-ptr-load",
    "atomic-ptr-store!",
    "atomic-ptr-cas!",
    "atomic-ptr-swap!",
    "atomic-shared-swap!",
    "actor-clone",
    "actor-self",
    "actor-stop!",
    "actor-is-stopped?",
    "actor-drain!",
    "actor-set-workers!",
];

const BUILTIN_VIEWS: &[&str] = &[
    "field",
    "slice-at",
    "sub-slice",
    "split-at",
    "array-slice",
    "box-deref",
    "shared-deref",
    "in-deref",
    "maybe-uninit-deref",
    "static-ref",
    "slice-lit",
];

// CPU feature helpers imported from ast::*

/// Loads `entry_path` and all transitive Bedrock dependencies in topological order
/// (dependencies before dependents!).
#[allow(dead_code)]
pub fn load_program_modules(entry_path: &Path) -> Result<(String, Vec<ParsedModule>), String> {
    load_program_modules_with_opts(entry_path, true)
}

/// Loads `entry_path` and all transitive Bedrock dependencies, batching any uncached
/// Racket macro/DSL pre-pass files into a single Racket invocation.
pub fn load_program_modules_with_opts(
    entry_path: &Path,
    use_cache: bool,
) -> Result<(String, Vec<ParsedModule>), String> {
    load_program_modules_with_root_override(entry_path, None, use_cache)
}

/// Load a `#lang bedrock` program graph, optionally substituting `expanded_root_src`
/// (already macro-expanded `#lang bedrock` text, e.g. piped from `bedrock/expander.rkt`)
/// for the root module so we never re-spawn Racket for the root module.
pub fn load_program_modules_with_root_override(
    entry_path: &Path,
    expanded_root_src: Option<String>,
    use_cache: bool,
) -> Result<(String, Vec<ParsedModule>), String> {
    let mut overrides = HashMap::new();
    if let Some(src) = expanded_root_src {
        let canon = std::fs::canonicalize(entry_path).unwrap_or_else(|_| entry_path.to_path_buf());
        overrides.insert(canon, src);
    }
    load_program_modules_with_overrides(entry_path, &overrides, use_cache)
}

/// Load a `#lang bedrock` program graph with arbitrary in-memory module source overrides
/// (canonicalized PathBuf -> `#lang bedrock` source text). Used by `codedb` to typecheck
/// and Z3-verify branched codebases directly out of `sqlite-mvcc` without touching disk!
pub fn load_program_modules_with_overrides(
    entry_path: &Path,
    overrides: &HashMap<PathBuf, String>,
    use_cache: bool,
) -> Result<(String, Vec<ParsedModule>), String> {
    let (root_key, ordered_mods, _pkg_reg) =
        load_program_modules_with_overrides_and_pkgs(entry_path, overrides, use_cache)?;
    Ok((root_key, ordered_mods))
}

/// Like `load_program_modules_with_overrides`, also returning the loaded `PackageRegistry`
/// so whole-program post-checks (such as transitive `(grant ...)` verification) can inspect
/// package manifests.
pub fn load_program_modules_with_overrides_and_pkgs(
    entry_path: &Path,
    overrides: &HashMap<PathBuf, String>,
    use_cache: bool,
) -> Result<(String, Vec<ParsedModule>, PackageRegistry), String> {
    let mut loader = ModuleLoader::new(find_repo_root(entry_path), use_cache);
    let canon = loader.sources.canonical(entry_path);
    loader.expand_reachable(std::slice::from_ref(&canon), overrides)?;
    let root_key = loader.load(&canon)?;

    // Validate package-level acyclicity, `cone-excludes`, and manifest `(grant ...)` bounds.
    loader.pkg_reg.validate_loaded_graph(&loader.repo_root, false)?;

    let mut loaded = loader.loaded;
    let ordered_mods = loader
        .order
        .into_iter()
        .map(|k| loaded.remove(&k).unwrap())
        .collect();
    Ok((root_key, ordered_mods, loader.pkg_reg))
}

/// Loads modules and everything they import, dependencies first.
pub struct ModuleLoader {
    pub repo_root: PathBuf,
    use_cache: bool,
    pub pkg_reg: PackageRegistry,
    pub sources: SourceIndex,
    /// Text to load in place of a file's own, and whether macro expansion produced it.
    expanded: HashMap<PathBuf, (Rc<SourceFile>, bool)>,
    pub loaded: HashMap<String, ParsedModule>,
    pub order: Vec<String>,
    visiting: HashSet<String>,
    /// Structs and unions that each loaded module exports.
    exported_types: HashMap<String, (HashMap<String, KRef>, HashMap<String, KRef>)>,
}

impl ModuleLoader {
    pub fn new(repo_root: PathBuf, use_cache: bool) -> Self {
        Self {
            repo_root,
            use_cache,
            pkg_reg: PackageRegistry::new(),
            sources: SourceIndex::default(),
            expanded: HashMap::new(),
            loaded: HashMap::new(),
            order: Vec::new(),
            visiting: HashSet::new(),
            exported_types: HashMap::new(),
        }
    }

    /// Find all files reachable from `entries` that need Racket expansion and expand them in ONE
    /// Racket VM startup instead of N sequential subprocesses. Also checks raw cross-package
    /// require boundaries (including macro helpers stripped during expansion).
    pub fn expand_reachable(
        &mut self,
        entries: &[PathBuf],
        overrides: &HashMap<PathBuf, String>,
    ) -> Result<(), String> {
        let overrides: HashMap<PathBuf, &String> = overrides
            .iter()
            .map(|(p, src)| (self.sources.canonical(p), src))
            .collect();
        let mut to_expand = self.files_needing_racket(entries, &overrides)?;
        to_expand.retain(|p| !self.expanded.contains_key(p));
        if !to_expand.is_empty() {
            let expanded = expand_batch_via_racket_cached(
                &to_expand,
                &self.repo_root,
                self.use_cache,
                &mut self.sources,
            )?;
            for (canon, text) in expanded {
                let source = Rc::new(SourceFile::from_text(&canon, text));
                self.expanded.insert(canon, (source, true));
            }
        }
        for (p, src) in overrides {
            let source = Rc::new(SourceFile::from_text(&p, src.clone()));
            self.expanded.insert(p, (source, false));
        }
        Ok(())
    }

    fn files_needing_racket(
        &mut self,
        entries: &[PathBuf],
        overrides: &HashMap<PathBuf, &String>,
    ) -> Result<Vec<PathBuf>, String> {
        let mut visited: HashSet<PathBuf> = HashSet::new();
        let mut queue: Vec<PathBuf> = entries.to_vec();
        let mut need_racket: Vec<PathBuf> = Vec::new();

        while !queue.is_empty() {
            let batch = std::mem::take(&mut queue);
            let mut to_visit: Vec<PathBuf> = Vec::with_capacity(batch.len());
            let mut to_preload: Vec<PathBuf> = Vec::new();
            for p in batch {
                let canon = self.sources.canonical(&p);
                if visited.insert(canon.clone()) {
                    if !overrides.contains_key(&canon) && !self.sources.has(&canon) {
                        to_preload.push(canon.clone());
                    }
                    to_visit.push(canon);
                }
            }
            if to_preload.len() >= 2 {
                self.sources.preload_parallel(&to_preload);
            }
            for canon in to_visit {
                let overridden = overrides.get(&canon);
                let file = match overridden {
                    Some(src) => Rc::new(SourceFile::from_text(&canon, src.to_string())),
                    None => match self.sources.get(&canon).filter(|f| f.is_utf8) {
                        Some(f) => f,
                        None => continue,
                    },
                };
                if file.lang.as_deref() == Some("bedrock/package") {
                    let pkg_name = self.pkg_reg.load_manifest(&canon)?;
                    if let Some(pkg) = self.pkg_reg.get(&pkg_name) {
                        let exports = pkg.exports.iter().map(|ef| pkg.dir.join(&ef.rel_path));
                        queue.extend(exports.filter(|p| p.is_file()));
                    }
                    continue;
                }
                let mut needs_racket = raw_source_needs_racket(&file.text);
                if let Some(outline) = file.outline() {
                    needs_racket = needs_racket
                        || needs_racket_expansion(outline, &canon, &self.repo_root, &mut self.sources);
                    for f in &outline.forms {
                        let Some(xs) = f.as_list() else { continue };
                        let Some("require") = xs.first().and_then(|x| x.as_sym()) else {
                            continue;
                        };
                        let mut reqs = Vec::new();
                        for spec in &xs[1..] {
                            collect_requirements(spec, &canon, &self.repo_root, &mut reqs);
                        }
                        for req in reqs {
                            let Requirement::Module(dep) = req else { continue };
                            // Enforce cross-package boundaries on raw requires too (catches private
                            // Racket macro helpers before expansion strips their `require`).
                            self.pkg_reg.check_require_access(&canon, &dep, &self.repo_root)?;
                            queue.push(dep);
                        }
                    }
                } else {
                    needs_racket = needs_racket || mentions_syntax(&file.text);
                }
                if needs_racket && overridden.is_none() {
                    need_racket.push(canon);
                }
            }
        }
        Ok(need_racket)
    }

    /// The text to check for a module, and whether macro expansion produced it.
    pub fn effective_source(&mut self, canon: &Path) -> Result<(Rc<SourceFile>, bool), String> {
        if let Some((source, was_expanded)) = self.expanded.get(canon) {
            return Ok((Rc::clone(source), *was_expanded));
        }
        let Some(file) = self.sources.get(canon).filter(|f| f.is_utf8) else {
            let e = std::fs::read_to_string(canon).err().map(|e| e.to_string());
            return Err(format!("failed to read {}: {}", canon.display(), e.unwrap_or_default()));
        };
        let needs_racket = raw_source_needs_racket(&file.text)
            || match file.outline() {
                Some(outline) => needs_racket_expansion(outline, canon, &self.repo_root, &mut self.sources),
                None => mentions_syntax(&file.text),
            };
        if !needs_racket {
            return Ok((file, false));
        }
        let text = expand_via_racket_cached(canon, &self.repo_root, self.use_cache, &mut self.sources)?;
        let source = Rc::new(SourceFile::from_text(canon, text));
        self.expanded.insert(canon.to_path_buf(), (Rc::clone(&source), true));
        Ok((source, true))
    }

    /// The modules that `load` would visit for this one, in order.
    pub fn requirements(&mut self, canon: &Path, outline: &ParsedFile) -> Result<Vec<Requirement>, String> {
        let mut out = Vec::new();
        if outline.lang.as_deref() == Some("bedrock/package") {
            let name = self.pkg_reg.load_manifest(canon)?;
            let pkg = self.pkg_reg.get(&name).expect("manifest was just loaded");
            let files: Result<Vec<PathBuf>, String> =
                pkg.exports.iter().map(|ef| exported_file(pkg, ef)).collect();
            for file in files? {
                if !self.is_racket_module(&file) {
                    out.push(Requirement::Module(file));
                }
            }
            return Ok(out);
        }
        fn visit(forms: &[SExpr], canon: &Path, repo_root: &Path, out: &mut Vec<Requirement>) {
            for xs in forms.iter().filter_map(SExpr::as_list) {
                match xs.first().and_then(SExpr::as_sym) {
                    Some("begin") => visit(&xs[1..], canon, repo_root, out),
                    Some("require") => {
                        for spec in &xs[1..] {
                            collect_requirements(spec, canon, repo_root, out);
                        }
                    }
                    _ => {}
                }
            }
        }
        visit(&outline.forms, canon, &self.repo_root, &mut out);
        Ok(out)
    }

    /// True for a module that only macro expansion uses.
    pub fn is_racket_module(&mut self, path: &Path) -> bool {
        let canon = self.sources.canonical(path);
        let file = self.sources.get(&canon);
        let lang = file.as_ref().and_then(|f| f.lang.as_deref()).unwrap_or("");
        lang == "racket" || lang.starts_with("racket/")
    }

    /// Load a module after everything it imports, unless it is loaded already. Returns its key.
    pub fn load(&mut self, path: &Path) -> Result<String, String> {
        let canon = self.sources.canonical(path);
        let key = canon.to_string_lossy().to_string();
        if self.loaded.contains_key(&key) {
            return Ok(key);
        }
        if !self.visiting.insert(key.clone()) {
            return Err(format!("cyclic module require involving {}", key));
        }

        let (source, was_expanded) = self.effective_source(&canon)?;
        let parsed = parse_file(&key, &source.text)?;

        // `#lang bedrock/package`: load all exported source modules and synthesize a re-export facade!
        if parsed.lang.as_deref() == Some("bedrock/package") {
            let pkg_name = self.pkg_reg.load_manifest(&canon)?;
            let pkg = self.pkg_reg.get(&pkg_name).unwrap().clone();
            let mut direct_imports = Vec::new();
            let mut reexports = ImportedSymbols::new();
            let mut provides_set = HashSet::new();

            for ef in &pkg.exports {
                let src_path = exported_file(&pkg, ef)?;
                // Skip pure Racket macro modules (expanded away at phase 1)
                if self.is_racket_module(&src_path) {
                    continue;
                }
                let dep_key = self.load(&src_path)?;
                if !direct_imports.contains(&dep_key) {
                    direct_imports.push(dep_key.clone());
                }
                if let Some(dep_mod) = self.loaded.get(&dep_key) {
                    let filtered = filter_by_export_items(&pkg.name, &ef.rel_path, dep_mod, &ef.items)?;
                    for k in filtered.structs.keys() {
                        provides_set.insert(k.clone());
                    }
                    for k in filtered.unions.keys() {
                        provides_set.insert(k.clone());
                    }
                    for k in filtered.variants.keys() {
                        provides_set.insert(k.clone());
                    }
                    for k in filtered.effects.keys() {
                        provides_set.insert(k.clone());
                    }
                    for k in filtered.consts.keys() {
                        provides_set.insert(k.clone());
                    }
                    for k in filtered.globals.keys() {
                        provides_set.insert(k.clone());
                    }
                    for k in filtered.dispatch_tables.keys() {
                        provides_set.insert(k.clone());
                    }
                    for k in filtered.fns.keys() {
                        provides_set.insert(k.clone());
                    }
                    for k in filtered.actors.keys() {
                        provides_set.insert(k.clone());
                    }
                    for k in filtered.macros.keys() {
                        provides_set.insert(k.clone());
                    }
                    reexports.merge(&filtered);
                }
            }
            let mut provides: Vec<String> = provides_set.into_iter().collect();
            provides.sort();
            let pm = ParsedModule {
                mod_path: key.clone(),
                pkg_name: Some(pkg.name),
                effect_policy: Some(pkg.effect_policy),
                opaque_types: HashSet::new(),
                public_effects: HashSet::new(),
                raw_provides: HashSet::new(),
                source_text: source.text.clone(),
                was_expanded: false,
                direct_imports,
                provides,
                provide_all: false,
                has_unsafe_import: false,
                reexports,
                structs: Vec::new(),
                unions: Vec::new(),
                effects: Vec::new(),
                consts: Vec::new(),
                globals: Vec::new(),
                dispatch_tables: Vec::new(),
                fns: Vec::new(),
                exports_c: Vec::new(),
                imports_c: Vec::new(),
                actors: Vec::new(),
                tests: Vec::new(),
            };
            self.visiting.remove(&key);
            self.loaded.insert(key.clone(), pm);
            self.order.push(key.clone());
            return Ok(key);
        }

        // Flatten top-level `(begin ...)` forms
        let mut flat_forms = Vec::new();
        fn flatten_top(f: SExpr, out: &mut Vec<SExpr>) {
            if let SExprKind::List(ref xs) = f.kind {
                if xs.first().and_then(|x| x.as_sym()) == Some("begin") {
                    if let SExprKind::List(mut items) = f.kind {
                        for sub in items.drain(1..) {
                            flatten_top(sub, out);
                        }
                    }
                    return;
                }
            }
            out.push(f);
        }
        for f in parsed.forms {
            flatten_top(f, &mut flat_forms);
        }

        // Collect requires and provides, and recursively load required bedrock modules
        let mut direct_imports = Vec::new();
        let mut has_unsafe = false;
        let mut has_bytes_sugar = false;
        let mut provide_specs = Vec::new();
        let mut imp_syms = ImportedSymbols::new();
        let mut imp_by_mod: HashMap<String, ImportedSymbols> = HashMap::new();
        let mut decl_forms = Vec::new();

        for f in flat_forms {
            let Some(xs) = f.as_list() else { continue };
            let Some(head) = xs.first().and_then(|x| x.as_sym()) else {
                continue;
            };
            match head {
                "require" => {
                    for spec in &xs[1..] {
                        if spec_imports_bytes_sugar(spec) {
                            has_bytes_sugar = true;
                        }
                        let req_map = self.load_req_spec(spec, &canon, &mut direct_imports, &mut has_unsafe)?;
                        for (dep_key, syms) in req_map {
                            imp_syms.merge(&syms);
                            imp_by_mod.entry(dep_key).or_default().merge(&syms);
                        }
                    }
                }
                "provide" => {
                    for ps in &xs[1..] {
                        provide_specs.push(ps.clone());
                    }
                }
                "module+" | "module*" | "module" => {
                    // Skip Racket test submodules (e.g. `module+ test`) during native compilation
                }
                _ => decl_forms.push(f),
            }
        }

        // Collect transitively provided structs/unions from all reachable dependencies
        // as a fallback so callers can spell types mentioned in imported function signatures
        // (matching legacy Bedrock's check-env behavior; local & direct imports always win).
        let mut trans_types = ImportedSymbols::new();
        {
            let mut seen_deps: HashSet<String> = HashSet::new();
            let mut work: Vec<String> = direct_imports.clone();
            while let Some(dk) = work.pop() {
                if !seen_deps.insert(dk.clone()) {
                    continue;
                }
                let Some(m) = self.loaded.get(&dk) else { continue };
                let types = self.exported_types.entry(dk).or_insert_with(|| {
                    let syms = ImportedSymbols::from_module(m);
                    (syms.structs, syms.unions)
                });
                for (k, v) in &types.0 {
                    if !trans_types.structs.contains_key(k) {
                        trans_types.structs.insert(k.clone(), *v);
                    }
                }
                for (k, v) in &types.1 {
                    if !trans_types.unions.contains_key(k) {
                        trans_types.unions.insert(k.clone(), *v);
                    }
                }
                work.extend(m.direct_imports.iter().filter(|d| !seen_deps.contains(*d)).cloned());
            }
        }

        if has_unsafe {
            self.pkg_reg.check_unsafe_allowed(&canon, &self.repo_root)?;
        }
        let owner_pkg_name = self.pkg_reg.owner_of_file(&canon, &self.repo_root)?;

        let is_actor_lang = parsed.lang.as_deref() == Some("actor");
        let mut pm = parse_module_decls(
            &key,
            &canon,
            &self.repo_root,
            direct_imports,
            &provide_specs,
            has_unsafe,
            has_bytes_sugar,
            is_actor_lang,
            &imp_syms,
            &trans_types,
            &imp_by_mod,
            &decl_forms,
        )?;
        pm.pkg_name = owner_pkg_name.clone();
        for im in &pm.imports_c {
            self.pkg_reg
                .check_import_c_allowed(&canon, &im.c_name, &im.loc, &self.repo_root)?;
        }
        if let Some(ref pname) = owner_pkg_name {
            if let Some(pkg) = self.pkg_reg.get(pname) {
                pm.effect_policy = Some(pkg.effect_policy.clone());
                for s in &pm.structs {
                    if !pkg.is_type_transparent(&canon, &s.name) {
                        pm.opaque_types.insert(s.name.clone());
                    }
                }
                for u in &pm.unions {
                    if !pkg.is_type_transparent(&canon, &u.name) {
                        pm.opaque_types.insert(u.name.clone());
                    }
                }
                for e in &pm.effects {
                    if pkg.is_symbol_exported(&canon, &e.name) {
                        pm.public_effects.insert(e.name.clone());
                    }
                }
            }
        }
        pm.source_text = source.text.clone();
        pm.was_expanded = was_expanded;

        self.visiting.remove(&key);
        self.loaded.insert(key.clone(), pm);
        self.order.push(key.clone());
        Ok(key)
    }

    fn load_leaf_req(
        &mut self,
        caller_file: &Path,
        dep_path: &Path,
        direct_imports: &mut Vec<String>,
    ) -> Result<HashMap<String, ImportedSymbols>, String> {
        let mut out = HashMap::new();
        let dep_canon = self.sources.canonical(dep_path);
        if !dep_path.is_file() && !self.expanded.contains_key(&dep_canon) {
            return Ok(out);
        }
        let access = self.pkg_reg.check_require_access(caller_file, &dep_canon, &self.repo_root)?;
        let dep_key = self.load(dep_path)?;
        if !direct_imports.contains(&dep_key) {
            direct_imports.push(dep_key.clone());
        }
        if let Some(dep_mod) = self.loaded.get(&dep_key) {
            let syms = match access {
                ImportAccess::Internal | ImportAccess::PackageRoot => {
                    ImportedSymbols::from_module(dep_mod)
                }
                ImportAccess::PublicEntry(items) => {
                    let tp_name = dep_mod.pkg_name.as_deref().unwrap_or("<pkg>");
                    let rel = self.pkg_reg
                        .get(tp_name)
                        .and_then(|p| p.rel_path_of(&dep_canon))
                        .unwrap_or_else(|| dep_canon.display().to_string());
                    filter_by_export_items(tp_name, &rel, dep_mod, &items)?
                }
            };
            out.insert(dep_key, syms);
        }
        Ok(out)
    }

    fn load_req_spec(
        &mut self,
        spec: &SExpr,
        cur_file: &Path,
        direct_imports: &mut Vec<String>,
        has_unsafe: &mut bool,
    ) -> Result<HashMap<String, ImportedSymbols>, String> {
        match &spec.kind {
            SExprKind::Str(rel) => {
                if is_unsafe_str(rel) {
                    *has_unsafe = true;
                    return Ok(HashMap::new());
                }
                if is_bytes_sugar_str(rel) {
                    return Ok(HashMap::new());
                }
                let dir = cur_file.parent().unwrap_or_else(|| Path::new("."));
                let p = dir.join(rel);
                self.load_leaf_req(cur_file, &p, direct_imports)
            }
            SExprKind::Symbol(sym) => {
                if sym == "bedrock/unsafe" {
                    *has_unsafe = true;
                    return Ok(HashMap::new());
                }
                if sym == "bedrock/testing"
                    || sym == "bedrock/std/bytes-sugar"
                    || sym.starts_with("racket")
                {
                    return Ok(HashMap::new());
                }
                if let Some(p) = resolve_collection_path(sym, &self.repo_root) {
                    self.load_leaf_req(cur_file, &p, direct_imports)
                } else {
                    Ok(HashMap::new())
                }
            }
            SExprKind::List(xs) => {
                let Some(head) = xs.first().and_then(|x| x.as_sym()) else {
                    return Ok(HashMap::new());
                };
                match head {
                    "only-in" => {
                        let Some(inner) = xs.get(1) else {
                            return Ok(HashMap::new());
                        };
                        let base = self.load_req_spec(inner, cur_file, direct_imports, has_unsafe)?;
                        let mut specs = Vec::new();
                        for item in &xs[2..] {
                            if let Some(s) = item.as_sym() {
                                specs.push((s.to_string(), s.to_string()));
                            } else if let Some(pair) = item.as_list() {
                                if pair.len() == 2 {
                                    if let (Some(orig), Some(local)) =
                                        (pair[0].as_sym(), pair[1].as_sym())
                                    {
                                        specs.push((orig.to_string(), local.to_string()));
                                    }
                                }
                            }
                        }
                        let mut out = HashMap::new();
                        for (k, syms) in base {
                            out.insert(k, syms.apply_only(&specs));
                        }
                        Ok(out)
                    }
                    "except-in" => {
                        let Some(inner) = xs.get(1) else {
                            return Ok(HashMap::new());
                        };
                        let base = self.load_req_spec(inner, cur_file, direct_imports, has_unsafe)?;
                        let excluded: HashSet<String> = xs[2..]
                            .iter()
                            .filter_map(|x| x.as_sym().map(|s| s.to_string()))
                            .collect();
                        let mut out = HashMap::new();
                        for (k, syms) in base {
                            out.insert(k, syms.apply_except(&excluded));
                        }
                        Ok(out)
                    }
                    "rename-in" => {
                        let Some(inner) = xs.get(1) else {
                            return Ok(HashMap::new());
                        };
                        let base = self.load_req_spec(inner, cur_file, direct_imports, has_unsafe)?;
                        let mut pairs = Vec::new();
                        for item in &xs[2..] {
                            if let Some(pair) = item.as_list() {
                                if pair.len() == 2 {
                                    if let (Some(orig), Some(local)) =
                                        (pair[0].as_sym(), pair[1].as_sym())
                                    {
                                        pairs.push((orig.to_string(), local.to_string()));
                                    }
                                }
                            }
                        }
                        let mut out = HashMap::new();
                        for (k, syms) in base {
                            out.insert(k, syms.apply_rename(&pairs));
                        }
                        Ok(out)
                    }
                    "prefix-in" => {
                        let (Some(pfx), Some(inner)) =
                            (xs.get(1).and_then(|x| x.as_sym()), xs.get(2))
                        else {
                            return Ok(HashMap::new());
                        };
                        let base = self.load_req_spec(inner, cur_file, direct_imports, has_unsafe)?;
                        let mut out = HashMap::new();
                        for (k, syms) in base {
                            out.insert(k, syms.apply_prefix(pfx));
                        }
                        Ok(out)
                    }
                    "combine-in" => {
                        let mut acc: HashMap<String, ImportedSymbols> = HashMap::new();
                        for s in &xs[1..] {
                            let sub = self.load_req_spec(s, cur_file, direct_imports, has_unsafe)?;
                            for (k, syms) in sub {
                                acc.entry(k).or_default().merge(&syms);
                            }
                        }
                        Ok(acc)
                    }
                    "file" => {
                        if let Some(s) = xs.get(1).and_then(|x| x.as_str()) {
                            let p = PathBuf::from(s);
                            self.load_leaf_req(cur_file, &p, direct_imports)
                        } else {
                            Ok(HashMap::new())
                        }
                    }
                    "submod" => {
                        if let Some(inner) = xs.get(1) {
                            if !matches!(inner.as_str(), Some(".") | Some("..")) {
                                return self.load_req_spec(inner, cur_file, direct_imports, has_unsafe);
                            }
                        }
                        Ok(HashMap::new())
                    }
                    "for-syntax" | "for-template" | "for-label" | "for-meta" => Ok(HashMap::new()),
                    _ => Ok(HashMap::new()),
                }
            }
            _ => Ok(HashMap::new()),
        }
    }
}

fn exported_file(pkg: &PackageDef, ef: &ExportFrom) -> Result<PathBuf, String> {
    let file = pkg.dir.join(&ef.rel_path);
    if !file.is_file() {
        return Err(format!(
            "bedrock [package]: {}: exported source file `{}` not found in package `{}`",
            ef.loc, ef.rel_path, pkg.name
        ));
    }
    Ok(file)
}

fn mentions_syntax(src: &str) -> bool {
    src.contains("define-syntax") || src.contains("for-syntax")
}

#[derive(Clone, Debug, Default)]
pub struct ImportedSymbols {
    pub structs: HashMap<String, KRef>,
    pub unions: HashMap<String, KRef>,
    pub variants: HashMap<String, (KRef, String)>, // variant tag -> (union_ref, tag)
    pub effects: HashMap<String, KRef>,
    pub consts: HashMap<String, KRef>,
    pub globals: HashMap<String, KRef>,
    pub dispatch_tables: HashMap<String, KRef>,
    pub fns: HashMap<String, KRef>,
    pub actors: HashMap<String, KRef>,
    pub macros: HashMap<String, MacroDef>,
}

impl ImportedSymbols {
    fn new() -> Self {
        Self {
            structs: HashMap::new(),
            unions: HashMap::new(),
            variants: HashMap::new(),
            effects: HashMap::new(),
            consts: HashMap::new(),
            globals: HashMap::new(),
            dispatch_tables: HashMap::new(),
            fns: HashMap::new(),
            actors: HashMap::new(),
            macros: HashMap::new(),
        }
    }

    fn from_module(m: &ParsedModule) -> Self {
        let mut out = Self::new();
        out.absorb(m);
        out
    }

    fn merge(&mut self, other: &ImportedSymbols) {
        for (k, v) in &other.structs {
            self.structs.insert(k.clone(), v.clone());
        }
        for (k, v) in &other.unions {
            self.unions.insert(k.clone(), v.clone());
        }
        for (k, v) in &other.variants {
            self.variants.insert(k.clone(), v.clone());
        }
        for (k, v) in &other.effects {
            self.effects.insert(k.clone(), v.clone());
        }
        for (k, v) in &other.consts {
            self.consts.insert(k.clone(), v.clone());
        }
        for (k, v) in &other.globals {
            self.globals.insert(k.clone(), v.clone());
        }
        for (k, v) in &other.dispatch_tables {
            self.dispatch_tables.insert(k.clone(), v.clone());
        }
        for (k, v) in &other.fns {
            self.fns.insert(k.clone(), v.clone());
        }
        for (k, v) in &other.actors {
            self.actors.insert(k.clone(), v.clone());
        }
        for (k, v) in &other.macros {
            self.macros.insert(k.clone(), v.clone());
        }
    }

    fn apply_only(&self, specs: &[(String, String)]) -> ImportedSymbols {
        let mut out = ImportedSymbols::new();
        for (orig, local) in specs {
            if let Some(r) = self.structs.get(orig) {
                out.structs.insert(local.clone(), r.clone());
            }
            if let Some(r) = self.unions.get(orig) {
                out.unions.insert(local.clone(), r.clone());
            }
            if let Some(v) = self.variants.get(orig) {
                out.variants.insert(local.clone(), v.clone());
            }
            if let Some(r) = self.effects.get(orig) {
                out.effects.insert(local.clone(), r.clone());
            }
            if let Some(r) = self.consts.get(orig) {
                out.consts.insert(local.clone(), r.clone());
            }
            if let Some(r) = self.globals.get(orig) {
                out.globals.insert(local.clone(), r.clone());
            }
            if let Some(r) = self.dispatch_tables.get(orig) {
                out.dispatch_tables.insert(local.clone(), r.clone());
            }
            if let Some(r) = self.fns.get(orig) {
                out.fns.insert(local.clone(), r.clone());
            }
            if let Some(r) = self.actors.get(orig) {
                out.actors.insert(local.clone(), r.clone());
            }
            if let Some(m) = self.macros.get(orig) {
                out.macros.insert(local.clone(), m.clone());
            }
        }
        out
    }

    fn apply_except(&self, excluded: &HashSet<String>) -> ImportedSymbols {
        let mut out = self.clone();
        out.structs.retain(|k, _| !excluded.contains(k));
        out.unions.retain(|k, _| !excluded.contains(k));
        out.variants.retain(|k, _| !excluded.contains(k));
        out.effects.retain(|k, _| !excluded.contains(k));
        out.consts.retain(|k, _| !excluded.contains(k));
        out.globals.retain(|k, _| !excluded.contains(k));
        out.dispatch_tables.retain(|k, _| !excluded.contains(k));
        out.fns.retain(|k, _| !excluded.contains(k));
        out.actors.retain(|k, _| !excluded.contains(k));
        out.macros.retain(|k, _| !excluded.contains(k));
        out
    }

    fn apply_prefix(&self, prefix: &str) -> ImportedSymbols {
        let mut out = ImportedSymbols::new();
        for (k, v) in &self.structs {
            out.structs.insert(format!("{}{}", prefix, k), v.clone());
        }
        for (k, v) in &self.unions {
            out.unions.insert(format!("{}{}", prefix, k), v.clone());
        }
        for (k, v) in &self.variants {
            out.variants.insert(format!("{}{}", prefix, k), v.clone());
        }
        for (k, v) in &self.effects {
            out.effects.insert(format!("{}{}", prefix, k), v.clone());
        }
        for (k, v) in &self.consts {
            out.consts.insert(format!("{}{}", prefix, k), v.clone());
        }
        for (k, v) in &self.globals {
            out.globals.insert(format!("{}{}", prefix, k), v.clone());
        }
        for (k, v) in &self.dispatch_tables {
            out.dispatch_tables
                .insert(format!("{}{}", prefix, k), v.clone());
        }
        for (k, v) in &self.fns {
            out.fns.insert(format!("{}{}", prefix, k), v.clone());
        }
        for (k, v) in &self.actors {
            out.actors.insert(format!("{}{}", prefix, k), v.clone());
        }
        for (k, v) in &self.macros {
            out.macros.insert(format!("{}{}", prefix, k), v.clone());
        }
        out
    }

    fn apply_rename(&self, pairs: &[(String, String)]) -> ImportedSymbols {
        let mut out = self.clone();
        for (orig, _) in pairs {
            out.structs.remove(orig);
            out.unions.remove(orig);
            out.variants.remove(orig);
            out.effects.remove(orig);
            out.consts.remove(orig);
            out.globals.remove(orig);
            out.dispatch_tables.remove(orig);
            out.fns.remove(orig);
            out.actors.remove(orig);
            out.macros.remove(orig);
        }
        for (orig, local) in pairs {
            if let Some(r) = self.structs.get(orig) {
                out.structs.insert(local.clone(), r.clone());
            }
            if let Some(r) = self.unions.get(orig) {
                out.unions.insert(local.clone(), r.clone());
            }
            if let Some(v) = self.variants.get(orig) {
                out.variants.insert(local.clone(), v.clone());
            }
            if let Some(r) = self.effects.get(orig) {
                out.effects.insert(local.clone(), r.clone());
            }
            if let Some(r) = self.consts.get(orig) {
                out.consts.insert(local.clone(), r.clone());
            }
            if let Some(r) = self.globals.get(orig) {
                out.globals.insert(local.clone(), r.clone());
            }
            if let Some(r) = self.dispatch_tables.get(orig) {
                out.dispatch_tables.insert(local.clone(), r.clone());
            }
            if let Some(r) = self.fns.get(orig) {
                out.fns.insert(local.clone(), r.clone());
            }
            if let Some(r) = self.actors.get(orig) {
                out.actors.insert(local.clone(), r.clone());
            }
            if let Some(m) = self.macros.get(orig) {
                out.macros.insert(local.clone(), m.clone());
            }
        }
        out
    }

    fn absorb(&mut self, m: &ParsedModule) {
        let mod_path = Name::new(&m.mod_path);
        let provided: HashSet<&str> = m.provides.iter().map(|p| p.as_str()).collect();
        let exported = |name: &str| m.provide_all || provided.contains(name);
        for s in &m.structs {
            if exported(&s.name) {
                self.structs
                    .insert(s.name.clone(), KRef::qualified(mod_path, &s.name));
            }
        }
        for u in &m.unions {
            let uref = KRef::qualified(mod_path, &u.name);
            if exported(&u.name) {
                self.unions.insert(u.name.clone(), uref.clone());
            }
            for v in &u.variants {
                if exported(&v.tag) {
                    self.variants
                        .insert(v.tag.clone(), (uref.clone(), v.tag.clone()));
                }
            }
        }
        for e in &m.effects {
            if exported(&e.name) {
                self.effects
                    .insert(e.name.clone(), KRef::qualified(mod_path, &e.name));
            }
        }
        for c in &m.consts {
            if exported(&c.name) {
                self.consts
                    .insert(c.name.clone(), KRef::qualified(mod_path, &c.name));
            }
        }
        for g in &m.globals {
            if exported(&g.name) {
                self.globals
                    .insert(g.name.clone(), KRef::qualified(mod_path, &g.name));
            }
        }
        for dt in &m.dispatch_tables {
            if exported(&dt.name) {
                self.dispatch_tables
                    .insert(dt.name.clone(), KRef::qualified(mod_path, &dt.name));
            }
        }
        for f in &m.fns {
            if exported(&f.name) {
                self.fns
                    .insert(f.name.clone(), KRef::qualified(mod_path, &f.name));
            }
        }
        for ex in &m.exports_c {
            if exported(&ex.name) {
                self.fns
                    .insert(ex.name.clone(), KRef::qualified(mod_path, &ex.name));
            }
        }
        for im in &m.imports_c {
            if exported(&im.name) {
                self.fns
                    .insert(im.name.clone(), KRef::qualified(mod_path, &im.name));
            }
        }
        for a in &m.actors {
            if exported(&a.name) {
                self.actors
                    .insert(a.name.clone(), KRef::qualified(mod_path, &a.name));
            }
        }
        // Also absorb any symbols explicitly re-exported or aliased by `m` via `(provide ...)`
        self.merge(&m.reexports);
    }
}

fn filter_by_export_items(
    pkg_name: &str,
    rel_path: &str,
    dep_mod: &ParsedModule,
    items: &[ExportItem],
) -> Result<ImportedSymbols, String> {
    let full = ImportedSymbols::from_module(dep_mod);
    let mut out = ImportedSymbols::new();
    for item in items {
        let orig = item.orig_name.as_str();
        let pub_n = item.public_name.as_str();
        let mut found = false;
        if let Some(r) = full.structs.get(orig) {
            out.structs.insert(pub_n.to_string(), r.clone());
            found = true;
        }
        if let Some(r) = full.unions.get(orig) {
            out.unions.insert(pub_n.to_string(), r.clone());
            if !item.opaque && orig == pub_n {
                for (vk, vv) in &full.variants {
                    if &vv.0 == r {
                        out.variants.insert(vk.clone(), vv.clone());
                    }
                }
            }
            found = true;
        }
        if let Some(v) = full.variants.get(orig) {
            out.variants.insert(pub_n.to_string(), v.clone());
            found = true;
        }
        if let Some(r) = full.effects.get(orig) {
            out.effects.insert(pub_n.to_string(), r.clone());
            found = true;
        }
        if let Some(r) = full.consts.get(orig) {
            out.consts.insert(pub_n.to_string(), r.clone());
            found = true;
        }
        if let Some(r) = full.globals.get(orig) {
            out.globals.insert(pub_n.to_string(), r.clone());
            found = true;
        }
        if let Some(r) = full.dispatch_tables.get(orig) {
            out.dispatch_tables.insert(pub_n.to_string(), r.clone());
            found = true;
        }
        if let Some(r) = full.fns.get(orig) {
            out.fns.insert(pub_n.to_string(), r.clone());
            found = true;
        }
        if let Some(r) = full.actors.get(orig) {
            out.actors.insert(pub_n.to_string(), r.clone());
            found = true;
        }
        if let Some(m) = full.macros.get(orig) {
            out.macros.insert(pub_n.to_string(), m.clone());
            found = true;
        }
        if !found {
            // Phase-1 Racket macros (`define-syntax`) are listed in `(provide ...)` but expanded
            // away before `bedrockc` sees the core module; allow them when genuinely provided by
            // an expanded module.
            if dep_mod.was_expanded && dep_mod.raw_provides.contains(orig) {
                continue;
            }
            return Err(format!(
                "bedrock [package]: {}: package `{}` exports `{}` from `{}`, but `{}` does not provide `{}`",
                item.loc, pkg_name, orig, rel_path, rel_path, orig
            ));
        }
    }
    Ok(out)
}

fn is_bytes_sugar_str(rel: &str) -> bool {
    rel == "bedrock/std/bytes-sugar"
        || rel == "bedrock/std/bytes-sugar.rkt"
        || rel.ends_with("/bedrock/std/bytes-sugar")
        || rel.ends_with("/bedrock/std/bytes-sugar.rkt")
}

fn spec_imports_bytes_sugar(spec: &SExpr) -> bool {
    match &spec.kind {
        SExprKind::Str(rel) => is_bytes_sugar_str(rel),
        SExprKind::Symbol(sym) => sym == "bedrock/std/bytes-sugar",
        SExprKind::List(xs) => match xs.first().and_then(|x| x.as_sym()) {
            Some("only-in" | "except-in" | "rename-in" | "file" | "submod") => {
                xs.get(1).is_some_and(spec_imports_bytes_sugar)
            }
            Some("prefix-in") => xs.get(2).is_some_and(spec_imports_bytes_sugar),
            Some("combine-in") => xs[1..].iter().any(spec_imports_bytes_sugar),
            _ => false,
        },
        _ => false,
    }
}

/// What one module path in a `require` form refers to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Requirement {
    Module(PathBuf),
    /// No such file. The loader ignores these: Racket reports them, if it runs.
    Missing,
    Unsafe,
}

/// The module paths in a `require` spec, in the order the loader visits them. Leaves out
/// those that only Racket uses.
fn collect_requirements(spec: &SExpr, cur_file: &Path, repo_root: &Path, out: &mut Vec<Requirement>) {
    let mut file = |p: PathBuf| {
        out.push(if p.is_file() { Requirement::Module(p) } else { Requirement::Missing })
    };
    match &spec.kind {
        SExprKind::Str(rel) => {
            if is_unsafe_str(rel) {
                out.push(Requirement::Unsafe);
            } else if !is_bytes_sugar_str(rel) {
                file(cur_file.parent().unwrap_or_else(|| Path::new(".")).join(rel));
            }
        }
        SExprKind::Symbol(sym) => {
            if sym == "bedrock/unsafe" {
                out.push(Requirement::Unsafe);
            } else if sym != "bedrock/testing"
                && sym != "bedrock/std/bytes-sugar"
                && !sym.starts_with("racket")
            {
                let found = resolve_collection_path(sym, repo_root);
                out.push(found.map_or(Requirement::Missing, Requirement::Module));
            }
        }
        SExprKind::List(xs) => {
            let inner = match xs.first().and_then(|x| x.as_sym()) {
                Some("prefix-in") => xs.get(2..3),
                Some("only-in" | "except-in" | "rename-in") => xs.get(1..2),
                Some("combine-in") => xs.get(1..),
                Some("submod") => xs
                    .get(1..2)
                    .filter(|inner| !matches!(inner[0].as_str(), Some("." | ".."))),
                Some("file") => {
                    if let Some(s) = xs.get(1).and_then(|x| x.as_str()) {
                        file(PathBuf::from(s));
                    }
                    None
                }
                _ => None,
            };
            for spec in inner.into_iter().flatten() {
                collect_requirements(spec, cur_file, repo_root, out);
            }
        }
        _ => {}
    }
}

fn is_unsafe_str(rel: &str) -> bool {
    rel == "bedrock/unsafe"
        || rel == "bedrock/unsafe.rkt"
        || rel.ends_with("/bedrock/unsafe")
        || rel.ends_with("/bedrock/unsafe.rkt")
}

fn resolve_mod_spec_key(spec: &SExpr, cur_file: &Path, repo_root: &Path) -> Option<String> {
    match &spec.kind {
        SExprKind::Str(rel) => {
            let dir = cur_file.parent().unwrap_or_else(|| Path::new("."));
            let p = dir.join(rel);
            let canon = std::fs::canonicalize(&p).unwrap_or(p);
            Some(canon.to_string_lossy().to_string())
        }
        SExprKind::Symbol(sym) => resolve_collection_path(sym, repo_root).map(|p| {
            let canon = std::fs::canonicalize(&p).unwrap_or(p);
            canon.to_string_lossy().to_string()
        }),
        SExprKind::List(xs) if xs.first().and_then(|x| x.as_sym()) == Some("file") => {
            xs.get(1).and_then(|x| x.as_str()).map(|s| {
                let p = PathBuf::from(s);
                let canon = std::fs::canonicalize(&p).unwrap_or(p);
                canon.to_string_lossy().to_string()
            })
        }
        _ => None,
    }
}

fn insert_named_from_scope(
    orig: &str,
    ext: &str,
    include_union_variants: bool,
    in_scope: &ImportedSymbols,
    out: &mut ImportedSymbols,
) {
    if let Some(r) = in_scope.structs.get(orig) {
        out.structs.insert(ext.to_string(), r.clone());
    }
    if let Some(r) = in_scope.unions.get(orig) {
        out.unions.insert(ext.to_string(), r.clone());
        if include_union_variants {
            for (vk, vv) in &in_scope.variants {
                if &vv.0 == r {
                    out.variants.insert(vk.clone(), vv.clone());
                }
            }
        }
    }
    if let Some(v) = in_scope.variants.get(orig) {
        out.variants.insert(ext.to_string(), v.clone());
    }
    if let Some(r) = in_scope.effects.get(orig) {
        out.effects.insert(ext.to_string(), r.clone());
    }
    if let Some(r) = in_scope.consts.get(orig) {
        out.consts.insert(ext.to_string(), r.clone());
    }
    if let Some(r) = in_scope.fns.get(orig) {
        out.fns.insert(ext.to_string(), r.clone());
    }
    if let Some(r) = in_scope.actors.get(orig) {
        out.actors.insert(ext.to_string(), r.clone());
    }
    if let Some(m) = in_scope.macros.get(orig) {
        out.macros.insert(ext.to_string(), m.clone());
    }
}

fn eval_provide_spec(
    ps: &SExpr,
    local_all: &ImportedSymbols,
    in_scope: &ImportedSymbols,
    imp_by_mod: &HashMap<String, ImportedSymbols>,
    cur_file: &Path,
    repo_root: &Path,
) -> ImportedSymbols {
    let mut out = ImportedSymbols::new();
    match &ps.kind {
        SExprKind::Symbol(s) => {
            insert_named_from_scope(s, s, true, in_scope, &mut out);
        }
        SExprKind::List(pl) => match pl.first().and_then(|x| x.as_sym()) {
            Some("all-defined-out") => {
                out.merge(local_all);
            }
            Some("all-from-out") => {
                for ms in &pl[1..] {
                    if let Some(mkey) = resolve_mod_spec_key(ms, cur_file, repo_root) {
                        if let Some(syms) = imp_by_mod.get(&mkey) {
                            out.merge(syms);
                        }
                    }
                }
            }
            Some("struct-out") => {
                if let Some(s) = pl.get(1).and_then(|x| x.as_sym()) {
                    insert_named_from_scope(s, s, true, in_scope, &mut out);
                }
            }
            Some("rename-out") => {
                for pair in &pl[1..] {
                    if let Some(pair_l) = pair.as_list() {
                        if pair_l.len() == 2 {
                            if let (Some(orig), Some(ext)) =
                                (pair_l[0].as_sym(), pair_l[1].as_sym())
                            {
                                insert_named_from_scope(orig, ext, false, in_scope, &mut out);
                            }
                        }
                    }
                }
            }
            Some("except-out") => {
                if let Some(inner) = pl.get(1) {
                    let base = eval_provide_spec(
                        inner, local_all, in_scope, imp_by_mod, cur_file, repo_root,
                    );
                    let excluded: HashSet<String> = pl[2..]
                        .iter()
                        .filter_map(|x| x.as_sym().map(|s| s.to_string()))
                        .collect();
                    out = base.apply_except(&excluded);
                }
            }
            Some("prefix-out") => {
                if let (Some(pfx), Some(inner)) =
                    (pl.get(1).and_then(|x| x.as_sym()), pl.get(2))
                {
                    let base = eval_provide_spec(
                        inner, local_all, in_scope, imp_by_mod, cur_file, repo_root,
                    );
                    out = base.apply_prefix(pfx);
                }
            }
            Some("combine-out") => {
                for sub in &pl[1..] {
                    let sub_syms = eval_provide_spec(
                        sub, local_all, in_scope, imp_by_mod, cur_file, repo_root,
                    );
                    out.merge(&sub_syms);
                }
            }
            _ => {}
        },
        _ => {}
    }
    out
}

struct ModParser<'a> {
    mod_path: &'a str,
    has_unsafe: bool,
    has_bytes_sugar: bool,
    is_actor_lang: bool,
    sugar_counter: Cell<usize>,
    imp: &'a ImportedSymbols,
    trans_types: &'a ImportedSymbols,
    local_structs: HashSet<String>,
    local_unions: HashSet<String>,
    local_variants: HashMap<String, KRef>,
    local_effects: HashSet<String>,
    local_consts: HashSet<String>,
    local_globals: HashSet<String>,
    local_dispatch_tables: HashSet<String>,
    local_fns: HashSet<String>,
    local_actors: HashSet<String>,
    macros: HashMap<String, MacroDef>,
    in_scope_refs: HashMap<String, DefRef>,
    macro_expander: RefCell<MacroExpander>,
    macro_depth: Cell<usize>,
}

#[derive(Clone)]
struct PCtx {
    locals: HashMap<String, String>, // source name -> unique name
    used: HashSet<String>,
    type_vars: HashSet<String>,
    regions: HashSet<String>,
    loop_labels: HashSet<String>,
    local_macros: Option<Rc<HashMap<String, MacroDef>>>,
}

impl PCtx {
    fn new() -> Self {
        Self {
            locals: HashMap::new(),
            used: HashSet::new(),
            type_vars: HashSet::new(),
            regions: HashSet::new(),
            loop_labels: HashSet::new(),
            local_macros: None,
        }
    }

    fn bind_exact(&mut self, name: &str) {
        self.used.insert(name.to_string());
        self.locals.insert(name.to_string(), name.to_string());
    }

    fn bind_fresh(&mut self, name: &str) -> String {
        let sym = if !self.used.contains(name) {
            name.to_string()
        } else {
            let mut n = 1usize;
            loop {
                let cand = format!("{}${}", name, n);
                if !self.used.contains(&cand) {
                    break cand;
                }
                n += 1;
            }
        };
        self.used.insert(sym.clone());
        self.locals.insert(name.to_string(), sym.clone());
        sym
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_module_decls(
    mod_path: &str,
    cur_file: &Path,
    repo_root: &Path,
    direct_imports: Vec<String>,
    provide_specs: &[SExpr],
    has_unsafe_import: bool,
    has_bytes_sugar: bool,
    is_actor_lang: bool,
    imp: &ImportedSymbols,
    trans_types: &ImportedSymbols,
    imp_by_mod: &HashMap<String, ImportedSymbols>,
    forms: &[SExpr],
) -> Result<ParsedModule, String> {
    // Collect native `syntax-rules` / `define-syntax-rule` definitions and expand top-level
    // macro invocations BEFORE Pass 0 declaration collection.
    let mut local_macros: HashMap<String, MacroDef> = HashMap::new();
    let mut top_macro_env: HashMap<String, MacroDef> = imp.macros.clone();
    for f in forms {
        let Some(xs) = f.as_list() else { continue };
        let Some(head) = xs.first().and_then(|x| x.as_sym()) else {
            continue;
        };
        if matches!(head, "define-syntax" | "define-syntax-rule") {
            if !is_native_syntax_def(f) {
                return Err(format!(
                    "bedrock [macro]: {}: non-syntax-rules `{}` requires Racket expansion",
                    f.loc, head
                ));
            }
            let mdef = parse_macro_def(f, mod_path)?;
            top_macro_env.insert(mdef.name.clone(), mdef.clone());
            local_macros.insert(mdef.name.clone(), mdef);
        }
    }

    let mut macro_expander = MacroExpander::new();
    let mut expanded_decls: Vec<SExpr> = Vec::with_capacity(forms.len());
    let mut extra_provides: Vec<SExpr> = Vec::new();
    #[allow(clippy::too_many_arguments)]
    fn expand_top_form(
        form: SExpr,
        depth: usize,
        mod_path: &str,
        expander: &mut MacroExpander,
        active_macros: &mut HashMap<String, MacroDef>,
        top_macros: &mut HashMap<String, MacroDef>,
        local_macros: &mut HashMap<String, MacroDef>,
        extra_provides: &mut Vec<SExpr>,
        out_decls: &mut Vec<SExpr>,
    ) -> Result<(), String> {
        let Some(xs) = form.as_list() else {
            return Ok(());
        };
        let Some(head) = xs.first().and_then(|x| x.as_sym()) else {
            return Ok(());
        };
        match head {
            "begin" => {
                if let SExprKind::List(mut items) = form.kind {
                    for sub in items.drain(1..) {
                        expand_top_form(
                            sub,
                            depth,
                            mod_path,
                            expander,
                            active_macros,
                            top_macros,
                            local_macros,
                            extra_provides,
                            out_decls,
                        )?;
                    }
                }
                Ok(())
            }
            "define-syntax" | "define-syntax-rule" => {
                if depth > 0 {
                    let mdef = parse_macro_def(&form, mod_path)?;
                    active_macros.insert(mdef.name.clone(), mdef.clone());
                    top_macros.insert(mdef.name.clone(), mdef.clone());
                    local_macros.insert(mdef.name.clone(), mdef);
                }
                Ok(())
            }
            "provide" => {
                for ps in &xs[1..] {
                    extra_provides.push(ps.clone());
                }
                Ok(())
            }
            "module" | "module+" | "module*" => Ok(()),
            "define-struct"
            | "define-union"
            | "define-effect"
            | "define-const"
            | "define-enum"
            | "define-static"
            | "define-thread-local"
            | "define-dispatch-table"
            | "define-fn"
            | "define-view"
            | "export-c"
            | "import-c"
            | "define-actor"
            | "define-test"
            | "define-dst" => {
                out_decls.push(form);
                Ok(())
            }
            _ => {
                if !matches!(xs[0].kind, SExprKind::ResolvedSym(_, _)) {
                    if let Some(mdef) = active_macros.get(head).cloned() {
                        if depth >= MAX_EXPANSION_DEPTH {
                            return Err(format!(
                                "bedrock [macro]: {}: macro expansion depth limit ({}) exceeded while expanding `{}` (possible infinite recursion)",
                                form.loc, MAX_EXPANSION_DEPTH, mdef.name
                            ));
                        }
                        let expanded = expander.expand_once(&mdef, &form)?;
                        if mdef.def_macros.is_empty() && !mdef.is_self_recursive() {
                            return expand_top_form(
                                expanded,
                                depth + 1,
                                mod_path,
                                expander,
                                active_macros,
                                top_macros,
                                local_macros,
                                extra_provides,
                                out_decls,
                            );
                        }
                        let mut child_macros = active_macros.clone();
                        if mdef.is_self_recursive() {
                            child_macros.insert(mdef.name.clone(), mdef.clone());
                        }
                        for (k, v) in &mdef.def_macros {
                            child_macros.insert(k.clone(), v.clone());
                        }
                        return expand_top_form(
                            expanded,
                            depth + 1,
                            mod_path,
                            expander,
                            &mut child_macros,
                            top_macros,
                            local_macros,
                            extra_provides,
                            out_decls,
                        );
                    }
                }
                out_decls.push(form);
                Ok(())
            }
        }
    }

    for f in forms {
        let mut active = top_macro_env.clone();
        expand_top_form(
            f.clone(),
            0,
            mod_path,
            &mut macro_expander,
            &mut active,
            &mut top_macro_env,
            &mut local_macros,
            &mut extra_provides,
            &mut expanded_decls,
        )?;
    }

    let mut mp = ModParser {
        mod_path,
        has_unsafe: has_unsafe_import,
        has_bytes_sugar,
        is_actor_lang,
        sugar_counter: Cell::new(0),
        imp,
        trans_types,
        local_structs: HashSet::new(),
        local_unions: HashSet::new(),
        local_variants: HashMap::new(),
        local_effects: HashSet::new(),
        local_consts: HashSet::new(),
        local_globals: HashSet::new(),
        local_dispatch_tables: HashSet::new(),
        local_fns: HashSet::new(),
        local_actors: HashSet::new(),
        macros: HashMap::new(),
        in_scope_refs: HashMap::new(),
        macro_expander: RefCell::new(macro_expander),
        macro_depth: Cell::new(0),
    };

    // Pre-pass: register local declaration names for forward references
    for f in &expanded_decls {
        let Some(xs) = f.as_list() else { continue };
        let Some(head) = xs.first().and_then(|x| x.as_sym()) else {
            continue;
        };
        match head {
            "define-struct" => {
                if let Some(n) = xs.get(1).and_then(|x| x.as_sym()) {
                    mp.local_structs.insert(n.to_string());
                    for dk in scan_derive_kinds(xs) {
                        mp.local_fns.insert(derived_fn_name(n, dk));
                    }
                }
            }
            "define-union" => {
                if let Some(n) = xs.get(1).and_then(|x| x.as_sym()) {
                    mp.local_unions.insert(n.to_string());
                    for dk in scan_derive_kinds(xs) {
                        mp.local_fns.insert(derived_fn_name(n, dk));
                    }
                    let uref = KRef::qualified(mod_path, n);
                    let mut i = 2;
                    while i < xs.len() {
                        match xs[i].as_kw() {
                            Some("forall") | Some("derive") => i += 2,
                            _ => break,
                        }
                    }
                    for v in &xs[i..] {
                        if let Some(tag) = v.as_sym() {
                            mp.local_variants.insert(tag.to_string(), uref.clone());
                        } else if let Some(vl) = v.as_list() {
                            if let Some(tag) = vl.first().and_then(|x| x.as_sym()) {
                                mp.local_variants.insert(tag.to_string(), uref.clone());
                            }
                        }
                    }
                }
            }
            "define-effect" => {
                if let Some(x1) = xs.get(1) {
                    if let Some(n) = x1.as_sym() {
                        mp.local_effects.insert(n.to_string());
                    } else if let Some(hl) = x1.as_list() {
                        if let Some(n) = hl.first().and_then(|x| x.as_sym()) {
                            mp.local_effects.insert(n.to_string());
                        }
                    }
                }
            }
            "define-const" => {
                if let Some(n) = xs.get(1).and_then(|x| x.as_sym()) {
                    mp.local_consts.insert(n.to_string());
                }
            }
            "define-enum" => {
                // (define-enum [Name] : Type item ...)
                let items_start = if xs.get(1).and_then(|x| x.as_sym()) == Some(":") {
                    3
                } else if xs.get(2).and_then(|x| x.as_sym()) == Some(":") {
                    4
                } else {
                    xs.len()
                };
                if items_start <= xs.len() {
                    for item in &xs[items_start..] {
                        if let Some(n) = item.as_sym() {
                            mp.local_consts.insert(n.to_string());
                        } else if let Some(pair) = item.as_list() {
                            if let Some(n) = pair.first().and_then(|x| x.as_sym()) {
                                mp.local_consts.insert(n.to_string());
                            }
                        }
                    }
                }
            }
            "define-static" | "define-thread-local" => {
                if let Some(n) = xs.get(1).and_then(|x| x.as_sym()) {
                    mp.local_globals.insert(n.to_string());
                }
            }
            "define-dispatch-table" => {
                if let Some(n) = xs.get(1).and_then(|x| x.as_sym()) {
                    mp.local_dispatch_tables.insert(n.to_string());
                }
            }
            "define-fn" | "define-view" | "export-c" => {
                if let Some(hl) = xs.get(1).and_then(|x| x.as_list()) {
                    if let Some(n) = hl.first().and_then(|x| x.as_sym()) {
                        mp.local_fns.insert(n.to_string());
                    }
                }
            }
            "import-c" => {
                if let Some(x1) = xs.get(1) {
                    if let Some(n) = x1.as_sym() {
                        mp.local_fns.insert(n.to_string());
                    } else if let Some(hl) = x1.as_list() {
                        if let Some(n) = hl.first().and_then(|x| x.as_sym()) {
                            mp.local_fns.insert(n.to_string());
                        }
                    }
                }
            }
            "define-actor" => {
                if let Some(n) = xs.get(1).and_then(|x| x.as_sym()) {
                    mp.local_actors.insert(n.to_string());
                }
            }
            _ => {}
        }
    }

    // Populate definition-site `def_refs` and `def_macros` on all locally defined macros
    // using the complete module symbol table (imports + local declarations).
    let mut in_scope_refs: HashMap<String, DefRef> = HashMap::new();
    for (k, r) in &imp.structs {
        in_scope_refs.insert(k.clone(), DefRef::Struct(*r));
    }
    for (k, r) in &imp.unions {
        in_scope_refs.insert(k.clone(), DefRef::Union(*r));
    }
    for (k, (u, tag)) in &imp.variants {
        in_scope_refs.insert(k.clone(), DefRef::Variant(*u, tag.clone()));
    }
    for (k, r) in &imp.effects {
        in_scope_refs.insert(k.clone(), DefRef::Effect(*r));
    }
    for (k, r) in &imp.consts {
        in_scope_refs.insert(k.clone(), DefRef::Const(*r));
    }
    for (k, r) in &imp.globals {
        in_scope_refs.insert(k.clone(), DefRef::Global(*r));
    }
    for (k, r) in &imp.dispatch_tables {
        in_scope_refs.insert(k.clone(), DefRef::DispatchTable(*r));
    }
    for (k, r) in &imp.fns {
        in_scope_refs.insert(k.clone(), DefRef::Fn(*r));
    }
    for (k, r) in &imp.actors {
        in_scope_refs.insert(k.clone(), DefRef::Actor(*r));
    }
    for s in &mp.local_structs {
        in_scope_refs.insert(s.clone(), DefRef::Struct(KRef::qualified(mod_path, s)));
    }
    for u in &mp.local_unions {
        in_scope_refs.insert(u.clone(), DefRef::Union(KRef::qualified(mod_path, u)));
    }
    for (tag, uref) in &mp.local_variants {
        in_scope_refs.insert(tag.clone(), DefRef::Variant(*uref, tag.clone()));
    }
    for e in &mp.local_effects {
        in_scope_refs.insert(e.clone(), DefRef::Effect(KRef::qualified(mod_path, e)));
    }
    for c in &mp.local_consts {
        in_scope_refs.insert(c.clone(), DefRef::Const(KRef::qualified(mod_path, c)));
    }
    for g in &mp.local_globals {
        in_scope_refs.insert(g.clone(), DefRef::Global(KRef::qualified(mod_path, g)));
    }
    for dt in &mp.local_dispatch_tables {
        in_scope_refs.insert(dt.clone(), DefRef::DispatchTable(KRef::qualified(mod_path, dt)));
    }
    for f in &mp.local_fns {
        in_scope_refs.insert(f.clone(), DefRef::Fn(KRef::qualified(mod_path, f)));
    }
    for a in &mp.local_actors {
        in_scope_refs.insert(a.clone(), DefRef::Actor(KRef::qualified(mod_path, a)));
    }
    if has_bytes_sugar {
        for (bs_form, helper_names) in [
            ("bytes-lit", &["bytes-empty", "bytes-from-slice"][..]),
            ("bytes-append-lit!", &["bytes-append-slice!"][..]),
            ("bytebuf-append-lit!", &["bytebuf-append-slice!"][..]),
            ("bytes-eq-lit?", &["bytes-len", "bytes-get"][..]),
            ("bytes-eq-ci-lit?", &["bytes-len", "bytes-get"][..]),
            ("bytes-match", &["bytes-len", "bytes-get"][..]),
            ("bytes-match-ci", &["bytes-len", "bytes-get"][..]),
            ("slice-eq-lit?", &[][..]),
            ("slice-eq-ci-lit?", &[][..]),
            ("slice-match", &[][..]),
            ("slice-match-ci", &[][..]),
        ] {
            let mut helpers = Vec::new();
            for &hname in helper_names {
                if let Some(DefRef::Fn(kref)) = in_scope_refs.get(hname) {
                    helpers.push((hname.to_string(), *kref));
                }
            }
            in_scope_refs.insert(bs_form.to_string(), DefRef::BytesSugar(helpers));
        }
    }
    for mdef in local_macros.values_mut() {
        populate_macro_def_refs(mdef, &in_scope_refs);
    }
    let mut all_macros_snap = imp.macros.clone();
    for (k, v) in &local_macros {
        all_macros_snap.insert(k.clone(), v.clone());
    }
    for mdef in local_macros.values_mut() {
        populate_macro_def_macros(mdef, &all_macros_snap);
    }
    let mut final_macros = imp.macros.clone();
    for (k, v) in &local_macros {
        final_macros.insert(k.clone(), v.clone());
    }
    mp.macros = final_macros;
    mp.in_scope_refs = in_scope_refs;

    let mut structs = Vec::new();
    let mut unions = Vec::new();
    let mut effects = Vec::new();
    let mut consts = Vec::new();
    let mut globals = Vec::new();
    let mut dispatch_tables = Vec::new();
    let mut fns = Vec::new();
    let mut exports_c = Vec::new();
    let mut imports_c = Vec::new();
    let mut actors = Vec::new();
    let mut tests = Vec::new();

    let mut user_fn_names: HashSet<String> = HashSet::new();
    for f in &expanded_decls {
        let Some(xs) = f.as_list() else { continue };
        let Some(head) = xs.first().and_then(|x| x.as_sym()) else {
            continue;
        };
        match head {
            "define-struct" => structs.push(mp.parse_define_struct(xs, &f.loc)?),
            "define-union" => unions.push(mp.parse_define_union(xs, &f.loc)?),
            "define-effect" => effects.push(mp.parse_define_effect(xs, &f.loc)?),
            "define-const" => consts.push(mp.parse_define_const(xs, &f.loc)?),
            "define-enum" => consts.extend(mp.parse_define_enum(xs, &f.loc)?),
            "define-static" => globals.push(mp.parse_define_global(xs, GlobalScope::Static, &f.loc)?),
            "define-thread-local" => {
                globals.push(mp.parse_define_global(xs, GlobalScope::ThreadLocal, &f.loc)?)
            }
            "define-dispatch-table" => {
                dispatch_tables.push(mp.parse_define_dispatch_table(xs, &f.loc)?)
            }
            "define-fn" => {
                let d = mp.parse_define_fn(xs, &f.loc)?;
                user_fn_names.insert(d.name.clone());
                fns.push(d);
            }
            "define-view" => {
                let d = mp.parse_define_view(xs, &f.loc)?;
                user_fn_names.insert(d.name.clone());
                fns.push(d);
            }
            "export-c" => exports_c.push(mp.parse_export_c(xs, &f.loc)?),
            "import-c" => imports_c.push(mp.parse_import_c(xs, &f.loc)?),
            "define-actor" => actors.push(mp.parse_define_actor(xs, &f.loc)?),
            "define-test" => tests.push(mp.parse_define_test(xs, &f.loc)?),
            "define-dst" => tests.push(mp.parse_define_dst(xs, &f.loc)?),
            other => {
                return Err(format!(
                    "bedrock [parse]: {}: unknown top-level declaration `{}`",
                    f.loc, other
                ));
            }
        }
    }

    // Synthesize stub `DFn` declarations for every `#:derive` on structs and unions
    // (their bodies are synthesized and type/ownership/Z3-checked during elaboration).
    let mut derived_names: HashSet<String> = HashSet::new();
    for s in &structs {
        let sref = KRef::qualified(mod_path, &s.name);
        for &dk in &s.derives {
            let fname = derived_fn_name(&s.name, dk);
            if user_fn_names.contains(&fname) || !derived_names.insert(fname.clone()) {
                return Err(format!(
                    "bedrock [parse]: {}: derived function `{}` for struct `{}` conflicts with an existing definition",
                    s.loc, fname, s.name
                ));
            }
            fns.push(make_derived_fn_stub(
                fname,
                dk,
                DerivedTarget::Struct(sref),
                &s.forall,
                &s.loc,
            ));
        }
    }
    for u in &unions {
        let uref = KRef::qualified(mod_path, &u.name);
        for &dk in &u.derives {
            let fname = derived_fn_name(&u.name, dk);
            if user_fn_names.contains(&fname) || !derived_names.insert(fname.clone()) {
                return Err(format!(
                    "bedrock [parse]: {}: derived function `{}` for union `{}` conflicts with an existing definition",
                    u.loc, fname, u.name
                ));
            }
            fns.push(make_derived_fn_stub(
                fname,
                dk,
                DerivedTarget::Union(uref),
                &u.forall,
                &u.loc,
            ));
        }
    }

    // Build complete local and in-scope symbol tables to evaluate `(provide ...)` combinators.
    // Omitting `(provide ...)` exports nothing (`provide_all = false`), matching `bedrock/expander.rkt`.
    let mut local_all = ImportedSymbols::new();
    for s in &mp.local_structs {
        local_all
            .structs
            .insert(s.clone(), KRef::qualified(mod_path, s));
    }
    for u in &mp.local_unions {
        local_all
            .unions
            .insert(u.clone(), KRef::qualified(mod_path, u));
    }
    for (tag, uref) in &mp.local_variants {
        local_all
            .variants
            .insert(tag.clone(), (uref.clone(), tag.clone()));
    }
    for e in &mp.local_effects {
        local_all
            .effects
            .insert(e.clone(), KRef::qualified(mod_path, e));
    }
    for c in &mp.local_consts {
        local_all
            .consts
            .insert(c.clone(), KRef::qualified(mod_path, c));
    }
    for g in &mp.local_globals {
        local_all
            .globals
            .insert(g.clone(), KRef::qualified(mod_path, g));
    }
    for dt in &mp.local_dispatch_tables {
        local_all
            .dispatch_tables
            .insert(dt.clone(), KRef::qualified(mod_path, dt));
    }
    for f in &mp.local_fns {
        local_all
            .fns
            .insert(f.clone(), KRef::qualified(mod_path, f));
    }
    for a in &mp.local_actors {
        local_all
            .actors
            .insert(a.clone(), KRef::qualified(mod_path, a));
    }
    for (name, mdef) in &local_macros {
        local_all.macros.insert(name.clone(), mdef.clone());
    }

    let mut in_scope = imp.clone();
    in_scope.merge(&local_all);

    let mut exported_syms = ImportedSymbols::new();
    let mut provide_all = false;
    for ps in provide_specs.iter().chain(extra_provides.iter()) {
        if ps
            .as_list()
            .and_then(|pl| pl.first())
            .and_then(|x| x.as_sym())
            == Some("all-defined-out")
        {
            provide_all = true;
        }
        let syms = eval_provide_spec(ps, &local_all, &in_scope, imp_by_mod, cur_file, repo_root);
        exported_syms.merge(&syms);
    }

    let mut provides_set: HashSet<String> = HashSet::new();
    let mut reexports = ImportedSymbols::new();
    for (ext, r) in &exported_syms.structs {
        if r.mod_path.as_deref() == Some(mod_path) && ext == &r.name {
            provides_set.insert(ext.clone());
        } else {
            reexports.structs.insert(ext.clone(), r.clone());
        }
    }
    for (ext, r) in &exported_syms.unions {
        if r.mod_path.as_deref() == Some(mod_path) && ext == &r.name {
            provides_set.insert(ext.clone());
        } else {
            reexports.unions.insert(ext.clone(), r.clone());
        }
    }
    for (ext, v) in &exported_syms.variants {
        if v.0.mod_path.as_deref() == Some(mod_path) && ext == &v.1 {
            provides_set.insert(ext.clone());
        } else {
            reexports.variants.insert(ext.clone(), v.clone());
        }
    }
    for (ext, r) in &exported_syms.effects {
        if r.mod_path.as_deref() == Some(mod_path) && ext == &r.name {
            provides_set.insert(ext.clone());
        } else {
            reexports.effects.insert(ext.clone(), r.clone());
        }
    }
    for (ext, r) in &exported_syms.consts {
        if r.mod_path.as_deref() == Some(mod_path) && ext == &r.name {
            provides_set.insert(ext.clone());
        } else {
            reexports.consts.insert(ext.clone(), r.clone());
        }
    }
    for (ext, r) in &exported_syms.globals {
        if r.mod_path.as_deref() == Some(mod_path) && ext == &r.name {
            provides_set.insert(ext.clone());
        } else {
            reexports.globals.insert(ext.clone(), r.clone());
        }
    }
    for (ext, r) in &exported_syms.dispatch_tables {
        if r.mod_path.as_deref() == Some(mod_path) && ext == &r.name {
            provides_set.insert(ext.clone());
        } else {
            reexports.dispatch_tables.insert(ext.clone(), r.clone());
        }
    }
    for (ext, r) in &exported_syms.fns {
        if r.mod_path.as_deref() == Some(mod_path) && ext == &r.name {
            provides_set.insert(ext.clone());
        } else {
            reexports.fns.insert(ext.clone(), r.clone());
        }
    }
    for (ext, r) in &exported_syms.actors {
        if r.mod_path.as_deref() == Some(mod_path) && ext == &r.name {
            provides_set.insert(ext.clone());
        } else {
            reexports.actors.insert(ext.clone(), r.clone());
        }
    }
    for (ext, mdef) in &exported_syms.macros {
        if mdef.def_mod == mod_path && ext == &mdef.name {
            provides_set.insert(ext.clone());
        }
        reexports.macros.insert(ext.clone(), mdef.clone());
    }
    let mut provides: Vec<String> = provides_set.into_iter().collect();
    provides.sort();
    let mut raw_provides: HashSet<String> = HashSet::new();
    fn collect_raw_provide_syms(ps: &SExpr, out: &mut HashSet<String>) {
        match &ps.kind {
            SExprKind::Symbol(s) | SExprKind::ResolvedSym(s, _) => {
                out.insert(s.clone());
            }
            SExprKind::List(pl) => match pl.first().and_then(|x| x.as_sym()) {
                Some("struct-out") => {
                    if let Some(s) = pl.get(1).and_then(|x| x.as_sym()) {
                        out.insert(s.to_string());
                    }
                }
                Some("rename-out") => {
                    for pair in &pl[1..] {
                        if let Some(pair_l) = pair.as_list() {
                            if pair_l.len() == 2 {
                                if let Some(ext) = pair_l[1].as_sym() {
                                    out.insert(ext.to_string());
                                }
                            }
                        }
                    }
                }
                Some("combine-out") => {
                    for sub in &pl[1..] {
                        collect_raw_provide_syms(sub, out);
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
    for ps in provide_specs.iter().chain(extra_provides.iter()) {
        collect_raw_provide_syms(ps, &mut raw_provides);
    }

    Ok(ParsedModule {
        mod_path: mod_path.to_string(),
        pkg_name: None,
        effect_policy: None,
        opaque_types: HashSet::new(),
        public_effects: HashSet::new(),
        raw_provides,
        source_text: String::new(),
        was_expanded: false,
        direct_imports,
        provides,
        provide_all,
        has_unsafe_import,
        reexports,
        structs,
        unions,
        effects,
        consts,
        globals,
        dispatch_tables,
        fns,
        exports_c,
        imports_c,
        actors,
        tests,
    })
}

impl<'a> ModParser<'a> {
    fn lookup_macro(&self, head_sexpr: &SExpr, pctx: &PCtx) -> Option<MacroDef> {
        if matches!(head_sexpr.kind, SExprKind::ResolvedSym(_, _)) {
            return None;
        }
        let name = head_sexpr.as_sym()?;
        if pctx.locals.contains_key(name) || is_kernel_keyword(name) {
            return None;
        }
        if let Some(ref lm) = pctx.local_macros {
            if let Some(m) = lm.get(name) {
                return Some(m.clone());
            }
        }
        self.macros.get(name).cloned()
    }

    #[inline(never)]
    fn expand_macro_step(
        &self,
        mdef: &MacroDef,
        call: &SExpr,
        pctx: &PCtx,
    ) -> Result<(SExpr, PCtx), String> {
        let depth = self.macro_depth.get();
        if depth >= MAX_EXPANSION_DEPTH {
            return Err(format!(
                "bedrock [macro]: {}: macro expansion depth limit ({}) exceeded while expanding `{}` (possible infinite recursion)",
                call.loc, MAX_EXPANSION_DEPTH, mdef.name
            ));
        }
        let expanded = self.macro_expander.borrow_mut().expand_once(mdef, call)?;
        let mut child_ctx = pctx.clone();
        let needs_overlay = mdef.is_self_recursive() || !mdef.def_macros.is_empty();
        if needs_overlay {
            let mut next_lm = pctx
                .local_macros
                .as_ref()
                .map(|m| (**m).clone())
                .unwrap_or_default();
            if mdef.is_self_recursive() {
                next_lm.insert(mdef.name.clone(), mdef.clone());
            }
            for (k, v) in &mdef.def_macros {
                next_lm.insert(k.clone(), v.clone());
            }
            child_ctx.local_macros = Some(Rc::new(next_lm));
        }
        Ok((expanded, child_ctx))
    }

    fn with_macro_depth<T>(&self, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
        self.with_macro_depth_add(1, f)
    }

    fn with_macro_depth_add<T>(
        &self,
        delta: usize,
        f: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        let d = self.macro_depth.get();
        self.macro_depth.set(d + delta);
        let res = f();
        self.macro_depth.set(d);
        res
    }

    #[inline(never)]
    fn parse_let_syntax_bindings(&self, bind_list: &[SExpr], pctx: &PCtx) -> Result<PCtx, String> {
        let mut lctx = pctx.clone();
        let mut local_refs = self.in_scope_refs.clone();
        for (src_name, unique_name) in &pctx.locals {
            local_refs.insert(src_name.clone(), DefRef::Local(unique_name.clone()));
        }
        let mut all_macs = self.macros.clone();
        if let Some(ref lm) = pctx.local_macros {
            for (k, v) in lm.iter() {
                all_macs.insert(k.clone(), v.clone());
            }
        }
        let mut next_lm = pctx
            .local_macros
            .as_ref()
            .map(|m| (**m).clone())
            .unwrap_or_default();
        for b in bind_list {
            let bl = b.as_list().ok_or_else(|| {
                format!(
                    "bedrock [macro]: {}: `let-syntax` expects `[name (syntax-rules ...)]` binding",
                    b.loc
                )
            })?;
            if bl.len() != 2 {
                return Err(format!(
                    "bedrock [macro]: {}: `let-syntax` binding must have 2 elements `[name (syntax-rules ...)]`",
                    b.loc
                ));
            }
            let mname = bl[0].as_sym().ok_or_else(|| {
                format!(
                    "bedrock [macro]: {}: `let-syntax` binding name must be a symbol",
                    bl[0].loc
                )
            })?;
            let mut mdef = parse_syntax_rules(mname, self.mod_path, &bl[1], &b.loc)?;
            populate_macro_def_refs(&mut mdef, &local_refs);
            populate_macro_def_macros(&mut mdef, &all_macs);
            lctx.locals.remove(mname);
            next_lm.insert(mname.to_string(), mdef);
        }
        lctx.local_macros = Some(Rc::new(next_lm));
        Ok(lctx)
    }

    #[inline(never)]
    fn parse_macro_call_expr(
        &self,
        mdef: MacroDef,
        call: &SExpr,
        pctx: &PCtx,
    ) -> Result<Expr, String> {
        let (expanded, mut child_ctx) = self.expand_macro_step(&mdef, call, pctx)?;
        self.with_macro_depth(|| self.parse_expr(&expanded, &mut child_ctx))
    }

    #[inline(never)]
    fn parse_let_syntax_expr(
        &self,
        args: &[SExpr],
        pctx: &PCtx,
        loc: &Loc,
    ) -> Result<Expr, String> {
        if args.len() < 2 {
            return Err(format!(
                "bedrock [macro]: {}: `let-syntax` expects binding list and body",
                loc
            ));
        }
        let binds = args[0].as_list().ok_or_else(|| {
            format!(
                "bedrock [macro]: {}: `let-syntax` expects binding list",
                args[0].loc
            )
        })?;
        let mut lctx = self.parse_let_syntax_bindings(binds, pctx)?;
        self.parse_body(&args[1..], &mut lctx, loc)
    }

    #[inline(never)]
    fn parse_resolved_call(
        &self,
        head: &str,
        dref: &DefRef,
        args: &[SExpr],
        pctx: &mut PCtx,
        loc: &Loc,
    ) -> Result<Option<Expr>, String> {
        if let DefRef::BytesSugar(helpers) = dref {
            let desugared = self.desugar_bytes_sugar(head, args, helpers, loc)?;
            return self.parse_expr(&desugared, pctx).map(Some);
        }
        if let DefRef::Local(local_fn) = dref {
            let mut pargs = Vec::with_capacity(args.len());
            for a in args {
                pargs.push(self.parse_expr(a, pctx)?);
            }
            return Ok(Some(Expr::new(
                ExprKind::Call {
                    callee: Callee::Local(local_fn.clone()),
                    type_args: Vec::new(),
                    ghost_args: Vec::new(),
                    args: pargs,
                },
                None,
                loc.clone(),
            )));
        }
        let (explicit_targs, actual_args) = if args.len() >= 2 && args[0].as_kw() == Some("types") {
            let tl = args[1].as_list().ok_or_else(|| {
                format!("bedrock [parse]: {}: #:types expects list", args[1].loc)
            })?;
            let mut ts = Vec::with_capacity(tl.len());
            for t in tl {
                ts.push(self.parse_type(t, pctx)?);
            }
            (ts, &args[2..])
        } else {
            (Vec::new(), args)
        };
        match dref {
            DefRef::Struct(sref) => {
                let has_kw = actual_args.iter().any(|a| a.as_kw().is_some());
                if has_kw {
                    let mut named_fields: Vec<(String, Expr)> = Vec::new();
                    let mut zero_rest = false;
                    let mut i = 0;
                    while i < actual_args.len() {
                        let Some(kw) = actual_args[i].as_kw() else {
                            return Err(format!(
                                "bedrock [parse]: {}: cannot mix positional and named arguments in struct `{}` constructor",
                                actual_args[i].loc, head
                            ));
                        };
                        if kw == ".." {
                            if zero_rest {
                                return Err(format!(
                                    "bedrock [parse]: {}: duplicate `#:..` in struct `{}` constructor",
                                    actual_args[i].loc, head
                                ));
                            }
                            zero_rest = true;
                            i += 1;
                        } else {
                            if i + 1 >= actual_args.len() {
                                return Err(format!(
                                    "bedrock [parse]: {}: missing value expression for `#{}` in struct `{}` constructor",
                                    actual_args[i].loc, kw, head
                                ));
                            }
                            let val_expr = self.parse_expr(&actual_args[i + 1], pctx)?;
                            named_fields.push((kw.to_string(), val_expr));
                            i += 2;
                        }
                    }
                    return Ok(Some(Expr::new(
                        ExprKind::StructMakeNamed {
                            struct_ref: *sref,
                            type_args: explicit_targs,
                            named_fields,
                            zero_rest,
                        },
                        None,
                        loc.clone(),
                    )));
                }
                let mut pargs = Vec::with_capacity(actual_args.len());
                for a in actual_args {
                    pargs.push(self.parse_expr(a, pctx)?);
                }
                Ok(Some(Expr::new(
                    ExprKind::StructMake {
                        struct_ref: *sref,
                        type_args: explicit_targs,
                        field_exprs: pargs,
                        union_field: None,
                    },
                    None,
                    loc.clone(),
                )))
            }
            DefRef::Variant(uref, tag) => {
                let mut pargs = Vec::with_capacity(actual_args.len());
                for a in actual_args {
                    pargs.push(self.parse_expr(a, pctx)?);
                }
                Ok(Some(Expr::new(
                    ExprKind::UnionMake {
                        union_ref: *uref,
                        type_args: explicit_targs,
                        tag: tag.clone(),
                        field_exprs: pargs,
                    },
                    None,
                    loc.clone(),
                )))
            }
            DefRef::Fn(fref) => {
                let mut pargs = Vec::with_capacity(actual_args.len());
                for a in actual_args {
                    pargs.push(self.parse_expr(a, pctx)?);
                }
                Ok(Some(Expr::new(
                    ExprKind::Call {
                        callee: Callee::TopLevel(*fref),
                        type_args: explicit_targs,
                        ghost_args: Vec::new(),
                        args: pargs,
                    },
                    None,
                    loc.clone(),
                )))
            }
            _ => Ok(None),
        }
    }

    #[inline(never)]
    fn parse_body_macro_stmt(
        &self,
        forms: &[SExpr],
        i: usize,
        pctx: &PCtx,
        loc: &Loc,
    ) -> Result<(Expr, bool), String> {
        fn is_stmt_form(x: &SExpr, pctx: &PCtx) -> bool {
            let Some(xs) = x.as_list() else { return false };
            let Some(h) = xs.first().and_then(SExpr::as_sym) else {
                return false;
            };
            if pctx.locals.contains_key(h) || xs.len() < 2 {
                return false;
            }
            if h == "use-view" {
                return true;
            }
            if h == "let-else" && xs.len() >= 3 {
                let rest_len = match xs[1].as_kw() {
                    Some("ref" | "mut") => xs.len() - 2,
                    _ => xs.len() - 1,
                };
                if rest_len == 2 {
                    return true;
                }
            }
            matches!(h, "var" | "let" | "let*")
                && xs[1]
                    .as_list()
                    .and_then(|b| b.first())
                    .and_then(SExpr::as_sym)
                    .is_some()
        }
        let mut cur = forms[i].clone();
        let mut cur_ctx = pctx.clone();
        let mut steps = 0usize;
        while let Some(cxs) = cur.as_list() {
            if let Some(cfirst) = cxs.first() {
                if let Some(mdef) = self.lookup_macro(cfirst, &cur_ctx) {
                    if self.macro_depth.get() + steps >= MAX_EXPANSION_DEPTH {
                        return Err(format!(
                            "bedrock [macro]: {}: macro expansion depth limit ({}) exceeded while expanding `{}` (possible infinite recursion)",
                            cur.loc, MAX_EXPANSION_DEPTH, mdef.name
                        ));
                    }
                    let (next_expr, next_ctx) = self.expand_macro_step(&mdef, &cur, &cur_ctx)?;
                    cur = next_expr;
                    cur_ctx = next_ctx;
                    steps += 1;
                    continue;
                }
            }
            break;
        }
        if is_stmt_form(&cur, &cur_ctx) {
            let mut spliced = Vec::with_capacity(forms.len() - i);
            spliced.push(cur);
            spliced.extend_from_slice(&forms[i + 1..]);
            let tail = self.with_macro_depth_add(steps, || {
                self.parse_body(&spliced, &mut cur_ctx, loc)
            })?;
            return Ok((tail, true));
        }
        if let Some(bxs) = cur.as_list() {
            if bxs.first().and_then(SExpr::as_sym) == Some("begin")
                && !cur_ctx.locals.contains_key("begin")
                && bxs[1..].iter().any(|sub| is_stmt_form(sub, &cur_ctx))
            {
                let mut spliced = Vec::with_capacity(bxs.len() - 1 + forms.len() - i - 1);
                spliced.extend_from_slice(&bxs[1..]);
                spliced.extend_from_slice(&forms[i + 1..]);
                let tail = self.with_macro_depth_add(steps, || {
                    self.parse_body(&spliced, &mut cur_ctx, loc)
                })?;
                return Ok((tail, true));
            }
        }
        let e = self.with_macro_depth_add(steps, || self.parse_expr(&cur, &mut cur_ctx))?;
        Ok((e, false))
    }

    fn resolve_struct_sexpr(&self, x: &SExpr) -> Option<KRef> {
        match &x.kind {
            SExprKind::ResolvedSym(_, DefRef::Struct(r)) => Some(*r),
            SExprKind::ResolvedSym(_, _) => None,
            SExprKind::Symbol(s) => self.resolve_struct(s),
            _ => None,
        }
    }

    fn resolve_union_sexpr(&self, x: &SExpr) -> Option<KRef> {
        match &x.kind {
            SExprKind::ResolvedSym(_, DefRef::Union(r)) => Some(*r),
            SExprKind::ResolvedSym(_, _) => None,
            SExprKind::Symbol(s) => self.resolve_union(s),
            _ => None,
        }
    }

    fn resolve_effect_sexpr(&self, x: &SExpr) -> Option<KRef> {
        match &x.kind {
            SExprKind::ResolvedSym(_, DefRef::Effect(r)) => Some(*r),
            _ => x.as_sym().map(|s| self.resolve_effect(s)),
        }
    }

    fn resolve_actor_sexpr(&self, x: &SExpr) -> Option<KRef> {
        match &x.kind {
            SExprKind::ResolvedSym(_, DefRef::Actor(r)) => Some(*r),
            _ => x.as_sym().map(|s| self.resolve_actor(s)),
        }
    }

    fn resolve_fn_sexpr(&self, x: &SExpr) -> Option<KRef> {
        match &x.kind {
            SExprKind::ResolvedSym(_, DefRef::Fn(r)) => Some(*r),
            _ => x.as_sym().map(|s| self.resolve_fn(s)),
        }
    }

    fn resolve_global_sexpr(&self, x: &SExpr) -> Option<KRef> {
        match &x.kind {
            SExprKind::ResolvedSym(_, DefRef::Global(r)) => Some(*r),
            SExprKind::ResolvedSym(_, _) => None,
            SExprKind::Symbol(s) => self.resolve_global(s),
            _ => None,
        }
    }

    fn resolve_dispatch_table_sexpr(&self, x: &SExpr) -> Option<KRef> {
        match &x.kind {
            SExprKind::ResolvedSym(_, DefRef::DispatchTable(r)) => Some(*r),
            SExprKind::ResolvedSym(_, _) => None,
            SExprKind::Symbol(s) => self.resolve_dispatch_table(s),
            _ => None,
        }
    }

    fn resolve_struct(&self, name: &str) -> Option<KRef> {
        if self.local_structs.contains(name) {
            Some(KRef::qualified(self.mod_path, name))
        } else {
            self.imp
                .structs
                .get(name)
                .or_else(|| self.trans_types.structs.get(name))
                .cloned()
        }
    }

    fn resolve_union(&self, name: &str) -> Option<KRef> {
        if self.local_unions.contains(name) {
            Some(KRef::qualified(self.mod_path, name))
        } else {
            self.imp
                .unions
                .get(name)
                .or_else(|| self.trans_types.unions.get(name))
                .cloned()
        }
    }

    fn resolve_variant(&self, tag: &str) -> Option<(KRef, String)> {
        if let Some(u) = self.local_variants.get(tag) {
            Some((u.clone(), tag.to_string()))
        } else {
            self.imp.variants.get(tag).cloned()
        }
    }

    fn resolve_effect(&self, name: &str) -> KRef {
        if name == "Suspend" || name == "SuspendWait" {
            KRef::local(name)
        } else if self.local_effects.contains(name) {
            KRef::qualified(self.mod_path, name)
        } else if let Some(r) = self.imp.effects.get(name) {
            r.clone()
        } else {
            KRef::qualified(self.mod_path, name)
        }
    }

    fn resolve_actor(&self, name: &str) -> KRef {
        if self.local_actors.contains(name) {
            KRef::qualified(self.mod_path, name)
        } else if let Some(r) = self.imp.actors.get(name) {
            r.clone()
        } else {
            KRef::qualified(self.mod_path, name)
        }
    }

    fn resolve_fn(&self, name: &str) -> KRef {
        if self.local_fns.contains(name) {
            KRef::qualified(self.mod_path, name)
        } else if let Some(r) = self.imp.fns.get(name) {
            r.clone()
        } else {
            KRef::qualified(self.mod_path, name)
        }
    }

    fn resolve_const(&self, name: &str) -> Option<KRef> {
        if self.local_consts.contains(name) {
            Some(KRef::qualified(self.mod_path, name))
        } else {
            self.imp.consts.get(name).cloned()
        }
    }

    fn resolve_global(&self, name: &str) -> Option<KRef> {
        if self.local_globals.contains(name) {
            Some(KRef::qualified(self.mod_path, name))
        } else {
            self.imp.globals.get(name).cloned()
        }
    }

    fn resolve_dispatch_table(&self, name: &str) -> Option<KRef> {
        if self.local_dispatch_tables.contains(name) {
            Some(KRef::qualified(self.mod_path, name))
        } else {
            self.imp.dispatch_tables.get(name).cloned()
        }
    }

    fn parse_define_dispatch_table(
        &self,
        xs: &[SExpr],
        loc: &Loc,
    ) -> Result<DDispatchTable, String> {
        // (define-dispatch-table Name [#:cc preserve-none|fast] (fn0 fn1 ...))
        if xs.len() < 3 {
            return Err(format!(
                "bedrock [parse]: {}: expected (define-dispatch-table Name [#:cc ...] (fn0 ...))",
                loc
            ));
        }
        let name = xs[1]
            .as_sym()
            .ok_or_else(|| {
                format!(
                    "bedrock [parse]: {}: define-dispatch-table expects name symbol",
                    xs[1].loc
                )
            })?
            .to_string();
        let mut cc = CallConv::Default;
        let mut cc_explicit = false;
        let mut idx = 2usize;
        if xs.get(idx).and_then(|x| x.as_kw()) == Some("cc") {
            let cc_sym = xs
                .get(idx + 1)
                .and_then(|x| x.as_sym())
                .ok_or_else(|| {
                    format!(
                        "bedrock [parse]: {}: #:cc requires `preserve-none` or `fast`",
                        xs[idx].loc
                    )
                })?;
            cc = match cc_sym {
                "preserve-none" => CallConv::PreserveNone,
                "fast" => CallConv::Default,
                _ => {
                    return Err(format!(
                        "bedrock [parse]: {}: unknown calling convention `{}` (expected `preserve-none` or `fast`)",
                        xs[idx + 1].loc, cc_sym
                    ))
                }
            };
            cc_explicit = true;
            idx += 2;
        }
        if idx + 1 != xs.len() {
            return Err(format!(
                "bedrock [parse]: {}: malformed define-dispatch-table `{}` (expected entry list)",
                loc, name
            ));
        }
        let entry_list = xs[idx].as_list().ok_or_else(|| {
            format!(
                "bedrock [parse]: {}: define-dispatch-table `{}` expects parenthesized list of function names",
                xs[idx].loc, name
            )
        })?;
        if entry_list.is_empty() {
            return Err(format!(
                "bedrock [parse]: {}: define-dispatch-table `{}` must have at least one entry",
                loc, name
            ));
        }
        let mut entries = Vec::with_capacity(entry_list.len());
        for item in entry_list {
            let fref = self.resolve_fn_sexpr(item).ok_or_else(|| {
                format!(
                    "bedrock [parse]: {}: dispatch table entry must be a function name",
                    item.loc
                )
            })?;
            entries.push(fref);
        }
        Ok(DDispatchTable {
            name,
            cc,
            cc_explicit,
            entries,
            params: Vec::new(),
            ret_ty: Type::Unit,
            requires: Vec::new(),
            ensures: Vec::new(),
            effects: Vec::new(),
            target: Vec::new(),
            loc: loc.clone(),
        })
    }

    fn parse_align_val(&self, x: &SExpr) -> Result<usize, String> {
        let n = x.as_int().ok_or_else(|| {
            format!(
                "bedrock [parse]: {}: #:align requires a power-of-2 integer <= 4096",
                x.loc
            )
        })?;
        if n <= 0 || n > 4096 || (n & (n - 1)) != 0 {
            return Err(format!(
                "bedrock [parse]: {}: #:align requires a power-of-2 positive integer <= 4096, got {}",
                x.loc, n
            ));
        }
        Ok(n as usize)
    }

    fn parse_field(&self, x: &SExpr, pctx: &PCtx) -> Result<KField, String> {
        let fl = x
            .as_list()
            .ok_or_else(|| format!("bedrock [parse]: {}: expected field [name : type]", x.loc))?;
        if fl.len() == 3 && fl[1].as_sym() == Some(":") {
            let name = fl[0]
                .as_sym()
                .ok_or_else(|| format!("bedrock [parse]: {}: expected field name", fl[0].loc))?;
            let ty = self.parse_type(&fl[2], pctx)?;
            Ok(KField {
                name: name.to_string(),
                ty,
                align: None,
                inline: false,
            })
        } else if fl.len() == 4 && fl[1].as_sym() == Some(":") && fl[3].as_kw() == Some("inline") {
            let name = fl[0]
                .as_sym()
                .ok_or_else(|| format!("bedrock [parse]: {}: expected field name", fl[0].loc))?;
            let ty = self.parse_type(&fl[2], pctx)?;
            Ok(KField {
                name: name.to_string(),
                ty,
                align: None,
                inline: true,
            })
        } else if fl.len() == 5 && fl[1].as_sym() == Some(":") && fl[3].as_kw() == Some("align") {
            let name = fl[0]
                .as_sym()
                .ok_or_else(|| format!("bedrock [parse]: {}: expected field name", fl[0].loc))?;
            let ty = self.parse_type(&fl[2], pctx)?;
            let al = self.parse_align_val(&fl[4])?;
            Ok(KField {
                name: name.to_string(),
                ty,
                align: Some(al),
                inline: false,
            })
        } else {
            Err(format!(
                "bedrock [parse]: {}: expected field [name : type], [name : type #:inline], or [name : type #:align N]",
                x.loc
            ))
        }
    }

    fn parse_type(&self, x: &SExpr, pctx: &PCtx) -> Result<Type, String> {
        match &x.kind {
            SExprKind::ResolvedSym(s, dref) => match dref {
                DefRef::Struct(r) => Ok(Type::Struct(*r, Vec::new())),
                DefRef::Union(r) => Ok(Type::Union(*r, Vec::new())),
                _ => Err(format!("bedrock [parse]: {}: unknown type `{}`", x.loc, s)),
            },
            SExprKind::Symbol(s) => {
                if let Some(p) = Type::from_prim_name(s) {
                    return Ok(p);
                }
                if s == "AtomicU64" {
                    return Ok(Type::AtomicU64);
                }
                if pctx.type_vars.contains(s) {
                    return Ok(Type::Var(s.clone()));
                }
                if let Some(r) = self.resolve_struct(s) {
                    return Ok(Type::Struct(r, Vec::new()));
                }
                if let Some(r) = self.resolve_union(s) {
                    return Ok(Type::Union(r, Vec::new()));
                }
                Err(format!("bedrock [parse]: {}: unknown type `{}`", x.loc, s))
            }
            SExprKind::List(xs) => {
                if let Some(first) = xs.first() {
                    if let Some(mdef) = self.lookup_macro(first, pctx) {
                        let (expanded, child_ctx) = self.expand_macro_step(&mdef, x, pctx)?;
                        return self.with_macro_depth(|| self.parse_type(&expanded, &child_ctx));
                    }
                }
                let head = xs.first().and_then(|e| e.as_sym()).ok_or_else(|| {
                    format!("bedrock [parse]: {}: invalid type {}", x.loc, x.short_desc())
                })?;
                match head {
                    "Array" if xs.len() == 3 => {
                        let elem = self.parse_type(&xs[1], pctx)?;
                        let len = xs[2].as_int().ok_or_else(|| {
                            format!("bedrock [parse]: {}: Array length must be integer", xs[2].loc)
                        })?;
                        if len < 0 {
                            return Err(format!(
                                "bedrock [parse]: {}: negative Array length {}",
                                xs[2].loc, len
                            ));
                        }
                        Ok(Type::Array(Box::new(elem), len as usize))
                    }
                    "Simd" if xs.len() == 3 => {
                        let elem = self.parse_type(&xs[1], pctx)?;
                        let lanes = xs[2].as_int().ok_or_else(|| {
                            format!("bedrock [parse]: {}: Simd lanes must be integer", xs[2].loc)
                        })?;
                        let ty = Type::Simd(Box::new(elem), lanes as usize);
                        if !ty.is_valid_simd() {
                            return Err(format!(
                                "bedrock [parse]: {}: invalid SIMD type {}",
                                x.loc, ty
                            ));
                        }
                        Ok(ty)
                    }
                    "Slice" if xs.len() == 3 => {
                        let elem = self.parse_type(&xs[1], pctx)?;
                        let len_ix = self.parse_ix(&xs[2], pctx)?;
                        Ok(Type::Slice(Box::new(elem), Box::new(len_ix)))
                    }
                    "Ptr" if xs.len() == 2 => Ok(Type::Ptr(Box::new(self.parse_type(&xs[1], pctx)?))),
                    "Box" if xs.len() == 2 => Ok(Type::Box(Box::new(self.parse_type(&xs[1], pctx)?))),
                    "Shared" if xs.len() == 2 => {
                        Ok(Type::Shared(Box::new(self.parse_type(&xs[1], pctx)?)))
                    }
                    "Arena" if xs.len() == 2 => {
                        let r = xs[1].as_sym().ok_or_else(|| {
                            format!("bedrock [parse]: {}: Arena expects region name", xs[1].loc)
                        })?;
                        Ok(Type::Arena(r.to_string()))
                    }
                    "In" if xs.len() == 3 => {
                        let r = xs[1].as_sym().ok_or_else(|| {
                            format!("bedrock [parse]: {}: In expects region name", xs[1].loc)
                        })?;
                        let elem = self.parse_type(&xs[2], pctx)?;
                        Ok(Type::In(r.to_string(), Box::new(elem)))
                    }
                    "AtomicPtr" if xs.len() == 2 => {
                        Ok(Type::AtomicPtr(Box::new(self.parse_type(&xs[1], pctx)?)))
                    }
                    "MaybeUninit" if xs.len() == 2 => {
                        Ok(Type::MaybeUninit(Box::new(self.parse_type(&xs[1], pctx)?)))
                    }
                    "Ref" if xs.len() == 2 => {
                        Ok(Type::Ref(Box::new(self.parse_type(&xs[1], pctx)?)))
                    }
                    "Mut" if xs.len() == 2 => {
                        Ok(Type::Mut(Box::new(self.parse_type(&xs[1], pctx)?)))
                    }
                    "Actor" if xs.len() == 2 => {
                        let aref = self.resolve_actor_sexpr(&xs[1]).ok_or_else(|| {
                            format!("bedrock [parse]: {}: Actor expects actor name", xs[1].loc)
                        })?;
                        Ok(Type::Actor(aref))
                    }
                    "Fn" => {
                        let mut qual = FnQual::NONE;
                        let mut idx = 1usize;
                        while let Some(kw) = xs.get(idx).and_then(|e| e.as_kw()) {
                            match kw {
                                "no-suspend" => {
                                    if qual.no_suspend {
                                        return Err(format!(
                                            "bedrock [parse]: {}: duplicate `#:no-suspend` in `Fn` type",
                                            xs[idx].loc
                                        ));
                                    }
                                    qual.no_suspend = true;
                                    idx += 1;
                                }
                                "send" => {
                                    if qual.send {
                                        return Err(format!(
                                            "bedrock [parse]: {}: duplicate `#:send` in `Fn` type",
                                            xs[idx].loc
                                        ));
                                    }
                                    qual.send = true;
                                    idx += 1;
                                }
                                "static" => {
                                    if qual.static_cap {
                                        return Err(format!(
                                            "bedrock [parse]: {}: duplicate `#:static` in `Fn` type",
                                            xs[idx].loc
                                        ));
                                    }
                                    qual.static_cap = true;
                                    idx += 1;
                                }
                                other => {
                                    return Err(format!(
                                        "bedrock [parse]: {}: unknown qualifier `#:{} ` in `Fn` type (expected `#:no-suspend`, `#:send`, or `#:static`)",
                                        xs[idx].loc, other
                                    ));
                                }
                            }
                        }
                        let fn_rest = &xs[idx..];
                        if fn_rest.len() != 3 || fn_rest[1].as_sym() != Some("->") {
                            return Err(format!(
                                "bedrock [parse]: {}: expected `(Fn [#:no-suspend] [#:send] [#:static] (param ...) -> ret)`, got {}",
                                x.loc,
                                x.short_desc()
                            ));
                        }
                        let plist = fn_rest[0].as_list().ok_or_else(|| {
                            format!(
                                "bedrock [parse]: {}: Fn expects parameter list",
                                fn_rest[0].loc
                            )
                        })?;
                        let mut fctx = pctx.clone();
                        let mut raw_ps = Vec::with_capacity(plist.len());
                        for (idx, p) in plist.iter().enumerate() {
                            let (pname_opt, mode, ty_stx) = self.split_param_maybe_unnamed(p)?;
                            let pname = match pname_opt {
                                Some(n) => {
                                    fctx.bind_exact(&n);
                                    n
                                }
                                None => format!("_p{}", idx),
                            };
                            raw_ps.push((pname, mode, ty_stx));
                        }
                        let mut params = Vec::with_capacity(raw_ps.len());
                        for (pname, mode, ty_stx) in raw_ps {
                            let ty = self.parse_type(ty_stx, &fctx)?;
                            params.push(KParam {
                                name: pname,
                                mode,
                                ty,
                                scoped_to: None,
                            });
                        }
                        let ret = self.parse_type(&fn_rest[2], &fctx)?;
                        Ok(Type::Fn(params, Box::new(ret), qual))
                    }
                    "CFn" => {
                        if xs.len() != 4 || xs[2].as_sym() != Some("->") {
                            return Err(format!(
                                "bedrock [parse]: {}: expected `(CFn (T1 ...) -> R)`, got {}",
                                x.loc,
                                x.short_desc()
                            ));
                        }
                        let plist = xs[1].as_list().ok_or_else(|| {
                            format!(
                                "bedrock [parse]: {}: CFn expects parameter type list",
                                xs[1].loc
                            )
                        })?;
                        let mut params = Vec::with_capacity(plist.len());
                        for p in plist {
                            params.push(self.parse_type(p, pctx)?);
                        }
                        let ret = self.parse_type(&xs[3], pctx)?;
                        Ok(Type::CFn(params, Box::new(ret)))
                    }
                    other => {
                        let mut targs = Vec::with_capacity(xs.len() - 1);
                        for a in &xs[1..] {
                            targs.push(self.parse_type(a, pctx)?);
                        }
                        if let Some(r) = self.resolve_struct_sexpr(&xs[0]) {
                            return Ok(Type::Struct(r, targs));
                        }
                        if let Some(r) = self.resolve_union_sexpr(&xs[0]) {
                            return Ok(Type::Union(r, targs));
                        }
                        Err(format!(
                            "bedrock [parse]: {}: unknown generic type `{}`",
                            x.loc, other
                        ))
                    }
                }
            }
            _ => Err(format!(
                "bedrock [parse]: {}: invalid type {}",
                x.loc,
                x.short_desc()
            )),
        }
    }

    fn split_mode_type<'b>(&self, ty_stx: &'b SExpr) -> (Mode, &'b SExpr) {
        if let Some(tl) = ty_stx.as_list() {
            if tl.len() == 2 && tl[0].as_sym() == Some("Ref") {
                return (Mode::Ref, &tl[1]);
            }
            if tl.len() == 2 && tl[0].as_sym() == Some("Mut") {
                return (Mode::Mut, &tl[1]);
            }
        }
        (Mode::Owned, ty_stx)
    }

    fn split_param_maybe_unnamed<'b>(
        &self,
        x: &'b SExpr,
    ) -> Result<(Option<String>, Mode, &'b SExpr), String> {
        if let Some(pl) = x.as_list() {
            if pl.len() == 3 && pl[1].as_sym() == Some(":") {
                let name = pl[0]
                    .as_sym()
                    .ok_or_else(|| {
                        format!(
                            "bedrock [parse]: {}: parameter name must be symbol",
                            pl[0].loc
                        )
                    })?
                    .to_string();
                let (mode, inner) = self.split_mode_type(&pl[2]);
                return Ok((Some(name), mode, inner));
            }
        }
        let (mode, inner) = self.split_mode_type(x);
        Ok((None, mode, inner))
    }

    fn split_param<'b>(&self, x: &'b SExpr) -> Result<(String, Mode, &'b SExpr), String> {
        let pl = x
            .as_list()
            .ok_or_else(|| format!("bedrock [parse]: {}: expected [name : Type]", x.loc))?;
        if pl.len() != 3 || pl[1].as_sym() != Some(":") {
            return Err(format!(
                "bedrock [parse]: {}: expected [name : Type], got {}",
                x.loc,
                x.short_desc()
            ));
        }
        let name = pl[0]
            .as_sym()
            .ok_or_else(|| format!("bedrock [parse]: {}: parameter name must be symbol", pl[0].loc))?
            .to_string();
        let (mode, inner) = self.split_mode_type(&pl[2]);
        Ok((name, mode, inner))
    }

    fn split_fn_param<'b>(
        &self,
        x: &'b SExpr,
        allow_scoped_to: bool,
    ) -> Result<(String, Mode, &'b SExpr, Option<String>), String> {
        let pl = x
            .as_list()
            .ok_or_else(|| format!("bedrock [parse]: {}: expected [name : Type]", x.loc))?;
        if pl.len() < 3 || pl[1].as_sym() != Some(":") {
            return Err(format!(
                "bedrock [parse]: {}: expected [name : Type], got {}",
                x.loc,
                x.short_desc()
            ));
        }
        let name = pl[0]
            .as_sym()
            .ok_or_else(|| format!("bedrock [parse]: {}: parameter name must be symbol", pl[0].loc))?
            .to_string();
        let (mode, inner) = self.split_mode_type(&pl[2]);
        let mut scoped_to: Option<String> = None;
        let mut idx = 3usize;
        while idx < pl.len() {
            match pl[idx].as_kw() {
                Some("scoped-to") => {
                    if !allow_scoped_to {
                        return Err(format!(
                            "bedrock [parse]: {}: `#:scoped-to` is only allowed on `define-fn` parameters",
                            pl[idx].loc
                        ));
                    }
                    if scoped_to.is_some() {
                        return Err(format!(
                            "bedrock [parse]: {}: duplicate `#:scoped-to` on parameter `{}`",
                            pl[idx].loc, name
                        ));
                    }
                    let target = pl
                        .get(idx + 1)
                        .and_then(|e| e.as_sym())
                        .ok_or_else(|| {
                            format!(
                                "bedrock [parse]: {}: `#:scoped-to` expects a parameter name identifier",
                                pl[idx].loc
                            )
                        })?;
                    scoped_to = Some(target.to_string());
                    idx += 2;
                }
                Some(other) => {
                    return Err(format!(
                        "bedrock [parse]: {}: unknown parameter option `#:{} ` on parameter `{}`",
                        pl[idx].loc, other, name
                    ));
                }
                None => {
                    return Err(format!(
                        "bedrock [parse]: {}: unexpected trailing token {} in parameter `{}` (expected `[name : Type]` or `[name : Type #:scoped-to scope]`)",
                        pl[idx].loc,
                        pl[idx].short_desc(),
                        name
                    ));
                }
            }
        }
        Ok((name, mode, inner, scoped_to))
    }

    fn parse_ix(&self, x: &SExpr, pctx: &PCtx) -> Result<Ix, String> {
        match &x.kind {
            SExprKind::Int(n) => Ok(Ix::Lit(*n, 64)),
            SExprKind::ResolvedSym(s, dref) => {
                let name = match dref {
                    DefRef::Local(u) => u.clone(),
                    DefRef::Const(cref) => cref.name.to_string(),
                    _ => s.clone(),
                };
                Ok(Ix::Var(name, 64, false))
            }
            SExprKind::Symbol(s) => {
                let name = if let Some(local) = pctx.locals.get(s) {
                    local.clone()
                } else if let Some(cref) = self.resolve_const(s) {
                    cref.name.to_string()
                } else {
                    s.clone()
                };
                Ok(Ix::Var(name, 64, false))
            }
            SExprKind::List(xs) => {
                if let Some(first) = xs.first() {
                    if let Some(mdef) = self.lookup_macro(first, pctx) {
                        let (expanded, child_ctx) = self.expand_macro_step(&mdef, x, pctx)?;
                        return self.with_macro_depth(|| self.parse_ix(&expanded, &child_ctx));
                    }
                }
                let head = xs.first().and_then(|e| e.as_sym()).ok_or_else(|| {
                    format!("bedrock [parse]: {}: invalid index expression", x.loc)
                })?;
                match head {
                    "field" if xs.len() == 3 => {
                        let fname = xs[2].as_sym().ok_or_else(|| {
                            format!("bedrock [parse]: {}: expected field name in index `(field ...)`", xs[2].loc)
                        })?;
                        let base = self.parse_ix(&xs[1], pctx)?;
                        match base {
                            Ix::Var(root, _, _) => Ok(Ix::field(root, vec![fname.to_string()], 64, false)),
                            Ix::Field(mut f) => {
                                f.fields.push(fname.to_string());
                                Ok(Ix::Field(f))
                            }
                            _ => Err(format!(
                                "bedrock [parse]: {}: index `(field ...)` target must be a variable or nested field path",
                                xs[1].loc
                            )),
                        }
                    }
                    "sizeof" if xs.len() == 2 => {
                        let t = self.parse_type(&xs[1], pctx)?;
                        Ok(Ix::SizeOf(Box::new(t)))
                    }
                    "-" if xs.len() == 2 => {
                        let a = self.parse_ix(&xs[1], pctx)?;
                        Ok(Ix::UnOp(IxUnOp::Neg, Box::new(a), 64))
                    }
                    "bitnot" | "neg" if xs.len() == 2 => {
                        let a = self.parse_ix(&xs[1], pctx)?;
                        let op = if head == "bitnot" {
                            IxUnOp::BitNot
                        } else {
                            IxUnOp::Neg
                        };
                        Ok(Ix::UnOp(op, Box::new(a), 64))
                    }
                    "zext" | "sext" | "trunc" if xs.len() == 3 => {
                        let to_ty = self.parse_type(&xs[1], pctx)?;
                        let to_w = match to_ty {
                            Type::Int(w, _) => w,
                            _ => {
                                return Err(format!(
                                    "bedrock [parse]: {}: expected int type in index cast",
                                    xs[1].loc
                                ))
                            }
                        };
                        let a = self.parse_ix(&xs[2], pctx)?;
                        let fw = a.width();
                        let op = match head {
                            "zext" => IxCastOp::Zext,
                            "sext" => IxCastOp::Sext,
                            _ => IxCastOp::Trunc,
                        };
                        Ok(Ix::Cast(op, Box::new(a), fw, to_w))
                    }
                    "+" | "-" | "*" | "bitand" | "bitor" | "bitxor" | "shl" | "shr"
                        if xs.len() >= 3 =>
                    {
                        let op = match head {
                            "+" => IxBinOp::Add,
                            "-" => IxBinOp::Sub,
                            "*" => IxBinOp::Mul,
                            "bitand" => IxBinOp::BitAnd,
                            "bitor" => IxBinOp::BitOr,
                            "bitxor" => IxBinOp::BitXor,
                            "shl" => IxBinOp::Shl,
                            _ => IxBinOp::LShr,
                        };
                        let mut acc = self.parse_ix(&xs[1], pctx)?;
                        for arg in &xs[2..] {
                            let r = self.parse_ix(arg, pctx)?;
                            acc = Ix::BinOp(op, Box::new(acc), Box::new(r), 64);
                        }
                        Ok(acc)
                    }
                    _ => Err(format!(
                        "bedrock [parse]: {}: unsupported index expression `{}`",
                        x.loc, head
                    )),
                }
            }
            _ => Err(format!(
                "bedrock [parse]: {}: invalid index expression {}",
                x.loc,
                x.short_desc()
            )),
        }
    }

    fn parse_ip(&self, x: &SExpr, pctx: &PCtx) -> Result<Ip, String> {
        match &x.kind {
            SExprKind::Bool(b) => Ok(Ip::Bool(*b)),
            SExprKind::Symbol(s) if s == "true" => Ok(Ip::Bool(true)),
            SExprKind::Symbol(s) if s == "false" => Ok(Ip::Bool(false)),
            SExprKind::List(xs) => {
                if let Some(first) = xs.first() {
                    if let Some(mdef) = self.lookup_macro(first, pctx) {
                        let (expanded, child_ctx) = self.expand_macro_step(&mdef, x, pctx)?;
                        return self.with_macro_depth(|| self.parse_ip(&expanded, &child_ctx));
                    }
                }
                let head = xs.first().and_then(|e| e.as_sym()).ok_or_else(|| {
                    format!("bedrock [parse]: {}: invalid index predicate", x.loc)
                })?;
                match head {
                    "and" => {
                        let mut ps = Vec::new();
                        for a in &xs[1..] {
                            ps.push(self.parse_ip(a, pctx)?);
                        }
                        Ok(Ip::And(ps))
                    }
                    "or" => {
                        let mut ps = Vec::new();
                        for a in &xs[1..] {
                            ps.push(self.parse_ip(a, pctx)?);
                        }
                        Ok(Ip::Or(ps))
                    }
                    "not" if xs.len() == 2 => Ok(Ip::Not(Box::new(self.parse_ip(&xs[1], pctx)?))),
                    "no-ovf" => {
                        if xs.len() != 4 {
                            return Err(format!(
                                "bedrock [parse]: {}: `no-ovf` expects `(no-ovf op a b)`",
                                x.loc
                            ));
                        }
                        let op_sym = xs[1].as_sym().ok_or_else(|| {
                            format!(
                                "bedrock [parse]: {}: `no-ovf` expects `+`, `-`, or `*` as operator",
                                xs[1].loc
                            )
                        })?;
                        let no_ovf_op = match op_sym {
                            "+" => NoOvfOp::Add,
                            "-" => NoOvfOp::Sub,
                            "*" => NoOvfOp::Mul,
                            other => {
                                return Err(format!(
                                    "bedrock [parse]: {}: unsupported `no-ovf` operator `{}` (expected `+`, `-`, or `*`)",
                                    xs[1].loc, other
                                ));
                            }
                        };
                        let l = self.parse_ix(&xs[2], pctx)?;
                        let r = self.parse_ix(&xs[3], pctx)?;
                        Ok(Ip::NoOvf(no_ovf_op, l, r, 64, false))
                    }
                    "cpu-has?" if xs.len() >= 2 => {
                        let mut names = Vec::new();
                        for a in &xs[1..] {
                            let s = a.as_sym().ok_or_else(|| {
                                format!("bedrock [parse]: {}: expected CPU feature name", a.loc)
                            })?;
                            names.push(s.to_string());
                        }
                        let mask: i128 = cpu_feature_closure(&names)
                            .into_iter()
                            .fold(0i128, |m, id| m | (1i128 << (id as u32)));
                        Ok(Ip::Cmp(
                            IxCmpOp::Eq,
                            Ix::BinOp(
                                IxBinOp::BitAnd,
                                Box::new(Ix::Var("__cpu_features".into(), 64, false)),
                                Box::new(Ix::Lit(mask, 64)),
                                64,
                            ),
                            Ix::Lit(mask, 64),
                            false,
                        ))
                    }
                    "=" | "!=" | "<" | "<=" | ">" | ">=" if xs.len() == 3 => {
                        let op = match head {
                            "=" => IxCmpOp::Eq,
                            "!=" => IxCmpOp::Ne,
                            "<" => IxCmpOp::Lt,
                            "<=" => IxCmpOp::Le,
                            ">" => IxCmpOp::Gt,
                            _ => IxCmpOp::Ge,
                        };
                        let l = self.parse_ix(&xs[1], pctx)?;
                        let r = self.parse_ix(&xs[2], pctx)?;
                        Ok(Ip::Cmp(op, l, r, false))
                    }
                    _ => Err(format!(
                        "bedrock [parse]: {}: unsupported index predicate `{}`",
                        x.loc, head
                    )),
                }
            }
            _ => Err(format!(
                "bedrock [parse]: {}: invalid index predicate {}",
                x.loc,
                x.short_desc()
            )),
        }
    }

    fn parse_define_struct(&self, xs: &[SExpr], loc: &Loc) -> Result<DStruct, String> {
        let name = xs
            .get(1)
            .and_then(|x| x.as_sym())
            .ok_or_else(|| format!("bedrock [parse]: {}: define-struct needs name", loc))?
            .to_string();
        let mut pctx = PCtx::new();
        let mut forall = Vec::new();
        let mut layout = StructLayoutKind::C;
        let mut drop_fn = None;
        let mut linear = false;
        let mut send = false;
        let mut static_zero = false;
        let mut align = None;
        let mut derives: Vec<DeriveKind> = Vec::new();
        let mut inv_sexpr: Option<&SExpr> = None;
        let mut i = 2;
        while i < xs.len() {
            match xs[i].as_kw() {
                Some("forall") => {
                    let fl = xs
                        .get(i + 1)
                        .and_then(|x| x.as_list())
                        .ok_or_else(|| format!("bedrock [parse]: {}: #:forall expects list", loc))?;
                    for v in fl {
                        let s = v.as_sym().ok_or_else(|| {
                            format!("bedrock [parse]: {}: type var must be symbol", v.loc)
                        })?;
                        forall.push(s.to_string());
                        pctx.type_vars.insert(s.to_string());
                    }
                    i += 2;
                }
                Some("layout") => {
                    let l = xs.get(i + 1).and_then(|x| x.as_sym()).ok_or_else(|| {
                        format!("bedrock [parse]: {}: #:layout expects c|packed|opaque|union", loc)
                    })?;
                    layout = match l {
                        "c" => StructLayoutKind::C,
                        "packed" => StructLayoutKind::Packed,
                        "opaque" => StructLayoutKind::Opaque,
                        "union" => StructLayoutKind::Union,
                        _ => {
                            return Err(format!(
                                "bedrock [parse]: {}: unknown layout `{}`",
                                loc, l
                            ))
                        }
                    };
                    i += 2;
                }
                Some("drop") => {
                    let dref = xs
                        .get(i + 1)
                        .and_then(|x| self.resolve_fn_sexpr(x))
                        .ok_or_else(|| {
                            format!("bedrock [parse]: {}: #:drop expects fn name", loc)
                        })?;
                    drop_fn = Some(dref);
                    i += 2;
                }
                Some("linear") => {
                    linear = true;
                    i += 1;
                }
                Some("send") => {
                    if !self.has_unsafe {
                        return Err(format!(
                            "bedrock [parse]: {}: struct `{}` cannot be marked `#:send` without `(require bedrock/unsafe)`",
                            loc, name
                        ));
                    }
                    send = true;
                    i += 1;
                }
                Some("static-zero") => {
                    static_zero = true;
                    i += 1;
                }
                Some("align") => {
                    let v = xs.get(i + 1).ok_or_else(|| {
                        format!("bedrock [parse]: {}: #:align requires integer", loc)
                    })?;
                    align = Some(self.parse_align_val(v)?);
                    i += 2;
                }
                Some("derive") => {
                    let dv = xs.get(i + 1).ok_or_else(|| {
                        format!("bedrock [parse]: {}: #:derive expects derive name or list (clone eq hash)", loc)
                    })?;
                    parse_derive_spec(dv, &mut derives, loc)?;
                    i += 2;
                }
                Some("invariant") => {
                    let inv_x = xs.get(i + 1).ok_or_else(|| {
                        format!("bedrock [parse]: {}: #:invariant expects predicate", loc)
                    })?;
                    if inv_sexpr.is_some() {
                        return Err(format!(
                            "bedrock [parse]: {}: duplicate #:invariant on struct `{}`",
                            loc, name
                        ));
                    }
                    inv_sexpr = Some(inv_x);
                    i += 2;
                }
                _ => break,
            }
        }
        let mut fields = Vec::new();
        for f in &xs[i..] {
            fields.push(self.parse_field(f, &pctx)?);
        }
        let invariant = if let Some(inv_x) = inv_sexpr {
            let mut inv_ctx = pctx.clone();
            for f in &fields {
                inv_ctx.locals.insert(f.name.clone(), f.name.clone());
            }
            Some(self.parse_ip(inv_x, &inv_ctx)?)
        } else {
            None
        };
        if matches!(layout, StructLayoutKind::Packed | StructLayoutKind::Opaque)
            && (align.is_some() || fields.iter().any(|f| f.align.is_some()))
        {
            let lay_str = match layout {
                StructLayoutKind::Packed => "packed",
                StructLayoutKind::Opaque => "opaque",
                StructLayoutKind::C | StructLayoutKind::Union => unreachable!(),
            };
            return Err(format!(
                "bedrock [parse]: {}: #:align is not allowed on #:layout {} struct `{}`",
                loc, lay_str, name
            ));
        }
        if layout == StructLayoutKind::Union && drop_fn.is_some() {
            return Err(format!(
                "bedrock [parse]: {}: #:drop is not allowed on #:layout union struct `{}`",
                loc, name
            ));
        }
        if matches!(layout, StructLayoutKind::Union | StructLayoutKind::Opaque)
            && invariant.is_some()
        {
            let lay_str = match layout {
                StructLayoutKind::Union => "union",
                StructLayoutKind::Opaque => "opaque",
                _ => unreachable!(),
            };
            return Err(format!(
                "bedrock [parse]: {}: #:invariant is not allowed on #:layout {} struct `{}`",
                loc, lay_str, name
            ));
        }
        if static_zero && drop_fn.is_some() && !self.has_unsafe {
            return Err(format!(
                "bedrock [parse]: {}: #:drop struct `{}` cannot be marked `#:static-zero` without `(require bedrock/unsafe)`",
                loc, name
            ));
        }
        if linear {
            if drop_fn.is_some() {
                return Err(format!(
                    "bedrock [parse]: {}: #:linear struct `{}` cannot also have `#:drop` (linear types must be explicitly consumed via `destruct-struct`)",
                    loc, name
                ));
            }
            if matches!(layout, StructLayoutKind::Union | StructLayoutKind::Opaque) {
                let lay_str = match layout {
                    StructLayoutKind::Union => "union",
                    StructLayoutKind::Opaque => "opaque",
                    _ => unreachable!(),
                };
                return Err(format!(
                    "bedrock [parse]: {}: #:linear is not allowed on #:layout {} struct `{}`",
                    loc, lay_str, name
                ));
            }
            if static_zero {
                return Err(format!(
                    "bedrock [parse]: {}: #:linear struct `{}` cannot be marked `#:static-zero`",
                    loc, name
                ));
            }
        }
        if !derives.is_empty() {
            if matches!(layout, StructLayoutKind::Union | StructLayoutKind::Opaque) {
                let lay_str = match layout {
                    StructLayoutKind::Union => "union",
                    StructLayoutKind::Opaque => "opaque",
                    _ => unreachable!(),
                };
                return Err(format!(
                    "bedrock [parse]: {}: #:derive is not allowed on #:layout {} struct `{}`",
                    loc, lay_str, name
                ));
            }
            if linear && derives.contains(&DeriveKind::Clone) {
                return Err(format!(
                    "bedrock [parse]: {}: cannot #:derive `clone` on #:linear struct `{}` (linear types cannot be duplicated)",
                    loc, name
                ));
            }
        }
        Ok(DStruct {
            name,
            forall,
            layout,
            drop_fn,
            linear,
            fields,
            invariant,
            send,
            static_zero,
            align,
            derives,
            loc: loc.clone(),
        })
    }

    fn parse_define_union(&self, xs: &[SExpr], loc: &Loc) -> Result<DUnion, String> {
        let name = xs
            .get(1)
            .and_then(|x| x.as_sym())
            .ok_or_else(|| format!("bedrock [parse]: {}: define-union needs name", loc))?
            .to_string();
        let mut pctx = PCtx::new();
        let mut forall = Vec::new();
        let mut derives: Vec<DeriveKind> = Vec::new();
        let mut i = 2;
        while i < xs.len() {
            match xs[i].as_kw() {
                Some("forall") => {
                    let fl = xs
                        .get(i + 1)
                        .and_then(|x| x.as_list())
                        .ok_or_else(|| format!("bedrock [parse]: {}: #:forall expects list", loc))?;
                    for v in fl {
                        let s = v.as_sym().ok_or_else(|| {
                            format!("bedrock [parse]: {}: type var must be symbol", v.loc)
                        })?;
                        forall.push(s.to_string());
                        pctx.type_vars.insert(s.to_string());
                    }
                    i += 2;
                }
                Some("derive") => {
                    let dv = xs.get(i + 1).ok_or_else(|| {
                        format!("bedrock [parse]: {}: #:derive expects derive name or list (clone eq hash)", loc)
                    })?;
                    parse_derive_spec(dv, &mut derives, loc)?;
                    i += 2;
                }
                _ => break,
            }
        }
        let mut variants = Vec::new();
        for v in &xs[i..] {
            if let Some(tag) = v.as_sym() {
                variants.push(KVariant {
                    tag: tag.to_string(),
                    fields: Vec::new(),
                });
            } else {
                let vl = v.as_list().ok_or_else(|| {
                    format!(
                        "bedrock [parse]: {}: expected variant list or symbol",
                        v.loc
                    )
                })?;
                let tag = vl
                    .first()
                    .and_then(|x| x.as_sym())
                    .ok_or_else(|| format!("bedrock [parse]: {}: variant needs tag", v.loc))?
                    .to_string();
                let mut fields = Vec::new();
                for f in &vl[1..] {
                    fields.push(self.parse_field(f, &pctx)?);
                }
                variants.push(KVariant { tag, fields });
            }
        }
        Ok(DUnion {
            name,
            forall,
            variants,
            derives,
            loc: loc.clone(),
        })
    }

    fn parse_define_effect(&self, xs: &[SExpr], loc: &Loc) -> Result<DEffect, String> {
        let pctx = PCtx::new();
        // Form 1a: (define-effect Name #:abort)
        if xs.len() == 3 && xs[1].as_sym().is_some() && xs[2].as_kw() == Some("abort") {
            return Ok(DEffect {
                name: xs[1].as_sym().unwrap().to_string(),
                kind: EffectKind::Abort,
                is_taint: false,
                params: Vec::new(),
                ret_ty: Type::Never,
                requires: Vec::new(),
                loc: loc.clone(),
            });
        }
        // Form 1b: (define-effect Name #:taint)
        if xs.len() == 3 && xs[1].as_sym().is_some() && xs[2].as_kw() == Some("taint") {
            return Ok(DEffect {
                name: xs[1].as_sym().unwrap().to_string(),
                kind: EffectKind::Call,
                is_taint: true,
                params: Vec::new(),
                ret_ty: Type::Unit,
                requires: Vec::new(),
                loc: loc.clone(),
            });
        }
        // Form 2: (define-effect (Name [p : T] ...) [-> Ret] #:abort|#:call|#:resumable|#:taint)
        let hdr = xs
            .get(1)
            .and_then(|x| x.as_list())
            .ok_or_else(|| format!("bedrock [parse]: {}: malformed define-effect", loc))?;
        let name = hdr
            .first()
            .and_then(|x| x.as_sym())
            .ok_or_else(|| format!("bedrock [parse]: {}: effect needs name", loc))?
            .to_string();
        let mut pctx2 = pctx.clone();
        let mut raw_ps = Vec::new();
        for p in &hdr[1..] {
            let (pn, mode, ts) = self.split_param(p)?;
            pctx2.bind_exact(&pn);
            raw_ps.push((pn, mode, ts));
        }
        let mut params = Vec::new();
        for (pn, mode, ts) in raw_ps {
            params.push(KParam {
                name: pn,
                mode,
                ty: self.parse_type(ts, &pctx2)?,
                scoped_to: None,
            });
        }
        let mut i = 2;
        let mut ret_ty = None;
        let mut kind = None;
        let mut is_taint = false;
        let mut requires = Vec::new();
        while i < xs.len() {
            if xs[i].as_sym() == Some("->") {
                let r = xs.get(i + 1).ok_or_else(|| {
                    format!("bedrock [parse]: {}: missing return type after ->", loc)
                })?;
                ret_ty = Some(self.parse_type(r, &pctx2)?);
                i += 2;
            } else if let Some(kw) = xs[i].as_kw() {
                match kw {
                    "abort" => {
                        kind = Some(EffectKind::Abort);
                        i += 1;
                    }
                    "call" => {
                        kind = Some(EffectKind::Call);
                        i += 1;
                    }
                    "resumable" => {
                        kind = Some(EffectKind::Resumable);
                        i += 1;
                    }
                    "taint" => {
                        is_taint = true;
                        i += 1;
                    }
                    "requires" => {
                        let p = xs.get(i + 1).ok_or_else(|| {
                            format!("bedrock [parse]: {}: #:requires needs predicate", xs[i].loc)
                        })?;
                        requires.push(self.parse_ip(p, &pctx2)?);
                        i += 2;
                    }
                    other => {
                        return Err(format!(
                            "bedrock [parse]: {}: unknown effect clause #:{}",
                            xs[i].loc, other
                        ))
                    }
                }
            } else {
                return Err(format!(
                    "bedrock [parse]: {}: unexpected token in define-effect",
                    xs[i].loc
                ));
            }
        }
        if is_taint {
            if kind.is_some() {
                return Err(format!(
                    "bedrock [parse]: {}: `#:taint` effect `{}` cannot be combined with `#:abort`/`#:call`/`#:resumable`",
                    loc, name
                ));
            }
            if !params.is_empty() {
                return Err(format!(
                    "bedrock [parse]: {}: `#:taint` effect `{}` cannot take parameters",
                    loc, name
                ));
            }
            if let Some(ref r) = ret_ty {
                if *r != Type::Unit {
                    return Err(format!(
                        "bedrock [parse]: {}: `#:taint` effect `{}` must return `Unit`",
                        loc, name
                    ));
                }
            }
            return Ok(DEffect {
                name,
                kind: EffectKind::Call,
                is_taint: true,
                params: Vec::new(),
                ret_ty: Type::Unit,
                requires,
                loc: loc.clone(),
            });
        }
        let kind = kind.ok_or_else(|| {
            format!(
                "bedrock [parse]: {}: define-effect requires #:abort, #:call, #:resumable, or #:taint",
                loc
            )
        })?;
        let ret_ty = match (kind, ret_ty) {
            (EffectKind::Abort, None) => Type::Never,
            (_, Some(r)) => r,
            (_, None) => {
                return Err(format!(
                    "bedrock [parse]: {}: non-abort effect requires `-> Ret`",
                    loc
                ))
            }
        };
        Ok(DEffect {
            name,
            kind,
            is_taint: false,
            params,
            ret_ty,
            requires,
            loc: loc.clone(),
        })
    }

    fn parse_define_const(&self, xs: &[SExpr], loc: &Loc) -> Result<DConst, String> {
        // (define-const name : Type expr)
        if xs.len() != 5 || xs[2].as_sym() != Some(":") {
            return Err(format!(
                "bedrock [parse]: {}: expected (define-const name : Type init)",
                loc
            ));
        }
        let name = xs[1]
            .as_sym()
            .ok_or_else(|| format!("bedrock [parse]: {}: const name must be symbol", xs[1].loc))?
            .to_string();
        let mut pctx = PCtx::new();
        let ty = self.parse_type(&xs[3], &pctx)?;
        let init = self.parse_expr(&xs[4], &mut pctx)?;
        Ok(DConst {
            name,
            ty,
            init,
            loc: loc.clone(),
        })
    }

    fn parse_define_global(
        &self,
        xs: &[SExpr],
        scope: GlobalScope,
        loc: &Loc,
    ) -> Result<DGlobal, String> {
        // (define-static name : Type [init])
        // (define-thread-local name : Type [init])
        let kw = match scope {
            GlobalScope::Static => "define-static",
            GlobalScope::ThreadLocal => "define-thread-local",
        };
        if (xs.len() != 4 && xs.len() != 5) || xs[2].as_sym() != Some(":") {
            return Err(format!(
                "bedrock [parse]: {}: expected ({} name : Type [init])",
                loc, kw
            ));
        }
        let name = xs[1]
            .as_sym()
            .ok_or_else(|| format!("bedrock [parse]: {}: {} name must be symbol", xs[1].loc, kw))?
            .to_string();
        let mut pctx = PCtx::new();
        let ty = self.parse_type(&xs[3], &pctx)?;
        let init = if xs.len() == 5 {
            Some(self.parse_expr(&xs[4], &mut pctx)?)
        } else {
            None
        };
        Ok(DGlobal {
            name,
            scope,
            ty,
            init,
            loc: loc.clone(),
        })
    }

    fn parse_define_enum(&self, xs: &[SExpr], loc: &Loc) -> Result<Vec<DConst>, String> {
        // (define-enum [Name] : IntType item ...)
        // item := NAME | [NAME int-lit]
        let (ty_sexpr, items) = if xs.len() >= 4 && xs[1].as_sym() == Some(":") {
            (&xs[2], &xs[3..])
        } else if xs.len() >= 5
            && xs[1].as_sym().is_some()
            && xs[2].as_sym() == Some(":")
        {
            (&xs[3], &xs[4..])
        } else {
            return Err(format!(
                "bedrock [parse]: {}: expected (define-enum [Name] : IntType item ...)",
                loc
            ));
        };
        if items.is_empty() {
            return Err(format!(
                "bedrock [parse]: {}: define-enum requires at least one enumerator",
                loc
            ));
        }
        let pctx = PCtx::new();
        let ty = self.parse_type(ty_sexpr, &pctx)?;
        let Type::Int(w, signed) = ty else {
            return Err(format!(
                "bedrock [parse]: {}: define-enum type must be an integer type (u8..u64, i8..i64), got {}",
                ty_sexpr.loc, ty
            ));
        };
        let (lo, hi): (i128, i128) = if signed {
            (-(1i128 << (w - 1)), (1i128 << (w - 1)) - 1)
        } else if w >= 64 {
            (0, u64::MAX as i128)
        } else {
            (0, (1i128 << w) - 1)
        };
        let mut out = Vec::with_capacity(items.len());
        let mut seen: HashSet<String> = HashSet::new();
        let mut next_val: i128 = 0;
        for item in items {
            let (name, val) = if let Some(sym) = item.as_sym() {
                (sym.to_string(), next_val)
            } else if let Some(pair) = item.as_list() {
                if pair.len() != 2 {
                    return Err(format!(
                        "bedrock [parse]: {}: define-enum entry must be NAME or [NAME int-literal]",
                        item.loc
                    ));
                }
                let sym = pair[0].as_sym().ok_or_else(|| {
                    format!(
                        "bedrock [parse]: {}: define-enum entry name must be a symbol",
                        pair[0].loc
                    )
                })?;
                let v = match &pair[1].kind {
                    SExprKind::Int(n) => *n,
                    SExprKind::List(neg)
                        if neg.len() == 2
                            && neg[0].as_sym() == Some("-")
                            && matches!(neg[1].kind, SExprKind::Int(_)) =>
                    {
                        if let SExprKind::Int(n) = neg[1].kind {
                            -n
                        } else {
                            unreachable!()
                        }
                    }
                    _ => {
                        return Err(format!(
                            "bedrock [parse]: {}: define-enum explicit value for `{}` must be an integer literal",
                            pair[1].loc, sym
                        ));
                    }
                };
                (sym.to_string(), v)
            } else {
                return Err(format!(
                    "bedrock [parse]: {}: invalid define-enum entry (expected NAME or [NAME int-literal])",
                    item.loc
                ));
            };
            if !seen.insert(name.clone()) {
                return Err(format!(
                    "bedrock [parse]: {}: duplicate define-enum member `{}`",
                    item.loc, name
                ));
            }
            if val < lo || val > hi {
                return Err(format!(
                    "bedrock [parse]: {}: define-enum member `{}` value {} out of range [{}, {}] for `{}`",
                    item.loc, name, val, lo, hi, ty
                ));
            }
            next_val = val.checked_add(1).ok_or_else(|| {
                format!(
                    "bedrock [parse]: {}: define-enum counter overflow after `{}`",
                    item.loc, name
                )
            })?;
            out.push(DConst {
                name,
                ty: ty.clone(),
                init: Expr::new(ExprKind::Int(val), None, item.loc.clone()),
                loc: item.loc.clone(),
            });
        }
        Ok(out)
    }

    fn parse_fn_header(
        &self,
        hdr: &[SExpr],
        loc: &Loc,
        allow_scoped_to: bool,
    ) -> Result<(String, Vec<String>, Vec<String>, Vec<String>, Vec<String>, Vec<KGhost>, Vec<KParam>, PCtx), String> {
        let name = hdr
            .first()
            .and_then(|x| x.as_sym())
            .ok_or_else(|| format!("bedrock [parse]: {}: function needs name", loc))?
            .to_string();
        let mut pctx = PCtx::new();
        let mut forall = Vec::new();
        let mut send_tyvars = Vec::new();
        let mut linear_tyvars = Vec::new();
        let mut regions = Vec::new();
        let mut raw_ghosts = Vec::new();
        let mut raw_params = Vec::new();
        let mut i = 1;
        while i < hdr.len() {
            match hdr[i].as_kw() {
                Some("forall") => {
                    let fl = hdr
                        .get(i + 1)
                        .and_then(|x| x.as_list())
                        .ok_or_else(|| format!("bedrock [parse]: {}: #:forall expects list", loc))?;
                    for v in fl {
                        if let Some(s) = v.as_sym() {
                            forall.push(s.to_string());
                            pctx.type_vars.insert(s.to_string());
                        } else if let Some(vl) = v.as_list() {
                            if vl.len() >= 2 {
                                let s = vl[0].as_sym().ok_or_else(|| {
                                    format!("bedrock [parse]: {}: type var must be symbol", vl[0].loc)
                                })?;
                                let mut is_send = false;
                                let mut is_linear = false;
                                for kw_e in &vl[1..] {
                                    match kw_e.as_kw() {
                                        Some("send") if !is_send => is_send = true,
                                        Some("linear") if !is_linear => is_linear = true,
                                        _ => {
                                            return Err(format!(
                                                "bedrock [parse]: {}: expected type var `T`, `[T #:send]`, `[T #:linear]`, or `[T #:send #:linear]` in #:forall",
                                                kw_e.loc
                                            ));
                                        }
                                    }
                                }
                                forall.push(s.to_string());
                                if is_send {
                                    send_tyvars.push(s.to_string());
                                }
                                if is_linear {
                                    linear_tyvars.push(s.to_string());
                                }
                                pctx.type_vars.insert(s.to_string());
                            } else {
                                return Err(format!(
                                    "bedrock [parse]: {}: expected type var `T`, `[T #:send]`, or `[T #:linear]` in #:forall",
                                    v.loc
                                ));
                            }
                        } else {
                            return Err(format!(
                                "bedrock [parse]: {}: type var must be symbol or `[T #:send|#:linear]`",
                                v.loc
                            ));
                        }
                    }
                    i += 2;
                }
                Some("region") => {
                    let rl = hdr
                        .get(i + 1)
                        .and_then(|x| x.as_list())
                        .ok_or_else(|| format!("bedrock [parse]: {}: #:region expects list", loc))?;
                    for v in rl {
                        let s = v.as_sym().ok_or_else(|| {
                            format!("bedrock [parse]: {}: region var must be symbol", v.loc)
                        })?;
                        regions.push(s.to_string());
                        pctx.regions.insert(s.to_string());
                    }
                    i += 2;
                }
                Some("ghost") => {
                    let gl = hdr
                        .get(i + 1)
                        .and_then(|x| x.as_list())
                        .ok_or_else(|| format!("bedrock [parse]: {}: #:ghost expects list", loc))?;
                    for g in gl {
                        let (gn, _, ts) = self.split_param(g)?;
                        pctx.bind_exact(&gn);
                        raw_ghosts.push((gn, ts));
                    }
                    i += 2;
                }
                _ => {
                    let (pn, mode, ts, scoped_to) = self.split_fn_param(&hdr[i], allow_scoped_to)?;
                    pctx.bind_exact(&pn);
                    raw_params.push((pn, mode, ts, scoped_to));
                    i += 1;
                }
            }
        }
        let mut ghosts = Vec::with_capacity(raw_ghosts.len());
        for (gn, ts) in raw_ghosts {
            ghosts.push(KGhost {
                name: gn,
                ty: self.parse_type(ts, &pctx)?,
            });
        }
        let mut params = Vec::with_capacity(raw_params.len());
        for (pn, mode, ts, scoped_to) in raw_params {
            params.push(KParam {
                name: pn,
                mode,
                ty: self.parse_type(ts, &pctx)?,
                scoped_to,
            });
        }
        Ok((name, forall, send_tyvars, linear_tyvars, regions, ghosts, params, pctx))
    }

    fn parse_fn_clauses(
        &self,
        rest: &[SExpr],
        pctx: &PCtx,
        loc: &Loc,
    ) -> Result<(Vec<KRef>, Vec<Ip>, Vec<Ip>, Option<Vec<String>>, FnAttrs, usize), String> {
        let mut effects = Vec::new();
        let mut requires = Vec::new();
        let mut ensures = Vec::new();
        let mut borrow_from: Option<Vec<String>> = None;
        let mut attrs = FnAttrs::default();
        let mut i = 0;
        while i < rest.len() {
            match rest[i].as_kw() {
                Some("from") => {
                    if borrow_from.is_some() {
                        return Err(format!(
                            "bedrock [parse]: {}: duplicate `#:from` clause",
                            rest[i].loc
                        ));
                    }
                    let fl = rest
                        .get(i + 1)
                        .and_then(|x| x.as_list())
                        .ok_or_else(|| {
                            format!(
                                "bedrock [parse]: {}: #:from expects parameter name list `(p1 ...)`",
                                rest[i].loc
                            )
                        })?;
                    let mut names = Vec::with_capacity(fl.len());
                    for p in fl {
                        let s = p.as_sym().ok_or_else(|| {
                            format!(
                                "bedrock [parse]: {}: #:from entry must be a parameter name",
                                p.loc
                            )
                        })?;
                        names.push(s.to_string());
                    }
                    borrow_from = Some(names);
                    i += 2;
                }
                Some("effects") => {
                    let el = rest
                        .get(i + 1)
                        .and_then(|x| x.as_list())
                        .ok_or_else(|| format!("bedrock [parse]: {}: #:effects expects list", loc))?;
                    for e in el {
                        let eref = self.resolve_effect_sexpr(e).ok_or_else(|| {
                            format!("bedrock [parse]: {}: effect name must be symbol", e.loc)
                        })?;
                        effects.push(eref);
                    }
                    i += 2;
                }
                Some("requires") => {
                    let p = rest.get(i + 1).ok_or_else(|| {
                        format!("bedrock [parse]: {}: #:requires needs predicate", loc)
                    })?;
                    requires.push(self.parse_ip(p, pctx)?);
                    i += 2;
                }
                Some("ensures") => {
                    let p = rest.get(i + 1).ok_or_else(|| {
                        format!("bedrock [parse]: {}: #:ensures needs predicate", loc)
                    })?;
                    let mut ectx = pctx.clone();
                    ectx.bind_exact("result");
                    ensures.push(self.parse_ip(p, &ectx)?);
                    i += 2;
                }
                Some("inline") => {
                    let pol = rest
                        .get(i + 1)
                        .and_then(|x| x.as_sym())
                        .ok_or_else(|| format!("bedrock [parse]: {}: #:inline needs policy", loc))?;
                    attrs.inline = Some(match pol {
                        "always" => InlineAttr::Always,
                        "never" => InlineAttr::Never,
                        _ => {
                            return Err(format!(
                                "bedrock [parse]: {}: #:inline expects `always` or `never`, got `{}`",
                                rest[i + 1].loc, pol
                            ))
                        }
                    });
                    i += 2;
                }
                Some("cold") => {
                    attrs.cold = true;
                    i += 1;
                }
                Some("no-suspend") => {
                    attrs.no_suspend = true;
                    i += 1;
                }
                Some("cc") => {
                    let cc_sym = rest
                        .get(i + 1)
                        .and_then(|x| x.as_sym())
                        .ok_or_else(|| {
                            format!(
                                "bedrock [parse]: {}: #:cc requires `preserve-none` or `fast`",
                                rest[i].loc
                            )
                        })?;
                    attrs.cc = match cc_sym {
                        "preserve-none" => CallConv::PreserveNone,
                        "fast" => CallConv::Default,
                        _ => {
                            return Err(format!(
                                "bedrock [parse]: {}: unknown calling convention `{}` (expected `preserve-none` or `fast`)",
                                rest[i + 1].loc, cc_sym
                            ))
                        }
                    };
                    i += 2;
                }
                Some("target") => {
                    let t = rest.get(i + 1).ok_or_else(|| {
                        format!("bedrock [parse]: {}: #:target needs feature(s)", loc)
                    })?;
                    if let Some(s) = t.as_sym() {
                        if cpu_feature_id(s).is_none() {
                            return Err(format!(
                                "bedrock [parse]: {}: unknown CPU feature `{}` in #:target",
                                t.loc, s
                            ));
                        }
                        attrs.target.push(s.to_string());
                    } else if let Some(tl) = t.as_list() {
                        for item in tl {
                            let s = item.as_sym().ok_or_else(|| {
                                format!(
                                    "bedrock [parse]: {}: #:target expects CPU feature name",
                                    item.loc
                                )
                            })?;
                            if cpu_feature_id(s).is_none() {
                                return Err(format!(
                                    "bedrock [parse]: {}: unknown CPU feature `{}` in #:target",
                                    item.loc, s
                                ));
                            }
                            attrs.target.push(s.to_string());
                        }
                    } else {
                        return Err(format!(
                            "bedrock [parse]: {}: #:target expects feature name or list",
                            t.loc
                        ));
                    }
                    i += 2;
                }
                _ => break,
            }
        }
        Ok((effects, requires, ensures, borrow_from, attrs, i))
    }

    fn parse_define_fn(&self, xs: &[SExpr], loc: &Loc) -> Result<DFn, String> {
        if xs.len() < 3 {
            return Err(format!("bedrock [parse]: {}: malformed define-fn", loc));
        }
        let hdr = xs[1]
            .as_list()
            .ok_or_else(|| format!("bedrock [parse]: {}: define-fn expects header list", loc))?;
        let (name, forall, send_tyvars, linear_tyvars, regions, ghosts, params, mut pctx) =
            self.parse_fn_header(hdr, loc, true)?;
        let (ret_ty, rest_idx) = if xs.len() >= 4 && xs[2].as_sym() == Some("->") {
            (self.parse_type(&xs[3], &pctx)?, 4)
        } else if xs.get(2).and_then(|x| x.as_sym()) == Some("->") {
            return Err(format!(
                "bedrock [parse]: {}: missing return type after `->` in define-fn `{}`",
                loc, name
            ));
        } else {
            (Type::Unit, 2)
        };
        let (effects, requires, ensures, borrow_from, attrs, used) =
            self.parse_fn_clauses(&xs[rest_idx..], &pctx, loc)?;
        let body_forms = &xs[rest_idx + used..];
        if body_forms.is_empty() {
            return Err(format!(
                "bedrock [parse]: {}: define-fn `{}` has empty body",
                loc, name
            ));
        }
        let body = self.parse_body(body_forms, &mut pctx, loc)?;
        Ok(DFn {
            name,
            forall,
            send_tyvars,
            linear_tyvars,
            regions,
            ghosts,
            params,
            ret_ty,
            borrow_from,
            requires,
            ensures,
            effects,
            body,
            loc: loc.clone(),
            attrs,
            derived_for: None,
        })
    }

    fn parse_define_view(&self, xs: &[SExpr], loc: &Loc) -> Result<DFn, String> {
        // (define-view (name [p : T] ...) -> ([out : Mode] ...) [clauses...] body ...)
        // Desugars to `define-fn` with extra `#:forall (R)` and trailing `[yield : (Fn [#:no-suspend] ([out : Mode] ...) -> R)]` -> R
        if xs.len() < 5 || xs[2].as_sym() != Some("->") {
            return Err(format!("bedrock [parse]: {}: malformed define-view", loc));
        }
        let hdr = xs[1]
            .as_list()
            .ok_or_else(|| format!("bedrock [parse]: {}: define-view expects header list", loc))?;
        let (name, mut forall, send_tyvars, linear_tyvars, regions, ghosts, mut params, mut pctx) =
            self.parse_fn_header(hdr, loc, false)?;
        if params.iter().any(|p| p.name == "yield") {
            return Err(format!(
                "bedrock [parse]: {}: `define-view` `{}` parameter cannot be named `yield` (reserved for view continuation)",
                loc, name
            ));
        }
        let mut ret_var = "__view_R".to_string();
        let mut r_idx = 0usize;
        while forall.contains(&ret_var) {
            r_idx += 1;
            ret_var = format!("__view_R{}", r_idx);
        }
        forall.push(ret_var.clone());
        pctx.type_vars.insert(ret_var.clone());

        let out_specs_slice: &[SExpr] = match xs[3].as_list() {
            Some(ol) if ol.len() == 3 && ol[1].as_sym() == Some(":") => std::slice::from_ref(&xs[3]),
            Some(ol) => ol,
            None => {
                return Err(format!(
                    "bedrock [parse]: {}: define-view requires -> [out : Type] or -> ([out : Type] ...)",
                    xs[3].loc
                ));
            }
        };
        if out_specs_slice.is_empty() {
            return Err(format!(
                "bedrock [parse]: {}: `define-view` `{}` requires at least one yielded output",
                loc, name
            ));
        }
        let mut yield_params = Vec::new();
        let mut yctx = pctx.clone();
        for os in out_specs_slice {
            let (oname, omode, oty_stx) = self.split_param(os)?;
            yctx.bind_exact(&oname);
            yield_params.push((oname, omode, oty_stx));
        }
        let mut yps = Vec::new();
        for (oname, omode, oty_stx) in yield_params {
            yps.push(KParam {
                name: oname,
                mode: omode,
                ty: self.parse_type(oty_stx, &yctx)?,
                scoped_to: None,
            });
        }
        pctx.bind_exact("yield");
        let mut effects = Vec::new();
        let mut requires = Vec::new();
        let mut ensures = Vec::new();
        let mut attrs = FnAttrs::default();
        let mut no_suspend = false;
        let mut i = 4;
        while i < xs.len() {
            match xs[i].as_kw() {
                Some("no-suspend") => {
                    no_suspend = true;
                    attrs.no_suspend = true;
                    i += 1;
                }
                Some("effects") => {
                    let el = xs
                        .get(i + 1)
                        .and_then(|x| x.as_list())
                        .ok_or_else(|| format!("bedrock [parse]: {}: #:effects expects list", loc))?;
                    for e in el {
                        let eref = self.resolve_effect_sexpr(e).ok_or_else(|| {
                            format!("bedrock [parse]: {}: effect name must be symbol", e.loc)
                        })?;
                        effects.push(eref);
                    }
                    i += 2;
                }
                Some("requires") => {
                    let p = xs.get(i + 1).ok_or_else(|| {
                        format!("bedrock [parse]: {}: #:requires needs predicate", loc)
                    })?;
                    requires.push(self.parse_ip(p, &pctx)?);
                    i += 2;
                }
                Some("ensures") => {
                    let p = xs.get(i + 1).ok_or_else(|| {
                        format!("bedrock [parse]: {}: #:ensures needs predicate", loc)
                    })?;
                    ensures.push(self.parse_ip(p, &yctx)?);
                    i += 2;
                }
                Some("inline") => {
                    let pol = xs
                        .get(i + 1)
                        .and_then(|x| x.as_sym())
                        .ok_or_else(|| format!("bedrock [parse]: {}: #:inline needs policy", loc))?;
                    attrs.inline = Some(match pol {
                        "always" => InlineAttr::Always,
                        "never" => InlineAttr::Never,
                        _ => {
                            return Err(format!(
                                "bedrock [parse]: {}: #:inline expects `always` or `never`, got `{}`",
                                xs[i + 1].loc, pol
                            ))
                        }
                    });
                    i += 2;
                }
                Some("cold") => {
                    attrs.cold = true;
                    i += 1;
                }
                Some("cc") => {
                    return Err(format!(
                        "bedrock [parse]: {}: #:cc is not supported on `define-view`",
                        xs[i].loc
                    ));
                }
                Some("target") => {
                    let t = xs.get(i + 1).ok_or_else(|| {
                        format!("bedrock [parse]: {}: #:target needs feature(s)", loc)
                    })?;
                    if let Some(s) = t.as_sym() {
                        if cpu_feature_id(s).is_none() {
                            return Err(format!(
                                "bedrock [parse]: {}: unknown CPU feature `{}` in #:target",
                                t.loc, s
                            ));
                        }
                        attrs.target.push(s.to_string());
                    } else if let Some(tl) = t.as_list() {
                        for item in tl {
                            let s = item.as_sym().ok_or_else(|| {
                                format!(
                                    "bedrock [parse]: {}: #:target expects CPU feature name",
                                    item.loc
                                )
                            })?;
                            if cpu_feature_id(s).is_none() {
                                return Err(format!(
                                    "bedrock [parse]: {}: unknown CPU feature `{}` in #:target",
                                    item.loc, s
                                ));
                            }
                            attrs.target.push(s.to_string());
                        }
                    } else {
                        return Err(format!(
                            "bedrock [parse]: {}: #:target expects feature name or list",
                            t.loc
                        ));
                    }
                    i += 2;
                }
                _ => break,
            }
        }
        params.push(KParam {
            name: "yield".to_string(),
            mode: Mode::Owned,
            ty: Type::Fn(
                yps,
                Box::new(Type::Var(ret_var.clone())),
                FnQual {
                    no_suspend,
                    send: false,
                    static_cap: false,
                },
            ),
            scoped_to: None,
        });
        let body_forms = &xs[i..];
        if body_forms.is_empty() {
            return Err(format!(
                "bedrock [parse]: {}: `define-view` `{}` has an empty body",
                loc, name
            ));
        }
        let body = self.parse_body(body_forms, &mut pctx, loc)?;
        Ok(DFn {
            name,
            forall,
            send_tyvars,
            linear_tyvars,
            regions,
            ghosts,
            params,
            ret_ty: Type::Var(ret_var),
            borrow_from: None,
            requires,
            ensures,
            effects,
            body,
            loc: loc.clone(),
            attrs,
            derived_for: None,
        })
    }

    fn parse_export_c(&self, xs: &[SExpr], loc: &Loc) -> Result<DExportC, String> {
        if xs.len() < 3 {
            return Err(format!("bedrock [parse]: {}: malformed export-c", loc));
        }
        let hdr = xs[1]
            .as_list()
            .ok_or_else(|| format!("bedrock [parse]: {}: export-c expects header list", loc))?;
        let (name, _forall, _send_tyvars, _linear_tyvars, _regions, _ghosts, params, mut pctx) =
            self.parse_fn_header(hdr, loc, false)?;
        let (ret_ty, rest_idx) = if xs.len() >= 4 && xs[2].as_sym() == Some("->") {
            (self.parse_type(&xs[3], &pctx)?, 4)
        } else if xs.get(2).and_then(|x| x.as_sym()) == Some("->") {
            return Err(format!(
                "bedrock [parse]: {}: missing return type after `->` in export-c `{}`",
                loc, name
            ));
        } else {
            (Type::Unit, 2)
        };
        // `#:inline` and `#:no-suspend` are accepted on `export-c`; C callers cannot satisfy
        // `#:effects`, `#:requires`, `#:ensures`, or `#:target` contracts.
        let mut attrs = FnAttrs::default();
        let mut body_idx = rest_idx;
        while let Some(kw) = xs.get(body_idx).and_then(|x| x.as_kw()) {
            match kw {
                "inline" => {
                    let pol = xs
                        .get(body_idx + 1)
                        .and_then(|x| x.as_sym())
                        .ok_or_else(|| {
                            format!(
                                "bedrock [parse]: {}: #:inline requires `always` or `never`",
                                loc
                            )
                        })?;
                    attrs.inline = Some(match pol {
                        "always" => InlineAttr::Always,
                        "never" => InlineAttr::Never,
                        _ => {
                            return Err(format!(
                                "bedrock [parse]: {}: #:inline expects `always` or `never`, got `{}`",
                                xs[body_idx + 1].loc, pol
                            ))
                        }
                    });
                    body_idx += 2;
                }
                "no-suspend" => {
                    attrs.no_suspend = true;
                    body_idx += 1;
                }
                _ => {
                    return Err(format!(
                        "bedrock [parse]: {}: `#:{}` is not allowed on `export-c` `{}`",
                        xs[body_idx].loc, kw, name
                    ));
                }
            }
        }
        let body_forms = &xs[body_idx..];
        if body_forms.is_empty() {
            return Err(format!(
                "bedrock [parse]: {}: `export-c` `{}` has an empty body",
                loc, name
            ));
        }
        let body = self.parse_body(body_forms, &mut pctx, loc)?;
        Ok(DExportC {
            name,
            params,
            ret_ty,
            body,
            loc: loc.clone(),
            attrs,
        })
    }

    fn parse_import_c_options(
        &self,
        rest: &[SExpr],
        default_c_name: String,
        default_ret: Type,
        allow_arrow: bool,
        pctx: &PCtx,
        loc: &Loc,
    ) -> Result<(Type, String, Vec<KRef>, ImportCAttrs), String> {
        let mut ret_ty = default_ret;
        let mut has_ret = !allow_arrow;
        let mut c_name = default_c_name;
        let mut effects = Vec::new();
        let mut attrs = ImportCAttrs::default();
        let mut i = 0;
        while i < rest.len() {
            if allow_arrow && rest[i].as_sym() == Some("->") {
                if i + 1 >= rest.len() {
                    return Err(format!(
                        "bedrock [parse]: {}: `->` in `import-c` requires a return type",
                        loc
                    ));
                }
                if has_ret {
                    return Err(format!(
                        "bedrock [parse]: {}: duplicate `->` return type in `import-c`",
                        rest[i].loc
                    ));
                }
                ret_ty = self.parse_type(&rest[i + 1], pctx)?;
                has_ret = true;
                i += 2;
            } else {
                match rest[i].as_kw() {
                    Some("c-name") => {
                        let s = rest
                            .get(i + 1)
                            .and_then(|x| x.as_sym().or_else(|| x.as_str()))
                            .ok_or_else(|| {
                                format!("bedrock [parse]: {}: #:c-name expects symbol/string", loc)
                            })?;
                        c_name = s.to_string();
                        i += 2;
                    }
                    Some("effects") => {
                        let el = rest
                            .get(i + 1)
                            .and_then(|x| x.as_list())
                            .ok_or_else(|| {
                                format!("bedrock [parse]: {}: #:effects expects list", loc)
                            })?;
                        for e in el {
                            let eref = self.resolve_effect_sexpr(e).ok_or_else(|| {
                                format!("bedrock [parse]: {}: effect name must be symbol", e.loc)
                            })?;
                            effects.push(eref);
                        }
                        i += 2;
                    }
                    Some("nounwind") => {
                        attrs.nounwind = true;
                        i += 1;
                    }
                    Some("readonly") => {
                        attrs.readonly = true;
                        i += 1;
                    }
                    Some("pure") => {
                        attrs.pure = true;
                        i += 1;
                    }
                    Some("alloc") => {
                        attrs.alloc = true;
                        i += 1;
                    }
                    _ => {
                        return Err(format!(
                            "bedrock [parse]: {}: unexpected token in import-c",
                            rest[i].loc
                        ))
                    }
                }
            }
        }
        Ok((ret_ty, c_name, effects, attrs))
    }

    fn parse_import_c(&self, xs: &[SExpr], loc: &Loc) -> Result<DImportC, String> {
        if xs.len() < 2 {
            return Err(format!("bedrock [parse]: {}: malformed import-c", loc));
        }
        if let Some(name) = xs[1].as_sym() {
            // Form 2: (import-c name ([x : T] ...) [-> R] [opts...])
            // Form 3: (import-c name (Fn (...) -> R) [opts...])
            if xs.len() < 3 {
                return Err(format!("bedrock [parse]: {}: malformed import-c", loc));
            }
            let sig_list = xs[2].as_list().ok_or_else(|| {
                format!(
                    "bedrock [parse]: {}: import-c expects parameter list or Fn signature",
                    xs[2].loc
                )
            })?;
            let pctx = PCtx::new();
            if sig_list.first().and_then(|x| x.as_sym()) == Some("Fn") {
                let fty = self.parse_type(&xs[2], &pctx)?;
                let Type::Fn(params, ret_box, _no_suspend) = fty else {
                    return Err(format!(
                        "bedrock [parse]: {}: expected Fn type in import-c",
                        xs[2].loc
                    ));
                };
                let (ret_ty, c_name, effects, attrs) = self.parse_import_c_options(
                    &xs[3..],
                    name.to_string(),
                    *ret_box,
                    false,
                    &pctx,
                    loc,
                )?;
                Ok(DImportC {
                    name: name.to_string(),
                    c_name,
                    params,
                    ret_ty,
                    effects,
                    loc: loc.clone(),
                    attrs,
                })
            } else {
                let mut pctx2 = pctx;
                let mut raw_ps = Vec::with_capacity(sig_list.len());
                for (idx, p) in sig_list.iter().enumerate() {
                    let (pname_opt, mode, ty_stx) = self.split_param_maybe_unnamed(p)?;
                    let pname = match pname_opt {
                        Some(n) => {
                            pctx2.bind_exact(&n);
                            n
                        }
                        None => format!("_p{}", idx),
                    };
                    raw_ps.push((pname, mode, ty_stx));
                }
                let mut params = Vec::with_capacity(raw_ps.len());
                for (pname, mode, ty_stx) in raw_ps {
                    params.push(KParam {
                        name: pname,
                        mode,
                        ty: self.parse_type(ty_stx, &pctx2)?,
                        scoped_to: None,
                    });
                }
                let (ret_ty, c_name, effects, attrs) = self.parse_import_c_options(
                    &xs[3..],
                    name.to_string(),
                    Type::Unit,
                    true,
                    &pctx2,
                    loc,
                )?;
                Ok(DImportC {
                    name: name.to_string(),
                    c_name,
                    params,
                    ret_ty,
                    effects,
                    loc: loc.clone(),
                    attrs,
                })
            }
        } else {
            // Form 1: (import-c (name [x : T] ...) [-> R] [opts...])
            let hdr = xs[1]
                .as_list()
                .ok_or_else(|| format!("bedrock [parse]: {}: import-c expects header list", loc))?;
            let (name, _forall, _send_tyvars, _linear_tyvars, _regions, _ghosts, params, pctx) =
                self.parse_fn_header(hdr, loc, false)?;
            let (ret_ty, c_name, effects, attrs) = self.parse_import_c_options(
                &xs[2..],
                name.clone(),
                Type::Unit,
                true,
                &pctx,
                loc,
            )?;
            Ok(DImportC {
                name,
                c_name,
                params,
                ret_ty,
                effects,
                loc: loc.clone(),
                attrs,
            })
        }
    }

    fn parse_define_actor(&self, xs: &[SExpr], loc: &Loc) -> Result<DActor, String> {
        let name = xs
            .get(1)
            .and_then(|x| x.as_sym())
            .ok_or_else(|| format!("bedrock [parse]: {}: define-actor needs name", loc))?
            .to_string();
        let pctx = PCtx::new();
        let mut fields = Vec::new();
        let mut handler_items: Vec<(&SExpr, &[SExpr])> = Vec::new();
        for item in &xs[2..] {
            let il = item.as_list().ok_or_else(|| {
                format!("bedrock [parse]: {}: invalid define-actor item", item.loc)
            })?;
            if il.first().and_then(|x| x.as_sym()) == Some("on") {
                handler_items.push((item, il));
            } else {
                fields.push(self.parse_field(item, &pctx)?);
            }
        }
        let mut handlers = Vec::new();
        for (item, il) in handler_items {
            if il.len() < 3 {
                return Err(format!(
                    "bedrock [parse]: {}: malformed actor `on` handler",
                    item.loc
                ));
            }
            let hdr = il[1].as_list().ok_or_else(|| {
                format!("bedrock [parse]: {}: actor `on` needs header", il[1].loc)
            })?;
            let (msg_name, _, _, _, _, _, params, mut hctx) = self.parse_fn_header(hdr, &item.loc, false)?;
            hctx.bind_exact("self");
            for f in &fields {
                if !params.iter().any(|p| p.name == f.name) {
                    hctx.bind_exact(&f.name);
                }
            }
            let (ret_ty, rest_idx) = if il.len() >= 4 && il[2].as_sym() == Some("->") {
                (self.parse_type(&il[3], &hctx)?, 4)
            } else if il.get(2).and_then(|x| x.as_sym()) == Some("->") {
                return Err(format!(
                    "bedrock [parse]: {}: missing return type after `->` in actor `on` handler",
                    item.loc
                ));
            } else {
                (Type::Unit, 2)
            };
            let (effects, _, _, borrow_from, attrs, used) =
                self.parse_fn_clauses(&il[rest_idx..], &hctx, &item.loc)?;
            if borrow_from.is_some() {
                return Err(format!(
                    "bedrock [parse]: {}: `#:from` is not allowed on actor `on` handler `{}`",
                    item.loc, msg_name
                ));
            }
            let body = self.parse_body(&il[rest_idx + used..], &mut hctx, &item.loc)?;
            handlers.push(DActorOn {
                msg_name,
                params,
                ret_ty,
                effects,
                no_suspend: attrs.no_suspend,
                body,
                loc: item.loc.clone(),
            });
        }
        Ok(DActor {
            name,
            fields,
            handlers,
            loc: loc.clone(),
        })
    }

    fn parse_define_test(&self, xs: &[SExpr], loc: &Loc) -> Result<DTest, String> {
        if xs.len() < 3 {
            return Err(format!("bedrock [parse]: {}: malformed define-test", loc));
        }
        let mut pctx = PCtx::new();
        let (name, prop_param) = if let Some(s) = xs[1].as_sym() {
            (s.to_string(), None)
        } else if let Some(hl) = xs[1].as_list() {
            if hl.len() == 1 {
                let nm = hl[0]
                    .as_sym()
                    .ok_or_else(|| {
                        format!(
                            "bedrock [parse]: {}: define-test expects a test name identifier, `(name)`, or `(name [t : (Mut Tape)])`",
                            xs[1].loc
                        )
                    })?
                    .to_string();
                (nm, None)
            } else if hl.len() == 2 {
                let nm = hl[0]
                    .as_sym()
                    .ok_or_else(|| {
                        format!(
                            "bedrock [parse]: {}: define-test expects a test name identifier, `(name)`, or `(name [t : (Mut Tape)])`",
                            xs[1].loc
                        )
                    })?
                    .to_string();
                let (pn, mode, ty_stx) = self.split_param(&hl[1])?;
                let ty = self.parse_type(ty_stx, &pctx)?;
                pctx.bind_exact(&pn);
                (nm, Some(KParam { name: pn, mode, ty, scoped_to: None }))
            } else {
                return Err(format!(
                    "bedrock [parse]: {}: define-test expects a test name identifier, `(name)`, or `(name [t : (Mut Tape)])`",
                    xs[1].loc
                ));
            }
        } else {
            return Err(format!(
                "bedrock [parse]: {}: define-test expects a test name identifier, `(name)`, or `(name [t : (Mut Tape)])`",
                xs[1].loc
            ));
        };

        let mut deterministic = false;
        let mut max_allocs: Option<u64> = None;
        let mut max_bytes: Option<u64> = None;
        let mut idx = 2usize;
        while idx < xs.len() {
            match xs[idx].as_kw() {
                Some("deterministic") => {
                    deterministic = true;
                    idx += 1;
                }
                Some("max-allocs") => {
                    let v = xs.get(idx + 1).ok_or_else(|| {
                        format!(
                            "bedrock [parse]: {}: #:max-allocs requires a non-negative integer",
                            xs[idx].loc
                        )
                    })?;
                    let n = v.as_int().ok_or_else(|| {
                        format!(
                            "bedrock [parse]: {}: #:max-allocs expects an integer literal",
                            v.loc
                        )
                    })?;
                    if n < 0 || n > u64::MAX as i128 {
                        return Err(format!(
                            "bedrock [parse]: {}: #:max-allocs out of range (expected 0..={})",
                            v.loc,
                            u64::MAX
                        ));
                    }
                    max_allocs = Some(n as u64);
                    idx += 2;
                }
                Some("max-bytes") => {
                    let v = xs.get(idx + 1).ok_or_else(|| {
                        format!(
                            "bedrock [parse]: {}: #:max-bytes requires a non-negative integer",
                            xs[idx].loc
                        )
                    })?;
                    let n = v.as_int().ok_or_else(|| {
                        format!(
                            "bedrock [parse]: {}: #:max-bytes expects an integer literal",
                            v.loc
                        )
                    })?;
                    if n < 0 || n > u64::MAX as i128 {
                        return Err(format!(
                            "bedrock [parse]: {}: #:max-bytes out of range (expected 0..={})",
                            v.loc,
                            u64::MAX
                        ));
                    }
                    max_bytes = Some(n as u64);
                    idx += 2;
                }
                Some(other) => {
                    return Err(format!(
                        "bedrock [parse]: {}: unknown define-test option `#:{} ` (expected #:deterministic, #:max-allocs, or #:max-bytes)",
                        xs[idx].loc, other
                    ));
                }
                None => break,
            }
        }
        if idx >= xs.len() {
            return Err(format!(
                "bedrock [parse]: {}: define-test `{}` has an empty body",
                loc, name
            ));
        }
        let body = self.parse_body(&xs[idx..], &mut pctx, loc)?;
        Ok(DTest {
            name,
            prop_param,
            deterministic,
            max_allocs,
            max_bytes,
            body,
            loc: loc.clone(),
        })
    }

    fn parse_define_dst(&self, xs: &[SExpr], loc: &Loc) -> Result<DTest, String> {
        if xs.len() < 3 {
            return Err(format!(
                "bedrock [parse]: {}: malformed define-dst (expected `(define-dst (name [t : (Mut Tape)]) body ...)`)",
                loc
            ));
        }
        let mut pctx = PCtx::new();
        let hl = xs[1].as_list().ok_or_else(|| {
            format!(
                "bedrock [parse]: {}: define-dst expects a parameterized header `(name [t : (Mut Tape)])`",
                xs[1].loc
            )
        })?;
        if hl.len() != 2 {
            return Err(format!(
                "bedrock [parse]: {}: define-dst requires exactly one tape parameter `(name [t : (Mut Tape)])`",
                xs[1].loc
            ));
        }
        let name = hl[0]
            .as_sym()
            .ok_or_else(|| {
                format!(
                    "bedrock [parse]: {}: define-dst expects a test name identifier in `(name [t : (Mut Tape)])`",
                    hl[0].loc
                )
            })?
            .to_string();
        let (pn, mode, ty_stx) = self.split_param(&hl[1])?;
        let ty = self.parse_type(ty_stx, &pctx)?;
        pctx.bind_exact(&pn);
        let prop_param = Some(KParam {
            name: pn,
            mode,
            ty,
            scoped_to: None,
        });

        let mut max_allocs: Option<u64> = None;
        let mut max_bytes: Option<u64> = None;
        let mut idx = 2usize;
        while idx < xs.len() {
            match xs[idx].as_kw() {
                Some("deterministic") => {
                    idx += 1;
                }
                Some("max-allocs") => {
                    let v = xs.get(idx + 1).ok_or_else(|| {
                        format!(
                            "bedrock [parse]: {}: #:max-allocs requires a non-negative integer",
                            xs[idx].loc
                        )
                    })?;
                    let n = v.as_int().ok_or_else(|| {
                        format!(
                            "bedrock [parse]: {}: #:max-allocs expects an integer literal",
                            v.loc
                        )
                    })?;
                    if n < 0 || n > u64::MAX as i128 {
                        return Err(format!(
                            "bedrock [parse]: {}: #:max-allocs out of range (expected 0..={})",
                            v.loc,
                            u64::MAX
                        ));
                    }
                    max_allocs = Some(n as u64);
                    idx += 2;
                }
                Some("max-bytes") => {
                    let v = xs.get(idx + 1).ok_or_else(|| {
                        format!(
                            "bedrock [parse]: {}: #:max-bytes requires a non-negative integer",
                            xs[idx].loc
                        )
                    })?;
                    let n = v.as_int().ok_or_else(|| {
                        format!(
                            "bedrock [parse]: {}: #:max-bytes expects an integer literal",
                            v.loc
                        )
                    })?;
                    if n < 0 || n > u64::MAX as i128 {
                        return Err(format!(
                            "bedrock [parse]: {}: #:max-bytes out of range (expected 0..={})",
                            v.loc,
                            u64::MAX
                        ));
                    }
                    max_bytes = Some(n as u64);
                    idx += 2;
                }
                Some(other) => {
                    return Err(format!(
                        "bedrock [parse]: {}: unknown define-dst option `#:{} ` (expected #:max-allocs or #:max-bytes)",
                        xs[idx].loc, other
                    ));
                }
                None => break,
            }
        }
        if idx >= xs.len() {
            return Err(format!(
                "bedrock [parse]: {}: define-dst `{}` has an empty body",
                loc, name
            ));
        }
        let body = self.parse_body(&xs[idx..], &mut pctx, loc)?;
        Ok(DTest {
            name,
            prop_param,
            deterministic: true,
            max_allocs,
            max_bytes,
            body,
            loc: loc.clone(),
        })
    }

    /// Parse a sequence of body expressions, properly scoping statement-style `(var [x : T init] ...)`
    /// over all subsequent statements in the block!
    fn parse_body(&self, forms: &[SExpr], pctx: &mut PCtx, loc: &Loc) -> Result<Expr, String> {
        if forms.is_empty() {
            return Ok(Expr::new(ExprKind::Unit, None, loc.clone()));
        }
        let mut exprs = Vec::new();
        for (i, f) in forms.iter().enumerate() {
            if let Some(xs) = f.as_list() {
                if let Some(first) = xs.first() {
                    if self.lookup_macro(first, pctx).is_some() {
                        let (e, consumed_rest) = self.parse_body_macro_stmt(forms, i, pctx, loc)?;
                        exprs.push(e);
                        if consumed_rest {
                            break;
                        }
                        continue;
                    }
                }
            }
            // Check for statement-style `(var [x : T init] ...)` followed by remaining forms
            // (only when `var` is not shadowed by a local binding)
            if let Some(xs) = f.as_list() {
                if xs.first().and_then(|x| x.as_sym()) == Some("use-view")
                    && !pctx.locals.contains_key("use-view")
                    && xs.len() >= 2
                {
                    let (is_mut, binds) = if xs[1].as_kw() == Some("mut") {
                        (true, &xs[2..])
                    } else {
                        (false, &xs[1..])
                    };
                    if binds.is_empty() {
                        return Err(format!(
                            "bedrock [parse]: {}: use-view expects at least one binding",
                            f.loc
                        ));
                    }
                    let mut wv_args = Vec::with_capacity(if is_mut { 3 } else { 2 } + forms.len() - i);
                    if is_mut {
                        wv_args.push(SExpr {
                            kind: SExprKind::Keyword("mut".into()),
                            loc: xs[1].loc.clone(),
                        });
                    }
                    wv_args.push(SExpr {
                        kind: SExprKind::List(binds.to_vec()),
                        loc: f.loc.clone(),
                    });
                    if i + 1 < forms.len() {
                        wv_args.extend_from_slice(&forms[i + 1..]);
                    } else {
                        wv_args.push(SExpr {
                            kind: SExprKind::List(vec![SExpr {
                                kind: SExprKind::Symbol("void".into()),
                                loc: f.loc.clone(),
                            }]),
                            loc: f.loc.clone(),
                        });
                    }
                    let desugared = self.desugar_with_view(&wv_args, &f.loc)?;
                    exprs.push(self.parse_expr(&desugared, pctx)?);
                    break;
                }
                if let Some(h) = xs.first().and_then(|x| x.as_sym()) {
                    if h == "let-else"
                        && !pctx.locals.contains_key("let-else")
                        && xs.len() >= 3
                    {
                        let rest_len = match xs[1].as_kw() {
                            Some("ref" | "mut") => xs.len() - 2,
                            _ => xs.len() - 1,
                        };
                        if rest_len == 2 {
                            let trailing = if i + 1 < forms.len() {
                                &forms[i + 1..]
                            } else {
                                &[]
                            };
                            let le = self.parse_let_else_expr(
                                &xs[1..],
                                Some(trailing),
                                pctx,
                                &f.loc,
                            )?;
                            exprs.push(le);
                            break;
                        }
                    }
                    if matches!(h, "var" | "let" | "let*")
                        && !pctx.locals.contains_key(h)
                        && xs.len() >= 2
                    {
                        let is_stmt = xs[1]
                            .as_list()
                            .and_then(|b| b.first())
                            .and_then(|x| x.as_sym())
                            .is_some();
                        if is_stmt {
                            let mut vctx = pctx.clone();
                            let bindings =
                                self.parse_let_bindings(&xs[1..], true, false, &mut vctx)?;
                            let rest_body = if i + 1 < forms.len() {
                                self.parse_body(&forms[i + 1..], &mut vctx, &f.loc)?
                            } else {
                                Expr::new(ExprKind::Unit, None, f.loc.clone())
                            };
                            let let_e = Expr::new(
                                ExprKind::Let {
                                    bindings,
                                    kind: if h == "var" {
                                        LetKind::Var
                                    } else {
                                        LetKind::Sequential
                                    },
                                    body: Box::new(rest_body),
                                    drops: Vec::new(),
                                },
                                None,
                                f.loc.clone(),
                            );
                            exprs.push(let_e);
                            break;
                        }
                    }
                }
            }
            exprs.push(self.parse_expr(f, pctx)?);
        }
        if exprs.len() == 1 {
            Ok(exprs.pop().unwrap())
        } else {
            Ok(Expr::new(ExprKind::Begin(exprs), None, loc.clone()))
        }
    }

    fn parse_let_bindings(
        &self,
        binds: &[SExpr],
        seq: bool,
        allow_borrow_modes: bool,
        pctx: &mut PCtx,
    ) -> Result<Vec<LetBinding>, String> {
        let orig_ctx = pctx.clone();
        let mut out = Vec::with_capacity(binds.len());
        let mut new_names = Vec::with_capacity(binds.len());
        for b in binds {
            let bl = b
                .as_list()
                .ok_or_else(|| format!("bedrock [parse]: {}: expected binding list", b.loc))?;
            let (raw_name, mode, ty_ann, init_stx) = if bl.len() == 2 {
                let n = bl[0].as_sym().ok_or_else(|| {
                    format!("bedrock [parse]: {}: binding name must be symbol", bl[0].loc)
                })?;
                (n, Mode::Owned, None, &bl[1])
            } else if bl.len() == 4 && bl[1].as_sym() == Some(":") {
                let n = bl[0].as_sym().ok_or_else(|| {
                    format!("bedrock [parse]: {}: binding name must be symbol", bl[0].loc)
                })?;
                let (bm, inner_ty_stx) = if allow_borrow_modes {
                    self.split_mode_type(&bl[2])
                } else {
                    (Mode::Owned, &bl[2])
                };
                let ty = self.parse_type(inner_ty_stx, if seq { pctx } else { &orig_ctx })?;
                (n, bm, Some(ty), &bl[3])
            } else {
                return Err(format!(
                    "bedrock [parse]: {}: expected [x init] or [x : T init]",
                    b.loc
                ));
            };
            let init = if seq {
                self.parse_expr(init_stx, pctx)?
            } else {
                let mut tmp = orig_ctx.clone();
                self.parse_expr(init_stx, &mut tmp)?
            };
            if seq {
                let sym = pctx.bind_fresh(raw_name);
                out.push(LetBinding {
                    name: sym,
                    mode,
                    ty_ann,
                    init,
                });
            } else {
                new_names.push((raw_name.to_string(), mode, ty_ann, init));
            }
        }
        if !seq {
            for (raw_name, mode, ty_ann, init) in new_names {
                let sym = pctx.bind_fresh(&raw_name);
                out.push(LetBinding {
                    name: sym,
                    mode,
                    ty_ann,
                    init,
                });
            }
        }
        Ok(out)
    }

    fn parse_view(&self, x: &SExpr, pctx: &mut PCtx) -> Result<ViewExpr, String> {
        let vl = x
            .as_list()
            .ok_or_else(|| format!("bedrock [parse]: {}: expected view form", x.loc))?;
        let head = vl
            .first()
            .and_then(|e| e.as_sym())
            .ok_or_else(|| format!("bedrock [parse]: {}: expected view head", x.loc))?;
        match head {
            "field" if vl.len() == 3 => {
                let t = self.parse_expr(&vl[1], pctx)?;
                let f = vl[2]
                    .as_sym()
                    .ok_or_else(|| format!("bedrock [parse]: {}: expected field name", vl[2].loc))?;
                Ok(ViewExpr::Field(Box::new(t), f.to_string()))
            }
            "slice-at" if vl.len() == 3 => Ok(ViewExpr::SliceAt(
                Box::new(self.parse_expr(&vl[1], pctx)?),
                Box::new(self.parse_expr(&vl[2], pctx)?),
            )),
            "sub-slice" if vl.len() == 4 => Ok(ViewExpr::SubSlice(
                Box::new(self.parse_expr(&vl[1], pctx)?),
                Box::new(self.parse_expr(&vl[2], pctx)?),
                Box::new(self.parse_expr(&vl[3], pctx)?),
            )),
            "split-at" if vl.len() == 3 => Ok(ViewExpr::SplitAt(
                Box::new(self.parse_expr(&vl[1], pctx)?),
                Box::new(self.parse_expr(&vl[2], pctx)?),
            )),
            "array-slice" if vl.len() == 2 => {
                Ok(ViewExpr::ArraySlice(Box::new(self.parse_expr(&vl[1], pctx)?)))
            }
            "box-deref" if vl.len() == 2 => {
                Ok(ViewExpr::BoxDeref(Box::new(self.parse_expr(&vl[1], pctx)?)))
            }
            "shared-deref" if vl.len() == 2 => Ok(ViewExpr::SharedDeref(Box::new(
                self.parse_expr(&vl[1], pctx)?,
            ))),
            "in-deref" if vl.len() == 2 => {
                Ok(ViewExpr::InDeref(Box::new(self.parse_expr(&vl[1], pctx)?)))
            }
            "maybe-uninit-deref" if vl.len() == 2 => {
                if !self.has_unsafe {
                    return Err(format!(
                        "bedrock [parse]: {}: `maybe-uninit-deref` requires `(require bedrock/unsafe)`",
                        x.loc
                    ));
                }
                Ok(ViewExpr::MaybeUninitDeref(Box::new(
                    self.parse_expr(&vl[1], pctx)?,
                )))
            }
            "static-ref" if vl.len() == 2 => {
                let gname = vl[1].as_sym().ok_or_else(|| {
                    format!("bedrock [parse]: {}: `static-ref` expects a static global name", vl[1].loc)
                })?;
                let gref = self.resolve_global_sexpr(&vl[1]).ok_or_else(|| {
                    format!("bedrock [parse]: {}: unknown static `{}`", vl[1].loc, gname)
                })?;
                Ok(ViewExpr::StaticRef(gref))
            }
            "slice-lit" if vl.len() == 2 => {
                let bs = match &vl[1].kind {
                    SExprKind::Str(s) => s.as_bytes().to_vec(),
                    SExprKind::Bytes(b) => b.clone(),
                    _ => {
                        return Err(format!(
                            "bedrock [parse]: {}: `slice-lit` expects a string or byte-string literal",
                            vl[1].loc
                        ))
                    }
                };
                Ok(ViewExpr::SliceLit(bs))
            }
            _ => Err(format!(
                "bedrock [parse]: {}: unknown view form `{}`",
                x.loc, head
            )),
        }
    }

    fn fresh_sugar_sym(&self, prefix: &str) -> String {
        let n = self.sugar_counter.get();
        self.sugar_counter.set(n + 1);
        format!("__bs_{}_{}", prefix, n)
    }

    fn desugar_bytes_sugar(
        &self,
        head: &str,
        args: &[SExpr],
        helpers: &[(String, KRef)],
        loc: &Loc,
    ) -> Result<SExpr, String> {
        let sym = |s: &str, l: &Loc| SExpr {
            kind: SExprKind::Symbol(s.to_string()),
            loc: l.clone(),
        };
        let fn_sym = |s: &str, l: &Loc| {
            if let Some((_, kref)) = helpers.iter().find(|(name, _)| name == s) {
                SExpr {
                    kind: SExprKind::ResolvedSym(s.to_string(), DefRef::Fn(*kref)),
                    loc: l.clone(),
                }
            } else {
                SExpr {
                    kind: SExprKind::Symbol(s.to_string()),
                    loc: l.clone(),
                }
            }
        };
        let int = |v: i128, l: &Loc| SExpr {
            kind: SExprKind::Int(v),
            loc: l.clone(),
        };
        let list = |xs: Vec<SExpr>, l: &Loc| SExpr {
            kind: SExprKind::List(xs),
            loc: l.clone(),
        };
        let literal_bytes = |who: &str, x: &SExpr| -> Result<Vec<u8>, String> {
            match &x.kind {
                SExprKind::Str(s) => Ok(s.as_bytes().to_vec()),
                SExprKind::Bytes(b) => Ok(b.clone()),
                _ => Err(format!(
                    "bedrock [parse]: {}: `{}` expected a string or byte-string literal",
                    x.loc, who
                )),
            }
        };
        let make_byte_check = |b_id: &SExpr, get_fn: &str, idx: usize, byte_val: u8, ci: bool, l: &Loc| -> SExpr {
            let get_head = if get_fn == "slice-ref" { sym(get_fn, l) } else { fn_sym(get_fn, l) };
            let get_call = list(vec![get_head, b_id.clone(), int(idx as i128, l)], l);
            if ci && ((65..=90).contains(&byte_val) || (97..=122).contains(&byte_val)) {
                let folded = list(vec![sym("bitor", l), get_call, int(32, l)], l);
                list(vec![sym("=", l), folded, int((byte_val | 32) as i128, l)], l)
            } else {
                list(vec![sym("=", l), get_call, int(byte_val as i128, l)], l)
            }
        };
        let make_body_check = |b_id: &SExpr, get_fn: &str, bs: &[u8], ci: bool, l: &Loc| -> SExpr {
            if bs.len() == 1 {
                make_byte_check(b_id, get_fn, 0, bs[0], ci, l)
            } else {
                let mut xs = Vec::with_capacity(bs.len() + 1);
                xs.push(sym("and", l));
                for (i, &bv) in bs.iter().enumerate() {
                    xs.push(make_byte_check(b_id, get_fn, i, bv, ci, l));
                }
                list(xs, l)
            }
        };
        let with_target = |b_expr: &SExpr, build: &mut dyn FnMut(&SExpr) -> SExpr| -> SExpr {
            if matches!(
                b_expr.kind,
                SExprKind::Symbol(_) | SExprKind::ResolvedSym(_, DefRef::Local(_))
            ) {
                build(b_expr)
            } else {
                let tmp = self.fresh_sugar_sym("bytes_val");
                let tmp_sym = sym(&tmp, loc);
                let body = build(&tmp_sym);
                list(
                    vec![
                        sym("let", loc),
                        list(vec![list(vec![tmp_sym, b_expr.clone()], loc)], loc),
                        body,
                    ],
                    loc,
                )
            }
        };

        match head {
            "bytes-lit" => {
                if args.len() != 1 {
                    return Err(format!(
                        "bedrock [parse]: {}: expected `(bytes-lit \"string\")` or `(bytes-lit #\"bytes\")`",
                        loc
                    ));
                }
                let bs = literal_bytes("bytes-lit", &args[0])?;
                let n = bs.len();
                if n == 0 {
                    return Ok(list(vec![fn_sym("bytes-empty", loc)], loc));
                }
                let lit_loc = &args[0].loc;
                let sl_id = sym(&self.fresh_sugar_sym("bytes_sl"), loc);
                let sl_bind = list(
                    vec![sl_id.clone(), list(vec![sym("slice-lit", loc), args[0].clone()], loc)],
                    loc,
                );
                let call = list(
                    vec![fn_sym("bytes-from-slice", loc), sl_id, int(n as i128, lit_loc)],
                    loc,
                );
                Ok(list(vec![sym("let-view", loc), list(vec![sl_bind], loc), call], loc))
            }
            "bytes-append-lit!" | "bytebuf-append-lit!" => {
                if args.len() != 2 {
                    return Err(format!(
                        "bedrock [parse]: {}: expected `({} buf-expr \"literal\")`",
                        loc, head
                    ));
                }
                let bs = literal_bytes(head, &args[1])?;
                let n = bs.len();
                let lit_loc = &args[1].loc;
                let append_fn = if head == "bytebuf-append-lit!" {
                    "bytebuf-append-slice!"
                } else {
                    "bytes-append-slice!"
                };
                let sl_id = sym(&self.fresh_sugar_sym("lit_sl"), loc);
                let sl_bind = list(
                    vec![sl_id.clone(), list(vec![sym("slice-lit", loc), args[1].clone()], loc)],
                    loc,
                );
                let call = list(
                    vec![fn_sym(append_fn, loc), args[0].clone(), sl_id, int(n as i128, lit_loc)],
                    loc,
                );
                Ok(list(vec![sym("let-view", loc), list(vec![sl_bind], loc), call], loc))
            }
            "bytes-eq-lit?" | "bytes-eq-ci-lit?" => {
                let ci = head == "bytes-eq-ci-lit?";
                if args.len() != 2 {
                    return Err(format!(
                        "bedrock [parse]: {}: expected `({} bytes-expr \"literal\")`",
                        loc, head
                    ));
                }
                let bs = literal_bytes(head, &args[1])?;
                let lit_loc = &args[1].loc;
                Ok(with_target(&args[0], &mut |b_id| {
                    let len_check = list(
                        vec![
                            sym("=", loc),
                            list(vec![fn_sym("bytes-len", loc), b_id.clone()], loc),
                            int(bs.len() as i128, lit_loc),
                        ],
                        loc,
                    );
                    if bs.is_empty() {
                        len_check
                    } else {
                        let mut xs = Vec::with_capacity(bs.len() + 2);
                        xs.push(sym("and", loc));
                        xs.push(len_check);
                        for (i, &bv) in bs.iter().enumerate() {
                            xs.push(make_byte_check(b_id, "bytes-get", i, bv, ci, lit_loc));
                        }
                        list(xs, loc)
                    }
                }))
            }
            "slice-eq-lit?" | "slice-eq-ci-lit?" => {
                let ci = head == "slice-eq-ci-lit?";
                if args.len() != 3 {
                    return Err(format!(
                        "bedrock [parse]: {}: expected `({} slice-expr len-expr \"literal\")`",
                        loc, head
                    ));
                }
                let bs = literal_bytes(head, &args[2])?;
                let lit_loc = &args[2].loc;
                let len_expr = &args[1];
                Ok(with_target(&args[0], &mut |s_id| {
                    let len_check = list(
                        vec![sym("=", loc), len_expr.clone(), int(bs.len() as i128, lit_loc)],
                        loc,
                    );
                    if bs.is_empty() {
                        len_check
                    } else {
                        let mut xs = Vec::with_capacity(bs.len() + 2);
                        xs.push(sym("and", loc));
                        xs.push(len_check);
                        for (i, &bv) in bs.iter().enumerate() {
                            xs.push(make_byte_check(s_id, "slice-ref", i, bv, ci, lit_loc));
                        }
                        list(xs, loc)
                    }
                }))
            }
            "bytes-match" | "bytes-match-ci" | "slice-match" | "slice-match-ci" => {
                let ci = head.ends_with("-ci");
                let is_slice = head.starts_with("slice-");
                let min_args = if is_slice { 3 } else { 2 };
                if args.len() < min_args {
                    return Err(format!(
                        "bedrock [parse]: {}: expected `({} {} [\"lit\" body ...] ... [else default ...])`",
                        loc,
                        head,
                        if is_slice { "slice length" } else { "bytes-expr" }
                    ));
                }
                let b_expr = &args[0];
                let slice_len = if is_slice { Some(&args[1]) } else { None };
                let clause_exprs = if is_slice { &args[2..] } else { &args[1..] };

                let wrap_body = |body: &[SExpr], cl_loc: &Loc| -> SExpr {
                    if body.len() == 1 {
                        body[0].clone()
                    } else {
                        let mut xs = Vec::with_capacity(body.len() + 1);
                        xs.push(sym("begin", cl_loc));
                        xs.extend_from_slice(body);
                        list(xs, cl_loc)
                    }
                };

                struct LitEntry<'e> {
                    bs: Vec<u8>,
                    pat_loc: &'e Loc,
                    body: SExpr,
                    cl_loc: &'e Loc,
                }
                let mut entries: Vec<LitEntry<'_>> = Vec::new();
                let mut default_expr: Option<SExpr> = None;

                for (ci_idx, cl_sexpr) in clause_exprs.iter().enumerate() {
                    let cl = cl_sexpr.as_list().ok_or_else(|| {
                        format!(
                            "bedrock [parse]: {}: expected clause `[pattern body ...]` or `[else body ...]` in `{}`",
                            cl_sexpr.loc, head
                        )
                    })?;
                    if cl.len() < 2 {
                        return Err(format!(
                            "bedrock [parse]: {}: expected clause `[pattern body ...]` or `[else body ...]` in `{}`",
                            cl_sexpr.loc, head
                        ));
                    }
                    let pat = &cl[0];
                    let body = wrap_body(&cl[1..], &cl_sexpr.loc);
                    if matches!(pat.as_sym(), Some("else") | Some("_")) {
                        if ci_idx + 1 != clause_exprs.len() {
                            return Err(format!(
                                "bedrock [parse]: {}: `else` clause must be the final clause in `{}`",
                                cl_sexpr.loc, head
                            ));
                        }
                        default_expr = Some(body);
                        break;
                    }
                    match &pat.kind {
                        SExprKind::Str(_) | SExprKind::Bytes(_) => {
                            entries.push(LitEntry {
                                bs: literal_bytes(head, pat)?,
                                pat_loc: &pat.loc,
                                body,
                                cl_loc: &cl_sexpr.loc,
                            });
                        }
                        SExprKind::List(pl) if !pl.is_empty() => {
                            for p in pl {
                                entries.push(LitEntry {
                                    bs: literal_bytes(head, p)?,
                                    pat_loc: &p.loc,
                                    body: body.clone(),
                                    cl_loc: &cl_sexpr.loc,
                                });
                            }
                        }
                        _ => {
                            return Err(format!(
                                "bedrock [parse]: {}: expected string/bytes literal or non-empty list of literals in `{}`",
                                pat.loc, head
                            ));
                        }
                    }
                }
                let default_e = default_expr.ok_or_else(|| {
                    format!(
                        "bedrock [parse]: {}: missing required `[else default-expr]` clause in `{}`",
                        loc, head
                    )
                })?;

                let get_fn = if is_slice { "slice-ref" } else { "bytes-get" };
                Ok(with_target(b_expr, &mut |b_id| {
                    if entries.is_empty() {
                        if let Some(sl) = slice_len {
                            return list(vec![sym("begin", loc), sl.clone(), default_e.clone()], loc);
                        }
                        return default_e.clone();
                    }
                    let mut bucket_order: Vec<usize> = Vec::new();
                    let mut buckets: HashMap<usize, Vec<&LitEntry<'_>>> = HashMap::new();
                    for e in &entries {
                        let l = e.bs.len();
                        if !buckets.contains_key(&l) {
                            bucket_order.push(l);
                        }
                        buckets.entry(l).or_default().push(e);
                    }
                    let len_sym = sym(&self.fresh_sugar_sym("bytes_len"), loc);
                    let mut outer_cond = Vec::with_capacity(bucket_order.len() + 2);
                    outer_cond.push(sym("cond", loc));
                    for l in bucket_order {
                        let group = &buckets[&l];
                        let rhs = if l == 0 {
                            group[0].body.clone()
                        } else {
                            let mut inner = Vec::with_capacity(group.len() + 2);
                            inner.push(sym("cond", loc));
                            for e in group {
                                let chk = make_body_check(b_id, get_fn, &e.bs, ci, e.pat_loc);
                                inner.push(list(vec![chk, e.body.clone()], e.cl_loc));
                            }
                            inner.push(list(vec![sym("else", loc), default_e.clone()], loc));
                            list(inner, loc)
                        };
                        outer_cond.push(list(
                            vec![
                                list(vec![sym("=", loc), len_sym.clone(), int(l as i128, loc)], loc),
                                rhs,
                            ],
                            loc,
                        ));
                    }
                    outer_cond.push(list(vec![sym("else", loc), default_e.clone()], loc));
                    let len_init = match slice_len {
                        Some(sl) => sl.clone(),
                        None => list(vec![fn_sym("bytes-len", loc), b_id.clone()], loc),
                    };
                    list(
                        vec![
                            sym("let", loc),
                            list(vec![list(vec![len_sym, len_init], loc)], loc),
                            list(outer_cond, loc),
                        ],
                        loc,
                    )
                }))
            }
            _ => unreachable!(),
        }
    }

    fn desugar_with_view(&self, args: &[SExpr], loc: &Loc) -> Result<SExpr, String> {
        let (is_mut, rest) = if args.first().and_then(|x| x.as_kw()) == Some("mut") {
            (true, &args[1..])
        } else {
            (false, args)
        };
        if rest.len() < 2 {
            return Err(format!(
                "bedrock [parse]: {}: malformed with-view",
                loc
            ));
        }
        let binds = rest[0]
            .as_list()
            .ok_or_else(|| format!("bedrock [parse]: {}: with-view expects binding list", loc))?;
        let body = &rest[1..];
        let mut tmp_counter = 0usize;

        fn wrap_lv(is_mut: bool, lhs: SExpr, view: SExpr, body: Vec<SExpr>, loc: &Loc) -> SExpr {
            let mut items = vec![SExpr {
                kind: SExprKind::Symbol("let-view".into()),
                loc: loc.clone(),
            }];
            if is_mut {
                items.push(SExpr {
                    kind: SExprKind::Keyword("mut".into()),
                    loc: loc.clone(),
                });
            }
            items.push(SExpr {
                kind: SExprKind::List(vec![SExpr {
                    kind: SExprKind::List(vec![lhs, view]),
                    loc: loc.clone(),
                }]),
                loc: loc.clone(),
            });
            items.extend(body);
            SExpr {
                kind: SExprKind::List(items),
                loc: loc.clone(),
            }
        }

        fn step_to_view(cur: SExpr, step: &SExpr, last: bool) -> Result<SExpr, String> {
            let loc = &step.loc;
            match &step.kind {
                SExprKind::Symbol(s) => match s.as_str() {
                    "shared-deref" | "box-deref" | "in-deref" | "array-slice"
                    | "maybe-uninit-deref" => Ok(SExpr {
                        kind: SExprKind::List(vec![step.clone(), cur]),
                        loc: loc.clone(),
                    }),
                    _ => Ok(SExpr {
                        kind: SExprKind::List(vec![
                            SExpr {
                                kind: SExprKind::Symbol("field".into()),
                                loc: loc.clone(),
                            },
                            cur,
                            step.clone(),
                        ]),
                        loc: loc.clone(),
                    }),
                },
                SExprKind::List(sl) if !sl.is_empty() => {
                    let op = sl[0].as_sym().ok_or_else(|| {
                        format!("bedrock [parse]: {}: invalid with-view step", loc)
                    })?;
                    if op == "split-at" && !last {
                        return Err(format!(
                            "bedrock [parse]: {}: split-at may only appear as final with-view step",
                            loc
                        ));
                    }
                    let mut out = vec![sl[0].clone(), cur];
                    out.extend_from_slice(&sl[1..]);
                    Ok(SExpr {
                        kind: SExprKind::List(out),
                        loc: loc.clone(),
                    })
                }
                _ => Err(format!("bedrock [parse]: {}: invalid with-view step", loc)),
            }
        }

        fn pure_field_step(step: &SExpr) -> Option<SExpr> {
            match &step.kind {
                SExprKind::Symbol(s) => match s.as_str() {
                    "shared-deref" | "box-deref" | "in-deref" | "array-slice"
                    | "maybe-uninit-deref" => None,
                    _ => Some(step.clone()),
                },
                SExprKind::List(sl)
                    if sl.len() == 2
                        && sl[0].as_sym() == Some("field")
                        && sl[1].as_sym().is_some() =>
                {
                    Some(sl[1].clone())
                }
                _ => None,
            }
        }

        fn make_field_sexpr(target: SExpr, fname: SExpr, loc: &Loc) -> SExpr {
            SExpr {
                kind: SExprKind::List(vec![
                    SExpr {
                        kind: SExprKind::Symbol("field".into()),
                        loc: loc.clone(),
                    },
                    target,
                    fname,
                ]),
                loc: loc.clone(),
            }
        }

        fn expand_bind(
            is_mut: bool,
            bind: &SExpr,
            inner_body: Vec<SExpr>,
            tmp_counter: &mut usize,
        ) -> Result<SExpr, String> {
            let bl = bind.as_list().ok_or_else(|| {
                format!("bedrock [parse]: {}: malformed with-view binding", bind.loc)
            })?;
            if bl.len() == 2 {
                return Ok(wrap_lv(is_mut, bl[0].clone(), bl[1].clone(), inner_body, &bind.loc));
            }
            if bl.len() >= 4 && bl[2].as_sym() == Some("->") {
                let target_lhs = bl[0].clone();
                let mut cur = bl[1].clone();
                let steps = &bl[3..];
                let mut wrappers: Vec<(SExpr, SExpr, Loc)> = Vec::new();
                let mut idx = 0usize;
                while idx < steps.len() {
                    if let Some(fname0) = pure_field_step(&steps[idx]) {
                        let mut fexpr = make_field_sexpr(cur, fname0, &steps[idx].loc);
                        let mut end = idx + 1;
                        while end < steps.len() {
                            if let Some(fname) = pure_field_step(&steps[end]) {
                                fexpr = make_field_sexpr(fexpr, fname, &steps[end].loc);
                                end += 1;
                            } else {
                                break;
                            }
                        }
                        let is_last = end == steps.len();
                        let wloc = steps[end - 1].loc.clone();
                        if is_last {
                            wrappers.push((target_lhs.clone(), fexpr, wloc));
                            cur = target_lhs.clone();
                        } else {
                            let tid = SExpr {
                                kind: SExprKind::Symbol(format!("__wv_{}", *tmp_counter)),
                                loc: wloc.clone(),
                            };
                            *tmp_counter += 1;
                            wrappers.push((tid.clone(), fexpr, wloc));
                            cur = tid;
                        }
                        idx = end;
                    } else {
                        let is_last = idx + 1 == steps.len();
                        let v = step_to_view(cur, &steps[idx], is_last)?;
                        if is_last {
                            wrappers.push((target_lhs.clone(), v, steps[idx].loc.clone()));
                            cur = target_lhs.clone();
                        } else {
                            let tid = SExpr {
                                kind: SExprKind::Symbol(format!("__wv_{}", *tmp_counter)),
                                loc: steps[idx].loc.clone(),
                            };
                            *tmp_counter += 1;
                            wrappers.push((tid.clone(), v, steps[idx].loc.clone()));
                            cur = tid;
                        }
                        idx += 1;
                    }
                }
                let mut acc = inner_body;
                for (lhs, view, wloc) in wrappers.into_iter().rev() {
                    acc = vec![wrap_lv(is_mut, lhs, view, acc, &wloc)];
                }
                return Ok(acc.pop().unwrap());
            }
            Err(format!(
                "bedrock [parse]: {}: expected [x view] or [x base -> step ...]",
                bind.loc
            ))
        }

        let mut acc: Vec<SExpr> = body.to_vec();
        for b in binds.iter().rev() {
            acc = vec![expand_bind(is_mut, b, acc, &mut tmp_counter)?];
        }
        Ok(acc.pop().unwrap())
    }

    fn parse_expr(&self, x: &SExpr, pctx: &mut PCtx) -> Result<Expr, String> {
        let loc = &x.loc;
        match &x.kind {
            SExprKind::Int(n) => Ok(Expr::new(ExprKind::Int(*n), None, loc.clone())),
            SExprKind::Float(f) => Ok(Expr::new(ExprKind::Float(*f), None, loc.clone())),
            SExprKind::Bool(b) => Ok(Expr::new(ExprKind::Bool(*b), None, loc.clone())),
            SExprKind::Char(c) => Ok(Expr::new(ExprKind::Int(*c as u32 as i128), None, loc.clone())),
            SExprKind::ResolvedSym(sym, dref) => match dref {
                DefRef::Local(u) => Ok(Expr::new(
                    ExprKind::Var {
                        name: u.clone(),
                        top_ref: None,
                    },
                    None,
                    loc.clone(),
                )),
                DefRef::Const(r) | DefRef::Fn(r) => Ok(Expr::new(
                    ExprKind::Var {
                        name: sym.clone(),
                        top_ref: Some(*r),
                    },
                    None,
                    loc.clone(),
                )),
                DefRef::Variant(uref, tag) => Ok(Expr::new(
                    ExprKind::UnionMake {
                        union_ref: *uref,
                        type_args: Vec::new(),
                        tag: tag.clone(),
                        field_exprs: Vec::new(),
                    },
                    None,
                    loc.clone(),
                )),
                _ => Ok(Expr::new(
                    ExprKind::Var {
                        name: sym.clone(),
                        top_ref: None,
                    },
                    None,
                    loc.clone(),
                )),
            },
            SExprKind::Symbol(sym) => {
                if let Some(local) = pctx.locals.get(sym) {
                    return Ok(Expr::new(
                        ExprKind::Var {
                            name: local.clone(),
                            top_ref: None,
                        },
                        None,
                        loc.clone(),
                    ));
                }
                if let Some(cref) = self.resolve_const(sym) {
                    return Ok(Expr::new(
                        ExprKind::Var {
                            name: sym.clone(),
                            top_ref: Some(cref),
                        },
                        None,
                        loc.clone(),
                    ));
                }
                if self.local_fns.contains(sym) || self.imp.fns.contains_key(sym) {
                    return Ok(Expr::new(
                        ExprKind::Var {
                            name: sym.clone(),
                            top_ref: Some(self.resolve_fn(sym)),
                        },
                        None,
                        loc.clone(),
                    ));
                }
                // Bare 0-arg variant or unbound var (caught by elaborate)
                Ok(Expr::new(
                    ExprKind::Var {
                        name: sym.clone(),
                        top_ref: None,
                    },
                    None,
                    loc.clone(),
                ))
            }
            SExprKind::List(xs) => {
                if xs.is_empty() {
                    return Err(format!("bedrock [parse]: {}: empty application ()", loc));
                }
                let args = &xs[1..];

                // 0. Hygienically pre-resolved symbol from a defining module (never shadowed by caller locals!)
                if let SExprKind::ResolvedSym(head, dref) = &xs[0].kind {
                    if let Some(e) = self.parse_resolved_call(head, dref, args, pctx, loc)? {
                        return Ok(e);
                    }
                }

                let head = xs[0].as_sym().ok_or_else(|| {
                    format!(
                        "bedrock [parse]: {}: expected identifier in operator position, got {}",
                        loc,
                        xs[0].short_desc()
                    )
                })?;

                // 1. Local variable in operator position -> local Fn closure call!
                if let Some(local_fn) = pctx.locals.get(head).cloned() {
                    let mut pargs = Vec::with_capacity(args.len());
                    for a in args {
                        pargs.push(self.parse_expr(a, pctx)?);
                    }
                    return Ok(Expr::new(
                        ExprKind::Call {
                            callee: Callee::Local(local_fn),
                            type_args: Vec::new(),
                            ghost_args: Vec::new(),
                            args: pargs,
                        },
                        None,
                        loc.clone(),
                    ));
                }

                // 1b. Local `let-syntax` macro scope & user `syntax-rules` macro invocation
                if head == "let-syntax" {
                    return self.parse_let_syntax_expr(args, pctx, loc);
                }
                if let Some(mdef) = self.lookup_macro(&xs[0], pctx) {
                    return self.parse_macro_call_expr(mdef, x, pctx);
                }

                // 2. Unsafe forms gated by `(require bedrock/unsafe)`
                if UNSAFE_FORMS.contains(&head) {
                    if !self.has_unsafe {
                        return Err(format!(
                            "bedrock [parse]: {}: unsafe form `{}` is not available; add `(require bedrock/unsafe)`",
                            loc, head
                        ));
                    }
                    if head == "unsafe" {
                        let body = self.parse_body(args, pctx, loc)?;
                        return Ok(Expr::new(ExprKind::Unsafe(Box::new(body)), None, loc.clone()));
                    }
                    return self.parse_prim(head, args, pctx, loc);
                }

                if head == "for-slice" || head == "for-vec" {
                    let desugared =
                        self.desugar_for_slice_vec(head == "for-vec", args, loc)?;
                    return self.parse_expr(&desugared, pctx);
                }
                if head == "if-let" || head == "when-let" {
                    let desugared = self.desugar_if_when_let(head == "when-let", args, loc)?;
                    return self.parse_expr(&desugared, pctx);
                }
                // 3. `with-view` / standalone `use-view` / `bytes-sugar` built-in hygienic desugaring
                if self.has_bytes_sugar
                    && matches!(
                        head,
                        "bytes-lit"
                            | "bytes-append-lit!"
                            | "bytebuf-append-lit!"
                            | "bytes-eq-lit?"
                            | "bytes-eq-ci-lit?"
                            | "bytes-match"
                            | "bytes-match-ci"
                            | "slice-eq-lit?"
                            | "slice-eq-ci-lit?"
                            | "slice-match"
                            | "slice-match-ci"
                    )
                {
                    let desugared = self.desugar_bytes_sugar(head, args, &[], loc)?;
                    return self.parse_expr(&desugared, pctx);
                }
                if head == "with-view" {
                    let desugared = self.desugar_with_view(args, loc)?;
                    return self.parse_expr(&desugared, pctx);
                }
                if head == "use-view" {
                    let (is_mut, binds) = if !args.is_empty() && args[0].as_kw() == Some("mut") {
                        (true, &args[1..])
                    } else {
                        (false, args)
                    };
                    if binds.is_empty() {
                        return Err(format!(
                            "bedrock [parse]: {}: use-view expects at least one binding",
                            loc
                        ));
                    }
                    let mut wv_args = Vec::with_capacity(if is_mut { 3 } else { 2 });
                    if is_mut {
                        wv_args.push(SExpr {
                            kind: SExprKind::Keyword("mut".into()),
                            loc: args[0].loc.clone(),
                        });
                    }
                    wv_args.push(SExpr {
                        kind: SExprKind::List(binds.to_vec()),
                        loc: loc.clone(),
                    });
                    wv_args.push(SExpr {
                        kind: SExprKind::List(vec![SExpr {
                            kind: SExprKind::Symbol("void".into()),
                            loc: loc.clone(),
                        }]),
                        loc: loc.clone(),
                    });
                    let desugared = self.desugar_with_view(&wv_args, loc)?;
                    return self.parse_expr(&desugared, pctx);
                }

                // 4. Kernel special forms
                match head {
                    "void" => Ok(Expr::new(ExprKind::Unit, None, loc.clone())),
                    "begin" => self.parse_body(args, pctx, loc),
                    "let" | "let*" => {
                        if args.is_empty() {
                            return Err(format!(
                                "bedrock [parse]: {}: `{}` expects bindings and body",
                                loc, head
                            ));
                        }
                        let is_stmt = args[0]
                            .as_list()
                            .and_then(|b| b.first())
                            .and_then(|x| x.as_sym())
                            .is_some();
                        if is_stmt {
                            let mut bctx = pctx.clone();
                            let parsed_bs = self.parse_let_bindings(args, true, false, &mut bctx)?;
                            Ok(Expr::new(
                                ExprKind::Let {
                                    bindings: parsed_bs,
                                    kind: LetKind::Sequential,
                                    body: Box::new(Expr::new(ExprKind::Unit, None, loc.clone())),
                                    drops: Vec::new(),
                                },
                                None,
                                loc.clone(),
                            ))
                        } else {
                            if args.len() < 2 {
                                return Err(format!(
                                    "bedrock [parse]: {}: `{}` expects bindings and body",
                                    loc, head
                                ));
                            }
                            let binds = args[0].as_list().ok_or_else(|| {
                                format!("bedrock [parse]: {}: expected binding list", args[0].loc)
                            })?;
                            let seq = head == "let*";
                            let mut bctx = pctx.clone();
                            let parsed_bs =
                                self.parse_let_bindings(binds, seq, false, &mut bctx)?;
                            let body = self.parse_body(&args[1..], &mut bctx, loc)?;
                            Ok(Expr::new(
                                ExprKind::Let {
                                    bindings: parsed_bs,
                                    kind: if seq {
                                        LetKind::Sequential
                                    } else {
                                        LetKind::Parallel
                                    },
                                    body: Box::new(body),
                                    drops: Vec::new(),
                                },
                                None,
                                loc.clone(),
                            ))
                        }
                    }
                    "var" => {
                        if args.is_empty() {
                            return Err(format!("bedrock [parse]: {}: malformed var", loc));
                        }
                        let is_stmt = args[0]
                            .as_list()
                            .and_then(|b| b.first())
                            .and_then(|x| x.as_sym())
                            .is_some();
                        if is_stmt {
                            let mut vctx = pctx.clone();
                            let parsed_bs = self.parse_let_bindings(args, true, false, &mut vctx)?;
                            Ok(Expr::new(
                                ExprKind::Let {
                                    bindings: parsed_bs,
                                    kind: LetKind::Var,
                                    body: Box::new(Expr::new(ExprKind::Unit, None, loc.clone())),
                                    drops: Vec::new(),
                                },
                                None,
                                loc.clone(),
                            ))
                        } else {
                            if args.len() < 2 {
                                return Err(format!("bedrock [parse]: {}: malformed var block", loc));
                            }
                            let binds = args[0].as_list().ok_or_else(|| {
                                format!("bedrock [parse]: {}: expected var bindings", args[0].loc)
                            })?;
                            let mut vctx = pctx.clone();
                            let parsed_bs = self.parse_let_bindings(binds, true, false, &mut vctx)?;
                            let body = self.parse_body(&args[1..], &mut vctx, loc)?;
                            Ok(Expr::new(
                                ExprKind::Let {
                                    bindings: parsed_bs,
                                    kind: LetKind::Var,
                                    body: Box::new(body),
                                    drops: Vec::new(),
                                },
                                None,
                                loc.clone(),
                            ))
                        }
                    }
                    "set!" if args.len() == 2 => {
                        let lhs = self.parse_expr(&args[0], pctx)?;
                        let rhs = self.parse_expr(&args[1], pctx)?;
                        Ok(Expr::new(
                            ExprKind::Prim {
                                op: "mut-set!".into(),
                                type_arg: None,
                                order: None,
                                args: vec![lhs, rhs],
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                    "return" => {
                        let val = if args.is_empty() {
                            Expr::new(ExprKind::Unit, None, loc.clone())
                        } else if args.len() == 1 {
                            self.parse_expr(&args[0], pctx)?
                        } else {
                            return Err(format!(
                                "bedrock [parse]: {}: return expects 0 or 1 arg",
                                loc
                            ));
                        };
                        Ok(Expr::new(ExprKind::Return(Box::new(val)), None, loc.clone()))
                    }
                    "if" if args.len() == 3 => Ok(Expr::new(
                        ExprKind::If {
                            cond: Box::new(self.parse_expr(&args[0], pctx)?),
                            then_br: Box::new(self.parse_expr(&args[1], pctx)?),
                            else_br: Box::new(self.parse_expr(&args[2], pctx)?),
                        },
                        None,
                        loc.clone(),
                    )),
                    "ignore" if args.len() == 1 => {
                        let e = self.parse_expr(&args[0], pctx)?;
                        Ok(Expr::new(
                            ExprKind::Begin(vec![e, Expr::new(ExprKind::Unit, None, loc.clone())]),
                            None,
                            loc.clone(),
                        ))
                    }
                    "when" if args.len() >= 2 => {
                        let c = self.parse_expr(&args[0], pctx)?;
                        let b = self.parse_body(&args[1..], pctx, loc)?;
                        Ok(Expr::new(
                            ExprKind::If {
                                cond: Box::new(c),
                                then_br: Box::new(Expr::new(
                                    ExprKind::Begin(vec![
                                        b,
                                        Expr::new(ExprKind::Unit, None, loc.clone()),
                                    ]),
                                    None,
                                    loc.clone(),
                                )),
                                else_br: Box::new(Expr::new(ExprKind::Unit, None, loc.clone())),
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                    "unless" if args.len() >= 2 => {
                        let c = self.parse_expr(&args[0], pctx)?;
                        let b = self.parse_body(&args[1..], pctx, loc)?;
                        Ok(Expr::new(
                            ExprKind::If {
                                cond: Box::new(c),
                                then_br: Box::new(Expr::new(ExprKind::Unit, None, loc.clone())),
                                else_br: Box::new(Expr::new(
                                    ExprKind::Begin(vec![
                                        b,
                                        Expr::new(ExprKind::Unit, None, loc.clone()),
                                    ]),
                                    None,
                                    loc.clone(),
                                )),
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                    "cond" => {
                        let mut acc = Expr::new(ExprKind::Unit, None, loc.clone());
                        for cl_expr in args.iter().rev() {
                            let cl = cl_expr.as_list().ok_or_else(|| {
                                format!("bedrock [parse]: {}: malformed cond clause", cl_expr.loc)
                            })?;
                            if cl.len() < 2 {
                                return Err(format!(
                                    "bedrock [parse]: {}: cond clause needs test and body",
                                    cl_expr.loc
                                ));
                            }
                            let body = self.parse_body(&cl[1..], pctx, &cl_expr.loc)?;
                            if cl[0].as_sym() == Some("else") {
                                acc = body;
                            } else {
                                let test = self.parse_expr(&cl[0], pctx)?;
                                acc = Expr::new(
                                    ExprKind::If {
                                        cond: Box::new(test),
                                        then_br: Box::new(body),
                                        else_br: Box::new(acc),
                                    },
                                    None,
                                    cl_expr.loc.clone(),
                                );
                            }
                        }
                        Ok(acc)
                    }
                    "lambda" if args.len() >= 2 => {
                        let plist = args[0].as_list().ok_or_else(|| {
                            format!("bedrock [parse]: {}: lambda expects param list", args[0].loc)
                        })?;
                        let mut lctx = pctx.clone();
                        lctx.loop_labels.clear();
                        let mut raw_ps = Vec::new();
                        for p in plist {
                            if let Some(s) = p.as_sym() {
                                let sym = lctx.bind_fresh(s);
                                raw_ps.push((sym, Mode::Owned, None));
                            } else {
                                let (pn, mode, ts) = self.split_param(p)?;
                                let sym = lctx.bind_fresh(&pn);
                                raw_ps.push((sym, mode, Some(ts)));
                            }
                        }
                        let mut params = Vec::new();
                        for (sym, mode, ts_opt) in raw_ps {
                            let ty = match ts_opt {
                                Some(ts) => self.parse_type(ts, &lctx)?,
                                None => Type::Var("__infer".into()),
                            };
                            params.push(KParam {
                                name: sym,
                                mode,
                                ty,
                                scoped_to: None,
                            });
                        }
                        let body = self.parse_body(&args[1..], &mut lctx, loc)?;
                        Ok(Expr::new(
                            ExprKind::Lambda {
                                params,
                                body: Box::new(body),
                                captures: Vec::new(),
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                    "let-view" => {
                        let (is_mut, rest) =
                            if args.first().and_then(|x| x.as_kw()) == Some("mut") {
                                (true, &args[1..])
                            } else {
                                (false, args)
                            };
                        if rest.len() < 2 {
                            return Err(format!("bedrock [parse]: {}: malformed let-view", loc));
                        }
                        let binds = rest[0].as_list().ok_or_else(|| {
                            format!("bedrock [parse]: {}: let-view expects binding list", loc)
                        })?;
                        self.parse_let_view_chain(is_mut, binds, &rest[1..], pctx, loc)
                    }
                    "for-index" if args.len() >= 2 => {
                        let hdr = args[0].as_list().ok_or_else(|| {
                            format!("bedrock [parse]: {}: for-index expects ([i bound])", loc)
                        })?;
                        if hdr.len() != 1 {
                            return Err(format!(
                                "bedrock [parse]: {}: for-index expects 1 binding",
                                loc
                            ));
                        }
                        let bl = hdr[0].as_list().ok_or_else(|| {
                            format!("bedrock [parse]: {}: for-index expects [i bound]", loc)
                        })?;
                        if bl.len() != 2 {
                            return Err(format!(
                                "bedrock [parse]: {}: for-index expects [i bound]",
                                loc
                            ));
                        }
                        let var_raw = bl[0].as_sym().ok_or_else(|| {
                            format!("bedrock [parse]: {}: for-index var must be symbol", bl[0].loc)
                        })?;
                        let bound = self.parse_expr(&bl[1], pctx)?;
                        let mut fctx = pctx.clone();
                        let var = fctx.bind_fresh(var_raw);
                        let body = self.parse_body(&args[1..], &mut fctx, loc)?;
                        Ok(Expr::new(
                            ExprKind::ForIndex {
                                var,
                                bound: Box::new(bound),
                                body: Box::new(body),
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                    "loop" if args.len() >= 2 => self.parse_loop_expr(args, pctx, loc),
                    "while" => self.parse_while_expr(args, pctx, loc),
                    "recur" | "continue" => {
                        let (label, rest) = if args.len() >= 2 && args[0].as_kw() == Some("label") {
                            let l = args[1].as_sym().ok_or_else(|| {
                                format!("bedrock [parse]: {}: #:label expects symbol", loc)
                            })?;
                            (Some(l.to_string()), &args[2..])
                        } else if let Some(s) = args.first().and_then(|x| x.as_sym()) {
                            if pctx.loop_labels.contains(s) {
                                (Some(s.to_string()), &args[1..])
                            } else {
                                (None, args)
                            }
                        } else {
                            (None, args)
                        };
                        let mut rargs = Vec::with_capacity(rest.len());
                        for a in rest {
                            rargs.push(self.parse_expr(a, pctx)?);
                        }
                        Ok(Expr::new(
                            ExprKind::Recur { label, args: rargs },
                            None,
                            loc.clone(),
                        ))
                    }
                    "break" => {
                        let (label, rest) = if args.len() >= 2 && args[0].as_kw() == Some("label") {
                            let l = args[1].as_sym().ok_or_else(|| {
                                format!("bedrock [parse]: {}: #:label expects symbol", loc)
                            })?;
                            (Some(l.to_string()), &args[2..])
                        } else if let Some(s) = args.first().and_then(|x| x.as_sym()) {
                            if pctx.loop_labels.contains(s) {
                                (Some(s.to_string()), &args[1..])
                            } else {
                                (None, args)
                            }
                        } else {
                            (None, args)
                        };
                        let val = if rest.is_empty() {
                            Expr::new(ExprKind::Unit, None, loc.clone())
                        } else {
                            self.parse_expr(&rest[0], pctx)?
                        };
                        Ok(Expr::new(
                            ExprKind::Break {
                                label,
                                expr: Box::new(val),
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                    "perform" if !args.is_empty() => {
                        let eref = self.resolve_effect_sexpr(&args[0]).ok_or_else(|| {
                            format!("bedrock [parse]: {}: perform expects effect name", loc)
                        })?;
                        let mut pargs = Vec::new();
                        for a in &args[1..] {
                            pargs.push(self.parse_expr(a, pctx)?);
                        }
                        Ok(Expr::new(
                            ExprKind::Perform {
                                eff_ref: eref,
                                args: pargs,
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                    "handle" if args.len() >= 2 => self.parse_handle_expr(args, pctx, loc),
                    "match" if args.len() >= 2 => self.parse_match_expr(args, pctx, loc),
                    "let-else" => self.parse_let_else_expr(args, None, pctx, loc),
                    "try?" => {
                        if args.len() != 1 {
                            return Err(format!(
                                "bedrock [parse]: {}: `try?` expects exactly 1 argument, got {}",
                                loc,
                                args.len()
                            ));
                        }
                        let inner = self.parse_expr(&args[0], pctx)?;
                        Ok(Expr::new(ExprKind::Try(Box::new(inner)), None, loc.clone()))
                    }
                    "try-or" => {
                        if args.len() != 2 {
                            return Err(format!(
                                "bedrock [parse]: {}: `try-or` expects `(try-or expr AbortEff)`, got {} arguments",
                                loc,
                                args.len()
                            ));
                        }
                        let inner = self.parse_expr(&args[0], pctx)?;
                        let eref = self.resolve_effect_sexpr(&args[1]).ok_or_else(|| {
                            format!(
                                "bedrock [parse]: {}: `try-or` expects an effect name as second argument",
                                args[1].loc
                            )
                        })?;
                        Ok(Expr::new(
                            ExprKind::TryOr {
                                expr: Box::new(inner),
                                eff_ref: eref,
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                    "switch" if args.len() >= 2 => self.parse_switch_expr(args, pctx, loc),
                    "dispatch" | "tail-dispatch" if args.len() >= 2 => {
                        let tail = head == "tail-dispatch";
                        let tname = args[0].as_sym().ok_or_else(|| {
                            format!(
                                "bedrock [parse]: {}: `{}` expects dispatch table name",
                                args[0].loc, head
                            )
                        })?;
                        let table = self.resolve_dispatch_table_sexpr(&args[0]).ok_or_else(|| {
                            format!(
                                "bedrock [parse]: {}: unknown dispatch table `{}`",
                                args[0].loc, tname
                            )
                        })?;
                        let index = self.parse_expr(&args[1], pctx)?;
                        let mut pargs = Vec::with_capacity(args.len().saturating_sub(2));
                        for a in &args[2..] {
                            pargs.push(self.parse_expr(a, pctx)?);
                        }
                        Ok(Expr::new(
                            ExprKind::Dispatch {
                                table,
                                index: Box::new(index),
                                args: pargs,
                                tail,
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                    "tail-call" if !args.is_empty() => {
                        let fname = args[0].as_sym().ok_or_else(|| {
                            format!(
                                "bedrock [parse]: {}: `tail-call` expects top-level function name",
                                args[0].loc
                            )
                        })?;
                        let callee = if let SExprKind::ResolvedSym(_, DefRef::Fn(r)) = &args[0].kind
                        {
                            *r
                        } else {
                            if pctx.locals.contains_key(fname) {
                                return Err(format!(
                                    "bedrock [parse]: {}: `tail-call` target `{}` must be a top-level function, not a local variable",
                                    args[0].loc, fname
                                ));
                            }
                            self.resolve_fn(fname)
                        };
                        let rest = &args[1..];
                        let (type_args, actual) =
                            if rest.len() >= 2 && rest[0].as_kw() == Some("types") {
                                let tl = rest[1].as_list().ok_or_else(|| {
                                    format!(
                                        "bedrock [parse]: {}: #:types expects list",
                                        rest[1].loc
                                    )
                                })?;
                                let mut ts = Vec::with_capacity(tl.len());
                                for t in tl {
                                    ts.push(self.parse_type(t, pctx)?);
                                }
                                (ts, &rest[2..])
                            } else {
                                (Vec::new(), rest)
                            };
                        let mut pargs = Vec::with_capacity(actual.len());
                        for a in actual {
                            pargs.push(self.parse_expr(a, pctx)?);
                        }
                        Ok(Expr::new(
                            ExprKind::TailCall {
                                callee,
                                type_args,
                                args: pargs,
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                    "defer" if args.len() >= 2 => {
                        let cleanup = self.parse_expr(&args[0], pctx)?;
                        let body = self.parse_body(&args[1..], pctx, loc)?;
                        Ok(Expr::new(
                            ExprKind::Defer {
                                cleanup: Box::new(cleanup),
                                body: Box::new(body),
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                    "assert" if args.len() == 1 => {
                        let p = self.parse_ip(&args[0], pctx)?;
                        Ok(Expr::new(ExprKind::Assert(p), None, loc.clone()))
                    }
                    "with-arena" if args.len() >= 2 => {
                        let rl = args[0].as_list().ok_or_else(|| {
                            format!("bedrock [parse]: {}: with-arena expects (a)", args[0].loc)
                        })?;
                        let r = rl.first().and_then(|x| x.as_sym()).ok_or_else(|| {
                            format!("bedrock [parse]: {}: with-arena needs region name", loc)
                        })?;
                        let mut actx = pctx.clone();
                        let rsym = actx.bind_fresh(r);
                        actx.regions.insert(rsym.clone());
                        let body = self.parse_body(&args[1..], &mut actx, loc)?;
                        Ok(Expr::new(
                            ExprKind::WithArena {
                                region: rsym,
                                body: Box::new(body),
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                    "with-epoch" => {
                        let body = self.parse_body(args, pctx, loc)?;
                        Ok(Expr::new(
                            ExprKind::WithEpoch(Box::new(body)),
                            None,
                            loc.clone(),
                        ))
                    }
                    "sizeof" if args.len() == 1 => {
                        let ty = self.parse_type(&args[0], pctx)?;
                        Ok(Expr::new(ExprKind::SizeOf(ty), None, loc.clone()))
                    }
                    "static-ref" if args.len() == 1 => {
                        let gname = args[0].as_sym().ok_or_else(|| {
                            format!("bedrock [parse]: {}: `static-ref` expects a static global name", args[0].loc)
                        })?;
                        let gref = self.resolve_global_sexpr(&args[0]).ok_or_else(|| {
                            format!("bedrock [parse]: {}: unknown static `{}`", args[0].loc, gname)
                        })?;
                        Ok(Expr::new(
                            ExprKind::StaticRef { global_ref: gref },
                            None,
                            loc.clone(),
                        ))
                    }
                    "tls-get" if args.len() == 1 => {
                        let gname = args[0].as_sym().ok_or_else(|| {
                            format!("bedrock [parse]: {}: `tls-get` expects a thread-local name", args[0].loc)
                        })?;
                        let gref = self.resolve_global_sexpr(&args[0]).ok_or_else(|| {
                            format!("bedrock [parse]: {}: unknown thread-local `{}`", args[0].loc, gname)
                        })?;
                        Ok(Expr::new(
                            ExprKind::TlsGet { global_ref: gref },
                            None,
                            loc.clone(),
                        ))
                    }
                    "tls-set!" if args.len() == 2 => {
                        let gname = args[0].as_sym().ok_or_else(|| {
                            format!("bedrock [parse]: {}: `tls-set!` expects a thread-local name", args[0].loc)
                        })?;
                        let gref = self.resolve_global_sexpr(&args[0]).ok_or_else(|| {
                            format!("bedrock [parse]: {}: unknown thread-local `{}`", args[0].loc, gname)
                        })?;
                        let val = self.parse_expr(&args[1], pctx)?;
                        Ok(Expr::new(
                            ExprKind::TlsSet {
                                global_ref: gref,
                                val: Box::new(val),
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                    "cfn-ref" if args.len() == 1 => {
                        let callee = self.resolve_fn_sexpr(&args[0]).ok_or_else(|| {
                            format!("bedrock [parse]: {}: `cfn-ref` expects a top-level function name", args[0].loc)
                        })?;
                        Ok(Expr::new(
                            ExprKind::CfnRef { callee },
                            None,
                            loc.clone(),
                        ))
                    }
                    "field" if args.len() == 2 => {
                        let t = self.parse_expr(&args[0], pctx)?;
                        let f = args[1].as_sym().ok_or_else(|| {
                            format!("bedrock [parse]: {}: expected field name", args[1].loc)
                        })?;
                        Ok(Expr::new(
                            ExprKind::Field {
                                target: Box::new(t),
                                field_name: f.to_string(),
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                    "set-field!" | "replace-field!" if args.len() == 3 => {
                        let t = self.parse_expr(&args[0], pctx)?;
                        let f = args[1].as_sym().ok_or_else(|| {
                            format!("bedrock [parse]: {}: expected field name", args[1].loc)
                        })?;
                        let v = self.parse_expr(&args[2], pctx)?;
                        Ok(Expr::new(
                            ExprKind::SetField {
                                target: Box::new(t),
                                field_name: f.to_string(),
                                val: Box::new(v),
                                return_old: head == "replace-field!",
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                    "destruct-struct" if args.len() >= 3 => {
                        let pat = args[0].as_list().ok_or_else(|| {
                            format!(
                                "bedrock [parse]: {}: `destruct-struct` expects pattern `(StructName f1 f2 ...)`",
                                args[0].loc
                            )
                        })?;
                        if pat.is_empty() {
                            return Err(format!(
                                "bedrock [parse]: {}: `destruct-struct` pattern cannot be empty",
                                args[0].loc
                            ));
                        }
                        let sname = pat[0].as_sym().ok_or_else(|| {
                            format!(
                                "bedrock [parse]: {}: `destruct-struct` expects struct name",
                                pat[0].loc
                            )
                        })?;
                        let struct_ref = self.resolve_struct_sexpr(&pat[0]).ok_or_else(|| {
                            format!(
                                "bedrock [parse]: {}: unknown struct `{}` in `destruct-struct`",
                                pat[0].loc, sname
                            )
                        })?;
                        let target = self.parse_expr(&args[1], pctx)?;
                        let mut bctx = pctx.clone();
                        let mut fields = Vec::with_capacity(pat.len() - 1);
                        for fv in &pat[1..] {
                            let fnm = fv.as_sym().ok_or_else(|| {
                                format!(
                                    "bedrock [parse]: {}: `destruct-struct` field binding must be a symbol",
                                    fv.loc
                                )
                            })?;
                            fields.push(bctx.bind_fresh(fnm));
                        }
                        let body = self.parse_body(&args[2..], &mut bctx, loc)?;
                        Ok(Expr::new(
                            ExprKind::DestructStruct {
                                struct_ref,
                                type_args: Vec::new(),
                                fields,
                                field_types: Vec::new(),
                                target: Box::new(target),
                                body: Box::new(body),
                                drops: Vec::new(),
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                    "array-make" => {
                        let mut es = Vec::with_capacity(args.len());
                        for a in args {
                            es.push(self.parse_expr(a, pctx)?);
                        }
                        Ok(Expr::new(ExprKind::ArrayMake(es), None, loc.clone()))
                    }
                    "array-repeat" if args.len() == 2 => {
                        let v = self.parse_expr(&args[0], pctx)?;
                        let n = args[1].as_int().ok_or_else(|| {
                            format!(
                                "bedrock [parse]: {}: array-repeat count must be integer",
                                args[1].loc
                            )
                        })?;
                        Ok(Expr::new(
                            ExprKind::ArrayRepeat {
                                val: Box::new(v),
                                count: n as usize,
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                    "array-ref" if args.len() == 2 => Ok(Expr::new(
                        ExprKind::ArrayRef {
                            target: Box::new(self.parse_expr(&args[0], pctx)?),
                            index: Box::new(self.parse_expr(&args[1], pctx)?),
                        },
                        None,
                        loc.clone(),
                    )),
                    "array-set!" if args.len() == 3 => Ok(Expr::new(
                        ExprKind::ArraySet {
                            target: Box::new(self.parse_expr(&args[0], pctx)?),
                            index: Box::new(self.parse_expr(&args[1], pctx)?),
                            val: Box::new(self.parse_expr(&args[2], pctx)?),
                        },
                        None,
                        loc.clone(),
                    )),
                    "slice-ref" if args.len() == 2 => Ok(Expr::new(
                        ExprKind::SliceRef {
                            target: Box::new(self.parse_expr(&args[0], pctx)?),
                            index: Box::new(self.parse_expr(&args[1], pctx)?),
                        },
                        None,
                        loc.clone(),
                    )),
                    "slice-set!" if args.len() == 3 => Ok(Expr::new(
                        ExprKind::SliceSet {
                            target: Box::new(self.parse_expr(&args[0], pctx)?),
                            index: Box::new(self.parse_expr(&args[1], pctx)?),
                            val: Box::new(self.parse_expr(&args[2], pctx)?),
                        },
                        None,
                        loc.clone(),
                    )),
                    "yield" if self.is_actor_lang && args.is_empty() => Ok(Expr::new(
                        ExprKind::Perform {
                            eff_ref: KRef::local("Suspend"),
                            args: Vec::new(),
                        },
                        None,
                        loc.clone(),
                    )),
                    "self-actor" if self.is_actor_lang && args.is_empty() => {
                        self.parse_prim("actor-self", args, pctx, loc)
                    }
                    "clone-actor" if self.is_actor_lang && args.len() == 1 => {
                        self.parse_prim("actor-clone", args, pctx, loc)
                    }
                    "stop!" if self.is_actor_lang && args.len() == 1 => {
                        self.parse_prim("actor-stop!", args, pctx, loc)
                    }
                    "stopped?" if self.is_actor_lang && args.len() == 1 => {
                        self.parse_prim("actor-is-stopped?", args, pctx, loc)
                    }
                    "actor-spawn" | "spawn"
                        if (head == "actor-spawn" || self.is_actor_lang) && !args.is_empty() =>
                    {
                        let aref = self.resolve_actor_sexpr(&args[0]).ok_or_else(|| {
                            format!("bedrock [parse]: {}: actor-spawn needs actor name", loc)
                        })?;
                        let mut inits = Vec::new();
                        for a in &args[1..] {
                            inits.push(self.parse_expr(a, pctx)?);
                        }
                        Ok(Expr::new(
                            ExprKind::ActorSpawn {
                                actor_ref: aref,
                                inits,
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                    "actor-send!" | "actor-ask!" | "send!" | "ask!"
                        if (matches!(head, "actor-send!" | "actor-ask!") || self.is_actor_lang)
                            && args.len() >= 2 =>
                    {
                        let actor = self.parse_expr(&args[0], pctx)?;
                        let msg = args[1]
                            .as_sym()
                            .ok_or_else(|| {
                                format!("bedrock [parse]: {}: expected message name", args[1].loc)
                            })?
                            .to_string();
                        let mut margs = Vec::new();
                        for a in &args[2..] {
                            margs.push(self.parse_expr(a, pctx)?);
                        }
                        let kind = if matches!(head, "actor-send!" | "send!") {
                            ExprKind::ActorSend {
                                actor: Box::new(actor),
                                msg,
                                args: margs,
                            }
                        } else {
                            ExprKind::ActorAsk {
                                actor: Box::new(actor),
                                msg,
                                args: margs,
                            }
                        };
                        Ok(Expr::new(kind, None, loc.clone()))
                    }
                    "actor-ask-or!" | "ask-or!"
                        if (head == "actor-ask-or!" || self.is_actor_lang) && args.len() >= 4 =>
                    {
                        self.parse_actor_ask_or(head, args, false, pctx, loc)
                    }
                    "actor-ask-timeout-or!" | "ask-timeout-or!"
                        if (head == "actor-ask-timeout-or!" || self.is_actor_lang)
                            && args.len() >= 6 =>
                    {
                        self.parse_actor_ask_or(head, args, true, pctx, loc)
                    }
                    _ if SAFE_PRIMS.contains(&head) => self.parse_prim(head, args, pctx, loc),
                    _ => {
                        // Optional `#:types (T1 ...)`
                        let (explicit_targs, actual_args) =
                            if args.len() >= 2 && args[0].as_kw() == Some("types") {
                                let tl = args[1].as_list().ok_or_else(|| {
                                    format!("bedrock [parse]: {}: #:types expects list", args[1].loc)
                                })?;
                                let mut ts = Vec::with_capacity(tl.len());
                                for t in tl {
                                    ts.push(self.parse_type(t, pctx)?);
                                }
                                (ts, &args[2..])
                            } else {
                                (Vec::new(), args)
                            };
                        if let Some(sref) = self.resolve_struct(head) {
                            let has_kw = actual_args.iter().any(|a| a.as_kw().is_some());
                            if has_kw {
                                let mut named_fields: Vec<(String, Expr)> = Vec::new();
                                let mut zero_rest = false;
                                let mut i = 0;
                                while i < actual_args.len() {
                                    let Some(kw) = actual_args[i].as_kw() else {
                                        return Err(format!(
                                            "bedrock [parse]: {}: cannot mix positional and named arguments in struct `{}` constructor",
                                            actual_args[i].loc, head
                                        ));
                                    };
                                    if kw == ".." {
                                        if zero_rest {
                                            return Err(format!(
                                                "bedrock [parse]: {}: duplicate `#:..` in struct `{}` constructor",
                                                actual_args[i].loc, head
                                            ));
                                        }
                                        zero_rest = true;
                                        i += 1;
                                    } else {
                                        if i + 1 >= actual_args.len() {
                                            return Err(format!(
                                                "bedrock [parse]: {}: missing value expression for `#{}` in struct `{}` constructor",
                                                actual_args[i].loc, kw, head
                                            ));
                                        }
                                        let val_expr = self.parse_expr(&actual_args[i + 1], pctx)?;
                                        named_fields.push((kw.to_string(), val_expr));
                                        i += 2;
                                    }
                                }
                                return Ok(Expr::new(
                                    ExprKind::StructMakeNamed {
                                        struct_ref: sref,
                                        type_args: explicit_targs,
                                        named_fields,
                                        zero_rest,
                                    },
                                    None,
                                    loc.clone(),
                                ));
                            }
                            let mut pargs = Vec::with_capacity(actual_args.len());
                            for a in actual_args {
                                pargs.push(self.parse_expr(a, pctx)?);
                            }
                            return Ok(Expr::new(
                                ExprKind::StructMake {
                                    struct_ref: sref,
                                    type_args: explicit_targs,
                                    field_exprs: pargs,
                                    union_field: None,
                                },
                                None,
                                loc.clone(),
                            ));
                        }
                        let mut pargs = Vec::with_capacity(actual_args.len());
                        for a in actual_args {
                            pargs.push(self.parse_expr(a, pctx)?);
                        }
                        if let Some((uref, tag)) = self.resolve_variant(head) {
                            return Ok(Expr::new(
                                ExprKind::UnionMake {
                                    union_ref: uref,
                                    type_args: explicit_targs,
                                    tag,
                                    field_exprs: pargs,
                                },
                                None,
                                loc.clone(),
                            ));
                        }
                        Ok(Expr::new(
                            ExprKind::Call {
                                callee: Callee::TopLevel(self.resolve_fn(head)),
                                type_args: explicit_targs,
                                ghost_args: Vec::new(),
                                args: pargs,
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                }
            }
            _ => Err(format!(
                "bedrock [parse]: {}: unexpected expression {}",
                loc,
                x.short_desc()
            )),
        }
    }

    #[inline(never)]
    fn parse_actor_ask_or(
        &self,
        head: &str,
        args: &[SExpr],
        require_timeout: bool,
        pctx: &mut PCtx,
        loc: &Loc,
    ) -> Result<Expr, String> {
        let actor = self.parse_expr(&args[0], pctx)?;
        let msg = args[1]
            .as_sym()
            .ok_or_else(|| format!("bedrock [parse]: {}: expected message name", args[1].loc))?
            .to_string();
        let mut margs = Vec::new();
        let mut timeout_opt: Option<Expr> = None;
        let mut fallback_opt: Option<Expr> = None;
        let mut i = 2;
        while i < args.len() {
            if require_timeout && args[i].as_kw() == Some("timeout") {
                if i + 1 >= args.len() {
                    return Err(format!(
                        "bedrock [parse]: {}: #:timeout expects duration in ns",
                        args[i].loc
                    ));
                }
                timeout_opt = Some(self.parse_expr(&args[i + 1], pctx)?);
                i += 2;
            } else if args[i].as_kw() == Some("or") {
                if i + 1 >= args.len() {
                    return Err(format!(
                        "bedrock [parse]: {}: #:or expects fallback expression",
                        args[i].loc
                    ));
                }
                fallback_opt = Some(self.parse_expr(&args[i + 1], pctx)?);
                i += 2;
            } else {
                margs.push(self.parse_expr(&args[i], pctx)?);
                i += 1;
            }
        }
        let timeout = if require_timeout {
            Some(Box::new(timeout_opt.ok_or_else(|| {
                format!(
                    "bedrock [parse]: {}: `{}` requires `#:timeout <ns>`",
                    loc, head
                )
            })?))
        } else {
            None
        };
        let fallback = fallback_opt.ok_or_else(|| {
            format!(
                "bedrock [parse]: {}: `{}` requires `#:or <fallback>`",
                loc, head
            )
        })?;
        Ok(Expr::new(
            ExprKind::ActorAskOr {
                actor: Box::new(actor),
                msg,
                args: margs,
                timeout,
                fallback: Box::new(fallback),
            },
            None,
            loc.clone(),
        ))
    }

    fn parse_let_view_chain(
        &self,
        is_mut: bool,
        binds: &[SExpr],
        body_forms: &[SExpr],
        pctx: &mut PCtx,
        loc: &Loc,
    ) -> Result<Expr, String> {
        if binds.is_empty() {
            return self.parse_body(body_forms, pctx, loc);
        }
        let bl = binds[0].as_list().ok_or_else(|| {
            format!("bedrock [parse]: {}: malformed let-view binding", binds[0].loc)
        })?;
        if bl.len() != 2 {
            return Err(format!(
                "bedrock [parse]: {}: expected [x view] or [(lo hi) (split-at s k)]",
                binds[0].loc
            ));
        }
        let raw_names: Vec<String> = if let Some(s) = bl[0].as_sym() {
            vec![s.to_string()]
        } else if let Some(nl) = bl[0].as_list() {
            nl.iter()
                .map(|x| {
                    x.as_sym()
                        .map(|s| s.to_string())
                        .ok_or_else(|| format!("bedrock [parse]: {}: expected var name", x.loc))
                })
                .collect::<Result<Vec<_>, _>>()?
        } else {
            return Err(format!(
                "bedrock [parse]: {}: invalid let-view lhs",
                bl[0].loc
            ));
        };
        let vl = bl[1].as_list().ok_or_else(|| {
            format!("bedrock [parse]: {}: expected view expression", bl[1].loc)
        })?;
        if let Some(first) = vl.first() {
            if let Some(mdef) = self.lookup_macro(first, pctx) {
                let (expanded, mut child_ctx) = self.expand_macro_step(&mdef, &bl[1], pctx)?;
                let mut new_binds = binds.to_vec();
                new_binds[0] = SExpr {
                    kind: SExprKind::List(vec![bl[0].clone(), expanded]),
                    loc: binds[0].loc.clone(),
                };
                return self.with_macro_depth(|| {
                    self.parse_let_view_chain(is_mut, &new_binds, body_forms, &mut child_ctx, loc)
                });
            }
        }
        let vhead = vl
            .first()
            .and_then(|x| x.as_sym())
            .ok_or_else(|| format!("bedrock [parse]: {}: empty view form", bl[1].loc))?;

        let resolved_view_fn = match &vl[0].kind {
            SExprKind::ResolvedSym(_, DefRef::Fn(r)) => Some(*r),
            _ => None,
        };
        let local_fn = if resolved_view_fn.is_some() {
            None
        } else {
            pctx.locals.get(vhead).cloned()
        };
        if resolved_view_fn.is_none() && local_fn.is_none() && BUILTIN_VIEWS.contains(&vhead) {
            let view = self.parse_view(&bl[1], pctx)?;
            if let ViewExpr::SliceLit(ref bs) = view {
                if raw_names.len() == 2 {
                    let lit_len = bs.len() as i128;
                    let mut next_ctx = pctx.clone();
                    let s_name = next_ctx.bind_fresh(&raw_names[0]);
                    let n_name = next_ctx.bind_fresh(&raw_names[1]);
                    let inner =
                        self.parse_let_view_chain(is_mut, &binds[1..], body_forms, &mut next_ctx, loc)?;
                    let let_n = Expr::new(
                        ExprKind::Let {
                            bindings: vec![LetBinding {
                                name: n_name,
                                mode: Mode::Owned,
                                ty_ann: Some(Type::U64),
                                init: Expr::new(
                                    ExprKind::Int(lit_len),
                                    Some(Type::U64),
                                    bl[1].loc.clone(),
                                ),
                            }],
                            kind: LetKind::Sequential,
                            body: Box::new(inner),
                            drops: Vec::new(),
                        },
                        None,
                        binds[0].loc.clone(),
                    );
                    return Ok(Expr::new(
                        ExprKind::LetView {
                            is_mut,
                            names: vec![s_name],
                            view,
                            body: Box::new(let_n),
                        },
                        None,
                        binds[0].loc.clone(),
                    ));
                }
            }
            let mut next_ctx = pctx.clone();
            let names: Vec<String> = raw_names.iter().map(|n| next_ctx.bind_fresh(n)).collect();
            let inner = self.parse_let_view_chain(is_mut, &binds[1..], body_forms, &mut next_ctx, loc)?;
            Ok(Expr::new(
                ExprKind::LetView {
                    is_mut,
                    names,
                    view,
                    body: Box::new(inner),
                },
                None,
                binds[0].loc.clone(),
            ))
        } else if let Some(lf) = local_fn {
            // Local closure in view position -> CPS desugaring
            let mut pargs = Vec::new();
            for a in &vl[1..] {
                pargs.push(self.parse_expr(a, pctx)?);
            }
            let mut next_ctx = pctx.clone();
            next_ctx.loop_labels.clear();
            let names: Vec<String> = raw_names.iter().map(|n| next_ctx.bind_fresh(n)).collect();
            let inner = self.parse_let_view_chain(is_mut, &binds[1..], body_forms, &mut next_ctx, loc)?;
            let lam_params: Vec<KParam> = names
                .into_iter()
                .map(|n| KParam {
                    name: n,
                    mode: Mode::Owned,
                    ty: Type::Var("__infer".into()),
                    scoped_to: None,
                })
                .collect();
            let lam = Expr::new(
                ExprKind::Lambda {
                    params: lam_params,
                    body: Box::new(inner),
                    captures: Vec::new(),
                },
                None,
                binds[0].loc.clone(),
            );
            pargs.push(lam);
            Ok(Expr::new(
                ExprKind::Call {
                    callee: Callee::Local(lf),
                    type_args: Vec::new(),
                    ghost_args: Vec::new(),
                    args: pargs,
                },
                None,
                binds[0].loc.clone(),
            ))
        } else {
            // Top-level user-defined `define-view` -> first-class non-CPS `LetViewCall`!
            // Preserves caller `loop_labels` and function `return` context.
            let vargs = &vl[1..];
            let (explicit_targs, actual) = if vargs.len() >= 2 && vargs[0].as_kw() == Some("types") {
                let tl = vargs[1].as_list().ok_or_else(|| {
                    format!("bedrock [parse]: {}: #:types expects list", vargs[1].loc)
                })?;
                let mut ts = Vec::new();
                for t in tl {
                    ts.push(self.parse_type(t, pctx)?);
                }
                (ts, &vargs[2..])
            } else {
                (Vec::new(), vargs)
            };
            let mut pargs = Vec::new();
            for a in actual {
                pargs.push(self.parse_expr(a, pctx)?);
            }
            let mut next_ctx = pctx.clone();
            let names: Vec<String> = raw_names.iter().map(|n| next_ctx.bind_fresh(n)).collect();
            let inner = self.parse_let_view_chain(is_mut, &binds[1..], body_forms, &mut next_ctx, loc)?;
            Ok(Expr::new(
                ExprKind::LetViewCall {
                    callee: resolved_view_fn.unwrap_or_else(|| self.resolve_fn(vhead)),
                    type_args: explicit_targs,
                    args: pargs,
                    names,
                    var_modes: Vec::new(),
                    var_types: Vec::new(),
                    body: Box::new(inner),
                    drops: Vec::new(),
                },
                None,
                binds[0].loc.clone(),
            ))
        }
    }

    #[inline(never)]
    fn parse_loop_expr(&self, args: &[SExpr], pctx: &mut PCtx, loc: &Loc) -> Result<Expr, String> {
        let (label, rest) = if let Some(lbl) = args[0].as_sym() {
            (Some(lbl.to_string()), &args[1..])
        } else {
            (None, args)
        };
        if rest.len() < 2 {
            return Err(format!("bedrock [parse]: {}: malformed loop", loc));
        }
        let binds = rest[0].as_list().ok_or_else(|| {
            format!("bedrock [parse]: {}: loop expects binding list", rest[0].loc)
        })?;
        let mut lctx = pctx.clone();
        let parsed_bs = self.parse_let_bindings(binds, false, true, &mut lctx)?;
        if let Some(ref l) = label {
            lctx.loop_labels.insert(l.clone());
        }
        let mut invariant = None;
        let mut decreases = None;
        let mut idx = 1;
        while idx + 1 < rest.len() {
            match rest[idx].as_kw() {
                Some("invariant") => {
                    if invariant.is_some() {
                        return Err(format!("bedrock [parse]: {}: duplicate #:invariant on loop", loc));
                    }
                    invariant = Some(self.parse_ip(&rest[idx + 1], &lctx)?);
                    idx += 2;
                }
                Some("decreases") => {
                    if decreases.is_some() {
                        return Err(format!("bedrock [parse]: {}: duplicate #:decreases on loop", loc));
                    }
                    decreases = Some(self.parse_ix(&rest[idx + 1], &lctx)?);
                    idx += 2;
                }
                _ => break,
            }
        }
        let body_forms = &rest[idx..];
        let body = self.parse_body(body_forms, &mut lctx, loc)?;
        Ok(Expr::new(
            ExprKind::Loop {
                label,
                bindings: parsed_bs,
                invariant,
                decreases,
                body: Box::new(body),
            },
            None,
            loc.clone(),
        ))
    }

    #[inline(never)]
    fn parse_while_expr(&self, args: &[SExpr], pctx: &mut PCtx, loc: &Loc) -> Result<Expr, String> {
        let (label, rest) = if args.len() >= 2 && args[0].as_kw() == Some("label") {
            let l = args[1].as_sym().ok_or_else(|| {
                format!("bedrock [parse]: {}: while #:label expects symbol", loc)
            })?;
            (Some(l.to_string()), &args[2..])
        } else {
            (None, args)
        };
        if rest.len() < 2 {
            return Err(format!("bedrock [parse]: {}: malformed while", loc));
        }
        let cond = self.parse_expr(&rest[0], pctx)?;
        let mut lctx = pctx.clone();
        if let Some(ref l) = label {
            lctx.loop_labels.insert(l.clone());
        }
        let mut invariant = None;
        let mut decreases = None;
        let mut idx = 1;
        while idx + 1 < rest.len() {
            match rest[idx].as_kw() {
                Some("invariant") => {
                    if invariant.is_some() {
                        return Err(format!("bedrock [parse]: {}: duplicate #:invariant on while", loc));
                    }
                    invariant = Some(self.parse_ip(&rest[idx + 1], &lctx)?);
                    idx += 2;
                }
                Some("decreases") => {
                    if decreases.is_some() {
                        return Err(format!("bedrock [parse]: {}: duplicate #:decreases on while", loc));
                    }
                    decreases = Some(self.parse_ix(&rest[idx + 1], &lctx)?);
                    idx += 2;
                }
                _ => break,
            }
        }
        let body_forms = &rest[idx..];
        let body = self.parse_body(body_forms, &mut lctx, loc)?;
        let step = Expr::new(
            ExprKind::Begin(vec![
                body,
                Expr::new(
                    ExprKind::Recur {
                        label: label.clone(),
                        args: Vec::new(),
                    },
                    None,
                    loc.clone(),
                ),
            ]),
            None,
            loc.clone(),
        );
        Ok(Expr::new(
            ExprKind::Loop {
                label,
                bindings: Vec::new(),
                invariant,
                decreases,
                body: Box::new(Expr::new(
                    ExprKind::If {
                        cond: Box::new(cond),
                        then_br: Box::new(step),
                        else_br: Box::new(Expr::new(ExprKind::Unit, None, loc.clone())),
                    },
                    None,
                    loc.clone(),
                )),
            },
            None,
            loc.clone(),
        ))
    }

    #[inline(never)]
    fn parse_handle_expr(&self, args: &[SExpr], pctx: &mut PCtx, loc: &Loc) -> Result<Expr, String> {
        let body = self.parse_expr(&args[0], pctx)?;
        let mut clauses = Vec::new();
        for cl_s in &args[1..] {
            let cl = cl_s.as_list().ok_or_else(|| {
                format!("bedrock [parse]: {}: malformed handle clause", cl_s.loc)
            })?;
            if cl.len() < 2 {
                return Err(format!(
                    "bedrock [parse]: {}: handle clause needs pattern and body",
                    cl_s.loc
                ));
            }
            let pat = cl[0].as_list().ok_or_else(|| {
                format!("bedrock [parse]: {}: handle pattern must be list", cl[0].loc)
            })?;
            let eref = pat
                .first()
                .and_then(|x| self.resolve_effect_sexpr(x))
                .ok_or_else(|| format!("bedrock [parse]: {}: empty handle pattern", cl[0].loc))?;
            let mut cctx = pctx.clone();
            let mut vars = Vec::new();
            for v in &pat[1..] {
                let vn = v.as_sym().ok_or_else(|| {
                    format!("bedrock [parse]: {}: handler var must be symbol", v.loc)
                })?;
                vars.push(cctx.bind_fresh(vn));
            }
            let cbody = self.parse_body(&cl[1..], &mut cctx, &cl_s.loc)?;
            clauses.push(HandleClause {
                eff_ref: eref,
                vars,
                body: cbody,
                captures: Vec::new(),
                loc: cl_s.loc.clone(),
            });
        }
        Ok(Expr::new(
            ExprKind::Handle {
                body: Box::new(body),
                clauses,
            },
            None,
            loc.clone(),
        ))
    }

    fn desugar_if_when_let(
        &self,
        is_when: bool,
        args: &[SExpr],
        loc: &Loc,
    ) -> Result<SExpr, String> {
        let form = if is_when { "when-let" } else { "if-let" };
        let (mode_kw, rest) = match args.first().and_then(|x| x.as_kw()) {
            Some("ref") => (Some(("ref", args[0].loc.clone())), &args[1..]),
            Some("mut") => (Some(("mut", args[0].loc.clone())), &args[1..]),
            _ => (None, args),
        };
        if is_when && rest.len() < 2 {
            return Err(format!(
                "bedrock [parse]: {}: `when-let` expects (pat expr) and body",
                loc
            ));
        }
        if !is_when && rest.len() != 3 {
            return Err(format!(
                "bedrock [parse]: {}: `if-let` expects (pat expr) then-expr else-expr",
                loc
            ));
        }
        let (pat_s, target_s) = Self::unwrap_pat_binding(&rest[0], form)?;
        let pat = pat_s.clone();
        let target = target_s.clone();
        let void_expr = SExpr {
            kind: SExprKind::List(vec![SExpr {
                kind: SExprKind::Symbol("void".into()),
                loc: loc.clone(),
            }]),
            loc: loc.clone(),
        };
        let then_arm = if is_when {
            let mut items = vec![pat];
            items.extend_from_slice(&rest[1..]);
            items.push(void_expr.clone());
            SExpr {
                kind: SExprKind::List(items),
                loc: loc.clone(),
            }
        } else {
            SExpr {
                kind: SExprKind::List(vec![pat, rest[1].clone()]),
                loc: rest[1].loc.clone(),
            }
        };
        let else_arm = SExpr {
            kind: SExprKind::List(vec![
                SExpr {
                    kind: SExprKind::Symbol("_".into()),
                    loc: loc.clone(),
                },
                if is_when { void_expr } else { rest[2].clone() },
            ]),
            loc: loc.clone(),
        };
        let mut match_items = vec![SExpr {
            kind: SExprKind::Symbol("match".into()),
            loc: loc.clone(),
        }];
        if let Some((kw, kloc)) = mode_kw {
            match_items.push(SExpr {
                kind: SExprKind::Keyword(kw.into()),
                loc: kloc,
            });
        }
        match_items.push(target);
        match_items.push(then_arm);
        match_items.push(else_arm);
        Ok(SExpr {
            kind: SExprKind::List(match_items),
            loc: loc.clone(),
        })
    }

    fn unwrap_pat_binding<'b>(
        binding: &'b SExpr,
        form: &str,
    ) -> Result<(&'b SExpr, &'b SExpr), String> {
        let bl = binding.as_list().ok_or_else(|| {
            format!(
                "bedrock [parse]: {}: `{}` expects `([pat expr])` or `(pat expr)` binding",
                binding.loc, form
            )
        })?;
        if bl.len() == 2 {
            Ok((&bl[0], &bl[1]))
        } else if bl.len() == 1 {
            let inner = bl[0].as_list().ok_or_else(|| {
                format!(
                    "bedrock [parse]: {}: `{}` expects `([pat expr])` or `(pat expr)` binding",
                    bl[0].loc, form
                )
            })?;
            if inner.len() == 2 {
                Ok((&inner[0], &inner[1]))
            } else {
                Err(format!(
                    "bedrock [parse]: {}: `{}` binding expects `[pat expr]`",
                    bl[0].loc, form
                ))
            }
        } else {
            Err(format!(
                "bedrock [parse]: {}: `{}` binding expects `([pat expr])` or `(pat expr)`",
                binding.loc, form
            ))
        }
    }

    fn parse_let_else_expr(
        &self,
        args: &[SExpr],
        trailing_forms: Option<&[SExpr]>,
        pctx: &mut PCtx,
        loc: &Loc,
    ) -> Result<Expr, String> {
        let (target_mode, rest) = match args.first().and_then(|x| x.as_kw()) {
            Some("ref") => (Mode::Ref, &args[1..]),
            Some("mut") => (Mode::Mut, &args[1..]),
            _ => (Mode::Owned, args),
        };
        if rest.len() < 2 {
            return Err(format!(
                "bedrock [parse]: {}: `let-else` expects `([pat expr]) else-expr [body ...]`",
                loc
            ));
        }
        let (pat_s, target_s) = Self::unwrap_pat_binding(&rest[0], "let-else")?;
        let target = self.parse_expr(target_s, pctx)?;
        let else_br = self.parse_expr(&rest[1], pctx)?;
        if matches!(pat_s.as_sym(), Some("_" | "else")) {
            return Err(format!(
                "bedrock [parse]: {}: `let-else` requires a refutable pattern, not wildcard `{}`",
                pat_s.loc,
                pat_s.as_sym().unwrap()
            ));
        }
        let mut bctx = pctx.clone();
        let mut bound_map = BTreeMap::new();
        let pat = self.parse_pattern(pat_s, true, None, &mut bound_map, &mut bctx)?;
        let body_forms = trailing_forms.unwrap_or(&rest[2..]);
        let body = self.parse_body(body_forms, &mut bctx, loc)?;
        Ok(Expr::new(
            ExprKind::LetElse {
                target: Box::new(target),
                target_mode,
                pat,
                body: Box::new(body),
                else_br: Box::new(else_br),
            },
            None,
            loc.clone(),
        ))
    }

    fn desugar_for_slice_vec(
        &self,
        is_vec: bool,
        args: &[SExpr],
        loc: &Loc,
    ) -> Result<SExpr, String> {
        let who = if is_vec { "for-vec" } else { "for-slice" };
        let sym = |s: &str, l: &Loc| SExpr {
            kind: SExprKind::Symbol(s.to_string()),
            loc: l.clone(),
        };
        let kw = |s: &str, l: &Loc| SExpr {
            kind: SExprKind::Keyword(s.to_string()),
            loc: l.clone(),
        };
        let int = |v: i128, l: &Loc| SExpr {
            kind: SExprKind::Int(v),
            loc: l.clone(),
        };
        let list = |xs: Vec<SExpr>, l: &Loc| SExpr {
            kind: SExprKind::List(xs),
            loc: l.clone(),
        };

        let mut i = 0usize;
        let mut is_mut = false;
        let mut label: Option<(SExpr, Loc)> = None;
        while i < args.len() {
            match args[i].as_kw() {
                Some("mut") => {
                    is_mut = true;
                    i += 1;
                }
                Some("label") => {
                    if i + 1 >= args.len() || args[i + 1].as_sym().is_none() {
                        return Err(format!(
                            "bedrock [parse]: {}: `{} #:label` expects a symbol",
                            args[i].loc, who
                        ));
                    }
                    label = Some((args[i + 1].clone(), args[i].loc.clone()));
                    i += 2;
                }
                _ => break,
            }
        }
        let rest = &args[i..];
        if rest.len() < 2 {
            return Err(format!(
                "bedrock [parse]: {}: `{}` expects binding list and body",
                loc, who
            ));
        }
        let binds = rest[0].as_list().ok_or_else(|| {
            format!("bedrock [parse]: {}: `{}` expects `([elem ...])`", rest[0].loc, who)
        })?;
        if binds.len() != 1 {
            return Err(format!(
                "bedrock [parse]: {}: `{}` expects exactly 1 binding",
                rest[0].loc, who
            ));
        }
        let bl = binds[0].as_list().ok_or_else(|| {
            format!("bedrock [parse]: {}: malformed `{}` binding", binds[0].loc, who)
        })?;
        let body_forms = &rest[1..];

        let (idx_sym, elem_sym, slice_expr, len_expr, vec_wrap): (
            SExpr,
            SExpr,
            SExpr,
            SExpr,
            Option<SExpr>,
        ) = if is_vec {
            let (idx_s, elem_s, vec_e) = match bl.len() {
                2 => {
                    if bl[0].as_sym().is_none() {
                        return Err(format!(
                            "bedrock [parse]: {}: `for-vec` element var must be a symbol",
                            bl[0].loc
                        ));
                    }
                    (sym(&self.fresh_sugar_sym("fv_i"), loc), bl[0].clone(), bl[1].clone())
                }
                3 => {
                    if bl[0].as_sym().is_none() || bl[1].as_sym().is_none() {
                        return Err(format!(
                            "bedrock [parse]: {}: `for-vec` index and element vars must be symbols",
                            binds[0].loc
                        ));
                    }
                    (bl[0].clone(), bl[1].clone(), bl[2].clone())
                }
                _ => {
                    return Err(format!(
                        "bedrock [parse]: {}: `for-vec` expects `([elem v])` or `([i elem v])`",
                        binds[0].loc
                    ));
                }
            };
            let s_id = sym(&self.fresh_sugar_sym("fv_s"), loc);
            let n_id = sym(&self.fresh_sugar_sym("fv_n"), loc);
            (idx_s, elem_s, s_id, n_id, Some(vec_e))
        } else {
            match bl.len() {
                3 => {
                    if bl[0].as_sym().is_none() {
                        return Err(format!(
                            "bedrock [parse]: {}: `for-slice` element var must be a symbol",
                            bl[0].loc
                        ));
                    }
                    (
                        sym(&self.fresh_sugar_sym("fs_i"), loc),
                        bl[0].clone(),
                        bl[1].clone(),
                        bl[2].clone(),
                        None,
                    )
                }
                4 => {
                    if bl[0].as_sym().is_none() || bl[1].as_sym().is_none() {
                        return Err(format!(
                            "bedrock [parse]: {}: `for-slice` index and element vars must be symbols",
                            binds[0].loc
                        ));
                    }
                    (bl[0].clone(), bl[1].clone(), bl[2].clone(), bl[3].clone(), None)
                }
                _ => {
                    return Err(format!(
                        "bedrock [parse]: {}: `for-slice` expects `([elem s n])` or `([i elem s n])`",
                        binds[0].loc
                    ));
                }
            }
        };

        let n_tmp = sym(&self.fresh_sugar_sym("fs_n"), loc);
        let i_var = sym(&self.fresh_sugar_sym("fs_idx"), loc);

        // (let-view [#:mut] ([elem (slice-at s idx)]) body ...)
        let mut lv_items = vec![sym("let-view", loc)];
        if is_mut {
            lv_items.push(kw("mut", loc));
        }
        lv_items.push(list(
            vec![list(
                vec![
                    elem_sym,
                    list(vec![sym("slice-at", loc), slice_expr.clone(), idx_sym.clone()], loc),
                ],
                loc,
            )],
            loc,
        ));
        lv_items.extend(body_forms.iter().cloned());
        let elem_lv = list(lv_items, loc);

        // (recur [label])
        let recur_form = match &label {
            Some((lbl_s, _)) => list(vec![sym("recur", loc), lbl_s.clone()], loc),
            None => list(vec![sym("recur", loc)], loc),
        };

        // (when (< idx n_tmp) (set! i_var (+! idx 1)) elem_lv (recur ...))
        let when_form = list(
            vec![
                sym("when", loc),
                list(vec![sym("<", loc), idx_sym.clone(), n_tmp.clone()], loc),
                list(
                    vec![
                        sym("set!", loc),
                        i_var.clone(),
                        list(vec![sym("+!", loc), idx_sym.clone(), int(1, loc)], loc),
                    ],
                    loc,
                ),
                elem_lv,
                recur_form,
            ],
            loc,
        );

        // (let ([idx i_var]) when_form)
        let snap_let = list(
            vec![
                sym("let", loc),
                list(vec![list(vec![idx_sym, i_var.clone()], loc)], loc),
                when_form,
            ],
            loc,
        );

        // (loop [lbl] () snap_let)
        let mut loop_items = vec![sym("loop", loc)];
        if let Some((lbl_s, _)) = label {
            loop_items.push(lbl_s);
        }
        loop_items.push(list(vec![], loc));
        loop_items.push(snap_let);
        let loop_form = list(loop_items, loc);

        // (var ([i_var : u64 0]) loop_form)
        let var_form = list(
            vec![
                sym("var", loc),
                list(
                    vec![list(vec![i_var, sym(":", loc), sym("u64", loc), int(0, loc)], loc)],
                    loc,
                ),
                loop_form,
            ],
            loc,
        );

        // (let ([n_tmp : u64 len_expr]) var_form)
        let core_loop = list(
            vec![
                sym("let", loc),
                list(
                    vec![list(vec![n_tmp, sym(":", loc), sym("u64", loc), len_expr.clone()], loc)],
                    loc,
                ),
                var_form,
            ],
            loc,
        );

        if let Some(vec_e) = vec_wrap {
            let view_fn = if is_mut { "vec-mut-slice" } else { "vec-slice" };
            let mut outer = vec![sym("let-view", loc)];
            if is_mut {
                outer.push(kw("mut", loc));
            }
            outer.push(list(
                vec![list(
                    vec![
                        list(vec![slice_expr, len_expr], loc),
                        list(vec![sym(view_fn, loc), vec_e], loc),
                    ],
                    loc,
                )],
                loc,
            ));
            outer.push(core_loop);
            Ok(list(outer, loc))
        } else {
            Ok(core_loop)
        }
    }

    fn bind_pattern_var(
        raw: &str,
        loc: &Loc,
        reuse: Option<&BTreeMap<String, String>>,
        bound_map: &mut BTreeMap<String, String>,
        pctx: &mut PCtx,
    ) -> Result<String, String> {
        if raw == "_" {
            return Ok("_".to_string());
        }
        if bound_map.contains_key(raw) {
            return Err(format!(
                "bedrock [parse]: {}: duplicate pattern variable `{}`",
                loc, raw
            ));
        }
        let unique = if let Some(prev) = reuse.and_then(|m| m.get(raw)) {
            pctx.locals.insert(raw.to_string(), prev.clone());
            prev.clone()
        } else {
            pctx.bind_fresh(raw)
        };
        bound_map.insert(raw.to_string(), unique.clone());
        Ok(unique)
    }

    fn parse_pattern(
        &self,
        s: &SExpr,
        top_level: bool,
        reuse: Option<&BTreeMap<String, String>>,
        bound_map: &mut BTreeMap<String, String>,
        pctx: &mut PCtx,
    ) -> Result<MatchPat, String> {
        match &s.kind {
            SExprKind::Int(n) => Ok(MatchPat::Int(*n, s.loc.clone())),
            SExprKind::Bool(b) => Ok(MatchPat::Bool(*b, s.loc.clone())),
            SExprKind::Char(c) => Ok(MatchPat::Char(*c as u32, s.loc.clone())),
            SExprKind::Symbol(sym) if sym == "_" || (top_level && sym == "else") => {
                Ok(MatchPat::Wild)
            }
            SExprKind::ResolvedSym(sym, dref) => match dref {
                DefRef::Variant(u, orig) => Ok(MatchPat::Ident {
                    raw: sym.clone(),
                    bound: orig.clone(),
                    variant: Some((*u, orig.clone())),
                    const_ref: None,
                    loc: s.loc.clone(),
                }),
                DefRef::Const(c) => Ok(MatchPat::Ident {
                    raw: sym.clone(),
                    bound: sym.clone(),
                    variant: None,
                    const_ref: Some(*c),
                    loc: s.loc.clone(),
                }),
                _ => {
                    let bound = Self::bind_pattern_var(sym, &s.loc, reuse, bound_map, pctx)?;
                    Ok(MatchPat::Ident {
                        raw: sym.clone(),
                        bound,
                        variant: None,
                        const_ref: None,
                        loc: s.loc.clone(),
                    })
                }
            },
            SExprKind::Symbol(sym) => {
                if let Some((u, orig)) = self.resolve_variant(sym) {
                    return Ok(MatchPat::Ident {
                        raw: sym.clone(),
                        bound: orig.clone(),
                        variant: Some((u, orig)),
                        const_ref: None,
                        loc: s.loc.clone(),
                    });
                }
                if let Some(c) = self.resolve_const(sym) {
                    // Only treat bare constant symbols as constant patterns if they are
                    // uppercase/constant-named (or at top-level), avoiding collisions with
                    // lowercase local pattern variables like `k` or `n`.
                    let looks_const = sym
                        .chars()
                        .next()
                        .is_some_and(|ch| ch.is_ascii_uppercase());
                    if looks_const || top_level {
                        return Ok(MatchPat::Ident {
                            raw: sym.clone(),
                            bound: sym.clone(),
                            variant: None,
                            const_ref: Some(c),
                            loc: s.loc.clone(),
                        });
                    }
                }
                let bound = Self::bind_pattern_var(sym, &s.loc, reuse, bound_map, pctx)?;
                Ok(MatchPat::Ident {
                    raw: sym.clone(),
                    bound,
                    variant: None,
                    const_ref: None,
                    loc: s.loc.clone(),
                })
            }
            SExprKind::List(pl) if !pl.is_empty() => {
                // Or-pattern: `(or pat1 pat2 ...)`
                if pl[0].as_sym() == Some("or")
                    && !matches!(pl[0].kind, SExprKind::ResolvedSym(_, _))
                {
                    if pl.len() < 2 {
                        return Err(format!(
                            "bedrock [parse]: {}: `or` pattern requires at least one alternative",
                            s.loc
                        ));
                    }
                    let mut alts = Vec::with_capacity(pl.len() - 1);
                    let mut first_binds = BTreeMap::new();
                    let p0 = self.parse_pattern(&pl[1], top_level, reuse, &mut first_binds, pctx)?;
                    alts.push(p0);
                    for alt_s in &pl[2..] {
                        let mut alt_binds = BTreeMap::new();
                        let mut alt_ctx = pctx.clone();
                        let pa = self.parse_pattern(
                            alt_s,
                            top_level,
                            Some(&first_binds),
                            &mut alt_binds,
                            &mut alt_ctx,
                        )?;
                        if alt_binds.len() != first_binds.len()
                            || alt_binds.keys().any(|k| !first_binds.contains_key(k))
                        {
                            return Err(format!(
                                "bedrock [parse]: {}: all alternatives in `or` pattern must bind the same variables",
                                alt_s.loc
                            ));
                        }
                        alts.push(pa);
                    }
                    for (k, v) in first_binds {
                        if bound_map.contains_key(&k) {
                            return Err(format!(
                                "bedrock [parse]: {}: duplicate pattern variable `{}`",
                                s.loc, k
                            ));
                        }
                        bound_map.insert(k, v);
                    }
                    return Ok(MatchPat::Or(alts, s.loc.clone()));
                }
                // Box deref pattern: `(box pat)`
                if pl[0].as_sym() == Some("box")
                    && !matches!(pl[0].kind, SExprKind::ResolvedSym(_, _))
                    && self.resolve_variant("box").is_none()
                    && self.resolve_struct("box").is_none()
                {
                    if pl.len() != 2 {
                        return Err(format!(
                            "bedrock [parse]: {}: `box` pattern expects exactly 1 subpattern",
                            s.loc
                        ));
                    }
                    let inner = self.parse_pattern(&pl[1], false, reuse, bound_map, pctx)?;
                    return Ok(MatchPat::Box(Box::new(inner), s.loc.clone()));
                }
                // Constructor pattern: `(Tag p1 ...)` or `(StructName p1 ...)`
                let (name, variant, struct_ref) = match &pl[0].kind {
                    SExprKind::ResolvedSym(_sym, DefRef::Variant(u, orig)) => {
                        (orig.clone(), Some((*u, orig.clone())), None)
                    }
                    SExprKind::ResolvedSym(sym, DefRef::Struct(sr)) => {
                        (sym.clone(), None, Some(*sr))
                    }
                    _ => {
                        let head = pl[0].as_sym().ok_or_else(|| {
                            format!(
                                "bedrock [parse]: {}: invalid pattern constructor",
                                pl[0].loc
                            )
                        })?;
                        let v = self.resolve_variant(head);
                        let sr = self.resolve_struct(head);
                        let cname = v
                            .as_ref()
                            .map(|(_, orig)| orig.clone())
                            .unwrap_or_else(|| head.to_string());
                        (cname, v, sr)
                    }
                };
                let mut args = Vec::with_capacity(pl.len() - 1);
                for a in &pl[1..] {
                    args.push(self.parse_pattern(a, false, reuse, bound_map, pctx)?);
                }
                Ok(MatchPat::Ctor {
                    name,
                    variant,
                    struct_ref,
                    args,
                    loc: s.loc.clone(),
                })
            }
            _ => Err(format!(
                "bedrock [parse]: {}: invalid match pattern",
                s.loc
            )),
        }
    }

    fn try_lower_flat_match_arms(rich_arms: &[RichMatchArm]) -> Option<Vec<MatchArm>> {
        let mut out = Vec::with_capacity(rich_arms.len());
        let mut seen_tags: HashSet<String> = HashSet::new();
        let mut seen_wild = false;
        for arm in rich_arms {
            if arm.guard.is_some() {
                return None;
            }
            match &arm.pat {
                MatchPat::Wild => {
                    if seen_wild {
                        return None;
                    }
                    seen_wild = true;
                    out.push(MatchArm {
                        tag: None,
                        vars: Vec::new(),
                        var_modes: Vec::new(),
                        var_types: Vec::new(),
                        body: arm.body.clone(),
                        drops: Vec::new(),
                        loc: arm.loc.clone(),
                    });
                }
                MatchPat::Ident {
                    variant: Some((_, orig)),
                    ..
                } => {
                    if !seen_tags.insert(orig.clone()) {
                        return None;
                    }
                    out.push(MatchArm {
                        tag: Some(orig.clone()),
                        vars: Vec::new(),
                        var_modes: Vec::new(),
                        var_types: Vec::new(),
                        body: arm.body.clone(),
                        drops: Vec::new(),
                        loc: arm.loc.clone(),
                    });
                }
                MatchPat::Ctor {
                    variant: Some((_, orig)),
                    struct_ref: None,
                    args,
                    ..
                } => {
                    if !seen_tags.insert(orig.clone()) {
                        return None;
                    }
                    let mut vars = Vec::with_capacity(args.len());
                    for a in args {
                        match a {
                            MatchPat::Wild => vars.push("_".to_string()),
                            MatchPat::Ident {
                                bound,
                                variant: None,
                                const_ref: None,
                                ..
                            } => vars.push(bound.clone()),
                            _ => return None,
                        }
                    }
                    out.push(MatchArm {
                        tag: Some(orig.clone()),
                        vars,
                        var_modes: Vec::new(),
                        var_types: Vec::new(),
                        body: arm.body.clone(),
                        drops: Vec::new(),
                        loc: arm.loc.clone(),
                    });
                }
                _ => return None,
            }
        }
        Some(out)
    }

    #[inline(never)]
    fn parse_match_expr(&self, args: &[SExpr], pctx: &mut PCtx, loc: &Loc) -> Result<Expr, String> {
        let (explicit_mode, rest) = match args.first().and_then(|x| x.as_kw()) {
            Some("ref") => (Mode::Ref, &args[1..]),
            Some("mut") => (Mode::Mut, &args[1..]),
            _ => (Mode::Owned, args),
        };
        if rest.len() < 2 {
            return Err(format!(
                "bedrock [parse]: {}: `match` expects scrutinee and at least one arm",
                loc
            ));
        }
        let target = self.parse_expr(&rest[0], pctx)?;
        let mut rich_arms = Vec::with_capacity(rest.len() - 1);
        for arm_s in &rest[1..] {
            let al = arm_s.as_list().ok_or_else(|| {
                format!("bedrock [parse]: {}: malformed match arm", arm_s.loc)
            })?;
            if al.len() < 2 {
                return Err(format!(
                    "bedrock [parse]: {}: match arm needs pattern and body",
                    arm_s.loc
                ));
            }
            let mut actx = pctx.clone();
            let mut bound_map = BTreeMap::new();
            let pat = self.parse_pattern(&al[0], true, None, &mut bound_map, &mut actx)?;
            let (guard, body_slice) = if al.get(1).and_then(|x| x.as_kw()) == Some("when") {
                if al.len() < 4 {
                    return Err(format!(
                        "bedrock [parse]: {}: match arm `#:when` expects guard expression and body",
                        arm_s.loc
                    ));
                }
                let g = self.parse_expr(&al[2], &mut actx)?;
                (Some(g), &al[3..])
            } else {
                (None, &al[1..])
            };
            let abody = self.parse_body(body_slice, &mut actx, &arm_s.loc)?;
            rich_arms.push(RichMatchArm {
                pat,
                guard,
                body: abody,
                loc: arm_s.loc.clone(),
            });
        }
        if let Some(flat_arms) = Self::try_lower_flat_match_arms(&rich_arms) {
            return Ok(Expr::new(
                ExprKind::Match {
                    target: Box::new(target),
                    target_mode: explicit_mode,
                    arms: flat_arms,
                },
                None,
                loc.clone(),
            ));
        }
        Ok(Expr::new(
            ExprKind::RichMatch {
                target: Box::new(target),
                target_mode: explicit_mode,
                arms: rich_arms,
            },
            None,
            loc.clone(),
        ))
    }

    fn parse_switch_key(&self, s: &SExpr) -> Result<SwitchKey, String> {
        match &s.kind {
            SExprKind::Int(n) => Ok(SwitchKey::Lit(*n)),
            SExprKind::ResolvedSym(sym, dref) => match dref {
                DefRef::Const(cref) => Ok(SwitchKey::Const(*cref)),
                _ => Err(format!(
                    "bedrock [parse]: {}: unknown switch case constant `{}` (must be an integer literal or define-const)",
                    s.loc, sym
                )),
            },
            SExprKind::Symbol(sym) => {
                if let Some(cref) = self.resolve_const(sym) {
                    Ok(SwitchKey::Const(cref))
                } else {
                    Err(format!(
                        "bedrock [parse]: {}: unknown switch case constant `{}` (must be an integer literal or define-const)",
                        s.loc, sym
                    ))
                }
            }
            SExprKind::List(xs)
                if xs.len() == 2
                    && xs[0].as_sym() == Some("-")
                    && matches!(xs[1].kind, SExprKind::Int(_)) =>
            {
                if let SExprKind::Int(n) = xs[1].kind {
                    Ok(SwitchKey::Lit(-n))
                } else {
                    unreachable!()
                }
            }
            _ => Err(format!(
                "bedrock [parse]: {}: invalid switch case key (expected integer literal or define-const)",
                s.loc
            )),
        }
    }

    fn parse_switch_expr(
        &self,
        args: &[SExpr],
        pctx: &mut PCtx,
        loc: &Loc,
    ) -> Result<Expr, String> {
        let target = self.parse_expr(&args[0], pctx)?;
        let mut arms: Vec<SwitchArm> = Vec::new();
        let mut default_arm: Option<Expr> = None;
        for arm_s in &args[1..] {
            let Some(al) = arm_s.as_list() else {
                return Err(format!(
                    "bedrock [parse]: {}: invalid switch arm",
                    arm_s.loc
                ));
            };
            if al.len() < 2 {
                return Err(format!(
                    "bedrock [parse]: {}: switch arm needs key pattern and body",
                    arm_s.loc
                ));
            }
            let pat = &al[0];
            if matches!(&pat.kind, SExprKind::Symbol(s) if s == "else" || s == "_") {
                if default_arm.is_some() {
                    return Err(format!(
                        "bedrock [parse]: {}: duplicate default (`else`/`_`) switch arm",
                        arm_s.loc
                    ));
                }
                let mut actx = pctx.clone();
                default_arm = Some(self.parse_body(&al[1..], &mut actx, &arm_s.loc)?);
                continue;
            }
            let keys = match &pat.kind {
                SExprKind::List(kl)
                    if !(kl.len() == 2
                        && kl[0].as_sym() == Some("-")
                        && matches!(kl[1].kind, SExprKind::Int(_))) =>
                {
                    if kl.is_empty() {
                        return Err(format!(
                            "bedrock [parse]: {}: switch arm key list cannot be empty",
                            pat.loc
                        ));
                    }
                    let mut out = Vec::with_capacity(kl.len());
                    for k in kl {
                        out.push(self.parse_switch_key(k)?);
                    }
                    out
                }
                _ => vec![self.parse_switch_key(pat)?],
            };
            let mut actx = pctx.clone();
            let abody = self.parse_body(&al[1..], &mut actx, &arm_s.loc)?;
            arms.push(SwitchArm {
                keys,
                body: abody,
                loc: arm_s.loc.clone(),
            });
        }
        let default = default_arm.ok_or_else(|| {
            format!(
                "bedrock [parse]: {}: `switch` requires an `[else ...]` or `[_ ...]` default arm",
                loc
            )
        })?;
        Ok(Expr::new(
            ExprKind::Switch {
                target: Box::new(target),
                arms,
                default: Box::new(default),
            },
            None,
            loc.clone(),
        ))
    }

    fn parse_prim(
        &self,
        op: &str,
        args: &[SExpr],
        pctx: &mut PCtx,
        loc: &Loc,
    ) -> Result<Expr, String> {
        if op == "cpu-has?" {
            let mut names = Vec::new();
            for a in args {
                let s = a.as_sym().ok_or_else(|| {
                    format!("bedrock [parse]: {}: cpu-has? expects feature name", a.loc)
                })?;
                if cpu_feature_id(s).is_none() {
                    return Err(format!(
                        "bedrock [parse]: {}: unknown CPU feature `{}`",
                        a.loc, s
                    ));
                }
                names.push(s.to_string());
            }
            let id_exprs: Vec<Expr> = cpu_feature_closure(&names)
                .into_iter()
                .map(|id| Expr::new(ExprKind::Int(id as i128), Some(Type::U64), loc.clone()))
                .collect();
            return Ok(Expr::new(
                ExprKind::Prim {
                    op: "cpu-has?".into(),
                    type_arg: None,
                    order: None,
                    args: id_exprs,
                },
                None,
                loc.clone(),
            ));
        }

        if op == "null-ptr" || op == "cfn-null" {
            let targ = if args.is_empty() {
                None
            } else if args.len() == 1 {
                Some(self.parse_type(&args[0], pctx)?)
            } else {
                return Err(format!(
                    "bedrock [parse]: {}: {} expects 0 or 1 type arg",
                    loc, op
                ));
            };
            return Ok(Expr::new(
                ExprKind::Prim {
                    op: op.into(),
                    type_arg: targ,
                    order: None,
                    args: Vec::new(),
                },
                None,
                loc.clone(),
            ));
        }

        if ATOMIC_ORDER_OPS.contains(&op) {
            let (ord, actual) = if args.len() >= 2 && args[0].as_kw() == Some("order") {
                let o = args[1].as_sym().ok_or_else(|| {
                    format!("bedrock [parse]: {}: #:order expects ordering name", loc)
                })?;
                (Some(o.to_string()), &args[2..])
            } else if args.len() >= 2 && args[args.len() - 2].as_kw() == Some("order") {
                let o = args[args.len() - 1].as_sym().ok_or_else(|| {
                    format!("bedrock [parse]: {}: #:order expects ordering name", loc)
                })?;
                (Some(o.to_string()), &args[..args.len() - 2])
            } else {
                (None, args)
            };
            if let Some(ref o) = ord {
                if !matches!(
                    o.as_str(),
                    "relaxed" | "acquire" | "release" | "acq-rel" | "seq-cst"
                ) {
                    return Err(format!(
                        "bedrock [parse]: {}: unknown memory ordering `{}` (expected relaxed, acquire, release, acq-rel, or seq-cst)",
                        loc, o
                    ));
                }
                if matches!(op, "atomic-load" | "atomic-ptr-load")
                    && matches!(o.as_str(), "release" | "acq-rel")
                {
                    return Err(format!(
                        "bedrock [parse]: {}: invalid memory ordering `{}` for atomic load (expected relaxed, acquire, or seq-cst)",
                        loc, o
                    ));
                }
                if matches!(op, "atomic-store!" | "atomic-ptr-store!")
                    && matches!(o.as_str(), "acquire" | "acq-rel")
                {
                    return Err(format!(
                        "bedrock [parse]: {}: invalid memory ordering `{}` for atomic store (expected relaxed, release, or seq-cst)",
                        loc, o
                    ));
                }
            }
            let mut pargs = Vec::with_capacity(actual.len());
            for a in actual {
                pargs.push(self.parse_expr(a, pctx)?);
            }
            return Ok(Expr::new(
                ExprKind::Prim {
                    op: op.to_string(),
                    type_arg: None,
                    order: ord,
                    args: pargs,
                },
                None,
                loc.clone(),
            ));
        }

        if TYPED_PRIMS.contains(&op) {
            if args.is_empty() {
                return Err(format!(
                    "bedrock [parse]: {}: `{}` expects a type argument",
                    loc, op
                ));
            }
            let targ = self.parse_type(&args[0], pctx)?;
            let mut pargs = Vec::with_capacity(args.len() - 1);
            for a in &args[1..] {
                pargs.push(self.parse_expr(a, pctx)?);
            }
            return Ok(Expr::new(
                ExprKind::Prim {
                    op: op.to_string(),
                    type_arg: Some(targ),
                    order: None,
                    args: pargs,
                },
                None,
                loc.clone(),
            ));
        }

        if op == "-" && args.len() == 1 {
            let a = self.parse_expr(&args[0], pctx)?;
            return Ok(Expr::new(
                ExprKind::Prim {
                    op: "neg".into(),
                    type_arg: None,
                    order: None,
                    args: vec![a],
                },
                None,
                loc.clone(),
            ));
        }

        if matches!(op, "+" | "*" | "min" | "max") && args.len() > 2 {
            let mut acc = self.parse_expr(&args[0], pctx)?;
            for a in &args[1..] {
                let r = self.parse_expr(a, pctx)?;
                acc = Expr::new(
                    ExprKind::Prim {
                        op: op.to_string(),
                        type_arg: None,
                        order: None,
                        args: vec![acc, r],
                    },
                    None,
                    loc.clone(),
                );
            }
            return Ok(acc);
        }

        if op == "and" {
            if args.is_empty() {
                return Ok(Expr::new(ExprKind::Bool(true), None, loc.clone()));
            }
            if args.len() == 1 {
                return self.parse_expr(&args[0], pctx);
            }
        }
        if op == "or" {
            if args.is_empty() {
                return Ok(Expr::new(ExprKind::Bool(false), None, loc.clone()));
            }
            if args.len() == 1 {
                return self.parse_expr(&args[0], pctx);
            }
        }

        let mut pargs = Vec::with_capacity(args.len());
        for a in args {
            pargs.push(self.parse_expr(a, pctx)?);
        }
        Ok(Expr::new(
            ExprKind::Prim {
                op: op.to_string(),
                type_arg: None,
                order: None,
                args: pargs,
            },
            None,
            loc.clone(),
        ))
    }
}

fn parse_one_derive_kind(s: &str, loc: &Loc) -> Result<DeriveKind, String> {
    match s {
        "clone" => Ok(DeriveKind::Clone),
        "eq" => Ok(DeriveKind::Eq),
        "hash" => Ok(DeriveKind::Hash),
        other => Err(format!(
            "bedrock [parse]: {}: unknown #:derive `{}` (expected `clone`, `eq`, or `hash`)",
            loc, other
        )),
    }
}

fn parse_derive_spec(dv: &SExpr, out: &mut Vec<DeriveKind>, loc: &Loc) -> Result<(), String> {
    if let Some(s) = dv.as_sym() {
        let dk = parse_one_derive_kind(s, &dv.loc)?;
        if out.contains(&dk) {
            return Err(format!(
                "bedrock [parse]: {}: duplicate #:derive `{}`",
                dv.loc, s
            ));
        }
        out.push(dk);
        return Ok(());
    }
    let Some(list) = dv.as_list() else {
        return Err(format!(
            "bedrock [parse]: {}: #:derive expects derive name or list (clone eq hash)",
            loc
        ));
    };
    if list.is_empty() {
        return Err(format!(
            "bedrock [parse]: {}: #:derive list cannot be empty",
            dv.loc
        ));
    }
    for item in list {
        let Some(s) = item.as_sym() else {
            return Err(format!(
                "bedrock [parse]: {}: #:derive entry must be symbol (`clone`, `eq`, or `hash`)",
                item.loc
            ));
        };
        let dk = parse_one_derive_kind(s, &item.loc)?;
        if out.contains(&dk) {
            return Err(format!(
                "bedrock [parse]: {}: duplicate #:derive `{}`",
                item.loc, s
            ));
        }
        out.push(dk);
    }
    Ok(())
}

/// Best-effort pre-pass scan of `#:derive` clauses on `define-struct` / `define-union`
/// so generated function names are registered before parsing function bodies and `(provide ...)`.
fn scan_derive_kinds(xs: &[SExpr]) -> Vec<DeriveKind> {
    let mut out = Vec::new();
    let mut i = 2;
    while i < xs.len() {
        match xs[i].as_kw() {
            Some("derive") => {
                if let Some(dv) = xs.get(i + 1) {
                    let _ = parse_derive_spec(dv, &mut out, &xs[i].loc);
                }
                i += 2;
            }
            Some("forall" | "layout" | "drop" | "align" | "invariant") => i += 2,
            Some("linear" | "send" | "static-zero") => i += 1,
            _ => break,
        }
    }
    out
}

fn make_derived_fn_stub(
    fname: String,
    kind: DeriveKind,
    target: DerivedTarget,
    forall: &[String],
    loc: &Loc,
) -> DFn {
    let tv_args: Vec<Type> = forall.iter().map(|tv| Type::Var(tv.clone())).collect();
    let self_ty = match target {
        DerivedTarget::Struct(r) => Type::Struct(r, tv_args),
        DerivedTarget::Union(r) => Type::Union(r, tv_args),
    };
    let mut params = Vec::new();
    let ret_ty = match kind {
        DeriveKind::Clone => {
            params.push(KParam {
                name: "__self".to_string(),
                mode: Mode::Ref,
                ty: self_ty.clone(),
                scoped_to: None,
            });
            for tv in forall {
                params.push(KParam {
                    name: format!("__clone_{}", tv),
                    mode: Mode::Owned,
                    ty: Type::Fn(
                        vec![KParam {
                            name: "v".to_string(),
                            mode: Mode::Ref,
                            ty: Type::Var(tv.clone()),
                            scoped_to: None,
                        }],
                        Box::new(Type::Var(tv.clone())),
                        FnQual::NONE,
                    ),
                    scoped_to: None,
                });
            }
            self_ty
        }
        DeriveKind::Eq => {
            params.push(KParam {
                name: "__lhs".to_string(),
                mode: Mode::Ref,
                ty: self_ty.clone(),
                scoped_to: None,
            });
            params.push(KParam {
                name: "__rhs".to_string(),
                mode: Mode::Ref,
                ty: self_ty,
                scoped_to: None,
            });
            for tv in forall {
                params.push(KParam {
                    name: format!("__eq_{}", tv),
                    mode: Mode::Owned,
                    ty: Type::Fn(
                        vec![
                            KParam {
                                name: "a".to_string(),
                                mode: Mode::Ref,
                                ty: Type::Var(tv.clone()),
                                scoped_to: None,
                            },
                            KParam {
                                name: "b".to_string(),
                                mode: Mode::Ref,
                                ty: Type::Var(tv.clone()),
                                scoped_to: None,
                            },
                        ],
                        Box::new(Type::Bool),
                        FnQual::NONE,
                    ),
                    scoped_to: None,
                });
            }
            Type::Bool
        }
        DeriveKind::Hash => {
            params.push(KParam {
                name: "__self".to_string(),
                mode: Mode::Ref,
                ty: self_ty,
                scoped_to: None,
            });
            for tv in forall {
                params.push(KParam {
                    name: format!("__hash_{}", tv),
                    mode: Mode::Owned,
                    ty: Type::Fn(
                        vec![KParam {
                            name: "v".to_string(),
                            mode: Mode::Ref,
                            ty: Type::Var(tv.clone()),
                            scoped_to: None,
                        }],
                        Box::new(Type::U64),
                        FnQual::NONE,
                    ),
                    scoped_to: None,
                });
            }
            Type::U64
        }
    };
    DFn {
        name: fname,
        forall: forall.to_vec(),
        send_tyvars: Vec::new(),
        linear_tyvars: Vec::new(),
        regions: Vec::new(),
        ghosts: Vec::new(),
        params,
        ret_ty,
        borrow_from: None,
        requires: Vec::new(),
        ensures: Vec::new(),
        effects: Vec::new(),
        body: Expr::new(ExprKind::Unit, None, loc.clone()),
        loc: loc.clone(),
        attrs: FnAttrs::default(),
        derived_for: Some((kind, target)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn std_sys_loads_with_zero_racket_and_exports_all_handler_macros() {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
                let sys_path = repo_root.join("bedrock/std/sys.rkt");
                let (root_key, mods) = load_program_modules_with_opts(&sys_path, false)
                    .expect("load bedrock/std/sys.rkt");
                for m in &mods {
                    assert!(
                        !m.was_expanded,
                        "expected zero-Racket load (`was_expanded == false`) for {}, got was_expanded == true",
                        m.mod_path
                    );
                }
                let sys_mod = mods
                    .iter()
                    .find(|m| m.mod_path == root_key)
                    .expect("sys.rkt module present");
                let exported = sys_mod.exported_macros();
                for name in [
                    "with-fixed-clock",
                    "with-fixed-clock-nanos",
                    "with-step-clock",
                    "with-fixed-random",
                    "with-seeded-random",
                    "with-empty-env",
                    "with-mem-env",
                    "with-mem-file",
                    "with-mem-object-store",
                ] {
                    assert!(
                        exported.contains_key(name),
                        "expected bedrock/std/sys.rkt to export native macro `{}`",
                        name
                    );
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn all_bedrock_std_modules_load_with_zero_racket() {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
                let std_dir = repo_root.join("bedrock/std");
                let mut checked = 0usize;
                for entry in std::fs::read_dir(&std_dir).unwrap().flatten() {
                    let p = entry.path();
                    let name = entry.file_name().to_string_lossy().to_string();
                    if !name.ends_with(".rkt") || name == "bytes-sugar.rkt" || name == "sys-test.rkt" {
                        continue;
                    }
                    let (_, mods) = load_program_modules_with_opts(&p, false)
                        .unwrap_or_else(|e| panic!("failed to load {}: {}", p.display(), e));
                    for m in &mods {
                        assert!(
                            !m.was_expanded,
                            "expected `was_expanded == false` while loading {} (dep {})",
                            p.display(),
                            m.mod_path
                        );
                    }
                    checked += 1;
                }
                assert!(checked >= 10, "expected >=10 stdlib modules, checked {}", checked);
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
