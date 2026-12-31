//! First-class `#lang bedrock/package` manifest parser, boundary validator, and workspace metadata.
//!
//! A Bedrock package is any directory containing a `main.rkt` starting with `#lang bedrock/package`:
//!
//! ```racket
//! #lang bedrock/package
//!
//! (package sqlite/storage
//!   (description "CoW B+Tree, pager, and MVCC/SSI storage engine")
//!   (kind library) ; library | binary | root | abi
//!   (deps bedrock/std sqlite/common sqlite/format)
//!   (cone-excludes sqlite/runtime sqlite/grammar sqlite/sql)
//!   (unsafe (allow "storage-io.rkt")) ; none (default) | any | (allow "rel.rkt" ...)
//!   (exports
//!     (from "mvcc.rkt" (opaque MvccDb) mvcc-open mvcc-commit! ...))
//!   (entry "btree.rkt"
//!     (opaque BTree) btree-new btree-get btree-put! ...))
//! ```
//!
//! Rules enforced by `bedrockc`:
//! - **Implicit directory ownership:** every `.rkt` file belongs to the nearest ancestor
//!   directory containing a `#lang bedrock/package` `main.rkt`.
//! - **Encapsulation:** sibling modules inside a package may `require` one another freely,
//!   while external modules may only `require` the package root (`main.rkt`) or a declared
//!   `(entry "sub.rkt" ...)` and only receive the explicitly listed exported symbols.
//! - **Opaque types:** `(opaque T)` (and any unexported struct/union of a package) may be
//!   named, passed, borrowed, and dropped outside the package, but cannot be constructed,
//!   field-accessed, field-mutated, viewed by field, or pattern-matched outside its defining package.
//! - **Explicit dependencies & isolation:** every cross-package `require` must be listed in
//!   `(deps ...)`, package dependencies must be acyclic, `(cone-excludes ...)` must never appear
//!   in a package's transitive dependency cone, and `(require bedrock/unsafe)` is gated by `(unsafe ...)`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use crate::expand::{extract_lang_from_source, resolve_collection_path};
use crate::sexpr::{parse_file, Loc, SExpr, SExprKind};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageKind {
    Library,
    Binary,
    Root,
    Abi,
}

impl PackageKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            PackageKind::Library => "library",
            PackageKind::Binary => "binary",
            PackageKind::Root => "root",
            PackageKind::Abi => "abi",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnsafePolicy {
    None,
    Any,
    Allow(BTreeSet<String>),
}

impl UnsafePolicy {
    pub fn allows(&self, rel_path: &str) -> bool {
        match self {
            UnsafePolicy::None => false,
            UnsafePolicy::Any => true,
            UnsafePolicy::Allow(set) => set.contains(rel_path),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EffectPolicy {
    None,
    Any,
    Allow(BTreeSet<String>),
}

impl EffectPolicy {
    pub fn allows(&self, eff_name: &str, owner_pkg: Option<&str>) -> bool {
        match self {
            EffectPolicy::None => false,
            EffectPolicy::Any => true,
            EffectPolicy::Allow(set) => {
                if set.contains(eff_name) {
                    return true;
                }
                if let Some(pkg) = owner_pkg {
                    if set.contains(&format!("{}:{}", pkg, eff_name)) {
                        return true;
                    }
                }
                false
            }
        }
    }

    /// True if every effect permitted by `self` is also permitted by `ceiling`.
    pub fn is_subset_of(&self, ceiling: &EffectPolicy) -> bool {
        match (self, ceiling) {
            (_, EffectPolicy::Any) => true,
            (EffectPolicy::None, _) => true,
            (EffectPolicy::Any, _) => false,
            (EffectPolicy::Allow(a), EffectPolicy::None) => a.is_empty(),
            (EffectPolicy::Allow(a), EffectPolicy::Allow(b)) => a.is_subset(b),
        }
    }
}

pub fn sym_pattern_matches(pattern: &str, sym: &str) -> bool {
    if pattern == "*" {
        true
    } else if let Some(prefix) = pattern.strip_suffix('*') {
        sym.starts_with(prefix)
    } else {
        sym == pattern
    }
}

fn sym_pattern_covered_by(sub: &str, sup: &str) -> bool {
    if sup == "*" {
        return true;
    }
    if sub == "*" {
        return false;
    }
    match (sub.strip_suffix('*'), sup.strip_suffix('*')) {
        (Some(sub_p), Some(sup_p)) => sub_p.starts_with(sup_p),
        (None, Some(sup_p)) => sub.starts_with(sup_p),
        (None, None) => sub == sup,
        (Some(_), None) => false,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportCFileRule {
    /// Entire file allowed for any `import-c` symbol.
    All,
    /// Only symbols matching one of these exact/prefix-wildcard patterns are allowed.
    Symbols(BTreeSet<String>),
}

impl ImportCFileRule {
    pub fn allows_sym(&self, sym: &str) -> bool {
        match self {
            ImportCFileRule::All => true,
            ImportCFileRule::Symbols(pats) => pats.iter().any(|p| sym_pattern_matches(p, sym)),
        }
    }

    fn is_subset_of(&self, ceiling: &ImportCFileRule) -> bool {
        match (self, ceiling) {
            (_, ImportCFileRule::All) => true,
            (ImportCFileRule::All, ImportCFileRule::Symbols(sup)) => sup.contains("*"),
            (ImportCFileRule::Symbols(sub), ImportCFileRule::Symbols(sup)) => {
                sub.iter().all(|p| sup.iter().any(|q| sym_pattern_covered_by(p, q)))
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportCPolicy {
    None,
    Any,
    /// File-keyed rules (`"file.rkt"` -> All/Symbols). Inside `(grant ...)`, the special
    /// file key `"*"` matches any file in the dependency cone.
    Allow(BTreeMap<String, ImportCFileRule>),
}

impl ImportCPolicy {
    pub fn allows(&self, rel_path: &str, c_sym: &str) -> bool {
        match self {
            ImportCPolicy::None => false,
            ImportCPolicy::Any => true,
            ImportCPolicy::Allow(rules) => {
                if let Some(r) = rules.get(rel_path) {
                    if r.allows_sym(c_sym) {
                        return true;
                    }
                }
                if let Some(r) = rules.get("*") {
                    if r.allows_sym(c_sym) {
                        return true;
                    }
                }
                false
            }
        }
    }

    pub fn is_subset_of(&self, ceiling: &ImportCPolicy) -> bool {
        match (self, ceiling) {
            (_, ImportCPolicy::Any) => true,
            (ImportCPolicy::None, _) => true,
            (ImportCPolicy::Any, _) => false,
            (ImportCPolicy::Allow(a), ImportCPolicy::None) => a.is_empty(),
            (ImportCPolicy::Allow(a), ImportCPolicy::Allow(b)) => a.iter().all(|(file, rule)| {
                let by_file = b.get(file).is_some_and(|cr| rule.is_subset_of(cr));
                let by_any = b.get("*").is_some_and(|cr| rule.is_subset_of(cr));
                by_file || by_any
            }),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantClause {
    pub via: String,
    pub effects: Option<EffectPolicy>,
    pub import_c: Option<ImportCPolicy>,
    pub loc: Loc,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportItem {
    pub orig_name: String,
    pub public_name: String,
    pub opaque: bool,
    pub loc: Loc,
}

#[derive(Clone, Debug)]
pub struct ExportFrom {
    pub rel_path: String,
    pub items: Vec<ExportItem>,
    pub loc: Loc,
}

#[derive(Clone, Debug)]
pub struct EntryPoint {
    pub rel_path: String,
    pub items: Vec<ExportItem>,
    #[allow(dead_code)]
    pub loc: Loc,
}

#[derive(Clone, Debug)]
pub struct PackageDef {
    pub name: String,
    pub description: Option<String>,
    pub kind: PackageKind,
    pub dir: PathBuf,
    pub manifest_path: PathBuf,
    pub deps: Vec<String>,
    pub cone_excludes: Vec<String>,
    pub unsafe_policy: UnsafePolicy,
    pub effect_policy: EffectPolicy,
    pub effect_policy_explicit: bool,
    pub import_c_policy: ImportCPolicy,
    pub import_c_policy_explicit: bool,
    pub grants: Vec<GrantClause>,
    pub roots: Vec<String>,
    pub abi_roots: Vec<String>,
    pub exports: Vec<ExportFrom>,
    pub entries: Vec<EntryPoint>,
    /// Canonical file path -> (orig_name -> is_transparent).
    /// Built from `exports` + `entries`; rejects contradictory transparent vs opaque exports.
    pub export_transparency: HashMap<PathBuf, HashMap<String, bool>>,
}

impl PackageDef {
    pub fn rel_path_of(&self, canon_file: &Path) -> Option<String> {
        canon_file
            .strip_prefix(&self.dir)
            .ok()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
    }

    pub fn entry_for(&self, canon_file: &Path) -> Option<&EntryPoint> {
        let rel = self.rel_path_of(canon_file)?;
        self.entries.iter().find(|e| e.rel_path == rel)
    }

    /// True if `sym_name` defined in `def_file` (owned by this package) is exported
    /// (transparently or opaquely) by this package's `exports` or `entry` clauses.
    pub fn is_symbol_exported(&self, def_file: &Path, sym_name: &str) -> bool {
        self.export_transparency
            .get(def_file)
            .map(|m| m.contains_key(sym_name))
            .unwrap_or(false)
    }

    /// True if `type_name` defined in `def_file` (owned by this package) is exported
    /// transparently (i.e. WITHOUT `(opaque ...)`) by this package.
    pub fn is_type_transparent(&self, def_file: &Path, type_name: &str) -> bool {
        self.export_transparency
            .get(def_file)
            .and_then(|m| m.get(type_name))
            .copied()
            .unwrap_or(false)
    }

    pub fn allows_unsafe(&self, canon_file: &Path) -> bool {
        match self.rel_path_of(canon_file) {
            Some(rel) => self.unsafe_policy.allows(&rel),
            None => false,
        }
    }

    #[allow(dead_code)]
    pub fn allows_effect(&self, eff_name: &str, owner_pkg: Option<&str>) -> bool {
        self.effect_policy.allows(eff_name, owner_pkg)
    }

    pub fn allows_import_c(&self, canon_file: &Path, c_sym: &str) -> bool {
        match self.rel_path_of(canon_file) {
            Some(rel) => self.import_c_policy.allows(&rel, c_sym),
            None => matches!(self.import_c_policy, ImportCPolicy::Any),
        }
    }
}

pub fn is_package_manifest_src(src: &str) -> bool {
    extract_lang_from_source(src).as_deref() == Some("bedrock/package")
}

pub fn is_package_manifest_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    let head_len = bytes.len().min(4096);
    let head = String::from_utf8_lossy(&bytes[..head_len]);
    is_package_manifest_src(&head)
}

fn normalize_rel_path(raw: &str, pkg_dir: &Path, loc: &Loc, ctx: &str) -> Result<(String, PathBuf), String> {
    if raw.is_empty() || raw.starts_with('/') || raw.contains('\\') {
        return Err(format!(
            "bedrock [package]: {}: invalid relative path `{}` in {}",
            loc, raw, ctx
        ));
    }
    let mut parts = Vec::new();
    for comp in raw.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            return Err(format!(
                "bedrock [package]: {}: path `{}` in {} cannot escape package directory",
                loc, raw, ctx
            ));
        }
        parts.push(comp);
    }
    if parts.is_empty() {
        return Err(format!(
            "bedrock [package]: {}: empty relative path `{}` in {}",
            loc, raw, ctx
        ));
    }
    let norm = parts.join("/");
    let full = pkg_dir.join(&norm);
    let canon = std::fs::canonicalize(&full).unwrap_or(full);
    if !canon.starts_with(pkg_dir) {
        return Err(format!(
            "bedrock [package]: {}: path `{}` in {} resolves outside package directory",
            loc, raw, ctx
        ));
    }
    Ok((norm, canon))
}

fn parse_export_items(forms: &[SExpr], ctx: &str) -> Result<Vec<ExportItem>, String> {
    let mut items = Vec::new();
    for form in forms {
        match &form.kind {
            SExprKind::Symbol(sym) => {
                items.push(ExportItem {
                    orig_name: sym.clone(),
                    public_name: sym.clone(),
                    opaque: false,
                    loc: form.loc.clone(),
                });
            }
            SExprKind::List(xs) if !xs.is_empty() => {
                let head = xs[0].as_sym().ok_or_else(|| {
                    format!(
                        "bedrock [package]: {}: expected symbol, `(opaque T)`, or `(rename-out ...)` in {}",
                        form.loc, ctx
                    )
                })?;
                match head {
                    "opaque" => {
                        if xs.len() != 2 {
                            return Err(format!(
                                "bedrock [package]: {}: `(opaque T)` expects exactly 1 type name",
                                form.loc
                            ));
                        }
                        let tname = xs[1].as_sym().ok_or_else(|| {
                            format!(
                                "bedrock [package]: {}: `(opaque T)` expects a type symbol",
                                xs[1].loc
                            )
                        })?;
                        items.push(ExportItem {
                            orig_name: tname.to_string(),
                            public_name: tname.to_string(),
                            opaque: true,
                            loc: form.loc.clone(),
                        });
                    }
                    "rename-out" => {
                        for pair in &xs[1..] {
                            let Some(pl) = pair.as_list() else {
                                return Err(format!(
                                    "bedrock [package]: {}: `rename-out` expects `[orig pub]` pairs",
                                    pair.loc
                                ));
                            };
                            if pl.len() != 2 {
                                return Err(format!(
                                    "bedrock [package]: {}: `rename-out` expects `[orig pub]` pairs",
                                    pair.loc
                                ));
                            }
                            let (Some(orig), Some(pub_n)) = (pl[0].as_sym(), pl[1].as_sym()) else {
                                return Err(format!(
                                    "bedrock [package]: {}: `rename-out` expects symbols",
                                    pair.loc
                                ));
                            };
                            items.push(ExportItem {
                                orig_name: orig.to_string(),
                                public_name: pub_n.to_string(),
                                opaque: false,
                                loc: pair.loc.clone(),
                            });
                        }
                    }
                    other => {
                        return Err(format!(
                            "bedrock [package]: {}: unsupported export form `{}` in {} (expected symbol, `(opaque T)`, or `(rename-out ...)`)",
                            form.loc, other, ctx
                        ));
                    }
                }
            }
            _ => {
                return Err(format!(
                    "bedrock [package]: {}: invalid export item in {}",
                    form.loc, ctx
                ));
            }
        }
    }
    Ok(items)
}

fn parse_effect_policy_clause(cl: &[SExpr], clause_loc: &Loc) -> Result<EffectPolicy, String> {
    if cl.len() != 2 {
        return Err(format!(
            "bedrock [package]: {}: `(effects ...)` expects `none`, `any`, or `(allow Eff ...)`",
            clause_loc
        ));
    }
    match &cl[1].kind {
        SExprKind::Symbol(s) if s == "none" => Ok(EffectPolicy::None),
        SExprKind::Symbol(s) if s == "any" => Ok(EffectPolicy::Any),
        SExprKind::List(al) if al.first().and_then(|x| x.as_sym()) == Some("allow") => {
            let mut allowed = BTreeSet::new();
            for item in &al[1..] {
                let eff = item
                    .as_sym()
                    .map(|s| s.to_string())
                    .or_else(|| item.as_str().map(|s| s.to_string()))
                    .ok_or_else(|| {
                        format!(
                            "bedrock [package]: {}: `(effects (allow ...))` expects effect name symbols",
                            item.loc
                        )
                    })?;
                allowed.insert(eff);
            }
            Ok(EffectPolicy::Allow(allowed))
        }
        _ => Err(format!(
            "bedrock [package]: {}: `(effects ...)` expects `none`, `any`, or `(allow Eff ...)`",
            cl[1].loc
        )),
    }
}

fn parse_import_c_policy_clause(
    cl: &[SExpr],
    clause_loc: &Loc,
    pkg_name: &str,
    validate_files_in_dir: Option<&Path>,
) -> Result<ImportCPolicy, String> {
    if cl.len() != 2 {
        return Err(format!(
            "bedrock [package]: {}: `(import-c ...)` expects `none`, `any`, or `(allow ...)`",
            clause_loc
        ));
    }
    match &cl[1].kind {
        SExprKind::Symbol(s) if s == "none" => Ok(ImportCPolicy::None),
        SExprKind::Symbol(s) if s == "any" => Ok(ImportCPolicy::Any),
        SExprKind::List(al) if al.first().and_then(|x| x.as_sym()) == Some("allow") => {
            let mut rules: BTreeMap<String, ImportCFileRule> = BTreeMap::new();
            for item in &al[1..] {
                match &item.kind {
                    SExprKind::Str(raw) => {
                        if let Some(pkg_dir) = validate_files_in_dir {
                            let (norm, canon) = normalize_rel_path(
                                raw,
                                pkg_dir,
                                &item.loc,
                                "import-c allowlist",
                            )?;
                            if !canon.is_file() {
                                return Err(format!(
                                    "bedrock [package]: {}: import-c allowlist file `{}` does not exist in package `{}`",
                                    item.loc, norm, pkg_name
                                ));
                            }
                            rules.insert(norm, ImportCFileRule::All);
                        } else if raw.ends_with(".rkt") {
                            rules.insert(raw.clone(), ImportCFileRule::All);
                        } else {
                            match rules.entry("*".to_string()) {
                                std::collections::btree_map::Entry::Occupied(mut e) => {
                                    if let ImportCFileRule::Symbols(ref mut set) = e.get_mut() {
                                        set.insert(raw.clone());
                                    }
                                }
                                std::collections::btree_map::Entry::Vacant(e) => {
                                    let mut set = BTreeSet::new();
                                    set.insert(raw.clone());
                                    e.insert(ImportCFileRule::Symbols(set));
                                }
                            }
                        }
                    }
                    SExprKind::List(fl) if fl.len() >= 2 => {
                        let raw_file = fl[0].as_str().ok_or_else(|| {
                            format!(
                                "bedrock [package]: {}: `(import-c (allow (\"file.rkt\" \"sym\" ...)))` expects a file path string first",
                                fl[0].loc
                            )
                        })?;
                        let file_key = if let Some(pkg_dir) = validate_files_in_dir {
                            let (norm, canon) = normalize_rel_path(
                                raw_file,
                                pkg_dir,
                                &fl[0].loc,
                                "import-c allowlist",
                            )?;
                            if !canon.is_file() {
                                return Err(format!(
                                    "bedrock [package]: {}: import-c allowlist file `{}` does not exist in package `{}`",
                                    fl[0].loc, norm, pkg_name
                                ));
                            }
                            norm
                        } else {
                            raw_file.to_string()
                        };
                        let mut syms = BTreeSet::new();
                        for s in &fl[1..] {
                            let pat = s.as_str().ok_or_else(|| {
                                format!(
                                    "bedrock [package]: {}: import-c symbol pattern must be a string literal",
                                    s.loc
                                )
                            })?;
                            if pat.is_empty() {
                                return Err(format!(
                                    "bedrock [package]: {}: import-c symbol pattern cannot be empty",
                                    s.loc
                                ));
                            }
                            syms.insert(pat.to_string());
                        }
                        match rules.entry(file_key) {
                            std::collections::btree_map::Entry::Occupied(mut e) => {
                                if let ImportCFileRule::Symbols(ref mut prev) = e.get_mut() {
                                    prev.extend(syms);
                                }
                            }
                            std::collections::btree_map::Entry::Vacant(e) => {
                                e.insert(ImportCFileRule::Symbols(syms));
                            }
                        }
                    }
                    _ => {
                        return Err(format!(
                            "bedrock [package]: {}: `(import-c (allow ...))` expects `\"file.rkt\"` or `(\"file.rkt\" \"sym\" ...)`",
                            item.loc
                        ));
                    }
                }
            }
            Ok(ImportCPolicy::Allow(rules))
        }
        _ => Err(format!(
            "bedrock [package]: {}: `(import-c ...)` expects `none`, `any`, or `(allow ...)`",
            cl[1].loc
        )),
    }
}

pub fn parse_package_manifest(manifest_path: &Path) -> Result<PackageDef, String> {
    let canon_manifest =
        std::fs::canonicalize(manifest_path).unwrap_or_else(|_| manifest_path.to_path_buf());
    let src = std::fs::read_to_string(&canon_manifest)
        .map_err(|e| format!("failed to read package manifest {}: {}", canon_manifest.display(), e))?;
    parse_package_manifest_str(&canon_manifest, &src)
}

pub fn parse_package_manifest_str(canon_manifest: &Path, src: &str) -> Result<PackageDef, String> {
    let key = canon_manifest.to_string_lossy().to_string();
    let parsed = parse_file(&key, src)?;
    if parsed.lang.as_deref() != Some("bedrock/package") {
        return Err(format!(
            "bedrock [package]: {}: expected `#lang bedrock/package`",
            key
        ));
    }
    if parsed.forms.len() != 1 {
        return Err(format!(
            "bedrock [package]: {}: expected exactly one `(package <name> ...)` declaration, got {}",
            key,
            parsed.forms.len()
        ));
    }
    let root_form = &parsed.forms[0];
    let Some(xs) = root_form.as_list() else {
        return Err(format!(
            "bedrock [package]: {}: expected `(package <name> ...)` form",
            root_form.loc
        ));
    };
    if xs.len() < 2 || xs[0].as_sym() != Some("package") {
        return Err(format!(
            "bedrock [package]: {}: expected `(package <name> ...)`",
            root_form.loc
        ));
    }
    let pkg_name = xs[1]
        .as_sym()
        .map(|s| s.to_string())
        .or_else(|| xs[1].as_str().map(|s| s.to_string()))
        .ok_or_else(|| {
            format!(
                "bedrock [package]: {}: package name must be a symbol",
                xs[1].loc
            )
        })?;
    let pkg_dir = canon_manifest
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    let mut description: Option<String> = None;
    let mut kind = PackageKind::Library;
    let mut deps: Vec<String> = Vec::new();
    let mut seen_deps: HashSet<String> = HashSet::new();
    let mut cone_excludes: Vec<String> = Vec::new();
    let mut seen_excludes: HashSet<String> = HashSet::new();
    let mut unsafe_policy = UnsafePolicy::None;
    let mut seen_unsafe_clause = false;
    let mut effect_policy = EffectPolicy::Any;
    let mut seen_effects_clause = false;
    let mut import_c_policy = ImportCPolicy::Any;
    let mut seen_import_c_clause = false;
    let mut grants: Vec<GrantClause> = Vec::new();
    let mut seen_grant_vias: HashSet<String> = HashSet::new();
    let mut roots: Vec<String> = Vec::new();
    let mut abi_roots: Vec<String> = Vec::new();
    let mut exports: Vec<ExportFrom> = Vec::new();
    let mut entries: Vec<EntryPoint> = Vec::new();
    let mut seen_entries: HashSet<String> = HashSet::new();
    let mut export_transparency: HashMap<PathBuf, HashMap<String, bool>> = HashMap::new();

    let mut record_transparency = |canon_target: &Path, items: &[ExportItem]| -> Result<(), String> {
        let entry = export_transparency
            .entry(canon_target.to_path_buf())
            .or_default();
        for it in items {
            let transparent = !it.opaque;
            if let Some(&prev) = entry.get(&it.orig_name) {
                if prev != transparent {
                    return Err(format!(
                        "bedrock [package]: {}: `{}` in package `{}` is exported both transparently and as `(opaque ...)`",
                        it.loc, it.orig_name, pkg_name
                    ));
                }
            } else {
                entry.insert(it.orig_name.clone(), transparent);
            }
        }
        Ok(())
    };

    for clause in &xs[2..] {
        let Some(cl) = clause.as_list() else {
            return Err(format!(
                "bedrock [package]: {}: expected package clause list",
                clause.loc
            ));
        };
        let Some(head) = cl.first().and_then(|x| x.as_sym()) else {
            return Err(format!(
                "bedrock [package]: {}: package clause must start with a keyword symbol",
                clause.loc
            ));
        };
        match head {
            "description" => {
                if cl.len() != 2 {
                    return Err(format!(
                        "bedrock [package]: {}: `(description \"...\")` expects 1 string",
                        clause.loc
                    ));
                }
                let s = cl[1].as_str().ok_or_else(|| {
                    format!(
                        "bedrock [package]: {}: description must be a string literal",
                        cl[1].loc
                    )
                })?;
                description = Some(s.to_string());
            }
            "kind" => {
                if cl.len() != 2 {
                    return Err(format!(
                        "bedrock [package]: {}: `(kind ...)` expects one of library, binary, root, abi",
                        clause.loc
                    ));
                }
                kind = match cl[1].as_sym() {
                    Some("library") => PackageKind::Library,
                    Some("binary") => PackageKind::Binary,
                    Some("root") => PackageKind::Root,
                    Some("abi") => PackageKind::Abi,
                    _ => {
                        return Err(format!(
                            "bedrock [package]: {}: invalid package kind (expected library, binary, root, or abi)",
                            cl[1].loc
                        ))
                    }
                };
            }
            "deps" => {
                for d in &cl[1..] {
                    let dep_name = d
                        .as_sym()
                        .map(|s| s.to_string())
                        .or_else(|| d.as_str().map(|s| s.to_string()))
                        .ok_or_else(|| {
                            format!(
                                "bedrock [package]: {}: dependency name in `(deps ...)` must be a symbol",
                                d.loc
                            )
                        })?;
                    if dep_name == pkg_name {
                        return Err(format!(
                            "bedrock [package]: {}: package `{}` cannot depend on itself",
                            d.loc, pkg_name
                        ));
                    }
                    if seen_deps.insert(dep_name.clone()) {
                        deps.push(dep_name);
                    }
                }
            }
            "cone-excludes" => {
                for ex in &cl[1..] {
                    let ex_name = ex
                        .as_sym()
                        .map(|s| s.to_string())
                        .or_else(|| ex.as_str().map(|s| s.to_string()))
                        .ok_or_else(|| {
                            format!(
                                "bedrock [package]: {}: package name in `(cone-excludes ...)` must be a symbol",
                                ex.loc
                            )
                        })?;
                    if seen_excludes.insert(ex_name.clone()) {
                        cone_excludes.push(ex_name);
                    }
                }
            }
            "unsafe" => {
                if seen_unsafe_clause {
                    return Err(format!(
                        "bedrock [package]: {}: duplicate `(unsafe ...)` clause in package `{}`",
                        clause.loc, pkg_name
                    ));
                }
                seen_unsafe_clause = true;
                if cl.len() != 2 {
                    return Err(format!(
                        "bedrock [package]: {}: `(unsafe ...)` expects `none`, `any`, or `(allow \"file.rkt\" ...)`",
                        clause.loc
                    ));
                }
                match &cl[1].kind {
                    SExprKind::Symbol(s) if s == "none" => {
                        unsafe_policy = UnsafePolicy::None;
                    }
                    SExprKind::Symbol(s) if s == "any" => {
                        unsafe_policy = UnsafePolicy::Any;
                    }
                    SExprKind::List(al) if al.first().and_then(|x| x.as_sym()) == Some("allow") => {
                        let mut allowed = BTreeSet::new();
                        for f in &al[1..] {
                            let raw = f.as_str().ok_or_else(|| {
                                format!(
                                    "bedrock [package]: {}: `(unsafe (allow ...))` expects relative path strings",
                                    f.loc
                                )
                            })?;
                            let (norm, canon) =
                                normalize_rel_path(raw, &pkg_dir, &f.loc, "unsafe allowlist")?;
                            if !canon.is_file() {
                                return Err(format!(
                                    "bedrock [package]: {}: unsafe allowlist file `{}` does not exist in package `{}`",
                                    f.loc, norm, pkg_name
                                ));
                            }
                            allowed.insert(norm);
                        }
                        unsafe_policy = UnsafePolicy::Allow(allowed);
                    }
                    _ => {
                        return Err(format!(
                            "bedrock [package]: {}: `(unsafe ...)` expects `none`, `any`, or `(allow \"file.rkt\" ...)`",
                            cl[1].loc
                        ));
                    }
                }
            }
            "effects" => {
                if seen_effects_clause {
                    return Err(format!(
                        "bedrock [package]: {}: duplicate `(effects ...)` clause in package `{}`",
                        clause.loc, pkg_name
                    ));
                }
                seen_effects_clause = true;
                effect_policy = parse_effect_policy_clause(cl, &clause.loc)?;
            }
            "import-c" => {
                if seen_import_c_clause {
                    return Err(format!(
                        "bedrock [package]: {}: duplicate `(import-c ...)` clause in package `{}`",
                        clause.loc, pkg_name
                    ));
                }
                seen_import_c_clause = true;
                import_c_policy =
                    parse_import_c_policy_clause(cl, &clause.loc, &pkg_name, Some(&pkg_dir))?;
            }
            "grant" => {
                if cl.len() < 3 {
                    return Err(format!(
                        "bedrock [package]: {}: `(grant (via dep) ...)` expects `(via dep)` and at least one of `(effects ...)` or `(import-c ...)`",
                        clause.loc
                    ));
                }
                let via_list = cl[1].as_list().ok_or_else(|| {
                    format!(
                        "bedrock [package]: {}: `(grant ...)` expects `(via <dep-pkg>)` as its first clause",
                        cl[1].loc
                    )
                })?;
                if via_list.len() != 2 || via_list[0].as_sym() != Some("via") {
                    return Err(format!(
                        "bedrock [package]: {}: `(grant ...)` expects `(via <dep-pkg>)`",
                        cl[1].loc
                    ));
                }
                let via_pkg = via_list[1]
                    .as_sym()
                    .map(|s| s.to_string())
                    .or_else(|| via_list[1].as_str().map(|s| s.to_string()))
                    .ok_or_else(|| {
                        format!(
                            "bedrock [package]: {}: `(via ...)` expects a package name symbol",
                            via_list[1].loc
                        )
                    })?;
                if !seen_grant_vias.insert(via_pkg.clone()) {
                    return Err(format!(
                        "bedrock [package]: {}: duplicate `(grant (via {}) ...)` in package `{}`",
                        clause.loc, via_pkg, pkg_name
                    ));
                }
                let mut g_effects: Option<EffectPolicy> = None;
                let mut g_import_c: Option<ImportCPolicy> = None;
                for sub in &cl[2..] {
                    let sl = sub.as_list().ok_or_else(|| {
                        format!(
                            "bedrock [package]: {}: `(grant ...)` expects `(effects ...)` or `(import-c ...)` clauses",
                            sub.loc
                        )
                    })?;
                    match sl.first().and_then(|x| x.as_sym()) {
                        Some("effects") => {
                            if g_effects.is_some() {
                                return Err(format!(
                                    "bedrock [package]: {}: duplicate `(effects ...)` in `(grant (via {}) ...)`",
                                    sub.loc, via_pkg
                                ));
                            }
                            g_effects = Some(parse_effect_policy_clause(sl, &sub.loc)?);
                        }
                        Some("import-c") => {
                            if g_import_c.is_some() {
                                return Err(format!(
                                    "bedrock [package]: {}: duplicate `(import-c ...)` in `(grant (via {}) ...)`",
                                    sub.loc, via_pkg
                                ));
                            }
                            g_import_c = Some(parse_import_c_policy_clause(
                                sl,
                                &sub.loc,
                                &pkg_name,
                                None,
                            )?);
                        }
                        _ => {
                            return Err(format!(
                                "bedrock [package]: {}: unsupported clause inside `(grant (via {}) ...)` (expected `effects` or `import-c`)",
                                sub.loc, via_pkg
                            ));
                        }
                    }
                }
                grants.push(GrantClause {
                    via: via_pkg,
                    effects: g_effects,
                    import_c: g_import_c,
                    loc: clause.loc.clone(),
                });
            }
            "root" => {
                for r in &cl[1..] {
                    let raw = r.as_str().ok_or_else(|| {
                        format!(
                            "bedrock [package]: {}: `(root ...)` expects relative file path strings",
                            r.loc
                        )
                    })?;
                    let (norm, canon) = normalize_rel_path(raw, &pkg_dir, &r.loc, "root")?;
                    if !canon.is_file() {
                        return Err(format!(
                            "bedrock [package]: {}: root file `{}` does not exist in package `{}`",
                            r.loc, norm, pkg_name
                        ));
                    }
                    roots.push(norm);
                }
            }
            "abi-root" => {
                for r in &cl[1..] {
                    let raw = r.as_str().ok_or_else(|| {
                        format!(
                            "bedrock [package]: {}: `(abi-root ...)` expects relative file path strings",
                            r.loc
                        )
                    })?;
                    let (norm, canon) = normalize_rel_path(raw, &pkg_dir, &r.loc, "abi-root")?;
                    if !canon.is_file() {
                        return Err(format!(
                            "bedrock [package]: {}: abi-root file `{}` does not exist in package `{}`",
                            r.loc, norm, pkg_name
                        ));
                    }
                    abi_roots.push(norm);
                }
            }
            "exports" => {
                for sub in &cl[1..] {
                    let Some(sl) = sub.as_list() else {
                        return Err(format!(
                            "bedrock [package]: {}: expected `(from \"file.rkt\" sym ...)` inside `(exports ...)`",
                            sub.loc
                        ));
                    };
                    if sl.len() < 2 || sl[0].as_sym() != Some("from") {
                        return Err(format!(
                            "bedrock [package]: {}: expected `(from \"file.rkt\" sym ...)` inside `(exports ...)`",
                            sub.loc
                        ));
                    }
                    let raw = sl[1].as_str().ok_or_else(|| {
                        format!(
                            "bedrock [package]: {}: `(from ...)` expects a relative file path string",
                            sl[1].loc
                        )
                    })?;
                    let (norm, canon) = normalize_rel_path(raw, &pkg_dir, &sl[1].loc, "exports")?;
                    if !canon.is_file() {
                        return Err(format!(
                            "bedrock [package]: {}: exported source file `{}` does not exist in package `{}`",
                            sl[1].loc, norm, pkg_name
                        ));
                    }
                    let items = parse_export_items(&sl[2..], "exports")?;
                    record_transparency(&canon, &items)?;
                    exports.push(ExportFrom {
                        rel_path: norm,
                        items,
                        loc: sub.loc.clone(),
                    });
                }
            }
            "entry" => {
                if cl.len() < 2 {
                    return Err(format!(
                        "bedrock [package]: {}: `(entry \"file.rkt\" sym ...)` expects a relative file path",
                        clause.loc
                    ));
                }
                let raw = cl[1].as_str().ok_or_else(|| {
                    format!(
                        "bedrock [package]: {}: `(entry ...)` expects a relative file path string",
                        cl[1].loc
                    )
                })?;
                let (norm, canon) = normalize_rel_path(raw, &pkg_dir, &cl[1].loc, "entry")?;
                if !canon.is_file() {
                    return Err(format!(
                        "bedrock [package]: {}: entry file `{}` does not exist in package `{}`",
                        cl[1].loc, norm, pkg_name
                    ));
                }
                if !seen_entries.insert(norm.clone()) {
                    return Err(format!(
                        "bedrock [package]: {}: duplicate `(entry \"{}\")` in package `{}`",
                        clause.loc, norm, pkg_name
                    ));
                }
                let items = parse_export_items(&cl[2..], "entry")?;
                record_transparency(&canon, &items)?;
                entries.push(EntryPoint {
                    rel_path: norm,
                    items,
                    loc: clause.loc.clone(),
                });
            }
            other => {
                return Err(format!(
                    "bedrock [package]: {}: unknown clause `{}` in package `{}`",
                    clause.loc, other, pkg_name
                ));
            }
        }
    }

    Ok(PackageDef {
        name: pkg_name,
        description,
        kind,
        dir: pkg_dir,
        manifest_path: canon_manifest.to_path_buf(),
        deps,
        cone_excludes,
        unsafe_policy,
        effect_policy,
        effect_policy_explicit: seen_effects_clause,
        import_c_policy,
        import_c_policy_explicit: seen_import_c_clause,
        grants,
        roots,
        abi_roots,
        exports,
        entries,
        export_transparency,
    })
}

/// Access mode determined for a `require` edge from `caller` to `target`.
#[derive(Clone, Debug)]
pub enum ImportAccess {
    /// Both modules belong to the same package (or target is unpackaged).
    Internal,
    /// Target is a `#lang bedrock/package` `main.rkt` imported from another package or unpackaged code.
    PackageRoot,
    /// Target is a declared public `(entry "sub.rkt" ...)` imported from outside its package.
    PublicEntry(Vec<ExportItem>),
}

/// Cached registry of `#lang bedrock/package` manifests discovered during compilation or metadata extraction.
#[derive(Default)]
pub struct PackageRegistry {
    pub packages: HashMap<String, PackageDef>,
    manifest_to_name: HashMap<PathBuf, String>,
    dir_owner_cache: HashMap<PathBuf, Option<String>>,
    canonical_cache: HashMap<PathBuf, PathBuf>,
    file_owner_cache: HashMap<(PathBuf, PathBuf), Option<String>>,
}

impl PackageRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, name: &str) -> Option<&PackageDef> {
        self.packages.get(name)
    }

    fn canonical(&mut self, path: &Path) -> PathBuf {
        if let Some(known) = self.canonical_cache.get(path) {
            return known.clone();
        }
        let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        self.canonical_cache.insert(path.to_path_buf(), canon.clone());
        self.canonical_cache
            .entry(canon.clone())
            .or_insert_with(|| canon.clone());
        canon
    }

    pub fn load_manifest(&mut self, manifest_path: &Path) -> Result<String, String> {
        let canon = self.canonical(manifest_path);
        if let Some(name) = self.manifest_to_name.get(&canon) {
            return Ok(name.clone());
        }
        let def = parse_package_manifest(&canon)?;
        let name = def.name.clone();
        if let Some(existing) = self.packages.get(&name) {
            if existing.manifest_path != canon {
                return Err(format!(
                    "bedrock [package]: duplicate package name `{}` in {} and {}",
                    name,
                    existing.manifest_path.display(),
                    canon.display()
                ));
            }
            return Ok(name);
        }
        self.manifest_to_name.insert(canon, name.clone());
        self.dir_owner_cache
            .insert(def.dir.clone(), Some(name.clone()));
        self.packages.insert(name.clone(), def);
        Ok(name)
    }

    /// Find the nearest ancestor directory (up to `repo_root`, or up to filesystem root if
    /// `file` is outside `repo_root` e.g. in `/tmp` tests) containing a `#lang bedrock/package` `main.rkt`.
    pub fn owner_of_file(
        &mut self,
        file: &Path,
        repo_root: &Path,
    ) -> Result<Option<String>, String> {
        let canon = self.canonical(file);
        let repo_canon = self.canonical(repo_root);
        let cache_key = (canon.clone(), repo_canon.clone());
        if let Some(cached) = self.file_owner_cache.get(&cache_key) {
            return Ok(cached.clone());
        }
        let start_dir = if canon.is_dir() {
            canon.clone()
        } else {
            canon.parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
        };
        let inside_repo = start_dir.starts_with(&repo_canon);

        let mut cur = start_dir.clone();
        let mut chain = Vec::new();
        let found: Option<String> = loop {
            if let Some(cached) = self.dir_owner_cache.get(&cur) {
                break cached.clone();
            }
            chain.push(cur.clone());
            let cand = cur.join("main.rkt");
            if is_package_manifest_file(&cand) {
                let name = self.load_manifest(&cand)?;
                break Some(name);
            }
            if inside_repo && cur == repo_canon {
                break None;
            }
            match cur.parent() {
                Some(par) if par != cur => {
                    // For files outside repo_root (e.g., /tmp tests), stop after walking up
                    // past their directory or when hitting filesystem root / /tmp.
                    if !inside_repo && (cur == Path::new("/tmp") || cur == Path::new("/private/tmp"))
                    {
                        break None;
                    }
                    cur = par.to_path_buf();
                }
                _ => break None,
            }
        };

        for d in chain {
            self.dir_owner_cache.insert(d, found.clone());
        }
        self.file_owner_cache.insert(cache_key, found.clone());
        Ok(found)
    }

    pub fn resolve_package_by_name(
        &mut self,
        pkg_name: &str,
        repo_root: &Path,
        hint_dir: Option<&Path>,
    ) -> Result<Option<String>, String> {
        if self.packages.contains_key(pkg_name) {
            return Ok(Some(pkg_name.to_string()));
        }
        let repo_canon = self.canonical(repo_root);
        let cand = repo_canon.join(pkg_name).join("main.rkt");
        if is_package_manifest_file(&cand) {
            return self.load_manifest(&cand).map(Some);
        }
        // Also check sibling/parent workspace root for out-of-repo temp test fixtures!
        if let Some(hd) = hint_dir {
            let mut cur = hd.to_path_buf();
            for _ in 0..4 {
                let alt = cur.join(pkg_name).join("main.rkt");
                if is_package_manifest_file(&alt) {
                    return self.load_manifest(&alt).map(Some);
                }
                match cur.parent() {
                    Some(par) if par != cur => cur = par.to_path_buf(),
                    _ => break,
                }
            }
        }
        Ok(None)
    }

    /// Validate a single `require` edge from `caller_file` to `target_file`, returning the
    /// required access filter (full internal access, root facade, or filtered public entry).
    pub fn check_require_access(
        &mut self,
        caller_file: &Path,
        target_file: &Path,
        repo_root: &Path,
    ) -> Result<ImportAccess, String> {
        let caller_canon = self.canonical(caller_file);
        let target_canon = self.canonical(target_file);

        let caller_pkg_name = self.owner_of_file(&caller_canon, repo_root)?;
        let target_pkg_name = self.owner_of_file(&target_canon, repo_root)?;

        let Some(tp_name) = target_pkg_name else {
            return Ok(ImportAccess::Internal);
        };
        if caller_pkg_name.as_deref() == Some(tp_name.as_str()) {
            return Ok(ImportAccess::Internal);
        }

        // Cross-package import into packaged target `tp_name`!
        // 1. If caller itself is in a package, verify `tp_name` is declared in `(deps ...)`.
        if let Some(ref cp_name) = caller_pkg_name {
            let cp = self.packages.get(cp_name).unwrap();
            if !cp.deps.iter().any(|d| d == &tp_name) {
                return Err(format!(
                    "bedrock [package]: {}: package `{}` requires from package `{}`, which is not declared in `(deps ...)` of {}",
                    caller_canon.display(),
                    cp_name,
                    tp_name,
                    cp.manifest_path.display()
                ));
            }
        }

        // 2. Verify target file is either the package root (`main.rkt`) or a declared `(entry ...)`.
        let tp = self.packages.get(&tp_name).unwrap();
        if target_canon == tp.manifest_path {
            return Ok(ImportAccess::PackageRoot);
        }
        if let Some(entry) = tp.entry_for(&target_canon) {
            return Ok(ImportAccess::PublicEntry(entry.items.clone()));
        }

        let rel = tp
            .rel_path_of(&target_canon)
            .unwrap_or_else(|| target_canon.display().to_string());
        Err(format!(
            "bedrock [package]: {}: cannot require private module `{}` of package `{}` (not exported via `(exports ...)` or `(entry \"{}\")` in {})",
            caller_canon.display(),
            rel,
            tp_name,
            rel,
            tp.manifest_path.display()
        ))
    }

    pub fn check_unsafe_allowed(
        &mut self,
        file: &Path,
        repo_root: &Path,
    ) -> Result<(), String> {
        let canon = self.canonical(file);
        let Some(pkg_name) = self.owner_of_file(&canon, repo_root)? else {
            return Ok(());
        };
        let pkg = self.packages.get(&pkg_name).unwrap();
        if !pkg.allows_unsafe(&canon) {
            let rel = pkg
                .rel_path_of(&canon)
                .unwrap_or_else(|| canon.display().to_string());
            return Err(format!(
                "bedrock [package]: {}: `(require bedrock/unsafe)` is disallowed in `{}` by package `{}`'s `(unsafe ...)` policy in {}",
                canon.display(),
                rel,
                pkg_name,
                pkg.manifest_path.display()
            ));
        }
        Ok(())
    }

    pub fn check_import_c_allowed(
        &mut self,
        file: &Path,
        c_sym: &str,
        loc: &Loc,
        repo_root: &Path,
    ) -> Result<(), String> {
        let canon = self.canonical(file);
        let Some(pkg_name) = self.owner_of_file(&canon, repo_root)? else {
            return Ok(());
        };
        let pkg = self.packages.get(&pkg_name).unwrap();
        if !pkg.allows_import_c(&canon, c_sym) {
            let rel = pkg
                .rel_path_of(&canon)
                .unwrap_or_else(|| canon.display().to_string());
            return Err(format!(
                "bedrock [package]: {}: `(import-c ...)` of C symbol `{}` is disallowed in `{}` by package `{}`'s `(import-c ...)` policy in {}",
                loc,
                c_sym,
                rel,
                pkg_name,
                pkg.manifest_path.display()
            ));
        }
        Ok(())
    }

    /// Return the set of packages transitively reachable from `root_pkg` (including `root_pkg`).
    pub fn transitive_cone(&self, root_pkg: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut q = VecDeque::new();
        if self.packages.contains_key(root_pkg) {
            out.insert(root_pkg.to_string());
            q.push_back(root_pkg.to_string());
        }
        while let Some(cur) = q.pop_front() {
            if let Some(p) = self.packages.get(&cur) {
                for d in &p.deps {
                    if out.insert(d.clone()) {
                        q.push_back(d.clone());
                    }
                }
            }
        }
        out
    }

    /// Ensure all transitive `deps` of currently loaded packages are loaded, then verify
    /// package-level acyclicity and `cone-excludes` rules.
    pub fn validate_loaded_graph(&mut self, repo_root: &Path, require_known_excludes: bool) -> Result<(), String> {
        // 1. Load transitive deps of all packages currently in the registry.
        let mut queue: VecDeque<(String, PathBuf)> = self
            .packages
            .values()
            .map(|p| (p.name.clone(), p.dir.clone()))
            .collect();
        let mut expanded = HashSet::new();
        while let Some((pname, pdir)) = queue.pop_front() {
            if !expanded.insert(pname.clone()) {
                continue;
            }
            let (deps, manifest_path) = {
                let p = self.packages.get(&pname).unwrap();
                (p.deps.clone(), p.manifest_path.clone())
            };
            for dep in deps {
                let resolved = self.resolve_package_by_name(&dep, repo_root, Some(&pdir))?;
                let Some(dep_name) = resolved else {
                    return Err(format!(
                        "bedrock [package]: {}: package `{}` declares unknown dependency `{}` (expected `{}/main.rkt` with `#lang bedrock/package`)",
                        manifest_path.display(),
                        pname,
                        dep,
                        dep
                    ));
                };
                if !expanded.contains(&dep_name) {
                    let dep_dir = self.packages.get(&dep_name).unwrap().dir.clone();
                    queue.push_back((dep_name, dep_dir));
                }
            }
        }

        // 2. Check package-level acyclicity (deterministic sorted traversal).
        let mut names: Vec<String> = self.packages.keys().cloned().collect();
        names.sort();
        let mut visiting: Vec<String> = Vec::new();
        let mut visiting_set: HashSet<String> = HashSet::new();
        let mut visited: HashSet<String> = HashSet::new();

        fn dfs_cycle(
            cur: &str,
            pkgs: &HashMap<String, PackageDef>,
            visiting: &mut Vec<String>,
            visiting_set: &mut HashSet<String>,
            visited: &mut HashSet<String>,
        ) -> Result<(), String> {
            if visiting_set.contains(cur) {
                let start = visiting.iter().position(|x| x == cur).unwrap_or(0);
                let mut cycle: Vec<&str> = visiting[start..].iter().map(|s| s.as_str()).collect();
                cycle.push(cur);
                return Err(format!(
                    "bedrock [package]: cyclic package dependency: {}",
                    cycle.join(" -> ")
                ));
            }
            if visited.contains(cur) {
                return Ok(());
            }
            visiting.push(cur.to_string());
            visiting_set.insert(cur.to_string());
            if let Some(p) = pkgs.get(cur) {
                let mut sorted_deps = p.deps.clone();
                sorted_deps.sort();
                for dep in sorted_deps {
                    dfs_cycle(&dep, pkgs, visiting, visiting_set, visited)?;
                }
            }
            visiting.pop();
            visiting_set.remove(cur);
            visited.insert(cur.to_string());
            Ok(())
        }

        for name in &names {
            dfs_cycle(
                name,
                &self.packages,
                &mut visiting,
                &mut visiting_set,
                &mut visited,
            )?;
        }

        // 3. Check `cone-excludes` (shortest violating path via BFS).
        for name in &names {
            let p = self.packages.get(name).unwrap();
            for excluded in &p.cone_excludes {
                if require_known_excludes && !self.packages.contains_key(excluded) {
                    return Err(format!(
                        "bedrock [package]: {}: package `{}` declares `(cone-excludes ... {} ...)`, which is not a workspace package",
                        p.manifest_path.display(),
                        name,
                        excluded
                    ));
                }
                if let Some(path) = shortest_dep_path(&self.packages, name, excluded) {
                    return Err(format!(
                        "bedrock [package]: {}: package `{}` declares `(cone-excludes ... {} ...)`, but `{}` is in its dependency cone: {}",
                        p.manifest_path.display(),
                        name,
                        excluded,
                        excluded,
                        path.join(" -> ")
                    ));
                }
            }
        }

        // 4. Verify `(grant (via dep) ...)` clauses:
        //    - `via` must be declared in `(deps ...)`
        //    - any package in `via`'s transitive cone that EXPLICITLY declares a wider
        //      `(effects ...)` or `(import-c ...)` policy is rejected immediately!
        for name in &names {
            let p = self.packages.get(name).unwrap();
            for g in &p.grants {
                if !p.deps.iter().any(|d| d == &g.via) {
                    return Err(format!(
                        "bedrock [package]: {}: package `{}` declares `(grant (via {}) ...)`, but `{}` is not in `(deps ...)`",
                        g.loc, name, g.via, g.via
                    ));
                }
                let cone = self.transitive_cone(&g.via);
                for dep_pkg_name in &cone {
                    let Some(dep_pkg) = self.packages.get(dep_pkg_name) else {
                        continue;
                    };
                    if let Some(ref ceiling_eff) = g.effects {
                        if dep_pkg.effect_policy_explicit
                            && !dep_pkg.effect_policy.is_subset_of(ceiling_eff)
                        {
                            return Err(format!(
                                "bedrock [package]: {}: package `{}` grants `(via {})` effects {:?}, which does not permit package `{}`'s declared `(effects ...)` policy {:?}",
                                g.loc, name, g.via, ceiling_eff, dep_pkg_name, dep_pkg.effect_policy
                            ));
                        }
                    }
                    if let Some(ref ceiling_ic) = g.import_c {
                        if dep_pkg.import_c_policy_explicit
                            && !dep_pkg.import_c_policy.is_subset_of(ceiling_ic)
                        {
                            return Err(format!(
                                "bedrock [package]: {}: package `{}` grants `(via {})` import-c {:?}, which does not permit package `{}`'s declared `(import-c ...)` policy {:?}",
                                g.loc, name, g.via, ceiling_ic, dep_pkg_name, dep_pkg.import_c_policy
                            ));
                        }
                    }
                }
            }
        }

        Ok(())
    }
}

pub fn shortest_dep_path(
    pkgs: &HashMap<String, PackageDef>,
    from: &str,
    target: &str,
) -> Option<Vec<String>> {
    let mut parent: HashMap<&str, Option<&str>> = HashMap::new();
    parent.insert(from, None);
    let mut q: VecDeque<&str> = VecDeque::new();
    q.push_back(from);
    while let Some(at) = q.pop_front() {
        if at == target {
            let mut path = Vec::new();
            let mut cur = Some(at);
            while let Some(node) = cur {
                path.push(node.to_string());
                cur = parent.get(node).copied().flatten();
            }
            path.reverse();
            return Some(path);
        }
        if let Some(p) = pkgs.get(at) {
            for dep in &p.deps {
                if !parent.contains_key(dep.as_str()) {
                    parent.insert(dep.as_str(), Some(at));
                    q.push_back(dep.as_str());
                }
            }
        }
    }
    None
}

// ============================================================================
// Workspace Discovery, Full Static Audit & `bedrockc metadata --json`
// ============================================================================

const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "build",
    "node_modules",
    "compiled",
    "tests",
    "eval",
    "experiments",
    "benchmarks",
    "web",
    "packages",
    "docs",
    "bin",
    "include",
    "scripts",
    "skills",
];

fn walk_manifests(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') {
            continue;
        }
        if p.is_dir() {
            if SKIP_DIRS.contains(&name_str.as_ref()) {
                continue;
            }
            subdirs.push(p);
        } else if name_str == "main.rkt" && is_package_manifest_file(&p) {
            out.push(p);
        }
    }
    subdirs.sort();
    for sd in subdirs {
        walk_manifests(&sd, out);
    }
}

fn collect_owned_source_files(
    pkg_dir: &Path,
    all_pkg_dirs: &HashSet<PathBuf>,
    out_rkt: &mut Vec<PathBuf>,
    out_brk: &mut Vec<PathBuf>,
) {
    let Ok(entries) = std::fs::read_dir(pkg_dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name.starts_with('.') || name == "compiled" || name == "deploy" {
            continue;
        }
        if p.is_dir() {
            let canon = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            if all_pkg_dirs.contains(&canon) {
                // Nested sub-package owns its own files.
                continue;
            }
            collect_owned_source_files(&canon, all_pkg_dirs, out_rkt, out_brk);
        } else if name.ends_with(".rkt") {
            let canon = std::fs::canonicalize(&p).unwrap_or(p);
            out_rkt.push(canon);
        } else if name.ends_with(".brk") {
            let canon = std::fs::canonicalize(&p).unwrap_or(p);
            out_brk.push(canon);
        }
    }
}

#[derive(Clone, Debug)]
pub struct FnComplexityOffender {
    pub file: String,
    pub symbol: String,
    pub line: usize,
    pub lines: usize,
    pub branches: usize,
}

#[derive(Clone, Debug)]
pub struct PackageMetrics {
    pub module_count: usize,
    pub bedrock_modules: usize,
    pub abi_units: usize,
    pub loc: usize,
    pub fn_count: usize,
    pub struct_count: usize,
    pub export_count: usize,
    pub opaque_count: usize,
    pub unsafe_modules: Vec<String>,
    pub import_c_modules: Vec<String>,
    pub max_fn_branches: usize,
    pub max_fn_lines: usize,
    pub offenders: Vec<FnComplexityOffender>,
}

const BRANCH_HEADS: &[&str] = &[
    "if", "when", "unless", "cond", "match", "switch", "loop", "while", "for-index", "handle",
    "if-let", "when-let", "and", "or",
];

fn count_branches(expr: &SExpr) -> usize {
    let Some(xs) = expr.as_list() else {
        return 0;
    };
    let mut n = 0usize;
    if let Some(h) = xs.first().and_then(|x| x.as_sym()) {
        if BRANCH_HEADS.contains(&h) {
            n += 1;
            if matches!(h, "cond" | "match" | "switch") {
                // Count each arm beyond the first as an additional branch.
                n += xs.len().saturating_sub(2);
            }
        }
    }
    for sub in xs {
        n += count_branches(sub);
    }
    n
}

fn measure_sexpr_file(
    canon_file: &Path,
    repo_root: &Path,
    metrics: &mut PackageMetrics,
) {
    let Ok(src) = std::fs::read_to_string(canon_file) else {
        return;
    };
    for line in src.lines() {
        let t = line.trim();
        if !t.is_empty() && !t.starts_with(';') {
            metrics.loc += 1;
        }
    }
    let rel_repo = canon_file
        .strip_prefix(repo_root)
        .unwrap_or(canon_file)
        .to_string_lossy()
        .replace('\\', "/");
    let Ok(parsed) = parse_file(&rel_repo, &src) else {
        return;
    };
    let total_lines = src.lines().count();
    let form_count = parsed.forms.len();
    for (idx, form) in parsed.forms.iter().enumerate() {
        let Some(xs) = form.as_list() else { continue };
        let Some(head) = xs.first().and_then(|x| x.as_sym()) else {
            continue;
        };
        match head {
            "define-struct" | "define-union" | "define-actor" => {
                metrics.struct_count += 1;
            }
            "define-fn" | "export-c" | "define-view" | "define-callback" => {
                metrics.fn_count += 1;
                let sym = xs
                    .get(1)
                    .and_then(|x| x.as_list().and_then(|l| l.first()).unwrap_or(x).as_sym())
                    .unwrap_or("<anon>")
                    .to_string();
                let start_line = form.loc.line as usize;
                let end_line = if idx + 1 < form_count {
                    (parsed.forms[idx + 1].loc.line as usize).saturating_sub(1)
                } else {
                    total_lines
                };
                let fn_lines = end_line.saturating_sub(start_line) + 1;
                let branches = count_branches(form);
                if branches > metrics.max_fn_branches {
                    metrics.max_fn_branches = branches;
                }
                if fn_lines > metrics.max_fn_lines {
                    metrics.max_fn_lines = fn_lines;
                }
                // Flag functions with >= 25 branch points or >= 150 lines as complexity offenders.
                if branches >= 25 || fn_lines >= 150 {
                    metrics.offenders.push(FnComplexityOffender {
                        file: rel_repo.clone(),
                        symbol: sym,
                        line: start_line,
                        lines: fn_lines,
                        branches,
                    });
                }
            }
            _ => {}
        }
    }
}

fn collect_raw_requires_from_spec(
    spec: &SExpr,
    cur_file: &Path,
    repo_root: &Path,
    out_files: &mut Vec<PathBuf>,
    has_unsafe: &mut bool,
) {
    match &spec.kind {
        SExprKind::Str(rel) => {
            if rel == "bedrock/unsafe"
                || rel == "bedrock/unsafe.rkt"
                || rel.ends_with("/bedrock/unsafe")
                || rel.ends_with("/bedrock/unsafe.rkt")
            {
                *has_unsafe = true;
                return;
            }
            let p = cur_file.parent().unwrap_or_else(|| Path::new(".")).join(rel);
            if p.is_file() {
                out_files.push(std::fs::canonicalize(&p).unwrap_or(p));
            }
        }
        SExprKind::Symbol(sym) => {
            if sym == "bedrock/unsafe" {
                *has_unsafe = true;
                return;
            }
            if sym == "bedrock/testing" || sym.starts_with("racket") {
                return;
            }
            if let Some(p) = resolve_collection_path(sym, repo_root) {
                out_files.push(std::fs::canonicalize(&p).unwrap_or(p));
            }
        }
        SExprKind::List(xs) => {
            let Some(h) = xs.first().and_then(|x| x.as_sym()) else {
                return;
            };
            match h {
                "only-in" | "except-in" | "rename-in" => {
                    if let Some(inner) = xs.get(1) {
                        collect_raw_requires_from_spec(
                            inner, cur_file, repo_root, out_files, has_unsafe,
                        );
                    }
                }
                "prefix-in" => {
                    if let Some(inner) = xs.get(2) {
                        collect_raw_requires_from_spec(
                            inner, cur_file, repo_root, out_files, has_unsafe,
                        );
                    }
                }
                "combine-in" => {
                    for sub in &xs[1..] {
                        collect_raw_requires_from_spec(
                            sub, cur_file, repo_root, out_files, has_unsafe,
                        );
                    }
                }
                "file" => {
                    if let Some(s) = xs.get(1).and_then(|x| x.as_str()) {
                        let p = PathBuf::from(s);
                        if p.is_file() {
                            out_files.push(std::fs::canonicalize(&p).unwrap_or(p));
                        }
                    }
                }
                "for-syntax" | "for-template" | "for-label" | "for-meta" => {}
                _ => {}
            }
        }
        _ => {}
    }
}

pub struct WorkspaceMetadata {
    pub repo_root: PathBuf,
    pub packages: BTreeMap<String, PackageDef>,
    pub metrics: BTreeMap<String, PackageMetrics>,
}

/// Discover every `#lang bedrock/package` in `repo_root`, validate the entire package graph,
/// every package's `(unsafe ...)` policy, and every cross-package `(require ...)` boundary!
pub fn collect_workspace_metadata(repo_root: &Path) -> Result<WorkspaceMetadata, String> {
    let repo_canon = std::fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let mut manifests = Vec::new();
    walk_manifests(&repo_canon, &mut manifests);

    let mut reg = PackageRegistry::new();
    for m in &manifests {
        reg.load_manifest(m)?;
    }
    reg.validate_loaded_graph(&repo_canon, true)?;

    let all_pkg_dirs: HashSet<PathBuf> = reg.packages.values().map(|p| p.dir.clone()).collect();
    let pkg_names: Vec<String> = {
        let mut v: Vec<String> = reg.packages.keys().cloned().collect();
        v.sort();
        v
    };

    let mut metrics_map: BTreeMap<String, PackageMetrics> = BTreeMap::new();
    let mut violations: Vec<String> = Vec::new();

    for pname in &pkg_names {
        let pkg = reg.packages.get(pname).unwrap().clone();
        let mut rkt_files = Vec::new();
        let mut brk_files = Vec::new();
        collect_owned_source_files(&pkg.dir, &all_pkg_dirs, &mut rkt_files, &mut brk_files);

        let mut unique_exports: HashSet<(String, String)> = HashSet::new();
        let mut unique_opaques: HashSet<(String, String)> = HashSet::new();
        for ef in &pkg.exports {
            for it in &ef.items {
                unique_exports.insert((ef.rel_path.clone(), it.orig_name.clone()));
                if it.opaque {
                    unique_opaques.insert((ef.rel_path.clone(), it.orig_name.clone()));
                }
            }
        }
        for ep in &pkg.entries {
            for it in &ep.items {
                unique_exports.insert((ep.rel_path.clone(), it.orig_name.clone()));
                if it.opaque {
                    unique_opaques.insert((ep.rel_path.clone(), it.orig_name.clone()));
                }
            }
        }
        let export_count = unique_exports.len();
        let opaque_count = unique_opaques.len();

        let mut m = PackageMetrics {
            module_count: 0,
            bedrock_modules: 0,
            abi_units: brk_files.len(),
            loc: 0,
            fn_count: 0,
            struct_count: 0,
            export_count,
            opaque_count,
            unsafe_modules: Vec::new(),
            import_c_modules: Vec::new(),
            max_fn_branches: 0,
            max_fn_lines: 0,
            offenders: Vec::new(),
        };

        for bf in &brk_files {
            m.module_count += 1;
            measure_sexpr_file(bf, &repo_canon, &mut m);
        }

        for rf in &rkt_files {
            if *rf == pkg.manifest_path {
                continue;
            }
            let Ok(src) = std::fs::read_to_string(rf) else {
                continue;
            };
            let lang = extract_lang_from_source(&src);
            let is_bedrock_family = match lang.as_deref() {
                Some("bedrock") | Some("bedrock/abi") | Some("actor") => true,
                Some(l) if l.starts_with("db/") => true,
                _ => false,
            };
            // Skip plain Racket test shims (e.g. `model-shims.rkt`, `sys-test.rkt`) for module metrics
            // and boundary enforcement (macro helpers like `bytes-sugar.rkt` are still measured).
            let rel_in_pkg = pkg
                .rel_path_of(rf)
                .unwrap_or_else(|| rf.display().to_string());
            if !is_bedrock_family {
                if rel_in_pkg.ends_with("-test.rkt")
                    || rel_in_pkg == "model-shims.rkt"
                    || rel_in_pkg == "sql-engine.rkt"
                {
                    continue;
                }
                m.module_count += 1;
                measure_sexpr_file(rf, &repo_canon, &mut m);
                continue;
            }
            m.module_count += 1;
            m.bedrock_modules += 1;
            measure_sexpr_file(rf, &repo_canon, &mut m);

            if let Ok(parsed) = parse_file(&rf.to_string_lossy(), &src) {
                let mut req_files = Vec::new();
                let mut has_unsafe = false;
                let mut has_import_c = false;
                for form in &parsed.forms {
                    let Some(xs) = form.as_list() else { continue };
                    match xs.first().and_then(|x| x.as_sym()) {
                        Some("require") => {
                            for spec in &xs[1..] {
                                collect_raw_requires_from_spec(
                                    spec,
                                    rf,
                                    &repo_canon,
                                    &mut req_files,
                                    &mut has_unsafe,
                                );
                            }
                        }
                        Some("import-c") => {
                            has_import_c = true;
                            if let Some(csym) = extract_raw_import_c_sym(xs) {
                                if let Err(e) = reg.check_import_c_allowed(
                                    rf,
                                    &csym,
                                    &form.loc,
                                    &repo_canon,
                                ) {
                                    violations.push(e);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if has_unsafe {
                    m.unsafe_modules.push(rel_in_pkg.clone());
                    if let Err(e) = reg.check_unsafe_allowed(rf, &repo_canon) {
                        violations.push(e);
                    }
                }
                if has_import_c {
                    m.import_c_modules.push(rel_in_pkg.clone());
                }
                for dep_file in req_files {
                    if let Err(e) = reg.check_require_access(rf, &dep_file, &repo_canon) {
                        violations.push(e);
                    }
                }
            }
        }

        m.unsafe_modules.sort();
        m.import_c_modules.sort();
        m.offenders.sort_by(|a, b| {
            b.branches
                .cmp(&a.branches)
                .then(b.lines.cmp(&a.lines))
                .then(a.file.cmp(&b.file))
                .then(a.symbol.cmp(&b.symbol))
        });
        metrics_map.insert(pname.clone(), m);
    }

    if !violations.is_empty() {
        return Err(violations.join("\n"));
    }

    let packages = reg.packages.into_iter().collect();
    Ok(WorkspaceMetadata {
        repo_root: repo_canon,
        packages,
        metrics: metrics_map,
    })
}

fn extract_raw_import_c_sym(xs: &[SExpr]) -> Option<String> {
    // Check explicit `#:c-name "sym"` first.
    for i in 1..xs.len() {
        if xs[i].as_kw() == Some("c-name") {
            if let Some(s) = xs.get(i + 1).and_then(|x| x.as_str()) {
                return Some(s.to_string());
            }
        }
    }
    if let Some(sym) = xs.get(1).and_then(|x| x.as_sym()) {
        Some(sym.to_string())
    } else if let Some(hdr) = xs.get(1).and_then(|x| x.as_list()) {
        hdr.first().and_then(|x| x.as_sym()).map(|s| s.to_string())
    } else {
        None
    }
}

fn format_effect_policy_json(pol: &EffectPolicy) -> String {
    match pol {
        EffectPolicy::None => "\"none\"".to_string(),
        EffectPolicy::Any => "\"any\"".to_string(),
        EffectPolicy::Allow(set) => {
            let items: Vec<String> = set.iter().map(|s| json_str(s)).collect();
            format!("[{}]", items.join(", "))
        }
    }
}

fn format_import_c_policy_json(pol: &ImportCPolicy) -> String {
    match pol {
        ImportCPolicy::None => "\"none\"".to_string(),
        ImportCPolicy::Any => "\"any\"".to_string(),
        ImportCPolicy::Allow(map) => {
            let items: Vec<String> = map
                .iter()
                .map(|(file, rule)| match rule {
                    ImportCFileRule::All => json_str(file),
                    ImportCFileRule::Symbols(pats) => {
                        let ps: Vec<String> = pats.iter().map(|p| json_str(p)).collect();
                        format!("{{\"file\": {}, \"symbols\": [{}]}}", json_str(file), ps.join(", "))
                    }
                })
                .collect();
            format!("[{}]", items.join(", "))
        }
    }
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn repo_rel(root: &Path, p: &Path) -> String {
    p.strip_prefix(root)
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/")
}

pub fn format_workspace_metadata_json(meta: &WorkspaceMetadata) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"schema\": 1,\n");
    out.push_str(&format!(
        "  \"workspaceRoot\": {},\n",
        json_str(&meta.repo_root.to_string_lossy())
    ));
    out.push_str("  \"packages\": [\n");
    let total = meta.packages.len();
    for (idx, (name, pkg)) in meta.packages.iter().enumerate() {
        let m = &meta.metrics[name];
        out.push_str("    {\n");
        out.push_str(&format!("      \"name\": {},\n", json_str(&pkg.name)));
        out.push_str(&format!(
            "      \"targetKind\": {},\n",
            json_str(pkg.kind.as_str())
        ));
        match &pkg.description {
            Some(d) => out.push_str(&format!("      \"description\": {},\n", json_str(d))),
            None => out.push_str("      \"description\": null,\n"),
        }
        out.push_str(&format!(
            "      \"dir\": {},\n",
            json_str(&repo_rel(&meta.repo_root, &pkg.dir))
        ));
        out.push_str(&format!(
            "      \"manifestPath\": {},\n",
            json_str(&repo_rel(&meta.repo_root, &pkg.manifest_path))
        ));
        let deps_json: Vec<String> = pkg.deps.iter().map(|d| json_str(d)).collect();
        out.push_str(&format!("      \"deps\": [{}],\n", deps_json.join(", ")));
        let excl_json: Vec<String> = pkg.cone_excludes.iter().map(|e| json_str(e)).collect();
        out.push_str(&format!(
            "      \"coneExcludes\": [{}],\n",
            excl_json.join(", ")
        ));
        match &pkg.unsafe_policy {
            UnsafePolicy::None => out.push_str("      \"unsafePolicy\": \"none\",\n"),
            UnsafePolicy::Any => out.push_str("      \"unsafePolicy\": \"any\",\n"),
            UnsafePolicy::Allow(set) => {
                let items: Vec<String> = set.iter().map(|s| json_str(s)).collect();
                out.push_str(&format!(
                    "      \"unsafePolicy\": [{}],\n",
                    items.join(", ")
                ));
            }
        }
        out.push_str(&format!(
            "      \"effectPolicy\": {},\n",
            format_effect_policy_json(&pkg.effect_policy)
        ));
        out.push_str(&format!(
            "      \"importCPolicy\": {},\n",
            format_import_c_policy_json(&pkg.import_c_policy)
        ));
        let grants_json: Vec<String> = pkg
            .grants
            .iter()
            .map(|g| {
                let eff_s = g
                    .effects
                    .as_ref()
                    .map(format_effect_policy_json)
                    .unwrap_or_else(|| "null".to_string());
                let ic_s = g
                    .import_c
                    .as_ref()
                    .map(format_import_c_policy_json)
                    .unwrap_or_else(|| "null".to_string());
                format!(
                    "{{\"via\": {}, \"effects\": {}, \"importC\": {}}}",
                    json_str(&g.via),
                    eff_s,
                    ic_s
                )
            })
            .collect();
        out.push_str(&format!("      \"grants\": [{}],\n", grants_json.join(", ")));
        let entries_json: Vec<String> = pkg
            .entries
            .iter()
            .map(|e| json_str(&e.rel_path))
            .collect();
        out.push_str(&format!(
            "      \"publicEntries\": [{}],\n",
            entries_json.join(", ")
        ));
        let roots_json: Vec<String> = pkg
            .roots
            .iter()
            .chain(pkg.abi_roots.iter())
            .map(|r| json_str(r))
            .collect();
        out.push_str(&format!("      \"roots\": [{}],\n", roots_json.join(", ")));
        let unsafe_json: Vec<String> = m.unsafe_modules.iter().map(|u| json_str(u)).collect();
        let import_c_json: Vec<String> = m.import_c_modules.iter().map(|u| json_str(u)).collect();
        out.push_str("      \"stats\": {\n");
        out.push_str(&format!("        \"modules\": {},\n", m.module_count));
        out.push_str(&format!(
            "        \"bedrockModules\": {},\n",
            m.bedrock_modules
        ));
        out.push_str(&format!("        \"abiUnits\": {},\n", m.abi_units));
        out.push_str(&format!("        \"loc\": {},\n", m.loc));
        out.push_str(&format!("        \"functions\": {},\n", m.fn_count));
        out.push_str(&format!("        \"structs\": {},\n", m.struct_count));
        out.push_str(&format!("        \"exports\": {},\n", m.export_count));
        out.push_str(&format!("        \"opaqueTypes\": {},\n", m.opaque_count));
        out.push_str(&format!(
            "        \"unsafeModules\": [{}],\n",
            unsafe_json.join(", ")
        ));
        out.push_str(&format!(
            "        \"importCModules\": [{}],\n",
            import_c_json.join(", ")
        ));
        out.push_str(&format!(
            "        \"maxFnBranches\": {},\n",
            m.max_fn_branches
        ));
        out.push_str(&format!("        \"maxFnLines\": {},\n", m.max_fn_lines));
        out.push_str("        \"offenders\": [");
        if !m.offenders.is_empty() {
            out.push('\n');
            for (oi, off) in m.offenders.iter().enumerate() {
                out.push_str(&format!(
                    "          {{\"file\": {}, \"symbol\": {}, \"line\": {}, \"lines\": {}, \"branches\": {}}}",
                    json_str(&off.file),
                    json_str(&off.symbol),
                    off.line,
                    off.lines,
                    off.branches
                ));
                if oi + 1 < m.offenders.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str("        ]\n");
        } else {
            out.push_str("]\n");
        }
        out.push_str("      }\n");
        out.push_str("    }");
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}
