//! Static per-test transitive reachability, purity classification, location-stripped verdict
//! caching, and per-file state tracking for `bedrockc test`.
//!
//! Each `define-test` in a Bedrock module is analyzed over the checked `&[ModuleArtifact]` graph:
//!   1. Compute its transitive closure of reachable declarations (functions, C exports/imports,
//!      dispatch tables and all their entries, structs and their `#:drop` functions recursively
//!      through every type appearing in reachable expressions/declarations, unions, effects,
//!      constants, globals, and actors).
//!   2. Classify purity: a test is impure (`always_run = true`) if its reachable closure uses
//!      actors, `Suspend`/`SuspendWait`, any `import-c` outside the pure deterministic allocator /
//!      arena / epoch runtime symbols, or when `--extra-c` is supplied.
//!   3. Hash compiler ID, execution configuration, test body, and sorted reachable declarations
//!      using `codec::Writer::for_hash()` (which omits all source locations so comments and line
//!      shifts never invalidate unaffected tests).
//!   4. Persist passing verdicts atomically under `<cache-dir>/test-verdicts/<2hex>/<62hex>`
//!      (never caching failures) and per-file test state under
//!      `<cache-dir>/test-verdicts/state/<24hex>.bin` for `--dry-run` and `--verbose` diagnostics.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use crate::cache::write_file_atomic;
use crate::expand::find_repo_root;
use crate::kernel::ast::*;
use crate::kernel::codec::{codec_struct, Codec, Reader, Writer};
use crate::sha256::{sha256_bytes, to_hex};

const COMPILER_ID: &str = env!("BEDROCKC_SOURCE_ID");
const VERDICT_MAGIC: &[u8; 8] = b"BRTESTV1";
const VERDICT_DOMAIN: &str = "bedrockc-test-verdict/v1";

type Hash = [u8; 32];

// ============================================================================
// Runtime purity table
// ============================================================================

/// Returns true iff `c_name` is a pure deterministic Bedrock runtime symbol (heap allocator,
/// arena allocator, or epoch reclamation). All external C imports as well as sync, fiber,
/// worker, mpsc, and actor runtime symbols return false so tests reaching them always re-run.
pub fn is_pure_runtime_symbol(c_name: &str) -> bool {
    matches!(
        c_name,
        "bedrock_alloc"
            | "bedrock_try_alloc"
            | "bedrock_alloc_uninit"
            | "bedrock_realloc"
            | "bedrock_free"
            | "bedrock_arena_create"
            | "bedrock_arena_alloc"
            | "bedrock_arena_alloc_uninit"
            | "bedrock_arena_destroy"
            | "bedrock_epoch_enter"
            | "bedrock_epoch_exit"
            | "bedrock_epoch_retire"
            | "bedrock_epoch_stats"
            | "bedrock_epoch_reclaim"
            | "bedrock_dst_state"
            | "bedrock_dst_maximize"
            | "bedrock_dst_minimize"
            | "bedrock_dst_assert"
            | "bedrock_dst_expect"
            | "bedrock_dst_event"
            | "bedrock_dst_swarm_mask"
    )
}

// ============================================================================
// Configuration & analysis output types
// ============================================================================

#[derive(Clone, Debug)]
pub struct TestVerdictConfig {
    pub test_mode: String,
    pub target_triple: String,
    pub pointer_size: usize,
    pub static_cpu_features: Option<u64>,
    pub checked: bool,
    pub unknown_mode: String,
    pub sanitize: Option<String>,
    pub ub_attrs: bool,
    pub debug: bool,
    pub frame_pointers: bool,
    pub opt_level: Option<String>,
    pub clang_ver: Option<String>,
    pub step_limit: Option<usize>,
    pub has_extra_c: bool,
    pub max_specializations: Option<usize>,
    pub unlimited_specializations: bool,
    pub prop_seed: Option<u64>,
    pub prop_seeds: u64,
    pub prop_uncached: bool,
}

impl TestVerdictConfig {
    pub fn hash(&self) -> Hash {
        let mut w = Writer::for_hash();
        w.str(VERDICT_DOMAIN);
        w.str(COMPILER_ID);
        w.str(&self.test_mode);
        w.str(&self.target_triple);
        self.pointer_size.put(&mut w);
        self.static_cpu_features.put(&mut w);
        self.checked.put(&mut w);
        w.str(&self.unknown_mode);
        self.sanitize.put(&mut w);
        self.ub_attrs.put(&mut w);
        self.debug.put(&mut w);
        self.frame_pointers.put(&mut w);
        self.max_specializations.put(&mut w);
        self.unlimited_specializations.put(&mut w);
        if self.test_mode == "native" || self.test_mode == "both" {
            self.opt_level.put(&mut w);
            self.clang_ver.put(&mut w);
        }
        if self.test_mode == "interp" || self.test_mode == "both" {
            self.step_limit.put(&mut w);
        }
        sha256_bytes(&w.out)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestPurity {
    pub always_run: bool,
    pub reason: Option<String>,
}

impl TestPurity {
    pub fn pure() -> Self {
        Self {
            always_run: false,
            reason: None,
        }
    }

    pub fn impure(reason: impl Into<String>) -> Self {
        Self {
            always_run: true,
            reason: Some(reason.into()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DeclKind {
    Struct,
    Union,
    Effect,
    Const,
    Global,
    DispatchTable,
    Fn,
    ExportC,
    ImportC,
    Actor,
}

impl DeclKind {
    fn tag(self) -> &'static str {
        match self {
            DeclKind::Struct => "struct",
            DeclKind::Union => "union",
            DeclKind::Effect => "effect",
            DeclKind::Const => "const",
            DeclKind::Global => "global",
            DeclKind::DispatchTable => "dispatch-table",
            DeclKind::Fn => "fn",
            DeclKind::ExportC => "export-c",
            DeclKind::ImportC => "import-c",
            DeclKind::Actor => "actor",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeclId {
    pub kind: DeclKind,
    pub kref: KRef,
}

#[derive(Clone, Debug)]
pub struct TestAnalysis {
    pub purity: TestPurity,
    pub verdict_key: Hash,
    pub body_hash: Hash,
    pub config_hash: Hash,
    #[allow(dead_code)]
    pub reachable: BTreeSet<DeclId>,
    /// Canonical decl key -> (human-readable label, location-stripped content hash).
    pub decl_hashes: HashMap<String, (String, Hash)>,
}

// ============================================================================
// Whole-program declaration index
// ============================================================================

pub struct ProgramIndex<'a> {
    structs: HashMap<KRef, (&'a str, &'a DStruct)>,
    struct_by_name: HashMap<String, KRef>,
    unions: HashMap<KRef, (&'a str, &'a DUnion)>,
    union_by_name: HashMap<String, KRef>,
    effects: HashMap<KRef, (&'a str, &'a DEffect)>,
    effect_by_name: HashMap<String, KRef>,
    consts: HashMap<KRef, (&'a str, &'a DConst)>,
    const_by_name: HashMap<String, KRef>,
    globals: HashMap<KRef, (&'a str, &'a DGlobal)>,
    global_by_name: HashMap<String, KRef>,
    dispatch_tables: HashMap<KRef, (&'a str, &'a DDispatchTable)>,
    dispatch_table_by_name: HashMap<String, KRef>,
    fns: HashMap<KRef, (&'a str, &'a DFn)>,
    fn_by_name: HashMap<String, KRef>,
    exports_c: HashMap<KRef, (&'a str, &'a DExportC)>,
    export_c_by_name: HashMap<String, KRef>,
    imports_c: HashMap<KRef, (&'a str, &'a DImportC)>,
    import_c_by_name: HashMap<String, KRef>,
    actors: HashMap<KRef, (&'a str, &'a DActor)>,
    actor_by_name: HashMap<String, KRef>,
    /// Trapped obligations per `(mod_path, fn_name)`, present only under `--unknown=trap`.
    trapped_by_fn: HashMap<(&'a str, &'a str), Vec<&'a Obligation>>,
}

impl<'a> ProgramIndex<'a> {
    pub fn new(arts: &'a [ModuleArtifact]) -> Self {
        let mut idx = Self {
            structs: HashMap::new(),
            struct_by_name: HashMap::new(),
            unions: HashMap::new(),
            union_by_name: HashMap::new(),
            effects: HashMap::new(),
            effect_by_name: HashMap::new(),
            consts: HashMap::new(),
            const_by_name: HashMap::new(),
            globals: HashMap::new(),
            global_by_name: HashMap::new(),
            dispatch_tables: HashMap::new(),
            dispatch_table_by_name: HashMap::new(),
            fns: HashMap::new(),
            fn_by_name: HashMap::new(),
            exports_c: HashMap::new(),
            export_c_by_name: HashMap::new(),
            imports_c: HashMap::new(),
            import_c_by_name: HashMap::new(),
            actors: HashMap::new(),
            actor_by_name: HashMap::new(),
            trapped_by_fn: HashMap::new(),
        };

        for art in arts {
            let mp = art.mod_path.as_str();
            for d in &art.structs {
                let k = KRef::qualified(mp, &d.name);
                idx.structs.insert(k, (mp, d));
                idx.struct_by_name.insert(d.name.clone(), k);
            }
            for d in &art.unions {
                let k = KRef::qualified(mp, &d.name);
                idx.unions.insert(k, (mp, d));
                idx.union_by_name.insert(d.name.clone(), k);
            }
            for d in &art.effects {
                let k = KRef::qualified(mp, &d.name);
                idx.effects.insert(k, (mp, d));
                idx.effect_by_name.insert(d.name.clone(), k);
            }
            for d in &art.consts {
                let k = KRef::qualified(mp, &d.name);
                idx.consts.insert(k, (mp, d));
                idx.const_by_name.insert(d.name.clone(), k);
            }
            for d in &art.globals {
                let k = KRef::qualified(mp, &d.name);
                idx.globals.insert(k, (mp, d));
                idx.global_by_name.insert(d.name.clone(), k);
            }
            for d in &art.dispatch_tables {
                let k = KRef::qualified(mp, &d.name);
                idx.dispatch_tables.insert(k, (mp, d));
                idx.dispatch_table_by_name.insert(d.name.clone(), k);
            }
            for d in &art.fns {
                let k = KRef::qualified(mp, &d.name);
                idx.fns.insert(k, (mp, d));
                idx.fn_by_name.insert(d.name.clone(), k);
            }
            for d in &art.exports_c {
                let k = KRef::qualified(mp, &d.name);
                idx.exports_c.insert(k, (mp, d));
                idx.export_c_by_name.insert(d.name.clone(), k);
            }
            for d in &art.imports_c {
                let k = KRef::qualified(mp, &d.name);
                idx.imports_c.insert(k, (mp, d));
                idx.import_c_by_name.insert(d.name.clone(), k);
            }
            for d in &art.actors {
                let k = KRef::qualified(mp, &d.name);
                idx.actors.insert(k, (mp, d));
                idx.actor_by_name.insert(d.name.clone(), k);
            }
            for obl in &art.checked_obls {
                if obl.outcome == ObligationOutcome::Trapped {
                    idx.trapped_by_fn
                        .entry((mp, obl.fn_name.as_str()))
                        .or_default()
                        .push(obl);
                }
            }
        }

        idx
    }

    fn resolve<V>(
        r: &KRef,
        cur_mod: &str,
        by_ref: &HashMap<KRef, V>,
        by_name: &HashMap<String, KRef>,
    ) -> Option<KRef> {
        if r.mod_path.is_some() {
            if by_ref.contains_key(r) {
                return Some(*r);
            }
            return by_name.get(r.name.as_str()).copied();
        }
        let local_q = KRef::qualified(cur_mod, r.name);
        if by_ref.contains_key(&local_q) {
            return Some(local_q);
        }
        by_name.get(r.name.as_str()).copied()
    }

    fn resolve_callable(&self, r: &KRef, cur_mod: &str) -> Option<DeclId> {
        // Check exact qualified or current-module match across fns, exports_c, imports_c first.
        let exact = if r.mod_path.is_some() {
            *r
        } else {
            KRef::qualified(cur_mod, r.name)
        };
        if self.fns.contains_key(&exact) {
            return Some(DeclId {
                kind: DeclKind::Fn,
                kref: exact,
            });
        }
        if self.exports_c.contains_key(&exact) {
            return Some(DeclId {
                kind: DeclKind::ExportC,
                kref: exact,
            });
        }
        if self.imports_c.contains_key(&exact) {
            return Some(DeclId {
                kind: DeclKind::ImportC,
                kref: exact,
            });
        }
        // Fallback by unqualified name (matching specialize.rs).
        if let Some(&k) = self.fn_by_name.get(r.name.as_str()) {
            return Some(DeclId {
                kind: DeclKind::Fn,
                kref: k,
            });
        }
        if let Some(&k) = self.export_c_by_name.get(r.name.as_str()) {
            return Some(DeclId {
                kind: DeclKind::ExportC,
                kref: k,
            });
        }
        if let Some(&k) = self.import_c_by_name.get(r.name.as_str()) {
            return Some(DeclId {
                kind: DeclKind::ImportC,
                kref: k,
            });
        }
        None
    }

    fn hash_decl(&self, id: DeclId) -> Hash {
        let mut w = Writer::for_hash();
        (id.kind as u8).put(&mut w);
        id.kref.put(&mut w);
        self.write_decl(id, &mut w);
        sha256_bytes(&w.out)
    }

    fn write_decl(&self, id: DeclId, w: &mut Writer) {
        match id.kind {
            DeclKind::Struct => {
                if let Some((_, d)) = self.structs.get(&id.kref) {
                    d.put(w);
                }
            }
            DeclKind::Union => {
                if let Some((_, d)) = self.unions.get(&id.kref) {
                    d.put(w);
                }
            }
            DeclKind::Effect => {
                if let Some((_, d)) = self.effects.get(&id.kref) {
                    d.put(w);
                }
            }
            DeclKind::Const => {
                if let Some((_, d)) = self.consts.get(&id.kref) {
                    d.put(w);
                }
            }
            DeclKind::Global => {
                if let Some((_, d)) = self.globals.get(&id.kref) {
                    d.put(w);
                }
            }
            DeclKind::DispatchTable => {
                if let Some((_, d)) = self.dispatch_tables.get(&id.kref) {
                    d.put(w);
                }
            }
            DeclKind::Fn => {
                if let Some((_, d)) = self.fns.get(&id.kref) {
                    d.put(w);
                }
            }
            DeclKind::ExportC => {
                if let Some((_, d)) = self.exports_c.get(&id.kref) {
                    d.put(w);
                }
            }
            DeclKind::ImportC => {
                if let Some((_, d)) = self.imports_c.get(&id.kref) {
                    d.put(w);
                }
            }
            DeclKind::Actor => {
                if let Some((_, d)) = self.actors.get(&id.kref) {
                    d.put(w);
                }
            }
        }
    }
}

// ============================================================================
// Static transitive reachability & purity analysis
// ============================================================================

struct ReachWalker<'a> {
    idx: &'a ProgramIndex<'a>,
    reachable: BTreeSet<DeclId>,
    worklist: Vec<DeclId>,
    deterministic_test: bool,
    impure_reason: Option<String>,
}

impl<'a> ReachWalker<'a> {
    fn new(idx: &'a ProgramIndex<'a>, has_extra_c: bool, deterministic_test: bool) -> Self {
        Self {
            idx,
            reachable: BTreeSet::new(),
            worklist: Vec::new(),
            deterministic_test,
            impure_reason: if has_extra_c {
                Some("uses --extra-c".to_string())
            } else {
                None
            },
        }
    }

    fn mark_impure(&mut self, reason: impl Into<String>) {
        if self.impure_reason.is_none() {
            self.impure_reason = Some(reason.into());
        }
    }

    fn enqueue(&mut self, id: DeclId) {
        if self.reachable.insert(id) {
            self.worklist.push(id);
        }
    }

    fn enqueue_struct(&mut self, r: &KRef, cur_mod: &str) {
        if let Some(k) = ProgramIndex::resolve(r, cur_mod, &self.idx.structs, &self.idx.struct_by_name) {
            self.enqueue(DeclId {
                kind: DeclKind::Struct,
                kref: k,
            });
        }
    }

    fn enqueue_union(&mut self, r: &KRef, cur_mod: &str) {
        if let Some(k) = ProgramIndex::resolve(r, cur_mod, &self.idx.unions, &self.idx.union_by_name) {
            self.enqueue(DeclId {
                kind: DeclKind::Union,
                kref: k,
            });
        }
    }

    fn enqueue_effect(&mut self, r: &KRef, cur_mod: &str) {
        if r.is_suspend() {
            if !self.deterministic_test {
                self.mark_impure(format!("uses {}", r.name));
            }
            return;
        }
        if let Some(k) = ProgramIndex::resolve(r, cur_mod, &self.idx.effects, &self.idx.effect_by_name) {
            self.enqueue(DeclId {
                kind: DeclKind::Effect,
                kref: k,
            });
        }
    }

    fn enqueue_const(&mut self, r: &KRef, cur_mod: &str) {
        if let Some(k) = ProgramIndex::resolve(r, cur_mod, &self.idx.consts, &self.idx.const_by_name) {
            self.enqueue(DeclId {
                kind: DeclKind::Const,
                kref: k,
            });
        }
    }

    fn enqueue_global(&mut self, r: &KRef, cur_mod: &str) {
        if let Some(k) = ProgramIndex::resolve(r, cur_mod, &self.idx.globals, &self.idx.global_by_name) {
            self.enqueue(DeclId {
                kind: DeclKind::Global,
                kref: k,
            });
        }
    }

    fn enqueue_dispatch_table(&mut self, r: &KRef, cur_mod: &str) {
        if let Some(k) = ProgramIndex::resolve(
            r,
            cur_mod,
            &self.idx.dispatch_tables,
            &self.idx.dispatch_table_by_name,
        ) {
            self.enqueue(DeclId {
                kind: DeclKind::DispatchTable,
                kref: k,
            });
        }
    }

    fn enqueue_actor(&mut self, r: &KRef, cur_mod: &str) {
        self.mark_impure(format!("uses actor `{}`", r.name));
        if let Some(k) = ProgramIndex::resolve(r, cur_mod, &self.idx.actors, &self.idx.actor_by_name) {
            self.enqueue(DeclId {
                kind: DeclKind::Actor,
                kref: k,
            });
        }
    }

    fn enqueue_callable(&mut self, r: &KRef, cur_mod: &str) {
        if let Some(id) = self.idx.resolve_callable(r, cur_mod) {
            self.enqueue(id);
        }
    }

    fn enqueue_var_ref(&mut self, r: &KRef, cur_mod: &str) {
        let exact = if r.mod_path.is_some() {
            *r
        } else {
            KRef::qualified(cur_mod, r.name)
        };
        if self.idx.consts.contains_key(&exact) {
            self.enqueue(DeclId {
                kind: DeclKind::Const,
                kref: exact,
            });
            return;
        }
        if self.idx.globals.contains_key(&exact) {
            self.enqueue(DeclId {
                kind: DeclKind::Global,
                kref: exact,
            });
            return;
        }
        if let Some(id) = self.idx.resolve_callable(r, cur_mod) {
            self.enqueue(id);
            return;
        }
        if let Some(&k) = self.idx.const_by_name.get(r.name.as_str()) {
            self.enqueue(DeclId {
                kind: DeclKind::Const,
                kref: k,
            });
            return;
        }
        if let Some(&k) = self.idx.global_by_name.get(r.name.as_str()) {
            self.enqueue(DeclId {
                kind: DeclKind::Global,
                kref: k,
            });
        }
    }

    fn visit_type(&mut self, ty: &Type, cur_mod: &str) {
        match ty {
            Type::Int(_, _)
            | Type::Bool
            | Type::F64
            | Type::Unit
            | Type::Never
            | Type::Var(_)
            | Type::Arena(_)
            | Type::AtomicU64 => {}
            Type::Array(e, _)
            | Type::Simd(e, _)
            | Type::Ptr(e)
            | Type::Box(e)
            | Type::Shared(e)
            | Type::In(_, e)
            | Type::AtomicPtr(e)
            | Type::MaybeUninit(e)
            | Type::Ref(e)
            | Type::Mut(e) => self.visit_type(e, cur_mod),
            Type::Slice(e, len) => {
                self.visit_type(e, cur_mod);
                self.visit_ix(len, cur_mod);
            }
            Type::Struct(r, args) => {
                self.enqueue_struct(r, cur_mod);
                for a in args {
                    self.visit_type(a, cur_mod);
                }
            }
            Type::Union(r, args) => {
                self.enqueue_union(r, cur_mod);
                for a in args {
                    self.visit_type(a, cur_mod);
                }
            }
            Type::Actor(r) => self.enqueue_actor(r, cur_mod),
            Type::Fn(params, ret, _) => {
                for p in params {
                    self.visit_type(&p.ty, cur_mod);
                }
                self.visit_type(ret, cur_mod);
            }
            Type::CFn(params, ret) => {
                for p in params {
                    self.visit_type(p, cur_mod);
                }
                self.visit_type(ret, cur_mod);
            }
        }
    }

    fn visit_ix(&mut self, ix: &Ix, cur_mod: &str) {
        match ix {
            Ix::Lit(_, _) | Ix::Var(_, _, _) | Ix::Field(_) => {}
            Ix::BinOp(_, l, r, _) => {
                self.visit_ix(l, cur_mod);
                self.visit_ix(r, cur_mod);
            }
            Ix::UnOp(_, a, _) | Ix::Cast(_, a, _, _) => self.visit_ix(a, cur_mod),
            Ix::SizeOf(ty) => self.visit_type(ty, cur_mod),
        }
    }

    fn visit_ip(&mut self, ip: &Ip, cur_mod: &str) {
        match ip {
            Ip::Bool(_) => {}
            Ip::Cmp(_, l, r, _) | Ip::NoOvf(_, l, r, _, _) => {
                self.visit_ix(l, cur_mod);
                self.visit_ix(r, cur_mod);
            }
            Ip::And(ps) | Ip::Or(ps) => {
                for p in ps {
                    self.visit_ip(p, cur_mod);
                }
            }
            Ip::Not(p) => self.visit_ip(p, cur_mod),
        }
    }

    fn visit_drop(&mut self, d: &KDrop, cur_mod: &str) {
        self.visit_type(&d.ty, cur_mod);
    }

    fn visit_view(&mut self, v: &ViewExpr, cur_mod: &str) {
        match v {
            ViewExpr::Field(e, _)
            | ViewExpr::ArraySlice(e)
            | ViewExpr::BoxDeref(e)
            | ViewExpr::SharedDeref(e)
            | ViewExpr::InDeref(e)
            | ViewExpr::MaybeUninitDeref(e)
            | ViewExpr::Alias(e) => self.visit_expr(e, cur_mod),
            ViewExpr::SliceAt(e, i) | ViewExpr::SplitAt(e, i) => {
                self.visit_expr(e, cur_mod);
                self.visit_expr(i, cur_mod);
            }
            ViewExpr::SubSlice(e, i, l) => {
                self.visit_expr(e, cur_mod);
                self.visit_expr(i, cur_mod);
                self.visit_expr(l, cur_mod);
            }
            ViewExpr::StaticRef(g) => self.enqueue_global(g, cur_mod),
            ViewExpr::SliceLit(_) => {}
        }
    }

    fn visit_expr(&mut self, e: &Expr, cur_mod: &str) {
        if let Some(ref ty) = e.ty {
            self.visit_type(ty, cur_mod);
        }
        match &e.kind {
            ExprKind::Var { top_ref, .. } => {
                if let Some(r) = top_ref {
                    self.enqueue_var_ref(r, cur_mod);
                }
            }
            ExprKind::Int(_) | ExprKind::Float(_) | ExprKind::Bool(_) | ExprKind::Unit => {}
            ExprKind::Let {
                bindings,
                kind: _,
                body,
                drops,
            } => {
                for b in bindings {
                    if let Some(ref t) = b.ty_ann {
                        self.visit_type(t, cur_mod);
                    }
                    self.visit_expr(&b.init, cur_mod);
                }
                self.visit_expr(body, cur_mod);
                for d in drops {
                    self.visit_drop(d, cur_mod);
                }
            }
            ExprKind::If {
                cond,
                then_br,
                else_br,
            } => {
                self.visit_expr(cond, cur_mod);
                self.visit_expr(then_br, cur_mod);
                self.visit_expr(else_br, cur_mod);
            }
            ExprKind::Begin(es) | ExprKind::ArrayMake(es) => {
                for x in es {
                    self.visit_expr(x, cur_mod);
                }
            }
            ExprKind::Return(inner)
            | ExprKind::Field { target: inner, .. }
            | ExprKind::ArrayRepeat { val: inner, .. }
            | ExprKind::Break { expr: inner, .. }
            | ExprKind::Unsafe(inner)
            | ExprKind::WithArena { body: inner, .. }
            | ExprKind::WithEpoch(inner) => self.visit_expr(inner, cur_mod),
            ExprKind::Call {
                callee,
                type_args,
                ghost_args,
                args,
            } => {
                if let Callee::TopLevel(r) = callee {
                    self.enqueue_callable(r, cur_mod);
                }
                for t in type_args {
                    self.visit_type(t, cur_mod);
                }
                for g in ghost_args {
                    self.visit_ix(g, cur_mod);
                }
                for a in args {
                    self.visit_expr(a, cur_mod);
                }
            }
            ExprKind::TailCall {
                callee,
                type_args,
                args,
            } => {
                self.enqueue_callable(callee, cur_mod);
                for t in type_args {
                    self.visit_type(t, cur_mod);
                }
                for a in args {
                    self.visit_expr(a, cur_mod);
                }
            }
            ExprKind::Dispatch {
                table,
                index,
                args,
                tail: _,
            } => {
                self.enqueue_dispatch_table(table, cur_mod);
                self.visit_expr(index, cur_mod);
                for a in args {
                    self.visit_expr(a, cur_mod);
                }
            }
            ExprKind::CfnRef { callee } => {
                self.enqueue_callable(callee, cur_mod);
            }
            ExprKind::Prim {
                op: _,
                type_arg,
                order: _,
                args,
            } => {
                if let Some(t) = type_arg {
                    self.visit_type(t, cur_mod);
                }
                for a in args {
                    self.visit_expr(a, cur_mod);
                }
            }
            ExprKind::Lambda {
                params,
                body,
                captures,
            } => {
                for p in params {
                    self.visit_type(&p.ty, cur_mod);
                }
                for c in captures {
                    self.visit_type(&c.ty, cur_mod);
                }
                self.visit_expr(body, cur_mod);
            }
            ExprKind::StructMake {
                struct_ref,
                type_args,
                field_exprs,
                union_field: _,
            } => {
                self.enqueue_struct(struct_ref, cur_mod);
                for t in type_args {
                    self.visit_type(t, cur_mod);
                }
                for f in field_exprs {
                    self.visit_expr(f, cur_mod);
                }
            }
            ExprKind::StructMakeNamed {
                struct_ref,
                type_args,
                named_fields,
                zero_rest: _,
            } => {
                self.enqueue_struct(struct_ref, cur_mod);
                for t in type_args {
                    self.visit_type(t, cur_mod);
                }
                for (_, f) in named_fields {
                    self.visit_expr(f, cur_mod);
                }
            }
            ExprKind::RichMatch { target, arms, .. } => {
                self.visit_expr(target, cur_mod);
                for arm in arms {
                    let mut krs = Vec::new();
                    arm.pat.collect_krefs(&mut krs);
                    for kr in krs {
                        self.enqueue_union(&kr, cur_mod);
                        self.enqueue_struct(&kr, cur_mod);
                        self.enqueue_const(&kr, cur_mod);
                    }
                    if let Some(ref g) = arm.guard {
                        self.visit_expr(g, cur_mod);
                    }
                    self.visit_expr(&arm.body, cur_mod);
                }
            }
            ExprKind::LetElse { target, pat, body, else_br, .. } => {
                let mut krs = Vec::new();
                pat.collect_krefs(&mut krs);
                for kr in krs {
                    self.enqueue_union(&kr, cur_mod);
                    self.enqueue_struct(&kr, cur_mod);
                    self.enqueue_const(&kr, cur_mod);
                }
                self.visit_expr(target, cur_mod);
                self.visit_expr(body, cur_mod);
                self.visit_expr(else_br, cur_mod);
            }
            ExprKind::Try(inner) => self.visit_expr(inner, cur_mod),
            ExprKind::TryOr { expr, eff_ref } => {
                self.enqueue_effect(eff_ref, cur_mod);
                self.visit_expr(expr, cur_mod);
            }
            ExprKind::SetField {
                target,
                field_name: _,
                val,
                return_old: _,
            } => {
                self.visit_expr(target, cur_mod);
                self.visit_expr(val, cur_mod);
            }
            ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
                self.visit_expr(target, cur_mod);
                self.visit_expr(index, cur_mod);
            }
            ExprKind::ArraySet { target, index, val }
            | ExprKind::SliceSet { target, index, val } => {
                self.visit_expr(target, cur_mod);
                self.visit_expr(index, cur_mod);
                self.visit_expr(val, cur_mod);
            }
            ExprKind::UnionMake {
                union_ref,
                type_args,
                tag: _,
                field_exprs,
            } => {
                self.enqueue_union(union_ref, cur_mod);
                for t in type_args {
                    self.visit_type(t, cur_mod);
                }
                for f in field_exprs {
                    self.visit_expr(f, cur_mod);
                }
            }
            ExprKind::Match {
                target,
                target_mode: _,
                arms,
            } => {
                self.visit_expr(target, cur_mod);
                for arm in arms {
                    for t in &arm.var_types {
                        self.visit_type(t, cur_mod);
                    }
                    self.visit_expr(&arm.body, cur_mod);
                    for d in &arm.drops {
                        self.visit_drop(d, cur_mod);
                    }
                }
            }
            ExprKind::Switch {
                target,
                arms,
                default,
            } => {
                self.visit_expr(target, cur_mod);
                for arm in arms {
                    for k in &arm.keys {
                        if let SwitchKey::Const(r) = k {
                            self.enqueue_const(r, cur_mod);
                        }
                    }
                    self.visit_expr(&arm.body, cur_mod);
                }
                self.visit_expr(default, cur_mod);
            }
            ExprKind::LetView {
                is_mut: _,
                names: _,
                view,
                body,
            } => {
                self.visit_view(view, cur_mod);
                self.visit_expr(body, cur_mod);
            }
            ExprKind::LetViewCall {
                callee,
                type_args,
                args,
                names: _,
                var_modes: _,
                var_types,
                body,
                drops,
            } => {
                self.enqueue_callable(callee, cur_mod);
                for t in type_args {
                    self.visit_type(t, cur_mod);
                }
                for a in args {
                    self.visit_expr(a, cur_mod);
                }
                for t in var_types {
                    self.visit_type(t, cur_mod);
                }
                self.visit_expr(body, cur_mod);
                for d in drops {
                    self.visit_drop(d, cur_mod);
                }
            }
            ExprKind::ViewJoin {
                label: _,
                view_body,
                names: _,
                var_modes: _,
                var_types,
                cont_body,
            } => {
                self.visit_expr(view_body, cur_mod);
                for t in var_types {
                    self.visit_type(t, cur_mod);
                }
                self.visit_expr(cont_body, cur_mod);
            }
            ExprKind::ViewYield {
                label: _,
                args,
                arg_modes: _,
            }
            | ExprKind::Recur { label: _, args } => {
                for a in args {
                    self.visit_expr(a, cur_mod);
                }
            }
            ExprKind::ForIndex {
                var: _,
                bound,
                body,
            } => {
                self.visit_expr(bound, cur_mod);
                self.visit_expr(body, cur_mod);
            }
            ExprKind::Loop {
                label: _,
                bindings,
                invariant,
                decreases,
                body,
            } => {
                for b in bindings {
                    if let Some(ref t) = b.ty_ann {
                        self.visit_type(t, cur_mod);
                    }
                    self.visit_expr(&b.init, cur_mod);
                }
                if let Some(inv) = invariant {
                    self.visit_ip(inv, cur_mod);
                }
                if let Some(dec) = decreases {
                    self.visit_ix(dec, cur_mod);
                }
                self.visit_expr(body, cur_mod);
            }
            ExprKind::Perform { eff_ref, args } => {
                self.enqueue_effect(eff_ref, cur_mod);
                for a in args {
                    self.visit_expr(a, cur_mod);
                }
            }
            ExprKind::Handle { body, clauses } => {
                self.visit_expr(body, cur_mod);
                for cl in clauses {
                    self.enqueue_effect(&cl.eff_ref, cur_mod);
                    for c in &cl.captures {
                        self.visit_type(&c.ty, cur_mod);
                    }
                    self.visit_expr(&cl.body, cur_mod);
                }
            }
            ExprKind::Defer { cleanup, body } => {
                self.visit_expr(cleanup, cur_mod);
                self.visit_expr(body, cur_mod);
            }
            ExprKind::Assert(ip) => self.visit_ip(ip, cur_mod),
            ExprKind::ActorSpawn { actor_ref, inits } => {
                self.enqueue_actor(actor_ref, cur_mod);
                for init in inits {
                    self.visit_expr(init, cur_mod);
                }
            }
            ExprKind::ActorSend { actor, msg: _, args }
            | ExprKind::ActorAsk { actor, msg: _, args } => {
                self.mark_impure("uses actor messaging");
                self.visit_expr(actor, cur_mod);
                for a in args {
                    self.visit_expr(a, cur_mod);
                }
            }
            ExprKind::ActorAskOr { actor, msg: _, args, timeout, fallback } => {
                self.mark_impure("uses actor messaging");
                self.visit_expr(actor, cur_mod);
                if let Some(t) = timeout {
                    self.visit_expr(t, cur_mod);
                }
                self.visit_expr(fallback, cur_mod);
                for a in args {
                    self.visit_expr(a, cur_mod);
                }
            }
            ExprKind::SizeOf(ty) => self.visit_type(ty, cur_mod),
            ExprKind::StaticRef { global_ref } | ExprKind::TlsGet { global_ref } => {
                self.enqueue_global(global_ref, cur_mod);
            }
            ExprKind::TlsSet { global_ref, val } => {
                self.enqueue_global(global_ref, cur_mod);
                self.visit_expr(val, cur_mod);
            }
            ExprKind::DestructStruct {
                struct_ref,
                type_args,
                field_types,
                target,
                body,
                ..
            } => {
                self.enqueue_struct(struct_ref, cur_mod);
                for ta in type_args {
                    self.visit_type(ta, cur_mod);
                }
                for ft in field_types {
                    self.visit_type(ft, cur_mod);
                }
                self.visit_expr(target, cur_mod);
                self.visit_expr(body, cur_mod);
            }
        }
    }

    fn drain_worklist(&mut self) {
        while let Some(id) = self.worklist.pop() {
            match id.kind {
                DeclKind::Struct => {
                    if let Some(&(mp, s)) = self.idx.structs.get(&id.kref) {
                        if let Some(ref drop_fn) = s.drop_fn {
                            self.enqueue_callable(drop_fn, mp);
                        }
                        for f in &s.fields {
                            self.visit_type(&f.ty, mp);
                        }
                        if let Some(ref inv) = s.invariant {
                            self.visit_ip(inv, mp);
                        }
                    }
                }
                DeclKind::Union => {
                    if let Some(&(mp, u)) = self.idx.unions.get(&id.kref) {
                        for v in &u.variants {
                            for f in &v.fields {
                                self.visit_type(&f.ty, mp);
                            }
                        }
                    }
                }
                DeclKind::Effect => {
                    if let Some(&(mp, e)) = self.idx.effects.get(&id.kref) {
                        for p in &e.params {
                            self.visit_type(&p.ty, mp);
                        }
                        self.visit_type(&e.ret_ty, mp);
                        for req in &e.requires {
                            self.visit_ip(req, mp);
                        }
                    }
                }
                DeclKind::Const => {
                    if let Some(&(mp, c)) = self.idx.consts.get(&id.kref) {
                        self.visit_type(&c.ty, mp);
                        self.visit_expr(&c.init, mp);
                    }
                }
                DeclKind::Global => {
                    if let Some(&(mp, g)) = self.idx.globals.get(&id.kref) {
                        self.visit_type(&g.ty, mp);
                        if let Some(ref init) = g.init {
                            self.visit_expr(init, mp);
                        }
                    }
                }
                DeclKind::DispatchTable => {
                    if let Some(&(mp, dt)) = self.idx.dispatch_tables.get(&id.kref) {
                        for entry in &dt.entries {
                            self.enqueue_callable(entry, mp);
                        }
                        for p in &dt.params {
                            self.visit_type(&p.ty, mp);
                        }
                        self.visit_type(&dt.ret_ty, mp);
                        for r in &dt.requires {
                            self.visit_ip(r, mp);
                        }
                        for e in &dt.ensures {
                            self.visit_ip(e, mp);
                        }
                        for eff in &dt.effects {
                            self.enqueue_effect(eff, mp);
                        }
                    }
                }
                DeclKind::Fn => {
                    if let Some(&(mp, f)) = self.idx.fns.get(&id.kref) {
                        for g in &f.ghosts {
                            self.visit_type(&g.ty, mp);
                        }
                        for p in &f.params {
                            self.visit_type(&p.ty, mp);
                        }
                        self.visit_type(&f.ret_ty, mp);
                        for r in &f.requires {
                            self.visit_ip(r, mp);
                        }
                        for e in &f.ensures {
                            self.visit_ip(e, mp);
                        }
                        for eff in &f.effects {
                            self.enqueue_effect(eff, mp);
                        }
                        self.visit_expr(&f.body, mp);
                    }
                }
                DeclKind::ExportC => {
                    if let Some(&(mp, ex)) = self.idx.exports_c.get(&id.kref) {
                        for p in &ex.params {
                            self.visit_type(&p.ty, mp);
                        }
                        self.visit_type(&ex.ret_ty, mp);
                        self.visit_expr(&ex.body, mp);
                    }
                }
                DeclKind::ImportC => {
                    if let Some(&(mp, im)) = self.idx.imports_c.get(&id.kref) {
                        let allowed = is_pure_runtime_symbol(&im.c_name)
                            || (self.deterministic_test
                                && (im.attrs.pure
                                    || crate::kernel::effects::is_deterministic_runtime_symbol(
                                        &im.c_name,
                                    )));
                        if !allowed {
                            self.mark_impure(format!("calls C import `{}`", im.c_name));
                        }
                        for p in &im.params {
                            self.visit_type(&p.ty, mp);
                        }
                        self.visit_type(&im.ret_ty, mp);
                        for eff in &im.effects {
                            self.enqueue_effect(eff, mp);
                        }
                    }
                }
                DeclKind::Actor => {
                    if let Some(&(mp, a)) = self.idx.actors.get(&id.kref) {
                        self.mark_impure(format!("uses actor `{}`", a.name));
                        for f in &a.fields {
                            self.visit_type(&f.ty, mp);
                        }
                        for h in &a.handlers {
                            for p in &h.params {
                                self.visit_type(&p.ty, mp);
                            }
                            self.visit_type(&h.ret_ty, mp);
                            for eff in &h.effects {
                                self.enqueue_effect(eff, mp);
                            }
                            self.visit_expr(&h.body, mp);
                        }
                    }
                }
            }
        }
    }
}

fn short_mod_display(mod_path: &str, entry_mod_path: &str, repo_root: &Path) -> Option<String> {
    if mod_path == entry_mod_path {
        return None;
    }
    let p = Path::new(mod_path);
    if let Ok(rel) = p.strip_prefix(repo_root) {
        return Some(rel.to_string_lossy().to_string());
    }
    p.file_name()
        .map(|f| f.to_string_lossy().to_string())
        .or_else(|| Some(mod_path.to_string()))
}

fn decl_key_and_label(id: DeclId, entry_mod_path: &str, repo_root: &Path) -> (String, String) {
    let mp = id.kref.mod_path.as_deref().unwrap_or(entry_mod_path);
    let canonical = format!("{}:{}:{}", id.kind.tag(), mp, id.kref.name);
    let label = match short_mod_display(mp, entry_mod_path, repo_root) {
        Some(rel) => format!("{} {} ({})", id.kind.tag(), id.kref.name, rel),
        None => format!("{} {}", id.kind.tag(), id.kref.name),
    };
    (canonical, label)
}

fn write_trapped_obl_for_hash(w: &mut Writer, mod_path: &str, o: &Obligation) {
    w.str(mod_path);
    w.str(&o.fn_name);
    o.goal.put(w);
    o.facts.put(w);
    w.str(&o.reason);
    o.deferred.put(w);
    o.outcome.put(w);
    w.str(&o.canon_key);
}

/// Analyze one `define-test` against the checked module graph and execution config.
pub fn analyze_test(
    idx: &ProgramIndex,
    entry_mod_path: &str,
    test: &DTest,
    config: &TestVerdictConfig,
) -> TestAnalysis {
    let mut walker = ReachWalker::new(idx, config.has_extra_c, test.deterministic);
    if let Some(ref p) = test.prop_param {
        walker.visit_type(&p.ty, entry_mod_path);
        if config.prop_uncached {
            walker.mark_impure("property test fuzz/replay/trace");
        }
    }
    walker.visit_expr(&test.body, entry_mod_path);
    walker.drain_worklist();

    let purity = match walker.impure_reason {
        Some(reason) => TestPurity::impure(reason),
        None => TestPurity::pure(),
    };

    let config_hash = config.hash();

    let mut body_w = Writer::for_hash();
    test.prop_param.put(&mut body_w);
    test.deterministic.put(&mut body_w);
    test.max_allocs.put(&mut body_w);
    test.max_bytes.put(&mut body_w);
    test.body.put(&mut body_w);
    let body_hash = sha256_bytes(&body_w.out);

    let repo_root = find_repo_root(Path::new(entry_mod_path));
    let mut decl_hashes = HashMap::with_capacity(walker.reachable.len());
    let mut verdict_w = Writer::for_hash();
    config_hash.put(&mut verdict_w);
    verdict_w.str(&test.name);
    test.prop_param.put(&mut verdict_w);
    test.deterministic.put(&mut verdict_w);
    test.max_allocs.put(&mut verdict_w);
    test.max_bytes.put(&mut verdict_w);
    if test.prop_param.is_some() {
        config.prop_seed.put(&mut verdict_w);
        config.prop_seeds.put(&mut verdict_w);
    }
    test.body.put(&mut verdict_w);
    walker.reachable.len().put(&mut verdict_w);

    for &decl_id in &walker.reachable {
        (decl_id.kind as u8).put(&mut verdict_w);
        decl_id.kref.put(&mut verdict_w);
        idx.write_decl(decl_id, &mut verdict_w);

        let (ckey, label) = decl_key_and_label(decl_id, entry_mod_path, &repo_root);
        let dhash = idx.hash_decl(decl_id);
        decl_hashes.insert(ckey, (label, dhash));
    }

    // Include any trapped obligations belonging to the test itself or reachable functions
    // (only possible under `--unknown=trap`) without hashing `z3_ms` or `loc`.
    let unit_name = test.unit_name();
    let mut trapped_scopes: BTreeSet<(&str, &str)> = BTreeSet::new();
    trapped_scopes.insert((entry_mod_path, unit_name.as_str()));
    for &decl_id in &walker.reachable {
        if matches!(decl_id.kind, DeclKind::Fn | DeclKind::ExportC | DeclKind::Actor) {
            if let Some(mp) = decl_id.kref.mod_path {
                trapped_scopes.insert((mp.as_str(), decl_id.kref.name.as_str()));
            }
        }
    }
    for (mp, fname) in trapped_scopes {
        if let Some(obls) = idx.trapped_by_fn.get(&(mp, fname)) {
            obls.len().put(&mut verdict_w);
            for o in obls {
                write_trapped_obl_for_hash(&mut verdict_w, mp, o);
            }
        }
    }

    let verdict_key = sha256_bytes(&verdict_w.out);
    TestAnalysis {
        purity,
        verdict_key,
        body_hash,
        config_hash,
        reachable: walker.reachable,
        decl_hashes,
    }
}

// ============================================================================
// Persistent passing-verdict cache
// ============================================================================

fn verdict_path(cache_dir: &Path, key: &Hash) -> PathBuf {
    let hex = to_hex(key);
    cache_dir
        .join("test-verdicts")
        .join(&hex[..2])
        .join(&hex[2..])
}

/// Returns true iff a verified passing verdict exists on disk for `key`.
pub fn has_passing_verdict(cache_dir: &Path, key: &Hash) -> bool {
    let path = verdict_path(cache_dir, key);
    let Ok(bytes) = std::fs::read(&path) else {
        return false;
    };
    bytes.len() == 8 + 32 && &bytes[..8] == VERDICT_MAGIC && &bytes[8..40] == key
}

/// Atomically persist a passing verdict for `key`. Never call for failing or impure tests.
pub fn save_passing_verdict(cache_dir: &Path, key: &Hash) {
    let mut buf = [0u8; 40];
    buf[..8].copy_from_slice(VERDICT_MAGIC);
    buf[8..40].copy_from_slice(key);
    write_file_atomic(&verdict_path(cache_dir, key), &buf);
}

// ============================================================================
// Per-file state store & run-reason explanation
// ============================================================================

#[derive(Clone, Debug)]
pub struct TestRecord {
    pub last_passed: bool,
    pub body_hash: Hash,
    pub config_hash: Hash,
    /// Canonical decl key -> (human-readable label, content hash).
    pub decl_hashes: HashMap<String, (String, Hash)>,
    pub last_verdict_key: Hash,
}

#[derive(Clone, Debug, Default)]
pub struct FileTestState {
    pub file_path: String,
    pub tests: HashMap<String, TestRecord>,
}

codec_struct! {
    TestRecord { last_passed, body_hash, config_hash, decl_hashes, last_verdict_key }
    FileTestState { file_path, tests }
}

fn file_state_path(cache_dir: &Path, file_path: &str) -> PathBuf {
    let hex = to_hex(&sha256_bytes(file_path.as_bytes()));
    cache_dir
        .join("test-verdicts")
        .join("state")
        .join(format!("{}.bin", &hex[..24]))
}

pub fn load_file_state(cache_dir: &Path, file_path: &str) -> FileTestState {
    let path = file_state_path(cache_dir, file_path);
    let loaded = (|| -> Option<FileTestState> {
        let bytes = std::fs::read(&path).ok()?;
        if bytes.len() < 32 {
            return None;
        }
        let (expected, payload) = bytes.split_at(32);
        if sha256_bytes(payload) != expected {
            return None;
        }
        let mut r = Reader::new(payload);
        let state = FileTestState::get(&mut r)?;
        if !r.is_empty() || state.file_path != file_path {
            return None;
        }
        Some(state)
    })();
    loaded.unwrap_or_else(|| FileTestState {
        file_path: file_path.to_string(),
        tests: HashMap::new(),
    })
}

pub fn save_file_state(cache_dir: &Path, state: &FileTestState) {
    let mut w = Writer::default();
    state.put(&mut w);
    let hash = sha256_bytes(&w.out);
    let mut out = Vec::with_capacity(32 + w.out.len());
    out.extend_from_slice(&hash);
    out.extend_from_slice(&w.out);
    write_file_atomic(&file_state_path(cache_dir, &state.file_path), &out);
}

#[derive(Clone, Debug)]
pub enum TestDecision {
    CachedPass,
    Run { reason: String },
}

/// Decide whether a test can be skipped (cached pass) or must run, along with a human-readable
/// explanation for `--dry-run` and `--verbose`.
pub fn decide_test(
    analysis: &TestAnalysis,
    cache_dir: Option<&Path>,
    prev: Option<&TestRecord>,
    force_all: bool,
) -> TestDecision {
    let Some(cdir) = cache_dir else {
        return TestDecision::Run {
            reason: "--no-cache".to_string(),
        };
    };
    if force_all {
        return TestDecision::Run {
            reason: "--all".to_string(),
        };
    }
    if analysis.purity.always_run {
        let detail = analysis
            .purity
            .reason
            .as_deref()
            .unwrap_or("non-deterministic");
        return TestDecision::Run {
            reason: format!("impure: {}", detail),
        };
    }
    if has_passing_verdict(cdir, &analysis.verdict_key) {
        return TestDecision::CachedPass;
    }
    TestDecision::Run {
        reason: explain_miss(prev, analysis),
    }
}

fn explain_miss(prev: Option<&TestRecord>, analysis: &TestAnalysis) -> String {
    let Some(prev) = prev else {
        return "new test".to_string();
    };
    if !prev.last_passed {
        return "failed last time".to_string();
    }
    if prev.config_hash != analysis.config_hash {
        return "test options/target/compiler changed".to_string();
    }
    if prev.body_hash != analysis.body_hash {
        return "test body changed".to_string();
    }
    let mut cur_keys: Vec<&String> = analysis.decl_hashes.keys().collect();
    cur_keys.sort();
    for k in cur_keys {
        let (label, cur_h) = &analysis.decl_hashes[k];
        match prev.decl_hashes.get(k) {
            Some((_, old_h)) if old_h == cur_h => {}
            Some(_) => return format!("{} changed", label),
            None => return format!("new reachable dependency {}", label),
        }
    }
    let mut old_keys: Vec<&String> = prev.decl_hashes.keys().collect();
    old_keys.sort();
    for k in old_keys {
        if !analysis.decl_hashes.contains_key(k) {
            let (label, _) = &prev.decl_hashes[k];
            return format!("reachable dependency {} removed", label);
        }
    }
    "verdict not cached".to_string()
}

pub fn make_test_record(analysis: &TestAnalysis, passed: bool) -> TestRecord {
    TestRecord {
        last_passed: passed,
        body_hash: analysis.body_hash,
        config_hash: analysis.config_hash,
        decl_hashes: analysis.decl_hashes.clone(),
        last_verdict_key: analysis.verdict_key,
    }
}

// ============================================================================
// Unit tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::{check_program_with_root_override, CheckOptions};

    fn check_inline(src: &str) -> (String, Vec<ModuleArtifact>) {
        let opts = CheckOptions {
            proof_cache_dir: None,
            use_expand_cache: false,
            checked_mode: false,
            rlimit: 5_000_000,
        };
        let (mp, arts, _) = check_program_with_root_override(
            Path::new("/tmp/bedrock_test_cache_unit.rkt"),
            Some(src.to_string()),
            &opts,
        )
        .expect("inline module must check");
        (mp, arts)
    }

    fn default_cfg() -> TestVerdictConfig {
        TestVerdictConfig {
            test_mode: "native".to_string(),
            target_triple: "aarch64-apple-darwin".to_string(),
            pointer_size: 8,
            static_cpu_features: Some(0),
            checked: false,
            unknown_mode: "error".to_string(),
            sanitize: None,
            ub_attrs: true,
            debug: false,
            frame_pointers: false,
            opt_level: Some("-O2".to_string()),
            clang_ver: Some("clang-test".to_string()),
            step_limit: None,
            has_extra_c: false,
            max_specializations: None,
            unlimited_specializations: false,
            prop_seed: None,
            prop_seeds: 100,
            prop_uncached: false,
        }
    }

    #[test]
    fn test_location_stripped_hash_and_drop_fn_reachability() {
        let src1 = r#"#lang bedrock
(define-struct Res #:layout c #:drop res-drop [x : u64])
(define-fn (res-drop [r : (Mut Res)]) -> Unit (void))
(define-fn (helper-a [n : u64]) -> u64 (+ n 1))
(define-fn (helper-b [n : u64]) -> u64 (+ n 2))
(define-test t-a
  (let ([r (Res (helper-a 5))])
    (= (field r x) 6)))
(define-test t-b
  (= (helper-b 5) 7))
"#;
        // Shift lines with comments and change helper-b (unrelated to t-a!)
        let src2 = r#"#lang bedrock
;; extra comment
;; another line

(define-struct Res #:layout c #:drop res-drop [x : u64])
(define-fn (res-drop [r : (Mut Res)]) -> Unit (void))
(define-fn (helper-a [n : u64]) -> u64 (+ n 1))
(define-fn (helper-b [n : u64]) -> u64 (+ n 99))
(define-test t-a
  (let ([r (Res (helper-a 5))])
    (= (field r x) 6)))
(define-test t-b
  (= (helper-b 5) 7))
"#;
        // Change res-drop body — must invalidate t-a!
        let src3 = src1.replace("(void)", "(begin (let ([_ (field r x)]) (void)))");

        let cfg = default_cfg();
        let (mp1, arts1) = check_inline(src1);
        let idx1 = ProgramIndex::new(&arts1);
        let root1 = arts1.iter().find(|a| a.mod_path == mp1).unwrap();
        let ta1 = analyze_test(&idx1, &mp1, &root1.tests[0], &cfg);
        let tb1 = analyze_test(&idx1, &mp1, &root1.tests[1], &cfg);

        assert!(!ta1.purity.always_run);
        assert!(
            ta1.reachable
                .iter()
                .any(|d| d.kind == DeclKind::Fn && d.kref.name == "res-drop"),
            "t-a must transitively reach Res's #:drop function"
        );
        assert!(
            !ta1.reachable
                .iter()
                .any(|d| d.kind == DeclKind::Fn && d.kref.name == "helper-b"),
            "t-a must not reach unrelated helper-b"
        );

        let (mp2, arts2) = check_inline(src2);
        let idx2 = ProgramIndex::new(&arts2);
        let root2 = arts2.iter().find(|a| a.mod_path == mp2).unwrap();
        let ta2 = analyze_test(&idx2, &mp2, &root2.tests[0], &cfg);
        let tb2 = analyze_test(&idx2, &mp2, &root2.tests[1], &cfg);

        assert_eq!(
            ta1.verdict_key, ta2.verdict_key,
            "comments and unrelated edits must keep t-a's verdict key identical"
        );
        assert_ne!(
            tb1.verdict_key, tb2.verdict_key,
            "editing helper-b must change t-b's verdict key"
        );

        let (mp3, arts3) = check_inline(&src3);
        let idx3 = ProgramIndex::new(&arts3);
        let root3 = arts3.iter().find(|a| a.mod_path == mp3).unwrap();
        let ta3 = analyze_test(&idx3, &mp3, &root3.tests[0], &cfg);
        assert_ne!(
            ta1.verdict_key, ta3.verdict_key,
            "editing #:drop fn body must invalidate t-a's verdict key"
        );
    }

    #[test]
    fn test_purity_classification_import_c_and_extra_c() {
        let src = r#"#lang bedrock
(import-c ext_clock () -> u64)
(define-fn (pure-fn) -> u64 42)
(define-fn (impure-fn) -> u64 (ext_clock))
(define-test t-pure (= (pure-fn) 42))
(define-test t-impure (= (impure-fn) 42))
"#;
        let (mp, arts) = check_inline(src);
        let idx = ProgramIndex::new(&arts);
        let root = arts.iter().find(|a| a.mod_path == mp).unwrap();
        let cfg = default_cfg();

        let tp = analyze_test(&idx, &mp, &root.tests[0], &cfg);
        let ti = analyze_test(&idx, &mp, &root.tests[1], &cfg);
        assert!(!tp.purity.always_run, "pure test should not be impure");
        assert!(ti.purity.always_run, "external import-c test must be impure");
        assert!(
            ti.purity
                .reason
                .as_deref()
                .unwrap_or("")
                .contains("ext_clock"),
            "impure reason should name ext_clock: {:?}",
            ti.purity.reason
        );

        let mut cfg_extra = cfg;
        cfg_extra.has_extra_c = true;
        let tp_extra = analyze_test(&idx, &mp, &root.tests[0], &cfg_extra);
        assert!(
            tp_extra.purity.always_run,
            "--extra-c must mark every test impure"
        );
    }
}
