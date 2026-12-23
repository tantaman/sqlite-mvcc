//! Pass 1: Bidirectional Type Elaboration, Generic/Ghost Inference, Eta-Expansion,
//! `sizeof` Folding, and `unsafe` Gating for `#lang bedrock`.

use std::collections::{HashMap, HashSet};

use crate::kernel::ast::*;
use crate::kernel::layout::LayoutEnv;
use crate::kernel::parse::ParsedModule;
use crate::sexpr::Loc;

/// Cross-module environment holding all declarations visible to a module.
pub struct CheckEnv {
    pub mod_path: String,
    pub pkg_name: Option<String>,
    pub structs: HashMap<KRef, DStruct>,
    pub unions: HashMap<KRef, DUnion>,
    pub opaque_structs: HashMap<KRef, String>,
    pub opaque_unions: HashMap<KRef, String>,
    pub effects: HashMap<KRef, DEffect>,
    pub consts: HashMap<KRef, DConst>,
    pub globals: HashMap<KRef, DGlobal>,
    pub dispatch_tables: HashMap<KRef, DDispatchTable>,
    pub fns: HashMap<KRef, DFn>,
    pub exports_c: HashMap<KRef, DExportC>,
    pub imports_c: HashMap<KRef, DImportC>,
    pub actors: HashMap<KRef, DActor>,
    // Unqualified visible names (local declarations + provided imported symbols)
    struct_by_name: HashMap<String, KRef>,
    union_by_name: HashMap<String, KRef>,
    effect_by_name: HashMap<String, KRef>,
    const_by_name: HashMap<String, KRef>,
    global_by_name: HashMap<String, KRef>,
    dispatch_table_by_name: HashMap<String, KRef>,
    fn_by_name: HashMap<String, KRef>,
    actor_by_name: HashMap<String, KRef>,
}

impl CheckEnv {
    pub fn build(m: &ParsedModule, imported: &[ModuleArtifact]) -> Self {
        let mut env = Self {
            mod_path: m.mod_path.clone(),
            pkg_name: m.pkg_name.clone(),
            structs: HashMap::new(),
            unions: HashMap::new(),
            opaque_structs: HashMap::new(),
            opaque_unions: HashMap::new(),
            effects: HashMap::new(),
            consts: HashMap::new(),
            globals: HashMap::new(),
            dispatch_tables: HashMap::new(),
            fns: HashMap::new(),
            exports_c: HashMap::new(),
            imports_c: HashMap::new(),
            actors: HashMap::new(),
            struct_by_name: HashMap::new(),
            union_by_name: HashMap::new(),
            effect_by_name: HashMap::new(),
            const_by_name: HashMap::new(),
            global_by_name: HashMap::new(),
            dispatch_table_by_name: HashMap::new(),
            fn_by_name: HashMap::new(),
            actor_by_name: HashMap::new(),
        };
        // Built-in Suspend & SuspendWait effects
        env.effects.insert(
            KRef::local("Suspend"),
            DEffect {
                name: "Suspend".into(),
                kind: EffectKind::Resumable,
                params: Vec::new(),
                ret_ty: Type::Unit,
                requires: Vec::new(),
                loc: Loc::unknown(),
            },
        );
        env.effect_by_name
            .insert("Suspend".into(), KRef::local("Suspend"));
        env.effects.insert(
            KRef::local("SuspendWait"),
            DEffect {
                name: "SuspendWait".into(),
                kind: EffectKind::Resumable,
                params: vec![KParam {
                    name: "token".into(),
                    mode: Mode::Owned,
                    ty: Type::U64,
                }],
                ret_ty: Type::I64,
                requires: Vec::new(),
                loc: Loc::unknown(),
            },
        );
        env.effect_by_name
            .insert("SuspendWait".into(), KRef::local("SuspendWait"));

        fn strip_fn(d: &DFn) -> DFn {
            DFn {
                name: d.name.clone(),
                forall: d.forall.clone(),
                regions: d.regions.clone(),
                ghosts: d.ghosts.clone(),
                params: d.params.clone(),
                ret_ty: d.ret_ty.clone(),
                requires: d.requires.clone(),
                ensures: d.ensures.clone(),
                effects: d.effects.clone(),
                body: Expr::new(ExprKind::Unit, Some(d.ret_ty.clone()), d.loc.clone()),
                loc: d.loc.clone(),
                attrs: d.attrs.clone(),
            }
        }
        fn strip_export_c(d: &DExportC) -> DExportC {
            DExportC {
                name: d.name.clone(),
                params: d.params.clone(),
                ret_ty: d.ret_ty.clone(),
                body: Expr::new(ExprKind::Unit, Some(d.ret_ty.clone()), d.loc.clone()),
                loc: d.loc.clone(),
                attrs: d.attrs.clone(),
            }
        }
        fn strip_const(d: &DConst) -> DConst {
            let init = if matches!(d.init.kind, ExprKind::Int(_) | ExprKind::Bool(_) | ExprKind::Float(_)) {
                d.init.clone()
            } else {
                Expr::new(ExprKind::Unit, Some(d.ty.clone()), d.loc.clone())
            };
            DConst {
                name: d.name.clone(),
                ty: d.ty.clone(),
                init,
                loc: d.loc.clone(),
            }
        }
        fn strip_actor(d: &DActor) -> DActor {
            DActor {
                name: d.name.clone(),
                fields: d.fields.clone(),
                handlers: d
                    .handlers
                    .iter()
                    .map(|h| DActorOn {
                        msg_name: h.msg_name.clone(),
                        params: h.params.clone(),
                        ret_ty: h.ret_ty.clone(),
                        effects: h.effects.clone(),
                        body: Expr::new(ExprKind::Unit, Some(h.ret_ty.clone()), h.loc.clone()),
                        loc: h.loc.clone(),
                    })
                    .collect(),
                loc: d.loc.clone(),
            }
        }

        let direct_set: HashSet<&str> = m.direct_imports.iter().map(|s| s.as_str()).collect();
        // Compute transitive closure of `m.direct_imports` (matching Racket's `imported-artifacts`).
        let art_by_path: HashMap<&str, &ModuleArtifact> = imported
            .iter()
            .map(|a| (a.mod_path.as_str(), a))
            .collect();
        let mut reachable_set: HashSet<&str> = HashSet::new();
        let mut work: Vec<&str> = m.direct_imports.iter().map(|s| s.as_str()).collect();
        while let Some(mp) = work.pop() {
            if reachable_set.insert(mp) {
                if let Some(a) = art_by_path.get(mp) {
                    for imp in &a.imports {
                        work.push(imp.as_str());
                    }
                }
            }
        }

        // First register all reachable imported artifacts in canonical maps and transitive provided
        // symbols in `*_by_name` (matching `bedrock/checker/elaborate.rkt:159-171`),
        // then register direct imports so direct imports take precedence over transitive ones.
        let reachable_arts: Vec<(&ModuleArtifact, bool, Option<HashSet<&str>>)> = imported
            .iter()
            .filter(|art| reachable_set.contains(art.mod_path.as_str()))
            .map(|art| {
                let is_direct = direct_set.contains(art.mod_path.as_str());
                let prov = if art.provide_all {
                    None
                } else {
                    Some(art.provides.iter().map(|s| s.as_str()).collect())
                };
                (art, is_direct, prov)
            })
            .collect();

        let provides_sym = |prov: &Option<HashSet<&str>>, sym: &str| -> bool {
            match prov {
                None => true,
                Some(set) => set.contains(sym),
            }
        };

        for pass in 0..2 {
            for &(art, is_direct, ref prov) in &reachable_arts {
                // Foreign packaged modules expose symbols exclusively through `parse.rs`'s
                // package-boundary-checked qualified `KRef` resolution; never leak unexported
                // symbols from another package into `*_by_name`.
                let allow_by_name = !(art.pkg_name.is_some() && art.pkg_name != m.pkg_name);
                if pass == 0 {
                    // Canonical registration for all reachable imported artifacts
                    for d in &art.structs {
                        let kr = KRef::qualified(&art.mod_path, &d.name);
                        env.structs.insert(kr.clone(), d.clone());
                        if let Some(ref pname) = art.pkg_name {
                            if art.opaque_types.contains(&d.name) {
                                env.opaque_structs.insert(kr.clone(), pname.clone());
                            }
                        }
                        if allow_by_name && !is_direct && provides_sym(prov, &d.name) {
                            env.struct_by_name.insert(d.name.clone(), kr);
                        }
                    }
                    for d in &art.unions {
                        let kr = KRef::qualified(&art.mod_path, &d.name);
                        env.unions.insert(kr.clone(), d.clone());
                        if let Some(ref pname) = art.pkg_name {
                            if art.opaque_types.contains(&d.name) {
                                env.opaque_unions.insert(kr.clone(), pname.clone());
                            }
                        }
                        if allow_by_name
                            && !is_direct
                            && (provides_sym(prov, &d.name)
                                || d.variants.iter().any(|v| provides_sym(prov, &v.tag)))
                        {
                            env.union_by_name.insert(d.name.clone(), kr);
                        }
                    }
                    for d in &art.effects {
                        let kr = KRef::qualified(&art.mod_path, &d.name);
                        env.effects.insert(kr.clone(), d.clone());
                        if (allow_by_name || art.public_effects.contains(&d.name))
                            && !is_direct
                            && provides_sym(prov, &d.name)
                        {
                            env.effect_by_name.insert(d.name.clone(), kr);
                        }
                    }
                    for d in &art.consts {
                        let kr = KRef::qualified(&art.mod_path, &d.name);
                        env.consts.insert(kr.clone(), strip_const(d));
                        if allow_by_name && !is_direct && provides_sym(prov, &d.name) {
                            env.const_by_name.insert(d.name.clone(), kr);
                        }
                    }
                    for d in &art.globals {
                        let kr = KRef::qualified(&art.mod_path, &d.name);
                        env.globals.insert(
                            kr.clone(),
                            DGlobal {
                                name: d.name.clone(),
                                scope: d.scope,
                                ty: d.ty.clone(),
                                init: None,
                                loc: d.loc.clone(),
                            },
                        );
                        if allow_by_name && !is_direct && provides_sym(prov, &d.name) {
                            env.global_by_name.insert(d.name.clone(), kr);
                        }
                    }
                    for d in &art.dispatch_tables {
                        let kr = KRef::qualified(&art.mod_path, &d.name);
                        env.dispatch_tables.insert(kr.clone(), d.clone());
                        if allow_by_name && !is_direct && provides_sym(prov, &d.name) {
                            env.dispatch_table_by_name.insert(d.name.clone(), kr);
                        }
                    }
                    for d in &art.fns {
                        let kr = KRef::qualified(&art.mod_path, &d.name);
                        env.fns.insert(kr.clone(), strip_fn(d));
                        if allow_by_name && !is_direct && provides_sym(prov, &d.name) {
                            env.fn_by_name.insert(d.name.clone(), kr);
                        }
                    }
                    for d in &art.exports_c {
                        let kr = KRef::qualified(&art.mod_path, &d.name);
                        env.exports_c.insert(kr.clone(), strip_export_c(d));
                        if allow_by_name && !is_direct && provides_sym(prov, &d.name) {
                            env.fn_by_name.insert(d.name.clone(), kr);
                        }
                    }
                    for d in &art.imports_c {
                        let kr = KRef::qualified(&art.mod_path, &d.name);
                        env.imports_c.insert(kr.clone(), d.clone());
                        if allow_by_name && !is_direct && provides_sym(prov, &d.name) {
                            env.fn_by_name.insert(d.name.clone(), kr);
                        }
                    }
                    for d in &art.actors {
                        let kr = KRef::qualified(&art.mod_path, &d.name);
                        env.actors.insert(kr.clone(), strip_actor(d));
                        if allow_by_name && !is_direct && provides_sym(prov, &d.name) {
                            env.actor_by_name.insert(d.name.clone(), kr);
                        }
                    }
                } else if is_direct && !allow_by_name {
                    for d in &art.effects {
                        if art.public_effects.contains(&d.name) && provides_sym(prov, &d.name) {
                            env.effect_by_name
                                .insert(d.name.clone(), KRef::qualified(&art.mod_path, &d.name));
                        }
                    }
                } else if is_direct && allow_by_name {
                    for d in &art.structs {
                        if provides_sym(prov, &d.name) {
                            env.struct_by_name
                                .insert(d.name.clone(), KRef::qualified(&art.mod_path, &d.name));
                        }
                    }
                    for d in &art.unions {
                        if provides_sym(prov, &d.name)
                            || d.variants.iter().any(|v| provides_sym(prov, &v.tag))
                        {
                            env.union_by_name
                                .insert(d.name.clone(), KRef::qualified(&art.mod_path, &d.name));
                        }
                    }
                    for d in &art.effects {
                        if provides_sym(prov, &d.name) {
                            env.effect_by_name
                                .insert(d.name.clone(), KRef::qualified(&art.mod_path, &d.name));
                        }
                    }
                    for d in &art.consts {
                        if provides_sym(prov, &d.name) {
                            env.const_by_name
                                .insert(d.name.clone(), KRef::qualified(&art.mod_path, &d.name));
                        }
                    }
                    for d in &art.globals {
                        if provides_sym(prov, &d.name) {
                            env.global_by_name
                                .insert(d.name.clone(), KRef::qualified(&art.mod_path, &d.name));
                        }
                    }
                    for d in &art.dispatch_tables {
                        if provides_sym(prov, &d.name) {
                            env.dispatch_table_by_name
                                .insert(d.name.clone(), KRef::qualified(&art.mod_path, &d.name));
                        }
                    }
                    for d in &art.fns {
                        if provides_sym(prov, &d.name) {
                            env.fn_by_name
                                .insert(d.name.clone(), KRef::qualified(&art.mod_path, &d.name));
                        }
                    }
                    for d in &art.exports_c {
                        if provides_sym(prov, &d.name) {
                            env.fn_by_name
                                .insert(d.name.clone(), KRef::qualified(&art.mod_path, &d.name));
                        }
                    }
                    for d in &art.imports_c {
                        if provides_sym(prov, &d.name) {
                            env.fn_by_name
                                .insert(d.name.clone(), KRef::qualified(&art.mod_path, &d.name));
                        }
                    }
                    for d in &art.actors {
                        if provides_sym(prov, &d.name) {
                            env.actor_by_name
                                .insert(d.name.clone(), KRef::qualified(&art.mod_path, &d.name));
                        }
                    }
                }
            }
        }

        // Local declarations shadow imports
        env.update_local_decls(m);
        env
    }

    /// Overlay/refresh local module declarations into `self` in-place without
    /// re-cloning imported module environments.
    fn update_local_decls(&mut self, m: &ParsedModule) {
        for d in &m.structs {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            self.structs.insert(kr.clone(), d.clone());
            self.struct_by_name.insert(d.name.clone(), kr);
        }
        for d in &m.unions {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            self.unions.insert(kr.clone(), d.clone());
            self.union_by_name.insert(d.name.clone(), kr);
        }
        for d in &m.effects {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            self.effects.insert(kr.clone(), d.clone());
            self.effect_by_name.insert(d.name.clone(), kr);
        }
        for d in &m.consts {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            let init = if matches!(
                d.init.kind,
                ExprKind::Int(_) | ExprKind::Bool(_) | ExprKind::Float(_)
            ) {
                d.init.clone()
            } else {
                Expr::new(ExprKind::Unit, Some(d.ty.clone()), d.loc.clone())
            };
            self.consts.insert(
                kr.clone(),
                DConst {
                    name: d.name.clone(),
                    ty: d.ty.clone(),
                    init,
                    loc: d.loc.clone(),
                },
            );
            self.const_by_name.insert(d.name.clone(), kr);
        }
        for d in &m.globals {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            self.globals.insert(
                kr.clone(),
                DGlobal {
                    name: d.name.clone(),
                    scope: d.scope,
                    ty: d.ty.clone(),
                    init: None,
                    loc: d.loc.clone(),
                },
            );
            self.global_by_name.insert(d.name.clone(), kr);
        }
        for d in &m.dispatch_tables {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            self.dispatch_tables.insert(kr.clone(), d.clone());
            self.dispatch_table_by_name.insert(d.name.clone(), kr);
        }
        for d in &m.fns {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            self.fns.insert(
                kr.clone(),
                DFn {
                    name: d.name.clone(),
                    forall: d.forall.clone(),
                    regions: d.regions.clone(),
                    ghosts: d.ghosts.clone(),
                    params: d.params.clone(),
                    ret_ty: d.ret_ty.clone(),
                    requires: d.requires.clone(),
                    ensures: d.ensures.clone(),
                    effects: d.effects.clone(),
                    body: Expr::new(ExprKind::Unit, Some(d.ret_ty.clone()), d.loc.clone()),
                    loc: d.loc.clone(),
                    attrs: d.attrs.clone(),
                },
            );
            self.fn_by_name.insert(d.name.clone(), kr);
        }
        for d in &m.exports_c {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            self.exports_c.insert(
                kr.clone(),
                DExportC {
                    name: d.name.clone(),
                    params: d.params.clone(),
                    ret_ty: d.ret_ty.clone(),
                    body: Expr::new(ExprKind::Unit, Some(d.ret_ty.clone()), d.loc.clone()),
                    loc: d.loc.clone(),
                    attrs: d.attrs.clone(),
                },
            );
            self.fn_by_name.insert(d.name.clone(), kr);
        }
        for d in &m.imports_c {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            self.imports_c.insert(kr.clone(), d.clone());
            self.fn_by_name.insert(d.name.clone(), kr);
        }
        for d in &m.actors {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            self.actors.insert(
                kr.clone(),
                DActor {
                    name: d.name.clone(),
                    fields: d.fields.clone(),
                    handlers: d
                        .handlers
                        .iter()
                        .map(|h| DActorOn {
                            msg_name: h.msg_name.clone(),
                            params: h.params.clone(),
                            ret_ty: h.ret_ty.clone(),
                            effects: h.effects.clone(),
                            body: Expr::new(ExprKind::Unit, Some(h.ret_ty.clone()), h.loc.clone()),
                            loc: h.loc.clone(),
                        })
                        .collect(),
                    loc: d.loc.clone(),
                },
            );
            self.actor_by_name.insert(d.name.clone(), kr);
        }
    }

    pub fn layout(&self, ptr_size: usize) -> LayoutEnv<'_> {
        LayoutEnv {
            structs: &self.structs,
            unions: &self.unions,
            ptr_size,
            cache: None,
        }
    }

    pub fn lookup_struct(&self, r: &KRef) -> Option<(KRef, &DStruct)> {
        if r.mod_path.is_some() {
            if let Some(d) = self.structs.get(r) {
                return Some((r.clone(), d));
            }
            return None;
        }
        if let Some(kr) = self.struct_by_name.get(&r.name) {
            if let Some(d) = self.structs.get(kr) {
                return Some((kr.clone(), d));
            }
        }
        None
    }

    pub fn lookup_union(&self, r: &KRef) -> Option<(KRef, &DUnion)> {
        if r.mod_path.is_some() {
            if let Some(d) = self.unions.get(r) {
                return Some((r.clone(), d));
            }
            return None;
        }
        if let Some(kr) = self.union_by_name.get(&r.name) {
            if let Some(d) = self.unions.get(kr) {
                return Some((kr.clone(), d));
            }
        }
        None
    }

    pub fn lookup_effect(&self, r: &KRef) -> Option<(KRef, &DEffect)> {
        if matches!(r.name.as_str(), "Suspend" | "SuspendWait") {
            let builtin = KRef::local(&r.name);
            if let Some(d) = self.effects.get(&builtin) {
                return Some((builtin, d));
            }
        }
        if r.mod_path.is_some() {
            if let Some(d) = self.effects.get(r) {
                return Some((r.clone(), d));
            }
            // Match `bedrock/checker/elaborate.rkt:lookup-in-table`: effects defined and
            // provided by transitive dependencies (e.g. `CasConflict` / `DiskIO` propagated
            // through `mvcc.rkt` from `cow-pager.rkt`) can be handled in downstream modules.
            if r.mod_path.as_deref() != Some(self.mod_path.as_str()) {
                return None;
            }
        }
        if let Some(kr) = self.effect_by_name.get(&r.name) {
            if let Some(d) = self.effects.get(kr) {
                return Some((kr.clone(), d));
            }
        }
        None
    }

    pub fn lookup_const(&self, r: &KRef) -> Option<(KRef, &DConst)> {
        if r.mod_path.is_some() {
            if let Some(d) = self.consts.get(r) {
                return Some((r.clone(), d));
            }
            return None;
        }
        if let Some(kr) = self.const_by_name.get(&r.name) {
            if let Some(d) = self.consts.get(kr) {
                return Some((kr.clone(), d));
            }
        }
        None
    }

    pub fn lookup_dispatch_table(&self, r: &KRef) -> Option<(KRef, &DDispatchTable)> {
        if r.mod_path.is_some() {
            if let Some(d) = self.dispatch_tables.get(r) {
                return Some((r.clone(), d));
            }
            return None;
        }
        if let Some(kr) = self.dispatch_table_by_name.get(&r.name) {
            if let Some(d) = self.dispatch_tables.get(kr) {
                return Some((kr.clone(), d));
            }
        }
        None
    }

    pub fn lookup_global(&self, r: &KRef) -> Option<(KRef, &DGlobal)> {
        if r.mod_path.is_some() {
            if let Some(d) = self.globals.get(r) {
                return Some((r.clone(), d));
            }
            return None;
        }
        if let Some(kr) = self.global_by_name.get(&r.name) {
            if let Some(d) = self.globals.get(kr) {
                return Some((kr.clone(), d));
            }
        }
        None
    }

    pub fn lookup_fn(&self, r: &KRef) -> Option<(KRef, FnCalleeDecl<'_>)> {
        let get_by_ref = |kr: &KRef| -> Option<(KRef, FnCalleeDecl<'_>)> {
            if let Some(d) = self.fns.get(kr) {
                return Some((kr.clone(), FnCalleeDecl::Fn(d)));
            }
            if let Some(d) = self.exports_c.get(kr) {
                return Some((kr.clone(), FnCalleeDecl::ExportC(d)));
            }
            if let Some(d) = self.imports_c.get(kr) {
                return Some((kr.clone(), FnCalleeDecl::ImportC(d)));
            }
            None
        };
        if r.mod_path.is_some() {
            return get_by_ref(r);
        }
        if let Some(kr) = self.fn_by_name.get(&r.name) {
            return get_by_ref(kr);
        }
        None
    }

    pub fn lookup_actor(&self, r: &KRef) -> Option<(KRef, &DActor)> {
        if r.mod_path.is_some() {
            if let Some(d) = self.actors.get(r) {
                return Some((r.clone(), d));
            }
            return None;
        }
        if let Some(kr) = self.actor_by_name.get(&r.name) {
            if let Some(d) = self.actors.get(kr) {
                return Some((kr.clone(), d));
            }
        }
        None
    }
}

pub enum FnCalleeDecl<'a> {
    Fn(&'a DFn),
    ExportC(&'a DExportC),
    ImportC(&'a DImportC),
}

impl<'a> FnCalleeDecl<'a> {
    pub fn params(&self) -> &'a [KParam] {
        match self {
            FnCalleeDecl::Fn(d) => &d.params,
            FnCalleeDecl::ExportC(d) => &d.params,
            FnCalleeDecl::ImportC(d) => &d.params,
        }
    }
    pub fn ghosts(&self) -> &'a [KGhost] {
        match self {
            FnCalleeDecl::Fn(d) => &d.ghosts,
            FnCalleeDecl::ExportC(_) | FnCalleeDecl::ImportC(_) => &[],
        }
    }
    pub fn requires(&self) -> &'a [Ip] {
        match self {
            FnCalleeDecl::Fn(d) => &d.requires,
            FnCalleeDecl::ExportC(_) | FnCalleeDecl::ImportC(_) => &[],
        }
    }
    pub fn ensures(&self) -> &'a [Ip] {
        match self {
            FnCalleeDecl::Fn(d) => &d.ensures,
            FnCalleeDecl::ExportC(_) | FnCalleeDecl::ImportC(_) => &[],
        }
    }
    pub fn effects(&self) -> &'a [KRef] {
        match self {
            FnCalleeDecl::Fn(d) => &d.effects,
            FnCalleeDecl::ExportC(_) => &[],
            FnCalleeDecl::ImportC(d) => &d.effects,
        }
    }
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
struct VarBinding {
    mode: Mode,
    ty: Type,
    is_var: bool,
    is_ghost: bool,
}

#[derive(Clone, Debug)]
struct LoopInfo {
    label: Option<String>,
    bind_types: Vec<Type>,
    expected_ret: Option<Type>,
}

#[derive(Clone, Debug)]
enum FnRetTarget {
    Typed(Type),
    Test,
}

struct ElabCtx<'a> {
    env: &'a CheckEnv,
    vars: HashMap<String, VarBinding>,
    type_vars: HashSet<String>,
    regions: HashSet<String>,
    in_unsafe: bool,
    current_actor: Option<KRef>,
    current_fn: Option<DFn>,
    fn_ret_ty: Option<FnRetTarget>,
    loops: Vec<LoopInfo>,
    /// Counter for synthetic eta-expansion params
    tmp_counter: usize,
}

impl<'a> ElabCtx<'a> {
    fn new(env: &'a CheckEnv) -> Self {
        Self {
            env,
            vars: HashMap::new(),
            type_vars: HashSet::new(),
            regions: HashSet::new(),
            in_unsafe: false,
            current_actor: None,
            current_fn: None,
            fn_ret_ty: None,
            loops: Vec::new(),
            tmp_counter: 0,
        }
    }

    fn bind_var(&mut self, name: String, mode: Mode, ty: Type, is_var: bool, is_ghost: bool) {
        self.vars.insert(
            name,
            VarBinding {
                mode,
                ty,
                is_var,
                is_ghost,
            },
        );
    }

    fn fresh_sym(&mut self, prefix: &str) -> String {
        let id = self.tmp_counter;
        self.tmp_counter += 1;
        format!("__{}_{}", prefix, id)
    }

    fn check_actor_self_access(
        &self,
        target: &Expr,
        aref: &KRef,
        decl: &DActor,
        fname: &str,
        loc: &Loc,
    ) -> Result<(), String> {
        let ok = match (&target.kind, &self.current_actor) {
            (ExprKind::Var { name, top_ref: None }, Some(cur)) if name == "self" => {
                k_ref_same(cur, aref)
                    && self.vars.get("self").map_or(false, |sv| {
                        sv.mode == Mode::Mut && matches!(sv.ty, Type::Actor(_))
                    })
            }
            _ => false,
        };
        if !ok {
            return Err(format!(
                "bedrock [elaborate]: {}: field `{}` of actor `{}` can only be used through `self` inside `{}`'s own handlers; other code must send it a message",
                loc, fname, decl.name, decl.name
            ));
        }
        Ok(())
    }

    fn foreign_drop_struct(&self, cref: &KRef, decl: &DStruct) -> bool {
        decl.drop_fn.is_some()
            && cref
                .mod_path
                .as_deref()
                .map(|mp| mp != self.env.mod_path)
                .unwrap_or(false)
    }

    fn foreign_opaque_struct(&self, cref: &KRef) -> Option<&str> {
        let def_pkg = self.env.opaque_structs.get(cref)?.as_str();
        if self.env.pkg_name.as_deref() == Some(def_pkg) {
            None
        } else {
            Some(def_pkg)
        }
    }

    fn foreign_opaque_union(&self, cref: &KRef) -> Option<&str> {
        let def_pkg = self.env.opaque_unions.get(cref)?.as_str();
        if self.env.pkg_name.as_deref() == Some(def_pkg) {
            None
        } else {
            Some(def_pkg)
        }
    }

    /// Construct a canonical zero-initialized elaborated expression for `ty`, or return an error
    /// if `ty` cannot safely be zero-initialized (e.g., owned resources, tagged unions, foreign
    /// `#:drop` structs, or raw pointers outside `unsafe`).
    fn make_zero_expr(
        &self,
        ty: &Type,
        loc: &Loc,
        ctx_name: &str,
        visiting: &mut HashSet<KRef>,
    ) -> Result<Expr, String> {
        match ty {
            Type::Int(_, _) => Ok(Expr::new(ExprKind::Int(0), Some(ty.clone()), loc.clone())),
            Type::Bool => Ok(Expr::new(ExprKind::Bool(false), Some(Type::Bool), loc.clone())),
            Type::F64 => Ok(Expr::new(ExprKind::Float(0.0), Some(Type::F64), loc.clone())),
            Type::Unit => Ok(Expr::new(ExprKind::Unit, Some(Type::Unit), loc.clone())),
            Type::CFn(_, _) => Ok(Expr::new(
                ExprKind::Prim {
                    op: "cfn-null".to_string(),
                    type_arg: Some(ty.clone()),
                    order: None,
                    args: Vec::new(),
                },
                Some(ty.clone()),
                loc.clone(),
            )),
            Type::AtomicU64 => Ok(Expr::new(
                ExprKind::Prim {
                    op: "atomic-u64-new".to_string(),
                    type_arg: None,
                    order: None,
                    args: vec![Expr::new(ExprKind::Int(0), Some(Type::U64), loc.clone())],
                },
                Some(Type::AtomicU64),
                loc.clone(),
            )),
            Type::Ptr(elem) => {
                if !self.in_unsafe {
                    return Err(format!(
                        "bedrock [elaborate]: {}: cannot zero-initialize raw pointer {} of type `{}` outside `unsafe`",
                        loc, ctx_name, ty
                    ));
                }
                Ok(Expr::new(
                    ExprKind::Prim {
                        op: "null-ptr".to_string(),
                        type_arg: Some((**elem).clone()),
                        order: None,
                        args: Vec::new(),
                    },
                    Some(ty.clone()),
                    loc.clone(),
                ))
            }
            Type::AtomicPtr(elem) => {
                if !self.in_unsafe {
                    return Err(format!(
                        "bedrock [elaborate]: {}: cannot zero-initialize atomic pointer {} of type `{}` outside `unsafe`",
                        loc, ctx_name, ty
                    ));
                }
                let np = Expr::new(
                    ExprKind::Prim {
                        op: "null-ptr".to_string(),
                        type_arg: Some((**elem).clone()),
                        order: None,
                        args: Vec::new(),
                    },
                    Some(Type::Ptr(elem.clone())),
                    loc.clone(),
                );
                Ok(Expr::new(
                    ExprKind::Prim {
                        op: "atomic-ptr-new".to_string(),
                        type_arg: None,
                        order: None,
                        args: vec![np],
                    },
                    Some(ty.clone()),
                    loc.clone(),
                ))
            }
            Type::MaybeUninit(elem) => Ok(Expr::new(
                ExprKind::Prim {
                    op: "maybe-uninit-uninit".to_string(),
                    type_arg: Some((**elem).clone()),
                    order: None,
                    args: Vec::new(),
                },
                Some(ty.clone()),
                loc.clone(),
            )),
            Type::Simd(elem, _) => {
                let zv = self.make_zero_expr(elem, loc, ctx_name, visiting)?;
                Ok(Expr::new(
                    ExprKind::Prim {
                        op: "simd-splat".to_string(),
                        type_arg: Some(ty.clone()),
                        order: None,
                        args: vec![zv],
                    },
                    Some(ty.clone()),
                    loc.clone(),
                ))
            }
            Type::Array(elem, count) => {
                let zv = self.make_zero_expr(elem, loc, ctx_name, visiting)?;
                Ok(Expr::new(
                    ExprKind::ArrayRepeat {
                        val: Box::new(zv),
                        count: *count,
                    },
                    Some(ty.clone()),
                    loc.clone(),
                ))
            }
            Type::Struct(r, targs) => {
                let (cr, sd) = self.env.lookup_struct(r).ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: unknown struct `{}` in {}",
                        loc, r.name, ctx_name
                    )
                })?;
                if sd.layout == StructLayoutKind::Opaque {
                    return Err(format!(
                        "bedrock [elaborate]: {}: cannot zero-initialize opaque struct `{}` in {}",
                        loc, sd.name, ctx_name
                    ));
                }
                if let Some(pkg) = self.foreign_opaque_struct(&cr) {
                    return Err(format!(
                        "bedrock [package]: {}: cannot zero-initialize opaque struct `{}` outside its defining package `{}` in {}",
                        loc, sd.name, pkg, ctx_name
                    ));
                }
                if sd.drop_fn.is_some() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: cannot zero-initialize #:drop struct `{}` in {}",
                        loc, sd.name, ctx_name
                    ));
                }
                if !visiting.insert(cr.clone()) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: cyclic struct `{}` in {}",
                        loc, sd.name, ctx_name
                    ));
                }
                let tenv: HashMap<String, Type> = sd
                    .forall
                    .iter()
                    .cloned()
                    .zip(targs.iter().cloned())
                    .collect();
                let res = if sd.layout == StructLayoutKind::Union {
                    let f0 = sd.fields.first().ok_or_else(|| {
                        format!(
                            "bedrock [elaborate]: {}: empty #:layout union `{}` cannot be zero-initialized",
                            loc, sd.name
                        )
                    })?;
                    let fty0 = f0.ty.subst_types(&tenv);
                    let fe0 = self.make_zero_expr(&fty0, loc, ctx_name, visiting)?;
                    Ok(Expr::new(
                        ExprKind::StructMake {
                            struct_ref: cr.clone(),
                            type_args: targs.clone(),
                            field_exprs: vec![fe0],
                            union_field: Some(f0.name.clone()),
                        },
                        Some(Type::Struct(cr.clone(), targs.clone())),
                        loc.clone(),
                    ))
                } else {
                    let mut fs = Vec::with_capacity(sd.fields.len());
                    for f in &sd.fields {
                        let fty = f.ty.subst_types(&tenv);
                        fs.push(self.make_zero_expr(
                            &fty,
                            loc,
                            &format!("{} (nested field `{}.{}`)", ctx_name, sd.name, f.name),
                            visiting,
                        )?);
                    }
                    Ok(Expr::new(
                        ExprKind::StructMake {
                            struct_ref: cr.clone(),
                            type_args: targs.clone(),
                            field_exprs: fs,
                            union_field: None,
                        },
                        Some(Type::Struct(cr.clone(), targs.clone())),
                        loc.clone(),
                    ))
                };
                visiting.remove(&cr);
                res
            }
            _ => Err(format!(
                "bedrock [elaborate]: {}: cannot zero-initialize {} of non-zeroable type `{}`",
                loc, ctx_name, ty
            )),
        }
    }

    fn is_pure_const_atom(e: &Expr) -> bool {
        matches!(
            e.kind,
            ExprKind::Int(_) | ExprKind::Float(_) | ExprKind::Bool(_) | ExprKind::Unit
        )
    }

    fn elab_struct_make_named(
        &mut self,
        struct_ref: &KRef,
        type_args: &[Type],
        named_fields: &[(String, Expr)],
        zero_rest: bool,
        expected: Option<&Type>,
        loc: &Loc,
    ) -> Result<Expr, String> {
        let (cr, sdecl) = self.env.lookup_struct(struct_ref).ok_or_else(|| {
            format!(
                "bedrock [elaborate]: {}: unknown struct `{}`",
                loc, struct_ref.name
            )
        })?;
        if !self.in_unsafe && self.foreign_drop_struct(&cr, sdecl) {
            return Err(format!(
                "bedrock [elaborate]: {}: cannot directly construct foreign #:drop struct `{}` outside its defining module (use its public constructors or `unsafe`)",
                loc, sdecl.name
            ));
        }
        if let Some(pkg) = self.foreign_opaque_struct(&cr) {
            return Err(format!(
                "bedrock [package]: {}: cannot directly construct opaque struct `{}` outside its defining package `{}` (use its public constructors)",
                loc, sdecl.name, pkg
            ));
        }
        let sdecl = sdecl.clone();
        let fset: HashSet<String> = sdecl.forall.iter().cloned().collect();
        let mut tenv: HashMap<String, Type> = HashMap::new();
        if !type_args.is_empty() {
            if type_args.len() != sdecl.forall.len() {
                return Err(format!(
                    "bedrock [elaborate]: {}: struct `{}` expects {} type argument(s), got {}",
                    loc,
                    sdecl.name,
                    sdecl.forall.len(),
                    type_args.len()
                ));
            }
            for (tv, ta) in sdecl.forall.iter().zip(type_args.iter()) {
                tenv.insert(tv.clone(), self.elab_type(ta, loc)?);
            }
        } else if let Some(Type::Struct(er, ea)) = expected {
            if k_ref_same(er, &cr) && ea.len() == sdecl.forall.len() {
                for (tv, ta) in sdecl.forall.iter().zip(ea.iter()) {
                    tenv.insert(tv.clone(), ta.clone());
                }
            }
        }

        // Case 1: #:layout union struct
        if sdecl.layout == StructLayoutKind::Union {
            if named_fields.len() > 1 {
                return Err(format!(
                    "bedrock [elaborate]: {}: #:layout union struct `{}` expects at most 1 field initializer, got {}",
                    loc,
                    sdecl.name,
                    named_fields.len()
                ));
            }
            if named_fields.is_empty() {
                if !zero_rest {
                    return Err(format!(
                        "bedrock [elaborate]: {}: #:layout union struct `{}` requires a named field initializer or `#:..`",
                        loc, sdecl.name
                    ));
                }
                let final_targs: Vec<Type> = sdecl
                    .forall
                    .iter()
                    .map(|tv| {
                        tenv.get(tv).cloned().ok_or_else(|| {
                            format!(
                                "bedrock [elaborate]: {}: could not infer type param `{}` for union struct `{}`",
                                loc, tv, sdecl.name
                            )
                        })
                    })
                    .collect::<Result<_, _>>()?;
                for ta in &final_targs {
                    self.check_type_arg_storable(
                        ta,
                        loc,
                        &format!("struct `{}` type argument", sdecl.name),
                    )?;
                }
                for f in &sdecl.fields {
                    let fty_final = f.ty.subst_types(&tenv);
                    let mut vis = HashSet::new();
                    check_pod_union_field_ty(
                        self.env,
                        &fty_final,
                        loc,
                        &format!("union struct `{}` field `{}`", sdecl.name, f.name),
                        &mut vis,
                    )?;
                }
                let f0 = sdecl.fields.first().ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: empty #:layout union `{}` cannot be zero-initialized",
                        loc, sdecl.name
                    )
                })?;
                let fty0 = f0.ty.subst_types(&tenv);
                let fe0 = self.make_zero_expr(
                    &fty0,
                    loc,
                    &format!("union `{}.{}`", sdecl.name, f0.name),
                    &mut HashSet::new(),
                )?;
                let sty = Type::Struct(cr.clone(), final_targs.clone());
                check_expected(&sty, expected, loc, &sdecl.name)?;
                return Ok(Expr::new(
                    ExprKind::StructMake {
                        struct_ref: cr,
                        type_args: final_targs,
                        field_exprs: vec![fe0],
                        union_field: Some(f0.name.clone()),
                    },
                    Some(sty),
                    loc.clone(),
                ));
            }
            let (ufname, fexpr) = &named_fields[0];
            let target_f = sdecl
                .fields
                .iter()
                .find(|f| f.name == *ufname)
                .ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: #:layout union struct `{}` has no field `{}`",
                        loc, sdecl.name, ufname
                    )
                })?;
            let fty_sub = target_f.ty.subst_types(&tenv);
            let fe2 = if !type_mentions_tvar_set(&fty_sub, &fset) {
                self.elab_expr(fexpr, Some(&fty_sub))?
            } else {
                let fe2 = self.elab_expr(fexpr, None)?;
                unify_type_vars(&fty_sub, fe2.ty_ref(), &fset, &mut tenv, loc)?;
                let fty_after = target_f.ty.subst_types(&tenv);
                if !type_mentions_tvar_set(&fty_after, &fset) {
                    check_expected(
                        fe2.ty_ref(),
                        Some(&fty_after),
                        &fe2.loc,
                        &format!("field `{}`", target_f.name),
                    )?;
                }
                fe2
            };
            let final_targs: Vec<Type> = sdecl
                .forall
                .iter()
                .map(|tv| {
                    tenv.get(tv).cloned().ok_or_else(|| {
                        format!(
                            "bedrock [elaborate]: {}: could not infer type param `{}` for struct `{}`",
                            loc, tv, sdecl.name
                        )
                    })
                })
                .collect::<Result<_, _>>()?;
            for ta in &final_targs {
                self.check_type_arg_storable(
                    ta,
                    loc,
                    &format!("struct `{}` type argument", sdecl.name),
                )?;
            }
            for f in &sdecl.fields {
                let fty_final = f.ty.subst_types(&tenv);
                let mut vis = HashSet::new();
                check_pod_union_field_ty(
                    self.env,
                    &fty_final,
                    loc,
                    &format!("union struct `{}` field `{}`", sdecl.name, f.name),
                    &mut vis,
                )?;
            }
            let fty_final = target_f.ty.subst_types(&tenv);
            check_expected(
                fe2.ty_ref(),
                Some(&fty_final),
                &fe2.loc,
                &format!("field `{}`", target_f.name),
            )?;
            let sty = Type::Struct(cr.clone(), final_targs.clone());
            check_expected(&sty, expected, loc, &sdecl.name)?;
            return Ok(Expr::new(
                ExprKind::StructMake {
                    struct_ref: cr,
                    type_args: final_targs,
                    field_exprs: vec![fe2],
                    union_field: Some(ufname.clone()),
                },
                Some(sty),
                loc.clone(),
            ));
        }

        // Case 2: Regular struct (named fields and/or `#:..` zero-rest)
        let mut provided: Vec<Option<(usize, Expr)>> = vec![None; sdecl.fields.len()];
        let mut source_order_field_idxs: Vec<usize> = Vec::with_capacity(named_fields.len());

        for (src_pos, (fname, fexpr)) in named_fields.iter().enumerate() {
            if let Some(fidx) = sdecl.fields.iter().position(|f| f.name == *fname) {
                if provided[fidx].is_some() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: duplicate initializer for field `{}` in struct `{}`",
                        fexpr.loc, fname, sdecl.name
                    ));
                }
                let f = &sdecl.fields[fidx];
                let fty_sub = f.ty.subst_types(&tenv);
                let fe2 = if !type_mentions_tvar_set(&fty_sub, &fset) {
                    self.elab_expr(fexpr, Some(&fty_sub))?
                } else {
                    let fe2 = self.elab_expr(fexpr, None)?;
                    unify_type_vars(&fty_sub, fe2.ty_ref(), &fset, &mut tenv, loc)?;
                    let fty_after = f.ty.subst_types(&tenv);
                    if !type_mentions_tvar_set(&fty_after, &fset) {
                        check_expected(
                            fe2.ty_ref(),
                            Some(&fty_after),
                            &fe2.loc,
                            &format!("field `{}`", f.name),
                        )?;
                    }
                    fe2
                };
                provided[fidx] = Some((src_pos, fe2));
                source_order_field_idxs.push(fidx);
                continue;
            }

            // Check promoted `#:inline` union fields (e.g. `(Val #:type 1 #:i 42 #:..)`).
            let mut promoted_hit: Option<(usize, KRef, Vec<Type>, DStruct, usize)> = None;
            for (fidx, f) in sdecl.fields.iter().enumerate() {
                if !f.inline {
                    continue;
                }
                let fty_sub = f.ty.subst_types(&tenv);
                if let Type::Struct(ref ur, ref ua) = fty_sub {
                    if let Some((ucr, udecl)) = self.env.lookup_struct(ur) {
                        if udecl.layout == StructLayoutKind::Union {
                            if let Some(uf_idx) =
                                udecl.fields.iter().position(|uf| uf.name == *fname)
                            {
                                promoted_hit =
                                    Some((fidx, ucr, ua.clone(), udecl.clone(), uf_idx));
                                break;
                            }
                        }
                    }
                }
            }

            let Some((fidx, ucr, ua, udecl, uf_idx)) = promoted_hit else {
                return Err(format!(
                    "bedrock [elaborate]: {}: struct `{}` has no field `{}`",
                    fexpr.loc, sdecl.name, fname
                ));
            };
            if provided[fidx].is_some() {
                return Err(format!(
                    "bedrock [elaborate]: {}: duplicate initializer for #:inline union field `{}` (via `{}`) in struct `{}`",
                    fexpr.loc, sdecl.fields[fidx].name, fname, sdecl.name
                ));
            }
            let u_tenv: HashMap<String, Type> = udecl
                .forall
                .iter()
                .cloned()
                .zip(ua.iter().cloned())
                .collect();
            let pf_ty = udecl.fields[uf_idx].ty.subst_types(&u_tenv);
            let fe2 = if !type_mentions_tvar_set(&pf_ty, &fset) {
                self.elab_expr(fexpr, Some(&pf_ty))?
            } else {
                let fe2 = self.elab_expr(fexpr, None)?;
                unify_type_vars(&pf_ty, fe2.ty_ref(), &fset, &mut tenv, loc)?;
                fe2
            };
            let ua_after: Vec<Type> = ua.iter().map(|t| t.subst_types(&tenv)).collect();
            let u_ty = Type::Struct(ucr.clone(), ua_after.clone());
            let wrapped = Expr::new(
                ExprKind::StructMake {
                    struct_ref: ucr,
                    type_args: ua_after,
                    field_exprs: vec![fe2],
                    union_field: Some(fname.clone()),
                },
                Some(u_ty),
                fexpr.loc.clone(),
            );
            provided[fidx] = Some((src_pos, wrapped));
            source_order_field_idxs.push(fidx);
        }

        let final_targs: Vec<Type> = sdecl
            .forall
            .iter()
            .map(|tv| {
                tenv.get(tv).cloned().ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: could not infer type param `{}` for struct `{}`",
                        loc, tv, sdecl.name
                    )
                })
            })
            .collect::<Result<_, _>>()?;
        for ta in &final_targs {
            self.check_type_arg_storable(
                ta,
                loc,
                &format!("struct `{}` type argument", sdecl.name),
            )?;
        }

        let mut missing: Vec<String> = Vec::new();
        let mut final_fs: Vec<Option<Expr>> = vec![None; sdecl.fields.len()];
        for (fidx, f) in sdecl.fields.iter().enumerate() {
            let fty_final = f.ty.subst_types(&tenv);
            if let Some((_, fe2)) = provided[fidx].take() {
                check_expected(
                    fe2.ty_ref(),
                    Some(&fty_final),
                    &fe2.loc,
                    &format!("field `{}`", f.name),
                )?;
                final_fs[fidx] = Some(fe2);
            } else if zero_rest {
                let zv = self.make_zero_expr(
                    &fty_final,
                    loc,
                    &format!("omitted field `{}.{}`", sdecl.name, f.name),
                    &mut HashSet::new(),
                )?;
                final_fs[fidx] = Some(zv);
            } else {
                missing.push(f.name.clone());
            }
        }
        if !missing.is_empty() {
            return Err(format!(
                "bedrock [elaborate]: {}: missing field(s) {} in struct `{}` constructor (provide them or add `#:..` to zero-initialize omitted POD fields)",
                loc,
                missing.join(", "),
                sdecl.name
            ));
        }

        let mut elab_fs: Vec<Expr> = final_fs
            .into_iter()
            .map(|x| x.expect("all fields populated"))
            .collect();

        // Preserve strict left-to-right source evaluation order if explicit named fields
        // were given out of declaration order and any explicit argument isn't a pure literal.
        let out_of_order = source_order_field_idxs.windows(2).any(|w| w[0] > w[1]);
        let any_non_const = source_order_field_idxs
            .iter()
            .any(|&idx| !Self::is_pure_const_atom(&elab_fs[idx]));
        let sty = Type::Struct(cr.clone(), final_targs.clone());
        check_expected(&sty, expected, loc, &sdecl.name)?;

        if out_of_order && any_non_const {
            let mut bindings: Vec<LetBinding> = Vec::with_capacity(source_order_field_idxs.len());
            for &fidx in &source_order_field_idxs {
                let tmp = format!("__sf_{}", self.tmp_counter);
                self.tmp_counter += 1;
                let fty = elab_fs[fidx].ty_ref().clone();
                let floc = elab_fs[fidx].loc.clone();
                let var_ref = Expr::new(
                    ExprKind::Var {
                        name: tmp.clone(),
                        top_ref: None,
                    },
                    Some(fty.clone()),
                    floc,
                );
                let init_expr = std::mem::replace(&mut elab_fs[fidx], var_ref);
                bindings.push(LetBinding {
                    name: tmp,
                    mode: Mode::Owned,
                    ty_ann: Some(fty),
                    init: init_expr,
                });
            }
            let sm = Expr::new(
                ExprKind::StructMake {
                    struct_ref: cr,
                    type_args: final_targs,
                    field_exprs: elab_fs,
                    union_field: None,
                },
                Some(sty.clone()),
                loc.clone(),
            );
            Ok(Expr::new(
                ExprKind::Let {
                    bindings,
                    kind: LetKind::Sequential,
                    body: Box::new(sm),
                    drops: Vec::new(),
                },
                Some(sty),
                loc.clone(),
            ))
        } else {
            Ok(Expr::new(
                ExprKind::StructMake {
                    struct_ref: cr,
                    type_args: final_targs,
                    field_exprs: elab_fs,
                    union_field: None,
                },
                Some(sty),
                loc.clone(),
            ))
        }
    }

    fn check_not_foreign_drop_mut_place(&self, e: &Expr, loc: &Loc, what: &str) -> Result<(), String> {
        if self.in_unsafe {
            return Ok(());
        }
        let mut cur = e;
        loop {
            match &cur.kind {
                ExprKind::Field { target, field_name } => {
                    if let Type::Struct(sref, _) = target.ty_ref() {
                        if let Some((cref, sdecl)) = self.env.lookup_struct(sref) {
                            if self.foreign_drop_struct(&cref, sdecl) {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: {} cannot mutably access field `{}` of foreign #:drop struct `{}` outside its defining module (use its public API or `unsafe`)",
                                    loc, what, field_name, sdecl.name
                                ));
                            }
                            if sdecl.field_in_invariant(field_name) {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: {} cannot mutably access field `{}` of struct `{}` because `{}` is constrained by `#:invariant` (mutate it via `set-field!` instead)",
                                    loc, what, field_name, sdecl.name, field_name
                                ));
                            }
                        }
                    }
                    cur = target;
                }
                ExprKind::ArrayRef { target, .. } | ExprKind::SliceRef { target, .. } => {
                    cur = target;
                }
                ExprKind::Prim { op, args, .. }
                    if matches!(op.as_str(), "box-deref" | "in-deref") && !args.is_empty() =>
                {
                    cur = &args[0];
                }
                _ => return Ok(()),
            }
        }
    }

    fn infer_place_root_mode(&self, e: &Expr) -> Option<Mode> {
        match &e.kind {
            ExprKind::Var { top_ref: Some(_), .. } => Some(Mode::Ref),
            ExprKind::Var { name, top_ref: None } => self.vars.get(name).map(|v| {
                if v.is_var {
                    Mode::Mut
                } else {
                    v.mode
                }
            }),
            ExprKind::Field { target, .. } => self.infer_place_root_mode(target),
            ExprKind::Prim { op, .. } if op == "shared-deref" => Some(Mode::Ref),
            ExprKind::Prim { op, args, .. }
                if matches!(op.as_str(), "box-deref" | "in-deref") && !args.is_empty() =>
            {
                self.infer_place_root_mode(&args[0])
            }
            _ => None,
        }
    }

    fn check_type_arg_storable(&self, ta: &Type, loc: &Loc, what: &str) -> Result<(), String> {
        let lay = self.env.layout(8);
        if lay.type_contains_second_class(ta, false) {
            return Err(format!(
                "bedrock [elaborate]: {}: {} cannot contain second-class type `{}`",
                loc, what, ta
            ));
        }
        if lay.type_contains_simd_mask(ta) {
            return Err(format!(
                "bedrock [elaborate]: {}: {} cannot contain register-only SIMD mask type `{}`",
                loc, what, ta
            ));
        }
        Ok(())
    }

    fn resolve_field_path_int_ty(
        &self,
        root: &str,
        fields: &[String],
        loc: &Loc,
    ) -> Result<(u32, bool), String> {
        let Some(vb) = self.vars.get(root) else {
            return Err(format!(
                "bedrock [elaborate]: {}: unknown struct variable `{}` in index `(field ...)`",
                loc, root
            ));
        };
        if vb.is_var {
            return Err(format!(
                "bedrock [elaborate]: {}: mutable `var` `{}` cannot appear in an index `(field ...)` expression",
                loc, root
            ));
        }
        let mut cur_ty = vb.ty.clone();
        for fname in fields {
            let Type::Struct(sref, targs) = cur_ty else {
                return Err(format!(
                    "bedrock [elaborate]: {}: cannot project index field `{}` on non-struct type `{}`",
                    loc, fname, cur_ty
                ));
            };
            let Some((_, sdecl)) = self.env.lookup_struct(&sref) else {
                return Err(format!(
                    "bedrock [elaborate]: {}: unknown struct `{}` in index `(field ...)`",
                    loc, sref.name
                ));
            };
            if matches!(sdecl.layout, StructLayoutKind::Union | StructLayoutKind::Opaque) {
                return Err(format!(
                    "bedrock [elaborate]: {}: cannot project index field `{}` on #:layout union/opaque struct `{}`",
                    loc, fname, sdecl.name
                ));
            }
            let Some(fdecl) = sdecl.fields.iter().find(|f| f.name == *fname) else {
                return Err(format!(
                    "bedrock [elaborate]: {}: struct `{}` has no field `{}` in index `(field ...)`",
                    loc, sdecl.name, fname
                ));
            };
            let mut tenv = HashMap::new();
            for (tv, ta) in sdecl.forall.iter().zip(targs.iter()) {
                tenv.insert(tv.clone(), ta.clone());
            }
            cur_ty = if tenv.is_empty() {
                fdecl.ty.clone()
            } else {
                fdecl.ty.subst_types(&tenv)
            };
        }
        if let Type::Int(w, s) = cur_ty {
            Ok((w, s))
        } else {
            Err(format!(
                "bedrock [elaborate]: {}: index `(field ...)` on `{}` must have integer type, got `{}`",
                loc, root, cur_ty
            ))
        }
    }

    fn ix_infer_int_info(&self, ix: &Ix) -> Option<(u32, bool)> {
        match ix {
            Ix::Var(n, _, _) => {
                if n == CPU_FEATURES_VAR {
                    return Some((64, false));
                }
                if let Some(vb) = self.vars.get(n) {
                    if let Type::Int(w, s) = vb.ty {
                        return Some((w, s));
                    }
                }
                None
            }
            Ix::Field(f) => {
                self.resolve_field_path_int_ty(&f.root, &f.fields, &Loc::unknown()).ok()
            }
            Ix::BinOp(_, l, r, _) => self.ix_infer_int_info(l).or_else(|| self.ix_infer_int_info(r)),
            Ix::UnOp(_, a, _) => self.ix_infer_int_info(a),
            Ix::Cast(op, _, _, tw) => Some((*tw, *op == IxCastOp::Sext)),
            Ix::SizeOf(_) => Some((64, false)),
            Ix::Lit(_, _) => None,
        }
    }

    fn elab_ix(
        &mut self,
        ix: &Ix,
        expected_w: Option<u32>,
        expected_signed: Option<bool>,
        loc: &Loc,
    ) -> Result<Ix, String> {
        match ix {
            Ix::Lit(v, w) => {
                let tw = expected_w.unwrap_or(*w);
                let fits = lit_fits_width_opt(*v, tw, expected_signed);
                let final_w = if fits { tw } else { tw.max(*w).max(64) };
                Ok(Ix::Lit(*v, final_w))
            }
            Ix::Var(n, _, _) => {
                if n == CPU_FEATURES_VAR {
                    return Ok(Ix::Var(n.clone(), 64, false));
                }
                if let Some(vb) = self.vars.get(n) {
                    if vb.mode == Mode::Mut || vb.is_var {
                        return Err(format!(
                            "bedrock [elaborate]: {}: mutable variable `{}` cannot appear in an index expression or contract (snapshot into an immutable `let` first)",
                            loc, n
                        ));
                    }
                    if let Type::Int(w, s) = vb.ty {
                        return Ok(Ix::Var(n.clone(), w, s));
                    }
                    return Err(format!(
                        "bedrock [elaborate]: {}: index variable `{}` must have integer type, got `{}`",
                        loc, n, vb.ty
                    ));
                }
                if let Some((_, cdecl)) = self.env.lookup_const(&KRef::local(n)) {
                    if let (Type::Int(w, _), ExprKind::Int(val)) = (&cdecl.ty, &cdecl.init.kind) {
                        let tw = expected_w.unwrap_or(*w);
                        let fits = lit_fits_width_opt(*val, tw, expected_signed);
                        let final_w = if fits { tw } else { tw.max(*w).max(64) };
                        return Ok(Ix::Lit(*val, final_w));
                    }
                }
                Err(format!(
                    "bedrock [elaborate]: {}: unknown index variable `{}`",
                    loc, n
                ))
            }
            Ix::Field(f) => {
                let (w, s) = self.resolve_field_path_int_ty(&f.root, &f.fields, loc)?;
                Ok(Ix::field(f.root.clone(), f.fields.clone(), w, s))
            }
            Ix::BinOp(op, l, r, _) => {
                let li = self.ix_infer_int_info(l);
                let ri = self.ix_infer_int_info(r);
                if let (Some((lw, ls)), Some((rw, rs))) = (li, ri) {
                    if lw != rw {
                        return Err(format!(
                            "bedrock [elaborate]: {}: index `{:?}` width mismatch: {}-bit vs {}-bit",
                            loc, op, lw, rw
                        ));
                    }
                    if ls != rs {
                        return Err(format!(
                            "bedrock [elaborate]: {}: index `{:?}` signedness mismatch",
                            loc, op
                        ));
                    }
                }
                let (w, s_opt) = match (li, ri) {
                    (Some((lw, ls)), _) => (lw, Some(ls)),
                    (None, Some((rw, rs))) => (rw, Some(rs)),
                    (None, None) => (expected_w.unwrap_or(64), expected_signed),
                };
                let l2 = self.elab_ix(l, Some(w), s_opt, loc)?;
                let r2 = self.elab_ix(r, Some(w), s_opt, loc)?;
                let actual_op = if *op == IxBinOp::LShr && s_opt == Some(true) {
                    IxBinOp::AShr
                } else {
                    *op
                };
                Ok(Ix::BinOp(actual_op, Box::new(l2), Box::new(r2), w))
            }
            Ix::UnOp(op, a, _) => {
                let ai = self.ix_infer_int_info(a);
                let (w, s_opt) = match ai {
                    Some((aw, as_)) => (aw, Some(as_)),
                    None => (expected_w.unwrap_or(64), expected_signed),
                };
                let a2 = self.elab_ix(a, Some(w), s_opt, loc)?;
                Ok(Ix::UnOp(*op, Box::new(a2), w))
            }
            Ix::Cast(op, a, _, to_w) => {
                let a2 = self.elab_ix(a, None, None, loc)?;
                let fw = a2.width();
                Ok(Ix::Cast(*op, Box::new(a2), fw, *to_w))
            }
            Ix::SizeOf(ty) => {
                let ty2 = self.elab_type(ty, loc)?;
                let lay = self.env.layout(8);
                if lay.type_contains_simd_mask(&ty2) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: cannot take `sizeof` register-only SIMD mask type `{}`",
                        loc, ty2
                    ));
                }
                if !type_has_tvar(&ty2) {
                    if let Ok(false) = lay.type_size_target_dependent(&ty2) {
                        if let Ok(sz) = lay.type_size(&ty2) {
                            let tw = expected_w.unwrap_or(64);
                            let sz_i = sz as i128;
                            let fits = lit_fits_width_opt(sz_i, tw, expected_signed);
                            let final_w = if fits { tw } else { tw.max(64) };
                            return Ok(Ix::Lit(sz_i, final_w));
                        }
                    }
                }
                Ok(Ix::SizeOf(Box::new(ty2)))
            }
        }
    }

    fn elab_ip(&mut self, ip: &Ip, loc: &Loc) -> Result<Ip, String> {
        match ip {
            Ip::Bool(b) => Ok(Ip::Bool(*b)),
            Ip::Cmp(op, l, r, _) => {
                let li = self.ix_infer_int_info(l);
                let ri = self.ix_infer_int_info(r);
                if let (Some((lw, ls)), Some((rw, rs))) = (li, ri) {
                    if lw != rw {
                        return Err(format!(
                            "bedrock [elaborate]: {}: index comparison width mismatch: {}-bit vs {}-bit",
                            loc, lw, rw
                        ));
                    }
                    if ls != rs {
                        return Err(format!(
                            "bedrock [elaborate]: {}: index comparison signedness mismatch in `{}`",
                            loc, ip
                        ));
                    }
                }
                let (w, signed) = match (li, ri) {
                    (Some((lw, ls)), _) => (lw, ls),
                    (None, Some((rw, rs))) => (rw, rs),
                    (None, None) => (64, false),
                };
                let l2 = self.elab_ix(l, Some(w), Some(signed), loc)?;
                let r2 = self.elab_ix(r, Some(w), Some(signed), loc)?;
                Ok(Ip::Cmp(*op, l2, r2, signed))
            }
            Ip::And(ps) => {
                let mut out = Vec::with_capacity(ps.len());
                for p in ps {
                    out.push(self.elab_ip(p, loc)?);
                }
                Ok(Ip::And(out))
            }
            Ip::Or(ps) => {
                let mut out = Vec::with_capacity(ps.len());
                for p in ps {
                    out.push(self.elab_ip(p, loc)?);
                }
                Ok(Ip::Or(out))
            }
            Ip::Not(p) => Ok(Ip::Not(Box::new(self.elab_ip(p, loc)?))),
            Ip::NoOvf(op, l, r, _, _) => {
                let li = self.ix_infer_int_info(l);
                let ri = self.ix_infer_int_info(r);
                if let (Some((lw, ls)), Some((rw, rs))) = (li, ri) {
                    if lw != rw {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `no-ovf` width mismatch: {}-bit vs {}-bit",
                            loc, lw, rw
                        ));
                    }
                    if ls != rs {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `no-ovf` signedness mismatch in `{}`",
                            loc, ip
                        ));
                    }
                }
                let (w, signed) = match (li, ri) {
                    (Some((lw, ls)), _) => (lw, ls),
                    (None, Some((rw, rs))) => (rw, rs),
                    (None, None) => (64, false),
                };
                let l2 = self.elab_ix(l, Some(w), Some(signed), loc)?;
                let r2 = self.elab_ix(r, Some(w), Some(signed), loc)?;
                Ok(Ip::NoOvf(*op, l2, r2, w, signed))
            }
        }
    }

    fn elab_type(&mut self, ty: &Type, loc: &Loc) -> Result<Type, String> {
        self.elab_type_inner(ty, false, loc)
    }

    fn elab_type_inner(&mut self, ty: &Type, defer_ix: bool, loc: &Loc) -> Result<Type, String> {
        match ty {
            Type::Int(_, _)
            | Type::Bool
            | Type::F64
            | Type::Unit
            | Type::Never
            | Type::AtomicU64 => Ok(ty.clone()),
            Type::Var(name) => {
                if self.type_vars.contains(name) {
                    Ok(Type::Var(name.clone()))
                } else if let Some((sref, sdecl)) = self.env.lookup_struct(&KRef::local(name)) {
                    if !sdecl.forall.is_empty() {
                        return Err(format!(
                            "bedrock [elaborate]: {}: struct `{}` expects {} type argument(s), got 0",
                            loc,
                            sdecl.name,
                            sdecl.forall.len()
                        ));
                    }
                    Ok(Type::Struct(sref, Vec::new()))
                } else if let Some((uref, udecl)) = self.env.lookup_union(&KRef::local(name)) {
                    if !udecl.forall.is_empty() {
                        return Err(format!(
                            "bedrock [elaborate]: {}: union `{}` expects {} type argument(s), got 0",
                            loc,
                            udecl.name,
                            udecl.forall.len()
                        ));
                    }
                    Ok(Type::Union(uref, Vec::new()))
                } else {
                    Err(format!(
                        "bedrock [elaborate]: {}: unknown type variable or type `{}`",
                        loc, name
                    ))
                }
            }
            Type::Slice(e, len) => {
                let e2 = self.elab_type_inner(e, defer_ix, loc)?;
                self.check_type_arg_storable(&e2, loc, "slice element")?;
                let ix2 = if defer_ix {
                    (**len).clone()
                } else {
                    let raw = self.elab_ix(len, Some(64), Some(false), loc)?;
                    let info = self.ix_infer_int_info(&raw);
                    if let Some((_, true)) = info {
                        return Err(format!(
                            "bedrock [elaborate]: {}: slice length `{}` must have unsigned integer type",
                            loc, raw
                        ));
                    }
                    if let Ix::Lit(v, _) = &raw {
                        if *v < 0 {
                            return Err(format!(
                                "bedrock [elaborate]: {}: slice length cannot be negative: {}",
                                loc, v
                            ));
                        }
                    }
                    match info {
                        Some((iw, _)) if iw < 64 => Ix::Cast(IxCastOp::Zext, Box::new(raw), iw, 64),
                        _ => raw,
                    }
                };
                Ok(Type::Slice(Box::new(e2), Box::new(ix2)))
            }
            Type::Array(e, n) => {
                let e2 = self.elab_type_inner(e, defer_ix, loc)?;
                self.check_type_arg_storable(&e2, loc, "array element")?;
                Ok(Type::Array(Box::new(e2), *n))
            }
            Type::Simd(e, lanes) => {
                let e2 = self.elab_type_inner(e, defer_ix, loc)?;
                let res = Type::Simd(Box::new(e2), *lanes);
                let is_var_elem = matches!(&res, Type::Simd(elem, _) if matches!(**elem, Type::Var(_)));
                if !is_var_elem && !res.is_valid_simd() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: invalid SIMD type `{}`: expected 16- or 32-byte vector of integer/f64 lanes, or `(Simd bool N)` with N in {{2,4,8,16,32}}",
                        loc, res
                    ));
                }
                Ok(res)
            }
            Type::Struct(r, args) => {
                if let Some((cr, sdecl)) = self.env.lookup_struct(r) {
                    let sname = sdecl.name.clone();
                    let expected_n = sdecl.forall.len();
                    if args.len() != expected_n {
                        return Err(format!(
                            "bedrock [elaborate]: {}: struct `{}` expects {} type argument(s), got {}",
                            loc,
                            sname,
                            expected_n,
                            args.len()
                        ));
                    }
                    let mut ea = Vec::with_capacity(args.len());
                    for a in args {
                        let a2 = self.elab_type_inner(a, defer_ix, loc)?;
                        self.check_type_arg_storable(
                            &a2,
                            loc,
                            &format!("struct `{}` type argument", sname),
                        )?;
                        ea.push(a2);
                    }
                    Ok(Type::Struct(cr, ea))
                } else if let Some((cr, udecl)) = self.env.lookup_union(r) {
                    let uname = udecl.name.clone();
                    let expected_n = udecl.forall.len();
                    if args.len() != expected_n {
                        return Err(format!(
                            "bedrock [elaborate]: {}: union `{}` expects {} type argument(s), got {}",
                            loc,
                            uname,
                            expected_n,
                            args.len()
                        ));
                    }
                    let mut ea = Vec::with_capacity(args.len());
                    for a in args {
                        let a2 = self.elab_type_inner(a, defer_ix, loc)?;
                        self.check_type_arg_storable(
                            &a2,
                            loc,
                            &format!("union `{}` type argument", uname),
                        )?;
                        ea.push(a2);
                    }
                    Ok(Type::Union(cr, ea))
                } else {
                    Err(format!(
                        "bedrock [elaborate]: {}: unknown struct `{}`",
                        loc, r.name
                    ))
                }
            }
            Type::Union(r, args) => {
                let (cr, udecl) = self.env.lookup_union(r).ok_or_else(|| {
                    format!("bedrock [elaborate]: {}: unknown union `{}`", loc, r.name)
                })?;
                let uname = udecl.name.clone();
                let expected_n = udecl.forall.len();
                if args.len() != expected_n {
                    return Err(format!(
                        "bedrock [elaborate]: {}: union `{}` expects {} type argument(s), got {}",
                        loc,
                        uname,
                        expected_n,
                        args.len()
                    ));
                }
                let mut ea = Vec::with_capacity(args.len());
                for a in args {
                    let a2 = self.elab_type_inner(a, defer_ix, loc)?;
                    self.check_type_arg_storable(
                        &a2,
                        loc,
                        &format!("union `{}` type argument", uname),
                    )?;
                    ea.push(a2);
                }
                Ok(Type::Union(cr, ea))
            }
            Type::Ptr(e) => {
                let e2 = self.elab_type_inner(e, defer_ix, loc)?;
                self.check_type_arg_storable(&e2, loc, "Ptr target")?;
                Ok(Type::Ptr(Box::new(e2)))
            }
            Type::Box(e) => {
                let e2 = self.elab_type_inner(e, defer_ix, loc)?;
                self.check_type_arg_storable(&e2, loc, "Box element")?;
                Ok(Type::Box(Box::new(e2)))
            }
            Type::MaybeUninit(e) => {
                let e2 = self.elab_type_inner(e, defer_ix, loc)?;
                self.check_type_arg_storable(&e2, loc, "MaybeUninit element")?;
                Ok(Type::MaybeUninit(Box::new(e2)))
            }
            Type::Shared(e) => {
                let e2 = self.elab_type_inner(e, defer_ix, loc)?;
                self.check_type_arg_storable(&e2, loc, "Shared element")?;
                Ok(Type::Shared(Box::new(e2)))
            }
            Type::Arena(r) => {
                if !self.regions.contains(r) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: unknown arena region `{}`",
                        loc, r
                    ));
                }
                Ok(Type::Arena(r.clone()))
            }
            Type::In(r, e) => {
                if !self.regions.contains(r) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: unknown arena region `{}`",
                        loc, r
                    ));
                }
                let e2 = self.elab_type_inner(e, defer_ix, loc)?;
                let chk = match &e2 {
                    Type::Slice(se, _) => se.as_ref(),
                    other => other,
                };
                self.check_type_arg_storable(chk, loc, "In element")?;
                Ok(Type::In(r.clone(), Box::new(e2)))
            }
            Type::AtomicPtr(e) => {
                let e2 = self.elab_type_inner(e, defer_ix, loc)?;
                self.check_type_arg_storable(&e2, loc, "AtomicPtr target")?;
                Ok(Type::AtomicPtr(Box::new(e2)))
            }
            Type::Actor(r) => {
                let (cr, _) = self.env.lookup_actor(r).ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: unknown actor type `{}`",
                        loc, r.name
                    )
                })?;
                Ok(Type::Actor(cr))
            }
            Type::Fn(ps, ret, no_suspend) => {
                if defer_ix {
                    let mut eps = Vec::with_capacity(ps.len());
                    for p in ps {
                        eps.push(KParam {
                            name: p.name.clone(),
                            mode: p.mode,
                            ty: self.elab_type_inner(&p.ty, true, loc)?,
                        });
                    }
                    let ret2 = self.elab_type_inner(ret, true, loc)?;
                    return Ok(Type::Fn(eps, Box::new(ret2), *no_suspend));
                }
                let saved_vars = self.vars.clone();
                let res = (|| -> Result<Type, String> {
                    let (_, eps) = self.elab_params(ps, &[], loc)?;
                    let ret2 = self.elab_type_inner(ret, false, loc)?;
                    if self.env.layout(8).type_contains_second_class(&ret2, true) {
                        return Err(format!(
                            "bedrock [elaborate]: {}: Fn return type cannot be second-class `{}`",
                            loc, ret2
                        ));
                    }
                    Ok(Type::Fn(eps, Box::new(ret2), *no_suspend))
                })();
                self.vars = saved_vars;
                res
            }
            Type::CFn(ps, ret) => {
                let mut eps = Vec::with_capacity(ps.len());
                for p in ps {
                    let p2 = self.elab_type_inner(p, defer_ix, loc)?;
                    if !is_valid_cfn_param_ty(&p2, true) {
                        return Err(format!(
                            "bedrock [elaborate]: {}: CFn parameter type `{}` is not a C-ABI scalar, pointer, or CFn",
                            loc, p2
                        ));
                    }
                    eps.push(p2);
                }
                let ret2 = self.elab_type_inner(ret, defer_ix, loc)?;
                if !is_valid_cfn_ret_ty(&ret2, true) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: CFn return type `{}` is not Unit, a C-ABI scalar, pointer, or CFn",
                        loc, ret2
                    ));
                }
                Ok(Type::CFn(eps, Box::new(ret2)))
            }
        }
    }

    fn elab_params(
        &mut self,
        params: &[KParam],
        ghosts: &[KGhost],
        loc: &Loc,
    ) -> Result<(Vec<KGhost>, Vec<KParam>), String> {
        let mut elab_ghosts = Vec::with_capacity(ghosts.len());
        for g in ghosts {
            let gty = self.elab_type(&g.ty, loc)?;
            if !gty.is_int() {
                return Err(format!(
                    "bedrock [elaborate]: {}: ghost parameter `{}` must have integer type, got `{}`",
                    loc, g.name, gty
                ));
            }
            self.bind_var(g.name.clone(), Mode::Owned, gty.clone(), false, true);
            elab_ghosts.push(KGhost {
                name: g.name.clone(),
                ty: gty,
            });
        }
        // Pass A: elaborate param types deferring slice index resolution so forward refs resolve
        let mut pre_params = Vec::with_capacity(params.len());
        for p in params {
            let ty = self.elab_type_inner(&p.ty, true, loc)?;
            pre_params.push(KParam {
                name: p.name.clone(),
                mode: p.mode,
                ty,
            });
        }
        for p in &pre_params {
            self.bind_var(p.name.clone(), p.mode, p.ty.clone(), false, false);
        }
        // Pass B: resolve slice lengths & validate parameter modes
        let mut final_params = Vec::with_capacity(pre_params.len());
        for p in &pre_params {
            let ty2 = self.elab_type_inner(&p.ty, false, loc)?;
            if matches!(ty2, Type::Slice(_, _)) && p.mode == Mode::Owned {
                return Err(format!(
                    "bedrock [elaborate]: {}: parameter `{}` of unsized type `{}` must be passed as (Ref ...) or (Mut ...)",
                    loc, p.name, ty2
                ));
            }
            if ty2.is_simd_mask() && matches!(p.mode, Mode::Ref | Mode::Mut) {
                return Err(format!(
                    "bedrock [elaborate]: {}: parameter `{}` of register-only SIMD mask type `{}` must be passed by value",
                    loc, p.name, ty2
                ));
            }
            final_params.push(KParam {
                name: p.name.clone(),
                mode: p.mode,
                ty: ty2,
            });
        }
        for p in &final_params {
            self.bind_var(p.name.clone(), p.mode, p.ty.clone(), false, false);
        }
        Ok((elab_ghosts, final_params))
    }

    fn expr_as_ix(&self, e: &Expr) -> Option<Ix> {
        match &e.kind {
            ExprKind::Int(v) => {
                let w = match e.ty {
                    Some(Type::Int(w, _)) => w,
                    _ => 64,
                };
                Some(Ix::Lit(*v, w))
            }
            ExprKind::Var { name, top_ref } => {
                if let Some(tr) = top_ref {
                    if let Some((_, cd)) = self.env.lookup_const(tr) {
                        if let (Type::Int(w, _), ExprKind::Int(v)) = (&cd.ty, &cd.init.kind) {
                            return Some(Ix::Lit(*v, *w));
                        }
                    }
                    return None;
                }
                if let Some(vb) = self.vars.get(name) {
                    if vb.mode == Mode::Mut || vb.is_var {
                        return None;
                    }
                }
                if let Some(Type::Int(w, s)) = e.ty {
                    return Some(Ix::Var(name.clone(), w, s));
                }
                None
            }
            ExprKind::Prim { op, args, .. } if args.len() == 2 => {
                let iop = match op.as_str() {
                    "+" | "+!" => IxBinOp::Add,
                    "-" | "-!" => IxBinOp::Sub,
                    "*" | "*!" => IxBinOp::Mul,
                    "bitand" => IxBinOp::BitAnd,
                    "bitor" => IxBinOp::BitOr,
                    "bitxor" => IxBinOp::BitXor,
                    "shl" => IxBinOp::Shl,
                    "shr" => match e.ty {
                        Some(Type::Int(_, true)) => IxBinOp::AShr,
                        _ => IxBinOp::LShr,
                    },
                    _ => return None,
                };
                let w = match e.ty {
                    Some(Type::Int(w, _)) => w,
                    _ => 64,
                };
                Some(Ix::BinOp(
                    iop,
                    Box::new(self.expr_as_ix(&args[0])?),
                    Box::new(self.expr_as_ix(&args[1])?),
                    w,
                ))
            }
            ExprKind::Prim { op, type_arg, args, .. } if args.len() == 1 => {
                match op.as_str() {
                    "bitnot" | "neg" => {
                        let w = match e.ty {
                            Some(Type::Int(w, _)) => w,
                            _ => return None,
                        };
                        let uop = if op == "bitnot" {
                            IxUnOp::BitNot
                        } else {
                            IxUnOp::Neg
                        };
                        Some(Ix::UnOp(uop, Box::new(self.expr_as_ix(&args[0])?), w))
                    }
                    "zext" | "sext" | "trunc" => {
                        let Some(Type::Int(to_w, _)) = type_arg else {
                            return None;
                        };
                        let Some(Type::Int(from_w, _)) = args[0].ty else {
                            return None;
                        };
                        let cop = match op.as_str() {
                            "zext" => IxCastOp::Zext,
                            "sext" => IxCastOp::Sext,
                            _ => IxCastOp::Trunc,
                        };
                        Some(Ix::Cast(
                            cop,
                            Box::new(self.expr_as_ix(&args[0])?),
                            from_w,
                            *to_w,
                        ))
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn infer_loop_var_hint(
        &self,
        var_name: &str,
        invariant: Option<&Ip>,
        decreases: Option<&Ix>,
        body: &Expr,
        expected: Option<&Type>,
    ) -> Type {
        fn from_ix(ctx: &ElabCtx<'_>, var_name: &str, ix: &Ix) -> Option<Type> {
            match ix {
                Ix::BinOp(_, l, r, _) => {
                    if matches!(l.as_ref(), Ix::Var(n, _, _) if n == var_name) {
                        ctx.ix_infer_int_info(r).map(|(w, s)| Type::Int(w, s))
                    } else if matches!(r.as_ref(), Ix::Var(n, _, _) if n == var_name) {
                        ctx.ix_infer_int_info(l).map(|(w, s)| Type::Int(w, s))
                    } else {
                        from_ix(ctx, var_name, l).or_else(|| from_ix(ctx, var_name, r))
                    }
                }
                Ix::UnOp(_, a, _) | Ix::Cast(_, a, _, _) => from_ix(ctx, var_name, a),
                _ => None,
            }
        }
        fn from_ip(ctx: &ElabCtx<'_>, var_name: &str, ip: &Ip) -> Option<Type> {
            match ip {
                Ip::Cmp(_, Ix::Var(n1, _, _), r, _) if n1 == var_name => {
                    ctx.ix_infer_int_info(r).map(|(w, s)| Type::Int(w, s))
                }
                Ip::Cmp(_, l, Ix::Var(n2, _, _), _) if n2 == var_name => {
                    ctx.ix_infer_int_info(l).map(|(w, s)| Type::Int(w, s))
                }
                Ip::And(ps) | Ip::Or(ps) => ps.iter().find_map(|p| from_ip(ctx, var_name, p)),
                Ip::Not(p) => from_ip(ctx, var_name, p),
                _ => None,
            }
        }
        fn guess_expr_int_ty(ctx: &ElabCtx<'_>, e: &Expr) -> Option<Type> {
            match &e.kind {
                ExprKind::Var { name, top_ref: None } => ctx.vars.get(name).and_then(|vb| {
                    if vb.ty.is_int() {
                        Some(vb.ty.clone())
                    } else {
                        None
                    }
                }),
                ExprKind::Prim { op, type_arg, .. } => match op.as_str() {
                    "zext" | "sext" | "trunc" | "load-le" | "load-be" => {
                        type_arg.as_ref().filter(|t| t.is_int()).cloned()
                    }
                    "simd-movemask" | "simd-mask-count" => Some(Type::U64),
                    _ => None,
                },
                _ => None,
            }
        }
        fn from_expr(
            ctx: &ElabCtx<'_>,
            var_name: &str,
            e: &Expr,
            expected: Option<&Type>,
        ) -> Option<Type> {
            match &e.kind {
                ExprKind::Var { name, top_ref: None } if name == var_name => {
                    expected.filter(|t| t.is_int()).cloned()
                }
                ExprKind::If { cond, then_br, else_br } => from_expr(ctx, var_name, cond, expected)
                    .or_else(|| from_expr(ctx, var_name, then_br, expected))
                    .or_else(|| from_expr(ctx, var_name, else_br, expected)),
                ExprKind::Switch { target, arms, default } => from_expr(ctx, var_name, target, None)
                    .or_else(|| arms.iter().find_map(|a| from_expr(ctx, var_name, &a.body, expected)))
                    .or_else(|| from_expr(ctx, var_name, default, expected)),
                ExprKind::Prim { op, args, .. }
                    if args.len() == 2
                        && matches!(
                            op.as_str(),
                            "=" | "!=" | "<" | "<=" | ">" | ">=" | "+" | "-" | "*" | "+!" | "-!"
                                | "*!" | "bitand" | "bitor" | "bitxor"
                        ) =>
                {
                    if matches!(&args[0].kind, ExprKind::Var { name, top_ref: None } if name == var_name) {
                        guess_expr_int_ty(ctx, &args[1])
                    } else if matches!(&args[1].kind, ExprKind::Var { name, top_ref: None } if name == var_name) {
                        guess_expr_int_ty(ctx, &args[0])
                    } else {
                        from_expr(ctx, var_name, &args[0], expected)
                            .or_else(|| from_expr(ctx, var_name, &args[1], expected))
                    }
                }
                ExprKind::Begin(es) => es.iter().find_map(|x| from_expr(ctx, var_name, x, expected)),
                ExprKind::Let { body, .. } => from_expr(ctx, var_name, body, expected),
                ExprKind::Recur { args, .. } => {
                    args.iter().find_map(|x| from_expr(ctx, var_name, x, expected))
                }
                ExprKind::Break { expr, .. } | ExprKind::Return(expr) => {
                    from_expr(ctx, var_name, expr, expected)
                }
                _ => None,
            }
        }
        invariant
            .and_then(|inv| from_ip(self, var_name, inv))
            .or_else(|| decreases.and_then(|dec| from_ix(self, var_name, dec)))
            .or_else(|| from_expr(self, var_name, body, expected))
            .unwrap_or(Type::I64)
    }

    fn elab_expr(&mut self, e: &Expr, expected: Option<&Type>) -> Result<Expr, String> {
        let loc = &e.loc;
        match &e.kind {
            ExprKind::Int(v) => {
                let ty = if let Some(hint @ Type::Int(_, _)) = &e.ty {
                    check_expected(hint, expected, loc, "typed integer literal")?;
                    hint.clone()
                } else if let Some(exp) = expected {
                    if let Type::Int(_, _) = exp {
                        exp.clone()
                    } else {
                        return Err(format!(
                            "bedrock [elaborate]: {}: integer literal {} does not match expected type `{}`",
                            loc, v, exp
                        ));
                    }
                } else {
                    Type::I64
                };
                Ok(Expr::new(ExprKind::Int(*v), Some(ty), loc.clone()))
            }
            ExprKind::Float(v) => {
                check_expected(&Type::F64, expected, loc, "float literal")?;
                Ok(Expr::new(ExprKind::Float(*v), Some(Type::F64), loc.clone()))
            }
            ExprKind::Bool(b) => {
                check_expected(&Type::Bool, expected, loc, "bool literal")?;
                Ok(Expr::new(ExprKind::Bool(*b), Some(Type::Bool), loc.clone()))
            }
            ExprKind::Unit => {
                check_expected(&Type::Unit, expected, loc, "void")?;
                Ok(Expr::new(ExprKind::Unit, Some(Type::Unit), loc.clone()))
            }
            ExprKind::SizeOf(raw_ty) => {
                let ty = self.elab_type(raw_ty, loc)?;
                let lay = self.env.layout(8);
                if lay.type_contains_simd_mask(&ty) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: cannot take `sizeof` register-only SIMD mask type `{}`",
                        loc, ty
                    ));
                }
                let res_ty = match expected {
                    Some(t @ Type::Int(_, _)) => t.clone(),
                    _ => Type::U64,
                };
                check_expected(&res_ty, expected, loc, "sizeof")?;
                if !type_has_tvar(&ty) {
                    if let Ok(false) = lay.type_size_target_dependent(&ty) {
                        if let Ok(sz) = lay.type_size(&ty) {
                            return Ok(Expr::new(
                                ExprKind::Int(sz as i128),
                                Some(res_ty),
                                loc.clone(),
                            ));
                        }
                    }
                }
                Ok(Expr::new(ExprKind::SizeOf(ty), Some(res_ty), loc.clone()))
            }
            ExprKind::StaticRef { global_ref } => {
                let (cr, g) = self.env.lookup_global(global_ref).ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: unknown static `{}`",
                        loc, global_ref.name
                    )
                })?;
                if g.scope != GlobalScope::Static {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `static-ref` cannot be used on thread-local `{}` (use `tls-get` / `tls-set!`)",
                        loc, g.name
                    ));
                }
                let gty = g.ty.clone();
                check_expected(&gty, expected, loc, &g.name)?;
                Ok(Expr::new(
                    ExprKind::StaticRef { global_ref: cr },
                    Some(gty),
                    loc.clone(),
                ))
            }
            ExprKind::TlsGet { global_ref } => {
                let (cr, g) = self.env.lookup_global(global_ref).ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: unknown thread-local `{}`",
                        loc, global_ref.name
                    )
                })?;
                if g.scope != GlobalScope::ThreadLocal {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `tls-get` cannot be used on static `{}` (use `static-ref`)",
                        loc, g.name
                    ));
                }
                let gty = g.ty.clone();
                check_expected(&gty, expected, loc, &g.name)?;
                Ok(Expr::new(
                    ExprKind::TlsGet { global_ref: cr },
                    Some(gty),
                    loc.clone(),
                ))
            }
            ExprKind::TlsSet { global_ref, val } => {
                let (cr, g) = self.env.lookup_global(global_ref).ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: unknown thread-local `{}`",
                        loc, global_ref.name
                    )
                })?;
                if g.scope != GlobalScope::ThreadLocal {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `tls-set!` cannot be used on static `{}` (use `static-ref` with atomic operations)",
                        loc, g.name
                    ));
                }
                let gty = g.ty.clone();
                let v2 = self.elab_expr(val, Some(&gty))?;
                check_expected(&Type::Unit, expected, loc, "tls-set!")?;
                Ok(Expr::new(
                    ExprKind::TlsSet {
                        global_ref: cr,
                        val: Box::new(v2),
                    },
                    Some(Type::Unit),
                    loc.clone(),
                ))
            }
            ExprKind::CfnRef { callee } => {
                let (cr, decl) = self.env.lookup_fn(callee).ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: `cfn-ref` unknown function `{}`",
                        loc, callee.name
                    )
                })?;
                let (params, ret_ty) = match decl {
                    FnCalleeDecl::Fn(f) => {
                        if !f.forall.is_empty() || !f.regions.is_empty() || !f.ghosts.is_empty() {
                            return Err(format!(
                                "bedrock [elaborate]: {}: `cfn-ref` target `{}` must be monomorphic with no type, region, or ghost parameters",
                                loc, f.name
                            ));
                        }
                        if f.attrs.cc != CallConv::Default {
                            return Err(format!(
                                "bedrock [elaborate]: {}: `cfn-ref` target `{}` cannot use non-default calling convention `{:?}`",
                                loc, f.name, f.attrs.cc
                            ));
                        }
                        if !f.effects.is_empty() {
                            return Err(format!(
                                "bedrock [elaborate]: {}: `cfn-ref` target `{}` cannot have unhandled effects",
                                loc, f.name
                            ));
                        }
                        (&f.params, &f.ret_ty)
                    }
                    FnCalleeDecl::ExportC(ex) => (&ex.params, &ex.ret_ty),
                    FnCalleeDecl::ImportC(im) => {
                        if !im.effects.is_empty() {
                            return Err(format!(
                                "bedrock [elaborate]: {}: `cfn-ref` target `{}` cannot have effects",
                                loc, im.name
                            ));
                        }
                        (&im.params, &im.ret_ty)
                    }
                };
                let mut ptys = Vec::with_capacity(params.len());
                for p in params {
                    if p.mode != Mode::Owned {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `cfn-ref` target `{}` parameter `{}` must be owned (not Ref/Mut); use `(Ptr T)` for C pointers",
                            loc, cr.name, p.name
                        ));
                    }
                    if !is_valid_cfn_param_ty(&p.ty, false) {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `cfn-ref` target `{}` parameter `{}` has non-C-ABI type `{}`",
                            loc, cr.name, p.name, p.ty
                        ));
                    }
                    ptys.push(p.ty.clone());
                }
                if !is_valid_cfn_ret_ty(ret_ty, false) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `cfn-ref` target `{}` has non-C-ABI return type `{}`",
                        loc, cr.name, ret_ty
                    ));
                }
                let cfn_ty = Type::CFn(ptys, Box::new(ret_ty.clone()));
                check_expected(&cfn_ty, expected, loc, "cfn-ref")?;
                Ok(Expr::new(
                    ExprKind::CfnRef { callee: cr },
                    Some(cfn_ty),
                    loc.clone(),
                ))
            }
            ExprKind::Var { name, top_ref } => {
                if let Some(vb) = self.vars.get(name) {
                    if vb.is_ghost {
                        return Err(format!(
                            "bedrock [elaborate]: {}: ghost variable `{}` cannot be used at runtime",
                            loc, name
                        ));
                    }
                    let ty = vb.ty.clone();
                    check_expected(&ty, expected, loc, name)?;
                    return Ok(Expr::new(
                        ExprKind::Var {
                            name: name.clone(),
                            top_ref: None,
                        },
                        Some(ty),
                        loc.clone(),
                    ));
                }
                let lookup_ref = top_ref
                    .as_ref()
                    .cloned()
                    .unwrap_or_else(|| KRef::local(name));
                if let Some((cr, cd)) = self.env.lookup_const(&lookup_ref) {
                    let cty = cd.ty.clone();
                    check_expected(&cty, expected, loc, name)?;
                    return Ok(Expr::new(
                        ExprKind::Var {
                            name: name.clone(),
                            top_ref: Some(cr),
                        },
                        Some(cty),
                        loc.clone(),
                    ));
                }
                if let Some((fref, _)) = self.env.lookup_fn(&lookup_ref) {
                    if let Some(exp_fn @ Type::Fn(_, _, _)) = expected {
                        return self.eta_expand_fn_ref(&fref, exp_fn, &HashSet::new(), loc);
                    }
                    return Err(format!(
                        "bedrock [elaborate]: {}: function `{}` cannot be used as a first-class value; it may only be passed where a `(Fn ...)` type is expected",
                        loc, name
                    ));
                }
                Err(format!(
                    "bedrock [elaborate]: {}: unbound identifier `{}`",
                    loc, name
                ))
            }
            ExprKind::Let {
                bindings,
                kind,
                body,
                ..
            } => {
                let saved_vars = self.vars.clone();
                let mut elab_bs = Vec::with_capacity(bindings.len());
                let is_var = *kind == LetKind::Var;
                let seq = *kind != LetKind::Parallel;
                let mut pending = Vec::new();
                for b in bindings {
                    let ann = match &b.ty_ann {
                        Some(t) => Some(self.elab_type(t, &b.init.loc)?),
                        None => None,
                    };
                    let init2 = self.elab_expr(&b.init, ann.as_ref())?;
                    let bty = ann.unwrap_or_else(|| init2.ty_ref().clone());
                    if is_var {
                        if self.env.layout(8).type_contains_second_class(&bty, true) {
                            self.vars = saved_vars;
                            return Err(format!(
                                "bedrock [elaborate]: {}: mutable `var` binding `{}` cannot have second-class type `{}`",
                                init2.loc, b.name, bty
                            ));
                        }
                        if matches!(&init2.kind, ExprKind::Prim { op, .. } if op == "epoch-load") {
                            self.vars = saved_vars;
                            return Err(format!(
                                "bedrock [elaborate]: {}: cannot bind borrowed `epoch-load` result into mutable `var` `{}`; use `let` or `(retain (epoch-load ...))`",
                                init2.loc, b.name
                            ));
                        }
                    }
                    let mode = if is_var { Mode::Mut } else { Mode::Owned };
                    if seq {
                        self.bind_var(b.name.clone(), mode, bty.clone(), is_var, false);
                    } else {
                        pending.push((b.name.clone(), mode, bty.clone()));
                    }
                    elab_bs.push(LetBinding {
                        name: b.name.clone(),
                        mode: Mode::Owned,
                        ty_ann: Some(bty),
                        init: init2,
                    });
                }
                if !seq {
                    for (n, m, t) in pending {
                        self.bind_var(n, m, t, is_var, false);
                    }
                }
                let body2 = self.elab_expr(body, expected);
                self.vars = saved_vars;
                let body2 = body2?;
                let res_ty = body2.ty_ref().clone();
                Ok(Expr::new(
                    ExprKind::Let {
                        bindings: elab_bs,
                        kind: *kind,
                        body: Box::new(body2),
                        drops: Vec::new(),
                    },
                    Some(res_ty),
                    loc.clone(),
                ))
            }
            ExprKind::If {
                cond,
                then_br,
                else_br,
            } => {
                let c2 = self.elab_expr(cond, Some(&Type::Bool))?;
                let (t2, e2) = if expected.is_none()
                    && matches!(then_br.kind, ExprKind::Int(_))
                    && then_br.ty.is_none()
                    && !matches!(else_br.kind, ExprKind::Int(_))
                {
                    let e2 = self.elab_expr(else_br, None)?;
                    let et = e2.ty_ref().clone();
                    let t2 = self.elab_expr(
                        then_br,
                        if et == Type::Never { None } else { Some(&et) },
                    )?;
                    (t2, e2)
                } else if expected.is_none()
                    && matches!(else_br.kind, ExprKind::Int(_))
                    && else_br.ty.is_none()
                    && !matches!(then_br.kind, ExprKind::Int(_))
                {
                    let t2 = self.elab_expr(then_br, None)?;
                    let tt = t2.ty_ref().clone();
                    let e2 = self.elab_expr(
                        else_br,
                        if tt == Type::Never { None } else { Some(&tt) },
                    )?;
                    (t2, e2)
                } else {
                    let t2 = self.elab_expr(then_br, expected)?;
                    let e_exp = expected.or_else(|| {
                        let tt = t2.ty_ref();
                        if *tt == Type::Never { None } else { Some(tt) }
                    });
                    let e2 = self.elab_expr(else_br, e_exp)?;
                    (t2, e2)
                };
                let res_ty = reconcile_types(t2.ty_ref(), e2.ty_ref(), loc)?;
                Ok(Expr::new(
                    ExprKind::If {
                        cond: Box::new(c2),
                        then_br: Box::new(t2),
                        else_br: Box::new(e2),
                    },
                    Some(res_ty),
                    loc.clone(),
                ))
            }
            ExprKind::Begin(es) => {
                if es.is_empty() {
                    check_expected(&Type::Unit, expected, loc, "begin")?;
                    return Ok(Expr::new(ExprKind::Unit, Some(Type::Unit), loc.clone()));
                }
                let mut out = Vec::with_capacity(es.len());
                for (i, sub) in es.iter().enumerate() {
                    let is_last = i + 1 == es.len();
                    let exp = if is_last { expected } else { None };
                    let ex2 = self.elab_expr(sub, exp)?;
                    if !is_last && matches!(ex2.ty_ref(), Type::Fn(_, _, _)) {
                        return Err(format!(
                            "bedrock [elaborate]: {}: cannot discard closure value of type `{}` in statement position",
                            ex2.loc,
                            ex2.ty_ref()
                        ));
                    }
                    out.push(ex2);
                }
                let last_ty = out.last().unwrap().ty_ref().clone();
                let ty = if last_ty == Type::Unit && out.iter().any(|x| *x.ty_ref() == Type::Never) {
                    Type::Never
                } else {
                    last_ty
                };
                Ok(Expr::new(ExprKind::Begin(out), Some(ty), loc.clone()))
            }
            ExprKind::Return(val) => {
                let target = self.fn_ret_ty.clone().ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: `return` cannot be used outside a function body (or inside a closure / #:call handler)",
                        loc
                    )
                })?;
                let v2 = match target {
                    FnRetTarget::Test => {
                        let v2 = self.elab_expr(val, None)?;
                        let ety = v2.ty_ref();
                        if !matches!(ety, Type::Bool | Type::Unit | Type::Never) {
                            return Err(format!(
                                "bedrock [elaborate]: {}: `return` in define-test must have type `bool` or `Unit`, got `{}`",
                                loc, ety
                            ));
                        }
                        v2
                    }
                    FnRetTarget::Typed(rty) => self.elab_expr(val, Some(&rty))?,
                };
                Ok(Expr::new(
                    ExprKind::Return(Box::new(v2)),
                    Some(Type::Never),
                    loc.clone(),
                ))
            }
            ExprKind::Unsafe(body) => {
                let prev = self.in_unsafe;
                self.in_unsafe = true;
                let res = self.elab_expr(body, expected);
                self.in_unsafe = prev;
                let b2 = res?;
                let ty = b2.ty_ref().clone();
                Ok(Expr::new(ExprKind::Unsafe(Box::new(b2)), Some(ty), loc.clone()))
            }
            ExprKind::Defer { cleanup, body } => {
                let cl2 = self.elab_expr(cleanup, None)?;
                if matches!(cl2.ty_ref(), Type::Fn(_, _, _)) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: cannot discard closure value of type `{}` in defer cleanup",
                        cl2.loc,
                        cl2.ty_ref()
                    ));
                }
                let b2 = self.elab_expr(body, expected)?;
                let ty = b2.ty_ref().clone();
                Ok(Expr::new(
                    ExprKind::Defer {
                        cleanup: Box::new(cl2),
                        body: Box::new(b2),
                    },
                    Some(ty),
                    loc.clone(),
                ))
            }
            ExprKind::Assert(pred) => {
                let p2 = self.elab_ip(pred, loc)?;
                check_expected(&Type::Unit, expected, loc, "assert")?;
                Ok(Expr::new(ExprKind::Assert(p2), Some(Type::Unit), loc.clone()))
            }
            ExprKind::WithEpoch(body) => {
                let b2 = self.elab_expr(body, expected)?;
                let ty = b2.ty_ref().clone();
                Ok(Expr::new(
                    ExprKind::WithEpoch(Box::new(b2)),
                    Some(ty),
                    loc.clone(),
                ))
            }
            ExprKind::WithArena { region, body } => {
                let saved_vars = self.vars.clone();
                let saved_regs = self.regions.clone();
                self.regions.insert(region.clone());
                self.bind_var(
                    region.clone(),
                    Mode::Ref,
                    Type::Arena(region.clone()),
                    false,
                    false,
                );
                let b2_res = self.elab_expr(body, expected);
                self.vars = saved_vars;
                self.regions = saved_regs;
                let b2 = b2_res?;
                let ty = b2.ty_ref().clone();
                if ty.mentions_region(region) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: arena region `{}` escapes `with-arena` in return type {}",
                        loc, region, ty
                    ));
                }
                Ok(Expr::new(
                    ExprKind::WithArena {
                        region: region.clone(),
                        body: Box::new(b2),
                    },
                    Some(ty),
                    loc.clone(),
                ))
            }
            ExprKind::Lambda { params, body, .. } => {
                self.elab_lambda(params, body, expected, None, loc)
            }
            ExprKind::StructMake {
                struct_ref,
                type_args,
                field_exprs,
                union_field,
            } => {
                let (cr, sdecl) = self.env.lookup_struct(struct_ref).ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: unknown struct `{}`",
                        loc, struct_ref.name
                    )
                })?;
                if !self.in_unsafe && self.foreign_drop_struct(&cr, sdecl) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: cannot directly construct foreign #:drop struct `{}` outside its defining module (use its public constructors or `unsafe`)",
                        loc, sdecl.name
                    ));
                }
                if let Some(pkg) = self.foreign_opaque_struct(&cr) {
                    return Err(format!(
                        "bedrock [package]: {}: cannot directly construct opaque struct `{}` outside its defining package `{}` (use its public constructors)",
                        loc, sdecl.name, pkg
                    ));
                }
                let sdecl = sdecl.clone();
                if sdecl.layout == StructLayoutKind::Union {
                    let Some(ufname) = union_field else {
                        return Err(format!(
                            "bedrock [elaborate]: {}: #:layout union struct `{}` must be constructed with a single named field: ({} #:field val)",
                            loc, sdecl.name, sdecl.name
                        ));
                    };
                    if field_exprs.len() != 1 {
                        return Err(format!(
                            "bedrock [elaborate]: {}: #:layout union struct `{}` expects exactly 1 field initializer, got {}",
                            loc, sdecl.name, field_exprs.len()
                        ));
                    }
                    let target_f = sdecl
                        .fields
                        .iter()
                        .find(|f| f.name == *ufname)
                        .ok_or_else(|| {
                            format!(
                                "bedrock [elaborate]: {}: #:layout union struct `{}` has no field `{}`",
                                loc, sdecl.name, ufname
                            )
                        })?;
                    let fset: HashSet<String> = sdecl.forall.iter().cloned().collect();
                    let mut tenv: HashMap<String, Type> = HashMap::new();
                    if !type_args.is_empty() {
                        if type_args.len() != sdecl.forall.len() {
                            return Err(format!(
                                "bedrock [elaborate]: {}: struct `{}` expects {} type argument(s), got {}",
                                loc, sdecl.name, sdecl.forall.len(), type_args.len()
                            ));
                        }
                        for (tv, ta) in sdecl.forall.iter().zip(type_args.iter()) {
                            tenv.insert(tv.clone(), self.elab_type(ta, loc)?);
                        }
                    } else if let Some(Type::Struct(er, ea)) = expected {
                        if k_ref_same(er, &cr) && ea.len() == sdecl.forall.len() {
                            for (tv, ta) in sdecl.forall.iter().zip(ea.iter()) {
                                tenv.insert(tv.clone(), ta.clone());
                            }
                        }
                    }
                    let fty_sub = target_f.ty.subst_types(&tenv);
                    let fe2 = if !type_mentions_tvar_set(&fty_sub, &fset) {
                        self.elab_expr(&field_exprs[0], Some(&fty_sub))?
                    } else {
                        let fe2 = self.elab_expr(&field_exprs[0], None)?;
                        unify_type_vars(&fty_sub, fe2.ty_ref(), &fset, &mut tenv, loc)?;
                        let fty_after = target_f.ty.subst_types(&tenv);
                        if !type_mentions_tvar_set(&fty_after, &fset) {
                            check_expected(
                                fe2.ty_ref(),
                                Some(&fty_after),
                                &fe2.loc,
                                &format!("field `{}`", target_f.name),
                            )?;
                        }
                        fe2
                    };
                    let final_targs: Vec<Type> = sdecl
                        .forall
                        .iter()
                        .map(|tv| {
                            tenv.get(tv).cloned().ok_or_else(|| {
                                format!(
                                    "bedrock [elaborate]: {}: could not infer type param `{}` for struct `{}`",
                                    loc, tv, sdecl.name
                                )
                            })
                        })
                        .collect::<Result<_, _>>()?;
                    for ta in &final_targs {
                        self.check_type_arg_storable(
                            ta,
                            loc,
                            &format!("struct `{}` type argument", sdecl.name),
                        )?;
                    }
                    for f in &sdecl.fields {
                        let fty_final = f.ty.subst_types(&tenv);
                        let mut vis = HashSet::new();
                        check_pod_union_field_ty(
                            self.env,
                            &fty_final,
                            loc,
                            &format!("union struct `{}` field `{}`", sdecl.name, f.name),
                            &mut vis,
                        )?;
                    }
                    let fty_final = target_f.ty.subst_types(&tenv);
                    check_expected(
                        fe2.ty_ref(),
                        Some(&fty_final),
                        &fe2.loc,
                        &format!("field `{}`", target_f.name),
                    )?;
                    let sty = Type::Struct(cr.clone(), final_targs.clone());
                    check_expected(&sty, expected, loc, &sdecl.name)?;
                    return Ok(Expr::new(
                        ExprKind::StructMake {
                            struct_ref: cr,
                            type_args: final_targs,
                            field_exprs: vec![fe2],
                            union_field: Some(ufname.clone()),
                        },
                        Some(sty),
                        loc.clone(),
                    ));
                }
                if union_field.is_some() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: keyword field initializer is only allowed on #:layout union structs, not `{}`",
                        loc, sdecl.name
                    ));
                }
                if field_exprs.len() != sdecl.fields.len() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: struct `{}` expects {} fields, got {}",
                        loc,
                        sdecl.name,
                        sdecl.fields.len(),
                        field_exprs.len()
                    ));
                }
                let fset: HashSet<String> = sdecl.forall.iter().cloned().collect();
                let mut tenv: HashMap<String, Type> = HashMap::new();
                if !type_args.is_empty() {
                    if type_args.len() != sdecl.forall.len() {
                        return Err(format!(
                            "bedrock [elaborate]: {}: struct `{}` expects {} type argument(s), got {}",
                            loc,
                            sdecl.name,
                            sdecl.forall.len(),
                            type_args.len()
                        ));
                    }
                    for (tv, ta) in sdecl.forall.iter().zip(type_args.iter()) {
                        tenv.insert(tv.clone(), self.elab_type(ta, loc)?);
                    }
                } else if let Some(Type::Struct(er, ea)) = expected {
                    if k_ref_same(er, &cr) && ea.len() == sdecl.forall.len() {
                        for (tv, ta) in sdecl.forall.iter().zip(ea.iter()) {
                            tenv.insert(tv.clone(), ta.clone());
                        }
                    }
                }
                let mut elab_fs = Vec::with_capacity(field_exprs.len());
                for (f, fe) in sdecl.fields.iter().zip(field_exprs.iter()) {
                    let fty_sub = f.ty.subst_types(&tenv);
                    let fe2 = if !type_mentions_tvar_set(&fty_sub, &fset) {
                        self.elab_expr(fe, Some(&fty_sub))?
                    } else {
                        let fe2 = self.elab_expr(fe, None)?;
                        unify_type_vars(&fty_sub, fe2.ty_ref(), &fset, &mut tenv, loc)?;
                        let fty_after = f.ty.subst_types(&tenv);
                        if !type_mentions_tvar_set(&fty_after, &fset) {
                            check_expected(
                                fe2.ty_ref(),
                                Some(&fty_after),
                                &fe2.loc,
                                &format!("field `{}`", f.name),
                            )?;
                        }
                        fe2
                    };
                    elab_fs.push(fe2);
                }
                let final_targs: Vec<Type> = sdecl
                    .forall
                    .iter()
                    .map(|tv| {
                        tenv.get(tv).cloned().ok_or_else(|| {
                            format!(
                                "bedrock [elaborate]: {}: could not infer type param `{}` for struct `{}`",
                                loc, tv, sdecl.name
                            )
                        })
                    })
                    .collect::<Result<_, _>>()?;
                for ta in &final_targs {
                    self.check_type_arg_storable(
                        ta,
                        loc,
                        &format!("struct `{}` type argument", sdecl.name),
                    )?;
                }
                for (f, fe2) in sdecl.fields.iter().zip(elab_fs.iter()) {
                    let fty_final = f.ty.subst_types(&tenv);
                    check_expected(
                        fe2.ty_ref(),
                        Some(&fty_final),
                        &fe2.loc,
                        &format!("field `{}`", f.name),
                    )?;
                }
                let sty = Type::Struct(cr.clone(), final_targs.clone());
                check_expected(&sty, expected, loc, &sdecl.name)?;
                Ok(Expr::new(
                    ExprKind::StructMake {
                        struct_ref: cr,
                        type_args: final_targs,
                        field_exprs: elab_fs,
                        union_field: None,
                    },
                    Some(sty),
                    loc.clone(),
                ))
            }
            ExprKind::StructMakeNamed {
                struct_ref,
                type_args,
                named_fields,
                zero_rest,
            } => {
                self.elab_struct_make_named(struct_ref, type_args, named_fields, *zero_rest, expected, loc)
            }
            ExprKind::Field { target, field_name } => {
                let t2 = self.elab_expr(target, None)?;
                let fty = match t2.ty_ref().clone() {
                    Type::Struct(r, ta) => {
                        let (cref, sdecl) = self.env.lookup_struct(&r).ok_or_else(|| {
                            format!("bedrock [elaborate]: {}: unknown struct `{}`", loc, r.name)
                        })?;
                        if let Some(pkg) = self.foreign_opaque_struct(&cref) {
                            return Err(format!(
                                "bedrock [package]: {}: cannot access field `{}` of opaque struct `{}` outside its defining package `{}` (use its public API)",
                                loc, field_name, sdecl.name, pkg
                            ));
                        }
                        lookup_struct_field_ty(self.env, sdecl, &ta, field_name).ok_or_else(|| {
                            format!(
                                "bedrock [elaborate]: {}: struct `{}` has no field `{}`",
                                loc, sdecl.name, field_name
                            )
                        })?
                    }
                    Type::Actor(aref) => {
                        let (_, adecl) = self.env.lookup_actor(&aref).ok_or_else(|| {
                            format!("bedrock [elaborate]: {}: unknown actor `{}`", loc, aref.name)
                        })?;
                        self.check_actor_self_access(&t2, &aref, adecl, field_name, loc)?;
                        let f = adecl
                            .fields
                            .iter()
                            .find(|f| f.name == *field_name)
                            .ok_or_else(|| {
                                format!(
                                    "bedrock [elaborate]: {}: actor `{}` has no field `{}`",
                                    loc, adecl.name, field_name
                                )
                            })?;
                        f.ty.clone()
                    }
                    other => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `field` expects a struct, got {}",
                            loc, other
                        ))
                    }
                };
                check_expected(&fty, expected, loc, field_name)?;
                Ok(Expr::new(
                    ExprKind::Field {
                        target: Box::new(t2),
                        field_name: field_name.clone(),
                    },
                    Some(fty),
                    loc.clone(),
                ))
            }
            ExprKind::SetField {
                target,
                field_name,
                val,
                return_old,
            } => {
                let op_name = if *return_old { "replace-field!" } else { "set-field!" };
                let t2 = self.elab_expr(target, None)?;
                self.check_not_foreign_drop_mut_place(&t2, loc, op_name)?;
                let fty = match t2.ty_ref().clone() {
                    Type::Struct(r, ta) => {
                        let (cref, sdecl) = self.env.lookup_struct(&r).ok_or_else(|| {
                            format!("bedrock [elaborate]: {}: unknown struct `{}`", loc, r.name)
                        })?;
                        if !self.in_unsafe && self.foreign_drop_struct(&cref, sdecl) {
                            return Err(format!(
                                "bedrock [elaborate]: {}: cannot mutate field `{}` of foreign #:drop struct `{}` outside its defining module (use its public API or `unsafe`)",
                                loc, field_name, sdecl.name
                            ));
                        }
                        if let Some(pkg) = self.foreign_opaque_struct(&cref) {
                            return Err(format!(
                                "bedrock [package]: {}: cannot mutate field `{}` of opaque struct `{}` outside its defining package `{}` (use its public API)",
                                loc, field_name, sdecl.name, pkg
                            ));
                        }
                        lookup_struct_field_ty(self.env, sdecl, &ta, field_name).ok_or_else(|| {
                            format!(
                                "bedrock [elaborate]: {}: struct `{}` has no field `{}`",
                                loc, sdecl.name, field_name
                            )
                        })?
                    }
                    Type::Actor(aref) => {
                        let (_, adecl) = self.env.lookup_actor(&aref).ok_or_else(|| {
                            format!("bedrock [elaborate]: {}: unknown actor `{}`", loc, aref.name)
                        })?;
                        self.check_actor_self_access(&t2, &aref, adecl, field_name, loc)?;
                        let f = adecl
                            .fields
                            .iter()
                            .find(|f| f.name == *field_name)
                            .ok_or_else(|| {
                                format!(
                                    "bedrock [elaborate]: {}: actor `{}` has no field `{}`",
                                    loc, adecl.name, field_name
                                )
                            })?;
                        f.ty.clone()
                    }
                    other => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `{}` expects a struct, got {}",
                            loc, op_name, other
                        ))
                    }
                };
                let v2 = self.elab_expr(val, Some(&fty))?;
                let res_ty = if *return_old { fty } else { Type::Unit };
                check_expected(&res_ty, expected, loc, op_name)?;
                Ok(Expr::new(
                    ExprKind::SetField {
                        target: Box::new(t2),
                        field_name: field_name.clone(),
                        val: Box::new(v2),
                        return_old: *return_old,
                    },
                    Some(res_ty),
                    loc.clone(),
                ))
            }
            ExprKind::ArrayMake(elems) => {
                if elems.is_empty() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: array-make requires at least one element",
                        loc
                    ));
                }
                let exp_elem = match expected {
                    Some(Type::Array(e, _)) => Some(e.as_ref().clone()),
                    _ => None,
                };
                let elem_ty = if let Some(et) = exp_elem {
                    et
                } else if let Some(non_lit) = elems
                    .iter()
                    .find(|x| !(matches!(x.kind, ExprKind::Int(_)) && x.ty.is_none()))
                {
                    self.elab_expr(non_lit, None)?.ty_ref().clone()
                } else {
                    Type::I64
                };
                self.check_type_arg_storable(&elem_ty, loc, "array")?;
                let mut out = Vec::with_capacity(elems.len());
                for el in elems {
                    out.push(self.elab_expr(el, Some(&elem_ty))?);
                }
                let aty = Type::Array(Box::new(elem_ty), out.len());
                check_expected(&aty, expected, loc, "array-make")?;
                Ok(Expr::new(ExprKind::ArrayMake(out), Some(aty), loc.clone()))
            }
            ExprKind::ArrayRepeat { val, count } => {
                let exp_elem = match expected {
                    Some(Type::Array(e, _)) => Some(e.as_ref()),
                    _ => None,
                };
                let v2 = self.elab_expr(val, exp_elem)?;
                self.check_type_arg_storable(v2.ty_ref(), loc, "array")?;
                let aty = Type::Array(Box::new(v2.ty_ref().clone()), *count);
                check_expected(&aty, expected, loc, "array-repeat")?;
                Ok(Expr::new(
                    ExprKind::ArrayRepeat {
                        val: Box::new(v2),
                        count: *count,
                    },
                    Some(aty),
                    loc.clone(),
                ))
            }
            ExprKind::ArrayRef { target, index } => {
                let t2 = self.elab_expr(target, None)?;
                let elem = match t2.ty_ref() {
                    Type::Array(e, _) => e.as_ref().clone(),
                    other => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: array-ref expects Array, got {}",
                            loc, other
                        ))
                    }
                };
                let i_exp = if matches!(index.kind, ExprKind::Int(_)) && index.ty.is_none() {
                    Some(&Type::U64)
                } else {
                    None
                };
                let i2 = self.elab_expr(index, i_exp)?;
                if !i2.ty_ref().is_int() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: array-ref index must be an integer, got `{}`",
                        loc,
                        i2.ty_ref()
                    ));
                }
                check_expected(&elem, expected, loc, "array-ref")?;
                Ok(Expr::new(
                    ExprKind::ArrayRef {
                        target: Box::new(t2),
                        index: Box::new(i2),
                    },
                    Some(elem),
                    loc.clone(),
                ))
            }
            ExprKind::ArraySet { target, index, val } => {
                let t2 = self.elab_expr(target, None)?;
                let elem = match t2.ty_ref() {
                    Type::Array(e, _) => e.as_ref().clone(),
                    other => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: array-set! expects Array, got {}",
                            loc, other
                        ))
                    }
                };
                let i_exp = if matches!(index.kind, ExprKind::Int(_)) && index.ty.is_none() {
                    Some(&Type::U64)
                } else {
                    None
                };
                let i2 = self.elab_expr(index, i_exp)?;
                if !i2.ty_ref().is_int() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: array-set! index must be an integer, got `{}`",
                        loc,
                        i2.ty_ref()
                    ));
                }
                let v2 = self.elab_expr(val, Some(&elem))?;
                check_expected(&Type::Unit, expected, loc, "array-set!")?;
                Ok(Expr::new(
                    ExprKind::ArraySet {
                        target: Box::new(t2),
                        index: Box::new(i2),
                        val: Box::new(v2),
                    },
                    Some(Type::Unit),
                    loc.clone(),
                ))
            }
            ExprKind::SliceRef { target, index } => {
                let t2 = self.elab_expr(target, None)?;
                let elem = match t2.ty_ref() {
                    Type::Slice(e, _) => e.as_ref().clone(),
                    other => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: slice-ref expects Slice, got {}",
                            loc, other
                        ))
                    }
                };
                let i_exp = if matches!(index.kind, ExprKind::Int(_)) && index.ty.is_none() {
                    Some(&Type::U64)
                } else {
                    None
                };
                let i2 = self.elab_expr(index, i_exp)?;
                if !i2.ty_ref().is_int() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: slice-ref index must be an integer, got `{}`",
                        loc,
                        i2.ty_ref()
                    ));
                }
                check_expected(&elem, expected, loc, "slice-ref")?;
                Ok(Expr::new(
                    ExprKind::SliceRef {
                        target: Box::new(t2),
                        index: Box::new(i2),
                    },
                    Some(elem),
                    loc.clone(),
                ))
            }
            ExprKind::SliceSet { target, index, val } => {
                let t2 = self.elab_expr(target, None)?;
                let elem = match t2.ty_ref() {
                    Type::Slice(e, _) => e.as_ref().clone(),
                    other => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: slice-set! expects Slice, got {}",
                            loc, other
                        ))
                    }
                };
                let i_exp = if matches!(index.kind, ExprKind::Int(_)) && index.ty.is_none() {
                    Some(&Type::U64)
                } else {
                    None
                };
                let i2 = self.elab_expr(index, i_exp)?;
                if !i2.ty_ref().is_int() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: slice-set! index must be an integer, got `{}`",
                        loc,
                        i2.ty_ref()
                    ));
                }
                let v2 = self.elab_expr(val, Some(&elem))?;
                check_expected(&Type::Unit, expected, loc, "slice-set!")?;
                Ok(Expr::new(
                    ExprKind::SliceSet {
                        target: Box::new(t2),
                        index: Box::new(i2),
                        val: Box::new(v2),
                    },
                    Some(Type::Unit),
                    loc.clone(),
                ))
            }
            ExprKind::UnionMake {
                union_ref,
                type_args,
                tag,
                field_exprs,
            } => {
                let (cr, udecl) = self.env.lookup_union(union_ref).ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: unknown union `{}`",
                        loc, union_ref.name
                    )
                })?;
                if let Some(pkg) = self.foreign_opaque_union(&cr) {
                    return Err(format!(
                        "bedrock [package]: {}: cannot construct variant `{}` of opaque union `{}` outside its defining package `{}` (use its public constructors)",
                        loc, tag, udecl.name, pkg
                    ));
                }
                let udecl = udecl.clone();
                let vdecl = udecl
                    .variants
                    .iter()
                    .find(|v| v.tag == *tag)
                    .ok_or_else(|| {
                        format!(
                            "bedrock [elaborate]: {}: union `{}` has no variant `{}`",
                            loc, udecl.name, tag
                        )
                    })?;
                if field_exprs.len() != vdecl.fields.len() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: variant `{}` expects {} field(s), got {}",
                        loc,
                        tag,
                        vdecl.fields.len(),
                        field_exprs.len()
                    ));
                }
                let fset: HashSet<String> = udecl.forall.iter().cloned().collect();
                let mut tenv: HashMap<String, Type> = HashMap::new();
                if !type_args.is_empty() {
                    if type_args.len() != udecl.forall.len() {
                        return Err(format!(
                            "bedrock [elaborate]: {}: union `{}` expects {} type argument(s), got {}",
                            loc,
                            udecl.name,
                            udecl.forall.len(),
                            type_args.len()
                        ));
                    }
                    for (tv, ta) in udecl.forall.iter().zip(type_args.iter()) {
                        tenv.insert(tv.clone(), self.elab_type(ta, loc)?);
                    }
                } else if let Some(Type::Union(er, ea)) = expected {
                    if k_ref_same(er, &cr) && ea.len() == udecl.forall.len() {
                        for (tv, ta) in udecl.forall.iter().zip(ea.iter()) {
                            tenv.insert(tv.clone(), ta.clone());
                        }
                    }
                }
                let mut elab_fs = Vec::with_capacity(field_exprs.len());
                for (f, fe) in vdecl.fields.iter().zip(field_exprs.iter()) {
                    let fty_sub = f.ty.subst_types(&tenv);
                    let fe2 = if !type_mentions_tvar_set(&fty_sub, &fset) {
                        self.elab_expr(fe, Some(&fty_sub))?
                    } else {
                        let fe2 = self.elab_expr(fe, None)?;
                        unify_type_vars(&fty_sub, fe2.ty_ref(), &fset, &mut tenv, loc)?;
                        let fty_after = f.ty.subst_types(&tenv);
                        if !type_mentions_tvar_set(&fty_after, &fset) {
                            check_expected(
                                fe2.ty_ref(),
                                Some(&fty_after),
                                &fe2.loc,
                                &format!("variant `{}` field", tag),
                            )?;
                        }
                        fe2
                    };
                    elab_fs.push(fe2);
                }
                let final_targs: Vec<Type> = udecl
                    .forall
                    .iter()
                    .map(|tv| {
                        tenv.get(tv).cloned().ok_or_else(|| {
                            format!(
                                "bedrock [elaborate]: {}: could not infer type param `{}` for union `{}`",
                                loc, tv, udecl.name
                            )
                        })
                    })
                    .collect::<Result<_, _>>()?;
                for ta in &final_targs {
                    self.check_type_arg_storable(
                        ta,
                        loc,
                        &format!("union `{}` type argument", udecl.name),
                    )?;
                }
                for (f, fe2) in vdecl.fields.iter().zip(elab_fs.iter()) {
                    let fty_final = f.ty.subst_types(&tenv);
                    check_expected(
                        fe2.ty_ref(),
                        Some(&fty_final),
                        &fe2.loc,
                        &format!("variant `{}` field", tag),
                    )?;
                }
                let uty = Type::Union(cr.clone(), final_targs.clone());
                check_expected(&uty, expected, loc, tag)?;
                Ok(Expr::new(
                    ExprKind::UnionMake {
                        union_ref: cr,
                        type_args: final_targs,
                        tag: tag.clone(),
                        field_exprs: elab_fs,
                    },
                    Some(uty),
                    loc.clone(),
                ))
            }
            ExprKind::Match {
                target,
                target_mode: parsed_mode,
                arms,
            } => {
                if arms.is_empty() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: match must have at least one arm",
                        loc
                    ));
                }
                let t2 = self.elab_expr(target, None)?;
                let target_mode = match *parsed_mode {
                    Mode::Ref => Mode::Ref,
                    Mode::Mut => {
                        self.check_not_foreign_drop_mut_place(&t2, loc, "match #:mut")?;
                        Mode::Mut
                    }
                    Mode::Owned => match &t2.kind {
                        ExprKind::Var { top_ref: Some(_), .. } => Mode::Ref,
                        ExprKind::Var { name, top_ref: None } => match self.vars.get(name) {
                            Some(v) => {
                                if v.is_var {
                                    Mode::Owned
                                } else {
                                    v.mode
                                }
                            }
                            None => Mode::Owned,
                        },
                        ExprKind::Field { .. } => match self.infer_place_root_mode(&t2) {
                            Some(Mode::Ref) => Mode::Ref,
                            Some(Mode::Mut) => {
                                if self.check_not_foreign_drop_mut_place(&t2, loc, "match").is_ok() {
                                    Mode::Mut
                                } else {
                                    Mode::Ref
                                }
                            }
                            _ => {
                                if self.env.layout(8).is_resource(t2.ty_ref()) {
                                    Mode::Ref
                                } else {
                                    Mode::Owned
                                }
                            }
                        },
                        ExprKind::Prim { op, .. }
                            if matches!(op.as_str(), "box-deref" | "shared-deref" | "in-deref") =>
                        {
                            match self.infer_place_root_mode(&t2) {
                                Some(Mode::Ref) => Mode::Ref,
                                Some(Mode::Mut) => {
                                    if self.check_not_foreign_drop_mut_place(&t2, loc, "match").is_ok() {
                                        Mode::Mut
                                    } else {
                                        Mode::Ref
                                    }
                                }
                                _ => {
                                    if self.env.layout(8).is_resource(t2.ty_ref()) {
                                        Mode::Ref
                                    } else {
                                        Mode::Owned
                                    }
                                }
                            }
                        }
                        _ => Mode::Owned,
                    },
                };
                let (uref, targs) = match t2.ty_ref() {
                    Type::Union(r, ta) => (r.clone(), ta.clone()),
                    other => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: match expects union, got {}",
                            loc, other
                        ))
                    }
                };
                let (cr, udecl) = self.env.lookup_union(&uref).ok_or_else(|| {
                    format!("bedrock [elaborate]: {}: unknown union `{}`", loc, uref.name)
                })?;
                if let Some(pkg) = self.foreign_opaque_union(&cr) {
                    return Err(format!(
                        "bedrock [package]: {}: cannot pattern-match opaque union `{}` outside its defining package `{}` (use its public API)",
                        loc, udecl.name, pkg
                    ));
                }
                let udecl = udecl.clone();
                let tenv: HashMap<String, Type> = udecl
                    .forall
                    .iter()
                    .cloned()
                    .zip(targs.into_iter())
                    .collect();

                let mut seen_tags: HashSet<String> = HashSet::new();
                let mut has_wildcard = false;
                let mut elab_arms = Vec::with_capacity(arms.len());
                let mut res_ty: Option<Type> = None;
                for arm in arms {
                    let saved = self.vars.clone();
                    let (vmodes, vtypes) = if let Some(ref tag) = arm.tag {
                        let vd = udecl.variants.iter().find(|v| v.tag == *tag).ok_or_else(|| {
                            format!(
                                "bedrock [elaborate]: {}: unknown variant `{}` in union `{}`",
                                arm.loc, tag, udecl.name
                            )
                        })?;
                        if !seen_tags.insert(tag.clone()) {
                            self.vars = saved;
                            return Err(format!(
                                "bedrock [elaborate]: {}: duplicate match arm for variant `{}`",
                                arm.loc, tag
                            ));
                        }
                        if arm.vars.len() != vd.fields.len() {
                            self.vars = saved;
                            return Err(format!(
                                "bedrock [elaborate]: {}: variant `{}` has {} field(s), but pattern binds {}",
                                arm.loc,
                                tag,
                                vd.fields.len(),
                                arm.vars.len()
                            ));
                        }
                        let mut ms = Vec::with_capacity(arm.vars.len());
                        let mut ts = Vec::with_capacity(arm.vars.len());
                        for (vn, f) in arm.vars.iter().zip(vd.fields.iter()) {
                            let fty = f.ty.subst_types(&tenv);
                            let vm = target_mode;
                            self.bind_var(vn.clone(), vm, fty.clone(), false, false);
                            ms.push(vm);
                            ts.push(fty);
                        }
                        (ms, ts)
                    } else {
                        if has_wildcard {
                            self.vars = saved;
                            return Err(format!(
                                "bedrock [elaborate]: {}: duplicate wildcard `_` match arm",
                                arm.loc
                            ));
                        }
                        if !arm.vars.is_empty() {
                            self.vars = saved;
                            return Err(format!(
                                "bedrock [elaborate]: {}: wildcard `_` arm cannot bind payload variables",
                                arm.loc
                            ));
                        }
                        has_wildcard = true;
                        (Vec::new(), Vec::new())
                    };
                    let arm_exp = expected.or_else(|| res_ty.as_ref().filter(|t| **t != Type::Never));
                    let ab2_res = self.elab_expr(&arm.body, arm_exp);
                    self.vars = saved;
                    let ab2 = ab2_res?;
                    let at = ab2.ty_ref().clone();
                    res_ty = Some(match res_ty {
                        Some(prev) => reconcile_types(&prev, &at, &arm.loc)?,
                        None => at,
                    });
                    elab_arms.push(MatchArm {
                        tag: arm.tag.clone(),
                        vars: arm.vars.clone(),
                        var_modes: vmodes,
                        var_types: vtypes,
                        body: ab2,
                        drops: Vec::new(),
                        loc: arm.loc.clone(),
                    });
                }
                if !has_wildcard {
                    for v in &udecl.variants {
                        if !seen_tags.contains(&v.tag) {
                            return Err(format!(
                                "bedrock [elaborate]: {}: non-exhaustive match on union `{}`: missing variant `{}`",
                                loc, udecl.name, v.tag
                            ));
                        }
                    }
                }
                let final_ty = res_ty.unwrap_or(Type::Never);
                if final_ty != Type::Never {
                    check_expected(&final_ty, expected, loc, "match")?;
                }
                Ok(Expr::new(
                    ExprKind::Match {
                        target: Box::new(t2),
                        target_mode,
                        arms: elab_arms,
                    },
                    Some(final_ty),
                    loc.clone(),
                ))
            }
            ExprKind::Switch {
                target,
                arms,
                default,
            } => {
                let t2 = self.elab_expr(target, None)?;
                let tgt_ty = t2.ty_ref().clone();
                let Type::Int(w, signed) = tgt_ty else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `switch` target must have an integer type, got `{}`",
                        target.loc, tgt_ty
                    ));
                };
                let (lo, hi): (i128, i128) = if signed {
                    let half = 1i128 << (w - 1);
                    (-half, half - 1)
                } else if w == 64 {
                    (0, u64::MAX as i128)
                } else {
                    (0, (1i128 << w) - 1)
                };
                let mut seen_keys: HashSet<i128> = HashSet::new();
                let mut res_ty: Option<Type> = None;
                let mut elab_arms = Vec::with_capacity(arms.len());
                for arm in arms {
                    let mut resolved_keys = Vec::with_capacity(arm.keys.len());
                    for k in &arm.keys {
                        let v = match k {
                            SwitchKey::Lit(n) => *n,
                            SwitchKey::Const(cref) => {
                                let Some((_, cdecl)) = self.env.lookup_const(cref) else {
                                    return Err(format!(
                                        "bedrock [elaborate]: {}: unknown constant `{}` in switch arm",
                                        arm.loc, cref.name
                                    ));
                                };
                                if !cdecl.ty.is_int() {
                                    return Err(format!(
                                        "bedrock [elaborate]: {}: switch constant `{}` must have integer type, got `{}`",
                                        arm.loc, cref.name, cdecl.ty
                                    ));
                                }
                                match &cdecl.init.kind {
                                    ExprKind::Int(n) => *n,
                                    _ => {
                                        return Err(format!(
                                            "bedrock [elaborate]: {}: switch constant `{}` did not fold to an integer literal",
                                            arm.loc, cref.name
                                        ));
                                    }
                                }
                            }
                        };
                        if v < lo || v > hi {
                            return Err(format!(
                                "bedrock [elaborate]: {}: switch case key {} does not fit in target type `{}` ([{}, {}])",
                                arm.loc, v, tgt_ty, lo, hi
                            ));
                        }
                        if !seen_keys.insert(v) {
                            return Err(format!(
                                "bedrock [elaborate]: {}: duplicate switch case key {}",
                                arm.loc, v
                            ));
                        }
                        resolved_keys.push(SwitchKey::Lit(v));
                    }
                    let arm_exp = expected.or_else(|| res_ty.as_ref().filter(|t| **t != Type::Never));
                    let ab2 = self.elab_expr(&arm.body, arm_exp)?;
                    let at = ab2.ty_ref().clone();
                    res_ty = Some(match res_ty {
                        Some(prev) => reconcile_types(&prev, &at, &arm.loc)?,
                        None => at,
                    });
                    elab_arms.push(SwitchArm {
                        keys: resolved_keys,
                        body: ab2,
                        loc: arm.loc.clone(),
                    });
                }
                let def_exp = expected.or_else(|| res_ty.as_ref().filter(|t| **t != Type::Never));
                let def2 = self.elab_expr(default, def_exp)?;
                let dt = def2.ty_ref().clone();
                let final_ty = match res_ty {
                    Some(prev) => reconcile_types(&prev, &dt, &default.loc)?,
                    None => dt,
                };
                if final_ty != Type::Never {
                    check_expected(&final_ty, expected, loc, "switch")?;
                }
                Ok(Expr::new(
                    ExprKind::Switch {
                        target: Box::new(t2),
                        arms: elab_arms,
                        default: Box::new(def2),
                    },
                    Some(final_ty),
                    loc.clone(),
                ))
            }
            ExprKind::LetView {
                is_mut,
                names,
                view,
                body,
            } => {
                let mode = if *is_mut { Mode::Mut } else { Mode::Ref };
                let (v2, bound_tys): (ViewExpr, Vec<Type>) = match view {
                    ViewExpr::Field(t, fname) => {
                        if names.len() != 1 {
                            return Err(format!(
                                "bedrock [elaborate]: {}: let-view field binds 1 name, got {}",
                                loc,
                                names.len()
                            ));
                        }
                        let t2 = self.elab_expr(t, None)?;
                        if *is_mut {
                            self.check_not_foreign_drop_mut_place(&t2, loc, "let-view #:mut")?;
                        }
                        let (sref, targs) = match t2.ty_ref() {
                            Type::Struct(r, ta) => (r.clone(), ta.clone()),
                            other => {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: view field expects struct, got {}",
                                    loc, other
                                ))
                            }
                        };
                        let (cref, sdecl) = self.env.lookup_struct(&sref).ok_or_else(|| {
                            format!("bedrock [elaborate]: {}: unknown struct `{}`", loc, sref.name)
                        })?;
                        if *is_mut && !self.in_unsafe && self.foreign_drop_struct(&cref, sdecl) {
                            return Err(format!(
                                "bedrock [elaborate]: {}: cannot take #:mut view of field `{}` of foreign #:drop struct `{}` outside its defining module (use its public API or `unsafe`)",
                                loc, fname, sdecl.name
                            ));
                        }
                        if let Some(pkg) = self.foreign_opaque_struct(&cref) {
                            return Err(format!(
                                "bedrock [package]: {}: cannot take view of field `{}` of opaque struct `{}` outside its defining package `{}` (use its public API)",
                                loc, fname, sdecl.name, pkg
                            ));
                        }
                        if *is_mut && !self.in_unsafe && sdecl.field_in_invariant(fname) {
                            return Err(format!(
                                "bedrock [elaborate]: {}: cannot take #:mut view of field `{}` of struct `{}` because `{}` is constrained by `#:invariant` (mutate it via `set-field!` instead)",
                                loc, fname, sdecl.name, fname
                            ));
                        }
                        let fty =
                            lookup_struct_field_ty(self.env, sdecl, &targs, fname).ok_or_else(|| {
                                format!(
                                    "bedrock [elaborate]: {}: struct `{}` has no field `{}`",
                                    loc, sdecl.name, fname
                                )
                            })?;
                        (ViewExpr::Field(Box::new(t2), fname.clone()), vec![fty])
                    }
                    ViewExpr::SliceAt(t, idx) => {
                        if names.len() != 1 {
                            return Err(format!(
                                "bedrock [elaborate]: {}: let-view slice-at binds 1 name, got {}",
                                loc,
                                names.len()
                            ));
                        }
                        let t2 = self.elab_expr(t, None)?;
                        let elem = match t2.ty_ref() {
                            Type::Slice(e, _) => e.as_ref().clone(),
                            Type::Array(e, _) => e.as_ref().clone(),
                            other => {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: slice-at expects Slice or Array, got {}",
                                    loc, other
                                ))
                            }
                        };
                        let i_exp = if matches!(idx.kind, ExprKind::Int(_)) && idx.ty.is_none() {
                            Some(&Type::U64)
                        } else {
                            None
                        };
                        let i2 = self.elab_expr(idx, i_exp)?;
                        if !matches!(i2.ty_ref(), Type::Int(_, _)) {
                            return Err(format!(
                                "bedrock [elaborate]: {}: slice-at index must be integer, got {}",
                                loc,
                                i2.ty_ref()
                            ));
                        }
                        (ViewExpr::SliceAt(Box::new(t2), Box::new(i2)), vec![elem])
                    }
                    ViewExpr::SubSlice(t, start, len) => {
                        if names.len() != 1 {
                            return Err(format!(
                                "bedrock [elaborate]: {}: let-view sub-slice binds 1 name, got {}",
                                loc,
                                names.len()
                            ));
                        }
                        let t2 = self.elab_expr(t, None)?;
                        let elem = match t2.ty_ref() {
                            Type::Slice(e, _) => e.as_ref().clone(),
                            other => {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: sub-slice expects Slice, got {}",
                                    loc, other
                                ))
                            }
                        };
                        let s_exp = if matches!(start.kind, ExprKind::Int(_)) && start.ty.is_none() {
                            Some(&Type::U64)
                        } else {
                            None
                        };
                        let l_exp = if matches!(len.kind, ExprKind::Int(_)) && len.ty.is_none() {
                            Some(&Type::U64)
                        } else {
                            None
                        };
                        let s2 = self.elab_expr(start, s_exp)?;
                        let l2 = self.elab_expr(len, l_exp)?;
                        if !matches!(s2.ty_ref(), Type::Int(_, _))
                            || !matches!(l2.ty_ref(), Type::Int(_, _))
                        {
                            return Err(format!(
                                "bedrock [elaborate]: {}: sub-slice start and len must be integers",
                                loc
                            ));
                        }
                        let lix = match self.expr_as_ix(&l2) {
                            Some(raw) => match l2.ty_ref() {
                                Type::Int(w, s) if *w < 64 => Ix::Cast(
                                    if *s { IxCastOp::Sext } else { IxCastOp::Zext },
                                    Box::new(raw),
                                    *w,
                                    64,
                                ),
                                _ => raw,
                            },
                            None => Ix::Var(self.fresh_sym("sublen"), 64, false),
                        };
                        (
                            ViewExpr::SubSlice(Box::new(t2), Box::new(s2), Box::new(l2)),
                            vec![Type::Slice(Box::new(elem), Box::new(lix))],
                        )
                    }
                    ViewExpr::SplitAt(t, k) => {
                        if names.len() != 2 {
                            return Err(format!(
                                "bedrock [elaborate]: {}: let-view split-at must bind 2 names (lo hi), got {}",
                                loc,
                                names.len()
                            ));
                        }
                        let t2 = self.elab_expr(t, None)?;
                        let (elem, orig_len) = match t2.ty_ref() {
                            Type::Slice(e, n) => (e.as_ref().clone(), n.as_ref().clone()),
                            other => {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: split-at expects Slice, got {}",
                                    loc, other
                                ))
                            }
                        };
                        let k_exp = if matches!(k.kind, ExprKind::Int(_)) && k.ty.is_none() {
                            Some(&Type::U64)
                        } else {
                            None
                        };
                        let k2 = self.elab_expr(k, k_exp)?;
                        if !matches!(k2.ty_ref(), Type::Int(_, _)) {
                            return Err(format!(
                                "bedrock [elaborate]: {}: split-at index must be integer, got {}",
                                loc,
                                k2.ty_ref()
                            ));
                        }
                        let kix = match self.expr_as_ix(&k2) {
                            Some(raw) => match k2.ty_ref() {
                                Type::Int(w, s) if *w < 64 => Ix::Cast(
                                    if *s { IxCastOp::Sext } else { IxCastOp::Zext },
                                    Box::new(raw),
                                    *w,
                                    64,
                                ),
                                _ => raw,
                            },
                            None => Ix::Var(self.fresh_sym("splitk"), 64, false),
                        };
                        let rem = Ix::BinOp(
                            IxBinOp::Sub,
                            Box::new(orig_len),
                            Box::new(kix.clone()),
                            64,
                        );
                        (
                            ViewExpr::SplitAt(Box::new(t2), Box::new(k2)),
                            vec![
                                Type::Slice(Box::new(elem.clone()), Box::new(kix)),
                                Type::Slice(Box::new(elem), Box::new(rem)),
                            ],
                        )
                    }
                    ViewExpr::ArraySlice(t) => {
                        if names.len() != 1 {
                            return Err(format!(
                                "bedrock [elaborate]: {}: let-view array-slice binds 1 name, got {}",
                                loc,
                                names.len()
                            ));
                        }
                        let t2 = self.elab_expr(t, None)?;
                        let (elem, n) = match t2.ty_ref() {
                            Type::Array(e, n) => (e.as_ref().clone(), *n),
                            other => {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: array-slice expects Array, got {}",
                                    loc, other
                                ))
                            }
                        };
                        (
                            ViewExpr::ArraySlice(Box::new(t2)),
                            vec![Type::Slice(Box::new(elem), Box::new(Ix::Lit(n as i128, 64)))],
                        )
                    }
                    ViewExpr::BoxDeref(t) => {
                        if names.len() != 1 {
                            return Err(format!(
                                "bedrock [elaborate]: {}: let-view box-deref binds 1 name, got {}",
                                loc,
                                names.len()
                            ));
                        }
                        let t2 = self.elab_expr(t, None)?;
                        let elem = match t2.ty_ref() {
                            Type::Box(e) => e.as_ref().clone(),
                            other => {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: box-deref expects Box, got {}",
                                    loc, other
                                ))
                            }
                        };
                        (ViewExpr::BoxDeref(Box::new(t2)), vec![elem])
                    }
                    ViewExpr::MaybeUninitDeref(t) => {
                        if !self.in_unsafe {
                            return Err(format!(
                                "bedrock [elaborate]: {}: `maybe-uninit-deref` is only allowed inside an `(unsafe ...)` block",
                                loc
                            ));
                        }
                        if names.len() != 1 {
                            return Err(format!(
                                "bedrock [elaborate]: {}: let-view maybe-uninit-deref binds 1 name, got {}",
                                loc,
                                names.len()
                            ));
                        }
                        let t2 = self.elab_expr(t, None)?;
                        let elem = match t2.ty_ref() {
                            Type::MaybeUninit(e) => e.as_ref().clone(),
                            other => {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: maybe-uninit-deref expects MaybeUninit, got {}",
                                    loc, other
                                ))
                            }
                        };
                        (ViewExpr::MaybeUninitDeref(Box::new(t2)), vec![elem])
                    }
                    ViewExpr::StaticRef(gref) => {
                        if names.len() != 1 {
                            return Err(format!(
                                "bedrock [elaborate]: {}: let-view static-ref binds 1 name, got {}",
                                loc,
                                names.len()
                            ));
                        }
                        if *is_mut {
                            return Err(format!(
                                "bedrock [elaborate]: {}: cannot take #:mut view of static `{}` (statics only allow shared (Ref ...) access)",
                                loc, gref.name
                            ));
                        }
                        let (cr, g) = self.env.lookup_global(gref).ok_or_else(|| {
                            format!(
                                "bedrock [elaborate]: {}: unknown static `{}`",
                                loc, gref.name
                            )
                        })?;
                        if g.scope != GlobalScope::Static {
                            return Err(format!(
                                "bedrock [elaborate]: {}: `static-ref` cannot be used on thread-local `{}`",
                                loc, g.name
                            ));
                        }
                        (ViewExpr::StaticRef(cr), vec![g.ty.clone()])
                    }
                    ViewExpr::SliceLit(bs) => {
                        if names.len() != 1 {
                            return Err(format!(
                                "bedrock [elaborate]: {}: let-view slice-lit binds 1 or 2 names, got {}",
                                loc,
                                names.len()
                            ));
                        }
                        if *is_mut {
                            return Err(format!(
                                "bedrock [elaborate]: {}: cannot take #:mut view of `slice-lit` (byte literals are immutable read-only data)",
                                loc
                            ));
                        }
                        (
                            ViewExpr::SliceLit(bs.clone()),
                            vec![Type::Slice(
                                Box::new(Type::U8),
                                Box::new(Ix::Lit(bs.len() as i128, 64)),
                            )],
                        )
                    }
                    ViewExpr::SharedDeref(t) => {
                        if names.len() != 1 {
                            return Err(format!(
                                "bedrock [elaborate]: {}: let-view shared-deref binds 1 name, got {}",
                                loc,
                                names.len()
                            ));
                        }
                        if *is_mut {
                            return Err(format!(
                                "bedrock [elaborate]: {}: cannot take #:mut view of Shared (Shared data is immutable)",
                                loc
                            ));
                        }
                        let t2 = self.elab_expr(t, None)?;
                        let elem = match t2.ty_ref() {
                            Type::Shared(e) => e.as_ref().clone(),
                            other => {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: shared-deref expects Shared, got {}",
                                    loc, other
                                ))
                            }
                        };
                        (ViewExpr::SharedDeref(Box::new(t2)), vec![elem])
                    }
                    ViewExpr::InDeref(t) => {
                        if names.len() != 1 {
                            return Err(format!(
                                "bedrock [elaborate]: {}: let-view in-deref binds 1 name, got {}",
                                loc,
                                names.len()
                            ));
                        }
                        let t2 = self.elab_expr(t, None)?;
                        let elem = match t2.ty_ref() {
                            Type::In(_, e) => e.as_ref().clone(),
                            other => {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: in-deref expects In, got {}",
                                    loc, other
                                ))
                            }
                        };
                        (ViewExpr::InDeref(Box::new(t2)), vec![elem])
                    }
                    ViewExpr::Alias(_) => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: internal view alias cannot appear in source",
                            loc
                        ));
                    }
                };
                let saved = self.vars.clone();
                for (n, bt) in names.iter().zip(bound_tys.into_iter()) {
                    self.bind_var(n.clone(), mode, bt, false, false);
                }
                let b2_res = self.elab_expr(body, expected);
                self.vars = saved;
                let b2 = b2_res?;
                let res_ty = b2.ty_ref().clone();
                Ok(Expr::new(
                    ExprKind::LetView {
                        is_mut: *is_mut,
                        names: names.clone(),
                        view: v2,
                        body: Box::new(b2),
                    },
                    Some(res_ty),
                    loc.clone(),
                ))
            }
            ExprKind::LetViewCall {
                callee,
                type_args: explicit_targs,
                args,
                names,
                body,
                ..
            } => {
                let (cr, decl) = self.env.lookup_fn(callee).ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: unknown view `{}`",
                        loc, callee.name
                    )
                })?;
                let FnCalleeDecl::Fn(vfn) = decl else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` is not a `define-view`",
                        loc, cr.name
                    ));
                };
                let Some((in_params_slice, out_params_slice, _no_suspend)) = vfn.view_sig() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` is not a `define-view`",
                        loc, cr.name
                    ));
                };
                let in_params = in_params_slice.to_vec();
                let out_params = out_params_slice.to_vec();
                let view_forall: Vec<String> = vfn.forall[..vfn.forall.len().saturating_sub(1)].to_vec();
                let regions = vfn.regions.clone();
                let ghosts = vfn.ghosts.clone();

                if args.len() != in_params.len() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: view `{}` expects {} arg(s), got {}",
                        loc,
                        cr.name,
                        in_params.len(),
                        args.len()
                    ));
                }
                if names.len() != out_params.len() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: closure/view expects {} parameter(s), got {}",
                        loc,
                        out_params.len(),
                        names.len()
                    ));
                }

                let forall_set: HashSet<String> = view_forall.iter().cloned().collect();
                let reg_set: HashSet<String> = regions.iter().cloned().collect();
                let ghost_set: HashSet<String> = ghosts.iter().map(|g| g.name.clone()).collect();

                let mut tenv: HashMap<String, Type> = HashMap::new();
                let mut ix_env: HashMap<String, Ix> = HashMap::new();
                let mut reg_env: HashMap<String, String> = HashMap::new();

                if !explicit_targs.is_empty() {
                    if explicit_targs.len() > view_forall.len() {
                        return Err(format!(
                            "bedrock [elaborate]: {}: view `{}` expects at most {} type argument(s), got {}",
                            loc,
                            cr.name,
                            view_forall.len(),
                            explicit_targs.len()
                        ));
                    }
                    for (tv, ta) in view_forall.iter().zip(explicit_targs.iter()) {
                        tenv.insert(tv.clone(), self.elab_type(ta, loc)?);
                    }
                }

                enum VArgSlot {
                    Done(Expr),
                    DeferCallable,
                    DeferLit,
                }
                let mut slots: Vec<VArgSlot> = Vec::with_capacity(args.len());
                for (a, p) in args.iter().zip(in_params.iter()) {
                    let pty_subst = p
                        .ty
                        .subst_types(&tenv)
                        .subst_regions(&reg_env)
                        .subst_ix(&ix_env);
                    let unresolved_tvars: HashSet<String> = view_forall
                        .iter()
                        .filter(|v| !tenv.contains_key(*v))
                        .cloned()
                        .collect();
                    let unresolved_regs: HashSet<String> = regions
                        .iter()
                        .filter(|r| !reg_env.contains_key(*r))
                        .cloned()
                        .collect();
                    let is_deferred_callable = matches!(pty_subst, Type::Fn(_, _, _))
                        && (matches!(a.kind, ExprKind::Lambda { .. })
                            || matches!(&a.kind, ExprKind::Var { name, .. } if !self.vars.contains_key(name)));
                    let is_deferred_lit = matches!(a.kind, ExprKind::Int(_))
                        && a.ty.is_none()
                        && matches!(&p.ty, Type::Var(tv) if forall_set.contains(tv) && !tenv.contains_key(tv));
                    if is_deferred_callable {
                        slots.push(VArgSlot::DeferCallable);
                    } else if is_deferred_lit {
                        slots.push(VArgSlot::DeferLit);
                    } else {
                        let can_check_exp = !type_mentions_tvar_set(&pty_subst, &unresolved_tvars)
                            && !type_mentions_region_set(&pty_subst, &unresolved_regs)
                            && !matches!(
                                pty_subst,
                                Type::Slice(_, _) | Type::Arena(_) | Type::In(_, _)
                            );
                        let exp_arg = if can_check_exp { Some(pty_subst) } else { None };
                        let a2 = self.elab_expr(a, exp_arg.as_ref())?;
                        unify_type_vars(&p.ty, a2.ty_ref(), &forall_set, &mut tenv, loc)?;
                        unify_regions(&p.ty, a2.ty_ref(), &reg_set, &mut reg_env);
                        unify_ix(&p.ty, a2.ty_ref(), &ghost_set, &mut ix_env);
                        if let Some(aix) = self.expr_as_ix(&a2) {
                            ix_env.insert(p.name.clone(), aix);
                        }
                        slots.push(VArgSlot::Done(a2));
                    }
                }
                for (i, (a, p)) in args.iter().zip(in_params.iter()).enumerate() {
                    if !matches!(slots[i], VArgSlot::DeferCallable) {
                        continue;
                    }
                    let pty = p
                        .ty
                        .subst_types(&tenv)
                        .subst_regions(&reg_env)
                        .subst_ix(&ix_env);
                    let unresolved: HashSet<String> = view_forall
                        .iter()
                        .filter(|v| !tenv.contains_key(*v))
                        .cloned()
                        .collect();
                    let a2 = match (&a.kind, &pty) {
                        (
                            ExprKind::Lambda {
                                params: lps,
                                body: lbody,
                                ..
                            },
                            Type::Fn(fps, fret, ns),
                        ) => {
                            if type_mentions_tvar_set(&pty, &unresolved) {
                                let exp_ret_opt = if type_mentions_tvar_set(fret, &unresolved) {
                                    None
                                } else {
                                    Some(fret.as_ref())
                                };
                                self.elab_lambda(
                                    lps,
                                    lbody,
                                    None,
                                    Some((fps.as_slice(), exp_ret_opt, *ns, &unresolved)),
                                    &a.loc,
                                )?
                            } else {
                                self.elab_lambda(lps, lbody, Some(&pty), None, &a.loc)?
                            }
                        }
                        (ExprKind::Var { name, top_ref }, Type::Fn(_, _, _)) => {
                            let lookup_ref = top_ref
                                .as_ref()
                                .cloned()
                                .unwrap_or_else(|| KRef::local(name));
                            if let Some((fn_cref, _)) = self.env.lookup_fn(&lookup_ref) {
                                self.eta_expand_fn_ref(&fn_cref, &pty, &unresolved, &a.loc)?
                            } else {
                                self.elab_expr(a, Some(&pty))?
                            }
                        }
                        _ => self.elab_expr(a, Some(&pty))?,
                    };
                    unify_type_vars(&p.ty, a2.ty_ref(), &forall_set, &mut tenv, loc)?;
                    unify_regions(&p.ty, a2.ty_ref(), &reg_set, &mut reg_env);
                    unify_ix(&p.ty, a2.ty_ref(), &ghost_set, &mut ix_env);
                    slots[i] = VArgSlot::Done(a2);
                }
                let mut final_args = Vec::with_capacity(args.len());
                for (i, (a, p)) in args.iter().zip(in_params.iter()).enumerate() {
                    let a2 = match std::mem::replace(&mut slots[i], VArgSlot::DeferLit) {
                        VArgSlot::Done(ex) => ex,
                        VArgSlot::DeferLit => {
                            let pty = p
                                .ty
                                .subst_types(&tenv)
                                .subst_regions(&reg_env)
                                .subst_ix(&ix_env);
                            let unresolved: HashSet<String> = view_forall
                                .iter()
                                .filter(|v| !tenv.contains_key(*v))
                                .cloned()
                                .collect();
                            let exp = if type_mentions_tvar_set(&pty, &unresolved)
                                || pty == Type::Never
                            {
                                None
                            } else {
                                Some(pty)
                            };
                            let el = self.elab_expr(a, exp.as_ref())?;
                            unify_type_vars(&p.ty, el.ty_ref(), &forall_set, &mut tenv, loc)?;
                            unify_regions(&p.ty, el.ty_ref(), &reg_set, &mut reg_env);
                            unify_ix(&p.ty, el.ty_ref(), &ghost_set, &mut ix_env);
                            if let Some(aix) = self.expr_as_ix(&el) {
                                ix_env.insert(p.name.clone(), aix);
                            }
                            el
                        }
                        VArgSlot::DeferCallable => unreachable!(),
                    };
                    final_args.push(a2);
                }
                for (a2, p) in final_args.iter().zip(in_params.iter()) {
                    let pty_final = p
                        .ty
                        .subst_types(&tenv)
                        .subst_regions(&reg_env)
                        .subst_ix(&ix_env);
                    check_expected(
                        a2.ty_ref(),
                        Some(&pty_final),
                        &a2.loc,
                        &format!("argument `{}` of `{}`", p.name, cr.name),
                    )?;
                    if p.mode == Mode::Mut {
                        self.check_not_foreign_drop_mut_place(
                            a2,
                            &a2.loc,
                            &format!("view `{}`", cr.name),
                        )?;
                    }
                }
                let mut final_targs = Vec::with_capacity(view_forall.len());
                for tv in &view_forall {
                    let ta = tenv.get(tv).cloned().ok_or_else(|| {
                        format!(
                            "bedrock [elaborate]: {}: could not infer type parameter `{}` for view `{}`",
                            loc, tv, cr.name
                        )
                    })?;
                    self.check_type_arg_storable(&ta, loc, &format!("view `{}`", cr.name))?;
                    final_targs.push(ta);
                }

                let mut out_ix_rename: HashMap<String, Ix> = ix_env.clone();
                for (op, actual_name) in out_params.iter().zip(names.iter()) {
                    let oty0 = op.ty.subst_types(&tenv).subst_regions(&reg_env);
                    if let Type::Int(w, signed) = oty0 {
                        out_ix_rename.insert(
                            op.name.clone(),
                            Ix::Var(actual_name.clone(), w, signed),
                        );
                    }
                }

                let mut var_modes = Vec::with_capacity(out_params.len());
                let mut var_types = Vec::with_capacity(out_params.len());
                let saved = self.vars.clone();
                for (op, actual_name) in out_params.iter().zip(names.iter()) {
                    let oty = op
                        .ty
                        .subst_types(&tenv)
                        .subst_regions(&reg_env)
                        .subst_ix(&out_ix_rename);
                    var_modes.push(op.mode);
                    var_types.push(oty.clone());
                    self.bind_var(actual_name.clone(), op.mode, oty, false, false);
                }
                let body2_res = self.elab_expr(body, expected);
                self.vars = saved;
                let body2 = body2_res?;
                let bty = body2.ty_ref().clone();
                if self.env.layout(8).type_contains_second_class(&bty, true) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: view `{}` body cannot return second-class type `{}`",
                        loc, cr.name, bty
                    ));
                }
                if bty != Type::Never {
                    check_expected(&bty, expected, loc, &format!("view `{}`", cr.name))?;
                }
                Ok(Expr::new(
                    ExprKind::LetViewCall {
                        callee: cr,
                        type_args: final_targs,
                        args: final_args,
                        names: names.clone(),
                        var_modes,
                        var_types,
                        body: Box::new(body2),
                        drops: Vec::new(),
                    },
                    Some(bty),
                    loc.clone(),
                ))
            }
            ExprKind::ViewJoin { .. } | ExprKind::ViewYield { .. } => {
                Err(format!(
                    "bedrock [elaborate]: {}: internal view-join form cannot appear in source",
                    loc
                ))
            }
            ExprKind::ForIndex { var, bound, body } => {
                let b_exp = if matches!(bound.kind, ExprKind::Int(_)) && bound.ty.is_none() {
                    Some(&Type::U64)
                } else {
                    None
                };
                let b2 = self.elab_expr(bound, b_exp)?;
                let itype = b2.ty_ref().clone();
                if !itype.is_int() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: for-index bound must be an integer, got `{}`",
                        loc, itype
                    ));
                }
                let saved = self.vars.clone();
                self.bind_var(var.clone(), Mode::Owned, itype, false, false);
                let body2_res = self.elab_expr(body, None);
                self.vars = saved;
                let body2 = body2_res?;
                if matches!(body2.ty_ref(), Type::Fn(_, _, _)) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: cannot discard closure value of type `{}` in for-index body",
                        body2.loc,
                        body2.ty_ref()
                    ));
                }
                check_expected(&Type::Unit, expected, loc, "for-index")?;
                Ok(Expr::new(
                    ExprKind::ForIndex {
                        var: var.clone(),
                        bound: Box::new(b2),
                        body: Box::new(body2),
                    },
                    Some(Type::Unit),
                    loc.clone(),
                ))
            }
            ExprKind::Loop {
                label,
                bindings,
                invariant,
                decreases,
                body,
            } => {
                let saved = self.vars.clone();
                let mut elab_bs = Vec::with_capacity(bindings.len());
                let mut btypes = Vec::with_capacity(bindings.len());
                for b in bindings {
                    let ann = match &b.ty_ann {
                        Some(t) => Some(self.elab_type(t, &b.init.loc)?),
                        None if matches!(b.init.kind, ExprKind::Int(_)) && b.init.ty.is_none() => {
                            Some(self.infer_loop_var_hint(
                                &b.name,
                                invariant.as_ref(),
                                decreases.as_ref(),
                                body,
                                expected,
                            ))
                        }
                        None => None,
                    };
                    let init2 = self.elab_expr(&b.init, ann.as_ref())?;
                    let bty = ann.unwrap_or_else(|| init2.ty_ref().clone());
                    btypes.push(bty.clone());
                    elab_bs.push(LetBinding {
                        name: b.name.clone(),
                        mode: b.mode,
                        ty_ann: Some(bty),
                        init: init2,
                    });
                }
                for (b, bt) in elab_bs.iter().zip(btypes.iter()) {
                    self.bind_var(b.name.clone(), b.mode, bt.clone(), b.mode == Mode::Mut, false);
                }
                let inv2 = match invariant {
                    Some(p) => Some(self.elab_ip(p, loc)?),
                    None => None,
                };
                let dec2 = match decreases {
                    Some(m) => Some(self.elab_ix(m, None, None, loc)?),
                    None => None,
                };
                self.loops.push(LoopInfo {
                    label: label.clone(),
                    bind_types: btypes,
                    expected_ret: expected.cloned(),
                });
                let body2_res = self.elab_expr(body, expected);
                let linfo = self.loops.pop().unwrap();
                self.vars = saved;
                let body2 = body2_res?;
                let bty = body2.ty_ref().clone();
                let res_ty = match (&linfo.expected_ret, bty == Type::Never) {
                    (Some(brk_ty), false) => reconcile_types(brk_ty, &bty, loc)?,
                    (None, false) => bty,
                    (Some(brk_ty), true) => brk_ty.clone(),
                    (None, true) => Type::Never,
                };
                if res_ty != Type::Never {
                    check_expected(&res_ty, expected, loc, "loop")?;
                }
                Ok(Expr::new(
                    ExprKind::Loop {
                        label: label.clone(),
                        bindings: elab_bs,
                        invariant: inv2,
                        decreases: dec2,
                        body: Box::new(body2),
                    },
                    Some(res_ty),
                    loc.clone(),
                ))
            }
            ExprKind::Recur { label, args } => {
                let linfo = self
                    .loops
                    .iter()
                    .rev()
                    .find(|l| label.is_none() || l.label == *label)
                    .cloned()
                    .ok_or_else(|| {
                        format!("bedrock [elaborate]: {}: recur outside loop", loc)
                    })?;
                if args.len() != linfo.bind_types.len() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: recur expects {} args, got {}",
                        loc,
                        linfo.bind_types.len(),
                        args.len()
                    ));
                }
                let mut eargs = Vec::with_capacity(args.len());
                for (a, bt) in args.iter().zip(linfo.bind_types.iter()) {
                    eargs.push(self.elab_expr(a, Some(bt))?);
                }
                Ok(Expr::new(
                    ExprKind::Recur {
                        label: label.clone(),
                        args: eargs,
                    },
                    Some(Type::Never),
                    loc.clone(),
                ))
            }
            ExprKind::Break { label, expr } => {
                let idx = self
                    .loops
                    .iter()
                    .rposition(|l| label.is_none() || l.label == *label)
                    .ok_or_else(|| {
                        format!("bedrock [elaborate]: {}: break outside loop", loc)
                    })?;
                let exp = self.loops[idx].expected_ret.clone();
                let v2 = self.elab_expr(expr, exp.as_ref())?;
                let vty = v2.ty_ref();
                if self.env.layout(8).type_contains_second_class(vty, true) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `break` cannot return second-class type `{}`",
                        loc, vty
                    ));
                }
                if *vty != Type::Never {
                    if let Some(ref exp_bty) = exp {
                        check_expected(vty, Some(exp_bty), loc, "break value")?;
                    } else {
                        self.loops[idx].expected_ret = Some(vty.clone());
                    }
                }
                Ok(Expr::new(
                    ExprKind::Break {
                        label: label.clone(),
                        expr: Box::new(v2),
                    },
                    Some(Type::Never),
                    loc.clone(),
                ))
            }
            ExprKind::Perform { eff_ref, args } => {
                let (cr, edecl) = self.env.lookup_effect(eff_ref).ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: unknown effect `{}`",
                        loc, eff_ref.name
                    )
                })?;
                let edecl = edecl.clone();
                if args.len() != edecl.params.len() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: effect `{}` expects {} args, got {}",
                        loc,
                        edecl.name,
                        edecl.params.len(),
                        args.len()
                    ));
                }
                let mut eargs = Vec::with_capacity(args.len());
                for (a, p) in args.iter().zip(edecl.params.iter()) {
                    let a2 = self.elab_expr(a, Some(&p.ty))?;
                    if p.mode == Mode::Mut {
                        self.check_not_foreign_drop_mut_place(
                            &a2,
                            &a2.loc,
                            &format!("perform {}", edecl.name),
                        )?;
                    }
                    eargs.push(a2);
                }
                let ret_ty = if edecl.kind == EffectKind::Abort {
                    Type::Never
                } else {
                    edecl.ret_ty.clone()
                };
                check_expected(&ret_ty, expected, loc, &format!("perform {}", edecl.name))?;
                Ok(Expr::new(
                    ExprKind::Perform {
                        eff_ref: cr,
                        args: eargs,
                    },
                    Some(ret_ty),
                    loc.clone(),
                ))
            }
            ExprKind::Handle { body, clauses } => {
                let b2 = self.elab_expr(body, expected)?;
                let mut res_ty = b2.ty_ref().clone();
                let mut eclauses = Vec::with_capacity(clauses.len());
                for cl in clauses {
                    let (cr, edecl) = self.env.lookup_effect(&cl.eff_ref).ok_or_else(|| {
                        format!(
                            "bedrock [elaborate]: {}: unknown effect `{}` in handle",
                            cl.loc, cl.eff_ref.name
                        )
                    })?;
                    let edecl = edecl.clone();
                    if cl.vars.len() != edecl.params.len() {
                        return Err(format!(
                            "bedrock [elaborate]: {}: handler clause for `{}` expects {} variable(s), got {}",
                            cl.loc,
                            edecl.name,
                            edecl.params.len(),
                            cl.vars.len()
                        ));
                    }
                    let saved = self.vars.clone();
                    // Map formal integer parameter names to handler clause bound var names
                    // so dependent slice lengths like `(Slice u8 n)` follow clause renaming!
                    let mut ix_ren: HashMap<String, Ix> = HashMap::new();
                    for (vn, p) in cl.vars.iter().zip(edecl.params.iter()) {
                        if let Type::Int(width, signed) = p.ty {
                            ix_ren.insert(p.name.clone(), Ix::Var(vn.clone(), width, signed));
                        }
                    }
                    for (vn, p) in cl.vars.iter().zip(edecl.params.iter()) {
                        let pty = if ix_ren.is_empty() {
                            p.ty.clone()
                        } else {
                            p.ty.subst_ix(&ix_ren)
                        };
                        self.bind_var(vn.clone(), p.mode, pty, false, false);
                    }
                    let cb2 = match edecl.kind {
                        EffectKind::Abort => {
                            let cl_exp = if expected.is_none() && res_ty != Type::Never {
                                Some(&res_ty)
                            } else {
                                expected
                            };
                            let cb2_res = self.elab_expr(&cl.body, cl_exp);
                            self.vars = saved;
                            let cb2 = cb2_res?;
                            res_ty = reconcile_types(&res_ty, cb2.ty_ref(), &cl.loc)?;
                            cb2
                        }
                        EffectKind::Call | EffectKind::Resumable => {
                            let saved_loops = std::mem::take(&mut self.loops);
                            let saved_ret = self.fn_ret_ty.take();
                            let cb2_res = self.elab_expr(&cl.body, Some(&edecl.ret_ty));
                            self.loops = saved_loops;
                            self.fn_ret_ty = saved_ret;
                            self.vars = saved;
                            cb2_res?
                        }
                    };
                    eclauses.push(HandleClause {
                        eff_ref: cr,
                        vars: cl.vars.clone(),
                        body: cb2,
                        captures: Vec::new(),
                        loc: cl.loc.clone(),
                    });
                }
                Ok(Expr::new(
                    ExprKind::Handle {
                        body: Box::new(b2),
                        clauses: eclauses,
                    },
                    Some(res_ty),
                    loc.clone(),
                ))
            }
            ExprKind::Call {
                callee,
                type_args,
                args,
                ..
            } => self.elab_call(callee, type_args, args, expected, loc),
            ExprKind::TailCall {
                callee,
                type_args,
                args,
            } => self.elab_tail_call(callee, type_args, args, expected, loc),
            ExprKind::Dispatch {
                table,
                index,
                args,
                tail,
            } => self.elab_dispatch(table, index, args, *tail, expected, loc),
            ExprKind::Prim {
                op,
                type_arg,
                order,
                args,
            } => self.elab_prim(op, type_arg.as_ref(), order.as_deref(), args, expected, loc),
            ExprKind::ActorSpawn { actor_ref, inits } => {
                let (cr, adecl) = self.env.lookup_actor(actor_ref).ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: unknown actor `{}`",
                        loc, actor_ref.name
                    )
                })?;
                let adecl = adecl.clone();
                if inits.len() != adecl.fields.len() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: actor `{}` expects {} initial field(s), got {}",
                        loc,
                        adecl.name,
                        adecl.fields.len(),
                        inits.len()
                    ));
                }
                let mut einits = Vec::with_capacity(inits.len());
                for (f, ie) in adecl.fields.iter().zip(inits.iter()) {
                    einits.push(self.elab_expr(ie, Some(&f.ty))?);
                }
                let ty = Type::Actor(cr.clone());
                check_expected(&ty, expected, loc, "actor-spawn")?;
                Ok(Expr::new(
                    ExprKind::ActorSpawn {
                        actor_ref: cr,
                        inits: einits,
                    },
                    Some(ty),
                    loc.clone(),
                ))
            }
            ExprKind::ActorSend { actor, msg, args } => {
                let a2 = self.elab_expr(actor, None)?;
                let aref = match a2.ty_ref() {
                    Type::Actor(r) => r.clone(),
                    other => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: actor-send! expects Actor, got {}",
                            loc, other
                        ))
                    }
                };
                let (_, adecl) = self.env.lookup_actor(&aref).ok_or_else(|| {
                    format!("bedrock [elaborate]: {}: unknown actor `{}`", loc, aref.name)
                })?;
                let h = adecl
                    .handlers
                    .iter()
                    .find(|h| h.msg_name == *msg)
                    .ok_or_else(|| {
                        format!(
                            "bedrock [elaborate]: {}: actor `{}` has no handler `{}`",
                            loc, adecl.name, msg
                        )
                    })?
                    .clone();
                if args.len() != h.params.len() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: message `{}` expects {} argument(s), got {}",
                        loc,
                        msg,
                        h.params.len(),
                        args.len()
                    ));
                }
                let mut eargs = Vec::with_capacity(args.len());
                for (a, p) in args.iter().zip(h.params.iter()) {
                    eargs.push(self.elab_expr(a, Some(&p.ty))?);
                }
                check_expected(&Type::Unit, expected, loc, "actor-send!")?;
                Ok(Expr::new(
                    ExprKind::ActorSend {
                        actor: Box::new(a2),
                        msg: msg.clone(),
                        args: eargs,
                    },
                    Some(Type::Unit),
                    loc.clone(),
                ))
            }
            ExprKind::ActorAsk { actor, msg, args } => {
                let a2 = self.elab_expr(actor, None)?;
                let aref = match a2.ty_ref() {
                    Type::Actor(r) => r.clone(),
                    other => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: actor-ask! expects Actor, got {}",
                            loc, other
                        ))
                    }
                };
                let (_, adecl) = self.env.lookup_actor(&aref).ok_or_else(|| {
                    format!("bedrock [elaborate]: {}: unknown actor `{}`", loc, aref.name)
                })?;
                let h = adecl
                    .handlers
                    .iter()
                    .find(|h| h.msg_name == *msg)
                    .ok_or_else(|| {
                        format!(
                            "bedrock [elaborate]: {}: actor `{}` has no handler `{}`",
                            loc, adecl.name, msg
                        )
                    })?
                    .clone();
                if args.len() != h.params.len() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: message `{}` expects {} argument(s), got {}",
                        loc,
                        msg,
                        h.params.len(),
                        args.len()
                    ));
                }
                let mut eargs = Vec::with_capacity(args.len());
                for (a, p) in args.iter().zip(h.params.iter()) {
                    eargs.push(self.elab_expr(a, Some(&p.ty))?);
                }
                let rty = h.ret_ty.clone();
                check_expected(&rty, expected, loc, &format!("actor-ask! {}", msg))?;
                Ok(Expr::new(
                    ExprKind::ActorAsk {
                        actor: Box::new(a2),
                        msg: msg.clone(),
                        args: eargs,
                    },
                    Some(rty),
                    loc.clone(),
                ))
            }
        }
    }

    fn elab_lambda(
        &mut self,
        params: &[KParam],
        body: &Expr,
        expected_ty: Option<&Type>,
        exp_fn_override: Option<(&[KParam], Option<&Type>, bool, &HashSet<String>)>,
        loc: &Loc,
    ) -> Result<Expr, String> {
        let (exp_params, exp_ret, exp_no_suspend, unresolved_opt) = match exp_fn_override {
            Some((ep, er, ns, unres)) => (Some(ep), er, ns, Some(unres)),
            None => match expected_ty {
                Some(Type::Fn(ep, er, ns)) => (Some(ep.as_slice()), Some(er.as_ref()), *ns, None),
                _ => (None, None, false, None),
            },
        };
        let has_unann = params.iter().any(|p| p.ty == Type::Var("__infer".into()));
        if has_unann {
            let ep = exp_params.ok_or_else(|| {
                let first = params
                    .iter()
                    .find(|p| p.ty == Type::Var("__infer".into()))
                    .unwrap();
                format!(
                    "bedrock [elaborate]: {}: cannot infer parameter type for unannotated parameter `{}` (add a type annotation or pass where a `(Fn ...)` type is expected)",
                    loc, first.name
                )
            })?;
            if ep.len() != params.len() {
                return Err(format!(
                    "bedrock [elaborate]: {}: closure/view expects {} parameter(s), got {}",
                    loc,
                    ep.len(),
                    params.len()
                ));
            }
        }
        // Build dependent-index alpha-renaming map from expected `Fn` param names
        // (e.g. `(define-view ... -> ([s : (Ref (Slice u8 n))] [n : u64]))`) to the
        // actual lambda param names (e.g. `(let-view ([(s slen) ...]))`).
        let mut ix_rename: HashMap<String, Ix> = HashMap::new();
        if let Some(ep) = exp_params {
            for (exp_p, act_p) in ep.iter().zip(params.iter()) {
                if exp_p.name != act_p.name {
                    if let Type::Int(w, signed) = exp_p.ty {
                        ix_rename.insert(
                            exp_p.name.clone(),
                            Ix::Var(act_p.name.clone(), w, signed),
                        );
                    }
                }
            }
        }
        let saved_vars = self.vars.clone();
        let saved_loops = std::mem::take(&mut self.loops);
        let saved_ret = self.fn_ret_ty.take();

        let res = (|| -> Result<(Vec<KParam>, Expr, Type), String> {
            let resolved_ps = if has_unann {
                let ep = exp_params.unwrap();
                let mut pre_ps = Vec::with_capacity(params.len());
                for (i, p) in params.iter().enumerate() {
                    if p.ty == Type::Var("__infer".into()) {
                        let exp_p = &ep[i];
                        if let Some(unres) = unresolved_opt {
                            if type_mentions_tvar_set(&exp_p.ty, unres) {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: cannot infer parameter type for unannotated parameter `{}`",
                                    loc, p.name
                                ));
                            }
                        }
                        let rty = if ix_rename.is_empty() {
                            exp_p.ty.clone()
                        } else {
                            exp_p.ty.subst_ix(&ix_rename)
                        };
                        pre_ps.push((
                            false,
                            KParam {
                                name: p.name.clone(),
                                mode: exp_p.mode,
                                ty: rty,
                            },
                        ));
                    } else {
                        let ty = self.elab_type_inner(&p.ty, true, loc)?;
                        pre_ps.push((
                            true,
                            KParam {
                                name: p.name.clone(),
                                mode: p.mode,
                                ty,
                            },
                        ));
                    }
                }
                for (_, p) in &pre_ps {
                    self.bind_var(p.name.clone(), p.mode, p.ty.clone(), false, false);
                }
                let mut final_ps = Vec::with_capacity(pre_ps.len());
                for (was_ann, p) in pre_ps {
                    let final_p = if was_ann {
                        let ty2 = self.elab_type_inner(&p.ty, false, loc)?;
                        if matches!(ty2, Type::Slice(_, _)) && p.mode == Mode::Owned {
                            return Err(format!(
                                "bedrock [elaborate]: {}: parameter `{}` of unsized type `{}` must be passed as (Ref ...) or (Mut ...)",
                                loc, p.name, ty2
                            ));
                        }
                        if ty2.is_simd_mask() && matches!(p.mode, Mode::Ref | Mode::Mut) {
                            return Err(format!(
                                "bedrock [elaborate]: {}: parameter `{}` of register-only SIMD mask type `{}` must be passed by value",
                                loc, p.name, ty2
                            ));
                        }
                        KParam {
                            name: p.name,
                            mode: p.mode,
                            ty: ty2,
                        }
                    } else {
                        p
                    };
                    self.bind_var(
                        final_p.name.clone(),
                        final_p.mode,
                        final_p.ty.clone(),
                        false,
                        false,
                    );
                    final_ps.push(final_p);
                }
                final_ps
            } else {
                let (_, fps) = self.elab_params(params, &[], loc)?;
                fps
            };

            let body_exp_owned = exp_ret.map(|er| {
                if ix_rename.is_empty() {
                    er.clone()
                } else {
                    er.subst_ix(&ix_rename)
                }
            });
            let b2 = self.elab_expr(body, body_exp_owned.as_ref())?;
            // An aborting callback can inhabit its expected result type.
            let ret_ty = if *b2.ty_ref() == Type::Never {
                body_exp_owned.unwrap_or(Type::Never)
            } else {
                b2.ty_ref().clone()
            };
            if self.env.layout(8).type_contains_second_class(&ret_ty, true) {
                return Err(format!(
                    "bedrock [elaborate]: {}: closure cannot return second-class type `{}`",
                    loc, ret_ty
                ));
            }
            let fn_ty = Type::Fn(resolved_ps.clone(), Box::new(ret_ty), exp_no_suspend);
            if let Some(exp) = expected_ty {
                check_expected(&fn_ty, Some(exp), loc, "closure")?;
            }
            Ok((resolved_ps, b2, fn_ty))
        })();

        self.vars = saved_vars;
        self.loops = saved_loops;
        self.fn_ret_ty = saved_ret;

        let (resolved_ps, b2, fn_ty) = res?;
        Ok(Expr::new(
            ExprKind::Lambda {
                params: resolved_ps,
                body: Box::new(b2),
                captures: Vec::new(),
            },
            Some(fn_ty),
            loc.clone(),
        ))
    }

    fn eta_expand_fn_ref(
        &mut self,
        fref: &KRef,
        expected_fn: &Type,
        unresolved: &HashSet<String>,
        loc: &Loc,
    ) -> Result<Expr, String> {
        let Type::Fn(exp_ps, exp_ret, exp_no_suspend) = expected_fn else {
            unreachable!();
        };
        let (cr, decl) = self.env.lookup_fn(fref).ok_or_else(|| {
            format!(
                "bedrock [elaborate]: {}: unknown function `{}`",
                loc, fref.name
            )
        })?;
        let (fparams, is_mono) = match decl {
            FnCalleeDecl::Fn(f) => (f.params.clone(), f.forall.is_empty() && f.regions.is_empty()),
            FnCalleeDecl::ExportC(e) => (e.params.clone(), true),
            FnCalleeDecl::ImportC(i) => (i.params.clone(), true),
        };
        if fparams.len() != exp_ps.len() {
            return Err(format!(
                "bedrock [elaborate]: {}: function `{}` expects {} parameter(s), but closure type expects {}",
                loc,
                cr.name,
                fparams.len(),
                exp_ps.len()
            ));
        }
        for (idx, (fp, ep)) in fparams.iter().zip(exp_ps.iter()).enumerate() {
            if fp.mode != ep.mode {
                let mode_str = |m: Mode| match m {
                    Mode::Owned => "owned",
                    Mode::Ref => "ref",
                    Mode::Mut => "mut",
                };
                return Err(format!(
                    "bedrock [elaborate]: {}: function `{}` parameter {} has mode `{}`, expected `{}`",
                    loc,
                    cr.name,
                    idx + 1,
                    mode_str(fp.mode),
                    mode_str(ep.mode)
                ));
            }
        }
        let mut eta_names = Vec::with_capacity(exp_ps.len());
        for i in 0..exp_ps.len() {
            let mut suffix = 0usize;
            let cand = loop {
                let s = if suffix == 0 {
                    format!("__eta_{}", i)
                } else {
                    format!("__eta_{}_{}", i, suffix)
                };
                if !self.vars.contains_key(&s) && !eta_names.contains(&s) {
                    break s;
                }
                suffix += 1;
            };
            eta_names.push(cand);
        }
        let mut ep_ix_ren: HashMap<String, Ix> = HashMap::new();
        for (ep, en) in exp_ps.iter().zip(eta_names.iter()) {
            if let Type::Int(w, s) = ep.ty {
                ep_ix_ren.insert(ep.name.clone(), Ix::Var(en.clone(), w, s));
            }
        }
        let mut fp_ix_ren: HashMap<String, Ix> = HashMap::new();
        for (fp, en) in fparams.iter().zip(eta_names.iter()) {
            if let Type::Int(w, s) = fp.ty {
                fp_ix_ren.insert(fp.name.clone(), Ix::Var(en.clone(), w, s));
            }
        }
        let mut eta_params = Vec::with_capacity(exp_ps.len());
        for ((ep, fp), en) in exp_ps.iter().zip(fparams.iter()).zip(eta_names.iter()) {
            let ety = ep.ty.subst_ix(&ep_ix_ren);
            let pty = if is_mono && type_mentions_tvar_set(&ety, unresolved) {
                fp.ty.subst_ix(&fp_ix_ren)
            } else {
                ety
            };
            eta_params.push(KParam {
                name: en.clone(),
                mode: ep.mode,
                ty: pty,
            });
        }
        let saved_vars = self.vars.clone();
        let saved_loops = std::mem::take(&mut self.loops);
        let saved_ret = self.fn_ret_ty.take();
        for p in &eta_params {
            self.bind_var(p.name.clone(), p.mode, p.ty.clone(), false, false);
        }
        let arg_vars: Vec<Expr> = eta_params
            .iter()
            .map(|p| {
                Expr::new(
                    ExprKind::Var {
                        name: p.name.clone(),
                        top_ref: None,
                    },
                    None,
                    loc.clone(),
                )
            })
            .collect();
        let exp_ret_opt = if !type_mentions_tvar_set(exp_ret, unresolved) {
            Some(exp_ret.as_ref())
        } else {
            None
        };
        let call_res = self.elab_call(&Callee::TopLevel(cr.clone()), &[], &arg_vars, exp_ret_opt, loc);
        self.vars = saved_vars;
        self.loops = saved_loops;
        self.fn_ret_ty = saved_ret;
        let call2 = call_res?;
        let bty = call2.ty_ref().clone();
        if self.env.layout(8).type_contains_second_class(&bty, true) {
            return Err(format!(
                "bedrock [elaborate]: {}: eta-expanded function `{}` cannot return second-class type `{}`",
                loc, cr.name, bty
            ));
        }
        let fty = Type::Fn(eta_params.clone(), Box::new(bty), *exp_no_suspend);
        if exp_ret_opt.is_some() && !type_mentions_tvar_set(expected_fn, unresolved) {
            check_expected(
                &fty,
                Some(expected_fn),
                loc,
                &format!("eta-expanded function `{}`", cr.name),
            )?;
        }
        Ok(Expr::new(
            ExprKind::Lambda {
                params: eta_params,
                body: Box::new(call2),
                captures: Vec::new(),
            },
            Some(fty),
            loc.clone(),
        ))
    }

    fn check_tail_callee_compat(
        &self,
        callee_params: &[KParam],
        callee_ret: &Type,
        callee_cc: CallConv,
        callee_effects: &[KRef],
        callee_target: &[String],
        ctx_label: &str,
        loc: &Loc,
    ) -> Result<(), String> {
        let Some(ref cur) = self.current_fn else {
            return Err(format!(
                "bedrock [elaborate]: {}: `{}` is only permitted inside a `define-fn` (not `export-c`, actor handlers, or `define-test`)",
                loc, ctx_label
            ));
        };
        if cur.view_sig().is_some() {
            return Err(format!(
                "bedrock [elaborate]: {}: `{}` is not permitted inside a `define-view`",
                loc, ctx_label
            ));
        }
        if !cur.regions.is_empty() || !cur.ghosts.is_empty() {
            return Err(format!(
                "bedrock [elaborate]: {}: `{}` is not supported in region-polymorphic or ghost-parameterized function `{}`",
                loc, ctx_label, cur.name
            ));
        }
        if cur.attrs.cc != callee_cc {
            return Err(format!(
                "bedrock [elaborate]: {}: `{}` calling convention mismatch (caller `{}` has `{:?}`, callee has `{:?}`)",
                loc, ctx_label, cur.name, cur.attrs.cc, callee_cc
            ));
        }
        if cur.attrs.target != callee_target {
            return Err(format!(
                "bedrock [elaborate]: {}: `{}` #:target feature mismatch with caller `{}`",
                loc, ctx_label, cur.name
            ));
        }
        for e in cur.effects.iter().chain(callee_effects.iter()) {
            if let Some((_, ed)) = self.env.lookup_effect(e) {
                if ed.kind != EffectKind::Call {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` cannot be used with non-#:call effect `{}`",
                        loc, ctx_label, ed.name
                    ));
                }
            }
        }
        if cur.params.len() != callee_params.len() {
            return Err(format!(
                "bedrock [elaborate]: {}: `{}` requires matching parameter count for guaranteed tail call (caller `{}` has {}, callee has {})",
                loc,
                ctx_label,
                cur.name,
                cur.params.len(),
                callee_params.len()
            ));
        }
        for (i, (cp, tp)) in cur.params.iter().zip(callee_params.iter()).enumerate() {
            if cp.mode != tp.mode || !type_equal(&cp.ty, &tp.ty) {
                return Err(format!(
                    "bedrock [elaborate]: {}: `{}` parameter #{} must match caller `{}` signature (caller has `{:?} {}`, callee has `{:?} {}`)",
                    loc, ctx_label, i, cur.name, cp.mode, cp.ty, tp.mode, tp.ty
                ));
            }
        }
        if !type_equal(&cur.ret_ty, callee_ret) {
            return Err(format!(
                "bedrock [elaborate]: {}: `{}` return type `{}` must match caller `{}` return type `{}`",
                loc, ctx_label, callee_ret, cur.name, cur.ret_ty
            ));
        }
        Ok(())
    }

    fn elab_dispatch(
        &mut self,
        table: &KRef,
        index: &Expr,
        args: &[Expr],
        tail: bool,
        expected: Option<&Type>,
        loc: &Loc,
    ) -> Result<Expr, String> {
        let (cr, dt) = self.env.lookup_dispatch_table(table).ok_or_else(|| {
            format!(
                "bedrock [elaborate]: {}: unknown dispatch table `{}`",
                loc, table.name
            )
        })?;
        let dt = dt.clone();
        let kw = if tail { "tail-dispatch" } else { "dispatch" };
        let idx2 = if matches!(index.kind, ExprKind::Int(_)) && index.ty.is_none() {
            self.elab_expr(index, Some(&Type::U64))?
        } else {
            self.elab_expr(index, None)?
        };
        if !idx2.ty_ref().is_int() {
            return Err(format!(
                "bedrock [elaborate]: {}: `{}` index must have integer type, got `{}`",
                idx2.loc,
                kw,
                idx2.ty_ref()
            ));
        }
        if args.len() != dt.params.len() {
            return Err(format!(
                "bedrock [elaborate]: {}: `{}` on `{}` expects {} arg(s), got {}",
                loc,
                kw,
                dt.name,
                dt.params.len(),
                args.len()
            ));
        }
        let mut eargs = Vec::with_capacity(args.len());
        let mut ix_env: HashMap<String, Ix> = HashMap::new();
        for (a, p) in args.iter().zip(dt.params.iter()) {
            let pty = p.ty.subst_ix(&ix_env);
            let a2 = self.elab_expr(a, Some(&pty))?;
            if p.mode == Mode::Mut {
                self.check_not_foreign_drop_mut_place(
                    &a2,
                    &a2.loc,
                    &format!("{} `{}`", kw, dt.name),
                )?;
            }
            if p.mode == Mode::Owned && p.ty.is_int() {
                if let Some(aix) = self.expr_as_ix(&a2) {
                    ix_env.insert(p.name.clone(), aix);
                }
            }
            eargs.push(a2);
        }
        let ret_sub = dt.ret_ty.subst_ix(&ix_env);
        if tail {
            self.check_tail_callee_compat(
                &dt.params,
                &ret_sub,
                dt.cc,
                &dt.effects,
                &dt.target,
                &format!("tail-dispatch `{}`", dt.name),
                loc,
            )?;
        }
        check_expected(&ret_sub, expected, loc, kw)?;
        Ok(Expr::new(
            ExprKind::Dispatch {
                table: cr,
                index: Box::new(idx2),
                args: eargs,
                tail,
            },
            Some(ret_sub),
            loc.clone(),
        ))
    }

    fn elab_tail_call(
        &mut self,
        callee: &KRef,
        explicit_targs: &[Type],
        args: &[Expr],
        expected: Option<&Type>,
        loc: &Loc,
    ) -> Result<Expr, String> {
        let (cr, decl) = self.env.lookup_fn(callee).ok_or_else(|| {
            format!(
                "bedrock [elaborate]: {}: unknown function `{}` in `tail-call`",
                loc, callee.name
            )
        })?;
        let FnCalleeDecl::Fn(f) = decl else {
            return Err(format!(
                "bedrock [elaborate]: {}: `tail-call` target `{}` must be a `define-fn` (not `export-c` or `import-c`)",
                loc, cr.name
            ));
        };
        let f = f.clone();
        if f.view_sig().is_some() {
            return Err(format!(
                "bedrock [elaborate]: {}: `tail-call` target `{}` cannot be a `define-view`",
                loc, cr.name
            ));
        }
        if !f.regions.is_empty() || !f.ghosts.is_empty() {
            return Err(format!(
                "bedrock [elaborate]: {}: `tail-call` target `{}` cannot have #:region or #:ghost parameters",
                loc, cr.name
            ));
        }
        let call_expr =
            self.elab_call(&Callee::TopLevel(cr.clone()), explicit_targs, args, expected, loc)?;
        let ret_ty = call_expr.ty_ref().clone();
        let ExprKind::Call {
            type_args,
            args: eargs,
            ..
        } = call_expr.kind
        else {
            unreachable!()
        };
        let mut tenv: HashMap<String, Type> = HashMap::new();
        for (tv, ta) in f.forall.iter().zip(type_args.iter()) {
            tenv.insert(tv.clone(), ta.clone());
        }
        let sub_params: Vec<KParam> = f
            .params
            .iter()
            .map(|p| KParam {
                name: p.name.clone(),
                mode: p.mode,
                ty: p.ty.subst_types(&tenv),
            })
            .collect();
        let sub_ret = f.ret_ty.subst_types(&tenv);
        self.check_tail_callee_compat(
            &sub_params,
            &sub_ret,
            f.attrs.cc,
            &f.effects,
            &f.attrs.target,
            &format!("tail-call `{}`", cr.name),
            loc,
        )?;
        Ok(Expr::new(
            ExprKind::TailCall {
                callee: cr,
                type_args,
                args: eargs,
            },
            Some(ret_ty),
            loc.clone(),
        ))
    }

    fn elab_call(
        &mut self,
        callee: &Callee,
        explicit_targs: &[Type],
        args: &[Expr],
        expected: Option<&Type>,
        loc: &Loc,
    ) -> Result<Expr, String> {
        match callee {
            Callee::Local(lname) => {
                let vb = self.vars.get(lname).cloned().ok_or_else(|| {
                    format!("bedrock [elaborate]: {}: unbound local fn `{}`", loc, lname)
                })?;
                let Type::Fn(ps, ret, _) = vb.ty else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` is not a function (has type {})",
                        loc, lname, vb.ty
                    ));
                };
                if args.len() != ps.len() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` expects {} args, got {}",
                        loc,
                        lname,
                        ps.len(),
                        args.len()
                    ));
                }
                let mut eargs = Vec::with_capacity(args.len());
                for (a, p) in args.iter().zip(ps.iter()) {
                    let a2 = self.elab_expr(a, Some(&p.ty))?;
                    if p.mode == Mode::Mut {
                        self.check_not_foreign_drop_mut_place(
                            &a2,
                            &a2.loc,
                            &format!("call to `{}`", lname),
                        )?;
                    }
                    eargs.push(a2);
                }
                check_expected(&ret, expected, loc, lname)?;
                Ok(Expr::new(
                    ExprKind::Call {
                        callee: Callee::Local(lname.clone()),
                        type_args: Vec::new(),
                        ghost_args: Vec::new(),
                        args: eargs,
                    },
                    Some(*ret),
                    loc.clone(),
                ))
            }
            Callee::TopLevel(fref) => {
                let (cr, decl) = self.env.lookup_fn(fref).ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: unknown function `{}`",
                        loc, fref.name
                    )
                })?;
                let (forall, regions, ghosts, params, ret_ty) = match decl {
                    FnCalleeDecl::Fn(f) => (
                        f.forall.clone(),
                        f.regions.clone(),
                        f.ghosts.clone(),
                        f.params.clone(),
                        f.ret_ty.clone(),
                    ),
                    FnCalleeDecl::ExportC(e) => (
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        e.params.clone(),
                        e.ret_ty.clone(),
                    ),
                    FnCalleeDecl::ImportC(i) => (
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        i.params.clone(),
                        i.ret_ty.clone(),
                    ),
                };
                if args.len() != params.len() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` expects {} args, got {}",
                        loc,
                        cr.name,
                        params.len(),
                        args.len()
                    ));
                }

                let forall_set: HashSet<String> = forall.iter().cloned().collect();
                let reg_set: HashSet<String> = regions.iter().cloned().collect();
                let ghost_set: HashSet<String> = ghosts.iter().map(|g| g.name.clone()).collect();

                let mut tenv: HashMap<String, Type> = HashMap::new();
                let mut ix_env: HashMap<String, Ix> = HashMap::new();
                let mut reg_env: HashMap<String, String> = HashMap::new();

                if !explicit_targs.is_empty() {
                    if explicit_targs.len() > forall.len() {
                        return Err(format!(
                            "bedrock [elaborate]: {}: function `{}` expects at most {} type argument(s), got {}",
                            loc,
                            cr.name,
                            forall.len(),
                            explicit_targs.len()
                        ));
                    }
                    for (tv, ta) in forall.iter().zip(explicit_targs.iter()) {
                        tenv.insert(tv.clone(), self.elab_type(ta, loc)?);
                    }
                }
                if let Some(exp) = expected {
                    unify_type_vars(&ret_ty, exp, &forall_set, &mut tenv, loc)?;
                    unify_regions(&ret_ty, exp, &reg_set, &mut reg_env);
                    unify_ix(&ret_ty, exp, &ghost_set, &mut ix_env);
                }

                // Pass 0: non-callable, non-deferred-lit args
                // Pass 1: deferred lambdas & auto-eta-expanded named functions
                // Pass 2: deferred untyped integer literals
                enum ArgSlot {
                    Done(Expr),
                    DeferCallable,
                    DeferLit,
                }
                let mut slots: Vec<ArgSlot> = Vec::with_capacity(args.len());

                for (a, p) in args.iter().zip(params.iter()) {
                    let pty_subst = p
                        .ty
                        .subst_types(&tenv)
                        .subst_regions(&reg_env)
                        .subst_ix(&ix_env);
                    let unresolved_tvars: HashSet<String> = forall
                        .iter()
                        .filter(|v| !tenv.contains_key(*v))
                        .cloned()
                        .collect();
                    let unresolved_regs: HashSet<String> = regions
                        .iter()
                        .filter(|r| !reg_env.contains_key(*r))
                        .cloned()
                        .collect();

                    let is_deferred_callable = matches!(pty_subst, Type::Fn(_, _, _))
                        && (matches!(a.kind, ExprKind::Lambda { .. })
                            || matches!(&a.kind, ExprKind::Var { name, .. } if !self.vars.contains_key(name)));
                    let is_deferred_lit = matches!(a.kind, ExprKind::Int(_))
                        && a.ty.is_none()
                        && matches!(&p.ty, Type::Var(tv) if forall_set.contains(tv) && !tenv.contains_key(tv));

                    if is_deferred_callable {
                        slots.push(ArgSlot::DeferCallable);
                    } else if is_deferred_lit {
                        slots.push(ArgSlot::DeferLit);
                    } else {
                        let can_check_exp = !type_mentions_tvar_set(&pty_subst, &unresolved_tvars)
                            && !type_mentions_region_set(&pty_subst, &unresolved_regs)
                            && !matches!(
                                pty_subst,
                                Type::Slice(_, _) | Type::Arena(_) | Type::In(_, _)
                            );
                        let exp_arg = if can_check_exp {
                            Some(pty_subst)
                        } else {
                            None
                        };
                        let a2 = self.elab_expr(a, exp_arg.as_ref())?;
                        unify_type_vars(&p.ty, a2.ty_ref(), &forall_set, &mut tenv, loc)?;
                        unify_regions(&p.ty, a2.ty_ref(), &reg_set, &mut reg_env);
                        unify_ix(&p.ty, a2.ty_ref(), &ghost_set, &mut ix_env);
                        if let Some(aix) = self.expr_as_ix(&a2) {
                            ix_env.insert(p.name.clone(), aix);
                        }
                        slots.push(ArgSlot::Done(a2));
                    }
                }

                // Pass 1: elaborate deferred lambdas and eta-expanded top-level functions
                for (i, (a, p)) in args.iter().zip(params.iter()).enumerate() {
                    if !matches!(slots[i], ArgSlot::DeferCallable) {
                        continue;
                    }
                    let pty = p
                        .ty
                        .subst_types(&tenv)
                        .subst_regions(&reg_env)
                        .subst_ix(&ix_env);
                    let unresolved: HashSet<String> = forall
                        .iter()
                        .filter(|v| !tenv.contains_key(*v))
                        .cloned()
                        .collect();
                    let a2 = match (&a.kind, &pty) {
                        (
                            ExprKind::Lambda {
                                params: lps,
                                body: lbody,
                                ..
                            },
                            Type::Fn(fps, fret, ns),
                        ) => {
                            if type_mentions_tvar_set(&pty, &unresolved) {
                                let exp_ret_opt = if type_mentions_tvar_set(fret, &unresolved) {
                                    None
                                } else {
                                    Some(fret.as_ref())
                                };
                                self.elab_lambda(
                                    lps,
                                    lbody,
                                    None,
                                    Some((fps.as_slice(), exp_ret_opt, *ns, &unresolved)),
                                    &a.loc,
                                )?
                            } else {
                                self.elab_lambda(lps, lbody, Some(&pty), None, &a.loc)?
                            }
                        }
                        (ExprKind::Var { name, top_ref }, Type::Fn(_, _, _)) => {
                            let lookup_ref = top_ref
                                .as_ref()
                                .cloned()
                                .unwrap_or_else(|| KRef::local(name));
                            if let Some((fn_cref, _)) = self.env.lookup_fn(&lookup_ref) {
                                self.eta_expand_fn_ref(&fn_cref, &pty, &unresolved, &a.loc)?
                            } else {
                                self.elab_expr(a, Some(&pty))?
                            }
                        }
                        _ => self.elab_expr(a, Some(&pty))?,
                    };
                    unify_type_vars(&p.ty, a2.ty_ref(), &forall_set, &mut tenv, loc)?;
                    unify_regions(&p.ty, a2.ty_ref(), &reg_set, &mut reg_env);
                    unify_ix(&p.ty, a2.ty_ref(), &ghost_set, &mut ix_env);
                    slots[i] = ArgSlot::Done(a2);
                }

                // Pass 2: elaborate deferred untyped integer literals & validate every argument
                let mut final_args = Vec::with_capacity(args.len());
                for (i, (a, p)) in args.iter().zip(params.iter()).enumerate() {
                    let a2 = match std::mem::replace(&mut slots[i], ArgSlot::DeferLit) {
                        ArgSlot::Done(ex) => ex,
                        ArgSlot::DeferLit => {
                            let pty = p
                                .ty
                                .subst_types(&tenv)
                                .subst_regions(&reg_env)
                                .subst_ix(&ix_env);
                            let unresolved: HashSet<String> = forall
                                .iter()
                                .filter(|v| !tenv.contains_key(*v))
                                .cloned()
                                .collect();
                            let exp = if type_mentions_tvar_set(&pty, &unresolved)
                                || pty == Type::Never
                            {
                                None
                            } else {
                                Some(pty)
                            };
                            let el = self.elab_expr(a, exp.as_ref())?;
                            unify_type_vars(&p.ty, el.ty_ref(), &forall_set, &mut tenv, loc)?;
                            unify_regions(&p.ty, el.ty_ref(), &reg_set, &mut reg_env);
                            unify_ix(&p.ty, el.ty_ref(), &ghost_set, &mut ix_env);
                            if let Some(aix) = self.expr_as_ix(&el) {
                                ix_env.insert(p.name.clone(), aix);
                            }
                            el
                        }
                        ArgSlot::DeferCallable => unreachable!(),
                    };
                    final_args.push(a2);
                }

                // Final validation pass over EVERY argument against fully substituted formals
                for (a2, p) in final_args.iter().zip(params.iter()) {
                    let pty_final = p
                        .ty
                        .subst_types(&tenv)
                        .subst_regions(&reg_env)
                        .subst_ix(&ix_env);
                    check_expected(
                        a2.ty_ref(),
                        Some(&pty_final),
                        &a2.loc,
                        &format!("argument `{}` of `{}`", p.name, cr.name),
                    )?;
                    if p.mode == Mode::Mut {
                        self.check_not_foreign_drop_mut_place(
                            a2,
                            &a2.loc,
                            &format!("call to `{}`", cr.name),
                        )?;
                    }
                }

                let final_targs: Vec<Type> = forall
                    .iter()
                    .map(|tv| {
                        tenv.get(tv).cloned().ok_or_else(|| {
                            format!(
                                "bedrock [elaborate]: {}: could not infer type argument `{}` for `{}`",
                                loc, tv, cr.name
                            )
                        })
                    })
                    .collect::<Result<_, _>>()?;
                let final_ghosts: Vec<Ix> = ghosts
                    .iter()
                    .map(|g| {
                        ix_env.get(&g.name).cloned().ok_or_else(|| {
                            format!(
                                "bedrock [elaborate]: {}: cannot infer ghost index `{}` in call to `{}`",
                                loc, g.name, cr.name
                            )
                        })
                    })
                    .collect::<Result<_, _>>()?;
                let concrete_ret = ret_ty
                    .subst_types(&tenv)
                    .subst_regions(&reg_env)
                    .subst_ix(&ix_env);
                check_expected(&concrete_ret, expected, loc, &cr.name)?;
                Ok(Expr::new(
                    ExprKind::Call {
                        callee: Callee::TopLevel(cr),
                        type_args: final_targs,
                        ghost_args: final_ghosts,
                        args: final_args,
                    },
                    Some(concrete_ret),
                    loc.clone(),
                ))
            }
        }
    }

    fn elab_prim(
        &mut self,
        op: &str,
        type_arg: Option<&Type>,
        order: Option<&str>,
        args: &[Expr],
        expected: Option<&Type>,
        loc: &Loc,
    ) -> Result<Expr, String> {
        let targ = match type_arg {
            Some(t) => Some(self.elab_type(t, loc)?),
            None => None,
        };
        let ord_owned = order.map(|s| s.to_string());

        // Enforce unsafe block for raw pointer primitives
        if matches!(
            op,
            "null-ptr"
                | "ptr-null?"
                | "ptr-add"
                | "ptr-read"
                | "ptr-atomic-load"
                | "ptr-write!"
                | "ptr-cast"
                | "ptr-to-int"
                | "int-to-ptr"
                | "slice-from-raw-parts"
                | "slice-as-ptr"
                | "ref-as-ptr"
                | "mut-as-ptr"
                | "mut-from-ref"
                | "ptr-alloc"
                | "ptr-try-alloc"
                | "ptr-alloc-uninit"
                | "ptr-copy!"
                | "ptr-realloc!"
                | "ptr-free!"
                | "ptr-drop!"
                | "maybe-uninit-take!"
                | "maybe-uninit-drop-in-place!"
                | "cfn-call"
        ) && !self.in_unsafe
        {
            return Err(format!(
                "bedrock [elaborate]: {}: `{}` is only allowed inside an `(unsafe ...)` block",
                loc, op
            ));
        }

        let mk = |eargs: Vec<Expr>, ty: Type, ta: Option<Type>| {
            Expr::new(
                ExprKind::Prim {
                    op: op.to_string(),
                    type_arg: ta,
                    order: ord_owned.clone(),
                    args: eargs,
                },
                Some(ty),
                loc.clone(),
            )
        };

        let require_arity = |n: usize| -> Result<(), String> {
            if args.len() != n {
                return Err(format!(
                    "bedrock [elaborate]: {}: `{}` expects {} argument(s), got {}",
                    loc,
                    op,
                    n,
                    args.len()
                ));
            }
            Ok(())
        };

        let prim_ctx = format!("primitive `{}`", op);

        match op {
            "+" | "-" | "*" | "+!" | "-!" | "*!" | "/" | "rem" | "bitand" | "bitor" | "bitxor"
            | "shl" | "shr" | "rotl" | "rotr" | "mul-hi" => {
                require_arity(2)?;
                let exp_int = expected.filter(|t| t.is_int());
                let (a2, b2, ty) =
                    self.elab_bin_int_pair(&args[0], &args[1], exp_int, loc, op)?;
                check_expected(&ty, expected, loc, &prim_ctx)?;
                Ok(mk(vec![a2, b2], ty, None))
            }
            "min" | "max" => {
                require_arity(2)?;
                let (a2, b2, ty) = match expected {
                    Some(Type::F64) => (
                        self.elab_expr(&args[0], Some(&Type::F64))?,
                        self.elab_expr(&args[1], Some(&Type::F64))?,
                        Type::F64,
                    ),
                    Some(t @ Type::Int(_, _)) => {
                        self.elab_bin_int_pair(&args[0], &args[1], Some(t), loc, op)?
                    }
                    _ if matches!(args[0].kind, ExprKind::Int(_)) && args[0].ty.is_none() => {
                        let b = self.elab_expr(&args[1], None)?;
                        let bty = b.ty_ref().clone();
                        if !bty.is_int() {
                            return Err(format!(
                                "bedrock [elaborate]: {}: `{}` requires integer or f64 operands, got `{}`",
                                loc, op, bty
                            ));
                        }
                        let a = self.elab_expr(&args[0], Some(&bty))?;
                        (a, b, bty)
                    }
                    _ => {
                        let a = self.elab_expr(&args[0], None)?;
                        let aty = a.ty_ref().clone();
                        if aty.is_int() {
                            let b = self.elab_expr(&args[1], Some(&aty))?;
                            (a, b, aty)
                        } else if aty == Type::F64 {
                            let b = self.elab_expr(&args[1], Some(&Type::F64))?;
                            (a, b, Type::F64)
                        } else {
                            return Err(format!(
                                "bedrock [elaborate]: {}: `{}` requires integer or f64 operands, got `{}`",
                                loc, op, aty
                            ));
                        }
                    }
                };
                check_expected(&ty, expected, loc, &prim_ctx)?;
                let cmp_op = if ty == Type::F64 {
                    if op == "min" { "f<" } else { "f>" }
                } else if op == "min" {
                    "<"
                } else {
                    ">"
                };
                let va = Expr::new(
                    ExprKind::Var {
                        name: "__br_ord_a".to_string(),
                        top_ref: None,
                    },
                    Some(ty.clone()),
                    loc.clone(),
                );
                let vb = Expr::new(
                    ExprKind::Var {
                        name: "__br_ord_b".to_string(),
                        top_ref: None,
                    },
                    Some(ty.clone()),
                    loc.clone(),
                );
                let cond = Expr::new(
                    ExprKind::Prim {
                        op: cmp_op.to_string(),
                        type_arg: None,
                        order: None,
                        args: vec![va.clone(), vb.clone()],
                    },
                    Some(Type::Bool),
                    loc.clone(),
                );
                let if_e = Expr::new(
                    ExprKind::If {
                        cond: Box::new(cond),
                        then_br: Box::new(va),
                        else_br: Box::new(vb),
                    },
                    Some(ty.clone()),
                    loc.clone(),
                );
                Ok(Expr::new(
                    ExprKind::Let {
                        bindings: vec![
                            LetBinding {
                                name: "__br_ord_a".to_string(),
                                mode: Mode::Owned,
                                ty_ann: Some(ty.clone()),
                                init: a2,
                            },
                            LetBinding {
                                name: "__br_ord_b".to_string(),
                                mode: Mode::Owned,
                                ty_ann: Some(ty.clone()),
                                init: b2,
                            },
                        ],
                        kind: LetKind::Parallel,
                        body: Box::new(if_e),
                        drops: Vec::new(),
                    },
                    Some(ty),
                    loc.clone(),
                ))
            }
            "clamp" => {
                require_arity(3)?;
                let is_untyped_int =
                    |e: &Expr| matches!(e.kind, ExprKind::Int(_)) && e.ty.is_none();
                let ty = match expected {
                    Some(t @ Type::Int(_, _)) | Some(t @ Type::F64) => t.clone(),
                    _ if !is_untyped_int(&args[0]) => {
                        self.elab_expr(&args[0], None)?.ty_ref().clone()
                    }
                    _ if !is_untyped_int(&args[1]) => {
                        self.elab_expr(&args[1], None)?.ty_ref().clone()
                    }
                    _ if !is_untyped_int(&args[2]) => {
                        self.elab_expr(&args[2], None)?.ty_ref().clone()
                    }
                    _ => Type::Int(64, true),
                };
                if !ty.is_int() && ty != Type::F64 {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `clamp` requires integer or f64 operands, got `{}`",
                        loc, ty
                    ));
                }
                let x2 = self.elab_expr(&args[0], Some(&ty))?;
                let lo2 = self.elab_expr(&args[1], Some(&ty))?;
                let hi2 = self.elab_expr(&args[2], Some(&ty))?;
                check_expected(&ty, expected, loc, "primitive `clamp`")?;
                let lt_op = if ty == Type::F64 { "f<" } else { "<" };
                let gt_op = if ty == Type::F64 { "f>" } else { ">" };
                let vx = Expr::new(
                    ExprKind::Var {
                        name: "__br_cl_x".to_string(),
                        top_ref: None,
                    },
                    Some(ty.clone()),
                    loc.clone(),
                );
                let vlo = Expr::new(
                    ExprKind::Var {
                        name: "__br_cl_lo".to_string(),
                        top_ref: None,
                    },
                    Some(ty.clone()),
                    loc.clone(),
                );
                let vhi = Expr::new(
                    ExprKind::Var {
                        name: "__br_cl_hi".to_string(),
                        top_ref: None,
                    },
                    Some(ty.clone()),
                    loc.clone(),
                );
                let inner_if = Expr::new(
                    ExprKind::If {
                        cond: Box::new(Expr::new(
                            ExprKind::Prim {
                                op: gt_op.to_string(),
                                type_arg: None,
                                order: None,
                                args: vec![vx.clone(), vhi.clone()],
                            },
                            Some(Type::Bool),
                            loc.clone(),
                        )),
                        then_br: Box::new(vhi),
                        else_br: Box::new(vx.clone()),
                    },
                    Some(ty.clone()),
                    loc.clone(),
                );
                let outer_if = Expr::new(
                    ExprKind::If {
                        cond: Box::new(Expr::new(
                            ExprKind::Prim {
                                op: lt_op.to_string(),
                                type_arg: None,
                                order: None,
                                args: vec![vx, vlo.clone()],
                            },
                            Some(Type::Bool),
                            loc.clone(),
                        )),
                        then_br: Box::new(vlo),
                        else_br: Box::new(inner_if),
                    },
                    Some(ty.clone()),
                    loc.clone(),
                );
                Ok(Expr::new(
                    ExprKind::Let {
                        bindings: vec![
                            LetBinding {
                                name: "__br_cl_x".to_string(),
                                mode: Mode::Owned,
                                ty_ann: Some(ty.clone()),
                                init: x2,
                            },
                            LetBinding {
                                name: "__br_cl_lo".to_string(),
                                mode: Mode::Owned,
                                ty_ann: Some(ty.clone()),
                                init: lo2,
                            },
                            LetBinding {
                                name: "__br_cl_hi".to_string(),
                                mode: Mode::Owned,
                                ty_ann: Some(ty.clone()),
                                init: hi2,
                            },
                        ],
                        kind: LetKind::Parallel,
                        body: Box::new(outer_if),
                        drops: Vec::new(),
                    },
                    Some(ty),
                    loc.clone(),
                ))
            }
            "neg" | "bitnot" | "ctz" | "clz" | "popcnt" => {
                require_arity(1)?;
                let exp_int = expected.filter(|t| t.is_int());
                let a2 = self.elab_expr(&args[0], exp_int)?;
                let ty = a2.ty_ref().clone();
                if !ty.is_int() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` requires an integer operand, got `{}`",
                        loc, op, ty
                    ));
                }
                check_expected(&ty, expected, loc, &prim_ctx)?;
                Ok(mk(vec![a2], ty, None))
            }
            "bswap" => {
                require_arity(1)?;
                let exp_int = expected.filter(|t| t.is_int());
                let a2 = self.elab_expr(&args[0], exp_int)?;
                let ty = a2.ty_ref().clone();
                if !matches!(ty, Type::Int(w, _) if w >= 16) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `bswap` requires a 16-, 32- or 64-bit integer operand, got `{}`",
                        loc, ty
                    ));
                }
                check_expected(&ty, expected, loc, "primitive `bswap`")?;
                Ok(mk(vec![a2], ty, None))
            }
            "=" | "!=" => {
                require_arity(2)?;
                let a_untyped_int =
                    matches!(args[0].kind, ExprKind::Int(_)) && args[0].ty.is_none();
                let b_untyped_int =
                    matches!(args[1].kind, ExprKind::Int(_)) && args[1].ty.is_none();
                let (a2, b2) = if a_untyped_int && !b_untyped_int {
                    let b2 = self.elab_expr(&args[1], None)?;
                    let bt = b2.ty_ref().clone();
                    let a2 = self.elab_expr(&args[0], Some(&bt))?;
                    (a2, b2)
                } else {
                    let a2 = self.elab_expr(&args[0], None)?;
                    let at = a2.ty_ref().clone();
                    let b2 = self.elab_expr(&args[1], Some(&at))?;
                    (a2, b2)
                };
                let aty = a2.ty_ref();
                if !matches!(aty, Type::Int(_, _) | Type::Bool | Type::Ptr(_)) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` cannot compare values of type `{}`",
                        loc, op, aty
                    ));
                }
                check_expected(&Type::Bool, expected, loc, &prim_ctx)?;
                Ok(mk(vec![a2, b2], Type::Bool, None))
            }
            "<" | "<=" | ">" | ">=" => {
                require_arity(2)?;
                let (a2, b2, _) = self.elab_bin_int_pair(&args[0], &args[1], None, loc, op)?;
                check_expected(&Type::Bool, expected, loc, &prim_ctx)?;
                Ok(mk(vec![a2, b2], Type::Bool, None))
            }
            "and" | "or" => {
                if args.len() < 2 {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` expects at least 2 arguments, got {}",
                        loc,
                        op,
                        args.len()
                    ));
                }
                let mut out = Vec::with_capacity(args.len());
                for a in args {
                    out.push(self.elab_expr(a, Some(&Type::Bool))?);
                }
                check_expected(&Type::Bool, expected, loc, &prim_ctx)?;
                Ok(mk(out, Type::Bool, None))
            }
            "not" | "likely" | "unlikely" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], Some(&Type::Bool))?;
                check_expected(&Type::Bool, expected, loc, &prim_ctx)?;
                Ok(mk(vec![a2], Type::Bool, None))
            }
            "f+" | "f-" | "f*" | "f/" => {
                require_arity(2)?;
                let a2 = self.elab_expr(&args[0], Some(&Type::F64))?;
                let b2 = self.elab_expr(&args[1], Some(&Type::F64))?;
                check_expected(&Type::F64, expected, loc, &prim_ctx)?;
                Ok(mk(vec![a2, b2], Type::F64, None))
            }
            "fneg" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], Some(&Type::F64))?;
                check_expected(&Type::F64, expected, loc, "primitive `fneg`")?;
                Ok(mk(vec![a2], Type::F64, None))
            }
            "f=" | "f!=" | "f<" | "f<=" | "f>" | "f>=" => {
                require_arity(2)?;
                let a2 = self.elab_expr(&args[0], Some(&Type::F64))?;
                let b2 = self.elab_expr(&args[1], Some(&Type::F64))?;
                check_expected(&Type::Bool, expected, loc, &prim_ctx)?;
                Ok(mk(vec![a2, b2], Type::Bool, None))
            }
            "f-nan?" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], Some(&Type::F64))?;
                check_expected(&Type::Bool, expected, loc, "primitive `f-nan?`")?;
                Ok(mk(vec![a2], Type::Bool, None))
            }
            "i64->f64" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], Some(&Type::I64))?;
                check_expected(&Type::F64, expected, loc, "i64->f64")?;
                Ok(mk(vec![a2], Type::F64, None))
            }
            "u64->f64" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], Some(&Type::U64))?;
                check_expected(&Type::F64, expected, loc, "u64->f64")?;
                Ok(mk(vec![a2], Type::F64, None))
            }
            "f64->i64" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], Some(&Type::F64))?;
                check_expected(&Type::I64, expected, loc, "f64->i64")?;
                Ok(mk(vec![a2], Type::I64, None))
            }
            "f64->u64" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], Some(&Type::F64))?;
                check_expected(&Type::U64, expected, loc, "f64->u64")?;
                Ok(mk(vec![a2], Type::U64, None))
            }
            "f64->bits" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], Some(&Type::F64))?;
                check_expected(&Type::U64, expected, loc, "f64->bits")?;
                Ok(mk(vec![a2], Type::U64, None))
            }
            "bits->f64" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], Some(&Type::U64))?;
                check_expected(&Type::F64, expected, loc, "bits->f64")?;
                Ok(mk(vec![a2], Type::F64, None))
            }
            "zext" | "sext" | "trunc" => {
                require_arity(1)?;
                let to_ty = targ.clone().ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: `{}` requires a target integer type",
                        loc, op
                    )
                })?;
                let dst_w = match &to_ty {
                    Type::Int(dst_w, _) => *dst_w,
                    _ => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `{}` target must be an integer type, got `{}`",
                            loc, op, to_ty
                        ));
                    }
                };
                let a2 = self.elab_expr(&args[0], None)?;
                match a2.ty_ref() {
                    Type::Bool if op == "zext" => {}
                    Type::Int(src_w, _) => {
                        if matches!(op, "zext" | "sext") && *src_w > dst_w {
                            return Err(format!(
                                "bedrock [elaborate]: {}: `{}` cannot narrow {}-bit `{}` to {}-bit `{}` (use `trunc`)",
                                loc, op, src_w, a2.ty_ref(), dst_w, to_ty
                            ));
                        }
                        if op == "trunc" && *src_w < dst_w {
                            return Err(format!(
                                "bedrock [elaborate]: {}: `trunc` cannot widen {}-bit `{}` to {}-bit `{}` (use `zext` or `sext`)",
                                loc, src_w, a2.ty_ref(), dst_w, to_ty
                            ));
                        }
                    }
                    other => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `{}` source must be an integer type, got `{}`",
                            loc, op, other
                        ));
                    }
                }
                check_expected(&to_ty, expected, loc, &prim_ctx)?;
                Ok(mk(vec![a2], to_ty.clone(), Some(to_ty)))
            }
            "load-le" | "load-be" => {
                require_arity(2)?;
                let sty = targ.clone().ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: `{}` requires a scalar type argument",
                        loc, op
                    )
                })?;
                if !sty.is_int() && sty != Type::F64 {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` requires scalar integer or f64 type, got `{}`",
                        loc, op, sty
                    ));
                }
                let s2 = self.elab_expr(&args[0], None)?;
                if !matches!(s2.ty_ref(), Type::Slice(e, _) if **e == Type::U8) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` buffer must be `(Slice u8 n)`, got `{}`",
                        loc,
                        op,
                        s2.ty_ref()
                    ));
                }
                let off2 = self.elab_expr(&args[1], Some(&Type::U64))?;
                check_expected(&sty, expected, loc, &prim_ctx)?;
                Ok(mk(vec![s2, off2], sty.clone(), Some(sty)))
            }
            "store-le!" | "store-be!" => {
                require_arity(3)?;
                let sty = targ.clone().ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: `{}` requires a scalar type argument",
                        loc, op
                    )
                })?;
                if !sty.is_int() && sty != Type::F64 {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` requires scalar integer or f64 type, got `{}`",
                        loc, op, sty
                    ));
                }
                let s2 = self.elab_expr(&args[0], None)?;
                if !matches!(s2.ty_ref(), Type::Slice(e, _) if **e == Type::U8) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` buffer must be `(Slice u8 n)`, got `{}`",
                        loc,
                        op,
                        s2.ty_ref()
                    ));
                }
                let off2 = self.elab_expr(&args[1], Some(&Type::U64))?;
                let v2 = self.elab_expr(&args[2], Some(&sty))?;
                check_expected(&Type::Unit, expected, loc, &prim_ctx)?;
                Ok(mk(vec![s2, off2, v2], Type::Unit, Some(sty)))
            }
            "deref" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], None)?;
                let tty = a2.ty_ref().clone();
                let rty = match tty {
                    Type::In(_, elem) => *elem,
                    other => other,
                };
                check_expected(&rty, expected, loc, "deref")?;
                Ok(mk(vec![a2], rty, None))
            }
            "mut-set!" => {
                require_arity(2)?;
                let a2 = self.elab_expr(&args[0], None)?;
                self.check_not_foreign_drop_mut_place(&a2, loc, "mut-set!")?;
                let tty = a2.ty_ref().clone();
                if let ExprKind::Var { name, top_ref } = &a2.kind {
                    if top_ref.is_some() {
                        return Err(format!(
                            "bedrock [elaborate]: {}: cannot mutate read-only constant `{}`",
                            loc, name
                        ));
                    }
                    if let Some(vb) = self.vars.get(name) {
                        if vb.mode != Mode::Mut && !vb.is_var && !matches!(tty, Type::In(_, _)) {
                            return Err(format!(
                                "bedrock [elaborate]: {}: cannot mutate immutable binding `{}`; declare it with `(var [{} ...])` or take `(Mut ...)`",
                                loc, name, name
                            ));
                        }
                    }
                }
                let target_elem = match tty {
                    Type::In(_, elem) => *elem,
                    other => other,
                };
                let v2 = self.elab_expr(&args[1], Some(&target_elem))?;
                check_expected(&Type::Unit, expected, loc, "mut-set!")?;
                Ok(mk(vec![a2, v2], Type::Unit, None))
            }
            "swap!" => {
                require_arity(2)?;
                let a1 = self.elab_expr(&args[0], None)?;
                let a2 = self.elab_expr(&args[1], Some(a1.ty_ref()))?;
                for a in [&a1, &a2] {
                    self.check_not_foreign_drop_mut_place(a, loc, "swap!")?;
                    if let ExprKind::Var { name, top_ref } = &a.kind {
                        if top_ref.is_some() {
                            return Err(format!(
                                "bedrock [elaborate]: {}: cannot `swap!` read-only constant `{}`",
                                loc, name
                            ));
                        }
                        if let Some(vb) = self.vars.get(name) {
                            if vb.mode != Mode::Mut && !vb.is_var {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: cannot `swap!` immutable binding `{}`; declare it with `(var [{} ...])` or take `(Mut ...)`",
                                    loc, name, name
                                ));
                            }
                        }
                    }
                }
                if self.env.layout(8).type_contains_second_class(a1.ty_ref(), true) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: cannot `swap!` second-class type `{}`",
                        loc,
                        a1.ty_ref()
                    ));
                }
                check_expected(&Type::Unit, expected, loc, "swap!")?;
                Ok(mk(vec![a1, a2], Type::Unit, None))
            }
            "box-new" => {
                require_arity(1)?;
                let exp_inner = match expected {
                    Some(Type::Box(e)) => Some(e.as_ref()),
                    _ => None,
                };
                let a2 = self.elab_expr(&args[0], exp_inner)?;
                self.check_type_arg_storable(a2.ty_ref(), loc, "`box-new`")?;
                let ty = Type::Box(Box::new(a2.ty_ref().clone()));
                check_expected(&ty, expected, loc, "box-new")?;
                Ok(mk(vec![a2], ty, None))
            }
            "maybe-uninit-uninit" => {
                require_arity(0)?;
                let ta = type_arg.as_ref().ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: `maybe-uninit-uninit` requires a type argument",
                        loc
                    )
                })?;
                let elem = self.elab_type(ta, loc)?;
                self.check_type_arg_storable(&elem, loc, "`maybe-uninit-uninit`")?;
                let ty = Type::MaybeUninit(Box::new(elem.clone()));
                check_expected(&ty, expected, loc, "maybe-uninit-uninit")?;
                Ok(mk(Vec::new(), ty, Some(elem)))
            }
            "maybe-uninit-new" => {
                require_arity(1)?;
                let exp_inner = match expected {
                    Some(Type::MaybeUninit(e)) => Some(e.as_ref()),
                    _ => None,
                };
                let a2 = self.elab_expr(&args[0], exp_inner)?;
                self.check_type_arg_storable(a2.ty_ref(), loc, "`maybe-uninit-new`")?;
                let ty = Type::MaybeUninit(Box::new(a2.ty_ref().clone()));
                check_expected(&ty, expected, loc, "maybe-uninit-new")?;
                Ok(mk(vec![a2], ty, None))
            }
            "maybe-uninit-write!" => {
                require_arity(2)?;
                let s2 = self.elab_expr(&args[0], None)?;
                let Type::MaybeUninit(inner) = s2.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `maybe-uninit-write!` requires a `(MaybeUninit T)` slot, got `{}`",
                        loc,
                        s2.ty_ref()
                    ));
                };
                let v2 = self.elab_expr(&args[1], Some(&inner))?;
                check_expected(&Type::Unit, expected, loc, "maybe-uninit-write!")?;
                Ok(mk(vec![s2, v2], Type::Unit, None))
            }
            "maybe-uninit-take!" => {
                require_arity(1)?;
                let s2 = self.elab_expr(&args[0], None)?;
                let Type::MaybeUninit(inner) = s2.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `maybe-uninit-take!` requires a `(MaybeUninit T)` slot, got `{}`",
                        loc,
                        s2.ty_ref()
                    ));
                };
                check_expected(&inner, expected, loc, "maybe-uninit-take!")?;
                Ok(mk(vec![s2], *inner, None))
            }
            "maybe-uninit-drop-in-place!" => {
                require_arity(1)?;
                let s2 = self.elab_expr(&args[0], None)?;
                if !matches!(s2.ty_ref(), Type::MaybeUninit(_)) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `maybe-uninit-drop-in-place!` requires a `(MaybeUninit T)` slot, got `{}`",
                        loc,
                        s2.ty_ref()
                    ));
                }
                check_expected(&Type::Unit, expected, loc, "maybe-uninit-drop-in-place!")?;
                Ok(mk(vec![s2], Type::Unit, None))
            }
            "box-unbox" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], None)?;
                let Type::Box(inner) = a2.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `box-unbox` requires a `(Box T)`, got `{}`",
                        loc,
                        a2.ty_ref()
                    ));
                };
                check_expected(&inner, expected, loc, "box-unbox")?;
                Ok(mk(vec![a2], *inner, None))
            }
            "box-deref" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], None)?;
                let Type::Box(inner) = a2.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `box-deref` requires a `(Box T)`, got `{}`",
                        loc,
                        a2.ty_ref()
                    ));
                };
                check_expected(&inner, expected, loc, "box-deref")?;
                Ok(mk(vec![a2], *inner, None))
            }
            "shared-deref" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], None)?;
                let Type::Shared(inner) = a2.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `shared-deref` requires a `(Shared T)`, got `{}`",
                        loc,
                        a2.ty_ref()
                    ));
                };
                check_expected(&inner, expected, loc, "shared-deref")?;
                Ok(mk(vec![a2], *inner, None))
            }
            "in-deref" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], None)?;
                let Type::In(_, inner) = a2.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `in-deref` requires an `(In r T)`, got `{}`",
                        loc,
                        a2.ty_ref()
                    ));
                };
                check_expected(&inner, expected, loc, "in-deref")?;
                Ok(mk(vec![a2], *inner, None))
            }
            "share" => {
                require_arity(1)?;
                let exp_inner = match expected {
                    Some(Type::Shared(e)) => Some(e.as_ref()),
                    _ => None,
                };
                let a2 = self.elab_expr(&args[0], exp_inner)?;
                self.check_type_arg_storable(a2.ty_ref(), loc, "`share`")?;
                let ty = Type::Shared(Box::new(a2.ty_ref().clone()));
                check_expected(&ty, expected, loc, "share")?;
                Ok(mk(vec![a2], ty, None))
            }
            "shared-clone" | "retain" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], None)?;
                let ty = a2.ty_ref().clone();
                if !matches!(ty, Type::Shared(_)) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` requires a `(Shared T)`, got `{}`",
                        loc, op, ty
                    ));
                }
                check_expected(&ty, expected, loc, op)?;
                Ok(mk(vec![a2], ty, None))
            }
            "shared-ref-count" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], None)?;
                if !matches!(a2.ty_ref(), Type::Shared(_)) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `shared-ref-count` requires a `(Shared T)`, got `{}`",
                        loc,
                        a2.ty_ref()
                    ));
                }
                check_expected(&Type::U64, expected, loc, "shared-ref-count")?;
                Ok(mk(vec![a2], Type::U64, None))
            }
            "epoch-load" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], None)?;
                let Type::AtomicPtr(inner) = a2.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `epoch-load` requires an `(AtomicPtr T)`, got `{}`",
                        loc,
                        a2.ty_ref()
                    ));
                };
                let rty = if matches!(*inner, Type::Shared(_)) {
                    *inner
                } else {
                    Type::Shared(inner)
                };
                check_expected(&rty, expected, loc, "epoch-load")?;
                Ok(mk(vec![a2], rty, None))
            }
            "epoch-retire" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], None)?;
                match a2.ty_ref() {
                    Type::Shared(_) => {}
                    Type::Ptr(_) => {
                        if !self.in_unsafe {
                            return Err(format!(
                                "bedrock [elaborate]: {}: `epoch-retire` on raw `(Ptr T)` is only allowed inside an `(unsafe ...)` block",
                                loc
                            ));
                        }
                    }
                    other => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `epoch-retire` requires `(Shared T)` or `(Ptr T)`, got `{}`",
                            loc, other
                        ));
                    }
                }
                check_expected(&Type::Unit, expected, loc, "epoch-retire")?;
                Ok(mk(vec![a2], Type::Unit, None))
            }
            "arena-alloc" => {
                require_arity(2)?;
                let a2 = self.elab_expr(&args[0], None)?;
                let Type::Arena(reg) = a2.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `arena-alloc` first arg must be `(Arena r)`, got `{}`",
                        loc,
                        a2.ty_ref()
                    ));
                };
                let exp_e = match expected {
                    Some(Type::In(_, e)) => Some(e.as_ref()),
                    _ => None,
                };
                let v2 = self.elab_expr(&args[1], exp_e)?;
                self.check_type_arg_storable(v2.ty_ref(), loc, "`arena-alloc`")?;
                let ty = Type::In(reg, Box::new(v2.ty_ref().clone()));
                check_expected(&ty, expected, loc, "arena-alloc")?;
                Ok(mk(vec![a2, v2], ty, None))
            }
            "arena-alloc-slice" => {
                require_arity(3)?;
                let a2 = self.elab_expr(&args[0], None)?;
                let Type::Arena(reg) = a2.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `arena-alloc-slice` first arg must be `(Arena r)`, got `{}`",
                        loc,
                        a2.ty_ref()
                    ));
                };
                let n2 = self.elab_expr(&args[1], Some(&Type::U64))?;
                let v2 = self.elab_expr(&args[2], None)?;
                self.check_type_arg_storable(v2.ty_ref(), loc, "`arena-alloc-slice` element")?;
                let nix = self
                    .expr_as_ix(&n2)
                    .unwrap_or_else(|| Ix::Var(self.fresh_sym("arenalen"), 64, false));
                let ty = Type::In(
                    reg,
                    Box::new(Type::Slice(Box::new(v2.ty_ref().clone()), Box::new(nix))),
                );
                check_expected(&ty, expected, loc, "arena-alloc-slice")?;
                Ok(mk(vec![a2, n2, v2], ty, None))
            }
            "atomic-u64-new" => {
                require_arity(1)?;
                let v2 = self.elab_expr(&args[0], Some(&Type::U64))?;
                check_expected(&Type::AtomicU64, expected, loc, "atomic-u64-new")?;
                Ok(mk(vec![v2], Type::AtomicU64, None))
            }
            "atomic-load" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], Some(&Type::AtomicU64))?;
                check_expected(&Type::U64, expected, loc, "atomic-load")?;
                Ok(mk(vec![a2], Type::U64, targ))
            }
            "atomic-store!" => {
                require_arity(2)?;
                let a2 = self.elab_expr(&args[0], Some(&Type::AtomicU64))?;
                let v2 = self.elab_expr(&args[1], Some(&Type::U64))?;
                check_expected(&Type::Unit, expected, loc, "atomic-store!")?;
                Ok(mk(vec![a2, v2], Type::Unit, targ))
            }
            "atomic-fetch-add!" | "atomic-fetch-sub!" | "atomic-fetch-or!"
            | "atomic-fetch-and!" | "atomic-fetch-xor!" | "atomic-swap!" => {
                require_arity(2)?;
                let a2 = self.elab_expr(&args[0], Some(&Type::AtomicU64))?;
                let d2 = self.elab_expr(&args[1], Some(&Type::U64))?;
                check_expected(&Type::U64, expected, loc, op)?;
                Ok(mk(vec![a2, d2], Type::U64, targ))
            }
            "atomic-cas!" => {
                require_arity(3)?;
                let a2 = self.elab_expr(&args[0], Some(&Type::AtomicU64))?;
                let o2 = self.elab_expr(&args[1], Some(&Type::U64))?;
                let n2 = self.elab_expr(&args[2], Some(&Type::U64))?;
                check_expected(&Type::Bool, expected, loc, "atomic-cas!")?;
                Ok(mk(vec![a2, o2, n2], Type::Bool, targ))
            }
            "atomic-ptr-new" => {
                require_arity(1)?;
                let v2 = self.elab_expr(&args[0], None)?;
                let vty = v2.ty_ref().clone();
                let elem = match vty {
                    Type::Ptr(e) => {
                        if !self.in_unsafe {
                            return Err(format!(
                                "bedrock [elaborate]: {}: `atomic-ptr-new` on raw `(Ptr T)` is only allowed inside an `(unsafe ...)` block",
                                loc
                            ));
                        }
                        *e
                    }
                    Type::Shared(_) => vty,
                    other => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `atomic-ptr-new` requires `(Ptr T)` or `(Shared T)`, got `{}`",
                            loc, other
                        ));
                    }
                };
                let ty = Type::AtomicPtr(Box::new(elem));
                check_expected(&ty, expected, loc, "atomic-ptr-new")?;
                Ok(mk(vec![v2], ty, None))
            }
            "atomic-ptr-load" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], None)?;
                let Type::AtomicPtr(elem) = a2.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `atomic-ptr-load` requires `(AtomicPtr T)`, got `{}`",
                        loc,
                        a2.ty_ref()
                    ));
                };
                if !self.in_unsafe {
                    if matches!(*elem, Type::Shared(_)) {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `atomic-ptr-load` on `(AtomicPtr (Shared T))` is only allowed inside an `(unsafe ...)` block (it returns an owned `(Shared T)` without incrementing refcount; use `(epoch-load ...)` inside `(with-epoch ...)` for safe reads)",
                            loc
                        ));
                    }
                    return Err(format!(
                        "bedrock [elaborate]: {}: `atomic-ptr-load` on raw `(AtomicPtr T)` is only allowed inside an `(unsafe ...)` block",
                        loc
                    ));
                }
                let rty = match *elem {
                    Type::Shared(_) => *elem,
                    other => Type::Ptr(Box::new(other)),
                };
                check_expected(&rty, expected, loc, "atomic-ptr-load")?;
                Ok(mk(vec![a2], rty, targ))
            }
            "atomic-ptr-store!" => {
                require_arity(2)?;
                let a2 = self.elab_expr(&args[0], None)?;
                let Type::AtomicPtr(elem) = a2.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `atomic-ptr-store!` requires `(AtomicPtr T)`, got `{}`",
                        loc,
                        a2.ty_ref()
                    ));
                };
                if !self.in_unsafe {
                    if matches!(*elem, Type::Shared(_)) {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `atomic-ptr-store!` on `(AtomicPtr (Shared T))` is only allowed inside an `(unsafe ...)` block (it overwrites without retiring the previous `(Shared T)`; use `atomic-shared-swap!` + `epoch-retire`)",
                            loc
                        ));
                    }
                    return Err(format!(
                        "bedrock [elaborate]: {}: `atomic-ptr-store!` on raw `(AtomicPtr T)` is only allowed inside an `(unsafe ...)` block",
                        loc
                    ));
                }
                let val_ty = match *elem {
                    Type::Shared(_) => *elem,
                    other => Type::Ptr(Box::new(other)),
                };
                let v2 = self.elab_expr(&args[1], Some(&val_ty))?;
                check_expected(&Type::Unit, expected, loc, "atomic-ptr-store!")?;
                Ok(mk(vec![a2, v2], Type::Unit, targ))
            }
            "atomic-ptr-swap!" | "atomic-shared-swap!" => {
                require_arity(2)?;
                let a2 = self.elab_expr(&args[0], None)?;
                let Type::AtomicPtr(elem) = a2.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` requires `(AtomicPtr T)`, got `{}`",
                        loc,
                        op,
                        a2.ty_ref()
                    ));
                };
                if op == "atomic-shared-swap!" && !matches!(*elem, Type::Shared(_)) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `atomic-shared-swap!` requires `(AtomicPtr (Shared T))`, got `{}`",
                        loc,
                        a2.ty_ref()
                    ));
                }
                if !matches!(*elem, Type::Shared(_)) && !self.in_unsafe {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` on raw `(AtomicPtr T)` is only allowed inside an `(unsafe ...)` block",
                        loc, op
                    ));
                }
                let val_ty = match *elem {
                    Type::Shared(_) => *elem,
                    other => Type::Ptr(Box::new(other)),
                };
                let v2 = self.elab_expr(&args[1], Some(&val_ty))?;
                check_expected(&val_ty, expected, loc, op)?;
                Ok(mk(vec![a2, v2], val_ty, targ))
            }
            "atomic-ptr-cas!" => {
                require_arity(3)?;
                let a2 = self.elab_expr(&args[0], None)?;
                let Type::AtomicPtr(elem) = a2.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `atomic-ptr-cas!` requires `(AtomicPtr T)`, got `{}`",
                        loc,
                        a2.ty_ref()
                    ));
                };
                if !self.in_unsafe {
                    if matches!(*elem, Type::Shared(_)) {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `atomic-ptr-cas!` on `(AtomicPtr (Shared T))` is only allowed inside an `(unsafe ...)` block (it replaces without retiring the displaced `(Shared T)`)",
                            loc
                        ));
                    }
                    return Err(format!(
                        "bedrock [elaborate]: {}: `atomic-ptr-cas!` on raw `(AtomicPtr T)` is only allowed inside an `(unsafe ...)` block",
                        loc
                    ));
                }
                let val_ty = match *elem {
                    Type::Shared(_) => *elem,
                    other => Type::Ptr(Box::new(other)),
                };
                let o2 = self.elab_expr(&args[1], Some(&val_ty))?;
                let n2 = self.elab_expr(&args[2], Some(&val_ty))?;
                check_expected(&Type::Bool, expected, loc, "atomic-ptr-cas!")?;
                Ok(mk(vec![a2, o2, n2], Type::Bool, targ))
            }
            "null-ptr" => {
                require_arity(0)?;
                let pty = match (targ, expected) {
                    (Some(t), _) => match t {
                        Type::Ptr(_) => t,
                        other => Type::Ptr(Box::new(other)),
                    },
                    (None, Some(exp @ Type::Ptr(_))) => exp.clone(),
                    _ => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `null-ptr` requires a pointer element type",
                            loc
                        ));
                    }
                };
                check_expected(&pty, expected, loc, "null-ptr")?;
                let elem = match &pty {
                    Type::Ptr(e) => (**e).clone(),
                    _ => unreachable!(),
                };
                Ok(mk(Vec::new(), pty, Some(elem)))
            }
            "ptr-null?" => {
                require_arity(1)?;
                let p2 = self.elab_expr(&args[0], None)?;
                if !matches!(p2.ty_ref(), Type::Ptr(_)) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `ptr-null?` requires a `(Ptr T)`, got `{}`",
                        loc,
                        p2.ty_ref()
                    ));
                }
                check_expected(&Type::Bool, expected, loc, "ptr-null?")?;
                Ok(mk(vec![p2], Type::Bool, None))
            }
            "cfn-null" => {
                require_arity(0)?;
                let cty = match (targ, expected) {
                    (Some(t @ Type::CFn(_, _)), _) => t,
                    (Some(other), _) => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `cfn-null` expects a `(CFn ...)` type, got `{}`",
                            loc, other
                        ));
                    }
                    (None, Some(exp @ Type::CFn(_, _))) => exp.clone(),
                    _ => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `cfn-null` requires a `(CFn ...)` type argument",
                            loc
                        ));
                    }
                };
                check_expected(&cty, expected, loc, "cfn-null")?;
                Ok(mk(Vec::new(), cty.clone(), Some(cty)))
            }
            "cfn-null?" => {
                require_arity(1)?;
                let f2 = self.elab_expr(&args[0], None)?;
                if !matches!(f2.ty_ref(), Type::CFn(_, _)) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `cfn-null?` requires a `(CFn ...)`, got `{}`",
                        loc,
                        f2.ty_ref()
                    ));
                }
                check_expected(&Type::Bool, expected, loc, "cfn-null?")?;
                Ok(mk(vec![f2], Type::Bool, None))
            }
            "cfn-call" => {
                if args.is_empty() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `cfn-call` expects a `(CFn ...)` callee",
                        loc
                    ));
                }
                let f2 = self.elab_expr(&args[0], None)?;
                let (ptys, ret_ty) = match f2.ty_ref().clone() {
                    Type::CFn(ps, r) => (ps, *r),
                    other => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `cfn-call` callee must be a `(CFn ...)`, got `{}`",
                            loc, other
                        ));
                    }
                };
                let call_args = &args[1..];
                if call_args.len() != ptys.len() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `cfn-call` arity mismatch: expected {} args, got {}",
                        loc,
                        ptys.len(),
                        call_args.len()
                    ));
                }
                let mut eargs = Vec::with_capacity(args.len());
                eargs.push(f2);
                for (a, pt) in call_args.iter().zip(ptys.iter()) {
                    eargs.push(self.elab_expr(a, Some(pt))?);
                }
                check_expected(&ret_ty, expected, loc, "cfn-call")?;
                Ok(mk(eargs, ret_ty, None))
            }
            "ptr-add" => {
                require_arity(2)?;
                let p2 = self.elab_expr(&args[0], None)?;
                let ty = p2.ty_ref().clone();
                if !matches!(ty, Type::Ptr(_)) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `ptr-add` requires a `(Ptr T)`, got `{}`",
                        loc, ty
                    ));
                }
                let i_exp = if matches!(args[1].kind, ExprKind::Int(_)) && args[1].ty.is_none() {
                    Some(&Type::U64)
                } else {
                    None
                };
                let i2 = self.elab_expr(&args[1], i_exp)?;
                if !i2.ty_ref().is_int() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `ptr-add` offset must be integer, got `{}`",
                        loc,
                        i2.ty_ref()
                    ));
                }
                check_expected(&ty, expected, loc, "ptr-add")?;
                Ok(mk(vec![p2, i2], ty, None))
            }
            "ptr-read" | "ptr-atomic-load" => {
                require_arity(1)?;
                let p2 = self.elab_expr(&args[0], None)?;
                let Type::Ptr(elem) = p2.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` requires a `(Ptr T)`, got `{}`",
                        loc,
                        op,
                        p2.ty_ref()
                    ));
                };
                if op == "ptr-atomic-load" && !matches!(*elem, Type::Int(32 | 64, _)) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `ptr-atomic-load` requires a pointer to a 32- or 64-bit integer, got `(Ptr {})`",
                        loc, elem
                    ));
                }
                check_expected(&elem, expected, loc, op)?;
                Ok(mk(vec![p2], *elem, None))
            }
            "ptr-write!" => {
                require_arity(2)?;
                let p2 = self.elab_expr(&args[0], None)?;
                let Type::Ptr(elem) = p2.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `ptr-write!` requires a `(Ptr T)`, got `{}`",
                        loc,
                        p2.ty_ref()
                    ));
                };
                let v2 = self.elab_expr(&args[1], Some(&elem))?;
                check_expected(&Type::Unit, expected, loc, "ptr-write!")?;
                Ok(mk(vec![p2, v2], Type::Unit, None))
            }
            "ptr-cast" => {
                require_arity(1)?;
                let dst0 = targ.clone().ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: `ptr-cast` requires a target type",
                        loc
                    )
                })?;
                let dst = match dst0 {
                    Type::Ptr(_) => dst0,
                    other => Type::Ptr(Box::new(other)),
                };
                let p2 = self.elab_expr(&args[0], None)?;
                if !matches!(p2.ty_ref(), Type::Ptr(_)) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `ptr-cast` source must be `(Ptr T)`, got `{}`",
                        loc,
                        p2.ty_ref()
                    ));
                }
                check_expected(&dst, expected, loc, "ptr-cast")?;
                let elem = match &dst {
                    Type::Ptr(e) => (**e).clone(),
                    _ => unreachable!(),
                };
                Ok(mk(vec![p2], dst, Some(elem)))
            }
            "ptr-to-int" => {
                require_arity(1)?;
                let p2 = self.elab_expr(&args[0], None)?;
                if !matches!(p2.ty_ref(), Type::Ptr(_)) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `ptr-to-int` requires a `(Ptr T)`, got `{}`",
                        loc,
                        p2.ty_ref()
                    ));
                }
                check_expected(&Type::U64, expected, loc, "ptr-to-int")?;
                Ok(mk(vec![p2], Type::U64, None))
            }
            "int-to-ptr" => {
                require_arity(1)?;
                let dst0 = targ.clone().ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: `int-to-ptr` requires a target type",
                        loc
                    )
                })?;
                let dst = match dst0 {
                    Type::Ptr(_) => dst0,
                    other => Type::Ptr(Box::new(other)),
                };
                let i2 = self.elab_expr(&args[0], Some(&Type::U64))?;
                check_expected(&dst, expected, loc, "int-to-ptr")?;
                let elem = match &dst {
                    Type::Ptr(e) => (**e).clone(),
                    _ => unreachable!(),
                };
                Ok(mk(vec![i2], dst, Some(elem)))
            }
            "ptr-alloc" | "ptr-try-alloc" | "ptr-alloc-uninit" => {
                require_arity(1)?;
                let elem = targ.clone().ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: `{}` requires an element type argument",
                        loc, op
                    )
                })?;
                self.check_type_arg_storable(&elem, loc, &format!("`{}`", op))?;
                let n2 = self.elab_expr(&args[0], Some(&Type::U64))?;
                let pty = Type::Ptr(Box::new(elem.clone()));
                check_expected(&pty, expected, loc, op)?;
                Ok(mk(vec![n2], pty, Some(elem)))
            }
            "ptr-copy!" => {
                require_arity(3)?;
                let d2 = self.elab_expr(&args[0], None)?;
                let Type::Ptr(elem) = d2.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `ptr-copy!` destination requires `(Ptr T)`, got `{}`",
                        loc,
                        d2.ty_ref()
                    ));
                };
                let s2 = self.elab_expr(&args[1], Some(&Type::Ptr(elem.clone())))?;
                if !matches!(s2.ty_ref(), Type::Ptr(_)) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `ptr-copy!` source requires `(Ptr T)`, got `{}`",
                        loc,
                        s2.ty_ref()
                    ));
                }
                let n2 = self.elab_expr(&args[2], Some(&Type::U64))?;
                check_expected(&Type::Unit, expected, loc, "ptr-copy!")?;
                Ok(mk(vec![d2, s2, n2], Type::Unit, Some(*elem)))
            }
            "ptr-realloc!" => {
                require_arity(3)?;
                let p2 = self.elab_expr(&args[0], None)?;
                let Type::Ptr(elem) = p2.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `ptr-realloc!` requires a `(Ptr T)`, got `{}`",
                        loc,
                        p2.ty_ref()
                    ));
                };
                self.check_type_arg_storable(&elem, loc, "`ptr-realloc!`")?;
                let old2 = self.elab_expr(&args[1], Some(&Type::U64))?;
                let new2 = self.elab_expr(&args[2], Some(&Type::U64))?;
                let pty = Type::Ptr(elem.clone());
                check_expected(&pty, expected, loc, "ptr-realloc!")?;
                Ok(mk(vec![p2, old2, new2], pty, Some(*elem)))
            }
            "ptr-free!" | "ptr-drop!" => {
                require_arity(1)?;
                let p2 = self.elab_expr(&args[0], None)?;
                if !matches!(p2.ty_ref(), Type::Ptr(_)) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` requires a `(Ptr T)`, got `{}`",
                        loc,
                        op,
                        p2.ty_ref()
                    ));
                }
                check_expected(&Type::Unit, expected, loc, op)?;
                Ok(mk(vec![p2], Type::Unit, None))
            }
            "slice-from-raw-parts" => {
                require_arity(2)?;
                let p2 = self.elab_expr(&args[0], None)?;
                let Type::Ptr(elem) = p2.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `slice-from-raw-parts` requires `(Ptr T)`, got `{}`",
                        loc,
                        p2.ty_ref()
                    ));
                };
                let n2 = self.elab_expr(&args[1], Some(&Type::U64))?;
                let nix = self
                    .expr_as_ix(&n2)
                    .unwrap_or_else(|| Ix::Var(self.fresh_sym("rawlen"), 64, false));
                let sty = Type::Slice(elem, Box::new(nix));
                check_expected(&sty, expected, loc, "slice-from-raw-parts")?;
                Ok(mk(vec![p2, n2], sty, None))
            }
            "slice-as-ptr" => {
                require_arity(1)?;
                let s2 = self.elab_expr(&args[0], None)?;
                let Type::Slice(elem, _) = s2.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `slice-as-ptr` requires a Slice, got `{}`",
                        loc,
                        s2.ty_ref()
                    ));
                };
                let pty = Type::Ptr(elem);
                check_expected(&pty, expected, loc, "slice-as-ptr")?;
                Ok(mk(vec![s2], pty, None))
            }
            "ref-as-ptr" | "mut-as-ptr" | "mut-from-ref" => {
                require_arity(1)?;
                let r2 = self.elab_expr(&args[0], None)?;
                if !matches!(
                    r2.kind,
                    ExprKind::Var { .. }
                        | ExprKind::Field { .. }
                        | ExprKind::ArrayRef { .. }
                        | ExprKind::SliceRef { .. }
                ) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` requires a variable, field, or element place",
                        loc, op
                    ));
                }
                let pty = Type::Ptr(Box::new(r2.ty_ref().clone()));
                check_expected(&pty, expected, loc, op)?;
                Ok(mk(vec![r2], pty, None))
            }
            "slice-copy!" | "slice-equal?" | "slice-compare" => {
                require_arity(5)?;
                let dst = self.elab_expr(&args[0], None)?;
                let doff = self.elab_expr(&args[1], Some(&Type::U64))?;
                let src = self.elab_expr(&args[2], None)?;
                let soff = self.elab_expr(&args[3], Some(&Type::U64))?;
                let cnt = self.elab_expr(&args[4], Some(&Type::U64))?;
                let (Type::Slice(delem, _), Type::Slice(selem, _)) =
                    (dst.ty_ref().clone(), src.ty_ref().clone())
                else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` expects two slices, got `{}` and `{}`",
                        loc,
                        op,
                        dst.ty_ref(),
                        src.ty_ref()
                    ));
                };
                if !type_equal(&delem, &selem) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` slices must have the same element type, got `{}` and `{}`",
                        loc, op, delem, selem
                    ));
                }
                let elem = *delem;
                match op {
                    "slice-copy!" => {
                        if matches!(elem, Type::Fn(_, _, _) | Type::Var(_)) {
                            return Err(format!(
                                "bedrock [elaborate]: {}: `slice-copy!` cannot copy elements of type `{}`",
                                loc, elem
                            ));
                        }
                        check_expected(&Type::Unit, expected, loc, "primitive `slice-copy!`")?;
                        Ok(mk(vec![dst, doff, src, soff, cnt], Type::Unit, Some(elem)))
                    }
                    "slice-equal?" => {
                        if !elem.is_int() && elem != Type::Bool {
                            return Err(format!(
                                "bedrock [elaborate]: {}: `slice-equal?` compares integer or bool elements, got `{}`",
                                loc, elem
                            ));
                        }
                        check_expected(&Type::Bool, expected, loc, "primitive `slice-equal?`")?;
                        Ok(mk(vec![dst, doff, src, soff, cnt], Type::Bool, Some(elem)))
                    }
                    _ => {
                        if elem != Type::U8 {
                            return Err(format!(
                                "bedrock [elaborate]: {}: `slice-compare` compares `u8` slices, got `{}`",
                                loc, elem
                            ));
                        }
                        check_expected(&Type::I64, expected, loc, "primitive `slice-compare`")?;
                        Ok(mk(vec![dst, doff, src, soff, cnt], Type::I64, Some(elem)))
                    }
                }
            }
            "slice-move!" => {
                require_arity(4)?;
                let s = self.elab_expr(&args[0], None)?;
                let Type::Slice(elem, _) = s.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `slice-move!` expects a slice, got `{}`",
                        loc,
                        s.ty_ref()
                    ));
                };
                if matches!(*elem, Type::Fn(_, _, _) | Type::Var(_)) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `slice-move!` cannot move elements of type `{}`",
                        loc, elem
                    ));
                }
                let doff = self.elab_expr(&args[1], Some(&Type::U64))?;
                let soff = self.elab_expr(&args[2], Some(&Type::U64))?;
                let cnt = self.elab_expr(&args[3], Some(&Type::U64))?;
                check_expected(&Type::Unit, expected, loc, "primitive `slice-move!`")?;
                Ok(mk(vec![s, doff, soff, cnt], Type::Unit, Some(*elem)))
            }
            "slice-fill!" => {
                require_arity(4)?;
                let s = self.elab_expr(&args[0], None)?;
                let Type::Slice(elem, _) = s.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `slice-fill!` expects a slice, got `{}`",
                        loc,
                        s.ty_ref()
                    ));
                };
                if !elem.is_int() && *elem != Type::Bool && *elem != Type::F64 {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `slice-fill!` fills integer, bool or f64 elements, got `{}`",
                        loc, elem
                    ));
                }
                if self.env.layout(8).is_resource(&elem) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `slice-fill!` cannot fill resource elements of type `{}`",
                        loc, elem
                    ));
                }
                let off = self.elab_expr(&args[1], Some(&Type::U64))?;
                let cnt = self.elab_expr(&args[2], Some(&Type::U64))?;
                let v = self.elab_expr(&args[3], Some(&elem))?;
                check_expected(&Type::Unit, expected, loc, "primitive `slice-fill!`")?;
                Ok(mk(vec![s, off, cnt, v], Type::Unit, Some(*elem)))
            }
            "prefetch" | "prefetch-write" => {
                require_arity(2)?;
                let s = self.elab_expr(&args[0], None)?;
                let Type::Slice(elem, _) = s.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` expects a slice, got `{}`",
                        loc,
                        op,
                        s.ty_ref()
                    ));
                };
                let i = self.elab_expr(&args[1], Some(&Type::U64))?;
                check_expected(&Type::Unit, expected, loc, &prim_ctx)?;
                Ok(mk(vec![s, i], Type::Unit, Some(*elem)))
            }
            "cpu-has?" => {
                let mut ids = Vec::with_capacity(args.len());
                for a in args {
                    ids.push(self.elab_expr(a, Some(&Type::U64))?);
                }
                check_expected(&Type::Bool, expected, loc, "primitive `cpu-has?`")?;
                Ok(mk(ids, Type::Bool, None))
            }
            "crc32-ieee" => {
                require_arity(2)?;
                let s = self.elab_expr(&args[0], Some(&Type::U32))?;
                let w = self.elab_expr(&args[1], None)?;
                if !matches!(*w.ty_ref(), Type::U8 | Type::U16 | Type::U32 | Type::U64) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `crc32-ieee` requires a u8, u16, u32 or u64 data word, got `{}`",
                        loc,
                        w.ty_ref()
                    ));
                }
                check_expected(&Type::U32, expected, loc, "primitive `crc32-ieee`")?;
                Ok(mk(vec![s, w], Type::U32, None))
            }
            "clmul32" => {
                require_arity(2)?;
                let a = self.elab_expr(&args[0], Some(&Type::U32))?;
                let b = self.elab_expr(&args[1], Some(&Type::U32))?;
                check_expected(&Type::U64, expected, loc, "primitive `clmul32`")?;
                Ok(mk(vec![a, b], Type::U64, None))
            }
            "clmul64" => {
                require_arity(2)?;
                let a = self.elab_expr(&args[0], Some(&Type::U64))?;
                let b = self.elab_expr(&args[1], Some(&Type::U64))?;
                let product = Type::Simd(Box::new(Type::U64), 2);
                check_expected(&product, expected, loc, "primitive `clmul64`")?;
                Ok(mk(vec![a, b], product, None))
            }
            // SIMD primitives
            "simd-splat" => {
                require_arity(1)?;
                let vty = targ.clone().ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: `simd-splat` requires a SIMD type argument",
                        loc
                    )
                })?;
                let Type::Simd(elem, _) = &vty else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-splat` target must be a SIMD type, got `{}`",
                        loc, vty
                    ));
                };
                let v = self.elab_expr(&args[0], Some(elem))?;
                check_expected(&vty, expected, loc, "primitive `simd-splat`")?;
                Ok(mk(vec![v], vty.clone(), Some(vty)))
            }
            "simd-make" => {
                let vty = targ.clone().ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: `simd-make` requires a SIMD type argument",
                        loc
                    )
                })?;
                let Type::Simd(elem, lanes) = &vty else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-make` target must be a SIMD type, got `{}`",
                        loc, vty
                    ));
                };
                if args.len() != *lanes {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-make {}` expects {} lane argument(s), got {}",
                        loc,
                        vty,
                        lanes,
                        args.len()
                    ));
                }
                let mut es = Vec::with_capacity(args.len());
                for a in args {
                    es.push(self.elab_expr(a, Some(elem))?);
                }
                check_expected(&vty, expected, loc, "primitive `simd-make`")?;
                Ok(mk(es, vty.clone(), Some(vty)))
            }
            "simd-load" => {
                require_arity(2)?;
                let vty = targ.clone().ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: `simd-load` requires a SIMD type argument",
                        loc
                    )
                })?;
                if !is_simd_value(&vty) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-load` requires a non-mask SIMD type, got `{}`",
                        loc, vty
                    ));
                }
                let Type::Simd(velem, _) = &vty else {
                    unreachable!();
                };
                let s = self.elab_expr(&args[0], None)?;
                let bty = s.ty_ref();
                if !matches!(bty, Type::Slice(se, _) if type_equal(se, velem) || **se == Type::U8) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-load {}` expects `(Slice {} n)` or `(Slice u8 n)`, got `{}`",
                        loc, vty, velem, bty
                    ));
                }
                let off = self.elab_expr(&args[1], Some(&Type::U64))?;
                check_expected(&vty, expected, loc, "primitive `simd-load`")?;
                Ok(mk(vec![s, off], vty.clone(), Some(vty)))
            }
            "simd-store!" => {
                require_arity(3)?;
                let s = self.elab_expr(&args[0], None)?;
                let Type::Slice(selem, _) = s.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-store!` buffer must be a Slice, got `{}`",
                        loc,
                        s.ty_ref()
                    ));
                };
                let off = self.elab_expr(&args[1], Some(&Type::U64))?;
                let v = self.elab_expr(&args[2], None)?;
                let vty = v.ty_ref().clone();
                if !is_simd_value(&vty) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-store!` value must be a non-mask SIMD vector, got `{}`",
                        loc, vty
                    ));
                }
                let Type::Simd(velem, _) = &vty else {
                    unreachable!();
                };
                if !type_equal(&selem, velem) && *selem != Type::U8 {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-store!` buffer `(Slice {} _)` incompatible with vector `{}`",
                        loc, selem, vty
                    ));
                }
                check_expected(&Type::Unit, expected, loc, "primitive `simd-store!`")?;
                Ok(mk(vec![s, off, v], Type::Unit, Some(vty)))
            }
            "simd-bitcast" => {
                require_arity(1)?;
                let to_ty = targ.clone().ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: `simd-bitcast` requires a target SIMD type",
                        loc
                    )
                })?;
                if !is_simd_value(&to_ty) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-bitcast` target must be a non-mask SIMD type, got `{}`",
                        loc, to_ty
                    ));
                }
                let v = self.elab_expr(&args[0], None)?;
                let src_ty = v.ty_ref().clone();
                if !is_simd_value(&src_ty) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-bitcast` source must be a non-mask SIMD type, got `{}`",
                        loc, src_ty
                    ));
                }
                if let (Type::Simd(se, sl), Type::Simd(de, dl)) = (&src_ty, &to_ty) {
                    let src_bytes = simd_elem_bytes(se) * *sl;
                    let dst_bytes = simd_elem_bytes(de) * *dl;
                    if src_bytes != dst_bytes {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `simd-bitcast` byte size mismatch: `{}` ({} bytes) vs `{}` ({} bytes)",
                            loc, src_ty, src_bytes, to_ty, dst_bytes
                        ));
                    }
                }
                check_expected(&to_ty, expected, loc, "primitive `simd-bitcast`")?;
                Ok(mk(vec![v], to_ty.clone(), Some(to_ty)))
            }
            "simd-extract" => {
                require_arity(2)?;
                let v = self.elab_expr(&args[0], None)?;
                let Type::Simd(elem, _) = v.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-extract` expects a SIMD vector, got `{}`",
                        loc,
                        v.ty_ref()
                    ));
                };
                let i_exp = if matches!(args[1].kind, ExprKind::Int(_)) && args[1].ty.is_none() {
                    Some(&Type::U64)
                } else {
                    None
                };
                let i = self.elab_expr(&args[1], i_exp)?;
                if !i.ty_ref().is_int() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-extract` lane index must be an integer, got `{}`",
                        loc,
                        i.ty_ref()
                    ));
                }
                check_expected(&elem, expected, loc, "primitive `simd-extract`")?;
                Ok(mk(vec![v, i], *elem, None))
            }
            "simd-insert" => {
                require_arity(3)?;
                let exp_v = expected.filter(|t| matches!(t, Type::Simd(_, _)));
                let v = self.elab_expr(&args[0], exp_v)?;
                let vty = v.ty_ref().clone();
                let Type::Simd(elem, _) = &vty else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-insert` expects a SIMD vector, got `{}`",
                        loc, vty
                    ));
                };
                let i_exp = if matches!(args[1].kind, ExprKind::Int(_)) && args[1].ty.is_none() {
                    Some(&Type::U64)
                } else {
                    None
                };
                let i = self.elab_expr(&args[1], i_exp)?;
                if !i.ty_ref().is_int() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-insert` lane index must be an integer, got `{}`",
                        loc,
                        i.ty_ref()
                    ));
                }
                let val = self.elab_expr(&args[2], Some(elem))?;
                check_expected(&vty, expected, loc, "primitive `simd-insert`")?;
                Ok(mk(vec![v, i, val], vty, None))
            }
            "simd-shuffle" => {
                if args.len() < 4 {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-shuffle` expects two vectors and at least 2 constant lane indices",
                        loc
                    ));
                }
                let a = self.elab_expr(&args[0], None)?;
                let vty = a.ty_ref().clone();
                let Type::Simd(elem, in_lanes) = &vty else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-shuffle` expects SIMD vectors, got `{}`",
                        loc, vty
                    ));
                };
                let b = self.elab_expr(&args[1], Some(&vty))?;
                let out_lanes = args.len() - 2;
                let out_ty = Type::Simd(elem.clone(), out_lanes);
                if !out_ty.is_valid_simd() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-shuffle` output type `{}` is not a legal SIMD shape",
                        loc, out_ty
                    ));
                }
                let max_idx = (2 * *in_lanes) as i128;
                let mut eargs = Vec::with_capacity(args.len());
                eargs.push(a);
                eargs.push(b);
                for ie in &args[2..] {
                    let ExprKind::Int(iv) = &ie.kind else {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `simd-shuffle` lane indices must be compile-time integer literals",
                            ie.loc
                        ));
                    };
                    let iv = *iv;
                    if iv < 0 || iv >= max_idx {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `simd-shuffle` lane index {} out of range [0, {})",
                            ie.loc, iv, max_idx
                        ));
                    }
                    eargs.push(Expr::new(
                        ExprKind::Int(iv),
                        Some(Type::U64),
                        ie.loc.clone(),
                    ));
                }
                check_expected(&out_ty, expected, loc, "primitive `simd-shuffle`")?;
                Ok(mk(eargs, out_ty, None))
            }
            "simd-add" | "simd-sub" | "simd-mul" => {
                require_arity(2)?;
                let exp_v = expected.filter(|t| is_simd_value(t));
                let a = self.elab_expr(&args[0], exp_v)?;
                let vty = a.ty_ref().clone();
                if !is_simd_value(&vty) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` requires numeric SIMD operands, got `{}`",
                        loc, op, vty
                    ));
                }
                let b = self.elab_expr(&args[1], Some(&vty))?;
                check_expected(&vty, expected, loc, &prim_ctx)?;
                Ok(mk(vec![a, b], vty, None))
            }
            "simd-div" => {
                require_arity(2)?;
                let exp_v = expected
                    .filter(|t| matches!(t, Type::Simd(e, _) if **e == Type::F64));
                let a = self.elab_expr(&args[0], exp_v)?;
                let vty = a.ty_ref().clone();
                if !matches!(&vty, Type::Simd(e, _) if **e == Type::F64) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-div` requires `(Simd f64 N)` operands, got `{}`",
                        loc, vty
                    ));
                }
                let b = self.elab_expr(&args[1], Some(&vty))?;
                check_expected(&vty, expected, loc, "primitive `simd-div`")?;
                Ok(mk(vec![a, b], vty, None))
            }
            "simd-neg" => {
                require_arity(1)?;
                let exp_v = expected.filter(|t| is_simd_value(t));
                let a = self.elab_expr(&args[0], exp_v)?;
                let vty = a.ty_ref().clone();
                if !is_simd_value(&vty) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-neg` requires a numeric SIMD operand, got `{}`",
                        loc, vty
                    ));
                }
                check_expected(&vty, expected, loc, "primitive `simd-neg`")?;
                Ok(mk(vec![a], vty, None))
            }
            "simd-min" | "simd-max" | "simd-add-sat" | "simd-sub-sat" => {
                require_arity(2)?;
                let exp_v = expected.filter(|t| matches!(t, Type::Simd(e, _) if e.is_int()));
                let a = self.elab_expr(&args[0], exp_v)?;
                let vty = a.ty_ref().clone();
                if !matches!(&vty, Type::Simd(e, _) if e.is_int()) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` requires integer SIMD operands, got `{}`",
                        loc, op, vty
                    ));
                }
                let b = self.elab_expr(&args[1], Some(&vty))?;
                check_expected(&vty, expected, loc, &prim_ctx)?;
                Ok(mk(vec![a, b], vty, None))
            }
            "simd-and" | "simd-or" | "simd-xor" => {
                require_arity(2)?;
                let exp_v = expected.filter(
                    |t| matches!(t, Type::Simd(e, _) if e.is_int() || **e == Type::Bool),
                );
                let a = self.elab_expr(&args[0], exp_v)?;
                let vty = a.ty_ref().clone();
                if !matches!(&vty, Type::Simd(e, _) if e.is_int() || **e == Type::Bool) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` requires integer or bool SIMD operands, got `{}`",
                        loc, op, vty
                    ));
                }
                let b = self.elab_expr(&args[1], Some(&vty))?;
                check_expected(&vty, expected, loc, &prim_ctx)?;
                Ok(mk(vec![a, b], vty, None))
            }
            "simd-not" => {
                require_arity(1)?;
                let exp_v = expected.filter(
                    |t| matches!(t, Type::Simd(e, _) if e.is_int() || **e == Type::Bool),
                );
                let a = self.elab_expr(&args[0], exp_v)?;
                let vty = a.ty_ref().clone();
                if !matches!(&vty, Type::Simd(e, _) if e.is_int() || **e == Type::Bool) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-not` requires an integer or bool SIMD operand, got `{}`",
                        loc, vty
                    ));
                }
                check_expected(&vty, expected, loc, "primitive `simd-not`")?;
                Ok(mk(vec![a], vty, None))
            }
            "simd-shl" | "simd-shr" => {
                require_arity(2)?;
                let exp_v = expected.filter(|t| matches!(t, Type::Simd(e, _) if e.is_int()));
                let a = self.elab_expr(&args[0], exp_v)?;
                let vty = a.ty_ref().clone();
                if !matches!(&vty, Type::Simd(e, _) if e.is_int()) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` requires an integer SIMD operand, got `{}`",
                        loc, op, vty
                    ));
                }
                let s = self.elab_expr(&args[1], Some(&Type::U64))?;
                check_expected(&vty, expected, loc, &prim_ctx)?;
                Ok(mk(vec![a, s], vty, None))
            }
            "simd-eq" | "simd-ne" | "simd-lt" | "simd-le" | "simd-gt" | "simd-ge" => {
                require_arity(2)?;
                let a = self.elab_expr(&args[0], None)?;
                let vty = a.ty_ref().clone();
                let lanes = match &vty {
                    Type::Simd(_, lanes) => *lanes,
                    _ => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `{}` requires compatible SIMD operands, got `{}`",
                            loc, op, vty
                        ));
                    }
                };
                if !is_simd_value(&vty) && !matches!(op, "simd-eq" | "simd-ne") {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` requires numeric SIMD operands, got `{}`",
                        loc, op, vty
                    ));
                }
                let b = self.elab_expr(&args[1], Some(&vty))?;
                let mty = Type::Simd(Box::new(Type::Bool), lanes);
                check_expected(&mty, expected, loc, &prim_ctx)?;
                Ok(mk(vec![a, b], mty, None))
            }
            "simd-select" => {
                require_arity(3)?;
                let m = self.elab_expr(&args[0], None)?;
                let mty = m.ty_ref().clone();
                if !mty.is_simd_mask() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-select` condition must be a SIMD mask `(Simd bool N)`, got `{}`",
                        loc, mty
                    ));
                }
                let Type::Simd(_, mlanes) = mty else {
                    unreachable!();
                };
                let exp_v = expected.filter(|t| matches!(t, Type::Simd(_, _)));
                let a = self.elab_expr(&args[1], exp_v)?;
                let vty = a.ty_ref().clone();
                if !matches!(&vty, Type::Simd(_, alanes) if *alanes == mlanes) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-select` branch type `{}` must be a SIMD vector with {} lanes",
                        loc, vty, mlanes
                    ));
                }
                let b = self.elab_expr(&args[2], Some(&vty))?;
                check_expected(&vty, expected, loc, "primitive `simd-select`")?;
                Ok(mk(vec![m, a, b], vty, None))
            }
            "simd-movemask" | "simd-mask-count" => {
                require_arity(1)?;
                let m = self.elab_expr(&args[0], None)?;
                if !m.ty_ref().is_simd_mask() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` requires a SIMD mask `(Simd bool N)`, got `{}`",
                        loc,
                        op,
                        m.ty_ref()
                    ));
                }
                check_expected(&Type::U64, expected, loc, &prim_ctx)?;
                Ok(mk(vec![m], Type::U64, None))
            }
            "simd-any" | "simd-all" => {
                require_arity(1)?;
                let m = self.elab_expr(&args[0], None)?;
                if !m.ty_ref().is_simd_mask() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `{}` requires a SIMD mask `(Simd bool N)`, got `{}`",
                        loc,
                        op,
                        m.ty_ref()
                    ));
                }
                check_expected(&Type::Bool, expected, loc, &prim_ctx)?;
                Ok(mk(vec![m], Type::Bool, None))
            }
            "simd-reduce-add" => {
                require_arity(1)?;
                let v = self.elab_expr(&args[0], None)?;
                let Type::Simd(elem, _) = v.ty_ref().clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-reduce-add` requires an integer SIMD vector, got `{}`",
                        loc,
                        v.ty_ref()
                    ));
                };
                if !elem.is_int() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `simd-reduce-add` requires an integer SIMD vector, got `{}`",
                        loc,
                        v.ty_ref()
                    ));
                }
                check_expected(&elem, expected, loc, "primitive `simd-reduce-add`")?;
                Ok(mk(vec![v], *elem, None))
            }
            _ => Err(format!(
                "bedrock [elaborate]: {}: unsupported primitive `{}`",
                loc, op
            )),
        }
    }

    fn elab_bin_int_pair(
        &mut self,
        a: &Expr,
        b: &Expr,
        expected: Option<&Type>,
        loc: &Loc,
        op: &str,
    ) -> Result<(Expr, Expr, Type), String> {
        if let Some(exp @ Type::Int(_, _)) = expected {
            let a2 = self.elab_expr(a, Some(exp))?;
            let b2 = self.elab_expr(b, Some(exp))?;
            return Ok((a2, b2, exp.clone()));
        }
        let a_untyped_int = matches!(a.kind, ExprKind::Int(_)) && a.ty.is_none();
        let b_untyped_int = matches!(b.kind, ExprKind::Int(_)) && b.ty.is_none();
        if a_untyped_int && !b_untyped_int {
            let b2 = self.elab_expr(b, None)?;
            let bt = b2.ty_ref().clone();
            if !bt.is_int() {
                return Err(format!(
                    "bedrock [elaborate]: {}: `{}` requires integer operands, got `{}`",
                    loc, op, bt
                ));
            }
            let a2 = self.elab_expr(a, Some(&bt))?;
            Ok((a2, b2, bt))
        } else {
            let a2 = self.elab_expr(a, None)?;
            let at = a2.ty_ref().clone();
            if !at.is_int() {
                return Err(format!(
                    "bedrock [elaborate]: {}: `{}` requires integer operands, got `{}`",
                    loc, op, at
                ));
            }
            let b2 = self.elab_expr(b, Some(&at))?;
            Ok((a2, b2, at))
        }
    }
}

fn k_ref_same(r1: &KRef, r2: &KRef) -> bool {
    if r1 == r2 {
        return true;
    }
    if r1.name != r2.name {
        return false;
    }
    match (&r1.mod_path, &r2.mod_path) {
        (Some(m1), Some(m2)) => m1 == m2,
        _ => true,
    }
}

fn check_expected(
    actual: &Type,
    expected: Option<&Type>,
    loc: &Loc,
    ctx: &str,
) -> Result<(), String> {
    let Some(exp) = expected else {
        return Ok(());
    };
    if types_compatible(actual, exp) {
        return Ok(());
    }
    Err(format!(
        "bedrock [elaborate]: {}: type mismatch in `{}`: expected `{}`, got `{}`",
        loc, ctx, exp, actual
    ))
}

fn type_equal(a: &Type, b: &Type) -> bool {
    if a == b || *a == Type::Never || *b == Type::Never {
        return true;
    }
    match (a, b) {
        (Type::Array(ea, na), Type::Array(eb, nb)) => na == nb && type_equal(ea, eb),
        (Type::Simd(ea, na), Type::Simd(eb, nb)) => na == nb && type_equal(ea, eb),
        (Type::Slice(ea, _), Type::Slice(eb, _)) => type_equal(ea, eb),
        (Type::Struct(ra, aa), Type::Struct(rb, ab))
        | (Type::Union(ra, aa), Type::Union(rb, ab)) => {
            k_ref_same(ra, rb)
                && aa.len() == ab.len()
                && aa.iter().zip(ab.iter()).all(|(x, y)| type_equal(x, y))
        }
        (Type::Ptr(ea), Type::Ptr(eb))
        | (Type::Box(ea), Type::Box(eb))
        | (Type::Shared(ea), Type::Shared(eb))
        | (Type::AtomicPtr(ea), Type::AtomicPtr(eb))
        | (Type::MaybeUninit(ea), Type::MaybeUninit(eb)) => type_equal(ea, eb),
        (Type::Arena(ra), Type::Arena(rb)) => ra == rb,
        (Type::In(ra, ea), Type::In(rb, eb)) => ra == rb && type_equal(ea, eb),
        (Type::Actor(ra), Type::Actor(rb)) => k_ref_same(ra, rb),
        (Type::Fn(pa, ra, nsa), Type::Fn(pb, rb, nsb)) => {
            nsa == nsb
                && pa.len() == pb.len()
                && pa
                    .iter()
                    .zip(pb.iter())
                    .all(|(x, y)| x.mode == y.mode && type_equal(&x.ty, &y.ty))
                && type_equal(ra, rb)
        }
        (Type::CFn(pa, ra), Type::CFn(pb, rb)) => {
            pa.len() == pb.len()
                && pa.iter().zip(pb.iter()).all(|(x, y)| type_equal(x, y))
                && type_equal(ra, rb)
        }
        _ => false,
    }
}

fn types_compatible(actual: &Type, expected: &Type) -> bool {
    if type_equal(actual, expected) {
        return true;
    }
    match (actual, expected) {
        // Subtyping: a `#:no-suspend` closure may be passed where an ordinary `(Fn ...)` is expected.
        (Type::Fn(pa, ra, true), Type::Fn(pb, rb, false)) => {
            pa.len() == pb.len()
                && pa
                    .iter()
                    .zip(pb.iter())
                    .all(|(x, y)| x.mode == y.mode && type_equal(&x.ty, &y.ty))
                && type_equal(ra, rb)
        }
        _ => false,
    }
}

fn reconcile_types(a: &Type, b: &Type, loc: &Loc) -> Result<Type, String> {
    if *a == Type::Never {
        return Ok(b.clone());
    }
    if *b == Type::Never {
        return Ok(a.clone());
    }
    if type_equal(a, b) {
        return Ok(a.clone());
    }
    Err(format!(
        "bedrock [elaborate]: {}: incompatible branch types {} and {}",
        loc, a, b
    ))
}

fn is_simd_value(ty: &Type) -> bool {
    matches!(ty, Type::Simd(e, _) if e.is_int() || **e == Type::F64)
}

fn simd_elem_bytes(elem: &Type) -> usize {
    match elem {
        Type::Int(w, _) => (*w / 8) as usize,
        Type::F64 => 8,
        _ => 0,
    }
}

fn lit_fits_width(v: i128, w: u32, signed: bool) -> bool {
    if w == 0 {
        return false;
    }
    let (lo, hi) = int_bounds(w, signed);
    v >= lo && v <= hi
}

fn lit_fits_width_opt(v: i128, w: u32, signed: Option<bool>) -> bool {
    if w == 0 {
        return false;
    }
    match signed {
        Some(s) => lit_fits_width(v, w, s),
        None => {
            let lo = -(1i128 << (w - 1));
            let hi = if w >= 64 {
                u64::MAX as i128
            } else {
                (1i128 << w) - 1
            };
            v >= lo && v <= hi
        }
    }
}

pub(crate) fn type_has_tvar(ty: &Type) -> bool {
    match ty {
        Type::Var(_) => true,
        Type::Array(e, _)
        | Type::Simd(e, _)
        | Type::Slice(e, _)
        | Type::Ptr(e)
        | Type::Box(e)
        | Type::Shared(e)
        | Type::In(_, e)
        | Type::AtomicPtr(e)
        | Type::MaybeUninit(e) => type_has_tvar(e),
        Type::Struct(_, args) | Type::Union(_, args) => args.iter().any(type_has_tvar),
        Type::Fn(ps, ret, _) => ps.iter().any(|p| type_has_tvar(&p.ty)) || type_has_tvar(ret),
        Type::CFn(ps, ret) => ps.iter().any(type_has_tvar) || type_has_tvar(ret),
        _ => false,
    }
}

fn type_mentions_tvar_set(ty: &Type, set: &HashSet<String>) -> bool {
    if set.is_empty() {
        return false;
    }
    match ty {
        Type::Var(n) => set.contains(n),
        Type::Array(e, _)
        | Type::Simd(e, _)
        | Type::Slice(e, _)
        | Type::Ptr(e)
        | Type::Box(e)
        | Type::Shared(e)
        | Type::In(_, e)
        | Type::AtomicPtr(e)
        | Type::MaybeUninit(e) => type_mentions_tvar_set(e, set),
        Type::Struct(_, args) | Type::Union(_, args) => {
            args.iter().any(|a| type_mentions_tvar_set(a, set))
        }
        Type::Fn(ps, ret, _) => {
            ps.iter().any(|p| type_mentions_tvar_set(&p.ty, set))
                || type_mentions_tvar_set(ret, set)
        }
        Type::CFn(ps, ret) => {
            ps.iter().any(|p| type_mentions_tvar_set(p, set))
                || type_mentions_tvar_set(ret, set)
        }
        _ => false,
    }
}

fn type_mentions_region_set(ty: &Type, set: &HashSet<String>) -> bool {
    if set.is_empty() {
        return false;
    }
    match ty {
        Type::Arena(r) => set.contains(r),
        Type::In(r, e) => set.contains(r) || type_mentions_region_set(e, set),
        Type::Array(e, _)
        | Type::Simd(e, _)
        | Type::Slice(e, _)
        | Type::Ptr(e)
        | Type::Box(e)
        | Type::Shared(e)
        | Type::AtomicPtr(e)
        | Type::MaybeUninit(e) => type_mentions_region_set(e, set),
        Type::Struct(_, args) | Type::Union(_, args) => {
            args.iter().any(|a| type_mentions_region_set(a, set))
        }
        Type::Fn(ps, ret, _) => {
            ps.iter().any(|p| type_mentions_region_set(&p.ty, set))
                || type_mentions_region_set(ret, set)
        }
        Type::CFn(ps, ret) => {
            ps.iter().any(|p| type_mentions_region_set(p, set))
                || type_mentions_region_set(ret, set)
        }
        _ => false,
    }
}

fn unify_type_vars(
    pattern: &Type,
    actual: &Type,
    forall_set: &HashSet<String>,
    tenv: &mut HashMap<String, Type>,
    loc: &Loc,
) -> Result<(), String> {
    match (pattern, actual) {
        (Type::Var(v), act) => {
            if forall_set.contains(v) {
                match tenv.get(v) {
                    None => {
                        tenv.insert(v.clone(), act.clone());
                    }
                    Some(existing) if *existing == Type::Never => {
                        tenv.insert(v.clone(), act.clone());
                    }
                    Some(existing) => {
                        if !type_equal(existing, act) {
                            return Err(format!(
                                "bedrock [elaborate]: {}: conflicting type inference for `{}`: `{}` vs `{}`",
                                loc, v, existing, act
                            ));
                        }
                    }
                }
            }
            Ok(())
        }
        (Type::Array(pe, _), Type::Array(ae, _))
        | (Type::Slice(pe, _), Type::Slice(ae, _))
        | (Type::Ptr(pe), Type::Ptr(ae))
        | (Type::Box(pe), Type::Box(ae))
        | (Type::Shared(pe), Type::Shared(ae))
        | (Type::In(_, pe), Type::In(_, ae))
        | (Type::AtomicPtr(pe), Type::AtomicPtr(ae))
        | (Type::MaybeUninit(pe), Type::MaybeUninit(ae)) => {
            unify_type_vars(pe, ae, forall_set, tenv, loc)
        }
        (Type::Simd(pe, pl), Type::Simd(ae, al)) => {
            if pl == al {
                unify_type_vars(pe, ae, forall_set, tenv, loc)?;
            }
            Ok(())
        }
        (Type::Struct(pr, pa), Type::Struct(ar, aa))
        | (Type::Union(pr, pa), Type::Union(ar, aa)) => {
            if k_ref_same(pr, ar) && pa.len() == aa.len() {
                for (p, a) in pa.iter().zip(aa.iter()) {
                    unify_type_vars(p, a, forall_set, tenv, loc)?;
                }
            }
            Ok(())
        }
        (Type::Fn(pp, pr, _), Type::Fn(ap, ar, _)) => {
            if pp.len() == ap.len() {
                for (p, a) in pp.iter().zip(ap.iter()) {
                    unify_type_vars(&p.ty, &a.ty, forall_set, tenv, loc)?;
                }
            }
            unify_type_vars(pr, ar, forall_set, tenv, loc)
        }
        (Type::CFn(pp, pr), Type::CFn(ap, ar)) => {
            if pp.len() == ap.len() {
                for (p, a) in pp.iter().zip(ap.iter()) {
                    unify_type_vars(p, a, forall_set, tenv, loc)?;
                }
            }
            unify_type_vars(pr, ar, forall_set, tenv, loc)
        }
        _ => Ok(()),
    }
}

fn unify_regions(
    pattern: &Type,
    actual: &Type,
    reg_set: &HashSet<String>,
    renv: &mut HashMap<String, String>,
) {
    match (pattern, actual) {
        (Type::Arena(pr), Type::Arena(ar)) => {
            if reg_set.contains(pr) {
                renv.entry(pr.clone()).or_insert_with(|| ar.clone());
            }
        }
        (Type::In(pr, pe), Type::In(ar, ae)) => {
            if reg_set.contains(pr) {
                renv.entry(pr.clone()).or_insert_with(|| ar.clone());
            }
            unify_regions(pe, ae, reg_set, renv);
        }
        (Type::Array(pe, _), Type::Array(ae, _))
        | (Type::Simd(pe, _), Type::Simd(ae, _))
        | (Type::Slice(pe, _), Type::Slice(ae, _))
        | (Type::Ptr(pe), Type::Ptr(ae))
        | (Type::Box(pe), Type::Box(ae))
        | (Type::Shared(pe), Type::Shared(ae))
        | (Type::AtomicPtr(pe), Type::AtomicPtr(ae))
        | (Type::MaybeUninit(pe), Type::MaybeUninit(ae)) => unify_regions(pe, ae, reg_set, renv),
        (Type::Struct(pr, pa), Type::Struct(ar, aa))
        | (Type::Union(pr, pa), Type::Union(ar, aa)) => {
            if k_ref_same(pr, ar) && pa.len() == aa.len() {
                for (p, a) in pa.iter().zip(aa.iter()) {
                    unify_regions(p, a, reg_set, renv);
                }
            }
        }
        (Type::Fn(pp, pr, _), Type::Fn(ap, ar, _)) => {
            if pp.len() == ap.len() {
                for (p, a) in pp.iter().zip(ap.iter()) {
                    unify_regions(&p.ty, &a.ty, reg_set, renv);
                }
            }
            unify_regions(pr, ar, reg_set, renv);
        }
        (Type::CFn(pp, pr), Type::CFn(ap, ar)) => {
            if pp.len() == ap.len() {
                for (p, a) in pp.iter().zip(ap.iter()) {
                    unify_regions(p, a, reg_set, renv);
                }
            }
            unify_regions(pr, ar, reg_set, renv);
        }
        _ => {}
    }
}

fn unify_ix(
    pattern: &Type,
    actual: &Type,
    ghost_set: &HashSet<String>,
    ix_env: &mut HashMap<String, Ix>,
) {
    match (pattern, actual) {
        (Type::Slice(pe, plen), Type::Slice(ae, alen)) => {
            match plen.as_ref() {
                Ix::Var(v, _, _) if ghost_set.contains(v) => {
                    ix_env.entry(v.clone()).or_insert_with(|| (**alen).clone());
                }
                Ix::Cast(IxCastOp::Zext, inner, fw, 64) => {
                    if let Ix::Var(v, _, _) = inner.as_ref() {
                        if ghost_set.contains(v) {
                            let bound_ix = match alen.as_ref() {
                                Ix::Cast(IxCastOp::Zext, a_inner, aw, 64) if aw == fw => {
                                    (**a_inner).clone()
                                }
                                _ => (**alen).clone(),
                            };
                            ix_env.entry(v.clone()).or_insert(bound_ix);
                        }
                    }
                }
                _ => {}
            }
            unify_ix(pe, ae, ghost_set, ix_env);
        }
        (Type::Array(pe, _), Type::Array(ae, _))
        | (Type::Ptr(pe), Type::Ptr(ae))
        | (Type::Box(pe), Type::Box(ae))
        | (Type::Shared(pe), Type::Shared(ae))
        | (Type::In(_, pe), Type::In(_, ae))
        | (Type::AtomicPtr(pe), Type::AtomicPtr(ae))
        | (Type::MaybeUninit(pe), Type::MaybeUninit(ae)) => unify_ix(pe, ae, ghost_set, ix_env),
        (Type::Struct(pr, pa), Type::Struct(ar, aa))
        | (Type::Union(pr, pa), Type::Union(ar, aa)) => {
            if k_ref_same(pr, ar) && pa.len() == aa.len() {
                for (p, a) in pa.iter().zip(aa.iter()) {
                    unify_ix(p, a, ghost_set, ix_env);
                }
            }
        }
        (Type::Fn(pp, pr, _), Type::Fn(ap, ar, _)) => {
            if pp.len() == ap.len() {
                for (p, a) in pp.iter().zip(ap.iter()) {
                    unify_ix(&p.ty, &a.ty, ghost_set, ix_env);
                }
            }
            unify_ix(pr, ar, ghost_set, ix_env);
        }
        (Type::CFn(pp, pr), Type::CFn(ap, ar)) => {
            if pp.len() == ap.len() {
                for (p, a) in pp.iter().zip(ap.iter()) {
                    unify_ix(p, a, ghost_set, ix_env);
                }
            }
            unify_ix(pr, ar, ghost_set, ix_env);
        }
        _ => {}
    }
}

fn wrap_const_int(val: i128, w: u32, signed: bool) -> i128 {
    let mask: u128 = if w >= 64 {
        u64::MAX as u128
    } else {
        (1u128 << w) - 1
    };
    let u = (val as u128) & mask;
    if signed {
        let sign_bit = 1u128 << (w - 1);
        if (u & sign_bit) != 0 {
            (u as i128) - ((1u128 << w) as i128)
        } else {
            u as i128
        }
    } else {
        u as i128
    }
}

fn int_bounds(w: u32, signed: bool) -> (i128, i128) {
    if signed {
        let half = 1i128 << (w - 1);
        (-half, half - 1)
    } else if w >= 64 {
        (0, u64::MAX as i128)
    } else {
        (0, (1i128 << w) - 1)
    }
}

fn valid_const_type(ty: &Type, env: &CheckEnv, seen: &HashSet<String>) -> bool {
    match ty {
        Type::Int(_, _) | Type::Bool | Type::F64 | Type::CFn(_, _) => true,
        Type::Array(elem, _) => valid_const_type(elem, env, seen),
        Type::Struct(sref, targs) => {
            let Some((cr, sdecl)) = env.lookup_struct(sref) else {
                return false;
            };
            if sdecl.drop_fn.is_some() || sdecl.forall.len() != targs.len() {
                return false;
            }
            let key = format!("S:{:?}:{:?}", cr, targs);
            if seen.contains(&key) {
                return true;
            }
            let mut seen2 = seen.clone();
            seen2.insert(key);
            let mut tenv = HashMap::new();
            for (v, a) in sdecl.forall.iter().zip(targs.iter()) {
                tenv.insert(v.clone(), a.clone());
            }
            sdecl
                .fields
                .iter()
                .all(|f| valid_const_type(&f.ty.subst_types(&tenv), env, &seen2))
        }
        Type::Union(uref, targs) => {
            let Some((cr, udecl)) = env.lookup_union(uref) else {
                return false;
            };
            if udecl.forall.len() != targs.len() {
                return false;
            }
            let key = format!("U:{:?}:{:?}", cr, targs);
            if seen.contains(&key) {
                return true;
            }
            let mut seen2 = seen.clone();
            seen2.insert(key);
            let mut tenv = HashMap::new();
            for (v, a) in udecl.forall.iter().zip(targs.iter()) {
                tenv.insert(v.clone(), a.clone());
            }
            udecl.variants.iter().all(|v| {
                v.fields
                    .iter()
                    .all(|f| valid_const_type(&f.ty.subst_types(&tenv), env, &seen2))
            })
        }
        _ => false,
    }
}

struct ConstFolder<'a> {
    mod_path: &'a str,
    env: &'a CheckEnv,
    local_consts: HashMap<KRef, DConst>,
    imported_consts: HashMap<KRef, DConst>,
    cache: HashMap<KRef, Expr>,
    visiting: HashSet<KRef>,
}

impl<'a> ConstFolder<'a> {
    fn resolve_const_init(&mut self, r: &KRef, loc: &Loc) -> Result<Expr, String> {
        let Some((canon, _)) = self.env.lookup_const(r) else {
            return Err(format!(
                "bedrock [elaborate]: {}: unknown constant `{}`",
                loc, r.name
            ));
        };
        if let Some(val) = self.cache.get(&canon) {
            return Ok(val.clone());
        }
        if self.visiting.contains(&canon) {
            return Err(format!(
                "bedrock [elaborate]: {}: cyclic define-const reference to `{}`",
                loc, canon.name
            ));
        }
        if canon.mod_path.as_deref() != Some(self.mod_path) {
            let init = self
                .imported_consts
                .get(&canon)
                .map(|d| d.init.clone())
                .or_else(|| self.env.consts.get(&canon).map(|d| d.init.clone()))
                .ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: unknown imported constant `{}`",
                        loc, canon.name
                    )
                })?;
            self.cache.insert(canon, init.clone());
            return Ok(init);
        }
        let decl = self.local_consts.get(&canon).cloned().ok_or_else(|| {
            format!(
                "bedrock [elaborate]: {}: unknown constant `{}`",
                loc, canon.name
            )
        })?;
        self.visiting.insert(canon.clone());
        let init2 = {
            let mut ctx = ElabCtx::new(self.env);
            ctx.elab_expr(&decl.init, Some(&decl.ty))?
        };
        let folded = self.fold_const_expr(&init2, &decl.loc)?;
        self.visiting.remove(&canon);
        self.cache.insert(canon, folded.clone());
        Ok(folded)
    }

    fn fold_const_expr(&mut self, e: &Expr, outer_loc: &Loc) -> Result<Expr, String> {
        let loc = &e.loc;
        let ty = e.ty.clone();
        match &e.kind {
            ExprKind::Int(_) | ExprKind::Bool(_) | ExprKind::Float(_) => Ok(e.clone()),
            ExprKind::Var { name, top_ref } => {
                let Some(r) = top_ref else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: non-constant variable `{}` in define-const",
                        loc, name
                    ));
                };
                self.resolve_const_init(r, loc)
            }
            ExprKind::ArrayMake(es) => {
                let mut out = Vec::with_capacity(es.len());
                for x in es {
                    out.push(self.fold_const_expr(x, loc)?);
                }
                Ok(Expr::new(ExprKind::ArrayMake(out), ty, loc.clone()))
            }
            ExprKind::ArrayRepeat { val, count } => {
                let v2 = self.fold_const_expr(val, loc)?;
                Ok(Expr::new(
                    ExprKind::ArrayRepeat {
                        val: Box::new(v2),
                        count: *count,
                    },
                    ty,
                    loc.clone(),
                ))
            }
            ExprKind::StructMake {
                struct_ref,
                type_args,
                field_exprs,
                union_field,
            } => {
                let mut fs = Vec::with_capacity(field_exprs.len());
                for f in field_exprs {
                    fs.push(self.fold_const_expr(f, loc)?);
                }
                Ok(Expr::new(
                    ExprKind::StructMake {
                        struct_ref: struct_ref.clone(),
                        type_args: type_args.clone(),
                        field_exprs: fs,
                        union_field: union_field.clone(),
                    },
                    ty,
                    loc.clone(),
                ))
            }
            ExprKind::UnionMake {
                union_ref,
                type_args,
                tag,
                field_exprs,
            } => {
                let mut fs = Vec::with_capacity(field_exprs.len());
                for f in field_exprs {
                    fs.push(self.fold_const_expr(f, loc)?);
                }
                Ok(Expr::new(
                    ExprKind::UnionMake {
                        union_ref: union_ref.clone(),
                        type_args: type_args.clone(),
                        tag: tag.clone(),
                        field_exprs: fs,
                    },
                    ty,
                    loc.clone(),
                ))
            }
            ExprKind::Prim { op, args, .. } => {
                if op == "cfn-null" && args.is_empty() {
                    return Ok(e.clone());
                }
                let mut fargs = Vec::with_capacity(args.len());
                for a in args {
                    fargs.push(self.fold_const_expr(a, loc)?);
                }
                if let (Some(Type::Int(w, signed)), 2) = (&ty, fargs.len()) {
                    if let (ExprKind::Int(a), ExprKind::Int(b)) = (&fargs[0].kind, &fargs[1].kind) {
                        let (w, signed) = (*w, *signed);
                        let (lo, hi) = int_bounds(w, signed);
                        let av = wrap_const_int(*a, w, signed);
                        let bv = wrap_const_int(*b, w, signed);
                        let au = wrap_const_int(*a, w, false) as u128;
                        let bu = wrap_const_int(*b, w, false) as u128;
                        let checked = |exact_opt: Option<i128>, op_s: &str| -> Result<Expr, String> {
                            match exact_opt {
                                Some(exact) if exact >= lo && exact <= hi => {
                                    Ok(Expr::new(ExprKind::Int(exact), ty.clone(), loc.clone()))
                                }
                                Some(exact) => Err(format!(
                                    "bedrock [elaborate]: {}: constant checked arithmetic `{}` overflowed `{}` (result {} outside [{}, {}])",
                                    loc,
                                    op_s,
                                    Type::Int(w, signed),
                                    exact,
                                    lo,
                                    hi
                                )),
                                None => Err(format!(
                                    "bedrock [elaborate]: {}: constant checked arithmetic `{}` overflowed `{}`",
                                    loc,
                                    op_s,
                                    Type::Int(w, signed)
                                )),
                            }
                        };
                        let mk_int = |v: i128| {
                            Expr::new(
                                ExprKind::Int(wrap_const_int(v, w, signed)),
                                ty.clone(),
                                loc.clone(),
                            )
                        };
                        return match op.as_str() {
                            "+" => Ok(mk_int(av.wrapping_add(bv))),
                            "+!" => checked(av.checked_add(bv), "+!"),
                            "-" => Ok(mk_int(av.wrapping_sub(bv))),
                            "-!" => checked(av.checked_sub(bv), "-!"),
                            "*" => Ok(mk_int(au.wrapping_mul(bu) as i128)),
                            "*!" => checked(av.checked_mul(bv), "*!"),
                            "bitand" => Ok(mk_int((au & bu) as i128)),
                            "bitor" => Ok(mk_int((au | bu) as i128)),
                            "bitxor" => Ok(mk_int((au ^ bu) as i128)),
                            "shl" => {
                                if bu >= w as u128 {
                                    return Err(format!(
                                        "bedrock [elaborate]: {}: constant shift amount {} out of range",
                                        loc, bu
                                    ));
                                }
                                Ok(mk_int((au << (bu as u32)) as i128))
                            }
                            "shr" => {
                                if bu >= w as u128 {
                                    return Err(format!(
                                        "bedrock [elaborate]: {}: constant shift amount {} out of range",
                                        loc, bu
                                    ));
                                }
                                if signed {
                                    Ok(mk_int(av >> (bu as u32)))
                                } else {
                                    Ok(mk_int((au >> (bu as u32)) as i128))
                                }
                            }
                            "/" => {
                                if bv == 0 {
                                    return Err(format!(
                                        "bedrock [elaborate]: {}: constant division by zero",
                                        loc
                                    ));
                                }
                                if signed && av == lo && bv == -1 {
                                    return Err(format!(
                                        "bedrock [elaborate]: {}: constant signed division overflow (MIN / -1)",
                                        loc
                                    ));
                                }
                                Ok(mk_int(av / bv))
                            }
                            "rem" => {
                                if bv == 0 {
                                    return Err(format!(
                                        "bedrock [elaborate]: {}: constant remainder by zero",
                                        loc
                                    ));
                                }
                                if signed && av == lo && bv == -1 {
                                    return Err(format!(
                                        "bedrock [elaborate]: {}: constant signed remainder overflow (MIN rem -1)",
                                        loc
                                    ));
                                }
                                Ok(mk_int(av % bv))
                            }
                            _ => Err(format!(
                                "bedrock [elaborate]: {}: unsupported constant primitive `{}`",
                                loc, op
                            )),
                        };
                    }
                }
                if let (Some(Type::Int(w, signed)), 1) = (&ty, fargs.len()) {
                    if let ExprKind::Int(a) = &fargs[0].kind {
                        let (w, signed) = (*w, *signed);
                        let aw = match fargs[0].ty {
                            Some(Type::Int(aw, _)) => aw,
                            _ => w,
                        };
                        let au = wrap_const_int(*a, aw, false);
                        let as_v = wrap_const_int(*a, aw, true);
                        let mk_int = |v: i128| {
                            Expr::new(
                                ExprKind::Int(wrap_const_int(v, w, signed)),
                                ty.clone(),
                                loc.clone(),
                            )
                        };
                        return match op.as_str() {
                            "neg" => Ok(mk_int(a.wrapping_neg())),
                            "bitnot" => Ok(mk_int(!au)),
                            "zext" => Ok(mk_int(au)),
                            "sext" => Ok(mk_int(as_v)),
                            "trunc" => Ok(mk_int(au)),
                            _ => Err(format!(
                                "bedrock [elaborate]: {}: unsupported constant primitive `{}`",
                                loc, op
                            )),
                        };
                    }
                }
                if let (Some(Type::F64), 2) = (&ty, fargs.len()) {
                    if let (ExprKind::Float(a), ExprKind::Float(b)) =
                        (&fargs[0].kind, &fargs[1].kind)
                    {
                        let v = match op.as_str() {
                            "f+" => a + b,
                            "f-" => a - b,
                            "f*" => a * b,
                            "f/" => a / b,
                            _ => {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: unsupported constant primitive `{}`",
                                    loc, op
                                ));
                            }
                        };
                        return Ok(Expr::new(ExprKind::Float(v), Some(Type::F64), loc.clone()));
                    }
                }
                if let (Some(Type::F64), 1) = (&ty, fargs.len()) {
                    if let ExprKind::Float(a) = &fargs[0].kind {
                        if op == "fneg" {
                            return Ok(Expr::new(
                                ExprKind::Float(-*a),
                                Some(Type::F64),
                                loc.clone(),
                            ));
                        }
                    }
                }
                if let (Some(Type::Bool), 1) = (&ty, fargs.len()) {
                    if let ExprKind::Bool(a) = &fargs[0].kind {
                        if op == "not" {
                            return Ok(Expr::new(
                                ExprKind::Bool(!*a),
                                Some(Type::Bool),
                                loc.clone(),
                            ));
                        }
                    }
                }
                if let (Some(Type::Bool), 2) = (&ty, fargs.len()) {
                    if let (ExprKind::Int(a), ExprKind::Int(b)) = (&fargs[0].kind, &fargs[1].kind) {
                        let (aw, as_signed) = match fargs[0].ty {
                            Some(Type::Int(aw, s)) => (aw, s),
                            _ => (64, true),
                        };
                        let av = wrap_const_int(*a, aw, as_signed);
                        let bv = wrap_const_int(*b, aw, as_signed);
                        let res = match op.as_str() {
                            "=" => av == bv,
                            "!=" => av != bv,
                            "<" => av < bv,
                            "<=" => av <= bv,
                            ">" => av > bv,
                            ">=" => av >= bv,
                            _ => {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: unsupported constant primitive `{}`",
                                    loc, op
                                ));
                            }
                        };
                        return Ok(Expr::new(
                            ExprKind::Bool(res),
                            Some(Type::Bool),
                            loc.clone(),
                        ));
                    }
                }
                Err(format!(
                    "bedrock [elaborate]: {}: expression is not a compile-time constant",
                    loc
                ))
            }
            _ => Err(format!(
                "bedrock [elaborate]: {}: define-const initializer must be a compile-time constant expression",
                outer_loc
            )),
        }
    }
}

/// Look up field `field_name` on `sdecl` instantiated with `targs`,
/// including fields promoted from `#:inline` `#:layout union` fields.
pub fn lookup_struct_field_ty(
    env: &CheckEnv,
    sdecl: &DStruct,
    targs: &[Type],
    field_name: &str,
) -> Option<Type> {
    let tenv: HashMap<String, Type> = sdecl
        .forall
        .iter()
        .cloned()
        .zip(targs.iter().cloned())
        .collect();
    if let Some(f) = sdecl.fields.iter().find(|f| f.name == field_name) {
        return Some(f.ty.subst_types(&tenv));
    }
    for f in &sdecl.fields {
        if f.inline {
            let fty = f.ty.subst_types(&tenv);
            if let Type::Struct(ref sub_r, ref sub_ta) = fty {
                if let Some((_, sub_decl)) = env.lookup_struct(sub_r) {
                    if let Some(res) = lookup_struct_field_ty(env, sub_decl, sub_ta, field_name) {
                        return Some(res);
                    }
                }
            }
        }
    }
    None
}

/// Verify that `ty` is a pure bit-complete POD type safe inside a `#:layout union` struct.
/// Every bit pattern must be valid (no pointers, resources, `bool`, tagged unions, or atomics).
fn check_pod_union_field_ty(
    env: &CheckEnv,
    ty: &Type,
    loc: &Loc,
    ctx_name: &str,
    visiting: &mut HashSet<KRef>,
) -> Result<(), String> {
    match ty {
        Type::Int(_, _) | Type::F64 => Ok(()),
        Type::Array(elem, _) => check_pod_union_field_ty(env, elem, loc, ctx_name, visiting),
        Type::Struct(r, targs) => {
            let Some((cr, sd)) = env.lookup_struct(r) else {
                return Err(format!(
                    "bedrock [elaborate]: {}: unknown struct `{}` in {}",
                    loc, r.name, ctx_name
                ));
            };
            if sd.layout == StructLayoutKind::Opaque {
                return Err(format!(
                    "bedrock [elaborate]: {}: opaque struct `{}` is not allowed inside {}",
                    loc, sd.name, ctx_name
                ));
            }
            if sd.drop_fn.is_some() {
                return Err(format!(
                    "bedrock [elaborate]: {}: #:drop struct `{}` is not allowed inside {}",
                    loc, sd.name, ctx_name
                ));
            }
            if !visiting.insert(cr.clone()) {
                return Ok(());
            }
            let tenv: HashMap<String, Type> = sd
                .forall
                .iter()
                .cloned()
                .zip(targs.iter().cloned())
                .collect();
            for f in &sd.fields {
                let fty = f.ty.subst_types(&tenv);
                check_pod_union_field_ty(env, &fty, loc, ctx_name, visiting)?;
            }
            visiting.remove(&cr);
            Ok(())
        }
        _ => Err(format!(
            "bedrock [elaborate]: {}: type `{}` is not allowed inside {} (#:layout union only allows bit-complete POD integers, f64, arrays, and POD structs)",
            loc, ty, ctx_name
        )),
    }
}

/// Pass 1 entrypoint: elaborate every declaration in `m` against `imported`.
pub fn elaborate_module(
    m: &ParsedModule,
    imported: &[ModuleArtifact],
) -> Result<(ParsedModule, CheckEnv), String> {
    let mut env = CheckEnv::build(m, imported);
    let mut sig_m = ParsedModule {
        mod_path: m.mod_path.clone(),
        pkg_name: m.pkg_name.clone(),
        opaque_types: m.opaque_types.clone(),
        public_effects: m.public_effects.clone(),
        raw_provides: m.raw_provides.clone(),
        source_text: String::new(),
        was_expanded: m.was_expanded,
        direct_imports: m.direct_imports.clone(),
        provides: m.provides.clone(),
        provide_all: m.provide_all,
        has_unsafe_import: m.has_unsafe_import,
        reexports: m.reexports.clone(),
        structs: Vec::with_capacity(m.structs.len()),
        unions: Vec::with_capacity(m.unions.len()),
        effects: Vec::with_capacity(m.effects.len()),
        consts: Vec::with_capacity(m.consts.len()),
        globals: Vec::with_capacity(m.globals.len()),
        dispatch_tables: Vec::with_capacity(m.dispatch_tables.len()),
        fns: Vec::with_capacity(m.fns.len()),
        exports_c: Vec::with_capacity(m.exports_c.len()),
        imports_c: Vec::with_capacity(m.imports_c.len()),
        actors: Vec::with_capacity(m.actors.len()),
        tests: m.tests.clone(),
    };

    // Pass 1A-types: Elaborate struct fields, union variants, and const types first
    for s in &m.structs {
        let mut ctx = ElabCtx::new(&env);
        for tv in &s.forall {
            ctx.type_vars.insert(tv.clone());
        }
        let mut fields2 = Vec::with_capacity(s.fields.len());
        for f in &s.fields {
            let fty = ctx.elab_type(&f.ty, &s.loc)?;
            ctx.check_type_arg_storable(
                &fty,
                &s.loc,
                &format!("struct `{}` field `{}`", s.name, f.name),
            )?;
            fields2.push(KField {
                name: f.name.clone(),
                ty: fty,
                align: f.align,
                inline: f.inline,
            });
        }
        let drop2 = match &s.drop_fn {
            Some(df) => {
                let Some((cref, _)) = env.lookup_fn(df) else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: unknown #:drop function `{}` on struct `{}`",
                        s.loc, df.name, s.name
                    ));
                };
                Some(cref)
            }
            None => None,
        };
        if s.layout == StructLayoutKind::Union {
            if fields2.is_empty() {
                return Err(format!(
                    "bedrock [elaborate]: {}: #:layout union struct `{}` must have at least one field",
                    s.loc, s.name
                ));
            }
            if drop2.is_some() {
                return Err(format!(
                    "bedrock [elaborate]: {}: #:drop is not allowed on #:layout union struct `{}`",
                    s.loc, s.name
                ));
            }
        }
        sig_m.structs.push(DStruct {
            name: s.name.clone(),
            forall: s.forall.clone(),
            layout: s.layout,
            align: s.align,
            send: s.send,
            static_zero: s.static_zero,
            drop_fn: drop2,
            fields: fields2,
            invariant: s.invariant.clone(),
            loc: s.loc.clone(),
        });
    }

    // Validate #:inline fields (must be #:layout union), #:layout union POD fields, and #:static-zero structs.
    if sig_m.structs.iter().any(|s| {
        (s.layout == StructLayoutKind::Union && s.forall.is_empty())
            || s.fields.iter().any(|f| f.inline)
            || s.static_zero
    }) {
        env.update_local_decls(&sig_m);
        let tmp_env = &env;
        for s in &sig_m.structs {
            if s.static_zero {
                if s.layout != StructLayoutKind::C {
                    return Err(format!(
                        "bedrock [elaborate]: {}: #:static-zero struct `{}` must have #:layout c",
                        s.loc, s.name
                    ));
                }
                for f in &s.fields {
                    let mut vis = HashSet::new();
                    if !is_valid_static_zero_field_ty(&f.ty, &tmp_env, &mut vis) {
                        return Err(format!(
                            "bedrock [elaborate]: {}: #:static-zero struct `{}` field `{}` has non-atomic type `{}` (only AtomicU64, AtomicPtr, or #:static-zero structs are allowed)",
                            s.loc, s.name, f.name, f.ty
                        ));
                    }
                }
            }
            if s.layout == StructLayoutKind::Union && s.forall.is_empty() {
                for f in &s.fields {
                    let mut vis = HashSet::new();
                    check_pod_union_field_ty(
                        &tmp_env,
                        &f.ty,
                        &s.loc,
                        &format!("union struct `{}` field `{}`", s.name, f.name),
                        &mut vis,
                    )?;
                }
            }
            let mut seen_names: HashSet<String> = s.fields.iter().map(|f| f.name.clone()).collect();
            for f in &s.fields {
                if f.inline {
                    let Type::Struct(ref sub_r, _) = f.ty else {
                        return Err(format!(
                            "bedrock [elaborate]: {}: #:inline field `{}` on struct `{}` must have a #:layout union struct type",
                            s.loc, f.name, s.name
                        ));
                    };
                    let Some((_, sub_decl)) = tmp_env.lookup_struct(sub_r) else {
                        return Err(format!(
                            "bedrock [elaborate]: {}: unknown struct `{}` in #:inline field `{}`",
                            s.loc, sub_r.name, f.name
                        ));
                    };
                    if sub_decl.layout != StructLayoutKind::Union {
                        return Err(format!(
                            "bedrock [elaborate]: {}: #:inline field `{}` on struct `{}` must be a #:layout union struct, not `{}`",
                            s.loc, f.name, s.name, sub_decl.name
                        ));
                    }
                    for sf in &sub_decl.fields {
                        if !seen_names.insert(sf.name.clone()) {
                            return Err(format!(
                                "bedrock [elaborate]: {}: promoted #:inline field `{}` conflicts with an existing field in struct `{}`",
                                s.loc, sf.name, s.name
                            ));
                        }
                    }
                }
            }
        }
    }

    for u in &m.unions {
        let mut ctx = ElabCtx::new(&env);
        for tv in &u.forall {
            ctx.type_vars.insert(tv.clone());
        }
        let mut seen_tags: HashSet<String> = HashSet::new();
        let mut variants2 = Vec::with_capacity(u.variants.len());
        for v in &u.variants {
            if !seen_tags.insert(v.tag.clone()) {
                return Err(format!(
                    "bedrock [elaborate]: {}: duplicate variant `{}` in union `{}`",
                    u.loc, v.tag, u.name
                ));
            }
            let mut fields2 = Vec::with_capacity(v.fields.len());
            for f in &v.fields {
                let fty = ctx.elab_type(&f.ty, &u.loc)?;
                ctx.check_type_arg_storable(
                    &fty,
                    &u.loc,
                    &format!("union `{}` variant `{}` field `{}`", u.name, v.tag, f.name),
                )?;
                fields2.push(KField {
                    name: f.name.clone(),
                    ty: fty,
                    align: f.align,
                    inline: false,
                });
            }
            variants2.push(KVariant {
                tag: v.tag.clone(),
                fields: fields2,
            });
        }
        sig_m.unions.push(DUnion {
            name: u.name.clone(),
            forall: u.forall.clone(),
            variants: variants2,
            loc: u.loc.clone(),
        });
    }

    let mut consts_typed = Vec::with_capacity(m.consts.len());
    for c in &m.consts {
        let mut ctx = ElabCtx::new(&env);
        let cty = ctx.elab_type(&c.ty, &c.loc)?;
        consts_typed.push(DConst {
            name: c.name.clone(),
            ty: cty,
            init: c.init.clone(),
            loc: c.loc.clone(),
        });
    }

    // Pass 1A-consts: Validate const types and fold const initializers with cycle detection
    for d in &sig_m.structs {
        let kr = KRef::qualified(&m.mod_path, &d.name);
        env.structs.insert(kr.clone(), d.clone());
        env.struct_by_name.insert(d.name.clone(), kr);
    }
    for d in &sig_m.unions {
        let kr = KRef::qualified(&m.mod_path, &d.name);
        env.unions.insert(kr.clone(), d.clone());
        env.union_by_name.insert(d.name.clone(), kr);
    }
    for d in &consts_typed {
        let kr = KRef::qualified(&m.mod_path, &d.name);
        env.consts.insert(
            kr.clone(),
            DConst {
                name: d.name.clone(),
                ty: d.ty.clone(),
                init: Expr::new(ExprKind::Unit, Some(d.ty.clone()), d.loc.clone()),
                loc: d.loc.clone(),
            },
        );
        env.const_by_name.insert(d.name.clone(), kr);
    }

    if !consts_typed.is_empty() {
        let mut local_consts: HashMap<KRef, DConst> = HashMap::with_capacity(consts_typed.len());
        for c in &consts_typed {
            local_consts.insert(KRef::qualified(&m.mod_path, &c.name), c.clone());
        }
        let mut imported_consts: HashMap<KRef, DConst> = HashMap::new();
        for art in imported {
            for c in &art.consts {
                imported_consts.insert(KRef::qualified(&art.mod_path, &c.name), c.clone());
            }
        }
        let mut folder = ConstFolder {
            mod_path: &m.mod_path,
            env: &env,
            local_consts,
            imported_consts,
            cache: HashMap::new(),
            visiting: HashSet::new(),
        };
        for c in &consts_typed {
            if !valid_const_type(&c.ty, &env, &HashSet::new()) {
                return Err(format!(
                    "bedrock [elaborate]: {}: define-const `{}` has unsupported type `{}` (must be scalar, array, or plain struct/union of constants)",
                    c.loc, c.name, c.ty
                ));
            }
            let folded =
                folder.resolve_const_init(&KRef::qualified(&m.mod_path, &c.name), &c.loc)?;
            sig_m.consts.push(DConst {
                name: c.name.clone(),
                ty: c.ty.clone(),
                init: folded,
                loc: c.loc.clone(),
            });
        }
        for d in &sig_m.consts {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            let init = if matches!(
                d.init.kind,
                ExprKind::Int(_) | ExprKind::Bool(_) | ExprKind::Float(_)
            ) {
                d.init.clone()
            } else {
                Expr::new(ExprKind::Unit, Some(d.ty.clone()), d.loc.clone())
            };
            env.consts.insert(
                kr.clone(),
                DConst {
                    name: d.name.clone(),
                    ty: d.ty.clone(),
                    init,
                    loc: d.loc.clone(),
                },
            );
            env.const_by_name.insert(d.name.clone(), kr);
        }
    }

    // Pass 1A-invariants: Elaborate `define-struct #:invariant` predicates now that
    // struct fields and folded `define-const` values are both in `env`.
    for s in &mut sig_m.structs {
        if let Some(ref raw_inv) = s.invariant {
            if matches!(s.layout, StructLayoutKind::Union | StructLayoutKind::Opaque) {
                return Err(format!(
                    "bedrock [elaborate]: {}: #:invariant is not allowed on #:layout {:?} struct `{}`",
                    s.loc, s.layout, s.name
                ));
            }
            let mut ictx = ElabCtx::new(&env);
            for tv in &s.forall {
                ictx.type_vars.insert(tv.clone());
            }
            for f in &s.fields {
                ictx.bind_var(f.name.clone(), Mode::Owned, f.ty.clone(), false, false);
            }
            let elab_inv = ictx.elab_ip(raw_inv, &s.loc)?;
            s.invariant = Some(elab_inv);
        }
    }
    for d in &sig_m.structs {
        if d.invariant.is_some() {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            env.structs.insert(kr, d.clone());
        }
    }

    // Pass 1A-globals: Validate define-static and define-thread-local types and fold constant initializers.
    if !m.globals.is_empty() {
        let mut local_consts: HashMap<KRef, DConst> = HashMap::with_capacity(sig_m.consts.len());
        for c in &sig_m.consts {
            local_consts.insert(KRef::qualified(&m.mod_path, &c.name), c.clone());
        }
        let mut imported_consts: HashMap<KRef, DConst> = HashMap::new();
        for art in imported {
            for c in &art.consts {
                imported_consts.insert(KRef::qualified(&art.mod_path, &c.name), c.clone());
            }
        }
        let mut folder = ConstFolder {
            mod_path: &m.mod_path,
            env: &env,
            local_consts,
            imported_consts,
            cache: HashMap::new(),
            visiting: HashSet::new(),
        };
        let lay_g = env.layout(8);
        for g in &m.globals {
            let mut gctx = ElabCtx::new(&env);
            let gty = gctx.elab_type(&g.ty, &g.loc)?;
            gctx.check_type_arg_storable(&gty, &g.loc, &format!("global `{}`", g.name))?;
            match g.scope {
                GlobalScope::Static => {
                    if !lay_g.is_sendable(&gty) {
                        return Err(format!(
                            "bedrock [elaborate]: {}: define-static `{}` type `{}` is not Send (thread-safe)",
                            g.loc, g.name, gty
                        ));
                    }
                    let mut vis = HashSet::new();
                    if !is_valid_static_type(&gty, &env, &mut vis) {
                        return Err(format!(
                            "bedrock [elaborate]: {}: define-static `{}` type `{}` must be AtomicU64, (AtomicPtr ...), or a #:static-zero atomic cell (such as (OnceBox (Mutex T)))",
                            g.loc, g.name, gty
                        ));
                    }
                    let folded_init = match &g.init {
                        None => Some(make_static_zero_expr(&gty, &env, &g.loc)?),
                        Some(ie) => {
                            if gty != Type::AtomicU64 {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: define-static `{}` of type `{}` is zero-initialized and does not take an explicit initializer",
                                    g.loc, g.name, gty
                                ));
                            }
                            let e_typed = gctx.elab_expr(ie, Some(&Type::U64))?;
                            let folded = folder.fold_const_expr(&e_typed, &g.loc)?;
                            if !matches!(folded.kind, ExprKind::Int(_)) {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: define-static `{}` initializer must be a compile-time u64 constant",
                                    g.loc, g.name
                                ));
                            }
                            Some(Expr::new(
                                ExprKind::Prim {
                                    op: "atomic-u64-new".to_string(),
                                    type_arg: None,
                                    order: None,
                                    args: vec![folded],
                                },
                                Some(Type::AtomicU64),
                                g.loc.clone(),
                            ))
                        }
                    };
                    sig_m.globals.push(DGlobal {
                        name: g.name.clone(),
                        scope: GlobalScope::Static,
                        ty: gty,
                        init: folded_init,
                        loc: g.loc.clone(),
                    });
                }
                GlobalScope::ThreadLocal => {
                    if lay_g.is_resource(&gty)
                        || lay_g.needs_drop(&gty)
                        || type_contains_atomic(&gty, &env, &mut HashSet::new())
                    {
                        return Err(format!(
                            "bedrock [elaborate]: {}: define-thread-local `{}` type `{}` must be copyable non-atomic POD (no resources, drop types, or atomics)",
                            g.loc, g.name, gty
                        ));
                    }
                    let folded_init = match &g.init {
                        None => {
                            let z = gctx.make_zero_expr(
                                &gty,
                                &g.loc,
                                &format!("define-thread-local `{}`", g.name),
                                &mut HashSet::new(),
                            )?;
                            Some(z)
                        }
                        Some(ie) => {
                            let e_typed = gctx.elab_expr(ie, Some(&gty))?;
                            let folded = folder.fold_const_expr(&e_typed, &g.loc)?;
                            Some(folded)
                        }
                    };
                    sig_m.globals.push(DGlobal {
                        name: g.name.clone(),
                        scope: GlobalScope::ThreadLocal,
                        ty: gty,
                        init: folded_init,
                        loc: g.loc.clone(),
                    });
                }
            }
        }
    }

    let env0_c = &env;

    // Pass 1A-sigs: Elaborate effects, fns, exports_c, imports_c, actors (seeing folded consts)
    for eff in &m.effects {
        if eff.kind == EffectKind::Resumable {
            return Err(format!(
                "bedrock [elaborate]: {}: user-defined #:resumable effect `{}` is not supported (only built-in `Suspend` and `SuspendWait` are resumable; use #:call or #:abort)",
                eff.loc, eff.name
            ));
        }
        if eff.kind == EffectKind::Abort {
            for p in &eff.params {
                if p.mode != Mode::Owned {
                    return Err(format!(
                        "bedrock [elaborate]: {}: abort effect `{}` parameter `{}` must be owned (cannot borrow Ref/Mut across abort unwind)",
                        eff.loc, eff.name, p.name
                    ));
                }
            }
        }
        let mut ctx = ElabCtx::new(&env0_c);
        let (_, params2) = ctx.elab_params(&eff.params, &[], &eff.loc)?;
        if eff.kind == EffectKind::Abort {
            for p in &params2 {
                ctx.check_type_arg_storable(
                    &p.ty,
                    &eff.loc,
                    &format!("abort effect `{}` parameter `{}`", eff.name, p.name),
                )?;
            }
        }
        let ret2 = if eff.kind == EffectKind::Abort {
            Type::Never
        } else {
            ctx.elab_type(&eff.ret_ty, &eff.loc)?
        };
        if eff.kind != EffectKind::Abort
            && env0_c.layout(8).type_contains_second_class(&ret2, true)
        {
            return Err(format!(
                "bedrock [elaborate]: {}: effect `{}` cannot return second-class type `{}`",
                eff.loc, eff.name, ret2
            ));
        }
        let eff_reqs: Vec<Ip> = eff
            .requires
            .iter()
            .map(|r| ctx.elab_ip(r, &eff.loc))
            .collect::<Result<_, _>>()?;
        sig_m.effects.push(DEffect {
            name: eff.name.clone(),
            kind: eff.kind,
            params: params2,
            ret_ty: ret2,
            requires: eff_reqs,
            loc: eff.loc.clone(),
        });
    }

    // Elaborate fn signatures (params, ret_ty, requires, ensures, effects)
    for f in &m.fns {
        let mut ctx = ElabCtx::new(&env0_c);
        for tv in &f.forall {
            ctx.type_vars.insert(tv.clone());
        }
        for r in &f.regions {
            ctx.regions.insert(r.clone());
        }
        let (ghosts2, elab_params) = ctx.elab_params(&f.params, &f.ghosts, &f.loc)?;
        let ret_ty = ctx.elab_type(&f.ret_ty, &f.loc)?;
        if env0_c.layout(8).type_contains_second_class(&ret_ty, true) {
            return Err(format!(
                "bedrock [elaborate]: {}: function `{}` cannot return second-class type `{}`",
                f.loc, f.name, ret_ty
            ));
        }
        let mut reqs: Vec<Ip> = f
            .requires
            .iter()
            .map(|r| ctx.elab_ip(r, &f.loc))
            .collect::<Result<_, _>>()?;
        if !f.attrs.target.is_empty() {
            reqs.push(cpu_has_ip(&cpu_feature_closure(&f.attrs.target)));
        }
        let mut ectx = ElabCtx::new(&env0_c);
        ectx.type_vars = ctx.type_vars.clone();
        ectx.regions = ctx.regions.clone();
        ectx.vars = ctx.vars.clone();
        if let Some(yield_p) = elab_params.last().filter(|p| p.name == "yield") {
            if let Type::Fn(ref out_ps, _, _) = yield_p.ty {
                for op in out_ps {
                    ectx.bind_var(op.name.clone(), op.mode, op.ty.clone(), false, false);
                }
            }
        } else if ret_ty.is_int() || matches!(ret_ty, Type::Struct(_, _)) {
            ectx.bind_var("result".into(), Mode::Owned, ret_ty.clone(), false, false);
        }
        let enss: Vec<Ip> = f
            .ensures
            .iter()
            .map(|e| ectx.elab_ip(e, &f.loc))
            .collect::<Result<_, _>>()?;
        let mut effs2 = Vec::with_capacity(f.effects.len());
        for e in &f.effects {
            let Some((cref, _)) = env0_c.lookup_effect(e) else {
                return Err(format!(
                    "bedrock [elaborate]: {}: unknown effect `{}` in #:effects of `{}`",
                    f.loc, e.name, f.name
                ));
            };
            effs2.push(cref);
        }
        sig_m.fns.push(DFn {
            name: f.name.clone(),
            forall: f.forall.clone(),
            regions: f.regions.clone(),
            ghosts: ghosts2,
            params: elab_params,
            ret_ty,
            requires: reqs,
            ensures: enss,
            effects: effs2,
            body: f.body.clone(),
            loc: f.loc.clone(),
            attrs: f.attrs.clone(),
        });
    }

    for ex in &m.exports_c {
        let mut ctx = ElabCtx::new(&env0_c);
        let (_, elab_params) = ctx.elab_params(&ex.params, &[], &ex.loc)?;
        let ret_ty = ctx.elab_type(&ex.ret_ty, &ex.loc)?;
        let lay = env0_c.layout(8);
        if lay.type_contains_second_class(&ret_ty, true) {
            return Err(format!(
                "bedrock [elaborate]: {}: export-c `{}` cannot return second-class type `{}`",
                ex.loc, ex.name, ret_ty
            ));
        }
        for p in &elab_params {
            if lay.type_contains_simd(&p.ty) {
                return Err(format!(
                    "bedrock [elaborate]: {}: export-c `{}` parameter `{}` cannot contain SIMD type `{}` across C ABI",
                    ex.loc, ex.name, p.name, p.ty
                ));
            }
        }
        if lay.type_contains_simd(&ret_ty) {
            return Err(format!(
                "bedrock [elaborate]: {}: export-c `{}` return type cannot contain SIMD type `{}` across C ABI",
                ex.loc, ex.name, ret_ty
            ));
        }
        sig_m.exports_c.push(DExportC {
            name: ex.name.clone(),
            params: elab_params,
            ret_ty,
            body: ex.body.clone(),
            loc: ex.loc.clone(),
            attrs: ex.attrs.clone(),
        });
    }

    for im in &m.imports_c {
        let mut ctx = ElabCtx::new(&env0_c);
        let (_, elab_params) = ctx.elab_params(&im.params, &[], &im.loc)?;
        let ret_ty = ctx.elab_type(&im.ret_ty, &im.loc)?;
        let lay = env0_c.layout(8);
        if lay.type_contains_second_class(&ret_ty, true) {
            return Err(format!(
                "bedrock [elaborate]: {}: import-c `{}` cannot return second-class type `{}`",
                im.loc, im.name, ret_ty
            ));
        }
        for p in &elab_params {
            if lay.type_contains_simd(&p.ty) {
                return Err(format!(
                    "bedrock [elaborate]: {}: import-c `{}` parameter `{}` cannot contain SIMD type `{}` across C ABI",
                    im.loc, im.name, p.name, p.ty
                ));
            }
        }
        if lay.type_contains_simd(&ret_ty) {
            return Err(format!(
                "bedrock [elaborate]: {}: import-c `{}` return type cannot contain SIMD type `{}` across C ABI",
                im.loc, im.name, ret_ty
            ));
        }
        let mut effs2 = Vec::with_capacity(im.effects.len());
        for e in &im.effects {
            let Some((cref, _)) = env0_c.lookup_effect(e) else {
                return Err(format!(
                    "bedrock [elaborate]: {}: unknown effect `{}` in #:effects of import-c `{}`",
                    im.loc, e.name, im.name
                ));
            };
            effs2.push(cref);
        }
        sig_m.imports_c.push(DImportC {
            name: im.name.clone(),
            c_name: im.c_name.clone(),
            params: elab_params,
            ret_ty,
            effects: effs2,
            loc: im.loc.clone(),
            attrs: im.attrs.clone(),
        });
    }

    for a in &m.actors {
        let mut ctx = ElabCtx::new(&env0_c);
        let mut fields2 = Vec::with_capacity(a.fields.len());
        for f in &a.fields {
            let fty = ctx.elab_type(&f.ty, &a.loc)?;
            ctx.check_type_arg_storable(
                &fty,
                &a.loc,
                &format!("actor `{}` field `{}`", a.name, f.name),
            )?;
            fields2.push(KField {
                name: f.name.clone(),
                ty: fty,
                align: f.align,
                inline: false,
            });
        }
        let mut h2 = Vec::with_capacity(a.handlers.len());
        for h in &a.handlers {
            let mut hctx = ElabCtx::new(&env0_c);
            let (_, hparams) = hctx.elab_params(&h.params, &[], &h.loc)?;
            let hret = hctx.elab_type(&h.ret_ty, &h.loc)?;
            if env0_c.layout(8).type_contains_second_class(&hret, true) {
                return Err(format!(
                    "bedrock [elaborate]: {}: actor `{}` handler `{}` cannot return second-class type `{}`",
                    h.loc, a.name, h.msg_name, hret
                ));
            }
            let mut heffs2 = Vec::with_capacity(h.effects.len());
            for e in &h.effects {
                let Some((cref, _)) = env0_c.lookup_effect(e) else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: unknown effect `{}` in actor handler `{}`",
                        h.loc, e.name, h.msg_name
                    ));
                };
                heffs2.push(cref);
            }
            h2.push(DActorOn {
                msg_name: h.msg_name.clone(),
                params: hparams,
                ret_ty: hret,
                effects: heffs2,
                body: h.body.clone(),
                loc: h.loc.clone(),
            });
        }
        sig_m.actors.push(DActor {
            name: a.name.clone(),
            fields: fields2,
            handlers: h2,
            loc: a.loc.clone(),
        });
    }

    // Pass 1A-dispatch-tables: Validate dispatch table entries against elaborated fn signatures
    if !m.dispatch_tables.is_empty() {
        env.update_local_decls(&sig_m);
        let env_dt = &env;
        for dt in &m.dispatch_tables {
            if dt.entries.is_empty() {
                return Err(format!(
                    "bedrock [elaborate]: {}: dispatch table `{}` must have at least one entry",
                    dt.loc, dt.name
                ));
            }
            let mut resolved_entries: Vec<KRef> = Vec::with_capacity(dt.entries.len());
            let mut sig0: Option<DFn> = None;
            for (idx, eref) in dt.entries.iter().enumerate() {
                let Some((cr, decl)) = env_dt.lookup_fn(eref) else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: dispatch table `{}` entry #{} refers to unknown function `{}`",
                        dt.loc, dt.name, idx, eref.name
                    ));
                };
                let FnCalleeDecl::Fn(f) = decl else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: dispatch table `{}` entry #{} (`{}`) must be a `define-fn` (not `export-c` or `import-c`)",
                        dt.loc, dt.name, idx, cr.name
                    ));
                };
                if f.view_sig().is_some() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: dispatch table `{}` entry #{} (`{}`) cannot be a `define-view`",
                        dt.loc, dt.name, idx, cr.name
                    ));
                }
                if !f.forall.is_empty() || !f.regions.is_empty() || !f.ghosts.is_empty() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: dispatch table `{}` entry #{} (`{}`) must be monomorphic (no #:forall, #:region, or #:ghost)",
                        dt.loc, dt.name, idx, cr.name
                    ));
                }
                for e in &f.effects {
                    if let Some((_, ed)) = env_dt.lookup_effect(e) {
                        if ed.kind != EffectKind::Call {
                            return Err(format!(
                                "bedrock [elaborate]: {}: dispatch table `{}` entry #{} (`{}`) cannot use non-#:call effect `{}`",
                                dt.loc, dt.name, idx, cr.name, ed.name
                            ));
                        }
                    }
                }
                if dt.cc_explicit && f.attrs.cc != dt.cc {
                    return Err(format!(
                        "bedrock [elaborate]: {}: dispatch table `{}` requires calling convention `{:?}`, but entry #{} (`{}`) has `{:?}`",
                        dt.loc, dt.name, dt.cc, idx, cr.name, f.attrs.cc
                    ));
                }
                if let Some(ref f0) = sig0 {
                    if f.attrs.cc != f0.attrs.cc {
                        return Err(format!(
                            "bedrock [elaborate]: {}: dispatch table `{}` entry #{} (`{}`) has calling convention `{:?}`, expected `{:?}` (from entry #0 `{}`)",
                            dt.loc, dt.name, idx, cr.name, f.attrs.cc, f0.attrs.cc, f0.name
                        ));
                    }
                    if f.attrs.target != f0.attrs.target {
                        return Err(format!(
                            "bedrock [elaborate]: {}: dispatch table `{}` entry #{} (`{}`) #:target mismatch with entry #0 `{}`",
                            dt.loc, dt.name, idx, cr.name, f0.name
                        ));
                    }
                    if f.params.len() != f0.params.len() {
                        return Err(format!(
                            "bedrock [elaborate]: {}: dispatch table `{}` entry #{} (`{}`) has {} param(s), expected {} (from entry #0 `{}`)",
                            dt.loc, dt.name, idx, cr.name, f.params.len(), f0.params.len(), f0.name
                        ));
                    }
                    let mut rename_ix: HashMap<String, Ix> = HashMap::new();
                    for (p, p0) in f.params.iter().zip(f0.params.iter()) {
                        if let Type::Int(w, s) = p0.ty {
                            if p.name != p0.name {
                                rename_ix.insert(p.name.clone(), Ix::Var(p0.name.clone(), w, s));
                            }
                        }
                    }
                    for (pi, (p, p0)) in f.params.iter().zip(f0.params.iter()).enumerate() {
                        let p_ty_ren = p.ty.subst_ix(&rename_ix);
                        if p.mode != p0.mode || !type_equal(&p_ty_ren, &p0.ty) {
                            return Err(format!(
                                "bedrock [elaborate]: {}: dispatch table `{}` entry #{} (`{}`) param #{} has `{:?} {}`, expected `{:?} {}`",
                                dt.loc, dt.name, idx, cr.name, pi, p.mode, p.ty, p0.mode, p0.ty
                            ));
                        }
                        if let (Type::Slice(_, la), Type::Slice(_, lb)) = (&p_ty_ren, &p0.ty) {
                            if la != lb {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: dispatch table `{}` entry #{} (`{}`) slice param #{} length `{:?}` does not match entry #0 length `{:?}`",
                                    dt.loc, dt.name, idx, cr.name, pi, la, lb
                                ));
                            }
                        }
                    }
                    let ret_ren = f.ret_ty.subst_ix(&rename_ix);
                    if !type_equal(&ret_ren, &f0.ret_ty) {
                        return Err(format!(
                            "bedrock [elaborate]: {}: dispatch table `{}` entry #{} (`{}`) returns `{}`, expected `{}`",
                            dt.loc, dt.name, idx, cr.name, f.ret_ty, f0.ret_ty
                        ));
                    }
                    if f.effects != f0.effects {
                        return Err(format!(
                            "bedrock [elaborate]: {}: dispatch table `{}` entry #{} (`{}`) effects do not match entry #0 `{}`",
                            dt.loc, dt.name, idx, cr.name, f0.name
                        ));
                    }
                    let req_ren: Vec<Ip> = f.requires.iter().map(|r| r.subst_ix(&rename_ix)).collect();
                    let ens_ren: Vec<Ip> = f.ensures.iter().map(|r| r.subst_ix(&rename_ix)).collect();
                    if req_ren != f0.requires || ens_ren != f0.ensures {
                        return Err(format!(
                            "bedrock [elaborate]: {}: dispatch table `{}` entry #{} (`{}`) #:requires/#:ensures must match entry #0 `{}`",
                            dt.loc, dt.name, idx, cr.name, f0.name
                        ));
                    }
                } else {
                    sig0 = Some(f.clone());
                }
                resolved_entries.push(cr);
            }
            let f0 = sig0.unwrap();
            sig_m.dispatch_tables.push(DDispatchTable {
                name: dt.name.clone(),
                cc: f0.attrs.cc,
                cc_explicit: dt.cc_explicit,
                entries: resolved_entries,
                params: f0.params.clone(),
                ret_ty: f0.ret_ty.clone(),
                requires: f0.requires.clone(),
                ensures: f0.ensures.clone(),
                effects: f0.effects.clone(),
                target: f0.attrs.target.clone(),
                loc: dt.loc.clone(),
            });
        }
    }

    // Pass 1B: Refresh local elaborated signatures & folded consts in-place, then elaborate bodies
    env.update_local_decls(&sig_m);
    let env1 = &env;
    let mut out = ParsedModule {
        mod_path: sig_m.mod_path.clone(),
        pkg_name: sig_m.pkg_name.clone(),
        opaque_types: sig_m.opaque_types.clone(),
        public_effects: sig_m.public_effects.clone(),
        raw_provides: sig_m.raw_provides.clone(),
        source_text: String::new(),
        was_expanded: sig_m.was_expanded,
        direct_imports: sig_m.direct_imports.clone(),
        provides: sig_m.provides.clone(),
        provide_all: sig_m.provide_all,
        has_unsafe_import: sig_m.has_unsafe_import,
        reexports: sig_m.reexports.clone(),
        structs: sig_m.structs.clone(),
        unions: sig_m.unions.clone(),
        effects: sig_m.effects.clone(),
        consts: sig_m.consts.clone(),
        globals: sig_m.globals.clone(),
        dispatch_tables: sig_m.dispatch_tables.clone(),
        fns: Vec::with_capacity(sig_m.fns.len()),
        exports_c: Vec::with_capacity(sig_m.exports_c.len()),
        imports_c: sig_m.imports_c.clone(),
        actors: Vec::with_capacity(sig_m.actors.len()),
        tests: Vec::with_capacity(sig_m.tests.len()),
    };

    for f in &sig_m.fns {
        let mut ctx = ElabCtx::new(&env1);
        for tv in &f.forall {
            ctx.type_vars.insert(tv.clone());
        }
        for r in &f.regions {
            ctx.regions.insert(r.clone());
        }
        for g in &f.ghosts {
            ctx.bind_var(g.name.clone(), Mode::Owned, g.ty.clone(), false, true);
        }
        for p in &f.params {
            ctx.bind_var(p.name.clone(), p.mode, p.ty.clone(), false, false);
        }
        ctx.current_fn = Some(f.clone());
        ctx.fn_ret_ty = Some(FnRetTarget::Typed(f.ret_ty.clone()));
        let body2 = ctx.elab_expr(&f.body, Some(&f.ret_ty))?;
        let allow_tail = f.view_sig().is_none() && f.regions.is_empty() && f.ghosts.is_empty();
        check_tail_positions(&body2, allow_tail, !allow_tail, &f.name)?;
        out.fns.push(DFn {
            name: f.name.clone(),
            forall: f.forall.clone(),
            regions: f.regions.clone(),
            ghosts: f.ghosts.clone(),
            params: f.params.clone(),
            ret_ty: f.ret_ty.clone(),
            requires: f.requires.clone(),
            ensures: f.ensures.clone(),
            effects: f.effects.clone(),
            body: body2,
            loc: f.loc.clone(),
            attrs: f.attrs.clone(),
        });
    }

    for ex in &sig_m.exports_c {
        let mut ctx = ElabCtx::new(&env1);
        for p in &ex.params {
            ctx.bind_var(p.name.clone(), p.mode, p.ty.clone(), false, false);
        }
        ctx.fn_ret_ty = Some(FnRetTarget::Typed(ex.ret_ty.clone()));
        let body2 = ctx.elab_expr(&ex.body, Some(&ex.ret_ty))?;
        check_tail_positions(&body2, false, true, &ex.name)?;
        out.exports_c.push(DExportC {
            name: ex.name.clone(),
            params: ex.params.clone(),
            ret_ty: ex.ret_ty.clone(),
            body: body2,
            loc: ex.loc.clone(),
            attrs: ex.attrs.clone(),
        });
    }

    for a in &sig_m.actors {
        let mut ehandlers = Vec::with_capacity(a.handlers.len());
        let actor_ref = KRef::qualified(&m.mod_path, &a.name);
        let self_ty = Type::Actor(actor_ref.clone());
        for h in &a.handlers {
            let mut ctx = ElabCtx::new(&env1);
            ctx.current_actor = Some(actor_ref.clone());
            ctx.bind_var("self".into(), Mode::Mut, self_ty.clone(), false, false);
            for f in &a.fields {
                ctx.bind_var(f.name.clone(), Mode::Mut, f.ty.clone(), false, false);
            }
            for p in &h.params {
                ctx.bind_var(p.name.clone(), p.mode, p.ty.clone(), false, false);
            }
            ctx.fn_ret_ty = Some(FnRetTarget::Typed(h.ret_ty.clone()));
            let body2 = ctx.elab_expr(&h.body, Some(&h.ret_ty))?;
            check_tail_positions(&body2, false, true, &h.msg_name)?;
            ehandlers.push(DActorOn {
                msg_name: h.msg_name.clone(),
                params: h.params.clone(),
                ret_ty: h.ret_ty.clone(),
                effects: h.effects.clone(),
                body: body2,
                loc: h.loc.clone(),
            });
        }
        out.actors.push(DActor {
            name: a.name.clone(),
            fields: a.fields.clone(),
            handlers: ehandlers,
            loc: a.loc.clone(),
        });
    }

    for t in &sig_m.tests {
        let mut ctx = ElabCtx::new(&env1);
        ctx.fn_ret_ty = Some(FnRetTarget::Test);
        let body2 = ctx.elab_expr(&t.body, None)?;
        check_tail_positions(&body2, false, true, &t.name)?;
        let bty = body2.ty_ref();
        if !matches!(bty, Type::Bool | Type::Unit | Type::Never) {
            return Err(format!(
                "bedrock [elaborate]: {}: define-test `{}` must return `bool` or `Unit`, got `{}`",
                t.loc, t.name, bty
            ));
        }
        out.tests.push(DTest {
            name: t.name.clone(),
            body: body2,
            loc: t.loc.clone(),
        });
    }

    Ok((out, env))
}

fn check_tail_positions(
    e: &Expr,
    in_tail: bool,
    in_barrier: bool,
    fn_name: &str,
) -> Result<(), String> {
    match &e.kind {
        ExprKind::TailCall { callee, args, .. } => {
            if !in_tail || in_barrier {
                return Err(format!(
                    "bedrock [elaborate]: {}: `tail-call` to `{}` must appear in strict tail position of `{}` (not inside an expression, defer, handle, arena, epoch, or closure)",
                    e.loc, callee.name, fn_name
                ));
            }
            for a in args {
                check_tail_positions(a, false, in_barrier, fn_name)?;
            }
            Ok(())
        }
        ExprKind::Dispatch {
            table,
            index,
            args,
            tail,
        } => {
            if *tail && (!in_tail || in_barrier) {
                return Err(format!(
                    "bedrock [elaborate]: {}: `tail-dispatch` on `{}` must appear in strict tail position of `{}` (not inside an expression, defer, handle, arena, epoch, or closure)",
                    e.loc, table.name, fn_name
                ));
            }
            check_tail_positions(index, false, in_barrier, fn_name)?;
            for a in args {
                check_tail_positions(a, false, in_barrier, fn_name)?;
            }
            Ok(())
        }
        ExprKind::If {
            cond,
            then_br,
            else_br,
        } => {
            check_tail_positions(cond, false, in_barrier, fn_name)?;
            check_tail_positions(then_br, in_tail, in_barrier, fn_name)?;
            check_tail_positions(else_br, in_tail, in_barrier, fn_name)
        }
        ExprKind::Switch {
            target,
            arms,
            default,
        } => {
            check_tail_positions(target, false, in_barrier, fn_name)?;
            for arm in arms {
                check_tail_positions(&arm.body, in_tail, in_barrier, fn_name)?;
            }
            check_tail_positions(default, in_tail, in_barrier, fn_name)
        }
        ExprKind::Match { target, arms, .. } => {
            check_tail_positions(target, false, in_barrier, fn_name)?;
            for arm in arms {
                check_tail_positions(&arm.body, in_tail, in_barrier, fn_name)?;
            }
            Ok(())
        }
        ExprKind::Begin(es) => {
            for (i, sub) in es.iter().enumerate() {
                let last = i + 1 == es.len();
                check_tail_positions(sub, in_tail && last, in_barrier, fn_name)?;
            }
            Ok(())
        }
        ExprKind::Let { bindings, body, .. } => {
            for b in bindings {
                check_tail_positions(&b.init, false, in_barrier, fn_name)?;
            }
            check_tail_positions(body, in_tail, in_barrier, fn_name)
        }
        ExprKind::LetView { view, body, .. } => {
            match view {
                ViewExpr::Field(t, _)
                | ViewExpr::ArraySlice(t)
                | ViewExpr::BoxDeref(t)
                | ViewExpr::SharedDeref(t)
                | ViewExpr::InDeref(t)
                | ViewExpr::MaybeUninitDeref(t)
                | ViewExpr::Alias(t) => check_tail_positions(t, false, in_barrier, fn_name)?,
                ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => {}
                ViewExpr::SliceAt(a, b) | ViewExpr::SplitAt(a, b) => {
                    check_tail_positions(a, false, in_barrier, fn_name)?;
                    check_tail_positions(b, false, in_barrier, fn_name)?;
                }
                ViewExpr::SubSlice(a, b, c) => {
                    check_tail_positions(a, false, in_barrier, fn_name)?;
                    check_tail_positions(b, false, in_barrier, fn_name)?;
                    check_tail_positions(c, false, in_barrier, fn_name)?;
                }
            }
            check_tail_positions(body, in_tail, in_barrier, fn_name)
        }
        ExprKind::Unsafe(inner) => check_tail_positions(inner, in_tail, in_barrier, fn_name),
        ExprKind::Return(val) => check_tail_positions(val, !in_barrier, in_barrier, fn_name),
        // Non-tail barriers: cleanups/handlers/frames must execute after the body returns.
        ExprKind::Defer { cleanup, body } => {
            check_tail_positions(cleanup, false, true, fn_name)?;
            check_tail_positions(body, false, true, fn_name)
        }
        ExprKind::Handle { body, clauses } => {
            check_tail_positions(body, false, true, fn_name)?;
            for c in clauses {
                check_tail_positions(&c.body, false, true, fn_name)?;
            }
            Ok(())
        }
        ExprKind::WithArena { body, .. } | ExprKind::WithEpoch(body) => {
            check_tail_positions(body, false, true, fn_name)
        }
        ExprKind::Lambda { body, .. } => check_tail_positions(body, false, true, fn_name),
        ExprKind::LetViewCall { args, body, .. } => {
            for a in args {
                check_tail_positions(a, false, in_barrier, fn_name)?;
            }
            check_tail_positions(body, false, true, fn_name)
        }
        ExprKind::ViewJoin {
            view_body,
            cont_body,
            ..
        } => {
            check_tail_positions(view_body, false, true, fn_name)?;
            check_tail_positions(cont_body, false, true, fn_name)
        }
        ExprKind::ViewYield { args, .. }
        | ExprKind::Call { args, .. }
        | ExprKind::Prim { args, .. }
        | ExprKind::Perform { args, .. }
        | ExprKind::Recur { args, .. }
        | ExprKind::ActorSend { args, .. }
        | ExprKind::ActorAsk { args, .. } => {
            if let ExprKind::ActorSend { actor, .. } | ExprKind::ActorAsk { actor, .. } = &e.kind {
                check_tail_positions(actor, false, in_barrier, fn_name)?;
            }
            for a in args {
                check_tail_positions(a, false, in_barrier, fn_name)?;
            }
            Ok(())
        }
        ExprKind::StructMake { field_exprs, .. }
        | ExprKind::UnionMake { field_exprs, .. }
        | ExprKind::ArrayMake(field_exprs)
        | ExprKind::ActorSpawn {
            inits: field_exprs, ..
        } => {
            for a in field_exprs {
                check_tail_positions(a, false, in_barrier, fn_name)?;
            }
            Ok(())
        }
        ExprKind::Field { target, .. }
        | ExprKind::ArrayRepeat { val: target, .. }
        | ExprKind::Break { expr: target, .. } => {
            check_tail_positions(target, false, in_barrier, fn_name)
        }
        ExprKind::SetField { target, val, .. } => {
            check_tail_positions(target, false, in_barrier, fn_name)?;
            check_tail_positions(val, false, in_barrier, fn_name)
        }
        ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
            check_tail_positions(target, false, in_barrier, fn_name)?;
            check_tail_positions(index, false, in_barrier, fn_name)
        }
        ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
            check_tail_positions(target, false, in_barrier, fn_name)?;
            check_tail_positions(index, false, in_barrier, fn_name)?;
            check_tail_positions(val, false, in_barrier, fn_name)
        }
        ExprKind::ForIndex { bound, body, .. } => {
            check_tail_positions(bound, false, in_barrier, fn_name)?;
            check_tail_positions(body, false, in_barrier, fn_name)
        }
        ExprKind::Loop { bindings, body, .. } => {
            for b in bindings {
                check_tail_positions(&b.init, false, in_barrier, fn_name)?;
            }
            check_tail_positions(body, false, in_barrier, fn_name)
        }
        ExprKind::Var { .. }
        | ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Unit
        | ExprKind::Assert(_)
        | ExprKind::SizeOf(_)
        | ExprKind::StructMakeNamed { .. }
        | ExprKind::StaticRef { .. }
        | ExprKind::TlsGet { .. }
        | ExprKind::CfnRef { .. } => Ok(()),
        ExprKind::TlsSet { val, .. } => check_tail_positions(val, false, in_barrier, fn_name),
    }
}

fn is_valid_cfn_param_ty(ty: &Type, allow_var: bool) -> bool {
    match ty {
        Type::Int(_, _) | Type::Bool | Type::F64 | Type::Ptr(_) | Type::CFn(_, _) => true,
        Type::Var(_) => allow_var,
        _ => false,
    }
}

fn is_valid_cfn_ret_ty(ty: &Type, allow_var: bool) -> bool {
    matches!(ty, Type::Unit) || is_valid_cfn_param_ty(ty, allow_var)
}

fn is_valid_static_zero_field_ty(
    ty: &Type,
    env: &CheckEnv,
    vis: &mut HashSet<KRef>,
) -> bool {
    match ty {
        Type::AtomicU64 | Type::AtomicPtr(_) => true,
        Type::Array(elem, _) => is_valid_static_zero_field_ty(elem, env, vis),
        Type::Struct(r, targs) => {
            let Some((cr, sd)) = env.lookup_struct(r) else {
                return false;
            };
            if sd.layout != StructLayoutKind::C || !sd.static_zero {
                return false;
            }
            if !vis.insert(cr.clone()) {
                return true;
            }
            let tenv: HashMap<String, Type> = sd
                .forall
                .iter()
                .cloned()
                .zip(targs.iter().cloned())
                .collect();
            let ok = sd
                .fields
                .iter()
                .all(|f| is_valid_static_zero_field_ty(&f.ty.subst_types(&tenv), env, vis));
            vis.remove(&cr);
            ok
        }
        _ => false,
    }
}

fn is_valid_static_type(ty: &Type, env: &CheckEnv, vis: &mut HashSet<KRef>) -> bool {
    match ty {
        Type::AtomicU64 | Type::AtomicPtr(_) => true,
        Type::Array(elem, _) => is_valid_static_type(elem, env, vis),
        Type::Struct(r, targs) => {
            let Some((cr, sd)) = env.lookup_struct(r) else {
                return false;
            };
            if sd.layout != StructLayoutKind::C {
                return false;
            }
            if sd.drop_fn.is_some() && !sd.static_zero {
                return false;
            }
            if !vis.insert(cr.clone()) {
                return true;
            }
            let tenv: HashMap<String, Type> = sd
                .forall
                .iter()
                .cloned()
                .zip(targs.iter().cloned())
                .collect();
            let ok = sd
                .fields
                .iter()
                .all(|f| is_valid_static_type(&f.ty.subst_types(&tenv), env, vis));
            vis.remove(&cr);
            ok
        }
        _ => false,
    }
}

fn make_static_zero_expr(ty: &Type, env: &CheckEnv, loc: &Loc) -> Result<Expr, String> {
    match ty {
        Type::AtomicU64 => Ok(Expr::new(
            ExprKind::Prim {
                op: "atomic-u64-new".to_string(),
                type_arg: None,
                order: None,
                args: vec![Expr::new(ExprKind::Int(0), Some(Type::U64), loc.clone())],
            },
            Some(Type::AtomicU64),
            loc.clone(),
        )),
        Type::AtomicPtr(elem) => Ok(Expr::new(
            ExprKind::Prim {
                op: "atomic-ptr-new".to_string(),
                type_arg: None,
                order: None,
                args: vec![Expr::new(
                    ExprKind::Prim {
                        op: "null-ptr".to_string(),
                        type_arg: Some((**elem).clone()),
                        order: None,
                        args: Vec::new(),
                    },
                    Some(Type::Ptr(elem.clone())),
                    loc.clone(),
                )],
            },
            Some(ty.clone()),
            loc.clone(),
        )),
        Type::Array(elem, count) => {
            let zv = make_static_zero_expr(elem, env, loc)?;
            Ok(Expr::new(
                ExprKind::ArrayRepeat {
                    val: Box::new(zv),
                    count: *count,
                },
                Some(ty.clone()),
                loc.clone(),
            ))
        }
        Type::Struct(r, targs) => {
            let (cr, sd) = env.lookup_struct(r).ok_or_else(|| {
                format!(
                    "bedrock [elaborate]: {}: unknown struct `{}` in static initializer",
                    loc, r.name
                )
            })?;
            let tenv: HashMap<String, Type> = sd
                .forall
                .iter()
                .cloned()
                .zip(targs.iter().cloned())
                .collect();
            let mut fs = Vec::with_capacity(sd.fields.len());
            for f in &sd.fields {
                let fty = f.ty.subst_types(&tenv);
                fs.push(make_static_zero_expr(&fty, env, loc)?);
            }
            Ok(Expr::new(
                ExprKind::StructMake {
                    struct_ref: cr,
                    type_args: targs.clone(),
                    field_exprs: fs,
                    union_field: None,
                },
                Some(ty.clone()),
                loc.clone(),
            ))
        }
        _ => Err(format!(
            "bedrock [elaborate]: {}: unsupported zero-init static type `{}`",
            loc, ty
        )),
    }
}

fn type_contains_atomic(ty: &Type, env: &CheckEnv, vis: &mut HashSet<KRef>) -> bool {
    match ty {
        Type::AtomicU64 | Type::AtomicPtr(_) => true,
        Type::Array(e, _) | Type::MaybeUninit(e) => type_contains_atomic(e, env, vis),
        Type::Struct(r, targs) => {
            let Some((cr, sd)) = env.lookup_struct(r) else {
                return false;
            };
            if !vis.insert(cr.clone()) {
                return false;
            }
            let tenv: HashMap<String, Type> = sd
                .forall
                .iter()
                .cloned()
                .zip(targs.iter().cloned())
                .collect();
            let has = sd
                .fields
                .iter()
                .any(|f| type_contains_atomic(&f.ty.subst_types(&tenv), env, vis));
            vis.remove(&cr);
            has
        }
        Type::Union(r, targs) => {
            let Some((cr, ud)) = env.lookup_union(r) else {
                return false;
            };
            if !vis.insert(cr.clone()) {
                return false;
            }
            let tenv: HashMap<String, Type> = ud
                .forall
                .iter()
                .cloned()
                .zip(targs.iter().cloned())
                .collect();
            let has = ud.variants.iter().any(|v| {
                v.fields
                    .iter()
                    .any(|f| type_contains_atomic(&f.ty.subst_types(&tenv), env, vis))
            });
            vis.remove(&cr);
            has
        }
        _ => false,
    }
}
