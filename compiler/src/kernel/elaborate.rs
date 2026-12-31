//! Pass 1: Bidirectional Type Elaboration, Generic/Ghost Inference, Eta-Expansion,
//! `sizeof` Folding, and `unsafe` Gating for `#lang bedrock`.

use std::collections::{HashMap, HashSet};

use crate::kernel::ast::*;
use crate::kernel::decls::{
    actor_signature, const_signature, export_c_signature, fn_signature, global_signature, Access,
    DeclStore, DeclTable, NameTable, Stored,
};
use crate::kernel::layout::{LayoutCache, LayoutEnv};
use crate::kernel::parse::ParsedModule;
use crate::sexpr::Loc;

/// Everything visible to the module being checked: its own declarations, over those of the
/// checked modules it imports.
pub struct CheckEnv<'a> {
    pub mod_path: String,
    pub pkg_name: Option<String>,
    store: &'a DeclStore,
    access: Vec<Access>,
    /// For the 8-byte pointers the checker assumes. Cleared when the module's types change.
    layout_cache: LayoutCache,
    // The module's own declarations
    structs: HashMap<KRef, DStruct>,
    unions: HashMap<KRef, DUnion>,
    effects: HashMap<KRef, DEffect>,
    consts: HashMap<KRef, DConst>,
    globals: HashMap<KRef, DGlobal>,
    dispatch_tables: HashMap<KRef, DDispatchTable>,
    fns: HashMap<KRef, DFn>,
    exports_c: HashMap<KRef, DExportC>,
    imports_c: HashMap<KRef, DImportC>,
    actors: HashMap<KRef, DActor>,
    struct_by_name: HashMap<String, KRef>,
    union_by_name: HashMap<String, KRef>,
    effect_by_name: HashMap<String, KRef>,
    const_by_name: HashMap<String, KRef>,
    global_by_name: HashMap<String, KRef>,
    dispatch_table_by_name: HashMap<String, KRef>,
    fn_by_name: HashMap<String, KRef>,
    actor_by_name: HashMap<String, KRef>,
}

impl<'a> CheckEnv<'a> {
    pub fn build(m: &ParsedModule, store: &'a DeclStore) -> Self {
        let mut env = Self {
            mod_path: m.mod_path.clone(),
            pkg_name: m.pkg_name.clone(),
            store,
            access: store.access_from(&m.direct_imports),
            layout_cache: LayoutCache::default(),
            structs: HashMap::new(),
            unions: HashMap::new(),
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
                is_taint: false,
                params: Vec::new(),
                ret_ty: Type::Unit,
                requires: Vec::new(),
                loc: Loc::unknown(),
            },
        );
        env.effects.insert(
            KRef::local("SuspendWait"),
            DEffect {
                name: "SuspendWait".into(),
                kind: EffectKind::Resumable,
                is_taint: false,
                params: vec![KParam {
                    name: "token".into(),
                    mode: Mode::Owned,
                    ty: Type::U64,
                    scoped_to: None,
                }],
                ret_ty: Type::I64,
                requires: Vec::new(),
                loc: Loc::unknown(),
            },
        );
        env.update_local_decls(m);
        env
    }

    /// Add or refresh the module's own structs and unions.
    fn update_local_types(&mut self, m: &ParsedModule) {
        self.layout_cache = LayoutCache::default();
        for d in &m.structs {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            self.structs.insert(kr, d.clone());
            self.struct_by_name.insert(d.name.clone(), kr);
        }
        for d in &m.unions {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            self.unions.insert(kr, d.clone());
            self.union_by_name.insert(d.name.clone(), kr);
        }
    }

    /// Add or refresh the module's own declarations.
    fn update_local_decls(&mut self, m: &ParsedModule) {
        self.update_local_types(m);
        for d in &m.effects {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            self.effects.insert(kr.clone(), d.clone());
            self.effect_by_name.insert(d.name.clone(), kr);
        }
        for d in &m.consts {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            self.consts.insert(kr.clone(), const_signature(d));
            self.const_by_name.insert(d.name.clone(), kr);
        }
        for d in &m.globals {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            self.globals.insert(kr.clone(), global_signature(d));
            self.global_by_name.insert(d.name.clone(), kr);
        }
        for d in &m.dispatch_tables {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            self.dispatch_tables.insert(kr.clone(), d.clone());
            self.dispatch_table_by_name.insert(d.name.clone(), kr);
        }
        for d in &m.fns {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            self.fns.insert(kr.clone(), fn_signature(d));
            self.fn_by_name.insert(d.name.clone(), kr);
        }
        for d in &m.exports_c {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            self.exports_c.insert(kr.clone(), export_c_signature(d));
            self.fn_by_name.insert(d.name.clone(), kr);
        }
        for d in &m.imports_c {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            self.imports_c.insert(kr.clone(), d.clone());
            self.fn_by_name.insert(d.name.clone(), kr);
        }
        for d in &m.actors {
            let kr = KRef::qualified(&m.mod_path, &d.name);
            self.actors.insert(kr.clone(), actor_signature(d));
            self.actor_by_name.insert(d.name.clone(), kr);
        }
    }

    pub fn visible_may_impure_c_fns(&self) -> HashMap<KRef, String> {
        self.store
            .may_impure_c_fns
            .iter()
            .filter(|(_, s)| self.access[s.module] != Access::None)
            .map(|(k, s)| (*k, s.decl.clone()))
            .collect()
    }

    pub fn visible_imports_c(&self) -> impl Iterator<Item = (&KRef, &DImportC)> {
        self.imports_c.iter().chain(
            self.store
                .imports_c
                .iter()
                .filter(|(k, s)| self.access[s.module] != Access::None && !self.imports_c.contains_key(k))
                .map(|(k, s)| (k, &s.decl)),
        )
    }

    pub fn dispatch_tables(&self) -> DeclTable<'_, DDispatchTable> {
        DeclTable::layered(&self.dispatch_tables, &self.store.dispatch_tables, &self.access)
    }

    pub fn layout(&self, ptr_size: usize) -> LayoutEnv<'_> {
        LayoutEnv {
            structs: DeclTable::layered(&self.structs, &self.store.structs, &self.access),
            unions: DeclTable::layered(&self.unions, &self.store.unions, &self.access),
            ptr_size,
            cache: (ptr_size == 8).then_some(&self.layout_cache),
        }
    }

    /// A declaration by qualified reference.
    fn decl<'e, V>(
        &'e self,
        own: &'e HashMap<KRef, V>,
        stored: &'e HashMap<KRef, Stored<V>>,
        r: &KRef,
    ) -> Option<&'e V> {
        DeclTable::layered(own, stored, &self.access).get(r)
    }

    /// The declaration an unqualified name refers to. The module's own names shadow imports.
    fn by_name<'e>(&'e self, own: &'e HashMap<String, KRef>, stored: &'e NameTable, name: &str) -> Option<&'e KRef> {
        own.get(name).or_else(|| {
            self.store
                .resolve_name(stored, name, &self.access, self.pkg_name.as_deref())
        })
    }

    fn lookup<'e, V>(
        &'e self,
        (own, stored): (&'e HashMap<KRef, V>, &'e HashMap<KRef, Stored<V>>),
        (own_names, stored_names): (&'e HashMap<String, KRef>, &'e NameTable),
        r: &KRef,
    ) -> Option<(KRef, &'e V)> {
        let kr = if r.mod_path.is_some() {
            r
        } else {
            self.by_name(own_names, stored_names, &r.name)?
        };
        Some((kr.clone(), self.decl(own, stored, kr)?))
    }

    pub fn lookup_struct(&self, r: &KRef) -> Option<(KRef, &DStruct)> {
        self.lookup(
            (&self.structs, &self.store.structs),
            (&self.struct_by_name, &self.store.struct_names),
            r,
        )
    }

    pub fn lookup_union(&self, r: &KRef) -> Option<(KRef, &DUnion)> {
        self.lookup(
            (&self.unions, &self.store.unions),
            (&self.union_by_name, &self.store.union_names),
            r,
        )
    }

    pub fn lookup_effect(&self, r: &KRef) -> Option<(KRef, &DEffect)> {
        if matches!(r.name.as_str(), "Suspend" | "SuspendWait") {
            let builtin = KRef::local(&r.name);
            if let Some(d) = self.effects.get(&builtin) {
                return Some((builtin, d));
            }
        }
        if r.mod_path.is_some() {
            if let Some(d) = self.decl(&self.effects, &self.store.effects, r) {
                return Some((r.clone(), d));
            }
            // Match `bedrock/checker/elaborate.rkt:lookup-in-table`: effects defined and
            // provided by transitive dependencies (e.g. `CasConflict` / `DiskIO` propagated
            // through `mvcc.rkt` from `cow-pager.rkt`) can be handled in downstream modules.
            if r.mod_path.as_deref() != Some(self.mod_path.as_str()) {
                return None;
            }
        }
        let kr = self.by_name(&self.effect_by_name, &self.store.effect_names, &r.name)?;
        Some((kr.clone(), self.decl(&self.effects, &self.store.effects, kr)?))
    }

    /// Return the defining package name of an effect (or `None` for built-in/unpackaged effects).
    pub fn effect_owner_pkg(&self, r: &KRef) -> Option<&str> {
        if matches!(r.name.as_str(), "Suspend" | "SuspendWait") {
            return None;
        }
        let (kr, _) = self.lookup_effect(r)?;
        if self.effects.contains_key(&kr) {
            return self.pkg_name.as_deref();
        }
        let stored = self.store.effects.get(&kr)?;
        self.store.module_pkg(stored.module)
    }

    /// True if `r` is defined in the current module or the same package as the current module.
    pub fn effect_is_local(&self, r: &KRef) -> bool {
        if matches!(r.name.as_str(), "Suspend" | "SuspendWait") {
            return false;
        }
        let Some((kr, _)) = self.lookup_effect(r) else {
            return false;
        };
        if kr.mod_path.as_deref() == Some(self.mod_path.as_str()) {
            return true;
        }
        match (self.pkg_name.as_deref(), self.effect_owner_pkg(&kr)) {
            (Some(cur), Some(owner)) => cur == owner,
            _ => false,
        }
    }

    pub fn lookup_const(&self, r: &KRef) -> Option<(KRef, &DConst)> {
        self.lookup(
            (&self.consts, &self.store.consts),
            (&self.const_by_name, &self.store.const_names),
            r,
        )
    }

    pub fn lookup_dispatch_table(&self, r: &KRef) -> Option<(KRef, &DDispatchTable)> {
        self.lookup(
            (&self.dispatch_tables, &self.store.dispatch_tables),
            (&self.dispatch_table_by_name, &self.store.dispatch_table_names),
            r,
        )
    }

    pub fn lookup_global(&self, r: &KRef) -> Option<(KRef, &DGlobal)> {
        self.lookup(
            (&self.globals, &self.store.globals),
            (&self.global_by_name, &self.store.global_names),
            r,
        )
    }

    pub fn lookup_fn(&self, r: &KRef) -> Option<(KRef, FnCalleeDecl<'_>)> {
        let kr = if r.mod_path.is_some() {
            r
        } else {
            self.by_name(&self.fn_by_name, &self.store.fn_names, &r.name)?
        };
        let decl = if let Some(d) = self.decl(&self.fns, &self.store.fns, kr) {
            FnCalleeDecl::Fn(d)
        } else if let Some(d) = self.decl(&self.exports_c, &self.store.exports_c, kr) {
            FnCalleeDecl::ExportC(d)
        } else {
            FnCalleeDecl::ImportC(self.decl(&self.imports_c, &self.store.imports_c, kr)?)
        };
        Some((kr.clone(), decl))
    }

    pub fn lookup_actor(&self, r: &KRef) -> Option<(KRef, &DActor)> {
        self.lookup(
            (&self.actors, &self.store.actors),
            (&self.actor_by_name, &self.store.actor_names),
            r,
        )
    }

    /// How an imported function suspends, if it may: by `"Suspend"` or `"SuspendWait"`. With
    /// `actor_only`, None for one that only does the latter.
    pub fn imported_suspension(&self, r: &KRef, actor_only: bool) -> Option<&str> {
        let kind = self.imported_text(&self.store.suspending_fns, r)?;
        (!actor_only || self.store.actor_suspending_fns.contains(r)).then_some(kind)
    }

    /// The package that keeps an imported struct opaque, if any.
    fn opaque_struct_pkg(&self, r: &KRef) -> Option<&str> {
        self.imported_text(&self.store.opaque_structs, r)
    }

    fn opaque_union_pkg(&self, r: &KRef) -> Option<&str> {
        self.imported_text(&self.store.opaque_unions, r)
    }

    fn imported_text<'e>(&'e self, stored: &'e HashMap<KRef, Stored<String>>, r: &KRef) -> Option<&'e str> {
        let s = stored.get(r)?;
        (self.access[s.module] != Access::None).then_some(s.decl.as_str())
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
    env: &'a CheckEnv<'a>,
    vars: HashMap<String, VarBinding>,
    type_vars: HashSet<String>,
    send_tyvars: HashSet<String>,
    linear_tyvars: HashSet<String>,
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
    fn new(env: &'a CheckEnv<'a>) -> Self {
        Self {
            env,
            vars: HashMap::new(),
            type_vars: HashSet::new(),
            send_tyvars: HashSet::new(),
            linear_tyvars: HashSet::new(),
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
        (decl.drop_fn.is_some() || decl.linear)
            && cref
                .mod_path
                .as_deref()
                .map(|mp| mp != self.env.mod_path)
                .unwrap_or(false)
    }

    fn struct_protection_kind(decl: &DStruct) -> &'static str {
        if decl.linear {
            "#:linear"
        } else {
            "#:drop"
        }
    }

    fn foreign_opaque_struct(&self, cref: &KRef) -> Option<&str> {
        let def_pkg = self.env.opaque_struct_pkg(cref)?;
        if self.env.pkg_name.as_deref() == Some(def_pkg) {
            None
        } else {
            Some(def_pkg)
        }
    }

    fn foreign_opaque_union(&self, cref: &KRef) -> Option<&str> {
        let def_pkg = self.env.opaque_union_pkg(cref)?;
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
                if sd.drop_fn.is_some() || sd.linear {
                    return Err(format!(
                        "bedrock [elaborate]: {}: cannot zero-initialize {} struct `{}` in {}",
                        loc,
                        Self::struct_protection_kind(sd),
                        sd.name,
                        ctx_name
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
                    if sdecl.drop_fn.is_some() {
                        self.check_not_linear(
                            ta,
                            loc,
                            &format!("#:drop struct `{}` type argument", sdecl.name),
                        )?;
                    }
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
            let unresolved = unresolved_tvar_set(&fset, &tenv);
            let fe2 = if !type_mentions_tvar_set(&target_f.ty, &unresolved) {
                self.elab_expr(fexpr, Some(&fty_sub))?
            } else {
                let fe2 = self.elab_expr(fexpr, None)?;
                unify_type_vars(&target_f.ty, fe2.ty_ref(), &fset, &mut tenv, loc)?;
                let unresolved_after = unresolved_tvar_set(&fset, &tenv);
                if !type_mentions_tvar_set(&target_f.ty, &unresolved_after) {
                    let fty_after = target_f.ty.subst_types(&tenv);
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
        let mut seen_field: Vec<bool> = vec![false; sdecl.fields.len()];
        let mut source_order_field_idxs: Vec<usize> = Vec::with_capacity(named_fields.len());
        enum DeferredNamed<'a> {
            Direct {
                src_pos: usize,
                fidx: usize,
                fexpr: &'a Expr,
            },
            Promoted {
                src_pos: usize,
                fidx: usize,
                fname: String,
                fexpr: &'a Expr,
                ucr: KRef,
                ua: Vec<Type>,
                udecl: DStruct,
                uf_idx: usize,
            },
        }
        let mut deferred_named: Vec<DeferredNamed<'_>> = Vec::new();

        for (src_pos, (fname, fexpr)) in named_fields.iter().enumerate() {
            if let Some(fidx) = sdecl.fields.iter().position(|f| f.name == *fname) {
                if seen_field[fidx] {
                    return Err(format!(
                        "bedrock [elaborate]: {}: duplicate initializer for field `{}` in struct `{}`",
                        fexpr.loc, fname, sdecl.name
                    ));
                }
                seen_field[fidx] = true;
                source_order_field_idxs.push(fidx);
                let f = &sdecl.fields[fidx];
                let is_deferred_lit = self.is_untyped_int_expr(fexpr)
                    && matches!(&f.ty, Type::Var(tv) if fset.contains(tv) && !tenv.contains_key(tv));
                if is_deferred_lit {
                    deferred_named.push(DeferredNamed::Direct {
                        src_pos,
                        fidx,
                        fexpr,
                    });
                    continue;
                }
                let fty_sub = f.ty.subst_types(&tenv);
                let unresolved = unresolved_tvar_set(&fset, &tenv);
                let fe2 = if !type_mentions_tvar_set(&f.ty, &unresolved) {
                    self.elab_expr(fexpr, Some(&fty_sub))?
                } else {
                    let fe2 = self.elab_expr(fexpr, None)?;
                    unify_type_vars(&f.ty, fe2.ty_ref(), &fset, &mut tenv, loc)?;
                    let unresolved_after = unresolved_tvar_set(&fset, &tenv);
                    if !type_mentions_tvar_set(&f.ty, &unresolved_after) {
                        let fty_after = f.ty.subst_types(&tenv);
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
            if seen_field[fidx] {
                return Err(format!(
                    "bedrock [elaborate]: {}: duplicate initializer for #:inline union field `{}` (via `{}`) in struct `{}`",
                    fexpr.loc, sdecl.fields[fidx].name, fname, sdecl.name
                ));
            }
            seen_field[fidx] = true;
            source_order_field_idxs.push(fidx);
            let u_tenv: HashMap<String, Type> = udecl
                .forall
                .iter()
                .cloned()
                .zip(ua.iter().cloned())
                .collect();
            let pf_ty = udecl.fields[uf_idx].ty.subst_types(&u_tenv);
            let is_deferred_lit = self.is_untyped_int_expr(fexpr)
                && matches!(&pf_ty, Type::Var(tv) if fset.contains(tv) && !tenv.contains_key(tv));
            if is_deferred_lit {
                deferred_named.push(DeferredNamed::Promoted {
                    src_pos,
                    fidx,
                    fname: fname.clone(),
                    fexpr,
                    ucr,
                    ua,
                    udecl,
                    uf_idx,
                });
                continue;
            }
            let unresolved = unresolved_tvar_set(&fset, &tenv);
            let fe2 = if !type_mentions_tvar_set(&pf_ty, &unresolved) {
                self.elab_expr(fexpr, Some(&pf_ty))?
            } else {
                let fe2 = self.elab_expr(fexpr, None)?;
                unify_type_vars(&pf_ty, fe2.ty_ref(), &unresolved, &mut tenv, loc)?;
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
        }

        // Pass 1: elaborate deferred untyped-int named fields now that sibling fields unified `tenv`.
        for def in deferred_named {
            match def {
                DeferredNamed::Direct {
                    src_pos,
                    fidx,
                    fexpr,
                } => {
                    let f = &sdecl.fields[fidx];
                    let fty_sub = f.ty.subst_types(&tenv);
                    let unresolved = unresolved_tvar_set(&fset, &tenv);
                    let exp = if !type_mentions_tvar_set(&f.ty, &unresolved) {
                        Some(fty_sub.clone())
                    } else {
                        None
                    };
                    let fe2 = self.elab_expr(fexpr, exp.as_ref())?;
                    unify_type_vars(&f.ty, fe2.ty_ref(), &fset, &mut tenv, loc)?;
                    let unresolved_after = unresolved_tvar_set(&fset, &tenv);
                    if !type_mentions_tvar_set(&f.ty, &unresolved_after) {
                        let fty_after = f.ty.subst_types(&tenv);
                        check_expected(
                            fe2.ty_ref(),
                            Some(&fty_after),
                            &fe2.loc,
                            &format!("field `{}`", f.name),
                        )?;
                    }
                    provided[fidx] = Some((src_pos, fe2));
                }
                DeferredNamed::Promoted {
                    src_pos,
                    fidx,
                    fname,
                    fexpr,
                    ucr,
                    ua,
                    udecl,
                    uf_idx,
                } => {
                    let ua_sub: Vec<Type> = ua.iter().map(|t| t.subst_types(&tenv)).collect();
                    let u_tenv: HashMap<String, Type> = udecl
                        .forall
                        .iter()
                        .cloned()
                        .zip(ua_sub.iter().cloned())
                        .collect();
                    let pf_ty = udecl.fields[uf_idx].ty.subst_types(&u_tenv);
                    let unresolved = unresolved_tvar_set(&fset, &tenv);
                    let exp = if !type_mentions_tvar_set(&pf_ty, &unresolved) {
                        Some(pf_ty.clone())
                    } else {
                        None
                    };
                    let fe2 = self.elab_expr(fexpr, exp.as_ref())?;
                    unify_type_vars(&pf_ty, fe2.ty_ref(), &unresolved, &mut tenv, loc)?;
                    let ua_after: Vec<Type> = ua.iter().map(|t| t.subst_types(&tenv)).collect();
                    let u_ty = Type::Struct(ucr.clone(), ua_after.clone());
                    let wrapped = Expr::new(
                        ExprKind::StructMake {
                            struct_ref: ucr,
                            type_args: ua_after,
                            field_exprs: vec![fe2],
                            union_field: Some(fname),
                        },
                        Some(u_ty),
                        fexpr.loc.clone(),
                    );
                    provided[fidx] = Some((src_pos, wrapped));
                }
            }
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
            if sdecl.drop_fn.is_some() {
                self.check_not_linear(
                    ta,
                    loc,
                    &format!("#:drop struct `{}` type argument", sdecl.name),
                )?;
            }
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
        if lay.type_borrow_mode(ta).is_some() {
            return Err(format!(
                "bedrock [elaborate]: {}: {} cannot contain borrow type `{}`",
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

    fn check_union_type_arg(&self, ta: &Type, loc: &Loc, what: &str) -> Result<(), String> {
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

    fn check_not_linear(&self, ty: &Type, loc: &Loc, what: &str) -> Result<(), String> {
        if self.env.layout(8).is_linear_with_tyvars(ty, &self.linear_tyvars) {
            return Err(format!(
                "bedrock [elaborate]: {}: {} cannot contain linear type `{}`",
                loc, what, ty
            ));
        }
        Ok(())
    }

    fn coerce_borrow_place(
        inner_ty: &Type,
        place_mode: Option<Mode>,
        expected: Option<&Type>,
        loc: &Loc,
        what: &str,
    ) -> Result<Option<Type>, String> {
        match expected {
            Some(Type::Ref(exp_u)) => {
                check_expected(inner_ty, Some(exp_u), loc, what)?;
                Ok(Some(Type::Ref(Box::new(inner_ty.clone()))))
            }
            Some(Type::Mut(exp_u)) => {
                if place_mode == Some(Mode::Ref) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: cannot coerce immutable Ref `{}` to mutable borrow `(Mut {})`",
                        loc, what, exp_u
                    ));
                }
                check_expected(inner_ty, Some(exp_u), loc, what)?;
                Ok(Some(Type::Mut(Box::new(inner_ty.clone()))))
            }
            _ => Ok(None),
        }
    }

    fn unwrap_borrow_ty(ty: &Type) -> (Option<Mode>, &Type) {
        match ty {
            Type::Ref(inner) => (Some(Mode::Ref), inner.as_ref()),
            Type::Mut(inner) => (Some(Mode::Mut), inner.as_ref()),
            other => (None, other),
        }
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
                    let is_drop_struct = sdecl.drop_fn.is_some();
                    for a in args {
                        let a2 = self.elab_type_inner(a, defer_ix, loc)?;
                        self.check_type_arg_storable(
                            &a2,
                            loc,
                            &format!("struct `{}` type argument", sname),
                        )?;
                        if is_drop_struct {
                            self.check_not_linear(
                                &a2,
                                loc,
                                &format!("#:drop struct `{}` type argument", sname),
                            )?;
                        }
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
                        self.check_union_type_arg(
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
                    self.check_union_type_arg(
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
                self.check_not_linear(&e2, loc, "MaybeUninit element")?;
                Ok(Type::MaybeUninit(Box::new(e2)))
            }
            Type::Shared(e) => {
                let e2 = self.elab_type_inner(e, defer_ix, loc)?;
                self.check_type_arg_storable(&e2, loc, "Shared element")?;
                self.check_not_linear(&e2, loc, "Shared element")?;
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
                self.check_not_linear(chk, loc, "In element")?;
                Ok(Type::In(r.clone(), Box::new(e2)))
            }
            Type::AtomicPtr(e) => {
                let e2 = self.elab_type_inner(e, defer_ix, loc)?;
                self.check_type_arg_storable(&e2, loc, "AtomicPtr target")?;
                self.check_not_linear(&e2, loc, "AtomicPtr target")?;
                Ok(Type::AtomicPtr(Box::new(e2)))
            }
            Type::Ref(e) | Type::Mut(e) => {
                let is_mut = matches!(ty, Type::Mut(_));
                let e2 = self.elab_type_inner(e, defer_ix, loc)?;
                if self.env.layout(8).type_borrow_mode(&e2).is_some() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: nested borrow type `({} {})` is not allowed",
                        loc,
                        if is_mut { "Mut" } else { "Ref" },
                        e2
                    ));
                }
                let chk = match &e2 {
                    Type::Slice(se, _) => se.as_ref(),
                    other => other,
                };
                self.check_type_arg_storable(
                    chk,
                    loc,
                    if is_mut { "Mut target" } else { "Ref target" },
                )?;
                Ok(if is_mut {
                    Type::Mut(Box::new(e2))
                } else {
                    Type::Ref(Box::new(e2))
                })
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
            Type::Fn(ps, ret, qual) => {
                if defer_ix {
                    let mut eps = Vec::with_capacity(ps.len());
                    for p in ps {
                        eps.push(KParam {
                            name: p.name.clone(),
                            mode: p.mode,
                            ty: self.elab_type_inner(&p.ty, true, loc)?,
                            scoped_to: p.scoped_to.clone(),
                        });
                    }
                    let ret2 = self.elab_type_inner(ret, true, loc)?;
                    return Ok(Type::Fn(eps, Box::new(ret2), *qual));
                }
                let saved_vars = self.vars.clone();
                let res = (|| -> Result<Type, String> {
                    let (_, eps) = self.elab_params(ps, &[], loc)?;
                    let ret2 = self.elab_type_inner(ret, false, loc)?;
                    if self.env.layout(8).type_contains_second_class(&ret2, true)
                        || self.env.layout(8).type_borrow_mode(&ret2).is_some()
                    {
                        return Err(format!(
                            "bedrock [elaborate]: {}: Fn return type cannot be second-class or borrowed `{}`",
                            loc, ret2
                        ));
                    }
                    Ok(Type::Fn(eps, Box::new(ret2), *qual))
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
                scoped_to: p.scoped_to.clone(),
            });
        }
        for p in &pre_params {
            self.bind_var(p.name.clone(), p.mode, p.ty.clone(), false, false);
        }
        // Pass B: resolve slice lengths & validate parameter modes
        let mut final_params = Vec::with_capacity(pre_params.len());
        for p in &pre_params {
            let ty2 = self.elab_type_inner(&p.ty, false, loc)?;
            if self.env.layout(8).type_borrow_mode(&ty2).is_some() {
                return Err(format!(
                    "bedrock [elaborate]: {}: parameter `{}` cannot contain nested or embedded borrow type `{}` (use top-level `(Ref T)` or `(Mut T)`)",
                    loc, p.name, ty2
                ));
            }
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
                scoped_to: p.scoped_to.clone(),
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

    fn expr_syntactically_diverges(&self, e: &Expr) -> bool {
        match &e.kind {
            ExprKind::Return(_) | ExprKind::Break { .. } | ExprKind::Recur { .. } => true,
            ExprKind::Perform { eff_ref, .. } => self
                .env
                .lookup_effect(eff_ref)
                .is_some_and(|(_, ed)| ed.kind == EffectKind::Abort),
            ExprKind::Begin(es) => es.iter().any(|x| self.expr_syntactically_diverges(x)),
            ExprKind::If {
                then_br, else_br, ..
            } => {
                self.expr_syntactically_diverges(then_br)
                    && self.expr_syntactically_diverges(else_br)
            }
            ExprKind::Let { body, .. } => self.expr_syntactically_diverges(body),
            _ => false,
        }
    }

    fn is_untyped_int_expr(&self, e: &Expr) -> bool {
        match &e.kind {
            ExprKind::Int(_) => e.ty.is_none(),
            ExprKind::Prim { op, args, .. } => match op.as_str() {
                "neg" | "bitnot" => args.len() == 1 && self.is_untyped_int_expr(&args[0]),
                "+" | "-" | "*" | "+!" | "-!" | "*!" | "/" | "rem" | "bitand" | "bitor"
                | "bitxor" | "shl" | "shr" | "rotl" | "rotr" | "mul-hi" | "min" | "max" => {
                    args.len() == 2
                        && self.is_untyped_int_expr(&args[0])
                        && self.is_untyped_int_expr(&args[1])
                }
                "clamp" => args.len() == 3 && args.iter().all(|a| self.is_untyped_int_expr(a)),
                _ => false,
            },
            ExprKind::If {
                then_br, else_br, ..
            } => {
                let t_int = self.is_untyped_int_expr(then_br);
                let e_int = self.is_untyped_int_expr(else_br);
                (t_int && e_int)
                    || (t_int && self.expr_syntactically_diverges(else_br))
                    || (e_int && self.expr_syntactically_diverges(then_br))
            }
            ExprKind::Begin(es) => es.last().is_some_and(|last| self.is_untyped_int_expr(last)),
            _ => false,
        }
    }

    fn expr_has_negative_int_lit(e: &Expr) -> bool {
        match &e.kind {
            ExprKind::Int(v) => *v < 0,
            ExprKind::Prim { args, .. } => args.iter().any(Self::expr_has_negative_int_lit),
            ExprKind::If {
                then_br, else_br, ..
            } => {
                Self::expr_has_negative_int_lit(then_br) || Self::expr_has_negative_int_lit(else_br)
            }
            ExprKind::Begin(es) => es.last().is_some_and(Self::expr_has_negative_int_lit),
            _ => false,
        }
    }

    fn lookup_hint_var_ty(
        &self,
        name: &str,
        local_tys: &HashMap<String, Option<Type>>,
        exclude_var: &str,
    ) -> Option<Type> {
        if name == exclude_var {
            return None;
        }
        if let Some(opt) = local_tys.get(name) {
            return opt.clone();
        }
        self.vars.get(name).map(|vb| vb.ty.clone())
    }

    fn ix_infer_int_ty_excluding(
        &self,
        ix: &Ix,
        local_tys: &HashMap<String, Option<Type>>,
        exclude_var: &str,
    ) -> Option<Type> {
        match ix {
            Ix::Var(n, _, _) => {
                if n == CPU_FEATURES_VAR {
                    return Some(Type::U64);
                }
                if let Some(ty) = self.lookup_hint_var_ty(n, local_tys, exclude_var) {
                    if ty.is_int() {
                        return Some(ty);
                    }
                    return None;
                }
                if n != exclude_var && !local_tys.contains_key(n) {
                    if let Some((_, cd)) = self.env.lookup_const(&KRef::local(n)) {
                        if cd.ty.is_int() {
                            return Some(cd.ty.clone());
                        }
                    }
                }
                None
            }
            Ix::Field(f) => {
                if f.root == exclude_var || local_tys.contains_key(&f.root) {
                    let mut cur = self.lookup_hint_var_ty(&f.root, local_tys, exclude_var)?;
                    for seg in &f.fields {
                        let Type::Struct(r, ta) = cur else {
                            return None;
                        };
                        let (_, sd) = self.env.lookup_struct(&r)?;
                        cur = lookup_struct_field_ty(self.env, sd, &ta, seg)?;
                    }
                    return cur.is_int().then_some(cur);
                }
                self.resolve_field_path_int_ty(&f.root, &f.fields, &Loc::unknown())
                    .ok()
                    .map(|(w, s)| Type::Int(w, s))
            }
            Ix::BinOp(_, l, r, _) => self
                .ix_infer_int_ty_excluding(l, local_tys, exclude_var)
                .or_else(|| self.ix_infer_int_ty_excluding(r, local_tys, exclude_var)),
            Ix::UnOp(_, a, _) => self.ix_infer_int_ty_excluding(a, local_tys, exclude_var),
            Ix::Cast(op, _, _, tw) => Some(Type::Int(*tw, *op == IxCastOp::Sext)),
            Ix::SizeOf(_) => None,
            Ix::Lit(_, _) => None,
        }
    }

    fn guess_expr_ty(
        &self,
        e: &Expr,
        local_tys: &HashMap<String, Option<Type>>,
        exclude_var: &str,
    ) -> Option<Type> {
        if let Some(ref t) = e.ty {
            if !type_has_tvar(t) {
                return Some(t.clone());
            }
        }
        match &e.kind {
            ExprKind::Var { name, top_ref } => {
                if top_ref.is_none() {
                    if name == exclude_var {
                        return None;
                    }
                    if let Some(opt) = local_tys.get(name) {
                        return opt.clone();
                    }
                    if let Some(vb) = self.vars.get(name) {
                        return Some(vb.ty.clone());
                    }
                }
                let lookup_ref = top_ref
                    .as_ref()
                    .cloned()
                    .unwrap_or_else(|| KRef::local(name));
                self.env
                    .lookup_const(&lookup_ref)
                    .map(|(_, cd)| cd.ty.clone())
            }
            ExprKind::Field { target, field_name } => {
                match self.guess_expr_ty(target, local_tys, exclude_var)? {
                    Type::Struct(r, ta) => {
                        let (_, sd) = self.env.lookup_struct(&r)?;
                        lookup_struct_field_ty(self.env, sd, &ta, field_name)
                    }
                    Type::Actor(aref) => {
                        let (_, ad) = self.env.lookup_actor(&aref)?;
                        ad.fields
                            .iter()
                            .find(|f| f.name == *field_name)
                            .map(|f| f.ty.clone())
                    }
                    _ => None,
                }
            }
            ExprKind::ArrayRef { target, .. } => {
                match self.guess_expr_ty(target, local_tys, exclude_var)? {
                    Type::Array(elem, _) => Some(*elem),
                    _ => None,
                }
            }
            ExprKind::SliceRef { target, .. } => {
                match self.guess_expr_ty(target, local_tys, exclude_var)? {
                    Type::Slice(elem, _) => Some(*elem),
                    _ => None,
                }
            }
            ExprKind::Call {
                callee, type_args, ..
            } => match callee {
                Callee::Local(lname) => match self.lookup_hint_var_ty(lname, local_tys, exclude_var)? {
                    Type::Fn(_, ret, _) => Some(*ret),
                    _ => None,
                },
                Callee::TopLevel(fref) => self.guess_top_fn_ret_ty(fref, type_args),
            },
            ExprKind::TailCall {
                callee, type_args, ..
            } => self.guess_top_fn_ret_ty(callee, type_args),
            ExprKind::Dispatch { table, .. } => self
                .env
                .lookup_dispatch_table(table)
                .map(|(_, dt)| dt.ret_ty.clone()),
            ExprKind::Perform { eff_ref, .. } => {
                let (_, ed) = self.env.lookup_effect(eff_ref)?;
                if ed.kind == EffectKind::Abort {
                    None
                } else {
                    Some(ed.ret_ty.clone())
                }
            }
            ExprKind::ActorAsk { actor, msg, .. } | ExprKind::ActorAskOr { actor, msg, .. } => {
                let actor_ty = self.guess_expr_ty(actor, local_tys, exclude_var)?;
                let aref = match actor_ty {
                    Type::Actor(r) => r,
                    Type::Ref(inner) | Type::Mut(inner) => match *inner {
                        Type::Actor(r) => r,
                        _ => return None,
                    },
                    _ => return None,
                };
                let (_, ad) = self.env.lookup_actor(&aref)?;
                ad.handlers
                    .iter()
                    .find(|h| h.msg_name == *msg)
                    .map(|h| h.ret_ty.clone())
            }
            ExprKind::TlsGet { global_ref } | ExprKind::StaticRef { global_ref } => {
                self.env.lookup_global(global_ref).map(|(_, g)| g.ty.clone())
            }
            ExprKind::Try(inner) | ExprKind::TryOr { expr: inner, .. } => {
                let Type::Union(uref, targs) =
                    self.guess_expr_ty(inner, local_tys, exclude_var)?
                else {
                    return None;
                };
                let (_, ud) = self.env.lookup_union(&uref)?;
                match classify_try_union(ud, &targs)? {
                    TryUnionKind::OptionLike { some_ty, .. } => Some(some_ty),
                    TryUnionKind::ResultLike { ok_ty, .. } => Some(ok_ty),
                }
            }
            ExprKind::Prim {
                op,
                type_arg,
                args,
                ..
            } => match op.as_str() {
                "zext" | "sext" | "trunc" | "load-le" | "load-be" => {
                    type_arg.as_ref().filter(|t| t.is_int()).cloned()
                }
                "f64->i64" => Some(Type::I64),
                "f64->u64"
                | "f64->bits"
                | "simd-movemask"
                | "simd-mask-count"
                | "ptr-to-int"
                | "shared-ref-count"
                | "atomic-load"
                | "atomic-fetch-add!"
                | "atomic-fetch-sub!"
                | "atomic-fetch-or!"
                | "atomic-fetch-and!"
                | "atomic-fetch-xor!"
                | "atomic-swap!" => Some(Type::U64),
                "deref" if args.len() == 1 => {
                    let t = self.guess_expr_ty(&args[0], local_tys, exclude_var)?;
                    Some(match t {
                        Type::In(_, inner) => *inner,
                        other => other,
                    })
                }
                "box-deref" | "box-unbox" if args.len() == 1 => {
                    match self.guess_expr_ty(&args[0], local_tys, exclude_var)? {
                        Type::Box(inner) => Some(*inner),
                        _ => None,
                    }
                }
                "shared-deref" if args.len() == 1 => {
                    match self.guess_expr_ty(&args[0], local_tys, exclude_var)? {
                        Type::Shared(inner) => Some(*inner),
                        _ => None,
                    }
                }
                "in-deref" if args.len() == 1 => {
                    match self.guess_expr_ty(&args[0], local_tys, exclude_var)? {
                        Type::In(_, inner) => Some(*inner),
                        _ => None,
                    }
                }
                "ptr-read" | "ptr-atomic-load" if args.len() == 1 => {
                    match self.guess_expr_ty(&args[0], local_tys, exclude_var)? {
                        Type::Ptr(inner) => Some(*inner),
                        _ => None,
                    }
                }
                "simd-extract" if args.len() == 2 => {
                    match self.guess_expr_ty(&args[0], local_tys, exclude_var)? {
                        Type::Simd(inner, _) => Some(*inner),
                        _ => None,
                    }
                }
                "neg" | "bitnot" | "ctz" | "clz" | "popcnt" | "bswap" if args.len() == 1 => {
                    self.guess_expr_int_ty(&args[0], local_tys, exclude_var)
                }
                "+" | "-" | "*" | "+!" | "-!" | "*!" | "/" | "rem" | "bitand" | "bitor"
                | "bitxor" | "shl" | "shr" | "rotl" | "rotr" | "mul-hi" | "min" | "max"
                    if args.len() == 2 =>
                {
                    self.guess_expr_int_ty(&args[0], local_tys, exclude_var)
                        .or_else(|| self.guess_expr_int_ty(&args[1], local_tys, exclude_var))
                }
                "clamp" if args.len() == 3 => args
                    .iter()
                    .find_map(|a| self.guess_expr_int_ty(a, local_tys, exclude_var)),
                _ => None,
            },
            ExprKind::If {
                then_br, else_br, ..
            } => self
                .guess_expr_ty(then_br, local_tys, exclude_var)
                .or_else(|| self.guess_expr_ty(else_br, local_tys, exclude_var)),
            ExprKind::Begin(es) => es
                .last()
                .and_then(|last| self.guess_expr_ty(last, local_tys, exclude_var)),
            _ => None,
        }
    }

    fn guess_top_fn_ret_ty(&self, fref: &KRef, type_args: &[Type]) -> Option<Type> {
        let (_, decl) = self.env.lookup_fn(fref)?;
        match decl {
            FnCalleeDecl::ExportC(ex) => Some(ex.ret_ty.clone()),
            FnCalleeDecl::ImportC(im) => Some(im.ret_ty.clone()),
            FnCalleeDecl::Fn(f) => {
                if f.forall.is_empty() || !type_has_tvar(&f.ret_ty) {
                    Some(f.ret_ty.clone())
                } else if type_args.len() == f.forall.len() {
                    let tenv: HashMap<String, Type> = f
                        .forall
                        .iter()
                        .cloned()
                        .zip(type_args.iter().cloned())
                        .collect();
                    let sub = f.ret_ty.subst_types(&tenv);
                    (!type_has_tvar(&sub)).then_some(sub)
                } else {
                    None
                }
            }
        }
    }

    fn guess_expr_int_ty(
        &self,
        e: &Expr,
        local_tys: &HashMap<String, Option<Type>>,
        exclude_var: &str,
    ) -> Option<Type> {
        self.guess_expr_ty(e, local_tys, exclude_var)
            .filter(|t| t.is_int())
    }

    fn infer_binding_int_hint(
        &self,
        var_name: &str,
        init: &Expr,
        trailing_bindings: &[LetBinding],
        body: &Expr,
        expected: Option<&Type>,
        initial_local_tys: &HashMap<String, Option<Type>>,
        loop_ctx: Option<(Option<&str>, usize, Option<&Ip>, Option<&Ix>)>,
    ) -> Type {
        #[derive(Default)]
        struct IntHintAcc {
            hints: Vec<Type>,
            min_widths: Vec<u32>,
            max_widths: Vec<u32>,
        }

        #[derive(Clone)]
        struct WalkState<'a> {
            /// Target loop info when inferring a `Loop` binding directly:
            /// `(loop_label, bind_idx, loop_expected)`.
            direct_loop: Option<(Option<&'a str>, usize, Option<&'a Type>)>,
            in_inner_unlabeled_loop: bool,
            shadowed_loop_labels: HashSet<String>,
            in_closure: bool,
        }

        impl<'a> WalkState<'a> {
            fn matches_direct_loop(&self, recur_lbl: &Option<String>) -> bool {
                if self.in_closure {
                    return false;
                }
                let Some((target_lbl, _, _)) = self.direct_loop else {
                    return false;
                };
                match recur_lbl {
                    None => !self.in_inner_unlabeled_loop,
                    Some(rl) => {
                        target_lbl == Some(rl.as_str()) && !self.shadowed_loop_labels.contains(rl)
                    }
                }
            }

            fn enter_inner_loop(&self, label: &Option<String>) -> Self {
                let mut next = self.clone();
                next.in_inner_unlabeled_loop = true;
                if let Some(l) = label {
                    next.shadowed_loop_labels.insert(l.clone());
                }
                next
            }

            fn enter_closure(&self) -> Self {
                let mut next = self.clone();
                next.in_closure = true;
                next
            }
        }

        fn is_target_var(e: &Expr, var_name: &str) -> bool {
            matches!(&e.kind, ExprKind::Var { name, top_ref: None } if name == var_name)
        }

        fn collect_from_ix(
            ctx: &ElabCtx<'_>,
            var_name: &str,
            ix: &Ix,
            expected: Option<&Type>,
            local_tys: &HashMap<String, Option<Type>>,
            acc: &mut IntHintAcc,
        ) {
            match ix {
                Ix::Var(n, _, _) if n == var_name => {
                    if let Some(t @ Type::Int(_, _)) = expected {
                        acc.hints.push(t.clone());
                    }
                }
                Ix::BinOp(_, l, r, _) => {
                    let l_exp = expected
                        .filter(|t| t.is_int())
                        .cloned()
                        .or_else(|| ctx.ix_infer_int_ty_excluding(r, local_tys, var_name));
                    let r_exp = expected
                        .filter(|t| t.is_int())
                        .cloned()
                        .or_else(|| ctx.ix_infer_int_ty_excluding(l, local_tys, var_name));
                    collect_from_ix(ctx, var_name, l, l_exp.as_ref(), local_tys, acc);
                    collect_from_ix(ctx, var_name, r, r_exp.as_ref(), local_tys, acc);
                }
                Ix::UnOp(_, a, _) => {
                    collect_from_ix(ctx, var_name, a, expected, local_tys, acc);
                }
                Ix::Cast(cop, a, _, to_w) => {
                    if matches!(a.as_ref(), Ix::Var(n, _, _) if n == var_name) {
                        match cop {
                            IxCastOp::Trunc => acc.min_widths.push(*to_w),
                            IxCastOp::Zext | IxCastOp::Sext => acc.max_widths.push(*to_w),
                        }
                    } else {
                        collect_from_ix(ctx, var_name, a, None, local_tys, acc);
                    }
                }
                _ => {}
            }
        }

        fn collect_from_ip(
            ctx: &ElabCtx<'_>,
            var_name: &str,
            ip: &Ip,
            local_tys: &HashMap<String, Option<Type>>,
            acc: &mut IntHintAcc,
        ) {
            match ip {
                Ip::Cmp(_, l, r, _) | Ip::NoOvf(_, l, r, _, _) => {
                    let r_ty = ctx.ix_infer_int_ty_excluding(r, local_tys, var_name);
                    let l_ty = ctx.ix_infer_int_ty_excluding(l, local_tys, var_name);
                    collect_from_ix(ctx, var_name, l, r_ty.as_ref(), local_tys, acc);
                    collect_from_ix(ctx, var_name, r, l_ty.as_ref(), local_tys, acc);
                }
                Ip::And(ps) | Ip::Or(ps) => {
                    for p in ps {
                        collect_from_ip(ctx, var_name, p, local_tys, acc);
                    }
                }
                Ip::Not(p) => collect_from_ip(ctx, var_name, p, local_tys, acc),
                Ip::Bool(_) => {}
            }
        }

        fn collect_call_args(
            ctx: &ElabCtx<'_>,
            var_name: &str,
            fref: &KRef,
            type_args: &[Type],
            args: &[Expr],
            expected: Option<&Type>,
            local_tys: &HashMap<String, Option<Type>>,
            ws: &WalkState<'_>,
            acc: &mut IntHintAcc,
        ) {
            if let Some((_, decl)) = ctx.env.lookup_fn(fref) {
                let (forall, params, ret_ty) = match decl {
                    FnCalleeDecl::Fn(f) => (&f.forall[..], &f.params[..], &f.ret_ty),
                    FnCalleeDecl::ExportC(ex) => (&[][..], &ex.params[..], &ex.ret_ty),
                    FnCalleeDecl::ImportC(im) => (&[][..], &im.params[..], &im.ret_ty),
                };
                let mut tenv: HashMap<String, Type> = HashMap::new();
                if !forall.is_empty() {
                    let fset: HashSet<String> = forall.iter().cloned().collect();
                    for (tv, ta) in forall.iter().zip(type_args.iter()) {
                        tenv.insert(tv.clone(), ta.clone());
                    }
                    if let Some(exp) = expected {
                        let _ = unify_type_vars(ret_ty, exp, &fset, &mut tenv, &Loc::unknown());
                    }
                    for (a, p) in args.iter().zip(params.iter()) {
                        if let Type::Var(tv) = &p.ty {
                            if fset.contains(tv) && !tenv.contains_key(tv) && !is_target_var(a, var_name) {
                                if let Some(gt) = ctx.guess_expr_ty(a, local_tys, var_name) {
                                    tenv.insert(tv.clone(), gt);
                                }
                            }
                        }
                    }
                }
                for (a, p) in args.iter().zip(params.iter()) {
                    let pty = p.ty.subst_types(&tenv);
                    let a_exp = (!type_has_tvar(&pty)).then_some(&pty);
                    collect_expr(ctx, var_name, a, a_exp, local_tys, ws, acc);
                }
            } else {
                for a in args {
                    collect_expr(ctx, var_name, a, None, local_tys, ws, acc);
                }
            }
        }

        fn collect_expr(
            ctx: &ElabCtx<'_>,
            var_name: &str,
            e: &Expr,
            expected: Option<&Type>,
            local_tys: &HashMap<String, Option<Type>>,
            ws: &WalkState<'_>,
            acc: &mut IntHintAcc,
        ) {
            match &e.kind {
                ExprKind::Var { name, top_ref: None } if name == var_name => {
                    if let Some(t @ Type::Int(_, _)) = expected {
                        acc.hints.push(t.clone());
                    }
                }
                ExprKind::Prim {
                    op,
                    type_arg,
                    args,
                    ..
                } => match op.as_str() {
                    "trunc" | "zext" | "sext" if args.len() == 1 => {
                        if is_target_var(&args[0], var_name) {
                            if let Some(Type::Int(dst_w, _)) = type_arg {
                                if op == "trunc" {
                                    acc.min_widths.push(*dst_w);
                                } else {
                                    acc.max_widths.push(*dst_w);
                                }
                            }
                        } else {
                            collect_expr(ctx, var_name, &args[0], None, local_tys, ws, acc);
                        }
                    }
                    "mut-set!" if args.len() == 2 => {
                        if is_target_var(&args[0], var_name) {
                            if let Some(rhs_ty) = ctx.guess_expr_int_ty(&args[1], local_tys, var_name)
                            {
                                acc.hints.push(rhs_ty);
                            }
                            collect_expr(ctx, var_name, &args[1], None, local_tys, ws, acc);
                        } else {
                            let lhs_ty = ctx.guess_expr_ty(&args[0], local_tys, var_name).map(|t| {
                                match t {
                                    Type::In(_, inner) => *inner,
                                    other => other,
                                }
                            });
                            collect_expr(ctx, var_name, &args[0], None, local_tys, ws, acc);
                            collect_expr(
                                ctx,
                                var_name,
                                &args[1],
                                lhs_ty.as_ref(),
                                local_tys,
                                ws,
                                acc,
                            );
                        }
                    }
                    "swap!" if args.len() == 2 => {
                        if is_target_var(&args[0], var_name) {
                            if let Some(t) = ctx.guess_expr_int_ty(&args[1], local_tys, var_name) {
                                acc.hints.push(t);
                            }
                        }
                        if is_target_var(&args[1], var_name) {
                            if let Some(t) = ctx.guess_expr_int_ty(&args[0], local_tys, var_name) {
                                acc.hints.push(t);
                            }
                        }
                        collect_expr(ctx, var_name, &args[0], None, local_tys, ws, acc);
                        collect_expr(ctx, var_name, &args[1], None, local_tys, ws, acc);
                    }
                    "+" | "-" | "*" | "+!" | "-!" | "*!" | "/" | "rem" | "bitand" | "bitor"
                    | "bitxor" | "shl" | "shr" | "rotl" | "rotr" | "mul-hi" | "min" | "max"
                        if args.len() == 2 =>
                    {
                        let exp_ctx = expected.filter(|t| t.is_int()).cloned();
                        let exp0 = exp_ctx
                            .clone()
                            .or_else(|| ctx.guess_expr_int_ty(&args[1], local_tys, var_name));
                        let exp1 = exp_ctx
                            .or_else(|| ctx.guess_expr_int_ty(&args[0], local_tys, var_name));
                        collect_expr(ctx, var_name, &args[0], exp0.as_ref(), local_tys, ws, acc);
                        collect_expr(ctx, var_name, &args[1], exp1.as_ref(), local_tys, ws, acc);
                    }
                    "=" | "!=" | "<" | "<=" | ">" | ">=" if args.len() == 2 => {
                        let exp0 = ctx.guess_expr_int_ty(&args[1], local_tys, var_name);
                        let exp1 = ctx.guess_expr_int_ty(&args[0], local_tys, var_name);
                        collect_expr(ctx, var_name, &args[0], exp0.as_ref(), local_tys, ws, acc);
                        collect_expr(ctx, var_name, &args[1], exp1.as_ref(), local_tys, ws, acc);
                    }
                    "clamp" if args.len() == 3 => {
                        let exp_int = expected.filter(|t| t.is_int()).cloned().or_else(|| {
                            args.iter()
                                .find_map(|a| ctx.guess_expr_int_ty(a, local_tys, var_name))
                        });
                        for a in args {
                            collect_expr(
                                ctx,
                                var_name,
                                a,
                                exp_int.as_ref(),
                                local_tys,
                                ws,
                                acc,
                            );
                        }
                    }
                    "neg" | "bitnot" | "ctz" | "clz" | "popcnt" | "bswap" | "deref"
                        if args.len() == 1 =>
                    {
                        collect_expr(
                            ctx,
                            var_name,
                            &args[0],
                            expected.filter(|t| t.is_int()),
                            local_tys,
                            ws,
                            acc,
                        );
                    }
                    "box-new" if args.len() == 1 => {
                        let inner = match expected {
                            Some(Type::Box(e)) => Some(e.as_ref()),
                            _ => None,
                        };
                        collect_expr(ctx, var_name, &args[0], inner, local_tys, ws, acc);
                    }
                    "arena-alloc" if args.len() == 2 => {
                        let inner = match expected {
                            Some(Type::In(_, e)) => Some(e.as_ref()),
                            _ => None,
                        };
                        collect_expr(ctx, var_name, &args[0], None, local_tys, ws, acc);
                        collect_expr(ctx, var_name, &args[1], inner, local_tys, ws, acc);
                    }
                    "arena-alloc-slice" if args.len() == 3 => {
                        let inner = match expected {
                            Some(Type::In(_, e)) => match e.as_ref() {
                                Type::Slice(el, _) => Some(el.as_ref()),
                                _ => None,
                            },
                            _ => None,
                        };
                        collect_expr(ctx, var_name, &args[0], None, local_tys, ws, acc);
                        collect_expr(ctx, var_name, &args[1], Some(&Type::U64), local_tys, ws, acc);
                        collect_expr(ctx, var_name, &args[2], inner, local_tys, ws, acc);
                    }
                    "atomic-u64-new" | "u64->f64" | "bits->f64" if args.len() == 1 => {
                        collect_expr(ctx, var_name, &args[0], Some(&Type::U64), local_tys, ws, acc);
                    }
                    "i64->f64" if args.len() == 1 => {
                        collect_expr(ctx, var_name, &args[0], Some(&Type::I64), local_tys, ws, acc);
                    }
                    "atomic-store!"
                    | "atomic-fetch-add!"
                    | "atomic-fetch-sub!"
                    | "atomic-fetch-or!"
                    | "atomic-fetch-and!"
                    | "atomic-fetch-xor!"
                    | "atomic-swap!"
                    | "load-le"
                    | "load-be"
                        if args.len() == 2 =>
                    {
                        collect_expr(ctx, var_name, &args[0], None, local_tys, ws, acc);
                        collect_expr(ctx, var_name, &args[1], Some(&Type::U64), local_tys, ws, acc);
                    }
                    "atomic-cas!" if args.len() == 3 => {
                        collect_expr(ctx, var_name, &args[0], None, local_tys, ws, acc);
                        collect_expr(ctx, var_name, &args[1], Some(&Type::U64), local_tys, ws, acc);
                        collect_expr(ctx, var_name, &args[2], Some(&Type::U64), local_tys, ws, acc);
                    }
                    "store-le!" | "store-be!" if args.len() == 3 => {
                        collect_expr(ctx, var_name, &args[0], None, local_tys, ws, acc);
                        collect_expr(ctx, var_name, &args[1], Some(&Type::U64), local_tys, ws, acc);
                        collect_expr(
                            ctx,
                            var_name,
                            &args[2],
                            type_arg.as_ref().filter(|t| t.is_int()),
                            local_tys,
                            ws,
                            acc,
                        );
                    }
                    "slice-fill!" if args.len() == 2 => {
                        let elem = ctx
                            .guess_expr_ty(&args[0], local_tys, var_name)
                            .and_then(|t| match t {
                                Type::Slice(e, _) => Some(*e),
                                _ => None,
                            });
                        collect_expr(ctx, var_name, &args[0], None, local_tys, ws, acc);
                        collect_expr(ctx, var_name, &args[1], elem.as_ref(), local_tys, ws, acc);
                    }
                    _ => {
                        for a in args {
                            collect_expr(ctx, var_name, a, None, local_tys, ws, acc);
                        }
                    }
                },
                ExprKind::Call {
                    callee,
                    type_args,
                    args,
                    ..
                } => match callee {
                    Callee::Local(lname) => {
                        if let Some(Type::Fn(ps, _, _)) =
                            ctx.lookup_hint_var_ty(lname, local_tys, var_name)
                        {
                            for (a, p) in args.iter().zip(ps.iter()) {
                                let a_exp = (!type_has_tvar(&p.ty)).then_some(&p.ty);
                                collect_expr(ctx, var_name, a, a_exp, local_tys, ws, acc);
                            }
                        } else {
                            for a in args {
                                collect_expr(ctx, var_name, a, None, local_tys, ws, acc);
                            }
                        }
                    }
                    Callee::TopLevel(fref) => {
                        collect_call_args(
                            ctx, var_name, fref, type_args, args, expected, local_tys, ws, acc,
                        );
                    }
                },
                ExprKind::TailCall {
                    callee,
                    type_args,
                    args,
                } => {
                    collect_call_args(
                        ctx, var_name, callee, type_args, args, expected, local_tys, ws, acc,
                    );
                }
                ExprKind::Dispatch {
                    table, index, args, ..
                } => {
                    collect_expr(ctx, var_name, index, None, local_tys, ws, acc);
                    if let Some((_, dt)) = ctx.env.lookup_dispatch_table(table) {
                        for (a, p) in args.iter().zip(dt.params.iter()) {
                            collect_expr(ctx, var_name, a, Some(&p.ty), local_tys, ws, acc);
                        }
                    } else {
                        for a in args {
                            collect_expr(ctx, var_name, a, None, local_tys, ws, acc);
                        }
                    }
                }
                ExprKind::Perform { eff_ref, args } => {
                    if let Some((_, ed)) = ctx.env.lookup_effect(eff_ref) {
                        for (a, p) in args.iter().zip(ed.params.iter()) {
                            collect_expr(ctx, var_name, a, Some(&p.ty), local_tys, ws, acc);
                        }
                    } else {
                        for a in args {
                            collect_expr(ctx, var_name, a, None, local_tys, ws, acc);
                        }
                    }
                }
                ExprKind::ActorSpawn { actor_ref, inits } => {
                    if let Some((_, ad)) = ctx.env.lookup_actor(actor_ref) {
                        for (a, f) in inits.iter().zip(ad.fields.iter()) {
                            collect_expr(ctx, var_name, a, Some(&f.ty), local_tys, ws, acc);
                        }
                    } else {
                        for a in inits {
                            collect_expr(ctx, var_name, a, None, local_tys, ws, acc);
                        }
                    }
                }
                ExprKind::ActorSend { actor, msg, args }
                | ExprKind::ActorAsk { actor, msg, args } => {
                    collect_expr(ctx, var_name, actor, None, local_tys, ws, acc);
                    let handler_params = ctx
                        .guess_expr_ty(actor, local_tys, var_name)
                        .and_then(|t| match t {
                            Type::Actor(aref) => Some(aref),
                            Type::Ref(inner) | Type::Mut(inner) => match *inner {
                                Type::Actor(aref) => Some(aref),
                                _ => None,
                            },
                            _ => None,
                        })
                        .and_then(|aref| {
                            ctx.env
                                .lookup_actor(&aref)
                                .and_then(|(_, ad)| ad.handlers.iter().find(|h| h.msg_name == *msg))
                                .map(|h| h.params.clone())
                        });
                    if let Some(ps) = handler_params {
                        for (a, p) in args.iter().zip(ps.iter()) {
                            collect_expr(ctx, var_name, a, Some(&p.ty), local_tys, ws, acc);
                        }
                    } else {
                        for a in args {
                            collect_expr(ctx, var_name, a, None, local_tys, ws, acc);
                        }
                    }
                }
                ExprKind::ActorAskOr { actor, msg, args, timeout, fallback } => {
                    collect_expr(ctx, var_name, actor, None, local_tys, ws, acc);
                    if let Some(t) = timeout {
                        collect_expr(ctx, var_name, t, Some(&Type::U64), local_tys, ws, acc);
                    }
                    collect_expr(ctx, var_name, fallback, expected, local_tys, ws, acc);
                    let handler_params = ctx
                        .guess_expr_ty(actor, local_tys, var_name)
                        .and_then(|t| match t {
                            Type::Actor(aref) => Some(aref),
                            Type::Ref(inner) | Type::Mut(inner) => match *inner {
                                Type::Actor(aref) => Some(aref),
                                _ => None,
                            },
                            _ => None,
                        })
                        .and_then(|aref| {
                            ctx.env
                                .lookup_actor(&aref)
                                .and_then(|(_, ad)| ad.handlers.iter().find(|h| h.msg_name == *msg))
                                .map(|h| h.params.clone())
                        });
                    if let Some(ps) = handler_params {
                        for (a, p) in args.iter().zip(ps.iter()) {
                            collect_expr(ctx, var_name, a, Some(&p.ty), local_tys, ws, acc);
                        }
                    } else {
                        for a in args {
                            collect_expr(ctx, var_name, a, None, local_tys, ws, acc);
                        }
                    }
                }
                ExprKind::StructMake {
                    struct_ref,
                    type_args,
                    field_exprs,
                    union_field,
                } => {
                    if let Some((cr, sd)) = ctx.env.lookup_struct(struct_ref) {
                        let fset: HashSet<String> = sd.forall.iter().cloned().collect();
                        let mut tenv: HashMap<String, Type> = HashMap::new();
                        for (tv, ta) in sd.forall.iter().zip(type_args.iter()) {
                            tenv.insert(tv.clone(), ta.clone());
                        }
                        if tenv.is_empty() {
                            if let Some(Type::Struct(er, ea)) = expected {
                                if k_ref_same(er, &cr) && ea.len() == sd.forall.len() {
                                    for (tv, ta) in sd.forall.iter().zip(ea.iter()) {
                                        tenv.insert(tv.clone(), ta.clone());
                                    }
                                }
                            }
                        }
                        if let Some(uf) = union_field {
                            let f_exp = sd
                                .fields
                                .iter()
                                .find(|f| f.name == *uf)
                                .map(|f| f.ty.subst_types(&tenv))
                                .filter(|t| !type_has_tvar(t));
                            for fe in field_exprs {
                                collect_expr(ctx, var_name, fe, f_exp.as_ref(), local_tys, ws, acc);
                            }
                        } else {
                            if !fset.is_empty() {
                                for (f, fe) in sd.fields.iter().zip(field_exprs.iter()) {
                                    if let Type::Var(tv) = &f.ty {
                                        if fset.contains(tv)
                                            && !tenv.contains_key(tv)
                                            && !is_target_var(fe, var_name)
                                        {
                                            if let Some(gt) =
                                                ctx.guess_expr_ty(fe, local_tys, var_name)
                                            {
                                                tenv.insert(tv.clone(), gt);
                                            }
                                        }
                                    }
                                }
                            }
                            for (f, fe) in sd.fields.iter().zip(field_exprs.iter()) {
                                let fty = f.ty.subst_types(&tenv);
                                let f_exp = (!type_has_tvar(&fty)).then_some(&fty);
                                collect_expr(ctx, var_name, fe, f_exp, local_tys, ws, acc);
                            }
                        }
                    } else {
                        for fe in field_exprs {
                            collect_expr(ctx, var_name, fe, None, local_tys, ws, acc);
                        }
                    }
                }
                ExprKind::StructMakeNamed {
                    struct_ref,
                    type_args,
                    named_fields,
                    ..
                } => {
                    if let Some((cr, sd)) = ctx.env.lookup_struct(struct_ref) {
                        let fset: HashSet<String> = sd.forall.iter().cloned().collect();
                        let mut tenv: HashMap<String, Type> = HashMap::new();
                        for (tv, ta) in sd.forall.iter().zip(type_args.iter()) {
                            tenv.insert(tv.clone(), ta.clone());
                        }
                        if tenv.is_empty() {
                            if let Some(Type::Struct(er, ea)) = expected {
                                if k_ref_same(er, &cr) && ea.len() == sd.forall.len() {
                                    for (tv, ta) in sd.forall.iter().zip(ea.iter()) {
                                        tenv.insert(tv.clone(), ta.clone());
                                    }
                                }
                            }
                        }
                        if !fset.is_empty() {
                            for (fname, fe) in named_fields {
                                if let Some(f) = sd.fields.iter().find(|f| f.name == *fname) {
                                    if let Type::Var(tv) = &f.ty {
                                        if fset.contains(tv)
                                            && !tenv.contains_key(tv)
                                            && !is_target_var(fe, var_name)
                                        {
                                            if let Some(gt) =
                                                ctx.guess_expr_ty(fe, local_tys, var_name)
                                            {
                                                tenv.insert(tv.clone(), gt);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        for (fname, fe) in named_fields {
                            let fty_opt = sd
                                .fields
                                .iter()
                                .find(|f| f.name == *fname)
                                .map(|f| f.ty.subst_types(&tenv))
                                .filter(|t| !type_has_tvar(t));
                            collect_expr(ctx, var_name, fe, fty_opt.as_ref(), local_tys, ws, acc);
                        }
                    } else {
                        for (_, fe) in named_fields {
                            collect_expr(ctx, var_name, fe, None, local_tys, ws, acc);
                        }
                    }
                }
                ExprKind::UnionMake {
                    union_ref,
                    type_args,
                    tag,
                    field_exprs,
                } => {
                    if let Some((cr, ud)) = ctx.env.lookup_union(union_ref) {
                        if let Some(vd) = ud.variants.iter().find(|v| v.tag == *tag) {
                            let fset: HashSet<String> = ud.forall.iter().cloned().collect();
                            let mut tenv: HashMap<String, Type> = HashMap::new();
                            for (tv, ta) in ud.forall.iter().zip(type_args.iter()) {
                                tenv.insert(tv.clone(), ta.clone());
                            }
                            if tenv.is_empty() {
                                if let Some(Type::Union(er, ea)) = expected {
                                    if k_ref_same(er, &cr) && ea.len() == ud.forall.len() {
                                        for (tv, ta) in ud.forall.iter().zip(ea.iter()) {
                                            tenv.insert(tv.clone(), ta.clone());
                                        }
                                    }
                                }
                            }
                            if !fset.is_empty() {
                                for (f, fe) in vd.fields.iter().zip(field_exprs.iter()) {
                                    if let Type::Var(tv) = &f.ty {
                                        if fset.contains(tv)
                                            && !tenv.contains_key(tv)
                                            && !is_target_var(fe, var_name)
                                        {
                                            if let Some(gt) =
                                                ctx.guess_expr_ty(fe, local_tys, var_name)
                                            {
                                                tenv.insert(tv.clone(), gt);
                                            }
                                        }
                                    }
                                }
                            }
                            for (f, fe) in vd.fields.iter().zip(field_exprs.iter()) {
                                let fty = f.ty.subst_types(&tenv);
                                let f_exp = (!type_has_tvar(&fty)).then_some(&fty);
                                collect_expr(ctx, var_name, fe, f_exp, local_tys, ws, acc);
                            }
                            return;
                        }
                    }
                    for fe in field_exprs {
                        collect_expr(ctx, var_name, fe, None, local_tys, ws, acc);
                    }
                }
                ExprKind::Field { target, .. } => {
                    collect_expr(ctx, var_name, target, None, local_tys, ws, acc);
                }
                ExprKind::SetField {
                    target,
                    field_name,
                    val,
                    ..
                } => {
                    collect_expr(ctx, var_name, target, None, local_tys, ws, acc);
                    let fty = ctx
                        .guess_expr_ty(target, local_tys, var_name)
                        .and_then(|t| match t {
                            Type::Struct(r, ta) => ctx
                                .env
                                .lookup_struct(&r)
                                .and_then(|(_, sd)| lookup_struct_field_ty(ctx.env, sd, &ta, field_name)),
                            Type::Actor(aref) => ctx.env.lookup_actor(&aref).and_then(|(_, ad)| {
                                ad.fields
                                    .iter()
                                    .find(|f| f.name == *field_name)
                                    .map(|f| f.ty.clone())
                            }),
                            _ => None,
                        });
                    collect_expr(ctx, var_name, val, fty.as_ref(), local_tys, ws, acc);
                }
                ExprKind::ArrayMake(elems) => {
                    let elem_exp = match expected {
                        Some(Type::Array(e, _)) => Some(e.as_ref().clone()),
                        _ => elems
                            .iter()
                            .find_map(|el| ctx.guess_expr_int_ty(el, local_tys, var_name)),
                    };
                    for el in elems {
                        collect_expr(ctx, var_name, el, elem_exp.as_ref(), local_tys, ws, acc);
                    }
                }
                ExprKind::ArrayRepeat { val, .. } => {
                    let elem_exp = match expected {
                        Some(Type::Array(e, _)) => Some(e.as_ref()),
                        _ => None,
                    };
                    collect_expr(ctx, var_name, val, elem_exp, local_tys, ws, acc);
                }
                ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
                    collect_expr(ctx, var_name, target, None, local_tys, ws, acc);
                    collect_expr(ctx, var_name, index, None, local_tys, ws, acc);
                }
                ExprKind::ArraySet { target, index, val } => {
                    collect_expr(ctx, var_name, target, None, local_tys, ws, acc);
                    collect_expr(ctx, var_name, index, None, local_tys, ws, acc);
                    let elem = ctx
                        .guess_expr_ty(target, local_tys, var_name)
                        .and_then(|t| match t {
                            Type::Array(e, _) => Some(*e),
                            _ => None,
                        });
                    collect_expr(ctx, var_name, val, elem.as_ref(), local_tys, ws, acc);
                }
                ExprKind::SliceSet { target, index, val } => {
                    collect_expr(ctx, var_name, target, None, local_tys, ws, acc);
                    collect_expr(ctx, var_name, index, None, local_tys, ws, acc);
                    let elem = ctx
                        .guess_expr_ty(target, local_tys, var_name)
                        .and_then(|t| match t {
                            Type::Slice(e, _) => Some(*e),
                            _ => None,
                        });
                    collect_expr(ctx, var_name, val, elem.as_ref(), local_tys, ws, acc);
                }
                ExprKind::Return(val) => {
                    let ret_exp = if !ws.in_closure {
                        match &ctx.fn_ret_ty {
                            Some(FnRetTarget::Typed(rty)) => Some(rty),
                            _ => None,
                        }
                    } else {
                        None
                    };
                    collect_expr(ctx, var_name, val, ret_exp, local_tys, ws, acc);
                }
                ExprKind::Recur { label, args } => {
                    if ws.matches_direct_loop(label) {
                        if let Some((_, bind_idx, _)) = ws.direct_loop {
                            if let Some(arg_k) = args.get(bind_idx) {
                                if let Some(t) = ctx.guess_expr_int_ty(arg_k, local_tys, var_name) {
                                    acc.hints.push(t);
                                }
                            }
                        }
                    } else if !ws.in_closure && !ws.in_inner_unlabeled_loop {
                        if let Some(linfo) = ctx
                            .loops
                            .iter()
                            .rev()
                            .find(|l| label.is_none() || l.label == *label)
                        {
                            for (a, bt) in args.iter().zip(linfo.bind_types.iter()) {
                                collect_expr(ctx, var_name, a, Some(bt), local_tys, ws, acc);
                            }
                            return;
                        }
                    }
                    for a in args {
                        collect_expr(ctx, var_name, a, None, local_tys, ws, acc);
                    }
                }
                ExprKind::Break { label, expr } => {
                    let brk_exp = if ws.matches_direct_loop(label) {
                        ws.direct_loop.and_then(|(_, _, le)| le)
                    } else if !ws.in_closure && !ws.in_inner_unlabeled_loop {
                        ctx.loops
                            .iter()
                            .rev()
                            .find(|l| label.is_none() || l.label == *label)
                            .and_then(|l| l.expected_ret.as_ref())
                    } else {
                        None
                    };
                    collect_expr(ctx, var_name, expr, brk_exp, local_tys, ws, acc);
                }
                ExprKind::If {
                    cond,
                    then_br,
                    else_br,
                } => {
                    collect_expr(ctx, var_name, cond, None, local_tys, ws, acc);
                    let t_exp = expected
                        .cloned()
                        .or_else(|| ctx.guess_expr_int_ty(else_br, local_tys, var_name));
                    let e_exp = expected
                        .cloned()
                        .or_else(|| ctx.guess_expr_int_ty(then_br, local_tys, var_name));
                    collect_expr(ctx, var_name, then_br, t_exp.as_ref(), local_tys, ws, acc);
                    collect_expr(ctx, var_name, else_br, e_exp.as_ref(), local_tys, ws, acc);
                }
                ExprKind::Begin(es) => {
                    for (i, sub) in es.iter().enumerate() {
                        let sub_exp = if i + 1 == es.len() { expected } else { None };
                        collect_expr(ctx, var_name, sub, sub_exp, local_tys, ws, acc);
                    }
                }
                ExprKind::Let {
                    bindings,
                    kind,
                    body,
                    ..
                } => {
                    if *kind == LetKind::Parallel {
                        for b in bindings {
                            collect_expr(
                                ctx,
                                var_name,
                                &b.init,
                                b.ty_ann.as_ref(),
                                local_tys,
                                ws,
                                acc,
                            );
                        }
                        if bindings.iter().any(|b| b.name == var_name) {
                            return;
                        }
                        let mut inner_tys = local_tys.clone();
                        for b in bindings {
                            let bt = b
                                .ty_ann
                                .clone()
                                .or_else(|| ctx.guess_expr_ty(&b.init, local_tys, var_name));
                            inner_tys.insert(b.name.clone(), bt);
                        }
                        collect_expr(ctx, var_name, body, expected, &inner_tys, ws, acc);
                    } else {
                        let mut inner_tys = local_tys.clone();
                        for b in bindings {
                            collect_expr(
                                ctx,
                                var_name,
                                &b.init,
                                b.ty_ann.as_ref(),
                                &inner_tys,
                                ws,
                                acc,
                            );
                            if b.name == var_name {
                                return;
                            }
                            let bt = b
                                .ty_ann
                                .clone()
                                .or_else(|| ctx.guess_expr_ty(&b.init, &inner_tys, var_name));
                            inner_tys.insert(b.name.clone(), bt);
                        }
                        collect_expr(ctx, var_name, body, expected, &inner_tys, ws, acc);
                    }
                }
                ExprKind::Loop {
                    label,
                    bindings,
                    invariant,
                    decreases,
                    body,
                } => {
                    for b in bindings {
                        collect_expr(
                            ctx,
                            var_name,
                            &b.init,
                            b.ty_ann.as_ref(),
                            local_tys,
                            ws,
                            acc,
                        );
                    }
                    if bindings.iter().any(|b| b.name == var_name) {
                        return;
                    }
                    let mut inner_tys = local_tys.clone();
                    for b in bindings {
                        let bt = b
                            .ty_ann
                            .clone()
                            .or_else(|| ctx.guess_expr_ty(&b.init, local_tys, var_name));
                        inner_tys.insert(b.name.clone(), bt);
                    }
                    if let Some(inv) = invariant {
                        collect_from_ip(ctx, var_name, inv, &inner_tys, acc);
                    }
                    if let Some(dec) = decreases {
                        collect_from_ix(ctx, var_name, dec, None, &inner_tys, acc);
                    }
                    let inner_ws = ws.enter_inner_loop(label);
                    collect_expr(ctx, var_name, body, expected, &inner_tys, &inner_ws, acc);
                }
                ExprKind::ForIndex { var, bound, body } => {
                    collect_expr(ctx, var_name, bound, None, local_tys, ws, acc);
                    if var == var_name {
                        return;
                    }
                    let mut inner_tys = local_tys.clone();
                    let it = ctx
                        .guess_expr_int_ty(bound, local_tys, var_name)
                        .or_else(|| ctx.is_untyped_int_expr(bound).then_some(Type::U64));
                    inner_tys.insert(var.clone(), it);
                    collect_expr(ctx, var_name, body, None, &inner_tys, ws, acc);
                }
                ExprKind::Match { target, arms, .. } => {
                    collect_expr(ctx, var_name, target, None, local_tys, ws, acc);
                    let union_info = ctx
                        .guess_expr_ty(target, local_tys, var_name)
                        .and_then(|t| match t {
                            Type::Union(r, ta) => {
                                ctx.env.lookup_union(&r).map(|(_, ud)| {
                                    let tenv: HashMap<String, Type> = ud
                                        .forall
                                        .iter()
                                        .cloned()
                                        .zip(ta.into_iter())
                                        .collect();
                                    (ud.clone(), tenv)
                                })
                            }
                            _ => None,
                        });
                    for arm in arms {
                        if arm.vars.iter().any(|v| v == var_name) {
                            continue;
                        }
                        let mut inner_tys = local_tys.clone();
                        for (idx, vn) in arm.vars.iter().enumerate() {
                            let fty = union_info.as_ref().and_then(|(ud, tenv)| {
                                let tag = arm.tag.as_ref()?;
                                let vd = ud.variants.iter().find(|v| v.tag == *tag)?;
                                vd.fields.get(idx).map(|f| f.ty.subst_types(tenv))
                            });
                            inner_tys.insert(vn.clone(), fty);
                        }
                        collect_expr(ctx, var_name, &arm.body, expected, &inner_tys, ws, acc);
                    }
                }
                ExprKind::RichMatch { target, arms, .. } => {
                    collect_expr(ctx, var_name, target, None, local_tys, ws, acc);
                    for arm in arms {
                        let mut bvars = Vec::new();
                        arm.pat.collect_bound_vars(&mut bvars);
                        if bvars.iter().any(|v| v == var_name) {
                            continue;
                        }
                        let mut inner_tys = local_tys.clone();
                        for vn in bvars {
                            inner_tys.insert(vn, None);
                        }
                        if let Some(ref g) = arm.guard {
                            collect_expr(ctx, var_name, g, Some(&Type::Bool), &inner_tys, ws, acc);
                        }
                        collect_expr(ctx, var_name, &arm.body, expected, &inner_tys, ws, acc);
                    }
                }
                ExprKind::LetElse {
                    target,
                    pat,
                    body,
                    else_br,
                    ..
                } => {
                    collect_expr(ctx, var_name, target, None, local_tys, ws, acc);
                    collect_expr(ctx, var_name, else_br, None, local_tys, ws, acc);
                    let mut bvars = Vec::new();
                    pat.collect_bound_vars(&mut bvars);
                    if bvars.iter().any(|v| v == var_name) {
                        return;
                    }
                    let mut inner_tys = local_tys.clone();
                    for vn in bvars {
                        inner_tys.insert(vn, None);
                    }
                    collect_expr(ctx, var_name, body, expected, &inner_tys, ws, acc);
                }
                ExprKind::Switch {
                    target,
                    arms,
                    default,
                } => {
                    collect_expr(ctx, var_name, target, None, local_tys, ws, acc);
                    for arm in arms {
                        collect_expr(ctx, var_name, &arm.body, expected, local_tys, ws, acc);
                    }
                    collect_expr(ctx, var_name, default, expected, local_tys, ws, acc);
                }
                ExprKind::Lambda { params, body, .. } => {
                    if params.iter().any(|p| p.name == var_name) {
                        return;
                    }
                    let mut inner_tys = local_tys.clone();
                    for p in params {
                        let pt = (!matches!(p.ty, Type::Var(_))).then_some(p.ty.clone());
                        inner_tys.insert(p.name.clone(), pt);
                    }
                    let c_ws = ws.enter_closure();
                    collect_expr(ctx, var_name, body, None, &inner_tys, &c_ws, acc);
                }
                ExprKind::LetView {
                    names, view, body, ..
                } => {
                    let bound_tys: Vec<Option<Type>> = match view {
                        ViewExpr::Field(t, fname) => {
                            collect_expr(ctx, var_name, t, None, local_tys, ws, acc);
                            let ft = ctx.guess_expr_ty(t, local_tys, var_name).and_then(|ty| {
                                let Type::Struct(r, ta) = ty else { return None };
                                let (_, sd) = ctx.env.lookup_struct(&r)?;
                                lookup_struct_field_ty(ctx.env, sd, &ta, fname)
                            });
                            vec![ft]
                        }
                        ViewExpr::SliceAt(t, idx) => {
                            collect_expr(ctx, var_name, t, None, local_tys, ws, acc);
                            collect_expr(ctx, var_name, idx, None, local_tys, ws, acc);
                            let et = ctx.guess_expr_ty(t, local_tys, var_name).and_then(|ty| {
                                match ty {
                                    Type::Slice(e, _) | Type::Array(e, _) => Some(*e),
                                    _ => None,
                                }
                            });
                            vec![et]
                        }
                        ViewExpr::SubSlice(t, s, l) => {
                            collect_expr(ctx, var_name, t, None, local_tys, ws, acc);
                            collect_expr(ctx, var_name, s, None, local_tys, ws, acc);
                            collect_expr(ctx, var_name, l, None, local_tys, ws, acc);
                            let st = ctx.guess_expr_ty(t, local_tys, var_name);
                            vec![st]
                        }
                        ViewExpr::SplitAt(t, k) => {
                            collect_expr(ctx, var_name, t, None, local_tys, ws, acc);
                            collect_expr(ctx, var_name, k, None, local_tys, ws, acc);
                            let st = ctx.guess_expr_ty(t, local_tys, var_name);
                            vec![st.clone(), st]
                        }
                        ViewExpr::ArraySlice(t) => {
                            collect_expr(ctx, var_name, t, None, local_tys, ws, acc);
                            let st = ctx.guess_expr_ty(t, local_tys, var_name).and_then(|ty| {
                                match ty {
                                    Type::Array(e, n) => {
                                        Some(Type::Slice(e, Box::new(Ix::Lit(n as i128, 64))))
                                    }
                                    _ => None,
                                }
                            });
                            vec![st]
                        }
                        ViewExpr::BoxDeref(t) => {
                            collect_expr(ctx, var_name, t, None, local_tys, ws, acc);
                            let et = ctx.guess_expr_ty(t, local_tys, var_name).and_then(|ty| {
                                match ty {
                                    Type::Box(e) => Some(*e),
                                    _ => None,
                                }
                            });
                            vec![et]
                        }
                        ViewExpr::SharedDeref(t) => {
                            collect_expr(ctx, var_name, t, None, local_tys, ws, acc);
                            let et = ctx.guess_expr_ty(t, local_tys, var_name).and_then(|ty| {
                                match ty {
                                    Type::Shared(e) => Some(*e),
                                    _ => None,
                                }
                            });
                            vec![et]
                        }
                        ViewExpr::InDeref(t) => {
                            collect_expr(ctx, var_name, t, None, local_tys, ws, acc);
                            let et = ctx.guess_expr_ty(t, local_tys, var_name).and_then(|ty| {
                                match ty {
                                    Type::In(_, e) => Some(*e),
                                    _ => None,
                                }
                            });
                            vec![et]
                        }
                        ViewExpr::MaybeUninitDeref(t) => {
                            collect_expr(ctx, var_name, t, None, local_tys, ws, acc);
                            let et = ctx.guess_expr_ty(t, local_tys, var_name).and_then(|ty| {
                                match ty {
                                    Type::MaybeUninit(e) => Some(*e),
                                    _ => None,
                                }
                            });
                            vec![et]
                        }
                        ViewExpr::StaticRef(g) => {
                            vec![ctx.env.lookup_global(g).map(|(_, gd)| gd.ty.clone())]
                        }
                        ViewExpr::SliceLit(bs) => {
                            vec![Some(Type::Slice(
                                Box::new(Type::U8),
                                Box::new(Ix::Lit(bs.len() as i128, 64)),
                            ))]
                        }
                        ViewExpr::Alias(t) => {
                            collect_expr(ctx, var_name, t, None, local_tys, ws, acc);
                            vec![None]
                        }
                    };
                    if names.iter().any(|n| n == var_name) {
                        return;
                    }
                    let mut inner_tys = local_tys.clone();
                    for (i, n) in names.iter().enumerate() {
                        inner_tys.insert(n.clone(), bound_tys.get(i).cloned().flatten());
                    }
                    collect_expr(ctx, var_name, body, expected, &inner_tys, ws, acc);
                }
                ExprKind::LetViewCall {
                    callee,
                    args,
                    names,
                    body,
                    ..
                } => {
                    let mut out_tys: Vec<Option<Type>> = vec![None; names.len()];
                    if let Some((_, FnCalleeDecl::Fn(vfn))) = ctx.env.lookup_fn(callee) {
                        if let Some((in_ps, out_ps, _)) = vfn.view_sig() {
                            for (a, p) in args.iter().zip(in_ps.iter()) {
                                let a_exp = (!type_has_tvar(&p.ty)).then_some(&p.ty);
                                collect_expr(ctx, var_name, a, a_exp, local_tys, ws, acc);
                            }
                            for (i, op) in out_ps.iter().enumerate() {
                                if i < out_tys.len() && !type_has_tvar(&op.ty) {
                                    out_tys[i] = Some(op.ty.clone());
                                }
                            }
                        } else {
                            for a in args {
                                collect_expr(ctx, var_name, a, None, local_tys, ws, acc);
                            }
                        }
                    } else {
                        for a in args {
                            collect_expr(ctx, var_name, a, None, local_tys, ws, acc);
                        }
                    }
                    if names.iter().any(|n| n == var_name) {
                        return;
                    }
                    let mut inner_tys = local_tys.clone();
                    for (n, ot) in names.iter().zip(out_tys.into_iter()) {
                        inner_tys.insert(n.clone(), ot);
                    }
                    collect_expr(ctx, var_name, body, expected, &inner_tys, ws, acc);
                }
                ExprKind::Handle { body, clauses } => {
                    collect_expr(ctx, var_name, body, expected, local_tys, ws, acc);
                    for cl in clauses {
                        if cl.vars.iter().any(|v| v == var_name) {
                            continue;
                        }
                        let mut inner_tys = local_tys.clone();
                        if let Some((_, ed)) = ctx.env.lookup_effect(&cl.eff_ref) {
                            for (vn, p) in cl.vars.iter().zip(ed.params.iter()) {
                                inner_tys.insert(vn.clone(), Some(p.ty.clone()));
                            }
                            if ed.kind == EffectKind::Abort {
                                collect_expr(ctx, var_name, &cl.body, expected, &inner_tys, ws, acc);
                            } else {
                                let c_ws = ws.enter_closure();
                                collect_expr(
                                    ctx,
                                    var_name,
                                    &cl.body,
                                    Some(&ed.ret_ty),
                                    &inner_tys,
                                    &c_ws,
                                    acc,
                                );
                            }
                        } else {
                            for vn in &cl.vars {
                                inner_tys.insert(vn.clone(), None);
                            }
                            collect_expr(ctx, var_name, &cl.body, None, &inner_tys, ws, acc);
                        }
                    }
                }
                ExprKind::Defer { cleanup, body } => {
                    collect_expr(ctx, var_name, cleanup, None, local_tys, ws, acc);
                    collect_expr(ctx, var_name, body, expected, local_tys, ws, acc);
                }
                ExprKind::Unsafe(inner) | ExprKind::WithEpoch(inner) => {
                    collect_expr(ctx, var_name, inner, expected, local_tys, ws, acc);
                }
                ExprKind::WithArena { region, body } => {
                    if region == var_name {
                        return;
                    }
                    let mut inner_tys = local_tys.clone();
                    inner_tys.insert(region.clone(), Some(Type::Arena(region.clone())));
                    collect_expr(ctx, var_name, body, expected, &inner_tys, ws, acc);
                }
                ExprKind::TlsSet { global_ref, val } => {
                    let gty = ctx.env.lookup_global(global_ref).map(|(_, g)| g.ty.clone());
                    collect_expr(ctx, var_name, val, gty.as_ref(), local_tys, ws, acc);
                }
                ExprKind::Try(inner) | ExprKind::TryOr { expr: inner, .. } => {
                    collect_expr(ctx, var_name, inner, None, local_tys, ws, acc);
                }
                ExprKind::DestructStruct {
                    fields,
                    target,
                    body,
                    ..
                } => {
                    collect_expr(ctx, var_name, target, None, local_tys, ws, acc);
                    if !fields.iter().any(|f| f == var_name) {
                        let mut inner_tys = local_tys.clone();
                        for f in fields {
                            inner_tys.insert(f.clone(), None);
                        }
                        collect_expr(ctx, var_name, body, expected, &inner_tys, ws, acc);
                    }
                }
                ExprKind::Assert(ip) => {
                    collect_from_ip(ctx, var_name, ip, local_tys, acc);
                }
                ExprKind::Var { .. }
                | ExprKind::Int(_)
                | ExprKind::Float(_)
                | ExprKind::Bool(_)
                | ExprKind::Unit
                | ExprKind::SizeOf(_)
                | ExprKind::StaticRef { .. }
                | ExprKind::TlsGet { .. }
                | ExprKind::CfnRef { .. }
                | ExprKind::ViewJoin { .. }
                | ExprKind::ViewYield { .. } => {}
            }
        }

        let mut acc = IntHintAcc::default();
        let mut cur_local_tys = initial_local_tys.clone();

        if let Some((_, _, inv_opt, dec_opt)) = loop_ctx {
            if let Some(inv) = inv_opt {
                collect_from_ip(self, var_name, inv, &cur_local_tys, &mut acc);
            }
            if let Some(dec) = dec_opt {
                collect_from_ix(self, var_name, dec, None, &cur_local_tys, &mut acc);
            }
        }

        let ws = WalkState {
            direct_loop: loop_ctx.map(|(lbl, idx, _, _)| (lbl, idx, expected)),
            in_inner_unlabeled_loop: false,
            shadowed_loop_labels: HashSet::new(),
            in_closure: false,
        };

        let mut shadowed_before_body = false;
        for tb in trailing_bindings {
            collect_expr(
                self,
                var_name,
                &tb.init,
                tb.ty_ann.as_ref(),
                &cur_local_tys,
                &ws,
                &mut acc,
            );
            if tb.name == var_name {
                shadowed_before_body = true;
                break;
            }
            let bt = tb
                .ty_ann
                .clone()
                .or_else(|| self.guess_expr_ty(&tb.init, &cur_local_tys, var_name));
            cur_local_tys.insert(tb.name.clone(), bt);
        }

        if !shadowed_before_body {
            collect_expr(self, var_name, body, expected, &cur_local_tys, &ws, &mut acc);
        }

        // Strict backwards-compatibility guards:
        // 1. No concrete hint -> fallback to i64.
        let Some(cand @ Type::Int(w, signed)) = acc.hints.first().cloned() else {
            return Type::I64;
        };
        // 2. Conflicting hints -> fallback to i64 so normal type errors surface cleanly.
        if acc.hints.iter().any(|t| *t != cand) {
            return Type::I64;
        }
        // 3. Reject unsigned hint if init contains a negative integer literal.
        if !signed && Self::expr_has_negative_int_lit(init) {
            return Type::I64;
        }
        // 4. Check width compatibility against direct trunc/zext/sext uses.
        if acc.min_widths.iter().any(|&min_w| w < min_w)
            || acc.max_widths.iter().any(|&max_w| w > max_w)
        {
            return Type::I64;
        }
        cand
    }

    fn resolve_match_target_mode(
        &self,
        parsed_mode: Mode,
        t2: &Expr,
        loc: &Loc,
        form_name: &str,
    ) -> Result<Mode, String> {
        let (t_bmode, _) = Self::unwrap_borrow_ty(t2.ty_ref());
        match (parsed_mode, t_bmode) {
            (Mode::Mut, Some(Mode::Ref)) => Err(format!(
                "bedrock [elaborate]: {}: cannot `{} #:mut` on immutable `(Ref ...)`",
                loc, form_name
            )),
            (Mode::Ref, _) => Ok(Mode::Ref),
            (Mode::Mut, _) => {
                self.check_not_foreign_drop_mut_place(t2, loc, &format!("{} #:mut", form_name))?;
                Ok(Mode::Mut)
            }
            (Mode::Owned, Some(bm)) => Ok(bm),
            (Mode::Owned, None) => Ok(match &t2.kind {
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
                ExprKind::Field { .. } => match self.infer_place_root_mode(t2) {
                    Some(Mode::Ref) => Mode::Ref,
                    Some(Mode::Mut) => {
                        if self
                            .check_not_foreign_drop_mut_place(t2, loc, form_name)
                            .is_ok()
                        {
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
                    match self.infer_place_root_mode(t2) {
                        Some(Mode::Ref) => Mode::Ref,
                        Some(Mode::Mut) => {
                            if self
                                .check_not_foreign_drop_mut_place(t2, loc, form_name)
                                .is_ok()
                            {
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
            }),
        }
    }

    /// Elaborate a rich `match` (or `let-else`) with nested union/struct/box patterns,
    /// integer/bool/char/const literals, `(or ...)` alternations, and `#:when` guards,
    /// compiling via Maranget decision-tree specialization into canonical Bedrock AST.
    fn elab_rich_match(
        &mut self,
        target: &Expr,
        parsed_mode: Mode,
        arms: &[RichMatchArm],
        expected: Option<&Type>,
        pre_elab_arm: Option<(usize, Expr)>,
        loc: &Loc,
    ) -> Result<Expr, String> {
        if arms.is_empty() {
            return Err(format!(
                "bedrock [elaborate]: {}: match must have at least one arm",
                loc
            ));
        }
        let t2 = self.elab_expr(target, None)?;
        let (t_bmode, t_inner_ref) = Self::unwrap_borrow_ty(t2.ty_ref());
        let t_inner_ty = t_inner_ref.clone();
        let target_mode = self.resolve_match_target_mode(
            parsed_mode,
            &t2,
            loc,
            if pre_elab_arm.is_some() {
                "let-else"
            } else {
                "match"
            },
        )?;

        // Bind scrutinee once so every decision-tree branch reads a stable variable.
        // If the scrutinee is a union/struct/box that will be split immediately on column 0
        // (and no arm binds the whole scrutinee by name), pass `t2` directly to the outer
        // `Match`/`DestructStruct`/`LetView` without an intermediate `Let` (preserving direct
        // `#:from` borrow provenance on `(Option (Ref/Mut T))` calls!).
        let root_bound_by_name = arms.iter().any(|a| {
            let mut pat = &a.pat;
            fn pat_binds_root(p: &MatchPat) -> bool {
                match p {
                    MatchPat::Ident {
                        variant: None,
                        const_ref: None,
                        ..
                    } => true,
                    MatchPat::Or(alts, _) => alts.iter().any(pat_binds_root),
                    _ => false,
                }
            }
            let _ = &mut pat;
            pat_binds_root(&a.pat)
        });
        let root_has_split = arms.first().is_some_and(|a| {
            !matches!(a.pat, MatchPat::Wild)
                && !matches!(
                    a.pat,
                    MatchPat::Ident {
                        variant: None,
                        const_ref: None,
                        ..
                    }
                )
        });
        let can_inline_root = !root_bound_by_name
            && root_has_split
            && matches!(t_inner_ty, Type::Union(_, _) | Type::Box(_));

        enum RootWrap {
            None,
            Direct(Expr),
            Let(String, Expr, Type),
            LetView {
                is_mut: bool,
                var: String,
                view: ViewExpr,
                ty: Type,
            },
        }
        let (root_var, root_mode, root_wrap) = if can_inline_root {
            let rv = self.fresh_sym("__rm");
            (rv, target_mode, RootWrap::Direct(t2.clone()))
        } else {
            match &t2.kind {
                ExprKind::Var {
                    name,
                    top_ref: None,
                } if !self.vars.get(name).is_some_and(|v| v.is_var) => {
                    (name.clone(), target_mode, RootWrap::None)
                }
                ExprKind::Field {
                    target: ftarget,
                    field_name,
                } if matches!(target_mode, Mode::Ref | Mode::Mut) && t_bmode.is_none() => {
                    let rv = self.fresh_sym("__rm");
                    (
                        rv.clone(),
                        target_mode,
                        RootWrap::LetView {
                            is_mut: target_mode == Mode::Mut,
                            var: rv,
                            view: ViewExpr::Field(ftarget.clone(), field_name.clone()),
                            ty: t_inner_ty.clone(),
                        },
                    )
                }
                ExprKind::Prim { op, args, .. }
                    if op == "box-deref"
                        && args.len() == 1
                        && matches!(target_mode, Mode::Ref | Mode::Mut)
                        && t_bmode.is_none() =>
                {
                    let rv = self.fresh_sym("__rm");
                    (
                        rv.clone(),
                        target_mode,
                        RootWrap::LetView {
                            is_mut: target_mode == Mode::Mut,
                            var: rv,
                            view: ViewExpr::BoxDeref(Box::new(args[0].clone())),
                            ty: t_inner_ty.clone(),
                        },
                    )
                }
                _ => {
                    let rv = self.fresh_sym("__rm");
                    let bound_ty = t2.ty_ref().clone();
                    (
                        rv.clone(),
                        target_mode,
                        RootWrap::Let(rv, t2.clone(), bound_ty),
                    )
                }
            }
        };

        let saved_vars = self.vars.clone();
        match &root_wrap {
            RootWrap::None | RootWrap::Direct(_) => {}
            RootWrap::Let(rv, _, bty) => match bty {
                Type::Ref(inner) => {
                    self.bind_var(rv.clone(), Mode::Ref, (**inner).clone(), false, false);
                }
                Type::Mut(inner) => {
                    let m = if root_mode == Mode::Ref {
                        Mode::Ref
                    } else {
                        Mode::Mut
                    };
                    self.bind_var(rv.clone(), m, (**inner).clone(), false, false);
                }
                _ => {
                    self.bind_var(rv.clone(), Mode::Owned, bty.clone(), false, false);
                }
            },
            RootWrap::LetView {
                is_mut, var, ty, ..
            } => {
                let m = if *is_mut { Mode::Mut } else { Mode::Ref };
                self.bind_var(var.clone(), m, ty.clone(), false, false);
            }
        }

        let direct_expr = match &root_wrap {
            RootWrap::Direct(e) => Some(e.clone()),
            _ => None,
        };
        let cols = vec![MatchCol {
            var: root_var.clone(),
            mode: root_mode,
            ty: t_inner_ty.clone(),
            is_root: true,
            direct_expr,
        }];
        let rows: Vec<MatchRow> = arms
            .iter()
            .enumerate()
            .map(|(idx, a)| MatchRow {
                pats: vec![a.pat.clone()],
                guard: a.guard.clone(),
                bindings: Vec::new(),
                arm_idx: idx,
            })
            .collect();

        // Pass 1 (with optional 1-time retry if an untyped int arm defaulted to `i64`
        // before a later arm revealed a narrower/unsigned concrete integer type).
        let mut state = RichMatchState {
            arms,
            pre_elab_arm: pre_elab_arm.as_ref(),
            expected,
            res_ty: None,
            saw_untyped_int_default: false,
            retry_hint: None,
            leaf_budget: 256,
            match_loc: loc.clone(),
        };
        let compiled_res = self.compile_match_matrix(&cols, &rows, &mut state, &[]);
        let (compiled, final_ty) = match compiled_res {
            Ok(expr) => {
                if expected.is_none() {
                    if let Some(hint_ty) = state.retry_hint.clone() {
                        let mut state2 = RichMatchState {
                            arms,
                            pre_elab_arm: pre_elab_arm.as_ref(),
                            expected: Some(&hint_ty),
                            res_ty: None,
                            saw_untyped_int_default: false,
                            retry_hint: None,
                            leaf_budget: 256,
                            match_loc: loc.clone(),
                        };
                        let expr2 = match self.compile_match_matrix(&cols, &rows, &mut state2, &[])
                        {
                            Ok(e) => e,
                            Err(err) => {
                                self.vars = saved_vars;
                                return Err(err);
                            }
                        };
                        let ft = state2.res_ty.unwrap_or(Type::Never);
                        (expr2, ft)
                    } else {
                        let ft = state.res_ty.unwrap_or(Type::Never);
                        (expr, ft)
                    }
                } else {
                    let ft = state.res_ty.unwrap_or(Type::Never);
                    (expr, ft)
                }
            }
            Err(err) => {
                if expected.is_none() {
                    if let Some(hint_ty) = state.retry_hint.clone() {
                        let mut state2 = RichMatchState {
                            arms,
                            pre_elab_arm: pre_elab_arm.as_ref(),
                            expected: Some(&hint_ty),
                            res_ty: None,
                            saw_untyped_int_default: false,
                            retry_hint: None,
                            leaf_budget: 256,
                            match_loc: loc.clone(),
                        };
                        match self.compile_match_matrix(&cols, &rows, &mut state2, &[]) {
                            Ok(expr2) => {
                                let ft = state2.res_ty.unwrap_or(Type::Never);
                                (expr2, ft)
                            }
                            Err(err2) => {
                                self.vars = saved_vars;
                                return Err(err2);
                            }
                        }
                    } else {
                        self.vars = saved_vars;
                        return Err(err);
                    }
                } else {
                    self.vars = saved_vars;
                    return Err(err);
                }
            }
        };
        self.vars = saved_vars;

        if final_ty != Type::Never {
            check_expected(&final_ty, expected, loc, "match")?;
        }

        let wrapped = match root_wrap {
            RootWrap::None | RootWrap::Direct(_) => compiled,
            RootWrap::Let(rv, init, bty) => Expr::new(
                ExprKind::Let {
                    bindings: vec![LetBinding {
                        name: rv,
                        mode: Mode::Owned,
                        ty_ann: Some(bty),
                        init,
                    }],
                    kind: LetKind::Sequential,
                    body: Box::new(compiled),
                    drops: Vec::new(),
                },
                Some(final_ty),
                loc.clone(),
            ),
            RootWrap::LetView {
                is_mut, var, view, ..
            } => Expr::new(
                ExprKind::LetView {
                    is_mut,
                    names: vec![var],
                    view,
                    body: Box::new(compiled),
                },
                Some(final_ty),
                loc.clone(),
            ),
        };
        Ok(wrapped)
    }

    fn classify_ident_pattern(
        &self,
        raw: &str,
        bound: &str,
        variant: &Option<(KRef, String)>,
        const_ref: &Option<KRef>,
        ploc: &Loc,
        col: &MatchCol,
        arm: &RichMatchArm,
    ) -> Result<IdentPatClass, String> {
        match &col.ty {
            Type::Union(uref, _) => {
                if let Some((u2, orig)) = variant {
                    let (cr1, ud1) = self.env.lookup_union(uref).ok_or_else(|| {
                        format!(
                            "bedrock [elaborate]: {}: unknown union `{}`",
                            ploc, uref.name
                        )
                    })?;
                    let (cr2, ud2) = self.env.lookup_union(u2).ok_or_else(|| {
                        format!(
                            "bedrock [elaborate]: {}: unknown union `{}`",
                            ploc, u2.name
                        )
                    })?;
                    if !k_ref_same(&cr1, &cr2) {
                        return Err(format!(
                            "bedrock [elaborate]: {}: variant `{}` belongs to union `{}`, not `{}`",
                            ploc, raw, ud2.name, ud1.name
                        ));
                    }
                    let vd = ud1.variants.iter().find(|v| v.tag == *orig).ok_or_else(|| {
                        format!(
                            "bedrock [elaborate]: {}: unknown variant `{}` in union `{}`",
                            ploc, orig, ud1.name
                        )
                    })?;
                    if !vd.fields.is_empty() {
                        return Err(format!(
                            "bedrock [elaborate]: {}: variant `{}` has {} field(s), but pattern binds 0",
                            ploc,
                            orig,
                            vd.fields.len()
                        ));
                    }
                    return Ok(IdentPatClass::NullaryVariant(orig.clone()));
                }
                // Also resolve unimported variant tags directly against the scrutinee's union
                // (e.g. matching `None` on a returned `(Option T)` without explicit `(require bedrock/std/option)`).
                if let Some((_, ud1)) = self.env.lookup_union(uref) {
                    if let Some(vd) = ud1.variants.iter().find(|v| v.tag == raw) {
                        if !vd.fields.is_empty() {
                            return Err(format!(
                                "bedrock [elaborate]: {}: variant `{}` has {} field(s), but pattern binds 0",
                                ploc,
                                raw,
                                vd.fields.len()
                            ));
                        }
                        return Ok(IdentPatClass::NullaryVariant(raw.to_string()));
                    }
                }
                if col.is_root
                    && raw.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                    && !expr_mentions_var(&arm.body, bound)
                    && arm
                        .guard
                        .as_ref()
                        .map_or(true, |g| !expr_mentions_var(g, bound))
                {
                    return Err(format!(
                        "bedrock [elaborate]: {}: unknown variant `{}` in union `{}`",
                        ploc, raw, uref.name
                    ));
                }
                Ok(IdentPatClass::Bind(bound.to_string()))
            }
            Type::Int(w, signed) => {
                if let Some(cref) = const_ref {
                    let (_, cdecl) = self.env.lookup_const(cref).ok_or_else(|| {
                        format!(
                            "bedrock [elaborate]: {}: unknown constant `{}` in match pattern",
                            ploc, cref.name
                        )
                    })?;
                    if !cdecl.ty.is_int() {
                        return Err(format!(
                            "bedrock [elaborate]: {}: match constant `{}` has type `{}`, expected `{}`",
                            ploc, cref.name, cdecl.ty, col.ty
                        ));
                    }
                    let ExprKind::Int(v) = cdecl.init.kind else {
                        return Err(format!(
                            "bedrock [elaborate]: {}: match constant `{}` did not fold to an integer literal",
                            ploc, cref.name
                        ));
                    };
                    check_pat_int_range(v, *w, *signed, &col.ty, ploc)?;
                    return Ok(IdentPatClass::IntLit(v));
                }
                if variant.is_some() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: variant pattern `{}` cannot match integer type `{}`",
                        ploc, raw, col.ty
                    ));
                }
                Ok(IdentPatClass::Bind(bound.to_string()))
            }
            Type::Bool => {
                if let Some(cref) = const_ref {
                    let (_, cdecl) = self.env.lookup_const(cref).ok_or_else(|| {
                        format!(
                            "bedrock [elaborate]: {}: unknown constant `{}` in match pattern",
                            ploc, cref.name
                        )
                    })?;
                    if cdecl.ty != Type::Bool {
                        return Err(format!(
                            "bedrock [elaborate]: {}: match constant `{}` has type `{}`, expected `bool`",
                            ploc, cref.name, cdecl.ty
                        ));
                    }
                    let ExprKind::Bool(b) = cdecl.init.kind else {
                        return Err(format!(
                            "bedrock [elaborate]: {}: match constant `{}` did not fold to a boolean literal",
                            ploc, cref.name
                        ));
                    };
                    return Ok(IdentPatClass::BoolLit(b));
                }
                if variant.is_some() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: variant pattern `{}` cannot match `bool`",
                        ploc, raw
                    ));
                }
                Ok(IdentPatClass::Bind(bound.to_string()))
            }
            _ => {
                if variant.is_some() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: variant pattern `{}` cannot match type `{}`",
                        ploc, raw, col.ty
                    ));
                }
                if const_ref.is_some() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: constant pattern `{}` cannot match type `{}`",
                        ploc, raw, col.ty
                    ));
                }
                Ok(IdentPatClass::Bind(bound.to_string()))
            }
        }
    }

    fn pat_is_wild_or_bind(&self, pat: &MatchPat, col: &MatchCol, arm: &RichMatchArm) -> Result<Option<Option<String>>, String> {
        match pat {
            MatchPat::Wild => Ok(Some(None)),
            MatchPat::Ident {
                raw,
                bound,
                variant,
                const_ref,
                loc,
            } => match self.classify_ident_pattern(raw, bound, variant, const_ref, loc, col, arm)? {
                IdentPatClass::Bind(b) => Ok(Some(Some(b))),
                IdentPatClass::NullaryVariant(_)
                | IdentPatClass::IntLit(_)
                | IdentPatClass::BoolLit(_) => Ok(None),
            },
            _ => Ok(None),
        }
    }

    fn col_scalar_val(col: &MatchCol, loc: &Loc) -> Expr {
        let vexpr = Expr::new(
            ExprKind::Var {
                name: col.var.clone(),
                top_ref: None,
            },
            Some(col.ty.clone()),
            loc.clone(),
        );
        if col.mode == Mode::Owned {
            vexpr
        } else {
            Expr::new(
                ExprKind::Prim {
                    op: "deref".to_string(),
                    type_arg: None,
                    order: None,
                    args: vec![vexpr],
                },
                Some(col.ty.clone()),
                loc.clone(),
            )
        }
    }

    fn expand_or_in_col(
        rows: &[MatchRow],
        col_idx: usize,
        budget: &mut usize,
        loc: &Loc,
    ) -> Result<Vec<MatchRow>, String> {
        let mut out = Vec::with_capacity(rows.len());
        fn push_expanded(
            row: &MatchRow,
            pat: &MatchPat,
            col_idx: usize,
            out: &mut Vec<MatchRow>,
            budget: &mut usize,
            loc: &Loc,
        ) -> Result<(), String> {
            match pat {
                MatchPat::Or(alts, _) => {
                    for a in alts {
                        push_expanded(row, a, col_idx, out, budget, loc)?;
                    }
                    Ok(())
                }
                other => {
                    if *budget == 0 {
                        return Err(format!(
                            "bedrock [elaborate]: {}: rich `match` pattern expansion exceeded complexity budget",
                            loc
                        ));
                    }
                    *budget -= 1;
                    let mut nr = row.clone();
                    nr.pats[col_idx] = other.clone();
                    out.push(nr);
                    Ok(())
                }
            }
        }
        for r in rows {
            if matches!(r.pats[col_idx], MatchPat::Or(_, _)) {
                push_expanded(r, &r.pats[col_idx], col_idx, &mut out, budget, loc)?;
            } else {
                out.push(r.clone());
            }
        }
        Ok(out)
    }

    fn compile_match_matrix(
        &mut self,
        cols: &[MatchCol],
        rows: &[MatchRow],
        state: &mut RichMatchState<'_>,
        ctx_path: &[String],
    ) -> Result<Expr, String> {
        if rows.is_empty() {
            let under = if ctx_path.is_empty() {
                String::new()
            } else {
                format!(" (under `{}`)", ctx_path.join(" -> "))
            };
            return Err(format!(
                "bedrock [elaborate]: {}: non-exhaustive match{}: add a wildcard `_` or missing case",
                state.match_loc, under
            ));
        }

        // Find the first column where row 0 has a non-wildcard/non-binding pattern.
        let mut split_col: Option<usize> = None;
        let mut row0_binds: Vec<(String, usize)> = Vec::new();
        let row0_arm = &state.arms[rows[0].arm_idx];
        for (c_idx, pat) in rows[0].pats.iter().enumerate() {
            match self.pat_is_wild_or_bind(pat, &cols[c_idx], row0_arm)? {
                Some(Some(bname)) => row0_binds.push((bname, c_idx)),
                Some(None) => {}
                None => {
                    split_col = Some(c_idx);
                    break;
                }
            }
        }

        // Base case: row 0 matches all remaining columns unconditionally (modulo guard).
        if split_col.is_none() {
            if state.leaf_budget == 0 {
                return Err(format!(
                    "bedrock [elaborate]: {}: rich `match` decision tree exceeded leaf budget",
                    state.match_loc
                ));
            }
            state.leaf_budget -= 1;

            let row0 = &rows[0];
            let arm = &state.arms[row0.arm_idx];

            // Pre-elaborated arm (used for `let-else` fallback `else_br`).
            if let Some((pre_idx, pre_expr)) = state.pre_elab_arm {
                if row0.arm_idx == *pre_idx && row0.guard.is_none() {
                    let at = pre_expr.ty_ref().clone();
                    state.res_ty = Some(match state.res_ty.take() {
                        Some(prev) => reconcile_types(&prev, &at, &arm.loc)?,
                        None => at,
                    });
                    return Ok(pre_expr.clone());
                }
            }

            let mut all_bindings = row0.bindings.clone();
            for (bname, c_idx) in row0_binds {
                all_bindings.push(PatBinding::Var {
                    pat_var: bname,
                    col_var: cols[c_idx].var.clone(),
                    mode: cols[c_idx].mode,
                    ty: cols[c_idx].ty.clone(),
                });
            }

            // Build rename map (pat_var -> col_var) and any reconstructed owned bindings.
            let mut ren: HashMap<String, String> = HashMap::new();
            let mut rebuilt: Vec<(String, Expr, Type)> = Vec::new();
            for b in &all_bindings {
                match b {
                    PatBinding::Var {
                        pat_var, col_var, ..
                    } => {
                        if pat_var != "_" && pat_var != col_var {
                            ren.insert(pat_var.clone(), col_var.clone());
                        }
                    }
                    PatBinding::Rebuilt { pat_var, expr, ty } => {
                        if pat_var != "_" {
                            rebuilt.push((pat_var.clone(), expr.clone(), ty.clone()));
                        }
                    }
                }
            }

            // Helper to run an elaboration closure with bound pattern modes active.
            let saved_vars = self.vars.clone();
            for (rv, _, rty) in &rebuilt {
                self.bind_var(rv.clone(), Mode::Owned, rty.clone(), false, false);
            }

            // Guarded arm: elaborate guard with non-scalar bindings narrowed to `Ref`,
            // and reject any move or mutable borrow of a pattern binding inside `#:when`.
            if let Some(ref guard_raw) = row0.guard {
                let guard_sub = subst_vars_in_expr(guard_raw, &ren);
                let saved_for_guard = self.vars.clone();
                let mut guard_ref_vars: HashSet<String> = HashSet::new();
                for b in &all_bindings {
                    match b {
                        PatBinding::Var { col_var, ty, .. } => {
                            let is_prim_scalar = matches!(
                                ty,
                                Type::Int(_, _) | Type::Bool | Type::F64 | Type::Unit
                            );
                            if !is_prim_scalar {
                                guard_ref_vars.insert(col_var.clone());
                                if let Some(vb) = self.vars.get_mut(col_var) {
                                    vb.mode = Mode::Ref;
                                }
                            }
                        }
                        PatBinding::Rebuilt { pat_var, ty, .. } => {
                            let is_prim_scalar = matches!(
                                ty,
                                Type::Int(_, _) | Type::Bool | Type::F64 | Type::Unit
                            );
                            if !is_prim_scalar {
                                guard_ref_vars.insert(pat_var.clone());
                                if let Some(vb) = self.vars.get_mut(pat_var) {
                                    vb.mode = Mode::Ref;
                                }
                            }
                        }
                    }
                }
                let g_res = self.elab_expr(&guard_sub, Some(&Type::Bool));
                self.vars = saved_for_guard;
                let g2 = match g_res {
                    Ok(g) => g,
                    Err(e) => {
                        self.vars = saved_vars;
                        return Err(e);
                    }
                };
                if let Err(e) = check_guard_no_move_or_mut(&g2, &guard_ref_vars, self.env) {
                    self.vars = saved_vars;
                    return Err(e);
                }

                // Narrow any `Ref` bindings for body elaboration (e.g. `match #:ref (tmp)`).
                let saved_for_body = self.vars.clone();
                for b in &all_bindings {
                    if let PatBinding::Var { col_var, mode, .. } = b {
                        if *mode == Mode::Ref {
                            if let Some(vb) = self.vars.get_mut(col_var) {
                                vb.mode = Mode::Ref;
                            }
                        }
                    }
                }
                let body_sub = subst_vars_in_expr(&arm.body, &ren);
                let arm_is_untyped_int =
                    state.expected.is_none() && self.is_untyped_int_expr(&body_sub);
                let arm_exp = state
                    .expected
                    .or_else(|| state.res_ty.as_ref().filter(|t| **t != Type::Never));
                let then_res = self.elab_expr(&body_sub, arm_exp);
                self.vars = saved_for_body;
                let mut then2 = match then_res {
                    Ok(e) => e,
                    Err(e) => {
                        self.vars = saved_vars;
                        return Err(e);
                    }
                };
                if arm_is_untyped_int && state.res_ty.is_none() {
                    state.saw_untyped_int_default = true;
                }
                let then_ty = then2.ty_ref().clone();
                self.reconcile_rich_arm_ty(state, &then_ty, arm_is_untyped_int, &arm.loc)?;
                // Restore outer vars before compiling fallback rows (else branch).
                self.vars = saved_vars;

                let else2 = self.compile_match_matrix(cols, &rows[1..], state, ctx_path)?;
                let if_ty = reconcile_types(then2.ty_ref(), else2.ty_ref(), &arm.loc)?;
                // If rebuilt bindings were needed for this arm, wrap `then` (or both if guard used them).
                if !rebuilt.is_empty() {
                    // Guard may reference rebuilt bindings, so wrap the whole `If` in the `Let`
                    // ONLY when `else` does not move the underlying fields — actually rebuilt bindings
                    // consume the union's fields, so for guarded arms with rebuilt bindings, reject
                    // cleanly (guarded fallback binding after owned destructure).
                    let _ = &mut then2;
                    return Err(format!(
                        "bedrock [elaborate]: {}: cannot use `#:when` guard on a catch-all binding after destructuring an owned non-copyable value; use `#:ref` or match variants explicitly",
                        arm.loc
                    ));
                }
                return Ok(Expr::new(
                    ExprKind::If {
                        cond: Box::new(g2),
                        then_br: Box::new(then2),
                        else_br: Box::new(else2),
                    },
                    Some(if_ty),
                    arm.loc.clone(),
                ));
            }

            // Unguarded leaf arm: narrow `Ref` column bindings if needed and elaborate body.
            for b in &all_bindings {
                if let PatBinding::Var { col_var, mode, .. } = b {
                    if *mode == Mode::Ref {
                        if let Some(vb) = self.vars.get_mut(col_var) {
                            vb.mode = Mode::Ref;
                        }
                    }
                }
            }
            let body_sub = subst_vars_in_expr(&arm.body, &ren);
            let arm_is_untyped_int =
                state.expected.is_none() && self.is_untyped_int_expr(&body_sub);
            let arm_exp = state
                .expected
                .or_else(|| state.res_ty.as_ref().filter(|t| **t != Type::Never));
            let body_res = self.elab_expr(&body_sub, arm_exp);
            self.vars = saved_vars;
            let mut body2 = body_res?;
            if arm_is_untyped_int && state.res_ty.is_none() {
                state.saw_untyped_int_default = true;
            }
            let bty = body2.ty_ref().clone();
            self.reconcile_rich_arm_ty(state, &bty, arm_is_untyped_int, &arm.loc)?;
            for (rv, rexpr, rty) in rebuilt.into_iter().rev() {
                body2 = Expr::new(
                    ExprKind::Let {
                        bindings: vec![LetBinding {
                            name: rv,
                            mode: Mode::Owned,
                            ty_ann: Some(rty),
                            init: rexpr,
                        }],
                        kind: LetKind::Sequential,
                        body: Box::new(body2),
                        drops: Vec::new(),
                    },
                    Some(bty.clone()),
                    arm.loc.clone(),
                );
            }
            return Ok(body2);
        }

        // Recursive step: split on column `j`.
        let j = split_col.unwrap();
        let rows = Self::expand_or_in_col(rows, j, &mut state.leaf_budget, &state.match_loc)?;
        let col = cols[j].clone();

        match &col.ty {
            Type::Union(uref, targs) => {
                let (cr, udecl) = self.env.lookup_union(uref).ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: unknown union `{}`",
                        state.match_loc, uref.name
                    )
                })?;
                if let Some(pkg) = self.foreign_opaque_union(&cr) {
                    return Err(format!(
                        "bedrock [package]: {}: cannot pattern-match opaque union `{}` outside its defining package `{}` (use its public API)",
                        state.match_loc, udecl.name, pkg
                    ));
                }
                let udecl = udecl.clone();
                let tenv: HashMap<String, Type> = udecl
                    .forall
                    .iter()
                    .cloned()
                    .zip(targs.iter().cloned())
                    .collect();

                // Validate all patterns in column `j` and collect mentioned variant tags in source order.
                let mut mentioned: Vec<String> = Vec::new();
                let mut mentioned_set: HashSet<String> = HashSet::new();
                let mut row_classes: Vec<UnionColClass> = Vec::with_capacity(rows.len());
                for r in &rows {
                    let r_arm = &state.arms[r.arm_idx];
                    match &r.pats[j] {
                        MatchPat::Wild => row_classes.push(UnionColClass::Wild),
                        MatchPat::Ident {
                            raw,
                            bound,
                            variant,
                            const_ref,
                            loc,
                        } => match self.classify_ident_pattern(
                            raw, bound, variant, const_ref, loc, &col, r_arm,
                        )? {
                            IdentPatClass::NullaryVariant(tag) => {
                                if mentioned_set.insert(tag.clone()) {
                                    mentioned.push(tag.clone());
                                }
                                row_classes.push(UnionColClass::Variant(tag, Vec::new()));
                            }
                            IdentPatClass::Bind(b) => row_classes.push(UnionColClass::Bind(b)),
                            _ => unreachable!(),
                        },
                        MatchPat::Ctor {
                            name,
                            variant,
                            args,
                            loc,
                            ..
                        } => {
                            let tag = if let Some((u2, orig)) = variant {
                                let (cr2, ud2) = self.env.lookup_union(u2).ok_or_else(|| {
                                    format!(
                                        "bedrock [elaborate]: {}: unknown union `{}`",
                                        loc, u2.name
                                    )
                                })?;
                                if !k_ref_same(&cr, &cr2) {
                                    // If another union in scope has the same tag name (e.g. local `Ok` vs `Result::Ok`),
                                    // allow matching `udecl`'s variant with the same tag name!
                                    if udecl.variants.iter().any(|v| v.tag == *name) {
                                        name.clone()
                                    } else {
                                        return Err(format!(
                                            "bedrock [elaborate]: {}: variant `{}` belongs to union `{}`, not `{}`",
                                            loc, name, ud2.name, udecl.name
                                        ));
                                    }
                                } else {
                                    orig.clone()
                                }
                            } else if udecl.variants.iter().any(|v| v.tag == *name) {
                                name.clone()
                            } else {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: unknown variant `{}` in union `{}`",
                                    loc, name, udecl.name
                                ));
                            };
                            let vd = udecl.variants.iter().find(|v| v.tag == tag).ok_or_else(|| {
                                format!(
                                    "bedrock [elaborate]: {}: unknown variant `{}` in union `{}`",
                                    loc, tag, udecl.name
                                )
                            })?;
                            if args.len() != vd.fields.len() {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: variant `{}` has {} field(s), but pattern binds {}",
                                    loc,
                                    tag,
                                    vd.fields.len(),
                                    args.len()
                                ));
                            }
                            if mentioned_set.insert(tag.clone()) {
                                mentioned.push(tag.clone());
                            }
                            row_classes.push(UnionColClass::Variant(tag, args.clone()));
                        }
                        other => {
                            return Err(format!(
                                "bedrock [elaborate]: {}: pattern cannot match union `{}`",
                                pat_loc(other, &r_arm.loc),
                                udecl.name
                            ));
                        }
                    }
                }

                let unmentioned: Vec<&KVariant> = udecl
                    .variants
                    .iter()
                    .filter(|v| !mentioned_set.contains(&v.tag))
                    .collect();
                let col_is_resource = self.env.layout(8).is_resource(&col.ty);
                let col_is_linear = col.mode == Mode::Owned && self.env.layout(8).is_linear(&col.ty);

                // If `col` is an owned linear union, we cannot emit a wildcard `_` arm
                // (ownership.rs rejects discarding owned linear unions via `_`), so expand
                // all remaining variants explicitly.
                let tags_to_emit: Vec<String> = if col_is_linear && !unmentioned.is_empty() {
                    let mut all = mentioned.clone();
                    for v in &unmentioned {
                        all.push(v.tag.clone());
                    }
                    all
                } else {
                    mentioned.clone()
                };
                let emit_default_arm = !col_is_linear && !unmentioned.is_empty();

                let mut match_arms: Vec<MatchArm> = Vec::new();
                let mut arm_res_ty: Option<Type> = None;

                for tag in &tags_to_emit {
                    let vd = udecl.variants.iter().find(|v| v.tag == *tag).unwrap();
                    let mut fvars = Vec::with_capacity(vd.fields.len());
                    let mut fmodes = Vec::with_capacity(vd.fields.len());
                    let mut ftypes = Vec::with_capacity(vd.fields.len());
                    let mut sub_cols: Vec<MatchCol> = Vec::with_capacity(cols.len() - 1 + vd.fields.len());

                    let saved = self.vars.clone();
                    for (fi, f) in vd.fields.iter().enumerate() {
                        let fv = self.fresh_sym(&format!("__mf{}", fi));
                        let fty = f.ty.subst_types(&tenv);
                        let (eff_mode, eff_ty) = match &fty {
                            Type::Ref(inner) => (Mode::Ref, (**inner).clone()),
                            Type::Mut(inner) => {
                                let m = if col.mode == Mode::Ref {
                                    Mode::Ref
                                } else {
                                    Mode::Mut
                                };
                                (m, (**inner).clone())
                            }
                            _ => (col.mode, fty.clone()),
                        };
                        self.bind_var(fv.clone(), eff_mode, eff_ty.clone(), false, false);
                        sub_cols.push(MatchCol {
                            var: fv.clone(),
                            mode: eff_mode,
                            ty: eff_ty,
                            is_root: false,
                            direct_expr: None,
                        });
                        fvars.push(fv);
                        fmodes.push(col.mode);
                        ftypes.push(fty);
                    }
                    for (ci, c) in cols.iter().enumerate() {
                        if ci != j {
                            sub_cols.push(c.clone());
                        }
                    }

                    let mut sub_rows: Vec<MatchRow> = Vec::new();
                    for (r, rc) in rows.iter().zip(row_classes.iter()) {
                        match rc {
                            UnionColClass::Variant(rtag, rargs) if rtag == tag => {
                                let mut npats = rargs.clone();
                                for (ci, p) in r.pats.iter().enumerate() {
                                    if ci != j {
                                        npats.push(p.clone());
                                    }
                                }
                                sub_rows.push(MatchRow {
                                    pats: npats,
                                    guard: r.guard.clone(),
                                    bindings: r.bindings.clone(),
                                    arm_idx: r.arm_idx,
                                });
                            }
                            UnionColClass::Wild => {
                                let mut npats = vec![MatchPat::Wild; vd.fields.len()];
                                for (ci, p) in r.pats.iter().enumerate() {
                                    if ci != j {
                                        npats.push(p.clone());
                                    }
                                }
                                sub_rows.push(MatchRow {
                                    pats: npats,
                                    guard: r.guard.clone(),
                                    bindings: r.bindings.clone(),
                                    arm_idx: r.arm_idx,
                                });
                            }
                            UnionColClass::Bind(bname) => {
                                let mut npats = vec![MatchPat::Wild; vd.fields.len()];
                                for (ci, p) in r.pats.iter().enumerate() {
                                    if ci != j {
                                        npats.push(p.clone());
                                    }
                                }
                                let mut nbinds = r.bindings.clone();
                                if col.mode == Mode::Owned && col_is_resource {
                                    // Reconstruct the owned union value from the bound field temps
                                    // so fallback arms like `[other (consume other)]` remain sound!
                                    let field_exprs: Vec<Expr> = fvars
                                        .iter()
                                        .zip(ftypes.iter())
                                        .map(|(fv, ft)| {
                                            Expr::new(
                                                ExprKind::Var {
                                                    name: fv.clone(),
                                                    top_ref: None,
                                                },
                                                Some(ft.clone()),
                                                state.match_loc.clone(),
                                            )
                                        })
                                        .collect();
                                    let rebuilt_expr = Expr::new(
                                        ExprKind::UnionMake {
                                            union_ref: cr,
                                            type_args: targs.clone(),
                                            tag: tag.clone(),
                                            field_exprs,
                                        },
                                        Some(col.ty.clone()),
                                        state.match_loc.clone(),
                                    );
                                    nbinds.push(PatBinding::Rebuilt {
                                        pat_var: bname.clone(),
                                        expr: rebuilt_expr,
                                        ty: col.ty.clone(),
                                    });
                                } else if col.mode == Mode::Mut {
                                    self.vars = saved;
                                    return Err(format!(
                                        "bedrock [elaborate]: {}: cannot bind whole mutable union `{}` in fallback arm after destructuring another arm; use `_` or match variants explicitly",
                                        state.arms[r.arm_idx].loc, bname
                                    ));
                                } else {
                                    nbinds.push(PatBinding::Var {
                                        pat_var: bname.clone(),
                                        col_var: col.var.clone(),
                                        mode: col.mode,
                                        ty: col.ty.clone(),
                                    });
                                }
                                sub_rows.push(MatchRow {
                                    pats: npats,
                                    guard: r.guard.clone(),
                                    bindings: nbinds,
                                    arm_idx: r.arm_idx,
                                });
                            }
                            UnionColClass::Variant(_, _) => {}
                        }
                    }

                    let mut next_path = ctx_path.to_vec();
                    next_path.push(tag.clone());
                    let body_res = self.compile_match_matrix(&sub_cols, &sub_rows, state, &next_path);
                    self.vars = saved;
                    let arm_body = body_res?;
                    let at = arm_body.ty_ref().clone();
                    arm_res_ty = Some(match arm_res_ty {
                        Some(prev) => reconcile_types(&prev, &at, &state.match_loc)?,
                        None => at,
                    });
                    match_arms.push(MatchArm {
                        tag: Some(tag.clone()),
                        vars: fvars,
                        var_modes: fmodes,
                        var_types: ftypes,
                        body: arm_body,
                        drops: Vec::new(),
                        loc: state.match_loc.clone(),
                    });
                }

                if emit_default_arm {
                    let mut def_cols = Vec::with_capacity(cols.len() - 1);
                    for (ci, c) in cols.iter().enumerate() {
                        if ci != j {
                            def_cols.push(c.clone());
                        }
                    }
                    let mut def_rows = Vec::new();
                    for (r, rc) in rows.iter().zip(row_classes.iter()) {
                        match rc {
                            UnionColClass::Wild => {
                                let mut npats = Vec::with_capacity(r.pats.len() - 1);
                                for (ci, p) in r.pats.iter().enumerate() {
                                    if ci != j {
                                        npats.push(p.clone());
                                    }
                                }
                                def_rows.push(MatchRow {
                                    pats: npats,
                                    guard: r.guard.clone(),
                                    bindings: r.bindings.clone(),
                                    arm_idx: r.arm_idx,
                                });
                            }
                            UnionColClass::Bind(bname) => {
                                if col.mode == Mode::Owned && col_is_resource {
                                    // For unmentioned variants in a wildcard arm, we cannot
                                    // reconstruct `col` because `_` does not unpack fields.
                                    // Expand unmentioned variants individually instead!
                                    // Handle cleanly by returning a clear message or expanding:
                                    // (Handled below by checking `has_owned_bind`!)
                                    return Err(format!(
                                        "bedrock [elaborate]: {}: catch-all binding `{}` on owned non-copyable union `{}` cannot follow destructured arms; use `#:ref` or match remaining variants explicitly",
                                        state.arms[r.arm_idx].loc, bname, udecl.name
                                    ));
                                }
                                if col.mode == Mode::Mut {
                                    return Err(format!(
                                        "bedrock [elaborate]: {}: catch-all binding `{}` on mutable union `{}` cannot follow destructured arms; use `_` or match remaining variants explicitly",
                                        state.arms[r.arm_idx].loc, bname, udecl.name
                                    ));
                                }
                                let mut npats = Vec::with_capacity(r.pats.len() - 1);
                                for (ci, p) in r.pats.iter().enumerate() {
                                    if ci != j {
                                        npats.push(p.clone());
                                    }
                                }
                                let mut nbinds = r.bindings.clone();
                                nbinds.push(PatBinding::Var {
                                    pat_var: bname.clone(),
                                    col_var: col.var.clone(),
                                    mode: col.mode,
                                    ty: col.ty.clone(),
                                });
                                def_rows.push(MatchRow {
                                    pats: npats,
                                    guard: r.guard.clone(),
                                    bindings: nbinds,
                                    arm_idx: r.arm_idx,
                                });
                            }
                            UnionColClass::Variant(_, _) => {}
                        }
                    }
                    if def_rows.is_empty() {
                        let missing = &unmentioned[0].tag;
                        let under = if ctx_path.is_empty() {
                            String::new()
                        } else {
                            format!(" (under `{}`)", ctx_path.join(" -> "))
                        };
                        return Err(format!(
                            "bedrock [elaborate]: {}: non-exhaustive match on union `{}`{}: missing variant `{}`",
                            state.match_loc, udecl.name, under, missing
                        ));
                    }
                    let def_body = self.compile_match_matrix(&def_cols, &def_rows, state, ctx_path)?;
                    let dt = def_body.ty_ref().clone();
                    arm_res_ty = Some(match arm_res_ty {
                        Some(prev) => reconcile_types(&prev, &dt, &state.match_loc)?,
                        None => dt,
                    });
                    match_arms.push(MatchArm {
                        tag: None,
                        vars: Vec::new(),
                        var_modes: Vec::new(),
                        var_types: Vec::new(),
                        body: def_body,
                        drops: Vec::new(),
                        loc: state.match_loc.clone(),
                    });
                }

                let target_expr = col.direct_expr.clone().unwrap_or_else(|| {
                    Expr::new(
                        ExprKind::Var {
                            name: col.var.clone(),
                            top_ref: None,
                        },
                        Some(col.ty.clone()),
                        state.match_loc.clone(),
                    )
                });
                Ok(Expr::new(
                    ExprKind::Match {
                        target: Box::new(target_expr),
                        target_mode: col.mode,
                        arms: match_arms,
                    },
                    Some(arm_res_ty.unwrap_or(Type::Never)),
                    state.match_loc.clone(),
                ))
            }

            Type::Struct(sref, targs) => {
                let (cr, sdecl) = self.env.lookup_struct(sref).ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: unknown struct `{}`",
                        state.match_loc, sref.name
                    )
                })?;
                if let Some(pkg) = self.foreign_opaque_struct(&cr) {
                    return Err(format!(
                        "bedrock [package]: {}: cannot pattern-match opaque struct `{}` outside its defining package `{}`",
                        state.match_loc, sdecl.name, pkg
                    ));
                }
                let sdecl = sdecl.clone();
                if matches!(sdecl.layout, StructLayoutKind::Opaque | StructLayoutKind::Union) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: cannot pattern-match `#:layout {:?}` struct `{}`",
                        state.match_loc, sdecl.layout, sdecl.name
                    ));
                }
                let tenv: HashMap<String, Type> = sdecl
                    .forall
                    .iter()
                    .cloned()
                    .zip(targs.iter().cloned())
                    .collect();

                let mut sub_rows: Vec<MatchRow> = Vec::with_capacity(rows.len());
                let mut fvars = Vec::with_capacity(sdecl.fields.len());
                let mut ftypes = Vec::with_capacity(sdecl.fields.len());
                let mut sub_cols = Vec::with_capacity(cols.len() - 1 + sdecl.fields.len());

                let col_is_resource = self.env.layout(8).is_resource(&col.ty);
                if col.mode == Mode::Owned && col_is_resource {
                    if sdecl.drop_fn.is_some() {
                        return Err(format!(
                            "bedrock [elaborate]: {}: cannot destructure `#:drop` struct `{}` by value in `match`; use `#:ref` or `#:mut`",
                            state.match_loc, sdecl.name
                        ));
                    }
                    if sdecl.linear && cr.mod_path.as_deref() != Some(self.env.mod_path.as_str()) {
                        return Err(format!(
                            "bedrock [elaborate]: {}: cannot destructure `#:linear` struct `{}` outside its defining module",
                            state.match_loc, sdecl.name
                        ));
                    }
                }

                let saved = self.vars.clone();
                for (fi, f) in sdecl.fields.iter().enumerate() {
                    let fv = self.fresh_sym(&format!("__sf{}", fi));
                    let fty = f.ty.subst_types(&tenv);
                    self.bind_var(fv.clone(), col.mode, fty.clone(), false, false);
                    sub_cols.push(MatchCol {
                        var: fv.clone(),
                        mode: col.mode,
                        ty: fty.clone(),
                        is_root: false,
                        direct_expr: None,
                    });
                    fvars.push(fv);
                    ftypes.push(fty);
                }
                for (ci, c) in cols.iter().enumerate() {
                    if ci != j {
                        sub_cols.push(c.clone());
                    }
                }

                for r in &rows {
                    let r_arm = &state.arms[r.arm_idx];
                    match &r.pats[j] {
                        MatchPat::Wild => {
                            let mut npats = vec![MatchPat::Wild; sdecl.fields.len()];
                            for (ci, p) in r.pats.iter().enumerate() {
                                if ci != j {
                                    npats.push(p.clone());
                                }
                            }
                            sub_rows.push(MatchRow {
                                pats: npats,
                                guard: r.guard.clone(),
                                bindings: r.bindings.clone(),
                                arm_idx: r.arm_idx,
                            });
                        }
                        MatchPat::Ident {
                            raw,
                            bound,
                            variant,
                            const_ref,
                            loc,
                        } => {
                            let IdentPatClass::Bind(bname) = self.classify_ident_pattern(
                                raw, bound, variant, const_ref, loc, &col, r_arm,
                            )? else {
                                unreachable!()
                            };
                            if (col.mode == Mode::Owned && col_is_resource)
                                || col.mode == Mode::Mut
                            {
                                self.vars = saved;
                                return Err(format!(
                                    "bedrock [elaborate]: {}: cannot bind whole struct `{}` after destructuring its fields in `match`; use `#:ref` or `_`",
                                    loc, bname
                                ));
                            }
                            let mut npats = vec![MatchPat::Wild; sdecl.fields.len()];
                            for (ci, p) in r.pats.iter().enumerate() {
                                if ci != j {
                                    npats.push(p.clone());
                                }
                            }
                            let mut nbinds = r.bindings.clone();
                            nbinds.push(PatBinding::Var {
                                pat_var: bname,
                                col_var: col.var.clone(),
                                mode: col.mode,
                                ty: col.ty.clone(),
                            });
                            sub_rows.push(MatchRow {
                                pats: npats,
                                guard: r.guard.clone(),
                                bindings: nbinds,
                                arm_idx: r.arm_idx,
                            });
                        }
                        MatchPat::Ctor {
                            name,
                            struct_ref,
                            args,
                            loc,
                            ..
                        } => {
                            let Some(sr2) = struct_ref else {
                                self.vars = saved;
                                return Err(format!(
                                    "bedrock [elaborate]: {}: expected struct pattern `{}`, got `{}`",
                                    loc, sdecl.name, name
                                ));
                            };
                            let (cr2, sd2) = self.env.lookup_struct(sr2).ok_or_else(|| {
                                format!("bedrock [elaborate]: {}: unknown struct `{}`", loc, name)
                            })?;
                            if !k_ref_same(&cr, &cr2) {
                                self.vars = saved;
                                return Err(format!(
                                    "bedrock [elaborate]: {}: struct pattern `{}` does not match `{}`",
                                    loc, sd2.name, sdecl.name
                                ));
                            }
                            if args.len() != sdecl.fields.len() {
                                self.vars = saved;
                                return Err(format!(
                                    "bedrock [elaborate]: {}: struct `{}` has {} field(s), but pattern binds {}",
                                    loc,
                                    sdecl.name,
                                    sdecl.fields.len(),
                                    args.len()
                                ));
                            }
                            let mut npats = args.clone();
                            for (ci, p) in r.pats.iter().enumerate() {
                                if ci != j {
                                    npats.push(p.clone());
                                }
                            }
                            sub_rows.push(MatchRow {
                                pats: npats,
                                guard: r.guard.clone(),
                                bindings: r.bindings.clone(),
                                arm_idx: r.arm_idx,
                            });
                        }
                        other => {
                            self.vars = saved;
                            return Err(format!(
                                "bedrock [elaborate]: {}: pattern cannot match struct `{}`",
                                pat_loc(other, &r_arm.loc),
                                sdecl.name
                            ));
                        }
                    }
                }

                let mut next_path = ctx_path.to_vec();
                next_path.push(sdecl.name.clone());
                let body_res = self.compile_match_matrix(&sub_cols, &sub_rows, state, &next_path);
                self.vars = saved;
                let body = body_res?;
                let bty = body.ty_ref().clone();

                let target_expr = Expr::new(
                    ExprKind::Var {
                        name: col.var.clone(),
                        top_ref: None,
                    },
                    Some(col.ty.clone()),
                    state.match_loc.clone(),
                );

                if col.mode == Mode::Owned && col_is_resource {
                    Ok(Expr::new(
                        ExprKind::DestructStruct {
                            struct_ref: cr,
                            type_args: targs.clone(),
                            fields: fvars,
                            field_types: ftypes,
                            target: Box::new(target_expr),
                            body: Box::new(body),
                            drops: Vec::new(),
                        },
                        Some(bty),
                        state.match_loc.clone(),
                    ))
                } else if col.mode == Mode::Owned {
                    // Copy struct: bind each field via sequential `Let`.
                    let bindings: Vec<LetBinding> = fvars
                        .into_iter()
                        .zip(sdecl.fields.iter())
                        .zip(ftypes.into_iter())
                        .map(|((fv, sf), ft)| LetBinding {
                            name: fv,
                            mode: Mode::Owned,
                            ty_ann: Some(ft.clone()),
                            init: Expr::new(
                                ExprKind::Field {
                                    target: Box::new(target_expr.clone()),
                                    field_name: sf.name.clone(),
                                },
                                Some(ft),
                                state.match_loc.clone(),
                            ),
                        })
                        .collect();
                    Ok(Expr::new(
                        ExprKind::Let {
                            bindings,
                            kind: LetKind::Sequential,
                            body: Box::new(body),
                            drops: Vec::new(),
                        },
                        Some(bty),
                        state.match_loc.clone(),
                    ))
                } else {
                    // `Ref` or `Mut` struct: nested split-field `LetView(Field)`.
                    let is_mut = col.mode == Mode::Mut;
                    let mut cur = body;
                    for (fv, sf) in fvars.into_iter().zip(sdecl.fields.iter()).rev() {
                        cur = Expr::new(
                            ExprKind::LetView {
                                is_mut,
                                names: vec![fv],
                                view: ViewExpr::Field(
                                    Box::new(target_expr.clone()),
                                    sf.name.clone(),
                                ),
                                body: Box::new(cur),
                            },
                            Some(bty.clone()),
                            state.match_loc.clone(),
                        );
                    }
                    Ok(cur)
                }
            }

            Type::Box(inner_ty) => {
                let inner_ty = (**inner_ty).clone();
                let bx_var = self.fresh_sym("__bx");
                let saved = self.vars.clone();
                self.bind_var(bx_var.clone(), col.mode, inner_ty.clone(), false, false);
                let mut sub_cols = Vec::with_capacity(cols.len());
                sub_cols.push(MatchCol {
                    var: bx_var.clone(),
                    mode: col.mode,
                    ty: inner_ty.clone(),
                    is_root: false,
                    direct_expr: None,
                });
                for (ci, c) in cols.iter().enumerate() {
                    if ci != j {
                        sub_cols.push(c.clone());
                    }
                }

                let mut sub_rows = Vec::with_capacity(rows.len());
                for r in &rows {
                    let r_arm = &state.arms[r.arm_idx];
                    match &r.pats[j] {
                        MatchPat::Box(sub_pat, _) => {
                            let mut npats = vec![(**sub_pat).clone()];
                            for (ci, p) in r.pats.iter().enumerate() {
                                if ci != j {
                                    npats.push(p.clone());
                                }
                            }
                            sub_rows.push(MatchRow {
                                pats: npats,
                                guard: r.guard.clone(),
                                bindings: r.bindings.clone(),
                                arm_idx: r.arm_idx,
                            });
                        }
                        MatchPat::Wild => {
                            let mut npats = vec![MatchPat::Wild];
                            for (ci, p) in r.pats.iter().enumerate() {
                                if ci != j {
                                    npats.push(p.clone());
                                }
                            }
                            sub_rows.push(MatchRow {
                                pats: npats,
                                guard: r.guard.clone(),
                                bindings: r.bindings.clone(),
                                arm_idx: r.arm_idx,
                            });
                        }
                        MatchPat::Ident {
                            raw,
                            bound,
                            variant,
                            const_ref,
                            loc,
                        } => {
                            let IdentPatClass::Bind(bname) = self.classify_ident_pattern(
                                raw, bound, variant, const_ref, loc, &col, r_arm,
                            )? else {
                                unreachable!()
                            };
                            if col.mode != Mode::Ref {
                                self.vars = saved;
                                return Err(format!(
                                    "bedrock [elaborate]: {}: cannot bind whole `(Box ...)` `{}` after `(box ...)` pattern in owned/mut match; use `#:ref` or `_`",
                                    loc, bname
                                ));
                            }
                            let mut npats = vec![MatchPat::Wild];
                            for (ci, p) in r.pats.iter().enumerate() {
                                if ci != j {
                                    npats.push(p.clone());
                                }
                            }
                            let mut nbinds = r.bindings.clone();
                            nbinds.push(PatBinding::Var {
                                pat_var: bname,
                                col_var: col.var.clone(),
                                mode: col.mode,
                                ty: col.ty.clone(),
                            });
                            sub_rows.push(MatchRow {
                                pats: npats,
                                guard: r.guard.clone(),
                                bindings: nbinds,
                                arm_idx: r.arm_idx,
                            });
                        }
                        other => {
                            self.vars = saved;
                            return Err(format!(
                                "bedrock [elaborate]: {}: expected `(box ...)` pattern for `{}`",
                                pat_loc(other, &r_arm.loc),
                                col.ty
                            ));
                        }
                    }
                }

                let mut next_path = ctx_path.to_vec();
                next_path.push("box".to_string());
                let body_res = self.compile_match_matrix(&sub_cols, &sub_rows, state, &next_path);
                self.vars = saved;
                let body = body_res?;
                let bty = body.ty_ref().clone();
                let target_expr = col.direct_expr.clone().unwrap_or_else(|| {
                    Expr::new(
                        ExprKind::Var {
                            name: col.var.clone(),
                            top_ref: None,
                        },
                        Some(col.ty.clone()),
                        state.match_loc.clone(),
                    )
                });
                if col.mode == Mode::Owned {
                    let unbox = Expr::new(
                        ExprKind::Prim {
                            op: "box-unbox".to_string(),
                            type_arg: None,
                            order: None,
                            args: vec![target_expr],
                        },
                        Some(inner_ty.clone()),
                        state.match_loc.clone(),
                    );
                    Ok(Expr::new(
                        ExprKind::Let {
                            bindings: vec![LetBinding {
                                name: bx_var,
                                mode: Mode::Owned,
                                ty_ann: Some(inner_ty),
                                init: unbox,
                            }],
                            kind: LetKind::Sequential,
                            body: Box::new(body),
                            drops: Vec::new(),
                        },
                        Some(bty),
                        state.match_loc.clone(),
                    ))
                } else {
                    Ok(Expr::new(
                        ExprKind::LetView {
                            is_mut: col.mode == Mode::Mut,
                            names: vec![bx_var],
                            view: ViewExpr::BoxDeref(Box::new(target_expr)),
                            body: Box::new(body),
                        },
                        Some(bty),
                        state.match_loc.clone(),
                    ))
                }
            }

            Type::Bool => {
                let mut rest_cols = Vec::with_capacity(cols.len() - 1);
                for (ci, c) in cols.iter().enumerate() {
                    if ci != j {
                        rest_cols.push(c.clone());
                    }
                }
                let mut true_rows = Vec::new();
                let mut false_rows = Vec::new();
                for r in &rows {
                    let r_arm = &state.arms[r.arm_idx];
                    let drop_j = |extra_bind: Option<String>| {
                        let mut npats = Vec::with_capacity(r.pats.len() - 1);
                        for (ci, p) in r.pats.iter().enumerate() {
                            if ci != j {
                                npats.push(p.clone());
                            }
                        }
                        let mut nbinds = r.bindings.clone();
                        if let Some(bname) = extra_bind {
                            nbinds.push(PatBinding::Var {
                                pat_var: bname,
                                col_var: col.var.clone(),
                                mode: col.mode,
                                ty: col.ty.clone(),
                            });
                        }
                        MatchRow {
                            pats: npats,
                            guard: r.guard.clone(),
                            bindings: nbinds,
                            arm_idx: r.arm_idx,
                        }
                    };
                    match &r.pats[j] {
                        MatchPat::Bool(true, _) => true_rows.push(drop_j(None)),
                        MatchPat::Bool(false, _) => false_rows.push(drop_j(None)),
                        MatchPat::Wild => {
                            true_rows.push(drop_j(None));
                            false_rows.push(drop_j(None));
                        }
                        MatchPat::Ident {
                            raw,
                            bound,
                            variant,
                            const_ref,
                            loc,
                        } => match self.classify_ident_pattern(
                            raw, bound, variant, const_ref, loc, &col, r_arm,
                        )? {
                            IdentPatClass::BoolLit(true) => true_rows.push(drop_j(None)),
                            IdentPatClass::BoolLit(false) => false_rows.push(drop_j(None)),
                            IdentPatClass::Bind(b) => {
                                true_rows.push(drop_j(Some(b.clone())));
                                false_rows.push(drop_j(Some(b)));
                            }
                            _ => unreachable!(),
                        },
                        other => {
                            return Err(format!(
                                "bedrock [elaborate]: {}: pattern cannot match `bool`",
                                pat_loc(other, &r_arm.loc)
                            ));
                        }
                    }
                }
                if true_rows.is_empty() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: non-exhaustive match on `bool`: missing `#t`",
                        state.match_loc
                    ));
                }
                if false_rows.is_empty() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: non-exhaustive match on `bool`: missing `#f`",
                        state.match_loc
                    ));
                }
                let mut t_path = ctx_path.to_vec();
                t_path.push("#t".to_string());
                let mut f_path = ctx_path.to_vec();
                f_path.push("#f".to_string());
                let then_br = self.compile_match_matrix(&rest_cols, &true_rows, state, &t_path)?;
                let else_br = self.compile_match_matrix(&rest_cols, &false_rows, state, &f_path)?;
                let if_ty = reconcile_types(then_br.ty_ref(), else_br.ty_ref(), &state.match_loc)?;
                Ok(Expr::new(
                    ExprKind::If {
                        cond: Box::new(Self::col_scalar_val(&col, &state.match_loc)),
                        then_br: Box::new(then_br),
                        else_br: Box::new(else_br),
                    },
                    Some(if_ty),
                    state.match_loc.clone(),
                ))
            }

            Type::Int(w, signed) => {
                let w = *w;
                let signed = *signed;
                let mut vals: Vec<i128> = Vec::new();
                let mut vals_set: HashSet<i128> = HashSet::new();
                let mut row_classes: Vec<IntColClass> = Vec::with_capacity(rows.len());
                for r in &rows {
                    let r_arm = &state.arms[r.arm_idx];
                    match &r.pats[j] {
                        MatchPat::Int(v, loc) => {
                            check_pat_int_range(*v, w, signed, &col.ty, loc)?;
                            if vals_set.insert(*v) {
                                vals.push(*v);
                            }
                            row_classes.push(IntColClass::Lit(*v));
                        }
                        MatchPat::Char(c, loc) => {
                            let v = *c as i128;
                            check_pat_int_range(v, w, signed, &col.ty, loc)?;
                            if vals_set.insert(v) {
                                vals.push(v);
                            }
                            row_classes.push(IntColClass::Lit(v));
                        }
                        MatchPat::Wild => row_classes.push(IntColClass::Wild),
                        MatchPat::Ident {
                            raw,
                            bound,
                            variant,
                            const_ref,
                            loc,
                        } => match self.classify_ident_pattern(
                            raw, bound, variant, const_ref, loc, &col, r_arm,
                        )? {
                            IdentPatClass::IntLit(v) => {
                                if vals_set.insert(v) {
                                    vals.push(v);
                                }
                                row_classes.push(IntColClass::Lit(v));
                            }
                            IdentPatClass::Bind(b) => row_classes.push(IntColClass::Bind(b)),
                            _ => unreachable!(),
                        },
                        other => {
                            return Err(format!(
                                "bedrock [elaborate]: {}: pattern cannot match integer type `{}`",
                                pat_loc(other, &r_arm.loc),
                                col.ty
                            ));
                        }
                    }
                }

                let mut rest_cols = Vec::with_capacity(cols.len() - 1);
                for (ci, c) in cols.iter().enumerate() {
                    if ci != j {
                        rest_cols.push(c.clone());
                    }
                }
                let mk_row = |r: &MatchRow, extra_bind: Option<String>| {
                    let mut npats = Vec::with_capacity(r.pats.len() - 1);
                    for (ci, p) in r.pats.iter().enumerate() {
                        if ci != j {
                            npats.push(p.clone());
                        }
                    }
                    let mut nbinds = r.bindings.clone();
                    if let Some(bname) = extra_bind {
                        nbinds.push(PatBinding::Var {
                            pat_var: bname,
                            col_var: col.var.clone(),
                            mode: col.mode,
                            ty: col.ty.clone(),
                        });
                    }
                    MatchRow {
                        pats: npats,
                        guard: r.guard.clone(),
                        bindings: nbinds,
                        arm_idx: r.arm_idx,
                    }
                };

                // Build default branch first (required for exhaustiveness on integer types).
                let mut def_rows = Vec::new();
                for (r, rc) in rows.iter().zip(row_classes.iter()) {
                    match rc {
                        IntColClass::Wild => def_rows.push(mk_row(r, None)),
                        IntColClass::Bind(b) => def_rows.push(mk_row(r, Some(b.clone()))),
                        IntColClass::Lit(_) => {}
                    }
                }
                if def_rows.is_empty() {
                    let under = if ctx_path.is_empty() {
                        String::new()
                    } else {
                        format!(" (under `{}`)", ctx_path.join(" -> "))
                    };
                    return Err(format!(
                        "bedrock [elaborate]: {}: non-exhaustive match on integer type `{}`{}: add a wildcard `_` or catch-all binding arm",
                        state.match_loc, col.ty, under
                    ));
                }
                let mut acc = self.compile_match_matrix(&rest_cols, &def_rows, state, ctx_path)?;

                // Fold distinct literal cases into `If (= col v) then_v else acc` from back to front.
                for &v in vals.iter().rev() {
                    let mut sub_rows = Vec::new();
                    let mut first_is_lit = false;
                    let mut lit_count = 0usize;
                    for (r, rc) in rows.iter().zip(row_classes.iter()) {
                        match rc {
                            IntColClass::Lit(rv) if *rv == v => {
                                if sub_rows.is_empty() {
                                    first_is_lit = true;
                                }
                                lit_count += 1;
                                sub_rows.push(mk_row(r, None));
                            }
                            IntColClass::Wild => sub_rows.push(mk_row(r, None)),
                            IntColClass::Bind(b) => sub_rows.push(mk_row(r, Some(b.clone()))),
                            IntColClass::Lit(_) => {}
                        }
                    }
                    let eq_cond = Expr::new(
                        ExprKind::Prim {
                            op: "=".to_string(),
                            type_arg: None,
                            order: None,
                            args: vec![
                                Self::col_scalar_val(&col, &state.match_loc),
                                Expr::new(
                                    ExprKind::Int(v),
                                    Some(col.ty.clone()),
                                    state.match_loc.clone(),
                                ),
                            ],
                        },
                        Some(Type::Bool),
                        state.match_loc.clone(),
                    );
                    // Zero-duplication fast path for guarded literal arms `[V #:when g body]`:
                    // when no earlier wildcard precedes `V`, no other arm matches `V`, and no
                    // remaining columns or outer bindings exist, emit short-circuit
                    // `(if (if (= col V) g #f) body acc)` so `def_rows` (which may invoke a
                    // CPS lambda or large fallback) is never duplicated per guarded arm.
                    if rest_cols.is_empty()
                        && first_is_lit
                        && lit_count == 1
                        && sub_rows[0].guard.is_some()
                        && sub_rows[0].bindings.is_empty()
                    {
                        if state.leaf_budget == 0 {
                            return Err(format!(
                                "bedrock [elaborate]: {}: rich `match` decision tree exceeded leaf budget",
                                state.match_loc
                            ));
                        }
                        state.leaf_budget -= 1;
                        let row0 = &sub_rows[0];
                        let arm = &state.arms[row0.arm_idx];
                        let guard_raw = row0.guard.as_ref().unwrap();
                        let g2 = self.elab_expr(guard_raw, Some(&Type::Bool))?;
                        check_guard_no_move_or_mut(&g2, &HashSet::new(), self.env)?;
                        let arm_is_untyped_int =
                            state.expected.is_none() && self.is_untyped_int_expr(&arm.body);
                        let arm_exp = state
                            .expected
                            .or_else(|| state.res_ty.as_ref().filter(|t| **t != Type::Never));
                        let then_br = self.elab_expr(&arm.body, arm_exp)?;
                        if arm_is_untyped_int && state.res_ty.is_none() {
                            state.saw_untyped_int_default = true;
                        }
                        let then_ty = then_br.ty_ref().clone();
                        self.reconcile_rich_arm_ty(state, &then_ty, arm_is_untyped_int, &arm.loc)?;
                        let if_ty =
                            reconcile_types(then_br.ty_ref(), acc.ty_ref(), &state.match_loc)?;
                        let short_and = Expr::new(
                            ExprKind::Prim {
                                op: "and".to_string(),
                                type_arg: None,
                                order: None,
                                args: vec![eq_cond, g2],
                            },
                            Some(Type::Bool),
                            arm.loc.clone(),
                        );
                        acc = Expr::new(
                            ExprKind::If {
                                cond: Box::new(short_and),
                                then_br: Box::new(then_br),
                                else_br: Box::new(acc),
                            },
                            Some(if_ty),
                            state.match_loc.clone(),
                        );
                        continue;
                    }
                    let mut v_path = ctx_path.to_vec();
                    v_path.push(v.to_string());
                    let then_br =
                        self.compile_match_matrix(&rest_cols, &sub_rows, state, &v_path)?;
                    let if_ty =
                        reconcile_types(then_br.ty_ref(), acc.ty_ref(), &state.match_loc)?;
                    acc = Expr::new(
                        ExprKind::If {
                            cond: Box::new(eq_cond),
                            then_br: Box::new(then_br),
                            else_br: Box::new(acc),
                        },
                        Some(if_ty),
                        state.match_loc.clone(),
                    );
                }
                Ok(acc)
            }

            other => Err(format!(
                "bedrock [elaborate]: {}: cannot pattern-match value of type `{}` with constructor/literal pattern",
                state.match_loc, other
            )),
        }
    }

    fn reconcile_rich_arm_ty(
        &self,
        state: &mut RichMatchState<'_>,
        at: &Type,
        arm_is_untyped_int: bool,
        loc: &Loc,
    ) -> Result<(), String> {
        if state.expected.is_none()
            && state.saw_untyped_int_default
            && !arm_is_untyped_int
            && at.is_int()
            && *at != Type::I64
            && state.retry_hint.is_none()
        {
            state.retry_hint = Some(at.clone());
        }
        state.res_ty = Some(match state.res_ty.take() {
            Some(prev) => match reconcile_types(&prev, at, loc) {
                Ok(t) => t,
                Err(e) => {
                    if state.retry_hint.is_some() {
                        prev
                    } else {
                        return Err(e);
                    }
                }
            },
            None => at.clone(),
        });
        Ok(())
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
                if let Some(coerced) =
                    Self::coerce_borrow_place(&gty, Some(Mode::Ref), expected, loc, &g.name)?
                {
                    return Ok(Expr::new(
                        ExprKind::StaticRef { global_ref: cr },
                        Some(coerced),
                        loc.clone(),
                    ));
                }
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
                    let vmode = if vb.is_var { Mode::Mut } else { vb.mode };
                    if let Some(coerced) =
                        Self::coerce_borrow_place(&ty, Some(vmode), expected, loc, name)?
                    {
                        return Ok(Expr::new(
                            ExprKind::Var {
                                name: name.clone(),
                                top_ref: None,
                            },
                            Some(coerced),
                            loc.clone(),
                        ));
                    }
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
                    if let Some(coerced) =
                        Self::coerce_borrow_place(&cty, Some(Mode::Ref), expected, loc, name)?
                    {
                        return Ok(Expr::new(
                            ExprKind::Var {
                                name: name.clone(),
                                top_ref: Some(cr),
                            },
                            Some(coerced),
                            loc.clone(),
                        ));
                    }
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
                let mut elab_bs: Vec<LetBinding> = Vec::with_capacity(bindings.len());
                let is_var = *kind == LetKind::Var;
                let seq = *kind != LetKind::Parallel;
                let mut pending = Vec::new();
                for (b_idx, b) in bindings.iter().enumerate() {
                    let ann = match &b.ty_ann {
                        Some(t) => Some(self.elab_type(t, &b.init.loc)?),
                        None if self.is_untyped_int_expr(&b.init) => {
                            if seq {
                                Some(self.infer_binding_int_hint(
                                    &b.name,
                                    &b.init,
                                    &bindings[b_idx + 1..],
                                    body,
                                    expected,
                                    &HashMap::new(),
                                    None,
                                ))
                            } else if bindings[b_idx + 1..].iter().any(|ob| ob.name == b.name) {
                                None
                            } else {
                                let mut init_locals: HashMap<String, Option<Type>> = HashMap::new();
                                for eb in &elab_bs {
                                    init_locals.insert(eb.name.clone(), eb.ty_ann.clone());
                                }
                                for ob in &bindings[b_idx + 1..] {
                                    init_locals.insert(ob.name.clone(), ob.ty_ann.clone());
                                }
                                Some(self.infer_binding_int_hint(
                                    &b.name,
                                    &b.init,
                                    &[],
                                    body,
                                    expected,
                                    &init_locals,
                                    None,
                                ))
                            }
                        }
                        None => None,
                    };
                    let init2 = self.elab_expr(&b.init, ann.as_ref())?;
                    let bty = ann.unwrap_or_else(|| init2.ty_ref().clone());
                    if is_var {
                        if self.env.layout(8).type_contains_second_class(&bty, true)
                            || self.env.layout(8).type_borrow_mode(&bty).is_some()
                        {
                            self.vars = saved_vars;
                            return Err(format!(
                                "bedrock [elaborate]: {}: mutable `var` binding `{}` cannot have second-class or borrow type `{}`",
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
                    let (bind_mode, bind_ty) = if is_var {
                        (Mode::Mut, bty.clone())
                    } else {
                        match &bty {
                            Type::Ref(inner) => (Mode::Ref, (**inner).clone()),
                            Type::Mut(inner) => (Mode::Mut, (**inner).clone()),
                            _ => (Mode::Owned, bty.clone()),
                        }
                    };
                    if seq {
                        self.bind_var(b.name.clone(), bind_mode, bind_ty, is_var, false);
                    } else {
                        pending.push((b.name.clone(), bind_mode, bind_ty));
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
                let then_untyped = self.is_untyped_int_expr(then_br);
                let else_untyped = self.is_untyped_int_expr(else_br);
                let (t2, e2) = if expected.is_none() && then_untyped && !else_untyped {
                    let e2 = self.elab_expr(else_br, None)?;
                    let et = e2.ty_ref().clone();
                    let t2 = self.elab_expr(
                        then_br,
                        if et == Type::Never { None } else { Some(&et) },
                    )?;
                    (t2, e2)
                } else if expected.is_none() && else_untyped && !then_untyped {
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
                        "bedrock [elaborate]: {}: cannot directly construct foreign {} struct `{}` outside its defining module (use its public constructors or `unsafe`)",
                        loc,
                        Self::struct_protection_kind(sdecl),
                        sdecl.name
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
                enum SFSlot {
                    Done(Expr),
                    DeferLit,
                }
                let mut slots: Vec<SFSlot> = Vec::with_capacity(field_exprs.len());
                for (f, fe) in sdecl.fields.iter().zip(field_exprs.iter()) {
                    let is_deferred_lit = self.is_untyped_int_expr(fe)
                        && matches!(&f.ty, Type::Var(tv) if fset.contains(tv) && !tenv.contains_key(tv));
                    if is_deferred_lit {
                        slots.push(SFSlot::DeferLit);
                        continue;
                    }
                    let fty_sub = f.ty.subst_types(&tenv);
                    let unresolved = unresolved_tvar_set(&fset, &tenv);
                    let fe2 = if !type_mentions_tvar_set(&f.ty, &unresolved) {
                        self.elab_expr(fe, Some(&fty_sub))?
                    } else {
                        let fe2 = self.elab_expr(fe, None)?;
                        unify_type_vars(&f.ty, fe2.ty_ref(), &fset, &mut tenv, loc)?;
                        let unresolved_after = unresolved_tvar_set(&fset, &tenv);
                        if !type_mentions_tvar_set(&f.ty, &unresolved_after) {
                            let fty_after = f.ty.subst_types(&tenv);
                            check_expected(
                                fe2.ty_ref(),
                                Some(&fty_after),
                                &fe2.loc,
                                &format!("field `{}`", f.name),
                            )?;
                        }
                        fe2
                    };
                    slots.push(SFSlot::Done(fe2));
                }
                let mut elab_fs = Vec::with_capacity(field_exprs.len());
                for (i, (f, fe)) in sdecl.fields.iter().zip(field_exprs.iter()).enumerate() {
                    let fe2 = match std::mem::replace(&mut slots[i], SFSlot::DeferLit) {
                        SFSlot::Done(ex) => ex,
                        SFSlot::DeferLit => {
                            let fty_sub = f.ty.subst_types(&tenv);
                            let unresolved = unresolved_tvar_set(&fset, &tenv);
                            let exp = if !type_mentions_tvar_set(&f.ty, &unresolved) {
                                Some(fty_sub.clone())
                            } else {
                                None
                            };
                            let el = self.elab_expr(fe, exp.as_ref())?;
                            unify_type_vars(&f.ty, el.ty_ref(), &fset, &mut tenv, loc)?;
                            let unresolved_after = unresolved_tvar_set(&fset, &tenv);
                            if !type_mentions_tvar_set(&f.ty, &unresolved_after) {
                                let fty_after = f.ty.subst_types(&tenv);
                                check_expected(
                                    el.ty_ref(),
                                    Some(&fty_after),
                                    &el.loc,
                                    &format!("field `{}`", f.name),
                                )?;
                            }
                            el
                        }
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
                    if sdecl.drop_fn.is_some() {
                        self.check_not_linear(
                            ta,
                            loc,
                            &format!("#:drop struct `{}` type argument", sdecl.name),
                        )?;
                    }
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
                let (t_bmode, t_inner_ty) = Self::unwrap_borrow_ty(t2.ty_ref());
                let (fty, field_struct_meta) = match t_inner_ty.clone() {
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
                        let fty = lookup_struct_field_ty(self.env, sdecl, &ta, field_name)
                            .ok_or_else(|| {
                                format!(
                                    "bedrock [elaborate]: {}: struct `{}` has no field `{}`",
                                    loc, sdecl.name, field_name
                                )
                            })?;
                        let protected = self.foreign_drop_struct(&cref, sdecl);
                        let prot_kind = Self::struct_protection_kind(sdecl);
                        let in_inv = sdecl.field_in_invariant(field_name);
                        let sname = sdecl.name.clone();
                        (fty, Some((protected, prot_kind, in_inv, sname)))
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
                        (f.ty.clone(), None)
                    }
                    other => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `field` expects a struct, got {}",
                            loc, other
                        ))
                    }
                };
                if matches!(expected, Some(Type::Ref(_) | Type::Mut(_))) {
                    let place_mode = t_bmode.or_else(|| self.infer_place_root_mode(&t2));
                    if matches!(expected, Some(Type::Mut(_))) {
                        self.check_not_foreign_drop_mut_place(&t2, loc, "Mut field borrow")?;
                        if let Some((protected, prot_kind, in_inv, sname)) = field_struct_meta {
                            if !self.in_unsafe && protected {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: cannot take Mut borrow of field `{}` of foreign {} struct `{}` outside its defining module (use its public API or `unsafe`)",
                                    loc, field_name, prot_kind, sname
                                ));
                            }
                            if !self.in_unsafe && in_inv {
                                return Err(format!(
                                    "bedrock [elaborate]: {}: cannot take Mut borrow of field `{}` of struct `{}` because `{}` is constrained by `#:invariant`",
                                    loc, field_name, sname, field_name
                                ));
                            }
                        }
                    }
                    if let Some(coerced) =
                        Self::coerce_borrow_place(&fty, place_mode, expected, loc, field_name)?
                    {
                        return Ok(Expr::new(
                            ExprKind::Field {
                                target: Box::new(t2),
                                field_name: field_name.clone(),
                            },
                            Some(coerced),
                            loc.clone(),
                        ));
                    }
                }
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
                let (t_bmode, t_inner_ty) = Self::unwrap_borrow_ty(t2.ty_ref());
                if t_bmode == Some(Mode::Ref) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: cannot mutate field `{}` through immutable `(Ref ...)`",
                        loc, field_name
                    ));
                }
                let fty = match t_inner_ty.clone() {
                    Type::Struct(r, ta) => {
                        let (cref, sdecl) = self.env.lookup_struct(&r).ok_or_else(|| {
                            format!("bedrock [elaborate]: {}: unknown struct `{}`", loc, r.name)
                        })?;
                        if !self.in_unsafe && self.foreign_drop_struct(&cref, sdecl) {
                            return Err(format!(
                                "bedrock [elaborate]: {}: cannot mutate field `{}` of foreign {} struct `{}` outside its defining module (use its public API or `unsafe`)",
                                loc, field_name, Self::struct_protection_kind(sdecl), sdecl.name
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
            ExprKind::DestructStruct {
                struct_ref,
                fields,
                target,
                body,
                ..
            } => {
                let (cref, sdecl) = self.env.lookup_struct(struct_ref).ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: unknown struct `{}` in `destruct-struct`",
                        loc, struct_ref.name
                    )
                })?;
                let sdecl = sdecl.clone();
                if cref.mod_path.as_deref() != Some(self.env.mod_path.as_str()) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `destruct-struct` on struct `{}` is only allowed inside its defining module",
                        loc, sdecl.name
                    ));
                }
                if matches!(sdecl.layout, StructLayoutKind::Union | StructLayoutKind::Opaque) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `destruct-struct` is not allowed on #:layout {:?} struct `{}`",
                        loc, sdecl.layout, sdecl.name
                    ));
                }
                if sdecl.drop_fn.is_some() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `destruct-struct` is not allowed on #:drop struct `{}` (destructuring would bypass its destructor)",
                        loc, sdecl.name
                    ));
                }
                if fields.len() != sdecl.fields.len() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `destruct-struct` on struct `{}` expects {} field binding(s), got {}",
                        loc,
                        sdecl.name,
                        sdecl.fields.len(),
                        fields.len()
                    ));
                }
                let t2 = self.elab_expr(target, None)?;
                let (tr, targs) = match t2.ty_ref() {
                    Type::Struct(r, ta) => (r.clone(), ta.clone()),
                    other => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `destruct-struct` expects struct `{}`, got `{}`",
                            loc, sdecl.name, other
                        ));
                    }
                };
                if !k_ref_same(&tr, &cref) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `destruct-struct` expects struct `{}`, got `{}`",
                        loc, sdecl.name, tr.name
                    ));
                }
                let tenv: HashMap<String, Type> = sdecl
                    .forall
                    .iter()
                    .cloned()
                    .zip(targs.iter().cloned())
                    .collect();
                let mut field_types = Vec::with_capacity(sdecl.fields.len());
                let saved = self.vars.clone();
                for (fv, sf) in fields.iter().zip(sdecl.fields.iter()) {
                    let fty = if tenv.is_empty() {
                        sf.ty.clone()
                    } else {
                        sf.ty.subst_types(&tenv)
                    };
                    self.bind_var(fv.clone(), Mode::Owned, fty.clone(), false, false);
                    field_types.push(fty);
                }
                let body2_res = self.elab_expr(body, expected);
                self.vars = saved;
                let body2 = body2_res?;
                let res_ty = body2.ty_ref().clone();
                if res_ty != Type::Never {
                    check_expected(&res_ty, expected, loc, "destruct-struct")?;
                }
                Ok(Expr::new(
                    ExprKind::DestructStruct {
                        struct_ref: cref,
                        type_args: targs,
                        fields: fields.clone(),
                        field_types,
                        target: Box::new(t2),
                        body: Box::new(body2),
                        drops: Vec::new(),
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
                } else if let Some(non_lit) = elems.iter().find(|x| !self.is_untyped_int_expr(x)) {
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
                let i_exp = if self.is_untyped_int_expr(index) {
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
                let i_exp = if self.is_untyped_int_expr(index) {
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
                let elem = match Self::unwrap_borrow_ty(t2.ty_ref()).1 {
                    Type::Slice(e, _) => e.as_ref().clone(),
                    other => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: slice-ref expects Slice, got {}",
                            loc, other
                        ))
                    }
                };
                let i_exp = if self.is_untyped_int_expr(index) {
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
                let (tb, tinner) = Self::unwrap_borrow_ty(t2.ty_ref());
                if tb == Some(Mode::Ref) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: cannot `slice-set!` through immutable `(Ref ...)`",
                        loc
                    ));
                }
                let elem = match tinner {
                    Type::Slice(e, _) => e.as_ref().clone(),
                    other => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: slice-set! expects Slice, got {}",
                            loc, other
                        ))
                    }
                };
                let i_exp = if self.is_untyped_int_expr(index) {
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
                enum UFSlot {
                    Done(Expr),
                    DeferLit,
                }
                let mut slots: Vec<UFSlot> = Vec::with_capacity(field_exprs.len());
                for (f, fe) in vdecl.fields.iter().zip(field_exprs.iter()) {
                    let is_deferred_lit = self.is_untyped_int_expr(fe)
                        && matches!(&f.ty, Type::Var(tv) if fset.contains(tv) && !tenv.contains_key(tv));
                    if is_deferred_lit {
                        slots.push(UFSlot::DeferLit);
                        continue;
                    }
                    let fty_sub = f.ty.subst_types(&tenv);
                    let unresolved = unresolved_tvar_set(&fset, &tenv);
                    let fe2 = if !type_mentions_tvar_set(&f.ty, &unresolved) {
                        self.elab_expr(fe, Some(&fty_sub))?
                    } else {
                        let fe2 = self.elab_expr(fe, None)?;
                        unify_type_vars(&f.ty, fe2.ty_ref(), &fset, &mut tenv, loc)?;
                        let unresolved_after = unresolved_tvar_set(&fset, &tenv);
                        if !type_mentions_tvar_set(&f.ty, &unresolved_after) {
                            let fty_after = f.ty.subst_types(&tenv);
                            check_expected(
                                fe2.ty_ref(),
                                Some(&fty_after),
                                &fe2.loc,
                                &format!("variant `{}` field", tag),
                            )?;
                        }
                        fe2
                    };
                    slots.push(UFSlot::Done(fe2));
                }
                let mut elab_fs = Vec::with_capacity(field_exprs.len());
                for (i, (f, fe)) in vdecl.fields.iter().zip(field_exprs.iter()).enumerate() {
                    let fe2 = match std::mem::replace(&mut slots[i], UFSlot::DeferLit) {
                        UFSlot::Done(ex) => ex,
                        UFSlot::DeferLit => {
                            let fty_sub = f.ty.subst_types(&tenv);
                            let unresolved = unresolved_tvar_set(&fset, &tenv);
                            let exp = if !type_mentions_tvar_set(&f.ty, &unresolved) {
                                Some(fty_sub.clone())
                            } else {
                                None
                            };
                            let el = self.elab_expr(fe, exp.as_ref())?;
                            unify_type_vars(&f.ty, el.ty_ref(), &fset, &mut tenv, loc)?;
                            let unresolved_after = unresolved_tvar_set(&fset, &tenv);
                            if !type_mentions_tvar_set(&f.ty, &unresolved_after) {
                                let fty_after = f.ty.subst_types(&tenv);
                                check_expected(
                                    el.ty_ref(),
                                    Some(&fty_after),
                                    &el.loc,
                                    &format!("variant `{}` field", tag),
                                )?;
                            }
                            el
                        }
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
                    self.check_union_type_arg(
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
                let (_, t_inner_ty) = Self::unwrap_borrow_ty(t2.ty_ref());
                let target_mode = self.resolve_match_target_mode(*parsed_mode, &t2, loc, "match")?;
                let (uref, targs) = match t_inner_ty {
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

                // Pass 0: validate arm patterns, exhaustiveness, and compute per-arm bindings.
                let mut seen_tags: HashSet<String> = HashSet::new();
                let mut has_wildcard = false;
                let mut arm_meta: Vec<(Vec<Mode>, Vec<Type>, bool)> =
                    Vec::with_capacity(arms.len());
                for arm in arms {
                    let (vmodes, vtypes) = if let Some(ref tag) = arm.tag {
                        let vd = udecl.variants.iter().find(|v| v.tag == *tag).ok_or_else(|| {
                            format!(
                                "bedrock [elaborate]: {}: unknown variant `{}` in union `{}`",
                                arm.loc, tag, udecl.name
                            )
                        })?;
                        if !seen_tags.insert(tag.clone()) {
                            return Err(format!(
                                "bedrock [elaborate]: {}: duplicate match arm for variant `{}`",
                                arm.loc, tag
                            ));
                        }
                        if arm.vars.len() != vd.fields.len() {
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
                        for f in &vd.fields {
                            ms.push(target_mode);
                            ts.push(f.ty.subst_types(&tenv));
                        }
                        (ms, ts)
                    } else {
                        if has_wildcard {
                            return Err(format!(
                                "bedrock [elaborate]: {}: duplicate wildcard `_` match arm",
                                arm.loc
                            ));
                        }
                        if !arm.vars.is_empty() {
                            return Err(format!(
                                "bedrock [elaborate]: {}: wildcard `_` arm cannot bind payload variables",
                                arm.loc
                            ));
                        }
                        has_wildcard = true;
                        (Vec::new(), Vec::new())
                    };
                    let defer = expected.is_none() && self.is_untyped_int_expr(&arm.body);
                    arm_meta.push((vmodes, vtypes, defer));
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

                // Pass 1: elaborate non-deferred arms; Pass 2: elaborate deferred untyped-int arms.
                let mut slots: Vec<Option<MatchArm>> = vec![None; arms.len()];
                let mut res_ty: Option<Type> = None;
                for pass in 0..2 {
                    for (i, arm) in arms.iter().enumerate() {
                        let (ref vmodes, ref vtypes, defer) = arm_meta[i];
                        if (pass == 0 && defer) || (pass == 1 && !defer) {
                            continue;
                        }
                        let saved = self.vars.clone();
                        for ((vn, &vm), vt) in arm
                            .vars
                            .iter()
                            .zip(vmodes.iter())
                            .zip(vtypes.iter())
                        {
                            match vt {
                                Type::Ref(inner) => {
                                    self.bind_var(vn.clone(), Mode::Ref, (**inner).clone(), false, false);
                                }
                                Type::Mut(inner) => {
                                    let eff_mode = if target_mode == Mode::Ref {
                                        Mode::Ref
                                    } else {
                                        Mode::Mut
                                    };
                                    self.bind_var(vn.clone(), eff_mode, (**inner).clone(), false, false);
                                }
                                _ => {
                                    self.bind_var(vn.clone(), vm, vt.clone(), false, false);
                                }
                            }
                        }
                        let arm_exp =
                            expected.or_else(|| res_ty.as_ref().filter(|t| **t != Type::Never));
                        let ab2_res = self.elab_expr(&arm.body, arm_exp);
                        self.vars = saved;
                        let ab2 = ab2_res?;
                        let at = ab2.ty_ref().clone();
                        res_ty = Some(match res_ty {
                            Some(prev) => reconcile_types(&prev, &at, &arm.loc)?,
                            None => at,
                        });
                        slots[i] = Some(MatchArm {
                            tag: arm.tag.clone(),
                            vars: arm.vars.clone(),
                            var_modes: vmodes.clone(),
                            var_types: vtypes.clone(),
                            body: ab2,
                            drops: Vec::new(),
                            loc: arm.loc.clone(),
                        });
                    }
                }
                let elab_arms: Vec<MatchArm> = slots
                    .into_iter()
                    .map(|a| a.expect("all match arms elaborated"))
                    .collect();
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
            ExprKind::RichMatch {
                target,
                target_mode: parsed_mode,
                arms,
            } => self.elab_rich_match(target, *parsed_mode, arms, expected, None, loc),
            ExprKind::LetElse {
                target,
                target_mode: parsed_mode,
                pat,
                body,
                else_br,
            } => {
                // Strictly verify `else_br` diverges (`Never`) without using `type_equal`
                // (because `type_equal` accepts any type against `Never`).
                let else2 = self.elab_expr(else_br, None)?;
                if !matches!(else2.ty_ref(), Type::Never) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `let-else` else branch must diverge (type `Never`, e.g. `return`, `break`, `recur`, or abort effect), got `{}`",
                        else2.loc,
                        else2.ty_ref()
                    ));
                }
                let arms = vec![
                    RichMatchArm {
                        pat: pat.clone(),
                        guard: None,
                        body: (**body).clone(),
                        loc: loc.clone(),
                    },
                    RichMatchArm {
                        pat: MatchPat::Wild,
                        guard: None,
                        body: Expr::new(ExprKind::Unit, None, else2.loc.clone()),
                        loc: else2.loc.clone(),
                    },
                ];
                self.elab_rich_match(target, *parsed_mode, &arms, expected, Some((1, else2)), loc)
            }
            ExprKind::Try(inner) => {
                if self
                    .current_fn
                    .as_ref()
                    .is_some_and(|f| f.view_sig().is_some())
                {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `try?` cannot be used inside `define-view`",
                        loc
                    ));
                }
                let ret_ty = match &self.fn_ret_ty {
                    Some(FnRetTarget::Typed(rty)) => rty.clone(),
                    Some(FnRetTarget::Test) => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `try?` cannot be used inside `define-test` (use `let-else` or `handle` instead)",
                            loc
                        ));
                    }
                    None => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `try?` cannot be used outside a typed function body (or inside a closure / #:call handler)",
                            loc
                        ));
                    }
                };
                let (ret_uref, ret_targs) = match &ret_ty {
                    Type::Union(r, ta) => (r.clone(), ta.clone()),
                    other => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `try?` requires the enclosing function to return a Result- or Option-like union, got `{}`",
                            loc, other
                        ));
                    }
                };
                let (ret_cr, ret_udecl) = self.env.lookup_union(&ret_uref).ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: unknown return union `{}` in `try?`",
                        loc, ret_uref.name
                    )
                })?;
                if let Some(pkg) = self.foreign_opaque_union(&ret_cr) {
                    return Err(format!(
                        "bedrock [package]: {}: `try?` cannot construct opaque union `{}` outside its defining package `{}`",
                        loc, ret_udecl.name, pkg
                    ));
                }
                let ret_udecl = ret_udecl.clone();
                let Some(ret_kind) = classify_try_union(&ret_udecl, &ret_targs) else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `try?` requires enclosing function return type `{}` to be a 2-variant Result- or Option-like union",
                        loc, ret_ty
                    ));
                };

                let inner2 = self.elab_expr(inner, None)?;
                let (in_uref, in_targs) = match inner2.ty_ref() {
                    Type::Union(r, ta) => (r.clone(), ta.clone()),
                    other => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `try?` expects a Result- or Option-like union, got `{}`",
                            loc, other
                        ));
                    }
                };
                let (in_cr, in_udecl) = self.env.lookup_union(&in_uref).ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: unknown union `{}` in `try?`",
                        loc, in_uref.name
                    )
                })?;
                if let Some(pkg) = self.foreign_opaque_union(&in_cr) {
                    return Err(format!(
                        "bedrock [package]: {}: `try?` cannot match opaque union `{}` outside its defining package `{}`",
                        loc, in_udecl.name, pkg
                    ));
                }
                let in_udecl = in_udecl.clone();
                let Some(in_kind) = classify_try_union(&in_udecl, &in_targs) else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `try?` expects a 2-variant Result- or Option-like union, got `{}`",
                        loc,
                        inner2.ty_ref()
                    ));
                };

                match (in_kind, ret_kind) {
                    (
                        TryUnionKind::OptionLike {
                            some_tag,
                            some_ty,
                            none_tag,
                        },
                        TryUnionKind::OptionLike {
                            none_tag: ret_none_tag,
                            ..
                        },
                    ) => {
                        if !k_ref_same(&in_cr, &ret_cr) {
                            return Err(format!(
                                "bedrock [elaborate]: {}: `try?` union mismatch: expression has type `{}`, but enclosing function returns `{}`",
                                loc,
                                inner2.ty_ref(),
                                ret_ty
                            ));
                        }
                        check_expected(&some_ty, expected, loc, "try?")?;
                        let ok_var = self.fresh_sym("try_ok");
                        let ok_arm = MatchArm {
                            tag: Some(some_tag),
                            vars: vec![ok_var.clone()],
                            var_modes: vec![Mode::Owned],
                            var_types: vec![some_ty.clone()],
                            body: Expr::new(
                                ExprKind::Var {
                                    name: ok_var,
                                    top_ref: None,
                                },
                                Some(some_ty.clone()),
                                loc.clone(),
                            ),
                            drops: Vec::new(),
                            loc: loc.clone(),
                        };
                        let ret_none = Expr::new(
                            ExprKind::UnionMake {
                                union_ref: ret_cr,
                                type_args: ret_targs,
                                tag: ret_none_tag,
                                field_exprs: Vec::new(),
                            },
                            Some(ret_ty),
                            loc.clone(),
                        );
                        let err_arm = MatchArm {
                            tag: Some(none_tag),
                            vars: Vec::new(),
                            var_modes: Vec::new(),
                            var_types: Vec::new(),
                            body: Expr::new(
                                ExprKind::Return(Box::new(ret_none)),
                                Some(Type::Never),
                                loc.clone(),
                            ),
                            drops: Vec::new(),
                            loc: loc.clone(),
                        };
                        Ok(Expr::new(
                            ExprKind::Match {
                                target: Box::new(inner2),
                                target_mode: Mode::Owned,
                                arms: vec![ok_arm, err_arm],
                            },
                            Some(some_ty),
                            loc.clone(),
                        ))
                    }
                    (
                        TryUnionKind::ResultLike {
                            ok_tag,
                            ok_ty,
                            err_tag,
                            err_ty,
                        },
                        TryUnionKind::ResultLike {
                            err_tag: ret_err_tag,
                            err_ty: ret_err_ty,
                            ..
                        },
                    ) => {
                        let same_or_result = k_ref_same(&in_cr, &ret_cr)
                            || in_udecl.name == "Result"
                            || ret_udecl.name == "Result";
                        if !same_or_result {
                            return Err(format!(
                                "bedrock [elaborate]: {}: `try?` union mismatch: expression has type `{}`, but enclosing function returns `{}`",
                                loc,
                                inner2.ty_ref(),
                                ret_ty
                            ));
                        }
                        if !types_compatible(&err_ty, &ret_err_ty) {
                            return Err(format!(
                                "bedrock [elaborate]: {}: `try?` error type mismatch: expression error type is `{}`, but enclosing function returns error type `{}`",
                                loc, err_ty, ret_err_ty
                            ));
                        }
                        check_expected(&ok_ty, expected, loc, "try?")?;
                        let ok_var = self.fresh_sym("try_ok");
                        let err_var = self.fresh_sym("try_err");
                        let ok_arm = MatchArm {
                            tag: Some(ok_tag),
                            vars: vec![ok_var.clone()],
                            var_modes: vec![Mode::Owned],
                            var_types: vec![ok_ty.clone()],
                            body: Expr::new(
                                ExprKind::Var {
                                    name: ok_var,
                                    top_ref: None,
                                },
                                Some(ok_ty.clone()),
                                loc.clone(),
                            ),
                            drops: Vec::new(),
                            loc: loc.clone(),
                        };
                        let err_val = Expr::new(
                            ExprKind::Var {
                                name: err_var.clone(),
                                top_ref: None,
                            },
                            Some(err_ty.clone()),
                            loc.clone(),
                        );
                        let ret_err = Expr::new(
                            ExprKind::UnionMake {
                                union_ref: ret_cr,
                                type_args: ret_targs,
                                tag: ret_err_tag,
                                field_exprs: vec![err_val],
                            },
                            Some(ret_ty),
                            loc.clone(),
                        );
                        let err_arm = MatchArm {
                            tag: Some(err_tag),
                            vars: vec![err_var],
                            var_modes: vec![Mode::Owned],
                            var_types: vec![err_ty],
                            body: Expr::new(
                                ExprKind::Return(Box::new(ret_err)),
                                Some(Type::Never),
                                loc.clone(),
                            ),
                            drops: Vec::new(),
                            loc: loc.clone(),
                        };
                        Ok(Expr::new(
                            ExprKind::Match {
                                target: Box::new(inner2),
                                target_mode: Mode::Owned,
                                arms: vec![ok_arm, err_arm],
                            },
                            Some(ok_ty),
                            loc.clone(),
                        ))
                    }
                    _ => Err(format!(
                        "bedrock [elaborate]: {}: `try?` cannot propagate `{}` in a function returning `{}`",
                        loc,
                        inner2.ty_ref(),
                        ret_ty
                    )),
                }
            }
            ExprKind::TryOr { expr, eff_ref } => {
                let (eff_cr, edecl) = self.env.lookup_effect(eff_ref).ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: unknown effect `{}` in `try-or`",
                        loc, eff_ref.name
                    )
                })?;
                let edecl = edecl.clone();
                if edecl.kind != EffectKind::Abort {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `try-or` effect `{}` must be a `#:abort` effect",
                        loc, edecl.name
                    ));
                }
                if edecl.params.len() > 1 {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `try-or` effect `{}` expects {} argument(s), but `try-or` supports 0- or 1-argument `#:abort` effects",
                        loc,
                        edecl.name,
                        edecl.params.len()
                    ));
                }

                let inner2 = self.elab_expr(expr, None)?;
                let (in_uref, in_targs) = match inner2.ty_ref() {
                    Type::Union(r, ta) => (r.clone(), ta.clone()),
                    other => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `try-or` expects a Result- or Option-like union, got `{}`",
                            loc, other
                        ));
                    }
                };
                let (in_cr, in_udecl) = self.env.lookup_union(&in_uref).ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: unknown union `{}` in `try-or`",
                        loc, in_uref.name
                    )
                })?;
                if let Some(pkg) = self.foreign_opaque_union(&in_cr) {
                    return Err(format!(
                        "bedrock [package]: {}: `try-or` cannot match opaque union `{}` outside its defining package `{}`",
                        loc, in_udecl.name, pkg
                    ));
                }
                let in_udecl = in_udecl.clone();
                let Some(in_kind) = classify_try_union(&in_udecl, &in_targs) else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `try-or` expects a 2-variant Result- or Option-like union, got `{}`",
                        loc,
                        inner2.ty_ref()
                    ));
                };

                match in_kind {
                    TryUnionKind::OptionLike {
                        some_tag,
                        some_ty,
                        none_tag,
                    } => {
                        if !edecl.params.is_empty() {
                            return Err(format!(
                                "bedrock [elaborate]: {}: `try-or` on Option-like union `{}` requires a 0-argument `#:abort` effect, but `{}` expects 1 argument of type `{}`",
                                loc,
                                inner2.ty_ref(),
                                edecl.name,
                                edecl.params[0].ty
                            ));
                        }
                        check_expected(&some_ty, expected, loc, "try-or")?;
                        let ok_var = self.fresh_sym("try_ok");
                        let ok_arm = MatchArm {
                            tag: Some(some_tag),
                            vars: vec![ok_var.clone()],
                            var_modes: vec![Mode::Owned],
                            var_types: vec![some_ty.clone()],
                            body: Expr::new(
                                ExprKind::Var {
                                    name: ok_var,
                                    top_ref: None,
                                },
                                Some(some_ty.clone()),
                                loc.clone(),
                            ),
                            drops: Vec::new(),
                            loc: loc.clone(),
                        };
                        let err_arm = MatchArm {
                            tag: Some(none_tag),
                            vars: Vec::new(),
                            var_modes: Vec::new(),
                            var_types: Vec::new(),
                            body: Expr::new(
                                ExprKind::Perform {
                                    eff_ref: eff_cr,
                                    args: Vec::new(),
                                },
                                Some(Type::Never),
                                loc.clone(),
                            ),
                            drops: Vec::new(),
                            loc: loc.clone(),
                        };
                        Ok(Expr::new(
                            ExprKind::Match {
                                target: Box::new(inner2),
                                target_mode: Mode::Owned,
                                arms: vec![ok_arm, err_arm],
                            },
                            Some(some_ty),
                            loc.clone(),
                        ))
                    }
                    TryUnionKind::ResultLike {
                        ok_tag,
                        ok_ty,
                        err_tag,
                        err_ty,
                    } => {
                        let ok_var = self.fresh_sym("try_ok");
                        let err_var = self.fresh_sym("try_err");
                        let perf_args = if edecl.params.len() == 1 {
                            check_expected(
                                &err_ty,
                                Some(&edecl.params[0].ty),
                                loc,
                                &format!("try-or effect `{}`", edecl.name),
                            )?;
                            vec![Expr::new(
                                ExprKind::Var {
                                    name: err_var.clone(),
                                    top_ref: None,
                                },
                                Some(err_ty.clone()),
                                loc.clone(),
                            )]
                        } else {
                            Vec::new()
                        };
                        check_expected(&ok_ty, expected, loc, "try-or")?;
                        let ok_arm = MatchArm {
                            tag: Some(ok_tag),
                            vars: vec![ok_var.clone()],
                            var_modes: vec![Mode::Owned],
                            var_types: vec![ok_ty.clone()],
                            body: Expr::new(
                                ExprKind::Var {
                                    name: ok_var,
                                    top_ref: None,
                                },
                                Some(ok_ty.clone()),
                                loc.clone(),
                            ),
                            drops: Vec::new(),
                            loc: loc.clone(),
                        };
                        let err_arm = MatchArm {
                            tag: Some(err_tag),
                            vars: vec![err_var],
                            var_modes: vec![Mode::Owned],
                            var_types: vec![err_ty],
                            body: Expr::new(
                                ExprKind::Perform {
                                    eff_ref: eff_cr,
                                    args: perf_args,
                                },
                                Some(Type::Never),
                                loc.clone(),
                            ),
                            drops: Vec::new(),
                            loc: loc.clone(),
                        };
                        Ok(Expr::new(
                            ExprKind::Match {
                                target: Box::new(inner2),
                                target_mode: Mode::Owned,
                                arms: vec![ok_arm, err_arm],
                            },
                            Some(ok_ty),
                            loc.clone(),
                        ))
                    }
                }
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
                let mut arm_keys_resolved: Vec<(Vec<SwitchKey>, bool)> =
                    Vec::with_capacity(arms.len());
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
                    let defer = expected.is_none() && self.is_untyped_int_expr(&arm.body);
                    arm_keys_resolved.push((resolved_keys, defer));
                }
                let def_defer = expected.is_none() && self.is_untyped_int_expr(default);
                let mut arm_slots: Vec<Option<SwitchArm>> = vec![None; arms.len()];
                let mut def_slot: Option<Expr> = None;
                let mut res_ty: Option<Type> = None;
                for pass in 0..2 {
                    for (i, arm) in arms.iter().enumerate() {
                        let (ref resolved_keys, defer) = arm_keys_resolved[i];
                        if (pass == 0 && defer) || (pass == 1 && !defer) {
                            continue;
                        }
                        let arm_exp =
                            expected.or_else(|| res_ty.as_ref().filter(|t| **t != Type::Never));
                        let ab2 = self.elab_expr(&arm.body, arm_exp)?;
                        let at = ab2.ty_ref().clone();
                        res_ty = Some(match res_ty {
                            Some(prev) => reconcile_types(&prev, &at, &arm.loc)?,
                            None => at,
                        });
                        arm_slots[i] = Some(SwitchArm {
                            keys: resolved_keys.clone(),
                            body: ab2,
                            loc: arm.loc.clone(),
                        });
                    }
                    if (pass == 0 && !def_defer) || (pass == 1 && def_defer) {
                        let def_exp =
                            expected.or_else(|| res_ty.as_ref().filter(|t| **t != Type::Never));
                        let def2 = self.elab_expr(default, def_exp)?;
                        let dt = def2.ty_ref().clone();
                        res_ty = Some(match res_ty {
                            Some(prev) => reconcile_types(&prev, &dt, &default.loc)?,
                            None => dt,
                        });
                        def_slot = Some(def2);
                    }
                }
                let elab_arms: Vec<SwitchArm> = arm_slots
                    .into_iter()
                    .map(|a| a.expect("all switch arms elaborated"))
                    .collect();
                let def2 = def_slot.expect("switch default elaborated");
                let final_ty = res_ty.unwrap_or(Type::Never);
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
                        let (t_bmode, t_inner_ty) = Self::unwrap_borrow_ty(t2.ty_ref());
                        if *is_mut && t_bmode == Some(Mode::Ref) {
                            return Err(format!(
                                "bedrock [elaborate]: {}: cannot take `let-view #:mut` through immutable `(Ref ...)`",
                                loc
                            ));
                        }
                        let (sref, targs) = match t_inner_ty {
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
                        let i_exp = if self.is_untyped_int_expr(idx) {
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
                        let s_exp = if self.is_untyped_int_expr(start) {
                            Some(&Type::U64)
                        } else {
                            None
                        };
                        let l_exp = if self.is_untyped_int_expr(len) {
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
                        let k_exp = if self.is_untyped_int_expr(k) {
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
                let view_send_tyvars = vfn.send_tyvars.clone();
                let view_linear_tyvars = vfn.linear_tyvars.clone();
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
                    let is_deferred_lit = self.is_untyped_int_expr(a)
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
                    if !view_linear_tyvars.contains(tv) {
                        self.check_not_linear(
                            &ta,
                            loc,
                            &format!("generic view `{}` type argument", cr.name),
                        )?;
                    }
                    if view_send_tyvars.contains(tv)
                        && !self
                            .env
                            .layout(8)
                            .is_sendable_with_tyvars(&ta, &self.send_tyvars)
                    {
                        return Err(format!(
                            "bedrock [elaborate]: {}: type argument `{}` for type parameter `{}` of view `{}` does not satisfy `#:send` bound",
                            loc, ta, tv, cr.name
                        ));
                    }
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
                let b_exp = if self.is_untyped_int_expr(bound) {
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
                let mut elab_bs: Vec<LetBinding> = Vec::with_capacity(bindings.len());
                let mut btypes = Vec::with_capacity(bindings.len());
                for (b_idx, b) in bindings.iter().enumerate() {
                    let ann = match &b.ty_ann {
                        Some(t) => Some(self.elab_type(t, &b.init.loc)?),
                        None if self.is_untyped_int_expr(&b.init) => {
                            if bindings[b_idx + 1..].iter().any(|ob| ob.name == b.name) {
                                None
                            } else {
                                let mut init_locals: HashMap<String, Option<Type>> = HashMap::new();
                                for eb in &elab_bs {
                                    init_locals.insert(eb.name.clone(), eb.ty_ann.clone());
                                }
                                for ob in &bindings[b_idx + 1..] {
                                    init_locals.insert(ob.name.clone(), ob.ty_ann.clone());
                                }
                                Some(self.infer_binding_int_hint(
                                    &b.name,
                                    &b.init,
                                    &[],
                                    body,
                                    expected,
                                    &init_locals,
                                    Some((
                                        label.as_deref(),
                                        b_idx,
                                        invariant.as_ref(),
                                        decreases.as_ref(),
                                    )),
                                ))
                            }
                        }
                        None => None,
                    };
                    let init2 = self.elab_expr(&b.init, ann.as_ref())?;
                    let bty = ann.unwrap_or_else(|| init2.ty_ref().clone());
                    if b.mode == Mode::Owned && self.env.layout(8).type_borrow_mode(&bty).is_some() {
                        self.vars = saved;
                        return Err(format!(
                            "bedrock [elaborate]: {}: `loop` binding `{}` cannot have owned borrow type `{}` (declare as `(Ref ...)` or `(Mut ...)`)",
                            init2.loc, b.name, bty
                        ));
                    }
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
                // Pass 0: resolve and validate every handler clause signature upfront.
                let mut clause_meta: Vec<(KRef, DEffect, bool)> =
                    Vec::with_capacity(clauses.len());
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
                    let defer = expected.is_none()
                        && edecl.kind == EffectKind::Abort
                        && self.is_untyped_int_expr(&cl.body);
                    clause_meta.push((cr, edecl, defer));
                }
                let body_defer = expected.is_none() && self.is_untyped_int_expr(body);
                let mut body_slot: Option<Expr> = None;
                let mut cl_slots: Vec<Option<HandleClause>> = vec![None; clauses.len()];
                let mut res_ty: Option<Type> = None;

                for pass in 0..2 {
                    if (pass == 0 && !body_defer) || (pass == 1 && body_defer) {
                        let b_exp =
                            expected.or_else(|| res_ty.as_ref().filter(|t| **t != Type::Never));
                        let b2 = self.elab_expr(body, b_exp)?;
                        let bt = b2.ty_ref().clone();
                        res_ty = Some(match res_ty {
                            Some(prev) => reconcile_types(&prev, &bt, &body.loc)?,
                            None => bt,
                        });
                        body_slot = Some(b2);
                    }
                    for (i, cl) in clauses.iter().enumerate() {
                        let (ref cr, ref edecl, defer) = clause_meta[i];
                        if (pass == 0 && defer) || (pass == 1 && !defer) {
                            continue;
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
                                let cl_exp = expected
                                    .or_else(|| res_ty.as_ref().filter(|t| **t != Type::Never));
                                let cb2_res = self.elab_expr(&cl.body, cl_exp);
                                self.vars = saved;
                                let cb2 = cb2_res?;
                                let ct = cb2.ty_ref().clone();
                                res_ty = Some(match res_ty {
                                    Some(prev) => reconcile_types(&prev, &ct, &cl.loc)?,
                                    None => ct,
                                });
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
                        cl_slots[i] = Some(HandleClause {
                            eff_ref: cr.clone(),
                            vars: cl.vars.clone(),
                            body: cb2,
                            captures: Vec::new(),
                            loc: cl.loc.clone(),
                        });
                    }
                }
                let b2 = body_slot.expect("handle body elaborated");
                let eclauses: Vec<HandleClause> = cl_slots
                    .into_iter()
                    .map(|c| c.expect("all handle clauses elaborated"))
                    .collect();
                let final_ty = res_ty.unwrap_or(Type::Never);
                if final_ty != Type::Never {
                    check_expected(&final_ty, expected, loc, "handle")?;
                }
                Ok(Expr::new(
                    ExprKind::Handle {
                        body: Box::new(b2),
                        clauses: eclauses,
                    },
                    Some(final_ty),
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
                    Type::Ref(inner) | Type::Mut(inner) => match inner.as_ref() {
                        Type::Actor(r) => r.clone(),
                        _ => {
                            return Err(format!(
                                "bedrock [elaborate]: {}: actor-send! expects Actor, got {}",
                                loc,
                                a2.ty_ref()
                            ))
                        }
                    },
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
                    Type::Ref(inner) | Type::Mut(inner) => match inner.as_ref() {
                        Type::Actor(r) => r.clone(),
                        _ => {
                            return Err(format!(
                                "bedrock [elaborate]: {}: actor-ask! expects Actor, got {}",
                                loc,
                                a2.ty_ref()
                            ))
                        }
                    },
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
            ExprKind::ActorAskOr {
                actor,
                msg,
                args,
                timeout,
                fallback,
            } => self.elab_actor_ask_or(actor, msg, args, timeout.as_deref(), fallback, expected, loc),
        }
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn elab_actor_ask_or(
        &mut self,
        actor: &Expr,
        msg: &str,
        args: &[Expr],
        timeout: Option<&Expr>,
        fallback: &Expr,
        expected: Option<&Type>,
        loc: &Loc,
    ) -> Result<Expr, String> {
        let a2 = self.elab_expr(actor, None)?;
        let aref = match a2.ty_ref() {
            Type::Actor(r) => *r,
            Type::Ref(inner) | Type::Mut(inner) => match inner.as_ref() {
                Type::Actor(r) => *r,
                _ => {
                    return Err(format!(
                        "bedrock [elaborate]: {}: actor-ask-or! expects Actor, got {}",
                        loc,
                        a2.ty_ref()
                    ))
                }
            },
            other => {
                return Err(format!(
                    "bedrock [elaborate]: {}: actor-ask-or! expects Actor, got {}",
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
            .find(|h| h.msg_name == msg)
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
        let eto = match timeout {
            Some(t) => Some(Box::new(self.elab_expr(t, Some(&Type::U64))?)),
            None => None,
        };
        let rty = h.ret_ty.clone();
        let efb = self.elab_expr(fallback, Some(&rty))?;
        let mut eargs = Vec::with_capacity(args.len());
        for (a, p) in args.iter().zip(h.params.iter()) {
            eargs.push(self.elab_expr(a, Some(&p.ty))?);
        }
        check_expected(&rty, expected, loc, &format!("actor-ask-or! {}", msg))?;
        Ok(Expr::new(
            ExprKind::ActorAskOr {
                actor: Box::new(a2),
                msg: msg.to_string(),
                args: eargs,
                timeout: eto,
                fallback: Box::new(efb),
            },
            Some(rty),
            loc.clone(),
        ))
    }

    fn elab_lambda(
        &mut self,
        params: &[KParam],
        body: &Expr,
        expected_ty: Option<&Type>,
        exp_fn_override: Option<(&[KParam], Option<&Type>, FnQual, &HashSet<String>)>,
        loc: &Loc,
    ) -> Result<Expr, String> {
        let (exp_params, exp_ret, exp_qual, unresolved_opt) = match exp_fn_override {
            Some((ep, er, q, unres)) => (Some(ep), er, q, Some(unres)),
            None => match expected_ty {
                Some(Type::Fn(ep, er, q)) => (Some(ep.as_slice()), Some(er.as_ref()), *q, None),
                _ => (None, None, FnQual::NONE, None),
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
                                scoped_to: None,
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
                                scoped_to: None,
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
                            scoped_to: None,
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
            if self.env.layout(8).type_contains_second_class(&ret_ty, true)
                || self.env.layout(8).type_borrow_mode(&ret_ty).is_some()
            {
                return Err(format!(
                    "bedrock [elaborate]: {}: closure cannot return second-class or borrow type `{}`",
                    loc, ret_ty
                ));
            }
            let fn_ty = Type::Fn(resolved_ps.clone(), Box::new(ret_ty), exp_qual);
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
        let Type::Fn(exp_ps, exp_ret, exp_qual) = expected_fn else {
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
        if fparams.iter().any(|p| p.scoped_to.is_some()) {
            return Err(format!(
                "bedrock [elaborate]: {}: function `{}` has `#:scoped-to` parameters and cannot be eta-expanded into a `(Fn ...)` closure",
                loc, cr.name
            ));
        }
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
                scoped_to: None,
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
        let fty = Type::Fn(eta_params.clone(), Box::new(bty), *exp_qual);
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
            if tp.scoped_to.is_some() && cp.scoped_to != tp.scoped_to {
                return Err(format!(
                    "bedrock [elaborate]: {}: `{}` parameter #{} `#:scoped-to` constraint does not match caller `{}`",
                    loc, ctx_label, i, cur.name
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
        let idx2 = if self.is_untyped_int_expr(index) {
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
                scoped_to: p.scoped_to.clone(),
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
                    let a2 = if p.mode == Mode::Owned {
                        self.elab_expr(a, Some(&p.ty))?
                    } else {
                        let pass_exp = matches!(
                            a.kind,
                            ExprKind::Int(_)
                                | ExprKind::ArrayMake(_)
                                | ExprKind::ArrayRepeat { .. }
                                | ExprKind::StructMake { .. }
                                | ExprKind::StructMakeNamed { .. }
                                | ExprKind::UnionMake { .. }
                                | ExprKind::Lambda { .. }
                        );
                        let a2 = self.elab_expr(a, if pass_exp { Some(&p.ty) } else { None })?;
                        check_expected_for_param(a2.ty_ref(), p.mode, &p.ty, &a2.loc, &format!("argument `{}` of `{}`", p.name, lname))?;
                        a2
                    };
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
                let (forall, send_tyvars, linear_tyvars, regions, ghosts, params, ret_ty) = match decl {
                    FnCalleeDecl::Fn(f) => (
                        f.forall.clone(),
                        f.send_tyvars.clone(),
                        f.linear_tyvars.clone(),
                        f.regions.clone(),
                        f.ghosts.clone(),
                        f.params.clone(),
                        f.ret_ty.clone(),
                    ),
                    FnCalleeDecl::ExportC(e) => (
                        Vec::new(),
                        Vec::new(),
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
                    let is_deferred_lit = self.is_untyped_int_expr(a)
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
                            )
                            && (p.mode == Mode::Owned
                                || matches!(
                                    a.kind,
                                    ExprKind::Int(_)
                                        | ExprKind::ArrayMake(_)
                                        | ExprKind::ArrayRepeat { .. }
                                        | ExprKind::StructMake { .. }
                                        | ExprKind::StructMakeNamed { .. }
                                        | ExprKind::UnionMake { .. }
                                        | ExprKind::Lambda { .. }
                                ));
                        let exp_arg = if can_check_exp {
                            Some(pty_subst)
                        } else {
                            None
                        };
                        let a2 = self.elab_expr(a, exp_arg.as_ref())?;
                        let actual_unify_ty = if p.mode != Mode::Owned {
                            Self::unwrap_borrow_ty(a2.ty_ref()).1
                        } else {
                            a2.ty_ref()
                        };
                        unify_type_vars(&p.ty, actual_unify_ty, &forall_set, &mut tenv, loc)?;
                        unify_regions(&p.ty, actual_unify_ty, &reg_set, &mut reg_env);
                        unify_ix(&p.ty, actual_unify_ty, &ghost_set, &mut ix_env);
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
                    check_expected_for_param(
                        a2.ty_ref(),
                        p.mode,
                        &pty_final,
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
                        let ta = tenv.get(tv).cloned().ok_or_else(|| {
                            format!(
                                "bedrock [elaborate]: {}: could not infer type argument `{}` for `{}`",
                                loc, tv, cr.name
                            )
                        })?;
                        if send_tyvars.contains(tv)
                            && !self
                                .env
                                .layout(8)
                                .is_sendable_with_tyvars(&ta, &self.send_tyvars)
                        {
                            return Err(format!(
                                "bedrock [elaborate]: {}: type argument `{}` for type parameter `{}` of `{}` does not satisfy `#:send` bound",
                                loc, ta, tv, cr.name
                            ));
                        }
                        Ok(ta)
                    })
                    .collect::<Result<_, _>>()?;
                for (tv, ta) in forall.iter().zip(final_targs.iter()) {
                    self.check_type_arg_storable(
                        ta,
                        loc,
                        &format!("generic function `{}` type argument", cr.name),
                    )?;
                    if !linear_tyvars.contains(tv) {
                        self.check_not_linear(
                            ta,
                            loc,
                            &format!("generic function `{}` type argument", cr.name),
                        )?;
                    }
                }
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
                | "closure-pack-cfn"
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
                    _ if self.is_untyped_int_expr(&args[0]) => {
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
                let ty = match expected {
                    Some(t @ Type::Int(_, _)) | Some(t @ Type::F64) => t.clone(),
                    _ if !self.is_untyped_int_expr(&args[0]) => {
                        self.elab_expr(&args[0], None)?.ty_ref().clone()
                    }
                    _ if !self.is_untyped_int_expr(&args[1]) => {
                        self.elab_expr(&args[1], None)?.ty_ref().clone()
                    }
                    _ if !self.is_untyped_int_expr(&args[2]) => {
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
                let a_untyped_int = self.is_untyped_int_expr(&args[0]);
                let b_untyped_int = self.is_untyped_int_expr(&args[1]);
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
                    Type::In(_, elem) | Type::Ref(elem) | Type::Mut(elem) => *elem,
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
                if matches!(tty, Type::Ref(_)) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: cannot `mut-set!` through immutable `(Ref ...)`",
                        loc
                    ));
                }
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
                    Type::In(_, elem) | Type::Mut(elem) => *elem,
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
                if self.env.layout(8).type_contains_second_class(a1.ty_ref(), true)
                    || self.env.layout(8).type_borrow_mode(a1.ty_ref()).is_some()
                {
                    return Err(format!(
                        "bedrock [elaborate]: {}: cannot `swap!` second-class or borrow type `{}`",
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
                self.check_not_linear(&elem, loc, "`maybe-uninit-uninit`")?;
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
                self.check_not_linear(a2.ty_ref(), loc, "`maybe-uninit-new`")?;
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
                let (a_bmode, a_inner) = Self::unwrap_borrow_ty(a2.ty_ref());
                let Type::Box(inner) = a_inner.clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `box-deref` requires a `(Box T)`, got `{}`",
                        loc,
                        a2.ty_ref()
                    ));
                };
                if matches!(expected, Some(Type::Ref(_) | Type::Mut(_))) {
                    let pmode = a_bmode.or_else(|| self.infer_place_root_mode(&a2));
                    if let Some(coerced) =
                        Self::coerce_borrow_place(&inner, pmode, expected, loc, "box-deref")?
                    {
                        return Ok(mk(vec![a2], coerced, None));
                    }
                }
                check_expected(&inner, expected, loc, "box-deref")?;
                Ok(mk(vec![a2], *inner, None))
            }
            "shared-deref" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], None)?;
                let (_, a_inner) = Self::unwrap_borrow_ty(a2.ty_ref());
                let Type::Shared(inner) = a_inner.clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `shared-deref` requires a `(Shared T)`, got `{}`",
                        loc,
                        a2.ty_ref()
                    ));
                };
                if matches!(expected, Some(Type::Ref(_) | Type::Mut(_))) {
                    if let Some(coerced) = Self::coerce_borrow_place(
                        &inner,
                        Some(Mode::Ref),
                        expected,
                        loc,
                        "shared-deref",
                    )? {
                        return Ok(mk(vec![a2], coerced, None));
                    }
                }
                check_expected(&inner, expected, loc, "shared-deref")?;
                Ok(mk(vec![a2], *inner, None))
            }
            "in-deref" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], None)?;
                let (a_bmode, a_inner) = Self::unwrap_borrow_ty(a2.ty_ref());
                let Type::In(_, inner) = a_inner.clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `in-deref` requires an `(In r T)`, got `{}`",
                        loc,
                        a2.ty_ref()
                    ));
                };
                if matches!(expected, Some(Type::Ref(_) | Type::Mut(_))) {
                    let pmode = a_bmode.or_else(|| self.infer_place_root_mode(&a2));
                    if let Some(coerced) =
                        Self::coerce_borrow_place(&inner, pmode, expected, loc, "in-deref")?
                    {
                        return Ok(mk(vec![a2], coerced, None));
                    }
                }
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
                self.check_not_linear(a2.ty_ref(), loc, "`share`")?;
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
            "actor-clone" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], None)?;
                let act_ty = match a2.ty_ref() {
                    Type::Actor(r) => Type::Actor(r.clone()),
                    Type::Ref(inner) | Type::Mut(inner) => match inner.as_ref() {
                        Type::Actor(r) => Type::Actor(r.clone()),
                        _ => {
                            return Err(format!(
                                "bedrock [elaborate]: {}: `actor-clone` requires an `(Actor T)`, got `{}`",
                                loc,
                                a2.ty_ref()
                            ))
                        }
                    },
                    other => {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `actor-clone` requires an `(Actor T)`, got `{}`",
                            loc, other
                        ))
                    }
                };
                check_expected(&act_ty, expected, loc, "actor-clone")?;
                Ok(mk(vec![a2], act_ty, None))
            }
            "actor-self" => {
                require_arity(0)?;
                let Some(cur) = self.current_actor.clone() else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `actor-self` may only be used inside an actor `on` handler",
                        loc
                    ));
                };
                let act_ty = Type::Actor(cur);
                check_expected(&act_ty, expected, loc, "actor-self")?;
                Ok(mk(Vec::new(), act_ty, None))
            }
            "actor-stop!" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], None)?;
                let is_act = matches!(a2.ty_ref(), Type::Actor(_))
                    || matches!(a2.ty_ref(), Type::Ref(inner) | Type::Mut(inner) if matches!(inner.as_ref(), Type::Actor(_)));
                if !is_act {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `actor-stop!` requires an `(Actor T)`, got `{}`",
                        loc,
                        a2.ty_ref()
                    ));
                }
                check_expected(&Type::Unit, expected, loc, "actor-stop!")?;
                Ok(mk(vec![a2], Type::Unit, None))
            }
            "actor-is-stopped?" => {
                require_arity(1)?;
                let a2 = self.elab_expr(&args[0], None)?;
                let is_act = matches!(a2.ty_ref(), Type::Actor(_))
                    || matches!(a2.ty_ref(), Type::Ref(inner) | Type::Mut(inner) if matches!(inner.as_ref(), Type::Actor(_)));
                if !is_act {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `actor-is-stopped?` requires an `(Actor T)`, got `{}`",
                        loc,
                        a2.ty_ref()
                    ));
                }
                check_expected(&Type::Bool, expected, loc, "actor-is-stopped?")?;
                Ok(mk(vec![a2], Type::Bool, None))
            }
            "actor-drain!" => {
                require_arity(0)?;
                check_expected(&Type::Unit, expected, loc, "actor-drain!")?;
                Ok(mk(Vec::new(), Type::Unit, None))
            }
            "actor-set-workers!" => {
                require_arity(1)?;
                let n2 = self.elab_expr(&args[0], Some(&Type::U64))?;
                check_expected(&Type::Unit, expected, loc, "actor-set-workers!")?;
                Ok(mk(vec![n2], Type::Unit, None))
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
                self.check_not_linear(v2.ty_ref(), loc, "`arena-alloc`")?;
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
                let exp_elem = match expected {
                    Some(Type::In(_, inner)) => match inner.as_ref() {
                        Type::Slice(e, _) => Some(e.as_ref()),
                        _ => None,
                    },
                    _ => None,
                };
                let v2 = self.elab_expr(&args[2], exp_elem)?;
                self.check_type_arg_storable(v2.ty_ref(), loc, "`arena-alloc-slice` element")?;
                self.check_not_linear(v2.ty_ref(), loc, "`arena-alloc-slice` element")?;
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
                let a2 = self.elab_expr(&args[0], None)?;
                check_expected(Self::unwrap_borrow_ty(a2.ty_ref()).1, Some(&Type::AtomicU64), loc, "atomic-load")?;
                check_expected(&Type::U64, expected, loc, "atomic-load")?;
                Ok(mk(vec![a2], Type::U64, targ))
            }
            "atomic-store!" => {
                require_arity(2)?;
                let a2 = self.elab_expr(&args[0], None)?;
                check_expected(Self::unwrap_borrow_ty(a2.ty_ref()).1, Some(&Type::AtomicU64), loc, "atomic-store!")?;
                let v2 = self.elab_expr(&args[1], Some(&Type::U64))?;
                check_expected(&Type::Unit, expected, loc, "atomic-store!")?;
                Ok(mk(vec![a2, v2], Type::Unit, targ))
            }
            "atomic-fetch-add!" | "atomic-fetch-sub!" | "atomic-fetch-or!"
            | "atomic-fetch-and!" | "atomic-fetch-xor!" | "atomic-swap!" => {
                require_arity(2)?;
                let a2 = self.elab_expr(&args[0], None)?;
                check_expected(Self::unwrap_borrow_ty(a2.ty_ref()).1, Some(&Type::AtomicU64), loc, op)?;
                let d2 = self.elab_expr(&args[1], Some(&Type::U64))?;
                check_expected(&Type::U64, expected, loc, op)?;
                Ok(mk(vec![a2, d2], Type::U64, targ))
            }
            "atomic-cas!" => {
                require_arity(3)?;
                let a2 = self.elab_expr(&args[0], None)?;
                check_expected(Self::unwrap_borrow_ty(a2.ty_ref()).1, Some(&Type::AtomicU64), loc, "atomic-cas!")?;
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
                let Type::AtomicPtr(elem) = Self::unwrap_borrow_ty(a2.ty_ref()).1.clone() else {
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
                let Type::AtomicPtr(elem) = Self::unwrap_borrow_ty(a2.ty_ref()).1.clone() else {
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
                let Type::AtomicPtr(elem) = Self::unwrap_borrow_ty(a2.ty_ref()).1.clone() else {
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
                let Type::AtomicPtr(elem) = Self::unwrap_borrow_ty(a2.ty_ref()).1.clone() else {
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
                let i_exp = if self.is_untyped_int_expr(&args[1]) {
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
                if let Some(coerced) =
                    Self::coerce_borrow_place(&sty, None, expected, loc, "slice-from-raw-parts")?
                {
                    return Ok(mk(vec![p2, n2], coerced, None));
                }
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
                let i_exp = if self.is_untyped_int_expr(&args[1]) {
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
                let i_exp = if self.is_untyped_int_expr(&args[1]) {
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
            "closure-pack-cfn" => {
                require_arity(2)?;
                let thunk_exp = Type::Fn(Vec::new(), Box::new(Type::Unit), FnQual::NONE);
                let entry_ty =
                    Type::CFn(vec![Type::Ptr(Box::new(Type::U8))], Box::new(Type::Unit));
                let k_exp = Type::Fn(
                    vec![
                        KParam {
                            name: "entry".into(),
                            mode: Mode::Owned,
                            ty: entry_ty,
                            scoped_to: None,
                        },
                        KParam {
                            name: "ctx".into(),
                            mode: Mode::Owned,
                            ty: Type::Ptr(Box::new(Type::U8)),
                            scoped_to: None,
                        },
                    ],
                    Box::new(Type::I64),
                    FnQual::NONE,
                );
                let a0 = self.elab_expr(&args[0], Some(&thunk_exp))?;
                let a1 = self.elab_expr(&args[1], Some(&k_exp))?;
                check_expected(&Type::I64, expected, loc, "primitive `closure-pack-cfn`")?;
                Ok(mk(vec![a0, a1], Type::I64, None))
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
        let a_untyped_int = self.is_untyped_int_expr(a);
        let b_untyped_int = self.is_untyped_int_expr(b);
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

enum TryUnionKind {
    OptionLike {
        some_tag: String,
        some_ty: Type,
        none_tag: String,
    },
    ResultLike {
        ok_tag: String,
        ok_ty: Type,
        err_tag: String,
        err_ty: Type,
    },
}

fn classify_try_union(udecl: &DUnion, targs: &[Type]) -> Option<TryUnionKind> {
    if udecl.variants.len() != 2 {
        return None;
    }
    let tenv: HashMap<String, Type> = udecl
        .forall
        .iter()
        .cloned()
        .zip(targs.iter().cloned())
        .collect();
    let v0 = &udecl.variants[0];
    let v1 = &udecl.variants[1];
    match (v0.fields.len(), v1.fields.len()) {
        (1, 0) => Some(TryUnionKind::OptionLike {
            some_tag: v0.tag.clone(),
            some_ty: v0.fields[0].ty.subst_types(&tenv),
            none_tag: v1.tag.clone(),
        }),
        (0, 1) => Some(TryUnionKind::OptionLike {
            some_tag: v1.tag.clone(),
            some_ty: v1.fields[0].ty.subst_types(&tenv),
            none_tag: v0.tag.clone(),
        }),
        (1, 1) => {
            let is_ok = |t: &str| t == "Ok" || t.ends_with("Ok");
            let is_err =
                |t: &str| t == "Err" || t == "Error" || t.ends_with("Err") || t.ends_with("Error");
            let (ok_v, err_v) = if is_ok(&v0.tag) && !is_ok(&v1.tag) {
                (v0, v1)
            } else if is_ok(&v1.tag) && !is_ok(&v0.tag) {
                (v1, v0)
            } else if is_err(&v1.tag) && !is_err(&v0.tag) {
                (v0, v1)
            } else if is_err(&v0.tag) && !is_err(&v1.tag) {
                (v1, v0)
            } else {
                return None;
            };
            Some(TryUnionKind::ResultLike {
                ok_tag: ok_v.tag.clone(),
                ok_ty: ok_v.fields[0].ty.subst_types(&tenv),
                err_tag: err_v.tag.clone(),
                err_ty: err_v.fields[0].ty.subst_types(&tenv),
            })
        }
        _ => None,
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

fn check_expected_for_param(
    actual: &Type,
    param_mode: Mode,
    expected: &Type,
    loc: &Loc,
    ctx: &str,
) -> Result<(), String> {
    match (param_mode, actual) {
        (Mode::Ref, Type::Ref(inner)) | (Mode::Ref, Type::Mut(inner)) => {
            check_expected(inner, Some(expected), loc, ctx)
        }
        (Mode::Mut, Type::Mut(inner)) => check_expected(inner, Some(expected), loc, ctx),
        (Mode::Mut, Type::Ref(_)) => Err(format!(
            "bedrock [elaborate]: {}: cannot pass immutable `{}` to mutable `(Mut {})` in `{}`",
            loc, actual, expected, ctx
        )),
        _ => check_expected(actual, Some(expected), loc, ctx),
    }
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
        | (Type::MaybeUninit(ea), Type::MaybeUninit(eb))
        | (Type::Ref(ea), Type::Ref(eb))
        | (Type::Mut(ea), Type::Mut(eb)) => type_equal(ea, eb),
        (Type::Arena(ra), Type::Arena(rb)) => ra == rb,
        (Type::In(ra, ea), Type::In(rb, eb)) => ra == rb && type_equal(ea, eb),
        (Type::Actor(ra), Type::Actor(rb)) => k_ref_same(ra, rb),
        (Type::Fn(pa, ra, qa), Type::Fn(pb, rb, qb)) => {
            qa == qb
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
        // Subtyping: a `#:no-suspend`, `#:send`, and/or `#:static` closure may be passed where a less-qualified `(Fn ...)` is expected.
        (Type::Fn(pa, ra, qa), Type::Fn(pb, rb, qb))
            if (!qb.no_suspend || qa.no_suspend)
                && (!qb.send || qa.send)
                && (!qb.static_cap || qa.static_cap) =>
        {
            pa.len() == pb.len()
                && pa
                    .iter()
                    .zip(pb.iter())
                    .all(|(x, y)| x.mode == y.mode && type_equal(&x.ty, &y.ty))
                && type_equal(ra, rb)
        }
        // Reborrow subtyping: `(Mut T)` may coerce to `(Ref T)`.
        (Type::Mut(a), Type::Ref(b)) => type_equal(a, b),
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
    match (a, b) {
        (Type::Mut(x), Type::Ref(y)) if type_equal(x, y) => Ok(b.clone()),
        (Type::Ref(x), Type::Mut(y)) if type_equal(x, y) => Ok(a.clone()),
        _ => Err(format!(
            "bedrock [elaborate]: {}: incompatible branch types {} and {}",
            loc, a, b
        )),
    }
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
        | Type::MaybeUninit(e)
        | Type::Ref(e)
        | Type::Mut(e) => type_has_tvar(e),
        Type::Struct(_, args) | Type::Union(_, args) => args.iter().any(type_has_tvar),
        Type::Fn(ps, ret, _) => ps.iter().any(|p| type_has_tvar(&p.ty)) || type_has_tvar(ret),
        Type::CFn(ps, ret) => ps.iter().any(type_has_tvar) || type_has_tvar(ret),
        _ => false,
    }
}

fn unresolved_tvar_set(fset: &HashSet<String>, tenv: &HashMap<String, Type>) -> HashSet<String> {
    fset.iter()
        .filter(|tv| !tenv.contains_key(*tv))
        .cloned()
        .collect()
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
        | Type::MaybeUninit(e)
        | Type::Ref(e)
        | Type::Mut(e) => type_mentions_tvar_set(e, set),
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
        | Type::MaybeUninit(e)
        | Type::Ref(e)
        | Type::Mut(e) => type_mentions_region_set(e, set),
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
        | (Type::MaybeUninit(pe), Type::MaybeUninit(ae))
        | (Type::Ref(pe), Type::Ref(ae))
        | (Type::Mut(pe), Type::Mut(ae))
        | (Type::Ref(pe), Type::Mut(ae)) => {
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
        | (Type::MaybeUninit(pe), Type::MaybeUninit(ae))
        | (Type::Ref(pe), Type::Ref(ae))
        | (Type::Mut(pe), Type::Mut(ae))
        | (Type::Ref(pe), Type::Mut(ae)) => unify_regions(pe, ae, reg_set, renv),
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
        | (Type::MaybeUninit(pe), Type::MaybeUninit(ae))
        | (Type::Ref(pe), Type::Ref(ae))
        | (Type::Mut(pe), Type::Mut(ae))
        | (Type::Ref(pe), Type::Mut(ae)) => unify_ix(pe, ae, ghost_set, ix_env),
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

fn valid_const_type(ty: &Type, env: &CheckEnv<'_>, seen: &HashSet<String>) -> bool {
    match ty {
        Type::Int(_, _) | Type::Bool | Type::F64 | Type::CFn(_, _) => true,
        Type::Array(elem, _) => valid_const_type(elem, env, seen),
        Type::Struct(sref, targs) => {
            let Some((cr, sdecl)) = env.lookup_struct(sref) else {
                return false;
            };
            if sdecl.drop_fn.is_some() || sdecl.linear || sdecl.forall.len() != targs.len() {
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
    env: &'a CheckEnv<'a>,
    local_consts: HashMap<KRef, DConst>,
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
                .env
                .store
                .const_inits
                .get(&canon)
                .cloned()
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
    env: &CheckEnv<'_>,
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
    env: &CheckEnv<'_>,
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

/// Calls to a `#:drop` function are not in the source, so nothing else checks that they fit.
fn check_drop_fn(s: &DStruct, env: &CheckEnv<'_>) -> Result<(), String> {
    let Some(drop_fn) = &s.drop_fn else {
        return Ok(());
    };
    let of_params = |forall: &[String]| {
        let params = forall.iter().cloned().map(Type::Var).collect();
        Type::Struct(KRef::qualified(&env.mod_path, &s.name), params)
    };
    let fits = match env.lookup_fn(drop_fn) {
        Some((_, FnCalleeDecl::Fn(f))) => {
            let is_receiver = |p: &KParam| p.mode == Mode::Mut && p.ty == of_params(&f.forall);
            matches!(&f.params[..], [p] if is_receiver(p))
                && f.forall.len() == s.forall.len()
                && f.ret_ty == Type::Unit
                && f.requires.is_empty()
        }
        _ => false,
    };
    if fits {
        return Ok(());
    }
    Err(format!(
        "bedrock [elaborate]: {}: #:drop function `{}` of struct `{}` must be a `define-fn` that takes only a `(Mut {})`, returns Unit and has no #:requires",
        s.loc,
        drop_fn.name,
        s.name,
        of_params(&s.forall)
    ))
}

/// Pass 1 entrypoint: elaborate every declaration in `m` against `imported`.
pub fn elaborate_module<'a>(
    m: &ParsedModule,
    imported: &'a DeclStore,
) -> Result<(ParsedModule, CheckEnv<'a>), String> {
    let mut env = CheckEnv::build(m, imported);
    let mut sig_m = ParsedModule {
        mod_path: m.mod_path.clone(),
        pkg_name: m.pkg_name.clone(),
        effect_policy: m.effect_policy.clone(),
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
            linear: s.linear,
            fields: fields2,
            invariant: s.invariant.clone(),
            derives: s.derives.clone(),
            loc: s.loc.clone(),
        });
    }

    // Validate #:inline fields (must be #:layout union), #:layout union POD fields, #:drop non-linear fields, and #:static-zero structs.
    if sig_m.structs.iter().any(|s| {
        (s.layout == StructLayoutKind::Union && s.forall.is_empty())
            || s.fields.iter().any(|f| f.inline)
            || s.static_zero
            || s.drop_fn.is_some()
    }) {
        env.update_local_decls(&sig_m);
        let tmp_env = &env;
        let tmp_lay = tmp_env.layout(8);
        for s in &sig_m.structs {
            if s.drop_fn.is_some() {
                for f in &s.fields {
                    if tmp_lay.is_linear(&f.ty) {
                        return Err(format!(
                            "bedrock [elaborate]: {}: #:drop struct `{}` field `{}` cannot contain linear type `{}` (#:drop destructors cannot guarantee linear consumption)",
                            s.loc, s.name, f.name, f.ty
                        ));
                    }
                }
            }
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
                ctx.check_union_type_arg(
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
            derives: u.derives.clone(),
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
    env.update_local_types(&sig_m);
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
        let mut folder = ConstFolder {
            mod_path: &m.mod_path,
            env: &env,
            local_consts,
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
            env.consts.insert(kr.clone(), const_signature(d));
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
        let mut folder = ConstFolder {
            mod_path: &m.mod_path,
            env: &env,
            local_consts,
            cache: HashMap::new(),
            visiting: HashSet::new(),
        };
        let lay_g = env.layout(8);
        for g in &m.globals {
            let mut gctx = ElabCtx::new(&env);
            let gty = gctx.elab_type(&g.ty, &g.loc)?;
            gctx.check_type_arg_storable(&gty, &g.loc, &format!("global `{}`", g.name))?;
            gctx.check_not_linear(&gty, &g.loc, &format!("global `{}`", g.name))?;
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
            && (env0_c.layout(8).type_contains_second_class(&ret2, true)
                || env0_c.layout(8).type_borrow_mode(&ret2).is_some())
        {
            return Err(format!(
                "bedrock [elaborate]: {}: effect `{}` cannot return second-class or borrow type `{}`",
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
            is_taint: eff.is_taint,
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
        for tv in &f.send_tyvars {
            ctx.send_tyvars.insert(tv.clone());
        }
        for tv in &f.linear_tyvars {
            ctx.linear_tyvars.insert(tv.clone());
        }
        for r in &f.regions {
            ctx.regions.insert(r.clone());
        }
        let (ghosts2, elab_params) = ctx.elab_params(&f.params, &f.ghosts, &f.loc)?;
        for p in &elab_params {
            if let Some(ref target_name) = p.scoped_to {
                if !matches!(p.ty, Type::Fn(_, _, _)) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `#:scoped-to {}` is only allowed on closure (`(Fn ...)`) parameters, but `{}` has type `{}`",
                        f.loc, target_name, p.name, p.ty
                    ));
                }
                if target_name == &p.name {
                    return Err(format!(
                        "bedrock [elaborate]: {}: parameter `{}` of `{}` cannot be `#:scoped-to` itself",
                        f.loc, p.name, f.name
                    ));
                }
                let Some(target_p) = elab_params.iter().find(|tp| tp.name == *target_name) else {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `#:scoped-to` target `{}` on parameter `{}` is not a parameter of `{}`",
                        f.loc, target_name, p.name, f.name
                    ));
                };
                if target_p.mode == Mode::Owned {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `#:scoped-to` target `{}` on parameter `{}` of `{}` must be borrowed (`Ref` or `Mut`), not `Owned`",
                        f.loc, target_name, p.name, f.name
                    ));
                }
            }
        }
        let ret_ty = ctx.elab_type(&f.ret_ty, &f.loc)?;
        let fn_lay = env0_c.layout(8);
        if fn_lay.type_contains_second_class(&ret_ty, true) {
            return Err(format!(
                "bedrock [elaborate]: {}: function `{}` cannot return second-class type `{}`",
                f.loc, f.name, ret_ty
            ));
        }
        let resolved_borrow_from: Option<Vec<String>> = match fn_lay.type_borrow_mode(&ret_ty) {
            None => {
                if f.borrow_from.is_some() {
                    return Err(format!(
                        "bedrock [elaborate]: {}: `#:from` is only allowed on functions returning a borrow type, but `{}` returns `{}`",
                        f.loc, f.name, ret_ty
                    ));
                }
                None
            }
            Some(rmode) => {
                let from_names: Vec<String> = match &f.borrow_from {
                    Some(explicit) => explicit.clone(),
                    None => {
                        let borrowed: Vec<&KParam> = elab_params
                            .iter()
                            .filter(|p| p.mode != Mode::Owned)
                            .collect();
                        if borrowed.len() == 1 {
                            vec![borrowed[0].name.clone()]
                        } else if borrowed.is_empty() {
                            Vec::new()
                        } else {
                            return Err(format!(
                                "bedrock [elaborate]: {}: function `{}` returns borrow type `{}` with {} borrowed parameters; specify explicit `#:from (...)` to disambiguate",
                                f.loc,
                                f.name,
                                ret_ty,
                                borrowed.len()
                            ));
                        }
                    }
                };
                let mut seen_from = HashSet::new();
                for pname in &from_names {
                    if !seen_from.insert(pname.as_str()) {
                        return Err(format!(
                            "bedrock [elaborate]: {}: duplicate parameter `{}` in `#:from` of `{}`",
                            f.loc, pname, f.name
                        ));
                    }
                    let Some(p) = elab_params.iter().find(|p| p.name == *pname) else {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `#:from` parameter `{}` is not a parameter of `{}`",
                            f.loc, pname, f.name
                        ));
                    };
                    if p.mode == Mode::Owned {
                        return Err(format!(
                            "bedrock [elaborate]: {}: `#:from` parameter `{}` of `{}` must be borrowed (`Ref` or `Mut`), not `Owned`",
                            f.loc, pname, f.name
                        ));
                    }
                    if rmode == Mode::Mut && p.mode != Mode::Mut {
                        return Err(format!(
                            "bedrock [elaborate]: {}: function `{}` returning mutable borrow `{}` cannot borrow `#:from` immutable `Ref` parameter `{}`",
                            f.loc, f.name, ret_ty, pname
                        ));
                    }
                }
                Some(from_names)
            }
        };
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
            send_tyvars: f.send_tyvars.clone(),
            linear_tyvars: f.linear_tyvars.clone(),
            regions: f.regions.clone(),
            ghosts: ghosts2,
            params: elab_params,
            ret_ty,
            borrow_from: resolved_borrow_from,
            requires: reqs,
            ensures: enss,
            effects: effs2,
            body: Expr::new(ExprKind::Unit, None, f.body.loc.clone()), // elaborated in pass 1B
            loc: f.loc.clone(),
            attrs: f.attrs.clone(),
            derived_for: f.derived_for.clone(),
        });
    }

    for ex in &m.exports_c {
        let mut ctx = ElabCtx::new(&env0_c);
        let (_, elab_params) = ctx.elab_params(&ex.params, &[], &ex.loc)?;
        let ret_ty = ctx.elab_type(&ex.ret_ty, &ex.loc)?;
        let lay = env0_c.layout(8);
        if lay.type_contains_second_class(&ret_ty, true) || lay.type_borrow_mode(&ret_ty).is_some() {
            return Err(format!(
                "bedrock [elaborate]: {}: export-c `{}` cannot return second-class or borrow type `{}`",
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
            body: Expr::new(ExprKind::Unit, None, ex.body.loc.clone()),
            loc: ex.loc.clone(),
            attrs: ex.attrs.clone(),
        });
    }

    for im in &m.imports_c {
        let mut ctx = ElabCtx::new(&env0_c);
        let (_, elab_params) = ctx.elab_params(&im.params, &[], &im.loc)?;
        let ret_ty = ctx.elab_type(&im.ret_ty, &im.loc)?;
        let lay = env0_c.layout(8);
        if lay.type_contains_second_class(&ret_ty, true) || lay.type_borrow_mode(&ret_ty).is_some() {
            return Err(format!(
                "bedrock [elaborate]: {}: import-c `{}` cannot return second-class or borrow type `{}`",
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
            ctx.check_not_linear(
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
            if env0_c.layout(8).type_contains_second_class(&hret, true)
                || env0_c.layout(8).type_borrow_mode(&hret).is_some()
            {
                return Err(format!(
                    "bedrock [elaborate]: {}: actor `{}` handler `{}` cannot return second-class or borrow type `{}`",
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
                no_suspend: h.no_suspend,
                body: Expr::new(ExprKind::Unit, None, h.body.loc.clone()),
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
                        if ed.kind == EffectKind::Abort {
                            return Err(format!(
                                "bedrock [elaborate]: {}: dispatch table `{}` entry #{} (`{}`) cannot use #:abort effect `{}`",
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
    for s in &sig_m.structs {
        check_drop_fn(s, &env)?;
    }
    let env1 = &env;
    let mut out = sig_m;

    for (f, src) in out.fns.iter_mut().zip(&m.fns) {
        let mut ctx = ElabCtx::new(&env1);
        for tv in &f.forall {
            ctx.type_vars.insert(tv.clone());
        }
        for tv in &f.send_tyvars {
            ctx.send_tyvars.insert(tv.clone());
        }
        for tv in &f.linear_tyvars {
            ctx.linear_tyvars.insert(tv.clone());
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
        let body_src = if let Some((dk, ref target)) = f.derived_for {
            ctx.synth_derived_body(dk, target, f)?
        } else {
            src.body.clone()
        };
        f.body = ctx.elab_expr(&body_src, Some(&f.ret_ty))?;
        let allow_tail = f.view_sig().is_none() && f.regions.is_empty() && f.ghosts.is_empty();
        check_tail_positions(&f.body, allow_tail, !allow_tail, &f.name)?;
    }

    for (ex, src) in out.exports_c.iter_mut().zip(&m.exports_c) {
        let mut ctx = ElabCtx::new(&env1);
        for p in &ex.params {
            ctx.bind_var(p.name.clone(), p.mode, p.ty.clone(), false, false);
        }
        ctx.fn_ret_ty = Some(FnRetTarget::Typed(ex.ret_ty.clone()));
        ex.body = ctx.elab_expr(&src.body, Some(&ex.ret_ty))?;
        check_tail_positions(&ex.body, false, true, &ex.name)?;
    }

    for (a, src) in out.actors.iter_mut().zip(&m.actors) {
        let actor_ref = KRef::qualified(&m.mod_path, &a.name);
        for (h, src_h) in a.handlers.iter_mut().zip(&src.handlers) {
            let mut ctx = ElabCtx::new(&env1);
            ctx.current_actor = Some(actor_ref);
            ctx.bind_var("self".into(), Mode::Mut, Type::Actor(actor_ref), false, false);
            for f in &a.fields {
                ctx.bind_var(f.name.clone(), Mode::Mut, f.ty.clone(), false, false);
            }
            for p in &h.params {
                ctx.bind_var(p.name.clone(), p.mode, p.ty.clone(), false, false);
            }
            ctx.fn_ret_ty = Some(FnRetTarget::Typed(h.ret_ty.clone()));
            h.body = ctx.elab_expr(&src_h.body, Some(&h.ret_ty))?;
            check_tail_positions(&h.body, false, true, &h.msg_name)?;
        }
    }

    let mut test_names = HashSet::new();
    for t in &mut out.tests {
        if !test_names.insert(t.name.clone()) {
            return Err(format!(
                "bedrock [elaborate]: {}: there is already a define-test `{}`",
                t.loc, t.name
            ));
        }
        let mut ctx = ElabCtx::new(&env1);
        if let Some(ref mut p) = t.prop_param {
            p.ty = ctx.elab_type(&p.ty, &t.loc)?;
            let is_prop_tape = matches!(
                &p.ty,
                Type::Struct(r, targs)
                    if targs.is_empty()
                        && r.name == "Tape"
                        && r.mod_path.as_deref().is_some_and(|mp| {
                            mp.ends_with("/prop.rkt")
                                || mp.ends_with("\\prop.rkt")
                                || mp == "prop.rkt"
                        })
            );
            if p.mode != Mode::Mut || !is_prop_tape {
                return Err(format!(
                    "bedrock [elaborate]: {}: parameterized define-test `{}` parameter `{}` must have type `(Mut Tape)` from `bedrock/std/prop`, got `{:?} {}`",
                    t.loc, t.name, p.name, p.mode, p.ty
                ));
            }
            ctx.bind_var(p.name.clone(), p.mode, p.ty.clone(), false, false);
        }
        ctx.fn_ret_ty = Some(FnRetTarget::Test);
        t.body = ctx.elab_expr(&t.body, None)?;
        check_tail_positions(&t.body, false, true, &t.name)?;
        let bty = t.body.ty_ref();
        if !matches!(bty, Type::Bool | Type::Unit | Type::Never) {
            return Err(format!(
                "bedrock [elaborate]: {}: define-test `{}` must return `bool` or `Unit`, got `{}`",
                t.loc, t.name, bty
            ));
        }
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
        ExprKind::DestructStruct { target, body, .. } => {
            check_tail_positions(target, false, in_barrier, fn_name)?;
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
        ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
            check_tail_positions(actor, false, in_barrier, fn_name)?;
            if let Some(t) = timeout {
                check_tail_positions(t, false, in_barrier, fn_name)?;
            }
            check_tail_positions(fallback, false, in_barrier, fn_name)?;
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
        | ExprKind::RichMatch { .. }
        | ExprKind::LetElse { .. } | ExprKind::Try(_) | ExprKind::TryOr { .. }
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
    env: &CheckEnv<'_>,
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

fn is_valid_static_type(ty: &Type, env: &CheckEnv<'_>, vis: &mut HashSet<KRef>) -> bool {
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

fn make_static_zero_expr(ty: &Type, env: &CheckEnv<'_>, loc: &Loc) -> Result<Expr, String> {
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

fn type_contains_atomic(ty: &Type, env: &CheckEnv<'_>, vis: &mut HashSet<KRef>) -> bool {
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

// ============================================================================
// Rich Pattern Matching (`match` / `let-else`) Helpers & Decision-Tree Support
// ============================================================================

#[derive(Clone, Debug)]
struct MatchCol {
    var: String,
    mode: Mode,
    ty: Type,
    is_root: bool,
    direct_expr: Option<Expr>,
}

#[derive(Clone, Debug)]
enum PatBinding {
    Var {
        pat_var: String,
        col_var: String,
        mode: Mode,
        ty: Type,
    },
    Rebuilt {
        pat_var: String,
        expr: Expr,
        ty: Type,
    },
}

#[derive(Clone, Debug)]
struct MatchRow {
    pats: Vec<MatchPat>,
    guard: Option<Expr>,
    bindings: Vec<PatBinding>,
    arm_idx: usize,
}

struct RichMatchState<'a> {
    arms: &'a [RichMatchArm],
    pre_elab_arm: Option<&'a (usize, Expr)>,
    expected: Option<&'a Type>,
    res_ty: Option<Type>,
    saw_untyped_int_default: bool,
    retry_hint: Option<Type>,
    leaf_budget: usize,
    match_loc: Loc,
}

enum IdentPatClass {
    NullaryVariant(String),
    IntLit(i128),
    BoolLit(bool),
    Bind(String),
}

enum UnionColClass {
    Wild,
    Bind(String),
    Variant(String, Vec<MatchPat>),
}

enum IntColClass {
    Wild,
    Bind(String),
    Lit(i128),
}

fn pat_loc<'a>(pat: &'a MatchPat, fallback: &'a Loc) -> &'a Loc {
    match pat {
        MatchPat::Wild => fallback,
        MatchPat::Ident { loc, .. }
        | MatchPat::Int(_, loc)
        | MatchPat::Bool(_, loc)
        | MatchPat::Char(_, loc)
        | MatchPat::Ctor { loc, .. }
        | MatchPat::Box(_, loc)
        | MatchPat::Or(_, loc) => loc,
    }
}

fn check_pat_int_range(
    v: i128,
    w: u32,
    signed: bool,
    ty: &Type,
    loc: &Loc,
) -> Result<(), String> {
    let (lo, hi): (i128, i128) = if signed {
        let half = 1i128 << (w - 1);
        (-half, half - 1)
    } else if w == 64 {
        (0, u64::MAX as i128)
    } else {
        (0, (1i128 << w) - 1)
    };
    if v < lo || v > hi {
        return Err(format!(
            "bedrock [elaborate]: {}: match literal {} does not fit in type `{}` ([{}, {}])",
            loc, v, ty, lo, hi
        ));
    }
    Ok(())
}

fn expr_mentions_var(e: &Expr, target: &str) -> bool {
    match &e.kind {
        ExprKind::Var { name, top_ref: None } => name == target,
        ExprKind::Var { .. }
        | ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Unit
        | ExprKind::SizeOf(_)
        | ExprKind::StaticRef { .. }
        | ExprKind::TlsGet { .. }
        | ExprKind::CfnRef { .. } => false,
        ExprKind::Assert(ip) => ip_mentions_var(ip, target),
        ExprKind::Let { bindings, body, .. } => {
            bindings.iter().any(|b| expr_mentions_var(&b.init, target))
                || expr_mentions_var(body, target)
        }
        ExprKind::If {
            cond,
            then_br,
            else_br,
        } => {
            expr_mentions_var(cond, target)
                || expr_mentions_var(then_br, target)
                || expr_mentions_var(else_br, target)
        }
        ExprKind::Begin(es) | ExprKind::ArrayMake(es) | ExprKind::Recur { args: es, .. } => {
            es.iter().any(|x| expr_mentions_var(x, target))
        }
        ExprKind::Break { expr, .. } => expr_mentions_var(expr, target),
        ExprKind::Return(v)
        | ExprKind::Unsafe(v)
        | ExprKind::WithEpoch(v)
        | ExprKind::Try(v)
        | ExprKind::TryOr { expr: v, .. }
        | ExprKind::TlsSet { val: v, .. }
        | ExprKind::ArrayRepeat { val: v, .. } => expr_mentions_var(v, target),
        ExprKind::Defer { cleanup, body } => {
            expr_mentions_var(cleanup, target) || expr_mentions_var(body, target)
        }
        ExprKind::Call { callee, args, .. } => {
            matches!(callee, Callee::Local(n) if n == target)
                || args.iter().any(|a| expr_mentions_var(a, target))
        }
        ExprKind::TailCall { args, .. } => args.iter().any(|a| expr_mentions_var(a, target)),
        ExprKind::ViewJoin {
            view_body,
            cont_body,
            ..
        } => expr_mentions_var(view_body, target) || expr_mentions_var(cont_body, target),
        ExprKind::Prim { args, .. }
        | ExprKind::StructMake {
            field_exprs: args, ..
        }
        | ExprKind::UnionMake {
            field_exprs: args, ..
        }
        | ExprKind::Perform { args, .. }
        | ExprKind::ActorSpawn { inits: args, .. }
        | ExprKind::ViewYield { args, .. } => args.iter().any(|a| expr_mentions_var(a, target)),
        ExprKind::StructMakeNamed { named_fields, .. } => {
            named_fields.iter().any(|(_, v)| expr_mentions_var(v, target))
        }
        ExprKind::Dispatch { index, args, .. } => {
            expr_mentions_var(index, target) || args.iter().any(|a| expr_mentions_var(a, target))
        }
        ExprKind::Lambda { body, .. } | ExprKind::WithArena { body, .. } => {
            expr_mentions_var(body, target)
        }
        ExprKind::Field { target: t, .. } => expr_mentions_var(t, target),
        ExprKind::SetField {
            target: t, val: v, ..
        }
        | ExprKind::ArrayRef {
            target: t,
            index: v,
        }
        | ExprKind::SliceRef {
            target: t,
            index: v,
        } => expr_mentions_var(t, target) || expr_mentions_var(v, target),
        ExprKind::ArraySet {
            target: t,
            index,
            val,
        }
        | ExprKind::SliceSet {
            target: t,
            index,
            val,
        } => {
            expr_mentions_var(t, target)
                || expr_mentions_var(index, target)
                || expr_mentions_var(val, target)
        }
        ExprKind::Match { target: t, arms, .. } => {
            expr_mentions_var(t, target) || arms.iter().any(|a| expr_mentions_var(&a.body, target))
        }
        ExprKind::RichMatch { target: t, arms, .. } => {
            expr_mentions_var(t, target)
                || arms.iter().any(|a| {
                    a.guard.as_ref().is_some_and(|g| expr_mentions_var(g, target))
                        || expr_mentions_var(&a.body, target)
                })
        }
        ExprKind::LetElse {
            target: t,
            body,
            else_br,
            ..
        } => {
            expr_mentions_var(t, target)
                || expr_mentions_var(body, target)
                || expr_mentions_var(else_br, target)
        }
        ExprKind::Switch {
            target: t,
            arms,
            default,
        } => {
            expr_mentions_var(t, target)
                || arms.iter().any(|a| expr_mentions_var(&a.body, target))
                || expr_mentions_var(default, target)
        }
        ExprKind::Loop {
            bindings,
            invariant,
            body,
            ..
        } => {
            bindings.iter().any(|b| expr_mentions_var(&b.init, target))
                || invariant.as_ref().is_some_and(|ip| ip_mentions_var(ip, target))
                || expr_mentions_var(body, target)
        }
        ExprKind::ForIndex { bound, body, .. } => {
            expr_mentions_var(bound, target) || expr_mentions_var(body, target)
        }
        ExprKind::LetView { view, body, .. } => {
            view_mentions_var(view, target) || expr_mentions_var(body, target)
        }
        ExprKind::LetViewCall { args, body, .. } => {
            args.iter().any(|a| expr_mentions_var(a, target)) || expr_mentions_var(body, target)
        }
        ExprKind::Handle { body, clauses } => {
            expr_mentions_var(body, target)
                || clauses.iter().any(|c| expr_mentions_var(&c.body, target))
        }
        ExprKind::ActorSend { actor, args, .. } | ExprKind::ActorAsk { actor, args, .. } => {
            expr_mentions_var(actor, target) || args.iter().any(|a| expr_mentions_var(a, target))
        }
        ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
            expr_mentions_var(actor, target)
                || args.iter().any(|a| expr_mentions_var(a, target))
                || timeout.as_deref().is_some_and(|t| expr_mentions_var(t, target))
                || expr_mentions_var(fallback, target)
        }
        ExprKind::DestructStruct { target: t, body, .. } => {
            expr_mentions_var(t, target) || expr_mentions_var(body, target)
        }
    }
}

fn view_mentions_var(v: &ViewExpr, target: &str) -> bool {
    match v {
        ViewExpr::Field(t, _)
        | ViewExpr::ArraySlice(t)
        | ViewExpr::BoxDeref(t)
        | ViewExpr::SharedDeref(t)
        | ViewExpr::InDeref(t)
        | ViewExpr::MaybeUninitDeref(t)
        | ViewExpr::Alias(t) => expr_mentions_var(t, target),
        ViewExpr::SliceAt(a, b) | ViewExpr::SplitAt(a, b) => {
            expr_mentions_var(a, target) || expr_mentions_var(b, target)
        }
        ViewExpr::SubSlice(a, b, c) => {
            expr_mentions_var(a, target)
                || expr_mentions_var(b, target)
                || expr_mentions_var(c, target)
        }
        ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => false,
    }
}

fn ix_mentions_var(ix: &Ix, target: &str) -> bool {
    match ix {
        Ix::Var(n, _, _) => n == target,
        Ix::Field(f) => f.root == target,
        Ix::Lit(_, _) | Ix::SizeOf(_) => false,
        Ix::BinOp(_, l, r, _) => ix_mentions_var(l, target) || ix_mentions_var(r, target),
        Ix::UnOp(_, a, _) | Ix::Cast(_, a, _, _) => ix_mentions_var(a, target),
    }
}

fn ip_mentions_var(ip: &Ip, target: &str) -> bool {
    match ip {
        Ip::Bool(_) => false,
        Ip::Cmp(_, l, r, _) | Ip::NoOvf(_, l, r, _, _) => {
            ix_mentions_var(l, target) || ix_mentions_var(r, target)
        }
        Ip::And(ps) | Ip::Or(ps) => ps.iter().any(|p| ip_mentions_var(p, target)),
        Ip::Not(p) => ip_mentions_var(p, target),
    }
}

fn subst_vars_in_ix(ix: &Ix, ren: &HashMap<String, String>) -> Ix {
    match ix {
        Ix::Var(n, w, s) => Ix::Var(ren.get(n).cloned().unwrap_or_else(|| n.clone()), *w, *s),
        Ix::Field(f) => {
            let mut f2 = (**f).clone();
            if let Some(r) = ren.get(&f2.root) {
                f2.root = r.clone();
            }
            Ix::Field(Box::new(f2))
        }
        Ix::Lit(_, _) | Ix::SizeOf(_) => ix.clone(),
        Ix::BinOp(op, l, r, w) => Ix::BinOp(
            *op,
            Box::new(subst_vars_in_ix(l, ren)),
            Box::new(subst_vars_in_ix(r, ren)),
            *w,
        ),
        Ix::UnOp(op, a, w) => Ix::UnOp(*op, Box::new(subst_vars_in_ix(a, ren)), *w),
        Ix::Cast(op, a, fw, tw) => Ix::Cast(*op, Box::new(subst_vars_in_ix(a, ren)), *fw, *tw),
    }
}

fn subst_vars_in_ip(ip: &Ip, ren: &HashMap<String, String>) -> Ip {
    match ip {
        Ip::Bool(b) => Ip::Bool(*b),
        Ip::Cmp(op, l, r, s) => Ip::Cmp(*op, subst_vars_in_ix(l, ren), subst_vars_in_ix(r, ren), *s),
        Ip::And(ps) => Ip::And(ps.iter().map(|p| subst_vars_in_ip(p, ren)).collect()),
        Ip::Or(ps) => Ip::Or(ps.iter().map(|p| subst_vars_in_ip(p, ren)).collect()),
        Ip::Not(p) => Ip::Not(Box::new(subst_vars_in_ip(p, ren))),
        Ip::NoOvf(op, l, r, w, s) => {
            Ip::NoOvf(*op, subst_vars_in_ix(l, ren), subst_vars_in_ix(r, ren), *w, *s)
        }
    }
}

fn subst_vars_in_ty(ty: &Type, ren: &HashMap<String, String>) -> Type {
    match ty {
        Type::Slice(e, len) => {
            Type::Slice(Box::new(subst_vars_in_ty(e, ren)), Box::new(subst_vars_in_ix(len, ren)))
        }
        Type::Array(e, n) => Type::Array(Box::new(subst_vars_in_ty(e, ren)), *n),
        Type::Simd(e, n) => Type::Simd(Box::new(subst_vars_in_ty(e, ren)), *n),
        Type::Struct(r, ta) => {
            Type::Struct(*r, ta.iter().map(|t| subst_vars_in_ty(t, ren)).collect())
        }
        Type::Union(r, ta) => {
            Type::Union(*r, ta.iter().map(|t| subst_vars_in_ty(t, ren)).collect())
        }
        Type::Ptr(e) => Type::Ptr(Box::new(subst_vars_in_ty(e, ren))),
        Type::Box(e) => Type::Box(Box::new(subst_vars_in_ty(e, ren))),
        Type::Shared(e) => Type::Shared(Box::new(subst_vars_in_ty(e, ren))),
        Type::In(r, e) => Type::In(r.clone(), Box::new(subst_vars_in_ty(e, ren))),
        Type::AtomicPtr(e) => Type::AtomicPtr(Box::new(subst_vars_in_ty(e, ren))),
        Type::MaybeUninit(e) => Type::MaybeUninit(Box::new(subst_vars_in_ty(e, ren))),
        Type::Ref(e) => Type::Ref(Box::new(subst_vars_in_ty(e, ren))),
        Type::Mut(e) => Type::Mut(Box::new(subst_vars_in_ty(e, ren))),
        _ => ty.clone(),
    }
}

fn subst_vars_in_view(v: &ViewExpr, ren: &HashMap<String, String>) -> ViewExpr {
    match v {
        ViewExpr::Field(t, f) => ViewExpr::Field(Box::new(subst_vars_in_expr(t, ren)), f.clone()),
        ViewExpr::SliceAt(a, b) => ViewExpr::SliceAt(
            Box::new(subst_vars_in_expr(a, ren)),
            Box::new(subst_vars_in_expr(b, ren)),
        ),
        ViewExpr::SubSlice(a, b, c) => ViewExpr::SubSlice(
            Box::new(subst_vars_in_expr(a, ren)),
            Box::new(subst_vars_in_expr(b, ren)),
            Box::new(subst_vars_in_expr(c, ren)),
        ),
        ViewExpr::SplitAt(a, b) => ViewExpr::SplitAt(
            Box::new(subst_vars_in_expr(a, ren)),
            Box::new(subst_vars_in_expr(b, ren)),
        ),
        ViewExpr::ArraySlice(t) => ViewExpr::ArraySlice(Box::new(subst_vars_in_expr(t, ren))),
        ViewExpr::BoxDeref(t) => ViewExpr::BoxDeref(Box::new(subst_vars_in_expr(t, ren))),
        ViewExpr::SharedDeref(t) => ViewExpr::SharedDeref(Box::new(subst_vars_in_expr(t, ren))),
        ViewExpr::InDeref(t) => ViewExpr::InDeref(Box::new(subst_vars_in_expr(t, ren))),
        ViewExpr::MaybeUninitDeref(t) => {
            ViewExpr::MaybeUninitDeref(Box::new(subst_vars_in_expr(t, ren)))
        }
        ViewExpr::Alias(t) => ViewExpr::Alias(Box::new(subst_vars_in_expr(t, ren))),
        ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => v.clone(),
    }
}

fn subst_vars_in_expr(e: &Expr, ren: &HashMap<String, String>) -> Expr {
    if ren.is_empty() {
        return e.clone();
    }
    let ty = e.ty.as_ref().map(|t| subst_vars_in_ty(t, ren));
    let loc = e.loc.clone();
    let kind = match &e.kind {
        ExprKind::Var { name, top_ref: None } => ExprKind::Var {
            name: ren.get(name).cloned().unwrap_or_else(|| name.clone()),
            top_ref: None,
        },
        ExprKind::Var { .. }
        | ExprKind::Int(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Unit
        | ExprKind::StaticRef { .. }
        | ExprKind::TlsGet { .. }
        | ExprKind::CfnRef { .. } => e.kind.clone(),
        ExprKind::SizeOf(t) => ExprKind::SizeOf(subst_vars_in_ty(t, ren)),
        ExprKind::Assert(ip) => ExprKind::Assert(subst_vars_in_ip(ip, ren)),
        ExprKind::Let {
            bindings,
            kind,
            body,
            drops,
        } => ExprKind::Let {
            bindings: bindings
                .iter()
                .map(|b| LetBinding {
                    name: b.name.clone(),
                    mode: b.mode,
                    ty_ann: b.ty_ann.as_ref().map(|t| subst_vars_in_ty(t, ren)),
                    init: subst_vars_in_expr(&b.init, ren),
                })
                .collect(),
            kind: *kind,
            body: Box::new(subst_vars_in_expr(body, ren)),
            drops: drops.clone(),
        },
        ExprKind::If {
            cond,
            then_br,
            else_br,
        } => ExprKind::If {
            cond: Box::new(subst_vars_in_expr(cond, ren)),
            then_br: Box::new(subst_vars_in_expr(then_br, ren)),
            else_br: Box::new(subst_vars_in_expr(else_br, ren)),
        },
        ExprKind::Begin(es) => {
            ExprKind::Begin(es.iter().map(|x| subst_vars_in_expr(x, ren)).collect())
        }
        ExprKind::ArrayMake(es) => {
            ExprKind::ArrayMake(es.iter().map(|x| subst_vars_in_expr(x, ren)).collect())
        }
        ExprKind::ArrayRepeat { val, count } => ExprKind::ArrayRepeat {
            val: Box::new(subst_vars_in_expr(val, ren)),
            count: *count,
        },
        ExprKind::Call {
            callee,
            type_args,
            ghost_args,
            args,
        } => ExprKind::Call {
            callee: match callee {
                Callee::Local(n) => Callee::Local(ren.get(n).cloned().unwrap_or_else(|| n.clone())),
                Callee::TopLevel(r) => Callee::TopLevel(*r),
            },
            type_args: type_args.iter().map(|t| subst_vars_in_ty(t, ren)).collect(),
            ghost_args: ghost_args.iter().map(|g| subst_vars_in_ix(g, ren)).collect(),
            args: args.iter().map(|a| subst_vars_in_expr(a, ren)).collect(),
        },
        ExprKind::TailCall {
            callee,
            type_args,
            args,
        } => ExprKind::TailCall {
            callee: *callee,
            type_args: type_args.iter().map(|t| subst_vars_in_ty(t, ren)).collect(),
            args: args.iter().map(|a| subst_vars_in_expr(a, ren)).collect(),
        },
        ExprKind::Dispatch {
            table,
            index,
            args,
            tail,
        } => ExprKind::Dispatch {
            table: *table,
            index: Box::new(subst_vars_in_expr(index, ren)),
            args: args.iter().map(|a| subst_vars_in_expr(a, ren)).collect(),
            tail: *tail,
        },
        ExprKind::Prim {
            op,
            type_arg,
            order,
            args,
        } => ExprKind::Prim {
            op: op.clone(),
            type_arg: type_arg.as_ref().map(|t| subst_vars_in_ty(t, ren)),
            order: order.clone(),
            args: args.iter().map(|a| subst_vars_in_expr(a, ren)).collect(),
        },
        ExprKind::Lambda {
            params,
            body,
            captures,
        } => ExprKind::Lambda {
            params: params.clone(),
            body: Box::new(subst_vars_in_expr(body, ren)),
            captures: captures.clone(),
        },
        ExprKind::StructMake {
            struct_ref,
            type_args,
            field_exprs,
            union_field,
        } => ExprKind::StructMake {
            struct_ref: *struct_ref,
            type_args: type_args.iter().map(|t| subst_vars_in_ty(t, ren)).collect(),
            field_exprs: field_exprs
                .iter()
                .map(|x| subst_vars_in_expr(x, ren))
                .collect(),
            union_field: union_field.clone(),
        },
        ExprKind::StructMakeNamed {
            struct_ref,
            type_args,
            named_fields,
            zero_rest,
        } => ExprKind::StructMakeNamed {
            struct_ref: *struct_ref,
            type_args: type_args.iter().map(|t| subst_vars_in_ty(t, ren)).collect(),
            named_fields: named_fields
                .iter()
                .map(|(n, v)| (n.clone(), subst_vars_in_expr(v, ren)))
                .collect(),
            zero_rest: *zero_rest,
        },
        ExprKind::UnionMake {
            union_ref,
            type_args,
            tag,
            field_exprs,
        } => ExprKind::UnionMake {
            union_ref: *union_ref,
            type_args: type_args.iter().map(|t| subst_vars_in_ty(t, ren)).collect(),
            tag: tag.clone(),
            field_exprs: field_exprs
                .iter()
                .map(|x| subst_vars_in_expr(x, ren))
                .collect(),
        },
        ExprKind::Field { target, field_name } => ExprKind::Field {
            target: Box::new(subst_vars_in_expr(target, ren)),
            field_name: field_name.clone(),
        },
        ExprKind::SetField {
            target,
            field_name,
            val,
            return_old,
        } => ExprKind::SetField {
            target: Box::new(subst_vars_in_expr(target, ren)),
            field_name: field_name.clone(),
            val: Box::new(subst_vars_in_expr(val, ren)),
            return_old: *return_old,
        },
        ExprKind::ArrayRef { target, index } => ExprKind::ArrayRef {
            target: Box::new(subst_vars_in_expr(target, ren)),
            index: Box::new(subst_vars_in_expr(index, ren)),
        },
        ExprKind::ArraySet { target, index, val } => ExprKind::ArraySet {
            target: Box::new(subst_vars_in_expr(target, ren)),
            index: Box::new(subst_vars_in_expr(index, ren)),
            val: Box::new(subst_vars_in_expr(val, ren)),
        },
        ExprKind::SliceRef { target, index } => ExprKind::SliceRef {
            target: Box::new(subst_vars_in_expr(target, ren)),
            index: Box::new(subst_vars_in_expr(index, ren)),
        },
        ExprKind::SliceSet { target, index, val } => ExprKind::SliceSet {
            target: Box::new(subst_vars_in_expr(target, ren)),
            index: Box::new(subst_vars_in_expr(index, ren)),
            val: Box::new(subst_vars_in_expr(val, ren)),
        },
        ExprKind::Match {
            target,
            target_mode,
            arms,
        } => ExprKind::Match {
            target: Box::new(subst_vars_in_expr(target, ren)),
            target_mode: *target_mode,
            arms: arms
                .iter()
                .map(|a| MatchArm {
                    tag: a.tag.clone(),
                    vars: a.vars.clone(),
                    var_modes: a.var_modes.clone(),
                    var_types: a.var_types.clone(),
                    body: subst_vars_in_expr(&a.body, ren),
                    drops: a.drops.clone(),
                    loc: a.loc.clone(),
                })
                .collect(),
        },
        ExprKind::RichMatch {
            target,
            target_mode,
            arms,
        } => ExprKind::RichMatch {
            target: Box::new(subst_vars_in_expr(target, ren)),
            target_mode: *target_mode,
            arms: arms
                .iter()
                .map(|a| RichMatchArm {
                    pat: a.pat.clone(),
                    guard: a.guard.as_ref().map(|g| subst_vars_in_expr(g, ren)),
                    body: subst_vars_in_expr(&a.body, ren),
                    loc: a.loc.clone(),
                })
                .collect(),
        },
        ExprKind::LetElse {
            target,
            target_mode,
            pat,
            body,
            else_br,
        } => ExprKind::LetElse {
            target: Box::new(subst_vars_in_expr(target, ren)),
            target_mode: *target_mode,
            pat: pat.clone(),
            body: Box::new(subst_vars_in_expr(body, ren)),
            else_br: Box::new(subst_vars_in_expr(else_br, ren)),
        },
        ExprKind::Switch {
            target,
            arms,
            default,
        } => ExprKind::Switch {
            target: Box::new(subst_vars_in_expr(target, ren)),
            arms: arms
                .iter()
                .map(|a| SwitchArm {
                    keys: a.keys.clone(),
                    body: subst_vars_in_expr(&a.body, ren),
                    loc: a.loc.clone(),
                })
                .collect(),
            default: Box::new(subst_vars_in_expr(default, ren)),
        },
        ExprKind::Loop {
            label,
            bindings,
            invariant,
            decreases,
            body,
        } => ExprKind::Loop {
            label: label.clone(),
            bindings: bindings
                .iter()
                .map(|b| LetBinding {
                    name: b.name.clone(),
                    mode: b.mode,
                    ty_ann: b.ty_ann.as_ref().map(|t| subst_vars_in_ty(t, ren)),
                    init: subst_vars_in_expr(&b.init, ren),
                })
                .collect(),
            invariant: invariant.as_ref().map(|ip| subst_vars_in_ip(ip, ren)),
            decreases: decreases.as_ref().map(|ix| subst_vars_in_ix(ix, ren)),
            body: Box::new(subst_vars_in_expr(body, ren)),
        },
        ExprKind::Recur { label, args } => ExprKind::Recur {
            label: label.clone(),
            args: args.iter().map(|a| subst_vars_in_expr(a, ren)).collect(),
        },
        ExprKind::Break { label, expr } => ExprKind::Break {
            label: label.clone(),
            expr: Box::new(subst_vars_in_expr(expr, ren)),
        },
        ExprKind::ForIndex { var, bound, body } => ExprKind::ForIndex {
            var: var.clone(),
            bound: Box::new(subst_vars_in_expr(bound, ren)),
            body: Box::new(subst_vars_in_expr(body, ren)),
        },
        ExprKind::LetView {
            is_mut,
            names,
            view,
            body,
        } => ExprKind::LetView {
            is_mut: *is_mut,
            names: names.clone(),
            view: subst_vars_in_view(view, ren),
            body: Box::new(subst_vars_in_expr(body, ren)),
        },
        ExprKind::LetViewCall {
            callee,
            type_args,
            args,
            names,
            var_modes,
            var_types,
            body,
            drops,
        } => ExprKind::LetViewCall {
            callee: *callee,
            type_args: type_args.iter().map(|t| subst_vars_in_ty(t, ren)).collect(),
            args: args.iter().map(|a| subst_vars_in_expr(a, ren)).collect(),
            names: names.clone(),
            var_modes: var_modes.clone(),
            var_types: var_types.clone(),
            body: Box::new(subst_vars_in_expr(body, ren)),
            drops: drops.clone(),
        },
        ExprKind::ViewJoin {
            label,
            view_body,
            names,
            var_modes,
            var_types,
            cont_body,
        } => ExprKind::ViewJoin {
            label: label.clone(),
            view_body: Box::new(subst_vars_in_expr(view_body, ren)),
            names: names.clone(),
            var_modes: var_modes.clone(),
            var_types: var_types.clone(),
            cont_body: Box::new(subst_vars_in_expr(cont_body, ren)),
        },
        ExprKind::ViewYield {
            label,
            args,
            arg_modes,
        } => ExprKind::ViewYield {
            label: label.clone(),
            args: args.iter().map(|a| subst_vars_in_expr(a, ren)).collect(),
            arg_modes: arg_modes.clone(),
        },
        ExprKind::Perform { eff_ref, args } => ExprKind::Perform {
            eff_ref: *eff_ref,
            args: args.iter().map(|a| subst_vars_in_expr(a, ren)).collect(),
        },
        ExprKind::Handle { body, clauses } => ExprKind::Handle {
            body: Box::new(subst_vars_in_expr(body, ren)),
            clauses: clauses
                .iter()
                .map(|c| HandleClause {
                    eff_ref: c.eff_ref,
                    vars: c.vars.clone(),
                    body: subst_vars_in_expr(&c.body, ren),
                    captures: c.captures.clone(),
                    loc: c.loc.clone(),
                })
                .collect(),
        },
        ExprKind::WithArena { region, body } => ExprKind::WithArena {
            region: region.clone(),
            body: Box::new(subst_vars_in_expr(body, ren)),
        },
        ExprKind::WithEpoch(b) => ExprKind::WithEpoch(Box::new(subst_vars_in_expr(b, ren))),
        ExprKind::Unsafe(b) => ExprKind::Unsafe(Box::new(subst_vars_in_expr(b, ren))),
        ExprKind::Return(b) => ExprKind::Return(Box::new(subst_vars_in_expr(b, ren))),
        ExprKind::Defer { cleanup, body } => ExprKind::Defer {
            cleanup: Box::new(subst_vars_in_expr(cleanup, ren)),
            body: Box::new(subst_vars_in_expr(body, ren)),
        },
        ExprKind::Try(b) => ExprKind::Try(Box::new(subst_vars_in_expr(b, ren))),
        ExprKind::TryOr { expr, eff_ref } => ExprKind::TryOr {
            expr: Box::new(subst_vars_in_expr(expr, ren)),
            eff_ref: *eff_ref,
        },
        ExprKind::TlsSet { global_ref, val } => ExprKind::TlsSet {
            global_ref: *global_ref,
            val: Box::new(subst_vars_in_expr(val, ren)),
        },
        ExprKind::ActorSpawn { actor_ref, inits } => ExprKind::ActorSpawn {
            actor_ref: *actor_ref,
            inits: inits.iter().map(|a| subst_vars_in_expr(a, ren)).collect(),
        },
        ExprKind::ActorSend { actor, msg, args } => ExprKind::ActorSend {
            actor: Box::new(subst_vars_in_expr(actor, ren)),
            msg: msg.clone(),
            args: args.iter().map(|a| subst_vars_in_expr(a, ren)).collect(),
        },
        ExprKind::ActorAsk { actor, msg, args } => ExprKind::ActorAsk {
            actor: Box::new(subst_vars_in_expr(actor, ren)),
            msg: msg.clone(),
            args: args.iter().map(|a| subst_vars_in_expr(a, ren)).collect(),
        },
        ExprKind::ActorAskOr { actor, msg, args, timeout, fallback } => ExprKind::ActorAskOr {
            actor: Box::new(subst_vars_in_expr(actor, ren)),
            msg: msg.clone(),
            args: args.iter().map(|a| subst_vars_in_expr(a, ren)).collect(),
            timeout: timeout.as_ref().map(|t| Box::new(subst_vars_in_expr(t, ren))),
            fallback: Box::new(subst_vars_in_expr(fallback, ren)),
        },
        ExprKind::DestructStruct {
            struct_ref,
            type_args,
            fields,
            field_types,
            target,
            body,
            drops,
        } => ExprKind::DestructStruct {
            struct_ref: *struct_ref,
            type_args: type_args.iter().map(|t| subst_vars_in_ty(t, ren)).collect(),
            fields: fields.clone(),
            field_types: field_types.clone(),
            target: Box::new(subst_vars_in_expr(target, ren)),
            body: Box::new(subst_vars_in_expr(body, ren)),
            drops: drops.clone(),
        },
    };
    Expr::new(kind, ty, loc)
}

// ============================================================================
// `#:derive (clone eq hash)` Synthesis
// ============================================================================

const DERIVE_HASH_SEED: i128 = 0x517cc1b727220a95u64 as i128;
const DERIVE_HASH_MUL: i128 = 0x9e3779b97f4a7c15u64 as i128;
const DERIVE_HASH_FINAL: i128 = 0xd1342543de82ef95u64 as i128;

impl<'a> ElabCtx<'a> {
    fn synth_derived_body(
        &mut self,
        kind: DeriveKind,
        target: &DerivedTarget,
        dfn: &DFn,
    ) -> Result<Expr, String> {
        let loc = &dfn.loc;
        match target {
            DerivedTarget::Struct(sref) => {
                let (cr, sdecl) = self.env.lookup_struct(sref).ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: unknown struct `{}` in #:derive",
                        loc, sref.name
                    )
                })?;
                let sdecl = sdecl.clone();
                let tv_args: Vec<Type> = sdecl
                    .forall
                    .iter()
                    .map(|tv| Type::Var(tv.clone()))
                    .collect();
                match kind {
                    DeriveKind::Clone => {
                        if sdecl.fields.is_empty() {
                            return Ok(Expr::new(
                                ExprKind::StructMake {
                                    struct_ref: cr,
                                    type_args: tv_args,
                                    field_exprs: Vec::new(),
                                    union_field: None,
                                },
                                None,
                                loc.clone(),
                            ));
                        }
                        let mut bindings = Vec::with_capacity(sdecl.fields.len());
                        let mut field_vars = Vec::with_capacity(sdecl.fields.len());
                        for f in &sdecl.fields {
                            let fv = self.fresh_sym(&format!("__cf_{}", f.name));
                            let borrowed = self.fresh_sym(&format!("__rf_{}", f.name));
                            let clone_e = self.synth_clone_ref_var(
                                &borrowed,
                                &f.ty,
                                &sdecl.name,
                                &f.name,
                                loc,
                            )?;
                            let init = Expr::new(
                                ExprKind::LetView {
                                    is_mut: false,
                                    names: vec![borrowed],
                                    view: ViewExpr::Field(
                                        Box::new(mk_var_expr("__self", loc)),
                                        f.name.clone(),
                                    ),
                                    body: Box::new(clone_e),
                                },
                                None,
                                loc.clone(),
                            );
                            bindings.push(LetBinding {
                                name: fv.clone(),
                                mode: Mode::Owned,
                                ty_ann: None,
                                init,
                            });
                            field_vars.push(mk_var_expr(&fv, loc));
                        }
                        let make = Expr::new(
                            ExprKind::StructMake {
                                struct_ref: cr,
                                type_args: tv_args,
                                field_exprs: field_vars,
                                union_field: None,
                            },
                            None,
                            loc.clone(),
                        );
                        Ok(Expr::new(
                            ExprKind::Let {
                                bindings,
                                kind: LetKind::Sequential,
                                body: Box::new(make),
                                drops: Vec::new(),
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                    DeriveKind::Eq => {
                        if sdecl.fields.is_empty() {
                            return Ok(Expr::new(ExprKind::Bool(true), None, loc.clone()));
                        }
                        let mut checks = Vec::with_capacity(sdecl.fields.len());
                        for f in &sdecl.fields {
                            let fa = self.fresh_sym(&format!("__ea_{}", f.name));
                            let fb = self.fresh_sym(&format!("__eb_{}", f.name));
                            let eq_e = self.synth_eq_ref_vars(
                                &fa,
                                &fb,
                                &f.ty,
                                &sdecl.name,
                                &f.name,
                                loc,
                            )?;
                            let wrapped = Expr::new(
                                ExprKind::LetView {
                                    is_mut: false,
                                    names: vec![fa],
                                    view: ViewExpr::Field(
                                        Box::new(mk_var_expr("__lhs", loc)),
                                        f.name.clone(),
                                    ),
                                    body: Box::new(Expr::new(
                                        ExprKind::LetView {
                                            is_mut: false,
                                            names: vec![fb],
                                            view: ViewExpr::Field(
                                                Box::new(mk_var_expr("__rhs", loc)),
                                                f.name.clone(),
                                            ),
                                            body: Box::new(eq_e),
                                        },
                                        None,
                                        loc.clone(),
                                    )),
                                },
                                None,
                                loc.clone(),
                            );
                            checks.push(wrapped);
                        }
                        Ok(fold_and_exprs(checks, loc))
                    }
                    DeriveKind::Hash => {
                        let mut acc = mk_u64_lit(DERIVE_HASH_SEED, loc);
                        for f in &sdecl.fields {
                            let fv = self.fresh_sym(&format!("__hf_{}", f.name));
                            let fh = self.synth_hash_ref_var(
                                &fv,
                                &f.ty,
                                &sdecl.name,
                                &f.name,
                                loc,
                            )?;
                            let h_expr = Expr::new(
                                ExprKind::LetView {
                                    is_mut: false,
                                    names: vec![fv],
                                    view: ViewExpr::Field(
                                        Box::new(mk_var_expr("__self", loc)),
                                        f.name.clone(),
                                    ),
                                    body: Box::new(fh),
                                },
                                None,
                                loc.clone(),
                            );
                            acc = mk_hash_mix(acc, h_expr, loc);
                        }
                        Ok(mk_hash_finalize(acc, loc))
                    }
                }
            }
            DerivedTarget::Union(uref) => {
                let (cr, udecl) = self.env.lookup_union(uref).ok_or_else(|| {
                    format!(
                        "bedrock [elaborate]: {}: unknown union `{}` in #:derive",
                        loc, uref.name
                    )
                })?;
                let udecl = udecl.clone();
                let tv_args: Vec<Type> = udecl
                    .forall
                    .iter()
                    .map(|tv| Type::Var(tv.clone()))
                    .collect();
                match kind {
                    DeriveKind::Clone => {
                        let mut arms = Vec::with_capacity(udecl.variants.len());
                        for v in &udecl.variants {
                            let mut vars = Vec::with_capacity(v.fields.len());
                            let mut bindings = Vec::with_capacity(v.fields.len());
                            let mut field_exprs = Vec::with_capacity(v.fields.len());
                            for (fi, f) in v.fields.iter().enumerate() {
                                let pv = self.fresh_sym(&format!("__uf{}", fi));
                                let cv = self.fresh_sym(&format!("__uc{}", fi));
                                let ce = self.synth_clone_ref_var(
                                    &pv,
                                    &f.ty,
                                    &udecl.name,
                                    &format!("{}.{}", v.tag, f.name),
                                    loc,
                                )?;
                                vars.push(pv);
                                bindings.push(LetBinding {
                                    name: cv.clone(),
                                    mode: Mode::Owned,
                                    ty_ann: None,
                                    init: ce,
                                });
                                field_exprs.push(mk_var_expr(&cv, loc));
                            }
                            let make = Expr::new(
                                ExprKind::UnionMake {
                                    union_ref: cr,
                                    type_args: tv_args.clone(),
                                    tag: v.tag.clone(),
                                    field_exprs,
                                },
                                None,
                                loc.clone(),
                            );
                            let body = if bindings.is_empty() {
                                make
                            } else {
                                Expr::new(
                                    ExprKind::Let {
                                        bindings,
                                        kind: LetKind::Sequential,
                                        body: Box::new(make),
                                        drops: Vec::new(),
                                    },
                                    None,
                                    loc.clone(),
                                )
                            };
                            arms.push(MatchArm {
                                tag: Some(v.tag.clone()),
                                vars,
                                var_modes: Vec::new(),
                                var_types: Vec::new(),
                                body,
                                drops: Vec::new(),
                                loc: loc.clone(),
                            });
                        }
                        Ok(Expr::new(
                            ExprKind::Match {
                                target: Box::new(mk_var_expr("__self", loc)),
                                target_mode: Mode::Ref,
                                arms,
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                    DeriveKind::Eq => {
                        let single_variant = udecl.variants.len() == 1;
                        let mut outer_arms = Vec::with_capacity(udecl.variants.len());
                        for v in &udecl.variants {
                            let mut lvars = Vec::with_capacity(v.fields.len());
                            let mut rvars = Vec::with_capacity(v.fields.len());
                            let mut checks = Vec::with_capacity(v.fields.len());
                            for (fi, f) in v.fields.iter().enumerate() {
                                let lv = self.fresh_sym(&format!("__la{}", fi));
                                let rv = self.fresh_sym(&format!("__rb{}", fi));
                                let eq_e = self.synth_eq_ref_vars(
                                    &lv,
                                    &rv,
                                    &f.ty,
                                    &udecl.name,
                                    &format!("{}.{}", v.tag, f.name),
                                    loc,
                                )?;
                                lvars.push(lv);
                                rvars.push(rv);
                                checks.push(eq_e);
                            }
                            let match_body = fold_and_exprs(checks, loc);
                            let mut inner_arms = vec![MatchArm {
                                tag: Some(v.tag.clone()),
                                vars: rvars,
                                var_modes: Vec::new(),
                                var_types: Vec::new(),
                                body: match_body,
                                drops: Vec::new(),
                                loc: loc.clone(),
                            }];
                            if !single_variant {
                                inner_arms.push(MatchArm {
                                    tag: None,
                                    vars: Vec::new(),
                                    var_modes: Vec::new(),
                                    var_types: Vec::new(),
                                    body: Expr::new(ExprKind::Bool(false), None, loc.clone()),
                                    drops: Vec::new(),
                                    loc: loc.clone(),
                                });
                            }
                            let inner_match = Expr::new(
                                ExprKind::Match {
                                    target: Box::new(mk_var_expr("__rhs", loc)),
                                    target_mode: Mode::Ref,
                                    arms: inner_arms,
                                },
                                None,
                                loc.clone(),
                            );
                            outer_arms.push(MatchArm {
                                tag: Some(v.tag.clone()),
                                vars: lvars,
                                var_modes: Vec::new(),
                                var_types: Vec::new(),
                                body: inner_match,
                                drops: Vec::new(),
                                loc: loc.clone(),
                            });
                        }
                        Ok(Expr::new(
                            ExprKind::Match {
                                target: Box::new(mk_var_expr("__lhs", loc)),
                                target_mode: Mode::Ref,
                                arms: outer_arms,
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                    DeriveKind::Hash => {
                        let mut arms = Vec::with_capacity(udecl.variants.len());
                        for (vi, v) in udecl.variants.iter().enumerate() {
                            let mut vars = Vec::with_capacity(v.fields.len());
                            let mut acc = mk_hash_mix(
                                mk_u64_lit(DERIVE_HASH_SEED, loc),
                                mk_u64_lit((vi as i128) + 1, loc),
                                loc,
                            );
                            for (fi, f) in v.fields.iter().enumerate() {
                                let pv = self.fresh_sym(&format!("__uh{}", fi));
                                let fh = self.synth_hash_ref_var(
                                    &pv,
                                    &f.ty,
                                    &udecl.name,
                                    &format!("{}.{}", v.tag, f.name),
                                    loc,
                                )?;
                                vars.push(pv);
                                acc = mk_hash_mix(acc, fh, loc);
                            }
                            arms.push(MatchArm {
                                tag: Some(v.tag.clone()),
                                vars,
                                var_modes: Vec::new(),
                                var_types: Vec::new(),
                                body: mk_hash_finalize(acc, loc),
                                drops: Vec::new(),
                                loc: loc.clone(),
                            });
                        }
                        Ok(Expr::new(
                            ExprKind::Match {
                                target: Box::new(mk_var_expr("__self", loc)),
                                target_mode: Mode::Ref,
                                arms,
                            },
                            None,
                            loc.clone(),
                        ))
                    }
                }
            }
        }
    }

    fn lookup_derive_helper(
        &self,
        kind: DeriveKind,
        type_ref: &KRef,
        type_args_len: usize,
    ) -> Option<KRef> {
        let base_params = match kind {
            DeriveKind::Clone | DeriveKind::Hash => 1,
            DeriveKind::Eq => 2,
        };
        let kebab = derived_fn_name(&type_ref.name, kind);
        let flat = format!("{}-{}", type_ref.name.to_ascii_lowercase(), kind.suffix());
        let mut cands = Vec::with_capacity(4);
        if let Some(ref mp) = type_ref.mod_path {
            cands.push(KRef::qualified(mp, &kebab));
            if flat != kebab {
                cands.push(KRef::qualified(mp, &flat));
            }
        }
        cands.push(KRef::local(&kebab));
        if flat != kebab {
            cands.push(KRef::local(&flat));
        }
        for c in cands {
            if let Some((fcr, FnCalleeDecl::Fn(fd))) = self.env.lookup_fn(&c) {
                if fd.forall.len() == type_args_len
                    && fd.params.len() == base_params + type_args_len
                {
                    return Some(fcr);
                }
            }
        }
        None
    }

    fn synth_clone_ref_var(
        &mut self,
        var: &str,
        ty: &Type,
        owner: &str,
        field: &str,
        loc: &Loc,
    ) -> Result<Expr, String> {
        match ty {
            Type::Int(_, _) | Type::Bool | Type::F64 => Ok(mk_prim_expr("deref", vec![mk_var_expr(var, loc)], loc)),
            Type::Unit => Ok(Expr::new(ExprKind::Unit, None, loc.clone())),
            Type::Var(tv) => Ok(Expr::new(
                ExprKind::Call {
                    callee: Callee::Local(format!("__clone_{}", tv)),
                    type_args: Vec::new(),
                    ghost_args: Vec::new(),
                    args: vec![mk_var_expr(var, loc)],
                },
                None,
                loc.clone(),
            )),
            Type::Box(inner) => {
                let iv = self.fresh_sym("__bc");
                let inner_e = self.synth_clone_ref_var(&iv, inner, owner, field, loc)?;
                let deref_view = Expr::new(
                    ExprKind::LetView {
                        is_mut: false,
                        names: vec![iv],
                        view: ViewExpr::BoxDeref(Box::new(mk_var_expr(var, loc))),
                        body: Box::new(inner_e),
                    },
                    None,
                    loc.clone(),
                );
                Ok(mk_prim_expr("box-new", vec![deref_view], loc))
            }
            Type::Shared(_) => Ok(mk_prim_expr("shared-clone", vec![mk_var_expr(var, loc)], loc)),
            Type::Actor(_) => Ok(mk_prim_expr("actor-clone", vec![mk_var_expr(var, loc)], loc)),
            Type::Array(elem, n) => {
                if !self.env.layout(8).is_resource(ty) {
                    return Ok(mk_prim_expr("deref", vec![mk_var_expr(var, loc)], loc));
                }
                if *n == 0 || *n > 64 {
                    return Err(format!(
                        "bedrock [elaborate]: {}: cannot #:derive `clone` on `{}` field `{}` of non-copy array type `{}` (size > 64)",
                        loc, owner, field, ty
                    ));
                }
                let sl = self.fresh_sym("__as");
                let mut elem_exprs = Vec::with_capacity(*n);
                for idx in 0..*n {
                    let ev = self.fresh_sym("__ae");
                    let ce = self.synth_clone_ref_var(&ev, elem, owner, field, loc)?;
                    elem_exprs.push(Expr::new(
                        ExprKind::LetView {
                            is_mut: false,
                            names: vec![ev],
                            view: ViewExpr::SliceAt(
                                Box::new(mk_var_expr(&sl, loc)),
                                Box::new(mk_u64_lit(idx as i128, loc)),
                            ),
                            body: Box::new(ce),
                        },
                        None,
                        loc.clone(),
                    ));
                }
                Ok(Expr::new(
                    ExprKind::LetView {
                        is_mut: false,
                        names: vec![sl],
                        view: ViewExpr::ArraySlice(Box::new(mk_var_expr(var, loc))),
                        body: Box::new(Expr::new(ExprKind::ArrayMake(elem_exprs), None, loc.clone())),
                    },
                    None,
                    loc.clone(),
                ))
            }
            Type::Struct(r, targs) | Type::Union(r, targs) => {
                let canonical = if matches!(ty, Type::Struct(_, _)) {
                    self.env.lookup_struct(r).map(|(c, _)| c)
                } else {
                    self.env.lookup_union(r).map(|(c, _)| c)
                }
                .unwrap_or(*r);
                if let Some(fcr) = self.lookup_derive_helper(DeriveKind::Clone, &canonical, targs.len()) {
                    let mut args = vec![mk_var_expr(var, loc)];
                    for ta in targs {
                        let p = self.fresh_sym("__cp");
                        let b = self.synth_clone_ref_var(&p, ta, owner, field, loc)?;
                        args.push(Expr::new(
                            ExprKind::Lambda {
                                params: vec![KParam {
                                    name: p,
                                    mode: Mode::Ref,
                                    ty: ta.clone(),
                                    scoped_to: None,
                                }],
                                body: Box::new(b),
                                captures: Vec::new(),
                            },
                            None,
                            loc.clone(),
                        ));
                    }
                    return Ok(Expr::new(
                        ExprKind::Call {
                            callee: Callee::TopLevel(fcr),
                            type_args: targs.clone(),
                            ghost_args: Vec::new(),
                            args,
                        },
                        None,
                        loc.clone(),
                    ));
                }
                if !self.env.layout(8).is_resource(ty) {
                    return Ok(mk_prim_expr("deref", vec![mk_var_expr(var, loc)], loc));
                }
                Err(format!(
                    "bedrock [elaborate]: {}: cannot #:derive `clone` for `{}`: field `{}` of type `{}` has no `{}` function (add `#:derive (clone)` to `{}` or define `{}`)",
                    loc,
                    owner,
                    field,
                    ty,
                    derived_fn_name(&canonical.name, DeriveKind::Clone),
                    canonical.name,
                    derived_fn_name(&canonical.name, DeriveKind::Clone),
                ))
            }
            _ => Err(format!(
                "bedrock [elaborate]: {}: cannot #:derive `clone` for `{}`: field `{}` has unsupported type `{}`",
                loc, owner, field, ty
            )),
        }
    }

    fn synth_eq_ref_vars(
        &mut self,
        a: &str,
        b: &str,
        ty: &Type,
        owner: &str,
        field: &str,
        loc: &Loc,
    ) -> Result<Expr, String> {
        match ty {
            Type::Int(_, _) | Type::Bool => Ok(mk_prim_expr(
                "=",
                vec![
                    mk_prim_expr("deref", vec![mk_var_expr(a, loc)], loc),
                    mk_prim_expr("deref", vec![mk_var_expr(b, loc)], loc),
                ],
                loc,
            )),
            Type::F64 => Ok(mk_prim_expr(
                "f=",
                vec![
                    mk_prim_expr("deref", vec![mk_var_expr(a, loc)], loc),
                    mk_prim_expr("deref", vec![mk_var_expr(b, loc)], loc),
                ],
                loc,
            )),
            Type::Unit => Ok(Expr::new(ExprKind::Bool(true), None, loc.clone())),
            Type::Var(tv) => Ok(Expr::new(
                ExprKind::Call {
                    callee: Callee::Local(format!("__eq_{}", tv)),
                    type_args: Vec::new(),
                    ghost_args: Vec::new(),
                    args: vec![mk_var_expr(a, loc), mk_var_expr(b, loc)],
                },
                None,
                loc.clone(),
            )),
            Type::Box(inner) => {
                let ia = self.fresh_sym("__ba");
                let ib = self.fresh_sym("__bb");
                let body = self.synth_eq_ref_vars(&ia, &ib, inner, owner, field, loc)?;
                Ok(Expr::new(
                    ExprKind::LetView {
                        is_mut: false,
                        names: vec![ia],
                        view: ViewExpr::BoxDeref(Box::new(mk_var_expr(a, loc))),
                        body: Box::new(Expr::new(
                            ExprKind::LetView {
                                is_mut: false,
                                names: vec![ib],
                                view: ViewExpr::BoxDeref(Box::new(mk_var_expr(b, loc))),
                                body: Box::new(body),
                            },
                            None,
                            loc.clone(),
                        )),
                    },
                    None,
                    loc.clone(),
                ))
            }
            Type::Shared(inner) => {
                let ia = self.fresh_sym("__sa");
                let ib = self.fresh_sym("__sb");
                let body = self.synth_eq_ref_vars(&ia, &ib, inner, owner, field, loc)?;
                Ok(Expr::new(
                    ExprKind::LetView {
                        is_mut: false,
                        names: vec![ia],
                        view: ViewExpr::SharedDeref(Box::new(mk_var_expr(a, loc))),
                        body: Box::new(Expr::new(
                            ExprKind::LetView {
                                is_mut: false,
                                names: vec![ib],
                                view: ViewExpr::SharedDeref(Box::new(mk_var_expr(b, loc))),
                                body: Box::new(body),
                            },
                            None,
                            loc.clone(),
                        )),
                    },
                    None,
                    loc.clone(),
                ))
            }
            Type::Array(elem, n) => {
                let sa = self.fresh_sym("__asa");
                let sb = self.fresh_sym("__asb");
                let iv = self.fresh_sym("__ai");
                let ea = self.fresh_sym("__aea");
                let eb = self.fresh_sym("__aeb");
                let eq_elem = self.synth_eq_ref_vars(&ea, &eb, elem, owner, field, loc)?;
                let n_lit = mk_u64_lit(*n as i128, loc);
                let step_body = Expr::new(
                    ExprKind::If {
                        cond: Box::new(mk_prim_expr(
                            "<",
                            vec![mk_var_expr(&iv, loc), n_lit.clone()],
                            loc,
                        )),
                        then_br: Box::new(Expr::new(
                            ExprKind::If {
                                cond: Box::new(Expr::new(
                                    ExprKind::LetView {
                                        is_mut: false,
                                        names: vec![ea],
                                        view: ViewExpr::SliceAt(
                                            Box::new(mk_var_expr(&sa, loc)),
                                            Box::new(mk_var_expr(&iv, loc)),
                                        ),
                                        body: Box::new(Expr::new(
                                            ExprKind::LetView {
                                                is_mut: false,
                                                names: vec![eb],
                                                view: ViewExpr::SliceAt(
                                                    Box::new(mk_var_expr(&sb, loc)),
                                                    Box::new(mk_var_expr(&iv, loc)),
                                                ),
                                                body: Box::new(eq_elem),
                                            },
                                            None,
                                            loc.clone(),
                                        )),
                                    },
                                    None,
                                    loc.clone(),
                                )),
                                then_br: Box::new(Expr::new(
                                    ExprKind::Recur {
                                        label: None,
                                        args: vec![mk_prim_expr(
                                            "+!",
                                            vec![mk_var_expr(&iv, loc), mk_u64_lit(1, loc)],
                                            loc,
                                        )],
                                    },
                                    None,
                                    loc.clone(),
                                )),
                                else_br: Box::new(Expr::new(ExprKind::Bool(false), None, loc.clone())),
                            },
                            None,
                            loc.clone(),
                        )),
                        else_br: Box::new(Expr::new(ExprKind::Bool(true), None, loc.clone())),
                    },
                    None,
                    loc.clone(),
                );
                let inv = Ip::Cmp(
                    IxCmpOp::Le,
                    Ix::Var(iv.clone(), 64, false),
                    Ix::Lit(*n as i128, 64),
                    false,
                );
                let lp = Expr::new(
                    ExprKind::Loop {
                        label: None,
                        bindings: vec![LetBinding {
                            name: iv,
                            mode: Mode::Owned,
                            ty_ann: Some(Type::U64),
                            init: mk_u64_lit(0, loc),
                        }],
                        invariant: Some(inv),
                        decreases: None,
                        body: Box::new(step_body),
                    },
                    None,
                    loc.clone(),
                );
                Ok(Expr::new(
                    ExprKind::LetView {
                        is_mut: false,
                        names: vec![sa],
                        view: ViewExpr::ArraySlice(Box::new(mk_var_expr(a, loc))),
                        body: Box::new(Expr::new(
                            ExprKind::LetView {
                                is_mut: false,
                                names: vec![sb],
                                view: ViewExpr::ArraySlice(Box::new(mk_var_expr(b, loc))),
                                body: Box::new(lp),
                            },
                            None,
                            loc.clone(),
                        )),
                    },
                    None,
                    loc.clone(),
                ))
            }
            Type::Struct(r, targs) | Type::Union(r, targs) => {
                let canonical = if matches!(ty, Type::Struct(_, _)) {
                    self.env.lookup_struct(r).map(|(c, _)| c)
                } else {
                    self.env.lookup_union(r).map(|(c, _)| c)
                }
                .unwrap_or(*r);
                if let Some(fcr) = self.lookup_derive_helper(DeriveKind::Eq, &canonical, targs.len()) {
                    let mut args = vec![mk_var_expr(a, loc), mk_var_expr(b, loc)];
                    for ta in targs {
                        let pa = self.fresh_sym("__epa");
                        let pb = self.fresh_sym("__epb");
                        let body = self.synth_eq_ref_vars(&pa, &pb, ta, owner, field, loc)?;
                        args.push(Expr::new(
                            ExprKind::Lambda {
                                params: vec![
                                    KParam {
                                        name: pa,
                                        mode: Mode::Ref,
                                        ty: ta.clone(),
                                        scoped_to: None,
                                    },
                                    KParam {
                                        name: pb,
                                        mode: Mode::Ref,
                                        ty: ta.clone(),
                                        scoped_to: None,
                                    },
                                ],
                                body: Box::new(body),
                                captures: Vec::new(),
                            },
                            None,
                            loc.clone(),
                        ));
                    }
                    return Ok(Expr::new(
                        ExprKind::Call {
                            callee: Callee::TopLevel(fcr),
                            type_args: targs.clone(),
                            ghost_args: Vec::new(),
                            args,
                        },
                        None,
                        loc.clone(),
                    ));
                }
                Err(format!(
                    "bedrock [elaborate]: {}: cannot #:derive `eq` for `{}`: field `{}` of type `{}` has no `{}` function (add `#:derive (eq)` to `{}` or define `{}`)",
                    loc,
                    owner,
                    field,
                    ty,
                    derived_fn_name(&canonical.name, DeriveKind::Eq),
                    canonical.name,
                    derived_fn_name(&canonical.name, DeriveKind::Eq),
                ))
            }
            _ => Err(format!(
                "bedrock [elaborate]: {}: cannot #:derive `eq` for `{}`: field `{}` has unsupported type `{}`",
                loc, owner, field, ty
            )),
        }
    }

    fn synth_hash_ref_var(
        &mut self,
        var: &str,
        ty: &Type,
        owner: &str,
        field: &str,
        loc: &Loc,
    ) -> Result<Expr, String> {
        match ty {
            Type::Int(64, false) => Ok(mk_prim_expr("deref", vec![mk_var_expr(var, loc)], loc)),
            Type::Int(_, _) | Type::Bool => Ok(Expr::new(
                ExprKind::Prim {
                    op: "zext".to_string(),
                    type_arg: Some(Type::U64),
                    order: None,
                    args: vec![mk_prim_expr("deref", vec![mk_var_expr(var, loc)], loc)],
                },
                None,
                loc.clone(),
            )),
            Type::F64 => Ok(mk_prim_expr(
                "f64->bits",
                vec![mk_prim_expr("deref", vec![mk_var_expr(var, loc)], loc)],
                loc,
            )),
            Type::Unit => Ok(mk_u64_lit(0, loc)),
            Type::Var(tv) => Ok(Expr::new(
                ExprKind::Call {
                    callee: Callee::Local(format!("__hash_{}", tv)),
                    type_args: Vec::new(),
                    ghost_args: Vec::new(),
                    args: vec![mk_var_expr(var, loc)],
                },
                None,
                loc.clone(),
            )),
            Type::Box(inner) => {
                let iv = self.fresh_sym("__hb");
                let body = self.synth_hash_ref_var(&iv, inner, owner, field, loc)?;
                Ok(Expr::new(
                    ExprKind::LetView {
                        is_mut: false,
                        names: vec![iv],
                        view: ViewExpr::BoxDeref(Box::new(mk_var_expr(var, loc))),
                        body: Box::new(body),
                    },
                    None,
                    loc.clone(),
                ))
            }
            Type::Shared(inner) => {
                let iv = self.fresh_sym("__hs");
                let body = self.synth_hash_ref_var(&iv, inner, owner, field, loc)?;
                Ok(Expr::new(
                    ExprKind::LetView {
                        is_mut: false,
                        names: vec![iv],
                        view: ViewExpr::SharedDeref(Box::new(mk_var_expr(var, loc))),
                        body: Box::new(body),
                    },
                    None,
                    loc.clone(),
                ))
            }
            Type::Array(elem, n) => {
                let sl = self.fresh_sym("__has");
                let iv = self.fresh_sym("__hi");
                let hv = self.fresh_sym("__hh");
                let ev = self.fresh_sym("__he");
                let eh = self.synth_hash_ref_var(&ev, elem, owner, field, loc)?;
                let n_lit = mk_u64_lit(*n as i128, loc);
                let step = Expr::new(
                    ExprKind::If {
                        cond: Box::new(mk_prim_expr(
                            "<",
                            vec![mk_var_expr(&iv, loc), n_lit],
                            loc,
                        )),
                        then_br: Box::new(Expr::new(
                            ExprKind::Recur {
                                label: None,
                                args: vec![
                                    mk_prim_expr(
                                        "+!",
                                        vec![mk_var_expr(&iv, loc), mk_u64_lit(1, loc)],
                                        loc,
                                    ),
                                    mk_hash_mix(
                                        mk_var_expr(&hv, loc),
                                        Expr::new(
                                            ExprKind::LetView {
                                                is_mut: false,
                                                names: vec![ev],
                                                view: ViewExpr::SliceAt(
                                                    Box::new(mk_var_expr(&sl, loc)),
                                                    Box::new(mk_var_expr(&iv, loc)),
                                                ),
                                                body: Box::new(eh),
                                            },
                                            None,
                                            loc.clone(),
                                        ),
                                        loc,
                                    ),
                                ],
                            },
                            None,
                            loc.clone(),
                        )),
                        else_br: Box::new(mk_var_expr(&hv, loc)),
                    },
                    None,
                    loc.clone(),
                );
                let inv = Ip::Cmp(
                    IxCmpOp::Le,
                    Ix::Var(iv.clone(), 64, false),
                    Ix::Lit(*n as i128, 64),
                    false,
                );
                let lp = Expr::new(
                    ExprKind::Loop {
                        label: None,
                        bindings: vec![
                            LetBinding {
                                name: iv,
                                mode: Mode::Owned,
                                ty_ann: Some(Type::U64),
                                init: mk_u64_lit(0, loc),
                            },
                            LetBinding {
                                name: hv,
                                mode: Mode::Owned,
                                ty_ann: Some(Type::U64),
                                init: mk_u64_lit(DERIVE_HASH_SEED, loc),
                            },
                        ],
                        invariant: Some(inv),
                        decreases: None,
                        body: Box::new(step),
                    },
                    None,
                    loc.clone(),
                );
                Ok(Expr::new(
                    ExprKind::LetView {
                        is_mut: false,
                        names: vec![sl],
                        view: ViewExpr::ArraySlice(Box::new(mk_var_expr(var, loc))),
                        body: Box::new(lp),
                    },
                    None,
                    loc.clone(),
                ))
            }
            Type::Struct(r, targs) | Type::Union(r, targs) => {
                let canonical = if matches!(ty, Type::Struct(_, _)) {
                    self.env.lookup_struct(r).map(|(c, _)| c)
                } else {
                    self.env.lookup_union(r).map(|(c, _)| c)
                }
                .unwrap_or(*r);
                if let Some(fcr) =
                    self.lookup_derive_helper(DeriveKind::Hash, &canonical, targs.len())
                {
                    let mut args = vec![mk_var_expr(var, loc)];
                    for ta in targs {
                        let p = self.fresh_sym("__hp");
                        let b = self.synth_hash_ref_var(&p, ta, owner, field, loc)?;
                        args.push(Expr::new(
                            ExprKind::Lambda {
                                params: vec![KParam {
                                    name: p,
                                    mode: Mode::Ref,
                                    ty: ta.clone(),
                                    scoped_to: None,
                                }],
                                body: Box::new(b),
                                captures: Vec::new(),
                            },
                            None,
                            loc.clone(),
                        ));
                    }
                    return Ok(Expr::new(
                        ExprKind::Call {
                            callee: Callee::TopLevel(fcr),
                            type_args: targs.clone(),
                            ghost_args: Vec::new(),
                            args,
                        },
                        None,
                        loc.clone(),
                    ));
                }
                Err(format!(
                    "bedrock [elaborate]: {}: cannot #:derive `hash` for `{}`: field `{}` of type `{}` has no `{}` function (add `#:derive (hash)` to `{}` or define `{}`)",
                    loc,
                    owner,
                    field,
                    ty,
                    derived_fn_name(&canonical.name, DeriveKind::Hash),
                    canonical.name,
                    derived_fn_name(&canonical.name, DeriveKind::Hash),
                ))
            }
            _ => Err(format!(
                "bedrock [elaborate]: {}: cannot #:derive `hash` for `{}`: field `{}` has unsupported type `{}`",
                loc, owner, field, ty
            )),
        }
    }
}

fn mk_var_expr(name: &str, loc: &Loc) -> Expr {
    Expr::new(
        ExprKind::Var {
            name: name.to_string(),
            top_ref: None,
        },
        None,
        loc.clone(),
    )
}

fn mk_u64_lit(v: i128, loc: &Loc) -> Expr {
    Expr::new(ExprKind::Int(v), Some(Type::U64), loc.clone())
}

fn mk_prim_expr(op: &str, args: Vec<Expr>, loc: &Loc) -> Expr {
    Expr::new(
        ExprKind::Prim {
            op: op.to_string(),
            type_arg: None,
            order: None,
            args,
        },
        None,
        loc.clone(),
    )
}

fn fold_and_exprs(mut exprs: Vec<Expr>, loc: &Loc) -> Expr {
    if exprs.is_empty() {
        return Expr::new(ExprKind::Bool(true), None, loc.clone());
    }
    let mut acc = exprs.pop().unwrap();
    while let Some(e) = exprs.pop() {
        acc = Expr::new(
            ExprKind::If {
                cond: Box::new(e),
                then_br: Box::new(acc),
                else_br: Box::new(Expr::new(ExprKind::Bool(false), None, loc.clone())),
            },
            None,
            loc.clone(),
        );
    }
    acc
}

fn mk_hash_mix(acc: Expr, val: Expr, loc: &Loc) -> Expr {
    let xored = mk_prim_expr("bitxor", vec![acc, val], loc);
    let mulled = mk_prim_expr("*", vec![xored, mk_u64_lit(DERIVE_HASH_MUL, loc)], loc);
    mk_prim_expr("rotr", vec![mulled, mk_u64_lit(27, loc)], loc)
}

fn mk_hash_finalize(acc: Expr, loc: &Loc) -> Expr {
    let mulled = mk_prim_expr("*", vec![acc, mk_u64_lit(DERIVE_HASH_FINAL, loc)], loc);
    mk_prim_expr("rotr", vec![mulled, mk_u64_lit(32, loc)], loc)
}

/// Reject moving or taking a `Mut` borrow of a pattern binding inside a `#:when` guard.
fn check_guard_no_move_or_mut(
    e: &Expr,
    ref_vars: &HashSet<String>,
    env: &CheckEnv<'_>,
) -> Result<(), String> {
    if ref_vars.is_empty() {
        return Ok(());
    }
    fn root_var(e: &Expr) -> Option<&str> {
        match &e.kind {
            ExprKind::Var { name, top_ref: None } => Some(name.as_str()),
            ExprKind::Field { target, .. } => root_var(target),
            ExprKind::Prim { op, args, .. }
                if matches!(op.as_str(), "box-deref" | "shared-deref" | "in-deref")
                    && args.len() == 1 =>
            {
                root_var(&args[0])
            }
            _ => None,
        }
    }
    let check_not_moved = |arg: &Expr, mode: Mode, loc: &Loc| -> Result<(), String> {
        if let Some(rv) = root_var(arg) {
            if ref_vars.contains(rv) {
                if mode == Mode::Mut {
                    return Err(format!(
                        "bedrock [elaborate]: {}: cannot mutably borrow pattern binding inside `#:when` guard",
                        loc
                    ));
                }
                if mode == Mode::Owned && env.layout(8).is_resource(arg.ty_ref()) {
                    return Err(format!(
                        "bedrock [elaborate]: {}: cannot move owned pattern binding inside `#:when` guard",
                        loc
                    ));
                }
            }
        }
        Ok(())
    };
    match &e.kind {
        ExprKind::SetField { target, val, .. } => {
            check_not_moved(target, Mode::Mut, &e.loc)?;
            check_not_moved(val, Mode::Owned, &e.loc)?;
            check_guard_no_move_or_mut(target, ref_vars, env)?;
            check_guard_no_move_or_mut(val, ref_vars, env)
        }
        ExprKind::LetView {
            is_mut, view, body, ..
        } => {
            if *is_mut {
                match view {
                    ViewExpr::Field(t, _)
                    | ViewExpr::ArraySlice(t)
                    | ViewExpr::BoxDeref(t)
                    | ViewExpr::InDeref(t)
                    | ViewExpr::MaybeUninitDeref(t)
                    | ViewExpr::SliceAt(t, _)
                    | ViewExpr::SplitAt(t, _)
                    | ViewExpr::SubSlice(t, _, _) => check_not_moved(t, Mode::Mut, &e.loc)?,
                    _ => {}
                }
            }
            match view {
                ViewExpr::Field(t, _)
                | ViewExpr::ArraySlice(t)
                | ViewExpr::BoxDeref(t)
                | ViewExpr::SharedDeref(t)
                | ViewExpr::InDeref(t)
                | ViewExpr::MaybeUninitDeref(t)
                | ViewExpr::Alias(t) => check_guard_no_move_or_mut(t, ref_vars, env)?,
                ViewExpr::SliceAt(a, b) | ViewExpr::SplitAt(a, b) => {
                    check_guard_no_move_or_mut(a, ref_vars, env)?;
                    check_guard_no_move_or_mut(b, ref_vars, env)?;
                }
                ViewExpr::SubSlice(a, b, c) => {
                    check_guard_no_move_or_mut(a, ref_vars, env)?;
                    check_guard_no_move_or_mut(b, ref_vars, env)?;
                    check_guard_no_move_or_mut(c, ref_vars, env)?;
                }
                ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => {}
            }
            check_guard_no_move_or_mut(body, ref_vars, env)
        }
        ExprKind::Call { callee, args, .. } => {
            if let Callee::TopLevel(kr) = callee {
                if let Some((_, decl)) = env.lookup_fn(kr) {
                    let params: &[KParam] = match decl {
                        FnCalleeDecl::Fn(f) => &f.params,
                        FnCalleeDecl::ExportC(ex) => &ex.params,
                        FnCalleeDecl::ImportC(im) => &im.params,
                    };
                    for (a, p) in args.iter().zip(params.iter()) {
                        check_not_moved(a, p.mode, &a.loc)?;
                    }
                }
            }
            for a in args {
                check_guard_no_move_or_mut(a, ref_vars, env)?;
            }
            Ok(())
        }
        ExprKind::Let { bindings, body, .. } => {
            for b in bindings {
                check_not_moved(&b.init, Mode::Owned, &b.init.loc)?;
                check_guard_no_move_or_mut(&b.init, ref_vars, env)?;
            }
            check_guard_no_move_or_mut(body, ref_vars, env)
        }
        ExprKind::If {
            cond,
            then_br,
            else_br,
        } => {
            check_guard_no_move_or_mut(cond, ref_vars, env)?;
            check_guard_no_move_or_mut(then_br, ref_vars, env)?;
            check_guard_no_move_or_mut(else_br, ref_vars, env)
        }
        ExprKind::Begin(es)
        | ExprKind::ArrayMake(es)
        | ExprKind::Prim { args: es, .. }
        | ExprKind::StructMake {
            field_exprs: es, ..
        }
        | ExprKind::UnionMake {
            field_exprs: es, ..
        }
        | ExprKind::Perform { args: es, .. } => {
            for x in es {
                check_guard_no_move_or_mut(x, ref_vars, env)?;
            }
            Ok(())
        }
        ExprKind::Match {
            target,
            target_mode,
            arms,
        } => {
            check_not_moved(target, *target_mode, &e.loc)?;
            check_guard_no_move_or_mut(target, ref_vars, env)?;
            for a in arms {
                check_guard_no_move_or_mut(&a.body, ref_vars, env)?;
            }
            Ok(())
        }
        ExprKind::DestructStruct { target, body, .. } => {
            check_not_moved(target, Mode::Owned, &e.loc)?;
            check_guard_no_move_or_mut(target, ref_vars, env)?;
            check_guard_no_move_or_mut(body, ref_vars, env)
        }
        ExprKind::Field { target, .. }
        | ExprKind::Return(target)
        | ExprKind::Unsafe(target)
        | ExprKind::WithEpoch(target)
        | ExprKind::WithArena { body: target, .. } => {
            check_guard_no_move_or_mut(target, ref_vars, env)
        }
        ExprKind::ArrayRef { target, index } | ExprKind::SliceRef { target, index } => {
            check_guard_no_move_or_mut(target, ref_vars, env)?;
            check_guard_no_move_or_mut(index, ref_vars, env)
        }
        ExprKind::ArraySet { target, index, val } | ExprKind::SliceSet { target, index, val } => {
            check_not_moved(target, Mode::Mut, &e.loc)?;
            check_guard_no_move_or_mut(target, ref_vars, env)?;
            check_guard_no_move_or_mut(index, ref_vars, env)?;
            check_guard_no_move_or_mut(val, ref_vars, env)
        }
        ExprKind::Switch {
            target,
            arms,
            default,
        } => {
            check_guard_no_move_or_mut(target, ref_vars, env)?;
            for a in arms {
                check_guard_no_move_or_mut(&a.body, ref_vars, env)?;
            }
            check_guard_no_move_or_mut(default, ref_vars, env)
        }
        ExprKind::Loop { bindings, body, .. } => {
            for b in bindings {
                check_guard_no_move_or_mut(&b.init, ref_vars, env)?;
            }
            check_guard_no_move_or_mut(body, ref_vars, env)
        }
        ExprKind::ForIndex { bound, body, .. } => {
            check_guard_no_move_or_mut(bound, ref_vars, env)?;
            check_guard_no_move_or_mut(body, ref_vars, env)
        }
        ExprKind::Handle { body, clauses } => {
            check_guard_no_move_or_mut(body, ref_vars, env)?;
            for c in clauses {
                check_guard_no_move_or_mut(&c.body, ref_vars, env)?;
            }
            Ok(())
        }
        ExprKind::Defer { cleanup, body } => {
            check_guard_no_move_or_mut(cleanup, ref_vars, env)?;
            check_guard_no_move_or_mut(body, ref_vars, env)
        }
        _ => Ok(()),
    }
}
