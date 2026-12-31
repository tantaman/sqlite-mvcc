//! Declarations of already-checked modules, shared by the `CheckEnv` of every later module.
//!
//! `CheckEnv` used to copy the declarations of all transitively imported modules for each
//! module it checked, so the work grew with the square of the program size. `DeclStore` holds
//! each declaration once. A `CheckEnv` records which stored modules it may see (`Access`) and
//! looks declarations up here.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};

use crate::kernel::ast::*;
use crate::kernel::effects::declared_suspension;

/// How the module being checked reaches a stored module.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd)]
pub enum Access {
    /// Not reachable through imports.
    None,
    Transitive,
    Direct,
}

pub struct Stored<V> {
    pub module: usize,
    pub decl: V,
}

/// One way to resolve an unqualified name: a module that defines and provides it.
pub struct Provider {
    module: usize,
    target: KRef,
    /// A `#:public-effects` export, visible across package boundaries.
    public_effect: bool,
}

/// Providers of each name, in load order.
pub type NameTable = HashMap<String, Vec<Provider>>;

struct StoredModule {
    pkg_name: Option<String>,
    imports: Vec<String>,
}

#[derive(Default)]
pub struct DeclStore {
    modules: Vec<StoredModule>,
    module_by_path: HashMap<String, usize>,
    pub structs: HashMap<KRef, Stored<DStruct>>,
    pub unions: HashMap<KRef, Stored<DUnion>>,
    pub effects: HashMap<KRef, Stored<DEffect>>,
    /// Only scalar initializers are kept; see `const_inits` for the rest.
    pub consts: HashMap<KRef, Stored<DConst>>,
    pub const_inits: HashMap<KRef, Expr>,
    pub globals: HashMap<KRef, Stored<DGlobal>>,
    pub dispatch_tables: HashMap<KRef, Stored<DDispatchTable>>,
    pub fns: HashMap<KRef, Stored<DFn>>,
    pub exports_c: HashMap<KRef, Stored<DExportC>>,
    pub imports_c: HashMap<KRef, Stored<DImportC>>,
    pub actors: HashMap<KRef, Stored<DActor>>,
    /// Package that owns each opaque struct or union.
    pub opaque_structs: HashMap<KRef, Stored<String>>,
    pub opaque_unions: HashMap<KRef, Stored<String>>,
    /// Functions that may suspend, by `"Suspend"` or `"SuspendWait"`.
    pub suspending_fns: HashMap<KRef, Stored<String>>,
    /// Those of them that may do so by `Suspend` or `actor-ask!`.
    pub actor_suspending_fns: HashSet<KRef>,
    /// Functions / C exports inferred to transitively call an impure external `import-c`
    /// (or discharge a `#:taint` effect in `export-c`).
    pub may_impure_c_fns: HashMap<KRef, Stored<String>>,
    pub struct_names: NameTable,
    pub union_names: NameTable,
    pub effect_names: NameTable,
    pub const_names: NameTable,
    pub global_names: NameTable,
    pub dispatch_table_names: NameTable,
    pub fn_names: NameTable,
    pub actor_names: NameTable,
    /// Set when `resolve_name` had to choose between modules by their load order, which
    /// depends on the program being checked and not only on the module that uses the name.
    pub load_order_mattered: Cell<bool>,
}

/// A function's interface: everything but the body.
pub fn fn_signature(d: &DFn) -> DFn {
    DFn {
        name: d.name.clone(),
        forall: d.forall.clone(),
        send_tyvars: d.send_tyvars.clone(),
        linear_tyvars: d.linear_tyvars.clone(),
        regions: d.regions.clone(),
        ghosts: d.ghosts.clone(),
        params: d.params.clone(),
        ret_ty: d.ret_ty.clone(),
        borrow_from: d.borrow_from.clone(),
        requires: d.requires.clone(),
        ensures: d.ensures.clone(),
        effects: d.effects.clone(),
        body: Expr::new(ExprKind::Unit, Some(d.ret_ty.clone()), d.loc.clone()),
        loc: d.loc.clone(),
        attrs: d.attrs.clone(),
        derived_for: d.derived_for.clone(),
    }
}

pub fn export_c_signature(d: &DExportC) -> DExportC {
    DExportC {
        name: d.name.clone(),
        params: d.params.clone(),
        ret_ty: d.ret_ty.clone(),
        body: Expr::new(ExprKind::Unit, Some(d.ret_ty.clone()), d.loc.clone()),
        loc: d.loc.clone(),
        attrs: d.attrs.clone(),
    }
}

pub fn test_signature(d: &DTest) -> DTest {
    DTest {
        name: d.name.clone(),
        prop_param: d.prop_param.clone(),
        deterministic: d.deterministic,
        max_allocs: d.max_allocs,
        max_bytes: d.max_bytes,
        body: Expr::new(ExprKind::Unit, d.body.ty.clone(), d.loc.clone()),
        loc: d.loc.clone(),
    }
}

/// A constant with its initializer kept only when it is a scalar literal.
pub fn const_signature(d: &DConst) -> DConst {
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

pub fn global_signature(d: &DGlobal) -> DGlobal {
    DGlobal {
        name: d.name.clone(),
        scope: d.scope,
        ty: d.ty.clone(),
        init: None,
        loc: d.loc.clone(),
    }
}

pub fn actor_signature(d: &DActor) -> DActor {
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
                no_suspend: h.no_suspend,
                body: Expr::new(ExprKind::Unit, Some(h.ret_ty.clone()), h.loc.clone()),
                loc: h.loc.clone(),
            })
            .collect(),
        loc: d.loc.clone(),
    }
}

impl DeclStore {
    /// Record a checked module. Modules must be added in load order: when several modules
    /// provide the same name, the most recently added one wins.
    pub fn add(&mut self, art: &ModuleArtifact) {
        let module = self.modules.len();
        self.modules.push(StoredModule {
            pkg_name: art.pkg_name.clone(),
            imports: art.imports.clone(),
        });
        self.module_by_path.insert(art.mod_path.clone(), module);

        let provided: HashSet<&str> = art.provides.iter().map(|s| s.as_str()).collect();
        let provides = |name: &str| art.provide_all || provided.contains(name);

        macro_rules! add {
            ($decls:expr, $table:ident, $names:ident, $sig:expr, $provides:expr) => {
                for d in $decls {
                    let target = KRef::qualified(&art.mod_path, &d.name);
                    if $provides(d) {
                        self.$names.entry(d.name.clone()).or_default().push(Provider {
                            module,
                            target: target.clone(),
                            public_effect: false,
                        });
                    }
                    self.$table.insert(target, Stored { module, decl: $sig(d) });
                }
            };
        }
        add!(&art.structs, structs, struct_names, DStruct::clone, |d: &DStruct| provides(&d.name));
        add!(&art.unions, unions, union_names, DUnion::clone, |d: &DUnion| provides(&d.name)
            || d.variants.iter().any(|v| provides(&v.tag)));
        add!(&art.effects, effects, effect_names, DEffect::clone, |d: &DEffect| provides(&d.name));
        add!(&art.consts, consts, const_names, const_signature, |d: &DConst| provides(&d.name));
        add!(&art.globals, globals, global_names, global_signature, |d: &DGlobal| provides(&d.name));
        add!(
            &art.dispatch_tables,
            dispatch_tables,
            dispatch_table_names,
            DDispatchTable::clone,
            |d: &DDispatchTable| provides(&d.name)
        );
        add!(&art.fns, fns, fn_names, fn_signature, |d: &DFn| provides(&d.name));
        add!(&art.exports_c, exports_c, fn_names, export_c_signature, |d: &DExportC| provides(&d.name));
        add!(&art.imports_c, imports_c, fn_names, DImportC::clone, |d: &DImportC| provides(&d.name));
        add!(&art.actors, actors, actor_names, actor_signature, |d: &DActor| provides(&d.name));

        for name in &art.public_effects {
            if let Some(p) = self.effect_names.get_mut(name).and_then(|ps| ps.last_mut()) {
                p.public_effect |= p.module == module;
            }
        }
        for c in &art.consts {
            self.const_inits
                .insert(KRef::qualified(&art.mod_path, &c.name), c.init.clone());
        }
        for im in &art.imports_c {
            if let Some(kind) = declared_suspension(&im.effects, false) {
                let r = KRef::qualified(&art.mod_path, &im.name);
                self.suspending_fns.insert(r, Stored { module, decl: kind.to_string() });
                if declared_suspension(&im.effects, true).is_some() {
                    self.actor_suspending_fns.insert(r);
                }
            }
        }
        for (name, kind) in &art.may_suspend_fns {
            let decl = kind.clone();
            self.suspending_fns
                .insert(KRef::qualified(&art.mod_path, name), Stored { module, decl });
        }
        let actor_suspending = art.may_actor_suspend_fns.iter();
        self.actor_suspending_fns
            .extend(actor_suspending.map(|name| KRef::qualified(&art.mod_path, name)));
        if let Some(pkg) = &art.pkg_name {
            for d in art.structs.iter().filter(|d| art.opaque_types.contains(&d.name)) {
                let decl = pkg.clone();
                self.opaque_structs
                    .insert(KRef::qualified(&art.mod_path, &d.name), Stored { module, decl });
            }
            for d in art.unions.iter().filter(|d| art.opaque_types.contains(&d.name)) {
                let decl = pkg.clone();
                self.opaque_unions
                    .insert(KRef::qualified(&art.mod_path, &d.name), Stored { module, decl });
            }
        }
        for (name, reason) in &art.may_impure_c_fns {
            self.may_impure_c_fns.insert(
                KRef::qualified(&art.mod_path, name),
                Stored {
                    module,
                    decl: reason.clone(),
                },
            );
        }
    }

    /// Access to every stored module for a module with these direct imports.
    pub fn access_from(&self, direct_imports: &[String]) -> Vec<Access> {
        let mut access = vec![Access::None; self.modules.len()];
        let direct: Vec<usize> = direct_imports
            .iter()
            .filter_map(|p| self.module_by_path.get(p).copied())
            .collect();
        let mut work = direct.clone();
        while let Some(i) = work.pop() {
            if access[i] == Access::None {
                access[i] = Access::Transitive;
                work.extend(
                    self.modules[i]
                        .imports
                        .iter()
                        .filter_map(|p| self.module_by_path.get(p).copied()),
                );
            }
        }
        for i in direct {
            access[i] = Access::Direct;
        }
        access
    }

    /// Return the owning package name of a stored module by index, if any.
    pub fn module_pkg(&self, module: usize) -> Option<&str> {
        self.modules.get(module).and_then(|m| m.pkg_name.as_deref())
    }

    /// Resolve an unqualified name for a module of package `pkg`. Direct imports take
    /// precedence over transitive ones, and later-loaded modules over earlier ones.
    ///
    /// Another package's names are not visible this way, except its public effects: `parse.rs`
    /// resolves references across packages, and checks the package boundary there.
    pub fn resolve_name<'a>(
        &self,
        names: &'a NameTable,
        name: &str,
        access: &[Access],
        pkg: Option<&str>,
    ) -> Option<&'a KRef> {
        let mut best: Option<(Access, &'a KRef)> = None;
        let mut ambiguous = false;
        for p in names.get(name)?.iter().rev() {
            let owner = self.modules[p.module].pkg_name.as_deref();
            let foreign = owner.is_some() && owner != pkg;
            let found = access[p.module];
            if found == Access::None || (foreign && !p.public_effect) {
                continue;
            }
            match best {
                Some((known, target)) if known == found => ambiguous |= *target != p.target,
                Some((known, _)) if known > found => {}
                _ => {
                    best = Some((found, &p.target));
                    ambiguous = false;
                }
            }
        }
        if ambiguous {
            self.load_order_mattered.set(true);
        }
        best.map(|(_, target)| target)
    }
}

/// Declarations of one kind: a module's own, optionally over the stored ones it can access.
pub struct DeclTable<'a, V> {
    own: &'a HashMap<KRef, V>,
    stored: Option<(&'a HashMap<KRef, Stored<V>>, &'a [Access])>,
}

impl<V> Clone for DeclTable<'_, V> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<V> Copy for DeclTable<'_, V> {}

impl<'a, V> From<&'a HashMap<KRef, V>> for DeclTable<'a, V> {
    fn from(own: &'a HashMap<KRef, V>) -> Self {
        Self { own, stored: None }
    }
}

impl<'a, V> DeclTable<'a, V> {
    pub fn layered(
        own: &'a HashMap<KRef, V>,
        stored: &'a HashMap<KRef, Stored<V>>,
        access: &'a [Access],
    ) -> Self {
        Self {
            own,
            stored: Some((stored, access)),
        }
    }

    pub fn get(&self, r: &KRef) -> Option<&'a V> {
        self.own.get(r).or_else(|| {
            let (stored, access) = self.stored?;
            let s = stored.get(r)?;
            (access[s.module] != Access::None).then_some(&s.decl)
        })
    }

    pub fn iter(&self) -> impl Iterator<Item = (&'a KRef, &'a V)> {
        let stored = self.stored.into_iter().flat_map(|(stored, access)| {
            stored
                .iter()
                .filter(|(_, s)| access[s.module] != Access::None)
                .map(|(r, s)| (r, &s.decl))
        });
        self.own.iter().chain(stored)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sexpr::Loc;

    fn module(path: &str, pkg: Option<&str>, imports: &[&str], effects: &[&str]) -> ModuleArtifact {
        ModuleArtifact {
            mod_path: path.into(),
            pkg_name: pkg.map(Into::into),
            opaque_types: HashSet::new(),
            public_effects: HashSet::new(),
            imports: imports.iter().map(|s| s.to_string()).collect(),
            provides: effects
                .iter()
                .filter(|n| **n != "Private")
                .map(|s| s.to_string())
                .collect(),
            provide_all: false,
            structs: Vec::new(),
            unions: Vec::new(),
            effects: effects
                .iter()
                .map(|n| DEffect {
                    name: n.to_string(),
                    kind: EffectKind::Abort,
                    is_taint: false,
                    params: Vec::new(),
                    ret_ty: Type::Never,
                    requires: Vec::new(),
                    loc: Loc::unknown(),
                })
                .collect(),
            consts: Vec::new(),
            globals: Vec::new(),
            dispatch_tables: Vec::new(),
            fns: Vec::new(),
            exports_c: Vec::new(),
            imports_c: Vec::new(),
            actors: Vec::new(),
            tests: Vec::new(),
            deferred_obls: Vec::new(),
            checked_obls: Vec::new(),
            audits: Vec::new(),
            solver_version: None,
            may_suspend_fns: HashMap::new(),
            may_actor_suspend_fns: HashSet::new(),
            may_impure_c_fns: HashMap::new(),
        }
    }

    #[test]
    fn names_resolve_by_reachability_then_directness_then_load_order() {
        let mut public = module("pkg", Some("other"), &[], &["Hidden", "Shown"]);
        public.public_effects.insert("Shown".into());
        let mut store = DeclStore::default();
        store.add(&module("leaf", None, &[], &["E", "Private"]));
        store.add(&module("mid", None, &["leaf"], &["E", "F"]));
        store.add(&public);
        store.add(&module("late", None, &["mid", "pkg"], &["F", "G"]));

        let resolve = |imports: &[&str], name: &str| {
            let imports: Vec<String> = imports.iter().map(|s| s.to_string()).collect();
            let access = store.access_from(&imports);
            store
                .resolve_name(&store.effect_names, name, &access, None)
                .and_then(|r| r.mod_path)
                .map(|m| m.as_str())
        };
        assert_eq!(resolve(&["leaf"], "F"), None, "not reachable");
        assert_eq!(resolve(&["mid"], "E"), Some("mid"), "direct before transitive");
        assert_eq!(resolve(&["leaf", "mid"], "E"), Some("mid"), "last loaded direct import");
        assert_eq!(resolve(&["leaf", "late"], "E"), Some("leaf"), "direct before later transitive");
        assert_eq!(resolve(&["late"], "E"), Some("mid"), "last loaded transitive import");
        assert_eq!(resolve(&["leaf"], "Private"), None, "not provided");
        assert_eq!(resolve(&["pkg"], "Hidden"), None, "another package's name");
        assert_eq!(resolve(&["late"], "Shown"), Some("pkg"), "public effect");

        let own = HashMap::new();
        let access = store.access_from(&["leaf".to_string()]);
        let table = DeclTable::layered(&own, &store.effects, &access);
        assert!(table.get(&KRef::qualified("leaf", "Private")).is_some());
        assert!(table.get(&KRef::qualified("mid", "F")).is_none());
        assert_eq!(table.iter().count(), 2);
    }
}
