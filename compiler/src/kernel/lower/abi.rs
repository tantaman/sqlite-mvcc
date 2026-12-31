//! How the functions of a program are called, and what lowering a call needs to know of the
//! callee.

use std::collections::HashSet;

use super::scan::{BodyScan, Numbering, Reach};
use super::*;
use crate::kernel::name::Name;

#[derive(Clone, Debug)]
pub(super) struct FnAbi<'a> {
    pub k_params: &'a [KParam],
    pub c_params: Vec<(String, CoreType)>,
    /// Start index and count in `c_params` corresponding to each `k_params[i]`.
    pub param_c_ranges: Vec<(usize, usize)>,
    /// Optional scalarized register chunks `(byte_off, core_ty, align)` for owned small-agg params.
    pub param_reg_chunks: Vec<Option<Vec<(usize, CoreType, usize)>>>,
    pub ret_type: &'a Type,
    pub sret: bool,
    /// Optional scalarized register chunks `(byte_off, core_ty, align)` for small-agg returns.
    pub reg_ret: Option<Vec<(usize, CoreType, usize)>>,
    pub aborts: Vec<KRef>,
    pub tag_ty: Option<CoreType>,
    pub ret_types: Vec<CoreType>,
    pub apayload: bool,
    pub apayload_size: usize,
    pub apayload_align: usize,
}

impl<'a> FnAbi<'a> {
    /// `abort_layouts` has every abort effect of the program.
    pub fn of(
        f: &'a SpecFn,
        spec: &SpecProg,
        layout: &LayoutEnv<'_>,
        abort_layouts: &HashMap<KRef, AbortLayout>,
        is_arm64: bool,
    ) -> Result<Self, String> {
        let canonical = |ab| canonical_effect_ref_in(ab, &spec.effects);
        let aborts: Vec<KRef> = f.abort_effects.iter().map(canonical).collect();
        let tag_ty = match aborts.len() {
            0 => None,
            1 => Some(CoreType::I1),
            _ => Some(CoreType::I32),
        };
        let mut ap_sz = 0usize;
        let mut ap_al = 1usize;
        for ab in &aborts {
            let al = &abort_layouts[ab];
            ap_sz = ap_sz.max(al.size);
            ap_al = ap_al.max(al.align);
        }
        let apayload = ap_sz > 0;
        let allow_reg_abi = !f.is_export && !f.name.contains("__on__");
        let max_ret_reg_bytes = if tag_ty.is_some() {
            16
        } else if is_arm64 {
            32
        } else {
            16
        };
        let reg_ret = if allow_reg_abi && f.ret_ty.is_aggregate() {
            small_agg_reg_chunks(layout, &f.ret_ty, max_ret_reg_bytes)?
        } else {
            None
        };
        let sret = f.ret_ty.is_aggregate() && reg_ret.is_none();
        let mut c_params: Vec<(String, CoreType)> = Vec::with_capacity(f.params.len() * 2 + 2);
        let mut param_c_ranges: Vec<(usize, usize)> = Vec::with_capacity(f.params.len());
        let mut param_reg_chunks: Vec<Option<Vec<(usize, CoreType, usize)>>> =
            Vec::with_capacity(f.params.len());
        let is_reserved = |name: &str| name == "__sret" || name == "__apayload";
        let is_param = |params: &[KParam], name: &str| params.iter().any(|p| p.name == name);
        // Names given to parameters here.
        let mut made: Vec<String> = Vec::new();
        for (i, p) in f.params.iter().enumerate() {
            let is_free = |made: &[String], name: &String| {
                !is_reserved(name) && !is_param(&f.params, name) && !made.contains(name)
            };
            let cpn = if is_reserved(&p.name) || is_param(&f.params[..i], &p.name) {
                let mut k = i;
                loop {
                    let cand = format!("__arg{}_{}", k, p.name);
                    if is_free(&made, &cand) {
                        made.push(cand.clone());
                        break cand;
                    }
                    k += 1;
                }
            } else {
                p.name.clone()
            };
            let start = c_params.len();
            let pchunks = if allow_reg_abi
                && p.mode == Mode::Owned
                && p.ty.is_aggregate()
                && !layout.is_resource(&p.ty)
            {
                small_agg_reg_chunks(layout, &p.ty, 16)?
            } else {
                None
            };
            if let Some(ref chunks) = pchunks {
                for (ci, &(_, cty, _)) in chunks.iter().enumerate() {
                    let mut cn = format!("{}__w{}", cpn, ci);
                    let mut k = 0usize;
                    while !is_free(&made, &cn) {
                        cn = format!("{}__w{}_{}", cpn, ci, k);
                        k += 1;
                    }
                    made.push(cn.clone());
                    c_params.push((cn, cty));
                }
                param_c_ranges.push((start, chunks.len()));
                param_reg_chunks.push(pchunks);
            } else {
                c_params.push((cpn, param_to_core_type(p.mode, &p.ty)?));
                param_c_ranges.push((start, 1));
                param_reg_chunks.push(None);
            }
        }
        if sret {
            c_params.push(("__sret".to_string(), CoreType::Ptr));
        }
        if apayload {
            c_params.push(("__apayload".to_string(), CoreType::Ptr));
        }
        let mut ret_types: Vec<CoreType> = Vec::new();
        if let Some(tt) = tag_ty {
            ret_types.push(tt);
        }
        if let Some(ref chunks) = reg_ret {
            for &(_, cty, _) in chunks {
                ret_types.push(cty);
            }
        } else if !sret && !matches!(f.ret_ty, Type::Unit | Type::Never) {
            ret_types.push(type_to_core_scalar(&f.ret_ty)?);
        }
        Ok(FnAbi {
            k_params: &f.params,
            c_params,
            param_c_ranges,
            param_reg_chunks,
            ret_type: &f.ret_ty,
            sret,
            reg_ret,
            aborts,
            tag_ty,
            ret_types,
            apayload,
            apayload_size: ap_sz,
            apayload_align: ap_al,
        })
    }
}

/// The functions of a program, by name.
pub(super) struct FnTable<'a> {
    names: Vec<Name>,
    numbering: Numbering,
    abis: Vec<FnAbi<'a>>,
    reach: Vec<Reach>,
    address_taken: HashSet<Name>,
}

/// Collect all specialized `#:drop` function indices that may execute when dropping `root`.
/// Memoizes only full-graph closures from each `root` so mutually recursive types always yield
/// complete, iteration-order-independent results.
fn collect_drop_fn_indices(
    root: &Type,
    spec: &SpecProg,
    numbering: &Numbering,
    memo: &mut HashMap<Type, Vec<usize>>,
) -> Vec<usize> {
    if let Some(cached) = memo.get(root) {
        return cached.clone();
    }
    let mut visited: HashSet<Type> = HashSet::new();
    let mut work: Vec<Type> = vec![root.clone()];
    let mut out: Vec<usize> = Vec::new();
    while let Some(ty) = work.pop() {
        if !visited.insert(ty.clone()) {
            continue;
        }
        if let Some(cached) = memo.get(&ty) {
            out.extend_from_slice(cached);
            continue;
        }
        match &ty {
            Type::Struct(sref, targs) => {
                let resolved = if spec.structs.contains_key(sref) {
                    Some(*sref)
                } else {
                    spec.structs
                        .keys()
                        .filter(|k| k.name == sref.name)
                        .min_by(|a, b| a.mod_path.cmp(&b.mod_path))
                        .copied()
                };
                if let Some(skey) = resolved {
                    if let Some(dfn) = spec.drop_fns.get(&(skey, targs.clone())) {
                        if let Some(idx) = numbering.function(dfn.as_str()) {
                            out.push(idx);
                        }
                    }
                    if let Some(sdecl) = spec.structs.get(&skey) {
                        let tenv: HashMap<String, Type> = sdecl
                            .forall
                            .iter()
                            .cloned()
                            .zip(targs.iter().cloned())
                            .collect();
                        for f in &sdecl.fields {
                            let fty = if tenv.is_empty() {
                                f.ty.clone()
                            } else {
                                f.ty.subst_types(&tenv)
                            };
                            work.push(fty);
                        }
                    }
                }
            }
            Type::Union(uref, targs) => {
                let resolved = if spec.unions.contains_key(uref) {
                    Some(*uref)
                } else {
                    spec.unions
                        .keys()
                        .filter(|k| k.name == uref.name)
                        .min_by(|a, b| a.mod_path.cmp(&b.mod_path))
                        .copied()
                };
                if let Some(ukey) = resolved {
                    if let Some(udecl) = spec.unions.get(&ukey) {
                        let tenv: HashMap<String, Type> = udecl
                            .forall
                            .iter()
                            .cloned()
                            .zip(targs.iter().cloned())
                            .collect();
                        for v in &udecl.variants {
                            for f in &v.fields {
                                let fty = if tenv.is_empty() {
                                    f.ty.clone()
                                } else {
                                    f.ty.subst_types(&tenv)
                                };
                                work.push(fty);
                            }
                        }
                    }
                }
            }
            Type::Actor(aref) => {
                work.push(Type::Struct(*aref, Vec::new()));
            }
            Type::Array(e, _) | Type::Box(e) | Type::Shared(e) | Type::In(_, e) => {
                work.push((**e).clone());
            }
            _ => {}
        }
    }
    out.sort_unstable();
    out.dedup();
    memo.insert(root.clone(), out.clone());
    out
}

impl<'a> FnTable<'a> {
    /// `scans` are of the bodies of `spec.fns`, in order.
    pub fn new(spec: &SpecProg, abis: Vec<FnAbi<'a>>, scans: &[&BodyScan]) -> Self {
        let names: Vec<Name> = spec.fns.iter().map(|f| Name::new(&f.name)).collect();
        let tables: Vec<Name> = spec.dispatch_tables.iter().map(|t| Name::new(&t.name)).collect();
        let numbering = Numbering::new(&names, &tables);
        let entries: Vec<Vec<usize>> = spec
            .dispatch_tables
            .iter()
            .map(|t| t.entries.iter().filter_map(|e| numbering.function(e)).collect())
            .collect();
        let extra_callees: Vec<Vec<usize>> = if spec.drop_fns.is_empty() {
            Vec::new()
        } else {
            let total = spec.fns.len();
            let chunk_len = (total / 16).clamp(64, 1024);
            let ranges: Vec<std::ops::Range<usize>> = (0..total)
                .step_by(chunk_len)
                .map(|start| start..(start + chunk_len).min(total))
                .collect();
            let parts = crate::parallel::in_parallel(&ranges, |range| {
                let mut memo: HashMap<Type, Vec<usize>> = HashMap::new();
                let mut out = Vec::with_capacity(range.len());
                for i in range.clone() {
                    let f = &spec.fns[i];
                    let scan = scans[i];
                    let mut types = HashSet::new();
                    for p in &f.params {
                        scan::collect_composite_types(&p.ty, &mut types);
                    }
                    scan::collect_composite_types(&f.ret_ty, &mut types);
                    for t in &scan.composite_types {
                        types.insert(t.clone());
                    }
                    let mut drops = Vec::new();
                    for t in types {
                        drops.extend(collect_drop_fn_indices(&t, spec, &numbering, &mut memo));
                    }
                    drops.sort_unstable();
                    drops.dedup();
                    out.push(drops);
                }
                out
            });
            parts.into_iter().flatten().collect()
        };
        let imports: HashSet<&str> =
            spec.imports_c.iter().flat_map(|im| [im.name.as_str(), im.c_name.as_str()]).collect();
        let reach = scan::reach(
            scans,
            &entries,
            &extra_callees,
            &numbering,
            |name| imports.contains(name.as_str()),
        );
        let address_taken = scans.iter().flat_map(|scan| &scan.fn_refs).copied().collect();
        Self { names, numbering, abis, reach, address_taken }
    }

    pub fn find(&self, name: &str) -> Option<(Name, &FnAbi<'a>, Reach)> {
        let i = self.numbering.function(name)?;
        Some((self.names[i], &self.abis[i], self.reach[i]))
    }

    /// The functions, in program order.
    pub fn names(&self) -> &[Name] {
        &self.names
    }

    pub fn is_address_taken(&self, name: Name) -> bool {
        self.address_taken.contains(&name)
    }
}
