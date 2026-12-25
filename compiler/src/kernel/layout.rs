//! Deterministic memory layout and ownership/sendability classification for `#lang bedrock`.
//! Matches `bedrock/layout.rkt` 100%.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::kernel::ast::{DStruct, DUnion, KRef, Mode, StructLayoutKind, Type};
use crate::kernel::decls::DeclTable;

pub fn align_up(offset: usize, align: usize) -> usize {
    if align <= 1 {
        offset
    } else {
        let rem = offset % align;
        if rem == 0 {
            offset
        } else {
            offset + (align - rem)
        }
    }
}

#[derive(Clone, Debug)]
pub struct StructLayoutInfo {
    pub size: usize,
    pub align: usize,
    pub field_offsets: HashMap<String, usize>,
    pub field_types: HashMap<String, Type>,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct UnionVariantLayout {
    pub tag: String,
    pub index: usize,
    pub field_offsets: HashMap<String, usize>,
    pub field_types: HashMap<String, Type>,
    pub size: usize,
    pub align: usize,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct UnionNicheInfo {
    pub empty_idx: usize,
    pub payload_idx: usize,
    pub payload_ty: Type,
}

#[derive(Clone, Debug)]
pub struct UnionLayoutInfo {
    pub size: usize,
    pub align: usize,
    pub tag_size: usize,
    pub tag_ty: Type,
    pub payload_offset: usize,
    pub variants: Vec<UnionVariantLayout>,
    pub niche: Option<UnionNicheInfo>,
}

/// Results for one set of declarations and one pointer size.
#[derive(Default)]
pub struct LayoutCache {
    structs: RefCell<HashMap<(KRef, Vec<Type>), Rc<StructLayoutInfo>>>,
    unions: RefCell<HashMap<(KRef, Vec<Type>), Rc<UnionLayoutInfo>>>,
    is_resource: RefCell<HashMap<Type, bool>>,
    needs_drop: RefCell<HashMap<Type, bool>>,
    is_linear: RefCell<HashMap<Type, bool>>,
    /// Keyed by type and `allow_in_slice`.
    second_class: RefCell<HashMap<(Type, bool), bool>>,
    simd_mask: RefCell<HashMap<Type, bool>>,
}

pub struct LayoutEnv<'a> {
    pub structs: DeclTable<'a, DStruct>,
    pub unions: DeclTable<'a, DUnion>,
    pub ptr_size: usize,
    pub cache: Option<&'a LayoutCache>,
}

impl<'a> LayoutEnv<'a> {
    pub fn resolve_struct(&self, r: &KRef) -> Result<&'a DStruct, String> {
        if let Some(d) = self.structs.get(r) {
            return Ok(d);
        }
        if r.mod_path.is_none() {
            if let Some((_, v)) = self
                .structs
                .iter()
                .filter(|(k, _)| k.name == r.name)
                .min_by(|(a, _), (b, _)| a.mod_path.cmp(&b.mod_path))
            {
                return Ok(v);
            }
        }
        Err(format!("unknown struct type: {}", r.name))
    }

    pub fn resolve_union(&self, r: &KRef) -> Result<&'a DUnion, String> {
        if let Some(d) = self.unions.get(r) {
            return Ok(d);
        }
        if r.mod_path.is_none() {
            if let Some((_, v)) = self
                .unions
                .iter()
                .filter(|(k, _)| k.name == r.name)
                .min_by(|(a, _), (b, _)| a.mod_path.cmp(&b.mod_path))
            {
                return Ok(v);
            }
        }
        Err(format!("unknown union type: {}", r.name))
    }

    pub fn type_layout(&self, ty: &Type) -> Result<(usize, usize), String> {
        match ty {
            Type::Int(w, _) => {
                let sz = (*w / 8) as usize;
                Ok((sz, sz))
            }
            Type::Bool => Ok((1, 1)),
            Type::F64 => Ok((8, 8)),
            Type::Unit | Type::Never => Ok((0, 1)),
            Type::Ptr(_)
            | Type::CFn(_, _)
            | Type::Box(_)
            | Type::Shared(_)
            | Type::Arena(_)
            | Type::In(_, _)
            | Type::AtomicPtr(_)
            | Type::Actor(_)
            | Type::Slice(_, _)
            | Type::Ref(_)
            | Type::Mut(_) => Ok((self.ptr_size, self.ptr_size)),
            Type::AtomicU64 => Ok((8, 8)),
            Type::Fn(_, _, _) => Ok((0, 1)),
            Type::Array(elem, len) => {
                let (esz, eal) = self.type_layout(elem)?;
                let stride = align_up(esz, eal);
                Ok((stride * len, eal))
            }
            Type::Simd(elem, lanes) => {
                if **elem == Type::Bool {
                    return Err(format!("SIMD mask type {} has no memory layout", ty));
                }
                let (esz, _) = self.type_layout(elem)?;
                let sz = esz * lanes;
                Ok((sz, sz))
            }
            Type::Struct(r, targs) => {
                let info = self.struct_layout(r, targs)?;
                Ok((info.size, info.align))
            }
            Type::Union(r, targs) => {
                let info = self.union_layout(r, targs)?;
                Ok((info.size, info.align))
            }
            Type::MaybeUninit(elem) => self.type_layout(elem),
            Type::Var(n) => Err(format!("cannot compute layout of uninstantiated type var {}", n)),
        }
    }

    pub fn type_size(&self, ty: &Type) -> Result<usize, String> {
        Ok(self.type_layout(ty)?.0)
    }

    pub fn type_align(&self, ty: &Type) -> Result<usize, String> {
        Ok(self.type_layout(ty)?.1)
    }

    pub fn type_size_target_dependent(&self, ty: &Type) -> Result<bool, String> {
        let l4 = LayoutEnv {
            structs: self.structs,
            unions: self.unions,
            ptr_size: 4,
            cache: None,
        };
        let l8 = LayoutEnv {
            structs: self.structs,
            unions: self.unions,
            ptr_size: 8,
            cache: None,
        };
        Ok(l4.type_size(ty)? != l8.type_size(ty)?)
    }

    pub fn struct_layout(&self, r: &KRef, targs: &[Type]) -> Result<Rc<StructLayoutInfo>, String> {
        let cache_key = self.cache.map(|_| (r.clone(), targs.to_vec()));
        if let (Some(c), Some(ref k)) = (self.cache, &cache_key) {
            if let Some(hit) = c.structs.borrow().get(k) {
                return Ok(Rc::clone(hit));
            }
        }
        let decl = self.resolve_struct(r)?;
        if decl.layout == StructLayoutKind::Opaque {
            let info = Rc::new(StructLayoutInfo {
                size: 0,
                align: 1,
                field_offsets: HashMap::new(),
                field_types: HashMap::new(),
            });
            if let (Some(c), Some(k)) = (self.cache, cache_key) {
                c.structs.borrow_mut().insert(k, Rc::clone(&info));
            }
            return Ok(info);
        }
        let tenv: HashMap<String, Type> = decl
            .forall
            .iter()
            .cloned()
            .zip(targs.iter().cloned())
            .collect();
        if decl.layout == StructLayoutKind::Union {
            let mut max_sz = 0usize;
            let mut max_al = 1usize;
            let mut field_offsets = HashMap::new();
            let mut field_types = HashMap::new();
            for f in &decl.fields {
                let fty = if tenv.is_empty() {
                    f.ty.clone()
                } else {
                    f.ty.subst_types(&tenv)
                };
                let (fsz, fal) = self.type_layout(&fty)?;
                let eff_al = fal.max(f.align.unwrap_or(1));
                max_sz = max_sz.max(fsz);
                max_al = max_al.max(eff_al);
                field_offsets.insert(f.name.clone(), 0);
                field_types.insert(f.name.clone(), fty);
            }
            let total_al = max_al.max(decl.align.unwrap_or(1));
            let total_sz = align_up(max_sz, total_al);
            let info = Rc::new(StructLayoutInfo {
                size: total_sz,
                align: total_al,
                field_offsets,
                field_types,
            });
            if let (Some(c), Some(k)) = (self.cache, cache_key) {
                c.structs.borrow_mut().insert(k, Rc::clone(&info));
            }
            return Ok(info);
        }
        let packed = decl.layout == StructLayoutKind::Packed;
        let mut off = 0usize;
        let mut max_al = 1usize;
        let mut field_offsets = HashMap::new();
        let mut field_types = HashMap::new();
        for f in &decl.fields {
            let fty = if tenv.is_empty() {
                f.ty.clone()
            } else {
                f.ty.subst_types(&tenv)
            };
            let (fsz, fal) = self.type_layout(&fty)?;
            let eff_al = if packed {
                1
            } else {
                fal.max(f.align.unwrap_or(1))
            };
            let foff = align_up(off, eff_al);
            off = foff + fsz;
            if !packed {
                max_al = max_al.max(eff_al);
            }
            field_offsets.insert(f.name.clone(), foff);
            field_types.insert(f.name.clone(), fty.clone());
            if f.inline {
                if let Type::Struct(ref sub_r, ref sub_targs) = fty {
                    let sub_info = self.struct_layout(sub_r, sub_targs)?;
                    for (sfn, &sfoff) in &sub_info.field_offsets {
                        field_offsets.entry(sfn.clone()).or_insert(foff + sfoff);
                        if let Some(sfty) = sub_info.field_types.get(sfn) {
                            field_types.entry(sfn.clone()).or_insert_with(|| sfty.clone());
                        }
                    }
                }
            }
        }
        let total_al = if packed {
            1
        } else {
            max_al.max(decl.align.unwrap_or(1))
        };
        let total_sz = align_up(off, total_al);
        let info = Rc::new(StructLayoutInfo {
            size: total_sz,
            align: total_al,
            field_offsets,
            field_types,
        });
        if let (Some(c), Some(k)) = (self.cache, cache_key) {
            c.structs.borrow_mut().insert(k, Rc::clone(&info));
        }
        Ok(info)
    }

    pub fn union_layout(&self, r: &KRef, targs: &[Type]) -> Result<Rc<UnionLayoutInfo>, String> {
        let cache_key = self.cache.map(|_| (r.clone(), targs.to_vec()));
        if let (Some(c), Some(ref k)) = (self.cache, &cache_key) {
            if let Some(hit) = c.unions.borrow().get(k) {
                return Ok(Rc::clone(hit));
            }
        }
        let decl = self.resolve_union(r)?;
        let tenv: HashMap<String, Type> = decl
            .forall
            .iter()
            .cloned()
            .zip(targs.iter().cloned())
            .collect();
        let n = decl.variants.len();
        let (tag_size, tag_ty) = if n <= 256 {
            (1, Type::U8)
        } else {
            (4, Type::U32)
        };
        let mut variants = Vec::with_capacity(n);
        let mut max_v_align = 1usize;
        let mut max_v_size = 0usize;
        for (idx, v) in decl.variants.iter().enumerate() {
            let mut off = 0usize;
            let mut mal = 1usize;
            let mut offs = HashMap::new();
            let mut tys = HashMap::new();
            for f in &v.fields {
                let fty = if tenv.is_empty() {
                    f.ty.clone()
                } else {
                    f.ty.subst_types(&tenv)
                };
                let (fsz, fal) = self.type_layout(&fty)?;
                let eff = fal.max(f.align.unwrap_or(1));
                let foff = align_up(off, eff);
                off = foff + fsz;
                mal = mal.max(eff);
                offs.insert(f.name.clone(), foff);
                tys.insert(f.name.clone(), fty);
            }
            let vsz = align_up(off, mal);
            max_v_align = max_v_align.max(mal);
            max_v_size = max_v_size.max(vsz);
            variants.push(UnionVariantLayout {
                tag: v.tag.clone(),
                index: idx,
                field_offsets: offs,
                field_types: tys,
                size: vsz,
                align: mal,
            });
        }
        // Null-pointer niche optimization (matching Rust's Option<Box<T>> guarantee):
        // A 2-variant union with one empty variant and one single-field non-null pointer
        // (`Box`, `Shared`, or non-slice `In`) uses the null pointer as the empty variant's
        // discriminant, yielding `size = align = ptr_size` (C-ABI compatible with `T *`).
        if n == 2 {
            let empty_and_payload = if decl.variants[0].fields.is_empty()
                && decl.variants[1].fields.len() == 1
            {
                Some((0usize, 1usize))
            } else if decl.variants[1].fields.is_empty() && decl.variants[0].fields.len() == 1 {
                Some((1usize, 0usize))
            } else {
                None
            };
            if let Some((empty_idx, payload_idx)) = empty_and_payload {
                let pf = &decl.variants[payload_idx].fields[0];
                let pty = if tenv.is_empty() {
                    pf.ty.clone()
                } else {
                    pf.ty.subst_types(&tenv)
                };
                let is_nonnull_ptr = matches!(pty, Type::Box(_) | Type::Shared(_) | Type::Actor(_))
                    || matches!(
                        &pty,
                        Type::In(_, inner) | Type::Ref(inner) | Type::Mut(inner)
                            if !matches!(inner.as_ref(), Type::Slice(_, _))
                    );
                if is_nonnull_ptr && pf.align.unwrap_or(1) <= self.ptr_size {
                    let mut nvariants = Vec::with_capacity(2);
                    for (idx, v) in decl.variants.iter().enumerate() {
                        let mut offs = HashMap::new();
                        let mut tys = HashMap::new();
                        let (vsz, val) = if idx == payload_idx {
                            offs.insert(pf.name.clone(), 0);
                            tys.insert(pf.name.clone(), pty.clone());
                            (self.ptr_size, self.ptr_size)
                        } else {
                            (0, 1)
                        };
                        nvariants.push(UnionVariantLayout {
                            tag: v.tag.clone(),
                            index: idx,
                            field_offsets: offs,
                            field_types: tys,
                            size: vsz,
                            align: val,
                        });
                    }
                    let info = Rc::new(UnionLayoutInfo {
                        size: self.ptr_size,
                        align: self.ptr_size,
                        tag_size: 0,
                        tag_ty: Type::U8,
                        payload_offset: 0,
                        variants: nvariants,
                        niche: Some(UnionNicheInfo {
                            empty_idx,
                            payload_idx,
                            payload_ty: pty,
                        }),
                    });
                    if let (Some(c), Some(k)) = (self.cache, cache_key) {
                        c.unions.borrow_mut().insert(k, Rc::clone(&info));
                    }
                    return Ok(info);
                }
            }
        }
        let payload_offset = if max_v_size == 0 {
            tag_size
        } else {
            align_up(tag_size, max_v_align)
        };
        let total_align = tag_size.max(max_v_align);
        let total_size = align_up(payload_offset + max_v_size, total_align);
        let info = Rc::new(UnionLayoutInfo {
            size: total_size,
            align: total_align,
            tag_size,
            tag_ty,
            payload_offset,
            variants,
            niche: None,
        });
        if let (Some(c), Some(k)) = (self.cache, cache_key) {
            c.unions.borrow_mut().insert(k, Rc::clone(&info));
        }
        Ok(info)
    }

    pub fn shared_header_layout(&self, elem: &Type) -> Result<(usize, usize, usize), String> {
        let (esz, eal) = self.type_layout(elem)?;
        let val_off = align_up(8, eal.max(1));
        let total_al = 8usize.max(eal);
        let total_sz = align_up(val_off + esz, total_al);
        Ok((total_sz, total_al, val_off))
    }

    pub fn is_resource(&self, ty: &Type) -> bool {
        if let Some(c) = self.cache {
            if let Some(&hit) = c.is_resource.borrow().get(ty) {
                return hit;
            }
        }
        let mut seen = HashSet::new();
        let res = self.is_resource_rec(ty, &mut seen);
        if let Some(c) = self.cache {
            c.is_resource.borrow_mut().insert(ty.clone(), res);
        }
        res
    }

    fn is_resource_rec(&self, ty: &Type, seen: &mut HashSet<(KRef, Vec<Type>)>) -> bool {
        match ty {
            Type::Box(_)
            | Type::Shared(_)
            | Type::Actor(_)
            | Type::AtomicU64
            | Type::AtomicPtr(_)
            | Type::Mut(_)
            | Type::Var(_) => true,
            Type::Ref(_) => false,
            Type::Array(e, _) | Type::MaybeUninit(e) => self.is_resource_rec(e, seen),
            Type::Struct(r, targs) => {
                let key = (r.clone(), targs.clone());
                if !seen.insert(key) {
                    return false;
                }
                match self.resolve_struct(r) {
                    Ok(d) => {
                        if d.drop_fn.is_some() || d.linear {
                            true
                        } else if d.forall.is_empty() || targs.is_empty() {
                            d.fields.iter().any(|f| self.is_resource_rec(&f.ty, seen))
                        } else {
                            let tenv: HashMap<String, Type> = d
                                .forall
                                .iter()
                                .cloned()
                                .zip(targs.iter().cloned())
                                .collect();
                            d.fields
                                .iter()
                                .any(|f| self.is_resource_rec(&f.ty.subst_types(&tenv), seen))
                        }
                    }
                    Err(_) => false,
                }
            }
            Type::Union(r, targs) => {
                let key = (r.clone(), targs.clone());
                if !seen.insert(key) {
                    return false;
                }
                match self.resolve_union(r) {
                    Ok(d) => {
                        if d.forall.is_empty() || targs.is_empty() {
                            d.variants
                                .iter()
                                .any(|v| v.fields.iter().any(|f| self.is_resource_rec(&f.ty, seen)))
                        } else {
                            let tenv: HashMap<String, Type> = d
                                .forall
                                .iter()
                                .cloned()
                                .zip(targs.iter().cloned())
                                .collect();
                            d.variants.iter().any(|v| {
                                v.fields
                                    .iter()
                                    .any(|f| self.is_resource_rec(&f.ty.subst_types(&tenv), seen))
                            })
                        }
                    }
                    Err(_) => false,
                }
            }
            _ => false,
        }
    }

    /// True if dropping a value of `ty` requires executing a destructor.
    /// Identical to `is_resource` except `MaybeUninit<T>` never runs `T`'s destructor.
    pub fn needs_drop(&self, ty: &Type) -> bool {
        if let Some(c) = self.cache {
            if let Some(&hit) = c.needs_drop.borrow().get(ty) {
                return hit;
            }
        }
        let mut seen = HashSet::new();
        let res = self.needs_drop_rec(ty, &mut seen);
        if let Some(c) = self.cache {
            c.needs_drop.borrow_mut().insert(ty.clone(), res);
        }
        res
    }

    fn needs_drop_rec(&self, ty: &Type, seen: &mut HashSet<(KRef, Vec<Type>)>) -> bool {
        match ty {
            Type::MaybeUninit(_) => false,
            Type::Box(_)
            | Type::Shared(_)
            | Type::Actor(_)
            | Type::AtomicU64
            | Type::AtomicPtr(_)
            | Type::Var(_) => true,
            Type::Array(e, _) => self.needs_drop_rec(e, seen),
            Type::Struct(r, targs) => {
                let key = (r.clone(), targs.clone());
                if !seen.insert(key) {
                    return false;
                }
                match self.resolve_struct(r) {
                    Ok(d) => {
                        if d.drop_fn.is_some() {
                            true
                        } else if d.forall.is_empty() || targs.is_empty() {
                            d.fields.iter().any(|f| self.needs_drop_rec(&f.ty, seen))
                        } else {
                            let tenv: HashMap<String, Type> = d
                                .forall
                                .iter()
                                .cloned()
                                .zip(targs.iter().cloned())
                                .collect();
                            d.fields
                                .iter()
                                .any(|f| self.needs_drop_rec(&f.ty.subst_types(&tenv), seen))
                        }
                    }
                    Err(_) => false,
                }
            }
            Type::Union(r, targs) => {
                let key = (r.clone(), targs.clone());
                if !seen.insert(key) {
                    return false;
                }
                match self.resolve_union(r) {
                    Ok(d) => {
                        if d.forall.is_empty() || targs.is_empty() {
                            d.variants
                                .iter()
                                .any(|v| v.fields.iter().any(|f| self.needs_drop_rec(&f.ty, seen)))
                        } else {
                            let tenv: HashMap<String, Type> = d
                                .forall
                                .iter()
                                .cloned()
                                .zip(targs.iter().cloned())
                                .collect();
                            d.variants.iter().any(|v| {
                                v.fields
                                    .iter()
                                    .any(|f| self.needs_drop_rec(&f.ty.subst_types(&tenv), seen))
                            })
                        }
                    }
                    Err(_) => false,
                }
            }
            _ => false,
        }
    }

    /// Returns `Some(Mode::Mut)` if `ty` contains any `Type::Mut`, else `Some(Mode::Ref)`
    /// if `ty` contains any `Type::Ref`, else `None`.
    pub fn type_borrow_mode(&self, ty: &Type) -> Option<Mode> {
        let mut seen = HashSet::new();
        self.type_borrow_mode_rec(ty, &mut seen)
    }

    fn merge_borrow_mode(a: Option<Mode>, b: Option<Mode>) -> Option<Mode> {
        match (a, b) {
            (Some(Mode::Mut), _) | (_, Some(Mode::Mut)) => Some(Mode::Mut),
            (Some(Mode::Ref), _) | (_, Some(Mode::Ref)) => Some(Mode::Ref),
            _ => None,
        }
    }

    fn type_borrow_mode_rec(
        &self,
        ty: &Type,
        seen: &mut HashSet<(KRef, Vec<Type>)>,
    ) -> Option<Mode> {
        match ty {
            Type::Mut(_) => Some(Mode::Mut),
            Type::Ref(_) => Some(Mode::Ref),
            Type::Array(e, _)
            | Type::Slice(e, _)
            | Type::Ptr(e)
            | Type::Box(e)
            | Type::Shared(e)
            | Type::In(_, e)
            | Type::AtomicPtr(e)
            | Type::MaybeUninit(e) => self.type_borrow_mode_rec(e, seen),
            Type::Struct(r, targs) => {
                let mut acc = None;
                for a in targs {
                    acc = Self::merge_borrow_mode(acc, self.type_borrow_mode_rec(a, seen));
                    if acc == Some(Mode::Mut) {
                        return acc;
                    }
                }
                let key = (r.clone(), targs.clone());
                if !seen.insert(key) {
                    return acc;
                }
                if let Ok(d) = self.resolve_struct(r) {
                    let tenv: HashMap<String, Type> = if d.forall.is_empty() || targs.is_empty() {
                        HashMap::new()
                    } else {
                        d.forall.iter().cloned().zip(targs.iter().cloned()).collect()
                    };
                    for f in &d.fields {
                        let fty = if tenv.is_empty() {
                            f.ty.clone()
                        } else {
                            f.ty.subst_types(&tenv)
                        };
                        acc = Self::merge_borrow_mode(acc, self.type_borrow_mode_rec(&fty, seen));
                        if acc == Some(Mode::Mut) {
                            return acc;
                        }
                    }
                }
                acc
            }
            Type::Union(r, targs) => {
                let mut acc = None;
                for a in targs {
                    acc = Self::merge_borrow_mode(acc, self.type_borrow_mode_rec(a, seen));
                    if acc == Some(Mode::Mut) {
                        return acc;
                    }
                }
                let key = (r.clone(), targs.clone());
                if !seen.insert(key) {
                    return acc;
                }
                if let Ok(d) = self.resolve_union(r) {
                    let tenv: HashMap<String, Type> = if d.forall.is_empty() || targs.is_empty() {
                        HashMap::new()
                    } else {
                        d.forall.iter().cloned().zip(targs.iter().cloned()).collect()
                    };
                    for v in &d.variants {
                        for f in &v.fields {
                            let fty = if tenv.is_empty() {
                                f.ty.clone()
                            } else {
                                f.ty.subst_types(&tenv)
                            };
                            acc = Self::merge_borrow_mode(
                                acc,
                                self.type_borrow_mode_rec(&fty, seen),
                            );
                            if acc == Some(Mode::Mut) {
                                return acc;
                            }
                        }
                    }
                }
                acc
            }
            Type::Fn(ps, ret, _) => {
                let mut acc = self.type_borrow_mode_rec(ret, seen);
                for p in ps {
                    acc = Self::merge_borrow_mode(acc, self.type_borrow_mode_rec(&p.ty, seen));
                }
                acc
            }
            Type::CFn(ps, ret) => {
                let mut acc = self.type_borrow_mode_rec(ret, seen);
                for p in ps {
                    acc = Self::merge_borrow_mode(acc, self.type_borrow_mode_rec(p, seen));
                }
                acc
            }
            _ => None,
        }
    }

    /// True if `ty` is a `#:linear` struct or structurally contains a linear value
    /// (through `Struct`, `Union`, non-empty `Array`, or `Box`).
    pub fn is_linear(&self, ty: &Type) -> bool {
        if let Some(c) = self.cache {
            if let Some(&hit) = c.is_linear.borrow().get(ty) {
                return hit;
            }
        }
        let mut seen = HashSet::new();
        let empty = HashSet::new();
        let res = self.is_linear_rec(ty, &mut seen, &empty);
        if let Some(c) = self.cache {
            c.is_linear.borrow_mut().insert(ty.clone(), res);
        }
        res
    }

    pub fn is_linear_with_tyvars(&self, ty: &Type, linear_tyvars: &HashSet<String>) -> bool {
        if linear_tyvars.is_empty() {
            return self.is_linear(ty);
        }
        let mut seen = HashSet::new();
        self.is_linear_rec(ty, &mut seen, linear_tyvars)
    }

    fn is_linear_rec(
        &self,
        ty: &Type,
        seen: &mut HashSet<(KRef, Vec<Type>)>,
        linear_tyvars: &HashSet<String>,
    ) -> bool {
        match ty {
            Type::Var(n) => linear_tyvars.contains(n),
            Type::Box(e) => self.is_linear_rec(e, seen, linear_tyvars),
            Type::Array(e, len) => *len > 0 && self.is_linear_rec(e, seen, linear_tyvars),
            Type::Struct(r, targs) => {
                let key = (r.clone(), targs.clone());
                if !seen.insert(key) {
                    return false;
                }
                match self.resolve_struct(r) {
                    Ok(d) => {
                        if d.linear {
                            true
                        } else if d.forall.is_empty() || targs.is_empty() {
                            d.fields
                                .iter()
                                .any(|f| self.is_linear_rec(&f.ty, seen, linear_tyvars))
                        } else {
                            let tenv: HashMap<String, Type> = d
                                .forall
                                .iter()
                                .cloned()
                                .zip(targs.iter().cloned())
                                .collect();
                            d.fields.iter().any(|f| {
                                self.is_linear_rec(&f.ty.subst_types(&tenv), seen, linear_tyvars)
                            })
                        }
                    }
                    Err(_) => false,
                }
            }
            Type::Union(r, targs) => {
                let key = (r.clone(), targs.clone());
                if !seen.insert(key) {
                    return false;
                }
                match self.resolve_union(r) {
                    Ok(d) => {
                        if d.forall.is_empty() || targs.is_empty() {
                            d.variants.iter().any(|v| {
                                v.fields
                                    .iter()
                                    .any(|f| self.is_linear_rec(&f.ty, seen, linear_tyvars))
                            })
                        } else {
                            let tenv: HashMap<String, Type> = d
                                .forall
                                .iter()
                                .cloned()
                                .zip(targs.iter().cloned())
                                .collect();
                            d.variants.iter().any(|v| {
                                v.fields.iter().any(|f| {
                                    self.is_linear_rec(
                                        &f.ty.subst_types(&tenv),
                                        seen,
                                        linear_tyvars,
                                    )
                                })
                            })
                        }
                    }
                    Err(_) => false,
                }
            }
            _ => false,
        }
    }

    #[allow(dead_code)]
    pub fn is_freeze(&self, ty: &Type) -> bool {
        let mut visiting = HashSet::new();
        let mut known_true = HashSet::new();
        self.is_freeze_rec(ty, &mut visiting, &mut known_true)
    }

    fn is_freeze_rec(
        &self,
        ty: &Type,
        visiting: &mut HashSet<(KRef, Vec<Type>)>,
        known_true: &mut HashSet<(KRef, Vec<Type>)>,
    ) -> bool {
        match ty {
            Type::Int(_, _)
            | Type::Bool
            | Type::F64
            | Type::Unit
            | Type::Never
            | Type::CFn(_, _)
            | Type::Simd(_, _) => true,
            // Raw Ptr can be written through (`ptr-write!`), so it is NOT freeze.
            Type::Array(e, _) | Type::Slice(e, _) | Type::Box(e) | Type::MaybeUninit(e) => {
                self.is_freeze_rec(e, visiting, known_true)
            }
            Type::Struct(r, targs) => {
                let key = (r.clone(), targs.clone());
                if known_true.contains(&key) {
                    return true;
                }
                if !visiting.insert(key.clone()) {
                    return false;
                }
                let res = match self.resolve_struct(r) {
                    Ok(d) => {
                        if d.layout == StructLayoutKind::Opaque {
                            false
                        } else if d.forall.is_empty() || targs.is_empty() {
                            d.fields
                                .iter()
                                .all(|f| self.is_freeze_rec(&f.ty, visiting, known_true))
                        } else {
                            let tenv: HashMap<String, Type> = d
                                .forall
                                .iter()
                                .cloned()
                                .zip(targs.iter().cloned())
                                .collect();
                            d.fields.iter().all(|f| {
                                self.is_freeze_rec(&f.ty.subst_types(&tenv), visiting, known_true)
                            })
                        }
                    }
                    Err(_) => false,
                };
                visiting.remove(&key);
                if res {
                    known_true.insert(key);
                }
                res
            }
            Type::Union(r, targs) => {
                let key = (r.clone(), targs.clone());
                if known_true.contains(&key) {
                    return true;
                }
                if !visiting.insert(key.clone()) {
                    return false;
                }
                let res = match self.resolve_union(r) {
                    Ok(d) => {
                        if d.forall.is_empty() || targs.is_empty() {
                            d.variants.iter().all(|v| {
                                v.fields
                                    .iter()
                                    .all(|f| self.is_freeze_rec(&f.ty, visiting, known_true))
                            })
                        } else {
                            let tenv: HashMap<String, Type> = d
                                .forall
                                .iter()
                                .cloned()
                                .zip(targs.iter().cloned())
                                .collect();
                            d.variants.iter().all(|v| {
                                v.fields.iter().all(|f| {
                                    self.is_freeze_rec(
                                        &f.ty.subst_types(&tenv),
                                        visiting,
                                        known_true,
                                    )
                                })
                            })
                        }
                    }
                    Err(_) => false,
                };
                visiting.remove(&key);
                if res {
                    known_true.insert(key);
                }
                res
            }
            _ => false,
        }
    }

    pub fn is_sendable(&self, ty: &Type) -> bool {
        let mut seen = HashSet::new();
        let empty = HashSet::new();
        self.is_sendable_rec(ty, &mut seen, &empty)
    }

    pub fn is_sendable_with_tyvars(&self, ty: &Type, send_tyvars: &HashSet<String>) -> bool {
        let mut seen = HashSet::new();
        self.is_sendable_rec(ty, &mut seen, send_tyvars)
    }

    fn is_sendable_rec(
        &self,
        ty: &Type,
        seen: &mut HashSet<(KRef, Vec<Type>)>,
        send_tyvars: &HashSet<String>,
    ) -> bool {
        match ty {
            Type::Int(_, _)
            | Type::Bool
            | Type::F64
            | Type::Unit
            | Type::AtomicU64
            | Type::CFn(_, _)
            | Type::Actor(_) => true,
            Type::Var(n) => send_tyvars.contains(n),
            Type::Simd(e, _) => **e != Type::Bool,
            Type::Box(e) | Type::Shared(e) | Type::Array(e, _) | Type::MaybeUninit(e) => {
                self.is_sendable_rec(e, seen, send_tyvars)
            }
            Type::AtomicPtr(e) => match e.as_ref() {
                Type::Shared(inner) => self.is_sendable_rec(inner, seen, send_tyvars),
                _ => false,
            },
            Type::Struct(r, targs) => {
                let key = (r.clone(), targs.clone());
                if !seen.insert(key) {
                    return true;
                }
                match self.resolve_struct(r) {
                    Ok(d) => {
                        if d.layout == StructLayoutKind::Opaque {
                            false
                        } else if d.send {
                            targs.iter().all(|a| self.is_sendable_rec(a, seen, send_tyvars))
                        } else if d.forall.is_empty() || targs.is_empty() {
                            d.fields
                                .iter()
                                .all(|f| self.is_sendable_rec(&f.ty, seen, send_tyvars))
                        } else {
                            let tenv: HashMap<String, Type> = d
                                .forall
                                .iter()
                                .cloned()
                                .zip(targs.iter().cloned())
                                .collect();
                            d.fields.iter().all(|f| {
                                self.is_sendable_rec(&f.ty.subst_types(&tenv), seen, send_tyvars)
                            })
                        }
                    }
                    Err(_) => false,
                }
            }
            Type::Union(r, targs) => {
                let key = (r.clone(), targs.clone());
                if !seen.insert(key) {
                    return true;
                }
                match self.resolve_union(r) {
                    Ok(d) => {
                        if d.forall.is_empty() || targs.is_empty() {
                            d.variants.iter().all(|v| {
                                v.fields
                                    .iter()
                                    .all(|f| self.is_sendable_rec(&f.ty, seen, send_tyvars))
                            })
                        } else {
                            let tenv: HashMap<String, Type> = d
                                .forall
                                .iter()
                                .cloned()
                                .zip(targs.iter().cloned())
                                .collect();
                            d.variants.iter().all(|v| {
                                v.fields.iter().all(|f| {
                                    self.is_sendable_rec(
                                        &f.ty.subst_types(&tenv),
                                        seen,
                                        send_tyvars,
                                    )
                                })
                            })
                        }
                    }
                    Err(_) => false,
                }
            }
            _ => false,
        }
    }

    pub fn type_contains_second_class(&self, ty: &Type, allow_in_slice: bool) -> bool {
        let Some(c) = self.cache else {
            return self.type_contains_second_class_rec(ty, allow_in_slice, &mut HashSet::new());
        };
        let key = (ty.clone(), allow_in_slice);
        if let Some(&hit) = c.second_class.borrow().get(&key) {
            return hit;
        }
        let res = self.type_contains_second_class_rec(ty, allow_in_slice, &mut HashSet::new());
        c.second_class.borrow_mut().insert(key, res);
        res
    }

    fn type_contains_second_class_rec(
        &self,
        ty: &Type,
        allow_in_slice: bool,
        seen: &mut HashSet<(KRef, Vec<Type>)>,
    ) -> bool {
        match ty {
            Type::Slice(_, _) | Type::Fn(_, _, _) | Type::Arena(_) => true,
            Type::Array(e, _)
            | Type::Ptr(e)
            | Type::Box(e)
            | Type::Shared(e)
            | Type::AtomicPtr(e)
            | Type::MaybeUninit(e) => self.type_contains_second_class_rec(e, false, seen),
            Type::In(_, e) => {
                if allow_in_slice {
                    if let Type::Slice(se, _) = e.as_ref() {
                        return self.type_contains_second_class_rec(se, false, seen);
                    }
                }
                self.type_contains_second_class_rec(e, false, seen)
            }
            Type::Ref(e) | Type::Mut(e) => {
                if let Type::Slice(se, _) = e.as_ref() {
                    return self.type_contains_second_class_rec(se, false, seen);
                }
                self.type_contains_second_class_rec(e, false, seen)
            }
            Type::Struct(r, targs) => {
                if targs
                    .iter()
                    .any(|a| self.type_contains_second_class_rec(a, false, seen))
                {
                    return true;
                }
                let key = (r.clone(), targs.clone());
                if !seen.insert(key) {
                    return false;
                }
                match self.resolve_struct(r) {
                    Ok(d) => {
                        if d.forall.is_empty() || targs.is_empty() {
                            d.fields
                                .iter()
                                .any(|f| self.type_contains_second_class_rec(&f.ty, false, seen))
                        } else {
                            let tenv: HashMap<String, Type> = d
                                .forall
                                .iter()
                                .cloned()
                                .zip(targs.iter().cloned())
                                .collect();
                            d.fields.iter().any(|f| {
                                self.type_contains_second_class_rec(
                                    &f.ty.subst_types(&tenv),
                                    false,
                                    seen,
                                )
                            })
                        }
                    }
                    Err(_) => false,
                }
            }
            Type::Union(r, targs) => {
                if targs
                    .iter()
                    .any(|a| self.type_contains_second_class_rec(a, false, seen))
                {
                    return true;
                }
                let key = (r.clone(), targs.clone());
                if !seen.insert(key) {
                    return false;
                }
                match self.resolve_union(r) {
                    Ok(d) => {
                        if d.forall.is_empty() || targs.is_empty() {
                            d.variants.iter().any(|v| {
                                v.fields.iter().any(|f| {
                                    self.type_contains_second_class_rec(&f.ty, false, seen)
                                })
                            })
                        } else {
                            let tenv: HashMap<String, Type> = d
                                .forall
                                .iter()
                                .cloned()
                                .zip(targs.iter().cloned())
                                .collect();
                            d.variants.iter().any(|v| {
                                v.fields.iter().any(|f| {
                                    self.type_contains_second_class_rec(
                                        &f.ty.subst_types(&tenv),
                                        false,
                                        seen,
                                    )
                                })
                            })
                        }
                    }
                    Err(_) => false,
                }
            }
            _ => false,
        }
    }

    pub fn type_contains_simd_mask(&self, ty: &Type) -> bool {
        let Some(c) = self.cache else {
            return self.type_contains_simd_mask_rec(ty, &mut HashSet::new());
        };
        if let Some(&hit) = c.simd_mask.borrow().get(ty) {
            return hit;
        }
        let res = self.type_contains_simd_mask_rec(ty, &mut HashSet::new());
        c.simd_mask.borrow_mut().insert(ty.clone(), res);
        res
    }

    fn type_contains_simd_mask_rec(&self, ty: &Type, seen: &mut HashSet<(KRef, Vec<Type>)>) -> bool {
        match ty {
            Type::Simd(e, _) if **e == Type::Bool => true,
            Type::Array(e, _)
            | Type::Slice(e, _)
            | Type::Ptr(e)
            | Type::Box(e)
            | Type::Shared(e)
            | Type::In(_, e)
            | Type::AtomicPtr(e)
            | Type::MaybeUninit(e)
            | Type::Ref(e)
            | Type::Mut(e) => self.type_contains_simd_mask_rec(e, seen),
            Type::Struct(r, targs) => {
                if targs
                    .iter()
                    .any(|a| self.type_contains_simd_mask_rec(a, seen))
                {
                    return true;
                }
                let key = (r.clone(), targs.clone());
                if !seen.insert(key) {
                    return false;
                }
                match self.resolve_struct(r) {
                    Ok(d) => {
                        if d.forall.is_empty() || targs.is_empty() {
                            d.fields
                                .iter()
                                .any(|f| self.type_contains_simd_mask_rec(&f.ty, seen))
                        } else {
                            let tenv: HashMap<String, Type> = d
                                .forall
                                .iter()
                                .cloned()
                                .zip(targs.iter().cloned())
                                .collect();
                            d.fields.iter().any(|f| {
                                self.type_contains_simd_mask_rec(&f.ty.subst_types(&tenv), seen)
                            })
                        }
                    }
                    Err(_) => false,
                }
            }
            Type::Union(r, targs) => {
                if targs
                    .iter()
                    .any(|a| self.type_contains_simd_mask_rec(a, seen))
                {
                    return true;
                }
                let key = (r.clone(), targs.clone());
                if !seen.insert(key) {
                    return false;
                }
                match self.resolve_union(r) {
                    Ok(d) => {
                        if d.forall.is_empty() || targs.is_empty() {
                            d.variants.iter().any(|v| {
                                v.fields
                                    .iter()
                                    .any(|f| self.type_contains_simd_mask_rec(&f.ty, seen))
                            })
                        } else {
                            let tenv: HashMap<String, Type> = d
                                .forall
                                .iter()
                                .cloned()
                                .zip(targs.iter().cloned())
                                .collect();
                            d.variants.iter().any(|v| {
                                v.fields.iter().any(|f| {
                                    self.type_contains_simd_mask_rec(&f.ty.subst_types(&tenv), seen)
                                })
                            })
                        }
                    }
                    Err(_) => false,
                }
            }
            _ => false,
        }
    }

    pub fn type_contains_simd(&self, ty: &Type) -> bool {
        let mut seen = HashSet::new();
        self.type_contains_simd_rec(ty, &mut seen)
    }

    fn type_contains_simd_rec(&self, ty: &Type, seen: &mut HashSet<(KRef, Vec<Type>)>) -> bool {
        match ty {
            Type::Simd(_, _) => true,
            Type::Array(e, _)
            | Type::Slice(e, _)
            | Type::Ptr(e)
            | Type::Box(e)
            | Type::Shared(e)
            | Type::In(_, e)
            | Type::AtomicPtr(e)
            | Type::MaybeUninit(e)
            | Type::Ref(e)
            | Type::Mut(e) => self.type_contains_simd_rec(e, seen),
            Type::Struct(r, targs) => {
                if targs.iter().any(|a| self.type_contains_simd_rec(a, seen)) {
                    return true;
                }
                let key = (r.clone(), targs.clone());
                if !seen.insert(key) {
                    return false;
                }
                match self.resolve_struct(r) {
                    Ok(d) => {
                        if d.forall.is_empty() || targs.is_empty() {
                            d.fields
                                .iter()
                                .any(|f| self.type_contains_simd_rec(&f.ty, seen))
                        } else {
                            let tenv: HashMap<String, Type> = d
                                .forall
                                .iter()
                                .cloned()
                                .zip(targs.iter().cloned())
                                .collect();
                            d.fields
                                .iter()
                                .any(|f| self.type_contains_simd_rec(&f.ty.subst_types(&tenv), seen))
                        }
                    }
                    Err(_) => false,
                }
            }
            Type::Union(r, targs) => {
                if targs.iter().any(|a| self.type_contains_simd_rec(a, seen)) {
                    return true;
                }
                let key = (r.clone(), targs.clone());
                if !seen.insert(key) {
                    return false;
                }
                match self.resolve_union(r) {
                    Ok(d) => {
                        if d.forall.is_empty() || targs.is_empty() {
                            d.variants.iter().any(|v| {
                                v.fields
                                    .iter()
                                    .any(|f| self.type_contains_simd_rec(&f.ty, seen))
                            })
                        } else {
                            let tenv: HashMap<String, Type> = d
                                .forall
                                .iter()
                                .cloned()
                                .zip(targs.iter().cloned())
                                .collect();
                            d.variants.iter().any(|v| {
                                v.fields.iter().any(|f| {
                                    self.type_contains_simd_rec(&f.ty.subst_types(&tenv), seen)
                                })
                            })
                        }
                    }
                    Err(_) => false,
                }
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::ast::KField;
    use crate::sexpr::Loc;

    fn mk_struct(name: &str, fields: Vec<(&str, Type)>) -> (KRef, DStruct) {
        let kr = KRef::qualified("test.rkt", name);
        let d = DStruct {
            name: name.to_string(),
            forall: Vec::new(),
            layout: StructLayoutKind::C,
            drop_fn: None,
            linear: false,
            fields: fields
                .into_iter()
                .map(|(fnm, ty)| KField {
                    name: fnm.to_string(),
                    ty,
                    align: None,
                    inline: false,
                })
                .collect(),
            send: false,
            static_zero: false,
            align: None,
            invariant: None,
            derives: Vec::new(),
            loc: Loc::unknown(),
        };
        (kr, d)
    }

    #[test]
    fn test_layout_predicates_linear_on_diamond_dag_and_cycles() {
        let mut structs: HashMap<KRef, DStruct> = HashMap::new();
        let unions: HashMap<KRef, DUnion> = HashMap::new();

        // 32-level diamond DAG (2^32 paths if un-memoized)
        let (r0, d0) = mk_struct("S0", vec![("x", Type::U64)]);
        structs.insert(r0.clone(), d0);
        let mut prev = r0;
        for i in 1..=32 {
            let name = format!("S{}", i);
            let pty = Type::Struct(prev.clone(), Vec::new());
            let (ri, di) = mk_struct(&name, vec![("a", pty.clone()), ("b", pty)]);
            structs.insert(ri.clone(), di);
            prev = ri;
        }
        let top = Type::Struct(prev, Vec::new());

        // Mutually recursive structs via Box
        let c1_ref = KRef::qualified("test.rkt", "C1");
        let c2_ref = KRef::qualified("test.rkt", "C2");
        let (_, c1) = mk_struct(
            "C1",
            vec![("next", Type::Box(Box::new(Type::Struct(c2_ref.clone(), Vec::new()))))],
        );
        let (_, c2) = mk_struct(
            "C2",
            vec![("next", Type::Box(Box::new(Type::Struct(c1_ref.clone(), Vec::new()))))],
        );
        structs.insert(c1_ref.clone(), c1);
        structs.insert(c2_ref.clone(), c2);
        let cyc = Type::Struct(c1_ref, Vec::new());

        let cache = LayoutCache::default();
        let env = LayoutEnv {
            structs: (&structs).into(),
            unions: (&unions).into(),
            ptr_size: 8,
            cache: Some(&cache),
        };

        assert!(!env.is_resource(&top));
        assert!(!env.needs_drop(&top));
        assert!(env.is_freeze(&top));
        assert!(env.is_sendable(&top));
        assert!(!env.type_contains_second_class(&top, false));
        assert!(!env.type_contains_simd_mask(&top));
        assert!(!env.type_contains_simd(&top));
        // Cached struct_layout on a shallow diamond (S8 has 256 u64 fields = 2048 bytes)
        let s8 = KRef::qualified("test.rkt", "S8");
        let info = env.struct_layout(&s8, &[]).expect("S8 layout");
        assert_eq!(info.size, 256 * 8);
        assert_eq!(info.align, 8);

        assert!(env.is_resource(&cyc));
        assert!(env.needs_drop(&cyc));
        assert!(!env.is_freeze(&cyc));
        assert!(env.is_sendable(&cyc));
        assert!(!env.type_contains_second_class(&cyc, false));
        assert!(!env.type_contains_simd_mask(&cyc));
        assert!(!env.type_contains_simd(&cyc));
    }
}
