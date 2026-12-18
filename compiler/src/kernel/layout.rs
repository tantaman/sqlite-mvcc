//! Deterministic memory layout and ownership/sendability classification for `#lang bedrock`.
//! Matches `bedrock/layout.rkt` 100%.

use std::collections::{HashMap, HashSet};

use crate::kernel::ast::{DStruct, DUnion, KRef, StructLayoutKind, Type};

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

pub struct LayoutEnv<'a> {
    pub structs: &'a HashMap<KRef, DStruct>,
    pub unions: &'a HashMap<KRef, DUnion>,
    pub ptr_size: usize,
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
            | Type::Slice(_, _) => Ok((self.ptr_size, self.ptr_size)),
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
        };
        let l8 = LayoutEnv {
            structs: self.structs,
            unions: self.unions,
            ptr_size: 8,
        };
        Ok(l4.type_size(ty)? != l8.type_size(ty)?)
    }

    pub fn struct_layout(&self, r: &KRef, targs: &[Type]) -> Result<StructLayoutInfo, String> {
        let decl = self.resolve_struct(r)?;
        if decl.layout == StructLayoutKind::Opaque {
            return Ok(StructLayoutInfo {
                size: 0,
                align: 1,
                field_offsets: HashMap::new(),
                field_types: HashMap::new(),
            });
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
                let fty = f.ty.subst_types(&tenv);
                let (fsz, fal) = self.type_layout(&fty)?;
                let eff_al = fal.max(f.align.unwrap_or(1));
                max_sz = max_sz.max(fsz);
                max_al = max_al.max(eff_al);
                field_offsets.insert(f.name.clone(), 0);
                field_types.insert(f.name.clone(), fty);
            }
            let total_al = max_al.max(decl.align.unwrap_or(1));
            let total_sz = align_up(max_sz, total_al);
            return Ok(StructLayoutInfo {
                size: total_sz,
                align: total_al,
                field_offsets,
                field_types,
            });
        }
        let packed = decl.layout == StructLayoutKind::Packed;
        let mut off = 0usize;
        let mut max_al = 1usize;
        let mut field_offsets = HashMap::new();
        let mut field_types = HashMap::new();
        for f in &decl.fields {
            let fty = f.ty.subst_types(&tenv);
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
                    for (sfn, sfoff) in sub_info.field_offsets {
                        field_offsets.entry(sfn.clone()).or_insert(foff + sfoff);
                        if let Some(sfty) = sub_info.field_types.get(&sfn) {
                            field_types.entry(sfn).or_insert_with(|| sfty.clone());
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
        Ok(StructLayoutInfo {
            size: total_sz,
            align: total_al,
            field_offsets,
            field_types,
        })
    }

    pub fn union_layout(&self, r: &KRef, targs: &[Type]) -> Result<UnionLayoutInfo, String> {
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
                let fty = f.ty.subst_types(&tenv);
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
                let pty = pf.ty.subst_types(&tenv);
                let is_nonnull_ptr = matches!(pty, Type::Box(_) | Type::Shared(_))
                    || matches!(&pty, Type::In(_, inner) if !matches!(inner.as_ref(), Type::Slice(_, _)));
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
                    return Ok(UnionLayoutInfo {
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
        Ok(UnionLayoutInfo {
            size: total_size,
            align: total_align,
            tag_size,
            tag_ty,
            payload_offset,
            variants,
            niche: None,
        })
    }

    pub fn shared_header_layout(&self, elem: &Type) -> Result<(usize, usize, usize), String> {
        let (esz, eal) = self.type_layout(elem)?;
        let val_off = align_up(8, eal.max(1));
        let total_al = 8usize.max(eal);
        let total_sz = align_up(val_off + esz, total_al);
        Ok((total_sz, total_al, val_off))
    }

    pub fn is_resource(&self, ty: &Type) -> bool {
        let mut seen = HashSet::new();
        self.is_resource_rec(ty, &mut seen)
    }

    fn is_resource_rec(&self, ty: &Type, seen: &mut HashSet<(KRef, Vec<Type>)>) -> bool {
        match ty {
            Type::Box(_)
            | Type::Shared(_)
            | Type::AtomicU64
            | Type::AtomicPtr(_)
            | Type::Var(_) => true,
            Type::Array(e, _) | Type::MaybeUninit(e) => self.is_resource_rec(e, seen),
            Type::Struct(r, targs) => {
                let key = (r.clone(), targs.clone());
                if !seen.insert(key.clone()) {
                    return false;
                }
                let res = match self.resolve_struct(r) {
                    Ok(d) => {
                        if d.drop_fn.is_some() {
                            true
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
                };
                seen.remove(&key);
                res
            }
            Type::Union(r, targs) => {
                let key = (r.clone(), targs.clone());
                if !seen.insert(key.clone()) {
                    return false;
                }
                let res = match self.resolve_union(r) {
                    Ok(d) => {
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
                    Err(_) => false,
                };
                seen.remove(&key);
                res
            }
            _ => false,
        }
    }

    /// True if dropping a value of `ty` requires executing a destructor.
    /// Identical to `is_resource` except `MaybeUninit<T>` never runs `T`'s destructor.
    pub fn needs_drop(&self, ty: &Type) -> bool {
        let mut seen = HashSet::new();
        self.needs_drop_rec(ty, &mut seen)
    }

    fn needs_drop_rec(&self, ty: &Type, seen: &mut HashSet<(KRef, Vec<Type>)>) -> bool {
        match ty {
            Type::MaybeUninit(_) => false,
            Type::Box(_)
            | Type::Shared(_)
            | Type::AtomicU64
            | Type::AtomicPtr(_)
            | Type::Var(_) => true,
            Type::Array(e, _) => self.needs_drop_rec(e, seen),
            Type::Struct(r, targs) => {
                let key = (r.clone(), targs.clone());
                if !seen.insert(key.clone()) {
                    return false;
                }
                let res = match self.resolve_struct(r) {
                    Ok(d) => {
                        if d.drop_fn.is_some() {
                            true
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
                };
                seen.remove(&key);
                res
            }
            Type::Union(r, targs) => {
                let key = (r.clone(), targs.clone());
                if !seen.insert(key.clone()) {
                    return false;
                }
                let res = match self.resolve_union(r) {
                    Ok(d) => {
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
                    Err(_) => false,
                };
                seen.remove(&key);
                res
            }
            _ => false,
        }
    }

    #[allow(dead_code)]
    pub fn is_freeze(&self, ty: &Type) -> bool {
        let mut seen = HashSet::new();
        self.is_freeze_rec(ty, &mut seen)
    }

    fn is_freeze_rec(&self, ty: &Type, seen: &mut HashSet<(KRef, Vec<Type>)>) -> bool {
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
                self.is_freeze_rec(e, seen)
            }
            Type::Struct(r, targs) => {
                let key = (r.clone(), targs.clone());
                if !seen.insert(key.clone()) {
                    return false;
                }
                let res = match self.resolve_struct(r) {
                    Ok(d) => {
                        if d.layout == StructLayoutKind::Opaque {
                            false
                        } else {
                            let tenv: HashMap<String, Type> = d
                                .forall
                                .iter()
                                .cloned()
                                .zip(targs.iter().cloned())
                                .collect();
                            d.fields
                                .iter()
                                .all(|f| self.is_freeze_rec(&f.ty.subst_types(&tenv), seen))
                        }
                    }
                    Err(_) => false,
                };
                seen.remove(&key);
                res
            }
            Type::Union(r, targs) => {
                let key = (r.clone(), targs.clone());
                if !seen.insert(key.clone()) {
                    return false;
                }
                let res = match self.resolve_union(r) {
                    Ok(d) => {
                        let tenv: HashMap<String, Type> = d
                            .forall
                            .iter()
                            .cloned()
                            .zip(targs.iter().cloned())
                            .collect();
                        d.variants.iter().all(|v| {
                            v.fields
                                .iter()
                                .all(|f| self.is_freeze_rec(&f.ty.subst_types(&tenv), seen))
                        })
                    }
                    Err(_) => false,
                };
                seen.remove(&key);
                res
            }
            _ => false,
        }
    }

    pub fn is_sendable(&self, ty: &Type) -> bool {
        let mut seen = HashSet::new();
        self.is_sendable_rec(ty, &mut seen)
    }

    fn is_sendable_rec(&self, ty: &Type, seen: &mut HashSet<(KRef, Vec<Type>)>) -> bool {
        match ty {
            Type::Int(_, _)
            | Type::Bool
            | Type::F64
            | Type::Unit
            | Type::AtomicU64
            | Type::CFn(_, _)
            | Type::Actor(_) => true,
            Type::Simd(e, _) => **e != Type::Bool,
            Type::Box(e) | Type::Shared(e) | Type::Array(e, _) | Type::MaybeUninit(e) => {
                self.is_sendable_rec(e, seen)
            }
            Type::AtomicPtr(e) => match e.as_ref() {
                Type::Shared(inner) => self.is_sendable_rec(inner, seen),
                _ => false,
            },
            Type::Struct(r, targs) => {
                let key = (r.clone(), targs.clone());
                if !seen.insert(key.clone()) {
                    return true;
                }
                let res = match self.resolve_struct(r) {
                    Ok(d) => {
                        if d.layout == StructLayoutKind::Opaque {
                            false
                        } else if d.send {
                            targs.iter().all(|a| self.is_sendable_rec(a, seen))
                        } else {
                            let tenv: HashMap<String, Type> = d
                                .forall
                                .iter()
                                .cloned()
                                .zip(targs.iter().cloned())
                                .collect();
                            d.fields
                                .iter()
                                .all(|f| self.is_sendable_rec(&f.ty.subst_types(&tenv), seen))
                        }
                    }
                    Err(_) => false,
                };
                seen.remove(&key);
                res
            }
            Type::Union(r, targs) => {
                let key = (r.clone(), targs.clone());
                if !seen.insert(key.clone()) {
                    return true;
                }
                let res = match self.resolve_union(r) {
                    Ok(d) => {
                        let tenv: HashMap<String, Type> = d
                            .forall
                            .iter()
                            .cloned()
                            .zip(targs.iter().cloned())
                            .collect();
                        d.variants.iter().all(|v| {
                            v.fields
                                .iter()
                                .all(|f| self.is_sendable_rec(&f.ty.subst_types(&tenv), seen))
                        })
                    }
                    Err(_) => false,
                };
                seen.remove(&key);
                res
            }
            _ => false,
        }
    }

    pub fn type_contains_second_class(&self, ty: &Type, allow_in_slice: bool) -> bool {
        let mut seen = HashSet::new();
        self.type_contains_second_class_rec(ty, allow_in_slice, &mut seen)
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
            Type::Struct(r, targs) => {
                if targs
                    .iter()
                    .any(|a| self.type_contains_second_class_rec(a, false, seen))
                {
                    return true;
                }
                let key = (r.clone(), targs.clone());
                if !seen.insert(key.clone()) {
                    return false;
                }
                let res = match self.resolve_struct(r) {
                    Ok(d) => {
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
                    Err(_) => false,
                };
                seen.remove(&key);
                res
            }
            Type::Union(r, targs) => {
                if targs
                    .iter()
                    .any(|a| self.type_contains_second_class_rec(a, false, seen))
                {
                    return true;
                }
                let key = (r.clone(), targs.clone());
                if !seen.insert(key.clone()) {
                    return false;
                }
                let res = match self.resolve_union(r) {
                    Ok(d) => {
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
                    Err(_) => false,
                };
                seen.remove(&key);
                res
            }
            _ => false,
        }
    }

    pub fn type_contains_simd_mask(&self, ty: &Type) -> bool {
        let mut seen = HashSet::new();
        self.type_contains_simd_mask_rec(ty, &mut seen)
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
            | Type::MaybeUninit(e) => self.type_contains_simd_mask_rec(e, seen),
            Type::Struct(r, targs) => {
                if targs
                    .iter()
                    .any(|a| self.type_contains_simd_mask_rec(a, seen))
                {
                    return true;
                }
                let key = (r.clone(), targs.clone());
                if !seen.insert(key.clone()) {
                    return false;
                }
                let res = match self.resolve_struct(r) {
                    Ok(d) => {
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
                    Err(_) => false,
                };
                seen.remove(&key);
                res
            }
            Type::Union(r, targs) => {
                if targs
                    .iter()
                    .any(|a| self.type_contains_simd_mask_rec(a, seen))
                {
                    return true;
                }
                let key = (r.clone(), targs.clone());
                if !seen.insert(key.clone()) {
                    return false;
                }
                let res = match self.resolve_union(r) {
                    Ok(d) => {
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
                    Err(_) => false,
                };
                seen.remove(&key);
                res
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
            | Type::MaybeUninit(e) => self.type_contains_simd_rec(e, seen),
            Type::Struct(r, targs) => {
                if targs.iter().any(|a| self.type_contains_simd_rec(a, seen)) {
                    return true;
                }
                let key = (r.clone(), targs.clone());
                if !seen.insert(key.clone()) {
                    return false;
                }
                let res = match self.resolve_struct(r) {
                    Ok(d) => {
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
                    Err(_) => false,
                };
                seen.remove(&key);
                res
            }
            Type::Union(r, targs) => {
                if targs.iter().any(|a| self.type_contains_simd_rec(a, seen)) {
                    return true;
                }
                let key = (r.clone(), targs.clone());
                if !seen.insert(key.clone()) {
                    return false;
                }
                let res = match self.resolve_union(r) {
                    Ok(d) => {
                        let tenv: HashMap<String, Type> = d
                            .forall
                            .iter()
                            .cloned()
                            .zip(targs.iter().cloned())
                            .collect();
                        d.variants.iter().any(|v| {
                            v.fields
                                .iter()
                                .any(|f| self.type_contains_simd_rec(&f.ty.subst_types(&tenv), seen))
                        })
                    }
                    Err(_) => false,
                };
                seen.remove(&key);
                res
            }
            _ => false,
        }
    }
}
