//! Compact binary encoding of declarations, for the check cache.
//!
//! The format has no version of its own: every file that uses it is keyed by a hash of the
//! compiler's sources (`COMPILER_ID`), so only the compiler that wrote a file reads it.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::Arc;

use crate::kernel::ast::*;
use crate::kernel::name::Name;
use crate::kernel::parse::ImportedSymbols;
use crate::macros::{DefRef, MacroDef, MacroRule, Pattern, Template, TmplItem};
use crate::sexpr::Loc;

#[derive(Default)]
pub struct Writer {
    pub out: Vec<u8>,
    strings: HashMap<String, u64>,
    for_hash: bool,
    /// Every qualified reference written so far.
    pub refs: Vec<KRef>,
}

impl Writer {
    /// For hashes that must not change when code only moves: leaves out source locations. What
    /// it writes cannot be read back.
    pub fn for_hash() -> Self {
        Self { for_hash: true, ..Self::default() }
    }

    pub fn is_for_hash(&self) -> bool {
        self.for_hash
    }

    pub fn uint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.out.push(v as u8 | 0x80);
            v >>= 7;
        }
        self.out.push(v as u8);
    }

    /// Each distinct string is written out once, where it first occurs.
    pub fn str(&mut self, s: &str) {
        if let Some(&known) = self.strings.get(s) {
            return self.uint(known);
        }
        let new = self.strings.len() as u64;
        self.strings.insert(s.to_string(), new);
        self.uint(new);
        self.uint(s.len() as u64);
        self.out.extend_from_slice(s.as_bytes());
    }
}

/// Reads what a `Writer` wrote. Every read returns None on malformed input.
pub struct Reader<'a> {
    bytes: &'a [u8],
    strings: Vec<(&'a str, Option<Name>, Option<Arc<str>>)>,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, strings: Vec::new() }
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.bytes.split_at_checked(len)?;
        self.bytes = rest;
        Some(taken)
    }

    pub fn uint(&mut self) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.take(1)?[0];
            v |= u64::from(b & 0x7f) << shift;
            if b < 0x80 {
                return Some(v);
            }
        }
        None
    }

    fn string(&mut self) -> Option<&mut (&'a str, Option<Name>, Option<Arc<str>>)> {
        let i = self.uint()? as usize;
        if i == self.strings.len() {
            let len = self.uint()? as usize;
            let s = std::str::from_utf8(self.take(len)?).ok()?;
            self.strings.push((s, None, None));
        }
        self.strings.get_mut(i)
    }

    pub fn str(&mut self) -> Option<&'a str> {
        self.string().map(|s| s.0)
    }
}

pub trait Codec: Sized {
    fn put(&self, w: &mut Writer);
    fn get(r: &mut Reader) -> Option<Self>;
}

macro_rules! codec_uint {
    ($($t:ty),*) => {$(
        impl Codec for $t {
            fn put(&self, w: &mut Writer) {
                w.uint(*self as u64);
            }
            fn get(r: &mut Reader) -> Option<Self> {
                <$t>::try_from(r.uint()?).ok()
            }
        }
    )*};
}
codec_uint!(u8, u32, u64, usize);

impl Codec for bool {
    fn put(&self, w: &mut Writer) {
        w.uint(u64::from(*self));
    }
    fn get(r: &mut Reader) -> Option<Self> {
        match r.uint()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
}

impl Codec for i128 {
    fn put(&self, w: &mut Writer) {
        // Small magnitudes are by far the most common.
        match u64::try_from(*self) {
            Ok(small) => {
                w.out.push(0);
                w.uint(small);
            }
            Err(_) => {
                w.out.push(1);
                w.out.extend_from_slice(&self.to_le_bytes());
            }
        }
    }
    fn get(r: &mut Reader) -> Option<Self> {
        match r.take(1)?[0] {
            0 => r.uint().map(i128::from),
            1 => Some(i128::from_le_bytes(r.take(16)?.try_into().ok()?)),
            _ => None,
        }
    }
}

impl<const N: usize> Codec for [u8; N] {
    fn put(&self, w: &mut Writer) {
        w.out.extend_from_slice(self);
    }
    fn get(r: &mut Reader) -> Option<Self> {
        r.take(N)?.try_into().ok()
    }
}

impl Codec for f64 {
    fn put(&self, w: &mut Writer) {
        w.out.extend_from_slice(&self.to_bits().to_le_bytes());
    }
    fn get(r: &mut Reader) -> Option<Self> {
        Some(f64::from_bits(u64::from_le_bytes(r.take(8)?.try_into().ok()?)))
    }
}

impl Codec for String {
    fn put(&self, w: &mut Writer) {
        w.str(self);
    }
    fn get(r: &mut Reader) -> Option<Self> {
        r.str().map(str::to_string)
    }
}

impl Codec for Name {
    fn put(&self, w: &mut Writer) {
        w.str(self.as_str());
    }
    fn get(r: &mut Reader) -> Option<Self> {
        let (s, name, _) = r.string()?;
        Some(*name.get_or_insert_with(|| Name::new(s)))
    }
}

impl Codec for KRef {
    fn put(&self, w: &mut Writer) {
        w.refs.push(*self);
        self.mod_path.put(w);
        self.name.put(w);
    }
    fn get(r: &mut Reader) -> Option<Self> {
        Some(KRef { mod_path: Codec::get(r)?, name: Codec::get(r)? })
    }
}

impl Codec for Loc {
    fn put(&self, w: &mut Writer) {
        if !w.for_hash {
            w.str(&self.file);
            self.line.put(w);
            self.col.put(w);
        }
    }
    fn get(r: &mut Reader) -> Option<Self> {
        let (s, _, file) = r.string()?;
        let file = Arc::clone(file.get_or_insert_with(|| Arc::from(*s)));
        Some(Loc { file, line: Codec::get(r)?, col: Codec::get(r)? })
    }
}

impl<T: Codec> Codec for Option<T> {
    fn put(&self, w: &mut Writer) {
        self.is_some().put(w);
        if let Some(v) = self {
            v.put(w);
        }
    }
    fn get(r: &mut Reader) -> Option<Self> {
        Some(if bool::get(r)? { Some(T::get(r)?) } else { None })
    }
}

impl<T: Codec> Codec for Box<T> {
    fn put(&self, w: &mut Writer) {
        (**self).put(w);
    }
    fn get(r: &mut Reader) -> Option<Self> {
        T::get(r).map(Box::new)
    }
}

impl<T: Codec> Codec for Vec<T> {
    fn put(&self, w: &mut Writer) {
        self.len().put(w);
        for v in self {
            v.put(w);
        }
    }
    fn get(r: &mut Reader) -> Option<Self> {
        let len = usize::get(r)?;
        // Even a corrupt length cannot reserve more than the input could fill.
        let mut out = Vec::with_capacity(len.min(r.bytes.len()));
        for _ in 0..len {
            out.push(T::get(r)?);
        }
        Some(out)
    }
}

impl<A: Codec, B: Codec> Codec for (A, B) {
    fn put(&self, w: &mut Writer) {
        self.0.put(w);
        self.1.put(w);
    }
    fn get(r: &mut Reader) -> Option<Self> {
        Some((A::get(r)?, B::get(r)?))
    }
}

/// Written in order, so that equal sets have equal encodings.
impl<T: Codec + Ord + Hash> Codec for HashSet<T> {
    fn put(&self, w: &mut Writer) {
        let mut items: Vec<&T> = self.iter().collect();
        items.sort();
        items.len().put(w);
        for v in items {
            v.put(w);
        }
    }
    fn get(r: &mut Reader) -> Option<Self> {
        Some(Vec::get(r)?.into_iter().collect())
    }
}

impl<V: Codec> Codec for HashMap<String, V> {
    fn put(&self, w: &mut Writer) {
        let mut items: Vec<(&String, &V)> = self.iter().collect();
        items.sort_by_key(|(k, _)| *k);
        items.len().put(w);
        for (k, v) in items {
            k.put(w);
            v.put(w);
        }
    }
    fn get(r: &mut Reader) -> Option<Self> {
        Some(Vec::get(r)?.into_iter().collect())
    }
}

/// Fields in the order listed. Leaving one out does not compile.
macro_rules! codec_struct {
    ($($t:ident { $($f:ident),* $(,)? })*) => {$(
        impl Codec for $t {
            fn put(&self, w: &mut Writer) {
                let $t { $($f),* } = self;
                $($f.put(w);)*
            }
            fn get(r: &mut Reader) -> Option<Self> {
                $(let $f = Codec::get(r)?;)*
                Some($t { $($f),* })
            }
        }
    )*};
}

/// `tag Variant`, with names for a tuple variant's fields. Leaving one out does not compile.
macro_rules! codec_enum {
    ($($t:ident { $($n:literal $v:ident $(($($a:ident),*))? $({ $($f:ident),* })?),* $(,)? })*) => {$(
        impl Codec for $t {
            fn put(&self, w: &mut Writer) {
                match self {
                    $($t::$v $(($($a),*))? $({ $($f),* })? => {
                        w.out.push($n);
                        $($($a.put(w);)*)?
                        $($($f.put(w);)*)?
                    })*
                }
            }
            #[deny(unreachable_patterns)]
            fn get(r: &mut Reader) -> Option<Self> {
                Some(match r.take(1)?[0] {
                    $($n => {
                        $($(let $a = Codec::get(r)?;)*)?
                        $($(let $f = Codec::get(r)?;)*)?
                        $t::$v $(($($a),*))? $({ $($f),* })?
                    })*
                    _ => return None,
                })
            }
        }
    )*};
}

pub(crate) use {codec_enum, codec_struct};

codec_struct! {
    FnQual { no_suspend, send, static_cap }
    KParam { name, mode, ty, scoped_to }
    KGhost { name, ty }
    KField { name, ty, align, inline }
    KVariant { tag, fields }
    IxField { root, fields, width, signed }
    FnAttrs { inline, cold, no_suspend, target, cc }
    ImportCAttrs { nounwind, readonly, pure, alloc }
    DStruct { name, forall, layout, drop_fn, linear, invariant, fields, send, static_zero, align, derives, loc }
    DUnion { name, forall, variants, derives, loc }
    DEffect { name, kind, is_taint, params, ret_ty, requires, loc }
    DConst { name, ty, init, loc }
    DGlobal { name, scope, ty, init, loc }
    DDispatchTable {
        name, cc, cc_explicit, entries, params, ret_ty, requires, ensures, effects, target, loc,
    }
    DFn {
        name, forall, send_tyvars, linear_tyvars, regions, ghosts, params, ret_ty, borrow_from, requires, ensures, effects, body, loc, attrs, derived_for,
    }
    DExportC { name, params, ret_ty, body, loc, attrs }
    DImportC { name, c_name, params, ret_ty, effects, loc, attrs }
    DActorOn { msg_name, params, ret_ty, effects, no_suspend, body, loc }
    DActor { name, fields, handlers, loc }
    DTest { name, prop_param, deterministic, max_allocs, max_bytes, body, loc }
    Obligation {
        goal, facts, reason, fn_name, loc, deferred, outcome, canon_key, tier, z3_ms,
    }
    AuditEntry { kind, detail, loc }
    ModuleArtifact {
        mod_path, pkg_name, opaque_types, public_effects, imports, provides, provide_all,
        structs, unions, effects, consts, globals, dispatch_tables, fns, exports_c, imports_c,
        actors, tests, deferred_obls, checked_obls, audits, solver_version,
        may_suspend_fns, may_actor_suspend_fns, may_impure_c_fns,
    }
    KDrop { var_name, ty, loc }
    LetBinding { name, mode, ty_ann, init }
    MatchArm { tag, vars, var_modes, var_types, body, drops, loc }
    RichMatchArm { pat, guard, body, loc }
    SwitchArm { keys, body, loc }
    HandleClause { eff_ref, vars, body, captures, loc }
    Expr { kind, ty, loc }
    TmplItem { tmpl, ellipsis_depth }
    MacroRule { pattern, template }
    MacroDef { name, def_mod, literals, rules, def_refs, def_macros, loc }
    ImportedSymbols {
        structs, unions, variants, effects, consts, globals, dispatch_tables, fns, actors, macros,
    }
}

codec_enum! {
    DeriveKind { 0 Clone, 1 Eq, 2 Hash }
    DerivedTarget { 0 Struct(r), 1 Union(r) }
    DefRef {
        0 Struct(r), 1 Union(r), 2 Variant(r, tag), 3 Effect(r), 4 Const(r),
        5 Global(r), 6 DispatchTable(r), 7 Fn(r), 8 Actor(r), 9 Local(name),
    }
    MatchPat {
        0 Wild,
        1 Ident { raw, bound, variant, const_ref, loc },
        2 Int(v, loc),
        3 Bool(b, loc),
        4 Char(c, loc),
        5 Ctor { name, variant, struct_ref, args, loc },
        6 Box(inner, loc),
        7 Or(alts, loc),
    }
    Pattern {
        0 Wildcard, 1 Literal(s), 2 Var(s), 3 Keyword(k), 4 Int(v), 5 Float(v),
        6 Bool(b), 7 Char(c), 8 Str(s), 9 Bytes(b), 10 List { prefix, ellipsis, suffix },
    }
    Template {
        0 Var(s), 1 Sym(s), 2 Keyword(k), 3 Int(v), 4 Float(v), 5 Bool(b),
        6 Char(c), 7 Str(s), 8 Bytes(b), 9 List(items),
    }
    IxBinOp { 0 Add, 1 Sub, 2 Mul, 3 BitAnd, 4 BitOr, 5 BitXor, 6 Shl, 7 LShr, 8 AShr }
    IxUnOp { 0 BitNot, 1 Neg }
    IxCastOp { 0 Zext, 1 Sext, 2 Trunc }
    IxCmpOp { 0 Eq, 1 Ne, 2 Lt, 3 Le, 4 Gt, 5 Ge }
    NoOvfOp { 0 Add, 1 Sub, 2 Mul }
    Ix {
        0 Lit(v, width), 1 Var(name, width, signed), 2 BinOp(op, l, rhs, width),
        3 UnOp(op, a, width), 4 Cast(op, a, from, to), 5 SizeOf(ty), 6 Field(f),
    }
    Ip {
        0 Bool(b), 1 Cmp(op, l, rhs, signed), 2 And(ps), 3 Or(ps), 4 Not(p),
        5 NoOvf(op, l, rhs, width, signed),
    }
    Mode { 0 Owned, 1 Ref, 2 Mut }
    Type {
        0 Int(width, signed), 1 Bool, 2 F64, 3 Unit, 4 Never, 5 Var(name), 6 Array(e, n),
        7 Simd(e, n), 8 Slice(e, len), 9 Struct(s, args), 10 Union(u, args), 11 Ptr(e), 12 Box(e),
        13 Shared(e), 14 Arena(region), 15 In(region, e), 16 AtomicU64, 17 AtomicPtr(e),
        18 MaybeUninit(e), 19 Actor(a), 20 Fn(params, ret, qual), 21 CFn(params, ret),
        22 Ref(e), 23 Mut(e),
    }
    StructLayoutKind { 0 C, 1 Packed, 2 Opaque, 3 Union }
    EffectKind { 0 Abort, 1 Call, 2 Resumable }
    CallConv { 0 Default, 1 PreserveNone }
    InlineAttr { 0 Always, 1 Never }
    GlobalScope { 0 Static, 1 ThreadLocal }
    LetKind { 0 Parallel, 1 Sequential, 2 Var }
    SwitchKey { 0 Lit(v), 1 Const(c) }
    Callee { 0 TopLevel(f), 1 Local(f) }
    ObligationOutcome { 0 Pending, 1 Proven, 2 Refuted, 3 Unknown, 4 Trapped }
    ProofTier { 0 Pending, 1 Tier1, 2 Cache, 3 Z3, 4 Trapped }
    ViewExpr {
        0 Field(e, name), 1 SliceAt(e, i), 2 SubSlice(e, i, len), 3 SplitAt(e, i), 4 ArraySlice(e),
        5 BoxDeref(e), 6 SharedDeref(e), 7 InDeref(e), 8 MaybeUninitDeref(e), 9 StaticRef(g),
        10 SliceLit(bytes), 11 Alias(e),
    }
    ExprKind {
        0 Var { name, top_ref },
        1 Int(v),
        2 Float(v),
        3 Bool(v),
        4 Unit,
        5 Let { bindings, kind, body, drops },
        6 If { cond, then_br, else_br },
        7 Begin(es),
        8 Return(e),
        9 Call { callee, type_args, ghost_args, args },
        10 TailCall { callee, type_args, args },
        11 Dispatch { table, index, args, tail },
        12 CfnRef { callee },
        13 Prim { op, type_arg, order, args },
        14 Lambda { params, body, captures },
        15 StructMake { struct_ref, type_args, field_exprs, union_field },
        16 StructMakeNamed { struct_ref, type_args, named_fields, zero_rest },
        17 Field { target, field_name },
        18 SetField { target, field_name, val, return_old },
        19 ArrayMake(es),
        20 ArrayRepeat { val, count },
        21 ArrayRef { target, index },
        22 ArraySet { target, index, val },
        23 SliceRef { target, index },
        24 SliceSet { target, index, val },
        25 UnionMake { union_ref, type_args, tag, field_exprs },
        26 Match { target, target_mode, arms },
        27 Switch { target, arms, default },
        28 LetView { is_mut, names, view, body },
        29 LetViewCall { callee, type_args, args, names, var_modes, var_types, body, drops },
        30 ViewJoin { label, view_body, names, var_modes, var_types, cont_body },
        31 ViewYield { label, args, arg_modes },
        32 ForIndex { var, bound, body },
        33 Loop { label, bindings, invariant, decreases, body },
        34 Recur { label, args },
        35 Break { label, expr },
        36 Perform { eff_ref, args },
        37 Handle { body, clauses },
        38 Defer { cleanup, body },
        39 Assert(p),
        40 Unsafe(e),
        41 WithArena { region, body },
        42 WithEpoch(e),
        43 ActorSpawn { actor_ref, inits },
        44 ActorSend { actor, msg, args },
        45 ActorAsk { actor, msg, args },
        46 SizeOf(ty),
        47 StaticRef { global_ref },
        48 TlsGet { global_ref },
        49 TlsSet { global_ref, val },
        50 LetElse { target, target_mode, pat, body, else_br },
        51 Try(e),
        52 TryOr { expr, eff_ref },
        53 RichMatch { target, target_mode, arms },
        55 DestructStruct { struct_ref, type_args, fields, field_types, target, body, drops },
        56 ActorAskOr { actor, msg, args, timeout, fallback },
    }
}
