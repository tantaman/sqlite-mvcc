//! Complete canonical AST, Types, Index/Predicate language, Declarations,
//! and Module Artifacts for `#lang bedrock`.

use std::collections::{HashMap, HashSet};
use std::fmt;

use crate::kernel::name::Name;
use crate::sexpr::Loc;

// ============================================================================
// Qualified references
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KRef {
    pub mod_path: Option<Name>,
    pub name: Name,
}

impl KRef {
    pub fn local(name: impl Into<Name>) -> Self {
        Self {
            mod_path: None,
            name: name.into(),
        }
    }
    pub fn qualified(mod_path: impl Into<Name>, name: impl Into<Name>) -> Self {
        Self {
            mod_path: Some(mod_path.into()),
            name: name.into(),
        }
    }
    pub fn is_suspend(&self) -> bool {
        self.mod_path.is_none() && (self.name == "Suspend" || self.name == "SuspendWait")
    }
}

// ============================================================================
// Index expressions & QF_BV predicates
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IxBinOp {
    Add,
    Sub,
    Mul,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    LShr,
    AShr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IxUnOp {
    BitNot,
    Neg,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IxCastOp {
    Zext,
    Sext,
    Trunc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IxCmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl IxCmpOp {
    pub fn negate(self) -> Self {
        match self {
            IxCmpOp::Eq => IxCmpOp::Ne,
            IxCmpOp::Ne => IxCmpOp::Eq,
            IxCmpOp::Lt => IxCmpOp::Ge,
            IxCmpOp::Le => IxCmpOp::Gt,
            IxCmpOp::Gt => IxCmpOp::Le,
            IxCmpOp::Ge => IxCmpOp::Lt,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            IxCmpOp::Eq => "=",
            IxCmpOp::Ne => "!=",
            IxCmpOp::Lt => "<",
            IxCmpOp::Le => "<=",
            IxCmpOp::Gt => ">",
            IxCmpOp::Ge => ">=",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NoOvfOp {
    Add,
    Sub,
    Mul,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct IxField {
    pub root: String,
    pub fields: Vec<String>,
    pub width: u32,
    pub signed: bool,
}

/// Namespaced solver key for an `Ix::Var`, disjoint from [`ix_field_key`].
pub fn ix_var_key(name: &str) -> String {
    format!("v:{name}")
}

/// Injective solver key for an `Ix::Field`, disjoint from [`ix_var_key`] and unambiguous
/// when roots or field names contain `_`.
pub fn ix_field_key(f: &IxField) -> String {
    use std::fmt::Write as _;
    let mut out = format!("f:{}:{}", f.root.len(), f.root);
    for seg in &f.fields {
        let _ = write!(out, ":{}:{}", seg.len(), seg);
    }
    out
}

/// Human-readable display name for an `ix_var_key` / `ix_field_key` in solver counterexamples.
pub fn display_ix_key(key: &str) -> String {
    if let Some(rest) = key.strip_prefix("v:") {
        return rest.to_string();
    }
    if let Some(mut rest) = key.strip_prefix("f:") {
        let mut parts = Vec::new();
        while !rest.is_empty() {
            let Some((len_s, after)) = rest.split_once(':') else {
                return key.to_string();
            };
            let Ok(len) = len_s.parse::<usize>() else {
                return key.to_string();
            };
            if after.len() < len || !after.is_char_boundary(len) {
                return key.to_string();
            }
            parts.push(&after[..len]);
            rest = &after[len..];
            if !rest.is_empty() {
                let Some(next) = rest.strip_prefix(':') else {
                    return key.to_string();
                };
                rest = next;
            }
        }
        if !parts.is_empty() {
            return parts.join(".");
        }
    }
    key.to_string()
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Ix {
    Lit(i128, u32),
    Var(String, u32, bool), // name, width, signed
    Field(Box<IxField>),    // boxed to keep `sizeof(Ix)` at 32 bytes
    BinOp(IxBinOp, Box<Ix>, Box<Ix>, u32),
    UnOp(IxUnOp, Box<Ix>, u32),
    Cast(IxCastOp, Box<Ix>, u32, u32), // op, arg, from_w, to_w
    SizeOf(Box<Type>),
}

impl Ix {
    pub fn field(root: String, fields: Vec<String>, width: u32, signed: bool) -> Self {
        Ix::Field(Box::new(IxField {
            root,
            fields,
            width,
            signed,
        }))
    }

    pub fn width(&self) -> u32 {
        match self {
            Ix::Lit(_, w) => *w,
            Ix::Var(_, w, _) => *w,
            Ix::Field(f) => f.width,
            Ix::BinOp(_, _, _, w) => *w,
            Ix::UnOp(_, _, w) => *w,
            Ix::Cast(_, _, _, to_w) => *to_w,
            Ix::SizeOf(_) => 64,
        }
    }

    pub fn has_symbolic_sizeof(&self) -> bool {
        match self {
            Ix::SizeOf(_) => true,
            Ix::BinOp(_, l, r, _) => l.has_symbolic_sizeof() || r.has_symbolic_sizeof(),
            Ix::UnOp(_, a, _) | Ix::Cast(_, a, _, _) => a.has_symbolic_sizeof(),
            _ => false,
        }
    }

    pub fn mentions_any(&self, names: &HashSet<String>) -> bool {
        match self {
            Ix::Var(n, _, _) => names.contains(n),
            Ix::Field(f) => names.contains(&f.root),
            Ix::BinOp(_, l, r, _) => l.mentions_any(names) || r.mentions_any(names),
            Ix::UnOp(_, a, _) | Ix::Cast(_, a, _, _) => a.mentions_any(names),
            _ => false,
        }
    }

    pub fn collect_vars(&self, out: &mut HashSet<String>) {
        match self {
            Ix::Var(n, _, _) => {
                out.insert(n.clone());
            }
            Ix::Field(f) => {
                out.insert(f.root.clone());
            }
            Ix::BinOp(_, l, r, _) => {
                l.collect_vars(out);
                r.collect_vars(out);
            }
            Ix::UnOp(_, a, _) | Ix::Cast(_, a, _, _) => a.collect_vars(out),
            _ => {}
        }
    }

    pub fn subst_ix(&self, env: &HashMap<String, Ix>) -> Ix {
        match self {
            Ix::Var(n, _, _) => env.get(n).cloned().unwrap_or_else(|| self.clone()),
            Ix::Field(f) => {
                if let Some(Ix::Var(nr, _, _)) = env.get(&f.root) {
                    Ix::field(nr.clone(), f.fields.clone(), f.width, f.signed)
                } else {
                    self.clone()
                }
            }
            Ix::BinOp(op, l, r, w) => Ix::BinOp(
                *op,
                Box::new(l.subst_ix(env)),
                Box::new(r.subst_ix(env)),
                *w,
            ),
            Ix::UnOp(op, a, w) => Ix::UnOp(*op, Box::new(a.subst_ix(env)), *w),
            Ix::Cast(op, a, fw, tw) => Ix::Cast(*op, Box::new(a.subst_ix(env)), *fw, *tw),
            _ => self.clone(),
        }
    }

    pub fn subst_types(&self, tenv: &HashMap<String, Type>) -> Ix {
        match self {
            Ix::SizeOf(ty) => Ix::SizeOf(Box::new(ty.subst_types(tenv))),
            Ix::BinOp(op, l, r, w) => Ix::BinOp(
                *op,
                Box::new(l.subst_types(tenv)),
                Box::new(r.subst_types(tenv)),
                *w,
            ),
            Ix::UnOp(op, a, w) => Ix::UnOp(*op, Box::new(a.subst_types(tenv)), *w),
            Ix::Cast(op, a, fw, tw) => Ix::Cast(*op, Box::new(a.subst_types(tenv)), *fw, *tw),
            _ => self.clone(),
        }
    }
}

impl fmt::Display for Ix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Ix::Lit(v, _) => write!(f, "{}", v),
            Ix::Var(n, _, _) => write!(f, "{}", n),
            Ix::Field(fld) => {
                for _ in 0..fld.fields.len() {
                    write!(f, "(field ")?;
                }
                write!(f, "{}", fld.root)?;
                for seg in &fld.fields {
                    write!(f, " {})", seg)?;
                }
                Ok(())
            }
            Ix::BinOp(op, l, r, _) => {
                let s = match op {
                    IxBinOp::Add => "+",
                    IxBinOp::Sub => "-",
                    IxBinOp::Mul => "*",
                    IxBinOp::BitAnd => "bitand",
                    IxBinOp::BitOr => "bitor",
                    IxBinOp::BitXor => "bitxor",
                    IxBinOp::Shl => "shl",
                    IxBinOp::LShr | IxBinOp::AShr => "shr",
                };
                write!(f, "({} {} {})", s, l, r)
            }
            Ix::UnOp(op, a, _) => {
                let s = match op {
                    IxUnOp::BitNot => "bitnot",
                    IxUnOp::Neg => "neg",
                };
                write!(f, "({} {})", s, a)
            }
            Ix::Cast(op, a, _, _) => {
                let s = match op {
                    IxCastOp::Zext => "zext",
                    IxCastOp::Sext => "sext",
                    IxCastOp::Trunc => "trunc",
                };
                write!(f, "({} {})", s, a)
            }
            Ix::SizeOf(ty) => write!(f, "(sizeof {})", ty),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Ip {
    Bool(bool),
    Cmp(IxCmpOp, Ix, Ix, bool), // op, lhs, rhs, signed
    And(Vec<Ip>),
    Or(Vec<Ip>),
    Not(Box<Ip>),
    NoOvf(NoOvfOp, Ix, Ix, u32, bool),
}

impl Ip {
    pub fn has_symbolic_sizeof(&self) -> bool {
        match self {
            Ip::Bool(_) => false,
            Ip::Cmp(_, l, r, _) | Ip::NoOvf(_, l, r, _, _) => {
                l.has_symbolic_sizeof() || r.has_symbolic_sizeof()
            }
            Ip::And(ps) | Ip::Or(ps) => ps.iter().any(|p| p.has_symbolic_sizeof()),
            Ip::Not(p) => p.has_symbolic_sizeof(),
        }
    }

    pub fn mentions_any(&self, names: &HashSet<String>) -> bool {
        match self {
            Ip::Bool(_) => false,
            Ip::Cmp(_, l, r, _) | Ip::NoOvf(_, l, r, _, _) => {
                l.mentions_any(names) || r.mentions_any(names)
            }
            Ip::And(ps) | Ip::Or(ps) => ps.iter().any(|p| p.mentions_any(names)),
            Ip::Not(p) => p.mentions_any(names),
        }
    }

    pub fn collect_vars(&self, out: &mut HashSet<String>) {
        match self {
            Ip::Bool(_) => {}
            Ip::Cmp(_, l, r, _) | Ip::NoOvf(_, l, r, _, _) => {
                l.collect_vars(out);
                r.collect_vars(out);
            }
            Ip::And(ps) | Ip::Or(ps) => {
                for p in ps {
                    p.collect_vars(out);
                }
            }
            Ip::Not(p) => p.collect_vars(out),
        }
    }

    pub fn subst_ix(&self, env: &HashMap<String, Ix>) -> Ip {
        match self {
            Ip::Bool(b) => Ip::Bool(*b),
            Ip::Cmp(op, l, r, s) => Ip::Cmp(*op, l.subst_ix(env), r.subst_ix(env), *s),
            Ip::And(ps) => Ip::And(ps.iter().map(|p| p.subst_ix(env)).collect()),
            Ip::Or(ps) => Ip::Or(ps.iter().map(|p| p.subst_ix(env)).collect()),
            Ip::Not(p) => Ip::Not(Box::new(p.subst_ix(env))),
            Ip::NoOvf(op, l, r, w, s) => {
                Ip::NoOvf(*op, l.subst_ix(env), r.subst_ix(env), *w, *s)
            }
        }
    }

    pub fn subst_types(&self, tenv: &HashMap<String, Type>) -> Ip {
        match self {
            Ip::Bool(b) => Ip::Bool(*b),
            Ip::Cmp(op, l, r, s) => Ip::Cmp(*op, l.subst_types(tenv), r.subst_types(tenv), *s),
            Ip::And(ps) => Ip::And(ps.iter().map(|p| p.subst_types(tenv)).collect()),
            Ip::Or(ps) => Ip::Or(ps.iter().map(|p| p.subst_types(tenv)).collect()),
            Ip::Not(p) => Ip::Not(Box::new(p.subst_types(tenv))),
            Ip::NoOvf(op, l, r, w, s) => {
                Ip::NoOvf(*op, l.subst_types(tenv), r.subst_types(tenv), *w, *s)
            }
        }
    }
}

impl fmt::Display for Ip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Ip::Bool(true) => write!(f, "true"),
            Ip::Bool(false) => write!(f, "false"),
            Ip::Cmp(op, l, r, _) => write!(f, "({} {} {})", op.as_str(), l, r),
            Ip::And(ps) => {
                if ps.is_empty() {
                    write!(f, "true")
                } else {
                    write!(f, "(and")?;
                    for p in ps {
                        write!(f, " {}", p)?;
                    }
                    write!(f, ")")
                }
            }
            Ip::Or(ps) => {
                if ps.is_empty() {
                    write!(f, "false")
                } else {
                    write!(f, "(or")?;
                    for p in ps {
                        write!(f, " {}", p)?;
                    }
                    write!(f, ")")
                }
            }
            Ip::Not(p) => write!(f, "(not {})", p),
            Ip::NoOvf(op, l, r, w, s) => {
                let os = match op {
                    NoOvfOp::Add => "+",
                    NoOvfOp::Sub => "-",
                    NoOvfOp::Mul => "*",
                };
                write!(
                    f,
                    "(no-ovf-{} {} {} {}{})",
                    os,
                    l,
                    r,
                    if *s { "i" } else { "u" },
                    w
                )
            }
        }
    }
}

// ============================================================================
// Types & Modes
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    Owned,
    Ref,
    Mut,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FnQual {
    pub no_suspend: bool,
    pub send: bool,
    pub static_cap: bool,
}

impl FnQual {
    pub const NONE: Self = Self {
        no_suspend: false,
        send: false,
        static_cap: false,
    };
    #[allow(dead_code)]
    pub const NO_SUSPEND: Self = Self {
        no_suspend: true,
        send: false,
        static_cap: false,
    };
    #[allow(dead_code)]
    pub const SEND: Self = Self {
        no_suspend: false,
        send: true,
        static_cap: false,
    };
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Type {
    Int(u32, bool), // width (8/16/32/64), signed
    Bool,
    F64,
    Unit,
    Never,
    Var(String),
    Array(Box<Type>, usize),
    Simd(Box<Type>, usize),
    Slice(Box<Type>, Box<Ix>),
    Struct(KRef, Vec<Type>),
    Union(KRef, Vec<Type>),
    Ptr(Box<Type>),
    Box(Box<Type>),
    Shared(Box<Type>),
    Arena(String),
    In(String, Box<Type>),
    AtomicU64,
    AtomicPtr(Box<Type>),
    MaybeUninit(Box<Type>),
    Actor(KRef),
    Fn(Vec<KParam>, Box<Type>, FnQual), // params, ret, qualifiers (no_suspend, send)
    CFn(Vec<Type>, Box<Type>),          // nullable C-ABI function pointer: (CFn (T1 ...) -> R)
    Ref(Box<Type>),                     // first-class returned/union-embedded shared borrow (Ref T)
    Mut(Box<Type>),                     // first-class returned/union-embedded exclusive borrow (Mut T)
}

impl Type {
    pub const U8: Type = Type::Int(8, false);
    pub const U16: Type = Type::Int(16, false);
    pub const U32: Type = Type::Int(32, false);
    pub const U64: Type = Type::Int(64, false);
    pub const I8: Type = Type::Int(8, true);
    pub const I16: Type = Type::Int(16, true);
    pub const I32: Type = Type::Int(32, true);
    pub const I64: Type = Type::Int(64, true);

    pub fn from_prim_name(s: &str) -> Option<Type> {
        match s {
            "u8" => Some(Type::U8),
            "u16" => Some(Type::U16),
            "u32" => Some(Type::U32),
            "u64" => Some(Type::U64),
            "i8" => Some(Type::I8),
            "i16" => Some(Type::I16),
            "i32" => Some(Type::I32),
            "i64" => Some(Type::I64),
            "bool" => Some(Type::Bool),
            "f64" => Some(Type::F64),
            "Unit" => Some(Type::Unit),
            "Never" => Some(Type::Never),
            _ => None,
        }
    }

    pub fn is_int(&self) -> bool {
        matches!(self, Type::Int(_, _))
    }

    pub fn is_aggregate(&self) -> bool {
        matches!(
            self,
            Type::Struct(_, _)
                | Type::Union(_, _)
                | Type::Array(_, _)
                | Type::MaybeUninit(_)
                | Type::AtomicU64
                | Type::AtomicPtr(_)
        )
    }

    #[allow(dead_code)]
    pub fn is_scalar(&self) -> bool {
        !self.is_aggregate() && !matches!(self, Type::Fn(_, _, _) | Type::Var(_))
    }

    #[allow(dead_code)]
    pub fn is_simd_mask(&self) -> bool {
        matches!(self, Type::Simd(e, _) if **e == Type::Bool)
    }

    pub fn is_valid_simd(&self) -> bool {
        let Type::Simd(elem, lanes) = self else {
            return false;
        };
        if !matches!(lanes, 2 | 4 | 8 | 16 | 32) {
            return false;
        }
        if **elem == Type::Bool {
            return true;
        }
        let eb = match elem.as_ref() {
            Type::Int(w, _) => (*w / 8) as usize,
            Type::F64 => 8,
            _ => return false,
        };
        matches!(eb * lanes, 16 | 32)
    }

    pub fn subst_types(&self, tenv: &HashMap<String, Type>) -> Type {
        if tenv.is_empty() {
            return self.clone();
        }
        match self {
            Type::Var(n) => tenv.get(n).cloned().unwrap_or_else(|| self.clone()),
            Type::Array(e, n) => Type::Array(Box::new(e.subst_types(tenv)), *n),
            Type::Simd(e, l) => Type::Simd(Box::new(e.subst_types(tenv)), *l),
            Type::Slice(e, len) => {
                Type::Slice(Box::new(e.subst_types(tenv)), Box::new(len.subst_types(tenv)))
            }
            Type::Struct(r, args) => {
                Type::Struct(r.clone(), args.iter().map(|a| a.subst_types(tenv)).collect())
            }
            Type::Union(r, args) => {
                Type::Union(r.clone(), args.iter().map(|a| a.subst_types(tenv)).collect())
            }
            Type::Ptr(e) => Type::Ptr(Box::new(e.subst_types(tenv))),
            Type::Box(e) => Type::Box(Box::new(e.subst_types(tenv))),
            Type::Shared(e) => Type::Shared(Box::new(e.subst_types(tenv))),
            Type::In(reg, e) => Type::In(reg.clone(), Box::new(e.subst_types(tenv))),
            Type::AtomicPtr(e) => Type::AtomicPtr(Box::new(e.subst_types(tenv))),
            Type::MaybeUninit(e) => Type::MaybeUninit(Box::new(e.subst_types(tenv))),
            Type::Ref(e) => Type::Ref(Box::new(e.subst_types(tenv))),
            Type::Mut(e) => Type::Mut(Box::new(e.subst_types(tenv))),
            Type::Fn(ps, ret, no_susp) => Type::Fn(
                ps.iter()
                    .map(|p| KParam {
                        name: p.name.clone(),
                        mode: p.mode,
                        ty: p.ty.subst_types(tenv),
                        scoped_to: p.scoped_to.clone(),
                    })
                    .collect(),
                Box::new(ret.subst_types(tenv)),
                *no_susp,
            ),
            Type::CFn(ps, ret) => Type::CFn(
                ps.iter().map(|p| p.subst_types(tenv)).collect(),
                Box::new(ret.subst_types(tenv)),
            ),
            _ => self.clone(),
        }
    }

    fn collect_ix_names(&self, out: &mut HashSet<String>) {
        match self {
            Type::Slice(e, len) => {
                len.collect_vars(out);
                e.collect_ix_names(out);
            }
            Type::Array(e, _)
            | Type::Ptr(e)
            | Type::Box(e)
            | Type::Shared(e)
            | Type::In(_, e)
            | Type::AtomicPtr(e)
            | Type::MaybeUninit(e)
            | Type::Ref(e)
            | Type::Mut(e) => e.collect_ix_names(out),
            Type::Struct(_, args) | Type::Union(_, args) => {
                for a in args {
                    a.collect_ix_names(out);
                }
            }
            Type::Fn(ps, ret, _) => {
                for p in ps {
                    out.insert(p.name.clone());
                    p.ty.collect_ix_names(out);
                }
                ret.collect_ix_names(out);
            }
            Type::CFn(ps, ret) => {
                for p in ps {
                    p.collect_ix_names(out);
                }
                ret.collect_ix_names(out);
            }
            _ => {}
        }
    }

    pub fn subst_ix(&self, env: &HashMap<String, Ix>) -> Type {
        if env.is_empty() {
            return self.clone();
        }
        match self {
            Type::Slice(e, len) => {
                Type::Slice(Box::new(e.subst_ix(env)), Box::new(len.subst_ix(env)))
            }
            Type::Array(e, n) => Type::Array(Box::new(e.subst_ix(env)), *n),
            Type::Struct(r, args) => {
                Type::Struct(r.clone(), args.iter().map(|a| a.subst_ix(env)).collect())
            }
            Type::Union(r, args) => {
                Type::Union(r.clone(), args.iter().map(|a| a.subst_ix(env)).collect())
            }
            Type::Ptr(e) => Type::Ptr(Box::new(e.subst_ix(env))),
            Type::Box(e) => Type::Box(Box::new(e.subst_ix(env))),
            Type::Shared(e) => Type::Shared(Box::new(e.subst_ix(env))),
            Type::In(r, e) => Type::In(r.clone(), Box::new(e.subst_ix(env))),
            Type::AtomicPtr(e) => Type::AtomicPtr(Box::new(e.subst_ix(env))),
            Type::MaybeUninit(e) => Type::MaybeUninit(Box::new(e.subst_ix(env))),
            Type::Ref(e) => Type::Ref(Box::new(e.subst_ix(env))),
            Type::Mut(e) => Type::Mut(Box::new(e.subst_ix(env))),
            Type::Fn(ps, ret, no_susp) => {
                // Bound parameters shadow the caller's substitutions. Also
                // freshen a binder if it would capture a substituted length.
                let mut scoped = env.clone();
                for p in ps {
                    scoped.remove(&p.name);
                }
                if scoped.is_empty() {
                    return self.clone();
                }
                let mut incoming = HashSet::new();
                for ix in scoped.values() {
                    ix.collect_vars(&mut incoming);
                }
                let mut params = ps.clone();
                if params.iter().any(|p| incoming.contains(&p.name)) {
                    let mut used = incoming.clone();
                    self.collect_ix_names(&mut used);
                    for p in &mut params {
                        if let Type::Int(w, s) = p.ty {
                            if incoming.contains(&p.name) {
                                let mut fresh = p.name.clone();
                                while !used.insert(fresh.clone()) {
                                    fresh.push('$');
                                }
                                scoped.insert(p.name.clone(), Ix::Var(fresh.clone(), w, s));
                                p.name = fresh;
                            }
                        }
                    }
                }
                for p in &mut params {
                    p.ty = p.ty.subst_ix(&scoped);
                }
                Type::Fn(params, Box::new(ret.subst_ix(&scoped)), *no_susp)
            }
            Type::CFn(ps, ret) => Type::CFn(
                ps.iter().map(|p| p.subst_ix(env)).collect(),
                Box::new(ret.subst_ix(env)),
            ),
            _ => self.clone(),
        }
    }

    pub fn subst_regions(&self, renv: &HashMap<String, String>) -> Type {
        if renv.is_empty() {
            return self.clone();
        }
        match self {
            Type::Arena(r) => Type::Arena(renv.get(r).cloned().unwrap_or_else(|| r.clone())),
            Type::In(r, e) => Type::In(
                renv.get(r).cloned().unwrap_or_else(|| r.clone()),
                Box::new(e.subst_regions(renv)),
            ),
            Type::Array(e, n) => Type::Array(Box::new(e.subst_regions(renv)), *n),
            Type::Slice(e, len) => Type::Slice(Box::new(e.subst_regions(renv)), len.clone()),
            Type::Struct(r, args) => Type::Struct(
                r.clone(),
                args.iter().map(|a| a.subst_regions(renv)).collect(),
            ),
            Type::Union(r, args) => Type::Union(
                r.clone(),
                args.iter().map(|a| a.subst_regions(renv)).collect(),
            ),
            Type::Ptr(e) => Type::Ptr(Box::new(e.subst_regions(renv))),
            Type::Box(e) => Type::Box(Box::new(e.subst_regions(renv))),
            Type::Shared(e) => Type::Shared(Box::new(e.subst_regions(renv))),
            Type::AtomicPtr(e) => Type::AtomicPtr(Box::new(e.subst_regions(renv))),
            Type::MaybeUninit(e) => Type::MaybeUninit(Box::new(e.subst_regions(renv))),
            Type::Ref(e) => Type::Ref(Box::new(e.subst_regions(renv))),
            Type::Mut(e) => Type::Mut(Box::new(e.subst_regions(renv))),
            Type::Fn(ps, ret, no_susp) => Type::Fn(
                ps.iter()
                    .map(|p| KParam {
                        name: p.name.clone(),
                        mode: p.mode,
                        ty: p.ty.subst_regions(renv),
                        scoped_to: p.scoped_to.clone(),
                    })
                    .collect(),
                Box::new(ret.subst_regions(renv)),
                *no_susp,
            ),
            Type::CFn(ps, ret) => Type::CFn(
                ps.iter().map(|p| p.subst_regions(renv)).collect(),
                Box::new(ret.subst_regions(renv)),
            ),
            _ => self.clone(),
        }
    }

    pub fn mentions_region(&self, reg: &str) -> bool {
        match self {
            Type::Arena(r) => r == reg,
            Type::In(r, e) => r == reg || e.mentions_region(reg),
            Type::Array(e, _)
            | Type::Slice(e, _)
            | Type::Ptr(e)
            | Type::Box(e)
            | Type::Shared(e)
            | Type::AtomicPtr(e)
            | Type::MaybeUninit(e)
            | Type::Ref(e)
            | Type::Mut(e) => e.mentions_region(reg),
            Type::Struct(_, args) | Type::Union(_, args) => {
                args.iter().any(|a| a.mentions_region(reg))
            }
            Type::Fn(ps, ret, _) => {
                ps.iter().any(|p| p.ty.mentions_region(reg)) || ret.mentions_region(reg)
            }
            Type::CFn(ps, ret) => ps.iter().any(|p| p.mentions_region(reg)) || ret.mentions_region(reg),
            _ => false,
        }
    }
}

impl fmt::Display for Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Type::Int(w, s) => write!(f, "{}{}", if *s { "i" } else { "u" }, w),
            Type::Bool => write!(f, "bool"),
            Type::F64 => write!(f, "f64"),
            Type::Unit => write!(f, "Unit"),
            Type::Never => write!(f, "Never"),
            Type::Var(n) => write!(f, "{}", n),
            Type::Array(e, n) => write!(f, "(Array {} {})", e, n),
            Type::Simd(e, l) => write!(f, "(Simd {} {})", e, l),
            Type::Slice(e, len) => write!(f, "(Slice {} {})", e, len),
            Type::Struct(r, args) | Type::Union(r, args) => {
                if args.is_empty() {
                    write!(f, "{}", r.name)
                } else {
                    write!(f, "({}", r.name)?;
                    for a in args {
                        write!(f, " {}", a)?;
                    }
                    write!(f, ")")
                }
            }
            Type::Ptr(e) => write!(f, "(Ptr {})", e),
            Type::Box(e) => write!(f, "(Box {})", e),
            Type::Shared(e) => write!(f, "(Shared {})", e),
            Type::Arena(r) => write!(f, "(Arena {})", r),
            Type::In(r, e) => write!(f, "(In {} {})", r, e),
            Type::AtomicU64 => write!(f, "AtomicU64"),
            Type::AtomicPtr(e) => write!(f, "(AtomicPtr {})", e),
            Type::MaybeUninit(e) => write!(f, "(MaybeUninit {})", e),
            Type::Actor(r) => write!(f, "(Actor {})", r.name),
            Type::Fn(ps, ret, qual) => {
                write!(f, "(Fn")?;
                if qual.no_suspend {
                    write!(f, " #:no-suspend")?;
                }
                if qual.send {
                    write!(f, " #:send")?;
                }
                if qual.static_cap {
                    write!(f, " #:static")?;
                }
                write!(f, " (")?;
                for (i, p) in ps.iter().enumerate() {
                    if i > 0 {
                        write!(f, " ")?;
                    }
                    write!(f, "[{} : {:?} {}]", p.name, p.mode, p.ty)?;
                }
                write!(f, ") -> {})", ret)
            }
            Type::CFn(ps, ret) => {
                write!(f, "(CFn (")?;
                for (i, p) in ps.iter().enumerate() {
                    if i > 0 {
                        write!(f, " ")?;
                    }
                    write!(f, "{}", p)?;
                }
                write!(f, ") -> {})", ret)
            }
            Type::Ref(e) => write!(f, "(Ref {})", e),
            Type::Mut(e) => write!(f, "(Mut {})", e),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KParam {
    pub name: String,
    pub mode: Mode,
    pub ty: Type,
    pub scoped_to: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KGhost {
    pub name: String,
    pub ty: Type,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KField {
    pub name: String,
    pub ty: Type,
    pub align: Option<usize>,
    pub inline: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KVariant {
    pub tag: String,
    pub fields: Vec<KField>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StructLayoutKind {
    C,
    Packed,
    Opaque,
    Union,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectKind {
    Abort,
    Call,
    Resumable,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CallConv {
    #[default]
    Default,
    PreserveNone,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FnAttrs {
    pub inline: Option<InlineAttr>,
    pub cold: bool,
    pub target: Vec<String>,
    pub cc: CallConv,
    pub no_suspend: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InlineAttr {
    Always,
    Never,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeriveKind {
    Clone,
    Eq,
    Hash,
}

impl DeriveKind {
    pub fn suffix(self) -> &'static str {
        match self {
            DeriveKind::Clone => "clone",
            DeriveKind::Eq => "eq?",
            DeriveKind::Hash => "hash",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DerivedTarget {
    Struct(KRef),
    Union(KRef),
}

/// Convert a PascalCase or snake_case type name (e.g. `SqlCell`, `SymId`, `ASTNode`)
/// into Bedrock's idiomatic kebab-case function prefix (`sql-cell`, `sym-id`, `ast-node`).
pub fn type_name_to_kebab(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    let mut out = String::with_capacity(name.len() + 4);
    for (i, &c) in chars.iter().enumerate() {
        if c == '_' {
            out.push('-');
        } else if c.is_ascii_uppercase() {
            if i > 0 {
                let prev = chars[i - 1];
                let next = chars.get(i + 1).copied();
                let split = prev != '-'
                    && prev != '_'
                    && (prev.is_ascii_lowercase()
                        || prev.is_ascii_digit()
                        || (prev.is_ascii_uppercase()
                            && next.is_some_and(|n| n.is_ascii_lowercase())));
                if split {
                    out.push('-');
                }
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

pub fn derived_fn_name(type_name: &str, kind: DeriveKind) -> String {
    format!("{}-{}", type_name_to_kebab(type_name), kind.suffix())
}

// ============================================================================
// Declarations
// ============================================================================

#[derive(Clone, Debug)]
pub struct DStruct {
    pub name: String,
    pub forall: Vec<String>,
    pub layout: StructLayoutKind,
    pub drop_fn: Option<KRef>,
    pub linear: bool,
    pub fields: Vec<KField>,
    pub invariant: Option<Ip>,
    pub send: bool,
    pub static_zero: bool,
    pub align: Option<usize>,
    pub derives: Vec<DeriveKind>,
    pub loc: Loc,
}

impl DStruct {
    /// Field names referenced by this struct's `#:invariant` predicate.
    pub fn invariant_fields(&self) -> HashSet<String> {
        let mut out = HashSet::new();
        if let Some(ref inv) = self.invariant {
            inv.collect_vars(&mut out);
        }
        out
    }

    /// True if `field_name` is constrained by this struct's `#:invariant`.
    pub fn field_in_invariant(&self, field_name: &str) -> bool {
        if let Some(ref inv) = self.invariant {
            let mut set = HashSet::new();
            set.insert(field_name.to_string());
            inv.mentions_any(&set)
        } else {
            false
        }
    }
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct DUnion {
    pub name: String,
    pub forall: Vec<String>,
    pub variants: Vec<KVariant>,
    pub derives: Vec<DeriveKind>,
    pub loc: Loc,
}

#[derive(Clone, Debug)]
pub struct DEffect {
    pub name: String,
    pub kind: EffectKind,
    pub is_taint: bool,
    pub params: Vec<KParam>,
    pub ret_ty: Type,
    pub requires: Vec<Ip>,
    pub loc: Loc,
}

#[derive(Clone, Debug)]
pub struct DConst {
    pub name: String,
    pub ty: Type,
    pub init: Expr,
    pub loc: Loc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GlobalScope {
    Static,
    ThreadLocal,
}

#[derive(Clone, Debug)]
pub struct DGlobal {
    pub name: String,
    pub scope: GlobalScope,
    pub ty: Type,
    pub init: Option<Expr>,
    pub loc: Loc,
}

#[derive(Clone, Debug)]
pub struct DDispatchTable {
    pub name: String,
    pub cc: CallConv,
    pub cc_explicit: bool,
    pub entries: Vec<KRef>,
    /// Populated & verified during elaboration against all entries.
    pub params: Vec<KParam>,
    pub ret_ty: Type,
    pub requires: Vec<Ip>,
    pub ensures: Vec<Ip>,
    pub effects: Vec<KRef>,
    pub target: Vec<String>,
    pub loc: Loc,
}

#[derive(Clone, Debug)]
pub struct DFn {
    pub name: String,
    pub forall: Vec<String>,
    pub send_tyvars: Vec<String>,
    pub linear_tyvars: Vec<String>,
    pub regions: Vec<String>,
    pub ghosts: Vec<KGhost>,
    pub params: Vec<KParam>,
    pub ret_ty: Type,
    pub borrow_from: Option<Vec<String>>,
    pub requires: Vec<Ip>,
    pub ensures: Vec<Ip>,
    pub effects: Vec<KRef>,
    pub body: Expr,
    pub loc: Loc,
    pub attrs: FnAttrs,
    pub derived_for: Option<(DeriveKind, DerivedTarget)>,
}

impl DFn {
    /// If this `DFn` was declared via `define-view`, returns `(in_params, yield_out_params, no_suspend)`.
    pub fn view_sig(&self) -> Option<(&[KParam], &[KParam], bool)> {
        let last = self.params.last()?;
        if last.name != "yield" || last.mode != Mode::Owned {
            return None;
        }
        let Type::Fn(ref yps, ref rty, qual) = last.ty else {
            return None;
        };
        if let Type::Var(ref rv) = **rty {
            if rv.starts_with("__view_R") && self.ret_ty == **rty {
                return Some((&self.params[..self.params.len() - 1], yps.as_slice(), qual.no_suspend));
            }
        }
        None
    }
}

#[derive(Clone, Debug)]
pub struct DExportC {
    pub name: String,
    pub params: Vec<KParam>,
    pub ret_ty: Type,
    pub body: Expr,
    pub loc: Loc,
    pub attrs: FnAttrs,
}

#[derive(Clone, Debug, Default)]
pub struct ImportCAttrs {
    pub nounwind: bool,
    pub readonly: bool,
    pub pure: bool,
    pub alloc: bool,
}

#[derive(Clone, Debug)]
pub struct DImportC {
    pub name: String,
    pub c_name: String,
    pub params: Vec<KParam>,
    pub ret_ty: Type,
    pub effects: Vec<KRef>,
    pub loc: Loc,
    pub attrs: ImportCAttrs,
}

#[derive(Clone, Debug)]
pub struct DTest {
    pub name: String,
    pub prop_param: Option<KParam>,
    pub deterministic: bool,
    pub max_allocs: Option<u64>,
    pub max_bytes: Option<u64>,
    pub body: Expr,
    pub loc: Loc,
}

impl DTest {
    /// What its obligations and its specialized body are filed under. A test may have the same
    /// name as a function, which must not get the other's obligations.
    pub fn unit_name(&self) -> String {
        format!("define-test {}", self.name)
    }
}

#[derive(Clone, Debug)]
pub struct DActorOn {
    pub msg_name: String,
    pub params: Vec<KParam>,
    pub ret_ty: Type,
    pub effects: Vec<KRef>,
    pub no_suspend: bool,
    pub body: Expr,
    pub loc: Loc,
}

#[derive(Clone, Debug)]
pub struct DActor {
    pub name: String,
    pub fields: Vec<KField>,
    pub handlers: Vec<DActorOn>,
    pub loc: Loc,
}

// ============================================================================
// Expressions
// ============================================================================

#[derive(Clone, Debug)]
pub struct KDrop {
    pub var_name: String,
    pub ty: Type,
    pub loc: Loc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LetKind {
    Parallel,
    Sequential,
    Var,
}

#[derive(Clone, Debug)]
pub struct LetBinding {
    pub name: String,
    pub mode: Mode,
    pub ty_ann: Option<Type>,
    pub init: Expr,
}

#[derive(Clone, Debug)]
pub struct MatchArm {
    pub tag: Option<String>, // None for wildcard `_`
    pub vars: Vec<String>,
    pub var_modes: Vec<Mode>,
    pub var_types: Vec<Type>,
    pub body: Expr,
    pub drops: Vec<KDrop>,
    pub loc: Loc,
}

/// Parse-only rich pattern supporting nested union/struct/box patterns,
/// literals (`Int`/`Bool`/`Char`), scalar `define-const` values, and `(or ...)`.
/// Desugared by `elaborate.rs` into canonical `Match`/`If`/`Let`/`LetView`/`DestructStruct`.
#[derive(Clone, Debug)]
pub enum MatchPat {
    Wild,
    Ident {
        raw: String,
        bound: String,
        variant: Option<(KRef, String)>,
        const_ref: Option<KRef>,
        loc: Loc,
    },
    Int(i128, Loc),
    Bool(bool, Loc),
    Char(u32, Loc),
    Ctor {
        name: String,
        variant: Option<(KRef, String)>,
        struct_ref: Option<KRef>,
        args: Vec<MatchPat>,
        loc: Loc,
    },
    Box(Box<MatchPat>, Loc),
    Or(Vec<MatchPat>, Loc),
}

impl MatchPat {
    pub fn collect_bound_vars(&self, out: &mut Vec<String>) {
        match self {
            MatchPat::Wild | MatchPat::Int(_, _) | MatchPat::Bool(_, _) | MatchPat::Char(_, _) => {}
            MatchPat::Ident {
                bound,
                variant,
                const_ref,
                ..
            } => {
                if variant.is_none() && const_ref.is_none() && !out.iter().any(|v| v == bound) {
                    out.push(bound.clone());
                }
            }
            MatchPat::Ctor { args, .. } => {
                for a in args {
                    a.collect_bound_vars(out);
                }
            }
            MatchPat::Box(inner, _) => inner.collect_bound_vars(out),
            MatchPat::Or(alts, _) => {
                if let Some(first) = alts.first() {
                    first.collect_bound_vars(out);
                }
            }
        }
    }

    pub fn collect_krefs(&self, out: &mut Vec<KRef>) {
        match self {
            MatchPat::Wild | MatchPat::Int(_, _) | MatchPat::Bool(_, _) | MatchPat::Char(_, _) => {}
            MatchPat::Ident {
                variant,
                const_ref,
                ..
            } => {
                if let Some((u, _)) = variant {
                    out.push(*u);
                }
                if let Some(c) = const_ref {
                    out.push(*c);
                }
            }
            MatchPat::Ctor {
                variant,
                struct_ref,
                args,
                ..
            } => {
                if let Some((u, _)) = variant {
                    out.push(*u);
                }
                if let Some(s) = struct_ref {
                    out.push(*s);
                }
                for a in args {
                    a.collect_krefs(out);
                }
            }
            MatchPat::Box(inner, _) => inner.collect_krefs(out),
            MatchPat::Or(alts, _) => {
                for a in alts {
                    a.collect_krefs(out);
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct RichMatchArm {
    pub pat: MatchPat,
    pub guard: Option<Expr>,
    pub body: Expr,
    pub loc: Loc,
}

#[derive(Clone, Debug)]
pub enum SwitchKey {
    Lit(i128),
    Const(KRef),
}

#[derive(Clone, Debug)]
pub struct SwitchArm {
    pub keys: Vec<SwitchKey>,
    pub body: Expr,
    pub loc: Loc,
}

#[derive(Clone, Debug)]
pub enum ViewExpr {
    Field(Box<Expr>, String),
    SliceAt(Box<Expr>, Box<Expr>),
    SubSlice(Box<Expr>, Box<Expr>, Box<Expr>),
    SplitAt(Box<Expr>, Box<Expr>),
    ArraySlice(Box<Expr>),
    BoxDeref(Box<Expr>),
    SharedDeref(Box<Expr>),
    InDeref(Box<Expr>),
    MaybeUninitDeref(Box<Expr>),
    StaticRef(KRef),
    /// Read-only `.rodata` byte-slice literal (`(slice-lit "...")` / `(slice-lit #"...")`).
    SliceLit(Vec<u8>),
    /// Internal specialized-only borrowed alias created when inlining `define-view`s.
    Alias(Box<Expr>),
}

#[derive(Clone, Debug)]
pub struct HandleClause {
    pub eff_ref: KRef,
    pub vars: Vec<String>,
    pub body: Expr,
    pub captures: Vec<KParam>,
    pub loc: Loc,
}

#[derive(Clone, Debug)]
pub enum Callee {
    TopLevel(KRef),
    Local(String),
}

#[derive(Clone, Debug)]
pub struct Expr {
    pub kind: ExprKind,
    pub ty: Option<Type>,
    pub loc: Loc,
}

impl Expr {
    pub fn new(kind: ExprKind, ty: Option<Type>, loc: Loc) -> Self {
        Self { kind, ty, loc }
    }
    pub fn ty_ref(&self) -> &Type {
        self.ty.as_ref().expect("elaborated expression must have type")
    }

    /// Calls `f` on each direct subexpression, in evaluation order. A callee, a handler or a
    /// lambda counts as evaluated where it is written.
    pub fn for_each_child<'a>(&'a self, f: &mut impl FnMut(&'a Expr)) {
        match &self.kind {
            ExprKind::Var { .. }
            | ExprKind::Int(_)
            | ExprKind::Float(_)
            | ExprKind::Bool(_)
            | ExprKind::Unit
            | ExprKind::CfnRef { .. }
            | ExprKind::Assert(_)
            | ExprKind::SizeOf(_)
            | ExprKind::StaticRef { .. }
            | ExprKind::TlsGet { .. } => {}
            ExprKind::Begin(es)
            | ExprKind::Call { args: es, .. }
            | ExprKind::TailCall { args: es, .. }
            | ExprKind::Prim { args: es, .. }
            | ExprKind::StructMake { field_exprs: es, .. }
            | ExprKind::ArrayMake(es)
            | ExprKind::UnionMake { field_exprs: es, .. }
            | ExprKind::ViewYield { args: es, .. }
            | ExprKind::Recur { args: es, .. }
            | ExprKind::Perform { args: es, .. }
            | ExprKind::ActorSpawn { inits: es, .. } => es.iter().for_each(f),
            ExprKind::StructMakeNamed { named_fields, .. } => {
                named_fields.iter().for_each(|(_, e)| f(e))
            }
            ExprKind::RichMatch { target, arms, .. } => {
                f(target);
                for arm in arms {
                    arm.guard.iter().for_each(&mut *f);
                    f(&arm.body);
                }
            }
            ExprKind::Return(a)
            | ExprKind::Lambda { body: a, .. }
            | ExprKind::Field { target: a, .. }
            | ExprKind::ArrayRepeat { val: a, .. }
            | ExprKind::Break { expr: a, .. }
            | ExprKind::Unsafe(a)
            | ExprKind::Try(a)
            | ExprKind::TryOr { expr: a, .. }
            | ExprKind::WithArena { body: a, .. }
            | ExprKind::WithEpoch(a)
            | ExprKind::TlsSet { val: a, .. } => f(a),
            ExprKind::SetField { target: a, val: b, .. }
            | ExprKind::ArrayRef { target: a, index: b }
            | ExprKind::SliceRef { target: a, index: b }
            | ExprKind::ViewJoin { view_body: a, cont_body: b, .. }
            | ExprKind::ForIndex { bound: a, body: b, .. }
            | ExprKind::DestructStruct { target: a, body: b, .. }
            | ExprKind::Defer { cleanup: a, body: b } => {
                f(a);
                f(b);
            }
            ExprKind::If { cond: a, then_br: b, else_br: c }
            | ExprKind::LetElse { target: a, body: b, else_br: c, .. }
            | ExprKind::ArraySet { target: a, index: b, val: c }
            | ExprKind::SliceSet { target: a, index: b, val: c } => {
                f(a);
                f(b);
                f(c);
            }
            ExprKind::Let { bindings, body, .. } | ExprKind::Loop { bindings, body, .. } => {
                bindings.iter().for_each(|b| f(&b.init));
                f(body);
            }
            ExprKind::Dispatch { index: a, args, .. }
            | ExprKind::ActorSend { actor: a, args, .. }
            | ExprKind::ActorAsk { actor: a, args, .. } => {
                f(a);
                args.iter().for_each(f);
            }
            ExprKind::ActorAskOr { actor, args, timeout, fallback, .. } => {
                f(actor);
                args.iter().for_each(&mut *f);
                timeout.iter().for_each(|t| f(t));
                f(fallback);
            }
            ExprKind::LetViewCall { args, body, .. } => {
                args.iter().for_each(&mut *f);
                f(body);
            }
            ExprKind::Match { target, arms, .. } => {
                f(target);
                arms.iter().for_each(|arm| f(&arm.body));
            }
            ExprKind::Switch { target, arms, default } => {
                f(target);
                arms.iter().for_each(|arm| f(&arm.body));
                f(default);
            }
            ExprKind::Handle { body, clauses } => {
                f(body);
                clauses.iter().for_each(|cl| f(&cl.body));
            }
            ExprKind::LetView { view, body, .. } => {
                match view {
                    ViewExpr::Field(a, _)
                    | ViewExpr::ArraySlice(a)
                    | ViewExpr::BoxDeref(a)
                    | ViewExpr::SharedDeref(a)
                    | ViewExpr::InDeref(a)
                    | ViewExpr::MaybeUninitDeref(a)
                    | ViewExpr::Alias(a) => f(a),
                    ViewExpr::StaticRef(_) | ViewExpr::SliceLit(_) => {}
                    ViewExpr::SliceAt(a, b) | ViewExpr::SplitAt(a, b) => {
                        f(a);
                        f(b);
                    }
                    ViewExpr::SubSlice(a, b, c) => {
                        f(a);
                        f(b);
                        f(c);
                    }
                }
                f(body);
            }
        }
    }
}

#[derive(Clone, Debug)]
pub enum ExprKind {
    Var {
        name: String,
        top_ref: Option<KRef>,
    },
    Int(i128),
    Float(f64),
    Bool(bool),
    Unit,
    Let {
        bindings: Vec<LetBinding>,
        kind: LetKind,
        body: Box<Expr>,
        drops: Vec<KDrop>,
    },
    If {
        cond: Box<Expr>,
        then_br: Box<Expr>,
        else_br: Box<Expr>,
    },
    Begin(Vec<Expr>),
    Return(Box<Expr>),
    Call {
        callee: Callee,
        type_args: Vec<Type>,
        ghost_args: Vec<Ix>,
        args: Vec<Expr>,
    },
    TailCall {
        callee: KRef,
        type_args: Vec<Type>,
        args: Vec<Expr>,
    },
    Dispatch {
        table: KRef,
        index: Box<Expr>,
        args: Vec<Expr>,
        tail: bool,
    },
    CfnRef {
        callee: KRef,
    },
    Prim {
        op: String,
        type_arg: Option<Type>,
        order: Option<String>, // atomic memory ordering if specified
        args: Vec<Expr>,
    },
    Lambda {
        params: Vec<KParam>,
        body: Box<Expr>,
        captures: Vec<KParam>,
    },
    StructMake {
        struct_ref: KRef,
        type_args: Vec<Type>,
        field_exprs: Vec<Expr>,
        union_field: Option<String>,
    },
    /// Parse-only named-field / zero-rest struct initializer (`(S #:a e1 #:b e2 [#:..])`).
    /// Desugared by `elaborate.rs` into canonical positional `StructMake` (plus source-order
    /// `Let` temporaries if non-trivial arguments are supplied out of declaration order).
    StructMakeNamed {
        struct_ref: KRef,
        type_args: Vec<Type>,
        named_fields: Vec<(String, Expr)>,
        zero_rest: bool,
    },
    Field {
        target: Box<Expr>,
        field_name: String,
    },
    SetField {
        target: Box<Expr>,
        field_name: String,
        val: Box<Expr>,
        return_old: bool,
    },
    ArrayMake(Vec<Expr>),
    ArrayRepeat {
        val: Box<Expr>,
        count: usize,
    },
    ArrayRef {
        target: Box<Expr>,
        index: Box<Expr>,
    },
    ArraySet {
        target: Box<Expr>,
        index: Box<Expr>,
        val: Box<Expr>,
    },
    SliceRef {
        target: Box<Expr>,
        index: Box<Expr>,
    },
    SliceSet {
        target: Box<Expr>,
        index: Box<Expr>,
        val: Box<Expr>,
    },
    UnionMake {
        union_ref: KRef,
        type_args: Vec<Type>,
        tag: String,
        field_exprs: Vec<Expr>,
    },
    Match {
        target: Box<Expr>,
        target_mode: Mode,
        arms: Vec<MatchArm>,
    },
    Switch {
        target: Box<Expr>,
        arms: Vec<SwitchArm>,
        default: Box<Expr>,
    },
    LetView {
        is_mut: bool,
        names: Vec<String>,
        view: ViewExpr,
        body: Box<Expr>,
    },
    /// First-class scoped call to a top-level `define-view` (preserves `return`/`break`/`continue`/`recur`).
    LetViewCall {
        callee: KRef,
        type_args: Vec<Type>,
        args: Vec<Expr>,
        names: Vec<String>,
        var_modes: Vec<Mode>,
        var_types: Vec<Type>,
        body: Box<Expr>,
        drops: Vec<KDrop>,
    },
    /// Internal specialized-only multi-yield join block created by `specialize.rs` and lowered by `lower.rs`.
    ViewJoin {
        label: String,
        view_body: Box<Expr>,
        names: Vec<String>,
        var_modes: Vec<Mode>,
        var_types: Vec<Type>,
        cont_body: Box<Expr>,
    },
    /// Internal specialized-only jump to an enclosing `ViewJoin`.
    ViewYield {
        label: String,
        args: Vec<Expr>,
        arg_modes: Vec<Mode>,
    },
    ForIndex {
        var: String,
        bound: Box<Expr>,
        body: Box<Expr>,
    },
    Loop {
        label: Option<String>,
        bindings: Vec<LetBinding>,
        invariant: Option<Ip>,
        decreases: Option<Ix>,
        body: Box<Expr>,
    },
    Recur {
        label: Option<String>,
        args: Vec<Expr>,
    },
    Break {
        label: Option<String>,
        expr: Box<Expr>,
    },
    Perform {
        eff_ref: KRef,
        args: Vec<Expr>,
    },
    Handle {
        body: Box<Expr>,
        clauses: Vec<HandleClause>,
    },
    Defer {
        cleanup: Box<Expr>,
        body: Box<Expr>,
    },
    Assert(Ip),
    Unsafe(Box<Expr>),
    WithArena {
        region: String,
        body: Box<Expr>,
    },
    WithEpoch(Box<Expr>),
    ActorSpawn {
        actor_ref: KRef,
        inits: Vec<Expr>,
    },
    ActorSend {
        actor: Box<Expr>,
        msg: String,
        args: Vec<Expr>,
    },
    ActorAsk {
        actor: Box<Expr>,
        msg: String,
        args: Vec<Expr>,
    },
    /// Fallible / timed actor ask: evaluates `fallback` lazily if target is stopped
    /// (or if optional `timeout` in nanoseconds expires).
    ActorAskOr {
        actor: Box<Expr>,
        msg: String,
        args: Vec<Expr>,
        timeout: Option<Box<Expr>>,
        fallback: Box<Expr>,
    },
    /// Compile-time sizeof expression (folded in elaborate or deferred for generic/target-dep)
    SizeOf(Type),
    StaticRef {
        global_ref: KRef,
    },
    TlsGet {
        global_ref: KRef,
    },
    TlsSet {
        global_ref: KRef,
        val: Box<Expr>,
    },
    /// Safe defining-module struct destructuring (`(destruct-struct (S f1 f2 ...) expr body ...)`).
    DestructStruct {
        struct_ref: KRef,
        type_args: Vec<Type>,
        fields: Vec<String>,
        field_types: Vec<Type>,
        target: Box<Expr>,
        body: Box<Expr>,
        drops: Vec<KDrop>,
    },
    /// Parse-only rich `match` with nested/struct/box/literal/or patterns and `#:when` guards.
    /// Desugared by `elaborate.rs` into canonical `Match`/`If`/`Let`/`LetView`/`DestructStruct`.
    RichMatch {
        target: Box<Expr>,
        target_mode: Mode,
        arms: Vec<RichMatchArm>,
    },
    /// Parse-only `(let-else [#:ref|#:mut] ([pat expr]) else-expr body ...)`.
    /// Desugared by `elaborate.rs` into canonical `ExprKind::Match` after checking `else_br : Never`.
    LetElse {
        target: Box<Expr>,
        target_mode: Mode,
        pat: MatchPat,
        body: Box<Expr>,
        else_br: Box<Expr>,
    },
    /// Parse-only `(try? expr)`. Desugared by `elaborate.rs` into `ExprKind::Match` with early `return`.
    Try(Box<Expr>),
    /// Parse-only `(try-or expr AbortEff)`. Desugared by `elaborate.rs` into `ExprKind::Match` with `perform`.
    TryOr {
        expr: Box<Expr>,
        eff_ref: KRef,
    },
}

// ============================================================================
// Obligations, Audits, and Checked Module Artifacts
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObligationOutcome {
    Pending,
    Proven,
    Refuted,
    Unknown,
    Trapped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofTier {
    Pending,
    Tier1,
    Cache,
    Z3,
    Trapped,
}

impl ProofTier {
    pub fn as_str(self) -> &'static str {
        match self {
            ProofTier::Pending => "pending",
            ProofTier::Tier1 => "T1",
            ProofTier::Cache => "cache",
            ProofTier::Z3 => "Z3",
            ProofTier::Trapped => "trapped",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Obligation {
    pub goal: Ip,
    pub facts: Vec<Ip>,
    pub reason: String,
    pub fn_name: String,
    pub loc: Loc,
    pub deferred: bool,
    pub outcome: ObligationOutcome,
    pub canon_key: String,
    pub tier: ProofTier,
    pub z3_ms: f64,
}

#[derive(Clone, Debug)]
pub struct AuditEntry {
    pub kind: String,
    pub detail: String,
    pub loc: Loc,
}

pub const CPU_FEATURES_VAR: &str = "__cpu_features";

pub struct CpuFeatureInfo {
    pub name: &'static str,
    pub id: u32,
    pub llvm_features: &'static [&'static str],
    pub cpu_supports_name: Option<&'static str>,
}

pub const CPU_FEATURE_TABLE: &[CpuFeatureInfo] = &[
    CpuFeatureInfo { name: "sse3", id: 0, llvm_features: &["+sse3"], cpu_supports_name: Some("sse3") },
    CpuFeatureInfo { name: "ssse3", id: 1, llvm_features: &["+ssse3"], cpu_supports_name: Some("ssse3") },
    CpuFeatureInfo { name: "sse4.1", id: 2, llvm_features: &["+sse4.1"], cpu_supports_name: Some("sse4.1") },
    CpuFeatureInfo { name: "sse4.2", id: 3, llvm_features: &["+sse4.2"], cpu_supports_name: Some("sse4.2") },
    CpuFeatureInfo { name: "popcnt", id: 4, llvm_features: &["+popcnt"], cpu_supports_name: Some("popcnt") },
    CpuFeatureInfo { name: "avx", id: 5, llvm_features: &["+avx"], cpu_supports_name: Some("avx") },
    CpuFeatureInfo { name: "avx2", id: 6, llvm_features: &["+avx2"], cpu_supports_name: Some("avx2") },
    CpuFeatureInfo { name: "fma", id: 7, llvm_features: &["+fma"], cpu_supports_name: Some("fma") },
    CpuFeatureInfo { name: "bmi", id: 8, llvm_features: &["+bmi"], cpu_supports_name: Some("bmi") },
    CpuFeatureInfo { name: "bmi2", id: 9, llvm_features: &["+bmi2"], cpu_supports_name: Some("bmi2") },
    CpuFeatureInfo { name: "aes", id: 10, llvm_features: &["+aes"], cpu_supports_name: Some("aes") },
    CpuFeatureInfo { name: "pclmul", id: 11, llvm_features: &["+pclmul"], cpu_supports_name: Some("pclmul") },
    CpuFeatureInfo { name: "vpclmulqdq", id: 12, llvm_features: &["+vpclmulqdq"], cpu_supports_name: Some("vpclmulqdq") },
    CpuFeatureInfo { name: "gfni", id: 13, llvm_features: &["+gfni"], cpu_supports_name: Some("gfni") },
    CpuFeatureInfo { name: "avx512f", id: 14, llvm_features: &["+avx512f"], cpu_supports_name: Some("avx512f") },
    CpuFeatureInfo { name: "avx512bw", id: 15, llvm_features: &["+avx512bw"], cpu_supports_name: Some("avx512bw") },
    CpuFeatureInfo { name: "avx512vl", id: 16, llvm_features: &["+avx512vl"], cpu_supports_name: Some("avx512vl") },
    CpuFeatureInfo { name: "avx512dq", id: 17, llvm_features: &["+avx512dq"], cpu_supports_name: Some("avx512dq") },
    CpuFeatureInfo { name: "avx512cd", id: 18, llvm_features: &["+avx512cd"], cpu_supports_name: Some("avx512cd") },
    CpuFeatureInfo { name: "avx512vbmi", id: 19, llvm_features: &["+avx512vbmi"], cpu_supports_name: Some("avx512vbmi") },
    CpuFeatureInfo { name: "avx512vbmi2", id: 20, llvm_features: &["+avx512vbmi2"], cpu_supports_name: Some("avx512vbmi2") },
    CpuFeatureInfo { name: "avx512bitalg", id: 21, llvm_features: &["+avx512bitalg"], cpu_supports_name: Some("avx512bitalg") },
    CpuFeatureInfo { name: "avx512vpopcntdq", id: 22, llvm_features: &["+avx512vpopcntdq"], cpu_supports_name: Some("avx512vpopcntdq") },
    CpuFeatureInfo { name: "avx512vnni", id: 23, llvm_features: &["+avx512vnni"], cpu_supports_name: Some("avx512vnni") },
    CpuFeatureInfo { name: "x86-64-v2", id: 24, llvm_features: &["+cx16", "+popcnt", "+sse3", "+sse4.1", "+sse4.2", "+ssse3", "+sahf"], cpu_supports_name: Some("x86-64-v2") },
    CpuFeatureInfo { name: "x86-64-v3", id: 25, llvm_features: &["+cx16", "+popcnt", "+sse3", "+sse4.1", "+sse4.2", "+ssse3", "+sahf", "+avx", "+avx2", "+bmi", "+bmi2", "+f16c", "+fma", "+lzcnt", "+movbe", "+xsave"], cpu_supports_name: Some("x86-64-v3") },
    CpuFeatureInfo { name: "x86-64-v4", id: 26, llvm_features: &["+cx16", "+popcnt", "+sse3", "+sse4.1", "+sse4.2", "+ssse3", "+sahf", "+avx", "+avx2", "+bmi", "+bmi2", "+f16c", "+fma", "+lzcnt", "+movbe", "+xsave", "+avx512f", "+avx512bw", "+avx512cd", "+avx512dq", "+avx512vl"], cpu_supports_name: Some("x86-64-v4") },
    CpuFeatureInfo { name: "arm-crc32", id: 27, llvm_features: &["+crc"], cpu_supports_name: None },
    CpuFeatureInfo { name: "arm-pmull", id: 28, llvm_features: &["+aes", "+neon"], cpu_supports_name: None },
];

pub fn cpu_feature_row(name: &str) -> Option<&'static CpuFeatureInfo> {
    CPU_FEATURE_TABLE.iter().find(|r| r.name == name)
}

pub fn cpu_feature_id(name: &str) -> Option<u32> {
    cpu_feature_row(name).map(|r| r.id)
}

pub fn cpu_feature_closure(names: &[String]) -> Vec<u32> {
    let mut seen: HashSet<&str> = HashSet::new();
    fn visit<'a>(ns: &[&'a str], seen: &mut HashSet<&'a str>) {
        for &n in ns {
            if seen.insert(n) {
                let implied: &[&str] = match n {
                    "x86-64-v2" => &["sse3", "ssse3", "sse4.1", "sse4.2", "popcnt"],
                    "x86-64-v3" => &["x86-64-v2", "avx", "avx2", "bmi", "bmi2", "fma"],
                    "x86-64-v4" => &["x86-64-v3", "avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl"],
                    "avx2" => &["avx"],
                    _ => &[],
                };
                visit(implied, seen);
            }
        }
    }
    let refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    visit(&refs, &mut seen);
    let mut ids: Vec<u32> = seen.into_iter().filter_map(cpu_feature_id).collect();
    ids.sort_unstable();
    ids
}

pub fn cpu_has_ip(ids: &[u32]) -> Ip {
    let mask: i128 = ids.iter().fold(0i128, |m, &id| m | (1i128 << id));
    Ip::Cmp(
        IxCmpOp::Eq,
        Ix::BinOp(
            IxBinOp::BitAnd,
            Box::new(Ix::Var(CPU_FEATURES_VAR.into(), 64, false)),
            Box::new(Ix::Lit(mask, 64)),
            64,
        ),
        Ix::Lit(mask, 64),
        false,
    )
}

pub fn cpu_features_to_llvm_string_for_target(
    names: &[String],
    is_x86: bool,
    is_arm64: bool,
) -> String {
    let mut feats: Vec<&'static str> = Vec::new();
    for n in names {
        if let Some(row) = cpu_feature_row(n) {
            let matches_arch = if row.cpu_supports_name.is_some() {
                is_x86
            } else {
                is_arm64
            };
            if !matches_arch {
                continue;
            }
            for &f in row.llvm_features {
                if !feats.contains(&f) {
                    feats.push(f);
                }
            }
        }
    }
    feats.sort_unstable();
    feats.join(",")
}

#[allow(dead_code)]
pub fn cpu_features_to_llvm_string(names: &[String]) -> String {
    let mut feats: Vec<&'static str> = Vec::new();
    for n in names {
        if let Some(row) = cpu_feature_row(n) {
            for &f in row.llvm_features {
                if !feats.contains(&f) {
                    feats.push(f);
                }
            }
        }
    }
    feats.sort_unstable();
    feats.join(",")
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct ModuleArtifact {
    pub mod_path: String,
    pub pkg_name: Option<String>,
    pub opaque_types: std::collections::HashSet<String>,
    pub public_effects: std::collections::HashSet<String>,
    pub imports: Vec<String>,
    pub provides: Vec<String>, // empty + provide_all=true means all-defined-out
    pub provide_all: bool,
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
    pub deferred_obls: Vec<Obligation>,
    pub checked_obls: Vec<Obligation>,
    pub audits: Vec<AuditEntry>,
    pub solver_version: Option<String>,
    /// Functions / C exports in this module inferred to transitively suspend
    /// (maps local fn name -> kind `"Suspend"` or `"SuspendWait"`).
    pub may_suspend_fns: std::collections::HashMap<String, String>,
    /// Functions in this module inferred to transitively perform actor `Suspend` / `actor-ask!`.
    pub may_actor_suspend_fns: std::collections::HashSet<String>,
    /// Functions / C exports in this module inferred to transitively call an impure external
    /// `import-c` (or discharge a `#:taint` effect in an `export-c`), mapped to the offending
    /// symbol name (prefixed with `"taint:"` for discharged taint effects).
    pub may_impure_c_fns: std::collections::HashMap<String, String>,
}
